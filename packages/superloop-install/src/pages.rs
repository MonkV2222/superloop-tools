//! Write a directory of native Meson pages before installation.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use clap::Parser;

use crate::{hex_digest, load_repository_file};

#[derive(Parser)]
#[command(name = "superloop-install pages")]
pub struct Pages {
    #[arg(long)]
    installed: PathBuf,
    #[arg(long)]
    source_root: PathBuf,
    #[arg(long)]
    build_root: Option<PathBuf>,
    #[arg(long)]
    directory: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    repository: String,
    #[arg(long)]
    release: String,
    #[arg(long)]
    commit: String,
    #[arg(long, value_parser = ["clean", "dirty", "unknown"])]
    state: String,
}

fn safe(path: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|part| part == Component::ParentDir)
        && !path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(u8::is_ascii_control)
}

fn link(path: &str) -> String {
    let mut url = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            url.push(char::from(byte));
        } else {
            let _ = write!(url, "%{byte:02X}");
        }
    }
    url
}

fn table_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('*', "&#42;")
        .replace('_', "&#95;")
        .replace('~', "&#126;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('|', "&#124;")
        .replace('[', "&#91;")
        .replace(']', "&#93;")
        .replace('\\', "&#92;")
        .replace('`', "&#96;")
}

fn generated_inputs(build: &Path) -> Result<BTreeMap<PathBuf, Vec<PathBuf>>, String> {
    #[derive(serde::Deserialize)]
    struct Target {
        filename: Vec<PathBuf>,
        target_sources: Vec<Inputs>,
    }
    #[derive(serde::Deserialize)]
    struct Inputs {
        #[serde(default)]
        sources: Vec<PathBuf>,
    }
    let path = build.join("meson-info/intro-targets.json");
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(BTreeMap::new());
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let targets: Vec<Target> = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let mut inputs = BTreeMap::new();
    for target in targets {
        let sources: Vec<_> = target
            .target_sources
            .into_iter()
            .flat_map(|group| group.sources)
            .collect();
        for output in target.filename {
            inputs.insert(output, sources.clone());
        }
    }
    Ok(inputs)
}

fn listed_build(installed: &Path) -> Option<&Path> {
    installed
        .parent()
        .filter(|info| info.is_absolute() && info.ends_with("meson-info"))?
        .parent()
}

fn generated_origin(name: &Path, inputs: &[PathBuf], build: &Path, source: &Path) -> String {
    let mut origin = format!("generated {}", table_text(&name.to_string_lossy()));
    if let [file] = inputs
        && safe(file)
        && !file.starts_with(build)
        && let Ok(path) = file.strip_prefix(source)
    {
        let _ = write!(origin, " from {}", table_text(&path.to_string_lossy()));
    } else if inputs.len() > 1 {
        let _ = write!(origin, " by a target with {} inputs", inputs.len());
    }
    origin
}

impl Pages {
    /// Write the index only after checking every selected input.
    ///
    /// # Errors
    ///
    /// Refuses an invalid identity, unsafe or colliding path, unreadable page or failed write.
    pub fn write(&self) -> Result<usize, String> {
        self.validate_identity()?;
        let output = std::path::absolute(&self.output).map_err(|e| e.to_string())?;
        if !safe(&self.directory) || !safe(&self.source_root) || !safe(&output) {
            return Err("use absolute roots and avoid parent components".into());
        }
        let bytes = fs::read(&self.installed).map_err(|e| e.to_string())?;
        let installed: BTreeMap<String, String> =
            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let mut pages = BTreeMap::new();
        let inputs = if let Some(build) = &self.build_root {
            if !safe(build) || self.source_root.starts_with(build) {
                return Err("choose a separate absolute build root".into());
            }
            generated_inputs(build)?
        } else {
            BTreeMap::new()
        };
        if output == std::path::absolute(&self.installed).map_err(|e| e.to_string())?
            || output.is_symlink()
        {
            return Err("choose a separate build output".into());
        }
        let mut declared = false;
        for (input, destination) in &installed {
            let path = Path::new(destination);
            if !safe(path) {
                return Err(format!("unsafe destination {destination:?}"));
            }
            let Ok(relative) = path.strip_prefix(&self.directory) else {
                if self.directory.starts_with(path) {
                    return Err(format!("ancestor installation {destination:?}"));
                }
                if Path::new(input) == output {
                    return Err("index outside the selected directory".into());
                }
                continue;
            };
            let name = relative.to_str().ok_or("invalid destination")?;
            if name.is_empty() || relative.starts_with("INDEX.md") && Path::new(input) != output {
                return Err(format!("reserved index destination {destination:?}"));
            }
            if Path::new(input) == output {
                if name != "INDEX.md" {
                    return Err("install the generated index as INDEX.md".into());
                }
                declared = true;
                continue;
            }
            let source = Path::new(input);
            if !safe(source) {
                return Err(format!("unsafe source {input:?}"));
            }
            let generated = self
                .build_root
                .as_ref()
                .filter(|dir| source.starts_with(dir));
            if generated.is_none()
                && listed_build(&self.installed).is_some_and(|dir| source.starts_with(dir))
            {
                return Err(format!(
                    "generated page {input:?}: supply --build-root and declare the producer in depends"
                ));
            }
            let root = generated.unwrap_or(&self.source_root);
            let local = source
                .strip_prefix(root)
                .map_err(|_| format!("outside source root {input:?}"))?;
            let origin = if generated.is_some() {
                let files = inputs.get(source).map_or(&[][..], Vec::as_slice);
                generated_origin(local, files, root, &self.source_root)
            } else {
                table_text(&local.to_string_lossy())
            };
            let page = load_repository_file(root, local)
                .map_err(|(_, reason)| format!("cannot read {input:?} ({reason:?})"))?;
            // Stored checksum: full SHA-256 of the source bytes, because sha256sum prints all
            // 64 digits. It detects accidental change. Anyone who can replace both page and
            // index can make them agree (´[TOOLS-def:digests:stored-checksum]´).
            if pages
                .insert(relative, (origin, hex_digest(&page.bytes)))
                .is_some()
            {
                return Err(format!("duplicate destination {destination:?}"));
            }
        }
        if !declared || pages.is_empty() {
            return Err("declare the index and at least one native page in the directory".into());
        }
        let body = self.render(&pages);
        if fs::read(&output).is_ok_and(|prior| prior == body.as_bytes()) {
            return Ok(pages.len());
        }
        let mut file =
            tempfile::NamedTempFile::new_in(output.parent().ok_or("missing output parent")?)
                .map_err(|e| e.to_string())?;
        file.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
        file.persist(output).map_err(|e| e.to_string())?;
        Ok(pages.len())
    }

    fn validate_identity(&self) -> Result<(), String> {
        if self.commit.len() != 40 && self.commit.len() != 64
            || !self
                .commit
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || [&self.repository, &self.release]
                .iter()
                .any(|s| s.is_empty() || s.chars().any(char::is_control))
        {
            return Err("supply a repository, release and full lowercase commit".into());
        }
        Ok(())
    }

    fn render(&self, pages: &BTreeMap<&Path, (String, String)>) -> String {
        let mut body = format!(
            "# {}\n\nRelease {} · commit `{}` · working tree {} when the build was configured\n\n|Page|Source|\n|---|---|\n",
            table_text(&self.repository),
            table_text(&self.release),
            self.commit,
            self.state
        );
        for (path, (source, _)) in pages {
            let name = &path.to_string_lossy();
            let _ = writeln!(body, "|[{}]({})|{}|", table_text(name), link(name), source);
        }
        body.push_str("\n## SHA-256\n\nRun `sha256sum` on a page and compare it with its row. A different digest means that the page is not the copy this build indexed, or that an installation stopped halfway. The digests were taken at build time. They show the release's own bytes only if the tree was clean at configuration and was not changed afterwards. Build options also affect the digest of a generated page.\n\n|Page|SHA-256|\n|---|---|\n");
        for (path, (_, digest)) in pages {
            let name = &path.to_string_lossy();
            let _ = writeln!(body, "|{}|`{digest}`|", table_text(name));
        }
        body
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> (tempfile::TempDir, Pages) {
        let temp = tempfile::tempdir().expect("build");
        let args = Pages {
            installed: temp.path().join("intro-installed.json"),
            build_root: None,
            source_root: temp.path().join("source"),
            directory: PathBuf::from("/usr/share/doc/example"),
            output: temp.path().join("INDEX.md"),
            repository: "example".into(),
            release: "v1.2.3".into(),
            commit: "a".repeat(40),
            state: "clean".into(),
        };
        fs::create_dir(&args.source_root).expect("source");
        (temp, args)
    }

    /// ´test:unit:native-pages-follow-the-installed-names-and-bytes´
    #[test]
    fn native_pages_follow_the_installed_names_and_bytes() {
        let (_temp, mut args) = fixture();
        let source = args.source_root.join("original.md");
        let omitted = args.source_root.join("draft.md");
        fs::write(&source, b"abc").expect("page");
        fs::write(&omitted, b"draft").expect("draft");
        for (root, name, url) in [
            (
                "/usr/share/doc/example",
                "guide/start here.md",
                "guide/start%20here.md",
            ),
            ("/opt/data", "manual.md", "manual.md"),
        ] {
            args.directory = root.into();
            let plan = json!({
                (source.display().to_string()): args.directory.join(name),
                (omitted.display().to_string()): "/elsewhere/draft.md",
                (args.output.display().to_string()): args.directory.join("INDEX.md"),
            });
            fs::write(&args.installed, plan.to_string()).expect("plan");
            assert_eq!(args.write(), Ok(1));
            let first = fs::read_to_string(&args.output).expect("index");
            assert!(first.contains(&format!("[{name}]({url})|original.md|")));
            assert!(!first.contains("draft"));
            assert!(
                first.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            );
            assert_eq!(args.write(), Ok(1));
            assert_eq!(fs::read_to_string(&args.output).expect("repeat"), first);
            let copy = args.output.with_file_name("copy");
            fs::copy(&source, &copy).expect("install");
            fs::write(&copy, b"changed").expect("edit");
            assert!(!first.contains(&hex_digest(&fs::read(copy).expect("read"))));
        }
    }

    /// ´test:unit:generated-pages-use-build-bytes-and-declared-inputs´
    #[test]
    fn generated_pages_use_build_bytes_and_declared_inputs() {
        use std::os::unix::fs::MetadataExt as _;
        let (_temp, mut args) = fixture();
        let build = args.source_root.join("build");
        let page = build.join("labels.toml");
        let source = args.source_root.join("a_*~.md");
        fs::create_dir_all(build.join("meson-info")).expect("info");
        fs::write(&source, "input").expect("input");
        fs::write(&page, "output").expect("output");
        let targets = json!([{
            "filename": [&page],
            "target_sources": [{"sources": [&source]}, {"linker": ["cc"], "parameters": []}],
        }]);
        let metadata = build.join("meson-info/intro-targets.json");
        fs::write(metadata, targets.to_string()).expect("targets");
        let plan = json!({
            (page.display().to_string()): args.directory.join("labels.toml"),
            (args.output.display().to_string()): args.directory.join("INDEX.md"),
        });
        args.installed = build.join("meson-info/intro-installed.json");
        fs::write(&args.installed, plan.to_string()).expect("listed plan");
        assert!(args.write().is_err());
        args.build_root = Some(build);
        assert_eq!(args.write(), Ok(1));
        let old = fs::metadata(&args.output).expect("index");
        let first = fs::read_to_string(&args.output).expect("index");
        assert!(first.contains("generated labels.toml from a&#95;&#42;&#126;.md"));
        assert!(first.contains(&hex_digest(b"output")));
        assert_eq!(args.write(), Ok(1));
        assert_eq!(fs::metadata(&args.output).expect("repeat").ino(), old.ino());
        let pair = vec![source, args.source_root.join("second.md")];
        assert_eq!(
            generated_origin(
                Path::new("a.md"),
                &pair,
                &args.source_root.join("build"),
                &args.source_root
            ),
            "generated a.md by a target with 2 inputs"
        );
    }

    /// ´test:unit:invalid-pages-preserve-the-old-index´
    #[test]
    fn invalid_pages_preserve_the_old_index() {
        let (_temp, args) = fixture();
        fs::write(&args.output, "previous").expect("old");
        let source = args.source_root.join("one");
        let other = args.source_root.join("two");
        fs::write(&source, "a").expect("one");
        fs::write(&other, "b").expect("two");
        let page = args.directory.join("page");
        let index = args.directory.join("INDEX.md");
        let key = source.display().to_string();
        let second = other.display().to_string();
        let output = args.output.display().to_string();
        for plan in [
            json!({(&key): args.directory.parent(), (&second): &page, (&output): &index}),
            json!({(&key): args.directory.join("a//b"), (&second): args.directory.join("a/b"), (&output): &index}),
            json!({(source.display().to_string()): &page, (other.display().to_string()): &page, (args.output.display().to_string()): &index}),
            json!({(source.display().to_string()): &index, (args.output.display().to_string()): &index}),
            json!({(source.display().to_string()): args.directory.join("../escape"), (args.output.display().to_string()): &index}),
            json!({(args.source_root.join("missing").display().to_string()): &page, (args.output.display().to_string()): &index}),
        ] {
            fs::write(&args.installed, plan.to_string()).expect("plan");
            assert!(args.write().is_err());
            assert_eq!(
                fs::read_to_string(&args.output).expect("prior index"),
                "previous"
            );
        }
    }
}
