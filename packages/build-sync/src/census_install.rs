//! Check staged destinations and retain the map comparison for document repositories.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::{Value, json};

type Result<T> = std::result::Result<T, String>;

fn text<'a>(row: &'a Value, key: &str) -> Result<&'a str> {
    row[key]
        .as_str()
        .ok_or_else(|| format!("installation lacks {key}: {row}"))
}

fn read_json(path: &Path) -> Result<Value> {
    serde_json::from_slice(
        &fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?,
    )
    .map_err(|error| format!("decode {}: {error}", path.display()))
}

fn input_paths(ledger: &[Value], field: &str) -> Result<Vec<String>> {
    let rows: Vec<_> = ledger
        .iter()
        .filter(|row| row["kind"] == "installation-inputs")
        .collect();
    if rows.len() != 1 {
        return Err("installation census requires exactly one installation-inputs row".into());
    }
    if text(rows[0], "owner")?.is_empty() {
        return Err("installation-inputs requires an owner".into());
    }
    let mut paths = BTreeSet::new();
    for value in rows[0][field]
        .as_array()
        .ok_or_else(|| format!("installation-inputs lacks {field}"))?
    {
        let path = value.as_str().ok_or("installation input must be a path")?;
        if !superloop_publication_profile::safe_path(path) || !paths.insert(path.to_owned()) {
            return Err(format!("invalid or duplicate installation input: {field}"));
        }
    }
    Ok(paths.into_iter().collect())
}

fn map_inventory(root: &Path, paths: &[String]) -> Result<Vec<Value>> {
    let mut result = Vec::new();
    for relative in paths {
        if !crate::census::expects_source(root, relative)? {
            continue;
        }
        let path = root.join(relative);
        let resolved = path
            .canonicalize()
            .map_err(|error| format!("map {relative}: {error}"))?;
        if !resolved.starts_with(root) || !resolved.is_file() {
            return Err(format!(
                "map must be a file within the source root: {relative}"
            ));
        }
        let map: Value =
            toml::from_str(&fs::read_to_string(&path).map_err(|error| error.to_string())?)
                .map_err(|error| error.to_string())?;
        let destination_root = map["root"]
            .as_str()
            .or_else(|| map["registry"]["root"].as_str())
            .ok_or("map destination root missing")?;
        for target in map["targets"].as_array().ok_or("map targets missing")? {
            result.push(json!({"route":"map", "declaration":relative,
                "destination":format!("{destination_root}/{}", text(target,"destination")?),
                "target":target,"registry":map["registry"]}));
        }
    }
    Ok(result)
}

fn configured_destination(value: &str, options: &Value) -> Result<String> {
    if !value.starts_with('@') {
        return Ok(value.to_owned());
    }
    let (name, suffix) = value[1..]
        .split_once('@')
        .ok_or("invalid destination option")?;
    let option = |key: &str| -> Result<&str> {
        options
            .as_array()
            .ok_or("Meson build options missing")?
            .iter()
            .find(|row| row["name"] == key)
            .and_then(|row| row["value"].as_str())
            .ok_or_else(|| format!("Meson install option missing: {key}"))
    };
    let directory = Path::new(option(name)?);
    let directory = if directory.is_absolute() {
        directory.to_owned()
    } else {
        Path::new(option("prefix")?).join(directory)
    };
    Ok(format!("{}{suffix}", directory.display()))
}

fn destination_collisions(
    rows: &[Value],
    home: Option<&Path>,
    findings: &mut Vec<String>,
) -> Result<()> {
    let mut destinations = BTreeMap::new();
    for row in rows {
        let destination = text(row, "destination")?;
        let path = if let Some(relative) = destination.strip_prefix("~/") {
            home.ok_or("HOME required to resolve home-relative map destinations")?
                .join(relative)
        } else {
            std::path::PathBuf::from(destination)
        };
        let mut normalized = std::path::PathBuf::new();
        for component in path.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    normalized.pop();
                }
                other => normalized.push(other.as_os_str()),
            }
        }
        let route = text(row, "route")?;
        if let Some(previous) = destinations.insert(normalized.clone(), route) {
            findings.push(format!(
                "installation destination collision: {} ({previous}, {route})",
                normalized.display()
            ));
        }
    }
    Ok(())
}

fn document_paths(build: &Path, roots: &[String]) -> Result<Vec<String>> {
    let path = build.join("declared-paths.txt");
    let source = fs::read_to_string(&path)
        .map_err(|error| format!("docs-prose-unreadable: {error} in {}", path.display()))?;
    let mut documents = Vec::new();
    for (index, document) in source.lines().enumerate() {
        if document.is_empty()
            || document.contains(['\\', '\0'])
            || document.chars().any(char::is_control)
            || document
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(format!(
                "docs-prose-unreadable: line {} is not a normalized relative path in {}",
                index + 1,
                path.display()
            ));
        }
        if Path::new(document)
            .extension()
            .is_none_or(|extension| extension != "md")
            || !roots.iter().any(|root| {
                document
                    .strip_prefix(root)
                    .is_some_and(|suffix| suffix.starts_with('/'))
            })
        {
            continue;
        }
        documents.push(document.to_owned());
    }
    Ok(documents)
}

fn documents(
    root: &Path,
    documents: &[String],
    installed: &[Value],
    native_only: bool,
    findings: &mut Vec<String>,
) -> Result<()> {
    let manifest = root.join("public-set.toml");
    let source = if manifest.exists() {
        Some(fs::read_to_string(manifest).map_err(|error| error.to_string())?)
    } else {
        None
    };
    let profile = source
        .as_deref()
        .map(superloop_publication_profile::Manifest::parse)
        .transpose()?;
    for document in documents {
        let document = document.as_str();
        let public = profile
            .as_ref()
            .map_or(native_only, |set| set.classify_one(document) == Some(true));
        if !installed.iter().any(|row| {
            row["route"] == "map"
                && row["target"]["kind"] == "copy"
                && row["target"]["source"] == document
                && row["target"]["destination"] == document
                || (public
                    && row["route"] == "native"
                    && row["source"] == format!("source:{document}"))
        }) {
            findings.push(format!(
                "docs-prose-uninstalled: {document} declared in declared-paths.txt has no declared map or public native installation"
            ));
        }
    }
    Ok(())
}

fn enabled(row: &Value, options: &Value) -> Result<bool> {
    let Some(option) = row.get("when_option") else {
        return Ok(true);
    };
    let name = option
        .as_str()
        .ok_or("installation option must be a name")?;
    options
        .as_array()
        .ok_or("Meson build options missing")?
        .iter()
        .find(|row| row["name"] == name)
        .and_then(|row| row["value"].as_bool())
        .ok_or_else(|| format!("installation requires Boolean Meson option: {name}"))
}

fn native_inventory(
    root: &Path,
    build: &Path,
    installed: &Value,
    measured: &mut Vec<Value>,
    findings: &mut Vec<String>,
) -> Result<()> {
    for (source, destination) in installed
        .as_object()
        .ok_or("Meson installed object missing")?
    {
        let path = Path::new(source);
        let source = if let Ok(relative) = path.strip_prefix(build) {
            format!("build:{}", relative.display())
        } else if let Ok(relative) = path.strip_prefix(root) {
            format!("source:{}", relative.display())
        } else {
            findings.push(format!(
                "native install source outside source and build roots: {source}"
            ));
            continue;
        };
        measured.push(json!({"route":"native","source":source,"destination":destination}));
    }
    Ok(())
}

pub(crate) fn inventory(
    root: &Path,
    configured_ledger: &Path,
    ledger: &[Value],
    findings: &mut Vec<String>,
) -> Result<Vec<Value>> {
    let build = configured_ledger.parent().ok_or_else(|| {
        format!(
            "docs-prose-unreadable: configured ledger has no build directory in {}",
            configured_ledger.display()
        )
    })?;
    let build = build
        .canonicalize()
        .map_err(|error| format!("docs-prose-unreadable: {error} in {}", build.display()))?;
    let maps = input_paths(ledger, "maps")?;
    let roots = input_paths(ledger, "document_roots")?;
    let mut measured = map_inventory(root, &maps)?;
    let declared_documents = document_paths(&build, &roots)?;
    let installed = read_json(&build.join("meson-info/intro-installed.json"))?;
    let options = read_json(&build.join("meson-info/intro-buildoptions.json"))?;
    native_inventory(root, &build, &installed, &mut measured, findings)?;
    let home = std::env::var_os("HOME");
    destination_collisions(&measured, home.as_deref().map(Path::new), findings)?;
    documents(root, &declared_documents, &measured, false, findings)?;
    let mut expected = BTreeMap::new();
    for row in ledger.iter().filter(|row| row["kind"] == "installation") {
        if !enabled(row, &options)? {
            continue;
        }
        let input = if row["route"] == "map" {
            row["declaration"].as_str()
        } else {
            row["source"]
                .as_str()
                .and_then(|source| source.strip_prefix("source:"))
        };
        if let Some(input) = input
            && !crate::census::expects_source(root, input)?
        {
            continue;
        }
        let destination = configured_destination(text(row, "destination")?, &options)?;
        let route = text(row, "route")?;
        let key = format!("{route}:{destination}");
        if expected.insert(key.clone(), row).is_some() {
            findings.push(format!("duplicate installation declaration: {key}"));
        }
        if text(row, "owner")?.is_empty() {
            findings.push(format!("installation lacks owner: {key}"));
        }
    }
    for actual in &measured {
        let key = format!(
            "{}:{}",
            text(actual, "route")?,
            text(actual, "destination")?
        );
        if let Some(row) = expected.remove(&key) {
            let fields: &[&str] = if actual["route"] == "map" {
                &["declaration", "target", "registry"]
            } else {
                &["source"]
            };
            for field in fields {
                if row[*field] != actual[*field] {
                    findings.push(format!("installation {key} differs in {field}"));
                }
            }
        } else {
            findings.push(format!("unaccounted installation: {key}"));
        }
    }
    findings.extend(
        expected
            .keys()
            .map(|key| format!("stale installation declaration: {key}")),
    );
    Ok(measured)
}

type Destinations = BTreeSet<String>;

fn insert_destination(paths: &mut Destinations, name: String) -> Result<()> {
    if paths.contains(&name) {
        return Err(format!("duplicate installation destination: {name}"));
    }
    paths.insert(name);
    Ok(())
}

fn collect_files(root: &Path, directory: &Path, files: &mut Destinations) -> Result<()> {
    for entry in fs::read_dir(directory).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        if entry
            .file_type()
            .map_err(|error| error.to_string())?
            .is_dir()
        {
            collect_files(root, &path, files)?;
        } else {
            let path = path.strip_prefix(root).map_err(|error| error.to_string())?;
            insert_destination(files, format!("/{}", path.display()))?;
        }
    }
    Ok(())
}

fn compare(expected: &Destinations, actual: &Destinations) -> Result<()> {
    let mut differences = Vec::new();
    for path in expected.difference(actual) {
        differences.push(format!("missing installed file: {path}"));
    }
    for path in actual.difference(expected) {
        differences.push(format!("unexpected installed file: {path}"));
    }
    if differences.is_empty() {
        Ok(())
    } else {
        Err(differences.join("\n"))
    }
}

fn reviewed(source: &str, options: &Value, kits: bool) -> Result<Destinations> {
    let mut expected = Destinations::new();
    let mut optional = Destinations::new();
    for line in source.lines() {
        let (conditional, destination) = line
            .strip_prefix("server_kits ")
            .map_or((false, line), |path| (true, path));
        let path = configured_destination(destination, options)?;
        if !Path::new(&path).is_absolute()
            || path
                .split('/')
                .skip(1)
                .any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(format!("invalid installed path: {line}"));
        }
        let paths = if conditional {
            &mut optional
        } else {
            &mut expected
        };
        if !paths.insert(path) {
            return Err(format!("duplicate installation destination: {line}"));
        }
    }
    for path in optional {
        if expected.contains(&path) {
            let name = portable(&path, options)?;
            return Err(format!("duplicate installation destination: {name}"));
        }
        if kits {
            expected.insert(path);
        }
    }
    Ok(expected)
}

fn has_option(options: &Value, name: &str) -> bool {
    options
        .as_array()
        .is_some_and(|rows| rows.iter().any(|row| row["name"] == name))
}

fn portable(path: &str, options: &Value) -> Result<String> {
    let mut best = (0, path.to_owned());
    for option in [
        "bindir",
        "libexecdir",
        "datadir",
        "sysconfdir",
        "system_unitdir",
        "prefix",
    ] {
        let marker = format!("@{option}@");
        if !has_option(options, option) {
            continue;
        }
        let directory = configured_destination(&marker, options)?;
        if let Ok(relative) = Path::new(path).strip_prefix(&directory)
            && directory.len() > best.0
        {
            best = (directory.len(), format!("{marker}/{}", relative.display()));
        }
    }
    Ok(best.1)
}

fn write_list(
    build: &Path,
    list: &Path,
    actual: &Destinations,
    options: &Value,
    kits: bool,
) -> Result<()> {
    let plan = read_json(&build.join("meson-info/intro-install_plan.json"))?;
    let mut lines = Destinations::new();
    if !kits && list.exists() {
        let previous = fs::read_to_string(list).map_err(|error| error.to_string())?;
        lines.extend(
            previous
                .lines()
                .filter(|line| line.starts_with("server_kits "))
                .map(str::to_owned),
        );
    }
    let mut optional = Destinations::new();
    for section in plan
        .as_object()
        .ok_or("installation plan missing")?
        .values()
    {
        for row in section
            .as_object()
            .ok_or("installation group missing")?
            .values()
        {
            if row["tag"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("server-"))
            {
                let template = text(row, "destination")?.replace(['{', '}'], "@");
                optional.insert(configured_destination(&template, options)?);
            }
        }
    }
    for path in actual {
        let marker = if optional.contains(path) {
            "server_kits "
        } else {
            ""
        };
        insert_destination(&mut lines, format!("{marker}{}", portable(path, options)?))?;
    }
    let mut contents = lines.into_iter().collect::<Vec<_>>().join("\n");
    contents.push('\n');
    compare(&reviewed(&contents, options, kits)?, actual)?;
    fs::write(list, contents).map_err(|error| error.to_string())
}

fn staged_files(build: &Path, meson: &Path, options: &Value) -> Result<Destinations> {
    let stage = tempfile::tempdir_in(build).map_err(|error| error.to_string())?;
    // Meson opens the uninstall log for writing even with --destdir.
    let log = build.join("meson-logs/install-log.txt");
    let saved = stage.path().join("install-log.txt");
    let had_log = log.try_exists().map_err(|error| error.to_string())?;
    if had_log {
        fs::rename(&log, &saved).map_err(|error| error.to_string())?;
    }
    let destination = stage.path().join("root");
    let status = std::process::Command::new(meson)
        .args(["install", "--no-rebuild", "--quiet", "-C"])
        .arg(build)
        .arg("--destdir")
        .arg(&destination)
        .status();
    if had_log {
        if let Err(error) = fs::rename(&saved, &log) {
            return Err(format!(
                "restore install log from {}: {error}",
                stage.keep().display()
            ));
        }
    } else if log.exists() {
        fs::remove_file(log).map_err(|error| error.to_string())?;
    }
    let status = status.map_err(|error| format!("stage installation: {error}"))?;
    if !status.success() {
        return Err(format!("stage installation: {status}"));
    }
    let mut actual = Destinations::new();
    collect_files(&destination, &destination, &mut actual)?;
    for directory in ["bindir", "libexecdir"] {
        let marker = format!("@{directory}@");
        if !has_option(options, directory) {
            continue;
        }
        let base = configured_destination(&marker, options)?;
        let base = Path::new(&base);
        let programs = if directory == "bindir" {
            base.to_owned()
        } else {
            base.join("superloop")
        };
        for path in &actual {
            if let Ok(relative) = Path::new(path).strip_prefix(&programs)
                && fs::metadata(destination.join(path.trim_start_matches('/')))
                    .map_err(|error| error.to_string())?
                    .permissions()
                    .mode()
                    & 0o111
                    == 0
            {
                return Err(format!(
                    "installed program lacks execute permission: {marker}/{}",
                    Path::new(path)
                        .strip_prefix(base)
                        .unwrap_or(relative)
                        .display()
                ));
            }
        }
    }
    Ok(actual)
}

/// Compare a fresh Meson installation with the repository's destination list.
///
/// # Errors
/// Returns an error on an unreadable input, an install failure or a coverage difference.
pub fn stage(
    root: &Path,
    build: &Path,
    list: &Path,
    meson: &Path,
    roots: &[String],
    write: bool,
) -> Result<()> {
    let root = root.canonicalize().map_err(|error| error.to_string())?;
    let build = build.canonicalize().map_err(|error| error.to_string())?;
    let root = root.as_path();
    let build = build.as_path();
    let options = read_json(&build.join("meson-info/intro-buildoptions.json"))?;
    let mut kits = false;
    for option in options.as_array().ok_or("Meson options missing")? {
        if option["name"] == "loop_registry" && option["value"] != "" {
            return Err("compare installations with an empty loop_registry".into());
        }
        if option["name"] == "server_kits" {
            kits = option["value"]
                .as_bool()
                .ok_or("invalid server_kits option")?;
        }
    }
    let actual = staged_files(build, meson, &options)?;
    let installed = read_json(&build.join("meson-info/intro-installed.json"))?;
    let mut findings = Vec::new();
    let mut measured = Vec::new();
    native_inventory(root, build, &installed, &mut measured, &mut findings)?;
    destination_collisions(&measured, None, &mut findings)?;
    if !roots.is_empty() {
        let selected = document_paths(build, roots)?;
        for directory in roots {
            if !selected
                .iter()
                .any(|path| Path::new(path).starts_with(directory))
            {
                return Err(format!(
                    "--documents {directory} selects no document in declared-paths.txt"
                ));
            }
        }
        documents(root, &selected, &measured, true, &mut findings)?;
    }
    if !findings.is_empty() {
        return Err(findings.join("\n"));
    }
    if write {
        return write_list(build, list, &actual, &options, kits);
    }
    let source =
        fs::read_to_string(list).map_err(|error| format!("{}: {error}", list.display()))?;
    let names = |paths: &Destinations| {
        paths
            .iter()
            .map(|path| portable(path, &options))
            .collect::<Result<Destinations>>()
    };
    reviewed(&source, &options, kits)
        .and_then(|expected| compare(&names(&expected)?, &names(&actual)?))
        .map_err(|error| format!("{error}\nIf this is intended, repeat this command with --write (in superloop-tools: meson compile -C BUILD update-installed) and review the diff."))
}

#[cfg(test)]
mod coverage_tests {
    use serde_json::json;

    use super::{Destinations, compare, enabled, reviewed};

    /// A documents-only project must cover declared prose even if both copies omit it.
    ///
    /// # Panics
    /// Panics only if the fixture or comparison fails.
    /// ´test:unit:documents-need-an-installation-even-when-the-lists-agree´
    #[test]
    fn documents_need_an_installation_even_when_the_lists_agree() {
        let root = tempfile::tempdir().expect("documents");
        let documents = ["docs/guide.md".to_owned()];
        let mut findings = Vec::new();
        super::documents(root.path(), &documents, &[], true, &mut findings).expect("coverage");
        assert_eq!(findings.len(), 1);
        let installed = json!({"route":"native","source":"source:docs/guide.md"});
        findings.clear();
        super::documents(root.path(), &documents, &[installed], true, &mut findings)
            .expect("coverage");
        assert_eq!(findings, Vec::<String>::new());
    }

    /// Missing, additional and repeated destinations each refuse.
    ///
    /// # Panics
    /// Panics only if the fixture list fails to resolve or the comparison changes.
    /// ´test:unit:staged-destinations-are-exact´
    #[test]
    fn staged_destinations_are_exact() {
        let configured = json!([
            {"name":"sysconfdir","value":"/etc"},
            {"name":"system_unitdir","value":"/etc/systemd/system"}
        ]);
        assert_eq!(
            super::portable("/etc/systemd/system/tool.service", &configured),
            Ok("@system_unitdir@/tool.service".into())
        );
        let options = json!([]);
        let files = Destinations::from(["/docs/index.md".into()]);
        let source = "/docs/index.md\nserver_kits /units/watch.timer\n";
        assert_eq!(reviewed(source, &options, false), Ok(files.clone()));
        let kits = reviewed(source, &options, true).expect("kit inventory");
        assert!(compare(&kits, &files).is_err());
        assert!(compare(&files, &kits).is_err());
        assert!(reviewed("/bin/tool\n/bin/tool\n", &options, false).is_err());
    }

    /// A map and native install cannot both own one configured destination.
    ///
    /// # Panics
    /// Panics only if the fixture destinations cannot be read or a collision is missed.
    /// ´claim:installation:routes-share-one-destination-space´
    /// ´test:unit:routes-share-one-destination-space´
    #[test]
    fn routes_share_one_destination_space() {
        let rows = vec![
            json!({"route":"map", "destination":"~/.local/share/tools/doc.md"}),
            json!({"route":"native", "destination":"/fixture/.local/share/tools/./doc.md"}),
        ];
        let mut findings = Vec::new();
        super::destination_collisions(&rows, Some(std::path::Path::new("/fixture")), &mut findings)
            .expect("destinations");
        assert_eq!(
            findings,
            [
                "installation destination collision: /fixture/.local/share/tools/doc.md (map, native)"
            ]
        );
        findings.clear();
        super::destination_collisions(
            &rows[..1],
            Some(std::path::Path::new("/fixture")),
            &mut findings,
        )
        .expect("one route");
        assert_eq!(findings, Vec::<String>::new());
        super::destination_collisions(&rows[1..], None, &mut findings)
            .expect("absolute destination needs no home");
        assert_eq!(findings, Vec::<String>::new());
        assert!(super::destination_collisions(&rows[..1], None, &mut findings).is_err());
    }

    /// ´test:unit:optional-installation-requires-an-explicit-boolean-option´
    #[test]
    fn optional_installation_requires_an_explicit_boolean_option() {
        let row = json!({"when_option":"server_kits"});
        for value in [false, true] {
            assert_eq!(
                enabled(&row, &json!([{"name":"server_kits","value":value}])),
                Ok(value)
            );
        }
        assert!(enabled(&row, &json!([])).is_err());
        assert!(enabled(&row, &json!([{"name":"server_kits","value":"true"}])).is_err());
        assert_eq!(enabled(&json!({}), &json!([])), Ok(true));
    }
}
