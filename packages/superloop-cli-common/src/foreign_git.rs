//! Offline operations over a private repository pinned at construction.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// The only transport needed for object inspection.
#[derive(Clone, Copy, Debug)]
pub enum Transport {
    /// All objects must be available locally.
    Offline,
}

/// A full immutable object name. The width selects the repository format.
#[derive(Clone, Copy, Debug)]
pub struct ObjectId<'a>(&'a str);

impl<'a> ObjectId<'a> {
    /// Validate one literal object name.
    ///
    /// # Errors
    /// Refuses revision expressions, options and abbreviated names.
    pub fn parse(value: &'a str) -> io::Result<Self> {
        if matches!(value.len(), 40 | 64) && lower_hex(value) {
            Ok(Self(value))
        } else {
            Err(io::Error::other(
                "expected a full lowercase Git object name",
            ))
        }
    }
}

fn index_name(name: &str) -> bool {
    name.starts_with("pack-")
        && !name.contains('/')
        && Path::new(name)
            .extension()
            .is_some_and(|suffix| suffix == "idx")
}

fn lower_hex(word: &str) -> bool {
    word.bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Every implementation is trusted launcher code. Install the active executable grant as the last child setup operation.
pub type Custody = fn(&mut Command, &Path, &[String], &BTreeMap<String, String>) -> io::Result<()>;

/// Held metadata and its lifetime. Git can see only the inspection root.
#[derive(Debug)]
pub struct ForeignGit {
    directory: tempfile::TempDir,
    root: File,
    custody: Custody,
    transport: Transport,
    _parent: OwnedFd,
}

/// Render at most 512 bytes as single-line ASCII.
#[must_use]
pub fn diagnostic(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(512)
        .copied()
        .flat_map(std::ascii::escape_default)
        .map(char::from)
        .collect()
}

#[allow(unsafe_code)]
fn lock(file: &File, operation: libc::c_int) -> io::Result<()> {
    // SAFETY: the live file owns this descriptor throughout flock.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn sweep(parent: &OwnedFd) -> io::Result<()> {
    for entry in fs::read_dir(pinned(parent)?)? {
        let item = entry?;
        if item.file_name().as_encoded_bytes().starts_with(b"view-") {
            let held = match beneath(parent, &item.file_name().to_string_lossy()) {
                Ok(fd) => File::from(fd),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            match lock(&held, libc::LOCK_EX | libc::LOCK_NB) {
                Ok(()) => match fs::remove_dir_all(item.path()) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    result => result?,
                },
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn pinned(fd: &impl AsRawFd) -> io::Result<PathBuf> {
    Ok(PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd())))
}

#[cfg(target_os = "macos")]
fn pinned(_fd: &impl AsRawFd) -> io::Result<PathBuf> {
    // A name returned by F_GETPATH would cease to refer to the open inode on
    // rename. Neither Git custody nor recursive cleanup can use that shortcut.
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Git custody requires descriptor paths",
    ))
}

fn names(fd: &OwnedFd) -> io::Result<Vec<String>> {
    use nix::fcntl::OFlag;
    let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut directory = nix::dir::Dir::openat(fd, ".", flags, nix::sys::stat::Mode::empty())?;
    let mut names = Vec::new();
    for entry in directory.iter() {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        if names.len() >= 4096 {
            return Err(io::Error::other("object directory exceeds entry limit"));
        }
        names.push(
            name.to_str()
                .map_err(|_| io::Error::other("invalid object name"))?
                .to_owned(),
        );
    }
    Ok(names)
}

fn beneath(parent: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    use nix::fcntl::OFlag;
    if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
        return Err(io::Error::other("invalid child name"));
    }
    let flags = OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
    nix::fcntl::openat(parent, name, flags, nix::sys::stat::Mode::empty()).map_err(Into::into)
}

#[cfg(target_os = "macos")]
fn link_object(parent: &OwnedFd, name: &str, file: &File, target: &Path) -> io::Result<()> {
    // This directory is private and unexposed until staging completes.
    // Never follow a substituted symlink. Verify the linked inode itself.
    let expected = file.metadata()?;
    nix::unistd::linkat(
        parent,
        name,
        nix::fcntl::AT_FDCWD,
        target,
        nix::fcntl::AtFlags::empty(),
    )?;
    let linked = target.symlink_metadata()?;
    if !linked.is_file() || linked.dev() != expected.dev() || linked.ino() != expected.ino() {
        fs::remove_file(target)?;
        return Err(io::Error::other("object changed while linking"));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn link_open(file: &File, target: &Path) -> io::Result<()> {
    let source = std::ffi::CString::new(pinned(file)?.as_os_str().as_encoded_bytes())?;
    let destination = std::ffi::CString::new(target.as_os_str().as_encoded_bytes())?;
    // SAFETY: both paths are terminated, and file remains open through linkat.
    let rc = unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn stage(
    source: &OwnedFd,
    destination: &Path,
    owner: u32,
    width: usize,
) -> io::Result<Vec<String>> {
    if let Some(info) = names(source)?.iter().find(|f| f.as_str() == "info") {
        let directory = beneath(source, info)?;
        if names(&directory)?
            .iter()
            .any(|name| matches!(name.as_str(), "alternates" | "http-alternates"))
        {
            return Err(io::Error::other("external object path is forbidden"));
        }
    }
    let mut packs = Vec::new();
    let mut count = 0;
    for prefix in names(source)? {
        let packed = prefix == "pack";
        if !(packed || prefix.len() == 2 && lower_hex(&prefix)) {
            continue;
        }
        let held = beneath(source, &prefix)?;
        let folder = destination.join(&prefix);
        fs::create_dir(&folder)?;
        for name in names(&held)? {
            let Some(hex) = (if packed {
                name.strip_prefix("pack-")
                    .and_then(|v| v.strip_suffix(".pack"))
            } else {
                Some(name.as_str())
            }) else {
                continue;
            };
            if !lower_hex(hex) || hex.len() != if packed { width } else { width - 2 } {
                continue;
            }
            count += 1;
            if count > 4096 {
                return Err(io::Error::other("too many object files"));
            }
            let file = File::from(beneath(&held, &name)?);
            let meta = file.metadata()?;
            if !meta.is_file() || meta.uid() != owner || meta.mode() & 0o7022 != 0 {
                return Err(io::Error::other("invalid object ownership, mode or type"));
            }
            let target = folder.join(&name);
            #[cfg(target_os = "macos")]
            link_object(&held, &name, &file, &target)?;
            #[cfg(not(target_os = "macos"))]
            link_open(&file, &target)?;
            if packed {
                packs.push(format!("objects/pack/{name}"));
            }
        }
    }
    Ok(packs)
}

/// Live input supports counting only. There is no Git operation on this type.
pub struct LiveStore<'a>(&'a OwnedFd);

impl<'a> LiveStore<'a> {
    /// Hold a live object directory for a metadata-only preview.
    #[must_use]
    pub const fn new(objects: &'a OwnedFd) -> Self {
        Self(objects)
    }

    /// # Errors
    /// Counts all pack and loose-directory entries, including side files.
    /// Refuses a different device or an over-budget store.
    pub fn budget(&self, parent: &OwnedFd, limit: u64) -> io::Result<()> {
        let home = File::from(parent.try_clone()?).metadata()?;
        let source = File::from(self.0.try_clone()?).metadata()?;
        if !home.is_dir() || !source.is_dir() || home.dev() != source.dev() {
            return Err(io::Error::other("checkpoint-preview-device"));
        }
        let mut left = limit;
        for prefix in names(self.0)? {
            if prefix != "pack" && !(prefix.len() == 2 && lower_hex(&prefix)) {
                continue;
            }
            let held = beneath(self.0, &prefix)?;
            for name in names(&held)? {
                let size = File::from(beneath(&held, &name)?).metadata()?.len();
                left = left
                    .checked_sub(size)
                    .ok_or_else(|| io::Error::other("checkpoint-preview-bytes"))?;
            }
        }
        Ok(())
    }
}

/// A store below a private preservation. Only the preservation owner may
/// supply the root. The worker has no writable component in this hierarchy.
pub struct SealedStore(OwnedFd);

impl SealedStore {
    /// # Errors
    /// Refuses an unowned or writable component, links and invalid names.
    pub fn open(parent: &OwnedFd, index: u64, name: &str, owner: u32) -> io::Result<Self> {
        if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
            return Err(io::Error::other("invalid repository name"));
        }
        let mut held = parent.try_clone()?;
        for component in [
            index.to_string(),
            "sources".into(),
            format!("{name}.git"),
            "objects".into(),
        ] {
            let metadata = File::from(held.try_clone()?).metadata()?;
            if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
                return Err(io::Error::other("expected a sealed directory"));
            }
            held = beneath(&held, &component)?;
        }
        Ok(Self(held))
    }
}

/// Authenticated, owner-issued lookup tables. Registration is as privileged
/// as the custody grant. Each descriptor must match its recorded digest.
#[derive(Debug)]
pub struct Indexes(BTreeMap<String, File>);

impl Indexes {
    /// Open only the private files whose digests the reservation owner issued.
    /// The issuer of the binding and the digest service have launcher privilege.
    ///
    /// # Errors
    /// Refuses unheld, linked or unowned tables and inaccessible records.
    pub fn recover(
        parent: &OwnedFd,
        binding: &str,
        hashes: &serde_json::Map<String, serde_json::Value>,
        owner: u32,
        mut measure: impl FnMut(&OwnedFd) -> io::Result<String>,
    ) -> io::Result<Option<Self>> {
        if binding.len() != 64 || !lower_hex(binding) {
            return Err(io::Error::other("invalid inspection key"));
        }
        let mut result = BTreeMap::new();
        for (name, hash) in hashes {
            if !index_name(name) {
                return Ok(None);
            }
            let held = match beneath(parent, &format!("{binding}-{name}")) {
                Ok(fd) => fd,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            let file = File::from(held.try_clone()?);
            let meta = file.metadata()?;
            if !meta.is_file() || meta.uid() != owner || meta.mode() & 0o7022 != 0 {
                return Err(io::Error::other("invalid saved table"));
            }
            if hash.as_str() != Some(measure(&held)?.as_str()) {
                return Ok(None);
            }
            result.insert(name.clone(), file);
        }
        Ok(Some(Self(result)))
    }
}

impl ForeignGit {
    /// Clear abandoned views under the parent lock. Active readers hold leases.
    ///
    /// # Errors
    /// Refuses an inaccessible inspection directory.
    pub fn clean(parent: &OwnedFd) -> io::Result<()> {
        let home = File::from(parent.try_clone()?).metadata()?;
        if !home.is_dir() || home.mode() & 0o077 != 0 {
            return Err(io::Error::other("expected a private view parent"));
        }
        let guard = File::open(pinned(parent)?)?;
        lock(&guard, libc::LOCK_EX)?;
        sweep(parent)
    }

    /// The issuer of verified indexes is trusted launcher code like custody.
    /// Only a digest-matched reservation may supply them.
    ///
    /// # Errors
    /// Refuses a non-private root, changed source, incomplete tables or invalid history.
    pub fn inspect(
        parent: &OwnedFd,
        store: &SealedStore,
        oid: ObjectId<'_>,
        indexes: Option<&Indexes>,
        transport: Transport,
        custody: Custody,
    ) -> io::Result<Self> {
        let objects = &store.0;
        let parent = parent.try_clone()?;
        let source = File::from(objects.try_clone()?).metadata()?;
        let home = File::from(parent.try_clone()?).metadata()?;
        if !source.is_dir()
            || source.mode() & 0o7022 != 0
            || home.mode() & 0o077 != 0
            || !home.is_dir()
            || home.dev() != source.dev()
            || source.uid() != home.uid()
        {
            return Err(io::Error::other(
                "inspection requires a private same-device parent",
            ));
        }
        let guard = File::open(pinned(&parent)?)?;
        lock(&guard, libc::LOCK_EX)?;
        sweep(&parent)?;
        let directory = tempfile::Builder::new()
            .prefix("view-")
            .tempdir_in(pinned(&parent)?)?;
        let root_file = File::open(directory.path())?;
        fs::set_permissions(
            directory.path(),
            <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )?;
        if root_file.metadata()?.uid() != home.uid() {
            nix::unistd::fchown(
                &root_file,
                Some(nix::unistd::Uid::from_raw(home.uid())),
                Some(nix::unistd::Gid::from_raw(home.gid())),
            )?;
        }
        lock(&root_file, libc::LOCK_EX)?;
        drop(guard);
        let root = directory.path().to_owned();
        fs::create_dir_all(root.join("refs/heads"))?;
        fs::write(root.join("HEAD"), b"ref: refs/heads/private\n")?;
        fs::write(root.join("refs/heads/private"), format!("{}\n", oid.0))?;
        fs::create_dir(root.join("objects"))?;
        if oid.0.len() == 64 {
            fs::write(root.join("config"),b"[core]\nrepositoryformatversion=1\nbare=true\n[extensions]\nobjectformat=sha256\n")?;
        }
        let packs = stage(objects, &root.join("objects"), source.uid(), oid.0.len())?;
        let repo = Self {
            root: root_file,
            directory,
            custody,
            transport,
            _parent: parent,
        };
        if let Some(verified) = indexes {
            if verified.0.len() != packs.len() {
                return Err(io::Error::other("incomplete private index set"));
            }
            for pack in &packs {
                let target = root.join(pack).with_extension("idx");
                let name = target
                    .file_name()
                    .and_then(|v| v.to_str())
                    .ok_or_else(|| io::Error::other("invalid pack name"))?;
                let file = verified
                    .0
                    .get(name)
                    .ok_or_else(|| io::Error::other("missing verified index"))?;
                link_open(file, &target)?;
            }
            return Ok(repo);
        }
        // Build every lookup table before validating cross-pack references.
        for pack in &packs {
            repo.check(&["index-pack", "--no-rev-index", pack])?;
        }
        for pack in &packs {
            repo.check(&["index-pack", "--strict", "--no-rev-index", pack])?;
        }
        repo.check(&[
            "fsck",
            "--strict",
            "--full",
            "--no-reflogs",
            "--no-dangling",
            oid.0,
        ])?;
        Ok(repo)
    }

    /// Return only locally generated lookup tables.
    ///
    /// # Errors
    /// Refuses unreadable private files.
    pub fn indexes(&self) -> io::Result<BTreeMap<String, File>> {
        let mut result = BTreeMap::new();
        let packs = self.directory.path().join("objects/pack");
        if packs.is_dir() {
            for entry in fs::read_dir(packs)? {
                let path = entry?.path();
                if path.extension().is_some_and(|suffix| suffix == "idx") {
                    let name = path
                        .file_name()
                        .and_then(|v| v.to_str())
                        .ok_or_else(|| io::Error::other("invalid index name"))?;
                    result.insert(name.to_owned(), File::open(path)?);
                }
            }
        }
        Ok(result)
    }

    /// Atomically publish one table built by this inspection under a private parent.
    ///
    /// # Errors
    /// Refuses invalid names or an inaccessible same-device destination.
    pub fn publish_index(
        &self,
        parent: &OwnedFd,
        binding: &str,
        name: &str,
        table: &File,
    ) -> io::Result<()> {
        if binding.len() != 64 || !lower_hex(binding) || !index_name(name) {
            return Err(io::Error::other("invalid index identity"));
        }
        let root = pinned(parent)?;
        let staging = self.directory.path().join(name);
        link_open(table, &staging)?;
        fs::rename(staging, root.join(format!("{binding}-{name}")))?;
        File::open(root)?.sync_all()
    }

    fn check(&self, args: &[&str]) -> io::Result<()> {
        let mut child = self
            .command(args)?
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut detail = Vec::new();
        let drained = child.stderr.take().map_or(Ok(0), |mut errors| {
            errors
                .by_ref()
                .take(512)
                .read_to_end(&mut detail)
                .and_then(|_| io::copy(&mut errors, &mut io::sink()))
        });
        let status = child.wait()?;
        drained?;
        if !status.success() {
            return Err(io::Error::other(diagnostic(&detail)));
        }
        Ok(())
    }

    /// Validate the complete reachable graph.
    ///
    /// # Errors
    /// Refuses missing objects and malformed references.
    pub fn connectivity(&self, id: ObjectId<'_>) -> io::Result<()> {
        self.check(&["fsck", "--connectivity-only", "--no-reflogs", id.0])
    }

    /// Check a commit type.
    ///
    /// # Errors
    /// Refuses an unavailable Git process.
    pub fn commit(&self, id: ObjectId<'_>) -> io::Result<bool> {
        let answer = self.command(&["cat-file", "-t", id.0])?.output()?;
        if !answer.status.success() {
            return Err(io::Error::other(diagnostic(&answer.stderr)));
        }
        Ok(answer.stdout == b"commit\n")
    }

    /// Determine whether the supplied commit precedes the tip.
    ///
    /// # Errors
    /// Refuses an unavailable Git process.
    pub fn ancestor(&self, seed: ObjectId<'_>, tip: ObjectId<'_>) -> io::Result<bool> {
        let answer = self
            .command(&["merge-base", "--is-ancestor", seed.0, tip.0])?
            .output()?;
        match answer.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(io::Error::other(diagnostic(&answer.stderr))),
        }
    }

    /// Export the private root. Keep the view alive until transfer completes.
    ///
    /// # Errors
    /// Refuses an unavailable Git process.
    pub fn pack(&self, stderr: Stdio) -> io::Result<Child> {
        self.command(&["pack-objects", "--stdout", "--all", "--no-use-bitmap-index"])?
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
    }

    #[allow(unsafe_code)]
    fn command(&self, args: &[&str]) -> io::Result<Command> {
        let mut command = Command::new("/usr/bin/git");
        let (words, environment) = policy(&mut command, args, self.transport);
        let fd = self.root.as_raw_fd();
        // SAFETY: the receiver owns the directory through each spawn.
        unsafe {
            command.pre_exec(move || {
                if libc::fchdir(fd) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        (self.custody)(
            &mut command,
            Path::new("/usr/bin/git"),
            &words,
            &environment,
        )?;
        Ok(command)
    }
}

fn policy(
    command: &mut Command,
    args: &[&str],
    transport: Transport,
) -> (Vec<String>, BTreeMap<String, String>) {
    let Transport::Offline = transport;
    let words = [
        "--git-dir=.",
        "-c",
        "core.commitGraph=false",
        "-c",
        "core.multiPackIndex=false",
        "-c",
        "pack.useBitmaps=false",
        "-c",
        "pack.readReverseIndex=false",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.untrackedCache=false",
        "-c",
        "submodule.recurse=false",
        "-c",
        "diff.ignoreSubmodules=all",
        "-c",
        "credential.helper=",
        "-c",
        "core.pager=cat",
        "-c",
        "protocol.allow=never",
        "-c",
        "gc.auto=0",
        "-c",
        "maintenance.auto=false",
    ]
    .into_iter()
    .chain(args.iter().copied())
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let environment: BTreeMap<String, String> = BTreeMap::from([
        ("LC_ALL".into(), "C".into()),
        ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
        ("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()),
        ("GIT_ATTR_NOSYSTEM".into(), "1".into()),
        ("GIT_NO_LAZY_FETCH".into(), "1".into()),
        ("GIT_ALLOW_PROTOCOL".into(), String::new()),
        ("GIT_SSH_COMMAND".into(), "/bin/false".into()),
        ("GIT_NO_REPLACE_OBJECTS".into(), "1".into()),
        ("GIT_OPTIONAL_LOCKS".into(), "0".into()),
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
    ]);
    command
        .stdin(Stdio::null())
        .args(&words)
        .env_clear()
        .envs(&environment);
    (words, environment)
}

#[cfg(test)]
mod tests {
    use super::{ObjectId, stage};
    use std::fs;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_object_link_refuses_substitution() {
        let dir = tempfile::tempdir().unwrap();
        let held = fs::File::open(dir.path()).unwrap().into();
        let source = dir.path().join("source");
        fs::write(&source, b"first").unwrap();
        let file = fs::File::open(&source).unwrap();
        let target = dir.path().join("target");
        fs::rename(&source, dir.path().join("held")).unwrap();
        fs::write(&source, b"replacement").unwrap();
        assert!(super::link_object(&held, "source", &file, &target).is_err());
        assert!(target.symlink_metadata().is_err());
        fs::remove_file(&source).unwrap();
        std::os::unix::fs::symlink("held", &source).unwrap();
        assert!(super::link_object(&held, "source", &file, &target).is_err());
        assert!(target.symlink_metadata().is_err());
        assert!(super::beneath(&held, "../source").is_err());
    }

    /// ´test:unit:inspection-ignores-derived-object-files´
    #[test]
    fn inspection_ignores_derived_object_files() {
        let fixture = tempfile::tempdir().expect("private store");
        let store = fixture.path().join("held");
        let pack = store.join("pack");
        let info = store.join("info");
        fs::create_dir_all(&pack).expect("pack directory");
        fs::create_dir(&info).expect("object info");
        let stem = format!("pack-{}", "a".repeat(40));
        let content = pack.join(format!("{stem}.pack"));
        fs::write(&content, b"data").expect("data fixture");
        for suffix in ["idx", "bitmap", "rev", "promisor", "keep"] {
            fs::write(pack.join(format!("{stem}.{suffix}")), b"other").expect("side data");
        }
        fs::write(pack.join("multi-pack-index"), b"extra").expect("shared index");
        fs::write(info.join("commit-graph"), b"extra").expect("graph");
        let fd = fs::File::open(&store).expect("hold objects").into();
        let owner = store.metadata().expect("owner").uid();
        let stage_at = |path: &Path| {
            fs::create_dir(path).expect("empty destination");
            stage(&fd, path, owner, 40)
        };
        let sealed = fixture.path().join("sealed");
        assert_eq!(stage_at(&sealed).expect("sealed source").len(), 1);
        assert_eq!(
            fs::read_dir(sealed.join("pack"))
                .expect("pack files")
                .count(),
            1
        );
        assert!(!sealed.join("info").exists());
        let target = sealed
            .join("pack")
            .join(content.file_name().expect("filename"));
        assert_eq!(
            target.metadata().expect("held bytes").ino(),
            content.metadata().expect("source").ino()
        );
        let live = super::LiveStore::new(&fd);
        // Preview budgets every entry in pack. Sealed inspection selects only data.
        let bytes = 4 + 5 * 5 + 5;
        live.budget(&fd, bytes).expect("exact budget");
        assert_eq!(super::diagnostic(b"abc\n\x1b"), "abc\\n\\x1b");
        assert!(live.budget(&fd, bytes - 1).is_err());
        fs::write(info.join("alternates"), b"elsewhere").expect("forbidden path");
        assert!(stage_at(&fixture.path().join("external")).is_err());
        assert!(ObjectId::parse(&"A".repeat(40)).is_err());
        assert!(ObjectId::parse(&format!("--{}", "a".repeat(38))).is_err());
    }
}
