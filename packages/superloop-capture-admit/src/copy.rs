use crate::{Result, manifest::Manifest};
use nix::dir::Dir;
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{Mode, SFlag, fstatat};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read as _, Write as _};
#[cfg(not(target_os = "macos"))]
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct InputPathRefusal {
    pub path: PathBuf,
    pub reason: Box<dyn std::error::Error>,
}

impl std::fmt::Display for InputPathRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.path.display(), self.reason)
    }
}

impl std::error::Error for InputPathRefusal {}

pub fn input_path<T>(path: &Path, result: Result<T>) -> Result<T> {
    result.map_err(|reason| {
        let refusal: Box<dyn std::error::Error> = Box::new(InputPathRefusal {
            path: path.into(),
            reason,
        });
        refusal
    })
}

pub fn directory(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC).bits())
        .open(path)?)
}
#[cfg(not(target_os = "macos"))]
pub fn pinned(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}
pub fn child(parent: &File, path: &Path, dir: bool) -> Result<File> {
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK;
    let fd = openat(
        parent,
        path,
        flags
            | if dir {
                OFlag::O_DIRECTORY
            } else {
                OFlag::empty()
            },
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}
fn source_file(root: &File, path: &Path) -> Result<File> {
    let mut dir = root.try_clone()?;
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        let file = child(&dir, Path::new(part.as_os_str()), parts.peek().is_some())?;
        if parts.peek().is_none() {
            if !file.metadata()?.is_file() {
                return Err("source-not-regular".into());
            }
            return Ok(file);
        }
        dir = file;
    }
    Err("source-empty-path".into())
}
pub fn verified(
    caller: Option<&File>,
    source: &Path,
    destination: &Path,
    manifest: &Manifest,
) -> Result<()> {
    let root = input_path(
        source,
        caller.map_or_else(|| directory(source), |parent| child(parent, source, true)),
    )?;
    for entry in &manifest.entries {
        let mut input = input_path(&source.join(&entry.path), source_file(&root, &entry.path))?;
        let target = destination.join(&entry.path);
        fs::create_dir_all(target.parent().ok_or("missing-parent")?)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(target)?;
        let mut hash = Sha256::new();
        let mut count = 0_u64;
        let mut buffer = vec![0_u8; 65536].into_boxed_slice();
        loop {
            let n = input.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            count = count
                .checked_add(u64::try_from(n)?)
                .ok_or("source-size-overflow")?;
            if count > entry.size {
                return Err("size-mismatch".into());
            }
            output.write_all(&buffer[..n])?;
            hash.update(&buffer[..n]);
        }
        if count != entry.size {
            return Err("size-mismatch".into());
        }
        if crate::manifest::hex(&hash.finalize()) != entry.digest {
            return Err("digest-mismatch".into());
        }
        output.set_permissions(Permissions::from_mode(0o644))?;
        output.sync_all()?;
    }
    let mut paths = manifest.entries.iter().map(|e| e.path.clone()).collect();
    walk(&root, Path::new(""), &mut paths)?;
    if !paths.is_empty() {
        return Err("missing-source-entry-after-copy".into());
    }
    seal(destination)
}
fn walk(dir: &File, prefix: &Path, paths: &mut BTreeSet<PathBuf>) -> Result<()> {
    // Enumerate the very directory used for copying. A fresh stream has its
    // own offset even when another handle to this directory was read before.
    let mut entries = Dir::openat(
        dir,
        ".",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    for entry in entries.iter() {
        let entry = entry?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if name == "." || name == ".." {
            continue;
        }
        let relative = prefix.join(name);
        let stat = fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
        let kind = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT;
        if kind == SFlag::S_IFDIR {
            if !paths.iter().any(|p| p.starts_with(&relative)) {
                return Err("unlisted-source-directory".into());
            }
            walk(&child(dir, Path::new(name), true)?, &relative, paths)?;
        } else if kind != SFlag::S_IFREG || !paths.remove(&relative) {
            return Err("unlisted-or-nonregular-source-entry".into());
        }
    }
    Ok(())
}
fn seal(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            seal(&entry.path())?;
        }
    }
    fs::set_permissions(path, Permissions::from_mode(0o755))?;
    directory(path)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The final inventory stays with a renamed source, including unexpected entries.
    ///
    /// # Panics
    /// Panics if the fixture or descriptor-relative inventory fails.
    /// ´test:unit:capture-walk-follows-held-source´
    #[test]
    fn walk_follows_held_source() {
        let temp = tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();
        let source = temp.path().join("source");
        let moved = temp.path().join("moved");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("nested/part"), b"part").unwrap();
        let root = directory(&source).unwrap();
        fs::rename(&source, &moved).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(source.join("decoy"), b"replacement").unwrap();
        let expected = BTreeSet::from([PathBuf::from("nested/part")]);
        let mut paths = expected.clone();
        walk(&root, Path::new(""), &mut paths).unwrap();
        assert_eq!(paths.len(), 0);
        fs::create_dir(moved.join("extra")).unwrap();
        let mut paths = expected;
        assert!(walk(&root, Path::new(""), &mut paths).is_err());
    }
}
