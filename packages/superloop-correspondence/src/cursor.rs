use nix::fcntl::{Flock, FlockArg};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

/// The descriptor checked at open is the only one used to load the cursor.
#[derive(Debug)]
pub struct Cursor<'a> {
    file: File,
    path: &'a Path,
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn mount_preserves_atime(file: &File) -> io::Result<bool> {
    use std::os::fd::AsRawFd as _;
    let mut mount = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the live descriptor selects the mount and fstatfs initializes
    // the supplied statfs on success. Never inspect a pathname in its place.
    if unsafe { libc::fstatfs(file.as_raw_fd(), mount.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs succeeded above.
    let flags = unsafe { mount.assume_init() }.f_flags;
    Ok(flags & libc::MNT_NOATIME.cast_unsigned() != 0)
}

fn empty_cursor(path: &Path) -> io::Error {
    io::Error::other(format!("empty cursor: {}", path.display()))
}

pub fn open(path: &Path, advance_cursor: bool) -> io::Result<Option<Cursor<'_>>> {
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    #[cfg(not(target_os = "macos"))]
    let flags = {
        let _ = advance_cursor;
        flags | libc::O_NOATIME
    };
    let file = match OpenOptions::new().read(true).custom_flags(flags).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other("cursor is not a regular file"));
    }
    #[cfg(target_os = "macos")]
    {
        // Empty and oversized files can be refused without a content read.
        if metadata.len() == 0 {
            return Err(empty_cursor(path));
        }
        if metadata.len() > 16 * 1024 * 1024 {
            return Err(io::Error::other("cursor exceeds limit"));
        }
        if !advance_cursor && !mount_preserves_atime(&file)? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "cannot preserve cursor access time: {} requires a noatime mount on macOS",
                    path.display()
                ),
            ));
        }
    }
    Ok(Some(Cursor { file, path }))
}

impl Cursor<'_> {
    pub fn read(self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.file
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(io::Error::other("cursor exceeds limit"));
        }
        if bytes.is_empty() {
            return Err(empty_cursor(self.path));
        }
        Ok(bytes)
    }
}

pub fn save(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if open(path, true)?.map(Cursor::read).transpose()?.as_deref() == Some(bytes) {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("cursor parent"))?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    staged.persist(path).map_err(|error| error.error)?;
    File::open(parent)?.sync_all()
}

pub struct Guard {
    _held: Flock<File>,
}

impl Guard {
    pub fn acquire(root: &Path, name: &str) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        let path = root.join(format!(".cursor-{name}.lock"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other(format!(
                "lock is not regular: {}",
                path.display()
            )));
        }
        let held = Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, error)| {
            io::Error::other(format!("cursor lock {}: {error}", path.display()))
        })?;
        // Keep the lock inode: unlinking lets a concurrent opener lock a second inode.
        Ok(Self { _held: held })
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, symlink};

    fn times(path: &Path) -> [i64; 6] {
        let m = fs::metadata(path).unwrap();
        [
            m.atime(),
            m.atime_nsec(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        ]
    }

    /// ´test:unit:correspondence-cursor-respects-darwin-mount-and-held-file´
    #[test]
    fn cursor_respects_darwin_mount_and_held_file() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("cursor-alpha");
        assert!(open(&path, false).unwrap().is_none());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
        fs::write(&path, b"").unwrap();
        let before = times(&path);
        for advance in [false, true] {
            let error = open(&path, advance).expect_err("empty cursor must refuse");
            assert!(error.to_string().contains("empty cursor:"));
            assert_eq!(times(&path), before);
        }
        fs::write(&path, b"prior").unwrap();
        let mounted = mount_preserves_atime(&File::open(&path).unwrap()).unwrap();
        let before = times(&path);
        let result = open(&path, false);
        if mounted {
            assert_eq!(result.unwrap().unwrap().read().unwrap(), b"prior");
        } else {
            let error = result.expect_err("bare read must refuse");
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(
                error
                    .to_string()
                    .contains("cannot preserve cursor access time")
            );
        }
        assert_eq!(times(&path), before);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
        let _guard = Guard::acquire(root.path(), "alpha").unwrap();
        let held = open(&path, true).unwrap().unwrap();
        save(&path, b"next").unwrap();
        assert_eq!(held.read().unwrap(), b"prior");
        assert_eq!(fs::read(&path).unwrap(), b"next");
        let link = root.path().join("cursor-link");
        symlink(&path, &link).unwrap();
        for advance in [false, true] {
            assert!(open(&link, advance).is_err());
            assert!(open(root.path(), advance).is_err());
        }
    }
}
