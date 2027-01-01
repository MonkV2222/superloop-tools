use nix::dir::Dir;
#[cfg(not(target_os = "macos"))]
use nix::fcntl::OFlag;
use nix::fcntl::{FcntlArg, fcntl};
#[cfg(not(target_os = "macos"))]
use nix::sys::stat::Mode;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn mount_flags(file: &File) -> io::Result<u32> {
    use std::os::fd::AsRawFd as _;
    let mut stats = std::mem::MaybeUninit::uninit();
    // SAFETY: this live descriptor identifies the volume of the exact object
    // we will read. fstatfs initializes stats on success.
    let flags = unsafe {
        if libc::fstatfs(file.as_raw_fd(), stats.as_mut_ptr()) == -1 {
            return Err(io::Error::last_os_error());
        }
        stats.assume_init().f_flags
    };
    Ok(flags)
}

#[cfg(target_os = "macos")]
fn require_noatime(flags: u32) -> io::Result<()> {
    if flags & libc::MNT_NOATIME.cast_unsigned() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "preserving access times requires a noatime mount on macOS",
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn open_noatime(path: &Path, extra: libc::c_int) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | extra)
        .open(path)?;
    require_noatime(mount_flags(&file)?)?;
    Ok(file)
}

#[cfg(target_os = "macos")]
fn open(path: &Path) -> io::Result<File> {
    open_noatime(path, 0)
}

#[cfg(not(target_os = "macos"))]
fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOATIME | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let file = open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("input is not regular"));
    }
    let mut bytes = Vec::new();
    file.take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(io::Error::other("input exceeds 64 MiB"));
    }
    Ok(bytes)
}

#[cfg(not(target_os = "macos"))]
fn open_directory(path: &Path) -> io::Result<Dir> {
    Ok(Dir::open(
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_NOATIME,
        Mode::empty(),
    )?)
}

#[cfg(target_os = "macos")]
fn open_directory(path: &Path) -> io::Result<Dir> {
    let file = open_noatime(path, libc::O_DIRECTORY)?;
    Ok(Dir::from_fd(file.into())?)
}

pub fn list(path: &Path) -> io::Result<Vec<PathBuf>> {
    let mut directory = match open_directory(path) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut paths = Vec::new();
    for entry in directory.iter() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        let path = path.join(OsStr::from_bytes(name));
        if fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err(io::Error::other("application-state symlink refused"));
        }
        paths.push(path);
    }
    paths.sort();
    Ok(paths)
}

pub fn app_running(path: &Path) -> io::Result<bool> {
    let file = match open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let mut lock = libc::flock {
        #[cfg(not(target_os = "macos"))]
        l_type: i16::try_from(libc::F_WRLCK).map_err(io::Error::other)?,
        #[cfg(target_os = "macos")]
        l_type: libc::F_WRLCK,
        l_whence: 0,
        l_start: 0,
        l_len: 0,
        l_pid: 0,
    };
    fcntl(&file, FcntlArg::F_GETLK(&mut lock))?;
    #[cfg(target_os = "macos")]
    {
        Ok(lock.l_type != libc::F_UNLCK)
    }
    #[cfg(not(target_os = "macos"))]
    Ok(i32::from(lock.l_type) != libc::F_UNLCK)
}

pub fn backup(root: &Path, prefix: &str) -> io::Result<PathBuf> {
    let root = std::path::absolute(root)?;
    #[cfg(target_os = "macos")]
    let _backup_root = open_noatime(&root, libc::O_DIRECTORY)?;
    let parent = root
        .parent()
        .ok_or_else(|| io::Error::other("backup parent"))?;
    let name = root
        .file_name()
        .ok_or_else(|| io::Error::other("backup basename"))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let path = parent.join(format!("{prefix}-{stamp}.tar.gz"));
    let status = Command::new("tar")
        .arg("czf")
        .arg(&path)
        .arg("--")
        .arg(name)
        .current_dir(parent)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("backup failed"));
    }
    Ok(path)
}

pub fn json(path: &Path) -> io::Result<serde_json::Value> {
    serde_json::from_slice(&read(path)?)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub fn stores(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut stores = Vec::new();
    for account in list(root)? {
        if !account.is_dir() {
            continue;
        }
        for org in list(&account)? {
            if org.is_dir() && !sessions(&org)?.is_empty() {
                stores.push(org);
            }
        }
    }
    Ok(stores)
}

pub fn sessions(root: &Path) -> io::Result<Vec<PathBuf>> {
    Ok(list(root)?
        .into_iter()
        .filter(|path| {
            path.is_file()
                && path.extension().is_some_and(|ext| ext == "json")
                && path
                    .file_name()
                    .is_some_and(|name| name.as_encoded_bytes().starts_with(b"local_"))
        })
        .collect())
}

/// # Panics
/// Panics if a volume without noatime admits a read or a supported read changes access times.
/// ´test:unit:desktop-darwin-preserves-access-times-or-refuses´
#[cfg(all(test, target_os = "macos"))]
#[test]
fn desktop_darwin_preserves_access_times_or_refuses() {
    use crate::{Paths, groups, sessions};
    use std::fs::FileTimes;
    assert_eq!(
        require_noatime(0).expect_err("ordinary mount").kind(),
        io::ErrorKind::Unsupported
    );
    require_noatime(libc::MNT_NOATIME.cast_unsigned()).expect("noatime mount");
    let temp = tempfile::tempdir().expect("fixture root");
    let root = temp.path();
    let path = root.join("LOCK");
    fs::write(&path, b"fixture").expect("lock fixture");
    let directory = File::open(root).expect("held root");
    let file = File::open(&path).expect("held file");
    for held in [&file, &directory] {
        held.set_times(FileTimes::new().set_accessed(UNIX_EPOCH))
            .expect("old atime");
    }
    let atimes = || {
        [&file, &directory].map(|held| {
            held.metadata()
                .expect("metadata")
                .accessed()
                .expect("atime")
        })
    };
    let before = atimes();
    let paths = Paths {
        leveldb: root.to_owned(),
        lock: path.clone(),
        sessions: root.to_owned(),
        registry: root.join("registry"),
        projects: root.join("projects"),
        proc_root: root.join("proc"),
    };
    if mount_flags(&directory).expect("mount") & libc::MNT_NOATIME.cast_unsigned() == 0 {
        for error in [
            read(&path).expect_err("file"),
            list(root).expect_err("directory"),
            groups::run(&paths, true, false, &mut io::sink()).expect_err("group preview"),
            sessions::run(&paths, sessions::Mode::Check, false, false, &mut io::sink())
                .expect_err("session check"),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(error.to_string().contains("noatime"));
        }
    } else {
        assert_eq!(read(&path).expect("file"), b"fixture");
        assert_eq!(list(root).expect("directory"), [path]);
        assert!(!app_running(&paths.lock).expect("unlocked fixture"));
    }
    assert_eq!(atimes(), before);
    assert!(
        list(&root.join("missing"))
            .expect("missing directory")
            .is_empty()
    );
}
