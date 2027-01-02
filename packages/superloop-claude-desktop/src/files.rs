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
use superloop_cli_common::darwin::without_atime;

#[cfg(target_os = "macos")]
fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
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
    #[cfg(target_os = "macos")]
    {
        without_atime(file, contents)
    }
    #[cfg(not(target_os = "macos"))]
    contents(file)
}

fn contents(file: File) -> io::Result<Vec<u8>> {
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
fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_DIRECTORY)
        .open(path)
}

pub fn list(path: &Path) -> io::Result<Vec<PathBuf>> {
    let directory = match open_directory(path) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    #[cfg(target_os = "macos")]
    {
        without_atime(directory, |file| entries(path, Dir::from_fd(file.into())?))
    }
    #[cfg(not(target_os = "macos"))]
    entries(path, directory)
}

fn entries(path: &Path, mut directory: Dir) -> io::Result<Vec<PathBuf>> {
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
    #[cfg(target_os = "macos")]
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("lock is not regular"));
    }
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

/// Enter the archive subprocess after exec so that its process-wide setting
/// cannot affect the main program or unrelated threads. The source must be
/// one directory directly under the working directory. Tar writes to stdout.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn archive_child(name: &OsStr) -> io::Result<()> {
    use std::os::unix::process::CommandExt as _;
    const IOPOL_TYPE_VFS_ATIME_UPDATES: libc::c_int = 2;
    const IOPOL_SCOPE_PROCESS: libc::c_int = 0;
    const IOPOL_ATIME_UPDATES_OFF: libc::c_int = 1;
    unsafe extern "C" {
        fn getiopolicy_np(kind: libc::c_int, scope: libc::c_int) -> libc::c_int;
        fn setiopolicy_np(kind: libc::c_int, scope: libc::c_int, value: libc::c_int)
        -> libc::c_int;
    }
    let source = Path::new(name);
    if source.file_name() != Some(name) {
        return Err(io::Error::other("invalid backup basename"));
    }
    without_atime(open_directory(source)?, |_| Ok(()))?;
    // SAFETY: this dedicated subprocess sets and verifies its own scalar
    // policy. The policy survives exec, unlike the thread-scoped one.
    if unsafe {
        setiopolicy_np(
            IOPOL_TYPE_VFS_ATIME_UPDATES,
            IOPOL_SCOPE_PROCESS,
            IOPOL_ATIME_UPDATES_OFF,
        ) != 0
            || getiopolicy_np(IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_PROCESS)
                != IOPOL_ATIME_UPDATES_OFF
    } {
        return Err(io::Error::other("cannot preserve backup access times"));
    }
    Err(Command::new("/usr/bin/tar")
        .args(["czf", "-", "--"])
        .arg(name)
        .exec())
}

pub fn backup(root: &Path, prefix: &str) -> io::Result<PathBuf> {
    let root = std::path::absolute(root)?;
    #[cfg(target_os = "macos")]
    without_atime(open_directory(&root)?, |_| Ok(()))?;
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
    #[cfg(target_os = "macos")]
    let status = Command::new(std::env::current_exe()?)
        .arg("_darwin-backup")
        .arg(name)
        .current_dir(parent)
        .stdout(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)?,
        )
        .status()?;
    #[cfg(not(target_os = "macos"))]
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
/// Panics if a supported file or directory read changes access times.
/// ´test:unit:desktop-darwin-preserves-access-times-or-refuses´
#[cfg(all(test, target_os = "macos"))]
#[test]
fn desktop_darwin_preserves_access_times_or_refuses() {
    use std::fs::FileTimes;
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
    assert_eq!(read(&path).expect("file"), b"fixture");
    assert_eq!(list(root).expect("directory"), std::slice::from_ref(&path));
    assert!(!app_running(&path).expect("unlocked fixture"));
    assert_eq!(atimes(), before);
    assert_eq!(
        list(&root.join("missing")).expect("missing directory"),
        Vec::<PathBuf>::new()
    );
}
