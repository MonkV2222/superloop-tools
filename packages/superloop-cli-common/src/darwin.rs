//! Darwin operations for the subset of resolution and publication used on the host.

use nix::{
    NixPath,
    errno::Errno,
    fcntl::{OFlag, openat},
    sys::stat::Mode,
};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};

// From Darwin <sys/resource.h>. Keep the guard private, on the same thread
// as the synchronous read. No process policy is changed.
#[allow(unsafe_code)]
mod atime {
    use std::io;

    const IOPOL_TYPE_VFS_ATIME_UPDATES: libc::c_int = 2;
    const IOPOL_SCOPE_THREAD: libc::c_int = 1;
    const IOPOL_ATIME_UPDATES_OFF: libc::c_int = 1;

    unsafe extern "C" {
        fn getiopolicy_np(kind: libc::c_int, scope: libc::c_int) -> libc::c_int;
        fn setiopolicy_np(kind: libc::c_int, scope: libc::c_int, value: libc::c_int)
        -> libc::c_int;
    }

    pub(super) fn current() -> io::Result<libc::c_int> {
        // SAFETY: this queries a scalar policy on the calling thread.
        match unsafe { getiopolicy_np(IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_THREAD) } {
            -1 => Err(io::Error::last_os_error()),
            value => Ok(value),
        }
    }

    fn set(value: libc::c_int) -> io::Result<()> {
        // SAFETY: value is either the documented off policy or the saved policy.
        if unsafe { setiopolicy_np(IOPOL_TYPE_VFS_ATIME_UPDATES, IOPOL_SCOPE_THREAD, value) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if current()? != value {
            return Err(io::Error::other("access-time policy did not take effect"));
        }
        Ok(())
    }

    struct Restore(Option<libc::c_int>);

    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(previous) = self.0 {
                let _restored = set(previous);
            }
        }
    }

    pub(super) fn scoped<T>(read: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let previous = current()?;
        if previous == IOPOL_ATIME_UPDATES_OFF {
            return read();
        }
        let mut restore = Restore(Some(previous));
        set(IOPOL_ATIME_UPDATES_OFF)?;
        let result = read();
        set(previous)?;
        restore.0 = None;
        result
    }
}

/// Read a held file or directory synchronously without updating its access time.
///
/// On local APFS, suppress access-time updates on this thread for the duration
/// of the callback. A noatime mount already provides the required guarantee.
/// The callback must complete its reads here, without deferring work to another
/// thread, a child process or a returned reader.
///
/// # Errors
/// Refuses unsupported mounts or policies, and propagates read and restoration errors.
#[allow(unsafe_code)]
pub fn without_atime<T>(file: File, read: impl FnOnce(File) -> io::Result<T>) -> io::Result<T> {
    let mut mount = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the live descriptor selects the mount and fstatfs initializes
    // the supplied statfs on success. Never inspect a pathname in its place.
    if unsafe { libc::fstatfs(file.as_raw_fd(), mount.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs succeeded above.
    let mount = unsafe { mount.assume_init() };
    if mount.f_flags & libc::MNT_NOATIME.cast_unsigned() != 0 {
        return read(file);
    }
    if mount.f_flags & libc::MNT_LOCAL.cast_unsigned() == 0
        || !mount
            .f_fstypename
            .map(i8::cast_unsigned)
            .starts_with(b"apfs\0")
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "access-time preservation requires local APFS or a noatime mount",
        ));
    }
    atime::scoped(|| read(file))
}

/// Metadata access can fail earlier on Darwin when the caller lacks read permission.
pub trait OFlagExt {
    /// Event descriptors pin the vnode without enabling reads or following links.
    const O_PATH: OFlag;
}
impl OFlagExt for OFlag {
    const O_PATH: Self =
        Self::from_bits_retain(libc::O_EVTONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW);
}

/// Only these resolution constraints have Darwin callers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolveFlag(u8);

impl ResolveFlag {
    /// Reject absolute paths and parent traversal.
    pub const RESOLVE_BENEATH: Self = Self(1);
    /// Reject symlinks in every component.
    pub const RESOLVE_NO_SYMLINKS: Self = Self(2);
    /// Darwin has no Linux procfs magic links. Reject ordinary links too.
    pub const RESOLVE_NO_MAGICLINKS: Self = Self(4);
}
impl std::ops::BitOr for ResolveFlag {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// An open relative to a held parent, with explicit link policy.
#[derive(Clone, Copy, Debug)]
pub struct OpenHow {
    flags: OFlag,
    mode: Mode,
    resolve: ResolveFlag,
}
impl Default for OpenHow {
    fn default() -> Self {
        Self::new()
    }
}
impl OpenHow {
    /// Start with a read-only request.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            flags: OFlag::empty(),
            mode: Mode::empty(),
            resolve: ResolveFlag(0),
        }
    }
    /// Set flags.
    #[must_use]
    pub const fn flags(mut self, value: OFlag) -> Self {
        self.flags = value;
        self
    }
    /// Set the creation mode.
    #[must_use]
    pub const fn mode(mut self, value: Mode) -> Self {
        self.mode = value;
        self
    }
    /// Set path constraints.
    #[must_use]
    pub const fn resolve(mut self, value: ResolveFlag) -> Self {
        self.resolve = value;
        self
    }
}

/// Use a single kernel lookup. BENEATH also forbids all symlinks so a
/// substituted parent cannot redirect the lookup outside the held root.
///
/// # Errors
/// Returns EXDEV for escape attempts or the native lookup error.
pub fn openat2<P: ?Sized + NixPath, F: AsFd>(
    parent: F,
    path: &P,
    how: OpenHow,
) -> nix::Result<OwnedFd> {
    let beneath = how.resolve.0 & ResolveFlag::RESOLVE_BENEATH.0 != 0;
    if beneath
        && path.with_nix_path(|s| {
            let b = s.to_bytes();
            b.starts_with(b"/") || b.split(|c| *c == b'/').any(|p| p == b"..")
        })?
    {
        return Err(Errno::EXDEV);
    }
    let mut flags = how.flags;
    if how.resolve.0 != 0 {
        flags.remove(OFlag::O_NOFOLLOW);
        flags.insert(OFlag::from_bits_retain(libc::O_NOFOLLOW_ANY));
    }
    openat(parent, path, flags, how.mode)
}

/// Atomic directory operations. Exchange and exclusive publication must
/// never silently degrade to replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenameFlags(libc::c_uint);
impl RenameFlags {
    /// Require a free destination.
    pub const RENAME_NOREPLACE: Self = Self(libc::RENAME_EXCL);
    /// Atomically exchange names.
    pub const RENAME_EXCHANGE: Self = Self(libc::RENAME_SWAP);
    /// Ordinary replacement.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }
}

/// Rename relative to the original directory handles.
///
/// # Errors
/// Returns the native error on collisions, missing entries or unsupported filesystems.
#[allow(unsafe_code)]
pub fn renameat2<P: ?Sized + NixPath, Q: ?Sized + NixPath, F: AsFd, G: AsFd>(
    from: F,
    source: &P,
    to: G,
    target: &Q,
    flags: RenameFlags,
) -> nix::Result<()> {
    if flags.0 == 0 {
        return nix::fcntl::renameat(from, source, to, target);
    }
    source.with_nix_path(|a| {
        target.with_nix_path(|b| {
            // SAFETY: descriptors are borrowed and both NUL-terminated names live through the call.
            let rc = unsafe {
                libc::renameatx_np(
                    from.as_fd().as_raw_fd(),
                    a.as_ptr(),
                    to.as_fd().as_raw_fd(),
                    b.as_ptr(),
                    flags.0,
                )
            };
            Errno::result(rc).map(drop)
        })
    })??
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn darwin_access_time_policy_is_scoped_and_restored() {
        let initial = atime::current().unwrap();
        let result: io::Result<()> = atime::scoped(|| {
            assert_eq!(atime::current()?, 1);
            atime::scoped(|| Ok(()))?;
            assert_eq!(atime::current()?, 1);
            Err(io::Error::other("read failed"))
        });
        assert_eq!(result.unwrap_err().to_string(), "read failed");
        assert_eq!(atime::current().unwrap(), initial);
        assert!(
            std::panic::catch_unwind(|| {
                let _result: io::Result<()> = atime::scoped(|| panic!("read failed"));
            })
            .is_err()
        );
        assert_eq!(atime::current().unwrap(), initial);
    }
    #[test]
    fn held_root_rejects_all_link_positions_and_parent_paths() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::create_dir(base.join("real")).unwrap();
        fs::write(base.join("real/file"), b"bytes").unwrap();
        symlink("real", base.join("link")).unwrap();
        symlink("file", base.join("real/link")).unwrap();
        let fd = fs::File::open(base).unwrap();
        let how =
            OpenHow::new().resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
        let held = openat2(&fd, "real", how.flags(OFlag::O_PATH | OFlag::O_DIRECTORY)).unwrap();
        assert!(openat2(held, "file", how).is_ok());
        for path in ["link/file", "real/link", "real/../real/file", "/"] {
            assert!(openat2(&fd, path, how).is_err(), "{path}");
        }
    }
    #[test]
    fn exclusive_collision_and_swap_keep_both_values() {
        let dir = tempfile::tempdir().unwrap();
        let fd = fs::File::open(dir.path()).unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::write(&a, b"one").unwrap();
        fs::write(&b, b"two").unwrap();
        assert_eq!(
            renameat2(&fd, "a", &fd, "b", RenameFlags::RENAME_NOREPLACE),
            Err(Errno::EEXIST)
        );
        renameat2(&fd, "a", &fd, "b", RenameFlags::RENAME_EXCHANGE).unwrap();
        assert_eq!(fs::read(a).unwrap(), b"two");
        assert_eq!(fs::read(b).unwrap(), b"one");
    }
}
