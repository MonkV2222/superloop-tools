//! Reserve resolved output names without creating probes. Existing entries are
//! compared by file identity. An absent suffix inherits the lookup policy of
//! its nearest existing directory, which may be on a nested mount.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::libc;
use nix::sys::stat::{FileStat, Mode, fstat, fstatat};

use super::{
    InstallError, MapTarget, RefusalClass, RefusalReason, backup_relative, provenance_relative,
};

type Identity = (libc::dev_t, libc::ino_t);

const fn identity(stat: &FileStat) -> Identity {
    (stat.st_dev, stat.st_ino)
}

#[derive(Clone, Copy)]
enum Role {
    Target,
    Backup,
    Provenance,
    ProvenanceBackup,
}

impl Role {
    const fn collision(self, other: Self) -> RefusalReason {
        match (self, other) {
            (Self::Target, Self::Target) => RefusalReason::DuplicateDestination,
            (Self::Provenance | Self::ProvenanceBackup, _)
            | (_, Self::Provenance | Self::ProvenanceBackup) => RefusalReason::ProvenanceCollision,
            _ => RefusalReason::BackupDestinationCollision,
        }
    }

    const fn unsuitable(self, symlink: bool) -> RefusalReason {
        match self {
            Self::Backup | Self::ProvenanceBackup => RefusalReason::BackupDestinationType,
            _ if symlink => RefusalReason::DestinationSymlink,
            _ => RefusalReason::DestinationNotRegular,
        }
    }
}

#[allow(unsafe_code)]
fn case_sensitive(parent: &File) -> Result<bool, RefusalReason> {
    let mut mount = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: parent remains open and the output is read only after success.
    if unsafe { libc::fstatfs(parent.as_raw_fd(), mount.as_mut_ptr()) } != 0 {
        return Err(RefusalReason::DestinationRead);
    }
    // SAFETY: fstatfs initialized the structure.
    let mount = unsafe { mount.assume_init() };
    if mount.f_flags & libc::MNT_LOCAL.cast_unsigned() == 0
        || !mount
            .f_fstypename
            .map(i8::cast_unsigned)
            .starts_with(b"apfs\0")
    {
        return Err(RefusalReason::DestinationComponent);
    }
    // SAFETY: query this held directory. An indeterminate answer is a refusal.
    match unsafe { libc::fpathconf(parent.as_raw_fd(), libc::_PC_CASE_SENSITIVE) } {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(RefusalReason::DestinationRead),
    }
}

// APFS may compare differently encoded Unicode names as equal even on a
// case-sensitive volume. Without the volume's full Unicode tables, only rely
// on differing ASCII prefixes or suffixes, or an extra ASCII suffix on a
// shared name (including the installer's own backup and provenance names).
fn distinct(left: &OsStr, right: &OsStr) -> bool {
    let (a, b) = (left.as_bytes(), right.as_bytes());
    if a == b {
        return false;
    }
    let shared = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    if a[shared..].is_ascii() && b[shared..].is_ascii() {
        return true;
    }
    let different = |(x, y): (&u8, &u8)| x != y;
    let ascii = |(x, y): &(&u8, &u8)| x.is_ascii() && y.is_ascii();
    a.iter().zip(b).take_while(ascii).any(different)
        || a.iter()
            .rev()
            .zip(b.iter().rev())
            .take_while(ascii)
            .any(different)
}

#[derive(Default)]
struct Missing {
    file: Option<Role>,
    children: BTreeMap<OsString, Self>,
    has_unicode: bool,
}

impl Missing {
    fn reserve<'a>(
        &mut self,
        names: impl Iterator<Item = &'a OsStr>,
        sensitive: bool,
        role: Role,
    ) -> Result<(), RefusalReason> {
        let mut current = self;
        for name in names {
            if current.file.is_some() {
                return Err(RefusalReason::DestinationComponent);
            }
            let key = if sensitive {
                name.to_owned()
            } else {
                name.to_ascii_lowercase()
            };
            // Different unresolved Unicode spellings can alias. Reject ambiguity
            // before creating any ancestor. Identical parents can be shared.
            current.has_unicode |= !key.as_bytes().is_ascii();
            if current.has_unicode
                && current
                    .children
                    .keys()
                    .any(|other| other != &key && !distinct(other, &key))
            {
                return Err(RefusalReason::DestinationComponent);
            }
            current = current.children.entry(key).or_default();
        }
        if !current.children.is_empty() {
            return Err(RefusalReason::DestinationComponent);
        }
        if let Some(previous) = current.file.replace(role) {
            return Err(role.collision(previous));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Reservations {
    existing: BTreeMap<Identity, Role>,
    missing: BTreeMap<Identity, Missing>,
}

impl Reservations {
    fn reserve(&mut self, path: &Path, role: Role) -> Result<(), RefusalReason> {
        if path.as_os_str().as_bytes().len() >= libc::PATH_MAX as usize {
            return Err(RefusalReason::DestinationRead);
        }
        let mut parent = File::open("/").map_err(|_| RefusalReason::RootInaccessible)?;
        let relative = path
            .strip_prefix("/")
            .map_err(|_| RefusalReason::InvalidRoot)?;
        let mut names = relative.iter().peekable();
        while let Some(name) = names.next() {
            let stat = match fstatat(&parent, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::ENOENT) => {
                    let anchor = fstat(&parent).map_err(|_| RefusalReason::DestinationRead)?;
                    return self.missing.entry(identity(&anchor)).or_default().reserve(
                        std::iter::once(name).chain(names),
                        case_sensitive(&parent)?,
                        role,
                    );
                }
                Err(_) => return Err(RefusalReason::DestinationRead),
            };
            let kind = stat.st_mode & libc::S_IFMT;
            if names.peek().is_none() {
                if kind != libc::S_IFREG {
                    return Err(role.unsuitable(kind == libc::S_IFLNK));
                }
                if let Some(previous) = self.existing.insert(identity(&stat), role) {
                    return Err(role.collision(previous));
                }
                return Ok(());
            }
            if kind == libc::S_IFLNK {
                return Err(RefusalReason::DestinationSymlink);
            }
            if kind != libc::S_IFDIR {
                return Err(RefusalReason::DestinationComponent);
            }
            parent = File::from(
                openat(
                    &parent,
                    name,
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| RefusalReason::DestinationComponent)?,
            );
            let opened = fstat(&parent).map_err(|_| RefusalReason::DestinationRead)?;
            if identity(&opened) != identity(&stat) {
                return Err(RefusalReason::DestinationComponent);
            }
        }
        Err(RefusalReason::InvalidRelativePath)
    }
}

pub fn validate(
    roots: &[PathBuf],
    targets: &[MapTarget],
    destinations: &[PathBuf],
    count: usize,
    dry_run: bool,
) -> Result<(), InstallError> {
    let mut reservations = Reservations::default();
    let mut index = 0;
    for root in roots {
        for (target, relative) in targets.iter().zip(destinations) {
            let mut reserve = |path: &Path, kind: Role, backup: Role| {
                index += 1;
                reservations
                    .reserve(path, kind)
                    .and_then(|()| reservations.reserve(&backup_relative(path), backup))
                    .map_err(|reason| {
                        let class = match reason {
                            RefusalReason::DuplicateDestination
                            | RefusalReason::BackupDestinationCollision
                            | RefusalReason::ProvenanceCollision => RefusalClass::Map,
                            _ => RefusalClass::Destination,
                        };
                        InstallError::preflight(
                            class,
                            reason,
                            Some(index),
                            count,
                            dry_run,
                            "map_parsed",
                        )
                    })
            };
            let path = root.join(relative);
            reserve(&path, Role::Target, Role::Backup)?;
            if target.kind == "build" || target.provenance == Some(true) {
                reserve(
                    &provenance_relative(&path),
                    Role::Provenance,
                    Role::ProvenanceBackup,
                )?;
            }
        }
    }
    Ok(())
}
