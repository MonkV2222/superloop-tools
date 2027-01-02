//! Read driver locks and recorded roots beneath held run-directory descriptors.

use std::collections::BTreeSet;
#[cfg(any(not(target_os = "macos"), test))]
use std::fs;
use std::fs::File;
use std::io::{self, Read as _};
#[cfg(not(target_os = "macos"))]
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use nix::errno::Errno;
use nix::fcntl::OFlag;
#[cfg(not(target_os = "macos"))]
use nix::fcntl::{OpenHow, ResolveFlag, openat2};
use nix::sys::signal::kill;
use nix::unistd::Pid;
use serde_json::{Value, json};

/// Driver monitor locks recognized by run evidence and read-only monitors.
pub const DRIVER_LOCK_FILES: [&str; 3] = [CODEX_LOCK_FILE, CLAUDE_LOCK_FILE, AGY_LOCK_FILE];
pub const CODEX_LOCK_FILE: &str = ".codex-lane.lock";
pub const CLAUDE_LOCK_FILE: &str = ".claude-lane.lock";
pub const AGY_LOCK_FILE: &str = ".agy-lane.lock";

// Two decimal PIDs and their separators fit in far less than 4 KiB. This bound
// limits memory and read time if a loop replaces a driver lock.
const LOCK_MAX_BYTES: u64 = 4 * 1024;
// A 1 MiB record accommodates many absolute roots while bounding JSON parsing
// and memory use for every run in the directory inventory.
const RECORD_MAX_BYTES: u64 = 1024 * 1024;

/// Counts measured by the same scan that supplies the clearance verdict.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub runs_scanned: usize,
    pub loop_owned_runs_scanned: usize,
    pub lane_drivers: usize,
}

/// The complete bound-roots result, retaining the command's original JSON and status.
pub struct Scan {
    pub report: Value,
    pub status: u8,
    pub counts: Counts,
}

/// A PID and its host-specific start stamp, when recorded.
/// Linux uses ticks since boot. Darwin uses the process start time in microseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockPid {
    pub pid: u32,
    start: Option<u64>,
}

impl LockPid {
    fn parse(line: &str) -> Option<Self> {
        let (pid, start) = match line.split_once(':') {
            Some((pid, ticks)) => (pid, Some(ticks.parse().ok()?)),
            None => (line, None),
        };
        Some(Self {
            pid: pid.parse().ok()?,
            start,
        })
    }

    /// Keep inconclusive evidence conservative and reject a proven PID reuse.
    #[must_use]
    pub fn observe(self, state: ProcessObservation) -> ProcessObservation {
        match (self.start, state) {
            (Some(expected), ProcessObservation::Alive { start_ticks })
                if start_ticks != expected =>
            {
                ProcessObservation::Dead
            }
            (_, state) => state,
        }
    }

    /// Check a stamped holder while retaining the legacy PID-only reading.
    #[must_use]
    pub fn matches_current(self) -> bool {
        self.start.is_none()
            || !matches!(
                self.observe(pid_live_from_proc(self.pid)),
                ProcessObservation::Dead
            )
    }
}

/// Read driver and optional child identities, including legacy bare PIDs.
#[must_use]
pub fn lock_holders(bytes: &[u8]) -> Option<(LockPid, Option<LockPid>)> {
    let mut lines = std::str::from_utf8(bytes).ok()?.lines();
    let driver = LockPid::parse(lines.next()?)?;
    let child = match lines.next() {
        Some(line) => Some(LockPid::parse(line)?),
        None => None,
    };
    lines.next().is_none().then_some((driver, child))
}

/// Extract numbers for reports and conservative PID-only recovery.
#[must_use]
pub fn parse_lock(bytes: &[u8]) -> Option<(u32, Option<u32>)> {
    let (driver, child) = lock_holders(bytes)?;
    Some((driver.pid, child.map(|holder| holder.pid)))
}

/// What one process-state read establishes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProcessObservation {
    Alive { start_ticks: u64 },
    Dead,
    Unknown(String),
}

/// Read a procfs stat record as bytes; process names need not be UTF-8.
///
/// # Errors
/// Returns the kernel's read error, including when the process disappears.
#[cfg(not(target_os = "macos"))]
pub fn read_proc_stat(pid: u32) -> io::Result<Vec<u8>> {
    fs::read(format!("/proc/{pid}/stat"))
}

/// Read the state and start stamp together. Only those two fields of the
/// proc-stat reader interface are available on Darwin.
///
/// # Errors
/// Returns the kernel error or rejects an incomplete or inconsistent snapshot.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn read_proc_stat(pid: u32) -> io::Result<Vec<u8>> {
    // A default lookup omits zombies even while kill(pid, 0) succeeds.
    // Ask for them explicitly to distinguish a dead owner from a hidden one.
    const INCLUDE_ZOMBIES: u64 = 1;
    let target = i32::try_from(pid)
        .ok()
        .filter(|value| *value > 0)
        .ok_or(Errno::ESRCH)?;
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = i32::try_from(size_of::<libc::proc_bsdinfo>()).map_err(io::Error::other)?;
    Errno::clear();
    // SAFETY: PROC_PIDTBSDINFO writes one proc_bsdinfo into the supplied buffer.
    // Its size is passed in bytes, and no field is read until all bytes arrive.
    let received = unsafe {
        libc::proc_pidinfo(
            target,
            libc::PROC_PIDTBSDINFO,
            INCLUDE_ZOMBIES,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if received <= 0 && Errno::last_raw() != 0 {
        return Err(io::Error::last_os_error());
    }
    if received != size {
        return Err(io::Error::other("incomplete process snapshot"));
    }
    // SAFETY: the kernel returned the exact size of the requested structure.
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != pid {
        return Err(io::Error::other("process snapshot PID mismatch"));
    }
    darwin_stat(
        pid,
        info.pbi_status,
        info.pbi_start_tvsec,
        info.pbi_start_tvusec,
    )
}

#[cfg(target_os = "macos")]
fn darwin_stat(pid: u32, status: u32, seconds: u64, micros: u64) -> io::Result<Vec<u8>> {
    let state = match status {
        libc::SIDL => 'I',
        libc::SRUN => 'R',
        libc::SSLEEP => 'S',
        libc::SSTOP => 'T',
        libc::SZOMB => 'Z',
        _ => return Err(io::Error::other("unknown process state")),
    };
    let start = seconds
        .checked_mul(1_000_000)
        .and_then(|base| base.checked_add(micros))
        .filter(|stamp| micros < 1_000_000 && *stamp != 0)
        .ok_or_else(|| io::Error::other("invalid process start time"))?;
    // The existing reader callbacks consume state at field 3 and start at 22.
    // Mark the intervening fields unavailable rather than inventing counters.
    Ok(format!("{pid} () {state} {}{start}", "- ".repeat(18)).into_bytes())
}

fn probe_pid(pid: u32) -> Result<(), Errno> {
    let pid = i32::try_from(pid)
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or(Errno::ESRCH)?;
    kill(Pid::from_raw(pid), None)
}

/// Read process state and start time without turning unreadable evidence into death.
#[must_use]
pub fn pid_live_from_proc(pid: u32) -> ProcessObservation {
    pid_live_with(pid, &read_proc_stat)
}

/// Interpret one process read; callers may supply a reader to exercise failures without privileges.
#[must_use]
pub fn pid_live_with(pid: u32, reader: &impl Fn(u32) -> io::Result<Vec<u8>>) -> ProcessObservation {
    pid_live_with_probe(pid, reader, &probe_pid)
}

/// Interpret a read from a chosen process root. Only the live `/proc` needs a
/// second kernel probe to distinguish hidden processes from absent ones.
#[must_use]
pub fn pid_live_in_root(
    pid: u32,
    root: &Path,
    reader: &impl Fn(u32) -> io::Result<Vec<u8>>,
) -> ProcessObservation {
    if root == Path::new("/proc") {
        pid_live_with(pid, reader)
    } else {
        pid_live_with_probe(pid, reader, &|_| Err(Errno::ESRCH))
    }
}

fn pid_live_with_probe(
    pid: u32,
    reader: &impl Fn(u32) -> io::Result<Vec<u8>>,
    probe: &impl Fn(u32) -> Result<(), Errno>,
) -> ProcessObservation {
    let record = match reader(pid) {
        Ok(record) => record,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(Errno::ESRCH as i32) =>
        {
            return match probe(pid) {
                Err(Errno::ESRCH) => ProcessObservation::Dead,
                Ok(()) => {
                    ProcessObservation::Unknown(format!("stat read: {error}; process still exists"))
                }
                Err(cause) => ProcessObservation::Unknown(format!(
                    "stat read: {error}; process probe: {cause}"
                )),
            };
        }
        Err(error) => return ProcessObservation::Unknown(format!("stat read: {error}")),
    };
    let Some(separator) = record.windows(2).rposition(|window| window == b") ") else {
        return ProcessObservation::Unknown(String::from(
            "malformed stat: missing state separator",
        ));
    };
    let fields = record[separator + 2..]
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty())
        .collect::<Vec<_>>();
    let Some(state) = fields.first().filter(|state| state.len() == 1) else {
        return ProcessObservation::Unknown(String::from("malformed stat: missing state"));
    };
    let Some(start_ticks) = fields
        .get(19)
        .and_then(|field| std::str::from_utf8(field).ok())
        .and_then(|field| field.parse().ok())
    else {
        return ProcessObservation::Unknown(String::from("malformed stat: missing start ticks"));
    };
    match state[0] {
        b'Z' | b'X' => ProcessObservation::Dead,
        b'R' | b'S' | b'D' | b'T' | b't' | b'K' | b'W' | b'P' | b'I' => {
            ProcessObservation::Alive { start_ticks }
        }
        _ => ProcessObservation::Unknown(String::from("malformed stat: unknown state")),
    }
}

fn open_child(parent: &File, name: &Path, directory: bool) -> Result<Option<File>, Errno> {
    let flags = OFlag::O_RDONLY
        | OFlag::O_CLOEXEC
        | if directory {
            OFlag::O_DIRECTORY
        } else {
            OFlag::O_NONBLOCK
        };
    #[cfg(not(target_os = "macos"))]
    let opened = openat2(
        parent,
        name,
        OpenHow::new()
            .flags(flags)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    );
    #[cfg(target_os = "macos")]
    let opened = {
        // O_NOFOLLOW covers the entire lookup only for one literal component.
        let bytes = name.as_os_str().as_encoded_bytes();
        if matches!(bytes, b"" | b"." | b"..") || bytes.contains(&b'/') {
            return Err(Errno::EINVAL);
        }
        nix::fcntl::openat(
            parent,
            name,
            flags | OFlag::O_NOFOLLOW,
            nix::sys::stat::Mode::empty(),
        )
    };
    match opened {
        Ok(fd) => Ok(Some(File::from(fd))),
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_child(
    parent: &File,
    name: &str,
    max_bytes: u64,
) -> Result<Option<(Vec<u8>, SystemTime)>, ()> {
    let Some(mut file) = open_child(parent, Path::new(name), false).map_err(|_| ())? else {
        return Ok(None);
    };
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return Err(());
    }
    let modified = metadata.modified().map_err(|_| ())?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if u64::try_from(bytes.len()).map_err(|_| ())? > max_bytes {
        return Err(());
    }
    Ok(Some((bytes, modified)))
}

/// Decode a version-one bound-roots record without trusting its path claims.
///
/// # Errors
/// Returns `bound-roots-shape` when the record is not a version-one object of absolute roots.
pub fn record_roots(bytes: &[u8]) -> Result<Vec<PathBuf>, &'static str> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| "bound-roots-shape")?;
    let object = value.as_object().ok_or("bound-roots-shape")?;
    if object.len() != 2 || value["schema"].as_u64() != Some(1) {
        return Err("bound-roots-shape");
    }
    value["roots"]
        .as_array()
        .ok_or("bound-roots-shape")?
        .iter()
        .map(|root| {
            let root = PathBuf::from(root.as_str().ok_or("bound-roots-shape")?);
            if root.is_absolute() {
                Ok(root)
            } else {
                Err("bound-roots-shape")
            }
        })
        .collect()
}

fn run_evidence(
    run: &str,
    directory: &File,
    reader: &impl Fn(u32) -> io::Result<Vec<u8>>,
) -> (Value, Vec<Value>) {
    let mut failures = Vec::new();
    let mut locks = Vec::new();
    for name in DRIVER_LOCK_FILES {
        match read_child(directory, name, LOCK_MAX_BYTES) {
            Ok(None) => {}
            Err(()) => failures.push(json!({"kind": "bound-roots-lock", "run": run})),
            Ok(Some((bytes, modified))) => {
                if let Some((holder, helper)) = lock_holders(&bytes) {
                    let pid = holder.pid;
                    let child = helper.map(|entry| entry.pid);
                    let driver = holder.observe(pid_live_with(pid, reader));
                    let child_state =
                        helper.map(|entry| entry.observe(pid_live_with(entry.pid, reader)));
                    for (pid, state) in [
                        (pid, Some(&driver)),
                        (child.unwrap_or(0), child_state.as_ref()),
                    ] {
                        if let Some(ProcessObservation::Unknown(cause)) = state {
                            failures.push(json!({"kind": "bound-roots-process", "run": run, "pid": pid, "cause": cause}));
                        }
                    }
                    let live = !matches!(driver, ProcessObservation::Dead)
                        || child_state
                            .is_some_and(|state| !matches!(state, ProcessObservation::Dead));
                    locks.push(((live, modified, name), (name, pid, child, live)));
                } else {
                    failures.push(json!({"kind": "bound-roots-lock", "run": run}));
                }
            }
        }
    }
    let lock = locks
        .into_iter()
        .max_by_key(|(key, _)| *key)
        .map(|(_, lock)| lock);
    (
        json!({
            "run": run,
            "lock": lock.map(|(name, _, _, _)| name),
            "driver_pid": lock.map(|(_, pid, _, _)| pid),
            "child_pid": lock.and_then(|(_, _, child, _)| child),
            "live": lock.is_some_and(|(_, _, _, live)| live),
        }),
        failures,
    )
}

/// Scan all direct run directories beneath a held root, with no pathname reopen.
///
/// # Errors
/// Returns a named bound-roots refusal when directory enumeration or evidence reading fails.
pub fn scan(root: &File, paths: &[PathBuf], loop_uid: Option<u32>) -> Result<Scan, &'static str> {
    scan_with_reader(root, paths, loop_uid, &read_proc_stat)
}

#[cfg(not(target_os = "macos"))]
fn run_directories(root: &File) -> Result<Vec<String>, &'static str> {
    let entries = fs::read_dir(format!("/proc/self/fd/{}", root.as_raw_fd()))
        .map_err(|_| "bound-roots-read")?;
    let mut directories = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| "bound-roots-read")?;
        if entry.file_type().map_err(|_| "bound-roots-read")?.is_dir() {
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "bound-roots-name")?;
            directories.push(name);
        }
    }
    Ok(directories)
}

#[cfg(target_os = "macos")]
fn run_directories(root: &File) -> Result<Vec<String>, &'static str> {
    use nix::dir::{Dir, Type};
    use nix::fcntl::AtFlags;
    use nix::sys::stat::{Mode, SFlag, fstatat};

    // A duplicated descriptor would share the caller's directory offset.
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW;
    let mut entries =
        Dir::openat(root, ".", flags, Mode::empty()).map_err(|_| "bound-roots-read")?;
    let mut directories = Vec::new();
    for entry in entries.iter() {
        let entry = entry.map_err(|_| "bound-roots-read")?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let directory = if let Some(kind) = entry.file_type() {
            kind == Type::Directory
        } else {
            let stat = fstatat(root, name, AtFlags::AT_SYMLINK_NOFOLLOW)
                .map_err(|_| "bound-roots-read")?;
            SFlag::from_bits_truncate(stat.st_mode) == SFlag::S_IFDIR
        };
        if directory {
            directories.push(name.to_str().map_err(|_| "bound-roots-name")?.to_owned());
        }
    }
    Ok(directories)
}

/// Scan with a supplied process reader, retaining the production scan's verdict and report form.
///
/// # Errors
/// Returns a named bound-roots refusal when directory enumeration or evidence reading fails.
pub fn scan_with_reader(
    root: &File,
    paths: &[PathBuf],
    loop_uid: Option<u32>,
    reader: &impl Fn(u32) -> io::Result<Vec<u8>>,
) -> Result<Scan, &'static str> {
    let mut directories = run_directories(root)?;
    directories.sort();
    let mut matches = vec![Vec::new(); paths.len()];
    let mut unrecorded = Vec::new();
    let mut live_runs = BTreeSet::new();
    let mut failures = Vec::new();
    let mut counts = Counts::default();
    for name in directories {
        let directory = match open_child(root, Path::new(&name), true) {
            Ok(Some(directory)) => directory,
            Ok(None) => continue,
            Err(_) => {
                counts.runs_scanned += 1;
                failures.push(json!({"kind": "bound-roots-lock", "run": name}));
                failures.push(json!({"kind": "bound-roots-read", "run": name}));
                continue;
            }
        };
        counts.runs_scanned += 1;
        if loop_uid.is_some_and(|uid| {
            directory.metadata().is_ok_and(|meta| {
                use std::os::unix::fs::MetadataExt as _;
                meta.uid() == uid
            })
        }) {
            counts.loop_owned_runs_scanned += 1;
        }
        let (evidence, lock_failures) = run_evidence(&name, &directory, reader);
        failures.extend(lock_failures);
        let roots = match read_child(&directory, "bound-roots.json", RECORD_MAX_BYTES) {
            Ok(Some((bytes, _modified))) => record_roots(&bytes),
            Ok(None) => {
                if evidence["live"] == true {
                    unrecorded.push(evidence);
                }
                continue;
            }
            Err(()) => Err("bound-roots-read"),
        };
        match roots {
            Ok(roots) => {
                for (path, runs) in paths.iter().zip(&mut matches) {
                    if roots.iter().any(|root| root.starts_with(path)) {
                        runs.push(evidence.clone());
                        if evidence["live"] == true {
                            live_runs.insert(name.clone());
                        }
                    }
                }
            }
            Err(kind) => failures.push(json!({"kind": kind, "run": name})),
        }
    }
    counts.lane_drivers = live_runs.len() + unrecorded.len();
    let (refusal, status) = if !failures.is_empty() {
        (
            json!({"kind": failures[0]["kind"], "runs": failures.iter().map(|failure| failure["run"].clone()).collect::<Vec<_>>()}),
            1,
        )
    } else if !unrecorded.is_empty() {
        (
            json!({"kind": "bound-roots-unrecorded", "runs": unrecorded.iter().map(|run| run["run"].clone()).collect::<Vec<_>>()}),
            3,
        )
    } else if !live_runs.is_empty() {
        (json!({"kind": "bound-roots-live", "runs": live_runs}), 3)
    } else {
        (Value::Null, 0)
    };
    let report = json!({
        "schema": 1,
        "paths": paths.iter().zip(matches).map(|(path, runs)| json!({"path": path, "runs": runs})).collect::<Vec<_>>(),
        "unrecorded_live_runs": unrecorded,
        "verdict": if status == 0 { "clear" } else { "refused" },
        "refusal": refusal,
    });
    let report = if status == 1 {
        json!({"schema": 1, "command": "superloop-lane bound-roots", "class": "runtime", "kind": report["refusal"]["kind"], "failures": failures, "evidence": report})
    } else {
        report
    };
    Ok(Scan {
        report,
        status,
        counts,
    })
}

#[cfg(test)]
mod process_tests {
    use super::*;

    /// Scans keep the original directory across a rename and start at its first entry.
    ///
    /// # Panics
    /// Panics if the fixture cannot be prepared or the scan changes its root.
    /// ´test:unit:bound-roots-rescans-the-held-directory´
    #[test]
    fn bound_roots_rescans_the_held_directory() {
        let fixture = tempfile::tempdir().expect("fixture");
        let path = fixture.path().join("runs");
        let held = fixture.path().join("held");
        fs::create_dir_all(path.join("one")).expect("run directory");
        fs::write(
            path.join("one/bound-roots.json"),
            br#"{"schema":1,"roots":["/original"]}"#,
        )
        .expect("record");
        let root = File::open(&path).expect("held root");
        fs::rename(&path, &held).expect("rename root");
        fs::create_dir_all(path.join("replacement")).expect("replacement");
        std::os::unix::fs::symlink(&path, held.join("alias")).expect("directory link");
        for _ in 0..2 {
            let result = scan(&root, &[PathBuf::from("/original")], None).expect("scan");
            assert_eq!(result.status, 0);
            assert_eq!(result.counts.runs_scanned, 1);
            assert_eq!(result.report["paths"][0]["runs"][0]["run"], "one");
        }
        // A reader following the link would find a valid lock.
        fs::write(held.join("target"), format!("{}\n", std::process::id())).expect("lock target");
        std::os::unix::fs::symlink(held.join("target"), held.join("one/.codex-lane.lock"))
            .expect("lock link");
        let refused = scan(&root, &[], None).expect("refusal");
        assert_eq!(refused.status, 1);
        assert_eq!(refused.report["kind"], "bound-roots-lock");
    }

    /// # Panics
    /// Panics if a component can escape the held directory or follow a link.
    /// ´test:unit:darwin-child-reads-need-a-literal-component´
    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_child_reads_need_a_literal_component() {
        let fixture = tempfile::tempdir().expect("fixture");
        let root = File::open(fixture.path()).expect("held root");
        for invalid in ["", ".", "..", "/", "a/b", "a/", "./a", "../a", "a\0b"] {
            assert_eq!(
                open_child(&root, Path::new(invalid), true).unwrap_err(),
                Errno::EINVAL
            );
        }
        std::os::unix::fs::symlink(".", fixture.path().join("alias")).expect("link");
        assert!(open_child(&root, Path::new("alias"), true).is_err());
        assert!(
            open_child(&root, Path::new("missing"), true)
                .expect("missing child")
                .is_none()
        );
    }

    /// # Panics
    /// Panics if a live process loses its start stamp or accepts a different stamp.
    /// ´test:unit:darwin-process-stamps-distinguish-reused-pids´
    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_process_stamps_distinguish_reused_pids() {
        let pid = std::process::id();
        let live = pid_live_from_proc(pid);
        let ProcessObservation::Alive { start_ticks } = live else {
            panic!("expected live test process, got {live:?}");
        };
        assert_ne!(start_ticks, 0);
        assert_eq!(pid_live_from_proc(pid), live);
        let stale = LockPid {
            pid,
            start: Some(start_ticks - 1),
        };
        assert_eq!(stale.observe(live), ProcessObservation::Dead);
        let denied = pid_live_with_probe(
            pid,
            &|_| Err(io::ErrorKind::PermissionDenied.into()),
            &|_| panic!("permission denial cannot prove absence"),
        );
        assert!(matches!(
            stale.observe(denied),
            ProcessObservation::Unknown(_)
        ));
    }

    /// ´test:unit:darwin-process-state-rejects-incomplete-evidence´
    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_process_state_rejects_incomplete_evidence() {
        let observe = |state, seconds, micros| {
            pid_live_with(42, &|pid| darwin_stat(pid, state, seconds, micros))
        };
        for state in [libc::SIDL, libc::SRUN, libc::SSLEEP, libc::SSTOP] {
            assert_eq!(
                observe(state, 12, 34),
                ProcessObservation::Alive {
                    start_ticks: 12_000_034
                }
            );
        }
        assert_eq!(observe(libc::SZOMB, 12, 34), ProcessObservation::Dead);
        for state in [
            observe(0, 12, 34),
            observe(libc::SRUN, 0, 0),
            observe(libc::SRUN, 12, 1_000_000),
            observe(libc::SRUN, u64::MAX, 1),
        ] {
            assert!(matches!(state, ProcessObservation::Unknown(_)));
        }
    }

    /// # Panics
    /// Panics if the synthetic lock cannot be prepared or Agy evidence is skipped.
    /// ´test:unit:bound-roots-observes-agy-driver-lock´
    #[test]
    fn bound_roots_observes_agy_driver_lock() {
        let fixture = tempfile::tempdir().expect("fixture");
        fs::write(fixture.path().join(".agy-lane.lock"), b"99999999\n").expect("synthetic lock");
        let directory = File::open(fixture.path()).expect("directory");
        let (evidence, failures) = run_evidence("synthetic", &directory, &|_| {
            Err(io::Error::from(io::ErrorKind::NotFound))
        });
        assert_eq!(evidence["lock"], ".agy-lane.lock");
        assert_eq!(failures, Vec::<Value>::new());
    }

    /// ´test:unit:process-stat-absence-needs-kernel-confirmation´
    #[test]
    fn process_stat_absence_needs_kernel_confirmation() {
        let absent = |_| Err(io::Error::from_raw_os_error(Errno::ENOENT as i32));
        assert_eq!(
            pid_live_with_probe(42, &absent, &|_| Err(Errno::ESRCH)),
            ProcessObservation::Dead
        );
        assert!(matches!(
            pid_live_with_probe(42, &absent, &|_| Ok(())),
            ProcessObservation::Unknown(cause) if cause.contains("still exists")
        ));
        assert!(matches!(
            pid_live_with_probe(42, &absent, &|_| Err(Errno::EPERM)),
            ProcessObservation::Unknown(cause) if cause.contains("EPERM") || cause.contains("Operation not permitted")
        ));
    }

    /// ´test:unit:alternate-process-root-does-not-probe-live-proc´
    #[test]
    fn alternate_process_root_does_not_probe_live_proc() {
        let pid = std::process::id();
        let absent = |_| Err(io::Error::from(io::ErrorKind::NotFound));
        assert_eq!(
            pid_live_in_root(pid, Path::new("/fixture/proc"), &absent),
            ProcessObservation::Dead
        );
        assert!(matches!(
            pid_live_in_root(pid, Path::new("/proc"), &absent),
            ProcessObservation::Unknown(_)
        ));
    }

    /// ´test:unit:process-stat-name-does-not-need-utf8´
    #[test]
    fn process_stat_name_does_not_need_utf8() {
        let mut record = b"42 (".to_vec();
        record.push(0xff);
        record.extend_from_slice(b") R ");
        let mut fields = vec!["0"; 18];
        fields.push("73");
        record.extend_from_slice(fields.join(" ").as_bytes());
        assert_eq!(
            pid_live_with(42, &|_| Ok(record.clone())),
            ProcessObservation::Alive { start_ticks: 73 }
        );
    }
}
