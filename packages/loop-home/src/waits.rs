//! Owner-side records for named host steps. Reports stay with the driver.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(not(target_os = "macos"))]
use nix::fcntl::{RenameFlags, renameat2};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use superloop_cli_common::darwin::{RenameFlags, renameat2};
use superloop_cli_common::driver_arguments::{operand_index, option_value};

use crate::mail::instant::Instant;
use crate::{LoopError, LoopRecord};

/// Immutable launch evidence apart from an optional failure to enter the driver.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Wait {
    /// Kernel boot at publication. Wall clock corrections cannot move this identity.
    pub boot_id: String,
    /// Host PID namespace at launch.
    pub pid_space: String,
    /// Host driver and the kernel's process start stamp, when visible after exec.
    pub driver: Option<(u32, u64)>,
    /// Number of successful deferrals.
    pub postponements: u64,
    /// Initial deadline, before any owner decision.
    pub first_due: Option<Instant>,
    /// Registered loop name.
    #[serde(rename = "loop")]
    pub loop_name: String,
    /// Work lane.
    pub lane: String,
    /// Conversation within the lane.
    pub worker: String,
    /// Driver step name, also called lane in its report.
    pub step: String,
    /// Selected driver backend.
    pub backend: String,
    /// Exact fresh or continued run.
    pub run: PathBuf,
    /// Time of registration on the host.
    pub launch: Instant,
    /// Positive driver budget.
    pub budget_seconds: u64,
    /// When the loop owes the step a look.
    pub deadline: Instant,
    /// Live alert acknowledged until the next check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred: Option<String>,
    /// Both driver streams append here.
    pub log: PathBuf,
    /// Byte offset before this launch.
    pub start_bytes: u64,
    /// Failure of the entry's own spawn operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
}

/// Display a checked UTC instant through its calendar minute.
#[must_use]
pub fn short_time(when: &Instant) -> String {
    let value = when.to_string();
    format!("{}Z", &value[..16])
}

/// Calendar minute at a checked offset from the host clock.
///
/// # Errors
/// Fails for a missing clock or an unrepresentable bound.
pub fn after(limit: Duration) -> io::Result<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let end = now
        .checked_add(limit)
        .ok_or_else(|| invalid("wait limit overflow"))?;
    Instant::from_elapsed(end)
        .map(|time| short_time(&time))
        .map_err(|_| invalid("wait limit overflow"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn component(word: &str, dots: bool) -> io::Result<String> {
    if !word.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') || (dots && b == b'.'))
    {
        return Err(invalid(
            "expected a name starting with a letter or digit, using letters, digits, hyphens or underscores; lane and worker also allow dots",
        ));
    }
    Ok(word.replace('.', "%2E"))
}

/// Encode a single unambiguous directory entry for a step.
///
/// # Errors
/// Refuses malformed names and keys longer than one Linux filename.
pub fn key(lane: &str, worker: &str, step: &str) -> io::Result<String> {
    let lane = component(lane, true)?;
    let worker = component(worker, true)?;
    let step = component(step, false)?;
    let name = format!("{lane}.{worker}.{step}");
    if name.len() > 255 {
        return Err(invalid("wait key exceeds the filesystem component limit"));
    }
    Ok(name)
}

/// A location in the loop's private waits directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Place {
    /// Awaiting a decision.
    Open,
    /// Taken by the loop.
    Seen,
    /// Retired from the list.
    Done,
}

impl Place {
    /// Name used both on disk and in repeat responses.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Seen => "seen",
            Self::Done => "done",
        }
    }
}

fn private_dir(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.uid() != nix::unistd::geteuid().as_raw() || metadata.mode() & 0o7777 != 0o700 {
        return Err(invalid("wait directory needs owner custody and mode 0700"));
    }
    Ok(file)
}

/// A single short mutation interval, released on drop.
pub struct Store {
    root: File,
    path: PathBuf,
}

impl Store {
    /// Lock the provisioned root and prepare its private locations.
    ///
    /// # Errors
    /// Refuses unprovisioned, inaccessible or unsafe directories.
    pub fn lock(record: &LoopRecord) -> io::Result<Self> {
        let path = record.home.join("waits");
        let root = private_dir(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                invalid(&format!(
                    "{0} has no waits folder; run superloop enter {0} -- /bin/true on the host",
                    record.name
                ))
            } else {
                error
            }
        })?;
        root.lock()?;
        for place in [Place::Open, Place::Seen, Place::Done] {
            let child = path.join(place.name());
            match fs::DirBuilder::new().mode(0o700).create(&child) {
                Ok(()) => root.sync_all()?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            private_dir(&child)?;
        }
        Ok(Self { root, path })
    }

    fn location(&self, name: &str) -> io::Result<Option<Place>> {
        for place in [Place::Open, Place::Seen, Place::Done] {
            match fs::symlink_metadata(self.path.join(place.name()).join(name)) {
                Ok(_) => return Ok(Some(place)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    fn publish(&self, name: &str, wait: &Wait, replace: bool) -> io::Result<()> {
        let open = private_dir(&self.path.join("open"))?;
        let scratch = self.path.join(".publishing");
        // A killed publisher can leave only this unpublished name under the lock.
        match fs::remove_file(&scratch) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(scratch)?;
        serde_json::to_writer(&mut file, wait)?;
        file.write_all(b"\n")?;
        // Persist every byte before the entry can become visible.
        file.sync_all()?;
        let flags = if replace {
            RenameFlags::empty()
        } else {
            RenameFlags::RENAME_NOREPLACE
        };
        renameat2(&self.root, ".publishing", &open, name, flags)?;
        // Persist both sides of the rename before allowing spawn.
        open.sync_all()?;
        self.root.sync_all()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Named<'a> {
    pub lane: &'a str,
    pub worker: &'a str,
    pub log: &'a Path,
}

pub(crate) struct Launch {
    record: LoopRecord,
    name: String,
    wait: Wait,
    log: File,
}

/// Current Linux boot identity, independent of civil time.
///
/// # Errors
/// Returns an error when the kernel identity is missing or damaged.
#[cfg(not(target_os = "macos"))]
pub fn boot_id() -> io::Result<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let id = id.trim();
    if !valid_boot_id(id) {
        return Err(invalid("cannot read the host boot identity"));
    }
    Ok(id.into())
}

/// Read the kernel's boot session UUID, independent of civil time.
///
/// # Errors
/// Refuses a failed query, invalid encoding or an incomplete UUID.
#[cfg(target_os = "macos")]
pub fn boot_id() -> io::Result<String> {
    let mut bytes = [0_u8; 37];
    let mut size = bytes.len();
    // SAFETY: the name is NUL terminated, bytes spans the supplied size,
    // and a null input and zero input length request a read only.
    #[allow(unsafe_code)]
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            bytes.as_mut_ptr().cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    let id = bytes
        .get(..size)
        .and_then(|raw| raw.strip_suffix(&[0]))
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .filter(|text| valid_boot_id(text))
        .ok_or_else(|| invalid("invalid kern.bootsessionuuid"))?;
    Ok(id.to_owned())
}

/// Kernel identity of the caller's PID namespace.
///
/// # Errors
/// Returns an error when procfs cannot identify the caller.
#[cfg(not(target_os = "macos"))]
pub fn pid_space() -> io::Result<String> {
    fs::read_link("/proc/self/ns/pid")?
        .into_os_string()
        .into_string()
        .map_err(|_| invalid("unreadable process space"))
}

/// Darwin has one system-wide process ID space for each boot.
///
/// # Errors
/// Returns an error when the kernel cannot establish the boot session.
#[cfg(target_os = "macos")]
pub fn pid_space() -> io::Result<String> {
    boot_id().map(|boot| darwin_pid_space(&boot))
}

#[cfg(target_os = "macos")]
fn darwin_pid_space(boot: &str) -> String {
    format!("darwin:{boot}")
}

fn valid_boot_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// Check the same three publications before registration and before attributing a refusal.
///
/// # Errors
/// Propagates unreadable run evidence rather than treating it as absent.
pub fn used(run: &Path, step: &str) -> io::Result<bool> {
    if run.join(format!("step-{step}.txt")).try_exists()?
        || run.join("steps").join(step).try_exists()?
    {
        return Ok(true);
    }
    match fs::read_to_string(run.join(".step-name")) {
        Ok(word) => Ok(word.trim_end_matches('\n') == step),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn fresh_path(root: &Path, name: &str) -> io::Result<PathBuf> {
    let now = Instant::now().map_err(io::Error::other)?.to_string();
    let stamp = now
        .split('.')
        .next()
        .ok_or_else(|| invalid("missing UTC time"))?
        .replace(['-', ':'], "");
    let run = root.join(format!("{stamp}Z-{name}"));
    if run
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(u8::is_ascii_whitespace)
        || fs::symlink_metadata(&run).is_ok()
    {
        return Err(invalid("need an unused driver path without whitespace"));
    }
    Ok(run)
}

fn append_log(path: &Path) -> io::Result<File> {
    if !path.is_absolute()
        || path
            .to_str()
            .is_none_or(|value| value.chars().any(char::is_control))
    {
        return Err(invalid("--log needs an absolute path"));
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(invalid("--log needs an owner-held regular file"));
    }
    Ok(file)
}

impl Named<'_> {
    pub(crate) fn prepare(
        self,
        record: &LoopRecord,
        backend: &str,
        root: &Path,
        args: &mut Vec<OsString>,
    ) -> Result<Launch, LoopError> {
        let step = option_value(args, b'n')
            .and_then(|v| v.to_str())
            .ok_or_else(|| LoopError::refusal("named launch needs an explicit -n STEP"))?
            .to_owned();
        let name = key(self.lane, self.worker, &step).map_err(|error| refuse(&error))?;
        let budget = option_value(args, b't')
            .and_then(|v| v.to_str())
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v > 0)
            .ok_or_else(|| LoopError::refusal("named launch needs positive -t SECONDS"))?;
        #[cfg(target_os = "macos")]
        let boot = boot_id().map_err(|error| refuse(&error))?;
        let run = if let Some(directory) = option_value(args, b'd') {
            let path = PathBuf::from(directory);
            if used(&path, &step).map_err(|error| refuse(&error))? {
                return Err(LoopError::refusal(format!(
                    "{step} was already used in this run; give the continuation a new name"
                )));
            }
            path
        } else {
            if option_value(args, b'r').is_some() {
                return Err(LoopError::refusal("named continuation needs -d RUNDIR"));
            }
            let path = fresh_path(root, &name).map_err(|error| refuse(&error))?;
            let index = operand_index(args)
                .ok_or_else(|| LoopError::refusal("invalid named driver options"))?;
            args.splice(
                index..index,
                [OsString::from("-d"), path.clone().into_os_string()],
            );
            path
        };
        let log = append_log(self.log)
            .map_err(|e| LoopError::refusal(format!("--log {}: {e}", self.log.display())))?;
        let launch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| LoopError::runtime(e.to_string()))?;
        let deadline = launch
            .checked_add(Duration::from_secs(budget))
            .ok_or_else(|| LoopError::refusal("named deadline overflow"))?;
        let wait = Wait {
            driver: None,
            #[cfg(target_os = "macos")]
            pid_space: darwin_pid_space(&boot),
            #[cfg(not(target_os = "macos"))]
            pid_space: pid_space().map_err(|error| refuse(&error))?,
            postponements: 0,
            first_due: None,
            #[cfg(target_os = "macos")]
            boot_id: boot,
            #[cfg(not(target_os = "macos"))]
            boot_id: boot_id().map_err(|error| refuse(&error))?,
            loop_name: record.name.clone(),
            lane: self.lane.to_owned(),
            worker: self.worker.to_owned(),
            step,
            backend: backend.to_owned(),
            run,
            launch: Instant::from_elapsed(launch).map_err(|e| LoopError::runtime(e.to_string()))?,
            budget_seconds: budget,
            deadline: Instant::from_elapsed(deadline)
                .map_err(|_| LoopError::refusal("named deadline overflow"))?,
            log: self.log.to_owned(),
            start_bytes: log.metadata().map_err(|error| refuse(&error))?.len(),
            deferred: None,
            refusal: None,
        };
        Ok(Launch {
            record: record.clone(),
            name,
            wait,
            log,
        })
    }
}

fn refuse(error: &io::Error) -> LoopError {
    LoopError::refusal(format!("driver-host waits: {error}"))
}

impl Launch {
    #[allow(unsafe_code)]
    pub(crate) fn start(mut self, command: &mut Command) -> Result<String, LoopError> {
        command
            .stdout(self.log.try_clone().map_err(|error| refuse(&error))?)
            .stderr(self.log);
        // SAFETY: setsid is the only child operation, uses no heap or locks and
        // reports errno through spawn before the configured driver's exec.
        unsafe {
            command.pre_exec(|| nix::unistd::setsid().map(|_| ()).map_err(io::Error::from));
        }
        let store = Store::lock(&self.record).map_err(|e| {
            LoopError::refusal(format!(
                "driver-host: provision {}/waits for the owner: {e}",
                self.record.home.display()
            ))
        })?;
        let wait = &self.wait;
        if let Some(place) = store.location(&self.name).map_err(|error| refuse(&error))? {
            return Err(LoopError::refusal(format!(
                "{} is already {} for {} {}; see superloop-lane waits {}",
                wait.step,
                if place == Place::Open {
                    "awaited"
                } else {
                    place.name()
                },
                wait.lane,
                wait.worker,
                wait.loop_name
            )));
        }
        if let Err(error) = store.publish(&self.name, wait, false) {
            let reason = format!("could not sync launch: {error}");
            if store.location(&self.name).map_err(|e| refuse(&e))? == Some(Place::Open) {
                self.wait.refusal = Some(reason.clone());
                store.publish(&self.name, &self.wait, true).map_err(|e| {
                    LoopError::runtime(format!(
                        "nothing was started; {reason}; could not record refusal: {e}"
                    ))
                })?;
            }
            return Err(LoopError::runtime(format!("nothing was started; {reason}")));
        }
        let child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let reason = format!(
                    "could not execute {}: {error}",
                    command.get_program().to_string_lossy()
                );
                self.wait.refusal = Some(reason.clone());
                store.publish(&self.name, &self.wait, true).map_err(|e| {
                    LoopError::runtime(format!("{reason}; could not record refusal: {e}"))
                })?;
                return Err(LoopError::runtime(reason));
            }
        };
        let pid = child.id();
        if let superloop_cli_common::bound_roots::ProcessObservation::Alive { start_ticks } =
            superloop_cli_common::bound_roots::pid_live_from_proc(pid)
        {
            self.wait.driver = Some((pid, start_ticks));
            store
                .publish(&self.name, &self.wait, true)
                .map_err(|error| {
                    LoopError::runtime(format!(
                        "started but could not save driver identity: {error}"
                    ))
                })?;
        }
        Ok(format!(
            "recorded {} {} {}   deadline {}",
            self.wait.lane,
            self.wait.worker,
            self.wait.step,
            short_time(&self.wait.deadline)
        ))
    }
}

/// A listing keeps damaged records separate from usable neighbours.
pub struct Row {
    /// Actual key on disk.
    pub name: OsString,
    /// Directory holding the record.
    pub place: Place,
    /// Decoded entry or local reason for doubt.
    pub value: io::Result<Wait>,
}

impl Store {
    fn read(&self, place: Place, name: &std::ffi::OsStr, owner: &str) -> io::Result<Wait> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY)
            .open(self.path.join(place.name()).join(name))?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.len() > 65_536
            || meta.uid() != nix::unistd::geteuid().as_raw()
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
        {
            return Err(invalid("need a private owner record"));
        }
        let wait: Wait = serde_json::from_reader(io::BufReader::new(file.take(65_536)))?;
        let expected = key(&wait.lane, &wait.worker, &wait.step)?;
        if !valid_boot_id(&wait.boot_id)
            || wait.pid_space.is_empty()
            || wait.loop_name != owner
            || name != std::ffi::OsStr::new(&expected)
            || !wait.log.is_absolute()
            || !wait.run.is_absolute()
            || wait.budget_seconds == 0
            || wait.deadline <= wait.launch
            || wait.deferred.is_none()
                && wait.deadline.millis().checked_sub(wait.launch.millis())
                    != wait.budget_seconds.checked_mul(1000)
        {
            return Err(invalid("wait record disagrees with its identity or budget"));
        }
        Ok(wait)
    }

    /// Open the stable owner-only waiter inode. Its lock is independent of changes.
    ///
    /// # Errors
    /// Returns storage or custody failures. The caller owns the lock lifetime.
    pub fn waiter(record: &LoopRecord) -> io::Result<File> {
        let directory = record.home.join("waits");
        private_dir(&directory)?;
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(directory.join(".waiter"))?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != nix::unistd::geteuid().as_raw()
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(invalid("need a private waiter lock"));
        }
        Ok(file)
    }

    /// Take a coherent snapshot of the two visible directories under the lock.
    ///
    /// # Errors
    /// Returns directory failures. Each unreadable record has its own row.
    pub fn active(&self, owner: &str) -> io::Result<Vec<Row>> {
        let mut rows = Vec::new();
        for place in [Place::Open, Place::Seen] {
            for entry in fs::read_dir(self.path.join(place.name()))? {
                let name = entry?.file_name();
                let value = self.read(place, &name, owner);
                rows.push(Row { name, place, value });
            }
        }
        Ok(rows)
    }

    /// Replace the due check on an open launch after a fresh decision.
    ///
    /// # Errors
    /// Refuses a retired identity, a non-live step, overflow or failed publication.
    pub fn later(
        &self,
        owner: &str,
        identity: [&str; 3],
        seconds: u64,
        condition: impl FnOnce(&Wait) -> io::Result<String>,
    ) -> io::Result<String> {
        let [lane, worker, step] = identity;
        let name = key(lane, worker, step)?;
        let mut wait = self.read(Place::Open, name.as_ref(), owner)?;
        if !(1..=86400).contains(&seconds) {
            return Err(invalid("choose a delay of at most one day"));
        }
        let old = short_time(&wait.deadline);
        wait.first_due.get_or_insert_with(|| wait.deadline.clone());
        let word = condition(&wait)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let deadline = now
            .checked_add(Duration::from_secs(seconds))
            .ok_or_else(|| invalid("deadline overflow"))?;
        wait.deadline =
            Instant::from_elapsed(deadline).map_err(|_| invalid("deadline overflow"))?;
        if wait.deadline <= wait.launch {
            return Err(invalid("need a future deadline"));
        }

        wait.postponements = wait.postponements.saturating_add(1);
        wait.deferred = Some(word.clone());
        self.publish(&name, &wait, true)?;
        Ok(format!(
            "Put off: {word}. Next check {}, was {old}. Driver budget unchanged.",
            short_time(&wait.deadline)
        ))
    }

    /// Advance one named step, returning its current place on a repeat.
    ///
    /// # Errors
    /// Refuses missing or invalid records, premature moves and failed persistence.
    pub fn advance(
        &self,
        owner: &str,
        name: &str,
        target: Place,
        confirm: impl FnOnce(io::Result<Wait>) -> io::Result<String>,
    ) -> io::Result<String> {
        if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
            return Err(invalid("need a single record name"));
        }
        let here = self
            .location(name)?
            .ok_or_else(|| invalid("no wait for that step"))?;

        let (expected, answer) = match target {
            Place::Seen => (Place::Open, "Taken."),
            Place::Done => (Place::Seen, "Closed."),
            Place::Open => return Err(invalid("cannot reopen a step")),
        };
        if here == target || here == Place::Done {
            return Ok(format!("Already {}.", here.name()));
        }
        if here != expected {
            return Err(invalid(
                "still open; take the result with seen before close",
            ));
        }
        let answer = if target == Place::Seen {
            confirm(self.read(here, name.as_ref(), owner))?
        } else {
            answer.to_owned()
        };
        let source = private_dir(&self.path.join(here.name()))?;
        let destination = private_dir(&self.path.join(target.name()))?;
        renameat2(
            &source,
            name,
            &destination,
            name,
            RenameFlags::RENAME_NOREPLACE,
        )?;
        destination.sync_all()?;
        source.sync_all()?;
        Ok(answer)
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    /// ´test:unit:darwin-wait-identities-share-a-kernel-boot-session´
    #[test]
    fn darwin_wait_identities_share_a_kernel_boot_session() {
        let boot = super::boot_id().expect("kernel boot session");
        assert!(super::valid_boot_id(&boot));
        assert_eq!(
            super::pid_space().expect("PID space"),
            format!("darwin:{boot}")
        );
        assert_eq!(boot, super::boot_id().expect("repeat query"));
    }
}
