use std::io;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

use nix::sys::signal::{SigSet, SigmaskHow, Signal, killpg, pthread_sigmask};
#[cfg(not(target_os = "macos"))]
use nix::sys::signalfd::{SfdFlags, SignalFd};
#[cfg(not(target_os = "macos"))]
use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};
use nix::unistd::{Pid, getpgrp, tcgetpgrp, tcsetpgrp};
#[cfg(not(target_os = "macos"))]
use nix::unistd::{getpgid, getsid};

/// The binary is single threaded when it arms this guard, before spawning.
pub(super) struct Signals {
    #[cfg(not(target_os = "macos"))]
    fd: SignalFd,
    previous: SigSet,
    watched: SigSet,
    forwarded: Option<Signal>,
    foreground: Option<Pid>,
    child_group: Option<Pid>,
    pub(super) stop_report: Option<PathBuf>,
    pub(super) relay: bool,
    pub(super) renew_grace: bool,
}

// The directory is owner-only; the private UID cannot replace provenance.
// Its path travels as a literal script argument, never an inherited variable.
pub(super) struct StopReport(PathBuf);

impl StopReport {
    pub(super) fn create(path: &Path) -> io::Result<Self> {
        let directory = path
            .parent()
            .ok_or_else(|| io::Error::other("stop report has no parent"))?;
        std::fs::DirBuilder::new().mode(0o700).create(directory)?;
        let guard = Self(path.to_path_buf());
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        Ok(guard)
    }
}

impl Drop for StopReport {
    fn drop(&mut self) {
        let _file = std::fs::remove_file(&self.0);
        if let Some(directory) = self.0.parent() {
            let _directory = std::fs::remove_dir(directory);
        }
    }
}

fn io_error(error: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

// The direct child pins the process group until it is reaped. Retain the
// number afterwards for absence probes only, never for a later group signal.
struct ChildGroup {
    group: Pid,
    child: Option<Child>,
}

impl ChildGroup {
    fn new(child: Child) -> Self {
        Self {
            // Unix Child::id is the positive pid_t returned by spawn.
            group: Pid::from_raw(child.id().cast_signed()),
            child: Some(child),
        }
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| io_error(nix::errno::Errno::ECHILD))?;
        let status = child.try_wait();
        if matches!(status, Ok(Some(_)))
            || matches!(&status, Err(error) if error.raw_os_error() == Some(libc::ECHILD))
        {
            self.child = None;
        }
        status
    }

    fn cleanup(&mut self) -> io::Result<()> {
        self.cleanup_with(killpg)
    }

    fn cleanup_with(
        &mut self,
        mut signal: impl FnMut(Pid, Option<Signal>) -> nix::Result<()>,
    ) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(2);
        // Take ownership once, including on timeout. Drop must not signal
        // again after an error during this final wait.
        if let Some(mut child) = self.child.take() {
            // A zombie leader may still pin live descendants. Signal before
            // polling. Darwin can report EPERM for an all-zombie group.
            let failure = signal(self.group, Some(Signal::SIGKILL)).err();
            if failure.is_some() {
                // A failed group operation does not relinquish the child.
                let _direct = child.kill();
            }
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "runner child could not be reaped (group signal error {failure:?})"
                        ),
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        loop {
            let probe = signal(self.group, None);
            if probe == Err(nix::errno::Errno::ESRCH) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("runner group absence unconfirmed ({probe:?})"),
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for ChildGroup {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _cleanup = self.cleanup();
        }
    }
}

fn finish(result: io::Result<i32>, step: &str, cleanup: io::Result<()>) -> io::Result<i32> {
    match (result, cleanup) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(io::Error::new(error.kind(), format!("{step}: {error}"))),
        (Err(error), Err(cause)) => Err(io::Error::new(
            error.kind(),
            format!("{error} ({step}: {cause})"),
        )),
    }
}

#[allow(unsafe_code)]
pub(super) fn watched_bits() -> io::Result<u32> {
    let mut bits = 0;
    for signal in [
        Signal::SIGTERM,
        Signal::SIGINT,
        Signal::SIGHUP,
        Signal::SIGQUIT,
    ] {
        // SAFETY: querying a valid signal only reads the caller's disposition.
        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        if unsafe { libc::sigaction(signal as i32, std::ptr::null(), &raw mut action) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if action.sa_sigaction != libc::SIG_IGN {
            bits |= 1 << (signal as u32 - 1);
        }
    }
    Ok(bits)
}

impl Signals {
    #[allow(unsafe_code)]
    pub(super) fn new(watched: Option<&str>) -> io::Result<Self> {
        let selected = watched
            .map(str::parse::<u32>)
            .transpose()
            .map_err(io::Error::other)?;
        let mut mask = SigSet::empty();
        for signal in [
            Signal::SIGTERM,
            Signal::SIGINT,
            Signal::SIGHUP,
            Signal::SIGQUIT,
        ] {
            // SAFETY: sigaction only reads the calling process's disposition.
            let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
            if unsafe { libc::sigaction(signal as i32, std::ptr::null(), &raw mut action) } < 0 {
                return Err(io::Error::last_os_error());
            }
            if selected.map_or(action.sa_sigaction != libc::SIG_IGN, |bits| {
                bits & (1 << (signal as u32 - 1)) != 0
            }) {
                mask.add(signal);
            }
        }
        let mut previous = SigSet::empty();
        pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&mask), Some(&mut previous))
            .map_err(io_error)?;
        #[cfg(not(target_os = "macos"))]
        let fd = SignalFd::with_flags(&mask, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)
            .map_err(|error| {
                let _restore = pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&previous), None);
                io_error(error)
            })?;
        Ok(Self {
            #[cfg(not(target_os = "macos"))]
            fd,
            previous,
            watched: mask,
            forwarded: None,
            child_group: None,
            stop_report: None,
            relay: false,
            renew_grace: false,
            foreground: tcgetpgrp(io::stdin())
                .ok()
                .filter(|group| *group == getpgrp()),
        })
    }

    #[cfg(not(target_os = "macos"))]
    fn read_signal(&self) -> io::Result<Option<Signal>> {
        let Some(info) = self.fd.read_signal().map_err(io_error)? else {
            return Ok(None);
        };
        let number = i32::try_from(info.ssi_signo).map_err(io::Error::other)?;
        Signal::try_from(number).map(Some).map_err(io_error)
    }

    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    fn read_signal(&self) -> io::Result<Option<Signal>> {
        // This binary arms the mask before spawning and has one waiter.
        // Leave unrelated pending signals for their original consumers.
        let mut pending = 0;
        // SAFETY: pending is a writable Darwin sigset_t. The watched set
        // remains blocked until this single consumer accepts the signal.
        if unsafe { libc::sigpending(&raw mut pending) } == -1 {
            return Err(io::Error::last_os_error());
        }
        let selected = pending & *self.watched.as_ref();
        if selected == 0 {
            return Ok(None);
        }
        let mut number = 0;
        // SAFETY: selected contains only pending, blocked signals and
        // the destination can hold one signal number.
        let rc = unsafe { libc::sigwait(&raw const selected, &raw mut number) };
        if rc != 0 {
            return Err(if rc == -1 {
                io::Error::last_os_error()
            } else {
                io::Error::from_raw_os_error(rc)
            });
        }
        Signal::try_from(number).map(Some).map_err(io_error)
    }

    pub(super) fn spawn(&self, mut command: Command) -> io::Result<Child> {
        let Some(owner) = self.foreground else {
            self.prepare(&mut command, None);
            return command.spawn();
        };
        // On failed exec, spawn reaps the child without returning its PID.
        // Keep a private close-on-exec record of the attempted tty handoff.
        let (reader, writer) = UnixDatagram::pair()?;
        reader.set_nonblocking(true)?;
        self.prepare(&mut command, Some((writer, owner)));
        command
            .spawn()
            .map_err(|error| match restore_failed_spawn(&reader, owner) {
                Ok(()) => error,
                Err(cause) => io::Error::new(
                    error.kind(),
                    format!("{error} (restore foreground: {cause})"),
                ),
            })
    }

    #[allow(unsafe_code)]
    fn prepare(&self, command: &mut Command, handoff: Option<(UnixDatagram, Pid)>) {
        let previous = self.previous;
        let watched = self.watched;
        command.process_group(0);
        // SAFETY: the post-fork callback uses signal and terminal syscalls
        // and one fixed-size write. It neither allocates nor takes Rust locks.
        unsafe {
            command.pre_exec(move || {
                // Undo only the asynchronous shell job's INT/QUIT artifact,
                // and only when the owner did not inherit an ignored action.
                for signal in [Signal::SIGINT, Signal::SIGQUIT] {
                    if watched.contains(signal)
                        && libc::signal(signal as i32, libc::SIG_DFL) == libc::SIG_ERR
                    {
                        return Err(io::Error::last_os_error());
                    }
                }
                if let Some((writer, owner)) = &handoff {
                    let mut blocked = SigSet::empty();
                    blocked.add(Signal::SIGTTOU);
                    pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&blocked), None)
                        .map_err(io_error)?;
                    let group = libc::getpgrp();
                    let bytes = group.to_ne_bytes();
                    if nix::unistd::write(writer, &bytes).map_err(io_error)? != bytes.len() {
                        return Err(io_error(nix::errno::Errno::EIO));
                    }
                    // The shell may have given another job the terminal.
                    let current = libc::tcgetpgrp(libc::STDIN_FILENO);
                    if current < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if current != owner.as_raw() {
                        return Err(io_error(nix::errno::Errno::EBUSY));
                    }
                    if libc::tcsetpgrp(libc::STDIN_FILENO, group) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&previous), None).map_err(io_error)
            });
        }
    }

    fn stop_signal(&self, observed: Signal) -> io::Result<Signal> {
        let Some(path) = &self.stop_report else {
            return Ok(observed);
        };
        if self.relay {
            Ok(observed)
        } else {
            let value = std::fs::read_to_string(path)?;
            if value.is_empty() {
                // A direct external stop did not originate in the private command.
                return Ok(observed);
            }
            let signal = value
                .trim()
                .parse::<i32>()
                .ok()
                .and_then(|number| Signal::try_from(number).ok())
                .filter(|signal| {
                    matches!(
                        signal,
                        Signal::SIGSTOP | Signal::SIGTSTP | Signal::SIGTTIN | Signal::SIGTTOU
                    )
                })
                .ok_or_else(|| io::Error::other("relay-stop: malformed stop report"))?;
            // Consume before resuming the relay so a later external stop cannot
            // reuse this event's provenance.
            std::fs::write(path, b"")?;
            Ok(signal)
        }
    }

    fn restore_foreground(&mut self) -> io::Result<()> {
        if let (Some(owner), Some(group)) = (self.foreground, self.child_group) {
            restore_if_owned(owner, group)?;
        }
        self.child_group = None;
        Ok(())
    }

    pub(super) fn wait(&mut self, child: Child) -> io::Result<i32> {
        let mut owned = ChildGroup::new(child);
        self.child_group = Some(owned.group);
        let result = self.relay_until_exit(&mut owned);
        let result = finish(result, "restore foreground", self.restore_foreground());
        if result.is_err() {
            return finish(result, "runner cleanup", owned.cleanup());
        }
        result
    }

    fn relay_until_exit(&mut self, child: &mut ChildGroup) -> io::Result<i32> {
        let group = child.group;
        loop {
            while let Some(signal) = self.read_signal()? {
                self.forwarded.get_or_insert(signal);
                let held_for_renewal = self.renew_grace
                    && matches!(
                        signal,
                        Signal::SIGTERM | Signal::SIGINT | Signal::SIGHUP | Signal::SIGQUIT
                    );
                // At the owner boundary this reaches the namespace-root relay.
                // There the same operation has permission over the switched UID.
                // A private renewal must finish its answer before the owner
                // reports a stop to its caller.
                if !held_for_renewal {
                    match killpg(group, signal) {
                        Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
                        Err(error) => return Err(io_error(error)),
                    }
                }
                if signal == Signal::SIGTERM || held_for_renewal {
                    if held_for_renewal {
                        // The entered renewal masks stops until its answer is
                        // safely written. The member may wait 60 seconds for
                        // its lock and 50 for the vendor; leave relay margin.
                        let deadline = Instant::now() + Duration::from_secs(130);
                        while Instant::now() < deadline {
                            if child.try_wait()?.is_some() {
                                return Ok(-(signal as i32));
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    } else {
                        // The driver can kill the entry's group at its deadline,
                        // but the entered command has a separate group. Relay a
                        // catchable stop, then end that group before the entry
                        // itself can disappear under the driver's hard kill.
                        // The inner relay must finish before the outer relay,
                        // and both must finish before the driver's two-second stop.
                        std::thread::sleep(Duration::from_millis(if self.relay {
                            500
                        } else {
                            1500
                        }));
                    }
                    // This ends the entry relay's group. An entered renewal
                    // has its own process group and request time limit.
                    match killpg(group, Signal::SIGKILL) {
                        Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
                        #[cfg(target_os = "macos")]
                        Err(nix::errno::Errno::EPERM)
                            if child.try_wait()?.is_some()
                                && killpg(group, None) == Err(nix::errno::Errno::ESRCH) =>
                        {
                            // Darwin can deny a signal to an all-zombie group.
                            // After reaping the leader only observe group absence.
                            return Ok(-(signal as i32));
                        }
                        Err(error) => return Err(io_error(error)),
                    }
                }
            }
            if let Some(signal) = stopped(group)? {
                let signal = self.stop_signal(signal)?;
                // Let pending termination reach a background reader without
                // overriding explicit stops or skipping the poll pace.
                let terminating_reader =
                    self.forwarded.is_some() && matches!(signal, Signal::SIGTTIN | Signal::SIGTTOU);
                if !terminating_reader {
                    if tcgetpgrp(io::stdin()).ok() == Some(group) {
                        set_foreground(getpgrp())?;
                    }
                    if self.relay {
                        let path = self
                            .stop_report
                            .as_ref()
                            .ok_or_else(|| io::Error::other("relay-stop: missing report"))?;
                        let mut file = std::fs::OpenOptions::new()
                            .write(true)
                            .truncate(true)
                            .custom_flags(libc::O_NOFOLLOW)
                            .open(path)?;
                        writeln!(file, "{}", signal as i32)?;
                    }
                    // Podman's rootless parent proxies terminal stop signals.
                    // The relay has published provenance before this uncatchable
                    // transport stop; only the owner chooses the caller's stop.
                    let stop = if self.relay || signal == Signal::SIGSTOP || orphaned_group()? {
                        Signal::SIGSTOP
                    } else {
                        signal
                    };
                    killpg(getpgrp(), stop).map_err(io_error)?;
                    let owner = getpgrp();
                    if tcgetpgrp(io::stdin()).ok() == Some(owner) {
                        set_foreground(group)?;
                        // The job may have started in the background.
                        self.foreground = Some(owner);
                    }
                }
                killpg(group, Signal::SIGCONT).map_err(io_error)?;
            }
            if let Some(status) = child.try_wait()? {
                return Ok(self
                    .forwarded
                    .map_or_else(|| status_code(status), |signal| -(signal as i32)));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn stopped(group: Pid) -> io::Result<Option<Signal>> {
    match waitid(Id::Pid(group), WaitPidFlag::WSTOPPED | WaitPidFlag::WNOHANG) {
        Ok(WaitStatus::Stopped(_, signal)) => Ok(Some(signal)),
        // Only child.try_wait owns and reaps the exit status.
        Ok(_) | Err(nix::errno::Errno::ECHILD) => Ok(None),
        Err(error) => Err(io_error(error)),
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn stopped(group: Pid) -> io::Result<Option<Signal>> {
    // SAFETY: a zeroed siginfo_t is valid and WNOHANG may leave it unchanged.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: waitid only writes this record. WSTOPPED excludes exit events,
    // leaving the child's final status available to Child::try_wait.
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            group.as_raw().cast_unsigned(),
            &raw mut info,
            libc::WSTOPPED | libc::WNOHANG,
        )
    };
    if rc == -1 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ECHILD | libc::EINTR) => Ok(None),
            _ => Err(error),
        };
    }
    if info.si_pid == 0 {
        return Ok(None);
    }
    if info.si_pid != group.as_raw() || info.si_code != libc::CLD_STOPPED {
        return Err(io::Error::other("unexpected runner stop event"));
    }
    Signal::try_from(info.si_status).map(Some).map_err(io_error)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn orphaned_group() -> io::Result<bool> {
    // Darwin keeps the count of job-control parents for the whole group.
    // A group with zero such parents is orphaned.
    let pid = nix::unistd::getpid();
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let bytes = i32::try_from(size_of::<libc::proc_bsdinfo>()).map_err(io::Error::other)?;
    // SAFETY: the kernel receives a buffer sized for exactly one record.
    let used = unsafe {
        libc::proc_pidinfo(
            pid.as_raw(),
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            bytes,
        )
    };
    if used != bytes {
        return Err(io::Error::other("incomplete runner job-control record"));
    }
    // SAFETY: the complete record was initialized above.
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != pid.as_raw().cast_unsigned()
        || info.pbi_pgid != getpgrp().as_raw().cast_unsigned()
    {
        return Err(io::Error::other(
            "runner group changed during job-control query",
        ));
    }
    Ok(info.pbi_pjobc == 0)
}

#[cfg(not(target_os = "macos"))]
fn orphaned_group() -> io::Result<bool> {
    let group = getpgrp();
    let session = getsid(None).map_err(io_error)?;
    // A group is orphaned only when no member has a parent in a different
    // group of this session. Checking our own parent alone misses a wrapper
    // or the outer shell in the same group as this waiter.
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        match getpgid(Some(Pid::from_raw(pid))) {
            Ok(member_group) if member_group == group => {}
            Ok(_) | Err(nix::errno::Errno::ESRCH) => continue,
            Err(error) => return Err(io_error(error)),
        }
        let stat = match std::fs::read_to_string(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ESRCH) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        let mut fields = stat
            .rsplit_once(") ")
            .ok_or_else(|| io::Error::other("process stat missing fields"))?
            .1
            .split_whitespace();
        if fields.next() == Some("Z") {
            continue;
        }
        let parent = fields
            .next()
            .ok_or_else(|| io::Error::other("process stat missing parent"))?
            .parse::<i32>()
            .map_err(io::Error::other)?;
        if parent == 0 {
            continue;
        }
        let parent = Some(Pid::from_raw(parent));
        match (getpgid(parent), getsid(parent)) {
            (Ok(parent_group), Ok(parent_session)) => {
                if parent_group != group && parent_session == session {
                    return Ok(false);
                }
            }
            (Err(nix::errno::Errno::ESRCH), _) | (_, Err(nix::errno::Errno::ESRCH)) => {}
            (Err(error), _) | (_, Err(error)) => return Err(io_error(error)),
        }
    }
    Ok(true)
}

fn restore_failed_spawn(reader: &UnixDatagram, owner: Pid) -> io::Result<()> {
    let mut bytes = [0; size_of::<libc::pid_t>()];
    match reader.recv(&mut bytes) {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
        Err(error) => return Err(error),
        Ok(length) if length != bytes.len() => return Err(io::Error::other("short tty handoff")),
        Ok(_) => {}
    }
    let group = Pid::from_raw(libc::pid_t::from_ne_bytes(bytes));
    // The failed child has been reaped. Leave any reused or uncertain ID alone.
    if group.as_raw() > 1 && killpg(group, None) == Err(nix::errno::Errno::ESRCH) {
        restore_if_owned(owner, group)?;
    }
    Ok(())
}

fn restore_if_owned(owner: Pid, group: Pid) -> io::Result<()> {
    let current = tcgetpgrp(io::stdin()).map_err(io_error)?;
    if current == group || current.as_raw() == 0 {
        set_foreground(owner)?;
    }
    Ok(())
}

fn set_foreground(group: Pid) -> io::Result<()> {
    let mut blocked = SigSet::empty();
    blocked.add(Signal::SIGTTOU);
    let mut previous = SigSet::empty();
    pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&blocked), Some(&mut previous))
        .map_err(io_error)?;
    let result = tcsetpgrp(io::stdin(), group).map_err(io_error);
    pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&previous), None).map_err(io_error)?;
    result
}

fn status_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt as _;
    status
        .code()
        .unwrap_or_else(|| -status.signal().unwrap_or(1))
}

impl Drop for Signals {
    fn drop(&mut self) {
        let _foreground = self.restore_foreground();
        // Once stopping, keep termination blocked through trailer publication.
        // A second timeout signal must not cut off the report after reaping.
        if self.forwarded.is_none() {
            let _restore = pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&self.previous), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Darwin EPERM branch can reap the leader before a later check fails.
    /// ´test:unit:runner-cleanup-only-probes-after-reap´
    #[test]
    fn runner_cleanup_only_probes_after_reap() {
        let mut owned = ChildGroup::new(
            Command::new("/bin/sh")
                .args(["-c", "exit 23"])
                .process_group(0)
                .spawn()
                .expect("short-lived leader"),
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = owned.try_wait().expect("poll leader") {
                assert_eq!(status.code(), Some(23));
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut calls = Vec::new();
        owned
            .cleanup_with(|pid, signal| {
                calls.push((pid, signal));
                Err(nix::errno::Errno::ESRCH)
            })
            .expect("group is absent");
        assert_eq!(calls, [(owned.group, None)]);
        let error = finish(
            Err(io::Error::other("relay failed")),
            "runner cleanup",
            Err(io::Error::other("group still present")),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "relay failed (runner cleanup: group still present)"
        );
    }

    #[cfg(target_os = "macos")]
    fn check_unrelated_owner(exited: Pid) {
        let owner = getpgrp();
        let mut job = ChildGroup::new(
            Command::new("/bin/cat")
                .stdin(std::process::Stdio::piped())
                .process_group(0)
                .spawn()
                .expect("unrelated job"),
        );
        let (reader, writer) = UnixDatagram::pair().expect("handoff");
        reader.set_nonblocking(true).expect("bounded read");
        set_foreground(job.group).expect("give terminal to unrelated job");
        for group in [exited, job.group] {
            writer
                .send(&group.as_raw().to_ne_bytes())
                .expect("handoff record");
            restore_failed_spawn(&reader, owner).expect("check handoff");
            assert_eq!(tcgetpgrp(io::stdin()), Ok(job.group));
        }
        set_foreground(owner).expect("reclaim test terminal");
        job.cleanup().expect("reap unrelated job");
    }

    /// A malformed owner stop report fails while both a leader and a helper
    /// are running. Only the isolated test subprocess takes a controlling tty.
    /// ´test:unit:darwin-runner-error-reaps-and-restores-terminal´
    #[cfg(target_os = "macos")]
    #[test]
    #[allow(unsafe_code)]
    fn darwin_runner_error_reaps_and_restores_terminal() {
        const CHILD: &str = "LOOP_HOME_RUNNER_PTY_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let terminal = nix::pty::openpty(None, None).expect("private terminal");
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "runner::signals::tests::darwin_runner_error_reaps_and_restores_terminal",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .stdin(std::fs::File::from(terminal.slave));
            // SAFETY: the post-fork setup only creates a private session and
            // attaches the already-open slave as its controlling terminal.
            unsafe {
                command.pre_exec(|| {
                    nix::unistd::setsid().map_err(io_error)?;
                    if libc::ioctl(libc::STDIN_FILENO, libc::c_ulong::from(libc::TIOCSCTTY), 0) < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut harness = command.spawn().expect("terminal test subprocess");
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = harness.try_wait().unwrap() {
                    assert!(status.success(), "terminal subprocess: {status}");
                    return;
                }
                if Instant::now() >= deadline {
                    let _stop = harness.kill();
                    harness.wait().expect("reap test subprocess");
                    panic!("terminal test exceeded deadline");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let fixture = crate::tests::TestDir::new("runner-stop-fault");
        let report = fixture.path.join("report");
        let marker = fixture.path.join("survived");
        let ready = fixture.path.join("ready");
        std::fs::write(&report, "malformed").unwrap();
        set_foreground(getpgrp()).expect("harness in foreground");
        let mut signals = Signals::new(None).expect("relay");
        assert_eq!(signals.foreground, Some(getpgrp()));
        signals.stop_report = Some(report);
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                r#"
            (sleep 1; printf survived > "$1") &
            printf '%s' "$!" > "$2"
            kill -STOP "$$"
            wait
        "#,
                "runner-fixture",
            ])
            .arg(&marker)
            .arg(&ready);
        let child = signals.spawn(command).expect("stopping leader");
        let leader = Pid::from_raw(child.id().cast_signed());
        let started = Instant::now();
        let error = signals.wait(child).expect_err("malformed stop report");
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(error.to_string(), "relay-stop: malformed stop report");
        assert_eq!(tcgetpgrp(io::stdin()), Ok(getpgrp()));
        let helper = std::fs::read_to_string(ready)
            .unwrap()
            .parse::<i32>()
            .unwrap();
        assert_eq!(
            nix::sys::wait::waitpid(leader, Some(nix::sys::wait::WaitPidFlag::WNOHANG)),
            Err(nix::errno::Errno::ECHILD),
        );
        assert_eq!(killpg(leader, None), Err(nix::errno::Errno::ESRCH));
        check_unrelated_owner(leader);
        assert_eq!(
            nix::sys::signal::kill(Pid::from_raw(helper), None),
            Err(nix::errno::Errno::ESRCH)
        );
        std::thread::sleep(Duration::from_millis(1100));
        assert!(!marker.exists(), "same-group helper survived");
    }

    /// Only the fixture stops. The test runner keeps its own process group.
    /// ´test:unit:darwin-stop-preserves-exit-status´
    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_stop_preserves_exit_status() {
        orphaned_group().expect("query current job-control group");
        let mut child = Command::new("/bin/sh")
            .args(["-c", "kill -STOP $$; exit 23"])
            .process_group(0)
            .spawn()
            .expect("stopping child");
        let group = Pid::from_raw(i32::try_from(child.id()).expect("pid"));
        let deadline = Instant::now() + Duration::from_secs(3);
        let observed = loop {
            match stopped(group) {
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                result => break result,
            }
        };
        if !matches!(observed, Ok(Some(Signal::SIGSTOP))) {
            let _kill = child.kill();
            let _reap = child.wait();
            panic!("unexpected stop event: {observed:?}");
        }
        killpg(group, Signal::SIGCONT).expect("continue child");
        assert_eq!(child.wait().expect("child exit").code(), Some(23));
    }

    /// Panics if the entry relay leaves a nested client group running.
    /// ´claim:loophome:termination-reaches-entered-client-group´
    /// ´test:unit:termination-reaches-entered-client-group´
    #[test]
    #[allow(unsafe_code)]
    fn termination_reaches_entered_client_group() {
        use std::os::unix::fs::PermissionsExt as _;
        let fixture = std::env::var_os("CUSTODY_TEST_ROOT").map_or_else(
            || crate::tests::TestDir::new("signal-relay"),
            |root| {
                let path = PathBuf::from(root).join(format!("signal-relay-{}", std::process::id()));
                std::fs::create_dir(&path).expect("mapped signal fixture");
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777))
                    .expect("mapped fixture traversal");
                crate::tests::TestDir { path }
            },
        );
        let ready = fixture.path.join("ready");
        let survived = fixture.path.join("survived");
        let mut signals = Signals::new(None).expect("entry signal relay");
        let mut entered = if std::env::var_os("CUSTODY_TEST_ROOT").is_some() {
            let mut command = Command::new("/usr/bin/setpriv");
            command.args([
                "--reuid=41001",
                "--regid=41001",
                "--clear-groups",
                "/bin/sh",
            ]);
            command
        } else {
            Command::new("/bin/sh")
        };
        entered
            .arg("-c")
            .arg("printf ready > \"$1\"; sleep 4; printf survived > \"$2\"")
            .arg("sh")
            .arg(&ready)
            .arg(&survived);
        let child = signals.spawn(entered).expect("entered client");
        for _ in 0..100 {
            if ready.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(ready.exists(), "entered client did not start");
        // SAFETY: pthread_self names this test thread; SIGTERM is blocked in
        // that thread by Signals and is consumed by its relay.
        let sent = unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGTERM) };
        assert_eq!(sent, 0);
        let status = signals.wait(child).expect("entry relay wait");
        assert_eq!(status, -(Signal::SIGTERM as i32));
        std::thread::sleep(Duration::from_secs(5));
        assert!(
            !survived.exists(),
            "entered client survived the budget stop"
        );
    }
}
