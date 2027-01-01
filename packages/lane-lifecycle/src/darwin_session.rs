//! Host-only process-group supervision for the Darwin lane driver.
//!
//! Darwin does not deliver a parent-death signal. Start an independent watcher
//! before the backend. The backend cannot exec until the watcher identifies its
//! sibling in a fresh session. The socket and process observations are private
//! to this invocation. There is no PID file or user-supplied signal target.

use nix::libc;
use std::io::{self, Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::Duration;

pub(super) struct Guard {
    watcher: Child,
    control: UnixStream,
}

const LIMIT: Duration = Duration::from_secs(10);

impl Guard {
    pub(super) fn arm(command: &mut Command) -> io::Result<Self> {
        let (control, other) = UnixStream::pair()?;
        suppress_sigpipe(&control)?;
        control.set_read_timeout(Some(LIMIT))?;
        control.set_write_timeout(Some(LIMIT))?;
        let channel = control.try_clone()?;
        let watcher = Command::new(std::env::current_exe()?)
            .arg("_darwin-session-watch")
            .env_clear()
            .process_group(0)
            .stdin(OwnedFd::from(other))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        prepare_child(command, channel);
        Ok(Self { watcher, control })
    }

    /// Keep the session leader waitable until the last group signal. Reaping
    /// first would free its numeric group identity for reuse.
    pub(super) fn poll(
        &mut self,
        child: &mut Child,
        group: &mut super::ChildGroupGuard<'_>,
    ) -> io::Result<Option<std::process::ExitStatus>> {
        use nix::errno::Errno;
        use nix::sys::signal::{Signal, killpg};
        use nix::unistd::Pid;
        if !matches!(self.watcher.try_wait(), Ok(None)) {
            group.enabled = false;
            let _stopped = super::stop_child(child, true);
            return Err(io::Error::other("session watcher exited before disarm"));
        }
        if !exited(child.id())? {
            return Ok(None);
        }
        let pid = Pid::from_raw(child.id().cast_signed());
        let cleanup = killpg(pid, Signal::SIGKILL);
        group.enabled = false;
        let status = child.wait()?;
        match cleanup {
            Ok(()) | Err(Errno::ESRCH) => {}
            // Darwin can return EPERM if the only member was our zombie.
            // Verify group absence after reap, never signal it again.
            Err(Errno::EPERM) if killpg(pid, None) == Err(Errno::ESRCH) => {}
            Err(error) => return Err(error.into()),
        }
        Ok(Some(status))
    }
}

#[allow(unsafe_code)]
fn exited(pid: u32) -> io::Result<bool> {
    // SAFETY: a zeroed siginfo_t is valid and WNOHANG may leave it unchanged.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: the output is writable, and WNOWAIT keeps the child waitable.
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            pid,
            &raw mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc == -1 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(info.si_pid == pid.cast_signed())
}

#[allow(unsafe_code)]
fn suppress_sigpipe(stream: &UnixStream) -> io::Result<()> {
    // A watcher startup failure must reach spawn as an error even when
    // Command has restored the default SIGPIPE disposition before exec.
    let enabled: libc::c_int = 1;
    let size = libc::socklen_t::try_from(size_of_val(&enabled)).map_err(io::Error::other)?;
    // SAFETY: stream owns a live socket, and enabled remains readable for size bytes.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&raw const enabled).cast(),
            size,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // The group guard has settled first. A failed spawn might have sent
        // only part of its request, so terminate the stream in either case.
        let _sent = self.control.write_all(b"D");
        let _closed = self.control.shutdown(Shutdown::Both);
        let until = std::time::Instant::now() + Duration::from_secs(1);
        while std::time::Instant::now() < until {
            if matches!(self.watcher.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _killed = self.watcher.kill();
        let _reaped = self.watcher.wait();
    }
}

#[allow(unsafe_code)]
fn prepare_child(command: &mut Command, channel: UnixStream) {
    let owner = nix::unistd::getpid().as_raw();
    let mut signals = nix::sys::signal::SigSet::empty();
    for (signal, _) in super::FORWARDED_SIGNALS {
        signals.add(signal);
    }
    // SAFETY: all allocation and descriptor setup precedes fork. Only
    // async-signal-safe session, signal, identity and fixed-size I/O calls
    // run in this child. The private channel is close-on-exec.
    unsafe {
        command.pre_exec(move || {
            let fd = channel.as_raw_fd();
            let pid = libc::setsid();
            if pid < 0
                || libc::sigprocmask(libc::SIG_UNBLOCK, signals.as_ref(), std::ptr::null_mut()) != 0
            {
                return Err(io::Error::last_os_error());
            }
            let request = [owner, pid];
            let mut answer = 0_u8;
            if libc::getppid() != owner
                || libc::write(fd, request.as_ptr().cast(), 8) != 8
                || libc::read(fd, (&raw mut answer).cast(), 1) != 1
                || answer != b'A'
                || libc::getppid() != owner
            {
                return Err(io::Error::from_raw_os_error(libc::ECANCELED));
            }
            Ok(())
        });
    }
}

#[allow(unsafe_code)]
fn identity(pid: i32) -> io::Result<libc::proc_bsdinfo> {
    let mut out = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = i32::try_from(size_of::<libc::proc_bsdinfo>()).map_err(io::Error::other)?;
    // SAFETY: the buffer is the SDK's complete process record. Only a
    // successful, full-length kernel result is read.
    let bytes = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            out.as_mut_ptr().cast(),
            size,
        )
    };
    if bytes != size {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: proc_pidinfo initialized the full buffer above.
    Ok(unsafe { out.assume_init() })
}

fn serve() -> io::Result<()> {
    let mut channel = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    channel.set_read_timeout(Some(LIMIT))?;
    channel.set_write_timeout(Some(LIMIT))?;
    let mut request = [0; 8];
    channel.read_exact(&mut request)?;
    let owner = i32::from_ne_bytes(request[..4].try_into().map_err(io::Error::other)?);
    let pid = i32::from_ne_bytes(request[4..].try_into().map_err(io::Error::other)?);
    if owner <= 1
        || pid <= 1
        || pid == owner
        || pid == nix::unistd::getpid().as_raw()
        || nix::unistd::getppid().as_raw() != owner
    {
        return Err(io::Error::other("invalid guardian parent"));
    }
    let initial = identity(pid)?;
    if initial.pbi_ppid != owner.cast_unsigned()
        || initial.pbi_pgid != pid.cast_unsigned()
        || initial.pbi_pid != pid.cast_unsigned()
        || initial.pbi_start_tvsec == 0
        || initial.pbi_uid != nix::unistd::Uid::effective().as_raw()
    {
        return Err(io::Error::other("invalid guardian sibling"));
    }
    channel.set_read_timeout(Some(Duration::from_millis(250)))?;
    channel.write_all(b"A")?;
    let mut response = [0; 1];
    while nix::unistd::getppid().as_raw() == owner {
        match channel.read(&mut response) {
            Ok(1) if response[0] == b'D' => return Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) => {}
            _ => break,
        }
    }
    // A disconnected controller is never permission to signal a replacement.
    let current = identity(pid)?;
    if current.pbi_pid == initial.pbi_pid
        && current.pbi_pgid == initial.pbi_pgid
        && current.pbi_start_tvsec == initial.pbi_start_tvsec
        && current.pbi_start_tvusec == initial.pbi_start_tvusec
    {
        nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        )?;
    }
    Ok(())
}

/// Internal watcher entry. It accepts a socket on stdin and no PID arguments.
pub fn watch() -> ExitCode {
    if serve().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
