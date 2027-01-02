//! Stop and resume the production reader during a split frame.
//! Linux observes the blocked syscall. Darwin observes the next read timeout.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
#[cfg(target_os = "macos")]
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
fn partial_header_read(pid: u32) -> bool {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .expect("child tasks")
        .filter_map(Result::ok)
        .filter_map(|task| std::fs::read_to_string(task.path().join("syscall")).ok())
        .any(|call| {
            let fields: Vec<_> = call.split_whitespace().collect();
            fields
                .first()
                .and_then(|number| number.parse::<i64>().ok())
                .is_some_and(|number| number == libc::SYS_read || number == libc::SYS_recvfrom)
                && fields.get(3) == Some(&"0x2")
        })
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn reader_socket(path: &std::path::Path) -> Option<UnixStream> {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    use std::os::unix::fs::FileTypeExt as _;

    // The test child owns no other connection to this private socket. Take a
    // duplicate before inspecting it, since the sender thread can close its FD.
    for entry in std::fs::read_dir("/dev/fd").ok()?.flatten() {
        let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        // SAFETY: fcntl checks the numeric descriptor and returns a fresh FD on success.
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if duplicate < 0 {
            continue;
        }
        // SAFETY: this file is the sole owner of the duplicate.
        let file = unsafe { std::fs::File::from_raw_fd(duplicate) };
        if !file
            .metadata()
            .is_ok_and(|meta| meta.file_type().is_socket())
        {
            continue;
        }
        let stream = UnixStream::from(OwnedFd::from(file));
        if stream
            .peer_addr()
            .is_ok_and(|peer| peer.as_pathname() == Some(path))
        {
            return Some(stream);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn observe_reader(path: &std::path::Path) -> std::io::Result<()> {
    let control = UnixDatagram::unbound()?;
    control.connect(path.with_extension("probe"))?;
    let deadline = Instant::now() + Duration::from_secs(8);
    let (reader, first) = loop {
        if let Some(reader) = reader_socket(path)
            && let Some(timeout) = reader.read_timeout()?
        {
            break (reader, timeout);
        }
        if Instant::now() >= deadline {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // Let the socket clock advance before releasing the first two bytes.
    // read_exact_until recomputes the timeout from one fixed deadline on
    // each read. A decrease proves retry preparation, not syscall entry.
    std::thread::sleep(Duration::from_millis(50));
    control.send(b"R")?;
    while reader.read_timeout()?.is_none_or(|next| next >= first) {
        if Instant::now() >= deadline {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    control.send(b"P")?;
    Ok(())
}

struct ReaderChild(std::process::Child);

impl Drop for ReaderChild {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _killed = self.0.kill();
            let _reaped = self.0.wait();
        }
    }
}

/// # Panics
/// Panics if the fixture cannot stop the reader and observe its stop.
fn stop_reader(child: &std::process::Child, deadline: Instant) -> nix::unistd::Pid {
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).expect("pid"));
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGSTOP).expect("stop mid-frame");
    loop {
        if matches!(
            nix::sys::wait::waitpid(
                pid,
                Some(nix::sys::wait::WaitPidFlag::WUNTRACED | nix::sys::wait::WaitPidFlag::WNOHANG)
            )
            .expect("observe stop"),
            nix::sys::wait::WaitStatus::Stopped(_, _)
        ) {
            break;
        }
        assert!(Instant::now() < deadline, "reader stop deadline");
        std::thread::sleep(Duration::from_millis(5));
    }
    pid
}

fn read_reply(socket: &std::path::Path) {
    #[cfg(target_os = "macos")]
    let observer = {
        let path = socket.to_owned();
        std::thread::spawn(move || observe_reader(&path))
    };
    let reply = superloop_lane::door::stub_call_stream(
        socket,
        &["door-attribution-probe".into()],
        std::io::empty(),
        std::io::sink(),
        std::io::sink(),
    )
    .expect("production reader completes split frame");
    #[cfg(target_os = "macos")]
    observer
        .join()
        .expect("reader observer")
        .expect("partial read");
    assert_eq!(reply["status"], 0);
}

/// # Panics
/// Panics only if fixture setup fails or the framed reader misses its observed signal contract.
/// ´test:integration:door-stub-retries-signal-interrupted-frame´
#[test]
fn door_stub_retries_signal_interrupted_frame() {
    if let Some(socket) = std::env::var_os("SUPERLOOP_DOOR_SIGNAL_CHILD") {
        read_reply(std::path::Path::new(&socket));
        return;
    }
    let root = tempfile::tempdir_in("/tmp").expect("small socket fixture");
    let socket = root.path().join("signal.sock");
    let listener = UnixListener::bind(&socket).expect("listener");
    listener.set_nonblocking(true).expect("bounded accept");
    #[cfg(target_os = "macos")]
    let control = UnixDatagram::bind(socket.with_extension("probe")).expect("observer socket");
    let mut reader = ReaderChild(
        Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "door_stub_retries_signal_interrupted_frame",
                "--nocapture",
            ])
            .env("SUPERLOOP_DOOR_SIGNAL_CHILD", &socket)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("child"),
    );
    let child = &mut reader.0;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut peer = loop {
        if let Ok((peer, _)) = listener.accept() {
            break peer;
        }
        assert!(Instant::now() < deadline, "signal fixture accept deadline");
        std::thread::sleep(Duration::from_millis(5));
    };
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut header = [0; 4];
    peer.read_exact(&mut header).expect("request header");
    let mut request = vec![0; u32::from_be_bytes(header) as usize];
    peer.read_exact(&mut request).expect("request body");
    let reply = serde_json::to_vec(&serde_json::json!({"schema":2,"type":"final",
        "status":0,"reason":"door-complete","ref_check":"not-applicable",
        "stdout_bytes":0,"stderr_bytes":0,"queue_state":"no-queue","queue_wall_seconds":null,
        "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0}))
    .expect("reply");
    let header = u32::try_from(reply.len())
        .expect("small frame")
        .to_be_bytes();
    #[cfg(target_os = "macos")]
    let expect_event = |expected| {
        control
            .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            .expect("observer timeout");
        let mut event = [0];
        assert_eq!(control.recv(&mut event).expect("reader event"), 1);
        assert_eq!(event[0], expected);
    };
    #[cfg(target_os = "macos")]
    expect_event(b'R');
    peer.write_all(&header[..2]).expect("partial frame");
    #[cfg(target_os = "macos")]
    expect_event(b'P');
    #[cfg(target_os = "linux")]
    while !partial_header_read(child.id()) {
        assert!(
            Instant::now() < deadline,
            "child did not block inside the partial header"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let pid = stop_reader(child, deadline);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGCONT)
        .expect("resume interrupted read");
    // Keep the child reap on the failure path too: an old reader exits on EINTR.
    let written = peer
        .write_all(&header[2..])
        .and_then(|()| peer.write_all(&reply));
    while child.try_wait().expect("child status").is_none() {
        if Instant::now() >= deadline {
            child.kill().expect("deadline kill");
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let status = child.wait().expect("reap child");
    let mut error = String::new();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut error)
        .expect("child diagnostic");
    assert!(status.success(), "{error}");
    written.expect("complete interrupted frame");
}
