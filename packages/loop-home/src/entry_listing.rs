use std::env;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;

const DEADLINE: Duration = Duration::from_secs(5);

fn entry(home: &Path) -> PathBuf {
    let deployed = home.join(".local/bin/superloop");
    if !matches!(fs::metadata(&deployed), Err(error) if error.kind() == io::ErrorKind::NotFound) {
        return deployed;
    }
    env::var_os("PATH")
        .into_iter()
        .flat_map(|paths| env::split_paths(&paths).collect::<Vec<_>>())
        .map(|directory| directory.join("superloop"))
        .find(|path| {
            fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .unwrap_or(deployed)
}

/// Inspect inbox presence through an ordinary shell under the public loop entry.
///
/// # Errors
/// Returns a named failure when the entry cannot run or complete its listing.
pub fn run(home: &Path, loop_name: &str, inbox: &Path) -> Result<Output, String> {
    let path = entry(home);

    // Inherit the hook's cwd. A distinct process group contains the entry chain.
    let mut command = Command::new(&path);
    command
        .args(["enter", loop_name, "--", "/bin/sh", "-c",
            "[ -d \"$1\" ] && [ -r \"$1\" ] && [ -x \"$1\" ] || { printf 'unavailable\\n'; exit; }; for entry in \"$1\"/* \"$1\"/.[!.]* \"$1\"/..?*; do if [ -e \"$entry\" ] || [ -L \"$entry\" ]; then printf '1\\n'; exit; fi; done",
            "mail-notice"])
        .arg(inbox);
    bounded(command, &path, loop_name, DEADLINE, 8192)
}

/// Start the sibling host-list command under the existing bounded reader.
///
/// # Errors
/// Returns entry, timeout and capture failures for the adapter's unknown line.
pub fn wait_summary(home: &Path, loop_name: &str) -> Result<Output, String> {
    let lane = entry(home).with_file_name("superloop-lane");
    let mut command = Command::new(&lane);
    command.args(["waits", loop_name, "--summary"]);
    bounded(command, &lane, loop_name, DEADLINE, 8192)
}

/// Ask once on the host. A fresh process gives each look independent evidence.
///
/// # Errors
/// Returns the launch, exit, time or output failure of this look.
pub fn wait_look(lane: &Path, owner: &str, bridge: bool) -> Result<Vec<u8>, String> {
    let mut command = if bridge {
        let mut portal = Command::new("flatpak-spawn");
        portal.arg("--host");
        if let Some(registry) = env::var_os("ENTER_LOOP_REGISTRY") {
            let mut assignment = std::ffi::OsString::from("--env=ENTER_LOOP_REGISTRY=");
            assignment.push(registry);
            portal.arg(assignment);
        }
        portal.arg(lane);
        portal
    } else {
        Command::new(lane)
    };
    command.args(["_wait-look", owner]);
    let program = PathBuf::from(command.get_program());
    bounded(command, &program, owner, Duration::from_secs(30), 1_048_576).map(|out| out.stdout)
}

fn bounded(
    mut command: Command,
    path: &Path,
    loop_name: &str,
    limit: Duration,
    cap: usize,
) -> Result<Output, String> {
    let started = Instant::now();
    let mut child = command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("entry unavailable: {}: {error}", path.display()))?;
    let result = collect(&mut child, started, limit, cap);
    if result.is_err() {
        let _killed = killpg(Pid::from_raw(child.id().cast_signed()), Signal::SIGKILL);
        let _reaped = child.wait();
    }
    let output = result.map_err(|error| format!("{error}; entry={}", path.display()))?;
    if !output.status.success() {
        return Err(format!(
            "follower failed loop={loop_name} entry={} status={} detail={}",
            path.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output)
}

fn collect(
    child: &mut Child,
    started: Instant,
    limit: Duration,
    cap: usize,
) -> Result<Output, String> {
    let mut stdout = child.stdout.take().ok_or("listing stdout unavailable")?;
    let mut stderr = child.stderr.take().ok_or("listing stderr unavailable")?;
    for result in [
        fcntl(&stdout, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)),
        fcntl(&stderr, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)),
    ] {
        result.map_err(|error| format!("listing pipe failed: {error}"))?;
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut out_done = false;
    let mut err_done = false;
    loop {
        if started.elapsed() >= limit {
            return Err(if limit == DEADLINE {
                "listing timed out after 5 s".into()
            } else {
                format!("host did not answer in {} s", limit.as_secs())
            });
        }
        let previous = out.len() + err.len();
        out_done |= read_chunk(&mut stdout, &mut out, cap)?;
        err_done |= read_chunk(&mut stderr, &mut err, 8192)?;
        if out_done && err_done {
            if let Some(status) = child
                .try_wait()
                .map_err(|error| format!("listing wait failed: {error}"))?
            {
                return Ok(Output {
                    status,
                    stdout: out,
                    stderr: err,
                });
            }
            thread::sleep(Duration::from_millis(10));
        } else if previous == out.len() + err.len() {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn read_chunk(reader: &mut impl Read, bytes: &mut Vec<u8>, cap: usize) -> Result<bool, String> {
    let mut buffer = [0; 8192];
    match reader.read(&mut buffer) {
        Ok(0) => Ok(true),
        Ok(size) => {
            if bytes.len() + size > cap {
                return Err("inbox presence output exceeds its bound".into());
            }
            bytes.extend_from_slice(&buffer[..size]);
            Ok(false)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(format!("listing pipe failed: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::wait::waitpid;

    /// When a listing lacks an output pipe, the caller learns which stream is missing.
    ///
    /// ´claim:loophome:listing-refuses-unavailable-child-pipes´
    /// ´test:unit:letters-listing-refuses-unavailable-child-pipes´
    #[test]
    fn letters_listing_refuses_unavailable_child_pipes() {
        for missing_stdout in [true, false] {
            let mut command = Command::new("/bin/true");
            command.stderr(Stdio::null());
            if !missing_stdout {
                command.stdout(Stdio::piped());
            }
            let mut child = command.spawn().expect("child");
            let error =
                collect(&mut child, Instant::now(), DEADLINE, 8192).expect_err("missing pipe");
            child.wait().expect("reap child");
            assert_eq!(
                error,
                if missing_stdout {
                    "listing stdout unavailable"
                } else {
                    "listing stderr unavailable"
                }
            );
        }
    }

    /// An interrupted read or an empty nonblocking pipe can wait for more data, while a broken pipe reports the cause and adds no bytes.
    ///
    /// ´claim:loophome:listing-names-pipe-errors-and-waits-for-retryable-reads´
    /// ´test:unit:letters-listing-pipe-read-errors-are-named-and-retryable-reads-wait´
    #[test]
    fn letters_listing_pipe_read_errors_are_named_and_retryable_reads_wait() {
        struct FailedRead(io::ErrorKind);
        impl Read for FailedRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "fixture pipe"))
            }
        }
        let mut bytes = Vec::new();
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted] {
            assert!(!read_chunk(&mut FailedRead(kind), &mut bytes, 8192).expect("retry"));
        }
        let error = read_chunk(&mut FailedRead(io::ErrorKind::BrokenPipe), &mut bytes, 8192)
            .expect_err("pipe failure");
        assert_eq!(error, "listing pipe failed: fixture pipe");
        assert_eq!(bytes, [] as [u8; 0]);
    }

    /// If someone else has already collected the listing process, the diagnostic identifies the failed wait.
    ///
    /// ´claim:loophome:listing-names-child-wait-failure´
    /// ´test:unit:letters-listing-child-wait-failure-is-named´
    #[test]
    fn letters_listing_child_wait_failure_is_named() {
        let mut child = Command::new("/bin/true")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("child");
        waitpid(Pid::from_raw(child.id().cast_signed()), None).expect("external reap");
        let error =
            collect(&mut child, Instant::now(), DEADLINE, 8192).expect_err("already reaped");
        assert!(error.starts_with("listing wait failed:"));
    }
}
