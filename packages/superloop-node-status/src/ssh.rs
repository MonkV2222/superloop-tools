use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

pub fn name(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub fn home_path(relative: &str) -> io::Result<PathBuf> {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(relative))
        .ok_or_else(|| io::Error::other("HOME is required"))
}

pub fn milliseconds(variable: &str, default: u64, positive: bool) -> io::Result<Duration> {
    let value = match std::env::var(variable) {
        Ok(value) => value
            .parse::<u64>()
            .map_err(|_| io::Error::other(format!("invalid {variable}")))?,
        Err(std::env::VarError::NotPresent) => default,
        Err(_) => return Err(io::Error::other(format!("invalid {variable}"))),
    };
    if positive && value == 0 {
        return Err(io::Error::other(format!("invalid {variable}")));
    }
    Ok(Duration::from_millis(value))
}

fn matches(pattern: &[u8], value: &[u8]) -> bool {
    match pattern.split_first() {
        None => value.is_empty(),
        Some((b'*', rest)) => {
            matches(rest, value) || (!value.is_empty() && matches(pattern, &value[1..]))
        }
        Some((first, rest)) => value.split_first().is_some_and(|(next, tail)| {
            (*first == b'?' || first.eq_ignore_ascii_case(next)) && matches(rest, tail)
        }),
    }
}

fn declares(
    path: &Path,
    base: &Path,
    alias: &str,
    seen: &mut BTreeSet<PathBuf>,
) -> io::Result<bool> {
    if seen.len() > 64 {
        return Err(io::Error::other("too many SSH includes"));
    }
    if !seen.insert(path.to_path_buf()) {
        return Ok(false);
    }
    let source = match fs::read_to_string(path) {
        Ok(source) => source,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for line in source.lines() {
        let mut words = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let key = words.next().unwrap_or_default();
        if key.eq_ignore_ascii_case("host") {
            let patterns: Vec<_> = words.collect();
            let excluded = patterns.iter().any(|p| {
                p.strip_prefix('!')
                    .is_some_and(|p| matches(p.as_bytes(), alias.as_bytes()))
            });
            if !excluded
                && patterns.iter().any(|p| {
                    *p != "*" && !p.starts_with('!') && matches(p.as_bytes(), alias.as_bytes())
                })
            {
                return Ok(true);
            }
        } else if key.eq_ignore_ascii_case("include") {
            for raw in words {
                let include = if let Some(rest) = raw.strip_prefix("~/") {
                    home_path(rest)?
                } else {
                    PathBuf::from(raw)
                };
                let include = if include.is_absolute() {
                    include
                } else {
                    base.join(include)
                };
                let parent = include
                    .parent()
                    .ok_or_else(|| io::Error::other("SSH include parent"))?;
                let pattern = include
                    .file_name()
                    .and_then(|p| p.to_str())
                    .unwrap_or_default();
                if pattern.contains(['*', '?']) {
                    let entries = match fs::read_dir(parent) {
                        Ok(entries) => entries,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(error),
                    };
                    for entry in entries {
                        let entry = entry?;
                        if matches(pattern.as_bytes(), entry.file_name().as_encoded_bytes())
                            && declares(&entry.path(), base, alias, seen)?
                        {
                            return Ok(true);
                        }
                    }
                } else if declares(&include, base, alias, seen)? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

pub struct Transport {
    config: PathBuf,
    keys: PathBuf,
}

impl Transport {
    pub fn new(config: Option<PathBuf>, keys: PathBuf, aliases: &[String]) -> io::Result<Self> {
        let config = config
            .map_or_else(|| home_path(".ssh/config"), Ok)
            .map_err(|error| io::Error::other(format!("configuration SSH config: {error}")))?;
        let metadata = fs::metadata(&keys).map_err(|error| {
            io::Error::other(format!(
                "configuration known-hosts=\"{}\": {error}",
                keys.to_string_lossy().escape_debug()
            ))
        })?;
        if !keys.is_absolute() || !metadata.is_file() {
            return Err(io::Error::other(format!(
                "configuration known-hosts=\"{}\": expected an absolute regular file",
                keys.to_string_lossy().escape_debug()
            )));
        }
        let base = config
            .parent()
            .ok_or_else(|| io::Error::other("SSH config parent"))?;
        for alias in aliases {
            let declared =
                declares(&config, base, alias, &mut BTreeSet::new()).map_err(|error| {
                    io::Error::other(format!(
                        "configuration alias={alias} ssh_config=\"{}\": {error}",
                        config.to_string_lossy().escape_debug()
                    ))
                })?;
            if !name(alias) || !declared {
                return Err(io::Error::other(format!(
                    "configuration alias={alias} ssh_config=\"{}\": unknown or invalid SSH alias",
                    config.to_string_lossy().escape_debug()
                )));
            }
        }
        Ok(Self { config, keys })
    }

    fn command(&self, alias: &str) -> Command {
        let mut command = Command::new("ssh");
        command.arg("-F").arg(&self.config);
        for option in [
            "ConnectTimeout=5",
            "ServerAliveInterval=5",
            "ServerAliveCountMax=1",
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "UpdateHostKeys=no",
            "GlobalKnownHostsFile=/dev/null",
            "VerifyHostKeyDNS=no",
            "KnownHostsCommand=none",
            "PermitLocalCommand=no",
            "ControlMaster=no",
            "ControlPath=none",
            "ControlPersist=no",
        ] {
            command.arg("-o").arg(option);
        }
        command
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", self.keys.display()))
            .arg(alias);
        command
    }

    // None means the native deadline elapsed. Never invent an SSH exit code.
    #[cfg(not(target_os = "macos"))]
    pub fn read(&self, alias: &str, remote: &str, limit: Duration) -> io::Result<Option<Output>> {
        let ssh = self.command(alias);
        Command::new("timeout")
            .args(["--foreground", "--kill-after=1s"])
            .arg(format!("{}s", limit.as_secs_f64().max(0.001)))
            .arg(ssh.get_program())
            .args(ssh.get_args())
            .arg(remote)
            .stdin(Stdio::null())
            .output()
            .map(Some)
    }

    #[cfg(target_os = "macos")]
    pub fn read(&self, alias: &str, remote: &str, limit: Duration) -> io::Result<Option<Output>> {
        let started = std::time::Instant::now();
        let mut child = self
            .command(alias)
            .arg(remote)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let result = darwin::capture(&mut child, started, limit);
        match result {
            Ok(Some(output)) => Ok(Some(output)),
            Ok(None) => {
                darwin::expire(&mut child)?;
                Ok(None)
            }
            Err(error) => {
                let _kill = child.kill();
                let _reap = child.wait();
                Err(error)
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod darwin {
    use std::io::{self, Read};
    use std::os::fd::AsFd;
    use std::process::{Child, Output};
    use std::time::{Duration, Instant};

    use nix::errno::Errno;
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    const POLL: Duration = Duration::from_millis(5);

    fn nonblocking<P: AsFd>(pipe: Option<P>) -> io::Result<P> {
        let pipe = pipe.ok_or_else(|| io::Error::other("SSH output pipe missing"))?;
        let flags = OFlag::from_bits_retain(fcntl(&pipe, FcntlArg::F_GETFL)?);
        fcntl(&pipe, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        Ok(pipe)
    }

    // One chunk per pipe per turn keeps both streams and the clock serviced
    // even if a peer never stops writing.
    fn drain(pipe: &mut impl Read, bytes: &mut Vec<u8>) -> io::Result<Option<usize>> {
        let mut buffer = [0; 8192];
        match pipe.read(&mut buffer) {
            Ok(count) => {
                bytes.extend_from_slice(&buffer[..count]);
                Ok(Some(count))
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn capture(
        child: &mut Child,
        started: Instant,
        limit: Duration,
    ) -> io::Result<Option<Output>> {
        let mut out = nonblocking(child.stdout.take())?;
        let mut err = nonblocking(child.stderr.take())?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        while started.elapsed() < limit {
            let out_count = drain(&mut out, &mut stdout)?;
            let err_count = drain(&mut err, &mut stderr)?;
            if out_count == Some(0)
                && err_count == Some(0)
                && let Some(status) = child.try_wait()?
            {
                return Ok(Some(Output {
                    status,
                    stdout,
                    stderr,
                }));
            }
            if out_count.unwrap_or_default() == 0 && err_count.unwrap_or_default() == 0 {
                std::thread::sleep(POLL.min(limit.saturating_sub(started.elapsed())));
            }
        }
        Ok(None)
    }

    // Match timeout --foreground --kill-after=1s. Signal only our direct
    // child, whose unreaped PID remains reserved. Never wait for proxy EOF.
    pub(super) fn expire(child: &mut Child) -> io::Result<()> {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        let pid = Pid::from_raw(i32::try_from(child.id()).map_err(io::Error::other)?);
        match kill(pid, Signal::SIGTERM) {
            Ok(()) | Err(Errno::ESRCH) => {}
            Err(error) => {
                let _kill = child.kill();
                let _reap = child.wait();
                return Err(error.into());
            }
        }
        let started = Instant::now();
        let grace = Duration::from_secs(1);
        while started.elapsed() < grace {
            if child.try_wait()?.is_some() {
                return Ok(());
            }
            std::thread::sleep(POLL.min(grace.saturating_sub(started.elapsed())));
        }
        child.kill()?;
        child.wait()?;
        Ok(())
    }

    /// ´test:unit:darwin-transport-kills-and-reaps-term-resistant-child-after-grace´
    #[test]
    fn darwin_transport_kills_and_reaps_term_resistant_child_after_grace() {
        use std::os::unix::process::ExitStatusExt as _;
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; printf x; exec /bin/sleep 15"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("local fixture starts");
        let mut ready = [0];
        child
            .stdout
            .as_mut()
            .expect("ready pipe")
            .read_exact(&mut ready)
            .expect("TERM ignored");
        assert_eq!(ready, *b"x");
        let before = Instant::now();
        let budget = Duration::from_millis(17);
        assert!(capture(&mut child, before, budget).expect("read").is_none());
        assert!(before.elapsed() >= budget);
        let stopping = Instant::now();
        expire(&mut child).expect("bounded termination");
        assert!(stopping.elapsed() >= Duration::from_secs(1));
        assert_eq!(
            child.wait().expect("reaped child").signal(),
            Some(libc::SIGKILL)
        );
    }
}
