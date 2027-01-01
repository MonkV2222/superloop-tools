//! Executable selectors transported by the trusted entry to a driver.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use sha2::{Digest as _, Sha256};

fn required(name: &str, setting: &str) -> Result<Value, String> {
    let source = std::env::var(name).map_err(|_| format!("missing {setting}: {name} is absent"))?;
    if source.len() > 65_536 {
        return Err(format!("{setting}: {name} exceeds 65536 bytes"));
    }
    serde_json::from_str(&source).map_err(|error| format!("{setting}: {name}: {error}"))
}

fn argv(value: &Value, name: &str) -> Result<Vec<String>, String> {
    let words = value
        .as_array()
        .ok_or_else(|| format!("missing {name} argument array"))?;
    let words = words
        .iter()
        .map(|word| {
            word.as_str()
                .filter(|word| !word.contains('\0'))
                .map(str::to_owned)
                .ok_or_else(|| format!("{name} has an invalid argument"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if words
        .first()
        .is_none_or(|program| !Path::new(program).is_absolute())
    {
        return Err(format!("{name} requires an absolute executable"));
    }
    Ok(words)
}

fn host_portal_argument(words: &[String]) -> Option<usize> {
    let mut index = 0;
    if Path::new(words.first()?).file_name()? == "env" {
        index += 1;
        while words.get(index).is_some_and(|word| word.contains('=')) {
            index += 1;
        }
    }
    (Path::new(words.get(index)?).file_name()? == "flatpak-spawn"
        && words.get(index + 1).is_some_and(|word| word == "--host"))
    .then_some(index + 2)
}

fn priority_words(mut words: Vec<String>, target: i32, marker: Option<&str>) -> Vec<String> {
    if let Some(index) = host_portal_argument(&words) {
        let mut environment = vec![format!("--env=SUPERLOOP_NICE_TARGET={target}")];
        if let Some(marker) = marker {
            environment.push(format!("--env=HOST_NICENESS_CHAIN={marker}"));
        }
        words.splice(index..index, environment);
    }
    words
}

/// A client launch that only the lifecycle can unwrap and spawn.
/// Backends may supply protocol arguments and environment edits.
pub struct Prepared(pub(crate) Command);

impl Prepared {
    /// Seal an already checked launcher or runtime transport.
    #[must_use]
    pub const fn wrap(command: Command) -> Self {
        Self(command)
    }

    /// Append one protocol argument.
    pub fn arg(&mut self, value: impl AsRef<std::ffi::OsStr>) -> &mut Self {
        self.0.arg(value);
        self
    }

    /// Append protocol arguments in order.
    pub fn args<I, S>(&mut self, values: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.0.args(values);
        self
    }

    /// Set the working directory.
    pub fn current_dir(&mut self, dir: impl AsRef<Path>) -> &mut Self {
        self.0.current_dir(dir);
        self
    }

    /// Supply a client setting.
    pub fn env(
        &mut self,
        key: impl AsRef<std::ffi::OsStr>,
        value: impl AsRef<std::ffi::OsStr>,
    ) -> &mut Self {
        self.0.env(key, value);
        self
    }

    /// Remove an inherited setting.
    pub fn env_remove(&mut self, key: impl AsRef<std::ffi::OsStr>) {
        self.0.env_remove(key);
    }

    /// Name the selected executable for pinning and evidence.
    #[must_use]
    pub fn program(&self) -> &std::ffi::OsStr {
        self.0.get_program()
    }

    /// A descriptor mount needs the executable itself without a wrapper.
    #[must_use]
    pub fn is_direct(&self) -> bool {
        self.0.get_args().next().is_none()
    }

    /// Identify an explicit staging selector in the protected vector.
    #[must_use]
    pub fn host_view(&self) -> bool {
        self.0.get_args().any(|arg| arg == "--superloop-host-view")
    }

    /// Accept only the staging selector, never vendor overrides.
    #[must_use]
    pub fn view_only(&self) -> bool {
        self.0
            .get_args()
            .eq([std::ffi::OsStr::new("--superloop-host-view")])
    }

    /// Transport explicit assignments into the isolated launcher.
    pub fn copy_environment(&self, target: &mut Command) {
        for (key, value) in self.0.get_envs() {
            if let Some(value) = value {
                target.env(key, value);
            }
        }
    }

    /// Start a status probe in a private session with no input.
    ///
    /// # Errors
    /// Returns the launch error before any protocol exchange.
    pub fn spawn_probe(mut self, capture: bool) -> std::io::Result<std::process::Child> {
        use std::process::Stdio;

        self.0
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(if capture {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        crate::private_session(&mut self.0);
        self.0.spawn()
    }

    /// Complete the existing custody entry after its pinned helper checks.
    pub fn append_entry_arguments(&self, target: &mut Command) {
        for (name, value) in self.0.get_envs() {
            if let Some(value) = value {
                let mut assignment = name.to_os_string();
                assignment.push("=");
                assignment.push(value);
                target.arg(assignment);
            }
        }
        target.arg(self.program()).args(self.0.get_args());
    }
}

/// Resolve the configured backend without a search path or home-derived default.
///
/// # Errors
///
/// Names the missing or malformed selector before a driver allocates run state.
pub fn prepare(backend: &str) -> Result<Prepared, String> {
    command(backend).map(Prepared)
}

fn command(backend: &str) -> Result<Command, String> {
    let configured = required("LANE_BACKEND_ARGV", "backend_argv")?;
    let mut words = argv(&configured[backend], &format!("backend_argv.{backend}"))?;
    let target = superloop_cli_common::host_priority::current_niceness().ok();
    let marker = superloop_cli_common::host_priority::inherited_marker();
    if let Some(target) = target {
        words = priority_words(words, target, marker.as_deref());
    }
    let mut command = Command::new(&words[0]);
    command.args(&words[1..]);
    command.env_remove("SUPERLOOP_NICE_TARGET");
    if let Some(target) = target {
        command.env("SUPERLOOP_NICE_TARGET", target.to_string());
    }
    Ok(command)
}

/// Validate the entry's transported settings and retain their source evidence.
///
/// # Errors
///
/// Refuses absent selectors, missing source evidence, or disagreeing values.
pub fn evidence(backend: &str) -> Result<Value, String> {
    let driver = required("LANE_DRIVER_ARGV", "driver_argv")?;
    argv(&driver, "driver_argv")?;
    let backends = required("LANE_BACKEND_ARGV", "backend_argv")?;
    let selected = argv(&backends[backend], &format!("backend_argv.{backend}"))?;
    let source = required("LANE_SETTINGS_EVIDENCE", "workers settings evidence")?;
    if source["path"]
        .as_str()
        .is_none_or(|path| !Path::new(path).is_absolute())
        || source["driver_argv"] != driver
        || source["backend_argv"] != backends
    {
        return Err("workers settings evidence differs from driver_argv or backend_argv".into());
    }
    if let Some(host_path) = source.get("host_settings_path")
        && host_path
            .as_str()
            .is_none_or(|path| !Path::new(path).is_absolute())
    {
        return Err("workers settings evidence host_settings_path must be an absolute path".into());
    }
    Ok(serde_json::json!({"backend": backend, "program": selected[0], "settings": source}))
}

pub(crate) fn token(text: &str) -> String {
    let mut output = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"/._-:".contains(&byte) {
            output.push(char::from(byte));
        } else {
            let _written = write!(output, "%{byte:02X}");
        }
    }
    output
}

pub(crate) fn annotate(report: &mut Vec<u8>, evidence: &Value) {
    let Some(program) = evidence["program"].as_str() else {
        return;
    };
    let Some(path) = evidence["settings"]["path"].as_str() else {
        return;
    };
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(evidence["settings"].to_string().as_bytes()) {
        let _written = write!(digest, "{byte:02x}");
    }
    if report.last() == Some(&b'\n') {
        report.pop();
    }
    if let Some(route @ ("view" | "legacy")) = evidence["codex_route"].as_str() {
        let _written = write!(report, " codex_route={route}");
    }
    let _written = writeln!(
        report,
        " backend_program={} settings={} settings_sha256={digest}",
        token(program),
        token(path)
    );
}

#[cfg(test)]
mod tests {
    use super::priority_words;

    /// The portal command puts the priority target and its history in two environment arguments after the host switch, while the direct command keeps its original arguments.
    ///
    /// ´claim:lanelifecycle:backend-priority-target-crosses-portal-with-marker´
    /// ´test:unit:backend-priority-target-crosses-portal-with-marker´
    #[test]
    fn backend_priority_target_crosses_portal_with_marker() {
        let direct = vec!["/usr/bin/superloop-runtime".into(), "exec".into()];
        assert_eq!(
            priority_words(direct.clone(), 10, Some("1:alpha:10")),
            direct
        );
        let portal = vec![
            "/usr/bin/env".into(),
            "CLAUDE_TOOLBOX=agents".into(),
            "/usr/bin/flatpak-spawn".into(),
            "--host".into(),
            "--env=CLAUDE_TOOLBOX=agents".into(),
            "/usr/bin/superloop-runtime".into(),
            "run-toolbox".into(),
        ];
        assert_eq!(
            priority_words(portal, 10, Some("1:alpha:10")),
            [
                "/usr/bin/env",
                "CLAUDE_TOOLBOX=agents",
                "/usr/bin/flatpak-spawn",
                "--host",
                "--env=SUPERLOOP_NICE_TARGET=10",
                "--env=HOST_NICENESS_CHAIN=1:alpha:10",
                "--env=CLAUDE_TOOLBOX=agents",
                "/usr/bin/superloop-runtime",
                "run-toolbox",
            ]
        );
    }
}
