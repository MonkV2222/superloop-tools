#![doc = include_str!("README.md")]

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;

pub use lane_lifecycle::Backend;
pub use lane_lifecycle::{
    BudgetMonitor, ClockSample, Config, ContextUse, DEFAULT_POOL_THRESHOLD, LaneResult,
    MonitorDecision, RUNAWAY_MULTIPLIER, RateLimitRejection, RateLimitState, STALL_WINDOW_SECONDS,
    SUSPEND_GAP_THRESHOLD_SECONDS, SuspendDetector, TerminalResult, UsageError, Verdict,
    fallback_report, fallback_result, internal_diagnostic, publication_diagnostic, publish,
    read_prompt, runtime_diagnostic, usage_diagnostic,
};
use lane_lifecycle::{
    contains_pair, json_strings, last_complete_line, object_value, top_level_has_key,
    top_level_string_value, top_level_u64_value, value_after_key,
};

mod view;

/// Codex CLI command and event-stream backend.
#[derive(Debug, Default)]
pub struct CodexBackend {
    proof: std::sync::Mutex<Option<super::launcher::Proof>>,
}

fn admission_evidence(admission: &crate::credential::HostAccessAdmission) -> serde_json::Value {
    serde_json::json!({
        "schema": 1,
        "member": admission.member,
        "issued_unix": admission.issue,
        "expires_unix": admission.expires,
        "issued_utc": lane_lifecycle::iso8601_utc(admission.issue),
        "expires_utc": lane_lifecycle::iso8601_utc(admission.expires),
    })
}

fn managed_codex_config(codex_home: &Path) -> Option<&Path> {
    let config = codex_home.parent()?;
    if codex_home.file_name()? != "codex"
        || config.parent()?.file_name()? != "loops"
        || config.parent()?.parent()?.file_name()? != ".config"
    {
        return None;
    }
    Some(config)
}

fn check_assigned_registry(codex_home: &Path, run_dir: &Path, owner: &Path) -> Result<(), String> {
    let runs = run_dir
        .parent()
        .ok_or("sign-in-unavailable: runs root is absent")?;
    match super::registered_priority_loop(owner, runs) {
        Ok(name) if owner.join(".config/loops").join(&name).join("codex") != codex_home => {
            Err("sign-in-unavailable: CODEX_HOME is not this registered loop's home. This attempt was not started. Tell operations through its inbox; do not log in here. Keep the thread and resume it after operations answers.".into())
        }
        Err("registry unreadable") => Err("sign-in-unavailable: registry cannot be read for this assigned loop. This attempt was not started. Tell operations through its inbox; do not log in here. Keep the thread and resume it after operations answers.".into()),
        Err("multiple matching registry rows") => Err("sign-in-unavailable: more than one registry loop claims this runs root. This attempt was not started. Tell operations through its inbox to repair the registry; do not log in here. Keep the thread and resume it after operations answers.".into()),
        _ => Ok(()),
    }
}

fn shared_home_required(config: &Path) -> Result<bool, String> {
    let receipt = fs::symlink_metadata(config.join("lanes/codex/auth.member.json")).is_ok();
    let assignment = crate::credential::codex_assignment(config).map_err(|_| {
        "sign-in-unavailable: settings beside a shared Codex receipt cannot be read. This attempt was not started; tell operations through its monitored inbox to repair workers.toml, then resume the thread".to_owned()
    })?;
    if receipt && assignment.is_none() {
        return Err("sign-in-unavailable: a shared Codex receipt remains after this loop's assignment ended. This attempt was not started; tell operations through its monitored inbox to finish the return, then resume the thread".into());
    }
    Ok(assignment.is_some())
}

fn provider_auth_error(events: &[u8]) -> bool {
    events.split(|byte| *byte == b'\n').any(|line| {
        let Ok(event) = serde_json::from_slice::<serde_json::Value>(line) else {
            return false;
        };
        if event["type"] != "error" && event["type"] != "turn.failed" {
            return false;
        }
        let message = event["error"]["message"]
            .as_str()
            .or_else(|| event["message"].as_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        [
            "401 unauthorized",
            "authentication failed",
            "session has expired",
            "sign in again",
        ]
        .iter()
        .any(|phrase| message.contains(phrase))
    })
}

// This runs on every command construction, including capacity retries.
fn host_projection(
    codex_home: &Path,
    run_dir: &Path,
    budget: u64,
) -> Result<Option<Vec<u8>>, String> {
    let own_config = managed_codex_config(codex_home);
    let registered_config = std::env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|owner| {
            let runs = run_dir.parent()?;
            super::registered_priority_loop(&owner, runs)
                .ok()
                .map(|name| owner.join(".config/loops").join(name))
        });
    let registered_shared = registered_config
        .as_deref()
        .map(shared_home_required)
        .transpose()?
        .unwrap_or(false);
    let own_shared = own_config
        .map(shared_home_required)
        .transpose()?
        .unwrap_or(false);
    if registered_shared || own_shared {
        let selected_config = registered_config.as_deref().or(own_config);
        let owner = selected_config
            .and_then(|config| config.ancestors().nth(3))
            .ok_or("sign-in-unavailable: managed owner home is absent")?;
        check_assigned_registry(codex_home, run_dir, owner)?;
        let admission = crate::credential::admit_host_access(codex_home, budget)
            .map_err(|error| error.line())?
            .ok_or(
                "sign-in-unavailable: assignment changed during admission; resume after repair",
            )?;
        let evidence = admission_evidence(&admission);
        let bytes =
            serde_json::to_vec(&evidence).map_err(|_| "codex-access-evidence: encoding failed")?;
        // This replaces the last attempt. A per-attempt history would retain
        // earlier admissions but needs matching resume rollback and archival.
        fs::write(run_dir.join("codex-access-admission.json"), bytes)
            .map_err(|_| "codex-access-evidence: record cannot be written")?;
        if let Some(warning) = admission.warning {
            writeln!(std::io::stderr().lock(), "codex-lane: {warning}")
                .map_err(|_| "codex-access-warning: diagnostic cannot be written")?;
        }
        return Ok(Some(admission.projection));
    }
    Ok(None)
}

fn same_home(first: &Path, second: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    first == second
        || fs::metadata(first).is_ok_and(|a| {
            fs::metadata(second).is_ok_and(|b| (a.dev(), a.ino()) == (b.dev(), b.ino()))
        })
}

pub(crate) fn loop_places(
    owner: &Path,
    runs: Option<&Path>,
    home: &Path,
) -> (Option<String>, Vec<PathBuf>) {
    let source = std::env::var_os("ENTER_LOOP_REGISTRY");
    let index = loop_home::registry_path(source.as_deref(), owner);
    let Ok(table) = loop_home::load_registry(&index) else {
        return (None, Vec::new());
    };
    let rows = table.rows(owner);
    let name = runs
        .and_then(|path| table.matching_runs_root(owner, path).ok())
        .or_else(|| {
            rows.iter()
                .find(|row| same_home(&crate::signin_home::lane_home(owner, &row.name), home))
                .map(|row| row.name.clone())
        });
    let mut foreign = Vec::new();
    for row in rows {
        if Some(row.name.as_str()) != name.as_deref() {
            if let Some(custom) = table.runs_root(&row.name) {
                foreign.push(custom.to_owned());
            }
            foreign.extend([
                row.launch,
                row.home,
                owner.join(".config/loops").join(&row.name),
                owner.join(".cache/loops").join(&row.name),
            ]);
        }
    }
    let physical = foreign
        .iter()
        .filter_map(|path| resolved_root(path).ok())
        .collect::<Vec<_>>();
    foreign.extend(physical);
    (name, foreign)
}

pub(crate) fn classify(
    owner: &Path,
    home: &Path,
    places: &(Option<String>, Vec<PathBuf>),
    path: &Path,
) -> Result<loop_home::worker_view::Grant, String> {
    let (name, foreign) = places;
    let kind = loop_home::worker_view::session_grant(owner, name.as_deref(), path, foreign);
    if !owner.starts_with(path)
        && (home.starts_with(path) || path.starts_with(home))
        && !matches!(kind, Err("other-loop" | "traversal" | "relative"))
    {
        return Err("bound-roots-config-client".into());
    }
    kind.map_err(|reason| format!("bound-roots-config-{reason}"))
}

// A removed checkout can still have a redirected parent.
pub(crate) fn resolved_root(path: &Path) -> Result<PathBuf, String> {
    for parent in path.ancestors() {
        match parent.canonicalize() {
            Ok(base) if path == parent => return Ok(base),
            Ok(base) => {
                let tail = path
                    .strip_prefix(parent)
                    .map_err(|_| "bound-roots-config-resolve")?;
                return Ok(base.join(tail));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if parent.symlink_metadata().is_ok() {
                    return Err("bound-roots-config-dangling".into());
                }
            }
            Err(_) => return Err("bound-roots-config-resolve".into()),
        }
    }
    Err("bound-roots-config-resolve".into())
}

// Dispatch selects the loop. A session can retain many earlier lane grants.
fn session_grants(
    home: &Path,
    run_dir: &Path,
    roots: &mut std::collections::BTreeSet<String>,
) -> Result<(), String> {
    let grants = crate::signin_home::codex_roots(home)?;
    if grants.is_empty() {
        return Ok(());
    }
    let owner = crate::caller_home().map_err(|_| "bound-roots-config-account")?;
    let runs = run_dir.parent().ok_or("bound-roots-config-runs")?;
    for (path, result) in assess_grants(&owner, home, Some(runs), grants)? {
        let (target, _) = result?;
        for entry in [target, path.ok_or("bound-roots-config-shape")?] {
            roots.insert(
                entry
                    .into_os_string()
                    .into_string()
                    .map_err(|_| "bound-roots-config-encoding")?,
            );
        }
    }
    Ok(())
}

type Assessment = (Option<PathBuf>, Result<(PathBuf, bool), String>);

pub(crate) fn assess_grants(
    owner: &Path,
    home: &Path,
    runs: Option<&Path>,
    grants: Vec<Option<PathBuf>>,
) -> Result<Vec<Assessment>, String> {
    use loop_home::worker_view::Grant;

    let places = loop_places(owner, runs, home);
    let account = owner
        .canonicalize()
        .map_err(|_| "bound-roots-config-account")?;
    let client = home
        .canonicalize()
        .map_err(|_| "bound-roots-config-client")?;
    let assess = |path: &Path| -> Result<(PathBuf, bool), String> {
        let kind = classify(owner, home, &places, path)?;
        let target = resolved_root(path)?;
        let physical = classify(&account, &client, &places, &target)?;
        target.to_str().ok_or("bound-roots-config-encoding")?;
        let cleanup = kind == Grant::Retained
            || physical == Grant::Retained
            || !target
                .try_exists()
                .map_err(|_| "bound-roots-config-resolve")?;
        Ok((target, cleanup))
    };
    Ok(grants
        .into_iter()
        .map(|path| {
            let result = path
                .as_deref()
                .map_or_else(|| Err("bound-roots-config-shape".into()), assess);
            (path, result)
        })
        .collect())
}

fn record_bound_roots(
    config: &Config,
    run_dir: &Path,
    home: &Path,
    dispatch: Option<Vec<PathBuf>>,
) -> Result<(), String> {
    let path = run_dir.join("bound-roots.json");
    if let Some(dispatched) = dispatch {
        return record_dispatch(run_dir, &path, dispatched);
    }
    let mut roots = std::collections::BTreeSet::new();
    prior_roots(&path, &mut roots)?;
    let checkout = std::path::absolute(config.workdir())
        .map_err(|error| format!("bound-roots-workdir: {error}"))?;
    session_grants(home, run_dir, &mut roots)?;
    roots.insert(checkout.to_str().ok_or("bound-roots-workdir")?.to_owned());
    write_record(run_dir, &path, &roots)
}

fn prior_roots(path: &Path, roots: &mut std::collections::BTreeSet<String>) -> Result<(), String> {
    if path.exists() {
        let prior: serde_json::Value = serde_json::from_slice(
            &fs::read(path).map_err(|error| format!("bound-roots-read: {error}"))?,
        )
        .map_err(|error| format!("bound-roots-read: {error}"))?;
        let object = prior.as_object().ok_or("bound-roots-shape")?;
        if object.len() != 2 || prior["schema"].as_u64() != Some(1) {
            return Err("bound-roots-shape".into());
        }
        for root in prior["roots"].as_array().ok_or("bound-roots-shape")? {
            let root = root.as_str().ok_or("bound-roots-shape")?;
            if !Path::new(root).is_absolute() {
                return Err("bound-roots-shape".into());
            }
            roots.insert(root.to_owned());
        }
    }
    Ok(())
}

fn record_dispatch(run_dir: &Path, path: &Path, dispatch: Vec<PathBuf>) -> Result<(), String> {
    let mut roots = std::collections::BTreeSet::new();
    prior_roots(path, &mut roots)?;
    for root in dispatch {
        roots.insert(
            root.into_os_string()
                .into_string()
                .map_err(|_| "bound-roots-workdir")?,
        );
    }
    write_record(run_dir, path, &roots)
}

fn write_record(
    run_dir: &Path,
    path: &Path,
    roots: &std::collections::BTreeSet<String>,
) -> Result<(), String> {
    let record = serde_json::json!({"schema":1,"roots":roots});
    let bytes =
        serde_json::to_vec(&record).map_err(|error| format!("bound-roots-write: {error}"))?;
    let staged = run_dir.join(".bound-roots.json.tmp");
    fs::write(&staged, bytes).map_err(|error| format!("bound-roots-write: {error}"))?;
    fs::rename(staged, path).map_err(|error| format!("bound-roots-write: {error}"))
}

fn runtime_command(bytes: &[u8]) -> Result<Command, String> {
    if bytes.is_empty() || bytes.len() > 65_536 || bytes.last() != Some(&0) {
        return Err("runtime.argv is empty, oversized, or lacks its final NUL".into());
    }
    let words = bytes[..bytes.len() - 1]
        .split(|byte| *byte == 0)
        .map(|word| {
            std::str::from_utf8(word).map_err(|error| format!("runtime.argv UTF-8: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (program, args) = words.split_first().ok_or("runtime.argv has no program")?;
    if program.is_empty() || args.iter().any(|arg| arg.is_empty()) {
        return Err("runtime.argv has an empty program or argument".into());
    }
    let mut command = Command::new(program);
    command.args(args);
    Ok(command)
}

fn runtime_environment(bytes: &[u8]) -> Result<Vec<(String, String)>, String> {
    if bytes.is_empty() || bytes.len() > 65_536 || bytes.last() != Some(&0) {
        return Err("runtime.env is empty, oversized, or lacks its final NUL".into());
    }
    let mut values = Vec::new();
    for entry in bytes[..bytes.len() - 1].split(|byte| *byte == 0) {
        let entry =
            std::str::from_utf8(entry).map_err(|error| format!("runtime.env UTF-8: {error}"))?;
        let (key, value) = entry.split_once('=').ok_or("runtime.env entry lacks '='")?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte == b'_' || byte.is_ascii_digit())
            || values.iter().any(|(prior, _)| prior == key)
        {
            return Err("runtime.env has an invalid or duplicate key".into());
        }
        values.push((key.to_owned(), value.to_owned()));
    }
    if !values.iter().any(|(key, _)| key == "HOME") {
        return Err("runtime.env lacks HOME".into());
    }
    Ok(values)
}

impl Backend for CodexBackend {
    #[cfg(target_os = "macos")]
    fn darwin_session_watch(&self) -> bool {
        !super::launcher::codex().is_ok_and(|command| command.host_view())
    }

    fn isolate_process_group(&self) -> bool {
        true
    }

    fn name(&self) -> &'static str {
        "codex-lane"
    }

    fn refusal_token(&self, reason: &str) -> Option<String> {
        reason
            .starts_with("sign-in-unavailable:")
            .then(|| "sign-in-unavailable".to_owned())
    }

    fn program(&self) -> Option<OsString> {
        super::launcher::Client::Codex.program()
    }

    fn execution_evidence(&self) -> Result<Option<serde_json::Value>, String> {
        let mut evidence = lane_lifecycle::execution_settings::evidence("codex")?;
        if !self.boxed_runtime() {
            let route = if super::launcher::codex()?.host_view() {
                "view"
            } else {
                "legacy"
            };
            evidence["codex_route"] = serde_json::Value::from(route);
        }
        Ok(Some(evidence))
    }

    fn boxed_runtime(&self) -> bool {
        std::env::var("LANE_BOXED_RUNTIME").as_deref() == Ok("1")
    }

    fn resolve_series(
        &self,
        family: &str,
    ) -> Result<lane_lifecycle::ResolvedSeries, (&'static str, String)> {
        let home = self
            .config_dir()
            .ok_or_else(|| catalogue_error("CODEX_HOME is required"))?;
        resolve_series(&home, family).map_err(|(kind, detail)| {
            (
                kind,
                format!("{detail}; pass -m MODEL to bypass the selected CODEX_HOME catalogue"),
            )
        })
    }

    fn model_source(&self) -> lane_lifecycle::ModelSource {
        use lane_lifecycle::ModelSource;

        if self.boxed_runtime() {
            ModelSource::Boxed
        } else {
            ModelSource::Driver
        }
    }

    fn command(&self, config: &Config, run_dir: &Path) -> Result<lane_lifecycle::Prepared, String> {
        if self.boxed_runtime() {
            if cfg!(target_os = "macos") {
                return Err("boxed-runtime: Codex requires Linux container custody".into());
            }
            let run_root = std::env::var_os("LANE_RUN_DIR")
                .ok_or("LANE_RUN_DIR is absent for boxed runtime")?;
            let argv_path = PathBuf::from(run_root).join("launch/runtime.argv");
            let mut bytes = Vec::new();
            File::open(&argv_path)
                .map_err(|error| format!("runtime argv {}: {error}", argv_path.display()))?
                .take(65_537)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("runtime argv {}: {error}", argv_path.display()))?;
            let mut command = runtime_command(&bytes)
                .map_err(|error| format!("{}: {error}", argv_path.display()))?;
            let environment_path = argv_path.with_file_name("runtime.env");
            let mut environment_bytes = Vec::new();
            File::open(&environment_path)
                .map_err(|error| {
                    format!(
                        "runtime environment {}: {error}",
                        environment_path.display()
                    )
                })?
                .take(65_537)
                .read_to_end(&mut environment_bytes)
                .map_err(|error| {
                    format!(
                        "runtime environment {}: {error}",
                        environment_path.display()
                    )
                })?;
            command.env_clear().envs(
                runtime_environment(&environment_bytes)
                    .map_err(|error| format!("{}: {error}", environment_path.display()))?,
            );
            return Ok(super::launcher::prepare_transport(command));
        }
        let codex_home = self
            .config_dir()
            .ok_or("CODEX_HOME is required for a host Codex start or resume")?;
        #[cfg(target_os = "macos")]
        let mut command = super::launcher::codex()?;
        #[cfg(target_os = "macos")]
        if command.host_view() {
            return Err(
                "codex-view-unavailable: isolated host views require Linux namespace mounts".into(),
            );
        }
        let projection = host_projection(&codex_home, run_dir, config.budget())?;
        #[cfg(not(target_os = "macos"))]
        let mut command = super::launcher::codex()?;
        if command.host_view() {
            let (client, proof) = view::turn(config, run_dir, &codex_home, projection.as_deref())?;
            *self.proof.lock().map_err(|_| "codex-view-lock")? = Some(proof);
            return Ok(client);
        }
        record_bound_roots(config, run_dir, &codex_home, None)?;
        command.args(["exec", "--json", "--skip-git-repo-check"]);
        if !config.client_offer() {
            command.args(["-c", "features.apps=false"]);
        }
        command
            .arg("-C")
            .arg(config.workdir())
            .arg("-s")
            .arg(config.sandbox())
            .arg("-o")
            .arg(run_dir.join("last-message.txt"));
        if let Some(model) = config.model() {
            command.arg("-m").arg(model);
        }
        if let Some(effort) = config.effort() {
            command.arg("--effort").arg(effort);
        }
        if let Some(session) = config.session() {
            command.arg("resume").arg(session);
        }
        command.arg("-");
        Ok(command)
    }

    fn confirm_spawn(&self) -> Result<(), String> {
        let proof = self.proof.lock().map_err(|_| "codex-view-lock")?.take();
        if let Some(proof) = proof {
            view::confirm(proof)?;
        }
        Ok(())
    }

    fn observe_usage(
        &self,
        events: &[u8],
        bound: Option<&str>,
        start: u64,
        run: &Path,
    ) -> Option<RateLimitState> {
        let home = self.config_dir()?;
        let mut thread = bound.map(str::to_owned);
        for line in events.split(|byte| *byte == b'\n') {
            if let Ok(event) = serde_json::from_slice::<serde_json::Value>(line)
                && event["type"] == "thread.started"
            {
                let id = event["thread_id"].as_str()?;
                if thread.as_deref().is_some_and(|prior| prior != id) {
                    return None;
                }
                thread = Some(id.to_owned());
            }
        }
        let reading = thread
            .and_then(|id| crate::launch::thread_files::rollout(&home, &id))
            .and_then(|file| last_turn(&file, start))
            .unwrap_or_default();
        let Ok(mut bytes) = serde_json::to_vec(&reading) else {
            return None;
        };
        bytes.push(b'\n');
        let _step = lane_lifecycle::write_observation(&run.join(READING), &bytes);
        publish_newer(&home, &reading, &bytes);
        let mut full = reading
            .windows
            .iter()
            .filter(|row| row.used_percent >= 100.0);
        let row = full.next()?;
        if full.next().is_some() {
            return None;
        }
        Some(RateLimitState::new(
            "rejected".to_owned(),
            Some(window_name(row.window_minutes)?.to_owned()),
            None,
            Some(row.resets_at),
        ))
    }

    fn thread_id(&self, events: &[u8]) -> Option<String> {
        let mut last = None;
        for line in events.split(|byte| *byte == b'\n') {
            let Some(strings) = json_strings(line) else {
                continue;
            };
            if contains_pair(&strings, "type", "thread.started") {
                last = value_after_key(&strings, "thread_id").map(str::to_owned);
            }
        }
        last
    }

    fn last_message(&self, events: &[u8]) -> Option<Vec<u8>> {
        let mut last = None;
        for line in events.split(|byte| *byte == b'\n') {
            let Some(strings) = json_strings(line) else {
                continue;
            };
            if !contains_pair(&strings, "type", "agent_message") {
                continue;
            }
            let message =
                value_after_key(&strings, "text").or_else(|| value_after_key(&strings, "message"));
            if let Some(message) = message.filter(|message| !message.is_empty()) {
                last = Some(message.as_bytes().to_vec());
            }
        }
        last
    }

    /// The turn event a finished Codex turn ends on.
    ///
    /// Every completed turn in the captured transcripts closes with a
    /// `turn.completed` line carrying the turn's usage, written immediately
    /// after the last `item.completed`, and a turn the provider ended closes
    /// with `turn.failed` carrying the error it reported. Either is the finish
    /// the step reached, so a region ending in one states what an interrupted
    /// driver never published. The shape carries no duration of its own, so
    /// nothing in a Codex transcript measures the step and a reconstruction
    /// from one reports the wall it can defend: none.
    fn terminal_result(&self, events: &[u8]) -> Option<TerminalResult> {
        let line = last_complete_line(events)?;
        match top_level_string_value(line, "type").as_deref() {
            Some("turn.completed") => Some(TerminalResult::new(false, None)),
            Some("turn.failed") => Some(TerminalResult::new(true, None)),
            _ => None,
        }
    }

    fn context_use(&self, event: &[u8]) -> Option<ContextUse> {
        match top_level_string_value(event, "type")?.as_str() {
            "turn.failed" => Some(ContextUse::unknown("codex-exec-json", "turn-failed")),
            "turn.completed" => {
                let Some(usage) = object_value(event, "usage") else {
                    let reason = if top_level_has_key(event, "usage") {
                        "usage-malformed"
                    } else {
                        "usage-absent"
                    };
                    return Some(ContextUse::unknown("codex-exec-json", reason));
                };
                if [
                    "input_tokens",
                    "cached_input_tokens",
                    "cache_write_input_tokens",
                    "output_tokens",
                    "reasoning_output_tokens",
                ]
                .iter()
                .any(|key| top_level_u64_value(usage, key).is_none())
                {
                    return Some(ContextUse::unknown("codex-exec-json", "usage-malformed"));
                }
                Some(ContextUse::unknown("codex-exec-json", "window-unreported"))
            }
            _ => None,
        }
    }

    fn rate_limit_rejection(&self, events: &[u8]) -> Option<RateLimitRejection> {
        // Only the final complete event speaks for this turn.
        let event: serde_json::Value = serde_json::from_slice(last_complete_line(events)?).ok()?;
        if event["type"] != "turn.failed" {
            return None;
        }
        let message = event["error"]["message"].as_str()?;
        if !message.starts_with("You’ve hit your usage limit.")
            && !message.starts_with("You've hit your usage limit.")
        {
            return None;
        }
        let state = RateLimitState::new("rejected".to_owned(), None, None, None);
        let rejection = RateLimitRejection::from_state(state)?;
        let Some((prefix, hint)) = message.rsplit_once("ry again at ") else {
            return Some(rejection);
        };
        if !prefix.ends_with(['t', 'T']) {
            return Some(rejection);
        }
        Some(rejection.with_reset_hint(hint.strip_suffix('.').unwrap_or(hint)))
    }

    fn rate_limit_state(&self, _events: &[u8]) -> Option<RateLimitState> {
        None
    }

    fn retryable_capacity(&self, events: &[u8]) -> bool {
        events.split(|byte| *byte == b'\n').any(|line| {
            let Some(strings) = json_strings(line) else {
                return false;
            };
            if !contains_pair(&strings, "type", "error")
                && !contains_pair(&strings, "type", "turn.failed")
            {
                return false;
            }
            value_after_key(&strings, "message").is_some_and(|message| {
                let lower = message.to_ascii_lowercase();
                lower.contains("model") && lower.contains("at capacity")
            })
        })
    }

    fn sign_in_rejected(&self, events: &[u8], run_dir: &Path) -> bool {
        if !run_dir.join("codex-access-admission.json").exists() {
            return false;
        }
        provider_auth_error(events)
    }

    fn sign_in_rejection_notice(&self) -> Option<&'static str> {
        Some(
            "The provider refused this sign-in before a turn result. This attempt ended without a result. Work it did may stand. Tell operations through its inbox. Do not log in here. Do not try again before operations has answered. Keep the thread and resume it then.",
        )
    }

    fn config_dir(&self) -> Option<PathBuf> {
        if self.boxed_runtime() {
            return std::env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .map(|home| PathBuf::from(home).join(".codex"));
        }
        std::env::var_os("CODEX_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }

    fn charter_path(&self) -> Option<PathBuf> {
        self.config_dir().map(|home| home.join("AGENTS.md"))
    }

    fn charter_override_path(&self) -> Option<PathBuf> {
        self.config_dir()
            .map(|home| home.join("AGENTS.override.md"))
    }

    fn backend_version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    fn lock_file(&self) -> &'static str {
        crate::driver::monitor_lock::CODEX_LOCK_FILE
    }

    fn configure_pure(&self, _config: &mut Config, _run_dir: &Path) -> Result<(), Option<String>> {
        Err(None)
    }
}

/// Parse a Codex lane invocation and validate any durable resume boundary.
///
/// # Errors
///
/// Returns a classed usage error for invalid arguments or resume state.
pub fn parse_args<I, A>(arguments: I) -> Result<Config, UsageError>
where
    I: IntoIterator<Item = A>,
    A: Into<OsString>,
{
    let mut config = lane_lifecycle::parse_args(arguments)?;
    lane_lifecycle::validate_resume(&CodexBackend::default(), &mut config)?;
    Ok(config)
}

/// Execute one Codex lane step and settle its durable marker.
#[must_use]
pub fn execute(config: &Config, prompt: &[u8]) -> LaneResult {
    lane_lifecycle::execute(&CodexBackend::default(), config, prompt)
}

fn catalogue_error(reason: &str) -> (&'static str, String) {
    ("model-catalogue", reason.to_owned())
}

fn series_version(slug: &str, family: &str) -> Option<(u64, u64)> {
    let (version, name) = slug.strip_prefix("gpt-")?.split_once('-')?;
    if name != family {
        return None;
    }
    let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
    if !major
        .bytes()
        .chain(minor.bytes())
        .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

#[derive(serde::Deserialize)]
struct Catalogue {
    fetched_at: String,
    client_version: String,
    models: Vec<CatalogueRow>,
}

#[derive(serde::Deserialize)]
struct CatalogueRow {
    slug: String,
    visibility: String,
}

pub(crate) fn resolve_series(
    home: &Path,
    family: &str,
) -> Result<lane_lifecycle::ResolvedSeries, (&'static str, String)> {
    let cache = read_catalogue(home)?;
    choose_series(cache, family)
}

fn read_catalogue(home: &Path) -> Result<Catalogue, (&'static str, String)> {
    let source = crate::signin_home::catalogue_snapshot(home)
        .map_err(|_| catalogue_error("codex-catalogue-read: selected cache unavailable"))?;
    let cache: Catalogue =
        serde_json::from_str(&source).map_err(|_| catalogue_error("codex-catalogue-invalid"))?;
    if lane_lifecycle::parse_utc_instant(&cache.fetched_at).is_none() {
        return Err(catalogue_error("invalid UTC fetched_at"));
    }
    Ok(cache)
}

fn choose_series(
    cache: Catalogue,
    family: &str,
) -> Result<lane_lifecycle::ResolvedSeries, (&'static str, String)> {
    let mut best = None;
    let mut tied = false;
    for row in cache.models {
        if row.visibility != "list" {
            continue;
        }
        let Some(version) = series_version(&row.slug, family) else {
            continue;
        };
        match best.as_ref().map(|(prior, _)| version.cmp(prior)) {
            Some(std::cmp::Ordering::Less) => (),
            Some(std::cmp::Ordering::Equal) => tied = true,
            _ => {
                best = Some((version, row.slug));
                tied = false;
            }
        }
    }
    let (_, model) = best.filter(|_| !tied).ok_or_else(|| {
        (
            "model-series-unresolved",
            if tied {
                format!("series:{family} has a tie at the newest version in the catalogue fetched at {}", cache.fetched_at)
            } else {
                format!("no match for series:{family} in the catalogue fetched at {}", cache.fetched_at)
            },
        )
    })?;
    Ok(lane_lifecycle::ResolvedSeries {
        model,
        catalogue: serde_json::json!({"fetched_at":cache.fetched_at,"client_version":cache.client_version}),
    })
}

const READING: &str = "codex-reading.json";

#[derive(Default, serde::Deserialize, serde::Serialize)]
pub(crate) struct Reading {
    windows: Vec<Allowance>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Allowance {
    window_minutes: u64,
    used_percent: f64,
    observed_at: String,
    resets_at: u64,
}

impl Reading {
    fn newest(&self) -> Option<&str> {
        self.windows
            .iter()
            .map(|row| row.observed_at.as_str())
            .max()
    }
}

fn publish_newer(home: &Path, reading: &Reading, bytes: &[u8]) {
    if reading.newest().is_some() && reading.newest() > snapshot(home).newest() {
        let _home = lane_lifecycle::write_observation(&home.join(READING), bytes);
    }
}

fn snapshot(home: &Path) -> Reading {
    let Ok(data) = crate::signin_home::reading_snapshot(home, READING) else {
        return Reading::default();
    };
    let mut reading: Reading = serde_json::from_str(&data).unwrap_or_default();
    let now = current_stamp();
    reading
        .windows
        .retain(|row| valid_stamp(&row.observed_at) && row.observed_at <= now);
    reading
}

const fn window_name(minutes: u64) -> Option<&'static str> {
    match minutes {
        10080 => Some("seven_day"),
        300 => Some("five_hour"),
        _ => None,
    }
}

pub(crate) fn allowance_table(home: &Path, name: &str) -> String {
    use std::fmt::Write as _;

    let reading = snapshot(home);
    let mut table = String::new();
    let width = name.len().max(4);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let _header = writeln!(
        table,
        "{:width$}  member  {:18}  {:9}  {:24}  resets UTC",
        "loop", "window", "used", "observed UTC"
    );
    let mut lengths = vec![10080, 300];
    lengths.extend(
        reading
            .windows
            .iter()
            .map(|row| row.window_minutes)
            .filter(|length| window_name(*length).is_none()),
    );
    for minutes in lengths {
        let label =
            window_name(minutes).map_or_else(|| format!("unknown ({minutes} min)"), str::to_owned);
        let _prefix = write!(table, "{name:width$}  active  {label:18}  ");
        if let Some(row) = reading.windows.iter().find(|row| {
            row.window_minutes == minutes
                && valid_stamp(&row.observed_at)
                && (0.0..=100.0).contains(&row.used_percent)
                && row.resets_at <= 253_402_300_799
        }) {
            let _values = writeln!(
                table,
                "{:9}  {}  {}{}",
                format!("{}%", row.used_percent),
                row.observed_at,
                lane_lifecycle::iso8601_utc(row.resets_at),
                if row.resets_at <= now {
                    " (expired)"
                } else {
                    ""
                }
            );
        } else {
            table.push_str("unknown    unknown                   unknown\n");
        }
    }
    table
}

fn current_stamp() -> String {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut stamp = lane_lifecycle::iso8601_utc(elapsed.as_secs());
    stamp.pop();
    format!("{stamp}.{:03}Z", elapsed.subsec_millis())
}

fn valid_stamp(stamp: &str) -> bool {
    stamp.len() == 24
        && stamp
            .bytes()
            .zip(b"0000-00-00T00:00:00.000Z")
            .all(|(byte, expected)| {
                if *expected == b'0' {
                    byte.is_ascii_digit()
                } else {
                    byte == *expected
                }
            })
}

fn last_turn(file: &File, start: u64) -> Option<Reading> {
    use std::fmt::Write as _;
    use std::os::unix::fs::FileExt as _;

    let now = current_stamp();
    let mut lower = lane_lifecycle::iso8601_utc(start / 1000);
    lower.pop();
    write!(lower, ".{:03}Z", start % 1000).ok()?;
    let mut end = file.metadata().ok()?.len();
    let mut pending = Vec::new();
    let mut turn = None;
    let mut reading = Reading::default();
    let mut block = vec![0; 65536];
    'scan: for _ in 0..16 {
        let size = usize::try_from(end.min(65536)).ok()?;
        end -= size as u64;
        file.read_exact_at(&mut block[..size], end).ok()?;
        for &byte in block[..size].iter().rev() {
            if byte != b'\n' {
                pending.push(byte);
                continue;
            }
            if pending.is_empty() {
                continue;
            }
            pending.reverse();
            let event: serde_json::Value = serde_json::from_slice(&pending).ok()?;
            pending.clear();
            let stamp = event["timestamp"].as_str()?;
            if stamp < lower.as_str() && valid_stamp(stamp) {
                break 'scan;
            }
            if !valid_stamp(stamp) || stamp > now.as_str() {
                return None;
            }
            if event["type"] != "event_msg" {
                continue;
            }
            let payload = &event["payload"];
            match payload["type"].as_str()? {
                "task_complete" if turn.is_none() && reading.windows.is_empty() => {
                    turn = Some(payload["turn_id"].as_str()?.to_owned());
                }
                "task_complete" => return None,
                "task_started" => {
                    let id = payload["turn_id"].as_str()?;
                    return turn
                        .as_deref()
                        .is_none_or(|last| last == id)
                        .then_some(reading);
                }
                "token_count" => {
                    let limits = &payload["rate_limits"];
                    if limits["limit_id"] != "codex"
                        || limits.get("limit_name") != Some(&serde_json::Value::Null)
                    {
                        continue;
                    }
                    for slot in ["primary", "secondary"] {
                        let window = &payload["rate_limits"][slot];
                        if let (Some(minutes), Some(used), Some(reset)) = (
                            window["window_minutes"].as_u64(),
                            window["used_percent"].as_f64(),
                            window["resets_at"].as_u64(),
                        ) && minutes > 0
                            && (0.0..=100.0).contains(&used)
                            && reset <= 253_402_300_799
                            && !reading
                                .windows
                                .iter()
                                .any(|row| row.window_minutes == minutes)
                        {
                            reading.windows.push(Allowance {
                                window_minutes: minutes,
                                used_percent: used,
                                observed_at: stamp.to_owned(),
                                resets_at: reset,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        if end == 0 {
            break;
        }
    }
    Some(reading)
}

#[cfg(test)]
mod tests {
    use super::{
        Backend as _, CodexBackend, admission_evidence, check_assigned_registry,
        managed_codex_config, provider_auth_error, runtime_command, runtime_environment,
    };
    use std::os::unix::fs::PermissionsExt as _;

    /// An unnamed or unmanaged home cannot acquire a shared assignment.
    /// ´test:unit:codex-managed-home-identifies-only-its-loop´
    #[test]
    fn codex_managed_home_identifies_only_its_loop() {
        use std::path::Path;
        assert_eq!(
            managed_codex_config(Path::new("/owner/.config/loops/alpha/codex")),
            Some(Path::new("/owner/.config/loops/alpha"))
        );
        assert_eq!(managed_codex_config(Path::new("/codex")), None);
        assert_eq!(managed_codex_config(Path::new("/owner/other/codex")), None);
    }

    /// # Panics
    /// Panics if a registered run resolves to a client home of another loop.
    /// ´test:unit:codex-host-home-follows-registered-runs-root´
    #[test]
    #[allow(clippy::too_many_lines)]
    fn codex_host_home_follows_registered_runs_root() {
        let owner = tempfile::tempdir().expect("owner home");
        let registry_dir = owner.path().join(".config/loops");
        std::fs::create_dir_all(&registry_dir).expect("registry parent");
        let source = format!(
            "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\n[[loops]]\nname = \"alpha\"\nuid = 50001\nlaunch = \"launch\"\nruns_root = \"{}\"\n[[loops]]\nname = \"beta\"\nuid = 50002\nlaunch = \"launch\"\nruns_root = \"{}\"\n",
            owner.path().join("runs-alpha").display(),
            owner.path().join("runs-beta").display(),
        );
        std::fs::write(registry_dir.join("registry.toml"), source).expect("registry");
        let expected = registry_dir.join("alpha/codex");
        assert_ne!(expected, registry_dir.join("beta/codex"));
        assert!(
            !expected
                .parent()
                .expect("loop configuration")
                .join("lanes")
                .exists()
        );
        assert!(
            !super::shared_home_required(expected.parent().expect("configuration"))
                .expect("ordinary home")
        );
        std::fs::create_dir_all(expected.parent().expect("configuration path"))
            .expect("configuration directory");
        for path in [
            owner.path().join(".config"),
            registry_dir.clone(),
            expected.parent().expect("configuration path").to_path_buf(),
        ] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .expect("private configuration directory");
        }
        assert!(
            crate::credential::codex_assignment(expected.parent().expect("loop configuration"))
                .expect("unenrolled host route")
                .is_none()
        );
        assert!(
            crate::credential::admit_host_access(&expected, 3_600)
                .expect("ordinary host admission")
                .is_none()
        );
        std::fs::write(
            expected
                .parent()
                .expect("configuration path")
                .join("workers.toml"),
            "not = [valid",
        )
        .expect("unrelated damaged settings");
        assert!(
            !super::shared_home_required(expected.parent().expect("configuration"))
                .expect("unrelated damaged settings")
        );
        std::fs::write(
            expected
                .parent()
                .expect("configuration path")
                .join("workers.toml"),
            "codex_member = \"amber\"\n",
        )
        .expect("assignment");
        std::fs::set_permissions(
            expected
                .parent()
                .expect("configuration path")
                .join("workers.toml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("private settings");
        assert!(
            super::shared_home_required(expected.parent().expect("configuration"))
                .expect("assigned home")
        );
        assert!(
            super::super::registered_priority_loop(
                owner.path(),
                &owner.path().join("unregistered")
            )
            .is_err()
        );
        assert!(
            check_assigned_registry(
                &expected,
                &owner.path().join("runs-alpha/current"),
                owner.path()
            )
            .is_ok()
        );
        assert!(
            check_assigned_registry(
                &registry_dir.join("beta/codex"),
                &owner.path().join("runs-alpha/current"),
                owner.path()
            )
            .is_err()
        );
        assert!(
            check_assigned_registry(
                &expected,
                &owner.path().join("unregistered/current"),
                owner.path()
            )
            .is_ok()
        );
        std::fs::remove_file(registry_dir.join("registry.toml")).expect("remove registry");
        assert!(
            check_assigned_registry(
                &expected,
                &owner.path().join("runs-alpha/current"),
                owner.path()
            )
            .expect_err("unreadable registry")
            .contains("registry cannot be read")
        );
    }

    /// ´test:unit:codex-provider-auth-refusal-has-its-own-cause´
    #[test]
    fn codex_provider_auth_refusal_has_its_own_cause() {
        let backend = CodexBackend::default();
        assert_eq!(
            backend.refusal_token("sign-in-unavailable: local access absent"),
            Some("sign-in-unavailable".into())
        );
        let remedy = backend
            .sign_in_rejection_notice()
            .expect("enrolled provider remedy");
        assert!(remedy.contains("This attempt ended without a result. Work it did may stand."));
        assert!(remedy.contains("Tell operations through its inbox"));
        assert!(!remedy.contains("not started"));
        assert!(provider_auth_error(
            br#"{"type":"turn.failed","error":{"message":"Your session has expired; sign in again."}}"#
        ));
        assert!(!provider_auth_error(
            br#"{"type":"turn.failed","error":{"message":"model at capacity"}}"#
        ));
        assert!(!provider_auth_error(
            br#"{"type":"item.completed","message":"sign in again"}"#
        ));
        let run = tempfile::tempdir().expect("run directory");
        assert!(!backend.sign_in_rejected(
            br#"{"type":"turn.failed","error":{"message":"sign in again"}}"#,
            run.path(),
        ));
        std::fs::write(run.path().join("codex-access-admission.json"), b"{}")
            .expect("current step admission evidence");
        assert!(backend.sign_in_rejected(
            br#"{"type":"turn.failed","error":{"message":"sign in again"}}"#,
            run.path(),
        ));
    }

    /// The step evidence has dates and a member, with no credential field.
    /// # Panics
    /// Panics if the value-free record changes shape.
    /// ´test:unit:codex-admission-evidence-holds-only-member-and-dates´
    #[test]
    fn codex_admission_evidence_holds_only_member_and_dates() {
        let record = admission_evidence(&crate::credential::HostAccessAdmission {
            projection: b"synthetic-client-only".to_vec(),
            member: "amber".into(),
            issue: 1_800_000_000,
            expires: 1_800_432_000,
            warning: None,
        });
        assert!(!record.to_string().contains("synthetic-client-only"));
        assert_eq!(record["member"], "amber");
        assert_eq!(record["issued_unix"], 1_800_000_000);
        assert_eq!(record["expires_unix"], 1_800_432_000);
        assert_eq!(record.as_object().expect("object").len(), 6);
    }

    /// # Panics
    /// Panics if a stale worker list changes a dispatched grant or erases prior evidence.
    /// ´test:unit:codex-view-ledger-keeps-evidence-without-regranting´
    #[test]
    fn codex_view_ledger_keeps_evidence_without_regranting() {
        use std::fs;

        let tmp = tempfile::tempdir().expect("private fixture");
        let run = tmp.path().join("step");
        let home = tmp.path().join("worker");
        fs::create_dir(&run).expect("run");
        fs::create_dir(&home).expect("home");
        let settings = home.join("config.toml");
        let marker = "[sandbox_workspace_write]\nwritable_roots = ['/planted']\n";
        fs::write(&settings, marker).expect("synthetic grant");
        let ledger = run.join("bound-roots.json");
        let first = serde_json::json!({"schema":1,"roots":["/historical"]});
        fs::write(&ledger, first.to_string()).expect("prior evidence");
        super::record_dispatch(&run, &ledger, vec![std::path::PathBuf::from("/selected")])
            .expect("record dispatch");
        let saved: serde_json::Value =
            serde_json::from_slice(&fs::read(ledger).expect("record")).expect("JSON");
        assert_eq!(
            saved["roots"],
            serde_json::json!(["/historical", "/selected"])
        );
        assert_eq!(
            fs::read_to_string(settings).expect("preserved list"),
            marker
        );
    }

    /// ´test:unit:boxed-command-keeps-every-planned-argument-and-refuses-broken-records´
    #[test]
    fn boxed_command_keeps_every_planned_argument_and_refuses_broken_records() {
        let command =
            runtime_command(b"/usr/bin/podman\0run\0--network=none\0image\0codex\0exec\0-\0")
                .expect("argv");
        assert_eq!(command.get_program(), "/usr/bin/podman");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["run", "--network=none", "image", "codex", "exec", "-"]
        );
        for invalid in [
            b"".as_slice(),
            b"podman",
            b"podman\0\0",
            b"podman\0bad\xff\0",
        ] {
            assert!(runtime_command(invalid).is_err());
        }
    }

    /// ´test:unit:boxed-runtime-uses-one-pinned-container-environment´
    #[test]
    fn boxed_runtime_uses_one_pinned_container_environment() {
        let values = runtime_environment(
            b"HOME=/home/owner\0PATH=/usr/bin:/bin\0XDG_RUNTIME_DIR=/run/user/1000\0",
        )
        .expect("container environment");
        assert_eq!(values[0], ("HOME".into(), "/home/owner".into()));
        assert_eq!(
            values[2],
            ("XDG_RUNTIME_DIR".into(), "/run/user/1000".into())
        );
        for invalid in [
            b"".as_slice(),
            b"HOME=/home/owner",
            b"PATH=/usr/bin\0",
            b"HOME=/home/owner\0HOME=/elsewhere\0",
            b"bad-key=value\0HOME=/home/owner\0",
        ] {
            assert!(runtime_environment(invalid).is_err());
        }
    }

    /// ´test:unit:only-a-model-capacity-error-is-retryable´
    #[test]
    fn only_a_model_capacity_error_is_retryable() {
        let backend = CodexBackend::default();
        assert!(backend.retryable_capacity(
            b"{\"type\":\"error\",\"message\":\"The selected model is at capacity\"}\n"
        ));
        assert!(backend.retryable_capacity(
            b"{\"type\":\"turn.failed\",\"error\":{\"message\":\"Model is at capacity\"}}\n"
        ));
        assert!(
            !backend
                .retryable_capacity(b"{\"type\":\"error\",\"message\":\"model access denied\"}\n")
        );
        assert!(!backend.retryable_capacity(
            b"{\"type\":\"item.completed\",\"message\":\"model is at capacity\"}\n"
        ));
    }

    /// The line every completed turn in the captured transcripts ends on.
    const TURN_COMPLETED: &str = r#"{"type":"turn.completed","usage":{"input_tokens":17338944,"cached_input_tokens":17018496,"cache_write_input_tokens":0,"output_tokens":65375,"reasoning_output_tokens":26970}}"#;

    /// The line a turn the provider ended carries instead.
    const TURN_FAILED: &str =
        r#"{"type":"turn.failed","error":{"message":"You've hit your usage limit."}}"#;

    /// ´test:unit:codex-exec-usage-never-claims-a-context-window´
    #[test]
    fn codex_exec_usage_never_claims_a_context_window() {
        let backend = CodexBackend::default();
        for (event, reason) in [
            (TURN_COMPLETED, "window-unreported"),
            (r#"{"type":"turn.completed"}"#, "usage-absent"),
            (
                r#"{"type":"turn.completed","note":"usage"}"#,
                "usage-absent",
            ),
            (
                r#"{"type":"turn.completed","nested":{"usage":4}}"#,
                "usage-absent",
            ),
            (
                r#"{"type":"turn.completed","usage":{"input_tokens":"bad"}}"#,
                "usage-malformed",
            ),
            (TURN_FAILED, "turn-failed"),
        ] {
            let state = backend.context_use(event.as_bytes()).expect("turn state");
            assert_eq!(state.reason, reason);
            assert_eq!(state.source, "codex-exec-json");
            assert_eq!(state.used, None);
            assert_eq!(state.window, None);
            assert_eq!(state.fraction(), None);
        }
        assert_eq!(backend.context_use(br#"{"type":"turn.started"}"#), None);
    }

    /// ´test:unit:the-codex-turn-event-carries-the-terminal-result´
    #[test]
    fn the_codex_turn_event_carries_the_terminal_result() {
        let message =
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"final answer"}}"#;
        let completed = format!("{message}\n{TURN_COMPLETED}\n");
        let failed = format!("{message}\n{TURN_FAILED}\n");

        let terminal = CodexBackend::default()
            .terminal_result(completed.as_bytes())
            .expect("terminal result");
        assert!(!terminal.is_error());
        assert_eq!(terminal.duration_ms(), None);
        assert_eq!(
            CodexBackend::default().last_message(completed.as_bytes()),
            Some(b"final answer".to_vec())
        );

        let terminal = CodexBackend::default()
            .terminal_result(failed.as_bytes())
            .expect("terminal result");
        assert!(terminal.is_error());
        assert_eq!(terminal.duration_ms(), None);
    }

    /// ´test:unit:usage-stop-requires-the-final-failed-turn´
    #[test]
    fn usage_stop_requires_the_final_failed_turn() {
        let failed = |message: &str| {
            serde_json::json!({"type":"turn.failed","error":{"message":message}}).to_string() + "\n"
        };
        let stop = failed("You've hit your usage limit. Try again at 9:58 PM.");
        assert!(
            CodexBackend::default()
                .rate_limit_rejection(stop.as_bytes())
                .is_some()
        );
        for events in [
            failed("You've hit your usage limit for MODEL."),
            failed("429 after retries"),
            format!("{stop}{{\"type\":\"turn.completed\"}}\n"),
            format!("{stop}{{\"type\":\"item.completed\"}}\n"),
            serde_json::json!({"type":"error","message":"You’ve hit your usage limit."})
                .to_string()
                + "\n",
            serde_json::json!({"type":"item.completed","item":{"text":stop}}).to_string() + "\n",
        ] {
            assert!(
                CodexBackend::default()
                    .rate_limit_rejection(events.as_bytes())
                    .is_none()
            );
        }
    }

    /// ´test:unit:only-the-last-turn-supplies-windows´
    #[test]
    fn only_the_last_turn_supplies_windows() {
        use std::io::{Seek as _, SeekFrom, Write as _};

        let mut file = tempfile::tempfile().expect("record");
        file.seek(SeekFrom::Start(144 * 1024 * 1024)).expect("size");
        writeln!(file).expect("prior boundary");
        let mut event = |kind: &str, windows: serde_json::Value| {
            let line = serde_json::json!({
                "timestamp":"2026-12-24T16:05:02.173Z", "type":"event_msg",
                "payload":{"type":kind,"turn_id":"turn","rate_limits":windows}
            });
            writeln!(file, "{line}").expect("event");
        };
        event("task_started", serde_json::Value::Null);
        event(
            "item",
            serde_json::Value::String("x".repeat(2 * 1024 * 1024)),
        );
        event(
            "token_count",
            serde_json::json!({"limit_id":"codex","limit_name":null,"secondary":{"window_minutes":10080,"used_percent":100.0,"resets_at":1_798_322_334}}),
        );
        event(
            "token_count",
            serde_json::json!({"limit_id":"codex","primary":{"window_minutes":10080,"used_percent":1.0,"resets_at":1_798_322_334}}),
        );
        for (id, name) in [("premium", None), ("codex", Some("model"))] {
            event(
                "token_count",
                serde_json::json!({"limit_id":id,"limit_name":name,"primary":{"window_minutes":10080,"used_percent":10.0,"resets_at":1_798_322_334}}),
            );
        }
        event("token_count", serde_json::Value::Null);
        event("task_complete", serde_json::Value::Null);
        let length = file.metadata().expect("size").len();
        let start = std::time::Instant::now();
        let reading = super::last_turn(&file, 0).expect("turn");
        assert_eq!(
            reading.windows.len(),
            1,
            "144 MiB tail {:?}",
            start.elapsed()
        );
        file.set_len(length - 1).expect("remove newline");
        let mut tail = vec![0; 1024];
        std::os::unix::fs::FileExt::read_exact_at(&file, &mut tail, length - 1025).expect("tail");
        let last = tail
            .iter()
            .rposition(|byte| *byte == b'\n')
            .expect("boundary");
        file.set_len(length - 1024 + last as u64).expect("kill");
        assert_eq!(super::last_turn(&file, 0).expect("open").windows.len(), 1);
        let home = tempfile::tempdir().expect("home");
        let table = super::allowance_table(home.path(), "alpha");
        assert!(table.contains("seven_day           unknown"));
        lane_lifecycle::write_observation(
            &home.path().join(super::READING),
            &serde_json::to_vec(&reading).expect("snapshot"),
        )
        .expect("publish");
        assert!(super::allowance_table(home.path(), "alpha").contains("seven_day           100%"));
        let snapshot = serde_json::to_vec(&reading).expect("bytes");
        super::publish_newer(&home.path().join(super::READING), &reading, &snapshot);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| super::publish_newer(home.path(), &reading, &snapshot));
            }
        });
        assert_eq!(super::snapshot(home.path()).windows.len(), 1);
        let future = String::from_utf8(snapshot)
            .expect("json")
            .replace("2026-", "9999-");
        let path = home.path().join(super::READING);
        lane_lifecycle::write_observation(&path, future.as_bytes()).expect("future");
        assert!(super::snapshot(home.path()).windows.is_empty());
        let record = tempfile::tempfile().expect("future record");
        let mut bytes = vec![0; 4096];
        std::os::unix::fs::FileExt::read_exact_at(
            &file,
            &mut bytes,
            file.metadata().expect("length").len() - 4096,
        )
        .expect("events");
        let text = String::from_utf8_lossy(&bytes).replace("2026-", "9999-");
        writeln!(&record, "{text}").expect("future events");
        assert!(super::last_turn(&record, 0).is_none());
        assert!(
            super::last_turn(&file, 1_798_128_302_174)
                .expect("old")
                .windows
                .is_empty()
        );
    }

    /// ´test:unit:an-unfinished-codex-region-has-no-terminal-result´
    #[test]
    fn an_unfinished_codex_region_has_no_terminal_result() {
        let events = include_bytes!(
            "../../../tests/driver_codex/fixtures/expected/normal-completion.events"
        );
        let interrupted = format!(
            "{TURN_COMPLETED}\n{{\"type\":\"item.started\",\"item\":{{\"type\":\"agent_message\"}}}}\n"
        );

        assert_eq!(
            CodexBackend::default().last_message(events),
            Some(b"final answer".to_vec())
        );
        assert_eq!(CodexBackend::default().terminal_result(events), None);
        assert_eq!(
            CodexBackend::default().terminal_result(interrupted.as_bytes()),
            None
        );
        assert_eq!(CodexBackend::default().terminal_result(b""), None);
    }
}

mod entry;

pub(super) use entry::main as command;
