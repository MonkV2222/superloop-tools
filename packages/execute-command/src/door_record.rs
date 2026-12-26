//! Checked stored door record and its closed validation.

use crate::request::{Binding, Judgement, ShapeError, Verdict};
use serde_json::{Value, json};

#[derive(Debug)]
#[non_exhaustive]
pub struct RecordError {
    pub kind: RecordErrorKind,
    pub detail: String,
}

/// Closed refusal names emitted by stored door record operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordErrorKind {
    RequestsRecordRefusal,
    RequestsStateRefusal,
    DoorModeFloorRefusal,
    DoorModeSettingRefusal,
    DoorModeEvidenceRefusal,
    ExecuteCommandVerdictShape,
    RequestsRewriteRequired,
    RequestsSourceConflict,
    RequestsAnswer,
    Shape(ShapeError),
}

impl RecordErrorKind {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RequestsRecordRefusal => "requests-record-refusal",
            Self::RequestsStateRefusal => "requests-state-refusal",
            Self::DoorModeFloorRefusal => "door-mode-floor-refusal",
            Self::DoorModeSettingRefusal => "door-mode-setting-refusal",
            Self::DoorModeEvidenceRefusal => "door-mode-evidence-refusal",
            Self::ExecuteCommandVerdictShape => "execute-command-verdict-shape",
            Self::RequestsRewriteRequired => "requests-rewrite-required",
            Self::RequestsSourceConflict => "requests-source-conflict",
            Self::RequestsAnswer => "requests-answer",
            Self::Shape(error) => error.0,
        }
    }
}

impl RecordError {
    fn input(kind: RecordErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn into_parts(self) -> (RecordErrorKind, String) {
        (self.kind, self.detail)
    }
}

/// The detail may contain record-controlled text. Display is diagnostic only;
/// a caller publishing a single-line refusal must escape it at that boundary.
impl std::fmt::Display for RecordError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}: {}", self.kind.name(), self.detail)
    }
}

impl std::error::Error for RecordError {}

/// Maximum retained workspace output size.
pub const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum declared upload output size.
pub const MAX_UPLOAD_OUTPUT_LIMIT: u64 = 1024 * 1024 * 1024;
/// Maximum recorded first stderr line size.
pub const STDERR_FIRST_LINE_BYTES: usize = 1024;
/// Maximum recorded stderr tail size.
pub const STDERR_TAIL_BYTES: usize = 4096;

/// Bind stored request identity and context to their observed SHA-256 digests.
///
/// # Panics
/// Panics only if a digest exceeds the text bound, which the fixed SHA-256
/// representation cannot arrange.
#[must_use]
pub fn binding(source: &Value) -> Binding {
    let context = if source.get("id").is_some() && source.get("loop").is_some() {
        [
            "id",
            "loop",
            "run",
            "worker_uid",
            "class",
            "operation",
            "shape_key",
            "filed_at",
            "mode",
            "would_do",
        ]
        .into_iter()
        .map(|field| (field.to_owned(), source[field].clone()))
        .collect::<serde_json::Map<_, _>>()
        .into()
    } else {
        source.clone()
    };
    let context_digest = crate::rubric::sha256_digest(context.to_string().as_bytes());
    let request_id = source["id"].as_str().map_or_else(
        || context_digest.clone(),
        |id| crate::rubric::sha256_digest(id.as_bytes()),
    );
    Binding {
        request_id: request_id.try_into().expect("SHA-256 text"),
        context_digest: context_digest.try_into().expect("SHA-256 text"),
    }
}

/// Translate a rejected command shape into the stored record refusal.
#[must_use]
pub fn shape_error(error: ShapeError) -> RecordError {
    refusal(RecordErrorKind::Shape(error), "invalid command observation")
}

/// Accept an allowed verdict or turn a rejected verdict into its refusal.
///
/// # Errors
/// Returns the refusal named by a non-allow verdict.
pub fn accept(verdict: Option<Verdict>) -> Result<(), RecordError> {
    let Some(verdict) = verdict else {
        return Ok(());
    };
    if verdict.judgement == Judgement::Allow {
        return Ok(());
    }
    let rule = verdict
        .correction
        .as_ref()
        .map(|correction| correction.rule.as_str());
    let kind = match rule {
        Some("door-mode-floor-refusal") => RecordErrorKind::DoorModeFloorRefusal,
        Some("door-mode-setting-refusal") => RecordErrorKind::DoorModeSettingRefusal,
        Some("door-mode-evidence-refusal") => RecordErrorKind::DoorModeEvidenceRefusal,
        Some("requests-record-refusal") => RecordErrorKind::RequestsRecordRefusal,
        _ => RecordErrorKind::ExecuteCommandVerdictShape,
    };
    Err(refusal(kind, verdict.reason.as_str()))
}

/// Validate runner diagnostics, including the first stderr line; absence means unrecorded.
#[must_use]
pub fn valid_runner_fields(value: &Value) -> bool {
    let exit = &value["agent_runner_exit"];
    let valid_exit = exit.is_null()
        || exit.as_object().is_some_and(|object| {
            object.len() == 1
                && (object
                    .get("code")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n <= 255)
                    || object
                        .get("signal")
                        .and_then(Value::as_u64)
                        .is_some_and(|n| (1..=64).contains(&n)))
        });
    valid_exit
        && if value["agent_status"].is_string() {
            value.get("agent_runner_first_line").is_none_or(|line| {
                line.as_str().is_some_and(|line| {
                    line.len() <= STDERR_FIRST_LINE_BYTES
                        && !line.contains(['\n', '\r'])
                        && (value["agent_status"] != "verdict" || line.is_empty())
                })
            })
        } else {
            value.get("agent_runner_first_line").is_none()
        }
        && value.get("agent_runner_stderr_tail").is_none_or(|tail| {
            matches!(
                value["agent_status"].as_str(),
                Some("failure" | "timeout" | "invalid-output")
            ) && tail
                .as_str()
                .is_some_and(|text| text.len() <= STDERR_TAIL_BYTES)
        })
        && (value["agent_status"] != "verdict" || exit.is_null() || exit == &json!({"code":0}))
}

#[must_use]
pub fn valid_detail(value: &Value) -> bool {
    let keys = [
        "words",
        "checkout_path",
        "checkout_ref",
        "checkout_commit",
        "wrapper_exit_status",
        "wrapper_wall_seconds",
        "wrapper_user_cpu_seconds",
        "wrapper_system_cpu_seconds",
        "preparation_wall_seconds",
        "tree_clean",
        "tree_change_count",
        "discarded",
    ];
    if value.as_object().is_none_or(|object| {
        object.len() != keys.len() || keys.iter().any(|key| !object.contains_key(*key))
    }) {
        return false;
    }
    let Some(words) = value["words"].as_array().and_then(|words| {
        words
            .iter()
            .map(|word| word.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
    }) else {
        return false;
    };
    crate::checks::compute::validate_words(&words).is_ok()
        && (value["tree_clean"].is_null() || value["tree_clean"].as_bool().is_some())
        && (value["tree_change_count"].is_null() || value["tree_change_count"].as_u64().is_some())
        && (value["tree_clean"].is_null() == value["tree_change_count"].is_null())
        && (value["tree_clean"].is_null()
            || value["tree_clean"].as_bool() == Some(value["tree_change_count"] == 0))
        && (value["discarded"].is_null()
            || value["discarded"].as_object().is_some_and(|object| {
                object.len() == 2
                    && object.get("tracked").is_some_and(|v| v.as_u64().is_some())
                    && object
                        .get("untracked")
                        .is_some_and(|v| v.as_u64().is_some())
            }))
        && (value["checkout_path"].is_null()
            || value["checkout_path"]
                .as_str()
                .is_some_and(|s| s.starts_with('/') && s.len() <= 4096))
        && (value["checkout_ref"].is_null()
            || value["checkout_ref"]
                .as_str()
                .is_some_and(|s| s.starts_with("refs/heads/lane/") && s.len() <= 160))
        && (value["checkout_commit"].is_null()
            || value["checkout_commit"].as_str().is_some_and(|s| {
                [40, 64].contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
            }))
        && (value["wrapper_exit_status"].is_null()
            || value["wrapper_exit_status"].as_i64().is_some())
        && (value["wrapper_user_cpu_seconds"].is_null()
            == value["wrapper_system_cpu_seconds"].is_null())
        && [
            "wrapper_wall_seconds",
            "wrapper_user_cpu_seconds",
            "wrapper_system_cpu_seconds",
            "preparation_wall_seconds",
        ]
        .iter()
        .all(|key| {
            value[*key].is_null()
                || value[*key]
                    .as_f64()
                    .is_some_and(|wall| wall.is_finite() && wall >= 0.0)
        })
}

pub const RECORD_KEYS: [&str; 20] = [
    "schema",
    "id",
    "loop",
    "run",
    "worker_uid",
    "class",
    "shape_key",
    "operation",
    "mirror_ref",
    "mode",
    "floor",
    "class_setting",
    "loop_setting",
    "would_do",
    "effect",
    "state",
    "mark_reason",
    "review",
    "label",
    "filed_at",
];

fn refusal(kind: RecordErrorKind, detail: impl Into<String>) -> RecordError {
    RecordError::input(kind, detail)
}

#[must_use]
fn exact(value: &Value, keys: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
    })
}

#[must_use]
fn word(value: &Value, limit: usize) -> bool {
    value
        .as_str()
        .is_some_and(|word| !word.is_empty() && word.len() <= limit)
}

pub use crate::policy::DoorMode as Mode;

/// A first setting with its source and floor evidence.
#[derive(Clone, Debug)]
pub struct ModeSetting(Value);

impl ModeSetting {
    /// Build the first recorded setting for a class or loop.
    ///
    /// # Errors
    ///
    /// Refuses a below-floor choice or missing setter and evidence.
    pub fn first(
        mode: Mode,
        floor: Mode,
        setter: &str,
        evidence: &str,
        at: &str,
    ) -> Result<Self, RecordError> {
        mode.within(floor)?;
        let value = json!({"mode":mode.as_str(),"floor":floor.as_str(),"setter":setter,
            "evidence":evidence,"set_at":at,"revision":1,"citations":[]});
        Self::decode(value)
    }

    /// Record a later setting with its exact cited request identifiers.
    ///
    /// # Errors
    ///
    /// Refuses an invalid setting, citation, or revision overflow.
    pub fn changed(
        &self,
        mode: Mode,
        floor: Mode,
        setter: &str,
        evidence: &str,
        at: &str,
        citations: &[String],
    ) -> Result<Self, RecordError> {
        let revision = self.0["revision"]
            .as_u64()
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| {
                refusal(
                    RecordErrorKind::RequestsRecordRefusal,
                    "setting revision is full",
                )
            })?;
        Self::decode(
            json!({"mode":mode.as_str(),"floor":floor.as_str(),"setter":setter,
            "evidence":evidence,"set_at":at,"revision":revision,"citations":citations}),
        )
    }

    /// Validate one exact setting record.
    ///
    /// # Errors
    ///
    /// Refuses an older shape, missing evidence, or below-floor setting.
    pub fn decode(value: Value) -> Result<Self, RecordError> {
        if !exact(
            &value,
            &[
                "mode",
                "floor",
                "setter",
                "evidence",
                "set_at",
                "revision",
                "citations",
            ],
        ) {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "mode setting shape differs",
            ));
        }
        let malformed = || {
            refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "mode setting shape differs",
            )
        };
        let citations: Vec<String> =
            serde_json::from_value(value["citations"].clone()).map_err(|_| malformed())?;
        let evidence = crate::policy::SettingEvidence {
            setter: value["setter"].as_str().ok_or_else(malformed)?,
            evidence: value["evidence"].as_str().ok_or_else(malformed)?,
            set_at: value["set_at"].as_str().ok_or_else(malformed)?,
            revision: value["revision"].as_u64().ok_or_else(malformed)?,
            citations: &citations,
        };
        accept(crate::policy::setting_evidence(&binding(&value), &evidence).map_err(shape_error)?)?;
        let mode = value["mode"]
            .as_str()
            .and_then(Mode::parse)
            .ok_or_else(|| refusal(RecordErrorKind::RequestsRecordRefusal, "mode is invalid"))?;
        let floor = value["floor"]
            .as_str()
            .and_then(Mode::parse)
            .ok_or_else(|| refusal(RecordErrorKind::RequestsRecordRefusal, "floor is invalid"))?;
        mode.within(floor)?;
        Ok(Self(value))
    }

    /// Exact serialized setting.
    #[must_use]
    pub const fn value(&self) -> &Value {
        &self.0
    }
}

/// A checked legacy schema-six or workspace schema-seven door request.
#[derive(Clone, Debug)]
pub struct DoorRecord(Value);

/// Checked common decision facts supplied by the lane's common-row adapter.
pub struct DoorDecision<'a> {
    pub outcome: &'a Value,
    pub reason: &'a str,
    pub adjudicated: bool,
}

/// Checked common state and review facts for one door projection.
pub struct DoorProjection<'a> {
    pub common_id: &'a str,
    pub marked: bool,
    pub review_id: Option<&'a str>,
    pub review_at: Option<&'a str>,
    pub decision: Option<DoorDecision<'a>>,
    pub at: &'a str,
}

/// Whether this terminal effect names a withdrawal made without a service claim.
#[must_use]
pub fn unclaimed_withdrawal_effect(effect: &Value) -> bool {
    matches!(effect["state"].as_str(), Some("refused" | "interrupted"))
        && matches!(
            effect["reason"].as_str(),
            Some(
                "door-disconnect-refusal"
                    | "door-request-deadline"
                    | "door-abandoned"
                    | "door-handler-ended"
                    | "door-handler-panicked"
            )
        )
        && [
            "output_bytes",
            "stdout_bytes",
            "stderr_bytes",
            "stdin_bytes",
        ]
        .iter()
        .all(|field| effect[*field].is_null() || effect[*field] == 0)
        && (effect["exit_status"].is_null() || effect["exit_status"] == 125)
}

/// Compare execution effects without the observations overlaid by a reply.
#[must_use]
pub fn same_execution_effect(left: &Value, right: &Value) -> bool {
    let mut left = left.clone();
    let mut right = right.clone();
    left["ending"]["final_write"] = Value::Null;
    right["ending"]["final_write"] = Value::Null;
    if left["ending"].get("workspace_route").is_some()
        && right["ending"].get("workspace_route").is_some()
    {
        for key in [
            "final_frame_ms",
            "final_frame_attempts",
            "final_frame_successes",
        ] {
            left["ending"]["workspace_route"][key] = Value::Null;
            right["ending"]["workspace_route"][key] = Value::Null;
        }
    } else {
        if let Some(ending) = left["ending"].as_object_mut() {
            ending.remove("workspace_route");
        }
        if let Some(ending) = right["ending"].as_object_mut() {
            ending.remove("workspace_route");
        }
    }
    left == right
}

/// Copy a reply observation as a pair; an update with an omitted route retains it.
fn overlay_reply_observation(target: &mut Value, observed: &Value, known_only: bool) {
    if known_only && observed["final_write"] == "unknown" && target["final_write"] != "unknown" {
        return;
    }
    if !known_only || observed["final_write"] != "unknown" {
        target["final_write"] = observed["final_write"].clone();
    }
    if let Some(route) = observed.get("workspace_route") {
        target["workspace_route"] = route.clone();
    } else if known_only
        && observed["final_write"] != "unknown"
        && let Some(ending) = target.as_object_mut()
    {
        ending.remove("workspace_route");
    }
}

/// Maximum raw frame prefix retained by a workspace preflight refusal.
pub const MAX_WORKSPACE_PREFLIGHT_BYTES: usize = 65_536;

// Evidence is a prefix, independently of the larger transport-frame bound.
fn preflight_words(check: &str, value: &Value) -> bool {
    if (!matches!(check, "door-request-refusal" | "door-changed-ref-refusal")
        && value.get("schema") == Some(&json!(3))
        && (value.get("wire_bytes").is_some() || value.get("truncated").is_some()))
        || check.starts_with("door-workspace-")
    {
        let maximum = MAX_WORKSPACE_PREFLIGHT_BYTES;
        return matches!(
            check,
            "door-workspace-unregistered"
                | "door-workspace-context-differs"
                | "door-workspace-protocol-refusal"
        ) && exact(value, &["schema", "wire_bytes", "truncated"])
            && value["schema"] == 3
            && value["wire_bytes"].as_array().is_some_and(|bytes| {
                bytes.len() <= maximum
                    && bytes
                        .iter()
                        .all(|byte| byte.as_u64().is_some_and(|byte| byte <= 255))
                    && (value["truncated"] == false
                        || (value["truncated"] == true && bytes.len() == maximum))
            });
    }
    if value.to_string().len() > 65_536 {
        return false;
    }
    // Legacy envelope/ref checks can precede argv decoding; retain their contract.
    matches!(check, "door-request-refusal" | "door-changed-ref-refusal")
        || value.as_array().is_some_and(|words| {
            words.len() <= 128
                && words.iter().all(|word| {
                    word.as_array().is_some_and(|bytes| {
                        bytes.len() <= 4096
                            && bytes
                                .iter()
                                .all(|byte| byte.as_u64().is_some_and(|byte| byte <= 255))
                    })
                })
        })
}

fn validate_workspace_effect(value: &Value) -> Result<(), RecordError> {
    let detail = crate::workspace::WorkspaceEffect::decode(
        value["effect"]["workspace"].clone(),
        value["class"].as_str().unwrap_or_default(),
        value["loop"].as_str().unwrap_or_default(),
        value["run"].as_str().unwrap_or_default(),
    )
    .map_err(|e| refusal(RecordErrorKind::RequestsRecordRefusal, e.to_string()))?;
    let exit = match &detail.result.outcome {
        crate::workspace::Outcome::Exited { code } => json!(code),
        _ => Value::Null,
    };
    let exit = match value["effect"]["workspace_node"]["start_failure"]["kind"].as_str() {
        Some("not-found") => json!(127),
        Some("not-executable" | "other") => json!(126),
        _ => exit,
    };
    if value["effect"]["exit_status"] != exit
        || (value["effect"]["state"] == "pending"
            && (detail.result.outcome != crate::workspace::Outcome::Unknown
                || !detail.steps.is_empty()))
    {
        return Err(refusal(
            RecordErrorKind::RequestsRecordRefusal,
            "workspace outcome differs",
        ));
    }
    if value["class"] != "compute" || value["shape_key"] != detail.context_digest {
        return Err(refusal(
            RecordErrorKind::RequestsRecordRefusal,
            "workspace learning identity differs",
        ));
    }
    Ok(())
}

pub fn workspace_node_result_matches(node: &Value, state: &Value) -> bool {
    let outcome = node["result"]["outcome"]["kind"].as_str();
    let no_work = node["child_started"] == false;
    if no_work
        && node["start_failure"].is_null()
        && (!node["steps"].as_array().is_some_and(Vec::is_empty) || node["output_bytes"] != 0)
    {
        return false;
    }
    let (ending, cause, valid) = match node["node_reason"].as_str() {
        Some("node-complete") => (
            "completed",
            None,
            outcome != Some("Unknown") && !no_work && node["output_incomplete"] == false,
        ),
        Some("node-deadline") => (
            if no_work {
                "not-started"
            } else {
                "interrupted"
            },
            Some("node-command-deadline"),
            outcome == Some("TimedOut"),
        ),
        Some(
            "node-stopped"
            | "node-input-closed"
            | "node-heartbeat-silence"
            | "node-malformed-control",
        ) => {
            let cause = match node["node_reason"].as_str() {
                Some("node-stopped") => "stop",
                Some("node-input-closed") => "input-closed",
                Some("node-heartbeat-silence") => "heartbeat-silence",
                _ => "malformed-control",
            };
            (
                if no_work {
                    "not-started"
                } else {
                    "interrupted"
                },
                Some(cause),
                true,
            )
        }
        Some("node-output-limit") => (
            "refused",
            Some("output-limit"),
            node["start_failure"].is_null()
                || (node["child_started"] == true && outcome == Some("Unknown")),
        ),
        Some("node-start-failed") => (
            if no_work {
                "not-started"
            } else {
                "interrupted"
            },
            Some("start-failed"),
            outcome == Some("Unknown")
                && node["child_started"].as_bool().is_some()
                && node["output_incomplete"] == false
                && node["start_failure"].is_object(),
        ),
        Some("node-output-incomplete") => (
            "incomplete",
            Some("held-output"),
            node["output_incomplete"] == true
                && (node["start_failure"].is_null()
                    || (node["child_started"] == true && outcome == Some("Unknown"))),
        ),
        Some("unobserved") => (
            "unknown",
            Some("route-incomplete"),
            outcome == Some("Unknown")
                && node["child_started"].is_null()
                && node["steps"].as_array().is_some_and(Vec::is_empty)
                && node["output_incomplete"] == true,
        ),
        _ => return false,
    };
    valid && node["ending"] == ending && *state == ending && node["cause"].as_str() == cause
}

/// Bind a failed start to the attempted step in the recorded exact execution.
pub fn workspace_start_failure_matches(node: &Value, execution: &Value) -> bool {
    let failure = &node["start_failure"];
    match node["node_reason"].as_str() {
        Some("node-start-failed") => {}
        Some("node-output-incomplete" | "node-output-limit") if failure.is_object() => {
            if node["child_started"] != true {
                return false;
            }
        }
        _ => return failure.is_null(),
    }
    if !exact(failure, &["kind", "step_index"])
        || !matches!(
            failure["kind"].as_str(),
            Some("not-found" | "not-executable" | "other")
        )
    {
        return false;
    }
    let Some(index) = failure["step_index"].as_u64() else {
        return false;
    };
    let steps = node["steps"].as_array();
    match execution["kind"].as_str() {
        Some("Sequence") => {
            execution["steps"]
                .as_array()
                .is_some_and(|commands| index < commands.len() as u64)
                && steps.is_some_and(|steps| {
                    steps.len() as u64 == index + 1
                        && steps
                            .last()
                            .is_some_and(|step| step["outcome"]["kind"] == "Unknown")
                })
                && node["child_started"] == (index > 0)
        }
        Some("Argv" | "Shell") => {
            index == 0 && steps.is_some_and(Vec::is_empty) && node["child_started"] == false
        }
        _ => false,
    }
}

fn validate_workspace_node(value: &Value) -> Result<(), RecordError> {
    let node = &value["effect"]["workspace_node"];
    if !exact(
        node,
        &[
            "node_reason",
            "entry_version",
            "entry_version_differs",
            "output_incomplete",
            "child_started",
            "start_failure",
            "output_bytes",
            "result",
            "steps",
            "ending",
            "cause",
            "door_cause",
        ],
    ) || !workspace_node_result_matches(node, &value["effect"]["state"])
        || !workspace_start_failure_matches(
            node,
            &value["effect"]["workspace"]["envelope"]["execution"],
        )
        || !node["entry_version"].as_str().is_some_and(|version| {
            !version.is_empty()
                && version.len() <= 80
                && version.bytes().all(|byte| byte.is_ascii_graphic())
        })
        || node["entry_version_differs"].as_bool().is_none()
        || node["output_incomplete"].as_bool().is_none()
        || !(node["child_started"].is_null() || node["child_started"].is_boolean())
        || node["output_bytes"]
            .as_u64()
            .is_none_or(|bytes| bytes > (MAX_OUTPUT_BYTES + 8192) as u64)
        || !(node["cause"].is_null() || word(&node["cause"], 80))
        || !(node["door_cause"].is_null() || word(&node["door_cause"], 80))
        || node["result"] != value["effect"]["workspace"]["result"]
        || node["steps"] != value["effect"]["workspace"]["steps"]
    {
        return Err(refusal(
            RecordErrorKind::RequestsRecordRefusal,
            "workspace node observation differs",
        ));
    }
    Ok(())
}

fn validate_workspace_judgement(value: &Value) -> Result<(), RecordError> {
    let input = &value["workspace_agent_input"];
    let reasons = input["miss_reasons"]
        .as_array()
        .filter(|reasons| reasons.len() <= 16)
        .ok_or_else(|| {
            refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "workspace judgement reasons differ",
            )
        })?;
    if !reasons.iter().all(|reason| {
        reason
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 256)
    }) {
        return Err(refusal(
            RecordErrorKind::RequestsRecordRefusal,
            "workspace judgement reasons differ",
        ));
    }
    let detail = crate::workspace::WorkspaceEffect::decode(
        value["effect"]["workspace"].clone(),
        "compute",
        value["loop"].as_str().unwrap_or_default(),
        value["run"].as_str().unwrap_or_default(),
    )
    .map_err(|error| refusal(RecordErrorKind::RequestsRecordRefusal, error.to_string()))?;
    if value["schema"] != 7
        || value["operation"] != "compute-workspace"
        || value["would_do_source"] != "agent"
    {
        return Err(refusal(
            RecordErrorKind::RequestsRecordRefusal,
            "workspace judgement input differs from exact execution",
        ));
    }
    crate::workspace::validate_agent_observation(input, &detail.envelope, &detail.grant)
        .map_err(|error| refusal(RecordErrorKind::RequestsRecordRefusal, error.to_string()))?;
    Ok(())
}

/// Unobserved terminal facts, also used by the explicit historical rewrite.
#[must_use]
pub fn unobserved_ending() -> Value {
    json!({"cause":"unobserved","wall_clock":"unobserved","final_write":"unknown","local_child":"unobserved",
        "remote":{"state":"unconfirmed","bound_seconds":null,"configured_seconds":null,
            "local_spawn_unix_ns":null,"start":"unobserved"}})
}

/// Discard pending placeholders when no terminal measurement was observed.
///
/// # Panics
/// Panics if `effect` is not an object; callers supply a mutable effect object
/// while constructing or converting a record.
pub fn unknown_effect_measurements(effect: &mut Value) {
    for key in [
        "stdin_bytes",
        "stdout_bytes",
        "stderr_bytes",
        "queue_wall_seconds",
        "mediation_wall_seconds",
        "compute_wall_seconds",
        "exit_status",
    ] {
        effect[key] = Value::Null;
    }
    if effect.get("output_bytes").is_some() {
        effect["output_bytes"] = Value::Null;
    }
}

fn valid_workspace_route_write(value: &Value, route: &Value) -> bool {
    match value["final_write"].as_str() {
        Some("unknown") => {
            route["final_frame_attempts"].is_null()
                && route["final_frame_successes"].is_null()
                && route["final_frame_ms"].is_null()
        }
        Some("not-attempted") => {
            route["final_frame_attempts"] == 0
                && route["final_frame_successes"] == 0
                && route["final_frame_ms"].is_null()
        }
        Some("failed") => {
            route["final_frame_attempts"] == 1
                && route["final_frame_successes"] == 0
                && route["final_frame_ms"].is_null()
        }
        Some("succeeded-locally") => {
            route["final_frame_attempts"] == 1
                && route["final_frame_successes"] == 1
                && route["final_frame_ms"].as_u64().is_some()
        }
        _ => false,
    }
}

#[must_use]
fn valid_ending(value: &Value) -> bool {
    let remote = &value["remote"];
    let mut keys = vec![
        "cause",
        "wall_clock",
        "final_write",
        "local_child",
        "remote",
    ];
    if let Some(route) = value.get("workspace_route") {
        keys.push("workspace_route");
        if !exact(
            route,
            &[
                "receipt_ms",
                "node_start_ms",
                "terminal_ms",
                "final_frame_ms",
                "final_frame_attempts",
                "final_frame_successes",
            ],
        ) || route["receipt_ms"] != 0
            || !["node_start_ms", "terminal_ms", "final_frame_ms"]
                .iter()
                .all(|key| route[*key].is_null() || route[*key].as_u64().is_some())
            || !valid_workspace_route_write(value, route)
            || (route["terminal_ms"].as_u64().is_some_and(|terminal| {
                route["node_start_ms"]
                    .as_u64()
                    .is_some_and(|start| terminal < start)
            }))
            || (route["final_frame_ms"].as_u64().is_some_and(|end| {
                route["terminal_ms"]
                    .as_u64()
                    .is_some_and(|terminal| end < terminal)
            }))
        {
            return false;
        }
    }
    exact(value, &keys)
        && matches!(
            value["wall_clock"].as_str(),
            Some("monotonic-awake" | "unobserved")
        )
        && matches!(
            value["cause"].as_str(),
            Some(
                "unobserved"
                    | "child-exit"
                    | "deadline"
                    | "refusal"
                    | "transport"
                    | "handler-failure"
                    | "observation-failure"
                    | "disconnect"
                    | "abandoned"
            )
        )
        && matches!(
            value["final_write"].as_str(),
            Some("unknown" | "not-attempted" | "failed" | "succeeded-locally")
        )
        && matches!(
            value["local_child"].as_str(),
            Some("unobserved" | "not-started" | "spawned" | "reaped")
        )
        && exact(
            remote,
            &[
                "state",
                "bound_seconds",
                "configured_seconds",
                "local_spawn_unix_ns",
                "start",
            ],
        )
        && matches!(
            remote["state"].as_str(),
            Some("unconfirmed" | "not-started")
        )
        && remote["start"] == "unobserved"
        && (remote["configured_seconds"].is_null()
            || remote["configured_seconds"]
                .as_f64()
                .is_some_and(|n| n.is_finite() && n > 0.0))
        && (remote["bound_seconds"].is_null()
            || remote["bound_seconds"]
                .as_f64()
                .is_some_and(|n| n.is_finite() && n > 0.0))
        && (remote["local_spawn_unix_ns"].is_null()
            || remote["local_spawn_unix_ns"].as_str().is_some_and(|s| {
                !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_digit())
            }))
}

impl DoorRecord {
    /// Check immutable source fields before projecting common state.
    ///
    /// # Errors
    /// Refuses a changed source identity.
    pub fn check_source(&self, saved: &Self) -> Result<(), RecordError> {
        for field in [
            "id",
            "loop",
            "run",
            "worker_uid",
            "class",
            "operation",
            "shape_key",
            "filed_at",
        ] {
            if self.value()[field] != saved.value()[field] {
                return Err(refusal(RecordErrorKind::RequestsSourceConflict, self.id()));
            }
        }
        Ok(())
    }

    /// Project a checked common decision and retained execution effect onto this record.
    ///
    /// # Errors
    /// Refuses changed source identity, oversized decision reasons or an invalid result.
    pub fn project(
        &self,
        saved: &Self,
        projection: DoorProjection<'_>,
    ) -> Result<Self, RecordError> {
        self.check_source(saved)?;
        if !self.value()["label"].is_null() && projection.decision.is_none() {
            return Err(refusal(RecordErrorKind::RequestsSourceConflict, self.id()));
        }
        let mut value = self.value().clone();
        let review = projection
            .review_id
            .zip(projection.review_at)
            .map_or(Value::Null, |(id, at)| json!({"id":id,"at":at}));
        if projection.marked {
            value["state"] = json!("marked");
            value["mark_reason"] = json!("common request review");
            value["review"] = review;
        } else if let Some(decision) = projection.decision {
            if decision.reason.len() > 1024 {
                return Err(refusal(
                    RecordErrorKind::RequestsAnswer,
                    projection.common_id,
                ));
            }
            let label_at = saved.value()["label"]["at"]
                .as_str()
                .unwrap_or(projection.at);
            let review_id = if decision.adjudicated {
                projection.review_id
            } else {
                None
            };
            value["label"] = json!({"treatment":decision.outcome,"reason":decision.reason,"adjudicator":"requests-helper","at":label_at,"request_id":self.id(),"shape_key":value["shape_key"],"would_do":value["would_do"],"review_id":review_id});
            value["state"] = json!("adjudicated");
            value["decision_tier"] = json!("superloop");
            if decision.adjudicated {
                value["review"] = review;
            }
        }
        // The common commit may be newer than the compatibility custody projection.
        // Only the door owner can supply this validated effect evidence. A checked
        // reply records one observation, so two known writes cannot disagree;
        // the lane wins only for older compatibility rows that do.
        if saved.value()["effect"]["state"] != "pending" {
            let same_effect = same_execution_effect(&value["effect"], &saved.value()["effect"]);
            let observed_ending = value["effect"]["ending"].clone();
            value["effect"] = saved.value()["effect"].clone();
            if same_effect {
                overlay_reply_observation(&mut value["effect"]["ending"], &observed_ending, true);
            }
        }
        Self::decode(value)
    }

    /// Overlay observed ending fields without changing the execution outcome.
    ///
    /// # Errors
    /// Refuses an ending that makes the full stored record invalid.
    pub fn update_ending(&mut self, ending: &Value) -> Result<(), RecordError> {
        let mut value = self.value().clone();
        let current = &value["effect"]["ending"];
        let current_route = current.get("workspace_route");
        let reply_route = ending.get("workspace_route");
        if current_route
            .zip(reply_route)
            .is_some_and(|(stored, reply)| {
                ["receipt_ms", "node_start_ms", "terminal_ms"]
                    .iter()
                    .any(|field| stored[*field] != reply[*field])
            })
        {
            return Err(refusal(
                RecordErrorKind::RequestsStateRefusal,
                "reply execution timing differs",
            ));
        }
        if current["final_write"] != "unknown"
            && ending["final_write"] != "unknown"
            && (current["final_write"] != ending["final_write"]
                || current_route
                    .zip(reply_route)
                    .is_some_and(|(stored, reply)| stored != reply))
        {
            return Err(refusal(
                RecordErrorKind::RequestsStateRefusal,
                "reply observation differs",
            ));
        }
        if current["final_write"] != "unknown" && ending["final_write"] == "unknown" {
            if current_route.is_none()
                && let Some(route) = reply_route
            {
                value["effect"]["ending"]["workspace_route"] = route.clone();
            }
        } else {
            overlay_reply_observation(&mut value["effect"]["ending"], ending, false);
        }
        *self = Self::decode(value)?;
        Ok(())
    }

    /// Decode the one record shape used by the door and request tools.
    ///
    /// # Errors
    ///
    /// Refuses a malformed or older record before any mutation.
    #[allow(clippy::too_many_lines)]
    pub fn decode(value: Value) -> Result<Self, RecordError> {
        if matches!(value["schema"].as_u64(), Some(3..=5)) {
            return Err(refusal(
                RecordErrorKind::RequestsRewriteRequired,
                "schema three, four or five requires requests rewrite LOOP --dry-run",
            ));
        }
        let mut keys: Vec<_> = RECORD_KEYS
            .iter()
            .chain(judgement::KEYS.iter())
            .copied()
            .collect();
        for key in [
            "agent_runner_exit",
            "agent_runner_stderr_tail",
            "agent_runner_first_line",
            "workspace_agent_input",
        ] {
            if value.get(key).is_some() {
                keys.push(key);
            }
        }
        if !matches!(value["schema"].as_u64(), Some(6 | 7)) {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "schema must equal 6 or 7",
            ));
        }
        if (value["schema"] == 7) != (value["operation"] == "compute-workspace") {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "workspace operation requires schema seven exclusively",
            ));
        }
        if !exact(&value, &keys) {
            let missing = keys
                .iter()
                .filter(|key| value.get(**key).is_none())
                .copied()
                .collect::<Vec<_>>();
            let extra = value
                .as_object()
                .map(|object| {
                    object
                        .keys()
                        .filter(|key| !keys.contains(&key.as_str()))
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                format!(
                    "request shape or schema differs; missing fields: {}; unexpected fields: {}",
                    missing.join(", "),
                    extra.join(", ")
                ),
            ));
        }
        if !judgement::valid(&value) {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                format!(
                    "judgement evidence differs: {}",
                    judgement::invalid_field(&value)
                ),
            ));
        }
        for (key, limit) in [
            ("id", 160),
            ("loop", 80),
            ("run", 64),
            ("class", 80),
            ("shape_key", 256),
            ("operation", 80),
            ("mirror_ref", 160),
            ("filed_at", 64),
        ] {
            if !word(&value[key], limit) {
                return Err(refusal(
                    RecordErrorKind::RequestsRecordRefusal,
                    format!("{key} is invalid"),
                ));
            }
        }
        if value["worker_uid"]
            .as_u64()
            .and_then(|uid| u32::try_from(uid).ok())
            .is_none()
            || value["id"]
                .as_str()
                .and_then(|id| id.split_once(':'))
                .is_none_or(|(run, nonce)| {
                    run != value["run"].as_str().unwrap_or_default()
                        || nonce.is_empty()
                        || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "request identity is invalid",
            ));
        }
        let floor = value["floor"]
            .as_str()
            .and_then(Mode::parse)
            .ok_or_else(|| refusal(RecordErrorKind::RequestsRecordRefusal, "floor is invalid"))?;
        let mode = value["mode"]
            .as_str()
            .and_then(Mode::parse)
            .ok_or_else(|| refusal(RecordErrorKind::RequestsRecordRefusal, "mode is invalid"))?;
        mode.within(floor)?;
        let class = ModeSetting::decode(value["class_setting"].clone())?;
        let loop_setting = ModeSetting::decode(value["loop_setting"].clone())?;
        let class_mode = class.value()["mode"]
            .as_str()
            .and_then(Mode::parse)
            .ok_or_else(|| {
                refusal(
                    RecordErrorKind::RequestsRecordRefusal,
                    "class mode is invalid",
                )
            })?;
        let loop_mode = loop_setting.value()["mode"]
            .as_str()
            .and_then(Mode::parse)
            .ok_or_else(|| {
                refusal(
                    RecordErrorKind::RequestsRecordRefusal,
                    "loop mode is invalid",
                )
            })?;
        // A pending wrong enforced answer can impose audit before its mode history is repaired.
        if mode > crate::policy::effective_mode(class_mode, loop_mode, floor, false) {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "setting snapshot differs",
            ));
        }
        if !exact(&value["would_do"], &["decision", "reason"])
            || !matches!(
                value["would_do"]["decision"].as_str(),
                Some("allow" | "refuse" | "undecided" | "refer")
            )
            || !word(&value["would_do"]["reason"], 1024)
        {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "would-do or reason differs",
            ));
        }
        let effect_pending = value["effect"]["state"] == "pending";
        let ref_check = &value["effect"]["ref_check"];
        let mut effect_keys = vec![
            "ending",
            "state",
            "reason",
            "exit_status",
            "ref_check",
            "stdin_bytes",
            "stdout_bytes",
            "stderr_bytes",
            "queue_wall_seconds",
            "mediation_wall_seconds",
            "compute_wall_seconds",
        ];
        let preflight = value["state"] == "preflight-refused";
        if preflight {
            effect_keys.push("preflight");
            let detail = &value["effect"]["preflight"];
            let check = detail["check"].as_str().unwrap_or_default();
            if !exact(detail, &["check", "words"])
                || !preflight_words(check, &detail["words"])
                || !matches!(
                    check,
                    "door-changed-ref-refusal"
                        | "door-request-refusal"
                        | "door-review-compute-refusal"
                        | "door-transport-pending"
                        | "door-caller-authority-refusal"
                        | "door-compute-unregistered"
                        | "door-compute-root-refusal"
                        | "door-requests-unregistered"
                        | "door-compute-words-refusal"
                        | "door-compute-wrapper-refusal"
                        | "door-compute-command-refusal"
                        | "door-compute-locked-refusal"
                        | "door-workspace-unregistered"
                        | "door-workspace-context-differs"
                        | "door-workspace-protocol-refusal"
                )
                || value["class"] != "preflight"
                || value["operation"] != "preflight"
                || value["shape_key"] != format!("preflight:{check}")
                || value["effect"]["state"] != "refused"
                || value["effect"]["reason"] != check
                || value["effect"]["exit_status"] != 125
                || value["effect"]["ref_check"] != "not-reached"
                || !value["effect"]["queue_wall_seconds"].is_null()
                || value["effect"]["compute_wall_seconds"] != 0.0
                || ["stdin_bytes", "stdout_bytes"]
                    .iter()
                    .any(|key| value["effect"][key] != 0)
                || (check != "door-compute-root-refusal" && value["effect"]["stderr_bytes"] != 0)
                || value["would_do"] != json!({"decision":"refuse","reason":check})
                || value["would_do_source"] != "fast-lane"
                || !value["matched_rule"].is_null()
                || ["review", "label", "mark_reason"]
                    .iter()
                    .any(|key| !value[key].is_null())
            {
                return Err(refusal(
                    RecordErrorKind::RequestsRecordRefusal,
                    "preflight refusal differs",
                ));
            }
        } else if value["operation"] == "preflight" || value["class"] == "preflight" {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "preflight state is absent",
            ));
        }
        if preflight
            && ["bound", "output_bytes"]
                .iter()
                .any(|key| value["effect"].get(key).is_some())
        {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "preflight refusals cannot contain upload output evidence",
            ));
        }
        if value["effect"].get("bound").is_some() != value["effect"].get("output_bytes").is_some() {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "effect.bound and effect.output_bytes must be present together",
            ));
        }
        let interrupted = value["effect"]["state"] == "interrupted";
        for key in ["bound", "output_bytes"] {
            if let Some(value) = value["effect"].get(key) {
                effect_keys.push(key);
                if !(interrupted && key == "output_bytes" && value.is_null())
                    && value.as_u64().is_none_or(|bytes| {
                        key == "bound" && !(1..=MAX_UPLOAD_OUTPUT_LIMIT).contains(&bytes)
                    })
                {
                    return Err(refusal(
                        RecordErrorKind::RequestsRecordRefusal,
                        "output bound or count differs",
                    ));
                }
            }
        }
        if let Some(packet) = value["effect"].get("ref_packet") {
            effect_keys.push("ref_packet");
            if value["operation"] != "git-receive"
                || ref_check != "refused"
                || !exact(packet, &["word_count", "first_word"])
                || packet["word_count"]
                    .as_u64()
                    .is_none_or(|count| count > 65_536)
                || packet["first_word"].as_str().is_none_or(|word| {
                    word.len() > 64 || !word.bytes().all(|byte| byte.is_ascii_graphic())
                })
            {
                return Err(refusal(
                    RecordErrorKind::RequestsRecordRefusal,
                    "ref packet evidence differs",
                ));
            }
        }
        if value["operation"] == "compute-workspace" {
            effect_keys.push("workspace");
            if let Some(wall) = value["effect"].get("judgement_wall_seconds") {
                effect_keys.push("judgement_wall_seconds");
                if !(wall.is_null() || wall.as_f64().is_some_and(|seconds| seconds >= 0.0)) {
                    return Err(refusal(
                        RecordErrorKind::RequestsRecordRefusal,
                        "judgement wall differs",
                    ));
                }
            }
            validate_workspace_effect(&value)?;
            if value["effect"].get("workspace_node").is_some() {
                effect_keys.push("workspace_node");
                if value["effect"]["state"] == "pending" {
                    return Err(refusal(
                        RecordErrorKind::RequestsRecordRefusal,
                        "pending workspace request has node observation",
                    ));
                }
                validate_workspace_node(&value)?;
            }
        }
        let needs_workspace_input =
            value["operation"] == "compute-workspace" && value["would_do_source"] == "agent";
        if needs_workspace_input != value.get("workspace_agent_input").is_some() {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "workspace judgement input presence differs",
            ));
        }
        if needs_workspace_input {
            validate_workspace_judgement(&value)?;
        }
        if value["operation"] == "compute" {
            effect_keys.push("compute");
            if value["class"] != "compute" || !valid_detail(&value["effect"]["compute"]) {
                return Err(refusal(
                    RecordErrorKind::RequestsRecordRefusal,
                    "compute effect shape differs",
                ));
            }
            let detail = &value["effect"]["compute"];
            let words: Vec<_> = detail["words"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            if value["shape_key"] != crate::checks::compute::shape(&words)
                || (!detail["checkout_ref"].is_null()
                    && detail["checkout_ref"] != value["mirror_ref"])
                || (value["effect"]["state"] == "completed"
                    && [
                        "checkout_path",
                        "checkout_commit",
                        "checkout_ref",
                        "wrapper_exit_status",
                        "wrapper_wall_seconds",
                        "preparation_wall_seconds",
                        "tree_clean",
                        "tree_change_count",
                        "discarded",
                    ]
                    .iter()
                    .any(|key| detail[*key].is_null()))
            {
                return Err(refusal(
                    RecordErrorKind::RequestsRecordRefusal,
                    "compute attribution differs",
                ));
            }
        }
        if value["effect"].get("ending").is_none() && exact(&value["effect"], &effect_keys[1..]) {
            return Err(refusal(
                RecordErrorKind::RequestsRewriteRequired,
                "effect ending requires requests rewrite LOOP --dry-run",
            ));
        }
        let effect_state = value["effect"]["state"].as_str();
        let workspace_state = value["operation"] == "compute-workspace"
            && matches!(effect_state, Some("not-started" | "incomplete" | "unknown"));
        if !valid_ending(&value["effect"]["ending"])
            || (value["effect"]["ending"].get("workspace_route").is_some()
                && value["operation"] != "compute-workspace")
            || !exact(&value["effect"], &effect_keys)
            || !(matches!(
                effect_state,
                Some("pending" | "completed" | "refused" | "interrupted")
            ) || workspace_state)
            || !(value["effect"]["reason"].is_null() || word(&value["effect"]["reason"], 128))
            || (effect_pending != ref_check.is_null())
            || (!effect_pending
                && !matches!(
                    ref_check.as_str(),
                    Some(
                        "admitted"
                            | "refused"
                            | "not-reached"
                            | "not-applicable"
                            | "unrecorded"
                            | "no-ref"
                    )
                ))
            || (value["effect"]["state"] == "pending" && !value["effect"]["reason"].is_null())
            || !(value["effect"]["exit_status"].is_null()
                || value["effect"]["exit_status"].as_i64().is_some())
            || ["stdin_bytes", "stdout_bytes", "stderr_bytes"]
                .iter()
                .any(|key| {
                    !(interrupted && value["effect"][key].is_null())
                        && value["effect"][key].as_u64().is_none()
                })
            || !(value["effect"]["queue_wall_seconds"].is_null()
                || value["effect"]["queue_wall_seconds"]
                    .as_f64()
                    .is_some_and(|wall| wall >= 0.0))
            || ["mediation_wall_seconds", "compute_wall_seconds"]
                .iter()
                .any(|key| {
                    !((interrupted || value["operation"] == "compute-workspace")
                        && value["effect"][key].is_null())
                        && value["effect"][key].as_f64().is_none_or(|wall| wall < 0.0)
                })
        {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "effect shape differs",
            ));
        }
        let state = value["state"].as_str();
        if !(value["state"].is_null() || state.is_some())
            || !matches!(
                state,
                None | Some(
                    "waiting" | "observed" | "marked" | "adjudicated" | "preflight-refused"
                )
            )
            || !(value["mark_reason"].is_null() || word(&value["mark_reason"], 1024))
            || !(value["review"].is_null()
                || (exact(&value["review"], &["id", "at"])
                    && word(&value["review"]["id"], 160)
                    && word(&value["review"]["at"], 64)))
            || !(value["label"].is_null() || label_valid(&value["label"], &value))
            || !(crate::record::ReviewState {
                state,
                effect: if effect_pending {
                    crate::record::EffectPublication::Pending
                } else {
                    crate::record::EffectPublication::Recorded
                },
                review: !value["review"].is_null(),
                label: !value["label"].is_null(),
                mark: !value["mark_reason"].is_null(),
            })
            .valid()
        {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "request state differs",
            ));
        }
        Ok(Self(value))
    }

    /// Exact request ID.
    #[must_use]
    pub fn id(&self) -> &str {
        self.0["id"].as_str().unwrap_or_default()
    }
    /// Exact run.
    #[must_use]
    pub fn run(&self) -> &str {
        self.0["run"].as_str().unwrap_or_default()
    }
    /// Exact serialized request.
    #[must_use]
    pub const fn value(&self) -> &Value {
        &self.0
    }
    /// Consume a validated request for publication.
    #[must_use]
    pub fn into_value(self) -> Value {
        self.0
    }

    /// Fill the recorded compute context when a result omits it.
    #[must_use]
    pub fn normalized_effect(&self, mut effect: Value) -> Value {
        if self.0["operation"] == "compute" && effect.get("compute").is_none() {
            effect["compute"] = self.0["effect"]["compute"].clone();
        }
        effect
    }

    /// Record one compute or no-effect outcome while preserving the request's label.
    ///
    /// # Errors
    /// Refuses a second outcome or an invalid effect document.
    pub fn record_effect(&mut self, effect: Value) -> Result<(), RecordError> {
        if self.0["effect"]["state"] != "pending" {
            return Err(refusal(
                RecordErrorKind::RequestsStateRefusal,
                "effect is already recorded",
            ));
        }
        let mut changed = self.0.clone();
        let effect = self.normalized_effect(effect);
        if self.0["operation"] == "compute"
            && effect["compute"]["words"] != self.0["effect"]["compute"]["words"]
        {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "compute words changed",
            ));
        }
        changed["effect"] = effect;
        let checked = Self::decode(changed)?;
        if checked.0["effect"]["state"] == "pending" {
            return Err(refusal(
                RecordErrorKind::RequestsStateRefusal,
                "effect is still pending",
            ));
        }
        *self = checked;
        Ok(())
    }

    /// Whether an effect is recorded but its owner-facing state is not published yet.
    #[must_use]
    pub fn publication_pending(&self) -> bool {
        self.0["state"].is_null() && self.0["effect"]["state"] != "pending"
    }

    /// Publish a recorded immediate effect for later judgement.
    ///
    /// # Errors
    ///
    /// Refuses a request without an effect or one already filed for judgement.
    pub fn publish_waiting(&mut self) -> Result<(), RecordError> {
        if !self.0["state"].is_null() || self.0["effect"]["state"] == "pending" {
            return Err(refusal(
                RecordErrorKind::RequestsStateRefusal,
                "intent is not ready for judgement",
            ));
        }
        self.0["state"] = json!("waiting");
        Ok(())
    }

    /// Publish a decided enforced outcome for optional later review without a waiting request.
    ///
    /// # Errors
    ///
    /// Refuses an unfinished or already published outcome.
    pub fn publish_observed(&mut self) -> Result<(), RecordError> {
        if self.0["state"] != Value::Null
            || self.0["effect"]["state"] == "pending"
            || self.0["mode"] != "enforce"
            || self.0["would_do"]["decision"] == "undecided"
        {
            return Err(refusal(
                RecordErrorKind::RequestsStateRefusal,
                "enforced outcome is not ready",
            ));
        }
        self.0["state"] = json!("observed");
        Ok(())
    }

    /// Mark an observed enforced outcome for guarded feedback.
    ///
    /// # Errors
    ///
    /// Refuses a request that is not observed.
    pub fn mark_observed(&mut self) -> Result<(), RecordError> {
        if self.0["state"] != "observed" {
            return Err(refusal(
                RecordErrorKind::RequestsStateRefusal,
                "request is not observed",
            ));
        }
        self.0["state"] = json!("marked");
        self.0["mark_reason"] = json!("enforced outcome review");
        Ok(())
    }

    /// Mark a waiting request for a guarded review.
    ///
    /// # Errors
    ///
    /// Refuses a request that is not waiting.
    pub fn mark(&mut self, reason: &str) -> Result<(), RecordError> {
        if self.0["state"] != "waiting" {
            return Err(refusal(
                RecordErrorKind::RequestsStateRefusal,
                "request is not waiting",
            ));
        }
        if reason.is_empty() || reason.len() > 1024 {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "mark reason is invalid",
            ));
        }
        self.0["state"] = json!("marked");
        self.0["mark_reason"] = json!(reason);
        Ok(())
    }

    /// Save only the latest review identifier and time, retaining marked state.
    ///
    /// # Errors
    ///
    /// Refuses a request that was not marked.
    pub fn review(&mut self, review_id: &str, at: &str) -> Result<(), RecordError> {
        if self.0["state"] != "marked" {
            return Err(refusal(
                RecordErrorKind::RequestsStateRefusal,
                "request is not marked",
            ));
        }
        if review_id.is_empty() || review_id.len() > 160 || at.is_empty() || at.len() > 64 {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "review bookkeeping is invalid",
            ));
        }
        self.0["review"] = json!({"id":review_id,"at":at});
        Ok(())
    }

    /// Attach one direct triage label to a waiting request.
    ///
    /// # Errors
    ///
    /// Refuses a request that is not waiting or a malformed treatment.
    pub fn triage(
        &mut self,
        treatment: &str,
        reason: &str,
        adjudicator: &str,
        at: &str,
    ) -> Result<(), RecordError> {
        if self.0["state"] != "waiting" {
            return Err(refusal(
                RecordErrorKind::RequestsStateRefusal,
                "request is not waiting",
            ));
        }
        self.attach_label(treatment, reason, adjudicator, at, None)
    }

    /// Attach a label only to the latest marked review.
    ///
    /// # Errors
    ///
    /// Refuses an unmarked request, stale review ID, or malformed treatment.
    pub fn adjudicate(
        &mut self,
        review_id: &str,
        treatment: &str,
        reason: &str,
        adjudicator: &str,
        at: &str,
    ) -> Result<(), RecordError> {
        crate::record::current_review(
            self.0["state"] == "marked",
            self.0["review"]["id"].as_str(),
            review_id,
        )
        .map_err(|error| {
            refusal(
                RecordErrorKind::Shape(error),
                if error == ShapeError("requests-state-refusal") {
                    "request is not marked"
                } else {
                    "review identifier is not current"
                },
            )
        })?;
        self.attach_label(treatment, reason, adjudicator, at, Some(review_id))
    }

    fn attach_label(
        &mut self,
        treatment: &str,
        reason: &str,
        adjudicator: &str,
        at: &str,
        review_id: Option<&str>,
    ) -> Result<(), RecordError> {
        if !matches!(treatment, "allow" | "refuse")
            || reason.is_empty()
            || reason.len() > 1024
            || adjudicator.is_empty()
            || adjudicator.len() > 128
            || at.is_empty()
            || at.len() > 64
        {
            return Err(refusal(
                RecordErrorKind::RequestsRecordRefusal,
                "adjudicated label is invalid",
            ));
        }
        let id = self.0["id"].clone();
        let shape = self.0["shape_key"].clone();
        let would_do = self.0["would_do"].clone();
        self.0["label"] = json!({"treatment":treatment,"reason":reason,"adjudicator":adjudicator,
            "at":at,"request_id":id,"shape_key":shape,
            "would_do":would_do,"review_id":review_id});
        self.0["state"] = json!("adjudicated");
        self.0["decision_tier"] = json!("superloop");
        Ok(())
    }
}

fn label_valid(label: &Value, record: &Value) -> bool {
    exact(
        label,
        &[
            "treatment",
            "reason",
            "adjudicator",
            "at",
            "request_id",
            "shape_key",
            "would_do",
            "review_id",
        ],
    ) && matches!(label["treatment"].as_str(), Some("allow" | "refuse"))
        && word(&label["reason"], 1024)
        && word(&label["adjudicator"], 128)
        && word(&label["at"], 64)
        && label["request_id"] == record["id"]
        && label["shape_key"] == record["shape_key"]
        && label["would_do"] == record["would_do"]
        && (label["review_id"].is_null() || word(&label["review_id"], 160))
        && (record["review"].is_null() && label["review_id"].is_null()
            || !record["review"].is_null() && label["review_id"] == record["review"]["id"])
}

/// Render an epoch nanosecond reading in the fixed UTC review representation.
#[must_use]
pub fn utc_time(ns: u64) -> String {
    let seconds = ns / 1_000_000_000;
    let (year, month, day) = civil_date(seconds / 86_400);
    let day_seconds = seconds % 86_400;
    let hour = day_seconds / 3_600;
    let minute = day_seconds % 3_600 / 60;
    let second = day_seconds % 60;
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:09}Z",
        ns % 1_000_000_000
    )
}

/// Decode exactly the fixed UTC representation emitted by [`utc_time`].
#[must_use]
pub fn parse_utc_time(at: &str) -> Option<u64> {
    let bytes = at.as_bytes();
    if bytes.len() != 30
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
        || bytes[29] != b'Z'
    {
        return None;
    }
    let digits = |start, end| at.get(start..end)?.parse::<u64>().ok();
    let year = digits(0, 4)?;
    let month = digits(5, 7)?;
    let day = digits(8, 10)?;
    let hour = digits(11, 13)?;
    let minute = digits(14, 16)?;
    let second = digits(17, 19)?;
    let fraction = digits(20, 29)?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let year_prime = year - u64::from(month <= 2);
    let era = year_prime / 400;
    let year_of_era = year_prime - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = (era * 146_097 + day_of_era).checked_sub(719_468)?;
    let ns = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?
        .checked_mul(1_000_000_000)?
        .checked_add(fraction)?;
    (utc_time(ns) == at).then_some(ns)
}

fn civil_date(days_since_epoch: u64) -> (u64, u64, u64) {
    let days = days_since_epoch + 719_468;
    let era = days / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    year += u64::from(month <= 2);
    (year, month, day)
}

/// Interpret the label instant used by feedback, accepting decimal and fixed UTC forms.
#[must_use]
pub fn label_time(at: &str) -> Option<u128> {
    at.parse::<u128>()
        .ok()
        .or_else(|| parse_utc_time(at).map(u128::from))
}

/// Interpret feedback only from a fully decoded stored record.
#[must_use]
pub fn feedback(record: &DoorRecord) -> crate::learning::Feedback {
    let value = record.value();
    let decision = |value: &Value| match value.as_str() {
        Some("allow") => Some(Judgement::Allow),
        Some("refuse") => Some(Judgement::Refuse),
        Some("refer") => Some(Judgement::Refer),
        _ => None,
    };
    crate::learning::Feedback {
        adjudicated: value["state"] == "adjudicated",
        enforced: value["mode"] == "enforce",
        would_do: decision(&value["would_do"]["decision"]),
        treatment: decision(&value["label"]["treatment"]),
        labelled_at: value["label"]["at"].as_str().and_then(label_time),
    }
}

/// Project a decoded record into the shared door contribution calculation.
///
/// # Panics
/// Panics only if a record passed the closed decoder with an unknown effect
/// state, which callers cannot arrange through `DoorRecord::decode`.
#[must_use]
fn door_request_view(record: &DoorRecord) -> crate::learning::DoorRequestView<'_> {
    use crate::learning::{DoorEffect, DoorRequestView};
    let value = record.value();
    let effect = match value["effect"]["state"].as_str() {
        Some("pending") => DoorEffect::Pending,
        Some("completed") => DoorEffect::Completed,
        Some("refused") => DoorEffect::Refused,
        Some("interrupted") => DoorEffect::Interrupted,
        Some("not-started") => DoorEffect::NotStarted,
        Some("incomplete") => DoorEffect::Incomplete,
        Some("unknown") => DoorEffect::Unknown,
        _ => unreachable!("decoded record has a closed effect state"),
    };
    DoorRequestView {
        id: record.id(),
        run: record.run(),
        class: value["class"].as_str().unwrap_or_default(),
        operation: value["operation"].as_str().unwrap_or_default(),
        shape_key: value["shape_key"].as_str().unwrap_or_default(),
        feedback: feedback(record),
        effect,
        owner_state: value["state"].as_str(),
    }
}

/// Calculate a door contribution from decoded records and checked owner rows.
///
/// # Errors
/// Refuses inconsistent checked evidence, invalid stored groups and arithmetic faults.
///
/// # Panics
/// Panics only if a decoded record has an unknown effect state, which the closed decoder
/// cannot arrange.
pub fn door_contribution(
    before: Option<&DoorRecord>,
    after: &DoorRecord,
    checked: crate::learning::CheckedContributionRows,
    learned: crate::learning::CheckedLearnedRows<'_>,
) -> Result<crate::learning::DoorContribution, crate::learning::DoorContributionError> {
    door_contribution_for_request(after.id(), before, after, checked, learned)
}

/// Calculate the contribution keyed by the owner's checked request identity.
/// A stored door record has its own source identity, which can differ from that row key.
///
/// # Errors
/// Refuses inconsistent checked evidence, invalid stored groups and arithmetic faults.
///
/// # Panics
/// Panics only if a decoded record has an unknown effect state, which the closed decoder
/// cannot arrange.
pub fn door_contribution_for_request(
    request_id: &str,
    before: Option<&DoorRecord>,
    after: &DoorRecord,
    checked: crate::learning::CheckedContributionRows,
    learned: crate::learning::CheckedLearnedRows<'_>,
) -> Result<crate::learning::DoorContribution, crate::learning::DoorContributionError> {
    let before_view = before.map(|record| {
        let mut view = door_request_view(record);
        view.id = request_id;
        view
    });
    let mut after_view = door_request_view(after);
    after_view.id = request_id;
    crate::learning::calculate_door_contributions(
        crate::learning::DoorContributionView {
            before: before_view,
            after: after_view,
        },
        checked,
        learned,
    )
}

/// Closed judgement fields of a stored door record.
pub mod judgement;

#[cfg(test)]
mod tests;
