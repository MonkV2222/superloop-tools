//! Door observations and existing envelope rendering around the shared decisions.
use crate::error::LaneError;
use execute_command::request::{
    Judgement, MatchEvaluation, MatchKey, ShapeError, Text, TextList, Verdict,
};
use serde_json::{Value, json};

pub use execute_command::door_record::binding;

/// Validate the existing label's source and review bindings before claiming its effect.
pub fn validate_label(source: &Value) -> Result<(), LaneError> {
    use execute_command::escalation::{Answer, ReviewAnswer, validate_answer};
    use execute_command::request::VerdictStatus;
    use execute_command::triage::Scope;
    let label = &source["label"];
    let mut answered = source.clone();
    answered["id"] = label["request_id"].clone();
    answered["shape_key"] = label["shape_key"].clone();
    answered["would_do"] = label["would_do"].clone();
    let review = |value: &Value| {
        value
            .as_str()
            .map(|id| text(&request_core::request_id(id.as_bytes())))
            .transpose()
    };
    let current = review(&source["review"]["id"])?;
    let verdict = execute_command::triage::referral(
        &binding(source),
        Scope::Loop,
        VerdictStatus::Valid,
        text("door loop review")?,
    );
    let Some(mut escalation) = verdict.escalation else {
        return Err(shape(ShapeError("execute-command-escalation-shape")));
    };
    escalation.requires_current_review = current.is_some();
    let answer = Answer {
        binding: binding(&answered),
        review: review(&label["review_id"])?,
        answer: if label["treatment"] == "allow" {
            ReviewAnswer::Approve
        } else {
            ReviewAnswer::Deny
        },
        adjudicator: text(&format!(
            "adjudicator: {}",
            label["adjudicator"].as_str().unwrap_or_default()
        ))?,
        reason: text(&format!(
            "review: {}",
            label["reason"].as_str().unwrap_or_default()
        ))?,
    };
    validate_answer(&escalation, &answer, current.as_ref()).map_err(shape)
}

pub(super) fn text(value: &str) -> Result<Text, LaneError> {
    value
        .to_owned()
        .try_into()
        .map_err(|_| shape(ShapeError("execute-command-verdict-shape")))
}

pub(super) fn texts(values: &[String]) -> Result<TextList, LaneError> {
    values
        .iter()
        .map(|value| text(value))
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| shape(ShapeError("execute-command-verdict-shape")))
}

pub(super) fn shape(error: ShapeError) -> LaneError {
    LaneError::input(error.0, "invalid command observation")
}

pub(super) fn accept(verdict: Option<Verdict>) -> Result<(), LaneError> {
    execute_command::door_record::accept(verdict).map_err(Into::into)
}

pub(super) fn key(class: &str, operation: &str, shape: &str) -> Result<MatchKey, LaneError> {
    Ok(MatchKey {
        class: text(class)?,
        operation: text(operation)?,
        shape_key: text(shape)?,
    })
}

pub(super) fn would_do(evaluation: MatchEvaluation) -> Value {
    match evaluation {
        MatchEvaluation::Undecided { reason } => {
            json!({"decision":"undecided","reason":reason.as_str()})
        }
        MatchEvaluation::Decided(verdict) => {
            json!({"decision":verdict.judgement,"reason":verdict.reason.as_str()})
        }
    }
}

pub(super) fn label(
    record: &super::DoorRecord,
) -> Result<execute_command::request::LabelObservation, LaneError> {
    let value = record.value();
    let judgement = |value: &Value| match value.as_str() {
        Some("allow") => Some(Judgement::Allow),
        Some("refuse") => Some(Judgement::Refuse),
        Some("refer") => Some(Judgement::Refer),
        _ => None,
    };
    Ok(execute_command::request::LabelObservation {
        id: text(record.id())?,
        class: text(value["class"].as_str().unwrap_or_default())?,
        adjudicated: value["state"] == "adjudicated",
        would_do: judgement(&value["would_do"]["decision"]),
        treatment: judgement(&value["label"]["treatment"]),
    })
}

pub(super) fn retained_decision(record: &super::DoorRecord) -> Result<Verdict, LaneError> {
    use execute_command::request::{Rung, VerdictStatus};
    use execute_command::triage::Scope;
    let value = record.value();
    let observation = execute_command::door_record::feedback(record);
    let reason = value["would_do"]["reason"].as_str().unwrap_or_default();
    execute_command::record::retained_decision(
        &binding(value),
        observation.would_do,
        match value["would_do_source"].as_str() {
            Some("agent") => Rung::BoundedAgent,
            Some("fast-lane") if !value["matched_rule"].is_null() => Rung::LearnedExactMatch,
            Some("fast-lane" | "transport-rule" | "quick-rule") => Rung::DeterministicChecks,
            _ => Rung::LoopReview,
        },
        if value["agent_scope"] == "estate" {
            Scope::Estate
        } else {
            Scope::Loop
        },
        text(if reason.trim().is_empty() {
            "retained judgement has no nonblank rationale"
        } else {
            reason
        })?,
        match value["agent_status"].as_str() {
            Some("failure") => VerdictStatus::AgentFailure,
            Some("invalid-output") => VerdictStatus::InvalidOutput,
            Some("timeout") => VerdictStatus::Timeout,
            _ => VerdictStatus::Valid,
        },
    )
    .map_err(shape)
}

pub(super) fn retained_outcome(
    value: &Value,
) -> Result<execute_command::record::OutcomeRecord, LaneError> {
    use execute_command::record::{Outcome, OutcomeRecord, execution_outcome};
    let effect = &value["effect"];
    let completed = if effect["state"] == "completed" {
        effect["exit_status"].as_i64().map(|code| code == 0)
    } else {
        None
    };
    let outcome = execution_outcome(
        completed,
        effect["state"] == "refused" && effect["ref_check"] == "not-reached",
    );
    let milliseconds = |key: &str| {
        effect[key]
            .as_f64()
            .and_then(|wall| std::time::Duration::try_from_secs_f64(wall).ok())
            .and_then(|wall| u64::try_from(wall.as_millis()).ok())
    };
    OutcomeRecord::new(
        binding(value),
        outcome,
        text(
            effect["reason"]
                .as_str()
                .unwrap_or("no completion observation; permission is not execution evidence"),
        )?,
        milliseconds("queue_wall_seconds"),
        if value["operation"] == "compute-workspace" {
            milliseconds("judgement_wall_seconds")
        } else {
            milliseconds("mediation_wall_seconds")
        },
        if matches!(
            outcome,
            Outcome::OutcomeUnknown | Outcome::RefusedBeforeEffect
        ) {
            None
        } else {
            milliseconds("compute_wall_seconds")
        },
    )
    .map_err(shape)
}

#[cfg(test)]
mod tests {
    use super::binding;
    use serde_json::json;

    /// ´test:unit:door-shape-error-keeps-unlisted-refusal´
    #[test]
    fn door_shape_error_keeps_unlisted_refusal() {
        let error = super::shape(execute_command::request::ShapeError("future-shape-refusal"));
        assert_eq!(error.status, 2);
        assert_eq!(error.kind, "future-shape-refusal");
        assert_eq!(error.detail, "invalid command observation");
    }

    /// ´test:unit:shared-utc-form-agrees-with-request-core´
    #[test]
    fn shared_utc_form_agrees_with_request_core() {
        let set_at = 1_700_000_000_123_456_789_u64;
        for ns in [0, set_at - 1, set_at, set_at + 1, u64::MAX] {
            let shared = execute_command::door_record::utc_time(ns);
            assert_eq!(shared, request_core::utc_time(ns));
            assert_eq!(
                execute_command::door_record::parse_utc_time(&shared),
                Some(ns)
            );
            assert_eq!(request_core::parse_utc_time(&shared), Some(ns));
        }
        for malformed in [
            "unknown",
            "2023-02-29T00:00:00.000000000Z",
            "1970-01-01T00:00:00Z",
            "2023-13-01T00:00:00.000000000Z",
            "2023-01-01T24:00:00.000000000Z",
            "2023-01-01T00:00:60.000000000Z",
            "1969-12-31T23:59:59.999999999Z",
            "2555-01-01T00:00:00.000000000Z",
        ] {
            assert_eq!(
                execute_command::door_record::parse_utc_time(malformed),
                None
            );
            assert_eq!(request_core::parse_utc_time(malformed), None);
        }
    }

    /// ´test:unit:utc-and-decimal-labels-straddle-one-nanosecond-setting´
    #[test]
    fn utc_and_decimal_labels_straddle_one_nanosecond_setting() {
        use crate::requests::{DoorRecord, Mode, ModeSetting};

        let set_at = 1_700_000_000_123_456_789_u64;
        let mut source =
            crate::requests::tests::waiting("R", "1a", 3000, Mode::Enforce).into_value();
        let setting = ModeSetting::first(Mode::Enforce, Mode::Enforce, "owner", "fixture", "1")
            .expect("enforced setting");
        source["mode"] = json!("enforce");
        source["class_setting"] = setting.value().clone();
        source["loop_setting"] = setting.value().clone();

        for (at, pending, labelled_at) in [
            (
                request_core::utc_time(set_at - 1),
                false,
                Some(u128::from(set_at - 1)),
            ),
            (
                request_core::utc_time(set_at + 1),
                true,
                Some(u128::from(set_at + 1)),
            ),
            (
                (set_at - 1).to_string(),
                false,
                Some(u128::from(set_at - 1)),
            ),
            ("unknown".to_owned(), true, None),
        ] {
            let mut record = DoorRecord::decode(source.clone()).expect("waiting record");
            record
                .triage("refuse", "reviewed", "owner", &at)
                .expect("reviewed label");
            let record = DoorRecord::decode(record.into_value()).expect("stored label");
            let feedback = execute_command::door_record::feedback(&record);
            assert_eq!(feedback.labelled_at, labelled_at);
            assert_eq!(
                feedback.correction_pending(Some((false, Some(u128::from(set_at))))),
                pending
            );
        }
    }

    /// ´test:unit:workspace-retained-outcome-uses-observed-judgement-span´
    #[test]
    fn workspace_retained_outcome_uses_observed_judgement_span() {
        let mut source = json!({"id":"R:1a","loop":"alpha","operation":"compute-workspace",
            "effect":{"state":"unknown","reason":"route-incomplete","ref_check":"not-applicable",
                "mediation_wall_seconds":300.0,"compute_wall_seconds":null,
                "judgement_wall_seconds":0.125}});
        assert_eq!(
            super::retained_outcome(&source)
                .expect("outcome")
                .judgement_wall_ms(),
            Some(125)
        );
        source["effect"]["judgement_wall_seconds"] = serde_json::Value::Null;
        assert_eq!(
            super::retained_outcome(&source)
                .expect("unknown span")
                .judgement_wall_ms(),
            None
        );
    }

    /// ´test:unit:door-label-binds-source-shape-and-current-review´
    #[test]
    fn door_label_binds_source_shape_and_current_review() {
        let source = json!({"id":"R:1a","loop":"alpha","run":"R","worker_uid":3000,"class":"git","operation":"git-upload","shape_key":"git:upload","filed_at":"1","mode":"audit","would_do":{"decision":"allow","reason":"fixture"},"review":{"id":"review-a","at":"2"},"label":{"request_id":"R:1a","shape_key":"git:upload","would_do":{"decision":"allow","reason":"fixture"},"review_id":"review-a","treatment":"allow","adjudicator":"requests-helper","reason":"reviewed"}});
        super::validate_label(&source).expect("current bound answer");
        for field in ["request_id", "shape_key", "would_do", "review_id"] {
            let mut changed = source.clone();
            changed["label"][field] = json!("stale");
            assert_eq!(
                super::validate_label(&changed)
                    .expect_err("changed answer binding")
                    .kind,
                "execute-command-escalation-shape"
            );
        }
        let mut triaged = source;
        triaged["review"] = json!(null);
        triaged["label"]["review_id"] = json!(null);
        super::validate_label(&triaged).expect("direct triage keeps its null review");
    }

    /// ´test:unit:context-binds-source-and-mode-without-review-state´
    #[test]
    fn context_binds_source_and_mode_without_review_state() {
        let mut source = json!({"id":"R:1a","loop":"alpha","run":"R","worker_uid":3000,"class":"git","operation":"git-upload","shape_key":"git:upload","filed_at":"1","mode":"audit","would_do":{"decision":"allow","reason":"fixture"}});
        let first = binding(&source);
        source["state"] = json!("marked");
        source["review"] = json!("review-a");
        assert_eq!(binding(&source), first);
        for field in ["mode", "would_do", "worker_uid", "operation"] {
            let mut changed = source.clone();
            changed[field] = json!("changed");
            let next = binding(&changed);
            assert_eq!(next.request_id, first.request_id);
            assert_ne!(next.context_digest, first.context_digest);
        }
        source["id"] = json!("R:2b");
        assert_ne!(binding(&source).request_id, first.request_id);
    }
}
