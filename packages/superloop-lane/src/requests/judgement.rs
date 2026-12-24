//! Schema-six judgement evidence, independent of effect and queue updates.

use crate::door::agent::RunnerOutcome;
use serde_json::{Value, json};

pub use execute_command::door_record::judgement::KEYS;
pub use execute_command::door_record::judgement::{initialize, invalid_field, valid};

/// The registered receive envelope is answered locally; its ref is checked by transport.
pub use execute_command::door_record::judgement::REGISTERED_RECEIVE_RULE;

/// Record the door's built-in transport rule without claiming an agent or learned citation.
pub fn registered_receive(record: &mut Value) {
    record["would_do"] = json!({"decision":"allow","reason":REGISTERED_RECEIVE_RULE});
    record["would_do_source"] = json!("transport-rule");
    record["decision_tier"] = json!("transport-rule");
    record["matched_rule"] =
        json!({"rule":REGISTERED_RECEIVE_RULE,"mirror_ref":record["mirror_ref"]});
}

/// Merge judgement only; concurrent effects and adjudications retain custody.
pub fn apply(
    record: &mut Value,
    result: &RunnerOutcome,
    digest: Option<&str>,
    model: Option<&str>,
) {
    record["would_do_source"] = json!("agent");
    record["decision_tier"] = json!(if record["label"].is_null() {
        "agent"
    } else {
        "superloop"
    });
    record["would_do"] = json!({"decision":result.verdict,"reason":result.reason});
    record["agent_verdict"] = json!(result.verdict);
    record["agent_scope"] = json!(result.scope);
    record["agent_reason"] = json!(result.reason);
    record["agent_model"] = json!(result.model);
    record["agent_configured_model"] = json!(model);
    record["agent_wall_ms"] = json!(result.wall_ms);
    record["agent_status"] = json!(result.status);
    record["rubric_digest"] = json!(digest);
    record["agent_observations"] = result.observations.clone();
    result.record_runner_fields(record);
    if !record["label"].is_null() {
        record["label"]["would_do"] = record["would_do"].clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requests::{DoorRecord, Mode, tests::waiting};

    /// ´test:unit:registered-receive-rule-round-trips-and-binds-the-mirror-ref´
    #[test]
    fn registered_receive_rule_round_trips_and_binds_the_mirror_ref() {
        let mut record = waiting("R", "1a", 3000, Mode::Enforce).into_value();
        record["class"] = json!("ssh");
        record["operation"] = json!("git-receive");
        record["shape_key"] = json!("ssh:git-receive");
        record["mirror_ref"] = json!("refs/heads/lane/R");
        registered_receive(&mut record);
        DoorRecord::decode(record.clone()).expect("registered receive rule");
        let mut changed = record.clone();
        changed["mirror_ref"] = json!("refs/heads/lane/S");
        assert!(DoorRecord::decode(changed).is_err());
        let mut changed = record;
        changed["operation"] = json!("git-upload");
        assert!(DoorRecord::decode(changed).is_err());
    }

    /// ´test:unit:agent-observations-survive-strict-record-round-trip´
    #[test]
    fn agent_observations_survive_strict_record_round_trip() {
        let mut record = waiting("R", "1a", 3000, Mode::Audit).into_value();
        assert_eq!(record["schema"], 6);
        assert!(record["agent_observations"].is_null());
        let mut result = RunnerOutcome::referral(
            "failure",
            "door-rubric-unavailable",
            std::time::Instant::now(),
        );
        result.observations = json!({"rubric_failure":{"check":"file-owner","path":"/fixture/rubric","owner_uid":41002,"mode":"0600","errno":null},"agent_calls":0});
        apply(&mut record, &result, None, None);
        let decoded = DoorRecord::decode(record.clone()).expect("diagnostic record");
        assert_eq!(decoded.value()["agent_observations"], result.observations);
        for invalid in [
            json!([]),
            json!("not an object"),
            json!({"oversize":"x".repeat(65_536)}),
        ] {
            record["agent_observations"] = invalid;
            assert!(
                DoorRecord::decode(record.clone())
                    .expect_err("bounded object")
                    .detail
                    .contains("agent_observations")
            );
        }
        result.observations = json!({"children_reaped":true,"private_directory_removed":true});
        apply(&mut record, &result, None, None);
        assert!(
            record["agent_observations"].get("rubric_failure").is_none(),
            "a later judgement replaces stale diagnostics"
        );
        DoorRecord::decode(record).expect("replacement diagnostics");
    }

    /// ´test:unit:agent-runner-first-line-requires-bounded-single-line´
    #[test]
    fn agent_runner_first_line_requires_bounded_single_line() {
        let mut record = waiting("R", "1a", 3000, Mode::Audit).into_value();
        let result = RunnerOutcome::referral("failure", "fixture", std::time::Instant::now());
        apply(&mut record, &result, None, None);
        for line in [
            Value::Null,
            json!(7),
            json!("x".repeat(1025)),
            json!("first\nsecond"),
            json!("first\rsecond"),
        ] {
            record["agent_runner_first_line"] = line;
            assert_eq!(
                DoorRecord::decode(record.clone())
                    .expect_err("invalid first line")
                    .kind,
                execute_command::door_record::RecordErrorKind::RequestsRecordRefusal
            );
        }
        record
            .as_object_mut()
            .expect("record")
            .remove("agent_runner_first_line");
        let older = DoorRecord::decode(record.clone()).expect("unrecorded first stderr line");
        assert!(older.value().get("agent_runner_first_line").is_none());
        record["agent_runner_first_line"] = json!("runner refusal");
        DoorRecord::decode(record).expect("bounded first line");
    }

    /// ´test:unit:agent-runner-fields-read-old-records-and-refuse-malformed-evidence´
    #[test]
    fn agent_runner_fields_read_old_records_and_refuse_malformed_evidence() {
        let mut record = waiting("R", "1a", 3000, Mode::Audit).into_value();
        let mut result = RunnerOutcome::referral("failure", "fixture", std::time::Instant::now());
        apply(&mut record, &result, None, None);
        assert_eq!(record.get("agent_runner_exit"), Some(&Value::Null));
        let fields = record.as_object_mut().expect("record");
        fields.remove("agent_runner_exit");
        fields.remove("agent_runner_first_line");
        let old = DoorRecord::decode(record.clone()).expect("older record");
        assert!(old.value().get("agent_runner_first_line").is_none());
        assert!(old.value()["agent_runner_exit"].is_null());
        assert!(old.value().get("agent_runner_stderr_tail").is_none());
        assert!(
            crate::door::agent::valid_runner_fields(&json!({"agent_status":"verdict"})),
            "older exercise observation"
        );
        for exit in [json!({"code":7}), json!({"signal":9}), Value::Null] {
            record["agent_runner_exit"] = exit;
            DoorRecord::decode(record.clone()).expect("observed or absent exit");
        }
        for exit in [
            json!(7),
            json!({}),
            json!({"code":-1}),
            json!({"code":256}),
            json!({"signal":0}),
            json!({"signal":65}),
            json!({"signal":9,"code":1}),
            json!({"code":0,"extra":true}),
            json!({"code":"7"}),
        ] {
            record["agent_runner_exit"] = exit;
            assert_eq!(
                DoorRecord::decode(record.clone())
                    .expect_err("invalid exit")
                    .kind,
                execute_command::door_record::RecordErrorKind::RequestsRecordRefusal
            );
        }
        record["agent_runner_exit"] = json!({"code":7});
        for tail in [Value::Null, json!(7), json!("x".repeat(4097))] {
            record["agent_runner_stderr_tail"] = tail;
            assert_eq!(
                DoorRecord::decode(record.clone())
                    .expect_err("invalid tail")
                    .kind,
                execute_command::door_record::RecordErrorKind::RequestsRecordRefusal
            );
        }
        record["agent_runner_stderr_tail"] = json!("whole failure");
        DoorRecord::decode(record.clone()).expect("valid failure tail");
        result.status = "verdict".into();
        result.runner_exit = Some(crate::door::agent::RunnerExit::Code(0));
        apply(&mut record, &result, None, None);
        assert!(
            record.get("agent_runner_stderr_tail").is_none(),
            "successful merge removes stale tail"
        );
        DoorRecord::decode(record.clone()).expect("success exit");
        assert_eq!(record["agent_runner_first_line"], "");
        record["agent_runner_first_line"] = json!("stale refusal");
        assert_eq!(
            DoorRecord::decode(record.clone())
                .expect_err("first line on success")
                .kind,
            execute_command::door_record::RecordErrorKind::RequestsRecordRefusal
        );
        record["agent_runner_first_line"] = json!("");
        record["agent_runner_stderr_tail"] = json!("");
        assert_eq!(
            DoorRecord::decode(record)
                .expect_err("tail on success")
                .kind,
            execute_command::door_record::RecordErrorKind::RequestsRecordRefusal
        );
        result.runner_stderr_tail = Some("invalid success tail".into());
        let exercise = result.exercise_observation(3000, None);
        assert_eq!(exercise["status"], "fail");
        assert_eq!(exercise["reason"], "door-agent-runner-evidence");
        result.runner_stderr_tail = None;
        result.runner_exit = Some(crate::door::agent::RunnerExit::Signal(0));
        assert_eq!(
            result.exercise_observation(3000, None)["reason"],
            "door-agent-runner-evidence"
        );
        let mut non_agent = waiting("R", "1a", 3000, Mode::Audit).into_value();
        non_agent["agent_runner_exit"] = Value::Null;
        assert_eq!(
            DoorRecord::decode(non_agent.clone())
                .expect_err("explicit null is not absence")
                .kind,
            execute_command::door_record::RecordErrorKind::RequestsRecordRefusal
        );
        non_agent["agent_runner_exit"] = json!({"code":7});
        assert_eq!(
            DoorRecord::decode(non_agent)
                .expect_err("non-agent exit")
                .kind,
            execute_command::door_record::RecordErrorKind::RequestsRecordRefusal
        );
    }

    /// ´test:unit:current-schema-requires-every-key-and-separates-observed-model´
    #[test]
    fn current_schema_requires_every_key_and_separates_observed_model() {
        let mut record = waiting("R", "1a", 3000, Mode::Audit).into_value();
        let result =
            RunnerOutcome::referral("failure", "missing sign-in", std::time::Instant::now());
        apply(&mut record, &result, None, Some("configured-model"));
        assert!(record["agent_model"].is_null());
        assert_eq!(record["agent_configured_model"], "configured-model");
        DoorRecord::decode(record.clone()).expect("service referral");
        for key in KEYS {
            let mut missing = record.clone();
            missing.as_object_mut().expect("record").remove(key);
            let error = DoorRecord::decode(missing).expect_err("required key");
            assert_eq!(
                error.kind,
                execute_command::door_record::RecordErrorKind::RequestsRecordRefusal
            );
            assert!(error.detail.contains(key));
        }
        record["agent_verdict"] = json!("allow");
        record["would_do"]["decision"] = json!("allow");
        assert!(
            DoorRecord::decode(record).is_err(),
            "service failure cannot be allowance"
        );
    }
}
