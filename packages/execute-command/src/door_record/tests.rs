use std::cell::Cell;

use serde_json::{Value, json};

use super::{DoorDecision, DoorProjection, DoorRecord, Mode, ModeSetting};

/// ´test:unit:shape-refusal-retains-unlisted-name-without-panic´
#[test]
fn shape_refusal_retains_unlisted_name_without_panic() {
    let error = super::shape_error(crate::request::ShapeError("future-shape-refusal"));
    assert_eq!(
        error.kind,
        super::RecordErrorKind::Shape(crate::request::ShapeError("future-shape-refusal"))
    );
    assert_eq!(error.kind.name(), "future-shape-refusal");
    assert_eq!(error.detail, "invalid command observation");
}

/// ´test:unit:door-record-effect-transition-checks-full-record´
#[test]
fn door_record_effect_transition_checks_full_record() {
    let mut record = waiting("R", "1a", 3000, Mode::Audit);
    let mut effect = record.value()["effect"].clone();
    effect["state"] = json!("completed");
    effect["ref_check"] = json!("not-applicable");
    record.record_effect(effect).expect("first effect");
    assert_eq!(record.value()["effect"]["state"], "completed");
    assert_eq!(
        record
            .record_effect(record.value()["effect"].clone())
            .unwrap_err()
            .kind,
        super::RecordErrorKind::RequestsStateRefusal
    );
}

/// ´test:unit:door-decision-projection-retains-prior-label-time´
#[test]
fn door_decision_projection_retains_prior_label_time() {
    let original = waiting("R", "1a", 3000, Mode::Audit);
    let mut saved = original.value().clone();
    saved["label"] = json!({"treatment":"allow","reason":"old","adjudicator":"requests-helper","at":"41","request_id":"R:1a","shape_key":saved["shape_key"],"would_do":saved["would_do"],"review_id":null});
    saved["state"] = json!("adjudicated");
    saved["decision_tier"] = json!("superloop");
    let saved = DoorRecord::decode(saved).expect("prior label");
    let projected = original
        .project(
            &saved,
            DoorProjection {
                common_id: "common:R:1a",
                marked: false,
                review_id: None,
                review_at: None,
                decision: Some(DoorDecision {
                    outcome: &json!("refuse"),
                    reason: "new",
                    adjudicated: false,
                }),
                at: "42",
            },
        )
        .expect("decision projection");
    assert_eq!(projected.value()["label"]["at"], "41");
    assert_eq!(projected.value()["label"]["treatment"], "refuse");
}

/// ´test:unit:door-ending-update-preserves-effect-and-checks-observation´
#[test]
fn door_ending_update_preserves_effect_and_checks_observation() {
    let mut record = waiting("R", "1a", 3000, Mode::Audit);
    let mut effect = record.value()["effect"].clone();
    effect["state"] = json!("completed");
    effect["ref_check"] = json!("not-applicable");
    record.record_effect(effect).expect("effect");
    let before = record.value()["effect"]["state"].clone();
    record
        .update_ending(&json!({"final_write":"succeeded-locally"}))
        .expect("local write");
    assert_eq!(record.value()["effect"]["state"], before);
    assert_eq!(
        record.value()["effect"]["ending"]["final_write"],
        "succeeded-locally"
    );
    let observed = record.value().clone();
    record
        .update_ending(&json!({"final_write":"succeeded-locally"}))
        .expect("same reply replay");
    assert_eq!(record.value(), &observed);
    assert_eq!(
        record
            .update_ending(&json!({"final_write":"failed"}))
            .expect_err("changed reply")
            .kind,
        super::RecordErrorKind::RequestsStateRefusal,
    );
    assert_eq!(record.value(), &observed);
    assert!(
        record
            .update_ending(&json!({"final_write":"invented"}))
            .is_err()
    );
}

/// ´test:unit:reply-observations-do-not-change-execution-identity´
#[test]
fn reply_observations_do_not_change_execution_identity() {
    let original = json!({"result":"same","ending":{"final_write":"unknown"}});
    for route in [
        None,
        Some(Value::Null),
        Some(json!({"final_frame_attempts":1})),
    ] {
        for write in ["unknown", "succeeded-locally"] {
            let mut observed = original.clone();
            observed["ending"]["final_write"] = json!(write);
            if let Some(route) = &route {
                observed["ending"]["workspace_route"] = route.clone();
            }
            assert!(super::same_execution_effect(&original, &observed));
            let mut changed = observed;
            changed["result"] = json!("different");
            assert!(!super::same_execution_effect(&original, &changed));
        }
    }
}

/// ´test:unit:execution-route-timing-remains-part-of-effect-identity´
#[test]
fn execution_route_timing_remains_part_of_effect_identity() {
    let route = json!({"receipt_ms":0,"node_start_ms":10,"terminal_ms":20,
        "final_frame_ms":null,"final_frame_attempts":null,"final_frame_successes":null});
    let left = json!({"wall":null,"ending":{"final_write":"unknown","workspace_route":route}});
    let mut reply = left.clone();
    reply["ending"]["final_write"] = json!("succeeded-locally");
    reply["ending"]["workspace_route"]["final_frame_ms"] = json!(30);
    reply["ending"]["workspace_route"]["final_frame_attempts"] = json!(1);
    reply["ending"]["workspace_route"]["final_frame_successes"] = json!(1);
    assert!(super::same_execution_effect(&left, &reply));
    let mut later_node = reply.clone();
    later_node["ending"]["workspace_route"]["node_start_ms"] = json!(11);
    assert!(!super::same_execution_effect(&left, &later_node));
    let mut later_terminal = reply;
    later_terminal["ending"]["workspace_route"]["terminal_ms"] = json!(21);
    assert!(!super::same_execution_effect(&left, &later_terminal));
    let mut absent = left.clone();
    absent["ending"]
        .as_object_mut()
        .expect("ending")
        .remove("workspace_route");
    assert!(super::same_execution_effect(&left, &absent));
}

thread_local! {
    static HASHED_BYTES: Cell<usize> = const { Cell::new(0) };
}

fn count_digest_bytes(bytes: usize) {
    HASHED_BYTES.with(|count| count.set(count.get() + bytes));
}

/// ´test:unit:label-time-accepts-decimal-and-fixed-utc´
#[test]
fn label_time_accepts_decimal_and_fixed_utc() {
    assert_eq!(super::label_time("41"), Some(41));
    assert_eq!(super::label_time(&super::utc_time(42)), Some(42));
    assert_eq!(super::label_time("unknown"), None);

    for (at, expected) in [
        ("41", Some(41)),
        (&super::utc_time(42), Some(42)),
        ("unknown", None),
    ] {
        let mut record = waiting("R", "1a", 3000, Mode::Audit);
        record
            .triage("refuse", "reviewed", "owner", at)
            .expect("label on waiting request");
        let record = DoorRecord::decode(record.into_value()).expect("stored label");
        let feedback = super::feedback(&record);
        assert!(feedback.is_correction());
        assert_eq!(feedback.labelled_at, expected);
    }
}

/// ´test:unit:record-decode-digest-is-observed´
#[test]
fn record_decode_digest_is_observed() {
    let value = waiting("R", "1a", 3000, Mode::Audit).into_value();
    HASHED_BYTES.with(|count| count.set(0));
    crate::rubric::set_thread_digest_observer(Some(count_digest_bytes));
    let result = DoorRecord::decode(value);
    crate::rubric::set_thread_digest_observer(None);
    assert!(result.is_ok());
    assert!(HASHED_BYTES.with(Cell::get) > 0);
}

/// ´test:unit:door-binding-multiblock-digest-and-observed-byte-count´
#[test]
fn door_binding_multiblock_digest_and_observed_byte_count() {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;

    let hex = |bytes: &[u8]| {
        let mut out = String::new();
        for byte in bytes {
            write!(&mut out, "{byte:02x}").expect("String write");
        }
        out
    };

    let source = waiting("R", "1a", 3000, Mode::Audit).into_value();
    let context: Value = [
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
    .into();
    let context_bytes = context.to_string();
    assert!(context_bytes.len() > 128);
    HASHED_BYTES.with(|count| count.set(0));
    crate::rubric::set_thread_digest_observer(Some(count_digest_bytes));
    let actual = super::binding(&source);
    crate::rubric::set_thread_digest_observer(None);
    assert_eq!(actual.request_id.as_str(), hex(&Sha256::digest(b"R:1a")));
    assert_eq!(
        actual.context_digest.as_str(),
        hex(&Sha256::digest(context_bytes.as_bytes()))
    );
    assert_eq!(HASHED_BYTES.with(Cell::get), context_bytes.len() + 4);
}

/// ´test:unit:door-view-requires-a-decoded-record´
#[test]
fn door_view_requires_a_decoded_record() {
    let record = waiting("R", "1a", 3000, Mode::Audit);
    let view = super::door_request_view(&record);
    assert_eq!(view.id, "R:1a");
    assert_eq!(view.effect, crate::learning::DoorEffect::Pending);

    let mut malformed = record.into_value();
    malformed["effect"]["state"] = json!("unsupported");
    assert!(DoorRecord::decode(malformed).is_err());
}

/// ´test:unit:workspace-route-ending-counts-and-order-are-strict´
#[test]
fn workspace_route_ending_counts_and_order_are_strict() {
    let mut ending = super::unobserved_ending();
    ending["workspace_route"] = json!({"receipt_ms":0,"node_start_ms":10,
            "terminal_ms":20,"final_frame_ms":30,
            "final_frame_attempts":1,"final_frame_successes":1});
    ending["final_write"] = json!("succeeded-locally");
    assert!(super::valid_ending(&ending));
    ending["final_write"] = json!("failed");
    assert!(!super::valid_ending(&ending));
    ending["workspace_route"]["final_frame_ms"] = Value::Null;
    ending["workspace_route"]["final_frame_successes"] = json!(0);
    assert!(super::valid_ending(&ending));
    ending["final_write"] = json!("unknown");
    assert!(!super::valid_ending(&ending));
    ending["workspace_route"]["final_frame_attempts"] = Value::Null;
    ending["workspace_route"]["final_frame_successes"] = Value::Null;
    assert!(super::valid_ending(&ending));
    ending["final_write"] = json!("not-attempted");
    ending["workspace_route"]["final_frame_attempts"] = json!(0);
    ending["workspace_route"]["final_frame_successes"] = json!(0);
    assert!(super::valid_ending(&ending));
    ending["final_write"] = json!("succeeded-locally");
    ending["workspace_route"]["final_frame_ms"] = json!(30);
    ending["workspace_route"]["final_frame_attempts"] = json!(1);
    ending["workspace_route"]["final_frame_successes"] = json!(1);
    ending["workspace_route"]["final_frame_successes"] = json!(2);
    assert!(!super::valid_ending(&ending));
    ending["workspace_route"]["final_frame_successes"] = json!(1);
    ending["workspace_route"]["terminal_ms"] = json!(5);
    assert!(!super::valid_ending(&ending));
    ending["workspace_route"]["terminal_ms"] = json!(20);
    ending["workspace_route"]["extra"] = json!(true);
    assert!(!super::valid_ending(&ending));
}

/// ´test:unit:request-output-evidence-is-optional-and-strict´
#[test]
fn request_output_evidence_is_optional_and_strict() {
    let mut original = waiting("R", "1a", 3000, Mode::Audit).into_value();
    for key in ["bound", "output_bytes"] {
        original["effect"]
            .as_object_mut()
            .expect("effect")
            .remove(key);
    }
    assert!(DoorRecord::decode(original.clone()).is_ok());
    for bound in [1, super::MAX_UPLOAD_OUTPUT_LIMIT] {
        let mut record = original.clone();
        record["effect"]["bound"] = json!(bound);
        record["effect"]["output_bytes"] = json!(super::MAX_UPLOAD_OUTPUT_LIMIT + 1);
        assert!(DoorRecord::decode(record).is_ok());
    }
    for (key, good, bad) in [
        (
            "bound",
            json!(16_777_216),
            vec![
                json!(0),
                json!(-1),
                json!(super::MAX_UPLOAD_OUTPUT_LIMIT + 1),
                json!(1.5),
                json!("16"),
                Value::Null,
            ],
        ),
        (
            "output_bytes",
            json!(16_785_408),
            vec![json!(-1), json!(1.5), json!("16"), Value::Null],
        ),
    ] {
        let mut record = original.clone();
        record["effect"][key] = good;
        let unpaired = DoorRecord::decode(record.clone()).expect_err("unpaired output evidence");
        assert_eq!(unpaired.kind, super::RecordErrorKind::RequestsRecordRefusal);
        assert!(unpaired.detail.contains("must be present together"));
        record["effect"][if key == "bound" {
            "output_bytes"
        } else {
            "bound"
        }] = json!(16_777_216);
        assert!(DoorRecord::decode(record.clone()).is_ok());
        for value in bad {
            record["effect"][key] = value;
            assert!(DoorRecord::decode(record.clone()).is_err());
        }
    }
}

/// ´test:unit:request-ref-packet-evidence-is-optional-and-strict´
#[test]
fn request_ref_packet_evidence_is_optional_and_strict() {
    let mut record = waiting("R", "1a", 3000, Mode::Audit).into_value();
    record["operation"] = json!("git-receive");
    record["effect"]["state"] = json!("refused");
    record["effect"]["reason"] = json!("door-changed-ref-refusal");
    record["effect"]["ref_check"] = json!("refused");
    assert!(DoorRecord::decode(record.clone()).is_ok());
    record["effect"]["ref_packet"] = json!({"word_count":2,"first_word":"shallow"});
    assert!(DoorRecord::decode(record.clone()).is_ok());
    for invalid in [
        Value::Null,
        json!({}),
        json!({"word_count":65_537,"first_word":"shallow"}),
        json!({"word_count":-1,"first_word":"shallow"}),
        json!({"word_count":2.5,"first_word":"shallow"}),
        json!({"word_count":2,"first_word":"x".repeat(65)}),
        json!({"word_count":2,"first_word":"bad\nword"}),
        json!({"word_count":2,"first_word":"shallow","pack":"secret"}),
    ] {
        record["effect"]["ref_packet"] = invalid;
        assert!(DoorRecord::decode(record.clone()).is_err());
    }
}

pub fn waiting(run: &str, nonce: &str, worker_uid: u32, floor: Mode) -> DoorRecord {
    let first = ModeSetting::first(Mode::Audit, floor, "owner", "first setting from row", "1")
        .expect("first setting");
    let mut value = json!({
        "schema":3,"id":format!("{run}:{nonce}"),"loop":"alpha","run":run,
        "worker_uid":worker_uid,"class":"git","shape_key":"git:upload",
        "operation":"git-upload","mirror_ref":"refs/heads/lane/alpha",
        "mode":"audit","floor":floor.as_str(),"class_setting":first.value(),
        "loop_setting":first.value(),"would_do":{"decision":"allow","reason":"read-only fetch"},
        "effect":{"state":"pending","reason":null,"exit_status":null,"ref_check":null,"stdin_bytes":0,"bound":16_777_216,"output_bytes":0,
            "stdout_bytes":0,"stderr_bytes":0,"queue_wall_seconds":null,
            "mediation_wall_seconds":0.0,"compute_wall_seconds":0.0},
        "state":"waiting","mark_reason":null,"review":null,"label":null,"filed_at":"1"
    });
    super::judgement::initialize(&mut value);
    DoorRecord::decode(value).expect("waiting request")
}

/// ´test:unit:first-setting-evidence-and-below-floor-refusal´
#[test]
fn first_setting_evidence_and_below_floor_refusal() {
    let setting =
        ModeSetting::first(Mode::Audit, Mode::Audit, "owner", "row evidence", "1").expect("first");
    assert_eq!(setting.value()["setter"], "owner");
    assert_eq!(setting.value()["evidence"], "row evidence");
    assert_eq!(setting.value()["floor"], "audit");
    for mode in [Mode::Enforce, Mode::Allow] {
        assert_eq!(
            ModeSetting::first(mode, Mode::Audit, "owner", "row", "1")
                .expect_err("below floor")
                .kind,
            super::RecordErrorKind::DoorModeFloorRefusal
        );
    }
    assert!(ModeSetting::first(Mode::Enforce, Mode::Allow, "owner", "row", "1").is_ok());
}

/// ´test:unit:request-states-and-bound-labels´
#[test]
fn request_states_and_bound_labels() {
    let mut request = waiting("R", "1a", 3000, Mode::Audit);
    assert_eq!(
        request.review("old", "2").expect_err("not marked").kind,
        super::RecordErrorKind::RequestsStateRefusal
    );
    request.mark("needs review").expect("mark");
    request.review("old", "2").expect("first review");
    request.review("new", "3").expect("second review");
    assert_eq!(
        request
            .adjudicate("old", "allow", "okay", "owner", "4")
            .expect_err("stale")
            .kind,
        super::RecordErrorKind::Shape(crate::request::ShapeError("requests-review-id-refusal"))
    );
    request
        .adjudicate("new", "allow", "okay", "owner", "4")
        .expect("adjudicate");
    assert_eq!(request.value()["label"]["request_id"], "R:1a");
    assert_eq!(request.value()["label"]["review_id"], "new");
    assert_eq!(
        request.value()["label"]["would_do"]["reason"],
        "read-only fetch"
    );
    assert_eq!(
        request.mark("again").expect_err("finished").kind,
        super::RecordErrorKind::RequestsStateRefusal
    );
}

/// ´test:unit:malformed-records-refuse-each-shape´
#[test]
fn malformed_records_refuse_each_shape() {
    let original = waiting("R", "1a", 3000, Mode::Audit).into_value();
    let mut malformed_observed = original.clone();
    malformed_observed["state"] = json!("observed");
    assert_eq!(
        DoorRecord::decode(malformed_observed)
            .expect_err("observed effect is pending")
            .kind,
        super::RecordErrorKind::RequestsRecordRefusal
    );
    let mut wrong_observed = waiting("R", "2b", 3001, Mode::Audit);
    assert_eq!(
        wrong_observed
            .publish_observed()
            .expect_err("enforced outcome is not ready")
            .kind,
        super::RecordErrorKind::RequestsStateRefusal
    );
    assert_eq!(
        wrong_observed
            .mark_observed()
            .expect_err("request is not observed")
            .kind,
        super::RecordErrorKind::RequestsStateRefusal
    );
    for (field, changed) in [
        ("schema", json!(1)),
        ("worker_uid", json!("3000")),
        ("would_do", json!({"decision":"allow"})),
        ("effect", json!({"state":"pending"})),
        ("state", json!(7)),
    ] {
        let mut value: Value = original.clone();
        value[field] = changed;
        assert_eq!(
            DoorRecord::decode(value).expect_err("shape").kind,
            super::RecordErrorKind::RequestsRecordRefusal,
            "{field}"
        );
    }
    let mut old = original;
    old.as_object_mut().expect("object").remove("floor");
    assert_eq!(
        DoorRecord::decode(old).expect_err("old shape").kind,
        super::RecordErrorKind::RequestsRecordRefusal
    );
}

/// ´test:unit:old-request-effect-shape-refuses-by-name´
#[test]
fn old_request_effect_shape_refuses_by_name() {
    let mut old = waiting("R", "1a", 3000, Mode::Audit).into_value();
    old["schema"] = json!(2);
    old["effect"]
        .as_object_mut()
        .expect("effect")
        .remove("ref_check");
    let refusal = DoorRecord::decode(old.clone()).expect_err("old schema");
    assert_eq!(refusal.kind, super::RecordErrorKind::RequestsRecordRefusal);
    assert_eq!(refusal.detail, "schema must equal 6 or 7");
    old["schema"] = json!(6);
    let refusal = DoorRecord::decode(old.clone()).expect_err("missing ref check");
    assert_eq!(refusal.kind, super::RecordErrorKind::RequestsRecordRefusal);
    assert_eq!(refusal.detail, "effect shape differs");
    old["effect"]["ref_check"] = json!("unknown");
    let refusal = DoorRecord::decode(old).expect_err("unknown ref check");
    assert_eq!(refusal.kind, super::RecordErrorKind::RequestsRecordRefusal);
    assert_eq!(refusal.detail, "effect shape differs");
}
/// # Panics
/// Panics if publication visibility includes unfinished or already-published records.
/// ´test:unit:request-publication-pending-matches-effect-boundary´
#[test]
fn request_publication_pending_matches_effect_boundary() {
    let mut raw = waiting("R", "1a", 3000, Mode::Audit).into_value();
    raw["state"] = Value::Null;
    let mut request = DoorRecord::decode(raw).expect("intent");
    assert!(
        !request.publication_pending(),
        "unfinished effect is not post-reply work"
    );
    let mut effect = request.value()["effect"].clone();
    effect["state"] = json!("completed");
    effect["reason"] = json!("door-complete");
    effect["exit_status"] = json!(0);
    effect["ref_check"] = json!("not-applicable");
    request.record_effect(effect).expect("recorded effect");
    assert!(
        request.publication_pending(),
        "recorded effect must be visible"
    );
    request.publish_waiting().expect("publication");
    assert!(
        !request.publication_pending(),
        "published work is no longer in this listing"
    );
}

/// ´test:unit:unclaimed-withdrawal-has-no-performance-evidence´
#[test]
fn unclaimed_withdrawal_has_no_performance_evidence() {
    let mut effect = waiting("R", "1a", 3000, Mode::Audit).value()["effect"].clone();
    for state in ["refused", "interrupted"] {
        effect["state"] = json!(state);
        for reason in [
            "door-disconnect-refusal",
            "door-request-deadline",
            "door-abandoned",
            "door-handler-ended",
            "door-handler-panicked",
        ] {
            effect["reason"] = json!(reason);
            assert!(
                super::unclaimed_withdrawal_effect(&effect),
                "{state} {reason}"
            );
            for field in [
                "output_bytes",
                "stdout_bytes",
                "stderr_bytes",
                "stdin_bytes",
            ] {
                effect[field] = json!(1);
                assert!(
                    !super::unclaimed_withdrawal_effect(&effect),
                    "{state} {reason} {field}"
                );
                effect[field] = Value::Null;
            }
            effect["exit_status"] = json!(0);
            assert!(
                !super::unclaimed_withdrawal_effect(&effect),
                "{state} {reason} exit"
            );
            effect["exit_status"] = Value::Null;
            effect["exit_status"] = json!(125);
            assert!(super::unclaimed_withdrawal_effect(&effect));
            effect["exit_status"] = Value::Null;
        }
    }
}
