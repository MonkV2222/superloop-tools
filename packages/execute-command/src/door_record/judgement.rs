use super::{Value, json};
    /// Initialize an intent or mechanically convert historical evidence.
    ///
    /// # Panics
    /// Panics if `record` is not an object, which a decoded record cannot arrange.
    pub fn initialize(record: &mut Value) {
        record["effect"]["ending"] = super::unobserved_ending();
        record["schema"] = json!(6);
        let source = if matches!(
            record["would_do"]["decision"].as_str(),
            Some("allow" | "refuse")
        ) {
            "fast-lane"
        } else {
            "superloop"
        };
        for key in KEYS {
            record[key] = Value::Null;
        }
        record["would_do_source"] = json!(source);
        record["decision_tier"] = json!(if record["label"].is_null() {
            source
        } else {
            "superloop"
        });
    }

    pub const REGISTERED_RECEIVE_RULE: &str = "registered-receive-transport";
    pub const KEYS: [&str; 12] = [
        "decision_tier",
        "would_do_source",
        "matched_rule",
        "agent_verdict",
        "agent_scope",
        "agent_reason",
        "agent_model",
        "agent_configured_model",
        "agent_wall_ms",
        "agent_status",
        "rubric_digest",
        "agent_observations",
    ];
    fn registered_receive_rule(record: &Value) -> bool {
        let rule = &record["matched_rule"];
        record["would_do_source"] == "transport-rule"
            && (record["decision_tier"] == "transport-rule"
                || (!record["label"].is_null() && record["decision_tier"] == "superloop"))
            && record["class"] == "ssh"
            && record["operation"] == "git-receive"
            && record["would_do"]["decision"] == "allow"
            && record["would_do"]["reason"] == REGISTERED_RECEIVE_RULE
            && super::exact(rule, &["rule", "mirror_ref"])
            && rule["rule"] == REGISTERED_RECEIVE_RULE
            && rule["mirror_ref"] == record["mirror_ref"]
    }

    fn workspace_quick_rule(record: &Value) -> bool {
        let rule = &record["matched_rule"];
        record["schema"] == 7
            && record["class"] == "compute"
            && record["operation"] == "compute-workspace"
            && record["would_do_source"] == "quick-rule"
            && (record["decision_tier"] == "quick-rule"
                || (!record["label"].is_null() && record["decision_tier"] == "superloop"))
            && record["would_do"]["decision"] == "allow"
            && super::exact(rule, &["rule", "policy_digest"])
            && super::word(&rule["rule"], 160)
            && rule["policy_digest"]
                == record["effect"]["workspace"]["grant"]["quick_policy_digest"]
            && record["would_do"]["reason"] == rule["rule"]
    }

    /// Validate the stored judgement observations without interpreting them.
    fn valid_observations(value: &Value) -> bool {
        value.is_null()
            || (value.is_object()
                && serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= 65_536))
    }

    #[must_use]
    pub fn valid(record: &Value) -> bool {
        if !valid_observations(&record["agent_observations"]) || !super::valid_runner_fields(record)
        {
            return false;
        }
        if !matches!(
            record["decision_tier"].as_str(),
            Some("fast-lane" | "agent" | "superloop" | "transport-rule" | "quick-rule")
        ) || !matches!(
            record["would_do_source"].as_str(),
            Some("fast-lane" | "agent" | "superloop" | "transport-rule" | "quick-rule")
        ) {
            return false;
        }
        if (!record["label"].is_null() && record["decision_tier"] != "superloop")
            || (record["label"].is_null() && record["decision_tier"] != record["would_do_source"])
        {
            return false;
        }
        let rule = &record["matched_rule"];
        if !rule.is_null()
            && !registered_receive_rule(record)
            && !workspace_quick_rule(record)
            && (!super::exact(rule, &["class", "operation", "shape_key", "request_ids"])
                || rule["class"] != record["class"]
                || rule["operation"] != record["operation"]
                || rule["shape_key"] != record["shape_key"]
                || record["would_do_source"] != "fast-lane"
                || rule["request_ids"].as_array().is_none_or(|ids| {
                    ids.is_empty()
                        || ids.len() > 16_384
                        || ids.iter().any(|id| !super::word(id, 160))
                }))
        {
            return false;
        }
        if record["would_do_source"] != "agent" {
            return record.get("agent_runner_exit").is_none()
                && record.get("agent_runner_stderr_tail").is_none()
                && KEYS[3..].iter().all(|key| record[*key].is_null())
                && match record["would_do_source"].as_str() {
                    Some("fast-lane") => matches!(
                        record["would_do"]["decision"].as_str(),
                        Some("allow" | "refuse")
                    ),
                    Some("superloop") => record["would_do"]["decision"] == "undecided",
                    Some("transport-rule") => registered_receive_rule(record),
                    Some("quick-rule") => workspace_quick_rule(record),
                    _ => false,
                };
        }
        matches!(
            record["agent_verdict"].as_str(),
            Some("allow" | "refuse" | "refer")
        ) && matches!(record["agent_scope"].as_str(), Some("loop" | "estate"))
            && record["agent_reason"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && s.len() <= 1024)
            && matches!(
                record["agent_status"].as_str(),
                Some("verdict" | "failure" | "invalid-output" | "timeout")
            )
            && (record["agent_status"] == "verdict" || record["agent_verdict"] == "refer")
            && record["agent_wall_ms"].as_u64().is_some()
            && ["agent_model", "agent_configured_model"].iter().all(|key| {
                record[*key].is_null()
                    || record[*key]
                        .as_str()
                        .is_some_and(|s| !s.is_empty() && s.len() <= 256)
            })
            && (record["rubric_digest"].is_null()
                || record["rubric_digest"]
                    .as_str()
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())))
            && record["would_do"]["decision"] == record["agent_verdict"]
            && record["would_do"]["reason"] == record["agent_reason"]
    }

    fn invalid_runner_field(record: &Value) -> &'static str {
        let mut with_line = record.clone();
        with_line["agent_runner_first_line"] = json!("");
        if super::valid_runner_fields(&with_line) {
            return "agent_runner_first_line";
        }
        let mut without_tail = record.clone();
        if let Some(object) = without_tail.as_object_mut() {
            object.remove("agent_runner_stderr_tail");
        }
        if super::valid_runner_fields(&without_tail) {
            "agent_runner_stderr_tail"
        } else {
            "agent_runner_exit"
        }
    }

    #[must_use]
    pub fn invalid_field(record: &Value) -> &'static str {
        for key in ["decision_tier", "would_do_source"] {
            if !matches!(
                record[key].as_str(),
                Some("fast-lane" | "agent" | "superloop" | "transport-rule" | "quick-rule")
            ) {
                return key;
            }
        }
        if (!record["label"].is_null() && record["decision_tier"] != "superloop")
            || (record["label"].is_null() && record["decision_tier"] != record["would_do_source"])
        {
            return "decision_tier differs from label or would_do_source";
        }
        if !super::valid_runner_fields(record) {
            return invalid_runner_field(record);
        }
        if record["would_do_source"] != "agent" {
            for key in ["agent_runner_exit", "agent_runner_stderr_tail"] {
                if record.get(key).is_some() {
                    return key;
                }
            }
            for key in &KEYS[3..] {
                if !record[*key].is_null() {
                    return key;
                }
            }
            return "matched_rule or would_do.decision differs from would_do_source";
        }
        for (key, accepted) in [
            (
                "agent_verdict",
                matches!(
                    record["agent_verdict"].as_str(),
                    Some("allow" | "refuse" | "refer")
                ),
            ),
            (
                "agent_scope",
                matches!(record["agent_scope"].as_str(), Some("loop" | "estate")),
            ),
            (
                "agent_reason",
                record["agent_reason"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty() && s.len() <= 1024),
            ),
            (
                "agent_status",
                matches!(
                    record["agent_status"].as_str(),
                    Some("verdict" | "failure" | "invalid-output" | "timeout")
                ),
            ),
            ("agent_wall_ms", record["agent_wall_ms"].as_u64().is_some()),
            (
                "agent_observations",
                valid_observations(&record["agent_observations"]),
            ),
        ] {
            if !accepted {
                return key;
            }
        }
        for key in ["agent_model", "agent_configured_model"] {
            if !record[key].is_null()
                && !record[key]
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 256)
            {
                return key;
            }
        }
        if !record["rubric_digest"].is_null()
            && !record["rubric_digest"]
                .as_str()
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return "rubric_digest";
        }
        if record["agent_status"] != "verdict" && record["agent_verdict"] != "refer" {
            return "agent_verdict differs from agent_status";
        }
        if record["would_do"]["decision"] != record["agent_verdict"] {
            return "would_do.decision differs from agent_verdict";
        }
        if record["would_do"]["reason"] != record["agent_reason"] {
            return "would_do.reason differs from agent_reason";
        }
        "matched_rule"
    }
