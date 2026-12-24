//! Versioned door requests and request-bound adjudication.

/// Maximum output bound admitted by persisted request evidence and transport.
pub use execute_command::door_record::MAX_UPLOAD_OUTPUT_LIMIT;

use serde_json::Value;

/// Select the handler and recovery publication for a decided enforce outcome.
#[must_use]
pub(crate) fn decided_enforce(mode: &str, decision: &Value) -> bool {
    mode == "enforce" && matches!(decision.as_str(), Some("allow" | "refuse"))
}

mod channel_client;
pub(crate) mod command;
pub mod commands;
pub mod conversion_record;
pub mod conversion_report;
pub mod judgement;
pub mod modes;
mod provision;
pub mod store;

pub use execute_command::door_record::{
    MAX_WORKSPACE_PREFLIGHT_BYTES, Mode, ModeSetting, RequestRecord,
};
pub(crate) use execute_command::door_record::RECORD_KEYS;

fn exact(value: &serde_json::Value, keys: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
    })
}

fn word(value: &serde_json::Value, limit: usize) -> bool {
    value
        .as_str()
        .is_some_and(|word| !word.is_empty() && word.len() <= limit)
}
pub(crate) use execute_command::door_record::{
    unknown_effect_measurements, unobserved_ending, workspace_node_result_matches,
    workspace_start_failure_matches,
};
#[cfg(test)]
pub(crate) mod tests {
    use super::{Mode, ModeSetting, RequestRecord};
    use serde_json::json;
    pub fn waiting(run: &str, nonce: &str, worker_uid: u32, floor: Mode) -> RequestRecord {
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
        RequestRecord::decode(value).expect("waiting request")
    }
}
