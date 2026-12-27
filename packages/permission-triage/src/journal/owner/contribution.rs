//! Translate one checked door contribution into exact serial row changes.

use execute_command::door_record::{DoorRecord, door_contribution_for_request};
use execute_command::learning::{
    CheckedContributionRows, CheckedLabelRecording, CheckedLearnedRows, ContributionSide,
    DoorContributionError, DoorLearnedHistoryRow, LearnedCapacityOutcome, LearnedCapacityReason,
};
use request_core::Error;
use request_core::serial::{Field, Key, Mutation, Table};
use serde_json::{Value, json};

use super::{failure, stage_new_door_label_source};

fn name(value: &str) -> Field {
    Field::String(value.to_owned())
}

fn key(table: Table, fields: &[&str]) -> Result<Key, Error> {
    Key::new(table, fields.iter().map(|field| name(field)).collect())
}

fn domain_error(error: DoorContributionError) -> Error {
    let class = match error {
        DoorContributionError::InvalidCommittedState
        | DoorContributionError::Arithmetic(ContributionSide::Committed) => {
            "request-store-integrity"
        }
        DoorContributionError::ProposedValueConflict
        | DoorContributionError::Arithmetic(ContributionSide::Proposed) => "requests-conflict",
        DoorContributionError::UnavailableInterpretation => "request-store-unavailable",
    };
    Error::new(class, format!("door contribution: {error:?}"))
}

fn mode_setting(write: &Mutation<'_>, class: &str) -> Result<Option<(bool, Option<u128>)>, Error> {
    let key = key(Table::Policy, &["mode", "class", class])?;
    let row = write.checked_row(&key)?;
    let current = row
        .as_ref()
        .and_then(|row| row.get("settings"))
        .and_then(Value::as_array)
        .and_then(|settings| settings.last());
    Ok(current.map(|setting| {
        (
            setting.get("mode").and_then(Value::as_str) == Some("audit"),
            setting
                .get("set_at")
                .and_then(Value::as_str)
                .and_then(|at| at.parse().ok()),
        )
    }))
}

fn source_ordinal(
    write: &Mutation<'_>,
    request_id: &str,
    record: &DoorRecord,
) -> Result<u64, Error> {
    let value = record.value();
    let Some(treatment) = value
        .get("label")
        .and_then(|label| label.get("treatment"))
        .and_then(Value::as_str)
    else {
        return Ok(0);
    };
    let class = value
        .get("class")
        .and_then(Value::as_str)
        .ok_or_else(|| failure("door class"))?;
    let operation = value
        .get("operation")
        .and_then(Value::as_str)
        .ok_or_else(|| failure("door operation"))?;
    let shape = value
        .get("shape_key")
        .and_then(Value::as_str)
        .ok_or_else(|| failure("door shape"))?;
    let key = key(
        Table::LearnedEvidence,
        &[class, operation, shape, treatment, request_id],
    )?;
    let row = write
        .checked_row(&key)?
        .ok_or_else(|| Error::new("request-store-integrity", "prior door label source absent"))?;
    row.get("source")
        .and_then(|source| source.get("ordinal"))
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::new("request-store-integrity", "prior door label ordinal absent"))
}

fn history_row(record: &DoorRecord, ordinal: u64) -> Result<DoorLearnedHistoryRow<'_>, Error> {
    let value = record.value();
    Ok(DoorLearnedHistoryRow {
        filed_at: value
            .get("filed_at")
            .and_then(Value::as_str)
            .ok_or_else(|| failure("door filing time"))?,
        would_do: value
            .get("would_do")
            .ok_or_else(|| failure("door prediction"))?,
        label: value.get("label").ok_or_else(|| failure("door label"))?,
        source_ordinal: ordinal,
    })
}

fn update_counts(prior: &Value, old: Option<&Value>, new: &Value) -> Result<Value, Error> {
    let mut result = prior.clone();
    let fields = result
        .as_object_mut()
        .ok_or_else(|| failure("shape counts"))?;
    let proposed = new.as_object().ok_or_else(|| failure("new shape counts"))?;
    for (field, added) in proposed {
        let current = fields
            .get(field)
            .and_then(Value::as_u64)
            .ok_or_else(|| failure("stored shape count"))?;
        let removed = old
            .and_then(|old| old.get(field))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let added = added.as_u64().ok_or_else(|| failure("new shape count"))?;
        let total = current
            .checked_sub(removed)
            .and_then(|count| count.checked_add(added))
            .ok_or_else(|| Error::new("request-store-integrity", "shape count arithmetic"))?;
        fields.insert(field.clone(), Value::from(total));
    }
    Ok(result)
}

fn change_counter(row: &mut Value, field: &str, old: u64, new: u64) -> Result<(), Error> {
    let current = row
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| failure("door summary count"))?;
    let total = current
        .checked_sub(old)
        .and_then(|count| count.checked_add(new))
        .ok_or_else(|| Error::new("request-store-integrity", "door summary arithmetic"))?;
    row.as_object_mut()
        .ok_or_else(|| failure("door summary shape"))?
        .insert(field.to_owned(), Value::from(total));
    Ok(())
}

/// Stage the contribution after the checked current row and history entry are staged.
/// The caller supplies the new history ordinal, never a client-proposed target or delta.
///
/// # Errors
/// Refuses inconsistent checked sources, damaged summaries or arithmetic; the mutation rolls back.
#[allow(clippy::too_many_lines)] // Read, calculate and stage one request's bounded targets together.
pub(super) fn stage(
    write: &mut Mutation<'_>,
    request_id: &str,
    before: Option<&DoorRecord>,
    after: &DoorRecord,
    ordinal: u64,
    new_label: bool,
) -> Result<(), Error> {
    let after_value = after.value();
    let class = after_value
        .get("class")
        .and_then(Value::as_str)
        .ok_or_else(|| failure("door class"))?;
    let operation = after_value
        .get("operation")
        .and_then(Value::as_str)
        .ok_or_else(|| failure("door operation"))?;
    let shape = after_value
        .get("shape_key")
        .and_then(Value::as_str)
        .ok_or_else(|| failure("door shape"))?;
    if before.is_some_and(|before| {
        let value = before.value();
        value.get("class") != after_value.get("class")
            || value.get("operation") != after_value.get("operation")
            || value.get("shape_key") != after_value.get("shape_key")
    }) {
        return Err(failure("door contribution target changed"));
    }
    let shape_key = key(Table::Shapes, &[class, operation, shape])?;
    let prior_shape = write.checked_row(&shape_key)?;
    let prior_group = prior_shape
        .as_ref()
        .and_then(|row| row.get("learned"))
        .filter(|value| !value.is_null());
    let policy_key = key(Table::Policy, &["learned", "", ""])?;
    let policy = write
        .checked_row(&policy_key)?
        .ok_or_else(|| Error::new("request-store-integrity", "learned policy absent"))?;
    let available = policy
        .get("available")
        .and_then(Value::as_bool)
        .ok_or_else(|| failure("learned policy availability"))?;
    let before_source = before
        .map(|record| source_ordinal(write, request_id, record))
        .transpose()?;
    let after_source = if new_label {
        ordinal
    } else {
        before_source.unwrap_or(0)
    };
    let before_row = before
        .zip(before_source)
        .map(|(record, source)| history_row(record, source))
        .transpose()?;
    let after_row = history_row(after, after_source)?;
    let setting = mode_setting(write, class)?;
    // Both sides use today's class setting. A future set_mode caller must
    // reconcile existing corrections first; otherwise subtracting the old
    // contribution can underflow and refuse as request-store-integrity.
    let contribution = door_contribution_for_request(
        request_id,
        before,
        after,
        CheckedContributionRows {
            before_mode_setting: setting,
            after_mode_setting: setting,
        },
        CheckedLearnedRows {
            before: before_row,
            after: after_row,
            label_recording: if new_label {
                CheckedLabelRecording::NewlyRecordedLabel {
                    request_id,
                    history_ordinal: ordinal,
                }
            } else {
                CheckedLabelRecording::NoNewLabel
            },
            prior_group,
            available,
            group_count: policy.get("group_count").and_then(Value::as_u64),
            index_bytes: policy.get("index_bytes").and_then(Value::as_u64),
            retirement: false,
        },
    )
    .map_err(domain_error)?;
    let old_target = contribution.record.old_shape.as_ref().map(|old| &old.shape);
    let target = &contribution.record.new_shape.shape;
    if old_target.is_some_and(|old| old != target) {
        return Err(failure("door shape target changed"));
    }
    if before.is_none() {
        write.set_shape_member(class, operation, shape, request_id, true)?;
    } else {
        let member = key(Table::ShapeMembers, &[class, operation, shape, request_id])?;
        if write.checked_row(&member)?.is_none() {
            return Err(Error::new(
                "request-store-integrity",
                "door shape member absent",
            ));
        }
    }
    let old_counts = contribution
        .record
        .old_shape
        .as_ref()
        .map(|old| serde_json::to_value(old.counts).map_err(failure))
        .transpose()?;
    let new_counts = serde_json::to_value(contribution.record.new_shape.counts).map_err(failure)?;
    let zero =
        serde_json::to_value(execute_command::learning::ShapeCounts::default()).map_err(failure)?;
    let counts = update_counts(
        prior_shape.as_ref().map_or(&zero, |row| &row["counts"]),
        old_counts.as_ref(),
        &new_counts,
    )?;
    let mut shape_row = prior_shape
        .clone()
        .unwrap_or_else(|| json!({"counts":zero,"learned":null}));
    shape_row
        .as_object_mut()
        .ok_or_else(|| failure("shape summary"))?
        .insert("counts".to_owned(), counts);
    if let Some(group) = contribution.learned.group.as_ref() {
        shape_row
            .as_object_mut()
            .ok_or_else(|| failure("shape summary"))?
            .insert("learned".to_owned(), group.clone());
    }
    if prior_shape.as_ref() != Some(&shape_row) {
        write.set_shape(class, operation, shape, prior_shape.as_ref(), &shape_row)?;
    }
    let mut next_policy = policy.clone();
    match contribution.learned.capacity {
        LearnedCapacityOutcome::NoGroupUpdate => {}
        LearnedCapacityOutcome::Updated {
            group_count,
            index_bytes,
        } => {
            let fields = next_policy
                .as_object_mut()
                .ok_or_else(|| failure("learned policy"))?;
            fields.insert("group_count".to_owned(), json!(group_count));
            fields.insert("index_bytes".to_owned(), json!(index_bytes));
        }
        LearnedCapacityOutcome::Unavailable(reason) => {
            next_policy = json!({"available":false,"reason":match reason {
                LearnedCapacityReason::ShapeIndexCapacity => "shape index capacity",
                LearnedCapacityReason::IndexByteCapacity => "index byte capacity",
                LearnedCapacityReason::GroupHistoryByteCapacity => "group history byte capacity",
            },"group_count":null,"index_bytes":null});
        }
    }
    if next_policy != policy {
        write.set_learned_policy(&policy, &next_policy)?;
    }
    if new_label {
        let prior = before.ok_or_else(|| failure("new label without prior door row"))?;
        stage_new_door_label_source(write, request_id, prior, after, ordinal)?;
    }
    let old_summary = contribution.record.old_summary.as_ref();
    let new_summary = &contribution.record.new_summary;
    let run_key = key(Table::Runs, &[&new_summary.targets.run])?;
    let prior_run = write
        .checked_row(&run_key)?
        .ok_or_else(|| Error::new("request-store-integrity", "door run summary absent"))?;
    let mut run = prior_run.clone();
    change_counter(
        &mut run,
        "corrections",
        u64::from(old_summary.is_some_and(|s| s.unresolved_correction)),
        u64::from(new_summary.unresolved_correction),
    )?;
    change_counter(
        &mut run,
        "unpublished",
        u64::from(old_summary.is_some_and(|s| s.unpublished)),
        u64::from(new_summary.unpublished),
    )?;
    if run != prior_run {
        write.set_run(&new_summary.targets.run, Some(&prior_run), &run)?;
    }
    let class_key = key(Table::Policy, &["class", class, ""])?;
    let prior_class = write.checked_row(&class_key)?;
    let mut class_row = prior_class.clone().unwrap_or_else(|| {
        json!({
            "live":0,"corrections":0,"unpublished":0,"logical_bytes":0,
        })
    });
    change_counter(&mut class_row, "live", u64::from(before.is_some()), 1)?;
    change_counter(
        &mut class_row,
        "corrections",
        u64::from(old_summary.is_some_and(|s| s.unresolved_correction)),
        u64::from(new_summary.unresolved_correction),
    )?;
    change_counter(
        &mut class_row,
        "unpublished",
        u64::from(old_summary.is_some_and(|s| s.unpublished)),
        u64::from(new_summary.unpublished),
    )?;
    if prior_class.as_ref() != Some(&class_row) {
        write.set_class_summary(class, prior_class.as_ref(), &class_row)?;
    }
    Ok(())
}
