//! Closed door service documents; checked values remain with the live owner.

use execute_command::door_record::{
    DoorRecord, same_execution_effect, unclaimed_withdrawal_effect,
};
use execute_command::record::{
    DoorReplyAssociation, DoorReplyEvidence, EffectPublication, FinalWriteObservation,
    validate_door_reply_evidence,
};
use serde::{Deserialize, Deserializer, de::Error as _};
use serde_json::Value;

use super::{
    CheckedRequest, Error, OwnerStage, ServiceAction, StagedServiceAnswer, ValidatedServiceCommand,
    checked_request, failure,
};

fn record_error(error: execute_command::door_record::RecordError) -> Error {
    Error::new(error.kind.name(), error.detail)
}

#[allow(clippy::indexing_slicing)] // The selected body is a checked object; decode checks its record.
fn checked_record(before: &CheckedRequest) -> Result<DoorRecord, Error> {
    let record = DoorRecord::decode(before.body["record"].clone()).map_err(record_error)?;
    if before.body["source_id"] != record.id() {
        return Err(failure("door source identity differs from record"));
    }
    Ok(record)
}

/// Stage one closed door command internally; the addressed service entry stays closed.
///
/// # Errors
/// Refuses a wrong association, checked record, result or prior state.
#[allow(clippy::indexing_slicing, clippy::too_many_lines)] // Checked record fields and one closed transition stay together.
pub(super) fn stage(
    owner: &mut OwnerStage<'_, '_>,
    command: &ValidatedServiceCommand,
    before: &CheckedRequest,
) -> Result<StagedServiceAnswer, Error> {
    let document = command
        .door()
        .ok_or_else(|| failure("door document absent"))?;
    let mut next = checked_request(before)?;
    let prior = next.clone();
    let mut record = checked_record(before)?;
    let result = match document {
        Document::Claim(document) => {
            let acquired = next.claim_service(&document.claim)?;
            StagedServiceAnswer::claimed(acquired)
        }
        Document::Effect(document) => {
            let result = record.normalized_effect(document.result.clone());
            if next.kind == "door-before-effect" {
                let claim = document
                    .claim
                    .as_deref()
                    .ok_or_else(|| failure("effect claim absent"))?;
                next.complete_service(claim, result.clone())?;
            } else if document.claim.is_some() {
                return Err(failure("non-service effect has a claim"));
            }
            if record.value()["effect"]["state"] == "pending" {
                record.record_effect(result).map_err(record_error)?;
            } else if !same_execution_effect(&record.value()["effect"], &result) {
                return Err(failure("effect differs from recorded execution"));
            }
            StagedServiceAnswer::completed()
        }
        Document::Withdraw(document) => {
            let effect = record.normalized_effect(document.effect.clone());
            let departed = format!("departed:{}", next.id);
            if next
                .service_claim
                .as_deref()
                .is_some_and(|claim| claim != departed)
            {
                return Err(failure("claimed execution cannot be withdrawn"));
            }
            if !unclaimed_withdrawal_effect(&effect) {
                return Err(failure("withdrawal effect is not a waiter refusal"));
            }
            next.mark_waiter_gone();
            if next.state == request_core::State::ServicePending {
                next.claim_service(&departed)?;
            }
            if record.value()["effect"]["state"] == "pending" {
                record.record_effect(effect).map_err(record_error)?;
            } else if !same_execution_effect(&record.value()["effect"], &effect) {
                return Err(failure("withdrawal effect differs"));
            }
            StagedServiceAnswer::waiter_gone()
        }
        Document::Reply(document) => {
            let association = DoorReplyAssociation::from_checked_row(
                &next.kind,
                next.service_claim.as_deref(),
                next.service_result.as_ref(),
                next.waiter_gone,
            )
            .map_err(|error| failure(format!("door reply association: {error:?}")))?;
            validate_door_reply_evidence(DoorReplyEvidence {
                named_request_id: command.id(),
                checked_request_id: &next.id,
                effect: if record.value()["effect"]["state"] == "pending" {
                    EffectPublication::Pending
                } else {
                    EffectPublication::Recorded
                },
                association,
                final_write: document.final_write,
            })
            .map_err(|error| failure(format!("door reply evidence: {error:?}")))?;
            if let DoorReplyAssociation::ClaimedResult { result } = association
                && !same_execution_effect(result, &record.value()["effect"])
            {
                return Err(failure("claimed result differs from recorded effect"));
            }
            let mut ending = serde_json::json!({"final_write":document.final_write.as_str()});
            if let Some(route) = &document.workspace_route {
                ending["workspace_route"] = route.clone();
            }
            record.update_ending(&ending).map_err(record_error)?;
            StagedServiceAnswer::completed()
        }
    };
    if next.body["record"] != *record.value() {
        next.body["record"] = record.value().clone();
    }
    if next == prior {
        // The checked transition has matched the already recorded observation.
        // Answer it as a retry without claiming or crediting another change.
        return Ok(result.unchanged_retry());
    }
    if next.body == prior.body {
        owner.stage_current(Some(before), &next, None)?;
    } else {
        owner.stage_door_record(before, &next, &record)?;
    }
    Ok(result)
}

fn required_nullable<'de, D, T>(decoder: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(decoder)
}

fn present_route<'de, D>(decoder: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(decoder)?;
    if value.is_null() {
        return Err(D::Error::custom("null workspace route"));
    }
    Ok(Some(value))
}

fn final_write<'de, D>(decoder: D) -> Result<FinalWriteObservation, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(decoder)?;
    FinalWriteObservation::parse(&value)
        .map_err(|_| D::Error::custom("door final-write observation"))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoorClaimInput {
    schema: u32,
    id: String,
    claim: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effect {
    schema: u32,
    id: String,
    #[serde(deserialize_with = "required_nullable")]
    claim: Option<String>,
    result: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withdraw {
    schema: u32,
    id: String,
    effect: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    schema: u32,
    id: String,
    #[serde(deserialize_with = "final_write")]
    final_write: FinalWriteObservation,
    #[serde(default, deserialize_with = "present_route")]
    workspace_route: Option<Value>,
}

#[derive(Debug)]
pub enum Document {
    Claim(DoorClaimInput),
    Effect(Effect),
    Withdraw(Withdraw),
    Reply(Reply),
}

impl Document {
    pub fn parse(action: ServiceAction, raw: &str) -> Result<Option<Self>, Error> {
        let decode = |error| failure(format!("door service document: {error}"));
        let document = match action {
            ServiceAction::DoorClaim => {
                let claim: DoorClaimInput = serde_json::from_str(raw).map_err(decode)?;
                if claim.claim.starts_with("departed:") {
                    return Err(failure("service claim reserved"));
                }
                Self::Claim(claim)
            }
            ServiceAction::DoorEffect => {
                let effect: Effect = serde_json::from_str(raw).map_err(decode)?;
                if effect
                    .claim
                    .as_deref()
                    .is_some_and(|claim| claim.starts_with("departed:"))
                {
                    return Err(failure("service claim reserved"));
                }
                if !effect.result.is_object() {
                    return Err(failure("service result must be an object"));
                }
                Self::Effect(effect)
            }
            ServiceAction::DoorWithdraw => {
                let withdraw: Withdraw = serde_json::from_str(raw).map_err(decode)?;
                if !withdraw.effect.is_object() {
                    return Err(failure("service effect must be an object"));
                }
                Self::Withdraw(withdraw)
            }
            ServiceAction::DoorReply => Self::Reply(serde_json::from_str(raw).map_err(decode)?),
            _ => return Ok(None),
        };
        let (schema, id) = match &document {
            Self::Claim(value) => (value.schema, &value.id),
            Self::Effect(value) => (value.schema, &value.id),
            Self::Withdraw(value) => (value.schema, &value.id),
            Self::Reply(value) => (value.schema, &value.id),
        };
        if schema != 1 {
            return Err(failure("service document schema"));
        }
        if id.len() != 64
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(failure("service request identity"));
        }
        Ok(Some(document))
    }
}
