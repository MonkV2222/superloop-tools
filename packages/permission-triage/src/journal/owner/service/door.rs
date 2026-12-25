//! Closed door service documents; checked values remain with the live owner.

#![allow(dead_code)] // Door staging remains unavailable until its owner mutation is wired.

use execute_command::record::FinalWriteObservation;
use serde::{Deserialize, Deserializer, de::Error as _};
use serde_json::Value;

use super::{Error, ServiceAction, failure};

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
