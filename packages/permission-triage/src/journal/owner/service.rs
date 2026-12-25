//! Domain transitions staged inside the permission owner's mutation.

use super::*;

pub(super) mod door;
mod gateway;

#[cfg(test)]
pub mod tests;

/// Stages checked gateway transitions without owning a transaction or effect.
pub(super) struct GatewayService;

/// Internal door transitions for the checked library entry.
pub(super) struct DoorService;

impl ServiceStager for DoorService {
    fn stage_service(
        &self,
        stage: &mut OwnerStage<'_, '_>,
        command: &ValidatedServiceCommand,
        before: Option<&CheckedRequest>,
    ) -> Result<StagedServiceAnswer, Error> {
        door::stage(
            stage,
            command,
            before.ok_or_else(|| Error::new("requests-unknown-id", command.id()))?,
        )
    }
}

impl ServiceStager for GatewayService {
    fn stage_service(
        &self,
        stage: &mut OwnerStage<'_, '_>,
        command: &ValidatedServiceCommand,
        before: Option<&CheckedRequest>,
    ) -> Result<StagedServiceAnswer, Error> {
        gateway::stage(stage, command, before)
    }
}
