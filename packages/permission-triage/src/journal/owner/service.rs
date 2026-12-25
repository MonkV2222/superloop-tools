//! Domain transitions staged inside the permission owner's mutation.

use super::*;

pub(super) mod door;
mod gateway;

#[cfg(test)]
mod tests;

/// Stages checked gateway transitions without owning a transaction or effect.
#[allow(dead_code)] // The owner wires this stager into its service entry separately.
pub(super) struct GatewayService;

/// Internal door transitions; the addressed service entry stays unavailable.
#[allow(dead_code)] // Installed entry selection waits for contribution staging.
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
