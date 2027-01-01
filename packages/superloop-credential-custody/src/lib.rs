//! Shared custody, records and result envelope for the observation and fixture artifacts.
#[cfg(not(target_os = "macos"))]
mod fixture;
#[cfg(not(target_os = "macos"))]
mod identity;
#[cfg(not(target_os = "macos"))]
mod observe;
#[cfg(not(target_os = "macos"))]
mod process;
#[cfg(not(target_os = "macos"))]
mod receipt;
#[cfg(not(target_os = "macos"))]
mod record;

#[cfg(not(target_os = "macos"))]
#[derive(serde::Serialize)]
pub(crate) struct Envelope<T> {
    pub(crate) schema: u32,
    pub(crate) command: &'static str,
    pub(crate) case: String,
    pub(crate) outcome: &'static str,
    pub(crate) wall_us: u128,
    pub(crate) evidence: T,
}

mod fixture_cli;
mod observation_cli;

/// Run the observation command's shared control plane and redacted error boundary.
pub fn run_observer() -> std::process::ExitCode {
    observation_cli::main()
}

/// Run the rehearsal fixture's shared control plane and redacted error boundary.
pub fn run_fixture() -> std::process::ExitCode {
    fixture_cli::main()
}

#[cfg(not(target_os = "macos"))]
// Retained isolated core interfaces also support the unprivileged controls.
#[allow(
    dead_code,
    reason = "isolated core and control interfaces remain available beside installed adapters"
)]
mod launch;

// Both command families rely on Linux sealed descriptors, pidfds and kernel
// confinement. Preserve the command grammar but never open the caller's data.
#[cfg(target_os = "macos")]
fn unsupported(program: &'static str) -> std::process::ExitCode {
    use superloop_machine_output::{ControlPlaneRecord, ExitClass, emit_control_plane_record};
    let _ignored = emit_control_plane_record(&ControlPlaneRecord::diagnostic(
        program,
        "unsupported-platform: credential custody requires Linux sealed files, pidfds and confinement",
    ));
    ExitClass::Failure.exit_code()
}
