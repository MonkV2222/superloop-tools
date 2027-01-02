# macOS host development branch

This branch adapts the v0.38.1 host tools for Apple silicon. Keep the candidate binaries separate from any existing installation. A successful Cargo build does not qualify a machine to run a Linux guest service.

## Reproduce the host checks

Use a native terminal, Xcode Command Line Tools, Git and Rust nightly with rustfmt and Clippy. Use one Cargo target across the workspace. On a fresh checkout generate a local lock file if one is absent. Pin the resulting lock and toolchain when comparing different runs. This release selects the v0.46.0 linter library by exact revision. The first dependency fetch needs network access.

```sh
export CARGO_TARGET_DIR="$PWD/target"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
test -f Cargo.lock || cargo generate-lockfile
cargo check --workspace --locked
cargo clippy --workspace --locked -- -D warnings
cargo build --workspace --bins --locked
cargo test --locked -p request-core -p superloop-cli-common -p superloop-chat-export
cargo test --locked -p lane-lifecycle -p superloop-node-status
cargo test --locked -p superloop-execwrap -p superloop-test-support
cargo test --locked -p permission-triage --test requests_helper
cargo test --locked -p permission-triage -p superloop-install --lib -- darwin registered_journal_follows_held_root
cargo test --locked -p superloop-lane --lib -- darwin private_transfers_refuse
cargo test --locked -p loop-home --lib -- darwin native_owner_requires custody_refuses extended_acl_refusal door_refuses node_lease_refuses
cargo test --locked -p superloop-claude-desktop -p superloop-correspondence -p superloop-steward -- darwin
SUPERLOOP_TEST_BINARY="$CARGO_TARGET_DIR/debug/superloop" \
  cargo test --locked -p superloop-claude-hook --lib --test adapter_contract \
    --test orchestrator_canonical_scenarios --test orchestrator_project_root_contract \
    --test orchestrator_oracle_fixtures --test orchestrator_project_root_identity \
    --test orchestrator_subprocess_contract
cargo build --locked -p permission-triage --bin requests-helper
SUPERLOOP_TEST_REQUESTS_HELPER="$CARGO_TARGET_DIR/debug/requests-helper" \
  cargo test --locked -p lane-gateway --lib
cargo test --locked -p superloop-lane --test driver_codex_subprocess_contract -- \
  a_codex_resume_fills_a_missing_thread_id \
  a_codex_resume_refuses_a_conflicting_thread_id_file \
  a_codex_resume_tolerates_an_unwritable_thread_id_path \
  a_fresh_codex_run_records_its_thread_id \
  codex_a_driver_asked_to_stop_takes_its_child_with_it \
  codex_a_lock_whose_child_is_alive_refuses_recovery \
  codex_fresh_launch_refuses_missing_or_relative_runs_root_before_allocation \
  codex_fresh_launch_uses_lane_runs_root_and_reports_its_directory \
  codex_fresh_step_records_utc_start \
  custom_exec_flags_precede_resume_subcommand \
  darwin_watcher_stops_the_group_after_abrupt_driver_death \
  host_model_selection_controls_child_arguments \
  host_model_selector_refusal_preserves_fresh_name \
  resume_refusal_names_thread_mismatch \
  two_codex_fresh_launches_in_one_second_own_separate_runs \
  unenrolled_codex_command_keeps_ordinary_vector \
  unenrolled_codex_resume_starts_without_shared_access
```

The Codex test harness supplies a local executable, disposable home and synthetic events. It tests argument selection, lifecycle and evidence. It requires no sign-in. Model and effort requests alone do not establish which model answered.

## Host boundaries

- The native host driver uses a private session and a separate watcher for ordinary Codex steps. The driver admits its child after the watcher identifies its parent and group. The watcher checks the leader's birth timestamp again before acting on a lost controller. Normal cleanup keeps the exited leader waitable until the group signal. If the leader has already been reaped after a driver crash, identity can no longer be established. Detached descendants, loss of the watcher itself and live model containment require independent controls.
- For a gateway runner, an exited leader can leave a helper holding an output pipe open. The Mac gateway bounds the pipe readers, retains the leader through group cleanup and reports the timeout. A helper that has left the group needs independent supervision.
- A reported budget overrun is advisory for an ordinary host step. A launcher needs a separately enforced deadline, one queue owner, explicit folder permissions, network controls and matching step evidence before releasing that owner.
- The Apple silicon permission helper must be a thin native arm64 Mach-O executable. The development adapter checks its header, launch entry and executable segment. This check is separate from verifying the origin and signature of installed programs.
- File checks operate relative to held directories. Darwin exclusive and exchange renames use the native kernel flags. Extended ACLs can grant rights beyond Unix mode bits, so private storage checks conservatively refuse unexpected ACLs, including deny-only ACLs. A collision publishing the registry after a sign-in home has been published can leave a completed home requiring reconciliation. Unrecognized staging entries are retained.
- Read-only cursor inspections that promise unchanged access times require a volume mounted without access-time updates. Advancing a cursor is a separate, explicit operation. The desktop reader also refuses when it cannot honor its access-time contract.
- Linux mount namespaces, parent-death probes, orphan adoption, guest credential confinement, POSIX ACL provisioning, durable Linux file handles and project quota enforcement have platform-specific requirements. Commands that require these facilities can return an unsupported-operation diagnostic. Some test fixtures require Linux, a mapped namespace or the upstream release harness.
- A host build is one development gate. Linux parity, filesystem variants, installation, upgrades, rollback and live-account acceptance are separate gates.
