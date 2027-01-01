# macOS host development branch

This branch adapts the v0.38.1 host tools for Apple silicon. Keep the candidate binaries separate from any existing installation. A successful Cargo build does not qualify a machine to run a Linux guest service.

## Reproduce the host checks

Use a native terminal, Xcode Command Line Tools, Git and Rust nightly with rustfmt and Clippy. Use one Cargo target across the workspace. On a fresh checkout generate a local lock file if one is absent. Pin the resulting lock and toolchain when comparing different runs.

```sh
export CARGO_TARGET_DIR="$PWD/target"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
test -f Cargo.lock || cargo generate-lockfile
cargo check --workspace --locked
cargo build --workspace --bins --locked
cargo test --locked -p request-core -p superloop-cli-common -p superloop-chat-export
cargo test --locked -p lane-lifecycle -p superloop-node-status
cargo build --locked -p permission-triage --bin requests-helper
SUPERLOOP_TEST_REQUESTS_HELPER="$CARGO_TARGET_DIR/debug/requests-helper" \
  cargo test --locked -p lane-gateway --lib
cargo test --locked -p superloop-lane --test driver_codex_subprocess_contract -- \
  unenrolled_codex_command_keeps_ordinary_vector \
  unenrolled_codex_resume_starts_without_shared_access \
  host_model_selection_controls_child_arguments \
  codex_a_lock_whose_child_is_alive_refuses_recovery \
  codex_a_driver_asked_to_stop_takes_its_child_with_it \
  darwin_watcher_stops_the_group_after_abrupt_driver_death
```

The Codex test harness supplies a local executable, disposable home and synthetic events. It tests argument selection, lifecycle and evidence. It requires no sign-in. Model and effort requests alone do not establish which model answered.

## Host boundaries

- The native host driver uses a private session and a separate watcher for ordinary Codex steps. The driver admits its child after the watcher identifies its parent and group. The watcher checks the leader's birth timestamp again before acting on a lost controller. Normal cleanup keeps the exited leader waitable until the group signal. If the leader has already been reaped after a driver crash, identity can no longer be established. Detached descendants, loss of the watcher itself and live model containment require independent controls.
- A reported budget overrun is advisory for an ordinary host step. A launcher needs a separately enforced deadline, one queue owner, explicit folder permissions, network controls and matching step evidence before releasing that owner.
- File checks operate relative to held directories. Darwin exclusive and exchange renames use the native kernel flags. Extended ACLs can grant rights beyond Unix mode bits, so private storage checks conservatively refuse unexpected ACLs, including deny-only ACLs. A collision publishing the registry after a sign-in home has been published can leave a completed home requiring reconciliation. Unrecognized staging entries are retained.
- Read-only cursor inspections that promise unchanged access times require a volume mounted without access-time updates. Advancing a cursor is a separate, explicit operation. The desktop reader also refuses when it cannot honor its access-time contract.
- Linux mount namespaces, parent-death probes, orphan adoption, guest credential confinement, POSIX ACL provisioning, durable Linux file handles and project quota enforcement have platform-specific requirements. Commands that require these facilities can return an unsupported-operation diagnostic. Some test fixtures require Linux, a mapped namespace or the upstream release harness.
- A host build is one development gate. Linux parity, filesystem variants, installation, upgrades, rollback and live-account acceptance are separate gates.
