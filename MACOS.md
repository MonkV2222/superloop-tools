# macOS host tools · `guide:macoshost:host-tools`

Build a private Apple silicon installation of the v0.38.1 host programs with the [staging guide](macos/README.md). Choose its final physical directory first. The build binds helper and lane data paths to that location. Keep existing installations available for rollback.

## What runs locally · `sec:macoshost:scope`

The [installed program list](programs/installed.txt) defines 14 public commands and 15 unconditional helpers. The staged tree includes all 29, of which 28 are native arm64 executables and one is a Bash script. Two additional Rust binaries are build tools or fixtures. The optional server kit, systemd units and a Linux guest are outside this installation.

| Command under ``bin/`` | Host path exercised | Separate requirements |
|---|---|---|
| ``superloop`` | Driver interface, local session state, foreground terminal and helper dispatch | Account provisioning and privileged loop entry require an estate |
| ``superloop-capture-admit`` | Admit, repeat and prune a local capture, including relative input paths | Use a private store under the caller’s control |
| ``superloop-chat-export`` | Render synthetic transcripts to HTML | Real transcripts can contain private material |
| ``superloop-claude-desktop`` | Synthetic session stores and access-time preserving reads | Local APFS or a noatime volume |
| ``superloop-correspondence`` and ``superloop-steward`` | Inspect and advance cursors with local transport fixtures | Live use needs GNU timeout, SSH configuration and the corresponding remote service |
| ``superloop-credential-custody`` | Parse requests and refuse unsupported custody before consuming a secret | Guest credential transfer needs Linux controls |
| ``superloop-gate-submit`` | Exercise Git object and refusal paths on disposable repositories | Live submission needs the selected remote and permissions |
| ``superloop-install`` | Plan and copy into disposable homes, check destination aliases and backups before writes | Inspect ambiguous names and ACLs before a live install |
| ``superloop-lane`` | Host driver, worker and gateway dispatch, vendor input hashes, door protocol | Boxed workers and image custody require a Linux guest |
| ``superloop-mail`` | Reject unsupported mail custody without publishing | Receipt and descriptor transfer need Linux facilities |
| ``superloop-node-status`` | Render a synthetic storage report | Live metrics need a configured node |
| ``superloop-pack`` | Parse packaging inputs and check selected archive rules | Release acceptance requires the pinned release checker and packaging environment |
| ``superloop-runtime`` | Host processes, stream and status propagation, fixture engine status | Darwin refuses guest creation and execution before starting an engine |

The [staging checks](macos/README.md) exercise each helper with local data, a parser check or a controlled refusal. No real account, transport, permission classifier or model is required for these checks.

## Select a Desktop profile · `sec:macoshost:desktop`

The Desktop command retains the existing fallback under ``~/.config/Claude``. Confirm the actual application directory before using it. For a different profile, set ``--leveldb-dir`` and ``--sessions-root`` together so the lock and session files refer to the same installation. Check the registry and projects root as well. A successful check that found zero stores cannot establish that the profile was found. Start with ``merge-sessions --dry-run`` and ``sync-groups --dry-run`` and keep their output private. Both commands can write when run without a preview flag.

## Reproduce the host checks · `sec:macoshost:checks`

Use a native terminal, Xcode Command Line Tools, Git and Rust nightly with rustfmt and Clippy. Use one Cargo target across the workspace. On a fresh checkout generate a local lock file if one is absent. Pin the resulting lock and toolchain when comparing different runs. This release selects the v0.46.0 linter library by exact revision. The first dependency fetch needs network access.

```sh
# Short physical paths keep Unix socket names within Darwin's limit.
export TMPDIR="$(mktemp -d /private/tmp/host.XXXXXXXX)"
export CARGO_TARGET_DIR="$PWD/target"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
test -f Cargo.lock || cargo generate-lockfile
cargo check --workspace --all-targets --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --bins --locked
cargo test --locked -p request-core -p superloop-cli-common -p superloop-chat-export
cargo test --locked -p lane-lifecycle -p superloop-node-status
cargo test --locked -p superloop-execwrap -p superloop-test-support
cargo test --locked -p permission-triage --test requests_helper
cargo test --locked -p permission-triage -p superloop-install --lib -- darwin registered_journal_follows_held_root
cargo test --locked -p superloop-lane --lib -- darwin private_transfers_refuse door_frame_ \
  door_stub_keeps_ door_stub_success_frame_ends_open_or_broken_input \
  workspace_stub_reads_capacity_final_after_request_write_breaks
cargo test --locked -p superloop-lane --bin superloop-lane-door-ssh --test door_signal_entry
cargo test --locked -p loop-home --lib -- darwin native_owner_requires custody_refuses extended_acl_refusal door_refuses node_lease_refuses
cargo test --locked -p superloop-capture-admit -p superloop-runtime
cargo test --locked -p superloop-install --lib
cargo test --locked -p loop-home --lib -- runner::
cargo test --locked -p superloop --test subprocess_contract -- termination::
cargo test --locked -p build-sync --test public_set_manifest --test declared_surface --test owner_reconciliation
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

## Reading fixtures · `sec:macoshost:readers`

Use GNU Coreutils for these tests. The SSH clients use ``timeout --foreground`` and the fixtures use GNU byte counts and timestamps. With Homebrew Coreutils installed, run the following in the same shell from the workspace root. Only the test exporter uses the disposable project path.

```sh
(
  set -eu
  export PATH="$(brew --prefix coreutils)/libexec/gnubin:$PATH"
  export STEWARD_TEST_EXPORTER="$TMPDIR/transcript-export"
  sed "s/@VERSION@/0.38.1/g;s|@STEWARD_PROJECTS_ROOT@|$TMPDIR/missing-projects|g" \
    infra/steward/transcript-export > "$STEWARD_TEST_EXPORTER"
  chmod 700 "$STEWARD_TEST_EXPORTER"
  cargo test --locked -p superloop-claude-desktop -p superloop-correspondence -p superloop-steward
)
```

## Host boundaries · `sec:macoshost:boundaries`

- The native host driver uses a private session and a separate watcher for ordinary Codex steps. The driver admits its child after the watcher identifies its parent and group. The watcher checks the leader's birth timestamp again before acting on a lost controller. Normal cleanup keeps the exited leader waitable until the group signal. If the leader has already been reaped after a driver crash, identity can no longer be established. Detached descendants, loss of the watcher itself and live model containment require independent controls.
- For a gateway runner, an exited leader can leave a helper holding an output pipe open. The Mac gateway bounds the pipe readers, retains the leader through group cleanup and reports the timeout. A helper that has left the group needs independent supervision.
- A reported budget overrun is advisory for an ordinary host step. A launcher needs a separately enforced deadline, one queue owner, explicit folder permissions, network controls and matching step evidence before releasing that owner.
- The Apple silicon permission helper must be a thin native arm64 Mach-O executable. The development adapter checks its header, launch entry and executable segment. This check is separate from verifying the origin and signature of installed programs.
- File checks operate relative to held directories. Darwin exclusive and exchange renames use the native kernel flags. Extended ACLs can grant rights beyond Unix mode bits, so private storage checks conservatively refuse unexpected ACLs, including deny-only ACLs. A collision publishing the registry after a sign-in home has been published can leave a completed home requiring reconciliation. Unrecognized staging entries are retained.
- Read-only cursor and Desktop inspections on local APFS suppress access-time updates on the calling thread during synchronous reads, then restore its previous policy. A noatime mount also satisfies the contract. Other mounts or a failed policy check cause refusal. Cursor advancement remains explicit.
- Capture admission temporarily changes the process working directory to the held store. It relies on the single-threaded, child-free command and a readable original directory. Avoid embedding that path in a concurrent process.
- The process runner refuses a full 4,096-entry descriptor inventory. It hands a controlling terminal to an owned process group and checks ownership before reclaiming it. Use a short physical private scratch root for socket tests. The verifier can reject a default home directory with an inherited deny-only ACL. Preserve these protections.
- Linux mount namespaces, parent-death probes, orphan adoption, guest credential confinement, POSIX ACL provisioning, durable Linux file handles and project quota enforcement have platform-specific requirements. Commands that require these facilities can return an unsupported-operation diagnostic. Some test fixtures require Linux, a mapped namespace or the upstream release harness.
- A host build is one development gate. Linux parity, filesystem variants, installation, upgrades, rollback and live-account acceptance are separate gates.
