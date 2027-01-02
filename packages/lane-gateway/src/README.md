## Serve liveness implementation · `sec:lanegateway:serve-liveness-implementation`

`serve.rs` owns the dedicated heartbeat publisher, typed shared activity snapshot, atomic fixed-state writer, private `serve_inner` loop, and unwind-catching supervision seam. The publisher writes once before registration reconciliation and independently at the configured cadence, so synchronous runner waits do not starve liveness publication. Main-loop updates change last activity only for request start, result publication, and open-proposal reconciliation; cadence-only writes change heartbeat time alone.

The request channel is read through one classifier that separates an absent file, a prefix, and a whole document: emptiness, a truncated trailing UTF-8 sequence, and a JSON parse ending at end of input are prefixes, and every other decoding or parse failure is a document refused on its merits. Per-lane cycle state travels with the seen-request map, so a waiting episode counts its own cycles, appends its audit record once, and is forgotten when the file completes or disappears. The seen-request check runs before the waiting counter, which is what keeps a permanently truncated file from opening a fresh episode after its refusal.

The supervision seam always stops and joins an initialized publisher, and marks the shared snapshot stopped with its typed reason before the final publication, so every exit the process can observe about itself reaches the file. A clean inner return publishes stopped `clean_shutdown` for the operator's flag and stopped `signal_stop` for a delivered signal, with the flag or the accepted signal as its reason; a returned `GatewayError`, caught panic, publisher failure, or join failure publishes stopped `error` or `panic`, remains nonzero, and attempts the strict fixed crash report. Marking is best effort against a poisoned snapshot lock because the failure paths already report themselves and a heartbeat left saying `running` is exactly what the published pid and cadence exist to settle. Only the accepting thread installs once per process behind a `OnceLock`; the block itself is repeated on every entry to `serve`, because a signal mask is per-thread and a generation entered from a second thread of a process that has already served would otherwise run unblocked. The accepted-signal record is reset at that same point, so a test binary that serves many times starts each generation having observed nothing. Atomic heartbeat and crash writes use synced create-new sibling files and remove unpublished temporaries after a write or rename failure. Gateway path helpers keep both artifacts directly below the state root, and exported health/crash types let the binary and process tests inspect their strict schema-one shapes without exposing the private loop seam as public package API.

## Unit test matrix · `tab:lanegateway:unit-test-matrix`

**Table (Unit test matrix)**

|Test|Area|Claim|
|----|----|-----|
|(`test:unit:unknown-holder-startup-notice-names-remedy`)||—|
|(`test:unit:unknown-action-lock-keeps-one-lane-busy`)||An unreadable holder blocks its own lane without ending startup or another lane's work.|
|(`test:unit:gateway-action-lock-process-evidence-has-three-verdicts`)||—|
|(`test:unit:target-root-hashes-the-canonical-checkout-path`)||A configured cache root hashes the canonical checkout path with the same prefix and digest width as the runner contract.|
|(`test:unit:absent-target-root-uses-the-checkout-target-directory`)||Without a configured cache root, runner artifacts stay inside the checkout so removing it also removes the cache.|
|(`test:unit:target-root-hashing-falls-back-when-checkout-canonicalization-fails`)||An unavailable checkout path is hashed as supplied instead of turning target-directory selection into a runner failure.|
|(`test:unit:runner-target-dir-overrides-an-existing-command-environment-value`)||The gateway-authored target directory replaces a value already set on the command rather than allowing a shared inherited cache to survive.|
|(`test:unit:runner-receives-the-lane-mirror-remote-beside-the-commit`)||A runner sees the registration's mirror remote beside the mirror commit, so a runner deriving its host per lane can read the placement the lane was registered with instead of one alias fixed for the whole serve.|
|(`test:unit:runner-mirror-remote-with-spaces-and-a-colon-arrives-unaltered`)||A remote specification carrying spaces and a colon reaches the runner byte for byte, because only the runner and Git interpret it.|
|(`test:unit:blank-mirror-remote-is-omitted-rather-than-exported-empty`)||A blank remote configures no variable at all, so a runner keeps whatever placement defaults it was launched with rather than reading an empty override that names no host.|
|(`test:unit:runner-group-kernel-probe-bounds-zombie-grace`)||Kernel group existence includes a zombie until its parent reaps it.|
|(`test:unit:runner-group-keeps-leader-until-descendants-stop`)||A leader exiting on TERM must not prevent escalation to a resistant descendant.|
|(`test:unit:validates-all-three-request-operations`)||Push, registered run, and proposed argv all validate in sequence, while an offline run consumes no execution budget.|
|(`test:unit:refuses-an-unknown-request-field`)||A field outside schema one is refused by name and both request and refusal remain in the audit trail.|
|(`test:unit:refuses-an-unsupported-request-schema`)||A request from another schema is rejected without moving the watermark.|
|(`test:unit:refuses-a-sequence-replay`)||Reusing the current watermark is distinguished from a lower sequence.|
|(`test:unit:refuses-a-sequence-regression`)||A sequence below the current watermark receives the regression rule.|
|(`test:unit:refuses-an-unknown-roster-command`)||A run can choose only one name from the registered fixed roster.|
|(`test:unit:refuses-run-argv-shape-tampering`)||Supplying argv beside a valid run name cannot alter its registered vector.|
|(`test:unit:refuses-a-proposal-without-a-reason`)||Proposed argv without non-blank approval context is refused explicitly.|
|(`test:unit:refuses-an-unregistered-lane-with-an-audit-record`)||An unregistered lane still receives machine-readable request and refusal records rather than silence.|
|(`test:unit:appends-an-identical-audit-event-as-a-new-record`)||Appending the same event twice creates two complete JSONL records and never replaces the first.|
|(`test:unit:rejects-a-duplicate-registration-lane-name`)||Atomic create-new storage makes a repeated lane name a refusal instead of an overwrite.|
|(`test:unit:rejects-relative-registration-paths`)||The host worktree stays absolute, while push data needs a full base object identifier and a non-empty opaque mirror remote.|
|(`test:unit:refuses-registration-naming-an-unreachable-local-mirror-path`)||Entry 27b: registering a local mirror path that is not a reachable Git repository is refused up front, instead of letting the lane's first push die with `mirror_push_failed`.|
|(`test:unit:accepts-registration-naming-a-reachable-local-mirror-path`)||Entry 27b: a mirror path that is a reachable local bare repository still registers.|
|(`test:unit:refuses-registration-naming-an-unreachable-remote-mirror-spec`)||Entry 27b: the reachability check must also cover opaque non-local specs — in practice the scp-like SSH form every real registration actually uses — not just an absolute local path. `file://` is used here as a deterministic, network-free stand-in: its string shape is not an absolute path (so it takes the same `git ls-remote` branch a real SSH spec would), while its transport is local filesystem access, so the test never risks a real network hang.|
|(`test:unit:accepts-registration-naming-a-reachable-remote-mirror-spec`)||Entry 27b: an opaque remote spec naming a reachable (even empty) bare repository still registers. Plain `git ls-remote`, not `--exit-code`, is what makes an empty mirror pass.|
|(`test:unit:status-reports-stray-toml-files-outside-the-registrations-directory`)||Entry 27a: a `.toml` dropped directly into the state directory without ever running `register` is loudly surfaced by `status`, rather than staying invisible to `serve` — but a registered lane's own source TOML, which legitimately sits beside its `registrations/<lane>.toml` copy, is not mislabeled as stray.|
|(`test:unit:rejects-an-empty-command-roster`)||A registration cannot leave the pre-cleared command policy empty.|
|(`test:unit:rejects-an-unknown-registration-field`)||Strict TOML parsing refuses a registration field the version-one schema does not name.|
|(`test:unit:rejects-null-operation-fields`)||The request type refuses JSON null for optional fields, so presence cannot be disguised as omission.|
|(`test:unit:derives-budget-consumption-from-result-records`)||Completed run result records, rather than offline validations, consume the run count and wall totals reported by status.|
|(`test:unit:applies-the-ratified-registration-defaults`)||Omitted lane-wide budgets, proposal timeout, and gateway state environment values receive their ratified defaults.|
|(`test:unit:snapshot-captures-tracked-and-untracked-without-mutating-lane-git-state`)||A temporary-index snapshot includes tracked edits and untracked files while preserving the lane's index and HEAD bytes.|
|(`test:unit:snapshot-excludes-lane-transport-before-push-and-run`)||A synthetic snapshot excludes every live transport path while the mirror remains usable by the next registered run.|
|(`test:unit:push-installs-exact-snapshot-at-lane-mirror-ref`)||A successful push installs exactly the reported snapshot commit at the lane's fixed mirror ref.|
|(`test:unit:push-admits-whole-worktree-and-annotates-out-of-scope-paths`)||Entry 24: push is always allowed and unscoped — a snapshot touching paths outside the registered package allowlist still installs at the mirror in full, with the out-of-scope paths only annotated (not refused) in the push result. Scope enforcement moved to run admission and the orchestrator's own diff audit.|
|(`test:unit:push-resolves-new-package-first-introduced-by-the-snapshot`)||Entry 23: a lane whose deliverable is a brand-new package can push, even though the package cannot possibly exist at the registered base commit — the allowlist resolves against the pushed snapshot, not the stale base.|
|(`test:unit:refuses-push-naming-absent-package-with-near-miss-candidates`)||Entry 23 (near miss): a registered package name absent from the pushed snapshot is diagnosed with the cargo package names actually found under the closest-matching directory, so a directory-name/package-name mismatch does not cost a blind resume round trip.|
|(`test:unit:run-executes-fixed-roster-argv-in-mirror-checkout`)||The configured runner receives the registered checkout followed by the fixed roster argv, executes there, and reports tool status and mirror data.|
|(`test:unit:run-cap-exhaustion-directs-worker-to-final-verify`)||Every accepted run consumes the lane cap; the next request receives the final verify-direction refusal and does not invoke the runner.|
|(`test:unit:refuses-run-during-registered-cooldown`)||The registered cooldown is measured from every accepted run result and refuses an immediate follow-up without consuming another run.|
|(`test:unit:timeout-kills-runner-and-records-partial-output`)||Exceeding the registered wall budget kills the runner and retains output emitted before the typed over-budget result.|
|(`test:unit:runner-transport-exit-is-refused-as-a-lost-connection`)||A runner that exits with the transport's reserved code is refused as a lost connection rather than reported as a command that ran and failed.|
|(`test:unit:runner-exit-other-than-the-transport-code-is-the-command-status`)||Every runner exit other than the transport's reserved code stays the command's own status, so a tool that fails is not reported as a lost lane.|
|(`test:unit:unspawnable-runner-is-still-a-runner-failure`)||A runner that cannot be executed at all is still the older, wider runner failure, which the transport rule narrows rather than replaces.|
|(`test:unit:failed-push-invalidates-older-mirror-snapshot`)||A later accepted push failure invalidates an older mirror commit, so the gateway never silently runs stale state.|
|(`test:unit:serve-loop-pushes-writes-result-and-appends-audit`)||The watcher consumes a push request, publishes its worker result, appends request/result audit records, and touches no other protocol file.|
|(`test:unit:oversized-run-output-is-published-in-order`)||Output above the configured payload limit is published as ordered stream chunks while the immutable audit result retains both complete streams.|
|(`test:unit:serve-loop-keeps-one-run-in-flight-per-lane`)||A single serve loop finishes one lane run before observing the next request bytes, preserving the one-in-flight structural limit.|
|(`test:unit:refuses-run-with-no-snapshot`)||A run before any successful push receives the typed freshness refusal and records both the request and refusal.|
|(`test:unit:proposal-intake-parks-pending-and-audits`)||Intake parks exact proposal data, acknowledges the registered timeout, and retains explicit queue and result audit events.|
|(`test:unit:proposals-lists-pending-and-deny-delivers-reason`)||Listing omits a denied proposal, while its exact reason reaches the worker and its orchestrator-authored verdict remains auditable.|
|(`test:unit:run-audit-records-configured-target-root-derivation`)||A configured target root is reflected in both the runner environment and the immutable run audit field using the per-checkout hashed derivation.|
|(`test:unit:approve-executes-exact-parked-argv`)||Approval sends the exact immutable argv through the tier-two runner once, consumes one run slot, publishes the proposal sequence to the worker, and uses the roster runner's exact target-directory derivation for absent and configured roots instead of an inherited Cargo target.|
|(`test:unit:promotion-extends-roster-with-auditable-exact-argv`)||Promotion derives a conservative name, preserves parked history, records the registration change, and makes the exact argv immediately runnable. A later derived-name collision leaves its proposal pending for `--as`.|
|(`test:unit:proposal-timeout-parks-without-terminal-resolution`)||The serve loop turns an elapsed attention window into durable parked state without writing a terminal verdict or requiring a replacement sequence.|
|(`test:unit:parked-proposal-survives-gateway-restart-and-is-approvable`)||A parked proposal survives recreation of the gateway value, repairs its projection, and executes its original sequence no more than once.|
|(`test:unit:proposal-queue-lists-pending-and-parked`)||Queue output preserves lane-and-sequence ordering while distinguishing an inside-window pending entry from an explicitly marked parked entry.|
|(`test:unit:restart-repairs-park-projection-without-replay-refusal`)||Restart reconciliation repairs a marker whose audit and projections were interrupted, then seeds the accepted request instead of publishing replay.|
|(`test:unit:explicit-abandon-expires-open-proposal`)||Explicit abandonment is the only ordinary terminal expiry path and emits its typed reason to state, audit, and both worker projections.|
|(`test:unit:deregister-refuses-open-proposals`)||Deregistration preserves the live queue until a trusted explicit action resolves every pending or parked proposal.|
|(`test:unit:timed-out-verdict-state-refuses-as-unknown-decision`)||A stored timeout decision is outside the current verdict vocabulary and refuses when the proposal queue reads the recorded resolution.|
|(`test:unit:proposal-result-verdicts-are-distinct`)||Pending, parked, denied, and expired proposal statuses remain separate top-level worker verdicts rather than prose or generic refusal variants.|
|(`test:unit:schema-two-proposal-result-json-is-exact`)||Schema-two serialization emits the ratified parked, denied, and expired projection shapes byte for byte for fixed measured values.|
|(`test:unit:push-result-projection-stamps-schema-two`)||A push projection carries the schema-two stamp in its exact serialized worker-facing shape.|
|(`test:unit:run-result-projection-stamps-schema-two`)||A registered-run projection carries the schema-two stamp in its exact serialized worker-facing shape.|
|(`test:unit:proposal-result-projections-stamp-schema-two`)||Proposal acknowledgement and verdict projections carry the schema-two stamp in both the current and sequence-stable result channels.|
|(`test:unit:denied-verdict-is-not-retryable-timeout`)||A policy denial has a terminal denied verdict and no timeout or expiry companion that could invite a blind retry.|
|(`test:unit:expired-verdict-allows-fresh-sequence-when-lane-remains-open`)||An explicitly expired sequence is terminal while the still-registered lane may submit a genuinely fresh proposal sequence for the same argv.|
|(`test:unit:parked-verdict-keeps-original-sequence-open`)||Parking preserves the original open sequence, which remains directly deniable without a replacement request.|
|(`test:unit:refusal-with-tier-refuses-in-audit`)||The current refusal shape has no later-tier marker.|
|(`test:unit:unserved-refusal-rule-refuses-in-audit`)||The retired unserved rule is outside the current refusal vocabulary.|
|(`test:unit:nested-refusal-schema-refuses-in-audit`)||A nested refusal schema outside the current result schema is refused by the immutable audit reader.|
|(`test:unit:result-without-verdict-refuses-in-audit`)||The result writer's verdict is required when an audit result is read.|
|(`test:unit:result-without-stdout-refuses-in-audit`)||The result writer's stdout is required when an audit result is read.|
|(`test:unit:result-without-stderr-refuses-in-audit`)||The result writer's stderr is required when an audit result is read.|
|(`test:unit:gateway-actor-refuses-in-audit`)||Only the lane or orchestrator can author a verdict audit event.|
|(`test:unit:stored-verdict-without-wall-refuses`)||The stored verdict writer always records its wall measurement.|
|(`test:unit:schema-one-audit-line-refuses-with-file-line-and-invariant`)||A schema-one line appended to a real audit is refused with its file, one-based line number, and audit-schema invariant.|
|(`test:unit:schema-one-proposal-body-remains-readable`)||Immutable proposal bodies keep their current schema-one shape.|
|(`test:unit:withdraw-repairs-worker-result-projection-and-serve-continues`)||A worker's malformed, schema-less, non-UTF-8, or unreadable projection is replaced from terminal evidence when withdrawal reaches the live serve.|
|(`test:unit:startup-reconcile-repairs-schema-one-result-projection`)||Startup reconciliation replaces a worker's wrong-schema projection from the terminal audit and continues to serve a later request.|
|(`test:unit:nested-refusal-schema-repairs-worker-projection`)||A wrong nested refusal schema cannot decode as a worker projection, so terminal reconciliation restores the current result and audits the repair.|
|(`test:unit:registration-change-without-actor-refuses`)||A registration-change audit line must name its actor.|
|(`test:unit:verdict-without-actor-refuses`)||A verdict audit event without an actor refuses when read from a real log.|
|(`test:unit:corrupt-audit-line-writes-enriched-crash-report`)||A genuinely malformed audit line — not merely a legacy schema — fails with a diagnostic naming the audit file, the offending one-based line number, and the specific violated invariant, and that failure reaches the same crash-report path as any other supervised serve failure.|
|(`test:unit:write-result-rejects-wrong-in-memory-schema`)||Projection writers reject legacy or corrupt in-memory result schemas before creating any worker-owned protocol path.|
|(`test:unit:per-proposal-status-survives-later-push-and-run-results`)||A proposal's sequence-stable status remains pending while later push and registered-run results replace only the lane's current result slot.|
|(`test:unit:unknown-proposal-verdicts-refuse-cleanly`)||Verdict commands distinguish an unknown lane from an unknown or resolved proposal without panicking or invoking the configured runner.|
|(`test:unit:serve-loop-writes-malformed-request-refusal`)||Malformed worker JSON still yields a typed result file through the polling path instead of leaving the worker silent.|
|(`test:unit:serve-continues-after-worker-file-faults`)||Worker path faults are audited while the same serve accepts the next request.|
|(`test:unit:worker-file-failure-keeps-the-failing-operation`)||A chunk failure names the chunk actually inspected, and a schema error remains an internal gateway error.|
|(`test:unit:oversized-worker-request-names-defect`)||An oversized request reports its defect and publishes normal serve activity.|
|(`test:unit:unfinished-request-is-served-without-a-refusal`)||A request file observed at creation and completed a cycle later is served normally: the writer's unfinished bytes cost the ledger one waiting record and no refusal at all.|
|(`test:unit:unfinished-request-is-refused-once-after-the-repoll-bound`)||A request file that stays unfinished across the re-poll bound is refused exactly once, and further cycles neither repeat the waiting record nor reopen the episode.|
|(`test:unit:partial-json-prefix-waits-like-an-empty-request-file`)||A truncated JSON prefix is a partial write, not a malformed document, so it waits for its writer exactly as an empty file does.|
|(`test:unit:startup-seeding-defers-an-unfinished-request-file`)||Startup seeding cannot read a sequence out of a prefix, so it defers the decision to the first complete read instead of letting an already accepted request return through the loop as a replay.|
|(`test:unit:serve-loop-shuts-down-promptly`)||An idle serve loop stops on its shutdown flag within a loaded-node allowance.|
|(`test:unit:acquisition-reaps-dead-pid-lock-and-retries-once`)||An acquisition reaps a lock held by a dead PID, audits the recovery, and retries once so the requested action can proceed.|
|(`test:unit:alive-pid-lock-refusal-names-holder-and-path`)||A live recorded PID keeps the action lock and produces an operator-ready diagnostic naming both the holder and the exact lock path.|
|(`test:unit:acquisition-refuses-malformed-lock-with-diagnostic`)||A malformed lock remains conservatively busy during acquisition and the refusal identifies the malformed record and its exact path.|
|(`test:unit:serve-startup-reaps-dead-pid-lock`)||Startup reaps a dead-PID lock before polling, records the exact recovery, and publishes the typed activity even if live serving reacquires the lock.|
|(`test:unit:serve-startup-reaps-malformed-lock`)||Startup alone treats a malformed lock as stale, records the distinct reason, and continues even if live serving reacquires the lock.|
|(`test:unit:serve-startup-reports-stray-toml-files`)||Entry 27a: the serve loop also surfaces a stray unregistered `.toml` at startup, refreshing a typed report file rather than staying silent — and, as with `status`, a registered lane's own source TOML beside its `registrations/<lane>.toml` copy is not flagged.|
|(`test:unit:serve-writes-pid-and-last-activity-heartbeat`)||A served request advances the fixed heartbeat from process start through result publication while retaining only the typed lane and sequence.|
|(`test:unit:heartbeat-stays-fresh-during-long-runner`)||The dedicated publisher advances heartbeat time during a synchronous runner wait without changing the request's last-activity timestamp.|
|(`test:unit:shutdown-flag-waits-for-the-cycle-executing-a-runner`)||A shutdown flag written while a runner is executing takes effect at the end of that cycle, not within one polling interval: the cycle owns the loop until its command returns, which is what the reader contract has to say.|
|(`test:unit:clean-shutdown-marks-heartbeat-stopped`)||Clean shutdown emits the final stopped heartbeat and leaves an older crash report untouched as distinguishable prior-generation evidence.|
|(`test:unit:heartbeat-liveness-judges-a-dead-pid-and-a-stale-beat`)||A reader judges a heartbeat it did not write: a gone process and a beat older than twice its own cadence are both a dead serve, while a fresh beat from a live process is alive.|
|(`test:unit:serve-error-writes-crash-report`)||An ordinary serve error writes an exact safe crash report, while failure to replace the crash path preserves both failure diagnostics.|
|(`test:unit:serve-panic-writes-crash-report`)||The private supervision seam catches string and non-string panic payloads, writes only their safe contract messages, marks the generation's own heartbeat stopped with the panic reason, and returns a fatal error.|
|(`test:unit:heartbeat-write-failure-is-fatal`)||Failure of the initial atomic heartbeat replacement is a supervised serve error with a crash report, not a silently unmonitored loop.|
|(`test:unit:restart-consumes-request-written-while-serve-was-down`)||A request whose sequence is above the durable watermark and is written while no daemon runs is consumed by the replacement serve generation.|
|(`test:unit:approve-watchdog-types-command-exits`)||Approval publishes exactly one typed terminal result for either command exit.|
|(`test:unit:approve-watchdog-reconciles-interrupted-approval-once`)||Restart abandons an approval whose predecessor recorded a decision but no result.|
|(`test:unit:approve-watchdog-bounds-output-collection`)||A descendant retaining output pipes cannot hold approval beyond budget plus margin.|
|(`test:unit:withdraw-proposal-closes-only-the-original-sequence`)||The proposing lane withdraws either open state while advancing its request sequence.|
|(`test:unit:withdraw-proposal-refuses-a-different-lane`)||An authenticated request channel cannot withdraw another lane's proposal.|
|(`test:unit:withdraw-proposal-rejects-invalid-shapes`)||Withdrawal target fields are exclusive to the new operation and strictly typed.|
|(`test:unit:withdraw-proposal-through-serve-request-channel`)||Serve publishes withdrawal acknowledgement separately from the proposal's terminal result.|
|(`test:unit:runner-group-timeout-forwards-term-to-descendants`)||Timeout addresses the isolated runner group so descendants receive TERM too.|
|(`test:unit:runner-group-timeout-escalates-after-grace`)||A runner ignoring TERM gets the ten-second grace before its entire group is killed.|
|(`test:unit:runner-group-restart-reaps-abandoned-approval`)||A replacement serve reaps the runner left by a killed approver before publishing abandonment.|
|(`test:unit:runner-group-restart-reaps-roster-run`)||Restart reaps an interrupted roster runner even when no proposal body exists. The group record is written after the runner is spawned, so observing it is the precondition for killing the predecessor. A kill placed before that record tests no persisted runner for the replacement to reap.|
|(`test:unit:runner-group-recovery-requires-the-recorded-leader`)||Recovery removes stale records without signalling an absent or replaced leader.|
|(`test:unit:runner-group-recovery-requires-the-recording-boot`)||Recovery removes a record from another boot without signalling the group the kernel has since handed that pid to.|
|(`test:unit:runner-group-recovery-discards-a-record-without-a-boot`)||A record predating the boot identity names no boot, so it is discarded on the same conservative terms rather than matched on its pid alone.|
|(`test:unit:process-group-child-rejects-zero-selected-tests`)||A successful child exit cannot hide an empty exact test selection.|
|(`test:unit:withdrawal-result-measures-elapsed-wall`)||A withdrawal's proposal projection includes the operation's measured wall.|
|(`test:unit:withdrawal-recovery-measures-elapsed-wall`)||Recovery measures from the durable withdrawal decision and preserves audited wall.|
|(`test:unit:approve-margin-zero-refuses-serve`)||A zero builder margin is refused before a serve generation can start.|
|(`test:unit:approve-margin-zero-refuses-request`)||A zero builder margin cannot consume a request sequence through the direct API.|
|(`test:unit:approve-margin-zero-refuses-approval`)||A zero builder margin cannot claim an approval through the direct API.|
|(`test:unit:approve-margin-environment-requires-positive-value`)||The environment margin shares the builder's positive-only boundary.|
|(`test:unit:runner-group-requires-the-same-boot-and-start-stamp`)||—|
|(`test:unit:darwin-runner-bounds-output-held-after-exit`)||Ordinary runs bound inherited pipes and stop helpers before reaping the leader.|
|(`test:unit:worker-paths-refuse-links-and-parent-escape`)||—|
|(`test:unit:worker-files-refuse-pipes-before-io`)||—|
|(`test:unit:worker-publication-replaces-unreadable-regular-files-privately`)||—|
|(`test:unit:heartbeat-observes-process-exit-before-expiry`)||—|
|(`test:unit:gateway-common-migration-preserves-pending-and-parked-projections`)||—|
|(`test:unit:gateway-common-decision-executes-once-across-claim-and-restart`)||—|
|(`test:unit:busy-common-proposal-waits-for-next-pass`)||A busy proposal stays available for the next pass instead of ending service.|
|(`test:unit:gateway-check-and-status-leave-missing-and-existing-state-unchanged`)||—|
|(`test:unit:gateway-common-refusals-and-withdrawal-publish-one-terminal-result`)||—|
|(`test:unit:gateway-decided-withdrawal-completes-unclaimed-common-row`)||—|
|(`test:unit:gateway-decided-withdrawal-completes-claimed-common-row`)||—|
