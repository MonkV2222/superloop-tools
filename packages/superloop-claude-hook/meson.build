pkg_superloop_claude_hook_rust = files(
  'tests/heartbeat/graph_contract.rs',
  'tests/heartbeat/letters_contract.rs',
  'tests/heartbeat/oracle_fixtures.rs',
  'tests/heartbeat/reference_scenarios.rs',
  'tests/heartbeat/state_and_faults.rs',
  'tests/heartbeat/structural_matrix.rs',
  'tests/heartbeat/subprocess_contract.rs',
  'tests/heartbeat/support/mod.rs',
  'tests/orchestrator/canonical_scenarios.rs',
  'tests/orchestrator/oracle_fixtures.rs',
  'tests/orchestrator/project_root_contract.rs',
  'tests/orchestrator/project_root_identity.rs',
  'tests/orchestrator/subprocess_contract.rs',
  'tests/orchestrator/support/mod.rs',
  'src/heartbeat/letters.rs',
  'src/heartbeat/letters_context.rs',
  'src/heartbeat/machine.rs',
  'src/heartbeat/mod.rs',
  'src/heartbeat/pre_tool.rs',
  'src/heartbeat/project_root.rs',
  'src/lib.rs',
  'src/main.rs',
  'src/orchestrator.rs',
  'src/permission.rs',
  'tests/adapter_contract.rs',
  'tests/oracle_fixtures.rs',
  'tests/oracle_support/mod.rs',
)

pkg_superloop_claude_hook_prose = files(
  'docs/heartbeat.md',
  'docs/mail-watcher.md',
  'docs/orchestrator.md',
  'tests/heartbeat/fixtures/README.md',
  'tests/orchestrator/fixtures/README.md','README.md')
pkg_superloop_claude_hook_toml = []
pkg_superloop_claude_hook_install = files(
  'tests/inbox_wait.py',
  'reference/heartbeat/heartbeat-guard.py',
  'reference/orchestrator/orchestrator.py',
  'tests/heartbeat/fixtures/capture_python_oracle.py',
  'tests/heartbeat/fixtures/expected/python-reference-suite.status',
  'tests/heartbeat/fixtures/expected/python-reference-suite.stdout',
  'tests/heartbeat/fixtures/expected/spec-block-stderr.json',
  'tests/heartbeat/fixtures/expected/spec-invalid-field-fail-open.json',
  'tests/heartbeat/fixtures/expected/spec-list-feedback-turn-marker.json',
  'tests/heartbeat/fixtures/expected/spec-nonnumeric-delay.json',
  'tests/heartbeat/fixtures/expected/spec-state-write-fail-open.json',
  'tests/heartbeat/fixtures/expected/spec-unreadable-state-fail-open.json',
  'tests/orchestrator/fixtures/capture_python_oracle.py',
  'tests/orchestrator/fixtures/expected/change-notice.json',
  'tests/orchestrator/fixtures/expected/duplicate-startup.json',
  'tests/orchestrator/fixtures/expected/fresh-startup.json',
  'tests/orchestrator/fixtures/expected/resume-marker-absent.json',
  'tests/orchestrator/fixtures/expected/resume-marker-present.json',
  'tests/orchestrator/fixtures/expected/spec-nonstring-cwd.json',
  'tests/orchestrator/fixtures/expected/spec-nonstring-prompt.json',
  'tests/orchestrator/fixtures/expected/spec-nonstring-source.json',
  'tests/orchestrator/fixtures/expected/spec-project-root-disable.json',
  'tests/orchestrator/fixtures/expected/spec-redacted-refusal.json',
  'tests/orchestrator/fixtures/expected/unchanged-prompt.json',
)
pkg_superloop_claude_hook_excluded_rust = []
pkg_superloop_claude_hook_excluded_prose = []
pkg_superloop_claude_hook_excluded_toml = []
pkg_superloop_claude_hook_sync_outputs = []

pkg_superloop_claude_hook_sync_adapter = custom_target(
  'sync-superloop-claude-hook',
  output: ['superloop-claude-hook', 'superloop-claude-hook.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-claude-hook', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-claude-hook', 'superloop-claude-hook', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_tag: 'harness-private',
  install_dir: [get_option('libexecdir') / 'superloop' / 'hooks', get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_claude_hook_sync_outputs += pkg_superloop_claude_hook_sync_adapter

dependency_ledger += ['''
{"kind":"program","identity":"libexec/superloop-claude-hook","output":"packages/superloop-claude-hook/superloop-claude-hook","package":"superloop-claude-hook","version_authority":"packages/superloop-claude-hook/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"superloop-claude-hook"}
''']

test('mail-inbox-wait', python,
  args: [files('tests/inbox_wait.py'), '--recipe', files('docs/mail-watcher.md')],
  suite: 'release', timeout: 30)
