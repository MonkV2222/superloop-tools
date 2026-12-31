# Tier 2; package.version is the version authority; release group credential-custody.
pkg_superloop_credential_custody_rust = files(
  'src/main.rs',
  'src/lib.rs',
  'src/launch.rs',
  'src/launch/policy.rs',
  'src/launch/measure.rs',
  'src/launch/state.rs',
  'src/launch/store.rs',
  'src/launch/lifecycle.rs',
  'src/launch/stop.rs',
  'src/launch/tests.rs',
  'src/launch/test_support.rs',
  'src/launch/channel.rs',
  'src/launch/child_status.rs',
  'src/launch/inventory.rs',
  'src/launch/handoff_tests.rs',
  'src/launch/handoff.rs',
  'src/launch/inventory_tests.rs',
  'src/launch/confinement.rs',
  'src/launch/fifo.rs',
  'src/launch/startup.rs',
  'src/launch/process_pin.rs',
  'src/launch/keeper.rs',
  'src/launch/driver.rs',
  'src/launch/entry.rs',
  'src/launch/control_client_actions.rs',
  'src/launch/control_client_action_tests.rs',
  'src/launch/driver_tests.rs',
  'src/launch/release.rs',
  'src/launch/campaign.rs',
  'src/launch/observation.rs',
  'src/launch/campaign_tests.rs',
  'src/launch/completion.rs',
  'src/launch/completion_client.rs',
  'src/launch/completion_client_tests.rs',
  'src/launch/completion_tests.rs',
  'src/launch/release_tests.rs',
  'src/launch/keeper_tests.rs',
  'src/launch/control.rs',
  'src/launch/control_actions.rs',
  'src/launch/control_action_tests.rs',
  'src/launch/control_client.rs',
  'src/launch/control_client_tests.rs',
  'src/launch/control_tests.rs',
  'src/launch/manager.rs',
  'src/launch/manager_tests.rs',
  'tests/support/manager_native.rs',
  'tests/support/startup_native.rs',
  'src/launch/sealer.rs',
  'src/launch/sealer_tests.rs',
  'tests/support/sealer_native.rs',
  'tests/support/confinement_probe.rs',
  'src/observation_cli.rs',
  'src/fixture_cli.rs',
  'src/fixture.rs',
  'src/fixture_main.rs',
  'tests/fixture_contract.rs',
  'src/record.rs',
  'src/receipt.rs',
  'src/process.rs',
  'src/observe.rs',
  'src/identity.rs',
  'tests/subprocess_contract.rs',
  'tests/support/campaign_evidence.rs',
)
pkg_superloop_credential_custody_prose = files('README.md')
pkg_superloop_credential_custody_toml = []
pkg_superloop_credential_custody_install = []
pkg_superloop_credential_custody_excluded_rust = []
pkg_superloop_credential_custody_excluded_prose = []
pkg_superloop_credential_custody_excluded_toml = []
pkg_superloop_credential_custody_sync_outputs = []
pkg_superloop_credential_custody_sync = custom_target(
  'sync-superloop-credential-custody',
  output: ['superloop-credential-custody', 'superloop-credential-custody.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-credential-custody', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-credential-custody', 'superloop-credential-custody', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_credential_custody_sync_outputs += pkg_superloop_credential_custody_sync

# Rehearsal-only artifact: built and versioned, deliberately never installed.
pkg_superloop_credential_fixture_sync = custom_target(
  'sync-credential-fixture',
  output: ['credential-fixture', 'credential-fixture.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-credential-fixture', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-credential-custody', 'credential-fixture', '@OUTPUT0@'],
  build_by_default: true,
)
pkg_superloop_credential_custody_sync_outputs += pkg_superloop_credential_fixture_sync

# Machine-readable Meson ledger rows.
dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-credential-custody","output":"packages/superloop-credential-custody/superloop-credential-custody","package":"superloop-credential-custody","version_authority":"packages/superloop-credential-custody/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-credential-custody"}
''']

dependency_ledger += ['''
{"kind":"program","identity":"build/credential-fixture","output":"packages/superloop-credential-custody/credential-fixture","package":"superloop-credential-custody","version_authority":"packages/superloop-credential-custody/Cargo.toml","form":"rust","installation_class":"build","cargo_binary":"credential-fixture"}
''']

# The native Cargo example is test-only: no versioned program or staging target.

# The watchdog control uses the fixed held interpreter and event-driven pidfd observations.

# The CLI adapter is private and exercised only with a native test peer here.

# Campaign metadata extends the existing exclusive receipt owner.
