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

# Machine-readable Meson ledger rows.
dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-credential-custody","output":"superloop-credential-custody","package":"superloop-credential-custody","version_authority":"packages/superloop-credential-custody/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-credential-custody"}
''']

dependency_ledger += ['''
{"kind":"program","identity":"build/credential-fixture","output":"credential-fixture","package":"superloop-credential-custody","version_authority":"packages/superloop-credential-custody/Cargo.toml","form":"rust","installation_class":"build","cargo_binary":"credential-fixture"}
''']
