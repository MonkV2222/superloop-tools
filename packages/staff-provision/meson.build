pkg_staff_provision_rust = files(
  'tests/account_contract.rs',
  'src/app.rs',
  'src/bin/account.rs',
  'src/config.rs',
  'src/error.rs',
  'src/keys.rs',
  'src/lib.rs',
  'src/loop_keygen.rs',
  'src/planner.rs',
  'src/probe.rs',
  'src/report.rs',
  'src/runner.rs',
  'src/staff.rs',
  'src/state.rs',
  'src/tests/entries.rs',
  'src/tests/mod.rs',
  'src/tests/planners.rs',
)

pkg_staff_provision_prose = files(
  'README.md',
)

pkg_staff_provision_toml = []

pkg_staff_provision_install = []

pkg_staff_provision_excluded_rust = []

pkg_staff_provision_excluded_prose = []

pkg_staff_provision_excluded_toml = []

pkg_staff_provision_sync_outputs = []

pkg_staff_provision_sync_account = custom_target(
  'sync-account',
  output: ['account', 'account.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-account', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'staff-provision', 'account', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('libexecdir') / 'superloop', get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_staff_provision_sync_outputs += pkg_staff_provision_sync_account

dependency_ledger += ['''
{"kind":"program","identity":"libexec/account","output":"packages/staff-provision/account","package":"staff-provision","version_authority":"packages/staff-provision/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"account"}
{"kind":"installation","route":"native","source":"build:packages/staff-provision/account","destination":"@libexecdir@/superloop/account","owner":"staff-provision"}
{"kind":"installation","route":"native","source":"build:packages/staff-provision/account.build.json","destination":"@datadir@/superloop/build-records/account.build.json","owner":"staff-provision"}
''']
