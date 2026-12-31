pkg_build_sync_rust = files(
  'src/census.rs',
  'src/census_install.rs',
  'src/census_programs.rs',
  'src/census_sources.rs',
  'src/lib.rs',
  'src/identity.rs',
  'src/main.rs',
  'src/tests/mod.rs',
  'tests/subprocess_contract.rs',
  'tests/census_contract.rs',
  'tests/declared_surface.rs',
  'tests/owner_reconciliation.rs',
  'tests/public_set_manifest.rs',
  'tests/support/temporary_root.rs',
)

pkg_build_sync_prose = files(
  'README.md',
)

pkg_build_sync_toml = []

pkg_build_sync_install = files('dependency-ledger.jsonl.in')

pkg_build_sync_excluded_rust = []

pkg_build_sync_excluded_prose = []

pkg_build_sync_excluded_toml = []

pkg_build_sync_sync_outputs = []

pkg_build_sync_sync_build_sync = custom_target(
  'sync-build-sync',
  output: ['build-sync', 'build-sync.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-build-sync', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'build-sync', 'build-sync', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('libexecdir') / 'superloop', get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_build_sync_sync_outputs += pkg_build_sync_sync_build_sync

dependency_ledger += ['''
{"kind":"program","identity":"libexec/build-sync","output":"packages/build-sync/build-sync","package":"build-sync","version_authority":"packages/build-sync/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"build-sync"}
''']
