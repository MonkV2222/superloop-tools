pkg_superloop_pack_rust = files(
  'src/bin/superloop-pack.rs',
  'src/lib.rs',
  'src/cut.rs',
  'src/release.rs',
  'src/replay.rs',
  'tests/cut.rs',
  'tests/release.rs',
  'tests/replay.rs',
  'src/tests.rs',
  'tests/subprocess_contract.rs',
)

pkg_superloop_pack_prose = files(
  'README.md',
)

pkg_superloop_pack_toml = []

pkg_superloop_pack_install = files('tests/consumer.py', 'tests/cut_acceptance.py')

pkg_superloop_pack_excluded_rust = []

pkg_superloop_pack_excluded_prose = []

pkg_superloop_pack_excluded_toml = []

pkg_superloop_pack_sync_outputs = []

pkg_superloop_pack_sync_public_pack = custom_target(
  'sync-public-pack',
  output: ['superloop-pack', 'superloop-pack.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-pack', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-pack', 'superloop-pack', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_pack_sync_outputs += pkg_superloop_pack_sync_public_pack

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-pack","output":"packages/superloop-pack/superloop-pack","package":"superloop-pack","version_authority":"packages/superloop-pack/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-pack"}
''']

# Publication command dependencies.

# Bounded citation-process fixtures.
