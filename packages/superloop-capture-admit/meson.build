# Tier 2; package.version is the version authority; release group superloop-capture-admit.
pkg_superloop_capture_admit_rust = files(
  'src/main.rs',
  'src/cli.rs',
  'src/manifest.rs',
  'src/copy.rs',
  'src/store.rs',
  'tests/subprocess_contract.rs',
)
pkg_superloop_capture_admit_prose = files('README.md')
pkg_superloop_capture_admit_toml = []
pkg_superloop_capture_admit_install = []
pkg_superloop_capture_admit_excluded_rust = []
pkg_superloop_capture_admit_excluded_prose = []
pkg_superloop_capture_admit_excluded_toml = []
pkg_superloop_capture_admit_sync_outputs = []
pkg_superloop_capture_admit_sync = custom_target(
  'sync-superloop-capture-admit',
  output: ['superloop-capture-admit', 'superloop-capture-admit.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-capture-admit', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-capture-admit', 'superloop-capture-admit', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_capture_admit_sync_outputs += pkg_superloop_capture_admit_sync

# Machine-readable Meson ledger rows.
dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-capture-admit","output":"packages/superloop-capture-admit/superloop-capture-admit","package":"superloop-capture-admit","version_authority":"packages/superloop-capture-admit/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-capture-admit"}
''']
