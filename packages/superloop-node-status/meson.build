# Tier 2; package.version is the version authority; release group node-status.
pkg_superloop_node_status_rust = files(
  'src/main.rs',
  'src/ssh.rs',
  'src/storage.rs',
  'src/storage_tests.rs',
  'tests/subprocess_contract.rs',
)
pkg_superloop_node_status_prose = files('README.md')
pkg_superloop_node_status_toml = []
pkg_superloop_node_status_install = files(
  'data/superloop-node-storage.service.in',
  'data/superloop-node-storage.timer.in',
)
install_data(pkg_superloop_node_status_install,
  install_dir: get_option('datadir') / 'superloop' / 'node-status')
pkg_superloop_node_status_excluded_rust = []
pkg_superloop_node_status_excluded_prose = []
pkg_superloop_node_status_excluded_toml = []
pkg_superloop_node_status_sync_outputs = []
pkg_superloop_node_status_sync = custom_target(
  'sync-superloop-node-status',
  output: ['superloop-node-status', 'superloop-node-status.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-node-status', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-node-status', 'superloop-node-status', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_node_status_sync_outputs += pkg_superloop_node_status_sync

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-node-status","output":"packages/superloop-node-status/superloop-node-status","package":"superloop-node-status","version_authority":"packages/superloop-node-status/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-node-status"}
''']
