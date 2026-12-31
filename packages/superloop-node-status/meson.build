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

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-node-status","output":"superloop-node-status","package":"superloop-node-status","version_authority":"packages/superloop-node-status/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-node-status"}
''']
