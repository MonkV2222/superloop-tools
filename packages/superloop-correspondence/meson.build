# Tier 2; package.version is the version authority; release group correspondence.
pkg_superloop_correspondence_rust = files(
  'src/cursor.rs',
  'src/main.rs',
  'src/ssh.rs',
  'tests/subprocess_contract.rs',
)
pkg_superloop_correspondence_prose = files('README.md')
pkg_superloop_correspondence_toml = []
pkg_superloop_correspondence_install = []
pkg_superloop_correspondence_excluded_rust = []
pkg_superloop_correspondence_excluded_prose = []
pkg_superloop_correspondence_excluded_toml = []
pkg_superloop_correspondence_sync_outputs = []
pkg_superloop_correspondence_sync = custom_target(
  'sync-superloop-correspondence',
  output: ['superloop-correspondence', 'superloop-correspondence.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-correspondence', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-correspondence', 'superloop-correspondence', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_correspondence_sync_outputs += pkg_superloop_correspondence_sync

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-correspondence","output":"packages/superloop-correspondence/superloop-correspondence","package":"superloop-correspondence","version_authority":"packages/superloop-correspondence/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-correspondence"}
{"kind":"program","identity":"infra/correspondence-watch/correspondence-scan","source":"infra/correspondence-watch/correspondence-scan","output":"versioned-infra-correspondence-watch-correspondence-scan","package":"superloop-correspondence","version_authority":"packages/superloop-correspondence/Cargo.toml","release_group":"correspondence","form":"shell","installation_class":"infra"}
''']
