# Tier 2; package.version is the version authority; release group steward.
pkg_superloop_steward_rust = files(
  'src/cursor.rs',
  'src/main.rs',
  'src/protocol.rs',
  'src/polling_tests.rs',
  'src/ssh.rs',
  'src/transcript.rs',
  'tests/subprocess_contract.rs',
)
pkg_superloop_steward_prose = files('README.md')
pkg_superloop_steward_toml = []
pkg_superloop_steward_install = []
pkg_superloop_steward_excluded_rust = []
pkg_superloop_steward_excluded_prose = []
pkg_superloop_steward_excluded_toml = []
pkg_superloop_steward_sync_outputs = []
pkg_superloop_steward_sync = custom_target(
  'sync-superloop-steward',
  output: ['superloop-steward', 'superloop-steward.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-steward', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-steward', 'superloop-steward', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_steward_sync_outputs += pkg_superloop_steward_sync

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-steward","output":"packages/superloop-steward/superloop-steward","package":"superloop-steward","version_authority":"packages/superloop-steward/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-steward"}
{"kind":"program","identity":"infra/steward/transcript-export","source":"infra/steward/transcript-export","output":"versioned-infra-steward-transcript-export","package":"superloop-steward","version_authority":"packages/superloop-steward/Cargo.toml","release_group":"steward","form":"shell","installation_class":"infra"}
{"kind":"program","identity":"infra/steward/steward-runner","source":"infra/steward/steward-runner","output":"versioned-infra-steward-steward-runner","package":"superloop-steward","version_authority":"packages/superloop-steward/Cargo.toml","release_group":"steward","form":"shell","installation_class":"infra"}
{"kind":"program","identity":"infra/steward/steward-spool-append","source":"infra/steward/steward-spool-append","output":"versioned-infra-steward-steward-spool-append","package":"superloop-steward","version_authority":"packages/superloop-steward/Cargo.toml","release_group":"steward","form":"shell","installation_class":"infra"}
''']
