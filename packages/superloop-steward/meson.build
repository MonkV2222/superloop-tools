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

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-steward","output":"superloop-steward","package":"superloop-steward","version_authority":"packages/superloop-steward/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-steward"}
{"kind":"program","identity":"infra/steward/transcript-export","source":"infra/steward/transcript-export","output":"versioned-infra-steward-transcript-export","package":"superloop-steward","version_authority":"packages/superloop-steward/Cargo.toml","release_group":"steward","form":"shell","installation_class":"infra"}
{"kind":"program","identity":"infra/steward/steward-runner","source":"infra/steward/steward-runner","output":"versioned-infra-steward-steward-runner","package":"superloop-steward","version_authority":"packages/superloop-steward/Cargo.toml","release_group":"steward","form":"shell","installation_class":"infra"}
{"kind":"program","identity":"infra/steward/steward-spool-append","source":"infra/steward/steward-spool-append","output":"versioned-infra-steward-steward-spool-append","package":"superloop-steward","version_authority":"packages/superloop-steward/Cargo.toml","release_group":"steward","form":"shell","installation_class":"infra"}
''']
