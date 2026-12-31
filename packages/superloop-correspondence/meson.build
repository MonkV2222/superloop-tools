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

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-correspondence","output":"superloop-correspondence","package":"superloop-correspondence","version_authority":"packages/superloop-correspondence/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-correspondence"}
{"kind":"program","identity":"infra/correspondence-watch/correspondence-scan","source":"infra/correspondence-watch/correspondence-scan","output":"versioned-infra-correspondence-watch-correspondence-scan","package":"superloop-correspondence","version_authority":"packages/superloop-correspondence/Cargo.toml","release_group":"correspondence","form":"shell","installation_class":"infra"}
''']
