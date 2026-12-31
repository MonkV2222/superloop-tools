# Tier 2; package.version is the version authority; release group claude-desktop.
pkg_superloop_claude_desktop_rust = files(
  'src/codec.rs',
  'src/files.rs',
  'src/groups.rs',
  'src/main.rs',
  'src/sessions.rs',
  'tests/subprocess_contract.rs',
)
pkg_superloop_claude_desktop_prose = files('README.md')
pkg_superloop_claude_desktop_toml = []
pkg_superloop_claude_desktop_install = files('tests/fixture.py')
pkg_superloop_claude_desktop_excluded_rust = []
pkg_superloop_claude_desktop_excluded_prose = []
pkg_superloop_claude_desktop_excluded_toml = []

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-claude-desktop","output":"superloop-claude-desktop","package":"superloop-claude-desktop","version_authority":"packages/superloop-claude-desktop/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-claude-desktop"}
''']
