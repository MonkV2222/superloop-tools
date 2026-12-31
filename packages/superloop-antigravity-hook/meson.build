pkg_superloop_antigravity_hook_rust = files(
  'src/lib.rs',
  'src/main.rs',
  'src/observations.rs',
  'tests/contract.rs',
  'tests/graph_contract.rs',
)
pkg_superloop_antigravity_hook_prose = files(
  'README.md',
  'docs/heartbeat.md',
)
pkg_superloop_antigravity_hook_toml = []
pkg_superloop_antigravity_hook_install = []
pkg_superloop_antigravity_hook_excluded_rust = []
pkg_superloop_antigravity_hook_excluded_prose = []
pkg_superloop_antigravity_hook_excluded_toml = []

dependency_ledger += ['''
{"kind":"program","identity":"libexec/superloop-antigravity-hook","output":"superloop-antigravity-hook","package":"superloop-antigravity-hook","version_authority":"packages/superloop-antigravity-hook/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"superloop-antigravity-hook"}
''']
