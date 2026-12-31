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
pkg_superloop_antigravity_hook_sync_outputs = []

pkg_superloop_antigravity_hook_sync_adapter = custom_target(
  'sync-superloop-antigravity-hook',
  output: ['superloop-antigravity-hook', 'superloop-antigravity-hook.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-antigravity-hook', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-antigravity-hook', 'superloop-antigravity-hook', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_tag: 'harness-private',
  install_dir: [get_option('libexecdir') / 'superloop' / 'hooks', get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_antigravity_hook_sync_outputs += pkg_superloop_antigravity_hook_sync_adapter

dependency_ledger += ['''
{"kind":"program","identity":"libexec/superloop-antigravity-hook","output":"packages/superloop-antigravity-hook/superloop-antigravity-hook","package":"superloop-antigravity-hook","version_authority":"packages/superloop-antigravity-hook/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"superloop-antigravity-hook"}
''']
