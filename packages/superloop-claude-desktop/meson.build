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
pkg_superloop_claude_desktop_sync_outputs = []
pkg_superloop_claude_desktop_sync = custom_target(
  'sync-superloop-claude-desktop',
  output: ['superloop-claude-desktop', 'superloop-claude-desktop.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-claude-desktop', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-claude-desktop', 'superloop-claude-desktop', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_claude_desktop_sync_outputs += pkg_superloop_claude_desktop_sync

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-claude-desktop","output":"packages/superloop-claude-desktop/superloop-claude-desktop","package":"superloop-claude-desktop","version_authority":"packages/superloop-claude-desktop/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-claude-desktop"}
''']
