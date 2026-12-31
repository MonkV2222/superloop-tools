pkg_superloop_chat_export_rust = files(
  'src/agents.rs',
  'src/folder.rs',
  'src/head.rs',
  'src/input.rs',
  'src/lib.rs',
  'src/load.rs',
  'src/main.rs',
  'src/markdown.rs',
  'src/names.rs',
  'src/output.rs',
  'src/owner.rs',
  'src/plan.rs',
  'src/pool.rs',
  'src/registry.rs',
  'src/render.rs',
  'src/templates.rs',
  'src/tests/aids.rs',
  'src/tests/bounds.rs',
  'src/tests/conserve.rs',
  'src/tests/forms.rs',
  'src/tests/input.rs',
  'src/tests/markdown.rs',
  'src/tests/mod.rs',
  'src/tests/ownership.rs',
  'src/tests/paging.rs',
  'src/tests/render.rs',
  'src/tests/tree.rs',
  'src/tree.rs',
  'src/view.rs',
  'tests/subprocess_contract.rs',
)

pkg_superloop_chat_export_prose = files(
  'README.md',
)

pkg_superloop_chat_export_toml = []

pkg_superloop_chat_export_install = files(
  'assets/chat-export.css',
  'assets/chat-export.js',
  'templates/agent.html',
  'templates/base.html',
  'templates/branch.html',
  'templates/index.html',
  'templates/latest.html',
  'templates/loops.html',
  'templates/macros.html',
  'templates/page.html',
  'templates/pages.html',
  'templates/prompts.html',
  'templates/rows.html',
  'templates/turns.html',
)

pkg_superloop_chat_export_excluded_rust = []

pkg_superloop_chat_export_excluded_prose = []

pkg_superloop_chat_export_excluded_toml = []

pkg_superloop_chat_export_sync_outputs = []

pkg_superloop_chat_export_sync_chat_export = custom_target(
  'sync-superloop-chat-export',
  output: ['superloop-chat-export', 'superloop-chat-export.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-chat-export', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-chat-export', 'superloop-chat-export', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_chat_export_sync_outputs += pkg_superloop_chat_export_sync_chat_export

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-chat-export","output":"packages/superloop-chat-export/superloop-chat-export","package":"superloop-chat-export","version_authority":"packages/superloop-chat-export/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-chat-export"}
''']
