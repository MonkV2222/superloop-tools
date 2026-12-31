pkg_superloop_gate_submit_rust = files(
  'src/bin/superloop-gate-submit.rs',
  'src/lib.rs',
  'tests/subprocess_contract.rs',
  'tests/support/mod.rs',
)

pkg_superloop_gate_submit_prose = files(
  'README.md',
  'tests/fixtures/README.md',
)

pkg_superloop_gate_submit_toml = []

pkg_superloop_gate_submit_install = files(
  'reference/superloop-gate-submit.sh',
)

pkg_superloop_gate_submit_excluded_rust = []

pkg_superloop_gate_submit_excluded_prose = []

pkg_superloop_gate_submit_excluded_toml = []

pkg_superloop_gate_submit_sync_outputs = []

pkg_superloop_gate_submit_sync_superloop_gate_submit = custom_target(
  'sync-superloop-gate-submit',
  output: ['superloop-gate-submit', 'superloop-gate-submit.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-gate-submit', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-gate-submit', 'superloop-gate-submit', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_gate_submit_sync_outputs += pkg_superloop_gate_submit_sync_superloop_gate_submit

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-gate-submit","output":"packages/superloop-gate-submit/superloop-gate-submit","package":"superloop-gate-submit","version_authority":"packages/superloop-gate-submit/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-gate-submit"}
''']
