pkg_superloop_run_report_rust = files(
  'src/bin/superloop-run-report.rs',
  'src/lib.rs',
  'src/tests/mod.rs',
  'tests/subprocess_contract.rs',
)

pkg_superloop_run_report_prose = files(
  'README.md',
)

pkg_superloop_run_report_toml = []

pkg_superloop_run_report_install = []

pkg_superloop_run_report_excluded_rust = []

pkg_superloop_run_report_excluded_prose = []

pkg_superloop_run_report_excluded_toml = []

pkg_superloop_run_report_sync_outputs = []

pkg_superloop_run_report_sync_run_report = custom_target(
  'sync-superloop-run-report',
  output: ['superloop-run-report', 'superloop-run-report.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-run-report', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-run-report', 'superloop-run-report', '@OUTPUT0@'],
  build_by_default: true,
)
pkg_superloop_run_report_sync_outputs += pkg_superloop_run_report_sync_run_report

dependency_ledger += ['''
{"kind":"program","identity":"build/superloop-run-report","output":"packages/superloop-run-report/superloop-run-report","package":"superloop-run-report","version_authority":"packages/superloop-run-report/Cargo.toml","form":"rust","installation_class":"build","cargo_binary":"superloop-run-report"}
''']
