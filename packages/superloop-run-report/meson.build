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

dependency_ledger += ['''
{"kind":"program","identity":"build/superloop-run-report","output":"superloop-run-report","package":"superloop-run-report","version_authority":"packages/superloop-run-report/Cargo.toml","form":"rust","installation_class":"build","cargo_binary":"superloop-run-report"}
''']
