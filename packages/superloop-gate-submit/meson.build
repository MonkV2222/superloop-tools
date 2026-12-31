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

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-gate-submit","output":"superloop-gate-submit","package":"superloop-gate-submit","version_authority":"packages/superloop-gate-submit/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-gate-submit"}
''']
