pkg_superloop_pack_rust = files(
  'src/bin/superloop-pack.rs',
  'src/lib.rs',
  'src/cut.rs',
  'src/release.rs',
  'src/replay.rs',
  'tests/cut.rs',
  'tests/release.rs',
  'tests/replay.rs',
  'src/tests.rs',
  'tests/subprocess_contract.rs',
)

pkg_superloop_pack_prose = files(
  'README.md',
)

pkg_superloop_pack_toml = []

pkg_superloop_pack_install = files('tests/consumer.py', 'tests/cut_acceptance.py')

pkg_superloop_pack_excluded_rust = []

pkg_superloop_pack_excluded_prose = []

pkg_superloop_pack_excluded_toml = []

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-pack","output":"superloop-pack","package":"superloop-pack","version_authority":"packages/superloop-pack/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-pack"}
''']
