# Tier 2; package.version is the version authority; release group superloop-capture-admit.
pkg_superloop_capture_admit_rust = files(
  'src/main.rs',
  'src/cli.rs',
  'src/manifest.rs',
  'src/copy.rs',
  'src/store.rs',
  'tests/subprocess_contract.rs',
)
pkg_superloop_capture_admit_prose = files('README.md')
pkg_superloop_capture_admit_toml = []
pkg_superloop_capture_admit_install = []
pkg_superloop_capture_admit_excluded_rust = []
pkg_superloop_capture_admit_excluded_prose = []
pkg_superloop_capture_admit_excluded_toml = []

# Machine-readable Meson ledger rows.
dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-capture-admit","output":"superloop-capture-admit","package":"superloop-capture-admit","version_authority":"packages/superloop-capture-admit/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-capture-admit"}
''']
