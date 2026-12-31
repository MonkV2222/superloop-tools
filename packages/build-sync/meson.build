pkg_build_sync_rust = files(
  'src/census.rs',
  'src/census_install.rs',
  'src/census_programs.rs',
  'src/census_sources.rs',
  'src/lib.rs',
  'src/identity.rs',
  'src/main.rs',
  'src/tests/mod.rs',
  'tests/subprocess_contract.rs',
  'tests/census_contract.rs',
  'tests/declared_surface.rs',
  'tests/owner_reconciliation.rs',
  'tests/public_set_manifest.rs',
  'tests/support/temporary_root.rs',
)

pkg_build_sync_prose = files(
  'README.md',
)

pkg_build_sync_toml = []

pkg_build_sync_install = files('dependency-ledger.jsonl.in')

pkg_build_sync_excluded_rust = []

pkg_build_sync_excluded_prose = []

pkg_build_sync_excluded_toml = []

dependency_ledger += ['''
{"kind":"program","identity":"libexec/build-sync","output":"build-sync","package":"build-sync","version_authority":"packages/build-sync/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"build-sync"}
''']
