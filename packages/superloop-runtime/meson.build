pkg_superloop_runtime_rust = files('src/main.rs', 'src/runtime.rs', 'tests/subprocess_contract.rs')
pkg_superloop_runtime_prose = files('README.md')
pkg_superloop_runtime_toml = []
pkg_superloop_runtime_install = files('src/watchdog.sh', 'src/prepare.sh')

pkg_superloop_runtime_excluded_rust = []

pkg_superloop_runtime_excluded_prose = []

pkg_superloop_runtime_excluded_toml = []

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-runtime","output":"superloop-runtime","package":"superloop-runtime","version_authority":"packages/superloop-runtime/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-runtime"}
{"kind":"installation","route":"native","source":"build:superloop-runtime","destination":"@bindir@/superloop-runtime","owner":"superloop-runtime"}
{"kind":"installation","route":"native","source":"build:superloop-runtime.build.json","destination":"@datadir@/superloop/build-records/superloop-runtime.build.json","owner":"superloop-runtime"}
''']
