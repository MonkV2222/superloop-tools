pkg_run_worker_rust = files(
  'src/alloc.rs',
  'src/app.rs',
  'src/bin/worker-run.rs',
  'src/cli.rs',
  'src/clock.rs',
  'src/entry.rs',
  'src/error.rs',
  'src/layout.rs',
  'src/lib.rs',
  'src/table.rs',
  'src/tests/mod.rs',
  'src/watch.rs',
  'tests/settings_contract.rs',
  'tests/mail_anchors.rs',
)

pkg_run_worker_prose = files(
  'README.md',
)

pkg_run_worker_toml = []

pkg_run_worker_install = []

pkg_run_worker_excluded_rust = []

pkg_run_worker_excluded_prose = []

pkg_run_worker_excluded_toml = []

dependency_ledger += ['''
{"kind":"program","identity":"libexec/worker-run","output":"worker-run","package":"run-worker","version_authority":"packages/run-worker/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"worker-run"}
{"kind":"installation","route":"native","source":"build:worker-run","destination":"@libexecdir@/superloop/worker-run","owner":"run-worker"}
{"kind":"installation","route":"native","source":"build:worker-run.build.json","destination":"@datadir@/superloop/build-records/worker-run.build.json","owner":"run-worker"}
''']
