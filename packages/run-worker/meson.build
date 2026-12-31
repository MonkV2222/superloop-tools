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

pkg_run_worker_sync_outputs = []

pkg_run_worker_sync_run_worker = custom_target(
  'sync-worker-run',
  output: ['worker-run', 'worker-run.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-worker-run', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'run-worker', 'worker-run', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('libexecdir') / 'superloop', get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_run_worker_sync_outputs += pkg_run_worker_sync_run_worker

dependency_ledger += ['''
{"kind":"program","identity":"libexec/worker-run","output":"packages/run-worker/worker-run","package":"run-worker","version_authority":"packages/run-worker/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"worker-run"}
{"kind":"installation","route":"native","source":"build:packages/run-worker/worker-run","destination":"@libexecdir@/superloop/worker-run","owner":"run-worker"}
{"kind":"installation","route":"native","source":"build:packages/run-worker/worker-run.build.json","destination":"@datadir@/superloop/build-records/worker-run.build.json","owner":"run-worker"}
''']
