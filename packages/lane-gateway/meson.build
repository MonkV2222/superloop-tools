pkg_lane_gateway_rust = files(
  'src/bin/gateway-service.rs',
  'src/gateway.rs',
  'src/command.rs',
  'src/lib.rs',
  'src/channel.rs',
  'src/proposal.rs',
  'src/proposal_channel.rs',
  'src/push.rs',
  'src/run.rs',
  'src/serve.rs',
  'src/sha256.rs',
  'src/tests.rs',
  'src/types.rs',
  'tests/serve_generations.rs',
  'tests/serve_liveness.rs',
  'tests/support/mod.rs',
  'tests/command_surface.rs',
)

pkg_lane_gateway_prose = files(
  'README.md',
  'src/README.md',
  'src/bin/README.md',
  'tests/README.md',
  'tests/support/README.md',
)

pkg_lane_gateway_toml = []

pkg_lane_gateway_install = files('gateway-runner')

pkg_lane_gateway_excluded_rust = []

pkg_lane_gateway_excluded_prose = []

pkg_lane_gateway_excluded_toml = []

pkg_lane_gateway_sync_outputs = []

pkg_lane_gateway_sync_lane_gateway = custom_target(
  'sync-gateway-service',
  output: ['gateway-service', 'gateway-service.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-gateway-service', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'lane-gateway', 'gateway-service', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('libexecdir') / 'superloop', get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_lane_gateway_sync_outputs += pkg_lane_gateway_sync_lane_gateway

dependency_ledger += ['''
{"kind":"program","identity":"libexec/gateway-service","output":"packages/lane-gateway/gateway-service","package":"lane-gateway","version_authority":"packages/lane-gateway/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"gateway-service"}
{"kind":"program","identity":"libexec/gateway-runner","source":"packages/lane-gateway/gateway-runner","output":"versioned-libexec-gateway-runner","package":"lane-gateway","version_authority":"packages/lane-gateway/Cargo.toml","release_group":"lane-gateway","form":"shell","installation_class":"libexec"}
''']

dependency_ledger += ['''
{"kind":"installation","route":"native","source":"build:packages/lane-gateway/gateway-service","destination":"@libexecdir@/superloop/gateway-service","owner":"lane-gateway"}
{"kind":"installation","route":"native","source":"build:packages/lane-gateway/gateway-service.build.json","destination":"@datadir@/superloop/build-records/gateway-service.build.json","owner":"lane-gateway"}
{"kind":"installation","route":"native","source":"build:versioned-libexec-gateway-runner","destination":"@libexecdir@/superloop/gateway-runner","owner":"lane-gateway"}
{"kind":"installation","route":"native","source":"build:versioned-libexec-gateway-runner.build.json","destination":"@datadir@/superloop/build-records/versioned-libexec-gateway-runner.build.json","owner":"lane-gateway"}
''']
