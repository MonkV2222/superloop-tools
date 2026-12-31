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

dependency_ledger += ['''
{"kind":"program","identity":"libexec/gateway-service","output":"gateway-service","package":"lane-gateway","version_authority":"packages/lane-gateway/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"gateway-service"}
{"kind":"program","identity":"libexec/gateway-runner","source":"packages/lane-gateway/gateway-runner","output":"versioned-libexec-gateway-runner","package":"lane-gateway","version_authority":"packages/lane-gateway/Cargo.toml","release_group":"lane-gateway","form":"shell","installation_class":"libexec"}
''']

dependency_ledger += ['''
{"kind":"installation","route":"native","source":"build:gateway-service","destination":"@libexecdir@/superloop/gateway-service","owner":"lane-gateway"}
{"kind":"installation","route":"native","source":"build:gateway-service.build.json","destination":"@datadir@/superloop/build-records/gateway-service.build.json","owner":"lane-gateway"}
{"kind":"installation","route":"native","source":"build:versioned-libexec-gateway-runner","destination":"@libexecdir@/superloop/gateway-runner","owner":"lane-gateway"}
{"kind":"installation","route":"native","source":"build:versioned-libexec-gateway-runner.build.json","destination":"@datadir@/superloop/build-records/versioned-libexec-gateway-runner.build.json","owner":"lane-gateway"}
''']
