pkg_superloop_rust = files(
  'src/bin/superloop-mail.rs',
  'src/command.rs',
  'src/command/policy.rs',
  'src/command/policy/objects.rs', 'src/command/policy/objects/tests.rs',
  'src/command/judgement.rs',
  'src/command/agent.rs', 'src/command/store.rs', 'src/command/protocol_tests.rs', 'tests/command_contract.rs',
  'tests/mail_anchors.rs', 'tests/session_contract.rs','src/main.rs', 'src/session.rs', 'src/dispatch.rs', 'src/bridges.rs', 'tests/subprocess_contract.rs', 'tests/subprocess_contract/termination.rs', 'tests/support/mod.rs')
pkg_superloop_prose = files('README.md')
pkg_superloop_toml = []
pkg_superloop_install = files('data/superloop-mail.service.in', 'tests/mail_custody.py', 'tests/mail_scan.py', 'tests/mail_migration.py', 'tests/command_custody.py', 'tests/command_door.py', 'tests/command_gateway.py')
pkg_superloop_excluded_rust = []
pkg_superloop_excluded_prose = []
pkg_superloop_excluded_toml = []
pkg_superloop_sync_outputs = []

pkg_superloop_sync_superloop = custom_target(
  'sync-superloop',
  output: ['superloop', 'superloop.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop', 'superloop', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_sync_outputs += pkg_superloop_sync_superloop

pkg_superloop_sync_mail = custom_target(
  'sync-superloop-mail',
  output: ['superloop-mail', 'superloop-mail.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-mail', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop', 'superloop-mail', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('bindir'), get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_superloop_sync_outputs += pkg_superloop_sync_mail
mail_unit_configuration = configuration_data()
mail_unit_configuration.set('MAIL_PROGRAM', get_option('prefix') / get_option('bindir') / 'superloop-mail')
configure_file(input: 'data/superloop-mail.service.in', output: 'superloop-mail.service', configuration: mail_unit_configuration, install_dir: get_option('datadir') / 'systemd/user')

if get_option('loop_registry') != ''
  meson.add_install_script('env', pkg_superloop_sync_superloop[0].full_path(), '_install-bridges', get_option('loop_registry'), get_option('prefix') / get_option('libexecdir') / 'superloop')
endif

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop","output":"packages/superloop/superloop","package":"superloop","version_authority":"packages/superloop/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop"}
{"kind":"installation","route":"native","source":"build:packages/superloop/superloop","destination":"@bindir@/superloop","owner":"superloop"}
{"kind":"installation","route":"native","source":"build:packages/superloop/superloop.build.json","destination":"@datadir@/superloop/build-records/superloop.build.json","owner":"superloop"}
''']

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-mail","output":"packages/superloop/superloop-mail","package":"superloop","version_authority":"packages/superloop/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-mail"}
{"kind":"installation","route":"native","source":"build:packages/superloop/superloop-mail","destination":"@bindir@/superloop-mail","owner":"superloop"}
{"kind":"installation","route":"native","source":"build:packages/superloop/superloop-mail.build.json","destination":"@datadir@/superloop/build-records/superloop-mail.build.json","owner":"superloop"}
{"kind":"installation","route":"native","source":"build:packages/superloop/superloop-mail.service","destination":"@datadir@/systemd/user/superloop-mail.service","owner":"superloop"}
''']

test('mail-migration-controller-option', python,
  args: [files('tests/mail_migration.py'), '--binary', pkg_superloop_sync_mail[0],
    '--controller', pkg_superloop_sync_mail[0]],
  suite: 'release', timeout: 30)
