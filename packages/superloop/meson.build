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

mail_unit_configuration = configuration_data()
mail_unit_configuration.set('MAIL_PROGRAM', get_option('prefix') / get_option('bindir') / 'superloop-mail')
configure_file(input: 'data/superloop-mail.service.in', output: 'superloop-mail.service', configuration: mail_unit_configuration, install_dir: get_option('datadir') / 'systemd/user')

if get_option('loop_registry') != ''
  meson.add_install_script('env', staged['superloop'][0].full_path(), '_install-bridges', get_option('loop_registry'), get_option('prefix') / get_option('libexecdir') / 'superloop')
endif

test('mail-migration-controller-option', python,
  args: [files('tests/mail_migration.py'), '--binary', staged['superloop-mail'][0],
    '--controller', staged['superloop-mail'][0]],
  suite: 'release', timeout: 30)
