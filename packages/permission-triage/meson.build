pkg_permission_triage_rust = files(
  'src/bin/requests-helper.rs',
  'src/requests.rs',
  'src/journal/requests.rs',
  'src/journal/request_lock.rs',
  'src/journal/owner.rs',
  'src/journal/addressed_hook.rs',
  'src/journal/owner/stage.rs',
  'src/journal/owner/contribution.rs',
  'src/journal/owner/service.rs',
  'src/journal/owner/service/door.rs',
  'src/journal/owner/service/gateway.rs',
  'src/journal/owner/service/tests.rs',
  'src/journal/owner_index_tests.rs',
  'src/journal/requests_index_tests.rs',
  'tests/requests_helper.rs',
  'src/bin/permission-triage-assemble.rs',
  'src/bin/permission-triage-topology.rs',
  'src/bin/permission-triage-hook.rs',
  'src/hook_entry.rs',
  'tests/private_hook.rs',
  'src/evidence.rs',
  'src/command_checks.rs',
  'src/hook.rs',
  'src/journal.rs',
  'src/lib.rs',
  'src/model.rs',
  'src/proc.rs',
  'src/request.rs',
  'src/review.rs',
  'src/role.rs',
  'src/rubric.rs',
  'src/tests/hook.rs',
  'src/tests/journal.rs',
  'src/tests/mod.rs',
  'src/tests/review.rs',
  'src/tests/rubric_model.rs',
  'src/tests/topology.rs',
  'src/topology.rs',
  'tests/assemble.rs',
  'tests/hook.rs',
  'tests/journal.rs',
  'tests/support/mod.rs',
  'tests/support/temporary_root.rs',
  'tests/topology.rs',
)

pkg_permission_triage_prose = files(
  'README.md',
  'deploy/assemble.md',
  'deploy/provenance.md',
  'deploy/settings-fragment.md',
  'rubrics/general.md',
)

pkg_permission_triage_toml = []

pkg_permission_triage_install = files(
  'deploy/settings-fragment.json',
  'schema/classification.json',
)

pkg_permission_triage_excluded_rust = []

pkg_permission_triage_excluded_prose = []

pkg_permission_triage_excluded_toml = []

pkg_permission_triage_sync_outputs = []

pkg_permission_triage_sync_permission_triage_assemble = custom_target(
  'sync-permission-triage-assemble',
  output: ['permission-triage-assemble', 'permission-triage-assemble.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-permission-triage-assemble', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'permission-triage', 'permission-triage-assemble', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('libexecdir') / 'superloop', get_option('datadir') / 'superloop' / 'build-records'],
  install_tag: 'harness-private',
)
pkg_permission_triage_sync_outputs += pkg_permission_triage_sync_permission_triage_assemble

pkg_permission_triage_sync_permission_triage_topology = custom_target(
  'sync-permission-triage-topology',
  output: ['permission-triage-topology', 'permission-triage-topology.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-permission-triage-topology', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'permission-triage', 'permission-triage-topology', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('libexecdir') / 'superloop', get_option('datadir') / 'superloop' / 'build-records'],
  install_tag: 'harness-private',
)
pkg_permission_triage_sync_outputs += pkg_permission_triage_sync_permission_triage_topology

pkg_permission_triage_sync_hook = custom_target(
  'sync-permission-triage-hook',
  output: ['permission-triage-hook', 'permission-triage-hook.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-permission-triage-hook', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'permission-triage', 'permission-triage-hook', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('libexecdir') / 'superloop' / 'hooks', get_option('datadir') / 'superloop' / 'build-records'],
  install_tag: 'harness-private',
)
pkg_permission_triage_sync_outputs += pkg_permission_triage_sync_hook

pkg_permission_triage_sync_requests = custom_target(
  'sync-requests-helper',
  output: ['requests-helper', 'requests-helper.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-requests-helper', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'permission-triage', 'requests-helper', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('libexecdir') / 'superloop', get_option('datadir') / 'superloop' / 'build-records'],
  install_tag: 'harness-private',
)
pkg_permission_triage_sync_outputs += pkg_permission_triage_sync_requests

dependency_ledger += ['''
{"kind":"program","identity":"libexec/permission-triage-assemble","output":"packages/permission-triage/permission-triage-assemble","package":"permission-triage","version_authority":"packages/permission-triage/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"permission-triage-assemble"}
{"kind":"program","identity":"libexec/permission-triage-topology","output":"packages/permission-triage/permission-triage-topology","package":"permission-triage","version_authority":"packages/permission-triage/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"permission-triage-topology"}
{"kind":"program","identity":"libexec/permission-triage-hook","output":"packages/permission-triage/permission-triage-hook","package":"permission-triage","version_authority":"packages/permission-triage/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"permission-triage-hook"}
{"kind":"program","identity":"libexec/requests-helper","output":"packages/permission-triage/requests-helper","package":"permission-triage","version_authority":"packages/permission-triage/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"requests-helper"}
''']
