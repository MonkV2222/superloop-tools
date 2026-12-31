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

dependency_ledger += ['''
{"kind":"program","identity":"libexec/permission-triage-assemble","output":"permission-triage-assemble","package":"permission-triage","version_authority":"packages/permission-triage/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"permission-triage-assemble"}
{"kind":"program","identity":"libexec/permission-triage-topology","output":"permission-triage-topology","package":"permission-triage","version_authority":"packages/permission-triage/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"permission-triage-topology"}
{"kind":"program","identity":"libexec/permission-triage-hook","output":"permission-triage-hook","package":"permission-triage","version_authority":"packages/permission-triage/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"permission-triage-hook"}
{"kind":"program","identity":"libexec/requests-helper","output":"requests-helper","package":"permission-triage","version_authority":"packages/permission-triage/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"requests-helper"}
''']
