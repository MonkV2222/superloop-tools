project('superloop-tools', version: '0.37.0', meson_version: '>=1.12.0')

git = find_program('git')
release_tag = get_option('release_tag')
release_commit = ''
if release_tag != ''
  tag_lines = run_command(git, '-C', meson.project_source_root(), 'show-ref', '--verify', '-d', 'refs/tags/' + release_tag, check: true).stdout().strip().split('\n')
  tagged = tag_lines[tag_lines.length() - 1].split(' ')[0]
  release_commit = run_command(git, '-C', meson.project_source_root(), 'rev-parse', 'HEAD', check: true).stdout().strip()
  dirty = run_command(git, '-C', meson.project_source_root(), 'status', '--porcelain', '--untracked-files=all', check: true).stdout().strip()
  assert(tagged == release_commit and dirty == '', 'release_tag must name the clean checkout HEAD')
endif

cargo = find_program('cargo')
cargo_fmt = find_program('cargo-fmt')
bash = find_program('bash')
python = find_program('python3')
meson_program = find_program('meson')
fs = import('fs')
domain = get_option('domain')

# A private lock fixes the commit; a public cut names the signed checker tag.
linter_selection = run_command(python, '-c', '''
import pathlib, sys, tomllib
with open(sys.argv[1], 'rb') as source:
    dependencies = tomllib.load(source)['workspace']['dependencies']
dependency = dependencies['superloop-publication-profile']
tag = dependency['tag']
assert tag.startswith('v') and len(tag) > 1, 'the linter dependency must select a release tag'
assert all(item.get('tag') == tag for item in dependencies.values() if isinstance(item, dict) and item.get('git') == dependency['git']), 'all linter repository dependencies must select the same release tag'
revision = ''
if pathlib.Path(sys.argv[2]).is_file():
    with open(sys.argv[2], 'rb') as source:
        packages = tomllib.load(source)['package']
    prefix = 'git+' + dependency['git'] + '?tag=' + tag + '#'
    matches = [package['source'] for package in packages if package['name'] == 'superloop-publication-profile' and package.get('source', '').startswith(prefix)]
    assert len(matches) == 1, 'the linter tag must resolve once in Cargo.lock'
    revision = matches[0][len(prefix):]
    assert len(revision) == 40 and all(character in '0123456789abcdef' for character in revision), 'the selected linter tag must resolve to a full commit'
    repository_sources = [package['source'] for package in packages if package.get('source', '').startswith('git+' + dependency['git'])]
    assert repository_sources and all(source == prefix + revision for source in repository_sources), 'linter repository lock sources must all name the selected tag and commit'
print(tag + '|' + revision)
''', meson.project_source_root() / 'Cargo.toml', meson.project_source_root() / 'Cargo.lock', check: true).stdout().strip().split('|')
linter_binary = run_command(python, '-c', 'import os; print(os.environ.get("SUPERLOOP_LINTER_BINARY", ""))', check: true).stdout().strip()
assert(linter_binary != '', 'set SUPERLOOP_LINTER_BINARY to the checker built from the pinned linter repository')
pinned_linter = find_program(linter_binary)
linter_identity = run_command(pinned_linter, '--version', check: true).stderr()
run_command(python, '-c', '''
import json, sys
report = json.loads(sys.argv[1])
identity = report['identity']
assert identity['repository'] == 'superloop-lint'
assert identity['source_state'] == 'release' and identity['release_tag'] == sys.argv[2], 'checker release tag differs from the selected tag'
if sys.argv[3]:
    assert identity['source_commit'] == sys.argv[3], 'checker source commit differs from the locked revision'
''', linter_identity, linter_selection[0], linter_selection[1], check: true)

# Classify the index once. Every downstream file list uses this same inventory;
# missing tracked inputs still fail files(), including source-only inputs.
publication = run_command(python, '-c', '''
import os, pathlib, re, subprocess, sys, tomllib
root = pathlib.Path(sys.argv[1])
manifest = tomllib.loads((root / 'public-set.toml').read_text())
def selector(pattern):
    if pattern.endswith('/'):
        return pattern, True
    expression = b''.join(b'[^/]*' if c == 42 else b'[^/]' if c == 63 else re.escape(bytes([c])) for c in pattern.encode())
    return re.compile(expression), False
selectors = [(kind, *selector(row['pattern'])) for kind in ('include', 'exclude', 'reserved') for row in manifest.get(kind, {}).get('rows', [])]
if (root / '.git').exists():
    paths = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z']).decode().split('\0')
else:
    paths = []
    for directory, children, files in os.walk(root):
        base = pathlib.Path(directory)
        children[:] = [name for name in children if name != '.git' and base / name != root / 'target' and not (base / name / 'meson-private').is_dir()]
        paths.extend(str((base / name).relative_to(root)) for name in children if (base / name).is_symlink())
        children[:] = [name for name in children if not (base / name).is_symlink()]
        paths.extend(str((base / name).relative_to(root)) for name in files)
for path in sorted(set(paths) - {''}):
    encoded = path.encode()
    classes = [kind for kind, pattern, prefix in selectors if (path.startswith(pattern) if prefix else pattern.fullmatch(encoded) is not None)]
    if len(classes) != 1:
        sys.exit('public-set classification must resolve once: ' + path)
    print(classes[0] + ':' + path)
''', meson.project_source_root(), check: true).stdout().strip().split('\n')
source_paths = []
public_paths = []
foreach entry : publication
  parts = entry.split(':')
  source_paths += parts[1]
  if parts[0] == 'include'
    public_paths += parts[1]
  endif
endforeach

root_manifest = meson.project_source_root() / 'Cargo.toml'
sync_outputs = []
dependency_ledger = []

tools_source_commit = get_option('tools_source_commit')
if tools_source_commit == ''
  if not fs.exists(meson.project_source_root() / '.git')
    error('set -Dtools_source_commit to the reviewed source commit when building without Git history')
  endif
  tools_source_commit = run_command(git, '-C', meson.project_source_root(), 'rev-parse', 'HEAD', check: true).stdout().strip()
endif
build_identity_args = ['--ledger', meson.project_build_root() / 'dependency-ledger.jsonl', '--source-root', meson.project_source_root(), '--source-repository', meson.project_name(), '--source-commit', tools_source_commit]

# One compile environment for every deployed binary; staging never invokes Cargo.
workspace_builder = files('packages/build-sync/workspace.py')
# A new checkout commit changes the embedded version even when Rust sources are identical.
if fs.exists(meson.project_source_root() / '.git')
  source_head = run_command(git, '-C', meson.project_source_root(), 'rev-parse', '--path-format=absolute', '--git-path', 'HEAD', check: true).stdout().strip()
  configure_file(input: source_head, output: 'workspace-source-head', copy: true)
  source_ref = run_command(git, '-C', meson.project_source_root(), 'symbolic-ref', '-q', 'HEAD', check: false)
  if source_ref.returncode() == 0
    source_ref_path = run_command(git, '-C', meson.project_source_root(), 'rev-parse', '--path-format=absolute', '--git-path', source_ref.stdout().strip(), check: true).stdout().strip()
    if fs.exists(source_ref_path)
      configure_file(input: source_ref_path, output: 'workspace-source-ref', copy: true)
    endif
  endif
endif
workspace_artifacts = run_command(python, workspace_builder, 'outputs', meson.project_source_root(), check: true).stdout().strip().split('\n')
workspace_environment = environment()
workspace_environment.set('SUPERLOOP_ACCOUNT_BIN', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'account')
workspace_environment.set('SUPERLOOP_GATEWAY_SERVICE_BIN', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'gateway-service')
workspace_environment.set('SUPERLOOP_GATEWAY_REQUESTS_HELPER', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'requests-helper')
workspace_environment.set('SUPERLOOP_WORKER_RUN_BIN', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'worker-run')
workspace_environment.set('PERMISSION_TRIAGE_HOOK_BIN', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'hooks' / 'permission-triage-hook')
workspace_environment.set('PERMISSION_TRIAGE_ADAPTER_BIN', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'hooks' / 'superloop-claude-hook')
workspace_environment.set('RUN_WORKER_CLAUDE_HOOK_BIN', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'hooks' / 'superloop-claude-hook')
workspace_environment.set('SUPERLOOP_LANE_REQUESTS_HELPER', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'requests-helper')
workspace_environment.set('SUPERLOOP_LANE_DATA_DIR', get_option('prefix') / get_option('datadir') / 'superloop' / 'lane')
workspace_environment.set('SUPERLOOP_LANE_PROXY_BIN', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'vendor-proxy')
workspace_environment.set('SUPERLOOP_LANE_DOOR_STUB_BIN', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'door-ssh')
workspace_environment.set('SUPERLOOP_LANE_DOOR_SERVICE_BIN', get_option('prefix') / get_option('libexecdir') / 'superloop' / 'door-service')
workspace_lock = []
if fs.exists('Cargo.lock')
  workspace_lock = files('Cargo.lock')
endif
workspace_build = custom_target(
  'workspace-release',
  input: workspace_builder + files('Cargo.toml') + workspace_lock,
  output: ['workspace-build.json'] + workspace_artifacts,
  depfile: 'workspace-build.d',
  command: [python, workspace_builder, 'build', meson.project_source_root(), '@OUTPUT0@', cargo, get_option('tools_source_commit'), release_tag],
  env: workspace_environment,
  build_by_default: true,
  console: true,
)
workspace_sync = meson.project_build_root() / 'cargo-build-sync'

# Typed fixtures are declared by their members; this takes only build definitions and untyped fixture outputs and data.
excluded_pattern = '(^|/)meson[.](build|options)$|^packages/[^/]+/(src/)?tests/(driver_(claude|codex|follow|status)/)?(fixtures|topology)/(.*/)?([^./]+|[^/]*[.]([^mrt./][^./]*|m|m[^d./][^./]*|md[^./]+|r|r[^s./][^./]*|rs[^./]+|t|t[^o./][^./]*|to|to[^m./][^./]*|tom|tom[^l./][^./]*|toml[^./]+))$'

prose_files = files(
  'README.md',
  'CONTRIBUTING.md',
  'SECURITY.md',
  'CHANGELOG.md',
  'packages/README.md',
)

rust_files = []
declaration_files = files(
  'public-set.toml',
  'public-set.shared.toml',
  'docs/shared/gitattributes',
  'docs/shared/gitignore',
  'docs/shared/linter/owners.toml',
  'docs/shared/linter/policies.toml',
  'docs/shared/linter/lists.toml',
  'docs/shared/linter/shape.toml',
  'LICENSE-CODE',
  'LICENSE-DOCS',
  '.gitattributes',
  '.gitignore',
  'Cargo.toml',
  'clippy.toml',
  'packages/superloop-runtime/Cargo.toml',
  'packages/superloop-claude-desktop/Cargo.toml',
  'packages/superloop-node-status/Cargo.toml',
  'packages/superloop-steward/Cargo.toml',
  'packages/superloop-correspondence/Cargo.toml',
  'rust-toolchain.toml',
  'packages/build-sync/Cargo.toml',
  'packages/superloop-chat-export/Cargo.toml',
  'packages/superloop-cli-common/Cargo.toml',
  'packages/superloop-byte-match/Cargo.toml',
  'packages/superloop-source-identity/Cargo.toml',
  'packages/superloop-file-publication/Cargo.toml',
  'packages/superloop-machine-output/Cargo.toml',
  'packages/superloop-publication-selection/Cargo.toml',
  'packages/superloop-test-support/Cargo.toml',
  'packages/superloop-execwrap/Cargo.toml',
  'packages/lane-gateway/Cargo.toml',
  'packages/lane-lifecycle/Cargo.toml',
  'packages/superloop-capture-admit/Cargo.toml',
  'packages/superloop-credential-custody/Cargo.toml',
  'packages/superloop-gate-submit/Cargo.toml',
  'packages/loop-home/Cargo.toml',
  'packages/superloop/Cargo.toml',
  'packages/permission-triage/Cargo.toml',
  'packages/superloop-pack/Cargo.toml',
  'packages/superloop-install/Cargo.toml',
  'packages/superloop-run-report/Cargo.toml',
  'packages/run-worker/Cargo.toml',
  'packages/staff-provision/Cargo.toml',
  'packages/session-core/Cargo.toml',
  'packages/request-core/Cargo.toml',
  'packages/execute-command/Cargo.toml',
  'packages/superloop-claude-hook/Cargo.toml',
  'packages/superloop-antigravity-hook/Cargo.toml',
  'packages/superloop-lane/Cargo.toml',
  'tests/meson-paths.in',
  'ci/test_docstring_carrier.py',
)

if source_paths.contains('Cargo.lock')
  declaration_files += files('Cargo.lock')
endif

foreach path : source_paths
  if path.startswith('.linter/') or path == 'docs/public/unpublished-labels.toml'
    declaration_files += files(path)
  endif
endforeach

install_inputs = files(
)

excluded_subjects = []

subdir('docs')
prose_files += docs_prose
foreach document : docs_prose
  relative = fs.relative_to(document, meson.project_source_root())
  if public_paths.contains(relative)
    install_data(document, install_dir: get_option('datadir') / 'superloop-tools' / fs.parent(relative))
  endif
endforeach

subdir('tests')
install_inputs += harnesses
install_inputs += version_smoke_checker

subdir('infra')
prose_files += infra_documents
install_inputs += infra_kits

subdir('packages/superloop-correspondence')
sync_outputs += pkg_superloop_correspondence_sync_outputs
rust_files += pkg_superloop_correspondence_rust
prose_files += pkg_superloop_correspondence_prose
declaration_files += pkg_superloop_correspondence_toml
install_inputs += pkg_superloop_correspondence_install
excluded_subjects += pkg_superloop_correspondence_excluded_rust
excluded_subjects += pkg_superloop_correspondence_excluded_prose
excluded_subjects += pkg_superloop_correspondence_excluded_toml

subdir('packages/superloop-steward')
sync_outputs += pkg_superloop_steward_sync_outputs
rust_files += pkg_superloop_steward_rust
prose_files += pkg_superloop_steward_prose
declaration_files += pkg_superloop_steward_toml
install_inputs += pkg_superloop_steward_install
excluded_subjects += pkg_superloop_steward_excluded_rust
excluded_subjects += pkg_superloop_steward_excluded_prose
excluded_subjects += pkg_superloop_steward_excluded_toml

subdir('packages/superloop-node-status')
sync_outputs += pkg_superloop_node_status_sync_outputs
rust_files += pkg_superloop_node_status_rust
prose_files += pkg_superloop_node_status_prose
declaration_files += pkg_superloop_node_status_toml
install_inputs += pkg_superloop_node_status_install
excluded_subjects += pkg_superloop_node_status_excluded_rust
excluded_subjects += pkg_superloop_node_status_excluded_prose
excluded_subjects += pkg_superloop_node_status_excluded_toml

subdir('packages/superloop-claude-desktop')
sync_outputs += pkg_superloop_claude_desktop_sync_outputs
rust_files += pkg_superloop_claude_desktop_rust
prose_files += pkg_superloop_claude_desktop_prose
declaration_files += pkg_superloop_claude_desktop_toml
install_inputs += pkg_superloop_claude_desktop_install
excluded_subjects += pkg_superloop_claude_desktop_excluded_rust
excluded_subjects += pkg_superloop_claude_desktop_excluded_prose
excluded_subjects += pkg_superloop_claude_desktop_excluded_toml

subdir('packages/build-sync')
sync_outputs += pkg_build_sync_sync_outputs
rust_files += pkg_build_sync_rust
prose_files += pkg_build_sync_prose
declaration_files += pkg_build_sync_toml
install_inputs += pkg_build_sync_install
excluded_subjects += pkg_build_sync_excluded_rust
excluded_subjects += pkg_build_sync_excluded_prose
excluded_subjects += pkg_build_sync_excluded_toml

subdir('packages/superloop-chat-export')
sync_outputs += pkg_superloop_chat_export_sync_outputs
rust_files += pkg_superloop_chat_export_rust
prose_files += pkg_superloop_chat_export_prose
declaration_files += pkg_superloop_chat_export_toml
install_inputs += pkg_superloop_chat_export_install
excluded_subjects += pkg_superloop_chat_export_excluded_rust
excluded_subjects += pkg_superloop_chat_export_excluded_prose
excluded_subjects += pkg_superloop_chat_export_excluded_toml

subdir('packages/superloop-cli-common')
sync_outputs += pkg_superloop_cli_common_sync_outputs
rust_files += pkg_superloop_cli_common_rust
prose_files += pkg_superloop_cli_common_prose
declaration_files += pkg_superloop_cli_common_toml
install_inputs += pkg_superloop_cli_common_install
excluded_subjects += pkg_superloop_cli_common_excluded_rust
excluded_subjects += pkg_superloop_cli_common_excluded_prose
excluded_subjects += pkg_superloop_cli_common_excluded_toml

subdir('packages/superloop-byte-match')
subdir('packages/superloop-source-identity')
sync_outputs += pkg_superloop_byte_match_sync_outputs
rust_files += pkg_superloop_byte_match_rust
prose_files += pkg_superloop_byte_match_prose
declaration_files += pkg_superloop_byte_match_toml
install_inputs += pkg_superloop_byte_match_install
excluded_subjects += pkg_superloop_byte_match_excluded_rust
excluded_subjects += pkg_superloop_byte_match_excluded_prose
excluded_subjects += pkg_superloop_byte_match_excluded_toml

sync_outputs += pkg_superloop_source_identity_sync_outputs
rust_files += pkg_superloop_source_identity_rust
prose_files += pkg_superloop_source_identity_prose
declaration_files += pkg_superloop_source_identity_toml
install_inputs += pkg_superloop_source_identity_install
excluded_subjects += pkg_superloop_source_identity_excluded_rust
excluded_subjects += pkg_superloop_source_identity_excluded_prose
excluded_subjects += pkg_superloop_source_identity_excluded_toml

subdir('packages/superloop-file-publication')
sync_outputs += pkg_superloop_file_publication_sync_outputs
rust_files += pkg_superloop_file_publication_rust
prose_files += pkg_superloop_file_publication_prose
declaration_files += pkg_superloop_file_publication_toml
install_inputs += pkg_superloop_file_publication_install
excluded_subjects += pkg_superloop_file_publication_excluded_rust
excluded_subjects += pkg_superloop_file_publication_excluded_prose
excluded_subjects += pkg_superloop_file_publication_excluded_toml

subdir('packages/superloop-machine-output')
sync_outputs += pkg_superloop_machine_output_sync_outputs
rust_files += pkg_superloop_machine_output_rust
prose_files += pkg_superloop_machine_output_prose
declaration_files += pkg_superloop_machine_output_toml
install_inputs += pkg_superloop_machine_output_install
excluded_subjects += pkg_superloop_machine_output_excluded_rust
excluded_subjects += pkg_superloop_machine_output_excluded_prose
excluded_subjects += pkg_superloop_machine_output_excluded_toml
subdir('packages/superloop-publication-selection')
sync_outputs += pkg_superloop_publication_selection_sync_outputs
rust_files += pkg_superloop_publication_selection_rust
prose_files += pkg_superloop_publication_selection_prose
declaration_files += pkg_superloop_publication_selection_toml
install_inputs += pkg_superloop_publication_selection_install
excluded_subjects += pkg_superloop_publication_selection_excluded_rust
excluded_subjects += pkg_superloop_publication_selection_excluded_prose
excluded_subjects += pkg_superloop_publication_selection_excluded_toml

subdir('packages/superloop-test-support')
sync_outputs += pkg_superloop_test_support_sync_outputs
rust_files += pkg_superloop_test_support_rust
prose_files += pkg_superloop_test_support_prose
declaration_files += pkg_superloop_test_support_toml
install_inputs += pkg_superloop_test_support_install
excluded_subjects += pkg_superloop_test_support_excluded_rust
excluded_subjects += pkg_superloop_test_support_excluded_prose
excluded_subjects += pkg_superloop_test_support_excluded_toml

subdir('packages/superloop-execwrap')
sync_outputs += pkg_superloop_execwrap_sync_outputs
rust_files += pkg_superloop_execwrap_rust
prose_files += pkg_superloop_execwrap_prose
declaration_files += pkg_superloop_execwrap_toml
install_inputs += pkg_superloop_execwrap_install
excluded_subjects += pkg_superloop_execwrap_excluded_rust
excluded_subjects += pkg_superloop_execwrap_excluded_prose
excluded_subjects += pkg_superloop_execwrap_excluded_toml

subdir('packages/lane-gateway')
sync_outputs += pkg_lane_gateway_sync_outputs
rust_files += pkg_lane_gateway_rust
prose_files += pkg_lane_gateway_prose
declaration_files += pkg_lane_gateway_toml
install_inputs += pkg_lane_gateway_install
excluded_subjects += pkg_lane_gateway_excluded_rust
excluded_subjects += pkg_lane_gateway_excluded_prose
excluded_subjects += pkg_lane_gateway_excluded_toml

subdir('packages/superloop-claude-hook')
sync_outputs += pkg_superloop_claude_hook_sync_outputs
rust_files += pkg_superloop_claude_hook_rust
prose_files += pkg_superloop_claude_hook_prose
declaration_files += pkg_superloop_claude_hook_toml
install_inputs += pkg_superloop_claude_hook_install
excluded_subjects += pkg_superloop_claude_hook_excluded_rust
excluded_subjects += pkg_superloop_claude_hook_excluded_prose
excluded_subjects += pkg_superloop_claude_hook_excluded_toml

subdir('packages/superloop-antigravity-hook')
sync_outputs += pkg_superloop_antigravity_hook_sync_outputs
rust_files += pkg_superloop_antigravity_hook_rust
prose_files += pkg_superloop_antigravity_hook_prose
declaration_files += pkg_superloop_antigravity_hook_toml
install_inputs += pkg_superloop_antigravity_hook_install
excluded_subjects += pkg_superloop_antigravity_hook_excluded_rust
excluded_subjects += pkg_superloop_antigravity_hook_excluded_prose
excluded_subjects += pkg_superloop_antigravity_hook_excluded_toml

subdir('packages/execute-command')
sync_outputs += pkg_execute_command_sync_outputs
rust_files += pkg_execute_command_rust
prose_files += pkg_execute_command_prose
declaration_files += pkg_execute_command_toml
install_inputs += pkg_execute_command_install
excluded_subjects += pkg_execute_command_excluded_rust
excluded_subjects += pkg_execute_command_excluded_prose
excluded_subjects += pkg_execute_command_excluded_toml

subdir('packages/request-core')
sync_outputs += pkg_request_core_sync_outputs
rust_files += pkg_request_core_rust
prose_files += pkg_request_core_prose
declaration_files += pkg_request_core_toml
install_inputs += pkg_request_core_install
excluded_subjects += pkg_request_core_excluded_rust
excluded_subjects += pkg_request_core_excluded_prose
excluded_subjects += pkg_request_core_excluded_toml

subdir('packages/session-core')
sync_outputs += pkg_session_core_sync_outputs
rust_files += pkg_session_core_rust
prose_files += pkg_session_core_prose
declaration_files += pkg_session_core_toml
install_inputs += pkg_session_core_install
excluded_subjects += pkg_session_core_excluded_rust
excluded_subjects += pkg_session_core_excluded_prose
excluded_subjects += pkg_session_core_excluded_toml

subdir('packages/lane-lifecycle')
sync_outputs += pkg_lane_lifecycle_sync_outputs
rust_files += pkg_lane_lifecycle_rust
prose_files += pkg_lane_lifecycle_prose
declaration_files += pkg_lane_lifecycle_toml
install_inputs += pkg_lane_lifecycle_install
excluded_subjects += pkg_lane_lifecycle_excluded_rust
excluded_subjects += pkg_lane_lifecycle_excluded_prose
excluded_subjects += pkg_lane_lifecycle_excluded_toml

subdir('packages/superloop-gate-submit')
sync_outputs += pkg_superloop_gate_submit_sync_outputs
rust_files += pkg_superloop_gate_submit_rust
prose_files += pkg_superloop_gate_submit_prose
declaration_files += pkg_superloop_gate_submit_toml
install_inputs += pkg_superloop_gate_submit_install
excluded_subjects += pkg_superloop_gate_submit_excluded_rust
excluded_subjects += pkg_superloop_gate_submit_excluded_prose
excluded_subjects += pkg_superloop_gate_submit_excluded_toml

subdir('packages/superloop-capture-admit')
subdir('packages/superloop-credential-custody')
sync_outputs += pkg_superloop_capture_admit_sync_outputs
sync_outputs += pkg_superloop_credential_custody_sync_outputs
rust_files += pkg_superloop_capture_admit_rust
rust_files += pkg_superloop_credential_custody_rust
prose_files += pkg_superloop_capture_admit_prose
prose_files += pkg_superloop_credential_custody_prose
declaration_files += pkg_superloop_capture_admit_toml
declaration_files += pkg_superloop_credential_custody_toml
install_inputs += pkg_superloop_capture_admit_install
install_inputs += pkg_superloop_credential_custody_install
excluded_subjects += pkg_superloop_capture_admit_excluded_rust
excluded_subjects += pkg_superloop_credential_custody_excluded_rust
excluded_subjects += pkg_superloop_capture_admit_excluded_prose
excluded_subjects += pkg_superloop_credential_custody_excluded_prose
excluded_subjects += pkg_superloop_capture_admit_excluded_toml
excluded_subjects += pkg_superloop_credential_custody_excluded_toml

subdir('packages/loop-home')
sync_outputs += pkg_loop_home_sync_outputs
rust_files += pkg_loop_home_rust
prose_files += pkg_loop_home_prose
declaration_files += pkg_loop_home_toml
install_inputs += pkg_loop_home_install
excluded_subjects += pkg_loop_home_excluded_rust
excluded_subjects += pkg_loop_home_excluded_prose
excluded_subjects += pkg_loop_home_excluded_toml

subdir('packages/superloop')
sync_outputs += pkg_superloop_sync_outputs
rust_files += pkg_superloop_rust
prose_files += pkg_superloop_prose
declaration_files += pkg_superloop_toml
install_inputs += pkg_superloop_install
excluded_subjects += pkg_superloop_excluded_rust
excluded_subjects += pkg_superloop_excluded_prose
excluded_subjects += pkg_superloop_excluded_toml

subdir('packages/permission-triage')
sync_outputs += pkg_permission_triage_sync_outputs
rust_files += pkg_permission_triage_rust
prose_files += pkg_permission_triage_prose
declaration_files += pkg_permission_triage_toml
install_inputs += pkg_permission_triage_install
excluded_subjects += pkg_permission_triage_excluded_rust
excluded_subjects += pkg_permission_triage_excluded_prose
excluded_subjects += pkg_permission_triage_excluded_toml

subdir('packages/superloop-pack')
sync_outputs += pkg_superloop_pack_sync_outputs
rust_files += pkg_superloop_pack_rust
prose_files += pkg_superloop_pack_prose
declaration_files += pkg_superloop_pack_toml
install_inputs += pkg_superloop_pack_install
excluded_subjects += pkg_superloop_pack_excluded_rust
excluded_subjects += pkg_superloop_pack_excluded_prose
excluded_subjects += pkg_superloop_pack_excluded_toml

subdir('packages/superloop-install')
sync_outputs += pkg_superloop_install_sync_outputs
rust_files += pkg_superloop_install_rust
prose_files += pkg_superloop_install_prose
declaration_files += pkg_superloop_install_toml
install_inputs += pkg_superloop_install_install
excluded_subjects += pkg_superloop_install_excluded_rust
excluded_subjects += pkg_superloop_install_excluded_prose
excluded_subjects += pkg_superloop_install_excluded_toml

subdir('packages/superloop-run-report')
sync_outputs += pkg_superloop_run_report_sync_outputs
rust_files += pkg_superloop_run_report_rust
prose_files += pkg_superloop_run_report_prose
declaration_files += pkg_superloop_run_report_toml
install_inputs += pkg_superloop_run_report_install
excluded_subjects += pkg_superloop_run_report_excluded_rust
excluded_subjects += pkg_superloop_run_report_excluded_prose
excluded_subjects += pkg_superloop_run_report_excluded_toml

subdir('packages/superloop-runtime')
sync_outputs += pkg_superloop_runtime_sync_outputs
rust_files += pkg_superloop_runtime_rust
prose_files += pkg_superloop_runtime_prose
declaration_files += pkg_superloop_runtime_toml
install_inputs += pkg_superloop_runtime_install
excluded_subjects += pkg_superloop_runtime_excluded_rust
excluded_subjects += pkg_superloop_runtime_excluded_prose
excluded_subjects += pkg_superloop_runtime_excluded_toml

subdir('packages/run-worker')
sync_outputs += pkg_run_worker_sync_outputs
rust_files += pkg_run_worker_rust
prose_files += pkg_run_worker_prose
declaration_files += pkg_run_worker_toml
install_inputs += pkg_run_worker_install
excluded_subjects += pkg_run_worker_excluded_rust
excluded_subjects += pkg_run_worker_excluded_prose
excluded_subjects += pkg_run_worker_excluded_toml

subdir('packages/staff-provision')
sync_outputs += pkg_staff_provision_sync_outputs
rust_files += pkg_staff_provision_rust
prose_files += pkg_staff_provision_prose
declaration_files += pkg_staff_provision_toml
install_inputs += pkg_staff_provision_install
excluded_subjects += pkg_staff_provision_excluded_rust
excluded_subjects += pkg_staff_provision_excluded_prose
excluded_subjects += pkg_staff_provision_excluded_toml

subdir('packages/superloop-lane')
sync_outputs += pkg_superloop_lane_sync_outputs
rust_files += pkg_superloop_lane_rust
prose_files += pkg_superloop_lane_prose
declaration_files += pkg_superloop_lane_toml
install_inputs += pkg_superloop_lane_install
install_inputs += pkg_superloop_lane_probe
excluded_subjects += pkg_superloop_lane_excluded_rust
excluded_subjects += pkg_superloop_lane_excluded_prose
excluded_subjects += pkg_superloop_lane_excluded_toml

declared_files = prose_files + rust_files + declaration_files + install_inputs + workspace_builder

package_documents = []
foreach document : prose_files
  relative = fs.relative_to(document, meson.project_source_root())
  if relative.startswith('packages/') and relative != 'packages/README.md'
    package_documents += document
  endif
endforeach

declared_paths = []
foreach subject : declared_files
  declared_paths += fs.relative_to(subject, meson.project_source_root())
endforeach
excluded_paths = []
foreach subject : excluded_subjects
  excluded_paths += fs.relative_to(subject, meson.project_source_root())
endforeach
declared_configuration = configuration_data()
declared_configuration.set('PATHS', '\n'.join(declared_paths))
excluded_configuration = configuration_data()
excluded_configuration.set('PATHS', '\n'.join(excluded_paths))
declared_list = configure_file(input: 'tests/meson-paths.in', output: 'declared-paths.txt', configuration: declared_configuration)
excluded_list = configure_file(input: 'tests/meson-paths.in', output: 'excluded-paths.txt', configuration: excluded_configuration)

linter_check = custom_target(
  'linter-check',
  input: prose_files + rust_files + declaration_files + install_inputs,
  output: ['linter-check.stamp', 'linter-check.json'],
  command: [pinned_linter, 'check', '--root', meson.project_source_root(), '--write-report', '@OUTPUT1@', '--write-stamp', '@OUTPUT0@'],
  build_by_default: true,
)
linter_project = custom_target(
  'linter-project',
  input: rust_files + package_documents + declaration_files,
  output: ['linter-project.stamp', 'linter-project.json'],
  command: [pinned_linter, 'project', '--root', meson.project_source_root(), '--write-report', '@OUTPUT1@', '--write-stamp', '@OUTPUT0@'],
  build_by_default: true,
)
linter_fmt = custom_target(
  'linter-fmt',
  input: prose_files,
  output: ['linter-fmt.stamp', 'linter-fmt.json'],
  command: [pinned_linter, 'fmt', '--check'] + prose_files + ['--write-report', '@OUTPUT1@', '--write-stamp', '@OUTPUT0@'],
  build_by_default: true,
)
meson_census = custom_target(
  'census',
  input: [declared_list, excluded_list],
  output: ['census.stamp', 'census.json'],
  command: [pinned_linter, 'census', '--root', meson.project_source_root(), '--declared', declared_list, '--excluded', excluded_list, '--pattern', excluded_pattern, '--write-report', '@OUTPUT1@', '--write-stamp', '@OUTPUT0@'],
  build_always_stale: true,
  build_by_default: true,
)

run_target('linter-project-write', command: [pinned_linter, 'project', '--root', meson.project_source_root(), '--write'])
run_target('linter-fmt-write', command: [pinned_linter, 'fmt'] + prose_files)

foreach name, stamp : {'linter-check': linter_check, 'linter-project': linter_project, 'linter-fmt': linter_fmt, 'census': meson_census}
  # These bounds end hangs rather than deciding a check under gate load.
  # Parallel work can exceed the observed 40.6-second check wall.
  test(name, find_program('env'), args: [workspace_sync, '--probe', stamp[0]], depends: [stamp, workspace_build], suite: 'lint', workdir: meson.project_source_root(), timeout: 1800)
endforeach

syntax_scripts = harnesses + infra_shell_scripts
test('slow-route-transfer', cargo,
  args: ['test', '--profile', 'gate', '--locked', '-p', 'superloop-lane', '--lib', 'door::transport::tests::route_tests::door_upload_large_mirror_through_route', '--', '--ignored', '--exact'],
  suite: 'slow', workdir: meson.project_source_root(), timeout: 1800)

foreach script : syntax_scripts
  relative = fs.relative_to(script, meson.project_source_root())
  test('syntax-' + relative.replace('/', '-').replace('.', '-'), bash, args: ['-n', script], suite: 'lint', timeout: 120)
endforeach

server_kit_test_env = [
  'SIGNIN_TEST_BINARY=' + pkg_superloop_lane_sync_superloop_lane[0].full_path(),
  'SUPERLOOP_TEST_BINARY=' + pkg_superloop_sync_superloop[0].full_path(),
  'RUNTIME_TEST_BINARY=' + pkg_superloop_runtime_sync_superloop_runtime[0].full_path(),
  'STEWARD_TEST_EXPORTER=' + meson.project_build_root() / 'versioned-infra-steward-transcript-export',
  'STEWARD_TEST_RUNNER=' + meson.project_build_root() / 'versioned-infra-steward-steward-runner',
  'GATEWAY_RUNNER_TEST_BINARY=' + meson.project_build_root() / 'versioned-libexec-gateway-runner',
  'STEWARD_TEST_APPEND=' + meson.project_build_root() / 'versioned-infra-steward-steward-spool-append',
  'STEWARD_TEST_SERVICE=' + meson.project_build_root() / 'superloop-steward.service',
  'STEWARD_TEST_TIMER=' + meson.project_build_root() / 'superloop-steward.timer',
  'CORRESPONDENCE_TEST_SCAN=' + meson.project_build_root() / 'versioned-infra-correspondence-watch-correspondence-scan',
  'TARGET_CLEAN_TEST_BINARY=' + meson.project_build_root() / 'versioned-infra-cargo-clean-target-clean',
  'SERVER_KIT_PRIVATE_DIR=' + get_option('prefix') / get_option('libexecdir') / 'superloop',
]

foreach script : harness_runs
  relative = fs.relative_to(script, meson.project_source_root())
  test('release-harness-' + relative.replace('/', '-').replace('.', '-'), bash,
    args: [script], env: server_kit_test_env + ['CORRESPONDENCE_TEST_BINARY=' + pkg_superloop_correspondence_sync[0].full_path(), 'STEWARD_TEST_BINARY=' + pkg_superloop_steward_sync[0].full_path()], depends: [pkg_superloop_correspondence_sync, pkg_superloop_steward_sync, pkg_superloop_runtime_sync_superloop_runtime, pkg_superloop_sync_superloop, pkg_superloop_lane_sync_superloop_lane], suite: 'release', workdir: meson.project_source_root(), timeout: 900)
endforeach

test('release-linter-check', pinned_linter, args: ['check', '--root', meson.project_source_root()], suite: 'release', timeout: 900)
test('release-python-docstring-carrier', python,
  args: ['-I', '-B', '-m', 'unittest', 'discover', '-s', meson.project_source_root() / 'ci', '-p', 'test_docstring_carrier.py'],
  suite: 'release', timeout: 900)
test('release-census', pinned_linter, args: ['census', '--root', meson.project_source_root(), '--declared', declared_list, '--excluded', excluded_list, '--pattern', excluded_pattern], suite: 'release', timeout: 900)
# Installed identity is the key; distinct private and hook destinations may share a basename.
rust_version_roster = {
  'bin/superloop-runtime': 'packages/superloop-runtime/superloop-runtime',
  'libexec/build-sync': 'packages/build-sync/build-sync',
  'bin/superloop-chat-export': 'packages/superloop-chat-export/superloop-chat-export',
  'libexec/gateway-service': 'packages/lane-gateway/gateway-service',
  'bin/superloop-capture-admit': 'packages/superloop-capture-admit/superloop-capture-admit',
  'build/credential-fixture': 'packages/superloop-credential-custody/credential-fixture',
  'bin/superloop-credential-custody': 'packages/superloop-credential-custody/superloop-credential-custody',
  'bin/superloop-gate-submit': 'packages/superloop-gate-submit/superloop-gate-submit',
  'bin/superloop': 'packages/superloop/superloop',
  'bin/superloop-mail': 'packages/superloop/superloop-mail',
  'libexec/permission-triage-assemble': 'packages/permission-triage/permission-triage-assemble',
  'libexec/permission-triage-topology': 'packages/permission-triage/permission-triage-topology',
  'libexec/permission-triage-hook': 'packages/permission-triage/permission-triage-hook',
  'libexec/requests-helper': 'packages/permission-triage/requests-helper',
  'bin/superloop-pack': 'packages/superloop-pack/superloop-pack',
  'bin/superloop-install': 'packages/superloop-install/superloop-install',
  'build/superloop-run-report': 'packages/superloop-run-report/superloop-run-report',
  'libexec/worker-run': 'packages/run-worker/worker-run',
  'libexec/account': 'packages/staff-provision/account',
  'bin/superloop-claude-desktop': 'packages/superloop-claude-desktop/superloop-claude-desktop',
  'libexec/superloop-claude-hook': 'packages/superloop-claude-hook/superloop-claude-hook',
  'libexec/superloop-antigravity-hook': 'packages/superloop-antigravity-hook/superloop-antigravity-hook',
  'bin/superloop-correspondence': 'packages/superloop-correspondence/superloop-correspondence',
  'bin/superloop-lane': 'packages/superloop-lane/superloop-lane',
  'libexec/vendor-proxy': 'packages/superloop-lane/vendor-proxy',
  'libexec/door-ssh': 'packages/superloop-lane/door-ssh',
  'libexec/door-service': 'packages/superloop-lane/door-service',
  'libexec/superloop-lane-node-exec': 'packages/superloop-lane/superloop-lane-node-exec',
  'bin/superloop-node-status': 'packages/superloop-node-status/superloop-node-status',
  'bin/superloop-steward': 'packages/superloop-steward/superloop-steward',
}
assert(rust_version_roster.keys().length() == sync_outputs.length(), 'version roster must cover every synced Rust program')
version_seen = []
foreach identity, path : rust_version_roster
  matched = false
  foreach synced : sync_outputs
    binary = synced[0]
    if fs.relative_to(binary.full_path(), meson.project_build_root()) == path
      assert(not matched and not version_seen.contains(path), 'duplicate version roster output: ' + path)
      matched = true
      version_seen += path
      package_manifest = meson.project_source_root() / fs.parent(path) / 'Cargo.toml'
      version_args = [version_smoke_checker[0], '--manifest', package_manifest, '--installed-name', fs.name(identity), '--binary', binary, '--record', synced[1], '--record-commit', tools_source_commit, '--repository', meson.project_name()]
      if identity == 'bin/superloop-lane'
        version_args += ['--commit', lane_source_commit]
      endif
      test('version-' + identity.replace('/', '-'), python, args: version_args, depends: synced, suite: 'release', timeout: 900)
    endif
  endforeach
  assert(matched, 'version roster names an absent output: ' + path)
endforeach

server_kit_programs = {
  'infra/steward/transcript-export': 'server-steward',
  'infra/steward/steward-runner': 'server-steward',
  'infra/steward/steward-spool-append': 'server-steward',
  'infra/correspondence-watch/correspondence-scan': 'server-correspondence',
  'infra/cargo-clean/target-clean': 'server-target-clean',
}

steward_projects_root = get_option('steward_projects_root')
assert(not get_option('server_kits') or steward_projects_root != '', 'server_kits requires -Dsteward_projects_root=PATH')
if steward_projects_root != ''
  assert(steward_projects_root.startswith('/') and steward_projects_root != '/', 'steward_projects_root must be an absolute projects directory, not /')
  assert(not steward_projects_root.contains('\n') and not steward_projects_root.contains('\r'), 'steward_projects_root must be a single line')
endif
# Escape the configured path for the exporter's double-quoted shell literal.
steward_projects_root_shell = steward_projects_root.replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$').replace('`', '\\`')

# Shell-only groups own the explicit version here; Rust groups read their manifest.
script_version_roster = {
  'libexec/gateway-runner': ['packages/lane-gateway/Cargo.toml', '', 'lane-gateway'],
  'infra/steward/transcript-export': ['packages/superloop-steward/Cargo.toml', '', 'steward'],
  'infra/cargo-clean/target-clean': ['', '0.1.0', 'cargo-clean'],
  'infra/correspondence-watch/correspondence-scan': ['packages/superloop-correspondence/Cargo.toml', '', 'correspondence'],
  'infra/steward/steward-runner': ['packages/superloop-steward/Cargo.toml', '', 'steward'],
  'infra/steward/steward-spool-append': ['packages/superloop-steward/Cargo.toml', '', 'steward'],
  'infra/gate/run-slot.sh': ['', '0.1.0', 'gate-slot'],
}
script_sources = {'libexec/gateway-runner': 'packages/lane-gateway/gateway-runner'}
foreach identity, authority : script_version_roster
  source = script_sources.get(identity, identity)
  script_version = authority[1]
  if authority[0] != ''
    script_version = run_command(python, '-c', 'import sys,tomllib; v=tomllib.load(open(sys.argv[1], "rb"))["package"]["version"]; print(tomllib.load(open(sys.argv[2], "rb"))["workspace"]["package"]["version"] if v == {"workspace": True} else v)', files(authority[0]), root_manifest, check: true).stdout().strip()
  endif
  config = configuration_data()
  config.set('VERSION', script_version)
  config.set('STEWARD_PROJECTS_ROOT', steward_projects_root_shell)
  config.set('CHARTER_FILE', get_option('prefix') / get_option('sysconfdir') / 'steward' / 'charter.md')
  config.set('PRIVATE_DIR', get_option('prefix') / get_option('libexecdir') / 'superloop')
  output_name = 'versioned-' + identity.replace('/', '-')
  program = configure_file(input: source, output: output_name, configuration: config)
  record = custom_target('record-' + output_name,
    input: program, output: output_name + '.build.json',
    command: [pkg_build_sync_sync_build_sync[0], build_identity_args, '--domain', domain, '--record', '@INPUT@', '--producer', meson_program.full_path()],
    depends: pkg_build_sync_sync_build_sync, build_by_default: true,
    install: source == 'packages/lane-gateway/gateway-runner' or (get_option('server_kits') and source in server_kit_programs),
    install_dir: get_option('datadir') / 'superloop' / 'build-records',
    install_tag: server_kit_programs.get(source, 'runtime'))
  if source == 'packages/lane-gateway/gateway-runner' or (get_option('server_kits') and source in server_kit_programs)
    install_data(program, install_dir: get_option('libexecdir') / 'superloop',
      rename: fs.name(source), install_mode: 'rwxr-xr-x', install_tag: server_kit_programs.get(source, 'runtime'))
  endif
  test('version-' + source.replace('/', '-'), python,
    args: [version_smoke_checker[0], '--binary', program, '--installed-name', fs.name(source), '--expected-version', script_version, '--release-group', authority[2], '--record', record, '--record-commit', tools_source_commit, '--repository', meson.project_name()],
    depends: record, suite: 'release', timeout: 900)
endforeach

server_kit_units = {
  'infra/steward/superloop-steward.service': 'server-steward',
  'infra/steward/superloop-steward.timer': 'server-steward',
  'infra/correspondence-watch/superloop-correspondence-scan.service': 'server-correspondence',
  'infra/correspondence-watch/superloop-correspondence-scan.timer': 'server-correspondence',
  'infra/cargo-clean/superloop-target-clean@.service': 'server-target-clean',
  'infra/cargo-clean/superloop-target-clean@.timer': 'server-target-clean',
}
kit_configuration = configuration_data()
kit_configuration.set('PRIVATE_DIR', get_option('prefix') / get_option('libexecdir') / 'superloop')
foreach source, tag : server_kit_units
  configure_file(input: source, output: fs.name(source), configuration: kit_configuration,
    install: get_option('server_kits'), install_dir: get_option('system_unitdir'), install_tag: tag)
endforeach

if get_option('server_kits')
  install_data('infra/steward/charter.md', install_dir: get_option('sysconfdir') / 'steward', install_tag: 'server-steward')
endif

codex_publish_config = configuration_data()
codex_publish_config.set('BINDIR', get_option('prefix') / get_option('bindir'))
configure_file(input: 'infra/codex-publish/superloop-codex-publish@.service.in',
  output: 'superloop-codex-publish@.service', configuration: codex_publish_config,
  install: true, install_dir: get_option('datadir') / 'superloop-tools' / 'systemd' / 'user', install_tag: 'runtime')
configure_file(input: 'infra/codex-publish/superloop-codex-publish-notice@.service.in',
  output: 'superloop-codex-publish-notice@.service', configuration: codex_publish_config,
  install: true, install_dir: get_option('datadir') / 'superloop-tools' / 'systemd' / 'user', install_tag: 'runtime')
install_data('infra/codex-publish/superloop-codex-publish@.timer',
  install_dir: get_option('datadir') / 'superloop-tools' / 'systemd' / 'user', install_tag: 'runtime')

# Staging targets share one workspace build and retain the declared installed names.
alias_target('binary-syncs', sync_outputs)

test('cargo-fmt', cargo_fmt, args: ['--all', '--check'], suite: 'cargo', workdir: meson.project_source_root(), timeout: 900, is_parallel: false)
test('cargo-clippy', cargo, args: ['clippy', '--workspace', '--all-targets', '--locked', '--', '-D', 'warnings'], suite: 'cargo', workdir: meson.project_source_root(), timeout: 3600, is_parallel: false)
test('cargo-test', cargo, args: ['test', '--profile', 'gate', '--workspace', '--locked', '--no-fail-fast'], env: {'SUPERLOOP_TEST_BINARY': pkg_superloop_sync_superloop[0].full_path(), 'SUPERLOOP_TEST_CLAUDE_HOOK': pkg_superloop_claude_hook_sync_adapter[0].full_path(), 'SUPERLOOP_TEST_ANTIGRAVITY_HOOK': pkg_superloop_antigravity_hook_sync_adapter[0].full_path(), 'RUNTIME_TEST_BINARY': pkg_superloop_runtime_sync_superloop_runtime[0].full_path(), 'STEWARD_TEST_EXPORTER': meson.project_build_root() / 'versioned-infra-steward-transcript-export', 'PUBLIC_PACK_TEST_LINTER': pinned_linter.full_path(), 'SUPERLOOP_TEST_REQUESTS_HELPER': pkg_permission_triage_sync_requests[0].full_path()}, depends: [pkg_permission_triage_sync_requests, pkg_superloop_sync_superloop, pkg_superloop_claude_hook_sync_adapter, pkg_superloop_antigravity_hook_sync_adapter, pkg_superloop_runtime_sync_superloop_runtime, pkg_superloop_lane_sync_superloop_lane], suite: 'cargo', workdir: meson.project_source_root(), timeout: 7200, is_parallel: false)

dependency_ledger += ['''
{"kind":"installation","route":"native","source":"source:docs/shared/CONTRIBUTING.md","destination":"@datadir@/superloop-tools/docs/shared/CONTRIBUTING.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/spec/worker-contracts.md","destination":"@datadir@/superloop-tools/docs/spec/worker-contracts.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/spec/command-contracts.md","destination":"@datadir@/superloop-tools/docs/spec/command-contracts.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/spec/build-contracts.md","destination":"@datadir@/superloop-tools/docs/spec/build-contracts.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/spec/executable-contracts.md","destination":"@datadir@/superloop-tools/docs/spec/executable-contracts.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/spec/collection-journal.md","destination":"@datadir@/superloop-tools/docs/spec/collection-journal.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/spec/request-store-concurrency.md","destination":"@datadir@/superloop-tools/docs/spec/request-store-concurrency.md","owner":"TOOLS"}
{"kind":"installation-inputs","owner":"TOOLS","maps":[],"document_roots":["docs/spec"]}
{"kind":"admission","name":"clap","reason":"Typed argument grammar and help","owner":"SUPERLOOPCLICOMMON"}
{"kind":"admission","name":"libc","reason":"Unix descriptors and identities","owner":"LOOPHOME"}
{"kind":"admission","name":"minijinja","reason":"Embedded export templates","owner":"SUPERLOOPCHATEXPORT"}
{"kind":"admission","name":"nix","reason":"Unix process and namespace operations","owner":"LOOPHOME"}
{"kind":"admission","name":"petgraph","reason":"Hook state graphs and linter graph analysis","owner":"ORCHESTRATORHOOK"}
{"kind":"admission","name":"proc-macro2","reason":"Finds Rust files included from another package","owner":"BUILDSYNC"}
{"kind":"admission","name":"pulldown-cmark","reason":"Markdown event parsing for transcript export","owner":"SUPERLOOPCHATEXPORT"}
{"kind":"admission","name":"superloop-lint","reason":"Repository declaration assertions use the selected external linter library","owner":"BUILDSYNC"}
{"kind":"admission","name":"superloop-publication-profile","reason":"Pack and census consume the selected publication profile implementation","owner":"SUPERLOOPPACK"}
{"kind":"admission","name":"redb","reason":"Checked addressed private request storage; registry licence MIT OR Apache-2.0","owner":"REQUESTCORE","license":"MIT OR Apache-2.0"}
{"kind":"admission","name":"serde","reason":"Typed interchange","owner":"SUPERLOOPCLICOMMON"}
{"kind":"admission","name":"serde_json","reason":"JSON reports","owner":"SUPERLOOPCLICOMMON"}
{"kind":"admission","name":"sha2","reason":"Content identity and provenance","owner":"BUILDSYNC"}
{"kind":"admission","name":"tempfile","reason":"Bounded staging and isolated fixtures","owner":"SUPERLOOPCLICOMMON"}
{"kind":"admission","name":"textwrap","reason":"Wrapper presentation","owner":"SUPERLOOPEXECWRAP"}
{"kind":"admission","name":"thiserror","reason":"Typed library errors","owner":"SUPERLOOPFILEPUBLICATION"}
{"kind":"admission","name":"toml","reason":"Configuration decoding","owner":"LOOPHOME"}
{"kind":"admission","name":"toml_edit","reason":"Preserve positions while validating worker settings","owner":"LOOPHOME"}
{"kind":"admission","name":"tracing","reason":"Structured diagnostics","owner":"SUPERLOOPCLICOMMON"}
{"kind":"admission","name":"tracing-subscriber","reason":"Diagnostic filtering","owner":"SUPERLOOPCLICOMMON"}
{"kind":"admission","name":"url","reason":"URL argument validation","owner":"SUPERLOOPCLICOMMON"}
{"kind":"source","source":"git+https://github.com/coraxloop/superloop-lint"}
{"kind":"source","source":"git+https://github.com/coraxloop/superloop-tools-shared"}
{"kind":"source","source":"registry+https://github.com/rust-lang/crates.io-index"}
{"kind":"program","identity":"infra/cargo-clean/target-clean","source":"infra/cargo-clean/target-clean","output":"versioned-infra-cargo-clean-target-clean","package":"cargo-clean","version_authority":"meson.build:script_version_roster","release_group":"cargo-clean","form":"shell","installation_class":"infra"}
{"kind":"program","identity":"infra/gate/run-slot.sh","source":"infra/gate/run-slot.sh","output":"versioned-infra-gate-run-slot.sh","package":"gate-slot","version_authority":"meson.build:script_version_roster","release_group":"gate-slot","form":"shell","installation_class":"infra"}
{"kind":"installation","route":"native","source":"build:packages/superloop-chat-export/superloop-chat-export","destination":"@bindir@/superloop-chat-export","owner":"superloop-chat-export"}
{"kind":"installation","route":"native","source":"build:packages/superloop-chat-export/superloop-chat-export.build.json","destination":"@datadir@/superloop/build-records/superloop-chat-export.build.json","owner":"superloop-chat-export"}
{"kind":"installation","route":"native","source":"build:packages/superloop-gate-submit/superloop-gate-submit","destination":"@bindir@/superloop-gate-submit","owner":"superloop-gate-submit"}
{"kind":"installation","route":"native","source":"build:packages/superloop-gate-submit/superloop-gate-submit.build.json","destination":"@datadir@/superloop/build-records/superloop-gate-submit.build.json","owner":"superloop-gate-submit"}
{"kind":"installation","route":"native","source":"build:packages/superloop-correspondence/superloop-correspondence","destination":"@bindir@/superloop-correspondence","owner":"superloop-correspondence"}
{"kind":"installation","route":"native","source":"build:packages/superloop-correspondence/superloop-correspondence.build.json","destination":"@datadir@/superloop/build-records/superloop-correspondence.build.json","owner":"superloop-correspondence"}
{"kind":"installation","route":"native","source":"build:packages/superloop-steward/superloop-steward","destination":"@bindir@/superloop-steward","owner":"superloop-steward"}
{"kind":"installation","route":"native","source":"build:packages/superloop-steward/superloop-steward.build.json","destination":"@datadir@/superloop/build-records/superloop-steward.build.json","owner":"superloop-steward"}
{"kind":"installation","route":"native","source":"build:packages/superloop-node-status/superloop-node-status","destination":"@bindir@/superloop-node-status","owner":"superloop-node-status"}
{"kind":"installation","route":"native","source":"build:packages/superloop-node-status/superloop-node-status.build.json","destination":"@datadir@/superloop/build-records/superloop-node-status.build.json","owner":"superloop-node-status"}
{"kind":"installation","route":"native","source":"source:packages/superloop-node-status/data/superloop-node-storage.service.in","destination":"@datadir@/superloop/node-status/superloop-node-storage.service.in","owner":"superloop-node-status"}
{"kind":"installation","route":"native","source":"source:packages/superloop-node-status/data/superloop-node-storage.timer.in","destination":"@datadir@/superloop/node-status/superloop-node-storage.timer.in","owner":"superloop-node-status"}
{"kind":"installation","route":"native","source":"build:packages/superloop-claude-desktop/superloop-claude-desktop","destination":"@bindir@/superloop-claude-desktop","owner":"superloop-claude-desktop"}
{"kind":"installation","route":"native","source":"build:packages/superloop-claude-desktop/superloop-claude-desktop.build.json","destination":"@datadir@/superloop/build-records/superloop-claude-desktop.build.json","owner":"superloop-claude-desktop"}
{"kind":"installation","route":"native","source":"build:packages/superloop-claude-hook/superloop-claude-hook","destination":"@libexecdir@/superloop/hooks/superloop-claude-hook","owner":"superloop-claude-hook"}
{"kind":"installation","route":"native","source":"build:packages/permission-triage/permission-triage-hook","destination":"@libexecdir@/superloop/hooks/permission-triage-hook","owner":"permission-triage"}
{"kind":"installation","route":"native","source":"build:packages/permission-triage/requests-helper","destination":"@libexecdir@/superloop/requests-helper","owner":"permission-triage"}
{"kind":"installation","route":"native","source":"build:packages/superloop-lane/vendor-proxy","destination":"@libexecdir@/superloop/vendor-proxy","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:packages/superloop-lane/door-ssh","destination":"@libexecdir@/superloop/door-ssh","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:packages/superloop-lane/door-service","destination":"@libexecdir@/superloop/door-service","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:packages/superloop-lane/superloop-lane-node-exec","destination":"@libexecdir@/superloop/superloop-lane-node-exec","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"source:packages/superloop-lane/data/Containerfile","destination":"@datadir@/superloop/lane/Containerfile","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"source:packages/superloop-lane/data/box-init","destination":"@datadir@/superloop/lane/box-init","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"source:packages/superloop-lane/data/claude-settings.json","destination":"@datadir@/superloop/lane/claude-settings.json","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"source:packages/superloop-lane/data/vendor-proxy.service.in","destination":"@datadir@/superloop/lane/vendor-proxy.service.in","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"source:packages/superloop-lane/data/worker.service.in","destination":"@datadir@/superloop/lane/worker.service.in","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"source:packages/superloop-lane/data/codex-config.toml","destination":"@datadir@/superloop/lane/codex-config.toml","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"source:packages/superloop-lane/data/worker-AGENTS.md","destination":"@datadir@/superloop/lane/worker-AGENTS.md","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:packages/superloop-claude-hook/superloop-claude-hook.build.json","destination":"@datadir@/superloop/build-records/superloop-claude-hook.build.json","owner":"superloop-claude-hook"}
{"kind":"installation","route":"native","source":"build:packages/permission-triage/permission-triage-hook.build.json","destination":"@datadir@/superloop/build-records/permission-triage-hook.build.json","owner":"permission-triage"}
{"kind":"installation","route":"native","source":"build:packages/permission-triage/requests-helper.build.json","destination":"@datadir@/superloop/build-records/requests-helper.build.json","owner":"permission-triage"}
{"kind":"installation","route":"native","source":"build:packages/superloop-lane/vendor-proxy.build.json","destination":"@datadir@/superloop/build-records/vendor-proxy.build.json","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:packages/superloop-lane/door-ssh.build.json","destination":"@datadir@/superloop/build-records/door-ssh.build.json","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:packages/superloop-lane/door-service.build.json","destination":"@datadir@/superloop/build-records/door-service.build.json","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:packages/superloop-lane/superloop-lane-node-exec.build.json","destination":"@datadir@/superloop/build-records/superloop-lane-node-exec.build.json","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:packages/superloop-lane/superloop-lane","destination":"@bindir@/superloop-lane","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:packages/superloop-lane/superloop-lane.build.json","destination":"@datadir@/superloop/build-records/superloop-lane.build.json","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:packages/superloop-install/superloop-install","destination":"@bindir@/superloop-install","owner":"superloop-install"}
{"kind":"installation","route":"native","source":"build:packages/superloop-install/superloop-install.build.json","destination":"@datadir@/superloop/build-records/superloop-install.build.json","owner":"superloop-install"}
{"kind":"installation","route":"native","source":"build:packages/superloop-pack/superloop-pack","destination":"@bindir@/superloop-pack","owner":"superloop-pack"}
{"kind":"installation","route":"native","source":"build:packages/superloop-pack/superloop-pack.build.json","destination":"@datadir@/superloop/build-records/superloop-pack.build.json","owner":"superloop-pack"}
{"kind":"installation","route":"native","source":"build:packages/build-sync/build-sync","destination":"@libexecdir@/superloop/build-sync","owner":"build-sync"}
{"kind":"installation","route":"native","source":"build:packages/build-sync/build-sync.build.json","destination":"@datadir@/superloop/build-records/build-sync.build.json","owner":"build-sync"}
{"kind":"installation","route":"native","source":"build:packages/permission-triage/permission-triage-topology","destination":"@libexecdir@/superloop/permission-triage-topology","owner":"permission-triage"}
{"kind":"installation","route":"native","source":"build:packages/permission-triage/permission-triage-topology.build.json","destination":"@datadir@/superloop/build-records/permission-triage-topology.build.json","owner":"permission-triage"}
{"kind":"installation","route":"native","source":"build:packages/permission-triage/permission-triage-assemble","destination":"@libexecdir@/superloop/permission-triage-assemble","owner":"permission-triage"}
{"kind":"installation","route":"native","source":"build:packages/permission-triage/permission-triage-assemble.build.json","destination":"@datadir@/superloop/build-records/permission-triage-assemble.build.json","owner":"permission-triage"}
{"kind":"installation","route":"native","source":"build:versioned-infra-steward-transcript-export","destination":"@libexecdir@/superloop/transcript-export","owner":"superloop-steward","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:versioned-infra-steward-transcript-export.build.json","destination":"@datadir@/superloop/build-records/versioned-infra-steward-transcript-export.build.json","owner":"superloop-steward","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:versioned-infra-steward-steward-runner","destination":"@libexecdir@/superloop/steward-runner","owner":"superloop-steward","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:versioned-infra-steward-steward-runner.build.json","destination":"@datadir@/superloop/build-records/versioned-infra-steward-steward-runner.build.json","owner":"superloop-steward","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:versioned-infra-steward-steward-spool-append","destination":"@libexecdir@/superloop/steward-spool-append","owner":"superloop-steward","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:versioned-infra-steward-steward-spool-append.build.json","destination":"@datadir@/superloop/build-records/versioned-infra-steward-steward-spool-append.build.json","owner":"superloop-steward","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:versioned-infra-correspondence-watch-correspondence-scan","destination":"@libexecdir@/superloop/correspondence-scan","owner":"superloop-correspondence","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:versioned-infra-correspondence-watch-correspondence-scan.build.json","destination":"@datadir@/superloop/build-records/versioned-infra-correspondence-watch-correspondence-scan.build.json","owner":"superloop-correspondence","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:versioned-infra-cargo-clean-target-clean","destination":"@libexecdir@/superloop/target-clean","owner":"cargo-clean","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:versioned-infra-cargo-clean-target-clean.build.json","destination":"@datadir@/superloop/build-records/versioned-infra-cargo-clean-target-clean.build.json","owner":"cargo-clean","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:superloop-steward.service","destination":"@system_unitdir@/superloop-steward.service","owner":"superloop-steward","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:superloop-steward.timer","destination":"@system_unitdir@/superloop-steward.timer","owner":"superloop-steward","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:superloop-correspondence-scan.service","destination":"@system_unitdir@/superloop-correspondence-scan.service","owner":"superloop-correspondence","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:superloop-correspondence-scan.timer","destination":"@system_unitdir@/superloop-correspondence-scan.timer","owner":"superloop-correspondence","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:superloop-target-clean@.service","destination":"@system_unitdir@/superloop-target-clean@.service","owner":"cargo-clean","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:superloop-target-clean@.timer","destination":"@system_unitdir@/superloop-target-clean@.timer","owner":"cargo-clean","when_option":"server_kits"}
{"kind":"installation","route":"native","source":"build:superloop-codex-publish@.service","destination":"@datadir@/superloop-tools/systemd/user/superloop-codex-publish@.service","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"build:superloop-codex-publish-notice@.service","destination":"@datadir@/superloop-tools/systemd/user/superloop-codex-publish-notice@.service","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"source:infra/codex-publish/superloop-codex-publish@.timer","destination":"@datadir@/superloop-tools/systemd/user/superloop-codex-publish@.timer","owner":"superloop-lane"}
{"kind":"installation","route":"native","source":"source:infra/steward/charter.md","destination":"@sysconfdir@/steward/charter.md","owner":"superloop-steward","when_option":"server_kits"}
''']

dependency_ledger += ['''
{"kind":"installation","route":"native","source":"source:docs/backlog-dispositions.md","destination":"@datadir@/superloop-tools/docs/backlog-dispositions.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/backlog.md","destination":"@datadir@/superloop-tools/docs/backlog.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/plan.md","destination":"@datadir@/superloop-tools/docs/plan.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:CHANGELOG.md","destination":"@datadir@/superloop-tools/docs/CHANGELOG.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/design/scope-floor-location-and-expansion.md","destination":"@datadir@/superloop-tools/docs/design/scope-floor-location-and-expansion.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/design/node-mail.md","destination":"@datadir@/superloop-tools/docs/design/node-mail.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/design/host-worker-launch.md","destination":"@datadir@/superloop-tools/docs/design/host-worker-launch.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/design/container-cpu-weight.md","destination":"@datadir@/superloop-tools/docs/design/container-cpu-weight.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/design/request-store-serial.md","destination":"@datadir@/superloop-tools/docs/design/request-store-serial.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/design/shared-library-publication.md","destination":"@datadir@/superloop-tools/docs/design/shared-library-publication.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/shared/CHANGELOG.md","destination":"@datadir@/superloop-tools/docs/shared/CHANGELOG.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/shared/README.md","destination":"@datadir@/superloop-tools/docs/shared/README.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/spec/deployment.md","destination":"@datadir@/superloop-tools/docs/spec/deployment.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/spec/digests.md","destination":"@datadir@/superloop-tools/docs/spec/digests.md","owner":"TOOLS"}
{"kind":"installation","route":"native","source":"source:docs/spec/output.md","destination":"@datadir@/superloop-tools/docs/spec/output.md","owner":"TOOLS"}
''']

ledger_configuration = configuration_data()

dependency_ledger += ['''
{"kind":"installation","route":"native","source":"build:packages/superloop-capture-admit/superloop-capture-admit","destination":"@bindir@/superloop-capture-admit","owner":"superloop-capture-admit"}
{"kind":"installation","route":"native","source":"build:packages/superloop-credential-custody/superloop-credential-custody","destination":"@bindir@/superloop-credential-custody","owner":"superloop-credential-custody"}
{"kind":"installation","route":"native","source":"build:packages/superloop-capture-admit/superloop-capture-admit.build.json","destination":"@datadir@/superloop/build-records/superloop-capture-admit.build.json","owner":"superloop-capture-admit"}
{"kind":"installation","route":"native","source":"build:packages/superloop-credential-custody/superloop-credential-custody.build.json","destination":"@datadir@/superloop/build-records/superloop-credential-custody.build.json","owner":"superloop-credential-custody"}
''']

dependency_ledger += ['''
{"kind":"installation","route":"native","source":"build:packages/superloop-antigravity-hook/superloop-antigravity-hook","destination":"@libexecdir@/superloop/hooks/superloop-antigravity-hook","owner":"superloop-antigravity-hook"}
{"kind":"installation","route":"native","source":"build:packages/superloop-antigravity-hook/superloop-antigravity-hook.build.json","destination":"@datadir@/superloop/build-records/superloop-antigravity-hook.build.json","owner":"superloop-antigravity-hook"}
''']

ledger_configuration.set('ROWS', '\n'.join(dependency_ledger))
configure_file(
  input: 'packages/build-sync/dependency-ledger.jsonl.in',
  output: 'dependency-ledger.jsonl',
  configuration: ledger_configuration,
)

test('release-dependency-census', pkg_build_sync_sync_build_sync[0], args: ['census', '--root', meson.project_source_root(), '--ledger', meson.project_build_root() / 'dependency-ledger.jsonl', '--report', meson.project_build_root() / 'dependency-census.json'], depends: pkg_build_sync_sync_build_sync, suite: 'release', timeout: 1200)

test('release-pack-archive-consumer', python, args: [files('packages/superloop-pack/tests/consumer.py'), '--root', meson.project_source_root(), '--pack', pkg_superloop_pack_sync_public_pack[0], '--linter', pinned_linter, '--cargo', cargo.full_path(), '--lock', meson.project_source_root() / 'Cargo.lock', '--shared-manifest', 'public-set.shared.toml', '--battery', 'archive'], depends: pkg_superloop_pack_sync_public_pack, suite: 'release', timeout: 1800)
test('shared-release-pack-consumer', python, args: [files('packages/superloop-pack/tests/consumer.py'), '--root', meson.project_source_root(), '--pack', pkg_superloop_pack_sync_public_pack[0], '--linter', pinned_linter, '--cargo', cargo.full_path(), '--lock', meson.project_source_root() / 'Cargo.lock', '--shared-manifest', 'public-set.shared.toml', '--battery', 'shared'], depends: pkg_superloop_pack_sync_public_pack, suite: 'shared-release', timeout: 1800)

test('cut-tree-acceptance', python,
  args: [files('packages/superloop-pack/tests/cut_acceptance.py'), '--work-root', meson.project_build_root() / 'cut-acceptance', '--root', meson.project_source_root(), '--pack', pkg_superloop_pack_sync_public_pack[0], '--linter', pinned_linter],
  depends: pkg_superloop_pack_sync_public_pack,
  suite: 'slow', timeout: 7200, is_parallel: false)
