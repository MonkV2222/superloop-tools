pkg_superloop_install_rust = files(
  'src/bin/superloop-install.rs',
  'src/lib.rs',
  'src/pages.rs',
  'src/retirement.rs',
  'src/retirement/filesystem.rs',
  'src/tests.rs',
  'tests/subprocess_contract.rs',
  'tests/retirement_contract.rs',
)

pkg_superloop_install_prose = files(
  'README.md',
  'tests/fixtures/repository/base.md',
  'tests/fixtures/repository/copy.md',
  'tests/fixtures/repository/overlay.md',
)

pkg_superloop_install_toml = []

pkg_superloop_install_install = []

pkg_superloop_install_excluded_rust = []

pkg_superloop_install_excluded_prose = []

pkg_superloop_install_excluded_toml = files(
  'tests/fixtures/maps/charter.toml',
  'tests/fixtures/maps/copy.toml',
  'tests/fixtures/maps/render.toml',
  'tests/fixtures/registry.toml',
)

page_dir = get_option('datadir') / 'superloop-tools' / 'docs'
page_release = release_tag == '' ? 'unreleased' : release_tag
page_state = 'unknown'
if fs.exists(meson.project_source_root() / '.git')
  page_status = run_command(git, '-C', meson.project_source_root(), 'status', '--porcelain', '--untracked-files=all', check: true)
  page_state = page_status.stdout() == '' ? 'clean' : 'dirty'
endif
custom_target(
  'installed-pages',
  output: 'INDEX.md',
  depends: staged['superloop-install'],
  command: [find_program('env'), staged['superloop-install'][0].full_path(), 'pages',
    '--installed', meson.project_build_root() / 'meson-info' / 'intro-installed.json',
    '--source-root', meson.project_source_root(),
    '--directory', get_option('prefix') / page_dir,
    '--output', meson.current_build_dir() / 'INDEX.md',
    '--repository', meson.project_name(), '--release', page_release,
    '--commit', tools_source_commit, '--state', page_state],
  build_always_stale: true,
  install: true,
  install_dir: page_dir,
  install_mode: 'rw-r--r--',
)

dependency_ledger += ['''
{"kind":"program","identity":"bin/superloop-install","output":"superloop-install","package":"superloop-install","version_authority":"packages/superloop-install/Cargo.toml","form":"rust","installation_class":"bin","cargo_binary":"superloop-install"}
''']

dependency_ledger += ['''
{"kind":"installation","route":"native","source":"build:packages/superloop-install/INDEX.md","destination":"@datadir@/superloop-tools/docs/INDEX.md","owner":"TOOLS"}
''']
