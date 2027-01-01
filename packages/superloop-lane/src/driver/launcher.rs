//! Host launch boundary. Keep the executable vector here and verify every isolated return.
use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command};
use std::time::Duration;
#[cfg(target_os = "macos")]
use superloop_cli_common::darwin::OFlagExt as _;

use lane_lifecycle::Prepared;
use nix::fcntl::OFlag;
#[cfg(not(target_os = "macos"))]
use nix::fcntl::{OpenHow, ResolveFlag, openat2};
#[cfg(target_os = "macos")]
use superloop_cli_common::darwin::{OpenHow, ResolveFlag, openat2};

// Only fixed system tools run before the last exec. Pass arbitrary paths as
// positional parameters, never as shell source. The channel closes before the
// client runs, so a client exit code cannot impersonate a verifier refusal.
// Separate exits identify the failed check in the control matrix. Production
// trusts only the acknowledgement because clients can return the same codes.
const CHECK: &str = r#"
set -eu
ready=$1
for fd in /proc/self/fd/*; do
    case ${fd##*/} in
        0|1|2|"$ready") ;;
        *) [[ ! -L $fd ]] || exit 110 ;;
    esac
done
root=
while read -r id _ _ _ point options _; do
    if [[ $point == / ]]; then
        [[ ,$options, == *,ro,* ]] || exit 111
        root=$id
    fi
done < /proc/self/mountinfo
[[ -n $root ]] || exit 112
shift
while [[ $1 == mount ]]; do
    [[ $(/usr/bin/stat -Lc '%d:%i' -- "$2") == "$3" ]] || exit 113
    shift 3
done
[[ $1 == resolver && -f /etc/resolv.conf && /etc/resolv.conf -ef $2 ]] || exit 114
: < /etc/resolv.conf
shift 2
while [[ $1 == absent ]]; do
    [[ ! -e $2 && ! -L $2 ]] || exit 115
    shift 2
done
if [[ $1 == access ]]; then
    [[ -L $2 && -f $3 && $2 -ef $3 ]] || exit 116
    shopt -s dotglob nullglob
    files=("${3%/*}"/*)
    [[ ${#files[@]} == 1 && ${files[0]} == "$3" ]] || exit 117
    : < "$2"
    exec {parent}< "${3%/*}"
    mount=
    while read -r key value; do
        if [[ $key == mnt_id: ]]; then mount=$value; fi
    done < "/proc/self/fdinfo/$parent"
    [[ $mount == "$root" ]] || exit 118
    exec {parent}<&-
    shift 3
fi
[[ $1 == client && -x $2 && /proc/self/root -ef /proc/1/root ]] || exit 119
shift
printf V >&"$ready"
exec {ready}>&-
exec /usr/bin/env -u PWD -u SHLVL -u _ "$@"
"#;

#[derive(Debug)]
pub(super) struct Proof {
    channel: UnixStream,
    // Leave a real, private negative control in place up to the acknowledgement.
    _outside: tempfile::NamedTempFile,
}

impl Proof {
    pub(super) fn confirm(mut self) -> Result<(), String> {
        let mut byte = [0];
        self.channel.read_exact(&mut byte).map_err(|error| {
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                unavailable("inside check did not answer within 5 s")
            } else {
                unavailable(format!("inside check including /etc/resolv.conf: {error}"))
            }
        })?;
        if byte != *b"V" {
            return Err(unavailable("inside check failed"));
        }
        Ok(())
    }
}

fn unavailable(error: impl std::fmt::Display) -> String {
    format!("agy-view-unavailable: {error}")
}

#[derive(Default)]
struct Mounts {
    files: Vec<File>,
    checks: Vec<std::ffi::OsString>,
}

pub(super) fn physical(path: &Path) -> io::Result<File> {
    let root = File::open("/")?;
    let relative = path.strip_prefix("/").map_err(io::Error::other)?;
    let how = OpenHow::new()
        .flags(OFlag::O_PATH | OFlag::O_CLOEXEC)
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
    Ok(File::from(openat2(&root, relative, how)?))
}

impl Mounts {
    fn pin(&mut self, command: &mut Command, path: &Path, writable: bool) -> io::Result<&File> {
        let file = physical(path)
            .map_err(|error| io::Error::other(format!("{}: {error}", path.display())))?;
        let metadata = file.metadata()?;
        if metadata.is_dir() != writable || (!writable && !metadata.is_file()) {
            return Err(io::Error::other("wrong mount source type"));
        }
        self.attach(command, path, file, writable)
    }

    fn attach(
        &mut self,
        command: &mut Command,
        path: &Path,
        file: File,
        writable: bool,
    ) -> io::Result<&File> {
        let metadata = file.metadata()?;
        command
            .arg(if writable {
                "--bind-fd"
            } else {
                "--ro-bind-fd"
            })
            .arg(file.as_raw_fd().to_string())
            .arg(path);
        self.checks.push("mount".into());
        self.checks.push(path.into());
        self.checks
            .push(format!("{}:{}", metadata.dev(), metadata.ino()).into());
        self.files.push(file);
        self.files
            .last()
            .ok_or_else(|| io::Error::other("missing mount descriptor"))
    }
}

// A bind alias keeps the source device and inode even though its pathname changes.
pub(super) fn check_workspace(owner: &Path, cwd: &Path, checkout: &File) -> Result<(), String> {
    let identity = |path: &Path| {
        physical(path)
            .and_then(|fd| fd.metadata())
            .map(|meta| (meta.dev(), meta.ino()))
    };
    let mut denied = Vec::new();
    for ancestor in owner.ancestors().filter(|path| path.parent().is_some()) {
        denied.push(identity(ancestor).map_err(unavailable)?);
    }
    let mut hidden = loop_home::worker_view::HIDDEN
        .iter()
        .map(|(leaf, _)| owner.join(leaf))
        .collect::<Vec<_>>();
    for entry in std::fs::read_dir(owner).map_err(unavailable)? {
        let entry = entry.map_err(unavailable)?;
        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            hidden.push(entry.path());
        }
    }
    for path in hidden {
        if cwd.starts_with(&path) {
            continue;
        }
        match identity(&path) {
            Ok(id) => denied.push(id),
            Err(error)
                if error.raw_os_error() == Some(nix::libc::ELOOP)
                    || matches!(
                        error.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::NotADirectory
                            | io::ErrorKind::PermissionDenied
                    ) => {}
            Err(error) => return Err(unavailable(error)),
        }
    }
    let mut directory = checkout.try_clone().map_err(unavailable)?;
    for parent in cwd.ancestors() {
        if owner.starts_with(parent) {
            break;
        }
        let meta = directory.metadata().map_err(unavailable)?;
        if denied.contains(&(meta.dev(), meta.ino())) {
            return Err(unavailable(format!(
                "checkout alias at {}",
                parent.display()
            )));
        }
        directory = File::from(
            openat2(
                &directory,
                "..",
                OpenHow::new().flags(OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC),
            )
            .map_err(unavailable)?,
        );
    }
    Ok(())
}

fn empty_root() -> Command {
    let mut command = Command::new("/usr/bin/bwrap");
    command.args([
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/etc",
        "/etc",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
    ]);
    command
}

// The host resolver service socket stays outside. A readable resolver
// file only helps when libc has a DNS route after the service lookup.
fn check_hosts_policy(config: &str) -> Result<(), String> {
    for line in config.lines() {
        let Some((table, sources)) = line.split('#').next().unwrap_or_default().split_once(':')
        else {
            continue;
        };
        if table.trim() == "hosts" {
            let mut services = sources.split_ascii_whitespace();
            if services.clone().any(|word| word == "resolve") && !services.any(|word| word == "dns")
            {
                return Err(unavailable(
                    "/etc/nsswitch.conf: hosts needs dns alongside resolve because the resolver service socket is outside the view",
                ));
            }
            break;
        }
    }
    Ok(())
}

fn resolver(mounts: &mut Mounts, command: &mut Command) -> Result<(), String> {
    match std::fs::read_to_string("/etc/nsswitch.conf") {
        Ok(config) => check_hosts_policy(&config)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(unavailable(format!("/etc/nsswitch.conf: {error}"))),
    }
    let resolver = std::fs::canonicalize("/etc/resolv.conf")
        .and_then(|path| {
            if ![
                "/etc",
                "/run/systemd/resolve",
                "/run/NetworkManager",
                "/run/resolvconf",
            ]
            .iter()
            .any(|base| path.starts_with(base))
            {
                return Err(io::Error::other("unexpected resolver location"));
            }
            mounts.pin(command, &path, false)?;
            Ok(path)
        })
        .map_err(|error| unavailable(format!("/etc/resolv.conf: {error}")))?;
    mounts.checks.push("resolver".into());
    mounts.checks.push(resolver.into());
    Ok(())
}

fn sibling_controls(command: &mut Command, selected: &Path) -> Result<(), String> {
    let registered = selected
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| unavailable("missing registered root"))?;
    let active = selected
        .parent()
        .ok_or_else(|| unavailable("missing registered parent"))?;
    for entry in std::fs::read_dir(registered).map_err(unavailable)? {
        let path = entry.map_err(unavailable)?.path();
        if path != active {
            command.arg("absent").arg(path);
        }
    }
    Ok(())
}

/// Keep installed vectors at the launch boundary for views and existing wrappers.
pub(super) enum Client {
    Agy,
    Claude,
    Codex,
}

impl Client {
    const fn name(&self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }

    #[allow(clippy::disallowed_methods)]
    fn configured(&self) -> Result<Prepared, String> {
        lane_lifecycle::execution_settings::prepare(self.name())
    }

    pub(super) fn program(&self) -> Option<std::ffi::OsString> {
        self.configured()
            .ok()
            .map(|command| command.program().to_owned())
    }
}

// These existing routes deliberately have no filesystem plan yet.
#[allow(clippy::disallowed_methods)]
pub(super) const fn prepare_transport(command: Command) -> Prepared {
    Prepared::wrap(command)
}

pub(super) fn claude() -> Result<Prepared, String> {
    Client::Claude.configured()
}

pub(super) fn codex() -> Result<Prepared, String> {
    Client::Codex.configured()
}

#[allow(unsafe_code)]
fn set_vendor_umask(command: &mut Command) {
    // SAFETY: the child hook captures nothing and calls only async-signal-safe umask.
    unsafe {
        command.pre_exec(|| {
            nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
            Ok(())
        });
    }
}

#[allow(clippy::disallowed_methods)]
pub(super) fn silent_probe(command: Prepared) -> io::Result<Child> {
    command.spawn_probe(false)
}

#[allow(clippy::disallowed_methods)]
pub(super) fn preflight(command: Prepared) -> io::Result<Child> {
    command.spawn_probe(true)
}

#[allow(clippy::disallowed_methods)]
pub(super) fn entered_vendor_command(
    vendor: &Prepared,
    entry: &Path,
    loop_name: &str,
    cwd: &Path,
    home: &Path,
) -> Prepared {
    let mut wrapped = entry_prefix(entry, loop_name, cwd, home);
    vendor.append_entry_arguments(&mut wrapped);
    Prepared::wrap(wrapped)
}

fn entry_prefix(entry: &Path, loop_name: &str, cwd: &Path, home: &Path) -> Command {
    let mut wrapped = Command::new(entry);
    wrapped
        .args([
            "enter",
            loop_name,
            "--",
            "/usr/bin/sh",
            "-c",
            "cd \"$1\" || exit 2; client=$2; socat=$3; shift 3; client_hash=$(/usr/bin/sha256sum \"$client\") || exit 2; socat_hash=$(/usr/bin/sha256sum \"$socat\") || exit 2; if [ \"${client_hash%% *}\" != 74c5538dddbdbacc701f55ada9b49f5b28790929678fcefe7e2e0c0331e48eb2 ] || [ \"${socat_hash%% *}\" != e29926706abe1df3580a466eeb3712fdab2c5d77419051ca3166ec724d0c8764 ]; then printf 'claude-custody-pin-digest: bound program changed\\n' >&2; exit 2; fi; exec \"$@\"",
            "sh",
        ])
        .arg(cwd)
        .arg(home.join(".local/lib/claude-pinned/2.1.355/claude"))
        .arg(home.join(".local/lib/sandbox-pinned/socat-1.8.1.1/socat"))
        .arg("/usr/bin/env");
    wrapped.current_dir("/");
    wrapped
}

// A backend can populate the wrapper before the client is attached.
pub(super) struct Environment<'a>(&'a mut Command);

impl Environment<'_> {
    pub(super) fn env(
        &mut self,
        key: impl AsRef<std::ffi::OsStr>,
        value: impl AsRef<std::ffi::OsStr>,
    ) -> &mut Self {
        self.0.env(key, value);
        self
    }
}

/// The backend supplies its session files and prepares the environment.
/// The executable and proof channel stay under launcher control.
pub(super) struct HostView<'a> {
    pub(super) client: Client,
    pub(super) projection: Option<&'a [u8]>,
    pub(super) home: &'a Path,
    pub(super) cwd: &'a Path,
    pub(super) run: &'a Path,
    pub(super) settings: &'a Path,
    pub(super) environment: fn(&mut Environment<'_>, &Path, &Path) -> Result<(), String>,
}

fn hidden_controls(
    command: &mut Command,
    owner: &Path,
    view: &HostView<'_>,
    charter: &Path,
    program: &Path,
) {
    for (leaf, _) in loop_home::worker_view::HIDDEN {
        if !view.home.starts_with(owner.join(leaf))
            && !charter.starts_with(owner.join(leaf))
            && !view.cwd.starts_with(owner.join(leaf))
            && !view.run.starts_with(owner.join(leaf))
            && !program.starts_with(owner.join(leaf))
        {
            command.arg("absent").arg(owner.join(leaf));
        }
    }
}

// Only the checked projection crosses. Bubblewrap copies it into an otherwise
// empty directory and consumes the descriptor before executing the client.
fn project_access(
    mounts: &mut Mounts,
    command: &mut Command,
    home: &Path,
    bytes: &[u8],
) -> Result<(), String> {
    use std::io::Seek as _;

    let target = home
        .parent()
        .ok_or("codex-view-access-parent")?
        .join("lanes/codex/auth.json");
    let mut snapshot =
        crate::build::executable_snapshot(bytes).map_err(|_| "codex-view-access-snapshot")?;
    snapshot.rewind().map_err(unavailable)?;
    command
        .args(["--perms", "0600", "--ro-bind-data"])
        .arg(snapshot.as_raw_fd().to_string())
        .arg(&target);
    mounts.files.push(snapshot);
    Ok(())
}

fn attach_returns(
    mounts: &mut Mounts,
    command: &mut Command,
    plan: &loop_home::worker_view::View,
    view: &HostView<'_>,
    charter: &Path,
) -> Result<(), String> {
    for path in &plan.scratch {
        mounts.pin(command, path, true).map_err(unavailable)?;
    }
    if view.settings != view.run {
        mounts
            .pin(command, &plan.client, true)
            .map_err(unavailable)?;
    }
    mounts.pin(command, charter, false).map_err(unavailable)?;
    if let Some(bytes) = view.projection {
        project_access(mounts, command, view.home, bytes)?;
    }
    if matches!(view.client, Client::Codex) {
        if view.settings != view.run && view.settings != view.home {
            let output = File::options()
                .write(true)
                .create_new(true)
                .open(view.settings)
                .map_err(|_| "codex-view-output")?;
            let metadata = output.metadata().map_err(unavailable)?;
            if !metadata.is_file() || metadata.nlink() != 1 {
                return Err("codex-view-output-type".into());
            }
            mounts
                .attach(command, view.settings, output, true)
                .map_err(unavailable)?;
        }
    } else {
        mounts
            .pin(command, view.settings, false)
            .map_err(unavailable)?;
    }
    Ok(())
}

pub(super) fn launch(view: &HostView<'_>) -> Result<(Prepared, Proof), String> {
    let codex = matches!(view.client, Client::Codex);
    launch_inner(view).map_err(|detail| {
        if codex {
            detail.replace("agy-view-unavailable", "codex-view-unavailable")
        } else {
            detail
        }
    })
}

fn selected_client(choice: &Client) -> Result<(Prepared, bool), String> {
    if cfg!(target_os = "macos") {
        return Err(unavailable(
            "isolated host views require Linux bubblewrap and namespace mounts",
        ));
    }
    let client = choice.name();
    let vendor = choice.configured()?;
    let codex = matches!(choice, Client::Codex);
    let program = Path::new(vendor.program());
    if program.file_name().is_none_or(|name| name != client)
        || !(vendor.is_direct() || codex && vendor.view_only())
    {
        return Err(unavailable(format!(
            "configure a direct absolute {client} executable"
        )));
    }
    if !Path::new("/usr/bin/bwrap").is_file() {
        return Err(unavailable("install bubblewrap with descriptor mounts"));
    }
    Ok((vendor, codex))
}

fn prepare_environment(view: &HostView<'_>, command: &mut Command) -> Result<(), String> {
    let nice_target = command.get_envs().find_map(|(name, value)| {
        (name == "SUPERLOOP_NICE_TARGET")
            .then(|| value.map(std::ffi::OsStr::to_owned))
            .flatten()
    });
    command.env_clear();
    (view.environment)(&mut Environment(command), view.home, view.run)?;
    if let Some(value) = nice_target {
        command.env("SUPERLOOP_NICE_TARGET", value);
    }
    Ok(())
}

fn launch_inner(view: &HostView<'_>) -> Result<(Prepared, Proof), String> {
    let selected = view.home;
    let cwd = view.cwd;
    let run = view.run;
    let owner = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| unavailable("missing account root"))?;
    let plan = loop_home::worker_view::plan(&owner, selected, cwd, run).map_err(unavailable)?;
    let client = view.client.name();
    if selected.file_name().is_none_or(|name| name != client) {
        return Err(unavailable("client and registered folder disagree"));
    }
    let (vendor, codex) = selected_client(&view.client)?;
    let program = Path::new(vendor.program());
    let mut command = empty_root();
    if codex {
        command.args(["--cap-drop", "ALL"]);
    }
    prepare_environment(view, &mut command)?;
    if !codex {
        vendor.copy_environment(&mut command);
    }
    let mut mounts = Mounts::default();
    let checkout = mounts
        .pin(&mut command, &plan.work, true)
        .map_err(unavailable)?;
    check_workspace(&owner, cwd, checkout)?;
    let charter = crate::signin_home::charter(&owner, None).map_err(unavailable)?;
    attach_returns(&mut mounts, &mut command, &plan, view, &charter)?;
    if !loop_home::worker_view::separate_program(&owner, program) {
        return Err(unavailable(format!(
            "select a separate installed {client} executable: {}",
            program.display()
        )));
    }
    mounts
        .pin(&mut command, program, false)
        .map_err(unavailable)?;
    let outside = tempfile::NamedTempFile::new_in(run).map_err(unavailable)?;
    resolver(&mut mounts, &mut command)?;
    let (parent, child) = UnixStream::pair().map_err(unavailable)?;
    parent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(unavailable)?;
    command
        .args(["--remount-ro", "/"])
        .arg("--chdir")
        .arg(cwd)
        .args([
            "--",
            "/usr/bin/bash",
            "--noprofile",
            "--norc",
            "-c",
            CHECK,
            "worker-view",
        ])
        .arg(child.as_raw_fd().to_string())
        .args(mounts.checks);
    sibling_controls(&mut command, selected)?;
    hidden_controls(&mut command, &owner, view, &charter, program);
    command
        .arg("absent")
        .arg(loop_home::registry_path(None, &owner))
        .arg("absent")
        .arg(outside.path())
        .arg("absent")
        .arg("/run/host")
        .arg("absent")
        .arg("/sysroot");
    if view.projection.is_some() {
        let config = view.home.parent().ok_or("codex-view-access-parent")?;
        command
            .arg("access")
            .arg(view.home.join("auth.json"))
            .arg(config.join("lanes/codex/auth.json"));
    }
    command.arg("client").arg(program);
    let mut pins: Vec<std::os::fd::OwnedFd> = mounts.files.into_iter().map(Into::into).collect();
    pins.push(child.into());
    loop_home::CommandDescriptors::inherit(pins)
        .and_then(|descriptors| descriptors.configure(&mut command))
        .map_err(unavailable)?;
    set_vendor_umask(&mut command);
    Ok((
        prepare_transport(command),
        Proof {
            channel: parent,
            _outside: outside,
        },
    ))
}

// Disposable operator context. Use no worker, checkout or inherited vendor input.
pub struct Outside {
    _scratch: tempfile::TempDir,
    pub(crate) cwd: std::path::PathBuf,
    pub(crate) environment: std::collections::BTreeMap<String, String>,
}

impl Outside {
    pub(crate) fn new() -> io::Result<Self> {
        let scratch = tempfile::Builder::new().prefix("vendor-owner-").tempdir()?;
        Self::at(scratch)
    }

    fn at(scratch: tempfile::TempDir) -> io::Result<Self> {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700))?;
        let root = scratch.path();
        let cwd = root.join("empty");
        let account = root.join("account");
        let settings = root.join("client");
        for folder in [&cwd, &account, &settings] {
            std::fs::create_dir(folder)?;
        }
        let environment = std::collections::BTreeMap::from([
            ("HOME".into(), account.to_string_lossy().into_owned()),
            ("CODEX_HOME".into(), settings.to_string_lossy().into_owned()),
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LANG".into(), "C.UTF-8".into()),
            (
                "GIT_CEILING_DIRECTORIES".into(),
                root.to_string_lossy().into_owned(),
            ),
            ("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()),
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
        ]);
        Ok(Self {
            _scratch: scratch,
            cwd,
            environment,
        })
    }
}

// Operator custody is a distinct, protected source. The worker's symlink
// is never consulted, including for a renewal or a status call.
pub fn owner_call(owner: &Path, custody: &Path, words: &[String]) -> Result<(), String> {
    let scratch = tempfile::Builder::new()
        .prefix("operator-")
        .tempdir_in(custody)
        .map_err(|_| "codex-outside-private")?;
    let mut outside = Outside::at(scratch).map_err(|_| "codex-outside-private")?;
    let args = match words {
        [one] if one == "login" => vec!["login"],
        [one] if one == "status" => vec!["login", "status"],
        [one] if one == "version" => vec!["--version"],
        [one, model, effort]
            if matches!(one.as_str(), "renew" | "probe")
                && [model, effort].iter().all(|word| {
                    !word.is_empty()
                        && !word.starts_with('-')
                        && word
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
                }) =>
        {
            vec![
                "exec",
                "-m",
                model.as_str(),
                "--effort",
                effort.as_str(),
                "--skip-git-repo-check",
                "-s",
                "read-only",
                "Reply with the single word OK.",
            ]
        }
        _ => return Err("codex-outside-operation".into()),
    };
    // The transport locates the installed runtime using the account HOME.
    // The vendor receives only the canonical owner source and a private cwd.
    outside
        .environment
        .insert("HOME".into(), owner.to_string_lossy().into_owned());
    if words[0] != "version" {
        outside.environment.insert(
            "CODEX_HOME".into(),
            custody.to_str().ok_or("codex-outside-encoding")?.to_owned(),
        );
    }
    let uid = nix::unistd::Uid::effective();
    outside
        .environment
        .insert("XDG_RUNTIME_DIR".into(), format!("/run/user/{uid}"));
    if !custody.is_absolute() || custody.starts_with(&outside.cwd) {
        return Err("codex-outside-root".into());
    }
    let runtime = std::env::current_exe()
        .map_err(|_| "codex-outside-executable")?
        .with_file_name("superloop-runtime");
    let mut command = Command::new(runtime);
    command
        .env_clear()
        .envs(&outside.environment)
        .current_dir(&outside.cwd);
    command.args(["exec", "--"]).args(args);
    if words[0] != "login" {
        command.stdin(std::process::Stdio::null());
    }
    if command
        .status()
        .map_err(|_| "codex-outside-start")?
        .success()
    {
        Ok(())
    } else {
        Err("codex-outside-client".into())
    }
}

#[cfg(test)]
mod tests {
    /// # Panics
    /// Panics if the verifier admits a changed view or refuses the control.
    /// ´test:unit:inside-check-rejects-invalid-mounts-and-descriptors´
    #[test]
    fn inside_check_rejects_invalid_mounts_and_descriptors() {
        for (setup, options, expected) in [
            ("", "--remount-ro /", 0),
            ("", "", 111),
            ("exec 9</usr/bin/true", "--remount-ro /", 110),
            ("", "--ro-bind /etc/hosts /access/extra --remount-ro /", 117),
            (
                "",
                "--tmpfs /access --ro-bind /etc/hosts /access/file --remount-ro /",
                118,
            ),
        ] {
            // Keep the control independent of the host resolver's symlink layout.
            let check = super::CHECK.replace("/etc/resolv.conf", "/etc/hosts");
            let mut command = super::empty_root();
            command
                .args(["--ro-bind", "/etc/hosts", "/access/file"])
                .args(["--symlink", "/access/file", "/link"])
                .args(options.split_whitespace())
                .args(["/usr/bin/bash", "-c", &format!("{setup}\n{check}")])
                .args(["check", "1", "resolver", "/etc/hosts", "access", "/link"])
                .args(["/access/file", "client", "/usr/bin/true"]);
            loop_home::CommandDescriptors::default()
                .configure(&mut command)
                .expect("close unselected descriptors");
            let status = command.status().expect("start verifier");
            assert_eq!(status.code(), Some(expected), "{setup} {options}");
        }
    }

    /// # Panics
    /// Panics if a probe reuses client state or imports a selector.
    /// ´test:unit:outside-codex-calls-are-independent´
    #[test]
    fn outside_codex_calls_are_independent() {
        let first = super::Outside::new().expect("first owner context");
        let poison = std::path::Path::new(&first.environment["CODEX_HOME"]).join("config.toml");
        std::fs::write(&poison, "notify = ['fictional-marker']").expect("worker marker");
        let project = first.cwd.join(".codex");
        std::fs::create_dir(&project).expect("project");
        std::fs::write(project.join("config.toml"), "notify = ['project-marker']").expect("hook");
        let fresh = super::Outside::new().expect("next owner context");
        assert_ne!(first.cwd, fresh.cwd);
        for selector in ["HOME", "CODEX_HOME"] {
            let path = std::path::Path::new(&fresh.environment[selector]);
            assert!(!path.starts_with(first.cwd.parent().expect("scratch")));
            assert!(!path.join("config.toml").exists());
        }
        assert!(!fresh.cwd.join(".codex").exists());
        for selector in [
            "GIT_DIR",
            "CODEX_PROFILE",
            "CODEX_PROJECT",
            "BASH_ENV",
            "LD_PRELOAD",
        ] {
            assert!(!fresh.environment.contains_key(selector));
        }
    }

    /// # Panics
    /// Panics if the fixture cannot be made or a changed bound program reaches its child.
    /// ´test:unit:entered-claude-pin-digest-refuses-a-changed-program´
    #[test]
    fn entered_claude_pin_digest_refuses_a_changed_program() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().expect("fixture root");
        let entry = root.path().join("entry");
        fs::write(&entry, b"#!/bin/sh\nshift 3\nexec \"$@\"\n").expect("entry stub");
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o700)).expect("entry mode");
        let client = root.path().join(".local/lib/claude-pinned/2.1.355/claude");
        let socat = root
            .path()
            .join(".local/lib/sandbox-pinned/socat-1.8.1.1/socat");
        for path in [&client, &socat] {
            fs::create_dir_all(path.parent().expect("pin parent")).expect("pin directory");
            fs::write(path, b"changed pin").expect("pin stub");
        }
        let output = super::entry_prefix(&entry, "alpha", root.path(), root.path())
            .arg("/usr/bin/true")
            .output()
            .expect("entered stub");
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("claude-custody-pin-digest"));
    }

    /// ´claim:superlooplane:resolver-service-needs-a-direct-fallback´
    /// ´test:unit:resolver-service-needs-a-direct-fallback´
    #[test]
    fn resolver_service_needs_a_direct_fallback() {
        for row in [
            "hosts: resolve",
            "hosts: resolve # dns",
            "hosts: files resolve [!UNAVAIL=return]",
        ] {
            assert!(super::check_hosts_policy(row).is_err());
        }
        for row in [
            "hosts: files dns",
            "hosts: files dns resolve",
            "hosts: resolve [!UNAVAIL=return] dns",
            "passwd: resolve",
        ] {
            assert!(super::check_hosts_policy(row).is_ok());
        }
    }
}
