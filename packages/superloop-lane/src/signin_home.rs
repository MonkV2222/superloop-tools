//! Prepare and inspect the loop-owned Codex sign-in source.

pub(crate) mod claude;
mod claude_fs;
mod claude_move;
pub mod claude_pool_import;
mod claude_rewrite;
mod claude_scan;
mod reconcile;
mod repair;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
#[cfg(not(target_os = "macos"))]
use std::os::fd::AsRawFd as _;
use std::os::fd::OwnedFd;
#[cfg(not(target_os = "macos"))]
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, symlink};
use std::path::{Path, PathBuf};

use serde_json::json;

type Result<T> = std::result::Result<T, String>;

struct Settings {
    name: String,
    owner: PathBuf,
    charter: PathBuf,
    home: PathBuf,
    claude_home: PathBuf,
    project: String,
    record: Option<RegistryRecord>,
    account: String,
    key: PathBuf,
    nodes: Vec<Node>,
    routes: Vec<crate::routes::Row>,
    route_refusal: Option<String>,
    reconcile: bool,
    repair: bool,
    dry_run: bool,
    digest: String,
    missing: Vec<String>,
    varied: Vec<String>,
    varied_lines: Vec<VariedLine>,
    cleanup_roots: Vec<PathBuf>,
    refused_roots: Vec<serde_json::Value>,
    locations: Vec<PathBuf>,
}

struct VariedLine {
    label: String,
    expected: String,
}

fn session_roots(source: &str) -> Result<Vec<Option<PathBuf>>> {
    let value: toml::Value = toml::from_str(source).map_err(|_| "bound-roots-config-invalid")?;
    let Some(table) = value.get("sandbox_workspace_write") else {
        return Ok(Vec::new());
    };
    let sandbox = table.as_table().ok_or("bound-roots-config-shape")?;
    let Some(roots) = sandbox.get("writable_roots") else {
        return Ok(Vec::new());
    };
    Ok(roots
        .as_array()
        .ok_or("bound-roots-config-shape")?
        .iter()
        .map(|item| item.as_str().map(PathBuf::from))
        .collect())
}

pub(crate) fn host_client_mode(home: &Path) -> Result<()> {
    repair::SelectedHome::hold(home)
        .map(drop)
        .map_err(|reason| reason.replace("bound-roots-config-", "codex-view-home-"))
}

pub(crate) fn reading_snapshot(home: &Path, name: &str) -> Result<String> {
    repair::SelectedHome::hold(home)?.private_reading(name)
}

pub(crate) fn catalogue_snapshot(home: &Path) -> Result<String> {
    repair::SelectedHome::hold(home)?
        .read("models_cache.json")?
        .ok_or_else(|| "codex-catalogue-absent".into())
}

pub(crate) fn codex_roots(home: &Path) -> Result<Vec<Option<PathBuf>>> {
    let held = repair::SelectedHome::hold(home)?;
    session_roots(&held.read("config.toml")?.unwrap_or_default())
}

struct Node {
    name: String,
    alias: String,
    host: String,
    port: String,
}

fn refused(setting: &str) -> String {
    format!("cannot resolve {setting}; supply --{setting}")
}

fn text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn name_valid(value: &str) -> bool {
    value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn ssh_value(source: &str, alias: &str, key: &str) -> String {
    let mut active = false;
    for line in source.lines() {
        let words = line.split_whitespace().collect::<Vec<_>>();
        if words
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("host"))
        {
            active = words[1..].contains(&alias);
        } else if active
            && words
                .first()
                .is_some_and(|word| word.eq_ignore_ascii_case(key))
        {
            return words.get(1).unwrap_or(&"").to_string();
        }
    }
    String::new()
}

fn aliases(source: &str, node: &str) -> Vec<String> {
    let exact = format!("{node}-worker");
    let mut aliases = Vec::new();
    for line in source.lines() {
        let words = line.split_whitespace().collect::<Vec<_>>();
        if words
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("host"))
        {
            for alias in &words[1..] {
                if alias.starts_with(&format!("{node}-")) && !aliases.iter().any(|old| old == alias)
                {
                    aliases.push((*alias).to_owned());
                }
            }
        }
    }
    if aliases.contains(&exact) {
        vec![exact]
    } else {
        aliases
    }
}

fn canonical_key(value: &str, owner: &Path) -> PathBuf {
    let path = value
        .strip_prefix("~/")
        .map_or_else(|| PathBuf::from(value), |rest| owner.join(rest));
    if value.is_empty() {
        PathBuf::new()
    } else {
        fs::canonicalize(path).unwrap_or_default()
    }
}

fn project_from_row(owner: &Path, name: &str) -> String {
    let source = text(
        &owner
            .join(".local/share/superloop-tools/loops.d")
            .join(format!("{name}.env")),
    );
    for line in source.lines() {
        let line = line
            .trim_start()
            .strip_prefix("export ")
            .unwrap_or_else(|| line.trim_start());
        if let Some((key, value)) = line.split_once('=')
            && key.trim() == "LOOP_CWD"
        {
            let value = value.trim();
            return if (value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\''))
            {
                value[1..value.len() - 1].into()
            } else {
                value.into()
            };
        }
    }
    String::new()
}

struct RegistryRecord {
    path: PathBuf,
    bytes: String,
    project: String,
}

impl RegistryRecord {
    fn plan(&self) -> serde_json::Value {
        json!({"path":self.path,"mode":0o600,"before":null,"after":self.bytes,"action":"write"})
    }

    #[cfg(target_os = "macos")]
    fn write(&self, owner: &Path) -> Result<()> {
        darwin::Registry::prepare(self, owner)?.publish()
    }

    #[cfg(not(target_os = "macos"))]
    fn write(&self, owner: &Path) -> Result<()> {
        let parent = self
            .path
            .parent()
            .ok_or("registry-record: parent missing")?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|error| format!("registry-record: {}: {error}", self.path.display()))?;
        let directory = crate::pinned::open_protected(owner, parent, owner_uid())
            .map_err(|error| error.line())?;
        let path = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(
            self.path
                .file_name()
                .ok_or("registry-record: filename missing")?,
        );
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| {
                format!(
                    "registry-record: {}: {error}; repeat preparation",
                    self.path.display()
                )
            })?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .and_then(|()| file.write_all(self.bytes.as_bytes()))
            .and_then(|()| file.sync_all())
            .map_err(|error| format!("registry-record: {}: {error}", self.path.display()))
    }
}

fn registry_record(owner: &Path, name: &str) -> Result<Option<RegistryRecord>> {
    let path = owner
        .join(".local/share/superloop-tools/loops.d")
        .join(format!("{name}.env"));
    match fs::symlink_metadata(&path) {
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("registry-record: {}: {error}", path.display())),
    }
    let configuration = loop_home::registry_path(None, owner);
    let row = loop_home::load_registry(&configuration)
        .and_then(|registry| registry.row(name, owner))
        .map_err(|error| {
            format!(
                "registry-record: {name}: {}: {}",
                configuration.display(),
                error.message()
            )
        })?;
    let session = row.session.ok_or_else(|| {
        format!(
            "registry-record: {name}: no session id: {}",
            configuration.display()
        )
    })?;
    let project = row.launch.to_string_lossy().into_owned();
    let home = row.home.to_string_lossy();
    if [name, session.as_str(), project.as_str(), home.as_ref()]
        .iter()
        .any(|value| value.contains(['\n', '\r', '\0']))
    {
        return Err(format!(
            "registry-record: {name}: multiline value: {}",
            configuration.display()
        ));
    }
    let bytes = format!(
        "LOOP_NAME={name}\nLOOP_SID={session}\nLOOP_CWD={project}\nLOOP_UID={}\nLOOP_HOME={home}\n",
        row.uid
    );
    Ok(Some(RegistryRecord {
        path,
        bytes,
        project,
    }))
}

#[allow(clippy::too_many_lines)]
fn settings(args: &[String], verify: bool) -> Result<Settings> {
    let mut values = BTreeMap::new();
    let mut flags = BTreeSet::new();
    let mut name = None;
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--reconcile" | "--repair" | "--dry-run" => {
                if !flags.insert(word.clone()) {
                    return Err("duplicate option".into());
                }
            }
            "--backend" | "--home" | "--claude-home" | "--user" | "--key" | "--project"
            | "--hosts" | "--nodes" | "--expect-digest" | "--charter" => {
                let value = words.next().ok_or("option requires a value")?;
                if values.insert(word.clone(), value.clone()).is_some() {
                    return Err("duplicate option".into());
                }
            }
            _ if !word.starts_with('-') && name.is_none() => {
                name = Some(word.clone());
            }
            _ => return Err(format!("unknown argument: {word}")),
        }
    }
    if values.get("--backend").map(String::as_str) != Some("codex") {
        return Err("--backend codex is required".into());
    }
    let name = name.ok_or("loop name is required")?;
    loop_home::validate_name(&name).map_err(|error| error.message().to_owned())?;
    let owner = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is required")?;
    let value = |key: &str| values.get(key).cloned().unwrap_or_default();
    let charter = charter(&owner, values.get("--charter"))?;
    let home = values
        .get("--home")
        .map_or_else(|| lane_home(&owner, &name), PathBuf::from);
    let claude_home = values
        .get("--claude-home")
        .map_or_else(|| claude_home(&owner, &name), PathBuf::from);
    let reconcile = flags.contains("--reconcile");
    let repair = flags.contains("--repair");
    let dry_run = flags.contains("--dry-run");
    let digest = value("--expect-digest");
    if repair && (reconcile || verify || dry_run != digest.is_empty()) {
        return Err("repair requires exactly one of --dry-run or --expect-digest HEX and excludes reconcile and check".into());
    }
    let invalid_mode = if reconcile || repair {
        verify || dry_run != digest.is_empty()
    } else {
        dry_run || !digest.is_empty()
    };
    if invalid_mode {
        return Err("reconcile requires exactly one of --dry-run or --expect-digest HEX".into());
    }
    if !digest.is_empty() && (digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("invalid expected digest".into());
    }
    let selected = value("--nodes");
    if selected.is_empty() && values.contains_key("--nodes") {
        return Err("invalid --nodes; expected one or more distinct node names".into());
    }
    let mut names = if selected.is_empty() {
        Vec::new()
    } else {
        selected.split(',').collect::<Vec<_>>()
    };
    if names.iter().any(|name| !name_valid(name))
        || names.iter().collect::<BTreeSet<_>>().len() != names.len()
    {
        return Err("invalid --nodes; expected one or more distinct node names".into());
    }
    names.sort_unstable();
    let mut missing = Vec::new();
    let selected = selected_routes(&owner, &name, &names, &value("--hosts"));
    let (routes, route_refusal) =
        match selected.and_then(|rows| registry_account(rows, values.get("--user"))) {
            Ok(rows) => (rows, None),
            Err(error) if verify => (Vec::new(), Some(error)),
            Err(error) => return Err(error),
        };
    let nodes = routes
        .iter()
        .map(|row| Node {
            name: row["node"].clone(),
            alias: row["worker_alias"].clone(),
            host: row["hostname"].clone(),
            port: row["port"].clone(),
        })
        .collect::<Vec<_>>();
    let record = if verify || repair {
        None
    } else {
        registry_record(&owner, &name)?
    };
    let project = values.get("--project").cloned().unwrap_or_else(|| {
        if reconcile {
            String::new()
        } else {
            record.as_ref().map_or_else(
                || project_from_row(&owner, &name),
                |record| record.project.clone(),
            )
        }
    });
    let account = values.get("--user").cloned().unwrap_or_else(|| {
        routes
            .first()
            .map(|row| row["account"].clone())
            .unwrap_or_default()
    });
    let key = if repair && !values.contains_key("--key") {
        repair::existing_key(&home, &owner, &nodes)?
    } else if repair {
        repair::explicit_key(&value("--key"), &owner, &home)?
    } else if values.contains_key("--key") {
        canonical_key(&value("--key"), &owner)
    } else {
        routes
            .first()
            .map(|row| canonical_key(&row["worker_identity"], &owner))
            .unwrap_or_default()
    };
    for (needed, label) in [
        (project.is_empty() && !reconcile, "project"),
        (
            nodes
                .iter()
                .any(|node| node.host.is_empty() || node.port.is_empty()),
            "hosts",
        ),
        (!nodes.is_empty() && account.is_empty(), "user"),
        (
            (!nodes.is_empty() || repair || values.contains_key("--key"))
                && (key.as_os_str().is_empty() || !key.exists()),
            "key",
        ),
    ] {
        if needed && route_refusal.is_none() {
            if !verify {
                return Err(refused(label));
            }
            missing.push(if label == "project" {
                format!("project: no LOOP_CWD in ~/.local/share/superloop-tools/loops.d/{name}.env")
            } else {
                label.into()
            });
        }
    }
    Ok(Settings {
        name,
        owner,
        charter,
        home,
        claude_home,
        project,
        record,
        account,
        key,
        nodes,
        routes,
        route_refusal,
        reconcile,
        repair,
        dry_run,
        digest,
        missing,
        varied: Vec::new(),
        varied_lines: Vec::new(),
        cleanup_roots: Vec::new(),
        refused_roots: Vec::new(),
        locations: Vec::new(),
    })
}

fn selected_routes(
    owner: &Path,
    name: &str,
    nodes: &[&str],
    hosts: &str,
) -> Result<Vec<crate::routes::Row>> {
    let source = fs::read_to_string(owner.join(".local/share/orchestration-instance/servers.md"))
        .map_err(|_| "registry-read: inspection failed")?;
    let active = crate::routes::registry(&source, name)?;
    let mut rows = if nodes.is_empty() {
        active.clone()
    } else {
        Vec::new()
    };
    for node in nodes {
        let row = active
            .iter()
            .find(|row| row["node"] == *node)
            .ok_or_else(|| format!("registry-node: {node}: no active row"))?;
        rows.push(row.clone());
    }
    if !hosts.is_empty() {
        let mut seen = BTreeSet::new();
        for entry in hosts.split(',') {
            let parts = entry.split(':').collect::<Vec<_>>();
            if parts.len() != 3
                || parts.iter().any(|part| part.is_empty())
                || !seen.insert(parts[0])
            {
                return Err(
                    "registry-node: --hosts: expected distinct NAME:HOST:PORT entries".into(),
                );
            }
            let row = rows
                .iter()
                .find(|row| row["node"] == parts[0])
                .ok_or_else(|| {
                    format!(
                        "registry-node: {}: --hosts names an unselected node",
                        parts[0]
                    )
                })?;
            if row["hostname"] != parts[1] || row["port"] != parts[2] {
                return Err(format!(
                    "registry-node: {}: --hosts differs from active row",
                    parts[0]
                ));
            }
        }
        if seen.len() != rows.len() {
            return Err(
                "registry-node: --hosts: expected exactly one entry per selected node".into(),
            );
        }
    }
    rows.sort_by(|left, right| left["node"].cmp(&right["node"]));
    Ok(rows)
}

/// `--user` keeps its grammar but admits no second source: it must repeat the account of every
/// selected active row, since the written stanzas take the account the registry names.
fn registry_account(
    rows: Vec<crate::routes::Row>,
    user: Option<&String>,
) -> Result<Vec<crate::routes::Row>> {
    if let Some(row) = user.and_then(|user| rows.iter().find(|row| row["account"] != *user)) {
        return Err(format!(
            "registry-node: {}: --user differs from active row account",
            row["node"]
        ));
    }
    Ok(rows)
}

fn worker_stanza(settings: &Settings, node: &Node) -> Result<String> {
    route_stanza(settings, node, Some(&home_key(settings)?), &settings.home)
}

/// Claude uses the registry path even when it names a symbolic link.
fn claude_worker_stanza(settings: &Settings, node: &Node) -> Result<String> {
    route_stanza(settings, node, None, &settings.claude_home)
}

fn route_stanza(
    settings: &Settings,
    node: &Node,
    local_key: Option<&Path>,
    home: &Path,
) -> Result<String> {
    let mut row = settings
        .routes
        .iter()
        .find(|row| row["node"] == node.name)
        .ok_or_else(|| format!("registry-node: {}: no active row", node.name))?
        .clone();
    row.insert("worker_alias".into(), format!("{}-worker", node.name));
    row.insert("account".into(), settings.account.clone());
    Ok(crate::routes::stanza(
        &row,
        "worker_alias",
        local_key.unwrap_or_else(|| Path::new(&row["worker_identity"])),
        &home.join("known_hosts.routes"),
        "yes",
    ))
}

pub(super) fn lane_home(owner: &Path, name: &str) -> PathBuf {
    owner.join(".config/loops").join(name).join("codex")
}

pub(crate) fn charter(owner: &Path, supplied: Option<&String>) -> Result<PathBuf> {
    let path = supplied.map_or_else(
        || owner.join(".local/share/orchestration-instance/docs/tools/worker-charter.md"),
        PathBuf::from,
    );
    std::path::absolute(path).map_err(|error| format!("--charter: {error}"))
}

pub(crate) fn validate_charter(path: &Path) -> Result<()> {
    let readable = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
        .and_then(|file| file.metadata())
        .is_ok_and(|metadata| metadata.is_file());
    if readable {
        Ok(())
    } else {
        Err(format!(
            "worker charter not found at {}; pass --charter or install the instance publication",
            path.display()
        ))
    }
}

pub(crate) fn validate_claude_charter(path: &Path) -> Result<()> {
    validate_charter(path)?;
    if fs::metadata(path).map_err(|error| error.to_string())?.len() == 0 {
        return Err(format!("empty instance publication at {}", path.display()));
    }
    Ok(())
}

pub(crate) fn prepare_claude_charter(home: &Path) -> Result<()> {
    let owner = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is absent")?;
    let charter = charter(&owner, None)?;
    validate_claude_charter(&charter).map_err(|_| format!(
        "claude-charter-source: instance publication unavailable at {}; install the instance publication",
        charter.display()
    ))?;
    let directory = claude_fs::Directory::open(&owner, home, false)?;
    directory.check_home()?;
    if directory
        .metadata("CLAUDE.md")?
        .is_some_and(|meta| meta["kind"].as_u64() == Some(u64::from(libc::S_IFREG)))
    {
        return Err(format!(
            "claude-charter-link: {} is a regular file; run prepare-signin-home --backend claude LOOP --dry-run, then apply its digest",
            home.join("CLAUDE.md").display()
        ));
    }
    if !directory.charter_link_matches(&charter)? {
        return Err(format!(
            "claude-charter-link: {} is not the instance publication link; run prepare-signin-home --backend claude LOOP --dry-run, then apply its digest",
            home.join("CLAUDE.md").display()
        ));
    }
    directory.ensure_charter_link(&charter, false)
}

fn owner_uid() -> u32 {
    #[cfg(debug_assertions)]
    if let Some(uid) = std::env::var("SUPERLOOP_SIGNIN_TEST_OWNER_UID")
        .ok()
        .and_then(|value| value.parse().ok())
    {
        return uid;
    }
    nix::unistd::Uid::effective().as_raw()
}

fn header(settings: &Settings) -> String {
    route_header(
        &settings.name,
        &settings
            .nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
    )
}

pub(super) fn route_header(name: &str, nodes: &[&str]) -> String {
    format!(
        "# Worker-server access for the {} superloop's Codex lanes.\n# Selected estate nodes; the brief scopes which alias a lane may use. Values\n# selected from the instance routes registry ({});\n# registry of record: ~/.local/share/orchestration-instance/servers.md. The key is the loop's own worker\n# key, opening only the loop's own confined account.\n",
        name,
        nodes.join(",")
    )
}

fn home_key(settings: &Settings) -> Result<PathBuf> {
    Ok(settings
        .home
        .join("keys")
        .join(settings.key.file_name().ok_or("key filename missing")?))
}

fn config(settings: &Settings) -> String {
    let project = settings.project.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "[sandbox_workspace_write]\nnetwork_access = true\n# writable_roots: add the lane clone's .git per dispatch (the sandbox excludes .git from writable paths regardless of checkout shape)\nwritable_roots = []\n\n[projects.\"{project}\"]\ntrust_level = \"trusted\"\n"
    )
}

fn link_matches(path: &Path, target: &Path) -> bool {
    path.exists() && fs::read_link(path).is_ok_and(|actual| actual == target)
}

fn canonical_auth(settings: &Settings) -> PathBuf {
    crate::credential::sign_in_dir(&settings.owner, &settings.name).join("auth.json")
}

fn canonical_ready(settings: &Settings) -> Result<bool> {
    loop_home::validate_name(&settings.name).map_err(|error| error.message().to_owned())?;
    let auth = canonical_auth(settings);
    if let Err(error) = fs::symlink_metadata(&auth) {
        return if error.kind() == std::io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(format!("sign-in-source: {error}"))
        };
    }
    let owner = owner_uid();
    #[cfg(debug_assertions)]
    let owner = std::env::var("SUPERLOOP_SIGNIN_TEST_SOURCE_OWNER_UID")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(owner);
    for (path, mode, directory) in [
        (
            crate::credential::sign_in_dir(&settings.owner, &settings.name),
            0o700,
            true,
        ),
        (auth, 0o600, false),
    ] {
        let fd = crate::pinned::open_protected(&settings.owner, &path, owner)
            .map_err(|error| format!("sign-in-source: {}", error.line()))?;
        let metadata = nix::sys::stat::fstat(&fd).map_err(|error| error.to_string())?;
        let kind = metadata.st_mode & libc::S_IFMT;
        if metadata.st_uid != owner
            || metadata.st_mode & 0o7777 != mode
            || kind
                != if directory {
                    libc::S_IFDIR
                } else {
                    libc::S_IFREG
                }
            || (!directory && metadata.st_nlink != 1)
        {
            return Err(format!(
                "sign-in-source: {} owner, mode or type",
                path.display()
            ));
        }
    }
    Ok(true)
}

fn bind_auth(settings: &Settings, home: &Path) -> Result<bool> {
    if !canonical_ready(settings)? {
        return Ok(false);
    }
    let auth = home.join("auth.json");
    let source = canonical_auth(settings);
    match fs::symlink_metadata(&auth) {
        Ok(_) if fs::read_link(&auth).is_ok_and(|target| target == source) => {}
        Ok(_) => {
            return Err(format!(
                "sign-in-link-conflict: {}; retain it until the owner confirms the canonical login and removes the old entry",
                auth.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            symlink(&source, &auth).map_err(|error| error.to_string())?;
        }
        Err(error) => return Err(error.to_string()),
    }
    Ok(true)
}

fn check_location(settings: &mut Settings) {
    let expected = lane_home(&settings.owner, &settings.name);
    let resolved_expected = fs::canonicalize(&settings.owner).map_or_else(
        |_| expected.clone(),
        |owner| lane_home(&owner, &settings.name),
    );
    if settings.home != expected {
        settings.locations.push(settings.home.clone());
    } else if let Ok(actual) = fs::canonicalize(&settings.home)
        && actual != resolved_expected
    {
        settings.locations.push(actual);
    }
    let old = settings.owner.join(format!(".codex-{}", settings.name));
    if fs::symlink_metadata(&old).is_ok() && !settings.locations.contains(&old) {
        settings.locations.push(old);
    }
    if !settings.locations.is_empty() {
        settings.missing.push("location".into());
    }
}

fn verify(mut settings: Settings) -> Result<(u8, String)> {
    match fs::symlink_metadata(settings.home.join("AGENTS.override.md")) {
        Ok(_) => settings.missing.push("codex-charter-override".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => settings.missing.push(format!(
            "codex-charter-override-inspection:{:?}",
            error.kind()
        )),
    }
    if let Some(refusal) = &settings.route_refusal {
        settings.missing.push(refusal.clone());
        return Ok(verification_report(&settings));
    }
    if validate_charter(&settings.charter).is_err() {
        settings.missing.push("charter".into());
    }
    check_location(&mut settings);
    if !settings.missing.is_empty() {
        return Ok(verification_report(&settings));
    }
    if !settings.home.is_dir() {
        settings.missing.push("home".into());
        return Ok(verification_report(&settings));
    }
    for (path, label) in [
        (settings.home.clone(), "home-mode-700"),
        (settings.home.join("keys"), "keys-mode-700"),
    ] {
        if !fs::metadata(path).is_ok_and(|m| m.is_dir() && m.mode() & 0o777 == 0o700) {
            settings.missing.push(label.into());
        }
    }
    let auth = settings.home.join("auth.json");
    if fs::symlink_metadata(&auth).is_ok_and(|m| m.is_file()) {
        settings.missing.push("sign-in-link".into());
    } else if !link_matches(&auth, &canonical_auth(&settings)) {
        settings.missing.push("sign-in".into());
    } else if !canonical_ready(&settings).unwrap_or(false) {
        settings.missing.push("sign-in-source".into());
    }
    let mut links = vec![(
        settings.home.join("AGENTS.md"),
        settings.charter.clone(),
        String::from("AGENTS.md"),
    )];
    if !settings.key.as_os_str().is_empty() {
        links.push((
            home_key(&settings)?,
            settings.key.clone(),
            format!(
                "keys/{}",
                settings
                    .key
                    .file_name()
                    .ok_or("key filename missing")?
                    .to_string_lossy()
            ),
        ));
    }
    for (path, target, label) in links {
        if !link_matches(&path, &target) {
            settings.missing.push(label);
        }
    }
    let folder = repair::SelectedHome::hold(&settings.home)?;
    verify_config(&mut settings, &folder)?;
    verify_ssh(&mut settings, &folder)?;
    Ok(verification_report(&settings))
}

fn verify_config(settings: &mut Settings, folder: &repair::SelectedHome) -> Result<()> {
    let current = match folder.read("config.toml") {
        Ok(source) => source.unwrap_or_default(),
        Err(reason) => {
            refuse_list(settings, &reason);
            return Ok(());
        }
    };
    check_grants(settings, &current)?;
    if current
        .lines()
        .any(|line| line == "sandbox_mode = \"workspace-write\"")
    {
        settings.missing.push("config-sandbox-default".into());
    }
    let expected = config(settings);
    let labels = [
        "config-workspace-section",
        "config-network",
        "config-roots-comment",
        "config-roots",
        "config-project",
        "config-trust",
    ];
    for (line, label) in expected.lines().filter(|line| !line.is_empty()).zip(labels) {
        if !current.lines().any(|existing| existing == line) {
            if matches!(label, "config-roots" | "config-project" | "config-trust") {
                settings.varied.push(label.into());
                settings.varied_lines.push(VariedLine {
                    label: label.to_owned(),
                    expected: line.to_owned(),
                });
            } else {
                settings.missing.push(label.into());
            }
        }
    }
    Ok(())
}

fn refuse_list(settings: &mut Settings, category: &str) {
    settings
        .refused_roots
        .push(json!({"path": null, "category": category}));
}

// A cleanup suggestion is never an instruction to remove a checkout.
fn check_grants(settings: &mut Settings, current: &str) -> Result<()> {
    let grants = match session_roots(current) {
        Ok(grants) => grants,
        Err(category) => {
            refuse_list(settings, &category);
            return Ok(());
        }
    };
    let mut candidates = BTreeSet::new();
    for (path, result) in
        crate::driver::codex::assess_grants(&settings.owner, &settings.home, None, grants)?
    {
        match result {
            Ok((_, true)) => {
                candidates.extend(path);
            }
            Ok(_) => {}
            Err(category) => {
                settings
                    .refused_roots
                    .push(json!({"path": path, "category": category}));
            }
        }
    }
    settings.cleanup_roots = candidates.into_iter().collect();
    Ok(())
}

fn verify_ssh(settings: &mut Settings, folder: &repair::SelectedHome) -> Result<()> {
    let current = folder.read("ssh_config")?.unwrap_or_default();
    if header(settings)
        .lines()
        .any(|line| !current.lines().any(|existing| existing == line))
    {
        settings.missing.push("ssh-header".into());
    }
    let known = settings
        .home
        .join("known_hosts.routes")
        .to_string_lossy()
        .into_owned();
    if folder.read("known_hosts.routes")?.unwrap_or_default()
        != crate::routes::known_hosts(&settings.routes)
    {
        settings.missing.push("known-hosts".into());
    }
    if settings.nodes.is_empty() {
        return Ok(());
    }
    let key = home_key(settings)?.to_string_lossy().into_owned();
    for node in &settings.nodes {
        for (option, value, label) in [
            ("hostname", node.host.as_str(), "host"),
            ("port", node.port.as_str(), "port"),
            ("user", settings.account.as_str(), "user"),
            ("identityfile", key.as_str(), "key"),
            ("identitiesonly", "yes", "identities"),
            ("userknownhostsfile", known.as_str(), "known-hosts"),
            ("globalknownhostsfile", "/dev/null", "global-hosts"),
            ("stricthostkeychecking", "yes", "host-key"),
            ("updatehostkeys", "no", "update-host-keys"),
        ] {
            if ssh_value(&current, &format!("{}-worker", node.name), option) != value {
                settings.missing.push(format!("ssh-{}-{label}", node.name));
            }
        }
    }
    Ok(())
}

fn verification_report(settings: &Settings) -> (u8, String) {
    let field = |value: serde_json::Value| {
        superloop_machine_output::encode_json(&value).expect("verification field")
    };
    let cleanup = if settings.cleanup_roots.is_empty() {
        String::new()
    } else {
        format!(
            ",\"cleanup_roots\":{}",
            field(json!(settings.cleanup_roots))
        )
    };
    let location = if settings.locations.is_empty() {
        String::new()
    } else {
        format!(
            ",\"location\":{}",
            field(json!(
                settings
                    .locations
                    .iter()
                    .map(|actual| json!({
                        "actual": actual,
                        "expected": lane_home(&settings.owner, &settings.name),
                    }))
                    .collect::<Vec<_>>()
            ))
        )
    };
    let observation = if settings.nodes.is_empty() && settings.route_refusal.is_none() {
        ",\"observations\":[\"no-active-routes\"]"
    } else {
        ""
    };
    let refused = if settings.refused_roots.is_empty() {
        String::new()
    } else {
        format!(
            ",\"refused_roots\":{}",
            field(json!(settings.refused_roots))
        )
    };
    let ok = settings.missing.is_empty() && settings.refused_roots.is_empty();
    (
        u8::from(!ok),
        format!(
            "{{\"loop\":{},\"home\":{},\"charter\":{},\"ok\":{},\"missing\":{},\"varied\":{},\"varied_lines\":{}{location}{observation}{cleanup}{refused}}}",
            field(json!(settings.name)),
            field(json!(settings.home)),
            field(json!(settings.charter)),
            ok,
            field(json!(settings.missing)),
            field(json!(settings.varied)),
            field(json!(
                settings
                    .varied_lines
                    .iter()
                    .map(|line| json!({
                        "label": line.label,
                        "expected": line.expected,
                        "actual": null,
                    }))
                    .collect::<Vec<_>>()
            ))
        ),
    )
}

#[cfg(target_os = "macos")]
mod darwin {
    use super::{RegistryRecord, Result, StagedHome, owner_uid};
    use nix::errno::Errno;
    use nix::fcntl::{AtFlags, OFlag, openat, readlinkat};
    use nix::sys::stat::{Mode, fchmod, fstat, fstatat, mkdirat};
    use nix::unistd::{UnlinkatFlags, unlinkat};
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::Write as _;
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::{Component, Path};
    use std::sync::atomic::{AtomicU64, Ordering};
    use superloop_cli_common::darwin::{RenameFlags, renameat2};

    pub(super) fn check_directory(fd: &OwnedFd) -> Result<()> {
        let stat = fstat(fd).map_err(|error| error.to_string())?;
        if stat.st_uid != owner_uid()
            || stat.st_mode & libc::S_IFMT != libc::S_IFDIR
            || stat.st_mode & 0o022 != 0
            || loop_home::custody::has_extended_acl(fd).map_err(|error| error.to_string())?
        {
            return Err("sign-in-parent-owner-mode-type".into());
        }
        Ok(())
    }

    // Validate before creating children, including when a prefix is absent.
    pub(super) fn parent(owner: &Path, path: &Path) -> Result<OwnedFd> {
        let relative = path
            .strip_prefix(owner)
            .map_err(|_| "sign-in parent outside owner home")?;
        let mut fd = crate::home::pin_parent(owner, owner_uid()).map_err(|error| error.line())?;
        check_directory(&fd)?;
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err("invalid sign-in parent component".into());
            };
            match mkdirat(&fd, name, Mode::S_IRWXU) {
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(error) => return Err(error.to_string()),
            }
            fd = openat(
                &fd,
                name,
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| error.to_string())?;
            check_directory(&fd)?;
        }
        Ok(fd)
    }

    fn matches(parent: &OwnedFd, name: &OsStr, held: &impl AsFd) -> bool {
        let Ok(named) = fstatat(parent, name, AtFlags::AT_SYMLINK_NOFOLLOW) else {
            return false;
        };
        fstat(held).is_ok_and(|stat| (stat.st_dev, stat.st_ino) == (named.st_dev, named.st_ino))
    }

    // Keep each created inode open to prevent inode reuse. Never recursively
    // remove a directory or unlink an entry that we did not create.
    pub(super) struct Entry {
        parent: OwnedFd,
        name: OsString,
        object: File,
    }

    impl Entry {
        pub(super) fn held(
            parent: &OwnedFd,
            name: impl AsRef<OsStr>,
            object: &OwnedFd,
        ) -> Result<Self> {
            Ok(Self {
                parent: parent.try_clone().map_err(|error| error.to_string())?,
                name: name.as_ref().to_owned(),
                object: File::from(object.try_clone().map_err(|error| error.to_string())?),
            })
        }

        pub(super) fn link(
            parent: &OwnedFd,
            name: impl AsRef<OsStr>,
            target: &Path,
        ) -> Result<Self> {
            let name = name.as_ref();
            let held = openat(
                parent,
                name,
                OFlag::from_bits_retain(libc::O_SYMLINK) | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
                Mode::empty(),
            )
            .map_err(|error| error.to_string())?;
            let stat = fstat(&held).map_err(|error| error.to_string())?;
            if stat.st_mode & libc::S_IFMT != libc::S_IFLNK
                || readlinkat(parent, name).map_err(|error| error.to_string())?
                    != target.as_os_str()
                || !matches(parent, name, &held)
            {
                return Err("sign-in staging link changed".into());
            }
            Self::held(parent, name, &held)
        }

        fn current(&self) -> bool {
            matches(&self.parent, &self.name, &self.object)
        }

        fn remove(&self) {
            let Ok(stat) = self.object.metadata() else {
                return;
            };
            let flags = if stat.is_dir() {
                UnlinkatFlags::RemoveDir
            } else {
                UnlinkatFlags::NoRemoveDir
            };
            if self.current() {
                let _removed = unlinkat(&self.parent, self.name.as_os_str(), flags);
            }
        }
    }

    impl StagedHome {
        fn current(&self) -> bool {
            matches(&self.parent, OsStr::new(&self.name), &self.directory)
        }

        pub(super) fn check_for_publication(&self) -> Result<()> {
            let keys = self.created.first().ok_or("sign-in staging keys absent")?;
            // Count both held directories, then recheck every expected name
            // against its held inode. An unknown entry must not be published.
            let mut remaining = self.created.len();
            for dir in [self.directory.as_fd(), keys.object.as_fd()] {
                let mut entries = nix::dir::Dir::openat(
                    dir,
                    ".",
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|error| error.to_string())?;
                for entry in entries.iter() {
                    let entry = entry.map_err(|error| error.to_string())?;
                    if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
                        remaining = remaining
                            .checked_sub(1)
                            .ok_or("unknown sign-in staging entry")?;
                    }
                }
            }
            if remaining != 0 || !self.created.iter().all(Entry::current) || !self.current() {
                return Err("sign-in staging changed before publication".into());
            }
            Ok(())
        }

        pub(super) fn cleanup(&self) {
            if !self.current() {
                return;
            }
            // The first tracked entry is keys. If moved, leave its contents alone.
            if self.created.first().is_some_and(|keys| !keys.current()) {
                return;
            }
            for entry in self.created.iter().rev() {
                entry.remove();
            }
            if self.current() {
                let _removed = unlinkat(&self.parent, self.name.as_str(), UnlinkatFlags::RemoveDir);
            }
        }
    }

    pub(super) struct Registry {
        temporary: Entry,
        name: OsString,
        published: bool,
    }

    impl Registry {
        pub(super) fn prepare(record: &RegistryRecord, owner: &Path) -> Result<Self> {
            let path = &record.path;
            let name = path
                .file_name()
                .ok_or("registry-record: filename missing")?;
            let directory = parent(
                owner,
                path.parent().ok_or("registry-record: parent missing")?,
            )
            .map_err(|error| format!("registry-record: {}: {error}", path.display()))?;
            Self::stage(directory, name, &record.bytes)
                .map_err(|error| format!("registry-record: {}: {error}", path.display()))
        }

        fn stage(directory: OwnedFd, name: &OsStr, bytes: &str) -> std::io::Result<Self> {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            match fstatat(&directory, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
                Err(Errno::ENOENT) => {}
                Ok(_) => return Err(Errno::EEXIST.into()),
                Err(error) => return Err(error.into()),
            }
            let temporary = format!(
                ".registry.{}.{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let mode = Mode::S_IRUSR | Mode::S_IWUSR;
            let file = openat(
                &directory,
                temporary.as_str(),
                OFlag::O_WRONLY
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_NOFOLLOW
                    | OFlag::O_CLOEXEC,
                mode,
            )?;
            let mut registry = Self {
                temporary: Entry {
                    parent: directory,
                    name: temporary.into(),
                    object: File::from(file),
                },
                name: name.to_owned(),
                published: false,
            };
            let file = &mut registry.temporary.object;
            fchmod(&*file, mode)?;
            file.write_all(bytes.as_bytes())?;
            file.sync_all()?;
            Ok(registry)
        }

        pub(super) fn publish(mut self) -> Result<()> {
            let entry = &self.temporary;
            if !entry.current() {
                return Err("registry-record: staging file changed".into());
            }
            renameat2(
                &entry.parent,
                entry.name.as_os_str(),
                &entry.parent,
                self.name.as_os_str(),
                RenameFlags::RENAME_NOREPLACE,
            )
            .map_err(|error| format!("registry-record: {error}"))?;
            self.published = true;
            Ok(())
        }
    }

    impl Drop for Registry {
        fn drop(&mut self) {
            if !self.published {
                self.temporary.remove();
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        /// ´test:unit:darwin-signin-registry-retains-parent-and-refuses-collisions´
        #[test]
        fn darwin_signin_registry_retains_parent_and_refuses_collisions() {
            let fixture = tempfile::tempdir().unwrap();
            let owner = fixture.path().canonicalize().unwrap();
            fs::set_permissions(&owner, fs::Permissions::from_mode(0o700)).unwrap();
            let rows = owner.join("registry/rows");
            let record = RegistryRecord {
                path: rows.join("alpha.env"),
                bytes: "LOOP_NAME=alpha\n".into(),
                project: String::new(),
            };
            let registry = Registry::prepare(&record, &owner).unwrap();
            assert!(!record.path.exists());
            let moved = owner.join("moved");
            fs::rename(&rows, &moved).unwrap();
            fs::create_dir(&rows).unwrap();
            registry.publish().unwrap();
            let published = moved.join("alpha.env");
            assert_eq!(fs::read_to_string(&published).unwrap(), record.bytes);
            assert_eq!(fs::metadata(published).unwrap().mode() & 0o7777, 0o600);
            assert!(!record.path.exists());
            let registry = Registry::prepare(&record, &owner).unwrap();
            fs::write(&record.path, b"existing").unwrap();
            assert!(registry.publish().is_err());
            assert_eq!(fs::read(&record.path).unwrap(), b"existing");
            assert_eq!(fs::read_dir(&rows).unwrap().count(), 1);
            let target = owner.join("target");
            fs::create_dir(&target).unwrap();
            symlink(&target, owner.join("linked")).unwrap();
            assert!(parent(&owner, &owner.join("linked/child")).is_err());
            assert!(!target.join("child").exists());
        }

        /// ´test:unit:darwin-signin-cleanup-retains-substituted-and-unknown-entries´
        #[test]
        fn darwin_signin_cleanup_retains_substituted_and_unknown_entries() {
            let fixture = tempfile::tempdir().unwrap();
            let owner = fixture.path().canonicalize().unwrap();
            let root = owner.join("stage");
            let keys = root.join("keys");
            fs::create_dir_all(&keys).unwrap();
            let target = owner.join("source");
            fs::write(&target, b"source").unwrap();
            symlink(&target, keys.join("key")).unwrap();
            symlink(&target, root.join("AGENTS.md")).unwrap();
            let directory: OwnedFd = File::open(&root).unwrap().into();
            let held_keys: OwnedFd = File::open(&keys).unwrap().into();
            let created = vec![
                Entry::held(&directory, "keys", &held_keys).unwrap(),
                Entry::link(&held_keys, "key", &target).unwrap(),
                Entry::link(&directory, "AGENTS.md", &target).unwrap(),
            ];
            let stage = StagedHome {
                parent: File::open(&owner).unwrap().into(),
                directory,
                name: "stage".into(),
                created,
                published: false,
            };
            stage.check_for_publication().unwrap();
            fs::write(root.join("other"), b"unknown").unwrap();
            assert!(stage.check_for_publication().is_err());
            fs::remove_file(root.join("other")).unwrap();
            fs::remove_file(root.join("AGENTS.md")).unwrap();
            fs::write(root.join("AGENTS.md"), b"replacement").unwrap();
            assert!(stage.check_for_publication().is_err());
            fs::write(root.join("other"), b"unknown").unwrap();
            drop(stage);
            assert!(!keys.exists());
            assert_eq!(fs::read(root.join("AGENTS.md")).unwrap(), b"replacement");
            assert_eq!(fs::read(root.join("other")).unwrap(), b"unknown");
            assert_eq!(fs::read(&target).unwrap(), b"source");
        }
    }
}

struct StagedHome {
    parent: OwnedFd,
    directory: OwnedFd,
    name: String,
    #[cfg(not(target_os = "macos"))]
    path: PathBuf,
    #[cfg(target_os = "macos")]
    created: Vec<darwin::Entry>,
    #[cfg(target_os = "macos")]
    published: bool,
}

fn staged_directory(parent: &OwnedFd, name: &str) -> Result<OwnedFd> {
    use nix::fcntl::OFlag;
    #[cfg(not(target_os = "macos"))]
    use nix::fcntl::{OpenHow, ResolveFlag, openat2};
    #[cfg(target_os = "macos")]
    use superloop_cli_common::darwin::{OpenHow, ResolveFlag, openat2};
    let directory = openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map_err(|error| error.to_string())?;
    let metadata = nix::sys::stat::fstat(&directory).map_err(|error| error.to_string())?;
    if metadata.st_uid != owner_uid()
        || metadata.st_mode & libc::S_IFMT != libc::S_IFDIR
        || metadata.st_mode & 0o7777 != 0o700
    {
        return Err("sign-in-stage-owner-mode-type".into());
    }
    #[cfg(target_os = "macos")]
    darwin::check_directory(&directory)?;
    Ok(directory)
}

impl Drop for StagedHome {
    fn drop(&mut self) {
        #[cfg(not(target_os = "macos"))]
        let _cleanup = fs::remove_dir_all(&self.path);
        #[cfg(target_os = "macos")]
        if !self.published {
            self.cleanup();
        }
    }
}

fn stage_home(settings: &Settings) -> Result<StagedHome> {
    static NEXT_STAGE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent = settings.home.parent().ok_or("home parent missing")?;
    #[cfg(not(target_os = "macos"))]
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .map_err(|error| error.to_string())?;
    #[cfg(not(target_os = "macos"))]
    let directory = crate::pinned::open_protected(&settings.owner, parent, owner_uid())
        .map_err(|error| error.line())?;
    #[cfg(target_os = "macos")]
    let directory = darwin::parent(&settings.owner, parent)?;
    let metadata = nix::sys::stat::fstat(&directory).map_err(|error| error.to_string())?;
    if metadata.st_uid != owner_uid()
        || metadata.st_mode & libc::S_IFMT != libc::S_IFDIR
        || metadata.st_mode & 0o022 != 0
    {
        return Err("sign-in-parent-owner-mode-type".into());
    }
    #[cfg(debug_assertions)]
    if std::env::var_os("SUPERLOOP_SIGNIN_TEST_REPLACE_PARENT").is_some() {
        fs::rename(parent, parent.with_extension("pinned")).map_err(|e| e.to_string())?;
        fs::create_dir(parent).map_err(|e| e.to_string())?;
    }
    loop {
        let sequence = NEXT_STAGE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("codex.new.{}.{sequence}", std::process::id());
        match nix::sys::stat::mkdirat(&directory, name.as_str(), nix::sys::stat::Mode::S_IRWXU) {
            Ok(()) => {
                #[cfg(not(target_os = "macos"))]
                let path =
                    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(&name);
                return Ok(StagedHome {
                    directory: staged_directory(&directory, &name)?,
                    parent: directory,
                    name,
                    #[cfg(not(target_os = "macos"))]
                    path,
                    #[cfg(target_os = "macos")]
                    created: Vec::new(),
                    #[cfg(target_os = "macos")]
                    published: false,
                });
            }
            Err(nix::errno::Errno::EEXIST) => {}
            Err(error) => return Err(error.to_string()),
        }
    }
}

fn stage_contents(settings: &Settings) -> Result<(StagedHome, bool)> {
    let staged = stage_home(settings)?;
    #[cfg(target_os = "macos")]
    let mut staged = staged;
    nix::sys::stat::mkdirat(&staged.directory, "keys", nix::sys::stat::Mode::S_IRWXU)
        .map_err(|e| e.to_string())?;
    let keys = staged_directory(&staged.directory, "keys")?;
    #[cfg(target_os = "macos")]
    staged
        .created
        .push(darwin::Entry::held(&staged.directory, "keys", &keys)?);
    let mut ssh = header(settings);
    for node in &settings.nodes {
        ssh.push_str(&worker_stanza(settings, node)?);
    }
    for (name, bytes) in [
        ("config.toml", config(settings)),
        ("ssh_config", ssh),
        (
            "known_hosts.routes",
            crate::routes::known_hosts(&settings.routes),
        ),
    ] {
        use nix::fcntl::OFlag;
        #[cfg(not(target_os = "macos"))]
        use nix::fcntl::{OpenHow, ResolveFlag, openat2};
        #[cfg(target_os = "macos")]
        use superloop_cli_common::darwin::{OpenHow, ResolveFlag, openat2};
        let file = openat2(
            &staged.directory,
            name,
            OpenHow::new()
                .flags(
                    OFlag::O_WRONLY
                        | OFlag::O_CREAT
                        | OFlag::O_EXCL
                        | OFlag::O_NOFOLLOW
                        | OFlag::O_CLOEXEC,
                )
                .mode(nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR)
                .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
        )
        .map_err(|e| e.to_string())?;
        #[cfg(target_os = "macos")]
        staged
            .created
            .push(darwin::Entry::held(&staged.directory, name, &file)?);
        nix::sys::stat::fchmod(
            &file,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .map_err(|e| e.to_string())?;
        fs::File::from(file)
            .write_all(bytes.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    if !settings.key.as_os_str().is_empty() {
        let name = settings.key.file_name().ok_or("key filename missing")?;
        nix::unistd::symlinkat(&settings.key, &keys, name).map_err(|e| e.to_string())?;
        #[cfg(target_os = "macos")]
        staged
            .created
            .push(darwin::Entry::link(&keys, name, &settings.key)?);
    }
    nix::unistd::symlinkat(&settings.charter, &staged.directory, "AGENTS.md")
        .map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    staged.created.push(darwin::Entry::link(
        &staged.directory,
        "AGENTS.md",
        &settings.charter,
    )?);
    let linked = canonical_ready(settings)?;
    if linked {
        nix::unistd::symlinkat(&canonical_auth(settings), &staged.directory, "auth.json")
            .map_err(|e| e.to_string())?;
        #[cfg(target_os = "macos")]
        staged.created.push(darwin::Entry::link(
            &staged.directory,
            "auth.json",
            &canonical_auth(settings),
        )?);
    }
    #[cfg(debug_assertions)]
    if std::env::var_os("SUPERLOOP_SIGNIN_TEST_CREATE_FAILURE").is_some() {
        return Err("injected creation failure before publication".into());
    }
    Ok((staged, linked))
}

fn create(settings: &Settings, enrolled: bool) -> Result<String> {
    #[cfg(not(target_os = "macos"))]
    use nix::fcntl as platform;
    #[cfg(target_os = "macos")]
    use superloop_cli_common::darwin as platform;

    let (staged, linked) = stage_contents(settings)?;
    #[cfg(target_os = "macos")]
    let mut staged = staged;
    #[cfg(target_os = "macos")]
    let registry = settings
        .record
        .as_ref()
        .map(|record| darwin::Registry::prepare(record, &settings.owner))
        .transpose()?;
    #[cfg(target_os = "macos")]
    staged.check_for_publication()?;
    platform::renameat2(
        &staged.parent,
        staged.name.as_str(),
        &staged.parent,
        settings.home.file_name().ok_or("home name missing")?,
        platform::RenameFlags::RENAME_NOREPLACE,
    )
    .map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    {
        staged.published = true;
        if let Some(record) = registry {
            record
                .publish()
                .map_err(|error| format!("{error}; home already published, repeat preparation"))?;
        }
    }
    if !enrolled {
        let _written = writeln!(
            std::io::stderr().lock(),
            "Owner: run superloop-lane prepare-signin-home --backend codex {} --owner-call login, then prepare again to bind the lane home. Probe from the private owner workspace with the roster's explicit model and effort:\nsuperloop-lane prepare-signin-home --backend codex {} --owner-call probe MODEL EFFORT",
            settings.name,
            settings.name,
        );
    }
    Ok(format!(
        "CODEX-HOME {} READY{}{}",
        settings.name,
        if settings.nodes.is_empty() {
            " routes=no-active-routes"
        } else {
            ""
        },
        if linked {
            format!(" sign-in-link={}", canonical_auth(settings).display())
        } else {
            String::new()
        }
    ))
}

// Use exactly the ordinary host driver's registry and selected owner home.
// Boxed and custody dispatch select their execution homes separately.
fn claude_overview() -> Result<(u8, String)> {
    let owner = crate::caller_home().map_err(|error| error.to_string())?;
    let path = loop_home::registry_path(std::env::var_os("ENTER_LOOP_REGISTRY").as_deref(), &owner);
    let registry = loop_home::load_registry(&path).map_err(|error| error.message().to_owned())?;
    let (active, evidence) = claude_scan::overview();
    let mut rows = vec![format!("process-evidence={evidence}")];
    let mut status = 0;
    let records = registry.rows(&owner);
    let names = records
        .iter()
        .map(|row| row.name.clone())
        .collect::<Vec<_>>();
    for row in records {
        let host = if loop_home::workers_settings::read_host_execution_settings(
            &owner, &row, None, "claude", None,
        )
        .is_ok()
        {
            "configured"
        } else {
            "review"
        };
        let name = row.name;
        let home = claude_home(&owner, &name);
        let result = match claude::exclusion_report(&home, &name, &names) {
            Ok(report) => report,
            Err(error) => {
                status = 1;
                let reason = error
                    .strip_prefix("claude-home-path: absent component ")
                    .map_or_else(
                        || error.clone(),
                        |part| format!("claude-home-absent: missing {part}"),
                    );
                reason.replace(['\n', '\r'], " ")
            }
        };
        let paths = claude_rewrite::spellings(&owner, &name, "destination");
        let activity = if paths.iter().any(|path| active.contains(path.as_bytes())) {
            "busy"
        } else if evidence == "complete" {
            "idle"
        } else {
            "unconfirmed"
        };
        let config = owner.join(".config/loops").join(&name);
        let pilot = match fs::symlink_metadata(config.join("install-generation.json")) {
            Ok(meta) if meta.is_file() => "yes",
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => "no",
            _ => "unknown",
        };
        let signing = match fs::symlink_metadata(loop_home::custody_tier(&owner, &name)) {
            Ok(meta) if meta.is_dir() => "custody",
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => "check",
            _ => "unknown",
        };
        let boxed = match crate::read_worker_settings(&owner, &name) {
            Ok(settings) if settings.backend_argv.contains_key("codex") => "yes",
            Ok(_) => "no",
            Err(_)
                if fs::symlink_metadata(config.join("workers.toml"))
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                "no"
            }
            Err(_) => "unknown",
        };
        rows.push(format!(
            "{name} activity={activity} signing={signing} box={pilot} boxed-codex={boxed} host-claude={host} {result}"
        ));
    }
    Ok((status, rows.join("\n")))
}

fn outside_call(name: &str, words: &[String]) -> Result<(u8, String)> {
    loop_home::validate_name(name).map_err(|_| "codex-outside-name")?;
    let owner = crate::caller_home().map_err(|_| "codex-outside-account")?;
    let registry = loop_home::load_registry(&loop_home::registry_path(None, &owner))
        .map_err(|_| "codex-outside-registry")?;
    let _row = registry
        .row(name, &owner)
        .map_err(|_| "codex-outside-registration")?;
    let custody = crate::credential::sign_in_dir(&owner, name);
    let held =
        claude_fs::Directory::open(&owner, &custody, false).map_err(|_| "codex-outside-custody")?;
    held.check_home().map_err(|_| "codex-outside-mode")?;
    for leaf in [
        "config.toml",
        "AGENTS.md",
        "AGENTS.override.md",
        ".codex",
        "hooks.json",
        "skills",
        "rules",
        "plugins",
        "profiles",
    ] {
        if held.metadata(leaf)?.is_some() {
            return Err("codex-outside-nonempty-settings".into());
        }
    }
    if let Some(meta) = held.metadata("auth.json")?
        && (meta["kind"] != nix::libc::S_IFREG
            || meta["owner"] != nix::unistd::Uid::effective().as_raw()
            || meta["mode"] != 0o600)
    {
        return Err("codex-outside-auth-custody".into());
    }
    crate::driver::owner_call(&owner, &custody, words)?;
    Ok((0, String::new()))
}

fn refuse_override(home: &Path) -> Result<()> {
    let override_path = home.join("AGENTS.override.md");
    match fs::symlink_metadata(&override_path) {
        Ok(_) => Err(format!(
            "codex-charter-override: {}: remove before preparation",
            override_path.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("codex-charter-override: {error}")),
    }
}

/// Dispatch the sign-in preparation and inspection forms from the built lane binary.
#[must_use]
#[allow(clippy::too_many_lines)] // Preparation and its reported outcome use one owned path.
pub fn command(args: &[String], check: bool) -> u8 {
    let result = (|| {
        if !check
            && let [flag, backend, name, call, words @ ..] = args
            && flag == "--backend"
            && backend == "codex"
            && call == "--owner-call"
        {
            return outside_call(name, words);
        }
        if check && args == ["--backend", "claude", "--all"] {
            return claude_overview();
        }
        if args.windows(2).any(|pair| pair == ["--backend", "claude"]) {
            return claude::run(args, check).map(|out| (0, out));
        }
        let settings = settings(args, check)?;
        if check {
            return verify(settings);
        }
        let workers_path = settings
            .owner
            .join(".config/loops")
            .join(&settings.name)
            .join("workers.toml");
        let receipt_path = settings
            .owner
            .join(".config/loops")
            .join(&settings.name)
            .join("lanes/codex/auth.member.json");
        let enrolled = workers_path.exists()
            && match loop_home::workers_settings::read_codex_workers_settings(&workers_path) {
                Ok(settings) => settings.contains_key("codex_member"),
                Err(_) if !receipt_path.exists() => false,
                Err(error) => return Err(error.message().to_owned()),
            };
        validate_charter(&settings.charter)?;
        refuse_override(&settings.home)?;
        let expected = lane_home(&settings.owner, &settings.name);
        if settings.home != expected {
            return Err(format!(
                "location: {} expected {}; migrate the home at deployment",
                settings.home.display(),
                expected.display()
            ));
        }
        if settings.reconcile {
            return reconcile::run(&settings).map(|out| (0, out));
        }
        if settings.repair {
            return repair::run(settings).map(|out| (0, out));
        }
        if fs::symlink_metadata(&settings.home).is_ok() {
            let meta = fs::symlink_metadata(&settings.home).map_err(|error| error.to_string())?;
            if !meta.is_dir() || meta.uid() != owner_uid() || meta.mode() & 0o7777 != 0o700 {
                return Err("sign-in-home-owner-mode-type".into());
            }
            if let Some(record) = &settings.record {
                record.write(&settings.owner)?;
            }
            if canonical_ready(&settings)? {
                bind_auth(&settings, &settings.home)?;
                return Ok((
                    0,
                    format!(
                        "CODEX-HOME {} SIGN-IN-LINKED sign-in-link={}{}",
                        settings.name,
                        canonical_auth(&settings).display(),
                        if settings.nodes.is_empty() {
                            " routes=no-active-routes"
                        } else {
                            ""
                        }
                    ),
                ));
            }
            return Ok((
                3,
                format!("home already exists: {}", settings.home.display()),
            ));
        }
        let out = create(&settings, enrolled)?;
        #[cfg(not(target_os = "macos"))]
        if let Some(record) = &settings.record {
            record.write(&settings.owner)?;
        }
        Ok((0, out))
    })();
    match result {
        Ok((status, output)) if status != 3 => {
            if writeln!(std::io::stdout().lock(), "{output}").is_err() {
                1
            } else {
                status
            }
        }
        Ok((status, error)) => {
            let _written = writeln!(
                std::io::stderr().lock(),
                "superloop-lane signin-home: {error}"
            );
            status
        }
        Err(error) => {
            let _written = writeln!(
                std::io::stderr().lock(),
                "superloop-lane signin-home: {error}"
            );
            2
        }
    }
}

pub(crate) fn claude_home(owner: &Path, name: &str) -> PathBuf {
    owner.join(".config/loops").join(name).join("claude")
}

/// Owner-side isolated Agy CLI home for one registered loop.
#[must_use]
pub fn agy_home(owner: &Path, loop_name: &str) -> PathBuf {
    owner.join(".config/loops").join(loop_name).join("agy")
}
