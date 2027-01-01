//! The shared grammar and runs-root grant check for a loop's workers settings.

use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "macos")]
use superloop_cli_common::darwin::OFlagExt as _;

use nix::fcntl::{OFlag, open};
#[cfg(not(target_os = "macos"))]
use nix::fcntl::{OpenHow, ResolveFlag, openat2};
use nix::sys::stat::{FileStat, fstat};
#[cfg(target_os = "macos")]
use superloop_cli_common::darwin::{OpenHow, ResolveFlag, openat2};

use crate::{LoopError, LoopRecord};

const RETIRED_SETTINGS: &[(&str, &str)] = &[(
    "driver_bin",
    "set driver_argv = [PATH, \"driver\", \"start\", \"--backend\", \"codex\"]",
)];

fn retired_setting(table: &toml::Table) -> Option<LoopError> {
    RETIRED_SETTINGS.iter().find_map(|(name, replacement)| {
        table.contains_key(*name).then(|| {
            let path = std::env::current_exe()
                .ok()
                .and_then(|entry| {
                    let owner = nix::unistd::Uid::effective().as_raw();
                    owner_executable(&entry, owner).ok()?;
                    let driver = entry.with_file_name("superloop-lane");
                    owner_executable(&driver, owner).ok()?;
                    driver.to_str().map(str::to_owned)
                })
                .map_or_else(
                    || "PATH".to_owned(),
                    |path| toml::Value::String(path).to_string(),
                );
            refusal(
                "retired-setting",
                format!("{name}; {}", replacement.replace("PATH", &path)),
            )
        })
    })
}

/// Check an executable through held, link-free path components immediately before an owner act.
///
/// # Errors
///
/// Refuses a path whose parent or inode the loop identity could replace.
pub fn owner_executable(path: &Path, owner_uid: u32) -> Result<(), LoopError> {
    let stat = checked_file_at(
        path,
        Path::new("/"),
        "owner-program",
        Some(owner_uid),
        |stat| {
            let trusted_owner =
                stat.st_uid == owner_uid || stat.st_uid == 0 || stat.st_uid == 65534;
            let sticky_root =
                (stat.st_uid == 0 || stat.st_uid == 65534) && stat.st_mode & 0o1777 == 0o1777;
            trusted_owner && (stat.st_mode & 0o022 == 0 || sticky_root)
        },
    )?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_mode & 0o111 == 0
        || stat.st_mode & 0o022 != 0
        || !(stat.st_uid == owner_uid || stat.st_uid == 0 || stat.st_uid == 65534)
    {
        return Err(refusal(
            "owner-program",
            format!("{} is not an owner-controlled executable", path.display()),
        ));
    }
    Ok(())
}

fn checked_file_at(
    path: &Path,
    anchor: &Path,
    kind: &'static str,
    owner_uid: Option<u32>,
    parent_safe: impl Fn(&FileStat) -> bool,
) -> Result<FileStat, LoopError> {
    let relative = path.strip_prefix(anchor).map_err(|_| {
        refusal(
            kind,
            owner_uid.map_or_else(
                || format!("{} is outside {}", path.display(), anchor.display()),
                |_| format!("{} is not absolute", path.display()),
            ),
        )
    })?;
    let parts = relative.components().collect::<Vec<_>>();
    if parts.is_empty()
        || parts
            .iter()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(refusal(
            kind,
            format!("{} is not a plain absolute path", path.display()),
        ));
    }
    let mut parent = open(
        anchor,
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(|error| refusal(kind, error.to_string()))?;
    for (index, part) in parts.iter().enumerate() {
        let stat = fstat(&parent).map_err(|error| refusal(kind, error.to_string()))?;
        if !parent_safe(&stat) {
            let owner_detail =
                owner_uid.map_or_else(String::new, |uid| format!(", owner uid {uid}"));
            return Err(refusal(
                kind,
                format!(
                    "{} has a replaceable parent at component {index}: uid {} mode {:04o}{owner_detail}",
                    path.display(),
                    stat.st_uid,
                    stat.st_mode & 0o7777
                ),
            ));
        }
        let last = index + 1 == parts.len();
        parent = openat2(
            &parent,
            Path::new(part.as_os_str()),
            OpenHow::new()
                .flags(
                    OFlag::O_PATH
                        | OFlag::O_CLOEXEC
                        | if last {
                            OFlag::empty()
                        } else {
                            OFlag::O_DIRECTORY
                        },
                )
                .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
        )
        .map_err(|error| refusal(kind, format!("{}: {error}", path.display())))?;
    }
    fstat(&parent).map_err(|error| refusal(kind, error.to_string()))
}

/// Verify one platform file through link-free, nonreplaceable path components.
///
/// # Errors
///
/// Refuses a path with a link, a caller-owned or writable parent, or a file the caller can replace.
pub fn platform_file(path: &Path, caller_uid: u32) -> Result<(), LoopError> {
    platform_file_at(path, Path::new("/"), 0, caller_uid)
}

/// Verify the same policy beneath a chosen root and owner for isolated fixtures.
///
/// # Errors
///
/// Refuses a linked, nonregular, writable or differently owned file or parent.
pub fn platform_file_at(
    path: &Path,
    anchor: &Path,
    platform_uid: u32,
    caller_uid: u32,
) -> Result<(), LoopError> {
    let stat = checked_file_at(path, anchor, "platform-file", None, |stat| {
        stat.st_uid == platform_uid && stat.st_uid != caller_uid && stat.st_mode & 0o022 == 0
    })?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_uid != platform_uid
        || stat.st_uid == caller_uid
        || stat.st_mode & 0o022 != 0
    {
        return Err(refusal(
            "platform-file",
            format!("{} is not a protected platform file", path.display()),
        ));
    }
    Ok(())
}

/// Read the durable runs root from the session owner's trusted workers file.
///
/// The registered loop UID is deliberately not the settings owner. The registry
/// grants the root; this setting selects it without widening that grant.
///
/// # Errors
///
/// Refuses an absent setting, unsafe source, malformed value or registry mismatch.
pub fn read_runs_root(
    caller_home: &Path,
    row: &LoopRecord,
    granted_root: Option<&Path>,
) -> Result<PathBuf, LoopError> {
    read_runs_root_for_owner(
        caller_home,
        row,
        granted_root,
        nix::unistd::Uid::effective().as_raw(),
    )
}

pub(crate) fn read_runs_root_for_owner(
    caller_home: &Path,
    row: &LoopRecord,
    granted_root: Option<&Path>,
    owner: u32,
) -> Result<PathBuf, LoopError> {
    crate::validate_name(&row.name)?;
    let path = crate::driver_launch::settings_path(caller_home, &row.name);
    let source = crate::driver_launch::read_driver_setting(&path, owner)?;
    let table = validate_workers_settings(&source, &path)?;
    required_runs_root(&table, row, granted_root)
}

pub(crate) fn required_runs_root(
    table: &toml::Table,
    row: &LoopRecord,
    granted_root: Option<&Path>,
) -> Result<PathBuf, LoopError> {
    let root = table
        .get("runs_root")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            refusal(
                "runs_root_required",
                "runs_root is absent from workers settings",
            )
        })?;
    validate_workers_grant(table, row, granted_root)?;
    Ok(PathBuf::from(root))
}

fn refusal(kind: &str, detail: impl AsRef<str>) -> LoopError {
    LoopError::refusal(format!("{kind}: {}", detail.as_ref()))
}

fn absolute(value: &str) -> bool {
    Path::new(value).is_absolute()
        && !value.contains(',')
        && !value.bytes().any(|byte| byte.is_ascii_control())
        && !value.split('/').any(|part| part == "." || part == "..")
}

/// Decode one configured executable vector without shell interpretation.
///
/// # Errors
///
/// Refuses a missing vector, a nonabsolute program, or invalid argument bytes.
pub fn executable_argv(value: Option<&toml::Value>, key: &str) -> Result<Vec<String>, LoopError> {
    let list = value.and_then(toml::Value::as_array).ok_or_else(|| {
        refusal(
            "missing-setting",
            format!("{key} must be a nonempty argument array"),
        )
    })?;
    let words = list
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|word| !word.contains('\0'))
                .map(str::to_owned)
                .ok_or_else(|| {
                    refusal(
                        "bad-setting",
                        format!("{key} must contain strings without NUL"),
                    )
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if words.first().is_none_or(|program| !absolute(program)) {
        return Err(refusal(
            "bad-setting",
            format!("{key} must start with an absolute path without dotted components or commas"),
        ));
    }
    Ok(words)
}

/// Executable selectors read from an owner-controlled workers settings file.
#[derive(Clone, Debug)]
pub struct ExecutionSettings {
    /// Exact driver program and fixed arguments.
    pub driver_argv: Vec<String>,
    /// Exact backend program and fixed arguments for each configured backend.
    pub backend_argv: std::collections::BTreeMap<String, Vec<String>>,
    /// The trusted file that supplied these values.
    pub path: PathBuf,
    /// Host source for backend vectors, when separate from the loop settings.
    pub host_settings_path: Option<PathBuf>,
    /// Validated loop runs root, when this settings file supplies one.
    pub runs_root: Option<PathBuf>,
    /// The same validated settings assign this loop to shared Codex access.
    pub codex_member_assigned: bool,
}

impl ExecutionSettings {
    /// Carry selected values across the entry's clean environment boundary.
    #[must_use]
    pub fn environment(&self) -> Vec<String> {
        let mut evidence = serde_json::json!({"path": self.path, "driver_argv": self.driver_argv, "backend_argv": self.backend_argv});
        if let Some(path) = &self.host_settings_path {
            evidence["host_settings_path"] = serde_json::json!(path);
        }
        let mut assignments = vec![
            format!("LANE_DRIVER_ARGV={}", serde_json::json!(self.driver_argv)),
            format!("LANE_BACKEND_ARGV={}", serde_json::json!(self.backend_argv)),
            format!("LANE_SETTINGS_EVIDENCE={}", evidence),
        ];
        if self.codex_member_assigned {
            assignments.push("SUPERLOOP_CODEX_COMMAND_HOLD=1".into());
        }
        assignments
    }
}

/// Read executable selectors through the entry's pinned settings reader.
/// Ordinary entry may carry an empty backend map; a selected backend requires its vector.
///
/// # Errors
///
/// Refuses unsafe settings, a changed runs-root grant, or missing selectors.
pub fn read_execution_settings(
    caller_home: &Path,
    row: &LoopRecord,
    granted_root: Option<&Path>,
    backend: Option<&str>,
) -> Result<ExecutionSettings, LoopError> {
    let path = crate::driver_launch::settings_path(caller_home, &row.name);
    let source =
        crate::driver_launch::read_driver_setting(&path, nix::unistd::Uid::effective().as_raw())?;
    let table = validate_workers_settings(&source, &path)?;
    validate_workers_grant(&table, row, granted_root)?;
    let driver_argv = executable_argv(table.get("driver_argv"), "driver_argv")?;
    let empty = toml::Table::new();
    let vendors = match table.get("backend_argv").and_then(toml::Value::as_table) {
        Some(vendors) => vendors,
        None if backend.is_none() => &empty,
        None => {
            return Err(refusal(
                "missing-setting",
                "backend_argv is absent from workers settings",
            ));
        }
    };
    if let Some(backend) = backend {
        executable_argv(vendors.get(backend), &format!("backend_argv.{backend}"))?;
    }
    let backend_argv = vendors
        .iter()
        .map(|(name, value)| {
            executable_argv(Some(value), &format!("backend_argv.{name}"))
                .map(|argv| (name.clone(), argv))
        })
        .collect::<Result<_, _>>()?;
    Ok(ExecutionSettings {
        driver_argv,
        backend_argv,
        path,
        host_settings_path: None,
        codex_member_assigned: table.contains_key("codex_member"),
        runs_root: table
            .get("runs_root")
            .and_then(toml::Value::as_str)
            .map(PathBuf::from),
    })
}

/// Read loop driver settings and one complete owner host backend file.
///
/// # Errors
/// Refuses unsafe custody, malformed host grammar, or an absent selected backend.
pub fn read_host_execution_settings(
    caller_home: &Path,
    row: &LoopRecord,
    granted_root: Option<&Path>,
    backend: &str,
    explicit_path: Option<&Path>,
) -> Result<ExecutionSettings, LoopError> {
    crate::driver_launch::DriverBackend::parse(backend)?;
    let per_loop = caller_home
        .join(".config/loops")
        .join(&row.name)
        .join("host-workers.toml");
    let path = explicit_path.map_or_else(
        || match std::fs::symlink_metadata(&per_loop) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::driver_launch::host_settings_path(caller_home)
            }
            _ => per_loop,
        },
        Path::to_path_buf,
    );
    let mut settings = read_execution_settings(caller_home, row, granted_root, None)?;
    let owner = nix::unistd::Uid::effective().as_raw();
    let source = if explicit_path.is_some() {
        crate::driver_launch::read_explicit_host_setting(&path, owner)
    } else {
        crate::driver_launch::read_host_setting(&path, owner)
    }?;
    let table = validate_host_backend_settings(&source, &path)?;
    if !table.contains_key(backend) {
        return Err(refusal(
            "missing-setting",
            format!(
                "backend_argv.{backend} is absent from owner host settings {}",
                path.display()
            ),
        ));
    }
    settings.backend_argv = table;
    settings.host_settings_path = Some(path);
    Ok(settings)
}

fn validate_host_backend_settings(
    source: &str,
    path: &Path,
) -> Result<std::collections::BTreeMap<String, Vec<String>>, LoopError> {
    let value: toml::Value = toml::from_str(source).map_err(|_| {
        refusal(
            "settings-toml",
            format!("{}: malformed TOML", path.display()),
        )
    })?;
    let table = value
        .as_table()
        .ok_or_else(|| refusal("bad-setting", "host settings must be a table"))?;
    if table.len() != 1 || !table.contains_key("backend_argv") {
        return Err(refusal(
            "bad-setting",
            format!(
                "owner host settings {} allow only backend_argv",
                path.display()
            ),
        ));
    }
    let backends = table
        .get("backend_argv")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            refusal(
                "bad-setting",
                format!(
                    "backend_argv must be a table in owner host settings {}",
                    path.display()
                ),
            )
        })?;
    backends
        .iter()
        .map(|(name, value)| {
            if name != "codex" && name != "claude" && name != "agy" {
                return Err(refusal(
                    "bad-setting",
                    format!(
                        "unknown host backend_argv key: {name} in owner host settings {}",
                        path.display()
                    ),
                ));
            }
            executable_argv(Some(value), &format!("backend_argv.{name}"))
                .map_err(|error| {
                    LoopError::refusal(format!(
                        "{} in owner host settings {}",
                        error.message(),
                        path.display()
                    ))
                })
                .map(|argv| (name.clone(), argv))
        })
        .collect()
}

fn positive(table: &toml::Table, key: &str) -> bool {
    table
        .get(key)
        .and_then(toml::Value::as_integer)
        .and_then(|value| u32::try_from(value).ok())
        .is_some_and(|value| value > 0)
}

fn valid_host(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_lowercase()
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
        && !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
}

fn codex_source_line(source: &str, offset: usize) -> usize {
    source.as_bytes()[..offset.min(source.len())]
        .split(|&byte| byte == b'\n')
        .count()
}

fn codex_key_offset(item: &toml_edit::Item, keys: &[&str]) -> Option<usize> {
    let (key, tail) = keys.split_first()?;
    if let Some(table) = item.as_table() {
        let offset = table.key(key)?.span()?.start;
        return if tail.is_empty() {
            Some(offset)
        } else {
            table
                .get(key)
                .and_then(|next| codex_key_offset(next, tail))
                .or(Some(offset))
        };
    }
    let inline = item.as_value()?.as_inline_table()?;
    let offset = inline.key(key)?.span()?.start;
    if tail.is_empty() {
        return Some(offset);
    }
    let next = inline.get(key)?.as_inline_table();
    next.and_then(|table| codex_inline_key_offset(table, tail))
        .or(Some(offset))
}

fn codex_inline_key_offset(table: &toml_edit::InlineTable, keys: &[&str]) -> Option<usize> {
    let (key, tail) = keys.split_first()?;
    let offset = table.key(key)?.span()?.start;
    if tail.is_empty() {
        return Some(offset);
    }
    table
        .get(key)
        .and_then(toml_edit::Value::as_inline_table)
        .and_then(|next| codex_inline_key_offset(next, tail))
        .or(Some(offset))
}

fn codex_setting_error(source: &str, path: &Path, keys: &[&str], remedy: &str) -> LoopError {
    // The value table loses key spans; keep the parsed document read-only for diagnostics.
    let offset = source
        .parse::<toml_edit::Document<String>>()
        .ok()
        .and_then(|document| codex_key_offset(document.as_item(), keys));
    let line = offset.map_or(1, |offset| codex_source_line(source, offset));
    refusal(
        "bad-setting",
        format!("{}:{line}: {}: {remedy}", path.display(), keys.join(".")),
    )
}

fn codex_loop_error(
    source: &str,
    path: &Path,
    member: &str,
    index: usize,
    remedy: &str,
) -> LoopError {
    let offset = source
        .parse::<toml_edit::Document<String>>()
        .ok()
        .and_then(|document| {
            document
                .as_table()
                .get("codex_members")?
                .as_table()?
                .get(member)?
                .as_table()?
                .get("allowed_loops")?
                .as_value()?
                .as_array()?
                .get(index)?
                .span()
                .map(|span| span.start)
        });
    if let Some(offset) = offset {
        return refusal(
            "bad-setting",
            format!(
                "{}:{}: codex_members.{member}.allowed_loops: {remedy}",
                path.display(),
                codex_source_line(source, offset)
            ),
        );
    }
    codex_setting_error(
        source,
        path,
        &["codex_members", member, "allowed_loops"],
        remedy,
    )
}

fn codex_syntax_error(source: &str, path: &Path, error: &toml::de::Error) -> LoopError {
    let offset = error
        .span()
        .map_or(0, |span| span.start)
        .min(source.len().saturating_sub(1));
    refusal(
        "settings-toml",
        format!(
            "{}:{}: malformed TOML: {}",
            path.display(),
            codex_source_line(source, offset),
            error.message()
        ),
    )
}

fn nested_codex_member(table: &toml::Table, path: &mut Vec<String>) -> Option<Vec<String>> {
    for (name, value) in table {
        path.push(name.clone());
        if name == "codex_member" && path.len() > 1 {
            return Some(path.clone());
        }
        if let Some(children) = value.as_table()
            && let Some(found) = nested_codex_member(children, path)
        {
            return Some(found);
        }
        path.pop();
    }
    None
}

fn validate_codex_settings(
    source: &str,
    path: &Path,
    table: &toml::Table,
) -> Result<(), LoopError> {
    let valid_name = crate::mail::valid_identity_name;
    if let Some(keys) = nested_codex_member(table, &mut Vec::new()) {
        return Err(codex_setting_error(
            source,
            path,
            &keys.iter().map(String::as_str).collect::<Vec<_>>(),
            "codex_member belongs at top level; put it above the first [table]",
        ));
    }
    if let Some(value) = table.get("codex_member")
        && !value.as_str().is_some_and(valid_name)
    {
        return Err(codex_setting_error(
            source,
            path,
            &["codex_member"],
            "use one quoted member name starting with a lowercase letter or digit, then lowercase letters, digits and hyphens",
        ));
    }
    let Some(value) = table.get("codex_members") else {
        return Ok(());
    };
    let members = value.as_table().ok_or_else(|| {
        codex_setting_error(
            source,
            path,
            &["codex_members"],
            "codex_members is a keeper table; to enrol this loop, use codex_member = \"NAME\"",
        )
    })?;
    for (name, value) in members {
        if !valid_name(name) {
            return Err(codex_setting_error(
                source,
                path,
                &["codex_members", name],
                "member names start with a lowercase letter or digit, then use lowercase letters, digits and hyphens",
            ));
        }
        let fields = value.as_table().ok_or_else(|| {
            codex_setting_error(
                source,
                path,
                &["codex_members", name],
                "use a table with allowed_loops",
            )
        })?;
        if fields.len() != 1 || !fields.contains_key("allowed_loops") {
            let offending = fields
                .keys()
                .find(|key| key.as_str() != "allowed_loops")
                .map_or("allowed_loops", String::as_str);
            return Err(codex_setting_error(
                source,
                path,
                &["codex_members", name, offending],
                "supply only allowed_loops in each member table",
            ));
        }
        let loops = fields["allowed_loops"].as_array().ok_or_else(|| {
            codex_setting_error(
                source,
                path,
                &["codex_members", name, "allowed_loops"],
                "allowed_loops must be an array",
            )
        })?;
        if let Some(index) = loops
            .iter()
            .position(|value| !value.as_str().is_some_and(valid_name))
        {
            return Err(codex_loop_error(
                source,
                path,
                name,
                index,
                "allowed_loops must contain quoted loop names starting with a lowercase letter or digit, then lowercase letters, digits and hyphens",
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        if let Some(index) = loops
            .iter()
            .position(|value| !seen.insert(value.as_str().unwrap_or_default()))
        {
            return Err(codex_loop_error(
                source,
                path,
                name,
                index,
                "allowed_loops must not repeat a loop",
            ));
        }
    }
    Ok(())
}

/// Resolve an enrolled loop against its keeper's explicit member grant.
///
/// # Errors
/// Refuses a missing assignment, unknown member, or a member that does not grant the loop.
pub fn codex_member_grant(
    loop_name: &str,
    assigned: &toml::Table,
    keeper_name: &str,
    keeper_path: &Path,
    keeper: &toml::Table,
) -> Result<String, LoopError> {
    let member = assigned
        .get("codex_member")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            refusal(
                "codex-member-absent",
                format!("{loop_name}: set codex_member"),
            )
        })?;
    let members = keeper
        .get("codex_members")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            refusal(
                "codex-keeper-absent",
                format!(
                    "{keeper_name} at {} has no codex_members keeper table",
                    keeper_path.display()
                ),
            )
        })?;
    let loops = members
        .get(member)
        .and_then(toml::Value::as_table)
        .and_then(|row| row.get("allowed_loops"))
        .and_then(toml::Value::as_array)
        .ok_or_else(|| {
            refusal(
                "codex-member-unknown",
                format!(
                    "{keeper_name} at {} has no grant for member {member}",
                    keeper_path.display()
                ),
            )
        })?;
    if !loops.iter().any(|name| name.as_str() == Some(loop_name)) {
        return Err(refusal(
            "codex-member-grant",
            format!(
                "{keeper_name} at {}: member {member} does not grant loop {loop_name}",
                keeper_path.display()
            ),
        ));
    }
    Ok(member.to_owned())
}

/// Read a loop's owner-held workers settings through the entry's pinned reader.
///
/// # Errors
/// Refuses unsafe custody or a malformed settings file.
pub fn read_codex_workers_settings(path: &Path) -> Result<toml::Table, LoopError> {
    let source =
        crate::driver_launch::read_driver_setting(path, nix::unistd::Uid::effective().as_raw())?;
    validate_workers_settings(&source, path)
}

/// Validate the complete settings grammar used by both the entry and the lane.
///
/// # Errors
///
/// Refuses malformed values and names every unknown setting.
#[allow(clippy::too_many_lines)]
pub fn validate_workers_settings(source: &str, path: &Path) -> Result<toml::Table, LoopError> {
    let value: toml::Value =
        toml::from_str(source).map_err(|error| codex_syntax_error(source, path, &error))?;
    let table = value.as_table().ok_or_else(|| {
        refusal(
            "settings-toml",
            format!("{}: expected a table", path.display()),
        )
    })?;
    let allowed = [
        "runs_root",
        "backend_argv",
        "driver_argv",
        "entry_bin",
        "image_digest",
        "template_dir",
        "resources",
        "socket_dir",
        "vendor_hosts",
        "sandbox_mode",
        "retention",
        "attempt_wall_seconds",
        "context_threshold",
        "workspace_policy",
        "codex_members",
        "codex_member",
        "codex_routes",
    ];
    validate_codex_settings(source, path, table)?;
    if let Some(routes) = table.get("codex_routes") {
        let routes = routes.as_array().ok_or_else(|| {
            codex_setting_error(
                source,
                path,
                &["codex_routes"],
                "use [\"host\"] until access checks are available for box and door starts",
            )
        })?;
        let mut seen = std::collections::BTreeSet::new();
        for route in routes {
            let name = route.as_str().ok_or_else(|| {
                codex_setting_error(
                    source,
                    path,
                    &["codex_routes"],
                    "route names must be quoted; use [\"host\"]",
                )
            })?;
            if name != "host" || !seen.insert(name) {
                return Err(codex_setting_error(
                    source,
                    path,
                    &["codex_routes"],
                    "only host is available now; remove box and door until access checks are available for those routes, and list host only once",
                ));
            }
        }
        if table.get("codex_member").is_none() {
            return Err(codex_setting_error(
                source,
                path,
                &["codex_routes"],
                "add this loop's codex_member assignment first",
            ));
        }
    }
    if let Some(value) = table.get("workspace_policy") {
        validate_workspace_policy(value)?;
    }
    if let Some(error) = retired_setting(table) {
        return Err(error);
    }
    if let Some(key) = table.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(refusal(
            "unknown-setting",
            format!("{}: {key}", path.display()),
        ));
    }
    for key in ["runs_root", "entry_bin", "template_dir", "socket_dir"] {
        if let Some(value) = table.get(key) {
            let text = value
                .as_str()
                .ok_or_else(|| refusal("bad-setting", format!("{key} must be a string")))?;
            if !absolute(text) {
                return Err(refusal(
                    "bad-setting",
                    format!(
                        "{key} must be an absolute path without dotted components or commas: {text}"
                    ),
                ));
            }
        }
    }
    if let Some(value) = table.get("driver_argv") {
        executable_argv(Some(value), "driver_argv")?;
    }
    if let Some(value) = table.get("image_digest") {
        let text = value
            .as_str()
            .ok_or_else(|| refusal("bad-setting", "image_digest must be a string"))?;
        if text.len() != 71
            || !text.starts_with("sha256:")
            || !text[7..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(refusal(
                "bad-setting",
                "image_digest must be sha256: followed by 64 lowercase hex digits",
            ));
        }
    }
    if let Some(value) = table.get("sandbox_mode")
        && !matches!(
            value.as_str(),
            Some("workspace-write" | "danger-full-access")
        )
    {
        return Err(refusal(
            "bad-setting",
            "sandbox_mode must be workspace-write or danger-full-access",
        ));
    }
    if let Some(value) = table.get("retention")
        && value.as_str() != Some("keep")
    {
        return Err(refusal("retention-policy", "retention must be keep"));
    }
    if let Some(value) = table.get("attempt_wall_seconds")
        && value
            .as_integer()
            .and_then(|seconds| u64::try_from(seconds).ok())
            .is_none_or(|seconds| seconds == 0)
    {
        return Err(refusal(
            "attempt-wall",
            "attempt_wall_seconds must be a positive integer",
        ));
    }
    if let Some(value) = table.get("context_threshold")
        && value
            .as_float()
            .is_none_or(|fraction| !fraction.is_finite() || fraction <= 0.0 || fraction >= 1.0)
    {
        return Err(refusal(
            "context-threshold",
            "context_threshold must be a finite fraction above zero and below one",
        ));
    }
    if let Some(value) = table.get("resources") {
        let resources = value
            .as_table()
            .ok_or_else(|| refusal("bad-setting", "resources must be an inline table"))?;
        if let Some(key) = resources
            .keys()
            .find(|key| !["memory_bytes", "pids_max", "cpu_shares"].contains(&key.as_str()))
        {
            return Err(refusal("unknown-setting", format!("resources.{key}")));
        }
        if resources
            .get("memory_bytes")
            .and_then(toml::Value::as_integer)
            .and_then(|value| u64::try_from(value).ok())
            .is_none_or(|value| value == 0)
        {
            return Err(refusal(
                "bad-setting",
                "missing or invalid resources.memory_bytes",
            ));
        }
        for key in ["pids_max", "cpu_shares"] {
            if !positive(resources, key) {
                return Err(refusal("bad-setting", format!("missing or invalid {key}")));
            }
        }
    }
    for key in ["backend_argv", "vendor_hosts"] {
        let Some(value) = table.get(key) else {
            continue;
        };
        let vendors = value
            .as_table()
            .ok_or_else(|| refusal("bad-setting", format!("{key} must be an inline table")))?;
        for (vendor, values) in vendors {
            if !["codex", "claude"].contains(&vendor.as_str()) {
                return Err(refusal(
                    "bad-setting",
                    format!("{key} has unknown vendor {vendor}"),
                ));
            }
            if key == "backend_argv" {
                executable_argv(Some(values), &format!("backend_argv.{vendor}"))?;
            }
            let list = values.as_array().ok_or_else(|| {
                refusal("bad-setting", format!("{key}.{vendor} must be an array"))
            })?;
            let mut seen = std::collections::BTreeSet::new();
            for (index, item) in list.iter().enumerate() {
                let text = item.as_str().ok_or_else(|| {
                    refusal(
                        "bad-setting",
                        format!("{key}.{vendor} must contain strings"),
                    )
                })?;
                if key == "backend_argv" && index == 0 && !absolute(text) {
                    return Err(refusal(
                        "bad-setting",
                        format!(
                            "{key} must be an absolute path without dotted components or commas: {text}"
                        ),
                    ));
                }
                if key == "vendor_hosts" && (!valid_host(text) || !seen.insert(text)) {
                    return Err(refusal(
                        "bad-setting",
                        format!("{key}.{vendor} has an invalid or repeated hostname: {text}"),
                    ));
                }
            }
            if key == "backend_argv" && list.is_empty() {
                return Err(refusal(
                    "bad-setting",
                    format!("{key}.{vendor} must be nonempty"),
                ));
            }
        }
    }
    Ok(table.clone())
}

/// Refuse settings that widen the registry's runs root.
///
/// # Errors
///
/// Refuses a widened root.
pub fn validate_workers_grant(
    table: &toml::Table,
    _row: &LoopRecord,
    runs_root: Option<&Path>,
) -> Result<(), LoopError> {
    if table
        .get("runs_root")
        .and_then(toml::Value::as_str)
        .is_some_and(|root| Some(Path::new(root)) != runs_root)
    {
        return Err(refusal(
            "settings-grant",
            "runs_root differs from the registry row",
        ));
    }
    Ok(())
}

/// A loop publishes policy identities, not per-run workspace configuration.
fn validate_workspace_policy(value: &toml::Value) -> Result<(), LoopError> {
    let table = value
        .as_table()
        .filter(|table| table.len() == 2)
        .ok_or_else(|| {
            refusal(
                "bad-setting",
                "workspace_policy requires exactly quick_policy_digest and blacklist_digest",
            )
        })?;
    for key in ["quick_policy_digest", "blacklist_digest"] {
        if table
            .get(key)
            .and_then(toml::Value::as_str)
            .is_none_or(|digest| {
                digest.len() != 64
                    || !digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        {
            return Err(refusal(
                "bad-setting",
                "workspace_policy requires lowercase SHA-256 digests",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod workspace_policy_tests {
    use super::*;
    /// A workspace policy with two full digests passes, while a shortened first digest or an unexpected field fails validation.
    ///
    /// ´claim:loophome:workspace-policy-reader-requires-both-published-digests´
    /// ´test:unit:workspace-policy-reader-requires-both-published-digests´
    #[test]
    fn workspace_policy_reader_requires_both_published_digests() {
        let source = format!(
            "workspace_policy = {{ quick_policy_digest = {:?}, blacklist_digest = {:?} }}",
            "a".repeat(64),
            "b".repeat(64)
        );
        validate_workers_settings(&source, Path::new("/fixture/workers.toml"))
            .expect("published identities");
        for bad in [
            source.replace(&"a".repeat(64), "short"),
            source.replace("blacklist_digest", "other_digest"),
            source.replace("quick_policy_digest", "extra = 1, quick_policy_digest"),
        ] {
            assert!(validate_workers_settings(&bad, Path::new("/fixture/workers.toml")).is_err());
        }
    }

    /// A host route for agy gives it no place in a boxed worker’s backend or vendor host table.
    ///
    /// # Panics
    /// Panics if boxed workers settings admit an Agy backend or vendor host.
    /// ´claim:loophome:boxed-workers-settings-reject-agy-vendor´
    /// ´test:unit:boxed-workers-settings-reject-agy-vendor´
    #[test]
    fn boxed_workers_settings_reject_agy_vendor() {
        for source in [
            "backend_argv = { agy = [\"/usr/bin/agy\"] }",
            "vendor_hosts = { agy = [\"example.invalid\"] }",
        ] {
            let error = validate_workers_settings(source, Path::new("/fixture/workers.toml"))
                .expect_err("boxed Agy must refuse");
            assert!(error.message().contains("unknown vendor agy"));
        }
    }
}

#[cfg(test)]
mod codex_member_tests {
    use super::*;

    /// A Codex member can omit the route list or name the host once, and any other route points back to the setting’s line.
    ///
    /// # Panics
    /// Panics if a route list changes the default or accepts an unsafe route.
    /// ´claim:loophome:codex-routes-remain-host-only-until-other-routes-are-proven´
    /// ´test:unit:codex-routes-default-to-host-only´
    #[test]
    fn codex_routes_default_to_host_only() {
        let path = Path::new("/fixture/workers.toml");
        let default =
            validate_workers_settings("codex_member = \"amber\"\n", path).expect("default routes");
        assert!(default.get("codex_routes").is_none());
        let explicit = validate_workers_settings(
            "codex_member = \"amber\"\ncodex_routes = [\"host\"]\n",
            path,
        )
        .expect("explicit routes");
        assert_eq!(
            explicit["codex_routes"]
                .as_array()
                .expect("route array")
                .len(),
            1
        );
        for bad in [
            "codex_member = \"amber\"\ncodex_routes = [\"host\", \"host\"]\n",
            "codex_member = \"amber\"\ncodex_routes = [\"other\"]\n",
            "codex_member = \"amber\"\ncodex_routes = [\"box\"]\n",
            "codex_member = \"amber\"\ncodex_routes = [\"door\"]\n",
            "codex_routes = [\"host\"]\n",
        ] {
            assert!(validate_workers_settings(bad, path).is_err());
        }
        let error =
            validate_workers_settings("codex_member = \"amber\"\ncodex_routes = [\"box\"]\n", path)
                .expect_err("unproved route");
        assert!(
            error
                .message()
                .contains("/fixture/workers.toml:2: codex_routes")
        );
    }

    /// Ordinary entry passes three settings strings byte for byte, and assigning a Codex member adds a hold on commands.
    ///
    /// # Panics
    /// Panics if an unenrolled loop's entry transport gains a route-hold word.
    /// ´claim:loophome:unenrolled-entry-transport-keeps-its-environment´
    /// ´test:unit:unenrolled-entry-settings-transport-is-byte-equal´
    #[test]
    fn unenrolled_entry_settings_transport_is_byte_equal() {
        let ordinary = ExecutionSettings {
            driver_argv: vec!["/usr/bin/driver".into()],
            backend_argv: std::collections::BTreeMap::new(),
            path: PathBuf::from("/fixture/workers.toml"),
            host_settings_path: None,
            runs_root: None,
            codex_member_assigned: false,
        };
        assert_eq!(
            ordinary.environment().join("\n"),
            "LANE_DRIVER_ARGV=[\"/usr/bin/driver\"]\nLANE_BACKEND_ARGV={}\nLANE_SETTINGS_EVIDENCE={\"backend_argv\":{},\"driver_argv\":[\"/usr/bin/driver\"],\"path\":\"/fixture/workers.toml\"}"
        );
        let mut enrolled = ordinary;
        enrolled.codex_member_assigned = true;
        assert_eq!(
            enrolled.environment().last().map(String::as_str),
            Some("SUPERLOOP_CODEX_COMMAND_HOLD=1")
        );
    }

    /// An assignment works only with the keeper’s grant for the same loop, and a rejected grant names the keeper and settings file.
    ///
    /// ´claim:loophome:codex-member-grant-requires-assignment-and-allowance´
    /// ´test:unit:codex-assignment-and-grant-are-separate´
    #[test]
    fn codex_assignment_and_grant_are_separate() {
        let path = Path::new("/fixture/workers.toml");
        let unassigned =
            validate_workers_settings("retention = \"keep\"\n", path).expect("ordinary settings");
        assert!(!unassigned.contains_key("codex_member"));
        let assigned = validate_workers_settings("codex_member = \"amber\"\n", path)
            .expect("member assignment");
        let keeper =
            validate_workers_settings("codex_members.amber.allowed_loops = [\"alpha\"]\n", path)
                .expect("member grant");
        assert_eq!(
            codex_member_grant("alpha", &assigned, "keeper", path, &keeper).expect("allowed"),
            "amber"
        );
        assert!(
            codex_member_grant("alpha", &unassigned, "keeper", path, &keeper)
                .expect_err("absent assignment")
                .message()
                .contains("codex-member-absent")
        );
        assert!(
            codex_member_grant("beta", &assigned, "keeper", path, &keeper)
                .expect_err("missing grant")
                .message()
                .contains("codex-member-grant")
        );
        let unknown =
            validate_workers_settings("codex_members.blue.allowed_loops = [\"alpha\"]\n", path)
                .expect("other member");
        for error in [
            codex_member_grant("beta", &assigned, "keeper", path, &keeper)
                .expect_err("missing grant"),
            codex_member_grant("alpha", &assigned, "keeper", path, &unknown)
                .expect_err("unknown member"),
        ] {
            let detail = error.message();
            assert!(detail.contains("keeper"), "{detail}");
            assert!(detail.contains("/fixture/workers.toml"), "{detail}");
        }
    }

    /// A bad member name, misplaced key or broken list points to its source line and tells the operator how to fix it.
    ///
    /// ´claim:loophome:codex-member-settings-name-source-and-repair´
    /// ´test:unit:codex-settings-refusals-name-source-line-and-remedy´
    #[test]
    fn codex_settings_refusals_name_source_line_and_remedy() {
        let path = Path::new("/fixture/workers.toml");
        // The text is the file as typed, including the table form that writers emit.
        for (source, line, words) in [
            (
                "# note\nretention = \"keep\"\n\n\"codex_member\" = \"Bad\"\n",
                4,
                "codex_member: use one quoted member name",
            ),
            (
                "retention = \"keep\"\n[vendor_hosts]\ncodex_member = \"amber\"\n",
                3,
                "codex_member belongs at top level; put it above",
            ),
            (
                "[codex_members.amber]\nallowed_loops = [\"alpha\"]\ncodex_member = \"amber\"\n",
                3,
                "codex_member belongs at top level; put it above",
            ),
            (
                "[codex_members.amber]\nallowed_loops = [\"alpha\"]\n[codex_members.blue]\nextra = true\n",
                4,
                "codex_members.blue.extra: supply only allowed_loops",
            ),
            (
                "[codex_members.amber]\nallowed_loops = [\n  \"alpha\",\n  \"Bad\",\n]\n",
                4,
                "allowed_loops must contain quoted loop names",
            ),
            (
                "codex_member = \"amber\"\ncodex_member = \"blue\"\n",
                2,
                "malformed TOML: duplicate key",
            ),
            (
                "codex_members.amber.allowed_loops = [\"alpha\"]\n[codex_members.amber]\n",
                2,
                "malformed TOML: duplicate key",
            ),
            (
                "[[codex_members]]\nallowed_loops = [\"alpha\"]\n",
                1,
                "codex_members is a keeper table; to enrol this loop, use codex_member",
            ),
            (
                "codex_members.\"Amber\".allowed_loops = [\"alpha\"]\n",
                1,
                "codex_members.Amber: member names start",
            ),
            (
                "codex_members.\"amber_2\".allowed_loops = [\"alpha\"]\n",
                1,
                "codex_members.amber_2: member names start",
            ),
            (
                "codex_members = \"amber\"\n",
                1,
                "to enrol this loop, use codex_member",
            ),
            (
                "[codex_members.amber]\nallowed_loops = [\"alpha\" \"beta\"]\n",
                2,
                "malformed TOML: missing comma between array elements",
            ),
            (
                "[codex_members.amber]\nallowed_loops = [\n  \"alpha\"\n  \"beta\",\n]\n",
                4,
                "malformed TOML: missing comma between array elements",
            ),
        ] {
            let error = validate_workers_settings(source, path).expect_err("unsafe settings");
            let detail = error.message();
            assert!(
                detail.contains(&format!("/fixture/workers.toml:{line}:")),
                "{detail}"
            );
            assert!(detail.contains(words), "{detail}");
        }
    }
}
