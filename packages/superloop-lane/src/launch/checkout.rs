//! Prepare a clean owner-controlled checkout from one complete preserved checkpoint.

use super::*;
#[cfg(not(target_os = "macos"))]
use nix::sys::memfd::{MFdFlags, memfd_create};
#[cfg(not(target_os = "macos"))]
use std::io::{Seek as _, SeekFrom};
use std::os::unix::process::CommandExt;
use std::path::Component;
use std::process::Stdio;
#[cfg(target_os = "macos")]
use superloop_cli_common::darwin::OFlagExt as _;

const LANE_GIT_NAME: &str = "Lane Worker";
const LANE_GIT_EMAIL: &str = "worker@invalid";
static NEXT_PUBLICATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    static FAIL_PUBLICATION_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_AFTER_OPEN_ONCE: std::cell::Cell<Option<PublicationFault>> = const { std::cell::Cell::new(None) };
    static FAIL_UNLINK_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum PublicationFault {
    Write,
    Rename,
}

#[derive(Debug)]
pub struct CheckoutRequest {
    pub loop_name: String,
    pub run: String,
    pub repo: String,
    pub into: PathBuf,
    pub dry_run: bool,
    pub invocation_token: Option<String>,
}

/// Parse the private checkout form.
/// # Errors
/// Refuses an incomplete or invalid request vector.
pub fn parse_private_argv(args: &[String]) -> Result<(CheckoutRequest, &Path), LaneError> {
    let [
        _,
        loop_name,
        run,
        into_flag,
        into,
        home_flag,
        owner_home,
        repo_flag,
        repo,
        rest @ ..,
    ] = args
    else {
        return Err(LaneError::input(
            "checkout-private",
            "private checkout form is incomplete",
        ));
    };
    if into_flag != "--into" || home_flag != "--owner-home" || repo_flag != "--repo" {
        return Err(LaneError::input(
            "checkout-private",
            "private checkout form is invalid",
        ));
    }
    let mut words = vec![
        loop_name.clone(),
        run.clone(),
        "--repo".into(),
        repo.clone(),
        "--into".into(),
        into.clone(),
    ];
    let token = if rest == ["--dry-run"] {
        words.push("--dry-run".into());
        None
    } else if let [flag, token] = rest
        && flag == "--token"
    {
        Some(token.clone())
    } else {
        return Err(LaneError::input(
            "checkout-private",
            "private checkout form is invalid",
        ));
    };
    let mut request = CheckoutRequest::parse(&words)?;
    request.invocation_token = token;
    Ok((request, Path::new(owner_home)))
}

/// Build the private checkout words used by the public command.
///
/// # Errors
///
/// Refuses a destination or owner home that cannot be passed as a path word.
pub fn private_checkout_argv(
    request: &CheckoutRequest,
    owner_home: &Path,
    token: Option<&str>,
) -> Result<Vec<String>, LaneError> {
    let mut argv = vec![
        "_checkout".into(),
        request.loop_name.clone(),
        request.run.clone(),
        "--into".into(),
        crate::pinned::path_word(&request.into, "checkout-destination")?,
        "--owner-home".into(),
        crate::pinned::path_word(owner_home, "checkout-home")?,
        "--repo".into(),
        request.repo.clone(),
    ];
    if let Some(token) = token {
        argv.extend(["--token".into(), token.into()]);
    } else if request.dry_run {
        argv.push("--dry-run".into());
    }
    Ok(argv)
}

impl CheckoutRequest {
    /// Parse one checkout request.
    ///
    /// # Errors
    ///
    /// Refuses missing, repeated, or malformed arguments.
    pub fn parse(args: &[String]) -> Result<Self, LaneError> {
        let [loop_name, run, rest @ ..] = args else {
            return Err(LaneError::input(
                "checkout-usage",
                "checkout LOOP RUN --repo REPO --into DIR [--dry-run]",
            ));
        };
        loop_home::validate_name(loop_name)
            .map_err(|error| LaneError::input("loop-name", error.message()))?;
        if !valid_run_name(run) {
            return Err(LaneError::input("run-name", "run is not a plain lane word"));
        }
        let (mut repo, mut into, mut dry_run) = (None, None, false);
        let mut index = 0;
        while index < rest.len() {
            match rest[index].as_str() {
                "--repo" if repo.is_none() => {
                    index += 1;
                    repo = rest.get(index).cloned();
                }
                "--into" if into.is_none() => {
                    index += 1;
                    into = rest.get(index).map(PathBuf::from);
                }
                "--dry-run" if !dry_run => dry_run = true,
                _ => {
                    return Err(LaneError::input(
                        "checkout-usage",
                        "checkout LOOP RUN --repo REPO --into DIR [--dry-run]",
                    ));
                }
            }
            index += 1;
        }
        let repo = repo.ok_or_else(|| LaneError::input("checkout-usage", "--repo is absent"))?;
        let into = into.ok_or_else(|| LaneError::input("checkout-usage", "--into is absent"))?;
        if !valid_run_name(&repo) || !plain_absolute(&into) {
            return Err(LaneError::input(
                "checkout-usage",
                "repo must be plain and DIR must be absolute without dotted components",
            ));
        }
        Ok(Self {
            loop_name: loop_name.clone(),
            run: run.clone(),
            repo,
            into,
            dry_run,
            invocation_token: None,
        })
    }
}

fn plain_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .to_str()
            .is_some_and(|value| !value.split('/').any(|part| part == "." || part == ".."))
        && path
            .components()
            .skip(1)
            .all(|component| matches!(component, Component::Normal(_)))
}

fn destination_allowed(into: &Path, home: &Path, runs_root: &Path) -> Result<(), LaneError> {
    let homes_root = home
        .parent()
        .ok_or_else(|| LaneError::input("checkout-destination", "run home has no parent"))?;
    if into.starts_with(homes_root) || into.starts_with(runs_root) {
        return Err(LaneError::input(
            "checkout-destination",
            format!(
                "{} is beneath the owner's temporary home root or the runs root",
                into.display()
            ),
        ));
    }
    Ok(())
}

fn checked_directory(fd: &OwnedFd, path: &Path, owner: u32) -> Result<(), LaneError> {
    let stat = fstat(fd).map_err(|error| {
        LaneError::input(
            "checkout-destination",
            format!("{}: {error}", path.display()),
        )
    })?;
    let kind = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT;
    let mode = stat.st_mode & 0o7777;
    if kind != SFlag::S_IFDIR || stat.st_uid != owner || mode & 0o700 != 0o700 || mode & 0o7022 != 0
    {
        return Err(LaneError::input(
            "checkout-destination",
            format!(
                "{} must be an owner-controlled directory without group or other write access",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn target_at(parent: &OwnedFd, into: &Path, owner: u32) -> Result<Option<OwnedFd>, LaneError> {
    let name = into.file_name().ok_or_else(|| {
        LaneError::input("checkout-destination", "destination basename is absent")
    })?;
    let opened = match openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    ) {
        Ok(fd) => Some(fd),
        Err(nix::errno::Errno::ENOENT) => None,
        Err(error) => {
            return Err(LaneError::input(
                "checkout-destination",
                format!("{}: {error}", into.display()),
            ));
        }
    };
    if let Some(fd) = &opened {
        checked_directory(fd, into, owner)?;
        if !checkpoint::directory_names(fd, into)?.is_empty() {
            return Err(LaneError::input(
                "checkout-destination",
                format!("{} is not empty", into.display()),
            ));
        }
    }
    Ok(opened)
}

pub(super) fn read_record(root: &OwnedFd, run: &str, owner: u32) -> Result<Value, LaneError> {
    read_record_bound(root, run, owner).map(|(record, _)| record)
}

pub(super) fn read_record_bound(
    root: &OwnedFd,
    run: &str,
    owner: u32,
) -> Result<(Value, String), LaneError> {
    read_record_bound_with(root, run, owner, false)
}

pub(super) fn read_record_bound_for_conversion(
    root: &OwnedFd,
    run: &str,
    owner: u32,
) -> Result<(Value, String), LaneError> {
    read_record_bound_with(root, run, owner, true)
}

fn read_record_bound_with(
    root: &OwnedFd,
    run: &str,
    owner: u32,
    conversion: bool,
) -> Result<(Value, String), LaneError> {
    let name = format!(".reservation-{run}.json");
    let fd = openat2(
        root,
        name.as_str(),
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map_err(|error| LaneError::input("checkout-record", format!("{name}: {error}")))?;
    let stat =
        fstat(&fd).map_err(|error| LaneError::input("checkout-record", error.to_string()))?;
    if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG
        || stat.st_uid != owner
        || stat.st_mode & 0o7777 != 0o600
        || u64::try_from(stat.st_size)
            .ok()
            .is_none_or(|size| size > MAX_RESERVATION_BYTES)
    {
        return Err(LaneError::input(
            "checkout-record",
            "reservation owner, mode, size, or type differs",
        ));
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(MAX_RESERVATION_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| LaneError::input("checkout-record", error.to_string()))?;
    let syntax = |error: serde_json::Error| LaneError::input("checkout-record", error.to_string());
    let record = if conversion {
        crate::placement::conversion_reservation_bytes(&bytes, syntax)?
    } else {
        crate::placement::reservation_bytes(&bytes, syntax)?
    };
    if record["schema"] != 1 || record["worker_uid"].as_u64().is_none() {
        return Err(LaneError::input(
            "checkout-record",
            "reservation shape differs",
        ));
    }
    super::repin_door::validate(&record)?;
    let digest = crate::build::sha256_bytes(&bytes, Path::new("/"))?;
    Ok((record, format!("{}:{}:{digest}", stat.st_dev, stat.st_ino)))
}

fn publication_failure(root: &OwnedFd, temporary: &str, step: &str, cause: &str) -> LaneError {
    #[cfg(test)]
    let forced = FAIL_UNLINK_ONCE.with(|fail| fail.replace(false));
    #[cfg(not(test))]
    let forced = false;
    let cleanup = if forced {
        Err(nix::errno::Errno::EPERM)
    } else {
        nix::unistd::unlinkat(root, temporary, nix::unistd::UnlinkatFlags::NoRemoveDir)
    };
    match cleanup {
        Ok(()) | Err(nix::errno::Errno::ENOENT) => {
            LaneError::operation("checkout-record", format!("{step}: {cause}"))
        }
        Err(error) => LaneError::operation(
            "checkout-record",
            format!("temporary-residue={temporary} step={step} cleanup={error}; {cause}"),
        ),
    }
}

pub(super) fn publish_record(
    root: &OwnedFd,
    run: &str,
    record: &Value,
    token: &str,
) -> Result<(), LaneError> {
    #[cfg(test)]
    if FAIL_PUBLICATION_ONCE.with(|fail| fail.replace(false)) {
        return Err(LaneError::operation(
            "checkout-record",
            "injected publication failure",
        ));
    }
    let bytes = serde_json::to_vec(record)
        .map_err(|error| LaneError::input("checkout-record", error.to_string()))?;
    if bytes.len() as u64 > MAX_RESERVATION_BYTES {
        return Err(LaneError::input(
            "checkout-record",
            "reservation exceeds reader bound",
        ));
    }
    let (temporary, fd) = loop {
        let sequence = NEXT_PUBLICATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temporary = format!(
            ".reservation-{run}-checkout-{}-{token}-{sequence}.tmp",
            std::process::id()
        );
        let opened = openat2(
            root,
            temporary.as_str(),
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
        );
        match opened {
            Ok(fd) => break (temporary, fd),
            Err(nix::errno::Errno::EEXIST) => {}
            Err(error) => return Err(LaneError::operation("checkout-record", error.to_string())),
        }
    };
    let mut file = File::from(fd);
    #[cfg(test)]
    let injected = FAIL_AFTER_OPEN_ONCE.with(|fail| fail.replace(None));
    #[cfg(test)]
    if injected == Some(PublicationFault::Write) {
        return Err(publication_failure(
            root,
            &temporary,
            "write",
            "injected write failure",
        ));
    }
    file.write_all(&bytes)
        .map_err(|error| publication_failure(root, &temporary, "write", &error.to_string()))?;
    file.sync_all()
        .map_err(|error| publication_failure(root, &temporary, "sync", &error.to_string()))?;
    #[cfg(test)]
    if injected == Some(PublicationFault::Rename) {
        return Err(publication_failure(
            root,
            &temporary,
            "rename",
            "injected rename failure",
        ));
    }
    renameat(
        root,
        temporary.as_str(),
        root,
        format!(".reservation-{run}.json").as_str(),
    )
    .map_err(|error| publication_failure(root, &temporary, "rename", &error.to_string()))?;
    File::from(
        nix::unistd::dup(root)
            .map_err(|error| LaneError::operation("checkout-record", error.to_string()))?,
    )
    .sync_all()
    .map_err(|error| LaneError::operation("checkout-record", error.to_string()))
}

fn checkout_fields(record: &Value) -> Result<(Vec<Value>, u64, Vec<Value>, u64), LaneError> {
    let fields = [
        "checkouts",
        "checkouts_omitted",
        "checkout_attempts",
        "checkout_next_index",
    ];
    if fields.iter().any(|key| record.get(*key).is_none()) {
        return Err(LaneError::input(
            "checkout-record",
            "checkout fields are absent from this reservation",
        ));
    }
    let checkouts = record["checkouts"]
        .as_array()
        .ok_or_else(|| LaneError::input("checkout-record", "checkout list is malformed"))?;
    let omitted = record["checkouts_omitted"].as_u64().ok_or_else(|| {
        LaneError::input("checkout-record", "checkout omission count is malformed")
    })?;
    let attempts = record["checkout_attempts"]
        .as_array()
        .ok_or_else(|| LaneError::input("checkout-record", "checkout attempts are malformed"))?;
    let next = record["checkout_next_index"]
        .as_u64()
        .filter(|index| *index > 0)
        .ok_or_else(|| LaneError::input("checkout-record", "checkout next index is malformed"))?;
    if checkouts.len() > 64
        || attempts.len() > 64
        || checkouts.iter().any(|entry| {
            entry.as_object().is_none_or(|fields| {
                fields.len() != 5
                    || fields
                        .get("checkpoint_index")
                        .and_then(Value::as_u64)
                        .is_none()
                    || fields.get("object").and_then(Value::as_str).is_none()
                    || fields.get("directory").and_then(Value::as_str).is_none()
                    || fields.get("repo").and_then(Value::as_str).is_none()
                    || fields
                        .get("instant_unix_ns")
                        .and_then(Value::as_u64)
                        .is_none()
            })
        })
        || attempts.iter().any(|entry| {
            entry.as_object().is_none_or(|fields| {
                fields.len() != 13
                    || fields.get("index").and_then(Value::as_u64).is_none()
                    || fields.get("token").and_then(Value::as_str).is_none()
                    || fields
                        .get("checkpoint_index")
                        .and_then(Value::as_u64)
                        .is_none()
                    || fields.get("repo").and_then(Value::as_str).is_none()
                    || fields.get("directory").and_then(Value::as_str).is_none()
                    || fields.get("refusal").and_then(Value::as_str).is_none()
                    || fields.get("detail").and_then(Value::as_str).is_none()
                    || fields
                        .get("residue")
                        .is_none_or(|value| !value.is_null() && !value.is_boolean())
                    || fields.get("path_valid").and_then(Value::as_bool).is_none()
                    || fields.get("path_error").and_then(Value::as_str).is_none()
                    || !matches!(
                        fields.get("created_observed").and_then(Value::as_str),
                        Some("yes" | "no" | "unknown")
                    )
                    || fields
                        .get("instant_unix_ns")
                        .and_then(Value::as_u64)
                        .is_none()
                    || fields.get("disposition").and_then(Value::as_str) != Some("left-for-owner")
                    || (fields.get("residue").is_some_and(Value::is_null)
                        && fields.get("path_valid") == Some(&Value::Bool(true)))
                    || (fields.get("residue") == Some(&Value::Bool(false))
                        && fields.get("path_valid") != Some(&Value::Bool(true)))
                    || (fields.get("created_observed").and_then(Value::as_str) == Some("yes")
                        && fields.get("residue") != Some(&Value::Bool(true)))
            })
        })
    {
        return Err(LaneError::input(
            "checkout-record",
            "checkout journal shape differs",
        ));
    }
    Ok((checkouts.clone(), omitted, attempts.clone(), next))
}

fn pending(record: &Value) -> Result<Option<&Value>, LaneError> {
    let Some(value) = record.get("checkout_pending") else {
        return Ok(None);
    };
    let Some(fields) = value.as_object() else {
        return Err(LaneError::input(
            "checkout-record",
            "pending checkout is malformed",
        ));
    };
    if fields.len() != 8
        || fields.get("index").and_then(Value::as_u64).is_none()
        || fields
            .get("token")
            .and_then(Value::as_str)
            .is_none_or(|token| {
                token.len() != 32 || !token.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        || fields
            .get("checkpoint_index")
            .and_then(Value::as_u64)
            .is_none()
        || fields.get("repo").and_then(Value::as_str).is_none()
        || fields.get("directory").and_then(Value::as_str).is_none()
        || fields.get("object").and_then(Value::as_str).is_none()
        || fields.get("preexisting").and_then(Value::as_bool).is_none()
        || fields
            .get("attempt_instant_unix_ns")
            .and_then(Value::as_u64)
            .is_none()
    {
        return Err(LaneError::input(
            "checkout-record",
            "pending checkout shape differs",
        ));
    }
    Ok(Some(value))
}

fn instant() -> Result<u128, LaneError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .map_err(|error| LaneError::operation("checkout-clock", error.to_string()))
}

fn detail_bytes(detail: &str) -> String {
    let mut bounded = String::new();
    for letter in detail.chars() {
        bounded.push(letter);
        if serde_json::to_string(&bounded).is_ok_and(|serialized| serialized.len() <= 256) {
            continue;
        }
        bounded.pop();
        break;
    }
    bounded
}

fn refusal_kind(kind: &'static str) -> &'static str {
    if serde_json::to_string(kind).is_ok_and(|serialized| serialized.len() <= 256) {
        kind
    } else {
        "checkout-private"
    }
}

fn attempt_bound(record: &Value) -> Result<usize, LaneError> {
    let marker = pending(record)?
        .ok_or_else(|| LaneError::input("checkout-record", "pending checkout is absent"))?;
    let mut failure = record.clone();
    failure
        .as_object_mut()
        .ok_or_else(|| LaneError::input("checkout-record", "reservation is not an object"))?
        .remove("checkout_pending");
    let attempts = failure["checkout_attempts"]
        .as_array_mut()
        .ok_or_else(|| LaneError::input("checkout-record", "checkout attempts are malformed"))?;
    attempts.push(json!({"index":marker["index"],"token":marker["token"],"checkpoint_index":marker["checkpoint_index"],"repo":marker["repo"],"directory":marker["directory"],"refusal":"x".repeat(254),"detail":"x".repeat(254),"residue":false,"path_valid":true,"path_error":"x".repeat(254),"created_observed":"unknown","instant_unix_ns":marker["attempt_instant_unix_ns"],"disposition":"left-for-owner"}));
    serde_json::to_vec(&failure)
        .map(|bytes| bytes.len())
        .map_err(|error| LaneError::input("checkout-record", error.to_string()))
}

fn pending_fits(record: &Value) -> Result<(), LaneError> {
    let pending_size = serde_json::to_vec(record)
        .map_err(|error| LaneError::input("checkout-record", error.to_string()))?
        .len();
    if pending_size as u64 > MAX_RESERVATION_BYTES
        || attempt_bound(record)? as u64 > MAX_RESERVATION_BYTES
    {
        return Err(LaneError::input(
            "checkout-size",
            "reservation has no room for a refusal attempt",
        ));
    }
    Ok(())
}

fn residue(parent: Option<&OwnedFd>, directory: &Path, owner: u32) -> (Option<bool>, bool, String) {
    let Some(parent) = parent else {
        return (None, false, "parent could not be pinned".into());
    };
    let Some(name) = directory.file_name() else {
        return (None, false, "basename is absent".into());
    };
    match openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    ) {
        Err(nix::errno::Errno::ENOENT) => (Some(false), true, String::new()),
        Err(error) => (None, false, error.to_string()),
        Ok(fd) => match fstat(&fd) {
            Err(error) => (Some(true), false, error.to_string()),
            Ok(stat) => {
                let mode = stat.st_mode & 0o7777;
                let valid = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT
                    == SFlag::S_IFDIR
                    && stat.st_uid == owner
                    && mode & 0o700 == 0o700
                    && mode & 0o7022 == 0;
                (Some(true), valid, String::new())
            }
        },
    }
}

fn record_failure(
    root: &OwnedFd,
    run: &str,
    record: &mut Value,
    token: &str,
    error: &LaneError,
    observed: &(Option<bool>, bool, String),
    created_observed: &str,
) -> Result<(), LaneError> {
    let marker = pending(record)?
        .ok_or_else(|| LaneError::input("checkout-record", "pending checkout is absent"))?
        .clone();
    if marker["token"] != token {
        return Err(LaneError::input(
            "checkout-record",
            "another checkout token is pending",
        ));
    }
    let (checkouts, omitted, mut attempts, next) = checkout_fields(record)?;
    if attempts.len() >= 64 {
        return Err(LaneError::input(
            "checkout-size",
            "checkout attempt journal is full",
        ));
    }
    attempts.push(json!({"index":marker["index"],"token":token,"checkpoint_index":marker["checkpoint_index"],"repo":marker["repo"],"directory":marker["directory"],"refusal":refusal_kind(error.kind),"detail":detail_bytes(&error.detail),"residue":observed.0,"path_valid":observed.1,"path_error":detail_bytes(&observed.2),"created_observed":created_observed,"instant_unix_ns":marker["attempt_instant_unix_ns"],"disposition":"left-for-owner"}));
    record["checkouts"] = json!(checkouts);
    record["checkouts_omitted"] = json!(omitted);
    record["checkout_attempts"] = json!(attempts);
    record["checkout_next_index"] = json!(next);
    checkout_fields(record)?;
    record
        .as_object_mut()
        .ok_or_else(|| LaneError::input("checkout-record", "reservation is not an object"))?
        .remove("checkout_pending");
    publish_record(root, run, record, token)
}

fn append_checkout(
    record: &mut Value,
    index: u64,
    repo: &str,
    object: &str,
    directory: &Path,
    read_instant: impl FnOnce() -> Result<u128, LaneError>,
) -> Result<(), LaneError> {
    let (mut checkouts, mut omitted, attempts, next) = checkout_fields(record)?;
    let imports = super::imports::validated(record)?;
    if checkouts
        .iter()
        .any(|entry| entry["repo"] == repo && entry["checkpoint_index"] == index)
    {
        return Err(LaneError::input(
            "checkout-duplicate",
            "repo and checkpoint already have an external checkout",
        ));
    }
    checkouts.push(json!({"checkpoint_index":index,"object":object,"directory":directory,"repo":repo,"instant_unix_ns":read_instant()?}));
    if checkouts.len() > 16
        && let Some(position) = checkouts[..checkouts.len() - 1].iter().position(|entry| {
            !imports.iter().any(|mark| {
                mark["checkpoint_index"] == entry["checkpoint_index"]
                    && mark["repo"] == entry["repo"]
                    && mark["object"] == entry["object"]
            })
        })
    {
        checkouts.remove(position);
        omitted = omitted
            .checked_add(1)
            .ok_or_else(|| LaneError::input("checkout-size", "omission count overflow"))?;
    }
    if checkouts.len() > 64 {
        return Err(LaneError::input(
            "checkout-size",
            "all retained checkout tuples explain marked imports",
        ));
    }
    record["checkouts"] = json!(checkouts);
    record["checkouts_omitted"] = json!(omitted);
    record["checkout_attempts"] = json!(attempts);
    record["checkout_next_index"] = json!(next);
    record
        .as_object_mut()
        .ok_or_else(|| LaneError::input("checkout-record", "reservation is not an object"))?
        .remove("checkout_pending");
    Ok(())
}

fn recover_pending(
    owner_home: &Path,
    root: &Path,
    run: &str,
    token: Option<&str>,
    reason: &str,
) -> Result<(), LaneError> {
    let owner = Uid::effective().as_raw();
    let root_fd = home::pin_parent(root, owner)?;
    let _mailbox = lock_mailbox(root, run, owner)?;
    let mut record = read_record(&root_fd, run, owner)?;
    checkout_fields(&record)?;
    let Some(marker) = pending(&record)?.cloned() else {
        return Ok(());
    };
    let found = marker["token"].as_str().unwrap_or_default();
    if token.is_some_and(|token| token != found) {
        return Err(LaneError::input(
            "checkout-record",
            "another checkout token is pending",
        ));
    }
    let directory = PathBuf::from(marker["directory"].as_str().unwrap_or_default());
    let parent = directory.parent().and_then(|path| {
        home::verify_host_launch_root(Path::new("/"), owner_home, path, owner, 0).ok()
    });
    let observed = residue(parent.as_ref(), &directory, owner);
    let error = LaneError::input("checkout-private", reason);
    let created = if marker["preexisting"] == true {
        "no"
    } else {
        "unknown"
    };
    record_failure(
        &root_fd,
        run,
        &mut record,
        found,
        &error,
        &observed,
        created,
    )
}

#[allow(unsafe_code)]
fn bind_git(command: &mut Command, directory: &OwnedFd) -> Result<(), LaneError> {
    let raw = directory.as_raw_fd();
    // SAFETY: the held descriptor stays open through spawn and binds the child's cwd.
    unsafe {
        command.pre_exec(move || {
            if libc::fchdir(raw) == -1 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let argv = command
        .get_args()
        .map(|word| crate::pinned::path_word(Path::new(word), "checkout-git"))
        .collect::<Result<Vec<_>, _>>()?;
    let environment = command
        .get_envs()
        .filter_map(|(key, value)| value.map(|value| (key, value)))
        .map(|(key, value)| {
            Ok((
                crate::pinned::path_word(Path::new(key), "checkout-git")?,
                crate::pinned::path_word(Path::new(value), "checkout-git")?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>, LaneError>>()?;
    crate::container_entry::configure(command, Path::new("/usr/bin/git"), &argv, &environment)
}

fn git(mut command: Command, directory: &OwnedFd, step: &str) -> Result<Vec<u8>, LaneError> {
    command
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    bind_git(&mut command, directory)?;
    let output = command
        .output()
        .map_err(|error| LaneError::operation("checkout-git", format!("{step}: {error}")))?;
    if !output.status.success() {
        let detail = superloop_cli_common::foreign_git::diagnostic(&output.stderr);
        return Err(LaneError::input(
            "checkout-git",
            format!("{step}: {}", detail.chars().take(512).collect::<String>()),
        ));
    }
    Ok(output.stdout)
}

#[cfg(not(target_os = "macos"))]
type StderrCapture = File;

#[cfg(not(target_os = "macos"))]
fn capture_stderr(name: &str) -> std::io::Result<(StderrCapture, Stdio)> {
    let file = File::from(memfd_create(name, MFdFlags::MFD_CLOEXEC)?);
    let log = Stdio::from(file.try_clone()?);
    Ok((file, log))
}

#[cfg(target_os = "macos")]
type StderrCapture = std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>;

// Darwin lacks memfd. Drain both streams independently so a full diagnostic
// pipe cannot block the pack transfer. No temporary path holds the diagnostics.
#[cfg(target_os = "macos")]
fn capture_stderr(name: &str) -> std::io::Result<(StderrCapture, Stdio)> {
    let (mut reader, writer) = std::io::pipe()?;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let _drain = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let mut tail = Vec::new();
            let mut buffer = [0; 4096];
            let result = loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break Ok(tail),
                    Ok(n) => {
                        tail.extend_from_slice(&buffer[..n]);
                        tail.drain(..tail.len().saturating_sub(512));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => break Err(error),
                }
            };
            let _sent = send.send(result);
        })?;
    Ok((receive, writer.into()))
}

#[cfg(target_os = "macos")]
fn pack_stderr_tail(capture: &StderrCapture) -> String {
    match capture.recv_timeout(Duration::from_secs(2)) {
        Ok(Ok(bytes)) => superloop_cli_common::foreign_git::diagnostic(&bytes),
        Ok(Err(error)) => format!("stderr read failed: {error}"),
        Err(error) => format!("stderr drain failed: {error}"),
    }
}

#[cfg(not(target_os = "macos"))]
fn pack_stderr_tail(file: &File) -> String {
    const PACK_STDERR_TAIL_BYTES: u64 = 4096;
    let read = (|| -> std::io::Result<Vec<u8>> {
        let mut reader = file.try_clone()?;
        let length = reader.metadata()?.len();
        reader.seek(SeekFrom::Start(
            length.saturating_sub(PACK_STDERR_TAIL_BYTES),
        ))?;
        let mut tail = Vec::new();
        reader.take(PACK_STDERR_TAIL_BYTES).read_to_end(&mut tail)?;
        Ok(tail)
    })();
    match read {
        Ok(bytes) => {
            superloop_cli_common::foreign_git::diagnostic(&bytes[bytes.len().saturating_sub(512)..])
        }
        Err(error) => format!("stderr read failed: {error}"),
    }
}

fn pack_transfer_detail(
    cause: &str,
    source_status: Option<std::process::ExitStatus>,
    receiver_status: Option<std::process::ExitStatus>,
    source_stderr: &StderrCapture,
    receiver_stderr: &StderrCapture,
) -> String {
    let status = |value: Option<std::process::ExitStatus>| {
        value.map_or_else(|| "unavailable".to_owned(), |value| value.to_string())
    };
    format!(
        "{cause}; pack-objects {pack_status}; index-pack {index_status}; pack-objects stderr: {pack_stderr}; index-pack stderr: {index_stderr}",
        pack_status = status(source_status),
        pack_stderr = pack_stderr_tail(source_stderr),
        index_status = status(receiver_status),
        index_stderr = pack_stderr_tail(receiver_stderr),
    )
}

fn pack_transfer_cause(absent: Option<&str>, copied: &std::io::Result<u64>) -> String {
    absent.map_or_else(
        || {
            copied.as_ref().map_or_else(
                |error| format!("preserved pack copy failed: {error}"),
                |_| "preserved pack transfer failed".to_owned(),
            )
        },
        str::to_owned,
    )
}

fn copy_pack_stream(
    source: &mut impl std::io::Read,
    receiver: &mut impl std::io::Write,
) -> std::io::Result<u64> {
    let mut bytes = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = loop {
            match source.read(&mut buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                result => break result?,
            }
        };
        if read == 0 {
            return Ok(bytes);
        }
        let mut written = 0;
        while written < read {
            match receiver.write(&buffer[written..read]) {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(count) => written += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        bytes += read as u64;
    }
}

#[cfg(test)]
fn transfer_pack(mut pack: Command, index: Command) -> Result<(), LaneError> {
    transfer_from(move |stderr| pack.stderr(stderr).spawn(), index)
}

fn transfer_from(
    spawn: impl FnOnce(Stdio) -> std::io::Result<std::process::Child>,
    mut index: Command,
) -> Result<(), LaneError> {
    let (source_stderr, source_log) = capture_stderr("checkout-pack-stderr")
        .map_err(|error| LaneError::operation("checkout-git", format!("pack stderr: {error}")))?;
    let (receiver_stderr, receiver_log) = capture_stderr("checkout-index-stderr")
        .map_err(|error| LaneError::operation("checkout-git", format!("index stderr: {error}")))?;
    let mut source = match spawn(source_log) {
        Ok(child) => child,
        Err(error) => {
            drop(receiver_log);
            return Err(LaneError::operation(
                "checkout-git",
                pack_transfer_detail(
                    &format!("pack preserved bare: {error}"),
                    None,
                    None,
                    &source_stderr,
                    &receiver_stderr,
                ),
            ));
        }
    };
    let spawned = index.stderr(receiver_log).spawn();
    drop(index);
    let mut receiver = spawned.map_err(|error| {
        drop(source.kill());
        let status = source.wait().ok();
        LaneError::operation(
            "checkout-git",
            pack_transfer_detail(
                &format!("index preserved pack: {error}"),
                status,
                None,
                &source_stderr,
                &receiver_stderr,
            ),
        )
    })?;
    let absent_stream = if source.stdout.is_none() {
        Some("pack stream is absent")
    } else if receiver.stdin.is_none() {
        Some("index stream is absent")
    } else {
        None
    };
    let copied = if absent_stream.is_none() {
        copy_pack_stream(
            source.stdout.as_mut().expect("checked pack stream"),
            receiver.stdin.as_mut().expect("checked index stream"),
        )
    } else {
        Err(std::io::Error::other("pack or index stream is absent"))
    };
    drop(receiver.stdin.take());
    if copied.is_err() {
        drop(source.kill());
        drop(receiver.kill());
    }
    let source_status = source.wait();
    let receiver_status = receiver.wait();
    if absent_stream.is_none()
        && copied.is_ok()
        && source_status
            .as_ref()
            .is_ok_and(std::process::ExitStatus::success)
        && receiver_status
            .as_ref()
            .is_ok_and(std::process::ExitStatus::success)
    {
        return Ok(());
    }
    let cause = pack_transfer_cause(absent_stream, &copied);
    let detail = pack_transfer_detail(
        &cause,
        source_status.as_ref().ok().copied(),
        receiver_status.as_ref().ok().copied(),
        &source_stderr,
        &receiver_stderr,
    );
    if let Err(error) = source_status {
        return Err(LaneError::operation(
            "checkout-git",
            format!("pack wait: {error}; {detail}"),
        ));
    }
    if let Err(error) = receiver_status {
        return Err(LaneError::operation(
            "checkout-git",
            format!("index wait: {error}; {detail}"),
        ));
    }
    if let Some(absent) = absent_stream {
        return Err(LaneError::operation(
            "checkout-git",
            format!("{absent}; {detail}"),
        ));
    }
    Err(LaneError::input("checkout-git", detail))
}

fn set_review_attributes(target: &OwnedFd) -> Result<(), LaneError> {
    let metadata = openat2(
        target,
        ".git",
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map_err(|error| LaneError::operation("checkout-attributes", error.to_string()))?;
    nix::sys::stat::mkdirat(&metadata, "info", nix::sys::stat::Mode::S_IRWXU)
        .map_err(|error| LaneError::operation("checkout-attributes", error.to_string()))?;
    let attributes = openat2(
        &metadata,
        "info/attributes",
        OpenHow::new()
            .flags(OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC)
            .mode(nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map_err(|error| LaneError::operation("checkout-attributes", error.to_string()))?;
    std::io::Write::write_all(
        &mut File::from(attributes),
        b"* !text !eol -ident -filter !working-tree-encoding !diff !merge !crlf\n",
    )
    .map_err(|error| LaneError::operation("checkout-attributes", error.to_string()))?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn clone_checkout(
    repository: &superloop_cli_common::foreign_git::ForeignGit,
    target: &OwnedFd,
    run: &str,
    expected: &str,
) -> Result<Vec<Value>, LaneError> {
    let mut init = Command::new("/usr/bin/git");
    init.args(["init", "-q", "--template="]);
    if expected.len() == 64 {
        init.arg("--object-format=sha256");
    }
    git(init, target, "initialize external checkout")?;

    let mut index = Command::new("/usr/bin/git");
    index
        .args(["index-pack", "--strict", "--stdin"])
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    bind_git(&mut index, target)?;
    transfer_from(|stderr| repository.pack(stderr), index)?;
    for (key, value) in [
        ("core.symlinks", "false"),
        ("core.attributesFile", "/dev/null"),
        ("user.name", LANE_GIT_NAME),
        ("user.email", LANE_GIT_EMAIL),
        ("commit.gpgsign", "false"),
        ("tag.gpgsign", "false"),
    ] {
        let mut config = Command::new("/usr/bin/git");
        config.args(["config", "--local", key, value]);
        git(config, target, "configure external checkout")?;
    }
    set_review_attributes(target)?;
    let mut checkout = Command::new("/usr/bin/git");
    checkout
        .args(["checkout", "-q", "-B"])
        .arg(format!("lane/{run}"))
        .arg(expected);
    git(checkout, target, "check out recorded object")?;
    let mut rev = Command::new("/usr/bin/git");
    rev.args(["rev-parse", "HEAD"]);
    let actual = git(rev, target, "read checked-out object")?;
    if std::str::from_utf8(&actual).unwrap_or_default().trim() != expected {
        return Err(LaneError::input(
            "checkout-object",
            "checked-out object differs from preserved ref",
        ));
    }
    let mut branch = Command::new("/usr/bin/git");
    branch.args(["symbolic-ref", "HEAD"]);
    let actual_branch = git(branch, target, "read checked-out branch")?;
    if std::str::from_utf8(&actual_branch)
        .unwrap_or_default()
        .trim()
        != format!("refs/heads/lane/{run}")
    {
        return Err(LaneError::input(
            "checkout-object",
            "checkout is not on the lane branch",
        ));
    }
    let mut status = Command::new("/usr/bin/git");
    status.args(["status", "--porcelain=v1", "--untracked-files=all"]);
    if !git(status, target, "inspect checkout cleanliness")?.is_empty() {
        return Err(LaneError::input(
            "checkout-dirty",
            "external checkout is not clean",
        ));
    }
    let mut entries = Command::new("/usr/bin/git");
    entries.args(["ls-files", "--stage", "-z"]);
    let inventory = git(entries, target, "list review links")?;
    let mut links = Vec::new();
    for row in inventory
        .split(|byte| *byte == 0)
        .filter(|row| row.starts_with(b"120000 "))
    {
        let tab = row
            .iter()
            .position(|byte| *byte == b'\t')
            .ok_or_else(|| LaneError::input("checkout-link", "index path is missing"))?;
        let name = &row[tab + 1..];
        let path = std::path::Path::new(
            <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name),
        );
        let opened = openat2(
            target,
            path,
            OpenHow::new()
                .flags(OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK)
                .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
        )
        .map_err(|error| LaneError::operation("checkout-link", error.to_string()))?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut File::from(opened), &mut bytes)
            .map_err(|error| LaneError::operation("checkout-link", error.to_string()))?;
        links.push(json!({"path":std::str::from_utf8(name).ok(),"target":std::str::from_utf8(&bytes).ok(),"path_bytes":name,"target_bytes":bytes}));
    }
    Ok(links)
}

/// Enter the owner namespace with held home, runs-root, and destination descriptors.
///
/// # Errors
/// Refuses an unsafe destination or private checkout failure.
#[allow(clippy::too_many_lines)]
pub fn run(owner_home: &Path, request: &CheckoutRequest) -> Result<Value, LaneError> {
    let (plan, settings) =
        crate::load_plan_for_record(owner_home, &request.loop_name, &request.run, (0, 0))?;
    let root = settings
        .runs_root
        .as_deref()
        .ok_or_else(|| LaneError::input("checkout-grant", "runs_root is absent"))?;
    destination_allowed(&request.into, &plan.home, root)?;
    let owner = Uid::effective().as_raw();
    let podman = plan.document["runtime_argv"][0]
        .as_str()
        .ok_or_else(|| LaneError::input("checkout-record", "container program is absent"))?;
    crate::pinned::owner_executable(Path::new(podman), owner)?;
    let home_fd = home::verify_host_prefix_from(Path::new("/"), owner_home, owner, 0)?;
    let runs_fd = home::verify_host_launch_root(Path::new("/"), owner_home, root, owner, 0)?;
    let parent_path = request
        .into
        .parent()
        .ok_or_else(|| LaneError::input("checkout-destination", "destination parent is absent"))?;
    let parent = home::verify_host_launch_root(Path::new("/"), owner_home, parent_path, owner, 0)?;
    if !request.dry_run {
        recover_pending(
            owner_home,
            root,
            &request.run,
            None,
            "interrupted checkout recovered by the next invocation",
        )?;
    }
    target_at(&parent, &request.into, owner)?;
    let exe = std::env::current_exe()
        .map_err(|error| LaneError::operation("checkout-program", error.to_string()))?;
    crate::pinned::owner_executable(&exe, owner)?;
    let mut argv = vec![
        "unshare".into(),
        crate::pinned::path_word(&exe, "checkout-program")?,
    ];
    let token = if request.dry_run {
        None
    } else {
        let token = checkpoint::random_token()?;
        Some(token)
    };
    argv.extend(private_checkout_argv(
        request,
        owner_home,
        token.as_deref(),
    )?);
    let output = build::run_checked_with_private_launch(
        Path::new(podman),
        argv,
        &launch_environment(owner_home)?,
        owner_home,
        300,
        "checkout-private",
        &home_fd,
        root,
        &runs_fd,
        Some((parent_path, &parent)),
    )
    .map_err(|error| {
        if let Some(token) = token.as_deref()
            && let Err(recovery) = recover_pending(
                owner_home,
                root,
                &request.run,
                Some(token),
                "private checkout failed or reached its 300 second limit",
            )
        {
            return LaneError::operation(
                "checkout-private",
                format!("{}; recovery: {}", error.line(), recovery.line()),
            );
        }
        for kind in [
            "checkout-destination",
            "checkout-checkpoint",
            "checkout-record",
            "checkout-repo",
            "checkout-object",
            "checkout-dirty",
            "checkout-git",
        ] {
            if error.detail.contains(&format!("{kind}:")) {
                return LaneError::input(kind, error.detail);
            }
        }
        error
    })?;
    serde_json::from_str(&output)
        .map_err(|error| LaneError::operation("checkout-private", error.to_string()))
}

/// Clone from one verified preserved bare while holding the mailbox lock.
///
/// # Errors
/// Refuses an unsafe destination, absent checkpoint, or changed preserved content.
#[allow(clippy::too_many_lines)]
pub fn private_run(owner_home: &Path, request: &CheckoutRequest) -> Result<Value, LaneError> {
    if !Uid::effective().is_root() {
        return Err(LaneError::input(
            "namespace-owner",
            "rootless namespace root is required",
        ));
    }
    let (plan, settings) =
        crate::load_plan_for_record(owner_home, &request.loop_name, &request.run, (0, 0))?;
    let root = settings
        .runs_root
        .as_deref()
        .ok_or_else(|| LaneError::input("checkout-grant", "runs_root is absent"))?;
    private_run_with_plan(&plan, root, request, Uid::effective().as_raw())
}

#[allow(clippy::too_many_lines)]
pub(super) fn private_run_with_plan(
    plan: &crate::plan::Plan,
    root: &Path,
    request: &CheckoutRequest,
    owner: u32,
) -> Result<Value, LaneError> {
    destination_allowed(&request.into, &plan.home, root)?;
    let loop_uid = crate::plan::loop_uid(&plan.document)?;
    let root_fd = home::pin_parent(root, owner)?;
    let _mailbox = if request.dry_run {
        checkpoint::existing_checkpoint_lock(root, &request.run, owner, "letter", false)
            .map_err(|error| LaneError::input("checkout-record", error.line()))?
    } else {
        lock_mailbox(root, &request.run, owner)?
    };
    let mut record = read_record(&root_fd, &request.run, owner)?;
    if record["loop"] != request.loop_name
        || record["run"] != request.run
        || record["phase"] != "settled"
        || record["plan"]["home"] != plan.home.display().to_string()
        || record["plan"]["driver_dir"] != plan.driver_dir.display().to_string()
    {
        return Err(LaneError::input(
            "checkout-record",
            "reservation is not this settled run",
        ));
    }
    let (_, checkpoints, _) = checkpoint::checkpoint_fields(&record)
        .map_err(|error| LaneError::input("checkout-checkpoint", error.line()))?;
    let checkpoint = checkpoints
        .last()
        .ok_or_else(|| LaneError::input("checkout-checkpoint", "complete checkpoint is absent"))?;
    let index = checkpoint["index"]
        .as_u64()
        .ok_or_else(|| LaneError::input("checkout-checkpoint", "checkpoint index is malformed"))?;
    let bares = checkpoint["bares"]
        .as_array()
        .ok_or_else(|| LaneError::input("checkout-checkpoint", "checkpoint bare list is absent"))?;
    let selected = bares
        .iter()
        .filter(|bare| bare["name"] == request.repo)
        .collect::<Vec<_>>();
    let [bare] = selected.as_slice() else {
        return Err(LaneError::input(
            "checkout-repo",
            "repo is absent or repeated in checkpoint",
        ));
    };
    let object = bare["object"]
        .as_str()
        .ok_or_else(|| LaneError::input("checkout-checkpoint", "recorded object is absent"))?;
    let mut evidence = checkpoint.clone();
    let run_fd = home::pin_loop_round(root, &plan.driver_dir, owner, loop_uid)?;
    if !request.dry_run {
        checkpoint::clean_indexes(&run_fd, &checkpoints, loop_uid, &plan.driver_dir)?;
    }
    let verified = checkpoint::verify_preserved_copy_state(
        &run_fd,
        &plan.driver_dir,
        index,
        &mut checkpoint::ProofPass::new(
            &mut evidence,
            if request.dry_run {
                checkpoint::ProofUse::Preview
            } else {
                checkpoint::ProofUse::Publish
            },
        ),
        &request.repo,
        &request.run,
        Some(object),
        loop_uid,
    )
    .map_err(|error| checkpoint::checkout_recovery(error, &record, request.dry_run))?;
    let (checkouts, omitted, attempts, next) = checkout_fields(&record)?;
    if pending(&record)?.is_some() {
        return Err(LaneError::input(
            "checkout-record",
            "pending checkout requires owner recovery",
        ));
    }
    if record.get("checkout").is_some() {
        return Err(LaneError::input(
            "checkout-record",
            "singular checkout field is not this record shape",
        ));
    }
    if checkouts
        .iter()
        .any(|entry| entry["repo"] == request.repo && entry["checkpoint_index"] == index)
    {
        return Err(LaneError::input(
            "checkout-duplicate",
            "repo and checkpoint already have an external checkout",
        ));
    }
    let parent_path = request
        .into
        .parent()
        .ok_or_else(|| LaneError::input("checkout-destination", "destination parent is absent"))?;
    let parent = home::pin_parent(parent_path, owner)?;
    let existing = target_at(&parent, &request.into, owner)?;
    if request.dry_run {
        return Ok(
            json!({"schema":1,"command":"checkout","loop":request.loop_name,"run":request.run,"repo":request.repo,"dry_run":true,"checkpoint_index":index,"object":object,"preserved_bare":verified.path,"directory":request.into,"directory_exists":existing.is_some(),"history":"advisory"}),
        );
    }
    let name = request.into.file_name().ok_or_else(|| {
        LaneError::input("checkout-destination", "destination basename is absent")
    })?;
    let token = request
        .invocation_token
        .as_deref()
        .ok_or_else(|| LaneError::input("checkout-record", "invocation token is absent"))?;
    if attempts.len() >= 64 {
        return Err(LaneError::input(
            "checkout-size",
            "checkout attempt journal is full",
        ));
    }
    let next_index = next
        .checked_add(1)
        .ok_or_else(|| LaneError::input("checkout-size", "checkout index overflow"))?;
    checkpoint::stage_proof(&mut record, &evidence)?;
    record["checkouts"] = json!(checkouts);
    record["checkouts_omitted"] = json!(omitted);
    record["checkout_attempts"] = json!(attempts);
    record["checkout_next_index"] = json!(next_index);
    let attempt_instant = instant()?;
    record["checkout_pending"] = json!({"index":next,"token":token,"checkpoint_index":index,"repo":request.repo,"directory":request.into,"object":object,"preexisting":existing.is_some(),"attempt_instant_unix_ns":attempt_instant});
    pending_fits(&record)?;
    publish_record(&root_fd, &request.run, &record, token)?;
    let mut completed = record.clone();
    let mut created = false;
    let mut review_links = Vec::new();
    let result = (|| -> Result<(), LaneError> {
        let target = if let Some(existing) = existing {
            existing
        } else {
            nix::sys::stat::mkdirat(&parent, name, nix::sys::stat::Mode::S_IRWXU).map_err(
                |error| {
                    LaneError::input(
                        "checkout-destination",
                        format!("{}: {error}", request.into.display()),
                    )
                },
            )?;
            created = true;
            target_at(&parent, &request.into, owner)?.ok_or_else(|| {
                LaneError::input("checkout-destination", "created destination disappeared")
            })?
        };
        let target_stat = fstat(&target)
            .map_err(|error| LaneError::input("checkout-destination", error.to_string()))?;
        review_links = clone_checkout(
            verified
                .view
                .as_ref()
                .ok_or_else(|| LaneError::input("checkout-object", "absent lane tip"))?,
            &target,
            &request.run,
            object,
        )?;
        let reopened = openat2(
            &parent,
            name,
            OpenHow::new()
                .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
                .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
        )
        .map_err(|error| LaneError::input("checkout-destination", error.to_string()))?;
        checked_directory(&reopened, &request.into, owner)?;
        let fresh_stat = fstat(&reopened)
            .map_err(|error| LaneError::input("checkout-destination", error.to_string()))?;
        if fresh_stat.st_dev != target_stat.st_dev || fresh_stat.st_ino != target_stat.st_ino {
            return Err(LaneError::input(
                "checkout-destination",
                "destination inode changed during clone",
            ));
        }
        append_checkout(
            &mut completed,
            index,
            &request.repo,
            object,
            &request.into,
            instant,
        )?;
        publish_record(&root_fd, &request.run, &completed, token)
    })();
    if let Err(error) = result {
        let observed = residue(Some(&parent), &request.into, owner);
        let created_observed = if created {
            if observed.0 == Some(true) {
                "yes"
            } else {
                "unknown"
            }
        } else {
            "no"
        };
        if let Err(refusal) = record_failure(
            &root_fd,
            &request.run,
            &mut record,
            token,
            &error,
            &observed,
            created_observed,
        ) {
            return Err(LaneError::operation(
                "checkout-private",
                format!("{}; disposition: {}", error.line(), refusal.line()),
            ));
        }
        return Err(error);
    }
    Ok(
        json!({"schema":1,"command":"checkout","loop":request.loop_name,"run":request.run,"repo":request.repo,"dry_run":false,"checkpoint_index":index,"object":object,"preserved_bare":verified.path,"directory":request.into,"links":review_links}),
    )
}

#[cfg(test)]
mod tests {
    use super::super::checkpoint::{ProofPass, ProofUse};
    use super::{
        CheckoutRequest, clone_checkout, copy_pack_stream, destination_allowed, target_at,
        transfer_pack,
    };
    use serde_json::{Value, json};
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::Path;
    use std::process::{Command, Stdio};

    fn synthetic_commands(pack_script: &str, index_script: &str) -> (Command, Command) {
        let mut pack = Command::new("/usr/bin/python3");
        pack.args(["-c", pack_script]).stdout(Stdio::piped());
        let mut index = Command::new("/usr/bin/python3");
        index
            .args(["-c", index_script])
            .stdin(Stdio::piped())
            .stdout(Stdio::null());
        (pack, index)
    }

    fn synthetic_transfer(
        pack_script: &str,
        index_script: &str,
    ) -> Result<(), crate::error::LaneError> {
        let (pack, index) = synthetic_commands(pack_script, index_script);
        transfer_pack(pack, index)
    }

    /// ´test:unit:checkout-stream-retries-interrupted-io´
    #[test]
    fn checkout_stream_retries_interrupted_io() {
        struct Reader {
            remaining: std::io::Cursor<&'static [u8]>,
            interrupted: bool,
        }
        impl std::io::Read for Reader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if !std::mem::replace(&mut self.interrupted, true) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                std::io::Read::read(&mut self.remaining, buffer)
            }
        }
        struct Writer {
            bytes: Vec<u8>,
            interrupted: bool,
        }
        impl std::io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if !std::mem::replace(&mut self.interrupted, true) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let count = bytes.len().min(2);
                self.bytes.extend_from_slice(&bytes[..count]);
                Ok(count)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut reader = Reader {
            remaining: std::io::Cursor::new(b"pack"),
            interrupted: false,
        };
        let mut writer = Writer {
            bytes: Vec::new(),
            interrupted: false,
        };
        assert_eq!(copy_pack_stream(&mut reader, &mut writer).expect("copy"), 4);
        assert_eq!(writer.bytes, b"pack");
    }

    /// ´test:unit:checkout-pack-failure-names-own-stderr´
    #[test]
    fn checkout_pack_failure_names_own_stderr() {
        let error = synthetic_transfer(
            "import sys; print('pack object missing', file=sys.stderr); sys.exit(41)",
            "import sys; sys.stdin.buffer.read()",
        )
        .expect_err("packing failure");
        assert_eq!(error.kind, "checkout-git");
        assert!(error.detail.contains("pack-objects exit status: 41"));
        assert!(
            error
                .detail
                .contains("pack-objects stderr: pack object missing")
        );
        assert!(error.detail.contains("index-pack exit status: 0"));
    }

    /// ´test:unit:checkout-index-failure-names-own-stderr´
    #[test]
    fn checkout_index_failure_names_own_stderr() {
        let error = synthetic_transfer(
            "import sys; sys.stdout.buffer.write(b'pack bytes')",
            "import sys; sys.stdin.buffer.read(); print('index pack corrupt', file=sys.stderr); sys.exit(42)",
        )
        .expect_err("indexing failure");
        assert_eq!(error.kind, "checkout-git");
        assert!(error.detail.contains("pack-objects exit status: 0"));
        assert!(error.detail.contains("index-pack exit status: 42"));
        assert!(
            error
                .detail
                .contains("index-pack stderr: index pack corrupt")
        );
    }

    /// ´test:unit:checkout-pack-stderr-flood-stays-bounded´
    #[test]
    fn checkout_pack_stderr_flood_stays_bounded() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(synthetic_transfer(
                    "import sys; sys.stderr.buffer.write(b'x' * (4 * 1024 * 1024) + b'\\npack flood tail\\n'); sys.exit(43)",
                    "import sys; sys.stdin.buffer.read()",
                ))
                .expect("flood result receiver");
        });
        let error = receiver
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("pack stderr flood blocked the transfer")
            .expect_err("flooding pack failure");
        worker.join().expect("flood transfer thread");
        assert!(error.detail.contains("pack flood tail"));
        assert!(
            error.detail.len() <= 4500,
            "refusal bytes: {}",
            error.detail.len()
        );
        assert!(!error.detail.bytes().any(|byte| byte.is_ascii_control()));

        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(synthetic_transfer(
                    "import sys; sys.stdout.buffer.write(b'pack')",
                    "import sys; sys.stderr.buffer.write(b'x' * (4 * 1024 * 1024) + b'\\nindex flood tail\\n'); sys.exit(44)",
                ))
                .expect("index flood result receiver");
        });
        let error = receiver
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("index stderr flood blocked the transfer")
            .expect_err("flooding index failure");
        worker.join().expect("index flood transfer thread");
        assert!(error.detail.contains("index flood tail"));
        assert!(
            error.detail.len() <= 4500,
            "refusal bytes: {}",
            error.detail.len()
        );
        assert!(!error.detail.bytes().any(|byte| byte.is_ascii_control()));
    }

    /// ´test:unit:checkout-pack-transfer-needs-no-temporary-directory´
    #[test]
    fn checkout_pack_transfer_needs_no_temporary_directory() {
        const CHILD: &str = "SUPERLOOP_CHECKOUT_MEMFD_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            synthetic_transfer(
                "import sys; sys.stdout.buffer.write(b'pack')",
                "import sys; sys.stdin.buffer.read()",
            )
            .expect("successful transfer without temporary directory");
            let error = synthetic_transfer(
                "import sys; print('pack failure', file=sys.stderr); sys.exit(41)",
                "import sys; sys.stdin.buffer.read()",
            )
            .expect_err("failing transfer without temporary directory");
            assert!(error.detail.contains("pack-objects exit status: 41"));
            assert!(error.detail.contains("pack-objects stderr: pack failure"));
            return;
        }
        let scratch = tempfile::tempdir().expect("scratch directory");
        let absent = scratch.path().join("absent");
        let output = Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "launch::checkout::tests::checkout_pack_transfer_needs_no_temporary_directory",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .env("TMPDIR", &absent)
            .output()
            .expect("isolated transfer fixture");
        assert!(
            output.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "child test must execute"
        );
    }

    /// ´test:unit:checkout-recorded-transfer-names-both-exits´
    #[test]
    fn checkout_recorded_transfer_names_both_exits() {
        let error = synthetic_transfer(
            "import sys; sys.stderr.buffer.write(b'p' * 4096); sys.stdout.buffer.write(b'pack'); sys.exit(41)",
            "import sys; sys.stdin.buffer.read(); print('index failed', file=sys.stderr); sys.exit(42)",
        )
        .expect_err("both Git commands failed");
        let recorded = super::detail_bytes(&error.detail);
        assert!(recorded.contains("pack-objects exit status: 41"));
        assert!(
            recorded.contains("index-pack exit status: 42"),
            "{recorded}"
        );
        assert!(
            serde_json::to_string(&recorded)
                .expect("serialized detail")
                .len()
                <= 256
        );
    }

    /// ´test:unit:checkout-transfer-spawn-failures-name-command-status´
    #[test]
    fn checkout_transfer_spawn_failures_name_command_status() {
        let scratch = tempfile::tempdir().expect("scratch directory");
        let absent = scratch.path().join("absent");
        let (mut pack, index) = synthetic_commands("pass", "pass");
        pack.current_dir(&absent);
        let error = transfer_pack(pack, index).expect_err("packing spawn failure");
        assert!(error.detail.contains("pack preserved bare:"));
        assert!(error.detail.contains("pack-objects unavailable"));
        assert!(error.detail.contains("index-pack unavailable"));

        let (mut pack, mut index) =
            synthetic_commands("import sys; sys.stdin.buffer.read()", "pass");
        pack.stdin(Stdio::piped());
        index.current_dir(&absent);
        let error = transfer_pack(pack, index).expect_err("indexing spawn failure");
        assert!(error.detail.contains("index preserved pack:"));
        assert!(error.detail.contains("index-pack unavailable"));
        assert!(!error.detail.contains("pack-objects unavailable"));
    }

    /// ´test:unit:checkout-transfer-copy-failure-keeps-status-and-stderr´
    #[test]
    fn checkout_transfer_copy_failure_keeps_status_and_stderr() {
        let scratch = tempfile::tempdir().expect("scratch directory");
        let rendezvous = scratch.path().join("index-closed");
        nix::unistd::mkfifo(
            &rendezvous,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("rendezvous pipe");
        let rendezvous = rendezvous.to_str().expect("UTF-8 fixture path");
        let pack_script = format!(
            r"import os,pathlib,select,sys
p=pathlib.Path({rendezvous:?})
with p.open('rb') as gate:
    pid=int(gate.read())
fd=os.pidfd_open(pid)
poll=select.poll()
poll.register(fd, select.POLLIN)
poll.poll()
os.close(fd)
sys.stdout.buffer.write(b'x' * (4 * 1024 * 1024))"
        );
        let index_script = format!(
            r"import os,pathlib
os.close(0)
with pathlib.Path({rendezvous:?}).open('wb') as gate:
    gate.write(str(os.getpid()).encode())
os.write(2,b'index closed input\n')
os._exit(0)"
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(synthetic_transfer(&pack_script, &index_script))
                .expect("copy refusal receiver");
        });
        let error = receiver
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("copy refusal rendezvous hung")
            .expect_err("copy into a closed index pipe");
        worker.join().expect("copy refusal thread");
        assert!(error.detail.contains("preserved pack copy failed:"));
        assert!(error.detail.contains("index-pack exit status: 0"));
        assert!(
            error
                .detail
                .contains("index-pack stderr: index closed input")
        );
    }

    /// ´test:unit:checkout-transfer-complete-before-index-close´
    #[test]
    fn checkout_transfer_complete_before_index_close() {
        let scratch = tempfile::tempdir().expect("scratch directory");
        let rendezvous = scratch.path().join("index-exit");
        nix::unistd::mkfifo(
            &rendezvous,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("rendezvous pipe");
        let rendezvous = rendezvous.to_str().expect("UTF-8 fixture path");
        let pack_script = format!(
            "import pathlib,sys; p=pathlib.Path({rendezvous:?}); gate=p.open('rb'); sys.stdout.buffer.write(b'x' * (1024 * 1024)); sys.stdout.buffer.flush(); gate.read(); gate.close()"
        );
        let index_script = format!(
            "import os,pathlib,sys; p=pathlib.Path({rendezvous:?}); gate=p.open('wb'); data=sys.stdin.buffer.read(1024 * 1024); assert len(data)==1024 * 1024, len(data); os._exit(0)"
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(synthetic_transfer(&pack_script, &index_script))
                .expect("transfer result receiver");
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("transfer rendezvous hung");
        worker.join().expect("transfer thread");
        result.expect("complete transfer must not be refused");
    }

    /// ´test:unit:checkout-transfer-eof-with-live-packer´
    #[test]
    fn checkout_transfer_eof_with_live_packer() {
        let scratch = tempfile::tempdir().expect("scratch directory");
        let rendezvous = scratch.path().join("index-exit");
        nix::unistd::mkfifo(
            &rendezvous,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .expect("rendezvous pipe");
        let rendezvous = rendezvous.to_str().expect("UTF-8 fixture path");
        let pack_script = format!(
            "import os,pathlib,sys,time; p=pathlib.Path({rendezvous:?}); gate=p.open('rb'); sys.stdout.buffer.write(b'x' * (1024 * 1024)); sys.stdout.buffer.flush(); gate.read(); gate.close(); os.close(1); time.sleep(2); os._exit(0)"
        );
        let index_script = format!(
            "import os,pathlib,sys; p=pathlib.Path({rendezvous:?}); gate=p.open('wb'); data=sys.stdin.buffer.read(1024 * 1024); assert len(data)==1024 * 1024, len(data); os._exit(0)"
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(synthetic_transfer(&pack_script, &index_script))
                .expect("transfer result receiver");
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("live packer rendezvous hung");
        worker.join().expect("transfer thread");
        result.expect("a completed pack with a live packer must succeed");
    }

    /// ´test:unit:checkout-transfer-missing-streams-name-the-absent-end´
    #[test]
    fn checkout_transfer_missing_streams_name_the_absent_end() {
        let (mut pack, index) = synthetic_commands("pass", "pass");
        pack.stdout(Stdio::null());
        let error = transfer_pack(pack, index).expect_err("missing packing stdout");
        assert!(error.detail.contains("pack stream is absent"));
        assert!(!error.detail.contains("pack-objects unavailable"));
        assert!(!error.detail.contains("index-pack unavailable"));

        let (pack, mut index) = synthetic_commands("pass", "pass");
        index.stdin(Stdio::null());
        let error = transfer_pack(pack, index).expect_err("missing indexing stdin");
        assert!(error.detail.contains("index stream is absent"));
        assert!(!error.detail.contains("pack-objects unavailable"));
        assert!(!error.detail.contains("index-pack unavailable"));
    }

    /// # Panics
    /// Panics if the fixture Git config cannot be read or updated.
    fn disable_auto_maintenance(config: &Path) {
        let mut bytes = fs::read(config).expect("fixture Git config");
        bytes.extend_from_slice(b"\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n");
        fs::write(config, bytes).expect("disable automatic Git maintenance");
    }

    fn mode(path: &Path, value: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(value)).expect("fixture mode");
    }

    fn secure_tree(path: &Path) {
        if path.is_dir() {
            mode(path, 0o700);
            for entry in fs::read_dir(path).expect("fixture directory") {
                secure_tree(&entry.expect("fixture entry").path());
            }
        } else {
            mode(path, 0o600);
        }
    }

    fn git(command: &mut Command) -> Vec<u8> {
        let output = command.output().expect("fixture Git");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn manifest(root: &Path, directory: &Path, result: &mut Vec<Value>) {
        for entry in fs::read_dir(directory).expect("fixture directory") {
            let entry = entry.expect("fixture entry");
            let path = entry.path();
            if entry.file_type().expect("fixture type").is_dir() {
                manifest(root, &path, result);
            } else {
                let output = git(Command::new("/usr/bin/sha256sum").arg(&path));
                let sha256 = std::str::from_utf8(&output[..64]).expect("digest");
                result.push(json!({
                    "path":path.strip_prefix(root).expect("relative").to_str().expect("UTF-8"),
                    "size":entry.metadata().expect("fixture metadata").len(),
                    "sha256":sha256,
                }));
            }
        }
    }

    /// ´test:unit:checkout-request-and-destination-refuse-home-runs-and-unsafe-words´
    #[test]
    fn checkout_request_and_destination_refuse_home_runs_and_unsafe_words() {
        let request = CheckoutRequest::parse(&[
            "alpha".into(),
            "R".into(),
            "--repo".into(),
            "tools".into(),
            "--into".into(),
            "/srv/external/R".into(),
            "--dry-run".into(),
        ])
        .expect("request");
        assert!(request.dry_run);
        for into in [
            "/srv/owner/.cache/tmp/lane-alpha-R/gate",
            "/srv/owner/.cache/tmp/external-gate",
            "/srv/runs/R/gate",
        ] {
            let error = destination_allowed(
                Path::new(into),
                Path::new("/srv/owner/.cache/tmp/lane-alpha-R"),
                Path::new("/srv/runs"),
            )
            .expect_err("inside protected roots");
            assert_eq!(error.kind, "checkout-destination");
            assert!(
                error
                    .detail
                    .contains("temporary home root or the runs root")
            );
        }
        assert_eq!(
            CheckoutRequest::parse(&[
                "alpha".into(),
                "R".into(),
                "--repo".into(),
                "bad/name".into(),
                "--into".into(),
                "/srv/external/R".into(),
            ])
            .expect_err("bad repo")
            .kind,
            "checkout-usage"
        );
    }

    /// ´test:unit:checkout-target-refuses-nonempty-and-linked-destinations´
    #[test]
    fn checkout_target_refuses_nonempty_and_linked_destinations() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let parent =
            crate::home::pin_parent(fixture.path(), nix::unistd::Uid::effective().as_raw())
                .expect("pinned parent");
        let target = fixture.path().join("external");
        assert!(
            target_at(&parent, &target, nix::unistd::Uid::effective().as_raw())
                .expect("absent preview")
                .is_none()
        );
        assert!(!target.exists());
        fs::create_dir(&target).expect("target");
        mode(&target, 0o700);
        fs::write(target.join("untracked"), b"content").expect("untracked");
        assert_eq!(
            target_at(&parent, &target, nix::unistd::Uid::effective().as_raw())
                .expect_err("nonempty")
                .kind,
            "checkout-destination"
        );
        fs::remove_file(target.join("untracked")).expect("remove fixture file");
        fs::remove_dir(&target).expect("remove fixture directory");
        symlink("other", &target).expect("linked target");
        assert_eq!(
            target_at(&parent, &target, nix::unistd::Uid::effective().as_raw())
                .expect_err("link")
                .kind,
            "checkout-destination"
        );
    }

    /// ´test:unit:checkout-clones-only-verified-preserved-objects´
    #[test]
    #[allow(clippy::too_many_lines)]
    fn checkout_clones_only_verified_preserved_objects() {
        const READER: &str = "SUPERLOOP_TEST_PRESERVED_READER";
        if let Some(home) = std::env::var_os(READER) {
            let driver = std::path::PathBuf::from(home);
            let held =
                std::os::fd::OwnedFd::from(std::fs::File::open(&driver).expect("held driver"));
            let mut input: Value = serde_json::from_slice(
                &fs::read(driver.join("reader.json")).expect("sealed request"),
            )
            .expect("fixture record");
            let uid = nix::unistd::Uid::effective().as_raw();
            let tip = input["bares"][0]["object"]
                .as_str()
                .expect("tip")
                .to_owned();
            let _reader = super::super::checkpoint::verify_preserved_copy_state(
                &held,
                &driver,
                1,
                &mut ProofPass::new(&mut input, ProofUse::Publish),
                "tools",
                "R",
                Some(tip.as_str()),
                uid,
            )
            .expect("concurrent checkout proof");
            fs::write(driver.join("active"), b"ready").expect("held view");
            std::thread::sleep(std::time::Duration::from_secs(60));
            return;
        }
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let driver = fixture.path().join("driver");
        let preserved = driver.join("preserved/1");
        let sources = preserved.join("sources");
        fs::create_dir_all(&sources).expect("preserved sources");
        fs::create_dir(preserved.join("inbox")).expect("inbox");
        fs::create_dir(preserved.join("outbox")).expect("outbox");
        for path in [
            &driver,
            &driver.join("preserved"),
            &preserved,
            &sources,
            &preserved.join("inbox"),
            &preserved.join("outbox"),
        ] {
            mode(path, 0o700);
        }
        let bare = sources.join("tools.git");
        git(Command::new("/usr/bin/git")
            .args(["init", "-q", "--bare"])
            .arg(&bare));
        disable_auto_maintenance(&bare.join("config"));
        mode(&bare, 0o700);
        mode(&bare.join("config"), 0o600);
        let work = fixture.path().join("work");
        git(Command::new("/usr/bin/git").args(["init", "-q"]).arg(&work));
        disable_auto_maintenance(&work.join(".git/config"));
        std::os::unix::fs::symlink("../outside", work.join("review-link")).expect("link fixture");
        fs::write(work.join("note"), b"preserved commit\n").expect("note");
        fs::write(work.join(".gitattributes"), b"note ident text eol=crlf\n")
            .expect("attribute fixture");
        git(Command::new("/usr/bin/git").arg("-C").arg(&work).args([
            "add",
            "note",
            "review-link",
            ".gitattributes",
        ]));
        git(Command::new("/usr/bin/git").arg("-C").arg(&work).args([
            "-c",
            "user.name=Worker",
            "-c",
            "user.email=worker@invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "fixture",
        ]));
        git(Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&work)
            .arg("push")
            .arg(&bare)
            .arg("HEAD:refs/heads/lane/R"));
        git(Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&bare)
            .args(["repack", "-ad"]));
        secure_tree(&bare);
        let object = String::from_utf8(git(Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&work)
            .args(["rev-parse", "HEAD"])))
        .expect("object");
        let object = object.trim();
        let config_path = bare.join("config");
        let mut control = Command::new("/usr/bin/git");
        control
            .arg("-C")
            .arg(&bare)
            .args(["rev-parse", "--verify", "refs/heads/lane/R"]);
        assert_eq!(git(&mut control), format!("{object}\n").as_bytes());
        let mut evidence = fs::read(&config_path).expect("existing bare settings");
        evidence.extend_from_slice(b"[core]\nrepositoryformatversion = 1000\n");
        fs::write(&config_path, evidence).expect("legacy checkpoint settings");
        assert!(!control.output().expect("metadata control").status.success());
        let mut files = Vec::new();
        manifest(&preserved, &preserved, &mut files);
        let driver_fd = nix::fcntl::open(
            &driver,
            nix::fcntl::OFlag::O_RDONLY
                | nix::fcntl::OFlag::O_DIRECTORY
                | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )
        .expect("driver descriptor");
        let uid = nix::unistd::Uid::effective().as_raw();
        let mut row = json!({
            "index":1, "files":files, "history":"unproven", "proofs":{},
            "bares":[{"name":"tools","object":object,"seed":null}]
        });
        let inspect = |state: &mut Value| {
            super::super::checkpoint::verify_preserved_copy_state(
                &driver_fd,
                &driver,
                1,
                &mut ProofPass::new(state, ProofUse::Publish),
                "tools",
                "R",
                Some(object),
                uid,
            )
        };
        let advisory = super::super::checkpoint::verify_preserved_copy_state(
            &driver_fd,
            &driver,
            1,
            &mut ProofPass::new(&mut row, ProofUse::Preview),
            "tools",
            "R",
            Some(object),
            uid,
        )
        .expect("read-only preview");
        assert!(advisory.view.is_none());
        assert!(!driver.join("preserved/.inspect").exists());
        assert_eq!(row["history"], "unproven");
        let audit = super::super::checkpoint::verify_preserved_copy_state(
            &driver_fd,
            &driver,
            1,
            &mut ProofPass::new(&mut row, ProofUse::Audit),
            "tools",
            "R",
            Some(object),
            uid,
        )
        .expect("exercise without a cache");
        assert!(audit.view.is_some());
        drop(audit);
        assert_eq!(
            fs::read_dir(driver.join("preserved"))
                .expect("copies")
                .count(),
            1
        );
        assert!(!driver.join("preserved/.inspect").exists());
        assert_eq!(row["proofs"], json!({}));
        let packed = bare.join("objects/pack");
        let pack = fs::read_dir(&packed)
            .expect("fixture pack")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|ext| ext == "pack"))
            .expect("packed history");
        let mut data = fs::read(&pack).expect("saved data");
        data[0] ^= 1;
        fs::write(&pack, &data).expect("broken pack before capture");
        let mut measured = Vec::new();
        manifest(&preserved, &preserved, &mut measured);
        let mut broken = row.clone();
        broken["files"] = json!(measured);
        let rejection = inspect(&mut broken).expect_err("intact inventory with broken history");
        assert_eq!(rejection.kind, "checkpoint-history");
        assert!(rejection.detail.contains("\nGit detail: "));
        assert!(rejection.detail.contains("leave the reservation"));
        assert_eq!(broken["history"], "unproven");
        assert_eq!(broken["proofs"], json!({}));
        data[0] ^= 1;
        fs::write(&pack, data).expect("restore fixture bytes");
        let first = inspect(&mut row).expect("first strict read");
        assert_eq!(row["history"], "proven");
        assert_eq!(row["proofs"]["tools"]["tip"], object);
        let resume = |state: &mut Value| {
            super::super::checkpoint::verify_preserved_copy_state(
                &driver_fd,
                &driver,
                1,
                &mut ProofPass::new(state, ProofUse::Resume),
                "tools",
                "R",
                Some(object),
                uid,
            )
        };
        {
            // The first proof used the fixture Git. An interrupted removal
            // can still reconcile with the same record under a newer Git.
            let mut older = row.clone();
            let version = "0.33.0";
            older["proofs"]["tools"]["version"] = json!(version);
            let former = "e".repeat(64);
            older["proofs"]["tools"]["git_sha256"] = json!(former);
            let key = super::super::checkpoint::history_binding(
                &older,
                "tools",
                "R",
                Some(object),
                None,
                version,
                &former,
            )
            .expect("previous executable binding");
            older["proofs"]["tools"]["binding"] = json!(key);
            let finished = resume(&mut older).expect("reconcile from authorised proof without Git");
            assert!(finished.view.is_none());
            older["proofs"]["tools"]["version"] = json!("0.32.0");
            let Err(error) = resume(&mut older) else {
                panic!("another version cannot inherit the binding");
            };
            let refusal = super::super::checkpoint::removal_recovery(error, true);
            assert!(refusal.detail.starts_with("The saved history proof"));
            assert!(refusal.detail.contains("Proof detail:"));
            assert!(!refusal.detail.contains("Git could not verify"));
            assert!(refusal.detail.contains("Check the collection record"));
            assert!(refusal.detail.contains("Pause this loop's dispatch"));
            assert!(!refusal.detail.contains("Nothing has been deleted"));
            let mut changed = row.clone();
            changed["proofs"]["tools"]["git_sha256"] = json!("f".repeat(64));
            assert!(
                resume(&mut changed).is_err(),
                "different grant cannot finish"
            );
            let mut changed = row.clone();
            changed["bares"][0]["seed"] = json!("a".repeat(40));
            assert!(
                resume(&mut changed).is_err(),
                "different seed cannot finish"
            );
        }
        let private = driver.join("preserved/.inspect");
        let index_file = fs::read_dir(&private)
            .expect("history directory")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|s| s == "idx"))
            .expect("generated pack index");
        let orphan = private.join(format!("{}-pack-{}.idx", "0".repeat(64), "a".repeat(40)));
        fs::write(&orphan, b"unpublished").expect("orphan table");
        let place = std::os::fd::OwnedFd::from(fs::File::open(&private).expect("held cache"));
        super::super::checkpoint::sweep_tables(&place, &[row.clone()], &private)
            .expect("sweep unnamed tables");
        assert!(!orphan.exists());
        assert!(index_file.exists());
        let abandoned = driver.join("preserved/view-interrupted");
        fs::create_dir(&abandoned).expect("abandoned exercise");
        let parent = std::os::fd::OwnedFd::from(
            fs::File::open(driver.join("preserved")).expect("copy parent"),
        );
        super::super::checkpoint::clean_views(&parent, std::slice::from_ref(&row), uid, &private)
            .expect("sweep both parents");
        assert!(!abandoned.exists());
        assert!(index_file.exists());
        let mut measured_once = row.clone();
        let mut pass = ProofPass::new(&mut measured_once, ProofUse::Preview);
        let mut observe = || {
            super::super::checkpoint::verify_preserved_copy_state(
                &driver_fd,
                &driver,
                1,
                &mut pass,
                "tools",
                "R",
                Some(object),
                uid,
            )
        };
        drop(observe().expect("initial inventory"));
        let extra = preserved.join("extra");
        fs::write(&extra, b"later").expect("inventory discriminator");
        drop(observe().expect("reuse within the same locked pass"));
        assert!(inspect(&mut row).is_err(), "new command must measure again");
        fs::remove_file(extra).expect("restore fixture inventory");
        let original = fs::read(&index_file).expect("table bytes");
        let preview = super::super::checkpoint::verify_preserved_copy_state(
            &driver_fd,
            &driver,
            1,
            &mut ProofPass::new(&mut row, ProofUse::Preview),
            "tools",
            "R",
            Some(object),
            uid,
        )
        .expect("warm preview");
        assert!(preview.view.is_none());
        assert_eq!(fs::read(&index_file).expect("untouched table"), original);
        fs::write(
            driver.join("reader.json"),
            serde_json::to_vec(&row).expect("record"),
        )
        .expect("reader input");
        let mut reader = Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "launch::checkout::tests::checkout_clones_only_verified_preserved_objects",
                "--test-threads=1",
            ])
            .env(READER, &driver)
            .spawn()
            .expect("start second reader");
        let start = std::time::Instant::now();
        while !driver.join("active").exists() {
            if reader.try_wait().expect("child status").is_some()
                || start.elapsed() > std::time::Duration::from_secs(30)
            {
                let stopped = reader.kill();
                let reaped = reader.wait();
                panic!("second reader did not hold a view: kill={stopped:?}, wait={reaped:?}");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let count = || {
            fs::read_dir(&private)
                .expect("views")
                .filter_map(Result::ok)
                .filter(|item| item.file_name().to_string_lossy().starts_with("view-"))
                .count()
        };
        let held = count();
        reader.kill().expect("kill reader");
        let status = reader.wait().expect("reader status");
        assert!(!status.success());
        assert_eq!(held, 2);
        let source = inspect(&mut row).expect("export after killed reader");
        assert_eq!(count(), 2, "stale view replaced while first reader lives");
        assert_eq!(source.path, bare);
        assert_eq!(first.path, bare);
        let external = fixture.path().join("external");
        fs::create_dir(&external).expect("external checkout directory");
        mode(&external, 0o700);
        let target = nix::fcntl::open(
            &external,
            nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY,
            nix::sys::stat::Mode::empty(),
        )
        .expect("target descriptor");
        let links = clone_checkout(
            source.view.as_ref().expect("checked view"),
            &target,
            "R",
            object,
        )
        .expect("external checkout");
        assert_eq!(links[0]["target"], "../outside");
        assert_eq!(
            fs::read(external.join("note")).expect("review bytes"),
            b"preserved commit\n"
        );
        let link = external.join("review-link");
        assert!(fs::symlink_metadata(&link).expect("review file").is_file());
        assert_eq!(fs::read(&link).expect("target text"), b"../outside");
        let checked = String::from_utf8(git(Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&external)
            .args(["rev-parse", "HEAD"])))
        .expect("checked object");
        assert_eq!(checked.trim(), object);
        let identity = String::from_utf8(git(Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&external)
            .args(["config", "--local", "--get", "user.name"])))
        .expect("identity");
        assert_eq!(identity.trim(), "Lane Worker");
        drop(first);
        drop(source);
        mode(&index_file, 0o600);
        fs::write(&index_file, b"wrong index").expect("damage private cache");
        drop(inspect(&mut row).expect("rebuild mismatched lookup table"));
        assert_eq!(fs::read(&index_file).expect("rebuilt table"), original);
        let before = row.clone();
        fs::write(bare.join("description"), b"changed after checkpoint\n")
            .expect("change preserved file");
        assert_eq!(
            inspect(&mut row).expect_err("changed preservation").kind,
            "checkout-checkpoint"
        );
        assert_eq!(before, row, "changed inventory earns no new proof");
    }

    /// ´test:unit:checkout-record-retains-two-source-checkouts´
    #[test]
    fn checkout_record_retains_two_source_checkouts() {
        assert_eq!(
            super::checkout_fields(&json!({"schema":1,"worker_uid":3000}))
                .expect_err("older record shape")
                .kind,
            "checkout-record"
        );
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":1,"imports":[],
            "rounds":[{"step":"dispatch","reply_designation":{"state":"unmeasured"}}]});
        super::append_checkout(
            &mut record,
            1,
            "tools",
            &"1".repeat(40),
            Path::new("/external/tools"),
            super::instant,
        )
        .expect("first source");
        super::append_checkout(
            &mut record,
            1,
            "notes",
            &"2".repeat(40),
            Path::new("/external/notes"),
            super::instant,
        )
        .expect("second source");
        assert_eq!(record["checkouts"].as_array().expect("checkouts").len(), 2);
        assert_eq!(
            record["rounds"][0]["reply_designation"],
            json!({"state":"unmeasured"})
        );
        assert_eq!(record["checkouts_omitted"], 0);
        assert_eq!(
            super::append_checkout(
                &mut record,
                1,
                "tools",
                &"1".repeat(40),
                Path::new("/external/again"),
                super::instant,
            )
            .expect_err("duplicate source and checkpoint")
            .kind,
            "checkout-duplicate"
        );
        assert_eq!(record["checkouts"].as_array().expect("checkouts").len(), 2);
    }

    /// ´test:unit:marked-import-checkout-tuple-survives-bounded-retention´
    #[test]
    fn marked_import_checkout_tuple_survives_bounded_retention() {
        let object = "a".repeat(40);
        let other_object = "b".repeat(40);
        let checkpoint = json!({"index":1,"instant_unix_ns":1,"round_after":"a","files":[],"bares":[{"name":"repo0","declared":true,"seed":null,"lane_ref":"present","object":object}]});
        let mut record = json!({"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":1,"imports":[{"checkpoint_index":1,"repo":"repo0","object":object,"instant_unix_ns":2}],"checkpoints":[checkpoint]});
        for index in 0..17 {
            let repo = format!("repo{index}");
            super::append_checkout(
                &mut record,
                1,
                &repo,
                if index == 0 { &object } else { &other_object },
                Path::new("/external/checkout"),
                || Ok(3),
            )
            .expect("bounded checkout");
        }
        let checkouts = record["checkouts"].as_array().expect("checkouts");
        assert_eq!(checkouts.len(), 16);
        assert_eq!(record["checkouts_omitted"], 1);
        assert!(checkouts.iter().any(|entry| entry["repo"] == "repo0"));
        assert!(!checkouts.iter().any(|entry| entry["repo"] == "repo1"));
    }

    /// ´test:unit:checkout-failed-clone-and-recovery-explain-left-directory´
    #[test]
    fn checkout_failed_clone_and_recovery_explain_left_directory() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let root = fixture.path().join("runs");
        let outside = fixture.path().join("outside");
        let bad_source = fixture.path().join("bad-source");
        for path in [&root, &outside, &bad_source] {
            fs::create_dir(path).expect("directory");
            mode(path, 0o700);
        }
        let destination = outside.join("R");
        fs::create_dir(&destination).expect("destination");
        mode(&destination, 0o700);
        let owner = nix::unistd::Uid::effective().as_raw();
        let root_fd = crate::home::pin_parent(&root, owner).expect("runs descriptor");
        let parent = crate::home::pin_parent(&outside, owner).expect("outside descriptor");
        let source = crate::home::pin_parent(&bad_source, owner).expect("source descriptor");
        let _target = crate::home::pin_parent(&destination, owner).expect("target descriptor");
        let first = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"checkout_pending":{"index":1,"token":first,"checkpoint_index":1,"repo":"tools","directory":destination,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":super::instant().expect("attempt instant")},
            "rounds":[{"step":"dispatch","reply_designation":{"state":"unmeasured"}}]});
        super::publish_record(&root_fd, "R", &record, first).expect("pending before clone");
        let error =
            super::super::checkpoint::object_view(&source, &bad_source, owner, &"1".repeat(40))
                .expect_err("bad source interrupts clone");
        assert!(error.detail.contains("objects"), "{}", error.detail);
        assert!(!destination.join(".git").exists());
        super::record_failure(
            &root_fd,
            "R",
            &mut record,
            first,
            &error,
            &super::residue(Some(&parent), &destination, owner),
            "yes",
        )
        .expect("failure disposition");
        assert!(record.get("checkout_pending").is_none());
        assert_eq!(record["checkout_attempts"][0]["residue"], true);
        assert_eq!(record["checkout_attempts"][0]["created_observed"], "yes");
        assert_eq!(
            record["checkout_attempts"][0]["disposition"],
            "left-for-owner"
        );
        let second = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        record["checkout_pending"] = json!({"index":2,"token":second,"checkpoint_index":1,"repo":"notes","directory":destination,"object":"2".repeat(40),"preexisting":false,"attempt_instant_unix_ns":super::instant().expect("attempt instant")});
        record["checkout_next_index"] = json!(3);
        super::publish_record(&root_fd, "R", &record, second).expect("interrupted marker");
        super::recover_pending(fixture.path(), &root, "R", None, "interrupted clone")
            .expect("owner recovery");
        let saved = super::read_record(&root_fd, "R", owner).expect("saved record");
        assert!(saved.get("checkout_pending").is_none());
        assert_eq!(
            saved["checkout_attempts"]
                .as_array()
                .expect("attempts")
                .len(),
            2
        );
        assert_eq!(saved["checkout_attempts"][1]["token"], second);
        assert_eq!(saved["checkout_attempts"][1]["created_observed"], "unknown");
        assert_eq!(
            saved["rounds"][0]["reply_designation"],
            json!({"state":"unmeasured"})
        );
        assert!(!destination.join(".git").exists());
    }

    /// ´test:unit:checkout-clock-refusal-publishes-premeasured-attempt´
    #[test]
    fn checkout_clock_refusal_publishes_premeasured_attempt() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let root = fixture.path().join("runs");
        let outside = fixture.path().join("outside");
        fs::create_dir(&root).expect("runs");
        fs::create_dir(&outside).expect("outside");
        mode(&root, 0o700);
        mode(&outside, 0o700);
        let destination = outside.join("R");
        fs::create_dir(&destination).expect("created destination");
        mode(&destination, 0o700);
        let owner = nix::unistd::Uid::effective().as_raw();
        let root_fd = crate::home::pin_parent(&root, owner).expect("runs descriptor");
        let parent = crate::home::pin_parent(&outside, owner).expect("outside descriptor");
        let token = "cccccccccccccccccccccccccccccccc";
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"imports":[],"checkout_pending":{"index":1,"token":token,"checkpoint_index":1,"repo":"tools","directory":destination,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":123}});
        super::publish_record(&root_fd, "R", &record, token).expect("pending marker");
        let error = super::append_checkout(
            &mut record,
            1,
            "tools",
            &"1".repeat(40),
            &destination,
            || {
                Err(crate::error::LaneError::operation(
                    "checkout-clock",
                    "clock refused",
                ))
            },
        )
        .expect_err("clock refusal");
        assert_eq!(error.kind, "checkout-clock");
        super::record_failure(
            &root_fd,
            "R",
            &mut record,
            token,
            &error,
            &super::residue(Some(&parent), &destination, owner),
            "yes",
        )
        .expect("attempt published without another clock read");
        let saved = super::read_record(&root_fd, "R", owner).expect("saved record");
        assert!(saved.get("checkout_pending").is_none());
        assert_eq!(saved["checkout_attempts"][0]["refusal"], "checkout-clock");
        assert_eq!(saved["checkout_attempts"][0]["instant_unix_ns"], 123);
    }

    /// ´test:unit:checkout-completion-publication-failure-records-attempt´
    #[test]
    fn checkout_completion_publication_failure_records_attempt() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let root = fixture.path().join("runs");
        let outside = fixture.path().join("outside");
        fs::create_dir(&root).expect("runs");
        fs::create_dir(&outside).expect("outside");
        mode(&root, 0o700);
        mode(&outside, 0o700);
        let destination = outside.join("R");
        let owner = nix::unistd::Uid::effective().as_raw();
        let root_fd = crate::home::pin_parent(&root, owner).expect("runs descriptor");
        let parent = crate::home::pin_parent(&outside, owner).expect("outside descriptor");
        let token = "abababababababababababababababab";
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"checkout_pending":{"index":1,"token":token,"checkpoint_index":1,"repo":"tools","directory":destination,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":123}});
        super::publish_record(&root_fd, "R", &record, token).expect("pending marker");
        nix::sys::stat::mkdirat(&parent, "R", nix::sys::stat::Mode::S_IRWXU)
            .expect("destination created after marker");
        let mut completed = record.clone();
        completed
            .as_object_mut()
            .expect("record object")
            .remove("checkout_pending");
        completed["checkouts"] = json!([{"checkpoint_index":1,"object":"1".repeat(40),"directory":destination,"repo":"tools","instant_unix_ns":124}]);
        super::FAIL_PUBLICATION_ONCE.with(|fail| fail.set(true));
        let error = super::publish_record(&root_fd, "R", &completed, token)
            .expect_err("injected completion publication failure");
        assert_eq!(error.kind, "checkout-record");
        super::record_failure(
            &root_fd,
            "R",
            &mut record,
            token,
            &error,
            &super::residue(Some(&parent), &destination, owner),
            "yes",
        )
        .expect("attempt published after completion refusal");
        let saved = super::read_record(&root_fd, "R", owner).expect("saved refusal");
        assert!(saved.get("checkout_pending").is_none());
        assert_eq!(saved["checkout_attempts"][0]["refusal"], "checkout-record");
        assert_eq!(saved["checkout_attempts"][0]["created_observed"], "yes");
        assert!(destination.is_dir());
    }

    /// ´test:unit:checkout-open-temporary-failures-clean-or-name-residue´
    #[test]
    fn checkout_open_temporary_failures_clean_or_name_residue() {
        for (stage, fail_cleanup) in [
            (super::PublicationFault::Write, false),
            (super::PublicationFault::Rename, false),
            (super::PublicationFault::Write, true),
        ] {
            let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
            mode(fixture.path(), 0o700);
            let root = fixture.path().join("runs");
            let outside = fixture.path().join("outside");
            fs::create_dir(&root).expect("runs");
            fs::create_dir(&outside).expect("outside");
            mode(&root, 0o700);
            mode(&outside, 0o700);
            let destination = outside.join("R");
            let owner = nix::unistd::Uid::effective().as_raw();
            let root_fd = crate::home::pin_parent(&root, owner).expect("runs descriptor");
            let parent = crate::home::pin_parent(&outside, owner).expect("outside descriptor");
            let token = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
            let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"checkout_pending":{"index":1,"token":token,"checkpoint_index":1,"repo":"tools","directory":destination,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":123}});
            super::publish_record(&root_fd, "R", &record, token).expect("pending marker");
            nix::sys::stat::mkdirat(&parent, "R", nix::sys::stat::Mode::S_IRWXU)
                .expect("destination created after marker");
            let mut completed = record.clone();
            completed
                .as_object_mut()
                .expect("record object")
                .remove("checkout_pending");
            completed["checkouts"] = json!([{"checkpoint_index":1,"object":"1".repeat(40),"directory":destination,"repo":"tools","instant_unix_ns":124}]);
            super::FAIL_AFTER_OPEN_ONCE.with(|fail| fail.set(Some(stage)));
            if fail_cleanup {
                super::FAIL_UNLINK_ONCE.with(|fail| fail.set(true));
            }
            let error = super::publish_record(&root_fd, "R", &completed, token)
                .expect_err("injected failure after temporary open");
            assert_eq!(error.kind, "checkout-record");
            super::record_failure(
                &root_fd,
                "R",
                &mut record,
                token,
                &error,
                &super::residue(Some(&parent), &destination, owner),
                "yes",
            )
            .expect("indexed refusal");
            let saved = super::read_record(&root_fd, "R", owner).expect("saved refusal");
            assert!(saved.get("checkout_pending").is_none());
            assert_eq!(saved["checkout_attempts"][0]["refusal"], "checkout-record");
            let temporaries = fs::read_dir(&root)
                .expect("runs root")
                .map(|entry| {
                    entry
                        .expect("entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .filter(|name| {
                    std::path::Path::new(name)
                        .extension()
                        .is_some_and(|ext| ext == "tmp")
                })
                .collect::<Vec<_>>();
            if fail_cleanup {
                let [temporary] = temporaries.as_slice() else {
                    panic!("one named residue is required")
                };
                let detail = saved["checkout_attempts"][0]["detail"]
                    .as_str()
                    .expect("detail");
                assert!(detail.contains(temporary));
                assert!(detail.contains("step=write"));
            } else {
                assert!(
                    temporaries.is_empty(),
                    "temporary publication file remained"
                );
            }
            assert!(destination.is_dir());
        }
    }

    /// ´test:unit:checkout-mkdir-exists-never-claims-invocation-created-directory´
    #[test]
    fn checkout_mkdir_exists_never_claims_invocation_created_directory() {
        let fixture = tempfile::TempDir::new_in("/tmp").expect("fixture");
        mode(fixture.path(), 0o700);
        let root = fixture.path().join("runs");
        let outside = fixture.path().join("outside");
        fs::create_dir(&root).expect("runs");
        fs::create_dir(&outside).expect("outside");
        mode(&root, 0o700);
        mode(&outside, 0o700);
        let destination = outside.join("R");
        fs::create_dir(&destination).expect("other process created destination");
        mode(&destination, 0o700);
        let owner = nix::unistd::Uid::effective().as_raw();
        let root_fd = crate::home::pin_parent(&root, owner).expect("runs descriptor");
        let parent = crate::home::pin_parent(&outside, owner).expect("outside descriptor");
        let token = "dddddddddddddddddddddddddddddddd";
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"checkout_pending":{"index":1,"token":token,"checkpoint_index":1,"repo":"tools","directory":destination,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":123}});
        super::publish_record(&root_fd, "R", &record, token).expect("pending marker");
        let mkdir = nix::sys::stat::mkdirat(&parent, "R", nix::sys::stat::Mode::S_IRWXU);
        assert_eq!(mkdir, Err(nix::errno::Errno::EEXIST));
        let error = crate::error::LaneError::input("checkout-destination", "R: EEXIST");
        super::record_failure(
            &root_fd,
            "R",
            &mut record,
            token,
            &error,
            &super::residue(Some(&parent), &destination, owner),
            "no",
        )
        .expect("failed mkdir attempt");
        assert_eq!(record["checkout_attempts"][0]["residue"], true);
        assert_eq!(record["checkout_attempts"][0]["created_observed"], "no");
    }

    /// ´test:unit:checkout-attempt-reserve-measures-escaped-path-at-reader-limit´
    #[test]
    fn checkout_attempt_reserve_measures_escaped_path_at_reader_limit() {
        let directory = format!("/external/{}", "\u{0001}".repeat(160));
        let mut record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[],"checkout_next_index":2,"checkout_pending":{"index":1,"token":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","checkpoint_index":1,"repo":"tools","directory":directory,"object":"1".repeat(40),"preexisting":false,"attempt_instant_unix_ns":123}});
        let base = super::attempt_bound(&record).expect("attempt bound");
        let padding = usize::try_from(super::MAX_RESERVATION_BYTES).expect("reader bound") - base;
        record["padding"] = json!("x".repeat(padding));
        let pending_size = serde_json::to_vec(&record).expect("pending bytes").len();
        assert!(pending_size as u64 <= super::MAX_RESERVATION_BYTES);
        assert!(
            super::attempt_bound(&record).expect("expanded attempt") as u64
                > super::MAX_RESERVATION_BYTES
        );
        assert_eq!(
            super::pending_fits(&record)
                .expect_err("attempt exceeds bound before creation")
                .kind,
            "checkout-size"
        );
        assert!(
            serde_json::to_string(&super::detail_bytes(&"\u{0001}".repeat(256)))
                .expect("encoded detail")
                .len()
                <= 256
        );
    }

    /// ´test:unit:checkout-attempt-reader-refuses-contradictory-observations´
    #[test]
    fn checkout_attempt_reader_refuses_contradictory_observations() {
        let attempt = json!({"index":1,"token":"ffffffffffffffffffffffffffffffff","checkpoint_index":1,"repo":"tools","directory":"/external/R","refusal":"checkout-git","detail":"failed","residue":true,"path_valid":true,"path_error":"","created_observed":"yes","instant_unix_ns":123,"disposition":"left-for-owner"});
        let record = json!({"schema":1,"worker_uid":3000,"checkouts":[],"checkouts_omitted":0,"checkout_attempts":[attempt],"checkout_next_index":2});
        super::checkout_fields(&record).expect("valid observation");
        for (residue, path_valid, created) in [
            (Value::Null, true, "unknown"),
            (Value::Bool(false), true, "yes"),
            (Value::Bool(false), false, "no"),
        ] {
            let mut malformed = record.clone();
            malformed["checkout_attempts"][0]["residue"] = residue;
            malformed["checkout_attempts"][0]["path_valid"] = json!(path_valid);
            malformed["checkout_attempts"][0]["created_observed"] = json!(created);
            let original = serde_json::to_vec(&malformed).expect("original bytes");
            assert_eq!(
                super::checkout_fields(&malformed)
                    .expect_err("contradictory attempt")
                    .kind,
                "checkout-record"
            );
            assert_eq!(
                serde_json::to_vec(&malformed).expect("retained bytes"),
                original
            );
        }
    }
}
