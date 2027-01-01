//! Private Codex member login and renewal.

use super::*;

#[derive(Clone, PartialEq, Eq)]
pub(super) enum MemberRefreshFailure {
    LoginRequired,
    NoNetwork,
    Certificate,
    Uncertain(Option<u16>),
    UncertainNamed(Option<u16>, String),
    Inconsistent(Value),
}

impl std::fmt::Debug for MemberRefreshFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LoginRequired => formatter.write_str("LoginRequired"),
            Self::NoNetwork => formatter.write_str("NoNetwork"),
            Self::Certificate => formatter.write_str("Certificate"),
            Self::Uncertain(status) => formatter.debug_tuple("Uncertain").field(status).finish(),
            Self::UncertainNamed(status, name) => formatter
                .debug_tuple("UncertainNamed")
                .field(status)
                .field(name)
                .finish(),
            Self::Inconsistent(_) => formatter.write_str("Inconsistent([redacted])"),
        }
    }
}

pub(super) fn safe_refresh_error_name(code: &str) -> Option<String> {
    (code.len() <= 40
        && !code.is_empty()
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_'))
    .then(|| code.to_owned())
}

pub(super) fn member_refresh_response(
    status: u16,
    body: &[u8],
) -> Result<Value, MemberRefreshFailure> {
    let response: Value =
        serde_json::from_slice(body).map_err(|_| MemberRefreshFailure::Uncertain(Some(status)))?;
    if (200..300).contains(&status) {
        return response
            .is_object()
            .then_some(response)
            .ok_or(MemberRefreshFailure::Uncertain(Some(status)));
    }
    // Codex rust-v0.180.0, codex-rs/login/src/oauth/error.rs:138-146 reads
    // these fields in this order for refresh recovery.
    let code = response["error"]
        .as_str()
        .or_else(|| response["error"]["code"].as_str())
        .or_else(|| response["code"].as_str());
    if code.is_some_and(|code| {
        matches!(
            code.to_ascii_lowercase().as_str(),
            "refresh_token_expired" | "refresh_token_reused" | "refresh_token_invalidated"
        ) || (status == 400 && code.eq_ignore_ascii_case("invalid_grant"))
    }) {
        Err(MemberRefreshFailure::LoginRequired)
    } else {
        Err(code
            .and_then(safe_refresh_error_name)
            .map_or(MemberRefreshFailure::Uncertain(Some(status)), |name| {
                MemberRefreshFailure::UncertainNamed(Some(status), name)
            }))
    }
}

pub(super) fn member_refresh_due(
    access: &str,
    now: u64,
    renew_now: bool,
) -> Result<bool, LaneError> {
    let claims = jwt_claims(access)?;
    let issue = claims["iat"]
        .as_u64()
        .ok_or_else(|| failure("codex-member-time", "access issue time is absent"))?;
    let expires = claims["exp"]
        .as_u64()
        .ok_or_else(|| failure("codex-member-time", "access expiry is absent"))?;
    if issue > now.saturating_add(CODEX_CLOCK_SKEW_SECONDS) || expires <= issue {
        return Err(failure(
            "codex-member-time",
            format!(
                "access issue {issue}, expiry {expires}, host now {now} (Unix seconds) are inconsistent"
            ),
        ));
    }
    Ok(renew_now || now >= issue.saturating_add((expires - issue) / 2))
}

pub(super) fn member_account_consistent(current: &Source, next: &Source) -> bool {
    let account = current.document["tokens"]["account_id"].as_str();
    if next.document["tokens"]["account_id"].as_str() != account {
        return false;
    }
    for token in ["access_token", "id_token"] {
        let Some(value) = next.document["tokens"][token].as_str() else {
            return false;
        };
        let Ok(claims) = jwt_claims(value) else {
            return false;
        };
        if claims["https://api.openai.com/auth"]["chatgpt_account_id"]
            .as_str()
            .is_some_and(|id| Some(id) != account)
        {
            return false;
        }
    }
    true
}

pub(super) fn member_refresh_request(
    source: &Source,
    endpoint: &str,
    _now: u64,
) -> Result<Source, MemberRefreshFailure> {
    let stopped = || false;
    let deadline = Instant::now() + Duration::from_secs(50);
    let output = refresh_request_output(source, endpoint, Some((deadline, &stopped)), 45)
        .map_err(|_| MemberRefreshFailure::Uncertain(None))?;
    #[cfg(test)]
    if source.document["tokens"]["refresh_token"] == "fixture-refresh-old" {
        let body_bytes = refresh_output_parts(&output).map(|(_, body)| body.len());
        let metrics = format!(
            "curl_exit={:?} body_bytes={body_bytes:?} stdout_bytes={}",
            output.status.code(),
            output.stdout.len()
        );
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            if fs::symlink_metadata(home.join("test-endpoint"))
                .is_ok_and(|meta| meta.file_type().is_file())
            {
                let _ignored = fs::write(home.join("test-curl-metrics"), metrics);
            }
        }
    }
    if output.status.code() == Some(60) {
        return Err(MemberRefreshFailure::Certificate);
    }
    if member_refresh_request_not_sent(output.status.code()) {
        return Err(MemberRefreshFailure::NoNetwork);
    }
    let (status, body) =
        refresh_output_parts(&output).ok_or(MemberRefreshFailure::Uncertain(None))?;
    if !output.status.success() && !(200..600).contains(&status) {
        return Err(MemberRefreshFailure::Uncertain(
            (status != 0).then_some(status),
        ));
    }
    let response = member_refresh_response(status, body)?;
    let mut next = source.document.clone();
    let refresh = response["refresh_token"]
        .as_str()
        .filter(|value| !value.is_empty());
    if let Some(refresh) = refresh {
        next["tokens"]["refresh_token"] = json!(refresh);
    }
    let Some(access) = response["access_token"]
        .as_str()
        .filter(|value| !value.is_empty())
    else {
        return Err(
            refresh.map_or(MemberRefreshFailure::Uncertain(Some(status)), |_| {
                MemberRefreshFailure::Inconsistent(next)
            }),
        );
    };
    next["tokens"]["access_token"] = json!(access);
    if let Some(id) = response["id_token"].as_str() {
        next["tokens"]["id_token"] = json!(id);
        let old_claims = jwt_claims(
            source.document["tokens"]["id_token"]
                .as_str()
                .unwrap_or_default(),
        )
        .map_err(|_| MemberRefreshFailure::Inconsistent(next.clone()))?;
        let new_claims =
            jwt_claims(id).map_err(|_| MemberRefreshFailure::Inconsistent(next.clone()))?;
        for field in ["chatgpt_account_id", "chatgpt_user_id"] {
            let old = &old_claims["https://api.openai.com/auth"][field];
            let new = &new_claims["https://api.openai.com/auth"][field];
            if old.as_str().is_some() && new.as_str().is_some() && old != new {
                return Err(MemberRefreshFailure::Inconsistent(next));
            }
        }
    }
    if response["account_id"].as_str().is_some_and(|id| {
        id != source.document["tokens"]["account_id"]
            .as_str()
            .unwrap_or_default()
    }) {
        next["tokens"]["account_id"] = response["account_id"].clone();
        return Err(MemberRefreshFailure::Inconsistent(next));
    }
    let parsed = Source::parse(next.clone());
    let next = parsed.map_err(|_| MemberRefreshFailure::Inconsistent(next))?;
    if !member_account_consistent(source, &next) {
        return Err(MemberRefreshFailure::Inconsistent(next.document));
    }
    let issue = codex_login_issue(&next.document)
        .map_err(|_| MemberRefreshFailure::Inconsistent(next.document.clone()))?;
    if next.expires_at <= issue || issue <= codex_login_issue(&source.document).unwrap_or_default()
    {
        return Err(
            refresh.map_or(MemberRefreshFailure::Uncertain(Some(status)), |_| {
                MemberRefreshFailure::Inconsistent(next.document)
            }),
        );
    }
    Ok(next)
}

pub(super) const fn member_refresh_request_not_sent(code: Option<i32>) -> bool {
    // Curl has not sent the HTTP renewal request on DNS, connect or TLS handshake.
    // Certificate refusal has its own operator reason; timeout stays uncertain.
    matches!(code, Some(6 | 7 | 35))
}

pub(super) fn member_auth_digest(auth: &Value) -> Result<String, LaneError> {
    // A digest of token-bearing content remains private with the marker.
    let bytes = serde_json::to_vec(auth)
        .map_err(|_| failure("codex-member-state", "member sign-in digest cannot be made"))?;
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(&mut digest, "{byte:02x}")
            .map_err(|error| failure("codex-member-state", error.to_string()))?;
    }
    Ok(digest)
}

pub(super) fn member_marker(
    dir: &OwnedFd,
    name: &str,
    auth: &Value,
) -> Result<Option<Value>, LaneError> {
    match fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(_) => {
            let (document, _) = read_owner_file(dir, name)?;
            if document["schema"] != 2 || document["auth_sha256"].as_str().is_none() {
                return Err(failure(
                    "codex-member-state",
                    "state marker format is invalid",
                ));
            }
            Ok((document["auth_sha256"] == member_auth_digest(auth)?).then_some(document))
        }
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(failure("codex-member-state", error.to_string())),
    }
}

pub(super) const MEMBER_RENEWAL_PENDING: &str = ".renewal-pending.json";
pub(super) const MEMBER_RENEWAL_QUARANTINE: &str = ".renewal-quarantine.json";

pub(super) fn sync_member_directory(dir: &OwnedFd) -> Result<(), LaneError> {
    File::from(dir.as_fd().try_clone_to_owned().map_err(|_| {
        failure(
            "codex-renewal-dir-sync",
            "member directory cannot be cloned",
        )
    })?)
    .sync_all()
    .map_err(|_| {
        failure(
            "codex-renewal-dir-sync",
            "member directory cannot be synced",
        )
    })
}

#[allow(unsafe_code)]
pub(super) fn reserve_member_renewal(
    dir: &OwnedFd,
    after: &impl Fn(&str) -> Result<(), LaneError>,
) -> Result<File, LaneError> {
    let opened = openat2(
        dir,
        MEMBER_RENEWAL_PENDING,
        OpenHow::new()
            .flags(OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC)
            .mode(Mode::S_IRUSR | Mode::S_IWUSR)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map_err(|_| {
        failure(
            "codex-renewal-write",
            "private renewal room cannot be created",
        )
    })?;
    let mut room = File::from(opened);
    let prepared = (|| {
        fchmod(&room, Mode::S_IRUSR | Mode::S_IWUSR).map_err(|_| {
            failure(
                "codex-renewal-write",
                "private renewal room mode cannot be set",
            )
        })?;
        let bytes = br#"{"schema":1,"reservation":true}"#;
        let room_size = i64::try_from(MAX_AUTH_BYTES).map_err(|_| {
            failure(
                "codex-renewal-write",
                "private renewal room size is unsupported",
            )
        })?;
        #[cfg(target_os = "macos")]
        {
            // Reserve all bytes on the newly created empty file, without extending EOF.
            let mut store = libc::fstore_t {
                fst_flags: libc::F_ALLOCATEALL,
                fst_posmode: libc::F_PEOFPOSMODE,
                fst_offset: 0,
                fst_length: room_size,
                fst_bytesalloc: 0,
            };
            // SAFETY: room stays open and the mutable fstore_t lives through fcntl.
            if unsafe { libc::fcntl(room.as_raw_fd(), libc::F_PREALLOCATE, &raw mut store) } == -1
                || store.fst_bytesalloc < room_size
            {
                return Err(failure(
                    "codex-renewal-write",
                    "private renewal room cannot be reserved",
                ));
            }
        }
        #[cfg(not(target_os = "macos"))]
        // SAFETY: room is live and room_size is a checked nonnegative bound.
        if unsafe { libc::fallocate(room.as_raw_fd(), libc::FALLOC_FL_KEEP_SIZE, 0, room_size) }
            != 0
        {
            return Err(failure(
                "codex-renewal-write",
                "private renewal room cannot be reserved",
            ));
        }
        room.write_all(bytes)
            .and_then(|()| room.sync_all())
            .map_err(|_| {
                failure(
                    "codex-renewal-write",
                    "private renewal room cannot be synced",
                )
            })?;
        after("after-room-file-sync")?;
        sync_member_directory(dir)?;
        after("after-room-dir-sync")
    })();
    if let Err(error) = prepared {
        let _ignored = unlinkat(dir, MEMBER_RENEWAL_PENDING, UnlinkatFlags::NoRemoveDir);
        let _ignored = sync_member_directory(dir);
        return Err(error);
    }
    Ok(room)
}

pub(super) fn write_member_renewal(
    room: &mut File,
    document: &Value,
    after: &impl Fn(&str) -> Result<(), LaneError>,
) -> Result<(), LaneError> {
    let mut bytes = serde_json::to_vec(document)
        .map_err(|_| failure("codex-renewal-write", "renewal answer cannot be encoded"))?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_AUTH_BYTES {
        return Err(failure(
            "codex-renewal-write",
            "renewal answer exceeds private room",
        ));
    }
    room.seek(SeekFrom::Start(0))
        .and_then(|_| room.write_all(&bytes))
        .and_then(|()| room.set_len(bytes.len() as u64))
        .and_then(|()| room.sync_all())
        .map_err(|_| failure("codex-renewal-write", "renewal answer cannot be synced"))?;
    after("after-answer-file-sync")
}

pub(super) fn member_answer_not_saved(mut error: LaneError) -> LaneError {
    error.status = 3;
    error.detail = format!(
        "new sign-in could not be saved; a login may be needed ({})",
        error.detail
    );
    error
}

pub(super) fn keep_inconsistent_member_answer(
    dir: &OwnedFd,
    room: &mut File,
    document: &Value,
    after: &impl Fn(&str) -> Result<(), LaneError>,
) -> Result<String, LaneError> {
    write_member_renewal(room, document, after)?;
    let saved = saved_member_answer_name()?;
    renameat2(
        dir,
        MEMBER_RENEWAL_PENDING,
        dir,
        saved.as_str(),
        RenameFlags::RENAME_NOREPLACE,
    )
    .map_err(|_| {
        failure(
            "codex-renewal-write",
            "inconsistent answer cannot be set aside",
        )
    })?;
    sync_member_directory(dir)?;
    Ok(saved)
}

pub(super) fn saved_member_answer_name() -> Result<String, LaneError> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| failure("codex-renewal-write", "saved answer name cannot be made"))?
        .as_nanos();
    Ok(format!(".auth.json-{}-{nonce}.tmp", std::process::id()))
}

pub(super) struct MemberRenewalSignals(SigSet);

impl MemberRenewalSignals {
    fn hold() -> Result<Self, LaneError> {
        let mut blocked = SigSet::empty();
        blocked.add(Signal::SIGINT);
        blocked.add(Signal::SIGTERM);
        blocked.add(Signal::SIGHUP);
        blocked.add(Signal::SIGQUIT);
        let mut prior = SigSet::empty();
        pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&blocked), Some(&mut prior))
            .map_err(|_| failure("codex-renewal-signal", "stop signals cannot be held"))?;
        Ok(Self(prior))
    }
}

impl Drop for MemberRenewalSignals {
    fn drop(&mut self) {
        let _ignored = pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&self.0), None);
    }
}

pub(super) enum MemberPendingRecovery {
    None,
    Renewed(Source),
    Quarantined(String),
}

fn saved_answer_is_newer(source: &Source, candidate: &Source) -> bool {
    let Ok(old_issue) = codex_login_issue(&source.document) else {
        return false;
    };
    let Ok(new_issue) = codex_login_issue(&candidate.document) else {
        return false;
    };
    member_account_consistent(source, candidate)
        && new_issue >= old_issue
        && candidate.expires_at > new_issue
        && (new_issue > old_issue
            || candidate.expires_at > source.expires_at
            || candidate.document["tokens"]["refresh_token"]
                != source.document["tokens"]["refresh_token"])
}

fn saved_answer_is_obsolete(source: &Source, candidate: &Source) -> bool {
    let old_issue = codex_login_issue(&source.document).ok();
    let new_issue = codex_login_issue(&candidate.document).ok();
    if new_issue.is_none()
        && candidate.document["tokens"]["refresh_token"]
            != source.document["tokens"]["refresh_token"]
    {
        return false;
    }
    new_issue < old_issue
        || (candidate.document["tokens"]["refresh_token"]
            == source.document["tokens"]["refresh_token"]
            && new_issue == old_issue
            && candidate.expires_at <= source.expires_at)
}

// Review the saved sibling before any cleanup or new vendor request.
// Only the exact lowercase private sibling name is part of the recovery format.
#[allow(
    clippy::case_sensitive_file_extension_comparisons,
    clippy::too_many_lines
)]
pub(super) fn recover_member_renewal(
    path: &Path,
    dir: &OwnedFd,
    source: &Source,
    stamp: FileStamp,
) -> Result<MemberPendingRecovery, LaneError> {
    let pending = match fstatat(dir, MEMBER_RENEWAL_PENDING, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) if owner_file_stat_is_safe(&stat) => true,
        Ok(_) => {
            return Err(failure(
                "codex-renewal-write",
                "private renewal room is unsafe",
            ));
        }
        Err(Errno::ENOENT) => false,
        Err(_) => {
            return Err(failure(
                "codex-renewal-write",
                "private renewal room cannot be checked",
            ));
        }
    };
    if !pending {
        let mut chosen: Option<(u64, String, Source)> = None;
        let mut unreadable = None;
        for row in fs::read_dir(path)
            .map_err(|_| failure("codex-renewal-write", "member directory cannot be listed"))?
        {
            let row = row
                .map_err(|_| failure("codex-renewal-write", "member temporary cannot be listed"))?;
            let name = row.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with(".auth.json-") || !name.ends_with(".tmp") {
                continue;
            }
            let stat = fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| {
                failure("codex-renewal-write", "member temporary cannot be checked")
            })?;
            if !owner_file_stat_is_safe(&stat) {
                return Err(failure(
                    "codex-renewal-write",
                    "member temporary custody is unsafe",
                ));
            }
            let candidate = read_owner_file(dir, name)
                .ok()
                .and_then(|(document, _)| Source::parse(document).ok());
            let Some(candidate) = candidate else {
                unreadable = Some(name.to_owned());
                continue;
            };
            let issue = codex_login_issue(&candidate.document).unwrap_or_default();
            if saved_answer_is_obsolete(source, &candidate) {
                unlinkat(dir, name, UnlinkatFlags::NoRemoveDir).map_err(|_| {
                    failure("codex-renewal-write", "old saved answer cannot be cleared")
                })?;
                sync_member_directory(dir)?;
                continue;
            }
            if saved_answer_is_newer(source, &candidate) {
                if chosen.as_ref().is_none_or(|(best, _, _)| issue > *best) {
                    chosen = Some((issue, name.to_owned(), candidate));
                }
            } else {
                unreadable = Some(name.to_owned());
            }
        }
        if let Some((_, name, next)) = chosen {
            let current =
                fstatat(dir, "auth.json", AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| {
                    failure(
                        "codex-renewal-write",
                        "member sign-in changed before recovery",
                    )
                })?;
            if FileStamp::from_stat(&current) != stamp {
                return Err(failure(
                    "codex-renewal-write",
                    "member sign-in changed before recovery",
                ));
            }
            renameat(dir, name.as_str(), dir, "auth.json")
                .map_err(|_| failure("codex-renewal-write", "saved renewal cannot be installed"))?;
            sync_member_directory(dir).map_err(|mut error| {
                error.status = 3;
                error
            })?;
            return Ok(MemberPendingRecovery::Renewed(next));
        }
        if let Some(name) = unreadable {
            return Ok(MemberPendingRecovery::Quarantined(name));
        }
        match fstatat(dir, MEMBER_RENEWAL_QUARANTINE, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) if owner_file_stat_is_safe(&stat) => {
                return Ok(MemberPendingRecovery::Quarantined(
                    MEMBER_RENEWAL_QUARANTINE.to_owned(),
                ));
            }
            Ok(_) => {
                return Err(failure(
                    "codex-renewal-write",
                    "saved answer custody is unsafe",
                ));
            }
            Err(Errno::ENOENT) => {}
            Err(_) => {
                return Err(failure(
                    "codex-renewal-write",
                    "saved answer cannot be checked",
                ));
            }
        }
        return Ok(MemberPendingRecovery::None);
    }
    let document = read_owner_file(dir, MEMBER_RENEWAL_PENDING)
        .ok()
        .map(|(document, _)| document);
    if document
        .as_ref()
        .is_some_and(|document| document["schema"] == 1 && document["reservation"] == true)
    {
        unlinkat(dir, MEMBER_RENEWAL_PENDING, UnlinkatFlags::NoRemoveDir).map_err(|_| {
            failure(
                "codex-renewal-write",
                "unused renewal room cannot be cleared",
            )
        })?;
        sync_member_directory(dir)?;
        return recover_member_renewal(path, dir, source, stamp);
    }
    if let Some(next) = document
        .as_ref()
        .and_then(|document| Source::parse(document.clone()).ok())
        && saved_answer_is_newer(source, &next)
    {
        let current = fstatat(dir, "auth.json", AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| {
            failure(
                "codex-renewal-write",
                "member sign-in changed before recovery",
            )
        })?;
        if FileStamp::from_stat(&current) != stamp {
            return Err(failure(
                "codex-renewal-write",
                "member sign-in changed before recovery",
            ));
        }
        renameat(dir, MEMBER_RENEWAL_PENDING, dir, "auth.json")
            .map_err(|_| failure("codex-renewal-write", "saved renewal cannot be installed"))?;
        sync_member_directory(dir).map_err(|mut error| {
            error.status = 3;
            error
        })?;
        return Ok(MemberPendingRecovery::Renewed(next));
    }
    if let Some(next) = document
        .as_ref()
        .and_then(|document| Source::parse(document.clone()).ok())
        && saved_answer_is_obsolete(source, &next)
    {
        unlinkat(dir, MEMBER_RENEWAL_PENDING, UnlinkatFlags::NoRemoveDir)
            .map_err(|_| failure("codex-renewal-write", "old saved answer cannot be cleared"))?;
        sync_member_directory(dir)?;
        return recover_member_renewal(path, dir, source, stamp);
    }
    let saved = saved_member_answer_name()?;
    renameat2(
        dir,
        MEMBER_RENEWAL_PENDING,
        dir,
        saved.as_str(),
        RenameFlags::RENAME_NOREPLACE,
    )
    .map_err(|_| failure("codex-renewal-write", "saved renewal cannot be set aside"))?;
    sync_member_directory(dir)?;
    Ok(MemberPendingRecovery::Quarantined(saved))
}

pub(super) fn member_renewal_record(
    state: &str,
    source: &Source,
    confirmed: Option<u64>,
    status: Option<u16>,
) -> Value {
    json!({
        "state": state,
        "expires_unix": source.expires_at,
        "starts_end_unix": member_start_cutoff(source),
        "last_confirmed_unix": confirmed,
        "confirmation": if confirmed.is_some() { "confirmed" } else { "unknown" },
        "http_status": status,
    })
}

pub(super) const fn member_start_cutoff(source: &Source) -> u64 {
    source.expires_at.saturating_sub(86_400)
}

pub(super) fn member_saved_answer_advice(member: &str, source: &Source) -> String {
    format!(
        "{member}: a saved renewal answer needs an operator check; sign in before {} with superloop-lane pool-login --backend codex --member {member}",
        codex_login_issue_utc(member_start_cutoff(source))
    )
}

pub(super) fn member_login_required_record(
    member: &str,
    source: &Source,
    confirmed: Option<u64>,
) -> Value {
    let mut report = member_renewal_record("login-required", source, confirmed, None);
    report["member"] = json!(member);
    report["advice"] = json!(format!(
        "{member}: renewal token was refused; sign in before {} with superloop-lane pool-login --backend codex --member {member}.",
        codex_login_issue_utc(member_start_cutoff(source))
    ));
    report
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_uncertain_member_renewal(
    path: &Path,
    dir: &OwnedFd,
    member: &str,
    source: &Source,
    confirmed: Option<u64>,
    now: u64,
    status: Option<u16>,
    name: Option<&str>,
) -> Result<Value, LaneError> {
    let previous = member_marker(dir, ".renewal-uncertain.json", &source.document).unwrap_or(None);
    let first = previous
        .as_ref()
        .and_then(|record| record["first_unix"].as_u64())
        .unwrap_or(now);
    let attempts = previous
        .as_ref()
        .and_then(|record| record["attempts"].as_u64())
        .unwrap_or_default()
        .saturating_add(1);
    let marker = json!({
        "schema":2,
        "auth_sha256":member_auth_digest(&source.document)?,
        "first_unix":first,
        "attempts":attempts,
        "last_status":status,
    });
    let mut bytes = serde_json::to_vec(&marker)
        .map_err(|_| failure("codex-member-state", "uncertain state cannot be encoded"))?;
    bytes.push(b'\n');
    let recorded = atomic_file(
        path,
        ".renewal-uncertain.json",
        &bytes,
        owner_identity().0,
        owner_identity().0,
        0o700,
        None,
    )
    .is_ok();
    let mut report = member_renewal_record("renewal-uncertain", source, confirmed, status);
    report["member"] = json!(member);
    report["attempts"] = json!(attempts);
    report["first_try_unix"] = json!(first);
    if !recorded {
        report["record"] = json!("unknown");
        report["record_reason"] = json!("uncertainty record could not be synced");
    }
    if let Some(name) = name {
        report["error_name"] = json!(name);
    }
    if attempts >= 3 || member_start_cutoff(source).saturating_sub(now) <= 3 * 86_400 {
        let first_date = codex_login_issue_utc(first);
        let end_date = codex_login_issue_utc(member_start_cutoff(source));
        report["advice"] = json!(format!(
            "{member}: renewal failed {attempts} times since {first_date}; cause unknown. Sign in before {end_date} with superloop-lane pool-login --backend codex --member {member}."
        ));
    }
    Ok(report)
}

// Delivery needs both the accepted source and this lock after the renewal decision.
pub(super) struct MemberRenewalHeld {
    pub(crate) report: Value,
    pub(crate) source: Source,
    pub(super) _lock: Flock<File>,
}

const CODEX_PUBLISH_FRAME_LIMIT: usize = 131_072;

pub(super) fn write_codex_publish_frame(
    writer: &mut impl std::io::Write,
    frame: &Value,
) -> Result<(), LaneError> {
    let bytes = serde_json::to_vec(frame)
        .map_err(|_| failure("codex-publish-frame", "frame cannot be encoded"))?;
    if bytes.is_empty() || bytes.len() > CODEX_PUBLISH_FRAME_LIMIT {
        return Err(failure("codex-publish-frame", "frame exceeds size limit"));
    }
    let length = u32::try_from(bytes.len())
        .map_err(|_| failure("codex-publish-frame", "frame length is invalid"))?;
    writer
        .write_all(&length.to_be_bytes())
        .and_then(|()| writer.write_all(&bytes))
        .map_err(|_| failure("codex-publish-frame", "private frame could not be sent"))
}

/// Read exactly one bounded frame from the entered keeper's private socket.
///
/// # Errors
/// Refuses a missing, oversized or malformed frame without exposing its contents.
pub fn read_codex_publish_frame(reader: &mut impl std::io::Read) -> Result<Value, LaneError> {
    let mut length = [0; 4];
    reader
        .read_exact(&mut length)
        .map_err(|_| failure("codex-publish-frame", "private frame header is missing"))?;
    let length = usize::try_from(u32::from_be_bytes(length))
        .map_err(|_| failure("codex-publish-frame", "frame length is invalid"))?;
    if length == 0 || length > CODEX_PUBLISH_FRAME_LIMIT {
        return Err(failure("codex-publish-frame", "frame exceeds size limit"));
    }
    let mut bytes = vec![0; length];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| failure("codex-publish-frame", "private frame is incomplete"))?;
    let frame: Value = serde_json::from_slice(&bytes)
        .map_err(|_| failure("codex-publish-frame", "private frame JSON is invalid"))?;
    let mut fields = frame
        .as_object()
        .map(|object| object.keys().map(String::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    fields.sort_unstable();
    if frame["schema"] != 1
        || frame["member"].as_str().is_none()
        || !matches!(
            fields.as_slice(),
            ["access", "member", "report", "schema"] | ["error", "member", "schema"]
        )
        || !frame["error"].is_null()
            && frame["error"].as_object().is_none_or(|error| {
                error.len() != 2 || !error.contains_key("kind") || !error.contains_key("status")
            })
    {
        return Err(failure(
            "codex-publish-frame",
            "private frame schema is invalid",
        ));
    }
    Ok(frame)
}

fn codex_publish_reason(value: Option<&str>) -> &str {
    value
        .filter(|kind| {
            !kind.is_empty()
                && kind.len() <= 64
                && kind
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
        .unwrap_or("codex-publish-entry")
}

fn codex_publish_no_access(
    report: &mut impl std::io::Write,
    member: &str,
    snapshot: &crate::settings::CodexPublishSnapshot,
    reason: &str,
    status: u8,
) -> Result<u8, LaneError> {
    writeln!(report, "member={member} state=failed reason={reason}")
        .map_err(|_| failure("codex-publish-report", "member line cannot be written"))?;
    for loop_name in &snapshot.destinations {
        if let Some(reason) = codex_publish_observation(snapshot, loop_name) {
            writeln!(
                report,
                "loop={loop_name} member={member} state=observed reason={reason}"
            )
            .map_err(|_| failure("codex-publish-report", "loop line cannot be written"))?;
            continue;
        }
        if !snapshot.granted.contains(loop_name) {
            writeln!(
                report,
                "loop={loop_name} member={member} state=failed reason=codex-publish-grant"
            )
            .map_err(|_| failure("codex-publish-report", "loop line cannot be written"))?;
            continue;
        }
        writeln!(
            report,
            "loop={loop_name} member={member} state=failed reason=member-unavailable"
        )
        .map_err(|_| failure("codex-publish-report", "loop line cannot be written"))?;
    }
    Ok(status)
}

fn codex_publish_observation(
    snapshot: &crate::settings::CodexPublishSnapshot,
    loop_name: &str,
) -> Option<&'static str> {
    if !snapshot.registered.contains(loop_name) {
        Some("not-registered")
    } else if snapshot.granted.contains(loop_name)
        && snapshot.readable.contains(loop_name)
        && !snapshot.assigned.contains(loop_name)
    {
        Some("not-using-member")
    } else {
        None
    }
}

/// Renew under the member lock and hand one access-only frame to the host.
///
/// # Errors
/// Refuses unsafe member custody or a frame that cannot be sent.
pub fn private_codex_publish_frame(
    member: &str,
    renew_now: bool,
    writer: &mut impl std::io::Write,
) -> Result<u8, LaneError> {
    match private_codex_member_renew_held(member, renew_now) {
        Ok(held) => {
            let access: Value = serde_json::from_slice(&held.source.worker_file())
                .map_err(|_| failure("codex-publish-frame", "access projection is invalid"))?;
            let frame = json!({
                "schema": 1,
                "member": member,
                "report": held.report,
                "access": access,
            });
            write_codex_publish_frame(writer, &frame)?;
            Ok(0)
        }
        Err(error) => {
            let frame = json!({
                "schema": 1,
                "member": member,
                "error": {"kind": error.kind, "status": error.status},
            });
            write_codex_publish_frame(writer, &frame)?;
            Ok(error.status)
        }
    }
}

#[derive(Debug)]
pub(super) struct CodexDeliveryReading {
    pub state: &'static str,
    pub issue: u64,
    pub expires: u64,
}

fn codex_worker_access(document: &Value) -> Result<(Vec<u8>, u64, u64), LaneError> {
    if document["auth_mode"] != "chatgptAuthTokens"
        || !document["OPENAI_API_KEY"].is_null()
        || document["tokens"]["refresh_token"] != ""
    {
        return Err(failure(
            "codex-publish-access",
            "access projection is not an expiring worker sign-in",
        ));
    }
    let tokens = &document["tokens"];
    let known = json!({
        "auth_mode": "chatgptAuthTokens",
        "OPENAI_API_KEY": null,
        "tokens": {
            "id_token": tokens["id_token"],
            "access_token": tokens["access_token"],
            "refresh_token": "",
            "account_id": tokens["account_id"],
        },
        "last_refresh": document["last_refresh"],
    });
    if *document != known {
        return Err(failure("codex-publish-access", "access has unknown fields"));
    }
    let mut checked = known.clone();
    checked["auth_mode"] = json!("chatgpt");
    checked["tokens"]["refresh_token"] = json!("validation-only");
    let source = Source::parse(checked)?;
    if !member_account_consistent(&source, &source) {
        return Err(failure(
            "codex-publish-access",
            "access account is inconsistent",
        ));
    }
    let issue = codex_login_issue(document)?;
    if source.expires_at <= issue {
        return Err(failure(
            "codex-publish-access",
            "access times are inconsistent",
        ));
    }
    let mut bytes = serde_json::to_vec(&known)
        .map_err(|_| failure("codex-publish-access", "access cannot be encoded"))?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_AUTH_BYTES {
        return Err(failure("codex-publish-access", "access exceeds size limit"));
    }
    Ok((bytes, issue, source.expires_at))
}

pub struct HostAccessAdmission {
    // The checked worker projection, never the renewable document or the receipt.
    pub(crate) projection: Vec<u8>,
    pub member: String,
    pub issue: u64,
    pub expires: u64,
    pub warning: Option<String>,
}

const HOST_ADMISSION_END: &str = "This attempt was not started. Earlier work in this step may stand. Tell operations through its inbox. Do not log in here. Do not try again before operations has answered. Keep the thread and resume it then.";

fn host_access_refusal(reason: &str, member: &str) -> LaneError {
    failure(
        "sign-in-unavailable",
        format!(
            "{reason}. Ask operations through its monitored inbox to repair admission for member {member}; if access needs delivery, they run pool-publish --backend codex --member {member}. If it reports login-required, the person signs in through pool-login. {HOST_ADMISSION_END}"
        ),
    )
}

/// Read the shared Codex assignment without opening an unenrolled loop's credential tree.
///
/// # Errors
/// Refuses unreadable settings when a member receipt shows shared access was installed.
pub fn codex_assignment(loop_config: &Path) -> Result<Option<String>, LaneError> {
    let settings_path = loop_config.join("workers.toml");
    if !settings_path.exists() {
        return Ok(None);
    }
    match loop_home::workers_settings::read_codex_workers_settings(&settings_path) {
        Ok(settings) => Ok(settings
            .get("codex_member")
            .and_then(toml::Value::as_str)
            .map(str::to_owned)),
        Err(_) if !loop_config.join("lanes/codex/auth.member.json").exists() => Ok(None),
        Err(_) => Err(failure(
            "codex-settings-unreadable",
            "loop settings cannot be read; ask operations through its monitored inbox to repair this loop's workers.toml before another start",
        )),
    }
}

/// Admit this host attempt from only its own validated settings and local access.
///
/// # Errors
/// Refuses a broken client link, custody, assignment or insufficient lifetime.
#[allow(clippy::too_many_lines)] // The access, receipt and time checks share one held read.
pub fn admit_host_access_at(
    codex_home: &Path,
    budget: u64,
    now: u64,
) -> Result<Option<HostAccessAdmission>, LaneError> {
    let loop_config = codex_home.parent().ok_or_else(|| {
        failure("sign-in-unavailable", format!("CODEX_HOME has no loop configuration parent. Ask operations to repair this host path. {HOST_ADMISSION_END}"))
    })?;
    let loop_name = loop_config
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| failure("sign-in-unavailable", format!("loop name is not readable. Ask operations to repair this host path. {HOST_ADMISSION_END}")))?;
    let Ok(assignment) = codex_assignment(loop_config) else {
        return Err(failure(
            "sign-in-unavailable",
            format!(
                "this loop's settings cannot be read. Ask operations to repair workers.toml. {HOST_ADMISSION_END}"
            ),
        ));
    };
    let Some(member) = assignment.as_deref() else {
        let access_dir = loop_config.join("lanes/codex");
        if access_dir.join("auth.member.json").exists()
            && let Ok(fd) = open_dir(&access_dir, owner_identity().0, owner_identity().0, 0o700)
            && let Ok((access, _)) = read_owner_file(&fd, "auth.json")
            && codex_worker_access(&access).is_ok()
        {
            return Err(failure(
                "sign-in-unavailable",
                format!(
                    "shared access remains after this loop's assignment was removed; ask operations to finish the return before starting. {HOST_ADMISSION_END}"
                ),
            ));
        }
        return Ok(None);
    };
    let settings = loop_home::workers_settings::read_codex_workers_settings(
        &loop_config.join("workers.toml"),
    )
    .map_err(|_| failure("sign-in-unavailable", format!("this loop's settings cannot be read; ask operations to repair workers.toml. {HOST_ADMISSION_END}")))?;
    if settings.get("codex_routes").is_some_and(|routes| {
        !routes
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row.as_str() == Some("host")))
    }) {
        return Err(host_access_refusal(
            "host route is held in codex_routes",
            member,
        ));
    }
    let owner_home = loop_config
        .ancestors()
        .nth(3)
        .ok_or_else(|| host_access_refusal("loop configuration has no owner home", member))?;
    let source_dir = loop_config.join("lanes/codex");
    let source_file = source_dir.join("auth.json");
    let client_file = codex_home.join("auth.json");
    let owner = owner_identity().0;
    let _config = open_dir(loop_config, owner, owner, 0o700)
        .map_err(|_| host_access_refusal("loop configuration custody is unsafe", member))?;
    let _client = open_dir(codex_home, owner, owner, 0o700)
        .map_err(|_| host_access_refusal("client home custody is unsafe", member))?;
    let lanes_dir = loop_config.join("lanes");
    if matches!(fs::symlink_metadata(&lanes_dir), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(host_access_refusal(
            "no access has been delivered yet",
            member,
        ));
    }
    let _lanes = open_dir(&lanes_dir, owner, owner, 0o700)
        .map_err(|_| host_access_refusal("loop access parent custody is unsafe", member))?;
    if matches!(fs::symlink_metadata(&source_dir), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(host_access_refusal(
            "no access has been delivered yet",
            member,
        ));
    }
    let fd = open_dir(&source_dir, owner, owner, 0o700)
        .map_err(|_| host_access_refusal("loop access directory is absent or unsafe", member))?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let access_lock = loop {
        match try_lock(owner_home, loop_name) {
            Ok(lock) => break Some(lock),
            Err(error) if error.kind == "credential-lock-busy" && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) if error.kind == "credential-lock-busy" => break None,
            Err(_) => return Err(host_access_refusal("loop access lock is unsafe", member)),
        }
    };
    if !fs::symlink_metadata(&client_file).is_ok_and(|meta| meta.file_type().is_symlink())
        || fs::canonicalize(&client_file).ok() != fs::canonicalize(&source_file).ok()
        || fs::canonicalize(&source_file).is_err()
    {
        return Err(host_access_refusal(
            "CODEX_HOME/auth.json is not the link to this loop's access file",
            member,
        ));
    }
    let receipt_before = if access_lock.is_none() {
        Some(
            read_owner_file(&fd, "auth.member.json")
                .map_err(|_| {
                    host_access_refusal("member receipt is absent or damaged; republish", member)
                })?
                .0,
        )
    } else {
        None
    };
    let (access, stamp) = read_owner_file(&fd, "auth.json")
        .map_err(|_| host_access_refusal("loop access file is absent or unsafe", member))?;
    if access["tokens"]["refresh_token"]
        .as_str()
        .is_some_and(|token| !token.is_empty())
    {
        return Err(host_access_refusal(
            "this loop still has its own renewable sign-in; hold and drain it, then have the person remove that file before operations publishes",
            member,
        ));
    }
    let (projection, issue, expires) = codex_worker_access(&access)
        .map_err(|_| host_access_refusal("loop access file is malformed", member))?;
    let (receipt, _) = read_owner_file(&fd, "auth.member.json").map_err(|_| {
        host_access_refusal("member receipt is absent or damaged; republish", member)
    })?;
    if receipt_before.is_some_and(|before| before != receipt) {
        return Err(host_access_refusal(
            "member receipt changed during the access read; republish",
            member,
        ));
    }
    let digest = member_auth_digest(&access)
        .map_err(|_| host_access_refusal("access identity cannot be checked", member))?;
    let matching = (receipt["member"] == member && receipt["access_sha256"] == digest)
        || (receipt["previous_member"] == member && receipt["previous_access_sha256"] == digest);
    if receipt["schema"] != 2 || !matching {
        return Err(host_access_refusal(
            "member receipt does not fit access; republish",
            member,
        ));
    }
    if issue > now.saturating_add(300)
        || stamp.modified > i64::try_from(now.saturating_add(300)).unwrap_or(i64::MAX)
    {
        return Err(host_access_refusal(
            &format!(
                "host clock is behind access; it believes now is {} UTC; correct its clock",
                lane_lifecycle::iso8601_utc(now)
            ),
            member,
        ));
    }
    let halfway = issue.saturating_add((expires - issue) / 2);
    let warning = (now >= halfway.saturating_add(86_400)).then(|| {
        format!(
            "Shared Codex access for member {member} expires at {}. Tell operations through its monitored inbox; this step goes on.",
            lane_lifecycle::iso8601_utc(expires)
        )
    });
    if expires < now.saturating_add(86_400)
        || (budget > 86_400 && expires <= now.saturating_add(budget))
    {
        return Err(host_access_refusal(
            &format!(
                "access expires at {}; this attempt needs at least one day and the full step budget",
                lane_lifecycle::iso8601_utc(expires)
            ),
            member,
        ));
    }
    Ok(Some(HostAccessAdmission {
        projection,
        member: member.to_owned(),
        issue,
        expires,
        warning,
    }))
}

/// Admit this host attempt using the current UTC clock.
///
/// # Errors
/// Refuses an unreadable clock or an unavailable local access file.
pub fn admit_host_access(
    codex_home: &Path,
    budget: u64,
) -> Result<Option<HostAccessAdmission>, LaneError> {
    let now = now_seconds().map_err(|_| {
        failure(
            "sign-in-unavailable",
            format!("host clock cannot be read. Ask operations to repair it. {HOST_ADMISSION_END}"),
        )
    })?;
    admit_host_access_at(codex_home, budget, now)
}

fn codex_worker_directory_at(owner_home: &Path, loop_name: &str) -> Result<PathBuf, LaneError> {
    if !loop_home::mail::valid_identity_name(loop_name) {
        return Err(failure("codex-publish-loop", "loop name is unsafe"));
    }
    let owner = owner_identity().0;
    let config = owner_home.join(".config/loops").join(loop_name);
    let mut parent = open_dir(&config, owner, owner, 0o700)?;
    let lanes = config.join("lanes");
    let codex = lanes.join("codex");
    for (name, path) in [("lanes", &lanes), ("codex", &codex)] {
        match mkdirat(&parent, name, Mode::S_IRWXU) {
            Ok(()) | Err(Errno::EEXIST) => {}
            Err(_) => {
                return Err(failure(
                    "codex-publish-path",
                    "worker directory cannot be made",
                ));
            }
        }
        parent = open_dir(path, owner, owner, 0o700)?;
    }
    Ok(codex)
}

// These are our exact temporary names; a differently cased suffix is not ours to remove.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn clear_codex_worker_temporaries(
    directory: &Path,
    fd: &OwnedFd,
    owner: u32,
) -> Result<(), LaneError> {
    let mut removed = false;
    for row in fs::read_dir(directory).map_err(|_| {
        failure(
            "codex-publish-temporary",
            "worker directory cannot be listed",
        )
    })? {
        let row = row.map_err(|_| {
            failure(
                "codex-publish-temporary",
                "worker temporary cannot be listed",
            )
        })?;
        let name = row.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.ends_with(".tmp")
            || !(name.starts_with(".auth.json-") || name.starts_with(".auth.member.json-"))
        {
            continue;
        }
        let stat = fstatat(fd, name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| {
            failure(
                "codex-publish-temporary",
                "worker temporary cannot be checked",
            )
        })?;
        if stat.st_uid != owner
            || stat.st_mode & 0o7777 != 0o600
            || stat.st_mode & libc::S_IFMT != libc::S_IFREG
            || stat.st_nlink != 1
        {
            return Err(failure(
                "codex-publish-temporary",
                "worker temporary custody is unsafe",
            ));
        }
        unlinkat(fd, name, UnlinkatFlags::NoRemoveDir).map_err(|_| {
            failure(
                "codex-publish-temporary",
                "worker temporary cannot be cleared",
            )
        })?;
        removed = true;
    }
    if removed {
        sync_member_directory(fd)?;
    }
    Ok(())
}

/// Compare and install expiring access under this loop's local refresh lock.
///
/// # Errors
/// Refuses unsafe custody, a renewable destination, or an inconsistent member receipt.
#[allow(clippy::too_many_lines)]
pub(super) fn receive_codex_access_at(
    owner_home: &Path,
    loop_name: &str,
    member: &str,
    access: &Value,
) -> Result<CodexDeliveryReading, LaneError> {
    if !loop_home::mail::valid_identity_name(member) {
        return Err(failure("codex-publish-member", "member name is unsafe"));
    }
    let (bytes, issue, expires) = codex_worker_access(access)?;
    let directory = codex_worker_directory_at(owner_home, loop_name)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let _lock = loop {
        match try_lock(owner_home, loop_name) {
            Ok(lock) => break lock,
            Err(error) if error.kind == "credential-lock-busy" && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error),
        }
    };
    let owner = owner_identity().0;
    let fd = open_dir(&directory, owner, owner, 0o700)?;
    clear_codex_worker_temporaries(&directory, &fd, owner)?;
    let current = match fstatat(&fd, "auth.json", AtFlags::AT_SYMLINK_NOFOLLOW) {
        Err(Errno::ENOENT) => None,
        Err(_) => {
            return Err(failure(
                "codex-publish-auth",
                "worker access cannot be inspected",
            ));
        }
        Ok(_) => Some(read_owner_file(&fd, "auth.json")?),
    };
    let mut previous = None;
    let expected = if let Some((old, stamp)) = current {
        if old["tokens"]["refresh_token"] != "" {
            return Err(failure(
                "codex-publish-renewable",
                "worker target still holds renewable sign-in; move it before publication",
            ));
        }
        let (_, old_issue, old_expires) = codex_worker_access(&old)?;
        let old_digest = member_auth_digest(&old)?;
        let receipt = read_owner_file(&fd, "auth.member.json")
            .ok()
            .map(|row| row.0);
        let receipt_fits = receipt.as_ref().is_some_and(|row| {
            row["schema"] == 2
                && (row["access_sha256"] == old_digest
                    || row["previous_access_sha256"] == old_digest)
        });
        let old_member = receipt.as_ref().and_then(|row| {
            if row["access_sha256"] == old_digest {
                row["member"].as_str()
            } else if row["previous_access_sha256"] == old_digest {
                row["previous_member"].as_str()
            } else {
                None
            }
        });
        let old_member = old_member.unwrap_or(member).to_owned();
        let settled = receipt.as_ref().is_some_and(|row| {
            row["schema"] == 2 && row["access_sha256"] == old_digest && row["member"] == old_member
        });
        previous = Some((old_member.clone(), old_digest));
        if old == *access && old_member == member && settled {
            return Ok(CodexDeliveryReading {
                state: "unchanged",
                issue: old_issue,
                expires: old_expires,
            });
        }
        if receipt_fits && old_member == member && old_issue > issue {
            return Ok(CodexDeliveryReading {
                state: "kept-newer",
                issue: old_issue,
                expires: old_expires,
            });
        }
        Some(stamp)
    } else {
        None
    };
    let receipt = json!({
        "schema":2,
        "member":member,
        "access_sha256":member_auth_digest(access)?,
        "previous_member":previous.as_ref().map(|row: &(String, String)| row.0.as_str()),
        "previous_access_sha256":previous.as_ref().map(|row: &(String, String)| row.1.as_str()),
    });
    let mut receipt_bytes = serde_json::to_vec(&receipt)
        .map_err(|_| failure("codex-publish-receipt", "member receipt cannot be encoded"))?;
    receipt_bytes.push(b'\n');
    atomic_file(
        &directory,
        "auth.member.json",
        &receipt_bytes,
        owner,
        owner,
        0o700,
        None,
    )?;
    if read_owner_file(&fd, "auth.member.json")?.0 != receipt {
        return Err(failure(
            "codex-publish-receipt",
            "member receipt differs after publication",
        ));
    }
    if !atomic_file(
        &directory,
        "auth.json",
        &bytes,
        owner,
        owner,
        0o700,
        expected,
    )? {
        return Err(failure(
            "codex-publish-changed",
            "worker access changed during publication",
        ));
    }
    let (observed, _) = read_owner_file(&fd, "auth.json")?;
    if observed != *access {
        return Err(failure(
            "codex-publish-readback",
            "worker access differs after publication",
        ));
    }
    Ok(CodexDeliveryReading {
        state: "published",
        issue,
        expires,
    })
}

fn codex_publish_route_at(
    owner_home: &Path,
    keeper: &str,
    member: &str,
    loop_name: &str,
    access: &Value,
) -> Result<CodexDeliveryReading, LaneError> {
    let root = owner_home.join(".config/loops");
    let deadline = Instant::now() + Duration::from_secs(30);
    let _root_lock = crate::settings::wait_codex_config(&root, deadline)?;
    let rows = crate::read_plan_registry(owner_home)?.rows(owner_home);
    if !rows.iter().any(|row| row.name == keeper) || !rows.iter().any(|row| row.name == loop_name) {
        return Err(failure(
            "codex-publish-route",
            "keeper or destination is not registered",
        ));
    }
    let keeper_config = root.join(keeper);
    let destination_config = root.join(loop_name);
    let _keeper_lock = crate::settings::wait_codex_config(&keeper_config, deadline)?;
    let _destination_lock = if loop_name == keeper {
        None
    } else {
        Some(crate::settings::wait_codex_config(
            &destination_config,
            deadline,
        )?)
    };
    let keeper_path = keeper_config.join("workers.toml");
    let keeper_settings = loop_home::workers_settings::read_codex_workers_settings(&keeper_path)
        .map_err(|_| failure("codex-publish-grant", "keeper settings cannot be read"))?;
    let destination_settings = loop_home::workers_settings::read_codex_workers_settings(
        &destination_config.join("workers.toml"),
    )
    .map_err(|_| {
        failure(
            "codex-publish-assignment",
            "destination settings cannot be read",
        )
    })?;
    match destination_settings
        .get("codex_member")
        .and_then(toml::Value::as_str)
    {
        None => {
            return Err(failure(
                "codex-publish-not-enrolled",
                "destination does not use a Codex member",
            ));
        }
        Some(current) if current != member => {
            return Err(failure(
                "codex-publish-other-member",
                "destination uses another Codex member",
            ));
        }
        Some(_) => {}
    }
    let granted = loop_home::workers_settings::codex_member_grant(
        loop_name,
        &destination_settings,
        keeper,
        &keeper_path,
        &keeper_settings,
    )
    .map_err(|_| {
        failure(
            "codex-publish-grant",
            "destination assignment or grant changed",
        )
    })?;
    if granted != member {
        return Err(failure(
            "codex-publish-assignment",
            "destination now uses another member",
        ));
    }
    receive_codex_access_at(owner_home, loop_name, member, access)
}

#[allow(unsafe_code)]
fn codex_publish_entry_frame(
    entry: &Path,
    driver: &Path,
    keeper: &str,
    member: &str,
    renew_now: bool,
) -> Result<Value, LaneError> {
    use std::os::unix::process::CommandExt as _;
    crate::pinned::owner_executable(entry, owner_identity().0)?;
    crate::pinned::owner_executable(driver, owner_identity().0)?;
    let (mut host_socket, keeper_socket) = std::os::unix::net::UnixStream::pair()
        .map_err(|_| failure("codex-publish-channel", "private channel cannot be opened"))?;
    host_socket
        .set_read_timeout(Some(Duration::from_secs(150)))
        .map_err(|_| {
            failure(
                "codex-publish-channel",
                "private channel timeout cannot be set",
            )
        })?;
    // The host service receives SIGTERM itself. Keep it alive until the
    // entered member has either sent a whole frame or reached the bound.
    let _stop = MemberRenewalSignals::hold()?;
    let mut command = Command::new(entry);
    command
        .arg("enter")
        .arg(keeper)
        .arg("--")
        .arg(driver)
        .arg("_codex-pool-publish-private")
        .arg(keeper)
        .arg(member)
        .arg(if renew_now { "renew-now" } else { "due" })
        .stdin(std::process::Stdio::from(std::os::fd::OwnedFd::from(
            keeper_socket,
        )))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: pre_exec runs after fork; sigemptyset, sigaddset and sigprocmask
    // are async-signal-safe and restore the child's ordinary stop behavior.
    unsafe {
        command.pre_exec(|| {
            let mut signals = std::mem::zeroed();
            if libc::sigemptyset(&raw mut signals) != 0
                || libc::sigaddset(&raw mut signals, libc::SIGINT) != 0
                || libc::sigaddset(&raw mut signals, libc::SIGTERM) != 0
                || libc::sigaddset(&raw mut signals, libc::SIGHUP) != 0
                || libc::sigaddset(&raw mut signals, libc::SIGQUIT) != 0
                || libc::sigprocmask(libc::SIG_UNBLOCK, &raw const signals, std::ptr::null_mut())
                    != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = crate::fixture_exec::spawn(&mut command)
        .map_err(|_| failure("codex-publish-entry", "keeper entry could not start"))?;
    let frame = read_codex_publish_frame(&mut host_socket);
    if frame.is_err() {
        let _ignored = child.kill();
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ignored = child.kill();
                let _ignored = child.wait();
                return Err(failure(
                    "codex-publish-entry",
                    "keeper entry result is unknown",
                ));
            }
        }
    };
    let frame = frame?;
    if frame["member"] != member || !status.success() && frame["error"].is_null() {
        return Err(failure(
            "codex-publish-entry",
            "keeper entry result is inconsistent",
        ));
    }
    Ok(frame)
}

fn codex_publish_member_line<'a>(
    report: &mut impl std::io::Write,
    member: &str,
    renewal: &'a Value,
    issue: u64,
    expires: u64,
) -> Result<&'a str, LaneError> {
    let state = renewal["state"]
        .as_str()
        .filter(|state| {
            matches!(
                *state,
                "unchanged"
                    | "renewed"
                    | "login-required"
                    | "no-network"
                    | "not-sent"
                    | "renewal-uncertain"
            )
        })
        .unwrap_or("renewal-uncertain");
    let issue_utc = codex_login_issue_utc(issue);
    let expires_utc = codex_login_issue_utc(expires);
    let confirmation = match renewal["confirmation"].as_str() {
        Some("confirmed") => "confirmed",
        _ => "unknown",
    };
    let cutoff = renewal["starts_end_unix"]
        .as_u64()
        .map_or_else(|| "unknown".to_owned(), codex_login_issue_utc);
    let action = if renewal["advice"].is_string() || state == "login-required" {
        format!(" action=sign-in-before-{cutoff}")
    } else {
        String::new()
    };
    let status = renewal["http_status"]
        .as_u64()
        .map_or_else(String::new, |code| format!(" http={code}"));
    let attempts = renewal["attempts"]
        .as_u64()
        .map_or_else(String::new, |count| format!(" attempts={count}"));
    let renewal_token = match renewal["renewal_token"].as_str() {
        Some("kept") => " renewal_token=kept",
        Some("replaced") => " renewal_token=replaced",
        _ => "",
    };
    let error_name = renewal["error_name"]
        .as_str()
        .filter(|name| {
            name.len() <= 40
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        })
        .map_or_else(String::new, |name| format!(" error_name={name}"));
    writeln!(report, "member={member} state={state} issued={issue_utc} expires={expires_utc} starts_end={cutoff} confirmation={confirmation}{status}{attempts}{renewal_token}{error_name}{action}")
        .map_err(|_| failure("codex-publish-report", "member line cannot be written"))?;
    Ok(state)
}

/// Renew one member through its entered keeper, then publish to each granted
/// loop independently. The access frame and each destination readback remain
/// private to this process.
///
/// # Errors
/// Refuses an unsafe keeper snapshot or a report that cannot be written.
#[allow(clippy::too_many_lines)]
pub fn codex_pool_publish(
    owner_home: &Path,
    member: &str,
    renew_now: bool,
    mut report: impl std::io::Write,
) -> Result<u8, LaneError> {
    let snapshot = match crate::settings::codex_publish_snapshot(owner_home, member) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            writeln!(report, "member={member} state=failed reason={}", error.kind)
                .map_err(|_| failure("codex-publish-report", "member line cannot be written"))?;
            return Ok(if error.status == 2 { 5 } else { error.status });
        }
    };
    let (Some(entry), Some(driver)) = (
        snapshot.settings.entry_bin.as_deref(),
        snapshot.settings.driver_bin.as_deref(),
    ) else {
        return codex_publish_no_access(&mut report, member, &snapshot, "codex-publish-entry", 3);
    };
    let frame = match codex_publish_entry_frame(entry, driver, &snapshot.keeper, member, renew_now)
    {
        Ok(frame) => frame,
        Err(error) => {
            return codex_publish_no_access(&mut report, member, &snapshot, error.kind, 3);
        }
    };
    if !frame["error"].is_null() {
        let kind = codex_publish_reason(frame["error"]["kind"].as_str());
        let status = frame["error"]["status"]
            .as_u64()
            .and_then(|code| u8::try_from(code).ok())
            .filter(|code| *code == 2 && kind == "login-required" || *code == 3 || *code == 4)
            .unwrap_or(if kind == "member-busy" { 3 } else { 5 });
        return codex_publish_no_access(&mut report, member, &snapshot, kind, status);
    }
    let renewal = &frame["report"];
    let access = &frame["access"];
    let (_, issue, expires) = match codex_worker_access(access) {
        Ok(reading) => reading,
        Err(error) => {
            return codex_publish_no_access(&mut report, member, &snapshot, error.kind, 3);
        }
    };
    let state = codex_publish_member_line(&mut report, member, renewal, issue, expires)?;
    let now = now_seconds()?;
    let mut needs_hand = false;
    let mut uncertain_loop = false;
    for loop_name in &snapshot.destinations {
        if !snapshot.registered.contains(loop_name) {
            writeln!(
                report,
                "loop={loop_name} member={member} state=observed reason=not-registered"
            )
            .map_err(|_| failure("codex-publish-report", "loop line cannot be written"))?;
            continue;
        }
        let delivered =
            codex_publish_route_at(owner_home, &snapshot.keeper, member, loop_name, access);
        match delivered {
            Ok(reading) => {
                let action = if reading.expires.saturating_sub(now) <= 3 * 86_400 {
                    needs_hand = true;
                    format!(
                        " action=sign-in-before-{}",
                        codex_login_issue_utc(reading.expires.saturating_sub(86_400))
                    )
                } else {
                    String::new()
                };
                writeln!(
                    report,
                    "loop={loop_name} member={member} state={} issued={} expires={}{}",
                    reading.state,
                    codex_login_issue_utc(reading.issue),
                    codex_login_issue_utc(reading.expires),
                    action
                )
                .map_err(|_| failure("codex-publish-report", "loop line cannot be written"))?;
            }
            Err(error)
                if matches!(
                    error.kind,
                    "codex-publish-not-enrolled" | "codex-publish-other-member"
                ) =>
            {
                writeln!(
                    report,
                    "loop={loop_name} member={member} state=observed reason={}",
                    error.kind
                )
                .map_err(|_| failure("codex-publish-report", "loop line cannot be written"))?;
            }
            Err(error) => {
                if matches!(
                    error.kind,
                    "install-busy" | "credential-lock-busy" | "codex-publish-changed"
                ) {
                    uncertain_loop = true;
                } else {
                    needs_hand = true;
                }
                let action = if error.kind == "codex-publish-renewable" {
                    " action=migrate-own-sign-in-before-retry"
                } else if matches!(
                    error.kind,
                    "credential-sign-in" | "codex-publish-access" | "codex-publish-receipt"
                ) {
                    " action=hold-loop-and-repair-worker-access"
                } else {
                    ""
                };
                writeln!(
                    report,
                    "loop={loop_name} member={member} state=failed reason={}{}",
                    error.kind, action
                )
                .map_err(|_| failure("codex-publish-report", "loop line cannot be written"))?;
            }
        }
    }
    Ok(if state == "no-network" || state == "not-sent" {
        4
    } else if state == "login-required" {
        2
    } else if state != "unchanged" && state != "renewed" || uncertain_loop {
        3
    } else if needs_hand {
        5
    } else {
        0
    })
}

fn codex_notice_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_whitespace().find_map(|word| {
        word.split_once('=')
            .filter(|(name, _)| *name == key)
            .map(|(_, value)| value)
    })
}

fn codex_publish_notice_text(
    member: &str,
    journal: &str,
    mut loops: Vec<String>,
    now: u64,
) -> String {
    let mut member_state = None;
    let mut member_reason = None;
    let mut loop_reason = None;
    let mut last_date = None;
    for line in journal.lines() {
        if line.starts_with(&format!("member={member} ")) {
            member_state = codex_notice_field(line, "state").map(str::to_owned);
            member_reason = codex_notice_field(line, "reason").map(str::to_owned);
            last_date = codex_notice_field(line, "starts_end")
                .filter(|value| valid_timestamp(value))
                .map(str::to_owned);
        } else if line.starts_with("loop=") && codex_notice_field(line, "member") == Some(member) {
            if (codex_notice_field(line, "state") == Some("failed")
                || codex_notice_field(line, "action").is_some())
                && let Some(name) = codex_notice_field(line, "loop")
                    .filter(|name| loop_home::mail::valid_identity_name(name))
            {
                loops.push(name.to_owned());
            }
            if codex_notice_field(line, "state") == Some("failed") && loop_reason.is_none() {
                loop_reason = codex_notice_field(line, "reason").map(str::to_owned);
            }
        }
    }
    if member_state.as_deref() != Some("login-required") {
        loops.retain(|name| {
            journal.lines().any(|line| {
                codex_notice_field(line, "loop") == Some(name)
                    && (codex_notice_field(line, "state") == Some("failed")
                        || codex_notice_field(line, "action").is_some())
            })
        });
    }
    loops.sort();
    loops.dedup();
    let reason = if member_state.as_deref() == Some("login-required") {
        "login-required"
    } else if let Some(reason) = member_reason.as_deref().or(loop_reason.as_deref()) {
        codex_publish_reason(Some(reason))
    } else if matches!(
        member_state.as_deref(),
        Some("no-network" | "not-sent" | "renewal-uncertain")
    ) {
        member_state.as_deref().unwrap_or("service-interrupted")
    } else {
        "service-interrupted"
    };
    let next = match reason {
        "login-required" => "pool-login",
        "no-network" | "not-sent" => "check-network-and-rerun",
        "service-interrupted" | "renewal-uncertain" => "inspect-unit-and-rerun",
        _ => "repair-and-rerun-pool-publish",
    };
    format!(
        "{} member={member} loops={} reason={reason} last_date={} next={next}\n",
        codex_login_issue_utc(now),
        if loops.is_empty() {
            "unknown".to_owned()
        } else {
            loops.join(",")
        },
        last_date.as_deref().unwrap_or("unknown")
    )
}

fn codex_send_notice(program: &Path, notice: &str) -> Result<(), LaneError> {
    crate::pinned::owner_executable(program, owner_identity().0)?;
    let mut command = Command::new(program);
    command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = crate::fixture_exec::spawn(&mut command)
        .map_err(|_| failure("codex-publish-notice", "notice program could not start"))?;
    child
        .stdin
        .take()
        .ok_or_else(|| failure("codex-publish-notice", "notice pipe is absent"))?
        .write_all(notice.as_bytes())
        .map_err(|_| failure("codex-publish-notice", "notice could not be sent"))?;
    let status = child
        .wait()
        .map_err(|_| failure("codex-publish-notice", "notice result is unknown"))?;
    if !status.success() {
        return Err(failure(
            "codex-publish-notice",
            "notice program refused the text",
        ));
    }
    Ok(())
}

fn notice_is_trial(trial: Option<&str>, monitor_unit: Option<&std::ffi::OsStr>) -> bool {
    trial == Some("1") && monitor_unit.is_none()
}

/// Send a value-free failure notice for exactly one failed service invocation.
///
/// # Errors
/// Refuses an unbound monitor invocation, unreadable journal or unavailable notice program.
pub fn codex_pool_publish_notice(owner_home: &Path, member: &str) -> Result<u8, LaneError> {
    if !loop_home::mail::valid_identity_name(member) {
        return Err(failure("codex-publish-notice", "member name is unsafe"));
    }
    let program = std::env::var_os("CODEX_PUBLISH_NOTICE_PROGRAM")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| failure("codex-publish-notice", "notice program is not configured"))?;
    if notice_is_trial(
        std::env::var("CODEX_PUBLISH_NOTICE_TRIAL").ok().as_deref(),
        std::env::var_os("MONITOR_UNIT").as_deref(),
    ) {
        let notice = codex_publish_notice_text(
            member,
            &format!("member={member} state=failed reason=trial\n"),
            Vec::new(),
            now_seconds()?,
        );
        codex_send_notice(&program, &notice)?;
        return Ok(0);
    }
    let unit = format!("superloop-codex-publish@{member}.service");
    if std::env::var("MONITOR_UNIT").ok().as_deref() != Some(&unit) {
        return Err(failure(
            "codex-publish-notice",
            "failed unit does not match member",
        ));
    }
    let invocation = std::env::var("MONITOR_INVOCATION_ID")
        .ok()
        .filter(|value| value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| failure("codex-publish-notice", "failed invocation id is absent"))?;
    let mut child = Command::new("/usr/bin/journalctl")
        .arg("--user")
        .arg(format!("--unit={unit}"))
        .arg(format!("--invocation={invocation}"))
        .args(["--output=cat", "--no-pager"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| {
            failure(
                "codex-publish-notice",
                "failed invocation journal cannot be opened",
            )
        })?;
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| failure("codex-publish-notice", "journal pipe is absent"))?
        .take(65_537)
        .read_to_end(&mut bytes)
        .map_err(|_| failure("codex-publish-notice", "journal could not be read"))?;
    if bytes.len() > 65_536 {
        let _ignored = child.kill();
        let _ignored = child.wait();
        return Err(failure(
            "codex-publish-notice",
            "journal output exceeds limit",
        ));
    }
    if !child.wait().is_ok_and(|status| status.success()) {
        return Err(failure("codex-publish-notice", "journal result is unknown"));
    }
    let journal = String::from_utf8_lossy(&bytes);
    let loops = crate::settings::codex_publish_snapshot(owner_home, member)
        .map(|snapshot| snapshot.destinations)
        .unwrap_or_default();
    let notice = codex_publish_notice_text(member, &journal, loops, now_seconds()?);
    codex_send_notice(&program, &notice)?;
    Ok(0)
}

// Keep the write and sync order together so each interruption boundary is reviewable.
#[allow(clippy::too_many_lines)]
pub(super) fn private_codex_member_renew_held_at_with(
    home: &Path,
    member: &str,
    endpoint: &str,
    now: u64,
    renew_now: bool,
    exchange: impl FnOnce(&Source, &str, u64) -> Result<Source, MemberRefreshFailure>,
    after: impl Fn(&str) -> Result<(), LaneError>,
) -> Result<MemberRenewalHeld, LaneError> {
    let path = codex_member_directory_at(home, member, false)?;
    let owner = owner_identity().0;
    let dir = open_dir(&path, owner, owner, 0o700)?;
    let lock = lock_codex_member_for_renewal(&dir, Duration::from_secs(60))?;
    let (document, stamp) = read_owner_file(&dir, "auth.json")?;
    let source = Source::parse(document)?;
    let saved_answer = match recover_member_renewal(&path, &dir, &source, stamp)? {
        MemberPendingRecovery::None => None,
        MemberPendingRecovery::Renewed(next) => {
            let mut report = member_renewal_record("renewed", &next, None, None);
            report["member"] = json!(member);
            report["confirmation"] = json!("unknown");
            report["confirmation_reason"] = json!("recovered after an interrupted renewal");
            return Ok(MemberRenewalHeld {
                report,
                source: next,
                _lock: lock,
            });
        }
        MemberPendingRecovery::Quarantined(name) => Some(name),
    };
    let finish = |mut report: Value, source| {
        report["member"] = json!(member);
        if let Some(name) = saved_answer {
            report["private_file"] = json!(name);
            report["saved_answer_advice"] = json!(member_saved_answer_advice(member, &source));
        }
        MemberRenewalHeld {
            report,
            source,
            _lock: lock,
        }
    };
    clear_codex_member_temporaries(&path, &dir, owner, false)?;
    let confirmed = member_marker(&dir, ".last-confirmed-renewal.json", &source.document)
        .unwrap_or(None)
        .and_then(|record| record["confirmed_unix"].as_u64());
    if member_marker(&dir, ".login-required", &source.document)?.is_some() {
        return Ok(finish(
            member_login_required_record(member, &source, confirmed),
            source,
        ));
    }
    let access = source.document["tokens"]["access_token"]
        .as_str()
        .unwrap_or_default();
    if !member_refresh_due(access, now, renew_now)? {
        return Ok(finish(
            member_renewal_record("unchanged", &source, confirmed, None),
            source,
        ));
    }
    let timestamp = utc_timestamp_bound(None)?;
    after("before-reservation")?;
    let mut room = reserve_member_renewal(&dir, &after)?;
    after("after-reservation")?;
    let signals = MemberRenewalSignals::hold()?;
    let _ignored = writeln!(
        std::io::stderr().lock(),
        "{member}: renewal is running and may take a minute"
    );
    // Once a new renewal token is parsed, only a failed private write may lose it.
    // Inconsistent answers stay beside the accepted auth for a later recovery.
    let next = match exchange(&source, endpoint, now) {
        Ok(next) => next,
        Err(error @ (MemberRefreshFailure::NoNetwork | MemberRefreshFailure::Certificate)) => {
            drop(signals);
            unlinkat(&dir, MEMBER_RENEWAL_PENDING, UnlinkatFlags::NoRemoveDir).map_err(|_| {
                failure(
                    "codex-renewal-write",
                    "unused renewal room cannot be cleared",
                )
            })?;
            sync_member_directory(&dir)?;
            let certificate = matches!(error, MemberRefreshFailure::Certificate);
            let mut report = member_renewal_record(
                if certificate {
                    "not-sent"
                } else {
                    "no-network"
                },
                &source,
                confirmed,
                None,
            );
            if certificate {
                report["reason"] = json!("certificate validation refused the request");
            }
            if member_start_cutoff(&source).saturating_sub(now) <= 3 * 86_400 {
                report["advice"] = json!(format!(
                    "{member}: renewal request was not sent; sign in before {} if connectivity does not return. Check network, certificate and host clock.",
                    codex_login_issue_utc(member_start_cutoff(&source))
                ));
            }
            return Ok(finish(report, source));
        }
        Err(MemberRefreshFailure::Uncertain(status)) => {
            drop(signals);
            unlinkat(&dir, MEMBER_RENEWAL_PENDING, UnlinkatFlags::NoRemoveDir).map_err(|_| {
                failure(
                    "codex-renewal-write",
                    "unused renewal room cannot be cleared",
                )
            })?;
            sync_member_directory(&dir)?;
            let report = record_uncertain_member_renewal(
                &path, &dir, member, &source, confirmed, now, status, None,
            )?;
            return Ok(finish(report, source));
        }
        Err(MemberRefreshFailure::UncertainNamed(status, name)) => {
            drop(signals);
            unlinkat(&dir, MEMBER_RENEWAL_PENDING, UnlinkatFlags::NoRemoveDir).map_err(|_| {
                failure(
                    "codex-renewal-write",
                    "unused renewal room cannot be cleared",
                )
            })?;
            sync_member_directory(&dir)?;
            let report = record_uncertain_member_renewal(
                &path,
                &dir,
                member,
                &source,
                confirmed,
                now,
                status,
                Some(&name),
            )?;
            return Ok(finish(report, source));
        }
        Err(MemberRefreshFailure::Inconsistent(document)) => {
            let saved = keep_inconsistent_member_answer(&dir, &mut room, &document, &after)
                .map_err(member_answer_not_saved)?;
            drop(signals);
            let mut report = member_renewal_record("renewal-uncertain", &source, confirmed, None);
            report["reason"] = json!("inconsistent answer retained privately");
            report["private_file"] = json!(saved);
            report["advice"] = json!(member_saved_answer_advice(member, &source));
            return Ok(finish(report, source));
        }
        Err(MemberRefreshFailure::LoginRequired) => {
            drop(signals);
            unlinkat(&dir, MEMBER_RENEWAL_PENDING, UnlinkatFlags::NoRemoveDir).map_err(|_| {
                failure(
                    "codex-renewal-write",
                    "unused renewal room cannot be cleared",
                )
            })?;
            sync_member_directory(&dir)?;
            let marker = json!({"schema":2,"auth_sha256":member_auth_digest(&source.document)?});
            let mut bytes = serde_json::to_vec(&marker)
                .map_err(|_| failure("codex-member-state", "state encoding failed"))?;
            bytes.push(b'\n');
            after("before-login-required")?;
            let mut marker_renamed = false;
            atomic_file_observed(
                &path,
                ".login-required",
                &bytes,
                owner,
                owner,
                0o700,
                None,
                &mut marker_renamed,
            )
            .map_err(|error| {
                if marker_renamed {
                    failure(
                        "codex-renewal-uncertain",
                        "login-required state may have changed",
                    )
                } else {
                    error
                }
            })?;
            after("after-login-required")?;
            return Ok(finish(
                member_login_required_record(member, &source, confirmed),
                source,
            ));
        }
    };
    let mut next_document = next.document;
    next_document["last_refresh"] = json!(timestamp);
    let Ok(next) = Source::parse(next_document.clone()) else {
        let saved = keep_inconsistent_member_answer(&dir, &mut room, &next_document, &after)
            .map_err(member_answer_not_saved)?;
        drop(signals);
        let mut report = member_renewal_record("renewal-uncertain", &source, confirmed, None);
        report["reason"] = json!("inconsistent answer retained privately");
        report["private_file"] = json!(saved);
        report["advice"] = json!(member_saved_answer_advice(member, &source));
        return Ok(finish(report, source));
    };
    if !member_account_consistent(&source, &next)
        || next.expires_at <= codex_login_issue(&next.document).unwrap_or_default()
        || codex_login_issue(&next.document).ok() <= codex_login_issue(&source.document).ok()
    {
        let saved = keep_inconsistent_member_answer(&dir, &mut room, &next.document, &after)
            .map_err(member_answer_not_saved)?;
        drop(signals);
        let mut report = member_renewal_record("renewal-uncertain", &source, confirmed, None);
        report["reason"] = json!("inconsistent answer retained privately");
        report["private_file"] = json!(saved);
        report["advice"] = json!(member_saved_answer_advice(member, &source));
        return Ok(finish(report, source));
    }
    after("before-auth")?;
    write_member_renewal(&mut room, &next.document, &after).map_err(member_answer_not_saved)?;
    after("after-pending")?;
    let current = fstatat(&dir, "auth.json", AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|_| {
        failure(
            "codex-renewal-write",
            "member sign-in changed before install",
        )
    })?;
    if FileStamp::from_stat(&current) != stamp {
        return Err(failure(
            "codex-renewal-write",
            "member sign-in changed before install",
        ));
    }
    renameat(&dir, MEMBER_RENEWAL_PENDING, &dir, "auth.json")
        .map_err(|_| failure("codex-renewal-write", "new sign-in cannot be installed"))
        .map_err(member_answer_not_saved)?;
    sync_member_directory(&dir).map_err(|mut error| {
        error.status = 3;
        error
    })?;
    let after_dir_sync = after("after-auth-dir-sync");
    drop(signals);
    let after_auth = after_dir_sync.and_then(|()| after("after-auth"));
    let confirmation = if after_auth.is_err() {
        Err("interrupted after member replacement")
    } else {
        confirm_member_renewal(&path, &dir, owner, &next, now, &after)
    };
    let mut report =
        member_renewal_record("renewed", &next, confirmation.is_ok().then_some(now), None);
    report["renewal_token"] = json!(if next.document["tokens"]["refresh_token"]
        == source.document["tokens"]["refresh_token"]
    {
        "kept"
    } else {
        "replaced"
    });
    match confirmation {
        Ok(()) => report["confirmation"] = json!("confirmed"),
        Err(reason) => {
            report["confirmation"] = json!("unknown");
            report["confirmation_reason"] = json!(reason);
        }
    }
    Ok(finish(report, next))
}

pub(super) fn confirm_member_renewal(
    path: &Path,
    dir: &OwnedFd,
    owner: u32,
    next: &Source,
    now: u64,
    after: &impl Fn(&str) -> Result<(), LaneError>,
) -> Result<(), &'static str> {
    match fstatat(dir, ".login-required", AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(_) => {
            after("before-clear-login-required").map_err(|_| "marker cleanup interrupted")?;
            unlinkat(dir, ".login-required", UnlinkatFlags::NoRemoveDir)
                .map_err(|_| "old login mark cannot be cleared")?;
            sync_member_directory(dir).map_err(|_| "marker cleanup cannot be synced")?;
            after("after-clear-login-required").map_err(|_| "marker cleanup interrupted")?;
        }
        Err(Errno::ENOENT) => {}
        Err(_) => return Err("old login mark cannot be checked"),
    }
    match fstatat(dir, ".renewal-uncertain.json", AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(_) => {
            unlinkat(dir, ".renewal-uncertain.json", UnlinkatFlags::NoRemoveDir)
                .map_err(|_| "old uncertainty record cannot be cleared")?;
            sync_member_directory(dir).map_err(|_| "uncertainty cleanup cannot be synced")?;
        }
        Err(Errno::ENOENT) => {}
        Err(_) => return Err("old uncertainty record cannot be checked"),
    }
    let (observed, _) =
        read_owner_file(dir, "auth.json").map_err(|_| "new member sign-in cannot be checked")?;
    if observed != next.document {
        return Err("new member sign-in differs before confirmation");
    }
    let confirmation = json!({"schema":2,"auth_sha256":member_auth_digest(&observed)
        .map_err(|_| "confirmation digest cannot be made")?,"confirmed_unix":now});
    let mut bytes =
        serde_json::to_vec(&confirmation).map_err(|_| "confirmation cannot be encoded")?;
    bytes.push(b'\n');
    after("before-confirmation").map_err(|_| "confirmation interrupted")?;
    atomic_file(
        path,
        ".last-confirmed-renewal.json",
        &bytes,
        owner,
        owner,
        0o700,
        None,
    )
    .map_err(|_| "confirmation cannot be synced")?;
    after("after-confirmation").map_err(|_| "confirmation interrupted")?;
    Ok(())
}

#[cfg(test)]
pub(super) fn private_codex_member_renew_at_with(
    home: &Path,
    member: &str,
    endpoint: &str,
    now: u64,
    renew_now: bool,
    exchange: impl FnOnce(&Source, &str, u64) -> Result<Source, MemberRefreshFailure>,
    after: impl Fn(&str) -> Result<(), LaneError>,
) -> Result<Value, LaneError> {
    let MemberRenewalHeld {
        report,
        source: _source,
        _lock,
    } = private_codex_member_renew_held_at_with(
        home, member, endpoint, now, renew_now, exchange, after,
    )?;
    Ok(report)
}

/// Keep the accepted sign-in and its member lock together for later delivery.
///
/// # Errors
/// Refuses unsafe custody, a held member, or an uncertain local write.
pub(super) fn private_codex_member_renew_held(
    member: &str,
    renew_now: bool,
) -> Result<MemberRenewalHeld, LaneError> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| failure("codex-member-path", "entered HOME is absent"))?;
    private_codex_member_renew_held_at_with(
        &home,
        member,
        AUTH_ENDPOINT,
        now_seconds()?,
        renew_now,
        member_refresh_request,
        |_| Ok(()),
    )
}

/// Renew one entered private member once when its access reaches halfway.
/// The caller enters the keeper's private home; this function returns only dates and states.
///
/// # Errors
/// Refuses unsafe custody, a held member, or an uncertain local write.
pub fn private_codex_member_renew(member: &str, renew_now: bool) -> Result<Value, LaneError> {
    let MemberRenewalHeld {
        report,
        source: _source,
        _lock,
    } = private_codex_member_renew_held(member, renew_now)?;
    Ok(report)
}

pub(super) fn codex_member_directory_at(
    home: &Path,
    member: &str,
    create: bool,
) -> Result<PathBuf, LaneError> {
    if !loop_home::mail::valid_identity_name(member) {
        return Err(failure("codex-member-name", "member label is unsafe"));
    }
    let owner = owner_identity().0;
    let (_guard, home_dir) = entered_claude_home(home)?;
    let tier = home.join("lanes");
    let codex = tier.join("codex");
    let members = codex.join("members");
    let mut parent = home_dir;
    for (name, path) in [("lanes", &tier), ("codex", &codex), ("members", &members)] {
        if create {
            match mkdirat(&parent, name, Mode::S_IRWXU) {
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(error) => return Err(failure("codex-member-path", error.to_string())),
            }
        }
        parent = open_dir(path, owner, owner, 0o700)?;
    }
    if create {
        match mkdirat(&parent, member, Mode::S_IRWXU) {
            Ok(()) | Err(Errno::EEXIST) => {}
            Err(error) => return Err(failure("codex-member-path", error.to_string())),
        }
    }
    let path = members.join(member);
    let _member = open_dir(&path, owner, owner, 0o700)?;
    Ok(path)
}

pub(super) fn codex_member_directory(home: &Path, member: &str) -> Result<PathBuf, LaneError> {
    codex_member_directory_at(home, member, true)
}

/// Prepare the checked private member directory before any interactive login.
///
/// # Errors
/// Refuses an unsafe label, link, owner, mode or directory operation.
pub fn prepare_private_codex_member(member: &str) -> Result<PathBuf, LaneError> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| failure("codex-member-path", "entered HOME is absent"))?;
    codex_member_directory(&home, member)
}

pub(super) fn member_auth_stamp(dir: &OwnedFd) -> Result<Option<FileStamp>, LaneError> {
    match fstatat(dir, "auth.json", AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) if owner_file_stat_is_safe(&stat) => Ok(Some(FileStamp::from_stat(&stat))),
        Ok(_) => Err(failure(
            "codex-member-auth",
            "member sign-in custody is unsafe",
        )),
        Err(Errno::ENOENT) => Ok(None),
        Err(error) => Err(failure("codex-member-auth", error.to_string())),
    }
}

pub(super) enum MemberLoginPresence {
    Missing,
    Damaged,
    Known(Source),
}

pub(super) fn member_login_presence(dir: &OwnedFd) -> Result<MemberLoginPresence, LaneError> {
    if member_auth_stamp(dir)?.is_none() {
        return Ok(MemberLoginPresence::Missing);
    }
    let document = match read_owner_file(dir, "auth.json") {
        Ok((document, _)) => document,
        Err(error) if error.detail == "sign-in JSON is invalid" => {
            return Ok(MemberLoginPresence::Damaged);
        }
        Err(error) => return Err(error),
    };
    match Source::parse(document.clone()) {
        Ok(source) => Ok(MemberLoginPresence::Known(source)),
        Err(_)
            if ["id_token", "access_token", "refresh_token"]
                .iter()
                .any(|field| {
                    document["tokens"][field]
                        .as_str()
                        .is_some_and(|value| !value.is_empty())
                }) =>
        {
            Err(failure(
                "codex-login-account",
                "present sign-in contains credentials but cannot be compared; inspect it before replacement",
            ))
        }
        Err(_) => Ok(MemberLoginPresence::Damaged),
    }
}

pub(super) fn lock_codex_member(dir: &OwnedFd) -> Result<Flock<File>, LaneError> {
    lock_codex_member_with_timeout(dir, Duration::from_secs(60))
}

pub(super) fn lock_codex_member_for_renewal(
    dir: &OwnedFd,
    wait: Duration,
) -> Result<Flock<File>, LaneError> {
    lock_codex_member_with_timeout(dir, wait).map_err(|error| {
        if error.kind == "credential-lock-busy" {
            failure("member-busy", "Codex member is busy; retry this command")
        } else {
            error
        }
    })
}

pub(super) fn lock_codex_member_with_timeout(
    dir: &OwnedFd,
    wait: Duration,
) -> Result<Flock<File>, LaneError> {
    let deadline = Instant::now() + wait;
    loop {
        match lock_with(dir, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => return Ok(lock),
            Err(error) if error.kind == "credential-lock-busy" && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error),
        }
    }
}

pub(super) fn codex_login_stage(home: &Path, member: &str) -> PathBuf {
    home.join("lanes/codex").join(format!(".login-{member}"))
}

pub(super) fn codex_login_issue(document: &Value) -> Result<u64, LaneError> {
    let token = document["tokens"]["access_token"]
        .as_str()
        .ok_or_else(|| failure("codex-login-stage", "access token is absent"))?;
    jwt_claims(token)?["iat"]
        .as_u64()
        .ok_or_else(|| failure("codex-login-stage", "access token issue time is invalid"))
}

pub(super) fn codex_login_issue_utc(issue: u64) -> String {
    lane_lifecycle::iso8601_utc(issue)
}

pub(super) fn codex_login_member_time_line(member: &str, issue: Option<u64>) -> String {
    issue.map_or_else(
        || format!("{member} has no sign-in yet"),
        |issue| {
            format!(
                "{member}: present sign-in issued at {}",
                codex_login_issue_utc(issue)
            )
        },
    )
}

pub(super) const CODEX_CLOCK_SKEW_SECONDS: u64 = 300;

pub(super) const fn codex_login_issue_is_recent(issue: u64, now: u64) -> bool {
    issue <= now.saturating_add(CODEX_CLOCK_SKEW_SECONDS) && now.saturating_sub(issue) < 86_400
}

pub(super) fn clear_codex_login_stage(stage: &Path) -> Result<(), LaneError> {
    fs::remove_dir_all(stage).map_err(|error| {
        failure(
            "codex-login-stage",
            format!(
                "cannot clear {}; it may contain a sign-in: {error}",
                stage.display()
            ),
        )
    })
}

pub(super) fn clear_codex_member_temporaries(
    member_path: &Path,
    member_dir: &OwnedFd,
    owner: u32,
    installed_login: bool,
) -> Result<(), LaneError> {
    let mut removed = false;
    for row in fs::read_dir(member_path)
        .map_err(|error| failure("codex-member-state", error.to_string()))?
    {
        let row = row.map_err(|error| failure("codex-member-state", error.to_string()))?;
        let name = row.file_name();
        let name = name.to_string_lossy();
        let saved_answer = (name.starts_with(".auth.json-") && name.ends_with(".tmp"))
            || matches!(
                name.as_ref(),
                MEMBER_RENEWAL_PENDING | MEMBER_RENEWAL_QUARANTINE
            );
        let marker_temporary = name.ends_with(".tmp")
            && [
                "..login-required-",
                "..last-confirmed-renewal.json-",
                "..renewal-uncertain.json-",
            ]
            .iter()
            .any(|prefix| name.starts_with(*prefix));
        // A whole auth sibling may hold the only good renewal token. Only an
        // installed login supersedes it; ordinary renewal examines it first.
        if !(marker_temporary || installed_login && saved_answer) {
            continue;
        }
        let stat = fstatat(member_dir, name.as_ref(), AtFlags::AT_SYMLINK_NOFOLLOW)
            .map_err(|error| failure("codex-member-state", error.to_string()))?;
        if stat.st_uid != owner
            || stat.st_mode & 0o7777 != 0o600
            || stat.st_mode & libc::S_IFMT != libc::S_IFREG
            || stat.st_nlink != 1
        {
            return Err(failure(
                "codex-member-state",
                format!("unsafe temporary {name}"),
            ));
        }
        unlinkat(member_dir, name.as_ref(), UnlinkatFlags::NoRemoveDir)
            .map_err(|error| failure("codex-member-state", error.to_string()))?;
        removed = true;
        let _ignored = writeln!(
            std::io::stderr().lock(),
            "cleared stale private member temporary {name}"
        );
    }
    if removed {
        sync_member_directory(member_dir)?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn private_codex_stage_at(
    home: &Path,
    member: &str,
    run_client: impl FnOnce(&Path) -> Result<(), LaneError>,
) -> Result<(), LaneError> {
    private_codex_stage_at_with(home, member, false, run_client)
}

// Staging, age admission and interrupted-client cleanup share one held stage lock.
#[allow(clippy::too_many_lines)]
pub(super) fn private_codex_stage_at_with(
    home: &Path,
    member: &str,
    start_over: bool,
    run_client: impl FnOnce(&Path) -> Result<(), LaneError>,
) -> Result<(), LaneError> {
    let member_path = codex_member_directory(home, member)?;
    let owner = owner_identity().0;
    let member_dir = open_dir(&member_path, owner, owner, 0o700)?;
    {
        let _lock = lock_with(&member_dir, FlockArg::LockExclusiveNonblock)?;
        member_auth_stamp(&member_dir)?;
    }
    let codex = home.join("lanes/codex");
    let codex_dir = open_dir(&codex, owner, owner, 0o700)?;
    let name = format!(".login-{member}");
    let stage = codex_login_stage(home, member);
    match mkdirat(&codex_dir, name.as_str(), Mode::S_IRWXU) {
        Ok(()) => {}
        Err(Errno::EEXIST) => {
            let stage_dir = open_dir(&stage, owner, owner, 0o700)?;
            let _stage_lock =
                lock_with(&stage_dir, FlockArg::LockExclusiveNonblock).map_err(|_| {
                    failure(
                        "codex-login-stage",
                        format!("login for {member} is still running"),
                    )
                })?;
            let complete = open_dir(&stage.join("home"), owner, owner, 0o700)
                .and_then(|dir| read_owner_file(&dir, "auth.json"))
                .and_then(|(document, _)| Source::parse(document));
            let (current, dead_same) = {
                let _member_lock = lock_codex_member(&member_dir)?;
                let current = match member_login_presence(&member_dir)? {
                    MemberLoginPresence::Known(source) => Some(source),
                    MemberLoginPresence::Missing | MemberLoginPresence::Damaged => None,
                };
                let same_token =
                    complete
                        .as_ref()
                        .ok()
                        .zip(current.as_ref())
                        .is_some_and(|(kept, live)| {
                            kept.document["tokens"]["access_token"]
                                == live.document["tokens"]["access_token"]
                        });
                let dead = same_token
                    && match current.as_ref() {
                        Some(live) => {
                            member_marker(&member_dir, ".login-required", &live.document)?.is_some()
                        }
                        None => false,
                    };
                (current, dead)
            };
            let stage_issue = complete
                .as_ref()
                .ok()
                .and_then(|source| codex_login_issue(&source.document).ok());
            let current_issue = current
                .as_ref()
                .and_then(|source| codex_login_issue(&source.document).ok());
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| failure("codex-login-stage", error.to_string()))?
                .as_secs();
            let same = complete
                .as_ref()
                .ok()
                .zip(current.as_ref())
                .is_some_and(|(kept, live)| {
                    kept.document["tokens"]["access_token"]
                        == live.document["tokens"]["access_token"]
                });
            let fresh = stage_issue.is_some_and(|issue| codex_login_issue_is_recent(issue, now))
                && current_issue.is_none_or(|issue| stage_issue > Some(issue));
            if let Some(issue) = stage_issue
                && issue > now.saturating_add(CODEX_CLOCK_SKEW_SECONDS)
            {
                return Err(failure(
                    "codex-login-clock",
                    format!(
                        "kept sign-in issued at {} is ahead of this clock; set the clock first, then retry this command",
                        codex_login_issue_utc(issue)
                    ),
                ));
            }
            let same_recent = same
                && !dead_same
                && stage_issue.is_some_and(|issue| codex_login_issue_is_recent(issue, now));
            if !start_over && (same_recent || fresh) {
                let issue = stage_issue.ok_or_else(|| {
                    failure("codex-login-stage", "kept sign-in issue time is absent")
                })?;
                let issued_at = codex_login_issue_utc(issue);
                let _ignored = writeln!(
                    std::io::stderr().lock(),
                    "{member}: resuming the completed private login issued at {issued_at}"
                );
                return Ok(());
            }
            let reason = if start_over {
                "--start-over was requested".to_owned()
            } else if dead_same {
                "renewal refused the kept token".to_owned()
            } else if complete.is_err() {
                "the kept sign-in is incomplete".to_owned()
            } else if let Some(issue) = stage_issue {
                let issued_at = codex_login_issue_utc(issue);
                if now.saturating_sub(issue) >= 86_400 {
                    format!("its issue time {issued_at} is more than a day old")
                } else if current_issue.is_some_and(|current| issue <= current) {
                    format!("its issue time {issued_at} is not newer than the member")
                } else {
                    "the kept sign-in cannot be resumed".to_owned()
                }
            } else {
                "the kept sign-in has no issue time".to_owned()
            };
            clear_codex_login_stage(&stage)?;
            let _ignored = writeln!(
                std::io::stderr().lock(),
                "{member}: cleared a private login because {reason}; a new browser sign-in is needed"
            );
            mkdirat(&codex_dir, name.as_str(), Mode::S_IRWXU)
                .map_err(|error| failure("codex-login-stage", error.to_string()))?;
        }
        Err(error) => return Err(failure("codex-login-stage", error.to_string())),
    }
    let result = (|| {
        let stage_dir = open_dir(&stage, owner, owner, 0o700)?;
        let _stage_lock = lock_with(&stage_dir, FlockArg::LockExclusiveNonblock)?;
        mkdirat(&stage_dir, "home", Mode::S_IRWXU)
            .map_err(|error| failure("codex-login-stage", error.to_string()))?;
        let client_home = stage.join("home");
        let client_dir = open_dir(&client_home, owner, owner, 0o700)?;
        run_client(&client_home)?;
        let (document, _) = read_owner_file(&client_dir, "auth.json")?;
        Source::parse(document)?;
        Ok(())
    })();
    if result.is_err() {
        let completed = open_dir(&stage.join("home"), owner, owner, 0o700)
            .and_then(|dir| read_owner_file(&dir, "auth.json"))
            .and_then(|(document, _)| Source::parse(document));
        if completed.is_ok() {
            return Err(failure(
                "codex-login-stage",
                format!(
                    "completed login remains at {}; retry this command",
                    stage.display()
                ),
            ));
        }
        fs::remove_dir_all(&stage).map_err(|error| {
            failure(
                "codex-login-stage",
                format!(
                    "cannot clear {}; it may contain a sign-in: {error}",
                    stage.display()
                ),
            )
        })?;
    }
    result
}

pub(super) fn private_codex_install_at(
    home: &Path,
    member: &str,
    replace_account: bool,
) -> Result<Option<PathBuf>, LaneError> {
    private_codex_install_at_with(home, member, replace_account, |_| Ok(()))
}

// The rename boundary and marker cleanup form one ordered recovery transaction.
#[allow(clippy::too_many_lines)]
pub(super) fn private_codex_install_at_with(
    home: &Path,
    member: &str,
    replace_account: bool,
    mut after: impl FnMut(&'static str) -> Result<(), LaneError>,
) -> Result<Option<PathBuf>, LaneError> {
    let member_path = codex_member_directory(home, member)?;
    let owner = owner_identity().0;
    let member_dir = open_dir(&member_path, owner, owner, 0o700)?;
    let stage = codex_login_stage(home, member);
    let stage_dir = open_dir(&stage, owner, owner, 0o700)?;
    let _stage_lock = lock_with(&stage_dir, FlockArg::LockExclusiveNonblock)?;
    let mut renamed = false;
    let result = (|| {
        let client_dir = open_dir(&stage.join("home"), owner, owner, 0o700)?;
        let (document, _) = read_owner_file(&client_dir, "auth.json")?;
        let source = Source::parse(document)?;
        let bytes = serde_json::to_vec(&source.document)
            .map_err(|error| failure("codex-login-stage", error.to_string()))?;
        let _lock = lock_codex_member(&member_dir)?;
        let previous = match member_login_presence(&member_dir)? {
            MemberLoginPresence::Known(source) => Some(source.document),
            MemberLoginPresence::Missing | MemberLoginPresence::Damaged => None,
        };
        let staged_token = &source.document["tokens"]["access_token"];
        let already_installed = previous
            .as_ref()
            .is_some_and(|old| &old["tokens"]["access_token"] == staged_token);
        let issue = codex_login_issue(&source.document)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| failure("codex-login-stage", error.to_string()))?
            .as_secs();
        if already_installed
            && member_marker(&member_dir, ".login-required", &source.document)?.is_some()
        {
            return Err(failure(
                "codex-login-stale",
                "renewal refused the staged token; a new browser sign-in is needed",
            ));
        }
        if !already_installed || !codex_login_issue_is_recent(issue, now) {
            if issue > now.saturating_add(CODEX_CLOCK_SKEW_SECONDS) {
                return Err(failure(
                    "codex-login-clock",
                    format!(
                        "kept sign-in issued at {} is ahead of this clock; set the clock first, then retry this command",
                        codex_login_issue_utc(issue)
                    ),
                ));
            }
            let previous_issue = previous.as_ref().map(codex_login_issue).transpose()?;
            if !codex_login_issue_is_recent(issue, now)
                || (!already_installed && previous_issue.is_some_and(|old| issue <= old))
            {
                let issued_at = codex_login_issue_utc(issue);
                let reason = if now.saturating_sub(issue) >= 86_400 {
                    format!("issue time {issued_at} is more than a day old")
                } else {
                    format!("issue time {issued_at} is not newer than the member")
                };
                return Err(failure(
                    "codex-login-stale",
                    format!("kept sign-in {reason}; start a new browser sign-in"),
                ));
            }
        }
        if previous.as_ref().is_some_and(|old| {
            old["tokens"]["account_id"] != source.document["tokens"]["account_id"]
        }) && !replace_account
        {
            return Err(failure(
                "codex-login-account",
                "signed-in account differs from the current member; rerun with --replace-account only if this change is intended",
            ));
        }
        for marker in [
            ".login-required",
            ".last-confirmed-renewal.json",
            ".renewal-uncertain.json",
        ] {
            match fstatat(&member_dir, marker, AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(stat)
                    if stat.st_uid == owner
                        && stat.st_mode & 0o7777 == 0o600
                        && stat.st_mode & libc::S_IFMT == libc::S_IFREG
                        && stat.st_nlink == 1 => {}
                Ok(_) => {
                    return Err(failure(
                        "codex-member-state",
                        "state marker custody is unsafe",
                    ));
                }
                Err(Errno::ENOENT) => {}
                Err(error) => return Err(failure("codex-member-state", error.to_string())),
            }
        }
        if !already_installed {
            after("before-auth")?;
            atomic_file_observed(
                &member_path,
                "auth.json",
                &bytes,
                owner,
                owner,
                0o700,
                None,
                &mut renamed,
            )?;
            after("after-auth")?;
        }
        clear_codex_member_temporaries(&member_path, &member_dir, owner, true)?;
        let current_auth = read_owner_file(&member_dir, "auth.json")?.0;
        for marker in [
            ".login-required",
            ".last-confirmed-renewal.json",
            ".renewal-uncertain.json",
        ] {
            if already_installed && member_marker(&member_dir, marker, &current_auth)?.is_some() {
                continue;
            }
            match unlinkat(&member_dir, marker, UnlinkatFlags::NoRemoveDir) {
                Ok(()) | Err(Errno::ENOENT) => {}
                Err(error) => return Err(failure("codex-member-state", error.to_string())),
            }
            after(match marker {
                ".login-required" => "after-login-required",
                ".last-confirmed-renewal.json" => "after-last-confirmed",
                _ => "after-renewal-uncertain",
            })?;
        }
        File::from(
            member_dir
                .as_fd()
                .try_clone_to_owned()
                .map_err(|error| failure("codex-member-state", error.to_string()))?,
        )
        .sync_all()
        .map_err(|error| failure("codex-member-state", error.to_string()))?;
        after("after-sync")?;
        Ok(())
    })();
    if let Err(error) = result {
        if error.kind == "codex-login-account" || error.kind == "codex-login-stale" {
            clear_codex_login_stage(&stage)?;
            return Err(LaneError {
                status: 2,
                kind: error.kind,
                detail: format!(
                    "{}; staged login cleared; rerun this command to open the browser",
                    error.detail
                ),
            });
        }
        return if renamed {
            Err(LaneError {
                status: 3,
                kind: "codex-login-uncertain",
                detail: format!(
                    "{member}: installation may have changed; staged copy remains at {}; retry this command: {error}",
                    stage.display()
                ),
            })
        } else {
            Err(LaneError {
                status: error.status,
                kind: error.kind,
                detail: format!(
                    "{}; current member file unchanged; staged sign-in retained at {}; run this command again",
                    error.detail,
                    stage.display()
                ),
            })
        };
    }
    match fs::remove_dir_all(&stage) {
        Ok(()) => Ok(None),
        Err(_) => Ok(Some(stage)),
    }
}

pub(super) fn run_codex_login_client(command: &mut Command, stage: &Path) -> Result<(), LaneError> {
    let owner = owner_identity().0;
    let stage_dir = open_dir(stage, owner, owner, 0o700)?;
    match mkdirat(&stage_dir, ".run", Mode::S_IRWXU) {
        Ok(()) | Err(Errno::EEXIST) => {}
        Err(error) => return Err(failure("codex-login-stage", error.to_string())),
    }
    let _runtime = open_dir(&stage.join(".run"), owner, owner, 0o700)?;
    let status = crate::fixture_exec::spawn(
        command
            .arg("-c")
            .arg("cli_auth_credentials_store=file")
            .arg("login")
            .current_dir(stage)
            .env("HOME", stage)
            .env("CODEX_HOME", stage)
            .env("TMPDIR", stage)
            .env("XDG_CONFIG_HOME", stage.join(".config"))
            .env("XDG_CACHE_HOME", stage.join(".cache"))
            .env("XDG_DATA_HOME", stage.join(".local/share"))
            .env("XDG_STATE_HOME", stage.join(".local/state"))
            .env("XDG_RUNTIME_DIR", stage.join(".run"))
            .env_remove("DBUS_SESSION_BUS_ADDRESS"),
    )
    .and_then(|mut child| child.wait())
    .map_err(|error| failure("codex-login-program", error.to_string()))?;
    if status.success() {
        Ok(())
    } else {
        Err(failure(
            "codex-login-refused",
            format!("client exited {status}"),
        ))
    }
}

pub(super) fn codex_login_program(
    settings: &crate::settings::Settings,
) -> Result<PathBuf, LaneError> {
    let template = settings
        .template_dir
        .as_deref()
        .ok_or_else(|| failure("codex-login-program", "keeper template_dir is absent"))?;
    let client = template.join("bin/codex");
    crate::pinned::owner_executable(&client, owner_identity().0)?;
    Ok(client)
}

pub(super) fn codex_login_keeper_grant(
    owner_home: &Path,
    keeper: &str,
    member: &str,
) -> Result<(), LaneError> {
    let path = owner_home
        .join(".config/loops")
        .join(keeper)
        .join("workers.toml");
    let source = fs::read_to_string(&path).map_err(|error| {
        failure(
            "codex-login-settings",
            format!("{}: {error}", path.display()),
        )
    })?;
    let table = loop_home::workers_settings::validate_workers_settings(&source, &path)
        .map_err(|error| failure("codex-login-settings", error.message()))?;
    if table
        .get("codex_members")
        .and_then(toml::Value::as_table)
        .is_none_or(|members| !members.contains_key(member))
    {
        return Err(failure(
            "codex-member-unknown",
            format!("{}: no grant for member {member}", path.display()),
        ));
    }
    Ok(())
}

/// Stage an interactive Codex login outside configuration and member locks.
///
/// # Errors
/// Refuses an unsafe member, pending stage, failed client or invalid sign-in.
pub fn private_codex_login_stage(
    member: &str,
    client: &Path,
    start_over: bool,
) -> Result<(), LaneError> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| failure("codex-login-stage", "entered HOME is absent"))?;
    private_codex_login_check_at(&home, member)?;
    private_codex_stage_at_with(&home, member, start_over, |stage| {
        let mut command = Command::new(client);
        run_codex_login_client(&mut command, stage)
    })
}

/// Install a staged sign-in after the host has rechecked the keeper's grant.
///
/// # Errors
/// Refuses unsafe custody, a changed member or failed atomic publication.
pub fn private_codex_login_install(member: &str, replace_account: bool) -> Result<(), LaneError> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| failure("codex-login-stage", "entered HOME is absent"))?;
    private_codex_login_check_at(&home, member)?;
    let remaining = private_codex_install_at(&home, member, replace_account)?;
    let delivery = format!("superloop-lane pool-publish --backend codex --member {member}");
    let line = remaining.map_or_else(
        || format!("{member} ready, nothing published yet; run {delivery}"),
        |path| {
            format!(
                "{member} ready, nothing published yet; installed copy remains at {}; run {delivery}",
                path.display(),
            )
        },
    );
    writeln!(std::io::stdout().lock(), "{line}").map_err(|error| LaneError {
        status: 3,
        kind: "codex-login-uncertain",
        detail: format!("{member}: installed, but the result line could not be written: {error}"),
    })?;
    Ok(())
}

/// Refuse login until an entered Claude step has rendered the keeper exclusion.
///
/// # Errors
/// Refuses a missing or unsafe rendering and an unsafe member directory.
// The route, tree age and newest readable rendering are one admission decision.
#[allow(clippy::too_many_lines)]
pub(super) fn private_codex_login_check_at(home: &Path, member: &str) -> Result<(), LaneError> {
    let path = codex_member_directory(home, member)?;
    let owner = owner_identity().0;
    let _member = open_dir(&path, owner, owner, 0o700)?;
    let tier = open_dir(&home.join("lanes"), owner, owner, 0o700)?;
    match fstatat(
        &tier,
        ".claude-private-active",
        AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Err(Errno::ENOENT) => {
            let _ignored = writeln!(
                std::io::stderr().lock(),
                "{member}: this keeper has no private Claude route; no private Claude exclusion trial is needed"
            );
            return Ok(());
        }
        Ok(stat)
            if stat.st_uid == owner
                && stat.st_mode & 0o7777 == 0o600
                && stat.st_mode & libc::S_IFMT == libc::S_IFREG
                && stat.st_nlink == 1 => {}
        Ok(_) => {
            return Err(failure(
                "codex-login-exclusion",
                "private Claude activation marker is unsafe",
            ));
        }
        Err(error) => return Err(failure("codex-login-exclusion", error.to_string())),
    }
    let tree_birth = fs::symlink_metadata(home.join("lanes/codex"))
        .and_then(|metadata| metadata.created())
        .map_err(|error| {
            failure(
                "codex-login-exclusion",
                format!("Codex tree creation time is unavailable: {error}"),
            )
        })?;
    let executions = home.join("lanes/claude-execution");
    let _execution_dir = open_dir(&executions, owner, owner, 0o700)
        .map_err(|_| failure("codex-login-exclusion", "keeper has no rendered Claude settings with the Codex exclusion; run one more private Claude host step and the harmless read trial"))?;
    let mut homes = Vec::new();
    for row in fs::read_dir(&executions)
        .map_err(|error| failure("codex-login-exclusion", error.to_string()))?
    {
        let row = row.map_err(|error| failure("codex-login-exclusion", error.to_string()))?;
        let name = row.file_name();
        if !name.to_string_lossy().starts_with("ordinary-") {
            continue;
        }
        let fallback = row
            .metadata()
            .and_then(|metadata| metadata.modified())
            .map_err(|error| failure("codex-login-exclusion", error.to_string()))?;
        let modified = [
            row.path().join("session-settings.json"),
            row.path().join(".claude/settings.json"),
        ]
        .iter()
        .filter_map(|path| {
            fs::symlink_metadata(path)
                .and_then(|metadata| metadata.modified())
                .ok()
        })
        .max()
        .unwrap_or(fallback);
        homes.push((modified, row.path()));
    }
    homes.sort_by_key(|(modified, _)| std::cmp::Reverse(*modified));
    let mut newer_damaged: Option<PathBuf> = None;
    for (_modified, run) in homes {
        let checked = (|| {
            let run_dir = open_dir(&run, owner, owner, 0o700)?;
            let claude = open_dir(&run.join(".claude"), owner, owner, 0o700)?;
            let expected = crate::driver::claude::private_settings(&run, true)
                .map_err(|error| failure("codex-login-exclusion", error))?;
            let expected: Value = serde_json::from_str(&expected)
                .map_err(|error| failure("codex-login-exclusion", error.to_string()))?;
            let (session, _) = read_owner_file(&run_dir, "session-settings.json")?;
            let (user, _) = read_owner_file(&claude, "settings.json")?;
            let session_time = fs::symlink_metadata(run.join("session-settings.json"))
                .and_then(|metadata| metadata.modified())
                .map_err(|error| failure("codex-login-exclusion", error.to_string()))?;
            let user_time = fs::symlink_metadata(run.join(".claude/settings.json"))
                .and_then(|metadata| metadata.modified())
                .map_err(|error| failure("codex-login-exclusion", error.to_string()))?;
            Ok::<bool, LaneError>(
                session_time > tree_birth
                    && user_time > tree_birth
                    && session == expected
                    && user == expected,
            )
        })();
        match checked {
            Ok(true) => {
                if let Some(path) = newer_damaged {
                    return Err(failure(
                        "codex-login-exclusion",
                        format!(
                            "newer damaged Claude execution home at {}; inspect that host step, then run one more private Claude host step before login",
                            path.display()
                        ),
                    ));
                }
                let _ignored = writeln!(
                    std::io::stderr().lock(),
                    "{member}: confirm no private Claude step entered before the Codex tree is still running"
                );
                return Ok(());
            }
            Ok(false) => {
                return Err(failure(
                    "codex-login-exclusion",
                    format!(
                        "latest readable Claude rendering at {} lacks a recent Codex exclusion; run one more private Claude host step",
                        run.display()
                    ),
                ));
            }
            Err(error) => {
                if newer_damaged.is_none() {
                    newer_damaged = Some(run.clone());
                }
                let _ignored = writeln!(
                    std::io::stderr().lock(),
                    "{member}: skipping damaged Claude execution home {}: {error}",
                    run.display()
                );
            }
        }
    }
    Err(failure(
        "codex-login-exclusion",
        "keeper has no rendered Claude settings with the Codex exclusion; run one more private Claude host step and the harmless read trial",
    ))
}

pub(super) fn codex_login_uncertain() -> LaneError {
    LaneError {
        status: 3,
        kind: "codex-login-uncertain",
        detail: "The sign-in may already be installed. Run the command again.".to_owned(),
    }
}

pub(super) fn codex_login_entry_not_started() -> LaneError {
    LaneError {
        status: 3,
        kind: "codex-login-uncertain",
        detail: "The entry did not start; no installation was attempted. Run the command again."
            .to_owned(),
    }
}

pub(super) fn codex_login_entry_call(
    entry: &Path,
    driver: &Path,
    client: &Path,
    keeper: &str,
    member: &str,
    phase: &str,
) -> Result<(), LaneError> {
    crate::pinned::owner_executable(entry, owner_identity().0).map_err(|error| {
        if phase.starts_with("install") {
            codex_login_entry_not_started()
        } else {
            error
        }
    })?;
    crate::pinned::owner_executable(driver, owner_identity().0).map_err(|error| {
        if phase.starts_with("install") {
            codex_login_entry_not_started()
        } else {
            error
        }
    })?;
    let mut command = Command::new(entry);
    command
        .arg("enter")
        .arg(keeper)
        .arg("--")
        .arg(driver)
        .arg("_codex-pool-login-private")
        .arg(phase)
        .arg(keeper)
        .arg(member)
        .arg(client);
    if phase.starts_with("install") {
        let output = crate::fixture_exec::output(&mut command)
            .map_err(|_| codex_login_entry_not_started())?;
        if output.status.success() {
            std::io::stdout()
                .lock()
                .write_all(&output.stdout)
                .map_err(|_| codex_login_uncertain())?;
            return Ok(());
        }
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return if output.status.code() == Some(2) {
            Err(LaneError {
                status: 2,
                kind: "codex-login-entry",
                detail: if detail.is_empty() {
                    "install entry gave no reason".to_owned()
                } else {
                    detail
                },
            })
        } else {
            let mut uncertain = codex_login_uncertain();
            if !detail.is_empty() {
                uncertain.detail.push('\n');
                uncertain.detail.push_str(&detail);
            }
            Err(uncertain)
        };
    }
    let status = command
        .status()
        .map_err(|error| failure("codex-login-entry", error.to_string()))?;
    if status.success() {
        Ok(())
    } else {
        Err(LaneError {
            status: if status.code() == Some(3) { 3 } else { 2 },
            kind: if status.code() == Some(3) {
                "codex-login-uncertain"
            } else {
                "codex-login-entry"
            },
            detail: format!("{phase} for {keeper}/{member}: {status}"),
        })
    }
}

/// Stage login through the registered keeper entry, then recheck its settings before install.
///
/// # Errors
/// Refuses a missing keeper or member, absent exclusion, failed login or changed configuration.
pub fn codex_pool_login(
    owner_home: &Path,
    member: &str,
    replace_account: bool,
    start_over: bool,
) -> Result<(), LaneError> {
    let (keeper, settings) = crate::settings::codex_keeper_for_member(owner_home, member)?;
    let entry = settings
        .entry_bin
        .as_deref()
        .ok_or_else(|| failure("codex-login-entry", "keeper entry_bin is absent"))?;
    let driver = settings
        .driver_bin
        .as_deref()
        .ok_or_else(|| failure("codex-login-entry", "keeper driver_argv is absent"))?;
    let client = codex_login_program(&settings)?;
    codex_login_entry_call(entry, driver, &client, &keeper, member, "check")?;
    let _ignored = writeln!(
        std::io::stderr().lock(),
        "{member}: keeper {keeper}; sign in to this member's intended account. A different account requires --replace-account on retry."
    );
    codex_login_entry_call(
        entry,
        driver,
        &client,
        &keeper,
        member,
        if start_over { "stage-over" } else { "stage" },
    )
    .map_err(|error| LaneError {
        status: error.status,
        kind: error.kind,
        detail: format!("{}; member file unchanged", error.detail),
    })?;
    codex_login_keeper_grant(owner_home, &keeper, member).map_err(|error| LaneError {
        status: error.status,
        kind: error.kind,
        detail: format!(
            "{}; member file unchanged, completed private login is staged; retry this command",
            error.detail
        ),
    })?;
    codex_login_entry_call(
        entry,
        driver,
        &client,
        &keeper,
        member,
        if replace_account {
            "install-replace"
        } else {
            "install"
        },
    )
}

/// Refuse login until an entered Claude step has rendered the keeper exclusion.
///
/// # Errors
/// Refuses a missing or unsafe rendering and an unsafe member directory.
pub fn private_codex_login_check(member: &str) -> Result<(), LaneError> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| failure("codex-login-exclusion", "entered HOME is absent"))?;
    private_codex_login_check_at(&home, member)?;
    let path = codex_member_directory(&home, member)?;
    let dir = open_dir(&path, owner_identity().0, owner_identity().0, 0o700)?;
    let line = match member_login_presence(&dir)? {
        MemberLoginPresence::Missing => codex_login_member_time_line(member, None),
        MemberLoginPresence::Damaged => format!(
            "{member}: present file has no readable sign-in; its account cannot be compared before replacement"
        ),
        MemberLoginPresence::Known(source) => {
            codex_login_member_time_line(member, Some(codex_login_issue(&source.document)?))
        }
    };
    let _ignored = writeln!(std::io::stderr().lock(), "{line}");
    Ok(())
}

#[cfg(test)]
mod codex_member_tests {
    use super::{
        codex_login_program, codex_member_directory, codex_member_directory_at,
        private_codex_login_check_at, publish_claude_settings,
    };
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::PathBuf;

    /// # Panics
    /// Panics if an unenrolled loop needs a credential tree or a named member is missed.
    /// ´test:unit:codex-assignment-ends-before-absent-lanes-tree´
    #[test]
    fn codex_assignment_ends_before_absent_lanes_tree() {
        let root = tempfile::tempdir().expect("owner home");
        let config = root.path().join(".config/loops/alpha");
        fs::create_dir_all(&config).expect("configuration directory");
        for path in [
            root.path().to_path_buf(),
            root.path().join(".config"),
            root.path().join(".config/loops"),
            config.clone(),
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .expect("private configuration directory");
        }
        assert!(!config.join("lanes").exists());
        assert_eq!(super::codex_assignment(&config).expect("no settings"), None);
        let settings = config.join("workers.toml");
        fs::write(&settings, "codex_member = \"amber\"\n").expect("member settings");
        fs::set_permissions(&settings, fs::Permissions::from_mode(0o600))
            .expect("private settings");
        assert_eq!(
            super::codex_assignment(&config).expect("assigned without access yet"),
            Some("amber".to_owned())
        );
        assert!(!config.join("lanes").exists());
        fs::write(&settings, "not = [valid").expect("unrelated damaged settings");
        assert_eq!(super::codex_assignment(&config).expect("no receipt"), None);
        let access_dir = config.join("lanes/codex");
        fs::create_dir_all(&access_dir).expect("installed access directory");
        fs::write(access_dir.join("auth.member.json"), "synthetic-only")
            .expect("installed receipt");
        assert!(super::codex_assignment(&config).is_err());
    }

    /// # Panics
    /// Panics if a bounded synthetic frame cannot be decoded or an invalid frame is accepted.
    /// ´test:unit:codex-publish-private-frame-is-bounded-and-value-free-on-error´
    #[test]
    fn codex_publish_private_frame_is_bounded_and_value_free_on_error() {
        let frame = serde_json::json!({"schema":1,"member":"amber","report":{"state":"unchanged"},"access":{"access_token":"synthetic-only"}});
        let mut bytes = Vec::new();
        super::write_codex_publish_frame(&mut bytes, &frame).expect("encode frame");
        assert_eq!(
            super::read_codex_publish_frame(&mut bytes.as_slice()).expect("decode frame"),
            frame
        );
        let mut oversized = u32::MAX.to_be_bytes().to_vec();
        let error = super::read_codex_publish_frame(&mut oversized.as_slice())
            .expect_err("oversized frame");
        assert!(!error.to_string().contains("synthetic-only"));
        oversized.truncate(2);
        assert!(super::read_codex_publish_frame(&mut oversized.as_slice()).is_err());
        let mut extra = frame;
        extra["unexpected"] = serde_json::json!("synthetic-only");
        let mut encoded = Vec::new();
        super::write_codex_publish_frame(&mut encoded, &extra).expect("encode extra");
        assert!(super::read_codex_publish_frame(&mut encoded.as_slice()).is_err());
    }

    /// # Panics
    /// Panics if a failure notice leaks a value or misses the member, loops, date or next act.
    /// ´test:unit:codex-publish-notice-sends-value-free-invocation-summary´
    #[test]
    fn codex_publish_notice_sends_value_free_invocation_summary() {
        assert!(super::notice_is_trial(Some("1"), None));
        assert!(!super::notice_is_trial(
            Some("1"),
            Some(std::ffi::OsStr::new(
                "superloop-codex-publish@amber.service"
            ))
        ));
        let root = tempfile::tempdir().expect("notice home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private home");
        let program = root.path().join("notice-program");
        let output = root.path().join("notice-delivered");
        crate::fixture_exec::write_executable(
            &program,
            format!("#!/bin/sh\ncat > '{}'\n", output.display()).as_bytes(),
        )
        .expect("notice program");
        let report = "member=amber state=unchanged starts_end=2027-01-02T00:00:00Z secret=synthetic-only\nloop=alpha member=amber state=published\nloop=beta member=amber state=failed reason=codex-publish-grant\n";
        let text = super::codex_publish_notice_text(
            "amber",
            report,
            vec!["alpha".to_owned(), "beta".to_owned()],
            1_798_000_000,
        );
        assert_eq!(
            text,
            format!(
                "{} member=amber loops=beta reason=codex-publish-grant last_date=2027-01-02T00:00:00Z next=repair-and-rerun-pool-publish\n",
                super::codex_login_issue_utc(1_798_000_000)
            )
        );
        assert!(!text.contains("synthetic-only"));
        super::codex_send_notice(&program, &text).expect("notice delivered");
        assert_eq!(fs::read_to_string(output).expect("inbox stand-in"), text);
        let interrupted = super::codex_publish_notice_text("amber", "", vec![], 1_798_000_000);
        assert!(interrupted.contains("loops=unknown reason=service-interrupted"));
    }

    /// # Panics
    /// Panics if the user unit admits a second retry or stops before its host bound.
    /// ´test:unit:codex-publish-unit-allows-one-bounded-retry´
    #[test]
    fn codex_publish_unit_allows_one_bounded_retry() {
        let unit =
            include_str!("../../../../infra/codex-publish/superloop-codex-publish@.service.in");
        let setting = |name: &str| {
            unit.lines()
                .find_map(|line| {
                    line.split_once('=')
                        .filter(|(key, _)| *key == name)
                        .map(|(_, value)| value)
                })
                .expect("unit setting")
        };
        assert_eq!(setting("Restart"), "on-failure");
        assert_eq!(setting("StartLimitBurst"), "2");
        assert_eq!(setting("RestartPreventExitStatus"), "1 2 3 5");
        assert_eq!(setting("LimitCORE"), "0");
        assert_eq!(
            setting("OnFailure"),
            "superloop-codex-publish-notice@%i.service"
        );
        let notice_unit = include_str!(
            "../../../../infra/codex-publish/superloop-codex-publish-notice@.service.in"
        );
        assert!(notice_unit.contains("EnvironmentFile=%h/.config/loops/codex-publish-notice.env"));
        assert!(notice_unit.contains("pool-publish-notice --backend codex --member %i"));
        let timer = include_str!("../../../../infra/codex-publish/superloop-codex-publish@.timer");
        assert!(timer.contains("OnCalendar=daily"));
        assert!(timer.contains("Persistent=true"));
        assert!(!timer.contains("OnBootSec="), "catch-up has one trigger");
        let interval = setting("StartLimitIntervalSec")
            .strip_suffix('h')
            .expect("hours")
            .parse::<u64>()
            .expect("interval")
            * 3600;
        let retry = setting("RestartSec")
            .strip_suffix("min")
            .expect("minutes")
            .parse::<u64>()
            .expect("retry")
            * 60;
        let start = setting("TimeoutStartSec")
            .strip_suffix("min")
            .expect("minutes")
            .parse::<u64>()
            .expect("start")
            * 60;
        assert!(retry < 3600, "retry stays within the hour");
        assert!(
            retry * 2 < interval,
            "third start remains inside the two-start window"
        );
        // Initial settings, private reply, child exit, then settings and access per loop.
        let waits = 30 + 150 + 10 + 6 * (30 + 30);
        assert!(
            start > waits,
            "leave time to deliver to six loops after renewal"
        );
    }

    /// # Panics
    /// Panics if a late old frame prevents the next delivery from installing the login.
    /// ´test:unit:codex-publish-late-old-frame-heals-after-member-login´
    #[test]
    fn codex_publish_late_old_frame_heals_after_member_login() {
        use crate::credential::tests::source;
        let expiry = super::now_seconds().expect("fixture clock") + 14 * 86_400;
        let root = tempfile::tempdir().expect("host home");
        for path in [
            root.path().to_path_buf(),
            root.path().join(".config"),
            root.path().join(".config/loops"),
            root.path().join(".config/loops/alpha"),
        ] {
            fs::create_dir_all(&path).expect("configuration directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("private directory");
        }
        let old = super::Source::parse(source(expiry, "old")).expect("old member");
        let new = super::Source::parse(source(expiry, "new")).expect("new login");
        let old_access: serde_json::Value =
            serde_json::from_slice(&old.worker_file()).expect("old access");
        let new_access: serde_json::Value =
            serde_json::from_slice(&new.worker_file()).expect("new access");
        assert!(
            super::codex_login_issue(&new.document).expect("new issue")
                > super::codex_login_issue(&old.document).expect("old issue")
        );
        // The member has the new login while the old frame is still in flight.
        let late = super::receive_codex_access_at(root.path(), "alpha", "amber", &old_access)
            .expect("late old frame");
        assert_eq!(late.state, "published");
        assert_eq!(
            late.issue,
            super::codex_login_issue(&old.document).expect("old issue")
        );
        let repair = super::receive_codex_access_at(root.path(), "alpha", "amber", &new_access)
            .expect("next delivery");
        assert_eq!(repair.state, "published");
        assert_eq!(repair.expires, expiry);
        let old_again = super::receive_codex_access_at(root.path(), "alpha", "amber", &old_access)
            .expect("old frame cannot overtake");
        assert_eq!(old_again.state, "kept-newer");
        let file = root
            .path()
            .join(".config/loops/alpha/lanes/codex/auth.json");
        let observed: serde_json::Value =
            serde_json::from_slice(&fs::read(&file).expect("readback")).expect("worker JSON");
        assert_eq!(observed, new_access);
        fs::write(
            &file,
            serde_json::to_vec(&source(expiry, "new")).expect("member JSON"),
        )
        .expect("renewable target");
        let refused = super::receive_codex_access_at(root.path(), "alpha", "amber", &new_access)
            .expect_err("renewable target must refuse");
        assert_eq!(refused.kind, "codex-publish-renewable");
        // The owner holds the loop, the person removes its old local sign-in,
        // and the next delivery installs expiring access before admission resumes.
        fs::remove_file(&file).expect("person removes old sign-in in synthetic home");
        assert_eq!(
            super::receive_codex_access_at(root.path(), "alpha", "amber", &new_access)
                .expect("delivery after migration")
                .state,
            "published"
        );
    }

    /// # Panics
    /// Panics if an old frame restores a former account after a newer login.
    /// ´test:unit:codex-publish-old-account-cannot-overtake-new-login´
    #[test]
    fn codex_publish_old_account_cannot_overtake_new_login() {
        use crate::credential::tests::source;
        let expiry = super::now_seconds().expect("fixture clock") + 14 * 86_400;
        let root = tempfile::tempdir().expect("host home");
        for path in [
            root.path().to_path_buf(),
            root.path().join(".config"),
            root.path().join(".config/loops"),
            root.path().join(".config/loops/alpha"),
        ] {
            fs::create_dir_all(&path).expect("configuration directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("private directory");
        }
        let old = super::Source::parse(source(expiry, "old")).expect("old account");
        let mut replacement = source(expiry, "new");
        replacement["tokens"]["account_id"] = serde_json::json!("other-account");
        let new = super::Source::parse(replacement).expect("new account");
        let old_access: serde_json::Value =
            serde_json::from_slice(&old.worker_file()).expect("old access");
        let new_access: serde_json::Value =
            serde_json::from_slice(&new.worker_file()).expect("new access");
        assert!(
            super::codex_login_issue(&new.document).expect("new issue")
                > super::codex_login_issue(&old.document).expect("old issue")
        );
        // A run has A's frame. Login to B and its publication finish first.
        super::receive_codex_access_at(root.path(), "alpha", "amber", &old_access)
            .expect("account A delivery");
        let reading = super::receive_codex_access_at(root.path(), "alpha", "amber", &new_access)
            .expect("account B publication");
        assert_eq!(reading.state, "published");
        let late = super::receive_codex_access_at(root.path(), "alpha", "amber", &old_access)
            .expect("old run arrives last");
        assert_eq!(late.state, "kept-newer");
        let file = root
            .path()
            .join(".config/loops/alpha/lanes/codex/auth.json");
        let observed: serde_json::Value =
            serde_json::from_slice(&fs::read(&file).expect("readback")).expect("worker JSON");
        assert_eq!(observed, new_access);
        let receipt: serde_json::Value = serde_json::from_slice(
            &fs::read(
                root.path()
                    .join(".config/loops/alpha/lanes/codex/auth.member.json"),
            )
            .expect("receipt"),
        )
        .expect("receipt JSON");
        assert_eq!(receipt["member"], "amber");
    }

    /// # Panics
    /// Panics if equal-time access is held or a present assignment cannot replace another member.
    /// ´test:unit:codex-publish-member-receipt-decides-order´
    #[test]
    #[allow(clippy::too_many_lines)] // The test checks each receipt and access boundary in one fixture.
    fn codex_publish_member_receipt_decides_order() {
        use crate::credential::tests::source;
        let expiry = super::now_seconds().expect("fixture clock") + 14 * 86_400;
        let root = tempfile::tempdir().expect("host home");
        for path in [
            root.path().to_path_buf(),
            root.path().join(".config"),
            root.path().join(".config/loops"),
            root.path().join(".config/loops/alpha"),
        ] {
            fs::create_dir_all(&path).expect("configuration directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("private directory");
        }
        let first = super::Source::parse(source(expiry, "old")).expect("first");
        let mut equal: serde_json::Value =
            serde_json::from_slice(&first.worker_file()).expect("first access");
        super::receive_codex_access_at(root.path(), "alpha", "amber", &equal)
            .expect("first delivery");
        let receipt_path = root
            .path()
            .join(".config/loops/alpha/lanes/codex/auth.member.json");
        fs::remove_file(&receipt_path).expect("lost receipt");
        assert_eq!(
            super::receive_codex_access_at(root.path(), "alpha", "amber", &equal)
                .expect("missing receipt heals")
                .state,
            "published"
        );
        fs::write(&receipt_path, b"damaged").expect("damaged receipt");
        assert_eq!(
            super::receive_codex_access_at(root.path(), "alpha", "amber", &equal)
                .expect("damaged receipt heals")
                .state,
            "published"
        );
        let newer =
            super::Source::parse(source(expiry, "new")).expect("other member's newer access");
        let newer_access: serde_json::Value =
            serde_json::from_slice(&newer.worker_file()).expect("newer projection");
        super::receive_codex_access_at(root.path(), "alpha", "blue", &newer_access)
            .expect("other member delivery");
        fs::remove_file(&receipt_path).expect("lost other member receipt");
        assert_eq!(
            super::receive_codex_access_at(root.path(), "alpha", "amber", &equal)
                .expect("present assignment replaces unknown newer origin")
                .state,
            "published"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(
                &fs::read(
                    root.path()
                        .join(".config/loops/alpha/lanes/codex/auth.json")
                )
                .expect("replaced access")
            )
            .expect("access JSON"),
            equal
        );
        let temporary = root
            .path()
            .join(".config/loops/alpha/lanes/codex/.auth.json-123.tmp");
        fs::write(&temporary, b"synthetic-only").expect("stopped temporary");
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600)).expect("temporary mode");
        let lock_home = root.path().to_path_buf();
        let (ready, held) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let lock = crate::credential::try_lock(&lock_home, "alpha").expect("held refresh lock");
            ready.send(()).expect("lock ready");
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(lock);
        });
        held.recv().expect("lock held");
        assert_eq!(
            super::receive_codex_access_at(root.path(), "alpha", "amber", &equal)
                .expect("bounded wait")
                .state,
            "unchanged"
        );
        holder.join().expect("lock holder");
        assert!(!temporary.exists(), "stopped worker temporary was cleared");
        equal["last_refresh"] = serde_json::json!("2026-10-06T00:00:00Z");
        let prior = serde_json::from_slice::<serde_json::Value>(
            &fs::read(
                root.path()
                    .join(".config/loops/alpha/lanes/codex/auth.json"),
            )
            .expect("old access"),
        )
        .expect("old JSON");
        let pending = serde_json::json!({
            "schema":2,
            "member":"amber",
            "access_sha256":super::member_auth_digest(&equal).expect("next digest"),
            "previous_member":"amber",
            "previous_access_sha256":super::member_auth_digest(&prior).expect("old digest"),
        });
        fs::write(&receipt_path, pending.to_string()).expect("receipt written before access");
        assert_eq!(
            super::receive_codex_access_at(root.path(), "alpha", "amber", &equal)
                .expect("equal-time correction")
                .state,
            "published"
        );
        let old_other = super::Source::parse(source(expiry, "new")).expect("other member");
        let other_access: serde_json::Value =
            serde_json::from_slice(&old_other.worker_file()).expect("other access");
        super::receive_codex_access_at(root.path(), "alpha", "blue", &other_access)
            .expect("current assignment is blue");
        assert_eq!(
            super::receive_codex_access_at(root.path(), "alpha", "amber", &equal)
                .expect("current assignment changed back to amber")
                .state,
            "published"
        );
        let mut extra = equal;
        extra["unexpected"] = serde_json::json!("synthetic-only");
        assert_eq!(
            super::receive_codex_access_at(root.path(), "alpha", "amber", &extra)
                .expect_err("unknown frame field")
                .kind,
            "codex-publish-access"
        );
    }

    /// # Panics
    /// Panics if a saved answer with newer access is discarded because its renewal token was kept.
    /// ´test:unit:saved-answer-with-kept-renewal-token-is-newer´
    #[test]
    fn saved_answer_with_kept_renewal_token_is_newer() {
        use crate::credential::tests::source;
        let old = super::Source::parse(source(1_800_000_000, "old")).expect("old source");
        let mut next = source(1_800_003_600, "new");
        next["tokens"]["refresh_token"] = old.document["tokens"]["refresh_token"].clone();
        let next = super::Source::parse(next).expect("new source");
        assert!(!super::saved_answer_is_obsolete(&old, &next));
        assert!(super::saved_answer_is_newer(&old, &next));
        let mut same_issue = source(1_800_003_600, "old");
        same_issue["tokens"]["refresh_token"] = old.document["tokens"]["refresh_token"].clone();
        let same_issue = super::Source::parse(same_issue).expect("longer access");
        assert!(!super::saved_answer_is_obsolete(&old, &same_issue));
        assert!(super::saved_answer_is_newer(&old, &same_issue));
        let mut no_issue = source(1_800_003_600, "new");
        no_issue["tokens"]["access_token"] = no_issue["tokens"]["id_token"].clone();
        let no_issue = super::Source::parse(no_issue).expect("new token without issue");
        assert!(super::codex_login_issue(&no_issue.document).is_err());
        assert!(!super::saved_answer_is_obsolete(&old, &no_issue));
    }

    /// # Panics
    /// Panics if absent keeper settings ask a person to sign in.
    /// ´test:unit:missing-member-is-an-operations-error´
    #[test]
    fn missing_member_is_an_operations_error() {
        let root = tempfile::tempdir().expect("host home");
        let mut report = Vec::new();
        let exit = super::codex_pool_publish(root.path(), "amber", false, &mut report)
            .expect("classified missing keeper");
        assert_eq!(exit, 5);
        assert!(
            String::from_utf8(report)
                .expect("report")
                .contains("state=failed")
        );
    }

    /// # Panics
    /// Panics if a managed host start accepts the wrong client file or short access.
    /// ´test:unit:host-access-admission-checks-own-link-member-and-lifetime´
    #[test]
    #[allow(clippy::too_many_lines)] // One private fixture exercises each admission refusal.
    fn host_access_admission_checks_own_link_member_and_lifetime() {
        use crate::credential::tests::source;
        let expiry = super::now_seconds().expect("fixture clock") + 7 * 86_400;
        let root = tempfile::tempdir().expect("host home");
        let config = root.path().join(".config/loops/alpha");
        let codex_home = config.join("codex");
        let access_dir = config.join("lanes/codex");
        for path in [
            root.path().join(".config"),
            root.path().join(".config/loops"),
            config.clone(),
            config.join("lanes"),
            codex_home.clone(),
            access_dir.clone(),
        ] {
            fs::create_dir_all(&path).expect("owned directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("private mode");
        }
        fs::write(config.join("workers.toml"), "codex_member = \"amber\"\n").expect("assignment");
        fs::set_permissions(
            config.join("workers.toml"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("settings mode");
        let source = super::Source::parse(source(expiry, "old")).expect("synthetic source");
        let issue = super::codex_login_issue(&source.document).expect("issue");
        let access: serde_json::Value =
            serde_json::from_slice(&source.worker_file()).expect("access projection");
        let file = access_dir.join("auth.json");
        fs::write(&file, source.worker_file()).expect("access file");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("access mode");
        let receipt = serde_json::json!({
            "schema":2,
            "member":"amber",
            "access_sha256":super::member_auth_digest(&access).expect("digest"),
            "previous_member":null,
            "previous_access_sha256":null,
        });
        let receipt_path = access_dir.join("auth.member.json");
        fs::write(&receipt_path, receipt.to_string()).expect("member receipt");
        fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o600))
            .expect("receipt mode");
        std::os::unix::fs::symlink(&file, codex_home.join("auth.json")).expect("client link");
        let halfway = issue + (expiry - issue) / 2;
        let before = super::admit_host_access_at(&codex_home, 3600, halfway + 86_399)
            .expect("valid access")
            .expect("enrolled");
        assert!(before.warning.is_none());
        // The driver assembles the view later. Publication may replace the
        // directory entry in between, without changing the admitted projection.
        let replacement = access_dir.join("replacement");
        fs::write(&replacement, b"unpublished").expect("synthetic replacement");
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).expect("access mode");
        fs::rename(&replacement, &file).expect("replace after admission");
        assert!(before.projection == source.worker_file());
        assert!(super::admit_host_access_at(&codex_home, 3600, halfway).is_err());
        fs::write(&file, source.worker_file()).expect("restore access");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("restore access mode");
        let at = super::admit_host_access_at(&codex_home, 3600, halfway + 86_400)
            .expect("warning boundary")
            .expect("enrolled");
        assert_eq!(at.member, "amber");
        assert!(at.warning.is_some());
        let prior_receipt = serde_json::json!({
            "schema":2,
            "member":"older",
            "access_sha256":"another-access",
            "previous_member":"amber",
            "previous_access_sha256":super::member_auth_digest(&access).expect("digest"),
        });
        fs::write(&receipt_path, prior_receipt.to_string()).expect("receipt before access rename");
        assert!(
            super::admit_host_access_at(&codex_home, 3600, halfway)
                .expect("previous receipt state")
                .is_some()
        );
        let wrong_receipt = serde_json::json!({
            "schema":2,
            "member":"other",
            "access_sha256":super::member_auth_digest(&access).expect("digest"),
            "previous_member":null,
            "previous_access_sha256":null,
        });
        fs::write(&receipt_path, wrong_receipt.to_string()).expect("wrong assignment receipt");
        assert!(super::admit_host_access_at(&codex_home, 3600, halfway).is_err());
        fs::write(&receipt_path, receipt.to_string()).expect("settled receipt");
        assert!(
            super::admit_host_access_at(&codex_home, 3600, expiry - 86_400)
                .expect("one-day boundary")
                .is_some()
        );
        let short = super::admit_host_access_at(&codex_home, 3600, expiry - 86_399)
            .err()
            .expect("access shorter than one day");
        assert!(short.line().contains("This attempt was not started"));
        assert!(short.line().contains("Tell operations through its inbox"));
        assert!(!short.line().contains("this step goes on"));
        assert!(super::admit_host_access_at(&codex_home, u64::MAX, halfway).is_err());
        let delivery_lock = super::try_lock(root.path(), "alpha").expect("held delivery");
        assert!(
            super::admit_host_access_at(&codex_home, 3600, halfway)
                .expect("stable receipt and access while delivery is busy")
                .is_some()
        );
        drop(delivery_lock);
        fs::remove_file(codex_home.join("auth.json")).expect("remove client link");
        fs::write(codex_home.join("auth.json"), source.worker_file()).expect("old client copy");
        let link_error = super::admit_host_access_at(&codex_home, 3600, halfway)
            .err()
            .expect("wrong client file");
        assert_eq!(link_error.kind, "sign-in-unavailable");
        assert!(
            link_error
                .line()
                .contains("CODEX_HOME/auth.json is not the link")
        );
        assert!(link_error.line().contains(super::HOST_ADMISSION_END));
        fs::write(config.join("workers.toml"), "retention = \"keep\"\n").expect("unenrol");
        assert!(super::admit_host_access_at(&codex_home, 3600, issue).is_err());
        fs::write(
            &file,
            serde_json::to_vec(&source.document).expect("renewable bytes"),
        )
        .expect("local sign-in restored");
        assert!(
            super::admit_host_access_at(&codex_home, 3600, issue)
                .expect("ordinary route")
                .is_none()
        );
        fs::remove_file(&receipt_path).expect("ordinary route has no member receipt");
        fs::write(config.join("workers.toml"), "not = [valid").expect("damaged settings");
        let before = fs::read(&file).expect("ordinary sign-in before");
        assert!(
            super::admit_host_access_at(&codex_home, 3600, issue)
                .expect("unenrolled route ignores unrelated damaged settings")
                .is_none()
        );
        assert_eq!(fs::read(&file).expect("ordinary sign-in after"), before);
    }

    /// # Panics
    /// Panics if the entered synthetic renewal cannot return a whole private frame.
    /// ´test:unit:private-publish-vendor-child´
    #[test]
    fn private_publish_vendor_child() {
        use std::os::fd::AsFd as _;
        let home = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .expect("entered home");
        let Ok(endpoint) = fs::read_to_string(home.join("test-endpoint")) else {
            return;
        };
        let held = super::private_codex_member_renew_held_at_with(
            &home,
            "amber",
            &endpoint,
            super::now_seconds().expect("clock"),
            true,
            super::member_refresh_request,
            |_| Ok(()),
        )
        .expect("private renewal");
        fs::write(home.join("test-private-report"), held.report.to_string())
            .expect("value-free private report");
        let access: serde_json::Value =
            serde_json::from_slice(&held.source.worker_file()).expect("access projection");
        let frame =
            serde_json::json!({"schema":1,"member":"amber","report":held.report,"access":access});
        let socket = nix::unistd::dup(std::io::stdin().as_fd()).expect("private socket");
        let mut socket = std::os::unix::net::UnixStream::from(socket);
        super::write_codex_publish_frame(&mut socket, &frame).expect("private frame");
    }

    /// # Panics
    /// Panics if a host stop ends publication while the entered renewal request is open.
    /// ´test:unit:host-stop-waits-for-private-vendor-answer´
    #[test]
    #[allow(clippy::too_many_lines)]
    fn host_stop_waits_for_private_vendor_answer() {
        use crate::credential::tests::source;
        use std::io::{Read as _, Write as _};
        use std::time::{Duration, Instant};
        let root = tempfile::tempdir().expect("host home");
        let home = root.path();
        for path in [
            home.to_path_buf(),
            home.join(".config"),
            home.join(".config/loops"),
            home.join(".config/loops/keeper"),
            home.join("runs"),
            home.join("keeper"),
            home.join("keeper/private"),
            home.join("keeper/private/lanes"),
            home.join("keeper/private/lanes/codex"),
            home.join("keeper/private/lanes/codex/members"),
            home.join("keeper/private/lanes/codex/members/amber"),
        ] {
            fs::create_dir_all(&path).expect("private directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("private mode");
        }
        fs::write(home.join(".config/loops/registry.toml"), "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"keeper\", uid = 41001, launch = \"src\" }]\n").expect("registry");
        let old = source(super::now_seconds().expect("clock") + 3_600, "old");
        let member_file = home.join("keeper/private/lanes/codex/members/amber/auth.json");
        fs::write(&member_file, old.to_string()).expect("synthetic member");
        fs::set_permissions(&member_file, fs::Permissions::from_mode(0o600)).expect("member mode");
        let test_binary = std::env::current_exe().expect("test executable");
        let gate = test_binary
            .ancestors()
            .find(|path| path.file_name().is_some_and(|name| name == "gate"))
            .expect("gate profile");
        let host_binary = gate.join("superloop-lane");
        let real_entry = std::env::var_os("SUPERLOOP_TEST_BINARY")
            .map(PathBuf::from)
            .expect("bind the freshly built superloop program with SUPERLOOP_TEST_BINARY");
        assert_eq!(
            fs::canonicalize(&real_entry).expect("bound entry program"),
            fs::canonicalize(gate.join("superloop")).expect("gate entry program"),
            "the bound entry program must be the one built in this test profile"
        );
        assert!(
            host_binary.exists(),
            "build the host binary in this profile first"
        );
        assert!(
            real_entry.exists(),
            "build the ordinary entry in this profile first"
        );
        fs::write(home.join("registry.toml"), format!("namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{{ name = \"keeper\", uid = 41001, launch = \"dev/keeper\", session = \"SESSION-ID\", runs_root = \"{}\" }}]\n", home.join("runs").display())).expect("entry registry");
        let allocations = home.join(".config/loops/allocations.toml");
        fs::write(
            &allocations,
            "[keeper]\nuids = { base = 40000, count = 4 }\n",
        )
        .expect("allocation ledger");
        fs::set_permissions(&allocations, fs::Permissions::from_mode(0o600)).expect("ledger mode");
        let podman = home.join("podman-stub");
        crate::fixture_exec::write_executable(
            &podman,
            br"#!/usr/bin/python3
import os, signal, sys
args = sys.argv[4:]
script = args[0].replace(os.environ['ENTRY_REAL'], os.environ['ENTRY_STUB'])
assert '/dev/shm/superloop-41001' in script
script = script.replace('/dev/shm/superloop-41001', os.environ['TMPDIR'] + '/runtime')
release, start = os.pipe()
child = os.fork()
if child == 0:
    os.close(start)
    os.read(release, 1)
    os.close(release)
    os.execv('/bin/sh', ['sh', '-c', script] + args[1:])
os.close(release)
def forward(number, frame):
    try:
        os.kill(child, number)
    except ProcessLookupError:
        pass
for number in signal.valid_signals():
    if number not in (signal.SIGKILL, signal.SIGSTOP, signal.SIGTSTP):
        signal.signal(number, forward)
os.write(start, b'x')
os.close(start)
_, status = os.waitpid(child, 0)
code = os.waitstatus_to_exitcode(status)
sys.exit(code if code >= 0 else 128 - code)
",
        )
        .expect("podman proxy");
        let entry_stub = home.join("entry-stub");
        crate::fixture_exec::write_executable(&entry_stub, b"#!/bin/sh\nset -eu\nif [ \"$1\" = ensure-roots ]; then printf 'wall 0\\n' >> \"$5\"; else exec \"$ENTRY_REAL\" \"$@\"; fi\n")
            .expect("entry fixture");
        for (name, script) in [
            ("unshare", "#!/bin/sh\nshift\nexec \"$@\"\n"),
            ("mount", "#!/bin/sh\nexit 0\n"),
            ("setpriv", "#!/bin/sh\nshift 3\nexec \"$@\"\n"),
        ] {
            crate::fixture_exec::write_executable(&home.join(name), script.as_bytes())
                .expect("namespace fixture");
        }
        let driver = home.join("private-driver");
        crate::fixture_exec::write_executable(
            &driver,
            format!(
                "#!/bin/sh\nexport HOME='{}'\nexec '{}' --exact credential::codex_member::codex_member_tests::private_publish_vendor_child --nocapture\n",
                home.join("keeper/private").display(),
                test_binary.display()
            )
            .as_bytes(),
        )
        .expect("private driver fixture");
        let settings = home.join(".config/loops/keeper/workers.toml");
        fs::write(
            &settings,
            format!(
                "entry_bin = \"{}\"\ndriver_argv = [\"{}\"]\nruns_root = \"{}\"\ncodex_member = \"amber\"\ncodex_members.amber.allowed_loops = [\"keeper\"]\n",
                real_entry.display(),
                driver.display(),
                home.join("runs").display()
            ),
        )
        .expect("keeper settings");
        fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).expect("settings mode");
        let next = source(super::now_seconds().expect("clock") + 7_200, "new");
        let answer = serde_json::json!({
            "access_token":next["tokens"]["access_token"],
            "refresh_token":next["tokens"]["refresh_token"],
        })
        .to_string();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("fake vendor");
        let endpoint = format!(
            "http://{}/token",
            listener.local_addr().expect("vendor address")
        );
        fs::write(home.join("keeper/private/test-endpoint"), &endpoint)
            .expect("synthetic endpoint");
        fs::set_permissions(
            home.join("keeper/private/test-endpoint"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("endpoint mode");
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let vendor = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("renewal request");
            socket
                .set_read_timeout(Some(Duration::from_secs(35)))
                .expect("bounded vendor read");
            let mut request = Vec::new();
            let mut chunk = [0_u8; 1024];
            let body_start = loop {
                let count = socket.read(&mut chunk).expect("request headers");
                assert!(count > 0, "request ended before headers");
                request.extend_from_slice(&chunk[..count]);
                if let Some(index) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    break index + 4;
                }
                assert!(request.len() < 8192, "request headers exceed bound");
            };
            let headers = String::from_utf8_lossy(&request[..body_start]);
            let length = headers
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .expect("request content length");
            assert!(length <= 8192, "request body exceeds fixture bound");
            while request.len() - body_start < length {
                let count = socket.read(&mut chunk).expect("request body");
                assert!(count > 0, "request body ended early");
                request.extend_from_slice(&chunk[..count]);
            }
            drop(
                serde_json::from_slice::<serde_json::Value>(
                    &request[body_start..body_start + length],
                )
                .expect("complete JSON request"),
            );
            ready_tx.send(()).expect("request opened");
            release_rx.recv().expect("release answer");
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                answer.len(),
                answer
            );
            socket.write_all(reply.as_bytes()).expect("vendor answer");
            socket
                .shutdown(std::net::Shutdown::Write)
                .expect("orderly vendor close");
        });
        let mut host = std::process::Command::new(&host_binary)
            .args(["pool-publish", "--backend", "codex", "--member", "amber"])
            .env("HOME", home)
            .env("ENTER_LOOP_REGISTRY", home.join("registry.toml"))
            .env("ENTER_LOOP_PODMAN", &podman)
            .env("ENTRY_REAL", &real_entry)
            .env("ENTRY_STUB", &entry_stub)
            .env("TMPDIR", home)
            .env("PATH", format!("{}:/usr/bin:/bin", home.display()))
            .stdout(std::process::Stdio::from(
                fs::File::create(home.join("host.stdout")).expect("host stdout"),
            ))
            .stderr(std::process::Stdio::from(
                fs::File::create(home.join("host.stderr")).expect("host stderr"),
            ))
            .spawn()
            .expect("host command");
        if ready_rx.recv_timeout(Duration::from_secs(35)).is_err() {
            if host.try_wait().expect("host wait status").is_none() {
                let _ignored = host.kill();
            }
            let status = host.wait().expect("host diagnostic");
            panic!(
                "private request did not reach vendor: status={status}; stdout={}; stderr={}",
                fs::read_to_string(home.join("host.stdout")).expect("host stdout"),
                fs::read_to_string(home.join("host.stderr")).expect("host stderr")
            );
        }
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(i32::try_from(host.id()).expect("host PID")),
            nix::sys::signal::Signal::SIGTERM,
        )
        .expect("stop host alone");
        std::thread::sleep(Duration::from_millis(150));
        let alive = host.try_wait().expect("host state").is_none();
        release_tx.send(()).expect("answer released");
        vendor.join().expect("vendor finished");
        let deadline = Instant::now() + Duration::from_secs(10);
        while host.try_wait().expect("host result").is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        if host.try_wait().expect("host end").is_none() {
            let _ignored = host.kill();
            let _ignored = host.wait();
            panic!("host did not end after the frame");
        }
        assert!(alive, "host ended before the vendor answered");
        let installed: serde_json::Value =
            serde_json::from_slice(&fs::read(member_file).expect("member after stop"))
                .expect("whole member after stop");
        assert_eq!(
            installed["tokens"]["refresh_token"],
            "fixture-refresh-new",
            "host stdout: {}; host stderr: {}; private report: {}; curl metrics: {}",
            fs::read_to_string(home.join("host.stdout")).expect("host stdout"),
            fs::read_to_string(home.join("host.stderr")).expect("host stderr"),
            fs::read_to_string(home.join("keeper/private/test-private-report"))
                .unwrap_or_else(|_| "absent".to_owned()),
            fs::read_to_string(home.join("keeper/private/test-curl-metrics"))
                .unwrap_or_else(|_| "absent".to_owned())
        );
    }

    /// # Panics
    /// Panics if one changed assignment prevents another loop's delivery or leaks access.
    /// ´test:unit:codex-publish-reports-each-loop-after-private-frame´
    #[test]
    #[allow(clippy::too_many_lines)]
    fn codex_publish_reports_each_loop_after_private_frame() {
        use crate::credential::tests::source;
        let root = tempfile::tempdir().expect("host home");
        let config = root.path().join(".config/loops");
        for path in [
            root.path().to_path_buf(),
            root.path().join(".config"),
            config.clone(),
            config.join("keeper"),
            config.join("alpha"),
            config.join("beta"),
            config.join("gamma"),
        ] {
            fs::create_dir_all(&path).expect("configuration directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("private directory");
        }
        fs::write(config.join("registry.toml"), "namespace = \"org.superloop-tools.loophome.registry\"\nversion = [1, 0, 0]\nloops = [{ name = \"keeper\", uid = 41001, launch = \"src\" }, { name = \"alpha\", uid = 41002, launch = \"src\" }, { name = \"beta\", uid = 41003, launch = \"src\" }, { name = \"gamma\", uid = 41004, launch = \"src\" }]\n").expect("registry");
        let old = super::Source::parse(source(1_800_000_000, "old")).expect("member");
        let access: serde_json::Value = serde_json::from_slice(&old.worker_file()).expect("access");
        let frame = serde_json::json!({"schema":1,"member":"amber","report":{"state":"unchanged","confirmation":"confirmed"},"access":access});
        let frame_file = root.path().join("synthetic.frame");
        let mut frame_bytes = Vec::new();
        super::write_codex_publish_frame(&mut frame_bytes, &frame).expect("frame");
        fs::write(&frame_file, frame_bytes).expect("frame file");
        let entry = root.path().join("fake-entry");
        let driver = root.path().join("fake-driver");
        crate::fixture_exec::write_executable(
            &entry,
            format!("#!/bin/sh\ncat '{}' >&0\n", frame_file.display()).as_bytes(),
        )
        .expect("fake entry");
        crate::fixture_exec::write_executable(&driver, b"#!/bin/sh\nexit 0\n")
            .expect("fake driver");
        for (name, body) in [
            (
                "keeper",
                format!(
                    "entry_bin = \"{}\"\ndriver_argv = [\"{}\"]\ncodex_member = \"amber\"\ncodex_members.amber.allowed_loops = [\"keeper\", \"alpha\", \"beta\", \"missing\"]\n",
                    entry.display(),
                    driver.display()
                ),
            ),
            ("alpha", "codex_member = \"amber\"\n".to_owned()),
            ("beta", "codex_member = \"blue\"\n".to_owned()),
            ("gamma", "codex_member = \"amber\"\n".to_owned()),
        ] {
            let path = config.join(name).join("workers.toml");
            fs::write(&path, body).expect("settings");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("settings mode");
        }
        let mut lines = Vec::new();
        let status = super::codex_pool_publish(root.path(), "amber", false, &mut lines)
            .expect("publication report");
        assert_eq!(status, 5);
        let issued =
            super::codex_login_issue_utc(super::codex_login_issue(&old.document).expect("issue"));
        let expires = super::codex_login_issue_utc(1_800_000_000);
        assert_eq!(
            String::from_utf8(lines).expect("report text"),
            format!(
                "member=amber state=unchanged issued={issued} expires={expires} starts_end=unknown confirmation=confirmed\nloop=alpha member=amber state=published issued={issued} expires={expires}\nloop=beta member=amber state=observed reason=codex-publish-other-member\nloop=gamma member=amber state=failed reason=codex-publish-grant\nloop=keeper member=amber state=published issued={issued} expires={expires}\nloop=missing member=amber state=observed reason=not-registered\n"
            )
        );
        assert!(config.join("alpha/lanes/codex/auth.json").exists());
        assert!(config.join("keeper/lanes/codex/auth.json").exists());
        assert!(!config.join("beta/lanes/codex/auth.json").exists());
        assert!(!config.join("gamma/lanes/codex/auth.json").exists());
        let mut replacement = source(1_800_000_000, "new");
        replacement["tokens"]["account_id"] = serde_json::json!("other-account");
        let new = super::Source::parse(replacement).expect("new member login");
        let new_access: serde_json::Value =
            serde_json::from_slice(&new.worker_file()).expect("new worker access");
        let new_frame = serde_json::json!({"schema":1,"member":"amber","report":{"state":"renewed","confirmation":"unknown"},"access":new_access});
        let mut new_bytes = Vec::new();
        super::write_codex_publish_frame(&mut new_bytes, &new_frame).expect("new frame");
        fs::write(&frame_file, new_bytes).expect("new login frame");
        let mut new_lines = Vec::new();
        assert_eq!(
            super::codex_pool_publish(root.path(), "amber", false, &mut new_lines)
                .expect("new login publication"),
            5
        );
        // The first run's account A frame arrives after B was published.
        let mut old_bytes = Vec::new();
        super::write_codex_publish_frame(&mut old_bytes, &frame).expect("old frame");
        fs::write(&frame_file, old_bytes).expect("late frame");
        let mut late_lines = Vec::new();
        assert_eq!(
            super::codex_pool_publish(root.path(), "amber", false, &mut late_lines)
                .expect("late old publication"),
            5
        );
        assert!(
            String::from_utf8(late_lines)
                .expect("late report")
                .contains("loop=alpha member=amber state=kept-newer")
        );
        let installed: serde_json::Value = serde_json::from_slice(
            &fs::read(config.join("alpha/lanes/codex/auth.json")).expect("final access"),
        )
        .expect("final access JSON");
        assert_eq!(installed, new_access);
        let keeper_settings = config.join("keeper/workers.toml");
        let mut keeper_text = fs::read_to_string(&keeper_settings).expect("keeper settings");
        keeper_text.push_str("codex_members.blue.allowed_loops = [\"alpha\", \"beta\"]\n");
        fs::write(&keeper_settings, keeper_text).expect("blue grant");
        fs::write(
            config.join("alpha/workers.toml"),
            "codex_member = \"blue\"\n",
        )
        .expect("blue assignment");
        let mut third = source(1_800_000_000, "old");
        third["tokens"]["account_id"] = serde_json::json!("third-account");
        let blue = super::Source::parse(third).expect("blue account");
        let blue_access: serde_json::Value =
            serde_json::from_slice(&blue.worker_file()).expect("blue access");
        let blue_frame = serde_json::json!({"schema":1,"member":"blue","report":{"state":"unchanged","confirmation":"confirmed"},"access":blue_access});
        let mut blue_bytes = Vec::new();
        super::write_codex_publish_frame(&mut blue_bytes, &blue_frame).expect("blue frame");
        fs::write(&frame_file, blue_bytes).expect("blue frame file");
        let mut blue_lines = Vec::new();
        assert_eq!(
            super::codex_pool_publish(root.path(), "blue", false, &mut blue_lines)
                .expect("current blue assignment"),
            0
        );
        assert!(
            String::from_utf8(blue_lines)
                .expect("blue report")
                .contains("loop=alpha member=blue state=published")
        );
        let mut stale_amber = Vec::new();
        super::write_codex_publish_frame(&mut stale_amber, &frame).expect("stale amber frame");
        fs::write(&frame_file, stale_amber).expect("stale amber frame file");
        let mut switched_lines = Vec::new();
        assert_eq!(
            super::codex_pool_publish(root.path(), "amber", false, &mut switched_lines)
                .expect("stale assignment report"),
            5
        );
        assert!(
            String::from_utf8(switched_lines)
                .expect("stale report")
                .contains(
                    "loop=alpha member=amber state=observed reason=codex-publish-other-member"
                )
        );
        let switched: serde_json::Value = serde_json::from_slice(
            &fs::read(config.join("alpha/lanes/codex/auth.json")).expect("switched access"),
        )
        .expect("switched JSON");
        assert_eq!(switched, blue_access);
        let mut malformed = frame;
        malformed["report"]["state"] = serde_json::json!("synthetic-only\naccess");
        malformed["report"]["error_name"] = serde_json::json!("synthetic-only\naccess");
        let mut bad_frame = Vec::new();
        super::write_codex_publish_frame(&mut bad_frame, &malformed).expect("bad frame");
        fs::write(&frame_file, bad_frame).expect("replace fake response");
        let mut second_lines = Vec::new();
        assert_eq!(
            super::codex_pool_publish(root.path(), "amber", false, &mut second_lines)
                .expect("sanitized report"),
            3
        );
        assert!(
            !String::from_utf8(second_lines)
                .expect("text")
                .contains("synthetic-only")
        );
        for (reason, status, expected) in [
            ("member-busy", 2, 3),
            ("codex-renewal-write", 3, 3),
            ("login-required", 2, 2),
        ] {
            let error_frame = serde_json::json!({"schema":1,"member":"amber","error":{"kind":reason,"status":status}});
            let mut encoded = Vec::new();
            super::write_codex_publish_frame(&mut encoded, &error_frame).expect("error frame");
            fs::write(&frame_file, encoded).expect("error response");
            let mut report = Vec::new();
            assert_eq!(
                super::codex_pool_publish(root.path(), "amber", false, &mut report)
                    .expect("classified member error"),
                expected,
                "{reason}"
            );
            assert!(
                String::from_utf8(report)
                    .expect("classified report")
                    .contains(&format!("member=amber state=failed reason={reason}"))
            );
        }
    }

    /// # Panics
    /// Panics if a fixture cannot be made or safe custody is refused.
    /// ´test:unit:codex-member-directory-checks-each-component´
    #[test]
    fn codex_member_directory_checks_each_component() {
        let safe = tempfile::tempdir().expect("private home");
        fs::set_permissions(safe.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(safe.path(), "amber").expect("member directory");
        assert_eq!(
            fs::metadata(&member)
                .expect("member metadata")
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        let owner = super::owner_identity().0;
        assert!(super::open_dir(&member, owner, owner.saturating_add(1), 0o700).is_err());
        assert!(codex_member_directory(safe.path(), "../other").is_err());

        let wrong_mode = tempfile::tempdir().expect("wrong mode home");
        fs::set_permissions(wrong_mode.path(), fs::Permissions::from_mode(0o700))
            .expect("private mode");
        fs::create_dir(wrong_mode.path().join("lanes")).expect("tier");
        fs::set_permissions(
            wrong_mode.path().join("lanes"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("mode");
        assert!(codex_member_directory(wrong_mode.path(), "amber").is_err());

        let linked = tempfile::tempdir().expect("linked home");
        fs::set_permissions(linked.path(), fs::Permissions::from_mode(0o700))
            .expect("private mode");
        symlink(safe.path().join("lanes"), linked.path().join("lanes")).expect("link");
        assert!(codex_member_directory(linked.path(), "amber").is_err());
    }

    /// Renewal may read an installed member but may not establish one.
    ///
    /// # Panics
    /// Panics if looking for a missing member creates its directory.
    /// ´test:unit:codex-renewal-does-not-create-member´
    #[test]
    fn codex_renewal_does_not_create_member() {
        let home = tempfile::tempdir().expect("private home");
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        assert!(codex_member_directory_at(home.path(), "amber", false).is_err());
        assert!(!home.path().join("lanes").exists());
    }

    /// # Panics
    /// Panics if login accepts a missing or ordinary rendering.
    /// ´test:unit:codex-login-requires-rendered-keeper-exclusion´
    #[test]
    fn codex_login_requires_rendered_keeper_exclusion() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        codex_member_directory(root.path(), "amber").expect("member tree");
        let marker = root.path().join("lanes/.claude-private-active");
        fs::write(&marker, b"active\n").expect("private route");
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).expect("marker mode");
        let absent = private_codex_login_check_at(root.path(), "amber")
            .expect_err("missing rendering must refuse");
        assert!(
            absent
                .detail
                .contains("run one more private Claude host step")
        );
        let run = root.path().join("lanes/claude-execution/ordinary-fixture");
        fs::create_dir_all(run.join(".claude")).expect("execution home");
        for path in [
            root.path().join("lanes/claude-execution"),
            run.clone(),
            run.join(".claude"),
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("execution mode");
        }
        let write = |settings: String| {
            for path in [
                run.join("session-settings.json"),
                run.join(".claude/settings.json"),
            ] {
                fs::write(&path, settings.as_bytes()).expect("settings");
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                    .expect("settings mode");
            }
        };
        write(crate::driver::claude::private_settings(&run, false).expect("ordinary settings"));
        let ordinary = private_codex_login_check_at(root.path(), "amber")
            .expect_err("ordinary rendering must refuse");
        assert!(
            ordinary
                .detail
                .contains("run one more private Claude host step")
        );
        write(crate::driver::claude::private_settings(&run, true).expect("keeper settings"));
        private_codex_login_check_at(root.path(), "amber").expect("rendered exclusion");
    }

    /// # Panics
    /// Panics if the publication fixture cannot be made or its real file modes fail the gate.
    /// ´test:unit:codex-login-gate-accepts-published-keeper-settings´
    #[test]
    fn codex_login_gate_accepts_published_keeper_settings() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        codex_member_directory(root.path(), "amber").expect("member tree");
        let marker = root.path().join("lanes/.claude-private-active");
        fs::write(&marker, b"active\n").expect("private route");
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).expect("marker mode");
        let execution = root.path().join("lanes/claude-execution");
        fs::create_dir(&execution).expect("execution tree");
        let run = execution.join("ordinary-published");
        fs::create_dir(&run).expect("run");
        fs::create_dir(run.join(".claude")).expect("settings directory");
        for path in [&execution, &run, &run.join(".claude")] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .expect("private directory");
        }
        publish_claude_settings(&run, true).expect("real publication");
        private_codex_login_check_at(root.path(), "amber").expect("published settings pass gate");
        for path in [
            run.join("session-settings.json"),
            run.join(".claude/settings.json"),
        ] {
            assert_eq!(
                fs::metadata(path)
                    .expect("published file")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    /// # Panics
    /// Panics if a rendering older than the protected tree or a newer unsafe rendering opens login.
    /// ´test:unit:codex-login-gate-requires-recent-newest-rendering´
    #[test]
    fn codex_login_gate_requires_recent_newest_rendering() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let tier = root.path().join("lanes");
        fs::create_dir(&tier).expect("tier");
        fs::set_permissions(&tier, fs::Permissions::from_mode(0o700)).expect("tier mode");
        let execution = tier.join("claude-execution");
        fs::create_dir(&execution).expect("execution tree");
        fs::set_permissions(&execution, fs::Permissions::from_mode(0o700)).expect("execution mode");
        let render = |name: &str, keeper: bool| {
            let run = execution.join(name);
            fs::create_dir(&run).expect("run");
            fs::create_dir(run.join(".claude")).expect("settings directory");
            for path in [&run, &run.join(".claude")] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .expect("private directory");
            }
            publish_claude_settings(&run, keeper).expect("real publication");
        };
        render("ordinary-old", true);
        std::thread::sleep(std::time::Duration::from_millis(5));
        codex_member_directory(root.path(), "amber").expect("member tree");
        let marker = tier.join(".claude-private-active");
        fs::write(&marker, b"active\n").expect("private route");
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).expect("marker mode");
        assert!(private_codex_login_check_at(root.path(), "amber").is_err());
        std::thread::sleep(std::time::Duration::from_millis(5));
        render("ordinary-good", true);
        private_codex_login_check_at(root.path(), "amber").expect("new safe rendering");
        std::thread::sleep(std::time::Duration::from_millis(5));
        render("ordinary-new-unsafe", false);
        assert!(private_codex_login_check_at(root.path(), "amber").is_err());
        fs::remove_file(execution.join("ordinary-new-unsafe/session-settings.json"))
            .expect("damage newer home");
        let error = private_codex_login_check_at(root.path(), "amber")
            .expect_err("newer damaged home requires inspection");
        assert!(error.detail.contains("ordinary-new-unsafe"));
    }

    /// # Panics
    /// Panics if a keeper without private Claude custody is sent to an impossible trial.
    /// ´test:unit:codex-login-without-private-claude-route-needs-no-rendering´
    #[test]
    fn codex_login_without_private_claude_route_needs_no_rendering() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        private_codex_login_check_at(root.path(), "amber").expect("no private Claude route");
    }

    /// # Panics
    /// Panics if the host login selects the boxed path instead of the installed template client.
    /// ´test:unit:codex-login-selects-installed-host-client´
    #[test]
    fn codex_login_selects_installed_host_client() {
        let root = tempfile::tempdir().expect("keeper home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("keeper mode");
        let template = root.path().join("template");
        fs::create_dir(&template).expect("template");
        fs::create_dir(template.join("bin")).expect("template bin");
        let client = template.join("bin/codex");
        crate::fixture_exec::write_executable(&client, b"#!/bin/sh\nexit 0\n")
            .expect("fake host client");
        fs::write(
            root.path().join("workers.toml"),
            format!(
                "template_dir = \"{}\"\nbackend_argv.codex = [\"/box-only/codex\"]\n",
                template.display()
            ),
        )
        .expect("keeper settings");
        fs::set_permissions(
            root.path().join("workers.toml"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("settings mode");
        let settings =
            crate::settings::Settings::read(&root.path().join("workers.toml")).expect("settings");
        assert_eq!(
            codex_login_program(&settings).expect("host program"),
            client
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::tests::{encoded, fixture_endpoint, source};
    use std::net::TcpListener;

    /// # Panics
    /// Panics if synthetic login changes a working file on failure or retains scratch.
    /// ´test:unit:codex-member-login-installs-only-validated-auth´
    #[test]
    #[allow(clippy::too_many_lines)]
    fn codex_member_login_installs_only_validated_auth() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let first = source(1_800_000_000, "first");
        private_codex_stage_at(root.path(), "amber", |stage| {
            assert!(private_codex_stage_at(root.path(), "amber", |_| Ok(())).is_err());
            fs::write(
                stage.join("auth.json"),
                serde_json::to_vec(&first).expect("source bytes"),
            )
            .expect("staged auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("staged mode");
            fs::write(stage.join("vendor.lock"), b"scratch").expect("vendor lock");
            fs::write(stage.join("notes"), b"scratch").expect("scratch");
            Ok(())
        })
        .expect("staged login");
        private_codex_install_at(root.path(), "amber", false).expect("first login");
        let member = root.path().join("lanes/codex/members/amber");
        let installed: Value =
            serde_json::from_slice(&fs::read(member.join("auth.json")).expect("installed auth"))
                .expect("installed JSON");
        assert_eq!(installed, first);
        assert!(!member.join("vendor.lock").exists());
        assert!(!member.join("notes").exists());
        assert_eq!(
            fs::read_dir(root.path().join("lanes/codex"))
                .expect("codex root")
                .count(),
            1
        );

        let old_digest = member_auth_digest(&first).expect("member digest");
        fs::write(
            member.join(".login-required"),
            json!({"schema":2,"auth_sha256":old_digest}).to_string(),
        )
        .expect("state marker");
        fs::set_permissions(
            member.join(".login-required"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("state mode");
        fs::write(
            member.join(".last-confirmed-renewal.json"),
            json!({"schema":2,"auth_sha256":old_digest,"confirmed_unix":1_800_000_000}).to_string(),
        )
        .expect("renewal marker");
        fs::set_permissions(
            member.join(".last-confirmed-renewal.json"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("renewal mode");
        fs::write(
            member.join(".renewal-uncertain.json"),
            json!({"schema":2,"auth_sha256":old_digest,"attempts":2}).to_string(),
        )
        .expect("uncertainty marker");
        fs::set_permissions(
            member.join(".renewal-uncertain.json"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("uncertainty mode");
        let next = source(1_801_000_000, "next");
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(
                stage.join("auth.json"),
                serde_json::to_vec(&next).expect("next bytes"),
            )
            .expect("next staged auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("next staged mode");
            Ok(())
        })
        .expect("next staged login");
        private_codex_install_at(root.path(), "amber", false).expect("next installed login");
        assert!(!member.join(".login-required").exists());
        assert!(!member.join(".last-confirmed-renewal.json").exists());
        assert!(!member.join(".renewal-uncertain.json").exists());

        let failed = private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(stage.join("auth.json"), b"{").expect("invalid auth");
            Ok(())
        });
        assert!(failed.is_err());
        assert_eq!(
            serde_json::from_slice::<Value>(
                &fs::read(member.join("auth.json")).expect("working auth")
            )
            .expect("working JSON"),
            next
        );
        assert!(
            private_codex_stage_at(root.path(), "amber", |_| Err(failure(
                "fixture-stop",
                "interrupted"
            )))
            .is_err()
        );
        assert_eq!(
            fs::read_dir(root.path().join("lanes/codex"))
                .expect("codex root")
                .count(),
            1
        );
    }

    /// # Panics
    /// Panics if an interrupted browser login cannot resume without opening the browser again.
    /// ´test:unit:codex-login-resumes-completed-private-stage´
    #[test]
    fn codex_login_resumes_completed_private_stage() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let document = source(1_801_000_000, "resumed");
        let stopped = std::panic::catch_unwind(|| {
            let _result = private_codex_stage_at(root.path(), "amber", |stage| {
                fs::write(
                    stage.join("auth.json"),
                    serde_json::to_vec(&document).expect("auth bytes"),
                )
                .expect("staged auth");
                fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                    .expect("auth mode");
                panic!("simulated terminal loss");
            });
        });
        assert!(stopped.is_err());
        private_codex_stage_at(root.path(), "amber", |_| {
            panic!("must reuse the private login")
        })
        .expect("resumed staged login");
        private_codex_install_at(root.path(), "amber", false).expect("installed resumed login");
        assert!(fs::read(root.path().join("lanes/codex/members/amber/auth.json")).is_ok());
    }

    /// # Panics
    /// Panics if a different account replaces the old sign-in without the owner's explicit flag.
    /// ´test:unit:codex-login-requires-account-change-authorization´
    #[test]
    fn codex_login_requires_account_change_authorization() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let first = source(1_800_000_000, "first");
        let mut second = source(1_801_000_000, "second");
        second["tokens"]["account_id"] = json!("other-account");
        for document in [&first, &second] {
            private_codex_stage_at(root.path(), "amber", |stage| {
                fs::write(
                    stage.join("auth.json"),
                    serde_json::to_vec(document).expect("auth bytes"),
                )
                .expect("staged auth");
                fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                    .expect("auth mode");
                Ok(())
            })
            .expect("staged login");
            if document == &first {
                private_codex_install_at(root.path(), "amber", false).expect("first installed");
            }
        }
        let refusal =
            private_codex_install_at(root.path(), "amber", false).expect_err("account differs");
        assert_eq!(refusal.kind, "codex-login-account");
        assert!(!refusal.detail.contains("other-account"));
        assert_eq!(
            serde_json::from_slice::<Value>(
                &fs::read(root.path().join("lanes/codex/members/amber/auth.json"))
                    .expect("old auth")
            )
            .expect("JSON"),
            first
        );
        assert!(!codex_login_stage(root.path(), "amber").exists());
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(
                stage.join("auth.json"),
                serde_json::to_vec(&second).expect("JSON"),
            )
            .expect("new browser sign-in");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            Ok(())
        })
        .expect("new stage");
        private_codex_install_at(root.path(), "amber", true).expect("authorized change");
    }

    /// # Panics
    /// Panics if a kept login overwrites a newer renewal or cannot be cleared for a new browser login.
    /// ´test:unit:codex-login-kept-copy-cannot-replace-newer-member´
    #[test]
    fn codex_login_kept_copy_cannot_replace_newer_member() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let old = source(1_800_000_000, "old");
        let new = source(1_801_000_000, "new");
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(
                stage.join("auth.json"),
                serde_json::to_vec(&old).expect("JSON"),
            )
            .expect("staged auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            Ok(())
        })
        .expect("stage");
        let member = root.path().join("lanes/codex/members/amber");
        fs::write(
            member.join("auth.json"),
            serde_json::to_vec(&new).expect("JSON"),
        )
        .expect("renewed auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let error = private_codex_install_at(root.path(), "amber", false).expect_err("older stage");
        assert_eq!(error.kind, "codex-login-stale");
        assert!(!codex_login_stage(root.path(), "amber").exists());
        assert!(!member.join(".login-required").exists());
        assert_eq!(
            fs::read(member.join("auth.json")).expect("member"),
            serde_json::to_vec(&new).expect("JSON")
        );
    }

    /// # Panics
    /// Panics if a browser sign-in staged before renewal replaces newer member access.
    /// ´test:unit:codex-login-install-refuses-staged-access-older-than-renewal´
    #[test]
    fn codex_login_install_refuses_staged_access_older_than_renewal() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let access_at = |label: &str, issue: u64| {
            let mut document = source(now + 7_200, label);
            document["tokens"]["access_token"] = json!(format!(
                "header.{}.signature",
                encoded(
                    json!({"iat":issue,"exp":now + 7_200})
                        .to_string()
                        .as_bytes()
                )
            ));
            document
        };
        let old = access_at("old", now - 3_600);
        let staged = access_at("staged", now - 30);
        let renewed = access_at("renewed", now);
        let member = codex_member_directory(root.path(), "amber").expect("member");
        fs::write(
            member.join("auth.json"),
            serde_json::to_vec(&old).expect("old JSON"),
        )
        .expect("old auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(
                stage.join("auth.json"),
                serde_json::to_vec(&staged).expect("staged JSON"),
            )
            .expect("staged auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("staged mode");
            Ok(())
        })
        .expect("browser sign-in staged");
        let report = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            "unused",
            now,
            true,
            |_, _, _| Ok(Source::parse(renewed.clone()).expect("renewed source")),
            |_| Ok(()),
        )
        .expect("renewal installed");
        assert_eq!(report["state"], "renewed");
        let error = private_codex_install_at(root.path(), "amber", false)
            .expect_err("older browser access must not replace renewal");
        assert_eq!(error.kind, "codex-login-stale");
        let installed: Value =
            serde_json::from_slice(&fs::read(member.join("auth.json")).expect("member auth"))
                .expect("installed JSON");
        assert_eq!(
            installed["tokens"]["access_token"],
            renewed["tokens"]["access_token"]
        );
    }

    /// # Panics
    /// Panics if a retained copy rewrites an already installed access token.
    /// ´test:unit:codex-login-installed-copy-only-cleans-up´
    #[test]
    fn codex_login_installed_copy_only_cleans_up() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let live = source(now + 3_600, "new");
        let mut copy = live.clone();
        copy["tokens"]["refresh_token"] = json!("older-spent-token");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        fs::write(
            member.join("auth.json"),
            serde_json::to_vec(&live).expect("JSON"),
        )
        .expect("live auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let mut old = live.clone();
        old["tokens"]["refresh_token"] = json!("older-token");
        fs::write(
            member.join("old-auth.json"),
            serde_json::to_vec(&old).expect("JSON"),
        )
        .expect("old auth");
        fs::set_permissions(
            member.join("old-auth.json"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("old mode");
        let old_digest = member_auth_digest(&old).expect("old digest");
        fs::remove_file(member.join("old-auth.json")).expect("remove old file");
        fs::write(
            member.join(".login-required"),
            json!({"schema":2,"auth_sha256":old_digest}).to_string(),
        )
        .expect("bound marker");
        fs::set_permissions(
            member.join(".login-required"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("marker mode");
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(
                stage.join("auth.json"),
                serde_json::to_vec(&copy).expect("JSON"),
            )
            .expect("kept copy");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            Ok(())
        })
        .expect("stage");
        private_codex_install_at(root.path(), "amber", false).expect("cleanup only");
        assert_eq!(
            fs::read(member.join("auth.json")).expect("live auth"),
            serde_json::to_vec(&live).expect("JSON")
        );
        assert!(!codex_login_stage(root.path(), "amber").exists());
        assert!(!member.join(".login-required").exists());
    }

    /// # Panics
    /// Panics if a refused renewal lets a kept copy of the dead access skip the browser.
    /// ´test:unit:codex-login-dead-installed-copy-opens-browser´
    #[test]
    fn codex_login_dead_installed_copy_opens_browser() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let live = source(now + 3_600, "old");
        fs::write(member.join("auth.json"), live.to_string()).expect("member auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(stage.join("auth.json"), live.to_string()).expect("kept auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("stage mode");
            Ok(())
        })
        .expect("kept stage");
        let refusal = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            "http://127.0.0.1:1/fixture",
            now,
            true,
            |_, _, _| Err(MemberRefreshFailure::LoginRequired),
            |_| Ok(()),
        )
        .expect("renewal refusal");
        assert_eq!(refusal["state"], "login-required");
        let fresh = source(now + 7_200, "new");
        let mut opened = false;
        private_codex_stage_at_with(root.path(), "amber", false, |stage| {
            opened = true;
            fs::write(stage.join("auth.json"), fresh.to_string()).expect("new browser auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            Ok(())
        })
        .expect("new browser stage");
        assert!(opened);
        private_codex_install_at(root.path(), "amber", false).expect("new login installs");
        assert_eq!(
            fs::read_to_string(member.join("auth.json")).expect("member auth"),
            fresh.to_string()
        );
        assert!(!member.join(".login-required").exists());
    }

    /// # Panics
    /// Panics if a refused renewal between staging and installation is declared ready.
    /// ´test:unit:codex-login-new-refusal-blocks-install´
    #[test]
    fn codex_login_new_refusal_blocks_install() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let live = source(now + 3_600, "same");
        fs::write(member.join("auth.json"), live.to_string()).expect("member auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(stage.join("auth.json"), live.to_string()).expect("kept auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("stage mode");
            Ok(())
        })
        .expect("stage");
        let digest = member_auth_digest(&live).expect("member digest");
        fs::write(
            member.join(".login-required"),
            json!({"schema":2,"auth_sha256":digest}).to_string(),
        )
        .expect("refusal marker");
        fs::set_permissions(
            member.join(".login-required"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("marker mode");
        let error = private_codex_install_at(root.path(), "amber", false)
            .expect_err("new refusal blocks installed copy");
        assert_eq!(error.kind, "codex-login-stale");
        assert!(!codex_login_stage(root.path(), "amber").exists());
        assert!(member.join(".login-required").exists());
    }

    /// # Panics
    /// Panics if explicit restart, an older copy or an aged copy skips a new browser login.
    /// ´test:unit:codex-login-kept-copy-discard-cases´
    #[test]
    fn codex_login_kept_copy_discard_cases() {
        let now = now_seconds().expect("fixture clock");
        for (case, issue, current_issue, start_over, same_current) in [
            ("start-over", now - 60, None, true, false),
            ("older", now - 3_600, Some(now - 60), false, false),
            ("aged", now - 86_400, None, false, false),
            ("same-aged", now - 86_400, None, false, true),
        ] {
            let root = tempfile::tempdir().expect("private home");
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
                .expect("private mode");
            let member = codex_member_directory(root.path(), "amber").expect("member");
            let mut kept = source(now + 7_200, "old");
            kept["tokens"]["access_token"] = json!(format!(
                "header.{}.signature",
                encoded(json!({"iat":issue,"exp":now+7_200}).to_string().as_bytes())
            ));
            private_codex_stage_at(root.path(), "amber", |stage| {
                fs::write(stage.join("auth.json"), kept.to_string()).expect("kept auth");
                fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                    .expect("stage mode");
                Ok(())
            })
            .expect("kept stage");
            if same_current {
                fs::write(member.join("auth.json"), kept.to_string()).expect("same old auth");
                fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
                    .expect("auth mode");
            } else if let Some(current_issue) = current_issue {
                let mut current = source(now + 7_200, "new");
                current["tokens"]["access_token"] = json!(format!(
                    "header.{}.signature",
                    encoded(
                        json!({"iat":current_issue,"exp":now+7_200})
                            .to_string()
                            .as_bytes()
                    )
                ));
                fs::write(member.join("auth.json"), current.to_string()).expect("current auth");
                fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
                    .expect("auth mode");
            }
            let mut reopened = false;
            private_codex_stage_at_with(root.path(), "amber", start_over, |stage| {
                reopened = true;
                assert!(!stage.join("auth.json").exists(), "{case}");
                fs::write(
                    stage.join("auth.json"),
                    source(now + 7_200, "fresh").to_string(),
                )
                .expect("new auth");
                fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                    .expect("auth mode");
                Ok(())
            })
            .expect("new browser stage");
            assert!(reopened, "{case}");
        }
    }

    /// # Panics
    /// Panics if a safely held but unreadable member file prevents its replacement.
    /// ´test:unit:codex-login-replaces-damaged-member-file´
    #[test]
    fn codex_login_replaces_damaged_member_file() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        fs::write(member.join("auth.json"), b"damaged JSON").expect("damaged member");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let fresh = source(now + 7_200, "fresh");
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(stage.join("auth.json"), fresh.to_string()).expect("new auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("stage mode");
            Ok(())
        })
        .expect("browser stage");
        private_codex_install_at(root.path(), "amber", false).expect("replace damaged member");
        assert_eq!(
            fs::read_to_string(member.join("auth.json")).expect("replaced auth"),
            fresh.to_string()
        );
    }

    /// # Panics
    /// Panics if unreadable custody or unrecognized credentials are mistaken for an empty member.
    /// ´test:unit:codex-login-does-not-ignore-uncompared-member´
    #[test]
    fn codex_login_does_not_ignore_uncompared_member() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut unknown = source(now_seconds().expect("fixture clock") + 3_600, "present");
        unknown["auth_mode"] = json!("future-mode");
        fs::write(member.join("auth.json"), unknown.to_string()).expect("member auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let dir = open_dir(&member, owner_identity().0, owner_identity().0, 0o700)
            .expect("member directory");
        let error = member_login_presence(&dir)
            .err()
            .expect("uncompared account refused");
        assert_eq!(error.kind, "codex-login-account");
        assert!(error.detail.contains("cannot be compared"));
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o644))
            .expect("unsafe mode");
        let error = member_login_presence(&dir)
            .err()
            .expect("unsafe read refused");
        assert_eq!(error.kind, "codex-member-auth");
    }

    /// # Panics
    /// Panics if a non-refusal install exit is reported as a known refusal.
    /// ´test:unit:codex-login-entry-install-outcomes´
    #[test]
    fn codex_login_entry_install_outcomes() {
        let root = tempfile::tempdir().expect("private executables");
        let driver = root.path().join("driver");
        let client = root.path().join("client");
        for path in [&driver, &client] {
            crate::fixture_exec::write_executable(path, b"#!/bin/sh\nexit 0\n")
                .expect("owned executable");
        }
        for (index, (body, status, kind, expected)) in [
            (
                b"#!/bin/sh\nexit 2\n".as_slice(),
                2,
                "codex-login-entry",
                "install entry gave no reason",
            ),
            (
                b"#!/bin/sh\nexit 3\n".as_slice(),
                3,
                "codex-login-uncertain",
                "The sign-in may already be installed. Run the command again.",
            ),
            (
                b"#!/bin/sh\nexit 7\n".as_slice(),
                3,
                "codex-login-uncertain",
                "The sign-in may already be installed. Run the command again.",
            ),
            (
                b"#!/bin/sh\necho 'member directory sync failed' >&2\nexit 3\n".as_slice(),
                3,
                "codex-login-uncertain",
                "The sign-in may already be installed. Run the command again.\nmember directory sync failed",
            ),
            (
                b"#!/bin/sh\nkill -TERM $$\n".as_slice(),
                3,
                "codex-login-uncertain",
                "The sign-in may already be installed. Run the command again.",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let entry = root.path().join(format!("entry-{index}"));
            crate::fixture_exec::write_executable(&entry, body).expect("owned entry");
            let error =
                codex_login_entry_call(&entry, &driver, &client, "keeper", "amber", "install")
                    .expect_err("failed install");
            assert_eq!((error.status, error.kind), (status, kind));
            assert_eq!(error.detail, expected);
        }
        let entry = root.path().join("entry-cleared");
        crate::fixture_exec::write_executable(
            &entry,
            b"#!/bin/sh\necho 'staged login cleared; rerun this command to open the browser' >&2\nexit 2\n",
        )
        .expect("owned entry");
        let error = codex_login_entry_call(&entry, &driver, &client, "keeper", "amber", "install")
            .expect_err("stage cleared");
        assert_eq!(
            error.detail,
            "staged login cleared; rerun this command to open the browser"
        );
        let absent = root.path().join("entry-absent");
        let error = codex_login_entry_call(&absent, &driver, &client, "keeper", "amber", "install")
            .expect_err("entry disappeared");
        assert_eq!(error.status, 3);
        assert_eq!(
            error.detail,
            "The entry did not start; no installation was attempted. Run the command again."
        );
    }

    /// # Panics
    /// Panics if a small vendor clock lead invalidates a new login.
    /// ´test:unit:codex-login-tolerates-token-clock-lead´
    #[test]
    fn codex_login_tolerates_token_clock_lead() {
        let now = 1_800_000_000;
        assert!(codex_login_issue_is_recent(now + 300, now));
        assert!(!codex_login_issue_is_recent(now + 301, now));
        assert!(codex_login_issue_is_recent(now - 86_399, now));
        assert!(!codex_login_issue_is_recent(now - 86_400, now));
        assert_eq!(
            codex_login_member_time_line("amber", Some(0)),
            "amber: present sign-in issued at 1970-01-01T00:00:00Z"
        );
        assert_eq!(
            codex_login_member_time_line("amber", None),
            "amber has no sign-in yet"
        );
    }

    /// # Panics
    /// Panics if renewal timing loses the midpoint or rejects a small clock lead.
    /// ´test:unit:codex-member-renewal-midpoint-and-clock´
    #[test]
    fn codex_member_renewal_midpoint_and_clock() {
        let now = 1_800_000_000;
        let access = |issue, expires| {
            format!(
                "header.{}.signature",
                encoded(json!({"iat":issue,"exp":expires}).to_string().as_bytes())
            )
        };
        assert!(
            !member_refresh_due(&access(now - 50, now + 50), now - 1, false)
                .expect("before midpoint")
        );
        assert!(member_refresh_due(&access(now - 50, now + 50), now, false).expect("at midpoint"));
        assert!(
            member_refresh_due(&access(now - 50, now + 50), now - 1, true)
                .expect("forced early renewal")
        );
        assert!(
            !member_refresh_due(&access(now + 300, now + 900), now, false)
                .expect("small clock lead")
        );
        assert!(member_refresh_due(&access(now + 301, now + 900), now, false).is_err());
        assert!(member_refresh_due(&access(now, now), now, false).is_err());
        assert!(
            member_refresh_due(&access(now - 604_800, now - 10), now, false).expect("week asleep")
        );
    }

    /// A bad host clock is refused before a reservation or vendor request exists.
    ///
    /// # Panics
    /// Panics if renewal sends a token despite an inconsistent preflight clock.
    /// ´test:unit:codex-member-clock-preflight-before-request´
    #[test]
    fn codex_member_clock_preflight_before_request() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut old = source(now + 3_600, "old");
        old["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now+301,"exp":now+3_600})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), old.to_string()).expect("auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let error = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            "http://127.0.0.1:1/fixture",
            now,
            true,
            |_, _, _| panic!("the vendor cannot see this token"),
            |_| Ok(()),
        )
        .expect_err("bad preflight clock");
        assert_eq!(error.kind, "codex-member-time");
        assert!(!member.join(MEMBER_RENEWAL_PENDING).exists());
    }

    /// A failed room preparation leaves no obstacle for the next daily run.
    ///
    /// # Panics
    /// Panics if a pre-request failure retains an unused private room.
    /// ´test:unit:codex-member-reservation-failure-cleans-room´
    #[test]
    fn codex_member_reservation_failure_cleans_room() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut old = source(now + 3_600, "old");
        old["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now-3_600,"exp":now+3_600})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), old.to_string()).expect("auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let error = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            "http://127.0.0.1:1/fixture",
            now,
            false,
            |_, _, _| panic!("a failed room sends no request"),
            |point| {
                if point == "after-room-file-sync" {
                    Err(failure(
                        "codex-renewal-write",
                        "synthetic preflight failure",
                    ))
                } else {
                    Ok(())
                }
            },
        )
        .expect_err("preflight refused");
        assert_eq!(error.kind, "codex-renewal-write");
        assert!(!member.join(MEMBER_RENEWAL_PENDING).exists());
    }

    /// A marker for the same sign-in survives replacement of the containing file.
    ///
    /// # Panics
    /// Panics if a replacement file loses its matching private state marker.
    /// ´test:unit:codex-member-marker-content-binding´
    #[test]
    fn codex_member_marker_content_binding() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let auth = source(1_800_000_000, "same");
        fs::write(member.join("auth.json"), auth.to_string()).expect("auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let digest = member_auth_digest(&auth).expect("digest");
        fs::write(
            member.join(".login-required"),
            json!({"schema":2,"auth_sha256":digest}).to_string(),
        )
        .expect("marker");
        fs::set_permissions(
            member.join(".login-required"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("marker mode");
        fs::remove_file(member.join("auth.json")).expect("old auth removed");
        fs::write(member.join("auth.json"), auth.to_string()).expect("same auth replaced");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("replacement mode");
        let dir = open_dir(&member, owner_identity().0, owner_identity().0, 0o700)
            .expect("member directory");
        assert!(
            member_marker(&dir, ".login-required", &auth)
                .expect("marker")
                .is_some()
        );
    }

    /// # Panics
    /// Panics if an unclear vendor answer is made into a permanent sign-in refusal.
    /// ´test:unit:codex-member-refresh-refusal-names´
    #[test]
    fn codex_member_refresh_refusal_names() {
        assert!(safe_refresh_error_name(&"a".repeat(40)).is_some());
        assert!(safe_refresh_error_name(&"a".repeat(41)).is_none());
        for code in [6, 7, 35] {
            assert!(member_refresh_request_not_sent(Some(code)));
        }
        for code in [28, 56, 22, 60] {
            assert!(!member_refresh_request_not_sent(Some(code)));
        }
        for code in [
            "refresh_token_expired",
            "refresh_token_reused",
            "refresh_token_invalidated",
        ] {
            let body = json!({"error":code}).to_string();
            assert_eq!(
                member_refresh_response(401, body.as_bytes()),
                Err(MemberRefreshFailure::LoginRequired)
            );
        }
        assert_eq!(
            member_refresh_response(400, br#"{"error":"INVALID_GRANT"}"#),
            Err(MemberRefreshFailure::LoginRequired)
        );
        assert_eq!(
            member_refresh_response(401, br#"{"code":"refresh_token_expired"}"#),
            Err(MemberRefreshFailure::LoginRequired)
        );
        assert_eq!(
            member_refresh_response(401, br#"{"error":"other","code":"refresh_token_expired"}"#),
            Err(MemberRefreshFailure::UncertainNamed(
                Some(401),
                "other".to_owned()
            ))
        );
        for (status, body, name) in [
            (
                401,
                br#"{"error":"access_denied"}"#.as_slice(),
                Some("access_denied"),
            ),
            (
                429,
                br#"{"error":"slow_down"}"#.as_slice(),
                Some("slow_down"),
            ),
            (
                500,
                br#"{"error":"server_error"}"#.as_slice(),
                Some("server_error"),
            ),
            (400, br#"{"error":"other"}"#.as_slice(), Some("other")),
            (401, b"not json".as_slice(), None),
            (401, br#"{"code":"Bad-Unsafe-Name"}"#.as_slice(), None),
        ] {
            assert_eq!(
                member_refresh_response(status, body),
                Err(
                    name.map_or(MemberRefreshFailure::Uncertain(Some(status)), |name| {
                        MemberRefreshFailure::UncertainNamed(Some(status), name.to_owned())
                    })
                )
            );
        }
    }

    /// # Panics
    /// Panics if a stopped renewal leaves a torn file or a marker naming the wrong file.
    /// ´test:unit:codex-member-renewal-write-end-table´
    #[test]
    #[allow(clippy::too_many_lines)]
    fn codex_member_renewal_write_end_table() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let now = now_seconds().expect("fixture clock");
        for (stop, refused, new_file, pending_new, login_marker, confirmed) in [
            ("before-login-required", true, false, false, false, false),
            ("after-login-required", true, false, false, true, false),
            ("after-room-file-sync", false, false, false, false, false),
            ("after-room-dir-sync", false, false, false, false, false),
            ("before-auth", false, false, false, false, false),
            ("after-answer-file-sync", false, false, true, false, false),
            ("after-pending", false, false, true, false, false),
            ("after-auth-dir-sync", false, true, false, false, false),
            ("after-auth", false, true, false, false, false),
            ("before-confirmation", false, true, false, false, false),
            ("after-confirmation", false, true, false, false, true),
        ] {
            let root = tempfile::tempdir().expect("private home");
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
                .expect("private mode");
            let member = codex_member_directory(root.path(), "amber").expect("member");
            let mut old = source(now + 3_600, "old");
            old["tokens"]["access_token"] = json!(format!(
                "header.{}.signature",
                encoded(
                    json!({"iat":now-3_600,"exp":now+3_600})
                        .to_string()
                        .as_bytes()
                )
            ));
            let mut new = source(now + 7_200, "new");
            new["tokens"]["access_token"] = json!(format!(
                "header.{}.signature",
                encoded(json!({"iat":now+30,"exp":now+7_200}).to_string().as_bytes())
            ));
            fs::write(member.join("auth.json"), old.to_string()).expect("old auth");
            fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            let stopped = catch_unwind(AssertUnwindSafe(|| {
                let _result = private_codex_member_renew_at_with(
                    root.path(),
                    "amber",
                    "http://127.0.0.1:1/fixture",
                    now,
                    false,
                    |_, _, _| {
                        if refused {
                            Err(MemberRefreshFailure::LoginRequired)
                        } else {
                            Source::parse(new.clone())
                                .map_err(|_| MemberRefreshFailure::Uncertain(None))
                        }
                    },
                    |point| {
                        assert_ne!(point, stop, "simulated stop at {point}");
                        Ok(())
                    },
                );
            }));
            assert!(stopped.is_err(), "{stop}");
            let (observed, _) =
                read_owner_document(&member, "auth.json").expect("whole member file");
            if new_file {
                assert_eq!(observed["tokens"], new["tokens"], "{stop}");
            } else {
                assert_eq!(observed, old, "{stop}");
            }
            let dir = open_dir(&member, owner_identity().0, owner_identity().0, 0o700)
                .expect("member directory");
            assert_eq!(
                member_marker(&dir, ".login-required", &observed)
                    .expect("bound refusal")
                    .is_some(),
                login_marker,
                "{stop}"
            );
            assert_eq!(
                member_marker(&dir, ".last-confirmed-renewal.json", &observed)
                    .expect("bound confirmation")
                    .is_some(),
                confirmed,
                "{stop}"
            );
            if login_marker || new_file || pending_new {
                let retry = private_codex_member_renew_at_with(
                    root.path(),
                    "amber",
                    "http://127.0.0.1:1/fixture",
                    now,
                    false,
                    |_, _, _| panic!("a settled file must not spend another token"),
                    |_| Ok(()),
                )
                .expect("settled retry");
                assert_eq!(
                    retry["state"],
                    if login_marker {
                        "login-required"
                    } else if pending_new {
                        "renewed"
                    } else {
                        "unchanged"
                    },
                    "{stop}"
                );
                assert_eq!(
                    retry["last_confirmed_unix"],
                    json!(confirmed.then_some(now)),
                    "{stop}"
                );
            }
        }
    }

    /// # Panics
    /// Panics if an old confirmation describes access installed just before a stop.
    /// ´test:unit:codex-member-old-confirmation-is-unknown-after-replace´
    #[test]
    fn codex_member_old_confirmation_is_unknown_after_replace() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut old = source(now + 3_600, "old");
        old["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now-3_600,"exp":now+3_600})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), old.to_string()).expect("member auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let old_digest = member_auth_digest(&old).expect("old digest");
        fs::write(
            member.join(".last-confirmed-renewal.json"),
            json!({"schema":2,"auth_sha256":old_digest,"confirmed_unix":now-60}).to_string(),
        )
        .expect("old confirmation");
        fs::set_permissions(
            member.join(".last-confirmed-renewal.json"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("marker mode");
        let mut new = source(now + 7_200, "new");
        new["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(json!({"iat":now+30,"exp":now+7_200}).to_string().as_bytes())
        ));
        let stopped = catch_unwind(AssertUnwindSafe(|| {
            let _result = private_codex_member_renew_at_with(
                root.path(),
                "amber",
                "http://127.0.0.1:1/fixture",
                now,
                false,
                |_, _, _| Source::parse(new).map_err(|_| MemberRefreshFailure::Uncertain(None)),
                |point| {
                    assert_ne!(point, "after-auth", "simulated stop");
                    Ok(())
                },
            );
        }));
        assert!(stopped.is_err());
        let retry = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            "http://127.0.0.1:1/fixture",
            now,
            false,
            |_, _, _| panic!("new access is not due"),
            |_| Ok(()),
        )
        .expect("retry reads replaced file");
        assert_eq!(retry["state"], "unchanged");
        assert_eq!(retry["last_confirmed_unix"], Value::Null);
    }

    /// # Panics
    /// Panics if a retry leaves a stopped atomic write beside the member file.
    /// ´test:unit:codex-member-renewal-clears-stale-temporaries´
    #[test]
    fn codex_member_renewal_clears_stale_temporaries() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut current = source(now + 7_200, "old");
        current["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now-3_600,"exp":now+7_200})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), current.to_string()).expect("member auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        for name in [
            "..login-required-1-2.tmp",
            "..last-confirmed-renewal.json-1-2.tmp",
        ] {
            fs::write(member.join(name), b"incomplete").expect("stale temporary");
            fs::set_permissions(member.join(name), fs::Permissions::from_mode(0o600))
                .expect("temporary mode");
        }
        fs::write(member.join("notes"), b"other file").expect("unrelated file");
        let report = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            "http://127.0.0.1:1/fixture",
            now,
            false,
            |_, _, _| panic!("access is not due"),
            |_| Ok(()),
        )
        .expect("retry cleanup");
        assert_eq!(report["state"], "unchanged");
        for name in [
            "..login-required-1-2.tmp",
            "..last-confirmed-renewal.json-1-2.tmp",
        ] {
            assert!(!member.join(name).exists(), "{name}");
        }
        assert!(member.join("notes").exists());
    }

    /// A complete auth sibling from an interrupted old write is taken before cleanup.
    ///
    /// # Panics
    /// Panics if retry deletes a newer whole sign-in or sends another request.
    /// ´test:unit:codex-member-renewal-recovers-legacy-auth-sibling´
    #[test]
    fn codex_member_renewal_recovers_legacy_auth_sibling() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut old = source(now + 3_600, "old");
        old["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now-3_600,"exp":now+3_600})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), old.to_string()).expect("old auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let mut new = source(now + 7_200, "new");
        new["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(json!({"iat":now+30,"exp":now+7_200}).to_string().as_bytes())
        ));
        fs::write(member.join(".auth.json-1-2.tmp"), new.to_string()).expect("saved answer");
        fs::set_permissions(
            member.join(".auth.json-1-2.tmp"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("answer mode");
        let dir = open_dir(&member, owner_identity().0, owner_identity().0, 0o700)
            .expect("member directory");
        drop(reserve_member_renewal(&dir, &|_| Ok(())).expect("older empty room"));
        let report = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            "http://127.0.0.1:1/fixture",
            now,
            false,
            |_, _, _| panic!("a saved answer needs no request"),
            |_| Ok(()),
        )
        .expect("saved answer recovered");
        assert_eq!(report["state"], "renewed");
        assert_eq!(report["confirmation"], "unknown");
        assert_eq!(
            read_owner_document(&member, "auth.json")
                .expect("new auth")
                .0,
            new
        );
        assert!(!member.join(".auth.json-1-2.tmp").exists());
    }

    /// # Panics
    /// Panics if an unclear answer changes a member or an uninvolved loop.
    /// ´test:unit:codex-member-uncertain-renewal-keeps-files´
    #[test]
    fn codex_member_uncertain_renewal_keeps_files() {
        let now = now_seconds().expect("fixture clock");
        for (outcome, state, status) in [
            (MemberRefreshFailure::NoNetwork, "no-network", None),
            (
                MemberRefreshFailure::Uncertain(None),
                "renewal-uncertain",
                None,
            ),
            (
                MemberRefreshFailure::Uncertain(Some(429)),
                "renewal-uncertain",
                Some(429),
            ),
            (
                MemberRefreshFailure::Uncertain(Some(500)),
                "renewal-uncertain",
                Some(500),
            ),
        ] {
            let root = tempfile::tempdir().expect("private home");
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
                .expect("private mode");
            let member = codex_member_directory(root.path(), "amber").expect("member");
            let mut old = source(now + 3_600, "old");
            old["tokens"]["access_token"] = json!(format!(
                "header.{}.signature",
                encoded(
                    json!({"iat":now-3_600,"exp":now+3_600})
                        .to_string()
                        .as_bytes()
                )
            ));
            let bytes = old.to_string();
            fs::write(member.join("auth.json"), &bytes).expect("member auth");
            fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            let report = private_codex_member_renew_at_with(
                root.path(),
                "amber",
                "http://127.0.0.1:1/fixture",
                now,
                false,
                |_, _, _| Err(outcome),
                |_| Ok(()),
            )
            .expect("unclear vendor outcome is reported");
            assert_eq!(report["state"], state);
            assert_eq!(report["http_status"], json!(status));
            assert_eq!(
                fs::read_to_string(member.join("auth.json")).expect("auth"),
                bytes
            );
            assert!(!member.join(".login-required").exists());
            assert!(!member.join(".last-confirmed-renewal.json").exists());
            assert!(!root.path().join("lanes/codex/members/blue").exists());
            assert!(!root.path().join(".config/loops/beta/lanes/codex").exists());
        }
    }

    /// Repeated unclear answers turn into named, dated login advice before access ends.
    ///
    /// # Panics
    /// Panics if uncertain attempts do not accumulate on the same private token.
    /// ´test:unit:codex-member-uncertain-renewal-advises-before-expiry´
    #[test]
    fn codex_member_uncertain_renewal_advises_before_expiry() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut old = source(now + 5 * 86_400, "old");
        old["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now-5*86_400,"exp":now+5*86_400})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), old.to_string()).expect("auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        for attempt in 1..=3 {
            let report = private_codex_member_renew_at_with(
                root.path(),
                "amber",
                "http://127.0.0.1:1/fixture",
                now,
                false,
                |_, _, _| Err(MemberRefreshFailure::Uncertain(Some(429))),
                |_| Ok(()),
            )
            .expect("uncertainty recorded");
            assert_eq!(report["attempts"], attempt);
            assert_eq!(report["first_try_unix"], now);
            assert_eq!(report["http_status"], 429);
            if attempt == 3 {
                let cutoff = codex_login_issue_utc(now + 4 * 86_400);
                assert!(
                    report["advice"]
                        .as_str()
                        .is_some_and(|text| text.contains("amber")
                            && text.contains(&format!("Sign in before {cutoff}")))
                );
            } else {
                assert!(report["advice"].is_null());
            }
        }
        let dir = open_dir(&member, owner_identity().0, owner_identity().0, 0o700)
            .expect("member directory");
        let marker = member_marker(&dir, ".renewal-uncertain.json", &old)
            .expect("bound record")
            .expect("record present");
        assert_eq!(marker["attempts"], 3);
        assert!(!marker.to_string().contains("old"));
    }

    /// # Panics
    /// Panics if an unsent request hides the actual start cutoff in the last three days.
    /// ´test:unit:codex-member-no-network-advises-at-start-cutoff´
    #[test]
    fn codex_member_no_network_advises_at_start_cutoff() {
        let now = now_seconds().expect("fixture clock");
        for (extra, warned) in [(0, true), (1, false)] {
            let root = tempfile::tempdir().expect("private home");
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
                .expect("private mode");
            let member = codex_member_directory(root.path(), "amber").expect("member");
            let expiry = now + 4 * 86_400 + extra;
            let mut auth = source(expiry, "old");
            auth["tokens"]["access_token"] = json!(format!(
                "header.{}.signature",
                encoded(
                    json!({"iat":now-4*86_400,"exp":expiry})
                        .to_string()
                        .as_bytes()
                )
            ));
            fs::write(member.join("auth.json"), auth.to_string()).expect("auth");
            fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            let report = private_codex_member_renew_at_with(
                root.path(),
                "amber",
                "http://127.0.0.1:1/fixture",
                now,
                false,
                |_, _, _| Err(MemberRefreshFailure::NoNetwork),
                |_| Ok(()),
            )
            .expect("unsent outcome");
            assert_eq!(report["starts_end_unix"], expiry - 86_400);
            assert_eq!(report["advice"].is_string(), warned);
            if warned {
                assert!(
                    report["advice"]
                        .as_str()
                        .is_some_and(|text| text.contains(&codex_login_issue_utc(expiry - 86_400)))
                );
            }
        }
    }

    /// # Panics
    /// Panics if a superseded or retained answer prevents the next due request.
    /// ´test:unit:codex-member-saved-answer-allows-next-request´
    #[test]
    fn codex_member_saved_answer_allows_next_request() {
        let now = now_seconds().expect("fixture clock");
        for (name, bytes, retained) in [
            (MEMBER_RENEWAL_PENDING, Some("same"), false),
            (".auth.json-old.tmp", Some("same"), false),
            (".auth.json-damaged.tmp", None, true),
            (MEMBER_RENEWAL_QUARANTINE, None, true),
        ] {
            let root = tempfile::tempdir().expect("private home");
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
                .expect("private mode");
            let member = codex_member_directory(root.path(), "amber").expect("member");
            let old = source(now + 3_600, "old");
            fs::write(member.join("auth.json"), old.to_string()).expect("auth");
            fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            fs::write(
                member.join(name),
                bytes.map_or_else(|| "{".to_owned(), |_| old.to_string()),
            )
            .expect("saved answer");
            fs::set_permissions(member.join(name), fs::Permissions::from_mode(0o600))
                .expect("answer mode");
            let mut called = false;
            let report = private_codex_member_renew_at_with(
                root.path(),
                "amber",
                "http://127.0.0.1:1/fixture",
                now,
                true,
                |_, _, _| {
                    called = true;
                    Err(MemberRefreshFailure::NoNetwork)
                },
                |_| Ok(()),
            )
            .expect("later request proceeds");
            assert!(called, "{name}");
            assert_eq!(report["state"], "no-network", "{name}");
            assert_eq!(member.join(name).exists(), retained, "{name}");
            assert_eq!(
                report["saved_answer_advice"].is_string(),
                retained,
                "{name}"
            );
        }
    }

    /// # Panics
    /// Panics if recovery discards a replacement renewal token with unchanged access.
    /// ´test:unit:codex-member-recovers-equal-access-new-renewal-token´
    #[test]
    fn codex_member_recovers_equal_access_new_renewal_token() {
        let now = now_seconds().expect("fixture clock");
        for saved_name in [MEMBER_RENEWAL_PENDING, ".auth.json-answer.tmp"] {
            let root = tempfile::tempdir().expect("private home");
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
                .expect("private mode");
            let member = codex_member_directory(root.path(), "amber").expect("member");
            let old = source(now + 86_400, "old");
            let mut answer = old.clone();
            answer["tokens"]["refresh_token"] = json!("synthetic-replacement-token");
            for (name, value) in [("auth.json", &old), (saved_name, &answer)] {
                fs::write(member.join(name), value.to_string()).expect("member file");
                fs::set_permissions(member.join(name), fs::Permissions::from_mode(0o600))
                    .expect("member mode");
            }
            let report = private_codex_member_renew_at_with(
                root.path(),
                "amber",
                "http://127.0.0.1:1/fixture",
                now,
                false,
                |_, _, _| panic!("recovery must not make another request"),
                |_| Ok(()),
            )
            .expect("recover replacement token");
            assert_eq!(report["state"], "renewed");
            assert_eq!(
                fs::read_to_string(member.join("auth.json")).expect("installed member"),
                answer.to_string()
            );
            assert!(!member.join(saved_name).exists());
        }
    }

    /// # Panics
    /// Panics if an inconsistent answer replaces the member or a slow host clock discards it.
    /// ´test:unit:codex-member-invalid-rotation-stays-old´
    #[test]
    fn codex_member_invalid_rotation_stays_old() {
        let now = now_seconds().expect("fixture clock");
        for defect in ["account", "future-issue", "reversed-time"] {
            let root = tempfile::tempdir().expect("private home");
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
                .expect("private mode");
            let member = codex_member_directory(root.path(), "amber").expect("member");
            let mut old = source(now + 3_600, "old");
            old["tokens"]["access_token"] = json!(format!(
                "header.{}.signature",
                encoded(
                    json!({"iat":now-3_600,"exp":now+3_600})
                        .to_string()
                        .as_bytes()
                )
            ));
            let bytes = old.to_string();
            fs::write(member.join("auth.json"), &bytes).expect("member auth");
            fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            let mut next = source(now + 7_200, "new");
            let (issue, expiry) = match defect {
                "future-issue" => (now + 3_600, now + 7_200),
                "reversed-time" => (now + 30, now + 29),
                _ => (now + 30, now + 7_200),
            };
            next["tokens"]["access_token"] = json!(format!(
                "header.{}.signature",
                encoded(json!({"iat":issue,"exp":expiry}).to_string().as_bytes())
            ));
            if defect == "account" {
                next["tokens"]["account_id"] = json!("other-account");
            }
            let report = private_codex_member_renew_at_with(
                root.path(),
                "amber",
                "http://127.0.0.1:1/fixture",
                now,
                false,
                |_, _, _| Source::parse(next).map_err(|_| MemberRefreshFailure::Uncertain(None)),
                |_| Ok(()),
            )
            .expect("inconsistent response is reported");
            if defect == "future-issue" {
                assert_eq!(report["state"], "renewed", "{defect}");
                assert_ne!(
                    fs::read_to_string(member.join("auth.json")).expect("new auth"),
                    bytes
                );
                assert!(!member.join(MEMBER_RENEWAL_QUARANTINE).exists());
            } else {
                assert_eq!(report["state"], "renewal-uncertain", "{defect}");
                assert_eq!(
                    fs::read_to_string(member.join("auth.json")).expect("old auth"),
                    bytes
                );
                let saved = report["private_file"].as_str().expect("saved answer name");
                assert!(member.join(saved).exists());
                assert!(
                    report["advice"]
                        .as_str()
                        .is_some_and(|text| text.contains("sign in before"))
                );
            }
        }
    }

    /// # Panics
    /// Panics if a good answer that cannot be stored looks like a pre-request refusal.
    /// ´test:unit:codex-member-answer-write-failure-needs-login-advice´
    #[test]
    fn codex_member_answer_write_failure_needs_login_advice() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let old = source(now + 3_600, "old");
        fs::write(member.join("auth.json"), old.to_string()).expect("member auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let mut next = source(now + 7_200, "new");
        next["future_vendor_field"] =
            json!("x".repeat(usize::try_from(MAX_AUTH_BYTES).expect("bounded auth bytes")));
        let error = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            "http://127.0.0.1:1/fixture",
            now,
            true,
            |_, _, _| Source::parse(next).map_err(|_| MemberRefreshFailure::Uncertain(None)),
            |_| Ok(()),
        )
        .expect_err("oversized answer cannot be saved");
        assert_eq!(error.status, 3);
        assert!(error.detail.contains("new sign-in could not be saved"));
        assert!(error.detail.contains("login may be needed"));
        assert_eq!(
            fs::read_to_string(member.join("auth.json")).expect("old auth"),
            old.to_string()
        );
    }

    /// # Panics
    /// Panics if two due calls spend the same renewal token twice.
    /// ´test:unit:codex-member-concurrent-due-calls-renew-once´
    #[test]
    fn codex_member_concurrent_due_calls_renew_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut old = source(now + 3_600, "old");
        old["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now-3_600,"exp":now+3_600})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), old.to_string()).expect("member auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let mut new = source(now + 7_200, "new");
        new["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(json!({"iat":now+30,"exp":now+7_200}).to_string().as_bytes())
        ));
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let path = root.path().to_path_buf();
        let first_calls = std::sync::Arc::clone(&calls);
        let first = std::thread::spawn(move || {
            private_codex_member_renew_at_with(
                &path,
                "amber",
                "http://127.0.0.1:1/fixture",
                now,
                false,
                |_, _, _| {
                    first_calls.fetch_add(1, Ordering::SeqCst);
                    entered_tx.send(()).expect("first request entered");
                    release_rx.recv().expect("first request released");
                    Source::parse(new).map_err(|_| MemberRefreshFailure::Uncertain(None))
                },
                |_| Ok(()),
            )
        });
        entered_rx
            .recv()
            .expect("first request held under member lock");
        let path = root.path().to_path_buf();
        let second_calls = std::sync::Arc::clone(&calls);
        let second = std::thread::spawn(move || {
            private_codex_member_renew_at_with(
                &path,
                "amber",
                "http://127.0.0.1:1/fixture",
                now,
                false,
                |_, _, _| {
                    second_calls.fetch_add(1, Ordering::SeqCst);
                    Err(MemberRefreshFailure::Uncertain(None))
                },
                |_| Ok(()),
            )
        });
        release_tx.send(()).expect("first request released");
        assert_eq!(
            first.join().expect("first call").expect("first report")["state"],
            "renewed"
        );
        assert_eq!(
            second.join().expect("second call").expect("second report")["state"],
            "unchanged"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// # Panics
    /// Panics if the fake vendor response loses an unknown field or discards renewed access.
    /// ´test:unit:codex-member-refresh-exchange-keeps-unknown-fields´
    #[test]
    fn codex_member_refresh_exchange_keeps_unknown_fields() {
        let now = now_seconds().expect("fixture clock");
        let mut document = source(now + 3_600, "old");
        document["tokens"]["oauth_provenance"] = json!({"fixture":"kept"});
        let old = Source::parse(document.clone()).expect("member source");
        let access = format!(
            "header.{}.signature",
            encoded(json!({"iat":now+30,"exp":now+7_200}).to_string().as_bytes())
        );
        let (endpoint, server) = fixture_endpoint("200 OK", json!({"access_token":access}));
        let kept =
            member_refresh_request(&old, &endpoint, now).expect("new access, old renewal token");
        assert_eq!(
            kept.document["tokens"]["refresh_token"],
            old.document["tokens"]["refresh_token"]
        );
        assert_eq!(kept.document["tokens"]["access_token"], access);
        assert_eq!(
            server.join().expect("one incomplete request")["grant_type"],
            "refresh_token"
        );
        let (endpoint, server) = fixture_endpoint(
            "200 OK",
            json!({"access_token":access,"refresh_token":"fixture-rotated"}),
        );
        let next = member_refresh_request(&old, &endpoint, now).expect("complete rotation");
        assert_eq!(
            server.join().expect("one complete request")["grant_type"],
            "refresh_token"
        );
        assert_eq!(
            next.document["tokens"]["oauth_provenance"],
            json!({"fixture":"kept"})
        );
        assert_eq!(next.document["tokens"]["refresh_token"], "fixture-rotated");
        assert_eq!(old.document, document);
        for (status, response, expected) in [
            (
                "400 Bad Request",
                json!({"error":"invalid_grant","detail":"fixture-secret"}),
                MemberRefreshFailure::LoginRequired,
            ),
            (
                "401 Unauthorized",
                json!({"error":"other","detail":"fixture-secret"}),
                MemberRefreshFailure::UncertainNamed(Some(401), "other".to_owned()),
            ),
            (
                "429 Too Many Requests",
                json!({"error":"slow_down","detail":"fixture-secret"}),
                MemberRefreshFailure::UncertainNamed(Some(429), "slow_down".to_owned()),
            ),
            (
                "503 Service Unavailable",
                json!({"error":"unavailable","detail":"fixture-secret"}),
                MemberRefreshFailure::UncertainNamed(Some(503), "unavailable".to_owned()),
            ),
        ] {
            let (endpoint, server) = fixture_endpoint(status, response);
            let observed = member_refresh_request(&old, &endpoint, now)
                .err()
                .expect("rejected synthetic refresh");
            assert_eq!(observed, expected);
            assert!(!format!("{observed:?}").contains("fixture-secret"));
            assert_eq!(
                server.join().expect("one rejected request")["grant_type"],
                "refresh_token"
            );
        }
        let closed = TcpListener::bind("127.0.0.1:0").expect("closed fixture address");
        let endpoint = format!("http://{}/token", closed.local_addr().expect("address"));
        drop(closed);
        assert_eq!(
            member_refresh_request(&old, &endpoint, now).err(),
            Some(MemberRefreshFailure::NoNetwork)
        );
    }

    /// A successful fake vendor answer without a replacement renewal token is installed.
    ///
    /// # Panics
    /// Panics if the real exchange inside the transaction drops new access or an unknown field.
    /// ´test:unit:codex-member-real-exchange-keeps-renewal-token´
    #[test]
    fn codex_member_real_exchange_keeps_renewal_token() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut old = source(now + 3_600, "old");
        old["tokens"]["oauth_provenance"] = json!({"fixture":"kept"});
        old["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now-3_600,"exp":now+3_600})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), old.to_string()).expect("old auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let new_access = format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now+3_600,"exp":now+7_200})
                    .to_string()
                    .as_bytes()
            )
        );
        let (endpoint, server) = fixture_endpoint("200 OK", json!({"access_token":new_access}));
        let report = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            &endpoint,
            now,
            false,
            member_refresh_request,
            |_| Ok(()),
        )
        .expect("renewed from fake vendor");
        assert_eq!(report["state"], "renewed");
        assert_eq!(report["renewal_token"], "kept");
        let (observed, _) = read_owner_document(&member, "auth.json").expect("installed member");
        assert_eq!(observed["tokens"]["access_token"], new_access);
        assert_eq!(
            observed["tokens"]["refresh_token"],
            old["tokens"]["refresh_token"]
        );
        assert_eq!(
            observed["tokens"]["oauth_provenance"],
            old["tokens"]["oauth_provenance"]
        );
        assert_eq!(
            server.join().expect("one request")["grant_type"],
            "refresh_token"
        );
    }

    /// The file and directory are synced in the required order around the one request.
    ///
    /// # Panics
    /// Panics if a request or rename moves ahead of its durable preparation.
    /// ´test:unit:codex-member-renewal-write-order´
    #[test]
    fn codex_member_renewal_write_order() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut old = source(now + 3_600, "old");
        old["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now-3_600,"exp":now+3_600})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), old.to_string()).expect("old auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let mut new = source(now + 7_200, "new");
        new["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(json!({"iat":now+30,"exp":now+7_200}).to_string().as_bytes())
        ));
        let order = std::cell::RefCell::new(Vec::new());
        let report = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            "http://127.0.0.1:1/fixture",
            now,
            false,
            |_, _, _| {
                order.borrow_mut().push("request".to_owned());
                Source::parse(new).map_err(|_| MemberRefreshFailure::Uncertain(None))
            },
            |step| {
                order.borrow_mut().push(step.to_owned());
                Ok(())
            },
        )
        .expect("renewed");
        assert_eq!(report["state"], "renewed");
        assert_eq!(
            order.into_inner(),
            [
                "before-reservation",
                "after-room-file-sync",
                "after-room-dir-sync",
                "after-reservation",
                "request",
                "before-auth",
                "after-answer-file-sync",
                "after-pending",
                "after-auth-dir-sync",
                "after-auth",
                "before-confirmation",
                "after-confirmation",
            ]
        );
    }

    /// Delivery receives the accepted sign-in while the member lock remains held.
    ///
    /// # Panics
    /// Panics if an uncertain renewal drops the source or its lock before delivery.
    /// ´test:unit:codex-member-held-result-carries-source-and-lock´
    #[test]
    fn codex_member_held_result_carries_source_and_lock() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut old = source(now + 3_600, "old");
        old["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now-3_600,"exp":now+3_600})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), old.to_string()).expect("auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let held = private_codex_member_renew_held_at_with(
            root.path(),
            "amber",
            "http://127.0.0.1:1/fixture",
            now,
            false,
            |_, _, _| Err(MemberRefreshFailure::NoNetwork),
            |_| Ok(()),
        )
        .expect("held result");
        assert_eq!(held.report["state"], "no-network");
        assert_eq!(held.source.document, old);
        let dir = open_dir(&member, owner_identity().0, owner_identity().0, 0o700)
            .expect("member directory");
        assert_eq!(
            lock_codex_member_for_renewal(&dir, Duration::ZERO)
                .expect_err("still held")
                .kind,
            "member-busy"
        );
        drop(held);
        assert!(lock_codex_member_for_renewal(&dir, Duration::ZERO).is_ok());
    }

    /// Once the member file is installed, a confirmation failure is still a renewal.
    ///
    /// # Panics
    /// Panics if a post-rename failure is reported as a refusal.
    /// ´test:unit:codex-member-confirmation-failure-still-renewed´
    #[test]
    fn codex_member_confirmation_failure_still_renewed() {
        let now = now_seconds().expect("fixture clock");
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let mut old = source(now + 3_600, "old");
        old["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(
                json!({"iat":now-3_600,"exp":now+3_600})
                    .to_string()
                    .as_bytes()
            )
        ));
        fs::write(member.join("auth.json"), old.to_string()).expect("auth");
        fs::set_permissions(member.join("auth.json"), fs::Permissions::from_mode(0o600))
            .expect("auth mode");
        let mut next = source(now + 7_200, "new");
        next["tokens"]["access_token"] = json!(format!(
            "header.{}.signature",
            encoded(json!({"iat":now+30,"exp":now+7_200}).to_string().as_bytes())
        ));
        let report = private_codex_member_renew_at_with(
            root.path(),
            "amber",
            "http://127.0.0.1:1/fixture",
            now,
            false,
            |_, _, _| Source::parse(next).map_err(|_| MemberRefreshFailure::Uncertain(None)),
            |point| {
                if point == "before-confirmation" {
                    Err(failure(
                        "codex-member-state",
                        "synthetic confirmation failure",
                    ))
                } else {
                    Ok(())
                }
            },
        )
        .expect("new member is still renewed");
        assert_eq!(report["state"], "renewed");
        assert_eq!(report["confirmation"], "unknown");
        assert_eq!(report["confirmation_reason"], "confirmation interrupted");
        assert!(member.join("auth.json").exists());
    }

    /// # Panics
    /// Panics if a vendor access token for another account replaces the member.
    /// ´test:unit:codex-member-refresh-rejects-other-access-account´
    #[test]
    fn codex_member_refresh_rejects_other_access_account() {
        let now = now_seconds().expect("fixture clock");
        let old = Source::parse(source(now + 3_600, "old")).expect("member source");
        let other_access = format!(
            "header.{}.signature",
            encoded(
                json!({
                    "iat": now + 30,
                    "exp": now + 7_200,
                    "https://api.openai.com/auth": {"chatgpt_account_id": "other-account"}
                })
                .to_string()
                .as_bytes()
            )
        );
        let (endpoint, server) = fixture_endpoint(
            "200 OK",
            json!({"access_token":other_access,"refresh_token":"fixture-rotated"}),
        );
        assert!(matches!(
            member_refresh_request(&old, &endpoint, now),
            Err(MemberRefreshFailure::Inconsistent(_))
        ));
        assert_eq!(
            server.join().expect("one other-account request")["grant_type"],
            "refresh_token"
        );
    }

    /// # Panics
    /// Panics if a held member lock is reported as an unrelated credential lock.
    /// ´test:unit:codex-member-renewal-lock-reports-member-busy´
    #[test]
    fn codex_member_renewal_lock_reports_member_busy() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let dir = open_dir(&member, owner_identity().0, owner_identity().0, 0o700)
            .expect("member directory");
        let held = lock_codex_member(&dir).expect("first lock");
        let error =
            lock_codex_member_for_renewal(&dir, Duration::ZERO).expect_err("second lock refused");
        assert_eq!(error.kind, "member-busy");
        drop(held);
    }

    /// # Panics
    /// Panics if a stop at an installation write loses the old or new member file or prevents retry.
    /// ´test:unit:codex-login-interruption-end-table´
    #[test]
    fn codex_login_interruption_end_table() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        for (stop, new_file, login_marker, renewal_marker) in [
            ("before-auth", false, true, true),
            ("after-auth", true, true, true),
            ("after-login-required", true, false, true),
            ("after-last-confirmed", true, false, false),
            ("after-sync", true, false, false),
        ] {
            let root = tempfile::tempdir().expect("private home");
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
                .expect("private mode");
            let old = source(1_800_000_000, "old");
            let new = source(1_801_000_000, "new");
            for document in [&old, &new] {
                private_codex_stage_at(root.path(), "amber", |stage| {
                    fs::write(
                        stage.join("auth.json"),
                        serde_json::to_vec(document).expect("auth bytes"),
                    )
                    .expect("staged auth");
                    fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                        .expect("auth mode");
                    Ok(())
                })
                .expect("stage");
                if document == &old {
                    private_codex_install_at(root.path(), "amber", false).expect("old installed");
                }
            }
            let member = root.path().join("lanes/codex/members/amber");
            let old_digest = member_auth_digest(&old).expect("old digest");
            for marker in [".login-required", ".last-confirmed-renewal.json"] {
                fs::write(
                    member.join(marker),
                    json!({"schema":2,"auth_sha256":old_digest}).to_string(),
                )
                .expect("old marker");
                fs::set_permissions(member.join(marker), fs::Permissions::from_mode(0o600))
                    .expect("marker mode");
            }
            let stopped = catch_unwind(AssertUnwindSafe(|| {
                let _result = private_codex_install_at_with(root.path(), "amber", false, |point| {
                    assert!(point != stop, "simulated stop at {point}");
                    Ok(())
                });
            }));
            assert!(stopped.is_err(), "{stop}");
            let observed: Value =
                serde_json::from_slice(&fs::read(member.join("auth.json")).expect("member file"))
                    .expect("member JSON");
            assert_eq!(
                observed,
                if new_file { &new } else { &old }.clone(),
                "{stop}"
            );
            assert_eq!(
                member.join(".login-required").exists(),
                login_marker,
                "{stop}"
            );
            assert_eq!(
                member.join(".last-confirmed-renewal.json").exists(),
                renewal_marker,
                "{stop}"
            );
            private_codex_stage_at(root.path(), "amber", |_| panic!("browser must stay closed"))
                .expect("resume stage");
            private_codex_install_at(root.path(), "amber", false)
                .expect("finish interrupted login");
            assert!(!member.join(".login-required").exists(), "{stop}");
            assert!(
                !member.join(".last-confirmed-renewal.json").exists(),
                "{stop}"
            );
        }
    }

    /// # Panics
    /// Panics if an error after the replacement is reported as an ordinary refusal.
    /// ´test:unit:codex-login-post-replace-error-is-uncertain´
    #[test]
    fn codex_login_post_replace_error_is_uncertain() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let document = source(1_801_000_000, "new");
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(
                stage.join("auth.json"),
                serde_json::to_vec(&document).expect("auth bytes"),
            )
            .expect("staged auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            Ok(())
        })
        .expect("stage");
        let member = root.path().join("lanes/codex/members/amber");
        let leftover = member.join("..login-required-trial.tmp");
        fs::write(&leftover, b"unfinished marker").expect("marker temporary");
        fs::set_permissions(&leftover, fs::Permissions::from_mode(0o600)).expect("temporary mode");
        for name in [
            ".auth.json-rescue.tmp",
            MEMBER_RENEWAL_PENDING,
            MEMBER_RENEWAL_QUARANTINE,
        ] {
            fs::write(member.join(name), b"saved answer").expect("saved answer");
            fs::set_permissions(member.join(name), fs::Permissions::from_mode(0o600))
                .expect("answer mode");
        }
        let before = private_codex_install_at_with(root.path(), "amber", false, |point| {
            if point == "before-auth" {
                return Err(failure("fixture-stop", "before replacement"));
            }
            Ok(())
        })
        .expect_err("pre-replace refusal");
        assert_eq!(before.status, 2);
        assert!(
            leftover.exists(),
            "pre-replace failure retains the leftover"
        );
        assert!(
            !root
                .path()
                .join("lanes/codex/members/amber/auth.json")
                .exists()
        );
        let error = private_codex_install_at_with(root.path(), "amber", false, |point| {
            if point == "after-auth" {
                return Err(failure("fixture-stop", "sync interrupted"));
            }
            Ok(())
        })
        .expect_err("post-replace interruption");
        assert_eq!(error.kind, "codex-login-uncertain");
        assert_eq!(error.status, 3);
        assert!(
            leftover.exists(),
            "post-replace interruption retains the leftover"
        );
        private_codex_install_at(root.path(), "amber", false).expect("retry reconciles");
        assert!(
            !leftover.exists(),
            "completed installation clears the leftover"
        );
        for name in [
            ".auth.json-rescue.tmp",
            MEMBER_RENEWAL_PENDING,
            MEMBER_RENEWAL_QUARANTINE,
        ] {
            assert!(!member.join(name).exists(), "installed login clears {name}");
        }
    }

    /// # Panics
    /// Panics if failed stage cleanup hides a completed installation.
    /// ´test:unit:codex-login-cleanup-failure-keeps-installed-result´
    #[test]
    fn codex_login_cleanup_failure_keeps_installed_result() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let document = source(1_801_000_000, "new");
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(
                stage.join("auth.json"),
                serde_json::to_vec(&document).expect("auth bytes"),
            )
            .expect("staged auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            Ok(())
        })
        .expect("stage");
        let stage = codex_login_stage(root.path(), "amber");
        let blocked = stage.join("blocked");
        let remaining = private_codex_install_at_with(root.path(), "amber", false, |point| {
            if point == "after-sync" {
                fs::create_dir(&blocked).expect("blocked child");
                fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000))
                    .expect("blocked mode");
            }
            Ok(())
        })
        .expect("installed despite cleanup failure");
        assert_eq!(remaining, Some(stage.clone()));
        assert_eq!(
            serde_json::from_slice::<Value>(
                &fs::read(root.path().join("lanes/codex/members/amber/auth.json"))
                    .expect("installed auth")
            )
            .expect("JSON"),
            document
        );
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).expect("restore mode");
        fs::remove_dir_all(stage).expect("fixture cleanup");
    }

    /// # Panics
    /// Panics if a short member-lock hold loses a completed browser login or leaves a superseded renewal sibling.
    /// ´test:unit:codex-login-waits-for-member-and-clears-renewal-sibling´
    #[test]
    fn codex_login_waits_for_member_and_clears_renewal_sibling() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let document = source(1_801_000_000, "new");
        private_codex_stage_at(root.path(), "amber", |stage| {
            fs::write(
                stage.join("auth.json"),
                serde_json::to_vec(&document).expect("auth bytes"),
            )
            .expect("staged auth");
            fs::set_permissions(stage.join("auth.json"), fs::Permissions::from_mode(0o600))
                .expect("auth mode");
            Ok(())
        })
        .expect("stage");
        let member = root.path().join("lanes/codex/members/amber");
        let temporary = member.join(".auth.json-1-2.tmp");
        fs::write(&temporary, b"stale").expect("stale temporary");
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600)).expect("temporary mode");
        let directory = open_dir(&member, owner_identity().0, owner_identity().0, 0o700)
            .expect("member directory");
        let held = lock_with(&directory, FlockArg::LockExclusiveNonblock).expect("member lock");
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            drop(held);
        });
        private_codex_install_at(root.path(), "amber", false).expect("install after hold");
        release.join().expect("released lock");
        assert!(!temporary.exists());
    }

    /// # Panics
    /// Panics if login accepts a linked or writable working authority.
    /// ´test:unit:codex-member-login-refuses-unsafe-working-auth´
    #[test]
    fn codex_member_login_refuses_unsafe_working_auth() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let member = codex_member_directory(root.path(), "amber").expect("member");
        let auth = member.join("auth.json");
        fs::write(&auth, b"{}").expect("working auth");
        assert!(private_codex_stage_at(root.path(), "amber", |_| Ok(())).is_err());
        fs::remove_file(&auth).expect("remove unsafe file");
        symlink(root.path().join("outside"), &auth).expect("linked auth");
        assert!(private_codex_stage_at(root.path(), "amber", |_| Ok(())).is_err());
    }

    /// # Panics
    /// Panics if a fake client misses file storage or its private staging home.
    /// ´test:unit:codex-login-client-uses-file-storage-in-private-staging´
    #[test]
    fn codex_login_client_uses_file_storage_in_private_staging() {
        let root = tempfile::tempdir().expect("private home");
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("private mode");
        let synthetic = root.path().join("synthetic.json");
        fs::write(
            &synthetic,
            serde_json::to_vec(&source(1_801_000_000, "fake")).expect("synthetic bytes"),
        )
        .expect("synthetic file");
        let client = root.path().join("fake-codex");
        crate::fixture_exec::write_executable(
            &client,
            b"#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CODEX_HOME/argv.txt\"\nprintf '%s\\n' \"$HOME\" \"$XDG_RUNTIME_DIR\" > \"$CODEX_HOME/env.txt\"\ncp \"$FIXTURE_AUTH\" \"$CODEX_HOME/auth.json\"\nchmod 600 \"$CODEX_HOME/auth.json\"\n",
        ).expect("fake client");
        private_codex_stage_at(root.path(), "amber", |stage| {
            let mut command = Command::new(&client);
            command.env("FIXTURE_AUTH", &synthetic);
            run_codex_login_client(&mut command, stage)
        })
        .expect("fake login");
        let stage = codex_login_stage(root.path(), "amber").join("home");
        assert_eq!(
            fs::read_to_string(stage.join("argv.txt")).expect("arguments"),
            "-c\ncli_auth_credentials_store=file\nlogin\n"
        );
        assert_eq!(
            fs::read_to_string(stage.join("env.txt")).expect("isolated environment"),
            format!("{}\n{}\n", stage.display(), stage.join(".run").display())
        );
        private_codex_install_at(root.path(), "amber", false).expect("installed fake login");
        assert!(
            !root
                .path()
                .join("lanes/codex/members/amber/argv.txt")
                .exists()
        );
    }
}
