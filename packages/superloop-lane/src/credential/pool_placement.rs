//! Move-only private staging and retirement for Claude pool members.

use super::*;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Placement {
    pub(super) schema: u32,
    pub(super) action: String,
    pub(super) member: String,
    pub(super) phase: String,
    pub(super) stamp: FileStamp,
}

fn checked_area(source: &Path, name: &str) -> Result<OwnedFd, LaneError> {
    let uid = owner_identity().0;
    open_dir(&source.join(name), uid, uid, 0o700)
        .map_err(|_| failure("pool-placement-layout", "private area is absent or unsafe"))
}

fn check_area_layout(source: &Path, name: &str, area: &OwnedFd) -> Result<(), LaneError> {
    for entry in fs::read_dir(source.join(name))
        .map_err(|_| failure("pool-placement-layout", "private area cannot be listed"))?
    {
        let entry =
            entry.map_err(|_| failure("pool-placement-layout", "private area cannot be listed"))?;
        let label = entry.file_name();
        let label = label
            .to_str()
            .ok_or_else(|| failure("pool-placement-layout", "area name is invalid"))?;
        if !valid_pool_member(label) {
            return Err(failure(
                "pool-placement-layout",
                "unknown private area entry",
            ));
        }
        if slot(area, label)?.is_none() {
            return Err(failure("pool-placement-layout", "area entry vanished"));
        }
    }
    Ok(())
}

fn placement_record(source: &Path) -> Result<Option<Placement>, LaneError> {
    placement_record_as(source, owner_identity().0)
}

fn placement_record_as(source: &Path, uid: u32) -> Result<Option<Placement>, LaneError> {
    let path = source.join(".pool-placement.json");
    let Some(bytes) = crate::pinned::read_private_optional(
        source
            .parent()
            .ok_or_else(|| failure("pool-placement", "source parent absent"))?,
        &path,
        uid,
        0o600,
        4096,
    )
    .map_err(|_| failure("pool-placement", "placement record custody is unsafe"))?
    else {
        return Ok(None);
    };
    let record: Placement = serde_json::from_slice(&bytes)
        .map_err(|_| failure("pool-placement", "placement record is invalid"))?;
    if record.schema != 1
        || !valid_pool_member(&record.member)
        || !matches!(record.action.as_str(), "place" | "retire")
        || !matches!(record.phase.as_str(), "pending" | "complete")
    {
        return Err(failure("pool-placement", "placement record is invalid"));
    }
    Ok(Some(record))
}

pub(super) fn unsettled(source: &Path) -> Result<bool, LaneError> {
    Ok(placement_record(source)?.is_some_and(|record| record.phase == "pending"))
}

pub(super) fn pending_place_member(source: &Path, uid: u32) -> Result<Option<String>, LaneError> {
    Ok(placement_record_as(source, uid)?
        .filter(|record| record.phase == "pending" && record.action == "place")
        .map(|record| record.member))
}

fn slot(area: &OwnedFd, name: &str) -> Result<Option<FileStamp>, LaneError> {
    match fstatat(area, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Err(Errno::ENOENT) => Ok(None),
        Err(_) => Err(failure("pool-placement", "member slot cannot be inspected")),
        Ok(stat)
            if stat.st_uid == owner_identity().0
                && stat.st_mode & 0o7777 == 0o600
                && stat.st_mode & libc::S_IFMT == libc::S_IFREG
                && stat.st_nlink == 1 =>
        {
            Ok(Some(FileStamp::from_stat(&stat)))
        }
        Ok(_) => Err(failure("pool-placement-custody", "member slot is unsafe")),
    }
}

fn sync_dir(area: &OwnedFd) -> Result<(), LaneError> {
    File::from(
        area.as_fd()
            .try_clone_to_owned()
            .map_err(|_| failure("pool-placement", "directory clone failed"))?,
    )
    .sync_all()
    .map_err(|_| failure("pool-placement-recovery", "directory sync failed"))
}

fn move_member(
    from: &OwnedFd,
    source_name: &str,
    to: &OwnedFd,
    target_name: &str,
) -> Result<(), LaneError> {
    renameat2(
        from,
        source_name,
        to,
        target_name,
        RenameFlags::RENAME_NOREPLACE,
    )
    .map_err(|error| match error {
        Errno::EXDEV => failure("pool-placement-cross-device", "member cannot cross devices"),
        Errno::EEXIST => failure("pool-placement-collision", "destination is occupied"),
        _ => failure("pool-placement-recovery", "member rename failed"),
    })?;
    sync_dir(from)?;
    sync_dir(to)
}

#[allow(clippy::too_many_lines)]
pub(super) fn run(source: &Path, action: &str, member: &str) -> Result<Value, LaneError> {
    if !valid_pool_member(member) {
        return Err(failure("pool-member", "member label is invalid"));
    }
    let uid = owner_identity().0;
    let directory = open_dir(source, uid, uid, 0o700)?;
    let _source_lock = lock_with(&directory, FlockArg::LockExclusive)?;
    let _intent_lock = lock_pool_intent(&directory, false)?;
    super::guard_pool_return(source)?;
    if read_pool_journal(source)?
        .as_ref()
        .is_some_and(|journal| journal.phase == "pending")
    {
        return Err(failure(
            "pool-placement-recovery",
            "selection switch is pending",
        ));
    }
    let intent = match read_pool_intent(source) {
        Ok(intent) => Some(intent),
        Err(error) if error.kind == "pool-uninitialized" => None,
        Err(error) => return Err(error),
    };
    let selection = match read_pool_selection_record(source) {
        Ok(_) => Some(read_pool_selection(source)?),
        Err(error) if error.kind == "pool-uninitialized" => None,
        Err(error) => return Err(error),
    };
    if selection.is_none() != intent.is_none() {
        return Err(failure(
            "pool-placement-layout",
            "pool initialization is incomplete",
        ));
    }
    if selection.is_none()
        && (fs::symlink_metadata(source.join(".signin-pool-active")).is_ok()
            || fs::symlink_metadata(source.join(".credentials.json")).is_ok())
    {
        return Err(failure(
            "pool-placement-layout",
            "uninitialized pool has active authority",
        ));
    }
    if action == "retire"
        && (selection
            .as_ref()
            .is_some_and(|selection| selection.active == member)
            || intent
                .as_ref()
                .is_some_and(|intent| intent.desired.as_deref() == Some(member)))
    {
        return Err(failure(
            "pool-retire-selected",
            "active or queued member cannot retire",
        ));
    }
    let staging = checked_area(source, ".pool-staging")?;
    let retired = checked_area(source, ".pool-retired")?;
    check_area_layout(source, ".pool-staging", &staging)?;
    check_area_layout(source, ".pool-retired", &retired)?;
    if action == "place"
        && (selection
            .as_ref()
            .is_some_and(|selection| selection.active == member)
            || intent
                .as_ref()
                .is_some_and(|intent| intent.desired.as_deref() == Some(member))
            || slot(&retired, member)?.is_some())
    {
        return Err(failure(
            "pool-placement-collision",
            "label in use; choose an unused suffix",
        ));
    }
    let resting_name = pool_member_slot(member);
    let (from, source_name, to, target_name) = if action == "place" {
        (&staging, member, &directory, resting_name.as_str())
    } else {
        (&directory, resting_name.as_str(), &retired, member)
    };
    let before = slot(from, source_name)?;
    let after = slot(to, target_name)?;
    let saved = placement_record(source)?;
    if let Some(record) = &saved
        && record.phase == "pending"
        && (record.action != action || record.member != member)
    {
        return Err(failure(
            "pool-placement-recovery",
            "another placement is pending",
        ));
    }
    if action == "place"
        && before.is_none()
        && after.is_some()
        && saved.as_ref().is_none_or(|record| {
            record.phase != "pending"
                && !(record.phase == "complete"
                    && record.action == action
                    && record.member == member
                    && after == Some(record.stamp))
        })
    {
        return Err(failure(
            "pool-placement-collision",
            "label in use; choose an unused suffix",
        ));
    }
    let stamp = if let Some(record) = saved.as_ref().filter(|record| record.phase == "pending") {
        record.stamp
    } else {
        if before.is_none()
            && saved.as_ref().is_some_and(|record| {
                record.phase == "complete"
                    && record.action == action
                    && record.member == member
                    && after == Some(record.stamp)
            })
        {
            return Ok(json!({"action":action,"member":member,"changed":false,"state":"complete"}));
        }
        before.ok_or_else(|| {
            failure(
                "pool-placement-source",
                "staged or resting member is absent",
            )
        })?
    };
    if before.is_some() && after.is_some() {
        return Err(failure(
            if action == "retire" {
                "pool-retire-collision"
            } else {
                "pool-placement-copy"
            },
            if action == "retire" {
                "retired label is occupied"
            } else {
                "source and destination both contain a member"
            },
        ));
    }
    if before.is_some_and(|actual| actual != stamp)
        || after.is_some_and(|actual| actual != stamp)
        || (before.is_none() && after.is_none())
    {
        return Err(failure(
            "pool-placement-recovery",
            "member identity changed or vanished",
        ));
    }
    if saved
        .as_ref()
        .is_none_or(|record| record.phase != "pending")
    {
        write_pool_record(
            source,
            ".pool-placement.json",
            &Placement {
                schema: 1,
                action: action.to_owned(),
                member: member.to_owned(),
                phase: "pending".to_owned(),
                stamp,
            },
        )
        .map_err(super::uncertain_after_record)?;
    }
    if before.is_some() {
        move_member(from, source_name, to, target_name).map_err(|error| {
            if error.kind == "pool-placement-collision" {
                error
            } else {
                super::uncertain_after_record(error)
            }
        })?;
    }
    #[cfg(debug_assertions)]
    if action == "place" && std::env::var_os("SUPERLOOP_POOL_PLACE_STOP_AFTER_RENAME").is_some() {
        return Err(super::uncertain_after_record(failure(
            "pool-placement-test-stop",
            "after rename",
        )));
    }
    if slot(to, target_name).map_err(super::uncertain_after_record)? != Some(stamp)
        || slot(from, source_name)
            .map_err(super::uncertain_after_record)?
            .is_some()
    {
        return Err(super::uncertain_after_record(failure(
            "pool-placement-recovery",
            "moved member identity is uncertain",
        )));
    }
    write_pool_record(
        source,
        ".pool-placement.json",
        &Placement {
            schema: 1,
            action: action.to_owned(),
            member: member.to_owned(),
            phase: "complete".to_owned(),
            stamp,
        },
    )
    .map_err(super::uncertain_after_record)?;
    Ok(json!({"action":action,"member":member,"changed":true,"state":"complete"}))
}

/// Move an already private staged member into an unoccupied resting slot.
///
/// # Errors
/// Refuses unsafe custody, a collision, or an interrupted unrelated placement.
pub(super) fn place(member: &str) -> Result<Value, LaneError> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| failure("credential-path", "entered HOME is absent"))?;
    let (_guard, _) = entered_claude_home(&home)?;
    run(&home.join("lanes/claude"), "place", member)
}

/// Move an unselected resting member into the private retired area.
///
/// # Errors
/// Refuses active, queued, in-progress, or unsafe members.
pub(super) fn retire(member: &str) -> Result<Value, LaneError> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| failure("credential-path", "entered HOME is absent"))?;
    let (_guard, _) = entered_claude_home(&home)?;
    run(&home.join("lanes/claude"), "retire", member)
}
