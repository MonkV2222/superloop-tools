//! Reviewed, move-only import of a host Claude pool into private staging.

use super::{
    Result,
    claude::{Options, digest},
};
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg, OFlag};
#[cfg(not(target_os = "macos"))]
use nix::fcntl::{OpenHow, RenameFlags, ResolveFlag, openat2, renameat2};
use nix::sys::stat::fstat;
use nix::unistd::{Gid, Uid, fchown};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(target_os = "macos")]
use superloop_cli_common::darwin::{OpenHow, RenameFlags, ResolveFlag, openat2, renameat2};

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RosterEntry {
    member: String,
    source_name: String,
    former_host_path: PathBuf,
    prior_reading_member: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema: u32,
    active: String,
    members: Vec<RosterEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
struct Stamp {
    device: u64,
    inode: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
}

impl DirectoryIdentity {
    const fn from_stat(stat: &libc::stat) -> Self {
        Self {
            device: crate::device_number(stat.st_dev),
            inode: stat.st_ino,
        }
    }
}

impl Stamp {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.size(),
            modified_seconds: meta.mtime(),
            modified_nanoseconds: meta.mtime_nsec(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: u32,
    phase: String,
    preview_digest: String,
    inventory: Inventory,
    stamps: Vec<Stamp>,
    prior_readings: PriorReadings,
    host_home: PathBuf,
    private_home: PathBuf,
    host_identity: DirectoryIdentity,
    private_identity: DirectoryIdentity,
    source_identity: DirectoryIdentity,
    staging_identity: DirectoryIdentity,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PriorReadings {
    flat: Option<serde_json::Value>,
    members: BTreeMap<String, serde_json::Value>,
}

fn checked_reading(path: &Path) -> Result<Option<serde_json::Value>> {
    let Some(meta) = metadata(path)? else {
        return Ok(None);
    };
    if !meta.is_file()
        || meta.uid() != Uid::effective().as_raw()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > 65_536
    {
        return Err("claude-pool-import-reading: custody or size unsafe".into());
    }
    let bytes = fs::read(path).map_err(|_| "claude-pool-import-reading: unreadable")?;
    let reading: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "claude-pool-import-reading: invalid JSON")?;
    Ok(Some(reading))
}

fn capture_prior_readings(host: &Path, inventory: &Inventory) -> Result<PriorReadings> {
    let flat = checked_reading(&host.join("lane-pool.json"))?;
    let mut members = BTreeMap::new();
    for row in &inventory.members {
        let reading = if row.member == inventory.active {
            flat.as_ref().and_then(|value| {
                if value["schema"] == 2 {
                    value["members"].get(&row.member).cloned()
                } else {
                    Some(value.clone())
                }
            })
        } else if let Some(prior) = &row.prior_reading_member {
            checked_reading(&host.join(format!("lane-pool.json.pool-{prior}")))?
        } else {
            None
        };
        if let Some(reading) =
            reading.filter(|value| value["status"].is_string() && value["observed_at"].is_u64())
        {
            members.insert(row.member.clone(), reading);
        }
    }
    Ok(PriorReadings { flat, members })
}

fn write_host_reading(path: &Path, value: &serde_json::Value) -> Result<()> {
    let parent = path
        .parent()
        .ok_or("claude-pool-import-reading: parent absent")?;
    if let Some(meta) = metadata(path)?
        && (!meta.is_file()
            || meta.uid() != Uid::effective().as_raw()
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1)
    {
        return Err("claude-pool-import-reading: destination custody unsafe".into());
    }
    let mut temporary = tempfile::Builder::new()
        .prefix(".lane-pool.next.")
        .tempfile_in(parent)
        .map_err(|_| "claude-pool-import-reading: stage failed")?;
    serde_json::to_writer(&mut temporary, value)
        .map_err(|_| "claude-pool-import-reading: encode failed")?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|_| "claude-pool-import-reading: sync failed")?;
    temporary
        .persist(path)
        .map_err(|_| "claude-pool-import-reading: publish failed")?;
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| "claude-pool-import-reading: directory sync failed".into())
}

fn publish_import_readings(host: &Path, journal: &Journal) -> Result<()> {
    let mut members = serde_json::Map::new();
    for (member, prior) in &journal.prior_readings.members {
        let mut reading = prior.clone();
        reading["member"] = json!(member);
        reading["selection_generation"] = json!(0);
        reading["dispatch_started_unix_ms"] = json!(
            prior["observed_at"]
                .as_u64()
                .unwrap_or(0)
                .saturating_mul(1_000)
        );
        members.insert(member.clone(), reading);
    }
    let mut value = json!({"schema":2,"members":members,
        "import_digest":journal.preview_digest});
    if let Some(flat) = &journal.prior_readings.flat {
        value["legacy"] = if flat["schema"] == 2 {
            flat["legacy"].clone()
        } else {
            flat.clone()
        };
    }
    write_host_reading(&host.join("lane-pool.json"), &value)
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("claude-pool-import: cannot inspect path".into()),
    }
}

fn regular(path: &Path, uid: u32) -> Result<Option<Stamp>> {
    let Some(meta) = metadata(path)? else {
        return Ok(None);
    };
    if !meta.file_type().is_file()
        || meta.uid() != uid
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
    {
        return Err("claude-pool-import-custody: source or destination is unsafe".into());
    }
    Ok(Some(Stamp::of(&meta)))
}

fn inventory(path: &Path) -> Result<Inventory> {
    let owner = Uid::effective().as_raw();
    let meta = metadata(path)?.ok_or("claude-pool-import-inventory: absent")?;
    if !meta.file_type().is_file()
        || meta.uid() != owner
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > 16_384
    {
        return Err("claude-pool-import-inventory: custody or size is unsafe".into());
    }
    let value: Inventory = serde_json::from_slice(
        &fs::read(path).map_err(|_| "claude-pool-import-inventory: unreadable")?,
    )
    .map_err(|_| "claude-pool-import-inventory: invalid shape")?;
    if value.schema != 1
        || value.members.is_empty()
        || value.members.len() > 64
        || !value.members.iter().any(|row| row.member == value.active)
    {
        return Err("claude-pool-import-inventory: invalid roster".into());
    }
    let mut labels = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut readings = BTreeSet::new();
    for row in &value.members {
        if !valid_label(&row.member)
            || !labels.insert(&row.member)
            || !names.insert(&row.source_name)
            || (if row.member == value.active {
                row.source_name != ".credentials.json"
            } else {
                !row.source_name
                    .strip_prefix(".credentials.json.pool-")
                    .is_some_and(valid_label)
            })
            || row
                .prior_reading_member
                .as_deref()
                .is_some_and(|name| !valid_label(name) || !readings.insert(name.to_owned()))
        {
            return Err("claude-pool-import-inventory: duplicate or invalid member".into());
        }
    }
    Ok(value)
}

fn read_journal(host: &Path) -> Result<Option<Journal>> {
    let path = host.join(".pool-import.json");
    let Some(meta) = metadata(&path)? else {
        return Ok(None);
    };
    if !meta.file_type().is_file()
        || meta.uid() != Uid::effective().as_raw()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > 8 * 1024 * 1024
    {
        return Err("claude-pool-import-journal: unsafe".into());
    }
    let journal: Journal = serde_json::from_slice(
        &fs::read(&path).map_err(|_| "claude-pool-import-journal: unreadable")?,
    )
    .map_err(|_| "claude-pool-import-journal: invalid")?;
    if journal.schema != 1 || !matches!(journal.phase.as_str(), "pending" | "complete") {
        return Err("claude-pool-import-journal: invalid".into());
    }
    Ok(Some(journal))
}

/// Return reviewed legacy reading labels without reading renewable authority.
/// # Errors
/// Refuses an unsafe or malformed import journal.
pub fn prior_reading_associations(host: &Path) -> Result<Vec<(String, String)>> {
    let Some(journal) = read_journal(host)? else {
        return Ok(Vec::new());
    };
    if journal.phase != "complete" {
        return Ok(Vec::new());
    }
    Ok(journal
        .inventory
        .members
        .into_iter()
        .filter_map(|row| row.prior_reading_member.map(|prior| (row.member, prior)))
        .collect())
}

fn write_journal(host: &Path, journal: &Journal) -> Result<()> {
    let path = host.join(".pool-import.json");
    let bytes = serde_json::to_vec(journal).map_err(|_| "claude-pool-import-journal: encode")?;
    let mut file = tempfile::Builder::new()
        .prefix(".pool-import.next.")
        .tempfile_in(host)
        .map_err(|_| "claude-pool-import-journal: cannot stage")?;
    file.write_all(&bytes)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| "claude-pool-import-journal: write failed")?;
    file.persist(&path)
        .map_err(|_| "claude-pool-import-journal: publish failed")?;
    File::open(host)
        .and_then(|file| file.sync_all())
        .map_err(|_| "claude-pool-import-journal: sync failed".into())
}

#[allow(clippy::too_many_lines)]
fn preview(
    host: &Path,
    private: &Path,
    inventory: &Inventory,
    uid: u32,
) -> Result<(String, Vec<Stamp>, PriorReadings)> {
    let mut listed = BTreeSet::new();
    for entry in
        fs::read_dir(host).map_err(|_| "claude-pool-import-layout: host home unreadable")?
    {
        let entry = entry.map_err(|_| "claude-pool-import-layout: host home unreadable")?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or("claude-pool-import-layout: non-UTF-8 name")?;
        if name.starts_with(".credentials.json") {
            listed.insert(name.to_owned());
        }
    }
    let expected = inventory
        .members
        .iter()
        .map(|row| row.source_name.clone())
        .collect::<BTreeSet<_>>();
    if listed != expected {
        let unexpected = listed.difference(&expected).collect::<Vec<_>>();
        let missing = expected.difference(&listed).collect::<Vec<_>>();
        return Err(format!(
            "claude-pool-import-layout: unexpected={} missing={}",
            json!(unexpected),
            json!(missing)
        ));
    }
    let source = private.join("lanes/claude");
    for entry in
        fs::read_dir(&source).map_err(|_| "claude-pool-import-layout: private source unreadable")?
    {
        let entry = entry.map_err(|_| "claude-pool-import-layout: private source unreadable")?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or("claude-pool-import-layout: private name invalid")?;
        if name.starts_with(".credentials.json")
            || matches!(
                name,
                ".signin-pool-active"
                    | ".pool-selection.json"
                    | ".pool-intent.json"
                    | ".pool-init.json"
            )
        {
            return Err(
                "claude-pool-import-layout: private selection or member already exists".into(),
            );
        }
    }
    let mut stamps = Vec::new();
    for row in &inventory.members {
        let stamp = regular(&host.join(&row.source_name), Uid::effective().as_raw())?
            .ok_or("claude-pool-import-source: member absent")?;
        if metadata(&source.join(".pool-staging").join(&row.member))?.is_some()
            || metadata(&source.join(format!(".credentials.json.pool-{}", row.member)))?.is_some()
        {
            return Err("claude-pool-import-copy: private member already exists".into());
        }
        stamps.push(stamp);
    }
    if fs::read_dir(source.join(".pool-staging"))
        .map_err(|_| "claude-pool-import-layout: staging unreadable")?
        .next()
        .is_some()
    {
        return Err("claude-pool-import-layout: staging is not empty".into());
    }
    let host_meta = metadata(host)?.ok_or("claude-pool-import-layout: host home absent")?;
    let private_meta =
        metadata(private)?.ok_or("claude-pool-import-layout: private home absent")?;
    if host_meta.dev() != private_meta.dev() {
        return Err("claude-pool-import-cross-device: host and private homes differ".into());
    }
    if !host_meta.is_dir()
        || !private_meta.is_dir()
        || host_meta.uid() != Uid::effective().as_raw()
        || host_meta.mode() & 0o7777 != 0o700
        || private_meta.uid() != uid
        || private_meta.mode() & 0o7777 != 0o700
    {
        return Err("claude-pool-import-custody: home ownership or mode is unsafe".into());
    }
    let source_meta =
        metadata(&source)?.ok_or("claude-pool-import-layout: private source absent")?;
    let stage_meta = metadata(&source.join(".pool-staging"))?
        .ok_or("claude-pool-import-layout: staging absent")?;
    if source_meta.dev() != host_meta.dev() || stage_meta.dev() != host_meta.dev() {
        return Err("claude-pool-import-cross-device: source and staging differ".into());
    }
    if !source_meta.is_dir()
        || !stage_meta.is_dir()
        || source_meta.uid() != uid
        || stage_meta.uid() != uid
        || source_meta.mode() & 0o7777 != 0o700
        || stage_meta.mode() & 0o7777 != 0o700
    {
        return Err("claude-pool-import-custody: source or staging is unsafe".into());
    }
    let prior_readings = capture_prior_readings(host, inventory)?;
    let plan = json!({"schema":1,"inventory":inventory,"host":host,"private":private,
        "host_device":host_meta.dev(),"host_inode":host_meta.ino(),
        "private_device":private_meta.dev(),"private_inode":private_meta.ino(),
        "source_device":source_meta.dev(),"source_inode":source_meta.ino(),
        "staging_device":stage_meta.dev(),"staging_inode":stage_meta.ino(),
        "loop_uid":uid,"loop_gid":private_meta.gid(),"stamps":stamps,
        "prior_readings":prior_readings});
    Ok((digest(plan.to_string().as_bytes()), stamps, prior_readings))
}

fn pinned_dir(parent: &impl std::os::fd::AsFd, relative: &Path) -> Result<OwnedFd> {
    openat2(
        parent,
        relative,
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map_err(|_| "claude-pool-import-layout: protected directory unavailable".into())
}

fn locked_file(parent: &OwnedFd, name: &str, uid: u32) -> Result<Flock<File>> {
    let fd = openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_RDWR | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map_err(|_| "claude-pool-import-lock: unavailable")?;
    let stat = fstat(&fd).map_err(|_| "claude-pool-import-lock: cannot stat")?;
    if stat.st_uid != uid
        || stat.st_mode & 0o7777 != 0o600
        || stat.st_nlink != 1
        || stat.st_mode & libc::S_IFMT != libc::S_IFREG
    {
        return Err("claude-pool-import-lock: custody unsafe".into());
    }
    Flock::lock(File::from(fd), FlockArg::LockExclusiveNonblock)
        .map_err(|_| "claude-pool-import-lock: busy".into())
}

fn observed(path: &Path, owner: u32, loop_uid: u32) -> Result<Option<(Stamp, u32)>> {
    let Some(meta) = metadata(path)? else {
        return Ok(None);
    };
    if !meta.file_type().is_file()
        || !matches!(meta.uid(), uid if uid == owner || uid == loop_uid)
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
    {
        return Err("claude-pool-import-custody: member is unsafe".into());
    }
    Ok(Some((Stamp::of(&meta), meta.uid())))
}

fn stop_after(stage: &str) -> Result<()> {
    #[cfg(debug_assertions)]
    if stage == "pre-rename"
        && let Some(path) = std::env::var_os("SUPERLOOP_POOL_IMPORT_TEST_PAUSE")
    {
        let ready = PathBuf::from(path);
        let go = ready.with_extension("go");
        fs::write(&ready, b"ready").map_err(|_| "claude-pool-import-test-pause: ready")?;
        for _ in 0..500 {
            if go.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if !go.exists() {
            return Err("claude-pool-import-test-pause: timed out".into());
        }
    }
    #[cfg(debug_assertions)]
    if std::env::var("SUPERLOOP_POOL_IMPORT_STOP_AFTER").as_deref() == Ok(stage) {
        return Err(format!("claude-pool-import-test-stop: {stage}"));
    }
    let _ = stage;
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn apply(
    host: &Path,
    private: &Path,
    inventory_path: &Path,
    roster: Inventory,
    expected: &str,
    uid: u32,
    gid: u32,
) -> Result<String> {
    let owner = private
        .ancestors()
        .nth(4)
        .ok_or("claude-pool-import-layout: owner missing")?;
    let owner_dir = super::claude_fs::Directory::open(owner, owner, false)?;
    let loop_name = private
        .parent()
        .and_then(Path::file_name)
        .ok_or("claude-pool-import-layout: loop missing")?;
    let host_fd = pinned_dir(
        &*owner_dir.file,
        &Path::new(".config/loops").join(loop_name).join("claude"),
    )?;
    let private_fd = pinned_dir(
        &*owner_dir.file,
        &Path::new(".var/loops").join(loop_name).join("private"),
    )?;
    let source_fd = pinned_dir(&private_fd, Path::new("lanes/claude"))?;
    let stage_fd = pinned_dir(&source_fd, Path::new(".pool-staging"))?;
    for (fd, wanted_uid) in [
        (&host_fd, 0),
        (&private_fd, uid),
        (&source_fd, uid),
        (&stage_fd, uid),
    ] {
        let stat = fstat(fd).map_err(|_| "claude-pool-import-layout: directory changed")?;
        if stat.st_uid != wanted_uid || stat.st_mode & 0o7777 != 0o700 {
            return Err("claude-pool-import-custody: directory owner or mode differs".into());
        }
    }
    let identities = [
        (&host_fd, "host"),
        (&private_fd, "private"),
        (&source_fd, "source"),
        (&stage_fd, "staging"),
    ]
    .map(|(fd, _)| {
        fstat(fd)
            .map(|stat| DirectoryIdentity::from_stat(&stat))
            .map_err(|_| "claude-pool-import-layout: directory identity unavailable".to_owned())
    })
    .into_iter()
    .collect::<Result<Vec<_>>>()?;
    let source_lock = locked_file(&source_fd, ".refresh.lock", uid)?;
    let intent_lock = locked_file(&source_fd, ".pool-intent.lock", uid)?;
    if inventory(inventory_path)? != roster {
        return Err("claude-pool-import-inventory: changed under locks".into());
    }
    let saved = read_journal(host)?;
    let mut journal = if let Some(saved) = saved {
        if saved.preview_digest != expected
            || saved.inventory != roster
            || saved.host_home != host
            || saved.private_home != private
            || [
                saved.host_identity,
                saved.private_identity,
                saved.source_identity,
                saved.staging_identity,
            ] != identities.as_slice()
        {
            return Err("claude-pool-import-journal: request differs".into());
        }
        saved
    } else {
        let (actual, stamps, prior_readings) = preview(host, private, &roster, uid)?;
        if actual != expected {
            return Err("claude-pool-import-digest: repeat --dry-run".into());
        }
        let record = Journal {
            schema: 1,
            phase: "pending".to_owned(),
            preview_digest: actual,
            inventory: roster,
            stamps,
            prior_readings,
            host_home: host.to_path_buf(),
            private_home: private.to_path_buf(),
            host_identity: identities[0],
            private_identity: identities[1],
            source_identity: identities[2],
            staging_identity: identities[3],
        };
        write_journal(host, &record)?;
        stop_after("journal")?;
        record
    };
    if journal.phase == "complete" {
        record_first_move(
            owner,
            loop_name
                .to_str()
                .ok_or("claude-pool-import-layout: loop encoding")?,
            expected,
        )?;
        return superloop_machine_output::encode_json(
            &json!({"outcome":"unchanged","digest":expected,"members":journal.inventory.members}),
        )
        .map_err(|error| error.to_string());
    }
    if journal.stamps.len() != journal.inventory.members.len() {
        return Err("claude-pool-import-journal: stamp count mismatch".into());
    }
    let source = private.join("lanes/claude");
    for (row, wanted) in journal.inventory.members.iter().zip(&journal.stamps) {
        let origin = host.join(&row.source_name);
        let staged = source.join(".pool-staging").join(&row.member);
        let resting = source.join(format!(".credentials.json.pool-{}", row.member));
        let from = observed(&origin, 0, uid)?;
        let middle = observed(&staged, 0, uid)?;
        let to = observed(&resting, uid, uid)?;
        let selected = if row.member == journal.inventory.active {
            observed(&source.join(".credentials.json"), uid, uid)?
        } else {
            None
        };
        if [
            from.is_some(),
            middle.is_some(),
            to.is_some(),
            selected.is_some(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count()
            != 1
        {
            return Err("claude-pool-import-copy: missing or duplicate member".into());
        }
        if from
            .as_ref()
            .map(|value| value.0)
            .or_else(|| middle.as_ref().map(|value| value.0))
            .or_else(|| to.as_ref().map(|value| value.0))
            .or_else(|| selected.as_ref().map(|value| value.0))
            != Some(*wanted)
        {
            return Err("claude-pool-import-recovery: member identity changed".into());
        }
        if from.is_some() {
            let fd = openat2(
                &host_fd,
                row.source_name.as_str(),
                OpenHow::new()
                    .flags(OFlag::O_RDONLY | OFlag::O_CLOEXEC)
                    .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
            )
            .map_err(|_| "claude-pool-import-recovery: source cannot be pinned")?;
            let stat = fstat(&fd).map_err(|_| "claude-pool-import-recovery: source changed")?;
            if stat.st_ino != wanted.inode
                || crate::device_number(stat.st_dev) != wanted.device
                || stat.st_size < 0
                || stat.st_size.cast_unsigned() != wanted.size
                || stat.st_mtime != wanted.modified_seconds
                || stat.st_mtime_nsec != wanted.modified_nanoseconds
                || stat.st_mode & 0o7777 != 0o600
                || stat.st_mode & libc::S_IFMT != libc::S_IFREG
                || stat.st_nlink != 1
                || !matches!(stat.st_uid, owner if owner == 0 || owner == uid)
            {
                return Err("claude-pool-import-recovery: source changed".into());
            }
            stop_after("pre-rename")?;
            renameat2(
                &host_fd,
                row.source_name.as_str(),
                &stage_fd,
                row.member.as_str(),
                RenameFlags::RENAME_NOREPLACE,
            )
            .map_err(|error| match error {
                Errno::EXDEV => "claude-pool-import-cross-device: rename unsupported".to_owned(),
                Errno::EEXIST => "claude-pool-import-collision: staging occupied".to_owned(),
                _ => "claude-pool-import-recovery: rename failed".to_owned(),
            })?;
            stop_after("rename")?;
            File::from(
                host_fd
                    .as_fd()
                    .try_clone_to_owned()
                    .map_err(|_| "claude-pool-import-sync: host clone")?,
            )
            .sync_all()
            .map_err(|_| "claude-pool-import-sync: host directory")?;
            File::from(
                stage_fd
                    .as_fd()
                    .try_clone_to_owned()
                    .map_err(|_| "claude-pool-import-sync: staging clone")?,
            )
            .sync_all()
            .map_err(|_| "claude-pool-import-sync: staging directory")?;
        }
        if from.is_some() || middle.is_some() {
            let held = openat2(
                &stage_fd,
                row.member.as_str(),
                OpenHow::new()
                    .flags(OFlag::O_RDONLY | OFlag::O_CLOEXEC)
                    .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
            )
            .map_err(|_| "claude-pool-import-raced: staged member unavailable")?;
            let stat =
                fstat(&held).map_err(|_| "claude-pool-import-raced: staged member changed")?;
            if crate::device_number(stat.st_dev) != wanted.device
                || stat.st_ino != wanted.inode
                || stat.st_size < 0
                || stat.st_size.cast_unsigned() != wanted.size
                || stat.st_mtime != wanted.modified_seconds
                || stat.st_mtime_nsec != wanted.modified_nanoseconds
                || stat.st_mode & 0o7777 != 0o600
                || stat.st_nlink != 1
            {
                renameat2(
                    &stage_fd,
                    row.member.as_str(),
                    &host_fd,
                    row.source_name.as_str(),
                    RenameFlags::RENAME_NOREPLACE,
                )
                .map_err(
                    |_| "claude-pool-import-raced: source slot occupied; restore staged member",
                )?;
                return Err("claude-pool-import-raced: host name changed before move".into());
            }
            if stat.st_uid == 0 {
                fchown(&held, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
                    .map_err(|_| "claude-pool-import-custody: mapped ownership unsupported")?;
                stop_after("chown")?;
            }
        }
    }
    drop(intent_lock);
    drop(source_lock);
    let pending_place = crate::credential::pending_pool_place_member(&source, uid)
        .map_err(|_| "claude-pool-import-placement: pending record is unsafe")?;
    for row in &journal.inventory.members {
        if metadata(&source.join(".pool-staging").join(&row.member))?.is_some()
            || pending_place.as_deref() == Some(row.member.as_str())
        {
            return superloop_machine_output::encode_json(
                &json!({"next":"place","member":row.member}),
            )
            .map_err(|error| error.to_string());
        }
    }
    let source_lock = locked_file(&source_fd, ".refresh.lock", uid)?;
    let intent_lock = locked_file(&source_fd, ".pool-intent.lock", uid)?;
    for (row, wanted) in journal.inventory.members.iter().zip(&journal.stamps) {
        let selected = row.member == journal.inventory.active
            && observed(&source.join(".credentials.json"), uid, uid)?.map(|value| value.0)
                == Some(*wanted);
        if metadata(&host.join(&row.source_name))?.is_some()
            || metadata(&source.join(".pool-staging").join(&row.member))?.is_some()
            || (selected
                && metadata(&source.join(format!(".credentials.json.pool-{}", row.member)))?
                    .is_some())
            || (!selected
                && observed(
                    &source.join(format!(".credentials.json.pool-{}", row.member)),
                    uid,
                    uid,
                )?
                .map(|value| value.0)
                    != Some(*wanted))
        {
            return Err("claude-pool-import-recovery: member not settled at rest".into());
        }
    }
    drop(intent_lock);
    drop(source_lock);
    if metadata(&private.join("lanes/.claude-private-active"))?.is_none() {
        return superloop_machine_output::encode_json(
            &json!({"next":"init","member":journal.inventory.active}),
        )
        .map_err(|error| error.to_string());
    }
    let _source_lock = locked_file(&source_fd, ".refresh.lock", uid)?;
    let _intent_lock = locked_file(&source_fd, ".pool-intent.lock", uid)?;
    if observed(&source.join(".credentials.json"), uid, uid)?.map(|value| value.0)
        != journal
            .inventory
            .members
            .iter()
            .zip(&journal.stamps)
            .find_map(|(row, stamp)| (row.member == journal.inventory.active).then_some(*stamp))
    {
        return Err("claude-pool-import-recovery: active member is not the reviewed object".into());
    }
    if metadata(&private.join("lanes/.claude-private-active"))?.is_none() {
        return Err("claude-pool-import-recovery: private custody is not active".into());
    }
    publish_import_readings(host, &journal)?;
    record_first_move(
        owner,
        loop_name
            .to_str()
            .ok_or("claude-pool-import-layout: loop encoding")?,
        expected,
    )?;
    "complete".clone_into(&mut journal.phase);
    write_journal(host, &journal)?;
    superloop_machine_output::encode_json(
        &json!({"outcome":"imported","digest":expected,"members":journal.inventory.members,
        "active":journal.inventory.active}),
    )
    .map_err(|error| error.to_string())
}

fn scan_pool_carriers(options: &Options, roster: Option<&Inventory>) -> Result<()> {
    let mut homes = roster
        .into_iter()
        .flat_map(|roster| &roster.members)
        .filter_map(|row| row.former_host_path.parent())
        .map(|path| path.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    homes.push(
        options
            .owner
            .join(".config/loops")
            .join(&options.name)
            .join("claude")
            .to_string_lossy()
            .into_owned(),
    );
    homes.push(
        options
            .owner
            .join(".var/loops")
            .join(&options.name)
            .join("private/lanes/claude")
            .to_string_lossy()
            .into_owned(),
    );
    homes.sort();
    homes.dedup();
    #[cfg(debug_assertions)]
    let proc_root = std::env::var_os("SUPERLOOP_CLAUDE_MOVE_TEST_PROC")
        .map_or_else(|| PathBuf::from("/proc"), PathBuf::from);
    #[cfg(not(debug_assertions))]
    let proc_root = PathBuf::from("/proc");
    super::claude_scan::scan(&proc_root, &homes).map(|_| ())
}

#[allow(clippy::too_many_lines)]
pub(super) fn run(options: &Options, inventory_path: &Path) -> Result<String> {
    crate::home::require_namespace("claude-pool-import-namespace").map_err(|error| error.line())?;
    if !inventory_path.is_absolute() {
        return Err("claude-pool-import-inventory: absolute path required".into());
    }
    let roster = inventory(inventory_path)?;
    scan_pool_carriers(options, Some(&roster))?;
    crate::pinned::owner_executable(Path::new("/usr/bin/podman"), Uid::effective().as_raw())
        .map_err(|_| "claude-pool-import-program: podman pin refused")?;
    let executable =
        std::env::current_exe().map_err(|_| "claude-pool-import-program: unavailable")?;
    let words = [
        "unshare",
        executable
            .to_str()
            .ok_or("claude-pool-import-program: path encoding")?,
        "_pool-import-private",
        options
            .owner
            .to_str()
            .ok_or("claude-pool-import-owner: path encoding")?,
        &options.name,
        inventory_path
            .to_str()
            .ok_or("claude-pool-import-inventory: path encoding")?,
    ];
    // The mapped namespace stages and changes ownership only. Placement and
    // initialization cross through the registered loop entry, which owns the
    // loop identity, protected driver binding, and private HOME.
    for _ in 0..=roster.members.len() + 2 {
        let mut command = Command::new("/usr/bin/podman");
        command.args(words);
        if options.dry_run {
            command.arg("--dry-run");
        } else {
            command.args([
                "--expect-digest",
                options
                    .digest
                    .as_deref()
                    .ok_or("claude-pool-import-digest: absent")?,
            ]);
        }
        let output = command
            .output()
            .map_err(|_| "claude-pool-import-namespace: unavailable")?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
        }
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| "claude-pool-import-report: invalid JSON")?;
        let Some(next) = report["next"].as_str() else {
            return String::from_utf8(output.stdout)
                .map_err(|_| "claude-pool-import-report: invalid UTF-8".into());
        };
        if !matches!(next, "place" | "init") {
            return Err("claude-pool-import-report: invalid next act".into());
        }
        let member = report["member"]
            .as_str()
            .filter(|member| valid_label(member))
            .ok_or("claude-pool-import-report: member absent")?;
        let settings = crate::settings::Settings::read(
            &options
                .owner
                .join(".config/loops")
                .join(&options.name)
                .join("workers.toml"),
        )
        .map_err(|_| "claude-pool-import-entry: settings unavailable")?;
        let entry = settings
            .entry_bin
            .as_deref()
            .ok_or("claude-pool-import-entry: entry absent")?;
        let driver = settings
            .driver_argv
            .first()
            .ok_or("claude-pool-import-entry: driver absent")?;
        crate::pinned::owner_executable(entry, Uid::effective().as_raw())
            .map_err(|_| "claude-pool-import-entry: entry pin refused")?;
        crate::pinned::owner_executable(Path::new(driver), Uid::effective().as_raw())
            .map_err(|_| "claude-pool-import-entry: driver pin refused")?;
        crate::credential::boxed_claude_entry_call(
            entry,
            &options.name,
            Path::new(driver),
            if next == "place" {
                "pool-place"
            } else {
                "pool-init"
            },
            &["--member".to_owned(), member.to_owned()],
            std::time::Instant::now() + std::time::Duration::from_secs(30),
        )
        .map_err(|error| format!("claude-pool-import-entry: {error}"))?;
        stop_after(next)?;
    }
    Err("claude-pool-import-recovery: entry acts did not settle".into())
}

/// Run the checked mapped-namespace side of pool import.
/// # Errors
/// Refuses an unreviewed digest or unsupported mapped custody.
pub fn private_entry(args: &[String]) -> Result<String> {
    crate::home::require_namespace("claude-pool-import-namespace").map_err(|error| error.line())?;
    if !Uid::effective().is_root() {
        return Err("claude-pool-import-namespace: mapped root required".into());
    }
    let [owner, loop_name, inventory_path, tail @ ..] = args else {
        return Err("claude-pool-import-arguments: owner, loop and inventory required".into());
    };
    if !valid_label(loop_name)
        || !Path::new(owner).is_absolute()
        || !Path::new(inventory_path).is_absolute()
    {
        return Err("claude-pool-import-arguments: invalid path or loop".into());
    }
    let dry_run = matches!(tail, [flag] if flag == "--dry-run");
    let expected = match tail {
        [flag, digest]
            if flag == "--expect-digest"
                && digest.len() == 64
                && digest.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            Some(digest.as_str())
        }
        [flag] if flag == "--dry-run" => None,
        _ => return Err("claude-pool-import-arguments: preview or digest required".into()),
    };
    let owner = Path::new(owner);
    let host = owner.join(".config/loops").join(loop_name).join("claude");
    let private = owner.join(".var/loops").join(loop_name).join("private");
    let roster = inventory(Path::new(inventory_path))?;
    let former = owner.join(format!(".claude-{loop_name}"));
    if roster.members.iter().any(|row| {
        row.former_host_path != former.join(&row.source_name)
            && row.former_host_path != host.join(&row.source_name)
    }) {
        return Err("claude-pool-import-inventory: former host location is unsupported".into());
    }
    let private_meta =
        metadata(&private)?.ok_or("claude-pool-import-layout: private home absent")?;
    let uid = private_meta.uid();
    if uid == 0 || !private_meta.is_dir() || private_meta.mode() & 0o7777 != 0o700 {
        return Err("claude-pool-import-custody: private home identity is unsafe".into());
    }
    if dry_run {
        let (preview_digest, _, _) = preview(&host, &private, &roster, uid)?;
        return superloop_machine_output::encode_json(
            &json!({"outcome":"preview","digest":preview_digest,"members":roster.members,
            "active":roster.active,"host":host,"private":private}),
        )
        .map_err(|error| error.to_string());
    }
    apply(
        &host,
        &private,
        Path::new(inventory_path),
        roster,
        expected.ok_or("claude-pool-import-digest: absent")?,
        uid,
        private_meta.gid(),
    )
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RollbackBound {
    schema: u32,
    first_loop: bool,
    private_rollback_installed: bool,
    loop_name: String,
    import_digest: String,
    restore_active: String,
    reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FirstMoveClaim {
    schema: u32,
    loop_name: String,
    import_digest: String,
}

fn first_move_claim(owner: &Path) -> Result<Option<FirstMoveClaim>> {
    let path = owner.join(".config/loops/.claude-first-move.json");
    let Some(meta) = metadata(&path)? else {
        return Ok(None);
    };
    if !meta.is_file()
        || meta.uid() != Uid::effective().as_raw()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > 4096
    {
        return Err("claude-pool-first-move-claim: custody unsafe".into());
    }
    let claim: FirstMoveClaim = serde_json::from_slice(
        &fs::read(path).map_err(|_| "claude-pool-first-move-claim: unreadable")?,
    )
    .map_err(|_| "claude-pool-first-move-claim: invalid")?;
    if claim.schema != 1 || !valid_label(&claim.loop_name) || claim.import_digest.len() != 64 {
        return Err("claude-pool-first-move-claim: invalid".into());
    }
    Ok(Some(claim))
}

fn record_first_move(owner: &Path, loop_name: &str, digest: &str) -> Result<()> {
    let parent = owner.join(".config/loops");
    let meta = metadata(&parent)?.ok_or("claude-pool-first-move-claim: parent absent")?;
    if !meta.is_dir() || meta.uid() != Uid::effective().as_raw() || meta.mode() & 0o7777 != 0o700 {
        return Err("claude-pool-first-move-claim: parent unsafe".into());
    }
    if first_move_claim(owner)?.is_some() {
        return Ok(());
    }
    let bytes = serde_json::to_vec(&FirstMoveClaim {
        schema: 1,
        loop_name: loop_name.to_owned(),
        import_digest: digest.to_owned(),
    })
    .map_err(|_| "claude-pool-first-move-claim: encode")?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".claude-first-move.next.")
        .tempfile_in(&parent)
        .map_err(|_| "claude-pool-first-move-claim: stage")?;
    temporary
        .write_all(&bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| "claude-pool-first-move-claim: write")?;
    match temporary.persist_noclobber(parent.join(".claude-first-move.json")) {
        Ok(_) => {}
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err("claude-pool-first-move-claim: publish".into()),
    }
    File::open(&parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| "claude-pool-first-move-claim: sync")?;
    first_move_claim(owner)?.ok_or("claude-pool-first-move-claim: absent after publish")?;
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RollbackJournal {
    schema: u32,
    phase: String,
    digest: String,
    bound: RollbackBound,
    stamps: Vec<Stamp>,
    members: Vec<String>,
    destinations: Vec<PathBuf>,
    placements: Vec<String>,
    privately_enrolled: Vec<String>,
    return_readings: BTreeMap<String, serde_json::Value>,
    private_selected: String,
    destination: PathBuf,
    host_identity: DirectoryIdentity,
    private_identity: DirectoryIdentity,
    source_identity: DirectoryIdentity,
    target_identity: Option<DirectoryIdentity>,
}

fn capture_return_readings(
    host: &Path,
    imported: &Journal,
) -> Result<BTreeMap<String, serde_json::Value>> {
    let mut readings = imported.prior_readings.members.clone();
    if let Some(current) = checked_reading(&host.join("lane-pool.json"))?
        && current["schema"] == 2
    {
        for row in &imported.inventory.members {
            if let Some(value) = current["members"].get(&row.member)
                && value["member"] == row.member
                && value["observed_at"].is_u64()
                && value["status"].is_string()
            {
                readings.insert(row.member.clone(), value.clone());
            }
        }
    }
    Ok(readings)
}

fn restore_host_readings(host: &Path, imported: &Journal, record: &RollbackJournal) -> Result<()> {
    for (index, row) in imported.inventory.members.iter().enumerate() {
        if record.placements[index] == "retired" {
            continue;
        }
        let value = record
            .return_readings
            .get(&row.member)
            .cloned()
            .unwrap_or_else(|| json!({"status":"unavailable","observed_at":0}));
        let destination = record.destinations[index]
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("claude-pool-rollback-reading: destination name absent")?;
        let path = if destination == ".credentials.json" {
            host.join("lane-pool.json")
        } else if let Some(label) = destination.strip_prefix(".credentials.json.pool-") {
            host.join(format!("lane-pool.json.pool-{label}"))
        } else {
            return Err("claude-pool-rollback-reading: destination is not a pool slot".into());
        };
        write_host_reading(&path, &value)?;
    }
    Ok(())
}

fn retired_host_name(stamp: Stamp, offset: u32) -> Result<String> {
    // The verified member mtime supplies a stable UTC set-aside name across
    // preview, apply and restarts; wall-clock naming would change the digest.
    let instant = i128::from(stamp.modified_seconds) * 1_000_000_000
        + i128::from(stamp.modified_nanoseconds)
        + i128::from(offset);
    let seconds = i64::try_from(instant.div_euclid(1_000_000_000))
        .map_err(|_| "claude-pool-rollback-clock: out of range")?;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    // Civil date from the UTC epoch day, using the 400-year Gregorian cycle.
    let era_day = days + 719_468;
    let era = era_day.div_euclid(146_097);
    let day_of_era = era_day - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = month_index + if month_index < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    Ok(format!(
        ".credentials.json.retired-{:04}{:02}{:02}T{:02}{:02}{:02}.{:09}Z",
        year,
        month,
        day,
        day_seconds / 3_600,
        day_seconds / 60 % 60,
        day_seconds % 60,
        instant.rem_euclid(1_000_000_000)
    ))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReturningRecord {
    schema: u32,
    digest: String,
    loop_name: String,
}

fn returning_record(source: &Path, uid: u32) -> Result<Option<ReturningRecord>> {
    let path = source.join(".pool-returning.json");
    let Some(meta) = metadata(&path)? else {
        return Ok(None);
    };
    if !meta.is_file()
        || meta.uid() != uid
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > 4096
    {
        return Err("claude-pool-return-record: custody unsafe".into());
    }
    let record: ReturningRecord = serde_json::from_slice(
        &fs::read(path).map_err(|_| "claude-pool-return-record: unreadable")?,
    )
    .map_err(|_| "claude-pool-return-record: invalid")?;
    if record.schema != 1 || record.digest.len() != 64 || !valid_label(&record.loop_name) {
        return Err("claude-pool-return-record: invalid".into());
    }
    Ok(Some(record))
}

fn ensure_returning(
    source: &Path,
    uid: u32,
    gid: u32,
    loop_name: &str,
    digest: &str,
) -> Result<()> {
    if let Some(record) = returning_record(source, uid)? {
        if record.digest != digest || record.loop_name != loop_name {
            return Err("claude-pool-return-record: request differs".into());
        }
        return Ok(());
    }
    let bytes = serde_json::to_vec(&ReturningRecord {
        schema: 1,
        digest: digest.to_owned(),
        loop_name: loop_name.to_owned(),
    })
    .map_err(|_| "claude-pool-return-record: encode")?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".pool-returning.next.")
        .tempfile_in(source)
        .map_err(|_| "claude-pool-return-record: stage")?;
    fchown(
        temporary.as_file(),
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
    )
    .map_err(|_| "claude-pool-return-record: ownership unsupported")?;
    temporary
        .write_all(&bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| "claude-pool-return-record: write")?;
    temporary
        .persist_noclobber(source.join(".pool-returning.json"))
        .map_err(|_| "claude-pool-return-record: publish")?;
    File::open(source)
        .and_then(|file| file.sync_all())
        .map_err(|_| "claude-pool-return-record: sync")?;
    Ok(())
}

fn clear_returning(source: &Path, uid: u32, loop_name: &str, digest: &str) -> Result<()> {
    let Some(record) = returning_record(source, uid)? else {
        return Ok(());
    };
    if record.digest != digest || record.loop_name != loop_name {
        return Err("claude-pool-return-record: request differs".into());
    }
    fs::remove_file(source.join(".pool-returning.json"))
        .map_err(|_| "claude-pool-return-record: clear")?;
    File::open(source)
        .and_then(|file| file.sync_all())
        .map_err(|_| "claude-pool-return-record: sync")?;
    Ok(())
}

fn rollback_bound(
    path: &Path,
    owner: &Path,
    loop_name: &str,
    imported: &Journal,
) -> Result<RollbackBound> {
    // This temporary host return route ends in the release that installs
    // private rollback; the generic custody exception then ends for every loop.
    if first_move_claim(owner)?.is_none_or(|claim| claim.loop_name != loop_name) {
        return Err(
            "claude-pool-rollback-first-loop-claim: this host's first move belongs to another loop"
                .into(),
        );
    }
    let meta = metadata(path)?.ok_or("claude-pool-rollback-bound: absent")?;
    if !path.is_absolute()
        || !meta.is_file()
        || meta.uid() != Uid::effective().as_raw()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > 4096
    {
        return Err("claude-pool-rollback-bound: custody unsafe".into());
    }
    let bound: RollbackBound = serde_json::from_slice(
        &fs::read(path).map_err(|_| "claude-pool-rollback-bound: unreadable")?,
    )
    .map_err(|_| "claude-pool-rollback-bound: invalid")?;
    if bound.schema != 1
        || !bound.first_loop
        || bound.private_rollback_installed
        || bound.loop_name != loop_name
        || bound.import_digest != imported.preview_digest
        || bound.restore_active != imported.inventory.active
        || bound.reason.trim().is_empty()
        || bound.reason.len() > 512
    {
        return Err("claude-pool-rollback-first-loop-bound: explicit original-active authorization required".into());
    }
    Ok(bound)
}

fn rollback_record(host: &Path) -> Result<Option<RollbackJournal>> {
    let path = host.join(".pool-rollback.json");
    let Some(meta) = metadata(&path)? else {
        return Ok(None);
    };
    if !meta.is_file()
        || meta.uid() != Uid::effective().as_raw()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > 8 * 1024 * 1024
    {
        return Err("claude-pool-rollback-journal: custody unsafe".into());
    }
    let record: RollbackJournal = serde_json::from_slice(
        &fs::read(path).map_err(|_| "claude-pool-rollback-journal: unreadable")?,
    )
    .map_err(|_| "claude-pool-rollback-journal: invalid")?;
    if record.schema != 1 || !matches!(record.phase.as_str(), "pending" | "complete" | "reopened") {
        return Err("claude-pool-rollback-journal: invalid".into());
    }
    Ok(Some(record))
}

/// Refuse either host launch route until the recorded return completes.
/// # Errors
/// Refuses an unsafe or pending return journal.
pub fn refuse_pending_return(host: &Path) -> Result<()> {
    if rollback_record(host)?.is_some_and(|record| record.phase == "pending") {
        return Err(
            "claude-pool-return-pending: finish the recorded pool return with its digest".into(),
        );
    }
    Ok(())
}

/// Keep the old host driver from replacing member readings after a private import.
/// # Errors
/// Refuses a pending import or a completed import without its matching return.
pub fn refuse_host_after_import(host: &Path) -> Result<()> {
    let Some(imported) = read_journal(host)? else {
        return Ok(());
    };
    let returned = rollback_record(host)?.is_some_and(|record| {
        record.phase == "complete" && record.bound.import_digest == imported.preview_digest
    });
    if imported.phase != "complete" || !returned {
        return Err(
            "claude-pool-import-private: finish import or use the private launch route".into(),
        );
    }
    Ok(())
}

fn save_rollback(host: &Path, record: &RollbackJournal) -> Result<()> {
    let bytes = serde_json::to_vec(record).map_err(|_| "claude-pool-rollback-journal: encode")?;
    let mut file = tempfile::Builder::new()
        .prefix(".pool-rollback.next.")
        .tempfile_in(host)
        .map_err(|_| "claude-pool-rollback-journal: stage")?;
    file.write_all(&bytes)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|_| "claude-pool-rollback-journal: write")?;
    file.persist(host.join(".pool-rollback.json"))
        .map_err(|_| "claude-pool-rollback-journal: publish")?;
    File::open(host)
        .and_then(|file| file.sync_all())
        .map_err(|_| "claude-pool-rollback-journal: sync".into())
}

fn private_selected(source: &Path, uid: u32) -> Result<String> {
    let marker = source.join(".signin-pool-active");
    regular(&marker, uid)?.ok_or("claude-pool-rollback-selection: marker absent")?;
    let value = fs::read_to_string(marker)
        .map_err(|_| "claude-pool-rollback-selection: marker unreadable")?;
    let selected = value
        .strip_suffix('\n')
        .ok_or("claude-pool-rollback-selection: marker invalid")?;
    if !valid_label(selected) {
        return Err("claude-pool-rollback-selection: marker invalid".into());
    }
    Ok(selected.to_owned())
}

fn private_slot(source: &Path, selected: &str, member: &str) -> PathBuf {
    if selected == member {
        source.join(".credentials.json")
    } else {
        source.join(format!(".credentials.json.pool-{member}"))
    }
}

fn rollback_destination(owner: &Path, loop_name: &str, imported: &Journal) -> Result<PathBuf> {
    let old = owner.join(format!(".claude-{loop_name}"));
    let current = owner.join(".config/loops").join(loop_name).join("claude");
    let parent = imported
        .inventory
        .members
        .first()
        .and_then(|row| row.former_host_path.parent())
        .ok_or("claude-pool-rollback-provenance: missing former home")?;
    if parent != old && parent != current {
        return Err("claude-pool-rollback-provenance: former home unsupported".into());
    }
    for row in &imported.inventory.members {
        if row.former_host_path.parent() != Some(parent)
            || row.former_host_path.file_name() != Some(row.source_name.as_ref())
        {
            return Err("claude-pool-rollback-provenance: member location differs".into());
        }
    }
    Ok(current)
}

#[allow(clippy::too_many_lines)]
fn rollback_preview(
    owner: &Path,
    loop_name: &str,
    bound_path: &Path,
) -> Result<(String, RollbackJournal)> {
    // A shared import/return member walk is possible, but import delegates
    // placement to the entered provider while return changes mapped ownership
    // here. Keep the custody steps visible until the shared-walk backlog item
    // can cover both directions with restart tests.
    let host = owner.join(".config/loops").join(loop_name).join("claude");
    let private = owner.join(".var/loops").join(loop_name).join("private");
    let source = private.join("lanes/claude");
    let imported = read_journal(&host)?.ok_or("claude-pool-rollback-import: journal absent")?;
    if imported.phase != "complete" {
        return Err("claude-pool-rollback-import: import unsettled".into());
    }
    let bound = rollback_bound(bound_path, owner, loop_name, &imported)?;
    let destination = rollback_destination(owner, loop_name, &imported)?;
    let selected = private_selected(
        &source,
        metadata(&private)?
            .ok_or("claude-pool-rollback-custody: private home absent")?
            .uid(),
    )?;
    let selection: serde_json::Value = serde_json::from_slice(
        &fs::read(source.join(".pool-selection.json"))
            .map_err(|_| "claude-pool-rollback-selection: record unreadable")?,
    )
    .map_err(|_| "claude-pool-rollback-selection: record invalid")?;
    if selection["active"] != selected || selection["schema"] != 1 {
        return Err("claude-pool-rollback-selection: marker and record differ".into());
    }
    if let Some(meta) = metadata(&source.join(".pool-switch.json"))? {
        if !meta.is_file()
            || meta.uid()
                != metadata(&private)?
                    .ok_or("claude-pool-rollback-custody: private home absent")?
                    .uid()
        {
            return Err("claude-pool-rollback-selection: switch journal unsafe".into());
        }
        let switch: serde_json::Value = serde_json::from_slice(
            &fs::read(source.join(".pool-switch.json"))
                .map_err(|_| "claude-pool-rollback-selection: switch journal unreadable")?,
        )
        .map_err(|_| "claude-pool-rollback-selection: switch journal invalid")?;
        if switch["phase"] == "pending" {
            return Err("claude-pool-rollback-selection: switch unsettled".into());
        }
    }
    let target_meta = metadata(&destination)?;
    if let Some(meta) = &target_meta
        && (!meta.is_dir()
            || meta.uid() != Uid::effective().as_raw()
            || meta.mode() & 0o7777 != 0o700)
    {
        return Err("claude-pool-rollback-custody: former home unsafe".into());
    }
    let private_meta =
        metadata(&private)?.ok_or("claude-pool-rollback-custody: private home absent")?;
    let host_meta = metadata(&host)?.ok_or("claude-pool-rollback-custody: host home absent")?;
    let source_meta = metadata(&source)?.ok_or("claude-pool-rollback-custody: source absent")?;
    let target_parent = destination
        .parent()
        .ok_or("claude-pool-rollback-destination: parent absent")?;
    let parent_meta =
        metadata(target_parent)?.ok_or("claude-pool-rollback-destination: parent absent")?;
    if !parent_meta.is_dir()
        || parent_meta.uid() != Uid::effective().as_raw()
        || parent_meta.mode() & 0o7777 != 0o700
    {
        return Err("claude-pool-rollback-custody: destination parent unsafe".into());
    }
    if [
        host_meta.dev(),
        source_meta.dev(),
        parent_meta.dev(),
        target_meta
            .as_ref()
            .map_or_else(|| private_meta.dev(), fs::Metadata::dev),
    ]
    .into_iter()
    .any(|device| device != private_meta.dev())
    {
        return Err("claude-pool-rollback-cross-device: source and destination differ".into());
    }
    let mut stamps = Vec::new();
    let mut members = Vec::new();
    let mut destinations = Vec::new();
    let mut placements = Vec::new();
    for (index, row) in imported.inventory.members.iter().enumerate() {
        let slot = private_slot(&source, &selected, &row.member);
        let retired = source.join(".pool-retired").join(&row.member);
        let live = regular(
            &slot,
            metadata(&private)?
                .ok_or("claude-pool-rollback-custody: private home absent")?
                .uid(),
        )?;
        let retired_stamp = regular(
            &retired,
            metadata(&private)?
                .ok_or("claude-pool-rollback-custody: private home absent")?
                .uid(),
        )?;
        if live.is_some() == retired_stamp.is_some() {
            return Err("claude-pool-rollback-copy-or-missing: member ambiguous".into());
        }
        let target = if retired_stamp.is_some() {
            destination.join(retired_host_name(
                retired_stamp
                    .ok_or("claude-pool-rollback-copy-or-missing: retired member absent")?,
                u32::try_from(index)
                    .map_err(|_| "claude-pool-rollback-roster: too many members")?,
            )?)
        } else {
            destination.join(&row.source_name)
        };
        if metadata(&target)?.is_some() {
            return Err("claude-pool-rollback-collision: destination occupied".into());
        }
        placements.push(if retired_stamp.is_some() {
            "retired".to_owned()
        } else if selected == row.member {
            "active".to_owned()
        } else {
            "resting".to_owned()
        });
        destinations.push(target);
        members.push(row.member.clone());
        stamps.push(
            live.or(retired_stamp)
                .ok_or("claude-pool-rollback-copy-or-missing: member absent")?,
        );
    }
    let imported_labels: BTreeSet<_> = imported
        .inventory
        .members
        .iter()
        .map(|row| row.member.as_str())
        .collect();
    let mut privately_enrolled = BTreeSet::new();
    if !imported_labels.contains(selected.as_str()) {
        privately_enrolled.insert(selected.clone());
    }
    for directory in [&source, &source.join(".pool-retired")] {
        for entry in fs::read_dir(directory)
            .map_err(|_| "claude-pool-rollback-roster: private directory unreadable")?
        {
            let entry =
                entry.map_err(|_| "claude-pool-rollback-roster: private entry unreadable")?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let label = if directory == &source {
                name.strip_prefix(".credentials.json.pool-")
            } else {
                Some(name.as_ref())
            };
            if let Some(label) =
                label.filter(|label| valid_label(label) && !imported_labels.contains(label))
            {
                privately_enrolled.insert(label.to_owned());
            }
        }
    }
    let privately_enrolled: Vec<_> = privately_enrolled.into_iter().collect();
    if imported
        .inventory
        .members
        .iter()
        .zip(&placements)
        .any(|(row, placement)| row.member == bound.restore_active && placement == "retired")
    {
        return Err("claude-pool-rollback-active: restored active member is retired".into());
    }
    let return_readings = capture_return_readings(&host, &imported)?;
    let plan = json!({"schema":1,"bound":bound,"import_digest":imported.preview_digest,
        "destination":destination,"selected":selected,"stamps":stamps,
        "members":members,"destinations":destinations,"placements":placements,
        "privately_enrolled":privately_enrolled,"return_readings":return_readings,
        "private":private,"host":host,
        "host_identity":[host_meta.dev(),host_meta.ino()],
        "private_identity":[private_meta.dev(),private_meta.ino()],
        "source_identity":[source_meta.dev(),source_meta.ino()],
        "destination_identity":target_meta.as_ref().map(|meta| [meta.dev(),meta.ino()])});
    let plan_digest = digest(plan.to_string().as_bytes());
    Ok((
        plan_digest.clone(),
        RollbackJournal {
            schema: 1,
            phase: "pending".to_owned(),
            digest: plan_digest,
            bound,
            stamps,
            members,
            destinations,
            placements,
            privately_enrolled,
            return_readings,
            private_selected: selected,
            destination,
            host_identity: DirectoryIdentity {
                device: host_meta.dev(),
                inode: host_meta.ino(),
            },
            private_identity: DirectoryIdentity {
                device: private_meta.dev(),
                inode: private_meta.ino(),
            },
            source_identity: DirectoryIdentity {
                device: source_meta.dev(),
                inode: source_meta.ino(),
            },
            target_identity: target_meta.as_ref().map(|meta| DirectoryIdentity {
                device: meta.dev(),
                inode: meta.ino(),
            }),
        },
    ))
}

#[allow(clippy::too_many_lines)]
fn rollback_apply(
    owner: &Path,
    loop_name: &str,
    bound_path: &Path,
    expected: &str,
) -> Result<String> {
    let host = owner.join(".config/loops").join(loop_name).join("claude");
    let private = owner.join(".var/loops").join(loop_name).join("private");
    let source = private.join("lanes/claude");
    let uid = metadata(&private)?
        .ok_or("claude-pool-rollback-custody: private home absent")?
        .uid();
    let gid = metadata(&private)?
        .ok_or("claude-pool-rollback-custody: private home absent")?
        .gid();
    let owner_fd = super::claude_fs::Directory::open(owner, owner, false)?;
    let source_fd = pinned_dir(
        &*owner_fd.file,
        &Path::new(".var/loops")
            .join(loop_name)
            .join("private/lanes/claude"),
    )?;
    let source_lock = locked_file(&source_fd, ".refresh.lock", uid)?;
    let intent_lock = locked_file(&source_fd, ".pool-intent.lock", uid)?;
    let imported = read_journal(&host)?.ok_or("claude-pool-rollback-import: journal absent")?;
    if imported.phase != "complete" {
        return Err("claude-pool-rollback-import: import unsettled".into());
    }
    let bound = rollback_bound(bound_path, owner, loop_name, &imported)?;
    let saved = rollback_record(&host)?;
    let fresh = saved
        .as_ref()
        .is_none_or(|record| record.phase == "reopened")
        || saved.as_ref().is_some_and(|record| {
            record.phase == "complete" && record.bound.import_digest != imported.preview_digest
        });
    let mut record = if fresh {
        let (actual, record) = rollback_preview(owner, loop_name, bound_path)?;
        if actual != expected {
            return Err("claude-pool-rollback-digest: repeat --dry-run".into());
        }
        record
    } else if let Some(record) = saved {
        if record.digest != expected
            || record.bound != bound
            || record.stamps.len() != imported.inventory.members.len()
            || record.members.len() != record.stamps.len()
            || record.destinations.len() != record.stamps.len()
            || record.placements.len() != record.stamps.len()
        {
            return Err("claude-pool-rollback-journal: request differs".into());
        }
        record
    } else {
        return Err("claude-pool-rollback-journal: absent after preview".into());
    };
    if record.phase == "complete" {
        clear_returning(&source, uid, loop_name, expected)?;
        return superloop_machine_output::encode_json(
            &json!({"outcome":"unchanged","digest":record.digest}),
        )
        .map_err(|error| error.to_string());
    }
    if !fresh {
        ensure_returning(&source, uid, gid, loop_name, expected)?;
    }
    if record.destination != rollback_destination(owner, loop_name, &imported)? {
        return Err("claude-pool-rollback-provenance: destination changed".into());
    }
    for (path, identity) in [
        (&host, record.host_identity),
        (&private, record.private_identity),
        (&source, record.source_identity),
    ] {
        let meta = metadata(path)?.ok_or("claude-pool-rollback-recovery: directory absent")?;
        if meta.dev() != identity.device || meta.ino() != identity.inode {
            return Err("claude-pool-rollback-recovery: directory replaced".into());
        }
    }
    let marker = private.join("lanes/.claude-private-active");
    // Validate the entire recorded walk before closing the private gate. On a
    // fresh return, failed preflight leaves the loop usable so operations can
    // correct a changed or missing member before repeating this digest.
    if fresh {
        stop_after("rollback-preflight")?;
    }
    for (index, row) in imported.inventory.members.iter().enumerate() {
        let paths = [
            private_slot(&source, &record.private_selected, &row.member),
            source.join(".pool-retired").join(&row.member),
            source.join(".pool-staging").join(&row.member),
            record.destinations[index].clone(),
        ];
        let present = paths
            .iter()
            .map(|path| observed(path, 0, uid))
            .collect::<Result<Vec<_>>>()?;
        if present.iter().filter(|place| place.is_some()).count() != 1 {
            return Err(
                "claude-pool-rollback-copy-or-missing: member ambiguous before gate".into(),
            );
        }
        if present.iter().flatten().next().map(|value| value.0) != Some(record.stamps[index]) {
            return Err("claude-pool-rollback-recovery: member changed before gate".into());
        }
    }
    if fresh {
        ensure_returning(&source, uid, gid, loop_name, expected)?;
        save_rollback(&host, &record)?;
        stop_after("rollback-journal")?;
    }
    if let Some(meta) = metadata(&marker)? {
        if !meta.is_file()
            || meta.uid() != uid
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
        {
            return Err("claude-pool-rollback-marker: custody unsafe".into());
        }
        fs::remove_file(&marker)
            .map_err(|_| "claude-pool-rollback-marker: cannot close private gate")?;
        File::open(private.join("lanes"))
            .and_then(|file| file.sync_all())
            .map_err(|_| "claude-pool-rollback-marker: sync failed")?;
        stop_after("rollback-gate")?;
    }
    if metadata(&record.destination)?.is_none() {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&record.destination)
            .map_err(|_| "claude-pool-rollback-destination: cannot create former home")?;
        File::open(owner)
            .and_then(|file| file.sync_all())
            .map_err(|_| "claude-pool-rollback-destination: sync failed")?;
    }
    let target = super::claude_fs::Directory::open(owner, &record.destination, false)?;
    let stage_fd = pinned_dir(&source_fd, Path::new(".pool-staging"))?;
    let target_meta =
        metadata(&record.destination)?.ok_or("claude-pool-rollback-destination: absent")?;
    if !target_meta.is_dir() || target_meta.uid() != 0 || target_meta.mode() & 0o7777 != 0o700 {
        return Err("claude-pool-rollback-destination: custody unsafe".into());
    }
    let target_identity = DirectoryIdentity {
        device: target_meta.dev(),
        inode: target_meta.ino(),
    };
    if let Some(expected_identity) = record.target_identity {
        if expected_identity != target_identity {
            return Err("claude-pool-rollback-recovery: destination replaced".into());
        }
    } else {
        record.target_identity = Some(target_identity);
        save_rollback(&host, &record)?;
    }
    stop_after("rollback-directory")?;
    for (index, ((row, wanted), target_path)) in imported
        .inventory
        .members
        .iter()
        .zip(&record.stamps)
        .zip(&record.destinations)
        .enumerate()
    {
        if record.members.get(index) != Some(&row.member) {
            return Err("claude-pool-rollback-journal: member order changed".into());
        }
        if target_path.parent() != Some(record.destination.as_path()) {
            return Err("claude-pool-rollback-journal: destination escaped".into());
        }
        let live = private_slot(&source, &record.private_selected, &row.member);
        let retired = source.join(".pool-retired").join(&row.member);
        let from_live = observed(&live, 0, uid)?;
        let from_retired = observed(&retired, 0, uid)?;
        let staged = source.join(".pool-staging").join(&row.member);
        let from_stage = observed(&staged, 0, uid)?;
        let returned = observed(target_path, 0, uid)?;
        if [
            from_live.is_some(),
            from_retired.is_some(),
            from_stage.is_some(),
            returned.is_some(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count()
            != 1
        {
            return Err("claude-pool-rollback-copy-or-missing: member ambiguous".into());
        }
        let actual = from_live
            .or(from_retired)
            .or(from_stage)
            .or(returned)
            .ok_or("claude-pool-rollback-copy-or-missing: member absent")?
            .0;
        if actual != *wanted {
            return Err("claude-pool-rollback-recovery: member identity changed".into());
        }
        if returned.is_none() {
            let retired_fd = pinned_dir(&source_fd, Path::new(".pool-retired"))?;
            let origin_fd = if from_live.is_some() {
                &source_fd
            } else {
                &retired_fd
            };
            let origin = if from_live.is_some() { &live } else { &retired };
            let origin_name = origin
                .file_name()
                .ok_or("claude-pool-rollback-layout: source name absent")?;
            if from_stage.is_none() {
                stop_after("rollback-pre-rename")?;
                renameat2(
                    origin_fd,
                    Path::new(origin_name),
                    &stage_fd,
                    row.member.as_str(),
                    RenameFlags::RENAME_NOREPLACE,
                )
                .map_err(|error| match error {
                    Errno::EXDEV => {
                        "claude-pool-rollback-cross-device: staging rename unsupported".to_owned()
                    }
                    Errno::EEXIST => "claude-pool-rollback-collision: staging occupied".to_owned(),
                    _ => "claude-pool-rollback-recovery: staging rename failed".to_owned(),
                })?;
                stop_after("rollback-stage")?;
            }
            let held = openat2(
                &stage_fd,
                row.member.as_str(),
                OpenHow::new()
                    .flags(OFlag::O_RDONLY | OFlag::O_CLOEXEC)
                    .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
            )
            .map_err(|_| "claude-pool-rollback-custody: cannot pin member")?;
            let stat =
                fstat(&held).map_err(|_| "claude-pool-rollback-custody: cannot stat member")?;
            if crate::device_number(stat.st_dev) != wanted.device
                || stat.st_ino != wanted.inode
                || stat.st_size < 0
                || stat.st_size.cast_unsigned() != wanted.size
                || stat.st_mtime != wanted.modified_seconds
                || stat.st_mtime_nsec != wanted.modified_nanoseconds
                || stat.st_nlink != 1
                || stat.st_mode & 0o7777 != 0o600
                || stat.st_mode & libc::S_IFMT != libc::S_IFREG
            {
                if from_stage.is_none() {
                    renameat2(
                        &stage_fd,
                        row.member.as_str(),
                        origin_fd,
                        Path::new(origin_name),
                        RenameFlags::RENAME_NOREPLACE,
                    )
                    .map_err(|_| "claude-pool-rollback-raced: original slot occupied; restore staged member")?;
                }
                return Err("claude-pool-rollback-raced: member changed before move".into());
            }
            if stat.st_uid == uid {
                fchown(&held, Some(Uid::from_raw(0)), Some(Gid::from_raw(0)))
                    .map_err(|_| "claude-pool-rollback-custody: mapped ownership unsupported")?;
                stop_after("rollback-chown")?;
            }
            renameat2(
                &stage_fd,
                row.member.as_str(),
                &*target.file,
                target_path
                    .file_name()
                    .ok_or("claude-pool-rollback-layout: destination name absent")?,
                RenameFlags::RENAME_NOREPLACE,
            )
            .map_err(|error| match error {
                Errno::EXDEV => "claude-pool-rollback-cross-device: rename unsupported".to_owned(),
                Errno::EEXIST => "claude-pool-rollback-collision: former slot occupied".to_owned(),
                _ => "claude-pool-rollback-recovery: rename failed".to_owned(),
            })?;
            File::open(source.join(".pool-staging"))
                .and_then(|file| file.sync_all())
                .map_err(|_| "claude-pool-rollback-sync: private source failed")?;
            File::open(&record.destination)
                .and_then(|file| file.sync_all())
                .map_err(|_| "claude-pool-rollback-sync: host destination failed")?;
            stop_after("rollback-rename")?;
        }
    }
    restore_host_readings(&host, &imported, &record)?;
    stop_after("rollback-readings")?;
    let marker_path = record.destination.join(".signin-pool-active");
    if metadata(&marker_path)?.is_none() {
        let mut marker_file = tempfile::Builder::new()
            .prefix(".signin-pool.next.")
            .tempfile_in(&record.destination)
            .map_err(|_| "claude-pool-rollback-marker: stage failed")?;
        marker_file
            .write_all(format!("{}\n", bound.restore_active).as_bytes())
            .and_then(|()| marker_file.as_file().sync_all())
            .map_err(|_| "claude-pool-rollback-marker: write failed")?;
        marker_file
            .persist_noclobber(&marker_path)
            .map_err(|_| "claude-pool-rollback-marker: occupied")?;
        File::open(&record.destination)
            .and_then(|file| file.sync_all())
            .map_err(|_| "claude-pool-rollback-marker: sync failed")?;
        stop_after("rollback-marker")?;
    } else {
        regular(&marker_path, 0)?.ok_or("claude-pool-rollback-marker: absent")?;
        if fs::read_to_string(&marker_path)
            .map_err(|_| "claude-pool-rollback-marker: unreadable")?
            != format!("{}\n", bound.restore_active)
        {
            return Err("claude-pool-rollback-marker: differs".into());
        }
    }
    "complete".clone_into(&mut record.phase);
    save_rollback(&host, &record)?;
    clear_returning(&source, uid, loop_name, expected)?;
    drop(intent_lock);
    drop(source_lock);
    superloop_machine_output::encode_json(&json!({"outcome":"restored","digest":record.digest,
        "active":bound.restore_active,"members":imported.inventory.members}))
    .map_err(|error| error.to_string())
}

fn rollback_reopen(
    owner: &Path,
    loop_name: &str,
    bound_path: &Path,
    expected: &str,
) -> Result<String> {
    let host = owner.join(".config/loops").join(loop_name).join("claude");
    let private = owner.join(".var/loops").join(loop_name).join("private");
    let source = private.join("lanes/claude");
    let home_meta =
        metadata(&private)?.ok_or("claude-pool-rollback-reopen: private home absent")?;
    let uid = home_meta.uid();
    let gid = home_meta.gid();
    let owner_fd = super::claude_fs::Directory::open(owner, owner, false)?;
    let source_fd = pinned_dir(
        &*owner_fd.file,
        &Path::new(".var/loops")
            .join(loop_name)
            .join("private/lanes/claude"),
    )?;
    let _source_lock = locked_file(&source_fd, ".refresh.lock", uid)?;
    let _intent_lock = locked_file(&source_fd, ".pool-intent.lock", uid)?;
    let imported = read_journal(&host)?.ok_or("claude-pool-rollback-reopen: import absent")?;
    rollback_bound(bound_path, owner, loop_name, &imported)?;
    let mut record = rollback_record(&host)?.ok_or("claude-pool-rollback-reopen: return absent")?;
    if record.digest != expected || !matches!(record.phase.as_str(), "pending" | "reopened") {
        return Err("claude-pool-rollback-reopen: pending digest required".into());
    }
    if record.phase == "pending" {
        let returning = returning_record(&source, uid)?
            .ok_or("claude-pool-rollback-reopen: private return record absent")?;
        if returning.digest != expected || returning.loop_name != loop_name {
            return Err("claude-pool-rollback-reopen: private return record differs".into());
        }
        if record.destinations.len() != imported.inventory.members.len() {
            return Err("claude-pool-rollback-reopen: member count differs".into());
        }
        for (row, target) in imported.inventory.members.iter().zip(&record.destinations) {
            if target.parent() != Some(record.destination.as_path()) {
                return Err("claude-pool-rollback-reopen: destination escaped".into());
            }
            let live = private_slot(&source, &record.private_selected, &row.member);
            let retired = source.join(".pool-retired").join(&row.member);
            let live = observed(&live, uid, uid)?;
            let retired = observed(&retired, uid, uid)?;
            if live.is_some() == retired.is_some()
                || metadata(&source.join(".pool-staging").join(&row.member))?.is_some()
                || metadata(target)?.is_some()
            {
                return Err(
                    "claude-pool-rollback-reopen: a member has moved; finish the return".into(),
                );
            }
        }
        let marker = private.join("lanes/.claude-private-active");
        if metadata(&marker)?.is_none() {
            let lanes = private.join("lanes");
            let mut staged = tempfile::Builder::new()
                .prefix(".claude-private-active.next.")
                .tempfile_in(&lanes)
                .map_err(|_| "claude-pool-rollback-reopen: marker stage failed")?;
            fchown(
                staged.as_file(),
                Some(Uid::from_raw(uid)),
                Some(Gid::from_raw(gid)),
            )
            .map_err(|_| "claude-pool-rollback-reopen: marker ownership failed")?;
            staged
                .write_all(b"active\n")
                .and_then(|()| staged.as_file().sync_all())
                .map_err(|_| "claude-pool-rollback-reopen: marker write failed")?;
            staged
                .persist_noclobber(&marker)
                .map_err(|_| "claude-pool-rollback-reopen: marker occupied")?;
            File::open(&lanes)
                .and_then(|file| file.sync_all())
                .map_err(|_| "claude-pool-rollback-reopen: marker sync failed")?;
        } else {
            regular(&marker, uid)?.ok_or("claude-pool-rollback-reopen: marker absent")?;
        }
        "reopened".clone_into(&mut record.phase);
        save_rollback(&host, &record)?;
    }
    clear_returning(&source, uid, loop_name, expected)?;
    superloop_machine_output::encode_json(&json!({"outcome":"reopened","digest":expected}))
        .map_err(|error| error.to_string())
}

pub(super) fn rollback_run(options: &Options, bound_path: &Path) -> Result<String> {
    crate::home::require_namespace("claude-pool-rollback-namespace")
        .map_err(|error| error.line())?;
    if !bound_path.is_absolute() {
        return Err("claude-pool-rollback-bound: absolute path required".into());
    }
    let host = options
        .owner
        .join(".config/loops")
        .join(&options.name)
        .join("claude");
    let journal = read_journal(&host)?;
    scan_pool_carriers(options, journal.as_ref().map(|record| &record.inventory))?;
    crate::pinned::owner_executable(Path::new("/usr/bin/podman"), Uid::effective().as_raw())
        .map_err(|_| "claude-pool-rollback-program: podman pin refused")?;
    let executable =
        std::env::current_exe().map_err(|_| "claude-pool-rollback-program: unavailable")?;
    let mut command = Command::new("/usr/bin/podman");
    command
        .arg("unshare")
        .arg(executable)
        .arg("_pool-rollback-private")
        .arg(&options.owner)
        .arg(&options.name)
        .arg(bound_path);
    if options.reopen {
        command.arg("--reopen").arg(
            options
                .digest
                .as_deref()
                .ok_or("claude-pool-rollback-reopen: digest absent")?,
        );
    } else if options.dry_run {
        command.arg("--dry-run");
    } else {
        command.arg("--expect-digest").arg(
            options
                .digest
                .as_deref()
                .ok_or("claude-pool-rollback-digest: absent")?,
        );
    }
    let output = command
        .output()
        .map_err(|_| "claude-pool-rollback-namespace: unavailable")?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    String::from_utf8(output.stdout)
        .map_err(|_| "claude-pool-rollback-report: invalid UTF-8".into())
}

/// Preview or apply the explicit first-loop reverse move in a mapped namespace.
/// # Errors
/// Refuses a missing first-loop bound, changed preview, or unsafe custody.
pub fn rollback_private_entry(args: &[String]) -> Result<String> {
    crate::home::require_namespace("claude-pool-rollback-namespace")
        .map_err(|error| error.line())?;
    if !Uid::effective().is_root() {
        return Err("claude-pool-rollback-namespace: mapped root required".into());
    }
    let [owner, loop_name, bound_path, tail @ ..] = args else {
        return Err("claude-pool-rollback-arguments: owner, loop and bound required".into());
    };
    if !Path::new(owner).is_absolute()
        || !Path::new(bound_path).is_absolute()
        || !valid_label(loop_name)
    {
        return Err("claude-pool-rollback-arguments: invalid path or loop".into());
    }
    let owner = Path::new(owner);
    let bound_path = Path::new(bound_path);
    match tail {
        [flag] if flag == "--dry-run" => {
            let (digest, record) = rollback_preview(owner, loop_name, bound_path)?;
            let members: Vec<_> = record
                .members
                .iter()
                .enumerate()
                .map(|(index, member)| {
                    json!({
                        "member": member,
                        "private_placement": record.placements[index],
                        "destination": record.destinations[index],
                    })
                })
                .collect();
            superloop_machine_output::encode_json(&json!({"outcome":"preview","digest":digest,
                "active":record.bound.restore_active,"destination":record.destination,
                "members":members,"privately_enrolled":record.privately_enrolled}))
            .map_err(|error| error.to_string())
        }
        [flag, expected]
            if flag == "--expect-digest"
                && expected.len() == 64
                && expected.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            rollback_apply(owner, loop_name, bound_path, expected)
        }
        [flag, expected]
            if flag == "--reopen"
                && expected.len() == 64
                && expected.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            rollback_reopen(owner, loop_name, bound_path, expected)
        }
        _ => Err("claude-pool-rollback-arguments: preview or digest required".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf, Inventory) {
        let root = tempfile::tempdir().expect("fixture");
        let host = root.path().join(".config/loops/alpha/claude");
        let private = root.path().join(".var/loops/alpha/private");
        fs::create_dir_all(&host).expect("host home");
        fs::create_dir_all(private.join("lanes/claude/.pool-staging")).expect("private source");
        for directory in [
            host.clone(),
            private.clone(),
            private.join("lanes/claude"),
            private.join("lanes/claude/.pool-staging"),
        ] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                .expect("private directory mode");
        }
        fs::write(host.join(".credentials.json"), b"synthetic-member").expect("member");
        fs::set_permissions(
            host.join(".credentials.json"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("member mode");
        let inventory = Inventory {
            schema: 1,
            active: "a".to_owned(),
            members: vec![RosterEntry {
                member: "a".to_owned(),
                source_name: ".credentials.json".to_owned(),
                former_host_path: root.path().join(".claude-alpha/.credentials.json"),
                prior_reading_member: Some("old-a".to_owned()),
            }],
        };
        (root, host, private, inventory)
    }

    /// # Panics
    /// Panics if the reviewed active label can name a resting host file.
    /// ´test:unit:claude-pool-import-active-row-names-host-active-file´
    #[test]
    fn claude_pool_import_active_row_names_host_active_file() {
        let (root, _host, _private, mut roster) = fixture();
        let path = root.path().join("inventory.json");
        roster.members[0].source_name = ".credentials.json.pool-a".to_owned();
        fs::write(&path, serde_json::to_vec(&roster).expect("inventory JSON"))
            .expect("inventory file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("inventory mode");
        assert!(inventory(&path).is_err());
    }

    /// # Panics
    /// Panics if metadata changes do not change the preview digest or a duplicate is admitted.
    /// ´test:unit:claude-pool-import-preview-binds-member-and-refuses-copy´
    #[test]
    fn claude_pool_import_preview_binds_member_and_refuses_copy() {
        let (_root, host, private, inventory) = fixture();
        let uid = Uid::effective().as_raw();
        let (before, _, _) = preview(&host, &private, &inventory, uid).expect("preview");
        fs::write(host.join(".credentials.json"), b"changed-synthetic-member").expect("change");
        let (after, _, _) = preview(&host, &private, &inventory, uid).expect("new preview");
        assert_ne!(before, after);
        fs::write(
            host.join("lane-pool.json"),
            b"{\"status\":\"rejected\",\"observed_at\":1}",
        )
        .expect("prior reading");
        fs::set_permissions(
            host.join("lane-pool.json"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("reading mode");
        let (with_reading, _, _) =
            preview(&host, &private, &inventory, uid).expect("reading preview");
        assert_ne!(after, with_reading);
        fs::write(private.join("lanes/claude/.pool-staging/a"), b"duplicate")
            .expect("copy fixture");
        assert_eq!(
            preview(&host, &private, &inventory, uid).expect_err("copy"),
            "claude-pool-import-copy: private member already exists"
        );
    }

    /// # Panics
    /// Panics if an unreviewed host member or label collision is accepted.
    /// ´test:unit:claude-pool-import-refuses-unknown-layout-and-collision´
    #[test]
    fn claude_pool_import_refuses_unknown_layout_and_collision() {
        let (root, host, private, mut reviewed) = fixture();
        let uid = Uid::effective().as_raw();
        fs::write(host.join(".credentials.json.pool-unknown"), b"unreviewed").expect("unknown");
        assert_eq!(
            preview(&host, &private, &reviewed, uid).expect_err("unknown"),
            "claude-pool-import-layout: unexpected=[\".credentials.json.pool-unknown\"] missing=[]"
        );
        reviewed.members.push(reviewed.members[0].clone());
        let path = root.path().join("inventory.json");
        fs::write(&path, serde_json::to_vec(&reviewed).expect("encode")).expect("inventory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode");
        assert_eq!(
            inventory(&path).err().expect("collision"),
            "claude-pool-import-inventory: duplicate or invalid member"
        );
    }
}
