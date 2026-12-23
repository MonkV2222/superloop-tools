//! Reviewed, move-only import of a host Claude pool into private staging.

use super::{
    Result,
    claude::{Options, digest},
};
use nix::errno::Errno;
use nix::fcntl::{
    FcntlArg, FdFlag, Flock, FlockArg, OFlag, OpenHow, RenameFlags, ResolveFlag, fcntl, openat2,
    renameat2,
};
use nix::sys::stat::fstat;
use nix::unistd::{Gid, Uid, fchown};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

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
            device: stat.st_dev,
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
    host_home: PathBuf,
    private_home: PathBuf,
    host_identity: DirectoryIdentity,
    private_identity: DirectoryIdentity,
    source_identity: DirectoryIdentity,
    staging_identity: DirectoryIdentity,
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
            || !(row.source_name == ".credentials.json"
                || row
                    .source_name
                    .strip_prefix(".credentials.json.pool-")
                    .is_some_and(valid_label))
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
        || meta.len() > 32_768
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
) -> Result<(String, Vec<Stamp>)> {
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
    if listed
        != inventory
            .members
            .iter()
            .map(|row| row.source_name.clone())
            .collect()
    {
        return Err("claude-pool-import-layout: unknown or missing host member".into());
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
    let plan = json!({"schema":1,"inventory":inventory,"host":host,"private":private,
        "host_device":host_meta.dev(),"host_inode":host_meta.ino(),
        "private_device":private_meta.dev(),"private_inode":private_meta.ino(),
        "source_device":source_meta.dev(),"source_inode":source_meta.ino(),
        "staging_device":stage_meta.dev(),"staging_inode":stage_meta.ino(),
        "loop_uid":uid,"loop_gid":private_meta.gid(),"stamps":stamps});
    Ok((digest(plan.to_string().as_bytes()), stamps))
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
    Flock::lock(File::from(fd), FlockArg::LockExclusive)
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
    if std::env::var("SUPERLOOP_POOL_IMPORT_STOP_AFTER").as_deref() == Ok(stage) {
        return Err(format!("claude-pool-import-test-stop: {stage}"));
    }
    let _ = stage;
    Ok(())
}

fn run_as_loop(private: &Path, uid: u32, gid: u32, word: &str, member: &str) -> Result<()> {
    let image =
        File::open(std::env::current_exe().map_err(|_| "claude-pool-import-program: absent")?)
            .map_err(|_| "claude-pool-import-program: cannot pin executable")?;
    let flags = FdFlag::from_bits_truncate(
        fcntl(&image, FcntlArg::F_GETFD)
            .map_err(|_| "claude-pool-import-program: descriptor flags unavailable")?,
    );
    fcntl(&image, FcntlArg::F_SETFD(flags & !FdFlag::FD_CLOEXEC))
        .map_err(|_| "claude-pool-import-program: descriptor cannot be handed off")?;
    let output = Command::new("/usr/bin/unshare")
        .args([
            "-m",
            "--propagation",
            "private",
            "/bin/sh",
            "-c",
            "/usr/bin/mount --bind \"$1\" /tmp && exec /usr/bin/setpriv --reuid=\"$2\" --regid=\"$3\" --clear-groups /proc/self/fd/\"$4\" \"$5\" \"$6\"",
            "pool-import-child",
        ])
        .arg(private)
        .args([uid.to_string(), gid.to_string(), image.as_raw_fd().to_string()])
        .args([word, member])
        .env_clear()
        .env("HOME", "/tmp")
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .output()
        .map_err(|_| "claude-pool-import-entry: mapped child unavailable")?;
    fcntl(&image, FcntlArg::F_SETFD(flags))
        .map_err(|_| "claude-pool-import-program: descriptor cannot be restored")?;
    if !output.status.success() {
        return Err(format!(
            "claude-pool-import-entry: private provider refused: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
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
        let (actual, stamps) = preview(host, private, &roster, uid)?;
        if actual != expected {
            return Err("claude-pool-import-digest: repeat --dry-run".into());
        }
        let record = Journal {
            schema: 1,
            phase: "pending".to_owned(),
            preview_digest: actual,
            inventory: roster,
            stamps,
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
        return Ok(
            json!({"outcome":"unchanged","digest":expected,"members":journal.inventory.members})
                .to_string(),
        );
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
        let middle = observed(&staged, uid, uid)?;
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
                || stat.st_dev != wanted.device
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
            fchown(&fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
                .map_err(|_| "claude-pool-import-custody: mapped ownership unsupported")?;
            stop_after("chown")?;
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
    }
    drop(intent_lock);
    drop(source_lock);
    for row in &journal.inventory.members {
        if metadata(&source.join(".pool-staging").join(&row.member))?.is_some() {
            run_as_loop(private, uid, gid, "_pool-import-place", &row.member)?;
            stop_after("place")?;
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
    run_as_loop(
        private,
        uid,
        gid,
        "_pool-import-init",
        &journal.inventory.active,
    )?;
    stop_after("init")?;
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
    "complete".clone_into(&mut journal.phase);
    write_journal(host, &journal)?;
    Ok(
        json!({"outcome":"imported","digest":expected,"members":journal.inventory.members,
        "active":journal.inventory.active})
        .to_string(),
    )
}

pub(super) fn run(options: &Options, inventory_path: &Path) -> Result<String> {
    if !inventory_path.is_absolute() {
        return Err("claude-pool-import-inventory: absolute path required".into());
    }
    let executable =
        std::env::current_exe().map_err(|_| "claude-pool-import-program: unavailable")?;
    let mut command = Command::new("/usr/bin/podman");
    command.args([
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
    ]);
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
    String::from_utf8(output.stdout).map_err(|_| "claude-pool-import-report: invalid UTF-8".into())
}

/// Run the checked mapped-namespace side of pool import.
/// # Errors
/// Refuses an unreviewed digest or unsupported mapped custody.
pub fn private_entry(args: &[String]) -> Result<String> {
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
        let (preview_digest, _) = preview(&host, &private, &roster, uid)?;
        return Ok(
            json!({"outcome":"preview","digest":preview_digest,"members":roster.members,
            "active":roster.active,"host":host,"private":private})
            .to_string(),
        );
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
    /// Panics if metadata changes do not change the preview digest or a duplicate is admitted.
    /// ´test:unit:claude-pool-import-preview-binds-member-and-refuses-copy´
    #[test]
    fn claude_pool_import_preview_binds_member_and_refuses_copy() {
        let (_root, host, private, inventory) = fixture();
        let uid = Uid::effective().as_raw();
        let (before, _) = preview(&host, &private, &inventory, uid).expect("preview");
        fs::write(host.join(".credentials.json"), b"changed-synthetic-member").expect("change");
        let (after, _) = preview(&host, &private, &inventory, uid).expect("new preview");
        assert_ne!(before, after);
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
            "claude-pool-import-layout: unknown or missing host member"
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
