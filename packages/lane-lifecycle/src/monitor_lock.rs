//! Select the current driver lock for both read-only monitors.

use std::fs;
use std::path::Path;

pub type DriverLock = (&'static str, u32, Option<u32>, bool, bool);

pub use superloop_cli_common::bound_roots::AGY_LOCK_FILE;
use superloop_cli_common::bound_roots::ProcessObservation;
pub use superloop_cli_common::bound_roots::{CLAUDE_LOCK_FILE, CODEX_LOCK_FILE, DRIVER_LOCK_FILES};

/// Prefer a live driver and use the same observation to check its birth.
#[must_use]
pub fn select_driver_lock(run_dir: &Path) -> Option<DriverLock> {
    select_observed_lock(run_dir, |holder| {
        !matches!(
            holder.observe(superloop_cli_common::bound_roots::pid_live_from_proc(
                holder.pid
            )),
            ProcessObservation::Dead
        )
    })
}

/// Select from an injected observation, including the start time.
#[must_use]
pub fn select_observed_lock(
    run_dir: &Path,
    is_live: impl Fn(superloop_cli_common::bound_roots::LockPid) -> bool,
) -> Option<DriverLock> {
    DRIVER_LOCK_FILES
        .into_iter()
        .filter_map(|name| {
            let path = run_dir.join(name);
            let metadata = fs::metadata(&path).ok()?;
            if !metadata.is_file() {
                return None;
            }
            let modified = metadata.modified().ok()?;
            let bytes = fs::read(path).ok()?;
            let (driver, helper) = superloop_cli_common::bound_roots::lock_holders(&bytes)?;
            let pid = driver.pid;
            let child = helper.map(|entry| entry.pid);
            let live = is_live(driver);
            let child_live = helper.is_some_and(&is_live);
            Some(((live, modified, name), (name, pid, child, live, child_live)))
        })
        .max_by_key(|(key, _)| *key)
        .map(|(_, selected)| selected)
}
