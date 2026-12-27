//! Owner process evidence for a home move, independent of retirement's absence rules.

use super::Result;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

fn gone(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}

fn table() -> std::path::PathBuf {
    #[cfg(debug_assertions)]
    if let Some(root) = std::env::var_os("SUPERLOOP_CLAUDE_MOVE_TEST_PROC") {
        return root.into();
    }
    "/proc".into()
}

pub(super) fn carriers(paths: &[String]) -> Result<usize> {
    scan(&table(), paths)
}

fn visit(root: &Path, skip: &[u32], mut inspect: impl FnMut(u32, &[u8])) -> Result<usize> {
    let entries = fs::read_dir(root).map_err(|_| "claude-home-driver-unreadable")?;
    let mut unreadable = false;
    let mut environ_unreadable = 0;
    for entry in entries {
        let entry = entry.map_err(|_| "claude-home-driver-unreadable")?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) if gone(&error) => continue,
            Err(_) => {
                unreadable = true;
                continue;
            }
        };
        if metadata.uid() != super::owner_uid() {
            continue;
        }
        if skip.contains(&pid) {
            continue;
        }
        for name in ["cmdline", "environ"] {
            match fs::read(entry.path().join(name)) {
                Ok(bytes) => {
                    for word in bytes.split(|byte| *byte == 0) {
                        inspect(pid, word);
                    }
                }
                Err(error) if gone(&error) => {}
                Err(_) if name == "environ" => environ_unreadable += 1,
                Err(_) => unreadable = true,
            }
        }
    }
    if unreadable {
        return Err("claude-home-driver-unreadable".into());
    }
    Ok(environ_unreadable)
}

fn caller_chain() -> Vec<u32> {
    let mut pid = std::process::id();
    let mut excluded = Vec::new();
    while pid != 0 && !excluded.contains(&pid) {
        excluded.push(pid);
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            break;
        };
        let Some(parent) = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:")?.trim().parse().ok())
        else {
            break;
        };
        pid = parent;
    }
    excluded
}

// Only the read-only overview excludes the shell that requested the survey.
// A move still requires complete evidence including the caller chain.
pub(super) fn overview() -> (std::collections::BTreeSet<Vec<u8>>, &'static str) {
    let mut homes = std::collections::BTreeSet::new();
    let evidence = visit(&table(), &caller_chain(), |_, word| {
        if let Some(home) = word.strip_prefix(b"CLAUDE_CONFIG_DIR=") {
            homes.insert(home.strip_suffix(b"/").unwrap_or(home).to_vec());
        }
    });
    let state = match evidence {
        Ok(0) => "complete",
        Ok(_) => "incomplete",
        Err(_) => "unknown",
    };
    (homes, state)
}

pub(super) fn scan(root: &Path, paths: &[String]) -> Result<usize> {
    let words = paths
        .iter()
        .map(|path| format!("CLAUDE_CONFIG_DIR={path}").into_bytes())
        .collect::<Vec<_>>();
    let mut pids = Vec::new();
    let result = visit(root, &[], |pid, word| {
        if words.iter().any(|candidate| {
            candidate == word || word.strip_suffix(b"/") == Some(candidate.as_slice())
        }) && pids.last() != Some(&pid)
        {
            pids.push(pid);
        }
    });
    if !pids.is_empty() {
        pids.sort_unstable();
        return Err(format!(
            "claude-home-driver-live: {}",
            serde_json::json!(pids)
        ));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics only if the synthetic process table or scanner contract fails.
    /// ´test:unit:claude-move-scan-requires-exact-home-and-readable-environment´
    #[test]
    fn claude_move_scan_requires_exact_home_and_readable_environment() {
        let root = tempfile::tempdir().expect("process table");
        let process = root.path().join("123");
        fs::create_dir(&process).expect("process");
        fs::write(
            process.join("cmdline"),
            b"claude\0CLAUDE_CONFIG_DIR=/owner/.claude-alpha-extra\0",
        )
        .expect("cmdline");
        fs::write(process.join("environ"), b"HOME=/owner\0").expect("environment");
        let paths = vec!["/owner/.claude-alpha".to_owned()];
        assert_eq!(scan(root.path(), &paths).expect("readable"), 0);
        fs::write(
            process.join("cmdline"),
            b"env\0CLAUDE_CONFIG_DIR=/owner/.claude-alpha\0claude\0",
        )
        .expect("cmdline");
        assert_eq!(
            scan(root.path(), &paths).expect_err("live"),
            "claude-home-driver-live: [123]"
        );
        fs::write(process.join("cmdline"), b"claude\0").expect("cmdline");
        fs::write(
            process.join("environ"),
            b"CLAUDE_CONFIG_DIR=/owner/.claude-alpha\0",
        )
        .expect("environment");
        assert_eq!(
            scan(root.path(), &paths).expect_err("live"),
            "claude-home-driver-live: [123]"
        );
        fs::remove_file(process.join("environ")).expect("remove environment");
        fs::create_dir(process.join("environ")).expect("unreadable environment");
        assert_eq!(scan(root.path(), &paths).expect("command words only"), 1);
        fs::write(
            process.join("cmdline"),
            b"env\0CLAUDE_CONFIG_DIR=/owner/.claude-alpha\0claude\0",
        )
        .expect("cmdline");
        assert_eq!(
            scan(root.path(), &paths).expect_err("live without environment"),
            "claude-home-driver-live: [123]"
        );
        fs::remove_file(process.join("cmdline")).expect("remove command line");
        fs::create_dir(process.join("cmdline")).expect("unreadable command line");
        assert_eq!(
            scan(root.path(), &paths).expect_err("unreadable"),
            "claude-home-driver-unreadable"
        );
    }
}
