//! An empty filesystem with explicit returns for one host client.
use std::path::{Path, PathBuf};

use crate::ensure::{CACHE, DURABLE as EVIDENCE, LANES, REGISTRATIONS as REGISTERED};

/// Reasons to keep even future children of these roots out of the default view.
pub const HIDDEN: &[(&str, &str)] = &[
    (REGISTERED, "backend state, entry keys and custody"),
    (EVIDENCE, "letters, work and evidence"),
    (CACHE, "lane checkouts, private scratch and agent sockets"),
    (".config/custody", "credential leases"),
    ("snap", "application profiles"),
    (".ssh", "login keys and agents"),
    (".config/gh", "forge sessions"),
    (".config/gh-loops", "registered forge sessions"),
    (".config/gpg-loops", "registered signing stores"),
    (".gnupg", "default signing keys"),
    (".local/share/keyrings", "desktop keys"),
    (".config", "desktop profiles and other applications"),
    (".cache", "browser caches and temporary worker homes"),
    (".local", "operator data and custody helpers"),
    (".gemini", "default Agy session"),
    (".claude", "default Claude session"),
    (".claude-pure", "read-only client state"),
    (".codex-pure", "read-only client state"),
    (".codex", "default Codex session"),
    (".var", "private application data"),
    (".run", "persistent runtime sockets"),
];

/// Placement of a session grant, independent of whether the checkout still exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Grant {
    /// An ordinary dispatch folder.
    Work,
    /// This loop’s current lane tree.
    Lane,
    /// An unclaimed cache entry retained for cleanup.
    Retained,
}

/// Classify a root without requiring it to exist or quoting its source.
///
/// # Errors
/// Names the refused boundary. An unknown loop cannot claim a private lane.
pub fn session_grant(
    owner: &Path,
    name: Option<&str>,
    root: &Path,
    foreign: &[PathBuf],
) -> Result<Grant, &'static str> {
    if !root.is_absolute() {
        return Err("relative");
    }
    if root
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return Err("traversal");
    }
    let overlaps = foreign.iter().any(|place| {
        root.starts_with(place) || (!owner.starts_with(root) && place.starts_with(root))
    });
    if overlaps {
        return Err("other-loop");
    }
    if owner.starts_with(root) {
        return Err("home");
    }
    let system = [
        "/dev", "/sys", "/proc", "/usr", "/etc", "/run", "/boot", "/root", "/bin", "/sbin", "/lib",
        "/lib64",
    ];
    if ["/tmp", "/var", "/home", "/opt", "/srv", "/mnt"]
        .iter()
        .any(|base| root == Path::new(base))
        || (system.iter().any(|base| root.starts_with(base)) && !root.starts_with("/run/media"))
        || root == Path::new("/run/media")
    {
        return Err("system");
    }
    let Ok(relative) = root.strip_prefix(owner) else {
        return Ok(Grant::Work);
    };
    if let Some(name) = name {
        let partition = Path::new(CACHE).join(name);
        if relative.starts_with(partition.join(LANES)) {
            return Ok(Grant::Lane);
        }
        if relative.starts_with(partition) {
            return Err("cache");
        }
    }
    if let Ok(tail) = relative.strip_prefix(".cache") {
        return if tail.components().nth(1).is_some() {
            Ok(Grant::Retained)
        } else {
            Err("cache")
        };
    }
    if relative.starts_with(REGISTERED) || relative.starts_with(EVIDENCE) {
        return Err("registration");
    }
    if HIDDEN.iter().any(|(leaf, _)| relative.starts_with(leaf)) {
        return Err("credentials");
    }
    if relative
        .iter()
        .next()
        .is_some_and(|leaf| leaf.as_encoded_bytes().starts_with(b"."))
    {
        return Err("hidden-folder");
    }
    Ok(Grant::Work)
}

/// A writable return, with a specific purpose for the launcher.
#[derive(Debug)]
pub struct View {
    /// Settings, conversation state and client sign-in.
    pub client: PathBuf,
    /// Step checkout selected by the owner.
    pub work: PathBuf,
    /// Independently prepared scratch directories.
    pub scratch: [PathBuf; 2],
}

/// Refuse executable files from the registration and evidence stores.
#[must_use]
pub fn separate_program(owner: &Path, program: &Path) -> bool {
    ![REGISTERED, EVIDENCE]
        .iter()
        .any(|leaf| program.starts_with(owner.join(leaf)))
}

/// Select only the registered vendor and the step's working directories.
///
/// # Errors
/// Refuses ambiguous, relative, system or account-wide workspace grants.
pub fn plan(owner: &Path, client: &Path, work: &Path, run: &Path) -> Result<View, String> {
    let relative = client
        .strip_prefix(owner.join(REGISTERED))
        .map_err(|_| "unregistered home")?;
    let mut parts = relative.iter();
    let name = parts
        .next()
        .and_then(|part| part.to_str())
        .ok_or("missing loop")?;
    crate::validate_name(name).map_err(|error| error.message().to_owned())?;
    let backend = parts
        .next()
        .and_then(|word| word.to_str())
        .ok_or("missing client")?;
    if !matches!(backend, "agy" | "codex" | "claude") || parts.next().is_some() {
        return Err("unregistered client".into());
    }
    for path in [owner, client, work, run] {
        if !path.is_absolute()
            || path.parent().is_none()
            || path
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err("unsafe view root".into());
        }
    }
    let registered_clone = work
        .strip_prefix(owner.join(CACHE).join(name).join(LANES))
        .is_ok_and(|suffix| suffix.file_name().is_some());
    let restricted = work.strip_prefix(owner).is_ok_and(|suffix| {
        suffix
            .iter()
            .next()
            .is_some_and(|first| first.as_encoded_bytes().starts_with(b"."))
            || suffix.starts_with("snap")
    });
    if matches!(
        work.to_str(),
        Some("/tmp" | "/var" | "/home" | "/opt" | "/srv" | "/mnt")
    ) || owner.starts_with(work)
        || run.starts_with(work)
        || work.starts_with(run)
        || work.starts_with(client)
        || client.starts_with(run)
        || run.starts_with(client)
        || restricted && !registered_clone
        || ["/dev", "/sys", "/proc", "/usr", "/etc", "/run"]
            .iter()
            .any(|system| {
                [work, owner, run]
                    .iter()
                    .any(|path| path.starts_with(system))
            })
    {
        return Err("select a separate checkout".into());
    }
    Ok(View {
        client: client.to_owned(),
        work: work.to_owned(),
        scratch: [
            run.join(format!("{backend}-runtime")),
            run.join(format!("{backend}-tmp")),
        ],
    })
}

#[cfg(test)]
mod tests {
    /// A worker can open its own lane and retained work, while a grant that exposes another loop’s lane, the shared cache or SSH keys fails.
    ///
    /// # Panics
    /// Panics if a broad grant succeeds or a registered checkout fails.
    /// ´claim:loophome:worker-view-rejects-overlapping-grants´
    /// ´test:unit:worker-view-rejects-overlapping-grants´
    #[test]
    fn worker_view_rejects_overlapping_grants() {
        use std::path::Path;
        let owner = Path::new("/home/operator");
        let client = owner.join(".config/loops/alpha/agy");
        let run = Path::new("/runs/steps/a");
        for bad in [
            "/",
            "/home",
            "/home/operator",
            "/home/operator/.config",
            "/home/operator/.unthought/job",
            "/home/operator/snap/user",
            "/tmp",
            "/var",
            "/runs",
            "/run/../home",
        ] {
            assert!(super::plan(owner, &client, Path::new(bad), run).is_err());
        }
        let plan = super::plan(owner, &client, Path::new("/work/clone"), run).expect("narrow view");
        assert_eq!(plan.client, client);
        let work = owner.join(".cache/loops/alpha/tmp/lanes/job");
        assert!(super::plan(owner, &client, &work, run).is_ok());
        let foreign = owner.join(".cache/loops/beta/tmp/lanes/job");
        assert!(super::plan(owner, &client, &foreign, run).is_err());
        let legacy = owner.join(".cache/archive/alpha/removed/.git");
        for (root, grant) in [
            (&work, super::Grant::Lane),
            (&legacy, super::Grant::Retained),
        ] {
            assert_eq!(
                super::session_grant(owner, Some("alpha"), root, &[]),
                Ok(grant)
            );
            assert_eq!(
                super::session_grant(owner, Some("beta"), root, &[work.clone(), legacy.clone()]),
                Err("other-loop")
            );
        }
        let collision = work.join("beta");
        assert_eq!(
            super::session_grant(
                owner,
                Some("alpha"),
                &collision,
                std::slice::from_ref(&foreign)
            ),
            Ok(super::Grant::Lane)
        );
        assert_eq!(
            super::session_grant(owner, Some("alpha"), &foreign, &[]),
            Ok(super::Grant::Retained)
        );
        let partition = owner.join(super::CACHE).join("alpha");
        for blocked in [
            owner.join(".cache"),
            owner.join(".cache/shared"),
            owner.join(super::CACHE),
            partition.clone(),
            partition.join("cache/client"),
            partition.join("tmp"),
            partition.join("tmp/files/file"),
            partition.join("tmp/session"),
        ] {
            assert_eq!(
                super::session_grant(owner, Some("alpha"), &blocked, &[]),
                Err("cache")
            );
        }
        let older = owner.join(".cache/archive/removed");
        assert_eq!(
            super::session_grant(owner, Some("alpha"), &older, &[]),
            Ok(super::Grant::Retained)
        );
        let keys = owner.join(".ssh");
        let crossing = work.join("../../../../../../.ssh");
        for root in [&keys, &crossing] {
            assert!(super::session_grant(owner, Some("alpha"), root, &[]).is_err());
        }
        assert!(super::HIDDEN.iter().all(|(_, why)| !why.is_empty()));
    }
}
