use std::fs;
use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Command;

/// Mapped ownership and restart exercise for the import and reverse routes.
/// # Panics
/// Panics if the mapped fixture fails after its namespace probe succeeds, leaves files behind,
/// or its directory is replaced or cannot be cleared.
/// ´claim:superlooplane:claude-pool-mapped-import-and-rollback-restart´
/// ´test:integration:claude-pool-mapped-import-and-rollback-restart´
#[test]
fn claude_pool_mapped_import_and_rollback_restart() {
    let podman = Path::new("/usr/bin/podman");
    if !podman.exists() {
        writeln!(
            std::io::stderr().lock(),
            "SKIP mapped Claude pool: Podman is absent"
        )
        .ok();
        return;
    }
    let probe = Command::new(podman).args(["unshare", "true"]).status();
    if !probe.is_ok_and(|status| status.success()) {
        writeln!(
            std::io::stderr().lock(),
            "SKIP mapped Claude pool: rootless namespace is unavailable"
        )
        .ok();
        return;
    }
    let work = tempfile::Builder::new()
        .prefix("claude-pool-launch-")
        .tempdir()
        .expect("synthetic mapped work");
    let uid_probe = work.path().join("mapped-uid-probe");
    std::fs::write(&uid_probe, b"synthetic").expect("uid probe");
    let mapping = Command::new(podman)
        .args(["unshare", "chown", "2025:2025"])
        .arg(&uid_probe)
        .status();
    if !mapping.is_ok_and(|status| status.success()) {
        writeln!(
            std::io::stderr().lock(),
            "SKIP mapped Claude pool: uid 2025 is not mapped"
        )
        .ok();
        return;
    }
    fs::remove_file(uid_probe).expect("remove mapped probe");
    // Disarm recursive host cleanup before exposing the root to mapped writers.
    let root = work.keep();
    // Removes only an empty directory, so a retained tree stays.
    let _empty = EmptyRoot(&root);
    let held = fs::File::open(&root).expect("pin fixture directory");
    let keep = std::env::var("SUPERLOOP_KEEP_FAILED_POOL").is_ok_and(|value| value == "1");
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let binary = env!("CARGO_BIN_EXE_superloop-lane");
    for script in [
        "claude_pool_import_mapped.sh",
        "claude_pool_rollback_mapped.sh",
    ] {
        for stop in ["", "fail", "term", "kill"] {
            let output = Command::new(podman)
                .args(["unshare", "sh"])
                .arg(tests.join(script))
                .env("TMPDIR", &root)
                .env("SUPERLOOP_POOL_TEST_STOP", stop)
                .env(
                    "SUPERLOOP_KEEP_FAILED_POOL",
                    if keep && stop.is_empty() { "1" } else { "" },
                )
                .env("SUPERLOOP_TEST_BINARY", binary)
                .env("SUPERLOOP_TEST_POOL_UID", "2025")
                .output()
                .expect("mapped fixture started");
            let failed = !output.status.success();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !failed || !keep || !stop.is_empty(),
                "{script}: {stdout}\n{stderr}\nRetained fixture at {}",
                root.display()
            );
            let residue = clear_fixture(podman, &tests, &root, &held);
            assert_eq!(
                residue,
                stop == "kill",
                "{script} {stop}: {stdout}\n{stderr}"
            );
            match stop {
                "fail" => assert_eq!(
                    output.status.code(),
                    Some(42),
                    "{script}: {stdout}\n{stderr}"
                ),
                "term" => assert_eq!(
                    output.status.code(),
                    Some(143),
                    "{script}: {stdout}\n{stderr}"
                ),
                "kill" => assert!(failed, "{script}: {stdout}\n{stderr}"),
                _ => {
                    assert!(!failed, "{script}: {stdout}\n{stderr}");
                    assert!(
                        stdout.contains("RUN-REPORT exit=0"),
                        "{script}: {stdout}\n{stderr}"
                    );
                }
            }
        }
    }
    fs::remove_dir(&root).expect("empty mapped work directory");
}

struct EmptyRoot<'a>(&'a Path);

impl Drop for EmptyRoot<'_> {
    fn drop(&mut self) {
        fs::remove_dir(self.0).ok();
    }
}

// The credential unit tests have a private cleanup helper. These scripts
// also need to clear their own directory when the launcher dies.
// The shell normally removes its own tree. A killed shell cannot run its trap.
// Keep the original directory open across the run and check Podman's cwd too.
fn clear_fixture(podman: &Path, tests: &Path, root: &Path, held: &fs::File) -> bool {
    let identity = held.metadata().expect("held fixture");
    let current = fs::symlink_metadata(root).expect("fixture name");
    assert!(current.is_dir());
    assert_eq!(current.dev(), identity.dev());
    assert_eq!(current.ino(), identity.ino());
    if root
        .read_dir()
        .expect("inspect mapped work")
        .next()
        .is_none()
    {
        return false;
    }
    let cleanup = Command::new(podman)
        .args(["unshare", "sh"])
        .arg(tests.join("claude_pool_fixture.sh"))
        .arg(root)
        .stdin(held.try_clone().expect("pass pinned fixture"))
        .current_dir(root)
        .status()
        .expect("mapped cleanup started");
    assert!(
        cleanup.success(),
        "mapped cleanup failed at {}",
        root.display()
    );
    assert!(
        root.read_dir()
            .expect("verify mapped cleanup")
            .next()
            .is_none()
    );
    true
}
