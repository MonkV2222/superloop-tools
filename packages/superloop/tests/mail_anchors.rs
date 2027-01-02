//! Exercise the production mail boundary and the Linux receiver under a real partial UID map.
#[cfg(target_os = "macos")]
#[path = "../../loop-home/tests/support/bounded.rs"]
pub mod bounded;

#[cfg(not(target_os = "macos"))]
use loop_home::anchor::{HostVerifier, Kind, Manifest, ModePolicy, Owner, Policy, Transport};
#[cfg(not(target_os = "macos"))]
use std::ffi::OsString;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
#[cfg(not(target_os = "macos"))]
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
#[cfg(not(target_os = "macos"))]
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "macos"))]
use std::process::Stdio;
use std::process::{Command, Output};

const fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_superloop-mail")
}

#[cfg(target_os = "macos")]
fn check_acl_refusal(arguments: &[&str]) {
    use std::io::{Read as _, Write as _};
    use std::time::Duration;

    let fixture = tempfile::tempdir().expect("private fixture");
    let root = fixture.path().canonicalize().expect("physical fixture");
    let home = root.join("home");
    fs::create_dir(&home).expect("empty owner home");
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).expect("private home");
    let marker = root.join("engine-started");
    let engine = root.join("podman");
    fs::write(&engine, b"#!/bin/sh\n: > \"$ENGINE_MARKER\"\nexit 91\n").expect("engine stand-in");
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).expect("marker executable");
    let (mut peer, mut input) = UnixStream::pair().expect("private input");
    peer.write_all(b"m").expect("queued marker");
    peer.shutdown(std::net::Shutdown::Write)
        .expect("bounded input");
    let mut command = Command::new(binary());
    command
        .env_clear()
        .current_dir(&home)
        .env("HOME", &home)
        .env("TMPDIR", &home)
        .env("PATH", &root)
        .env("ENTER_LOOP_PODMAN", &engine)
        .env("ENGINE_MARKER", &marker)
        .stdin(OwnedFd::from(input.try_clone().expect("retained input")));
    for word in arguments {
        if *word == "HOME" {
            command.arg(&home);
        } else {
            command.arg(word);
        }
    }
    let output = bounded::spawn(&mut command, arguments[0], Duration::from_secs(8))
        .and_then(bounded::Child::wait)
        .expect("mail entry");
    assert_eq!(output.stdout, b"", "{arguments:?}");
    refusal(
        output,
        "unsafe-storage: mail requires Linux POSIX ACL enforcement",
    );
    assert!(
        !marker.try_exists().expect("engine lookup"),
        "{arguments:?}"
    );
    assert_eq!(
        fs::read_dir(&home).expect("owner inventory").count(),
        0,
        "{arguments:?}"
    );
    let mut byte = [0];
    input
        .read_exact(&mut byte)
        .expect("stdin was left untouched");
    assert_eq!(&byte, b"m", "{arguments:?}");
}

/// ´test:integration:darwin-public-mail-refuses-before-namespace-or-storage´
#[cfg(target_os = "macos")]
#[test]
fn darwin_public_mail_refuses_before_namespace_or_storage() {
    for mode in ["initialize", "scan", "serve"] {
        check_acl_refusal(&[mode, "HOME"]);
    }
    check_acl_refusal(&["migrate"]);
    for mode in ["prepare", "apply", "verify", "rollback", "reconcile"] {
        check_acl_refusal(&["migrate", mode, "state", "plan"]);
    }
}

/// ´test:integration:darwin-private-mail-refuses-before-rights-or-identity-change´
#[cfg(target_os = "macos")]
#[test]
fn darwin_private_mail_refuses_before_rights_or_identity_change() {
    check_acl_refusal(&["_serve", "--check-ancestry", "HOME"]);
    check_acl_refusal(&["_serve", "HOME", "--anchor-manifest", "{}"]);
    for mode in [
        "_mail-migration-inventory",
        "_mail-configure",
        "_mail-journal",
    ] {
        check_acl_refusal(&[mode, "HOME", "42000"]);
    }
    for mode in ["_mail-worker-state", "_mail-worker-pins"] {
        check_acl_refusal(&[mode, "HOME", "42000", "alpha", "worker", "43000", "fixture"]);
    }
}

#[cfg(not(target_os = "macos"))]
fn namespace() -> Vec<OsString> {
    ["/usr/bin/unshare", "--user", "--map-root-user"]
        .map(OsString::from)
        .to_vec()
}
#[cfg(not(target_os = "macos"))]
fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("fixture");
    for path in [
        root.path().to_owned(),
        root.path().join(".config"),
        root.path().join(".config/loops"),
    ] {
        fs::create_dir_all(&path).expect("directory");
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("mode");
    }
    for (name, source) in [
        (
            "registry.toml",
            "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [{ name = 'alpha', uid = 41001, launch = 'dev/alpha' }]\n",
        ),
        ("allocations.toml", "mail_uid = 42000\n"),
        (
            "mail-service.toml",
            "version=1\nuid=42000\ncrash_consistent_rename=true\ndurable_sync=true\n",
        ),
    ] {
        let path = root.path().join(".config/loops").join(name);
        fs::write(&path, source).expect("configuration");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("private file");
    }
    root
}
fn refusal(output: Output, name: &str) -> String {
    let error = String::from_utf8(output.stderr).expect("diagnostic");
    assert_eq!(
        output.status.code(),
        Some(2),
        "named refusal status: {error}"
    );
    assert!(error.contains(name), "expected {name}: {error}");
    error
}
#[cfg(not(target_os = "macos"))]
fn partial_map() {
    let result = Command::new("/usr/bin/unshare")
        .args([
            "--user",
            "--map-root-user",
            "/usr/bin/python3",
            "-I",
            "-c",
            r"
import os
with open('/proc/self/uid_map') as source:
    rows = [tuple(map(int, line.split())) for line in source]
with open('/proc/sys/kernel/overflowuid') as source:
    overflow = int(source.read())
assert rows != [(0, 0, 2**32 - 1)]
assert os.geteuid() == 0 and os.stat('/').st_uid == overflow
",
        ])
        .output()
        .expect("namespace probe");
    assert!(
        result.status.success(),
        "unmeasured: partial user namespace with overflow root unavailable: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}
#[cfg(not(target_os = "macos"))]
fn launch(home: &Path) -> Command {
    loop_home::mail::command::serve_command(home, Path::new(binary()), &namespace())
        .expect("production host launcher")
}
#[cfg(not(target_os = "macos"))]
fn private(home: &Path) -> Command {
    let mut command = Command::new("/usr/bin/unshare");
    command
        .args(["--user", "--map-root-user", binary(), "_serve"])
        .arg(home);
    command
}

/// With only part of the UID map visible, the mail service still reads the configuration it opened before a rename and reaches the identity check without creating state.
///
/// # Panics
/// Panics on unavailable namespaces (unmeasured), or an unexpected production endpoint.
/// ´claim:superloop:mail-entry-holds-configuration-across-a-partial-map´
/// ´test:integration:mail-entry-holds-configuration-across-a-partial-map´
#[cfg(not(target_os = "macos"))]
#[test]
fn mail_entry_holds_configuration_across_a_partial_map() {
    partial_map();
    let home = fixture();
    let control = Command::new("/usr/bin/unshare")
        .args([
            "--user",
            "--map-root-user",
            binary(),
            "_serve",
            "--check-ancestry",
        ])
        .arg(home.path())
        .output()
        .expect("unanchored control");
    let error = refusal(control, "ancestor-unmapped-uid: /:");
    assert!(error.contains("unmapped or ambiguous ancestor uid"));
    let outside = Command::new(binary())
        .args(["_serve", "--check-ancestry"])
        .arg(home.path())
        .output()
        .expect("outside control");
    assert!(
        outside.status.success(),
        "{}",
        String::from_utf8_lossy(&outside.stderr)
    );
    let error = refusal(
        launch(home.path()).output().expect("anchored entry"),
        "mail-identity-drop:",
    );
    assert!(!error.contains("namespace-root entry required"));
    let malformed = fixture();
    let mut command = launch(malformed.path());
    fs::write(
        malformed.path().join(".config/loops/allocations.toml"),
        "invalid TOML",
    )
    .expect("malformed ledger");
    let error = refusal(
        command.output().expect("ledger refusal"),
        "anchor-declaration:",
    );
    assert!(error.contains("operation=mail-serve purpose=configuration check=ledger-parse: malformed allocations.toml"), "{error}");
    let mut command = launch(home.path());
    fs::rename(
        home.path().join(".config/loops"),
        home.path().join("configuration-moved"),
    )
    .expect("rename configuration");
    refusal(
        command.output().expect("held configuration entry"),
        "mail-identity-drop:",
    );
    assert!(
        !home.path().join(".var").exists(),
        "identity-drop endpoint precedes mutation"
    );
}

#[cfg(not(target_os = "macos"))]
fn raw(home: &Path, change: impl FnOnce(&mut Manifest, &mut Vec<OwnedFd>)) -> Command {
    let host = HostVerifier::current().expect("host map");
    let config = host
        .pin(
            &home.join(".config/loops"),
            "configuration",
            0,
            Policy {
                kind: Kind::Directory,
                owner: Owner::Host,
                mode: ModePolicy::Exact(0o700),
            },
        )
        .expect("configuration");
    let entry = host
        .pin(
            Path::new(binary()),
            "entry-executable",
            1,
            Policy {
                kind: Kind::File,
                owner: Owner::Host,
                mode: ModePolicy::Executable,
            },
        )
        .expect("fixture executable");
    let mut manifest = Manifest {
        version: 1,
        transport: Transport::Rights,
        operation: "mail-serve".into(),
        loop_name: String::new(),
        records: vec![config.record(), entry.record()],
    };
    let mut fds = vec![config.into_fd(), entry.into_fd()];
    change(&mut manifest, &mut fds);
    let (sender, receiver) = UnixStream::pair().expect("handoff");
    loop_home::anchor::transport::send(&sender, &fds).expect("rights");
    drop(sender);
    let input: OwnedFd = receiver.into();
    let mut command = private(home);
    command
        .arg("--anchor-manifest")
        .arg(serde_json::to_string(&manifest).expect("manifest"))
        .stdin(input);
    command
}

#[cfg(not(target_os = "macos"))]
fn substituted_entry(home: &Path) -> Command {
    let other = home.join("other-entry");
    fs::copy(binary(), &other).expect("different entry inode");
    fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).expect("entry mode");
    raw(home, |manifest, descriptors| {
        let pin = HostVerifier::current()
            .expect("host")
            .pin(
                &other,
                "entry-executable",
                1,
                Policy {
                    kind: Kind::File,
                    owner: Owner::Host,
                    mode: ModePolicy::Executable,
                },
            )
            .expect("other entry");
        manifest.records[1] = pin.record();
        descriptors[1] = pin.into_fd();
    })
}

/// The mail service refuses a missing or substituted directory, a changed owner or mode and any declaration that no longer describes the files it received.
///
/// # Panics
/// Panics if a malformed private handoff acquires configuration authority.
/// ´claim:superloop:mail-entry-refuses-missing-substituted-and-misdeclared-anchors´
/// ´test:integration:mail-entry-refuses-missing-substituted-and-misdeclared-anchors´
#[cfg(not(target_os = "macos"))]
#[test]
fn mail_entry_refuses_missing_substituted_and_misdeclared_anchors() {
    partial_map();
    let home = fixture();
    refusal(
        private(home.path()).output().expect("missing bundle"),
        "anchor-missing:",
    );
    refusal(
        raw(home.path(), |manifest, _| {
            manifest.operation = "other".into();
        })
        .output()
        .expect("wrong operation"),
        "anchor-declaration:",
    );
    refusal(
        raw(home.path(), |manifest, _| manifest.records[0].inode += 1)
            .output()
            .expect("changed identity"),
        "anchor-identity:",
    );
    refusal(
        raw(home.path(), |manifest, _| {
            manifest.records[0].owner_uid += 1;
        })
        .output()
        .expect("wrong owner"),
        "anchor-owner:",
    );
    refusal(
        raw(home.path(), |_, fds| {
            fds[0] = fs::File::open(home.path().join(".config/loops/mail-service.toml"))
                .expect("wrong kind")
                .into();
        })
        .output()
        .expect("file in directory slot"),
        "anchor-kind:",
    );
    refusal(
        substituted_entry(home.path())
            .output()
            .expect("different running executable"),
        "anchor-identity:",
    );
    let mut missing = launch(home.path());
    missing.stdin(Stdio::null());
    refusal(
        missing.output().expect("missing rights socket"),
        "anchor-missing:",
    );
    for name in ["registry.toml", "allocations.toml", "mail-service.toml"] {
        let absent = fixture();
        let mut command = launch(absent.path());
        fs::remove_file(absent.path().join(".config/loops").join(name)).expect("remove input");
        refusal(
            command.output().expect("missing configuration input"),
            "anchor-missing:",
        );
    }
    let replacement = fixture();
    refusal(
        raw(home.path(), |_, fds| {
            fds[0] = HostVerifier::current()
                .expect("host")
                .pin(
                    &replacement.path().join(".config/loops"),
                    "configuration",
                    0,
                    Policy {
                        kind: Kind::Directory,
                        owner: Owner::Host,
                        mode: ModePolicy::Exact(0o700),
                    },
                )
                .expect("replacement")
                .into_fd();
        })
        .output()
        .expect("substitution"),
        "anchor-identity:",
    );
    let mut command = launch(home.path());
    fs::set_permissions(
        home.path().join(".config/loops"),
        fs::Permissions::from_mode(0o750),
    )
    .expect("unsafe mode");
    refusal(command.output().expect("wrong mode"), "anchor-mode:");
}

/// Neither a parent-directory detour nor a settings link to an outside file can take the mail service beyond its configuration directory.
///
/// # Panics
/// Panics if a relative escape or a settings link reaches service entry.
/// ´claim:superloop:mail-entry-refuses-configuration-escapes´
/// ´test:integration:mail-entry-refuses-configuration-escapes´
#[cfg(not(target_os = "macos"))]
#[test]
fn mail_entry_refuses_configuration_escapes() {
    partial_map();
    let home = fixture();
    let parent = home
        .path()
        .join("..")
        .join(home.path().file_name().expect("fixture name"));
    let error = loop_home::mail::command::serve_command(&parent, Path::new(binary()), &namespace())
        .expect_err("parent escape");
    assert!(error.to_string().contains("anchor-escape:"), "{error}");
    let mut command = launch(home.path());
    let settings = home.path().join(".config/loops/mail-service.toml");
    let outside: PathBuf = home.path().join("outside-settings");
    fs::rename(&settings, &outside).expect("move settings");
    symlink(&outside, &settings).expect("link");
    refusal(command.output().expect("linked settings"), "anchor-escape:");
}

/// A wrong declaration count takes precedence over a missing ledger, and one too many or too few descriptors makes the handoff fail.
///
/// # Panics
/// Panics if an inexact mail bundle reaches configuration reads.
/// ´claim:superloop:mail-entry-requires-exact-records-and-rights-before-configuration´
/// ´test:integration:mail-entry-requires-exact-records-and-rights-before-configuration´
#[cfg(not(target_os = "macos"))]
#[test]
fn mail_entry_requires_exact_records_and_rights_before_configuration() {
    partial_map();
    let home = fixture();
    for count in [1, 3] {
        let mut command = raw(home.path(), |manifest, fds| {
            if count == 1 {
                manifest.records.pop();
            } else {
                let mut extra = manifest.records[1].clone();
                extra.slot = 2;
                extra.purpose = "extra".into();
                manifest.records.push(extra);
            }
            fds.clear();
        });
        // A missing input must not mask the manifest's count refusal.
        let ledger = home.path().join(".config/loops/allocations.toml");
        let saved = fs::read(&ledger).expect("ledger");
        fs::remove_file(&ledger).expect("remove ledger");
        refusal(
            command.output().expect("record count"),
            "anchor-declaration: operation=mail-serve purpose=count",
        );
        fs::write(&ledger, saved).expect("restore ledger");
        fs::set_permissions(&ledger, fs::Permissions::from_mode(0o600)).expect("ledger mode");
    }
    for (extra, frame) in [
        (false, "received=1 malformed=false"),
        (true, "malformed=true"),
    ] {
        let mut command = raw(home.path(), |_, fds| {
            if extra {
                fds.push(fds[0].try_clone().expect("extra descriptor"));
            } else {
                fds.pop();
            }
        });
        let error = refusal(command.output().expect("rights count"), "anchor-transport:");
        assert!(
            error.contains("operation=mail-serve purpose=rights"),
            "{error}"
        );
        assert!(error.contains("check=rights-frame"), "{error}");
        assert!(error.contains(frame), "{error}");
    }
}
