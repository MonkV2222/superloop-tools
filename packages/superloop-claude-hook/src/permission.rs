use std::collections::BTreeMap;
use std::fs::{self, File};
#[cfg(not(target_os = "macos"))]
use std::io::Read as _;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::Reply;

const VARIABLES: [&str; 10] = [
    "PERMISSION_TRIAGE_STATE_ROOT",
    "PERMISSION_TRIAGE_MODE",
    "PERMISSION_TRIAGE_ISOLATION",
    "PERMISSION_TRIAGE_OWNER_RUBRIC",
    "PERMISSION_TRIAGE_HOOK_CEILING_MS",
    "PERMISSION_TRIAGE_MODEL",
    "PERMISSION_TRIAGE_MODEL_DEADLINE_MS",
    "PERMISSION_TRIAGE_CLI",
    "PERMISSION_TRIAGE_LOOP_REGISTRY",
    "PERMISSION_TRIAGE_ESTATE_UID",
];

pub fn invoke(input: &[u8]) -> Reply {
    invoke_checked(input).unwrap_or_else(Reply::refusal)
}

fn invoke_checked(input: &[u8]) -> Result<Reply, &'static str> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or("instance file missing")?;
    let instance = option_env!("PERMISSION_TRIAGE_INSTANCE")
        .map_or_else(|| home.join(".claude/permission-triage.env"), PathBuf::from);
    let binary = option_env!("PERMISSION_TRIAGE_HOOK_BIN").map_or_else(
        || home.join(".local/libexec/superloop/hooks/permission-triage-hook"),
        PathBuf::from,
    );
    if !instance.is_absolute() || !regular(&instance) {
        return Err("instance file missing");
    }
    if !binary.is_absolute() || !regular(&binary) {
        return Err("hook binary missing");
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let mut file = options.open(&binary).map_err(|_| "hook binary missing")?;
    let metadata = file.metadata().map_err(|_| "hook binary missing")?;
    if metadata.permissions().mode() & 0o111 == 0 || !helper_image(&mut file, &metadata) {
        return Err("hook binary missing");
    }
    let instance = fs::read_to_string(&instance).map_err(|_| "instance file missing")?;
    let values = parse_instance(&instance)?;
    let mut command = Command::new(binary);
    command
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in VARIABLES {
        command.env_remove(key);
    }
    command.envs(values);
    let mut child = command.spawn().map_err(|_| "wrapper internal error")?;
    let mut stdin = child.stdin.take().ok_or("wrapper internal error")?;
    let input = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child
        .wait_with_output()
        .map_err(|_| "wrapper internal error")?;
    let written = writer.join().map_err(|_| "wrapper internal error")?;
    if written.is_err() {
        return Err("wrapper internal error");
    }
    let status = output
        .status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .ok_or("wrapper internal error")?;
    if status != 0 && status != 2 {
        return Err("wrapper internal error");
    }
    if !output.stdout.is_empty() || status != 0 {
        let valid =
            serde_json::from_slice::<serde_json::Value>(&output.stdout).is_ok_and(|value| {
                let response = &value["hookSpecificOutput"];
                response["hookEventName"] == "PreToolUse"
                    && (response["permissionDecision"] == "deny"
                        || (status == 0 && response["permissionDecision"] == "allow"))
            });
        if !valid {
            return Err("wrapper internal error");
        }
    }
    Ok(Reply {
        status,
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

#[cfg(not(target_os = "macos"))]
fn helper_image(file: &mut File, _metadata: &fs::Metadata) -> bool {
    let mut magic = [0; 4];
    file.read_exact(&mut magic).is_ok() && magic == *b"\x7fELF"
}

#[cfg(target_os = "macos")]
fn helper_image(file: &mut File, metadata: &fs::Metadata) -> bool {
    cfg!(target_arch = "aarch64")
        && metadata.is_file()
        && arm64_executable(file, metadata.len()).is_some()
}

// Inspect the thin little-endian Mach-O header and load commands without
// allocating from file-supplied sizes. The kernel still validates the image.
#[cfg(target_os = "macos")]
fn arm64_executable(image: &mut (impl std::io::Read + std::io::Seek), length: u64) -> Option<()> {
    use std::io::SeekFrom;
    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const CPU_TYPE_ARM64: u32 = 0x0100_000c;
    const MH_EXECUTE: u32 = 2;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_MAIN: u32 = 0x8000_0028;
    const VM_PROT_EXECUTE: u32 = 4;
    let word = |bytes: &[u8]| bytes.try_into().ok().map(u32::from_le_bytes);
    let wide = |bytes: &[u8]| bytes.try_into().ok().map(u64::from_le_bytes);
    let mut header = [0; 32];
    image.read_exact(&mut header).ok()?;
    if word(&header[..4])? != MH_MAGIC_64
        || word(&header[4..8])? != CPU_TYPE_ARM64
        || word(&header[8..12])? != 0 // CPU_SUBTYPE_ARM64_ALL
        || word(&header[12..16])? != MH_EXECUTE
        || word(&header[28..])? != 0
    {
        return None;
    }
    let count = word(&header[16..20])?;
    let size = word(&header[20..24])?;
    let end = 32 + u64::from(size);
    if count < 2 || count > size / 8 || end > length {
        return None;
    }
    let mut offset = 32;
    let mut entry = None;
    let mut text_end = None;
    let mut command = [0; 72];
    for _ in 0..count {
        image.seek(SeekFrom::Start(offset)).ok()?;
        image.read_exact(&mut command[..8]).ok()?;
        let bytes = u64::from(word(&command[4..8])?);
        offset += bytes;
        if bytes < 8 || !bytes.is_multiple_of(8) || offset > end {
            return None;
        }
        match word(&command[..4])? {
            LC_MAIN => {
                if bytes != 24 || entry.is_some() {
                    return None;
                }
                image.read_exact(&mut command[8..24]).ok()?;
                entry = Some(wide(&command[8..16])?);
            }
            LC_SEGMENT_64 => {
                if bytes < 72 {
                    return None;
                }
                image.read_exact(&mut command[8..]).ok()?;
                let start = wide(&command[40..48])?;
                let extent = wide(&command[48..56])?;
                let sections = u64::from(word(&command[64..68])?);
                if bytes != 72 + 80 * sections || start.checked_add(extent)? > length {
                    return None;
                }
                if &command[8..24] == b"__TEXT\0\0\0\0\0\0\0\0\0\0" {
                    if start != 0
                        || text_end.is_some()
                        || word(&command[60..64])? & VM_PROT_EXECUTE == 0
                    {
                        return None;
                    }
                    text_end = Some(extent);
                }
            }
            _ => {}
        }
    }
    (offset == end && (end..text_end?).contains(&entry?)).then_some(())
}

fn regular(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
}

fn parse_instance(input: &str) -> Result<BTreeMap<&str, &str>, &'static str> {
    let mut values = BTreeMap::new();
    for line in input.split_terminator('\n') {
        let (key, value) = line.split_once('=').ok_or("instance file malformed")?;
        if !VARIABLES.contains(&key)
            || key == "PERMISSION_TRIAGE_ISOLATION"
            || value.is_empty()
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_./,:@%+-".contains(&byte))
            || values.insert(key, value).is_some()
        {
            return Err("instance file malformed");
        }
        let valid = match key {
            "PERMISSION_TRIAGE_MODE" => matches!(value, "audit" | "enforce"),
            "PERMISSION_TRIAGE_CLI" | "PERMISSION_TRIAGE_LOOP_REGISTRY" => value.starts_with('/'),
            "PERMISSION_TRIAGE_ESTATE_UID" => value.bytes().all(|byte| byte.is_ascii_digit()),
            "PERMISSION_TRIAGE_HOOK_CEILING_MS" => milliseconds(value, 60_000),
            "PERMISSION_TRIAGE_MODEL_DEADLINE_MS" => milliseconds(value, 55_000),
            _ => true,
        };
        if !valid {
            return Err("instance file malformed");
        }
    }
    if [
        "PERMISSION_TRIAGE_MODE",
        "PERMISSION_TRIAGE_STATE_ROOT",
        "PERMISSION_TRIAGE_CLI",
    ]
    .iter()
    .any(|key| !values.contains_key(key))
    {
        return Err("instance file malformed");
    }
    Ok(values)
}

fn milliseconds(value: &str, ceiling: u32) -> bool {
    value.len() <= 5
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value
            .parse::<u32>()
            .is_ok_and(|number| number > 0 && number <= ceiling)
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// ´test:unit:permission-helper-accepts-native-thin-test-executable´
    #[test]
    fn permission_helper_accepts_native_thin_test_executable() {
        let mut file = File::open(std::env::current_exe().expect("test path")).expect("image");
        let metadata = file.metadata().expect("metadata");
        assert!(helper_image(&mut file, &metadata));
    }

    /// ´test:unit:permission-helper-rejects-truncated-and-nonnative-images´
    #[test]
    fn permission_helper_rejects_truncated_and_nonnative_images() {
        let accepts = |bytes: &[u8]| {
            super::arm64_executable(&mut Cursor::new(bytes), bytes.len() as u64).is_some()
        };
        // Header, one executable __TEXT segment, LC_MAIN and four code bytes.
        let mut image = [0_u8; 132];
        for (offset, value) in [
            (0, 0xfeed_facf_u32),
            (4, 0x0100_000c),
            (12, 2),
            (16, 2),
            (20, 96),
            (32, 0x19),
            (36, 72),
            (80, 132),
            (92, 5),
            (104, 0x8000_0028),
            (108, 24),
            (112, 128),
        ] {
            image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        image[40..46].copy_from_slice(b"__TEXT");
        assert!(accepts(&image));
        assert!(!accepts(b"#!/bin/sh\nexit 0\n"));
        for len in [0, 4, 31, 32, 104, 127, 131] {
            assert!(!accepts(&image[..len]), "truncated at {len}");
        }
        for (offset, value) in [
            (0, 0xbeba_feca_u32), // universal
            (4, 0x0100_0007),     // x86_64
            (12, 6),              // MH_DYLIB
            (20, u32::MAX),       // command table exceeds the file
            (36, 0),              // invalid command size
            (92, 1),              // non-executable text
            (112, 132),           // entry outside text
        ] {
            let mut invalid = image;
            invalid[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(!accepts(&invalid), "changed field at {offset}");
        }
    }
}
