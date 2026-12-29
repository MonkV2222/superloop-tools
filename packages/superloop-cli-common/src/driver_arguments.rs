//! Shared interpretation of a durable driver's option words and effective root.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

/// Return the last value of a selected short option before the driver's tail.
///
/// The driver accepts clustered short options and attached values. A bare
/// separator, prompt marker or positional word ends option interpretation.
#[must_use]
pub fn option_value(arguments: &[OsString], selected: u8) -> Option<&OsStr> {
    scan(arguments, selected)?.0
}

/// Index of the first marker or operand after complete driver options.
#[must_use]
pub fn operand_index(arguments: &[OsString]) -> Option<usize> {
    scan(arguments, 0).map(|(_, index)| index)
}

fn scan(arguments: &[OsString], selected: u8) -> Option<(Option<&OsStr>, usize)> {
    let mut words = arguments.iter();
    let mut found = None;
    while let Some(word) = words.next() {
        let bytes = word.as_bytes();
        match bytes {
            b"--ignore-pool" | b"--client-offer" => continue,
            b"--pool-threshold"
            | b"--gateway-lane"
            | b"--step-letter"
            | b"--step-letter-sha256" => {
                words.next()?;
                continue;
            }
            b"--" | b"-" => return Some((found, arguments.len() - words.len() - 1)),
            _ if !bytes.starts_with(b"-") => {
                return Some((found, arguments.len() - words.len() - 1));
            }
            _ => {}
        }
        let Some(index) = bytes
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(index, byte)| (*byte != b'P').then_some(index))
        else {
            continue;
        };
        if !matches!(
            bytes[index],
            b't' | b'C' | b's' | b'm' | b'e' | b'n' | b'r' | b'd'
        ) {
            return None;
        }
        let value = if index + 1 < bytes.len() {
            OsStr::from_bytes(&bytes[index + 1..])
        } else {
            words.next()?.as_os_str()
        };
        if bytes[index] == selected {
            found = Some(value);
        }
    }
    Some((found, arguments.len()))
}

/// Read a continuation directory's parent as the effective root.
#[must_use]
pub fn resume_runs_root(arguments: &[OsString]) -> Option<&Path> {
    option_value(arguments, b'd').and_then(|value| Path::new(value).parent())
}

/// Choose the driver's effective absolute root, preferring a continuation.
#[must_use]
pub fn selected_runs_root(runs: Option<&Path>, arguments: &[OsString]) -> Option<PathBuf> {
    resume_runs_root(arguments)
        .or(runs)
        .filter(|path| path.is_absolute())
        .map(Path::to_path_buf)
}
