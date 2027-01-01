//! Descriptor-based metadata retained by preactivation migration backups.
use super::journal::{MailError, Result};
use std::ffi::CString;
use std::fs::File;
use std::os::fd::AsRawFd as _;

/// Linux bounds one extended attribute and its name list at 64 KiB.
const ATTRIBUTE_BYTES: usize = 65_536;
pub(super) type Attributes = Vec<(Vec<u8>, Vec<u8>)>;

/// ´test:unit:darwin-migration-metadata-roundtrips-on-the-held-file´
#[cfg(all(test, target_os = "macos"))]
#[test]
fn darwin_migration_metadata_roundtrips_on_the_held_file() {
    let path = std::env::temp_dir().join(format!("mail-metadata-{}", std::process::id()));
    let file = File::create_new(&path).expect("fixture");
    let original = read(&file).expect("original attributes");
    let mut extra = original.clone();
    extra.push((b"org.example.fixture".to_vec(), b"one\0two".to_vec()));
    extra.sort_by(|left, right| left.0.cmp(&right.0));
    restore(&file, &extra).expect("restore binary attribute");
    assert_eq!(read(&file).expect("added attribute"), extra);
    restore(&file, &original).expect("remove extra attribute");
    assert_eq!(read(&file).expect("restored attributes"), original);
    std::fs::remove_file(path).expect("cleanup");
}

#[allow(unsafe_code)]
pub(super) fn read(file: &File) -> Result<Attributes> {
    let mut names = vec![0_u8; ATTRIBUTE_BYTES];
    // The opened descriptor and writable name buffer remain live for the syscall.
    let count = unsafe {
        libc::flistxattr(
            file.as_raw_fd(),
            names.as_mut_ptr().cast(),
            names.len(),
            #[cfg(target_os = "macos")]
            0,
        )
    };
    let count =
        usize::try_from(count).map_err(|_| MailError::Io(std::io::Error::last_os_error()))?;
    names.truncate(count);
    let mut result = Vec::new();
    for name in names
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
    {
        let key = CString::new(name)
            .map_err(|_| MailError::Invalid("invalid-directory: migration attribute name"))?;
        let mut bytes = vec![0_u8; ATTRIBUTE_BYTES];
        // The terminated key and writable value buffer cover the supplied lengths.
        let length = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                key.as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                #[cfg(target_os = "macos")]
                0,
                #[cfg(target_os = "macos")]
                0,
            )
        };
        let length =
            usize::try_from(length).map_err(|_| MailError::Io(std::io::Error::last_os_error()))?;
        bytes.truncate(length);
        result.push((name.to_vec(), bytes));
    }
    result.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(result)
}

#[allow(unsafe_code)]
pub(super) fn restore(file: &File, expected: &Attributes) -> Result<()> {
    for (name, _) in read(file)? {
        if !expected.iter().any(|(wanted, _)| *wanted == name) {
            let key = CString::new(name)
                .map_err(|_| MailError::Invalid("invalid-directory: migration attribute name"))?;
            // The file and terminated key remain live; only the staged file changes.
            if unsafe {
                libc::fremovexattr(
                    file.as_raw_fd(),
                    key.as_ptr(),
                    #[cfg(target_os = "macos")]
                    0,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    for (name, value) in expected {
        let key = CString::new(name.as_slice())
            .map_err(|_| MailError::Invalid("invalid-directory: migration attribute name"))?;
        // The file, terminated key and immutable value remain live for the syscall.
        if unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                key.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                #[cfg(target_os = "macos")]
                0,
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    if read(file)? != *expected {
        return Err(MailError::Invalid(
            "unsafe-storage: restored migration attributes differ",
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) const fn read_child(_parent: &File, _name: &std::ffi::OsStr) -> Result<Attributes> {
    Err(MailError::Invalid(
        "unsafe-storage: migration child attributes require Linux descriptor paths",
    ))
}

#[cfg(not(target_os = "macos"))]
#[allow(unsafe_code)]
pub(super) fn read_child(parent: &File, name: &std::ffi::OsStr) -> Result<Attributes> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut path = format!("/proc/self/fd/{}/", parent.as_raw_fd()).into_bytes();
    path.extend(name.as_bytes());
    let path = CString::new(path)
        .map_err(|_| MailError::Invalid("invalid-directory: migration child name"))?;
    let mut names = vec![0_u8; ATTRIBUTE_BYTES];
    // The ancestor descriptor is held; llistxattr does not follow the final symlink.
    let count = unsafe { libc::llistxattr(path.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    let count =
        usize::try_from(count).map_err(|_| MailError::Io(std::io::Error::last_os_error()))?;
    names.truncate(count);
    let mut result = Vec::new();
    for name in names
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
    {
        let key = CString::new(name)
            .map_err(|_| MailError::Invalid("invalid-directory: migration attribute name"))?;
        let mut bytes = vec![0_u8; ATTRIBUTE_BYTES];
        // The pinned ancestor path, terminated key and value buffer remain live.
        let count = unsafe {
            libc::lgetxattr(
                path.as_ptr(),
                key.as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        let count =
            usize::try_from(count).map_err(|_| MailError::Io(std::io::Error::last_os_error()))?;
        bytes.truncate(count);
        result.push((name.to_vec(), bytes));
    }
    result.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(result)
}
