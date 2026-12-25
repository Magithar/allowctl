use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

pub fn read_to_string(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|error| Error::io(path, error))
}

pub fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|error| Error::io(path, error))
}

pub fn read_optional_string(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(Some(content)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::io(path, error)),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

pub fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
}

/// A key that is equal for two paths naming the same file, such as `/var/x`
/// and `/private/var/x` on macOS. A file that does not exist yet is keyed by
/// its canonical parent directory, so a user settings file allowctl may create
/// still matches a project path that reaches it through a symbolic link.
pub fn file_identity(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => fs::canonicalize(parent)
            .map(|parent| parent.join(name))
            .unwrap_or_else(|_| path.to_path_buf()),
        _ => path.to_path_buf(),
    }
}

pub fn same_file(left: &Path, right: &Path) -> bool {
    left == right || file_identity(left) == file_identity(right)
}

pub fn ensure_mutable_target(path: &Path) -> Result<()> {
    if is_symlink(path) {
        return Err(Error::unsafe_path(
            path,
            "refusing to write through a symbolic link",
        ));
    }
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if !metadata.is_file() {
            return Err(Error::unsafe_path(
                path,
                "target exists but is not a regular file",
            ));
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| Error::unsafe_path(path, "path has no parent directory"))?;
    if !parent.is_dir() {
        return Err(Error::io(
            parent,
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "parent directory does not exist",
            ),
        ));
    }
    Ok(())
}

pub fn atomic_write(path: &Path, contents: &[u8], mode: Option<u32>) -> Result<()> {
    ensure_mutable_target(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| Error::unsafe_path(path, "path has no parent directory"))?;

    let mut temp = tempfile::Builder::new()
        .prefix(".allowctl-")
        .tempfile_in(parent)
        .map_err(|error| Error::io(parent, error))?;

    temp.write_all(contents)
        .map_err(|error| Error::io(path, error))?;
    temp.flush().map_err(|error| Error::io(path, error))?;
    temp.as_file()
        .sync_all()
        .map_err(|error| Error::io(path, error))?;

    #[cfg(unix)]
    if let Some(mode) = mode.or_else(|| unix_mode(path)) {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|error| Error::io(path, error))?;
    }

    #[cfg(not(unix))]
    let _ = mode;

    replace(temp, path)?;
    sync_parent(path)?;
    Ok(())
}

#[cfg(not(windows))]
fn replace(temp: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    temp.persist(path)
        .map(drop)
        .map_err(|error| Error::io(path, error.error))
}

/// Windows refuses to replace a file while another program has it open, even for
/// the moment it takes to read it, so try again for up to a second.
#[cfg(windows)]
fn replace(mut temp: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION
    const IN_USE: [i32; 2] = [5, 32];
    let mut tries = 0;
    loop {
        match temp.persist(path) {
            Ok(_) => return Ok(()),
            Err(error) => {
                let in_use = error
                    .error
                    .raw_os_error()
                    .is_some_and(|code| IN_USE.contains(&code));
                if !in_use || tries == 50 {
                    return Err(Error::io(path, error.error));
                }
                temp = error.file;
            }
        }
        tries += 1;
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

pub fn remove_regular_file(path: &Path) -> Result<()> {
    if is_symlink(path) {
        return Err(Error::unsafe_path(
            path,
            "refusing to remove a symbolic link",
        ));
    }
    match fs::remove_file(path) {
        Ok(()) => {
            sync_parent(path)?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::io(path, error)),
    }
}

pub fn secure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(|error| Error::io(path, error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|error| Error::io(path, error))?;
    }
    Ok(())
}

pub fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        secure_dir(parent)?;
    }
    atomic_write(path, contents, Some(0o600))
}

pub fn append_private(path: &Path, contents: &[u8]) -> Result<()> {
    if is_symlink(path) {
        return Err(Error::unsafe_path(
            path,
            "refusing to append through a symbolic link",
        ));
    }
    if let Some(parent) = path.parent() {
        secure_dir(parent)?;
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| Error::io(path, error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| Error::io(path, error))?;
    }
    file.write_all(contents)
        .map_err(|error| Error::io(path, error))?;
    file.sync_all().map_err(|error| Error::io(path, error))?;
    Ok(())
}

pub fn unix_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .map(|metadata| metadata.permissions().mode())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Flush the directory entry for `path` so a rename survives a crash. Windows
/// cannot open a directory as a file, and NTFS journals renames itself, so this
/// is a Unix-only step.
pub fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| Error::io(parent, error))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
