//! PRD §§4.4 and 17.5. Private file storage on a user installation.
//! This is the encrypted key-file fallback. It does not attest OS key custody.
use std::{
    fs::{File, OpenOptions},
    io,
    path::Path,
};

/// Sync directory entries on Unix after a file has been flushed and published.
/// Windows has no equivalent directory fsync through std. The caller must
/// flush its writable file handle before renaming it on either platform.
pub fn sync_directory(path: impl AsRef<Path>) -> io::Result<()> {
    #[cfg(unix)]
    return File::open(path)?.sync_all();
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Open a regular file for reading without following a final symlink or
/// waiting on a FIFO. Check the descriptor that will supply the bytes.
#[cfg(unix)]
pub fn open(path: impl AsRef<Path>) -> io::Result<File> {
    open_key(path.as_ref()).map_err(|error| match error {
        crate::KeyStoreError::Io(error) => error,
        _ => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected an owner-only regular file",
        ),
    })
}

#[cfg(unix)]
pub(crate) fn open_key(path: &Path) -> Result<File, crate::KeyStoreError> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    check_key(&file)?;
    Ok(file)
}

#[cfg(unix)]
pub(crate) fn check_key(file: &File) -> Result<(), crate::KeyStoreError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(crate::KeyStoreError::Malformed);
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 || meta.uid() != nix::unistd::geteuid().as_raw() {
        return Err(crate::KeyStoreError::InsecurePermissions { mode });
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn open(_: impl AsRef<Path>) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Create a new file without opening an existing name. Verify Windows
/// inheritance before the first byte can be written.
pub fn create(path: impl AsRef<Path>) -> io::Result<File> {
    let path = path.as_ref();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    windows::check_parent(path)?;
    #[cfg(not(any(unix, windows)))]
    return Err(io::ErrorKind::Unsupported.into());
    #[cfg(any(unix, windows))]
    {
        let file = options.open(path)?;
        #[cfg(windows)]
        windows::check_file(&file)?;
        Ok(file)
    }
}

#[cfg(windows)]
pub use windows::{
    check_directory, check_file, check_parent, directory, open, restrict_empty_directory,
};

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_permissions::{
        LocalBox, SecurityDescriptor,
        constants::{AceFlags, AceType, SeObjectType, SecurityInformation},
        utilities::current_process_sid,
        wrappers::{ConvertSidToStringSid, GetSecurityInfo, SetSecurityInfo},
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        READ_CONTROL, WRITE_DAC,
    };

    fn deny() -> io::Error {
        io::ErrorKind::PermissionDenied.into()
    }

    fn inspect(file: &File, directory: bool) -> io::Result<()> {
        let metadata = file.metadata()?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || if directory {
                !metadata.is_dir()
            } else {
                !metadata.is_file()
            }
        {
            return Err(deny());
        }
        let user = current_process_sid()?;
        let policy = GetSecurityInfo(
            file,
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner | SecurityInformation::Dacl,
        )?;
        let list = policy.dacl().ok_or_else(deny)?;
        if policy.owner() != Some(&*user) || list.len() != 1 {
            return Err(deny());
        }
        let ace = list.get_ace(0).ok_or_else(deny)?;
        if ace.ace_type() != AceType::ACCESS_ALLOWED_ACE_TYPE
            || ace.sid() != Some(&*user)
            || directory
                && (!ace
                    .flags()
                    .contains(AceFlags::ObjectInherit | AceFlags::ContainerInherit)
                    || ace
                        .flags()
                        .intersects(AceFlags::InheritOnly | AceFlags::NoPropagateInherit))
        {
            return Err(deny());
        }
        Ok(())
    }

    fn dir_handle(path: &Path, new: bool) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(READ_CONTROL | if new { WRITE_DAC } else { 0 })
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    /// Provision only a newly created directory. An existing directory must
    /// already be private. Never rewrite another application's permissions.
    pub fn directory(path: impl AsRef<Path>) -> io::Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::create_dir(path) {
            Ok(()) => restrict_empty_directory(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                inspect(&dir_handle(path, false)?, true)
            }
            Err(e) => Err(e),
        }
    }

    /// Set the ACL on a newly allocated, empty directory owned by this user.
    /// Callers must own the directory and publish it only after this succeeds.
    pub fn restrict_empty_directory(path: &Path) -> io::Result<()> {
        let mut file = dir_handle(path, true)?;
        let metadata = file.metadata()?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(deny());
        }
        let user = current_process_sid()?;
        let current = GetSecurityInfo(
            &file,
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner,
        )?;
        if current.owner() != Some(&*user) || std::fs::read_dir(path)?.next().is_some() {
            return Err(deny());
        }
        let sid = ConvertSidToStringSid(&user)?
            .into_string()
            .map_err(|_| deny())?;
        let policy: LocalBox<SecurityDescriptor> = format!("D:P(A;OICI;FA;;;{sid})").parse()?;
        let acl = policy.dacl().ok_or_else(deny)?;
        SetSecurityInfo(
            &mut file,
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
            None,
            None,
            Some(acl),
            None,
        )?;
        inspect(&file, true)
    }

    /// Inspect an existing directory without creating or repairing it.
    pub fn check_directory(path: &Path) -> io::Result<()> {
        inspect(&dir_handle(path, false)?, true)
    }

    /// Verify the directory that will supply a new file's inherited ACL.
    pub fn check_parent(path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        inspect(&dir_handle(parent, false)?, true)
    }

    /// Validate the object just opened, independently of its file name.
    pub fn check_file(file: &File) -> io::Result<()> {
        inspect(file, false)
    }

    /// Open a regular, owner-only file without following a reparse point.
    pub fn open(path: impl AsRef<Path>) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        check_file(&file)?;
        Ok(file)
    }
}
