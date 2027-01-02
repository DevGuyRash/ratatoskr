//! PRD §§4.4 and 17.5. Private file storage on a user installation.
//! This is the encrypted key-file fallback. It does not attest OS key custody.
use std::{
    fs::{File, OpenOptions},
    io,
    path::Path,
};

/// Where a child's output goes that nobody reads, and input that is empty. Windows refuses the `NUL`
/// device to a program in an AppContainer. An installed service has it as its standard error, from
/// the process that started it outside, and passes that on.
pub fn nowhere() -> std::process::Stdio {
    #[cfg(windows)]
    if in_container() {
        return io::stderr().into();
    }
    std::process::Stdio::null()
}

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

/// A directory held open, where the system has calls that take one. The names used in it need no
/// path then: a process that gave up every path still keeps its files there (§17.5 "FreeBSD"), and
/// nobody can put another directory in its place.
pub struct Directory {
    #[cfg(unix)]
    held: std::os::fd::OwnedFd,
    #[cfg(not(unix))]
    path: std::path::PathBuf,
}
#[cfg(unix)]
impl Directory {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        use nix::fcntl::{AT_FDCWD, OFlag, openat};
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
        let held = openat(
            AT_FDCWD,
            path.as_ref(),
            flags,
            nix::sys::stat::Mode::empty(),
        )?;
        Ok(Self { held })
    }
    /// Create the owner-only file `name`, which must not exist.
    pub fn create(&self, name: impl AsRef<Path>) -> io::Result<File> {
        use nix::{
            fcntl::{OFlag, openat},
            sys::stat::Mode,
        };
        let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC;
        let mode = Mode::S_IRUSR | Mode::S_IWUSR;
        Ok(openat(&self.held, name.as_ref(), flags, mode)?.into())
    }
    /// Open `name` for reading, without following a link or waiting for a pipe.
    pub fn read(&self, name: impl AsRef<Path>) -> io::Result<File> {
        use nix::{
            fcntl::{OFlag, openat},
            sys::stat::Mode,
        };
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
        Ok(openat(&self.held, name.as_ref(), flags, Mode::empty())?.into())
    }
    pub fn rename(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        Ok(nix::fcntl::renameat(
            &self.held,
            from.as_ref(),
            &self.held,
            to.as_ref(),
        )?)
    }
    pub fn remove(&self, name: impl AsRef<Path>) -> io::Result<()> {
        use nix::unistd::{UnlinkatFlags, unlinkat};
        Ok(unlinkat(
            &self.held,
            name.as_ref(),
            UnlinkatFlags::NoRemoveDir,
        )?)
    }
    fn flush(&self) -> io::Result<()> {
        Ok(nix::unistd::fsync(&self.held)?)
    }
}
#[cfg(not(unix))]
impl Directory {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self {
            path: path.as_ref().to_owned(),
        })
    }
    /// Create the owner-only file `name`, which must not exist.
    pub fn create(&self, name: impl AsRef<Path>) -> io::Result<File> {
        create(self.path.join(name))
    }
    /// Open `name` for reading.
    pub fn read(&self, name: impl AsRef<Path>) -> io::Result<File> {
        open(self.path.join(name))
    }
    pub fn rename(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        std::fs::rename(self.path.join(from), self.path.join(to))
    }
    pub fn remove(&self, name: impl AsRef<Path>) -> io::Result<()> {
        std::fs::remove_file(self.path.join(name))
    }
    fn flush(&self) -> io::Result<()> {
        sync_directory(&self.path)
    }
}
impl Directory {
    /// As [`sync_directory`]. The failpoint `keyfile.sync_parent` makes it fail.
    pub fn sync(&self) -> io::Result<()> {
        rtk_env::failpoint!("keyfile.sync_parent").map_err(io::Error::other)?;
        self.flush()
    }
    /// Write the owner-only file `name` whole or not at all. An error after which it has been
    /// replaced says so with the second value.
    pub fn replace(&self, name: impl AsRef<Path>, bytes: &[u8]) -> Result<(), (io::Error, bool)> {
        let name = name.as_ref();
        let mut written = name.as_os_str().to_owned();
        written.push(format!(
            ".{:016x}.tmp",
            rand_core::RngCore::next_u64(&mut rand_core::OsRng)
        ));
        let write = || {
            let mut file = self.create(&written)?;
            let wrote = io::Write::write_all(&mut file, bytes).and_then(|()| file.sync_all());
            drop(file);
            wrote
                .and_then(|()| self.rename(&written, name))
                .inspect_err(|_| {
                    let _ = self.remove(&written);
                })
        };
        write().map_err(|error| (error, false))?;
        self.sync().map_err(|error| (error, true))
    }
}

/// Open a regular file for reading without following a final symlink or
/// waiting on a FIFO. Check the descriptor that will supply the bytes.
#[cfg(unix)]
pub fn open(path: impl AsRef<Path>) -> io::Result<File> {
    open_key(path.as_ref()).map_err(private_error)
}

#[cfg(unix)]
fn private_error(error: crate::KeyStoreError) -> io::Error {
    match error {
        crate::KeyStoreError::Io(error) => error,
        _ => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected an owner-only regular file",
        ),
    }
}

#[cfg(unix)]
pub(crate) fn open_key(path: &Path) -> Result<File, crate::KeyStoreError> {
    open_private(path, false)
}

#[cfg(unix)]
fn open_private(path: &Path, append: bool) -> Result<File, crate::KeyStoreError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = OpenOptions::new()
        .read(true)
        .append(append)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    check_key(&file)?;
    if append && file.metadata()?.nlink() != 1 {
        return Err(crate::KeyStoreError::Malformed);
    }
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

/// Reopen an owner-only regular file for append without following a final link.
pub fn append(path: impl AsRef<Path>) -> io::Result<File> {
    #[cfg(unix)]
    return open_private(path.as_ref(), true).map_err(private_error);
    #[cfg(windows)]
    return windows::open_private(path.as_ref(), true);
    #[cfg(not(any(unix, windows)))]
    Err(io::ErrorKind::Unsupported.into())
}

/// Create a new file without opening an existing name. Verify Windows
/// inheritance before the first byte can be written.
pub fn create(path: impl AsRef<Path>) -> io::Result<File> {
    create_new(path.as_ref(), OpenOptions::new())
}

#[cfg(windows)]
pub(crate) fn create_segment(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // Allow live readers, but no deletion before rotation closes the writer.
    let mut options = OpenOptions::new();
    options.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
    create_new(path, options)
}

fn create_new(path: &Path, mut options: OpenOptions) -> io::Result<File> {
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, WRITE_OWNER,
        };
        windows::check_parent(path)?;
        options.access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_OWNER);
    }
    #[cfg(not(any(unix, windows)))]
    return Err(io::ErrorKind::Unsupported.into());
    #[cfg(any(unix, windows))]
    {
        let file = options.open(path)?;
        #[cfg(windows)]
        return windows::own_new_file(file).inspect_err(|_| {
            // create_new won this name. No caller data has been written yet.
            let _ = std::fs::remove_file(path);
        });
        #[cfg(unix)]
        Ok(file)
    }
}

/// The one name of what is at `path`.
#[cfg(not(windows))]
pub fn canonical(path: impl AsRef<Path>) -> io::Result<std::path::PathBuf> {
    path.as_ref().canonicalize()
}

#[cfg(windows)]
pub use windows::{
    CONTAINERS, canonical, check_directory, check_file, check_parent, directory, in_container,
    lock_file, network_capabilities, open, restrict_empty_directory,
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
        READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };

    /// Every AppContainer. An installed service's account runs one container and nothing else in
    /// any, and an access needs the account and the container both.
    pub const CONTAINERS: &str = "S-1-15-2-1";

    fn deny() -> io::Error {
        io::ErrorKind::PermissionDenied.into()
    }
    fn refuse(reason: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, reason)
    }
    /// Say what failed and where. Whoever reads a service's log cannot look into its directories.
    fn at(step: &str, path: &Path, error: &io::Error) -> io::Error {
        io::Error::new(error.kind(), format!("{step} {}: {error}", path.display()))
    }

    /// Whether this process runs in an AppContainer, by its own token. One that cannot tell is not
    /// said to be in one.
    pub fn in_container() -> bool {
        static OBSERVED: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
            use win_custody::{Process, ProcessAccess};
            Process::open(std::process::id(), ProcessAccess::QueryLimited)
                .and_then(|own| own.is_app_container())
                .unwrap_or(false)
        });
        *OBSERVED
    }

    /// Network capabilities actually present, as distinct from the launch request.
    pub fn network_capabilities() -> io::Result<Vec<&'static str>> {
        use win_custody::{Process, ProcessAccess};
        let own = Process::open(std::process::id(), ProcessAccess::QueryLimited)?;
        let mut held = Vec::new();
        for name in [
            "internetClient",
            "privateNetworkClientServer",
            "internetClientServer",
        ] {
            if own.has_capability(name)? {
                held.push(name);
            }
        }
        Ok(held)
    }

    /// The one name of the object at `path`. A container may be refused the directories and the
    /// volume names above its own: there the path has to be the plain one already, and no link.
    pub fn canonical(path: impl AsRef<Path>) -> io::Result<std::path::PathBuf> {
        let path = path.as_ref();
        match path.canonicalize() {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied && in_container() => {
                let path = std::path::absolute(path)?;
                if path.symlink_metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err(deny());
                }
                let text = path.to_str().ok_or_else(deny)?;
                Ok(if text.starts_with(r"\\") {
                    path
                } else {
                    format!(r"\\?\{text}").into()
                })
            }
            result => result,
        }
    }

    // Windows can assign BUILTIN\Administrators as a new object's owner
    // under an elevated token. Only normalize objects this process just
    // created. Existing objects must already pass the strict SID check.
    fn needs_owner(file: &File) -> io::Result<bool> {
        let current = GetSecurityInfo(
            file,
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner,
        )?;
        let owner = current.owner().ok_or_else(deny)?;
        if owner == &*current_process_sid()? {
            return Ok(false);
        }
        if ConvertSidToStringSid(owner)?
            .into_string()
            .map_err(|_| deny())?
            != "S-1-5-32-544"
        {
            return Err(deny());
        }
        Ok(true)
    }

    pub(super) fn own_new_file(mut file: File) -> io::Result<File> {
        if needs_owner(&file)? {
            SetSecurityInfo(
                &mut file,
                SeObjectType::SE_FILE_OBJECT,
                SecurityInformation::Owner,
                Some(&*current_process_sid()?),
                None,
                None,
                None,
            )?;
        }
        check_file(&file)?;
        Ok(file)
    }

    /// Create a private lock or inspect the original handle when reopening.
    /// A foreign-owned lock from an earlier failed setup is refused. Only
    /// an operator who has stopped all users of that lock can retire it.
    pub fn lock_file(path: impl AsRef<Path>) -> io::Result<File> {
        let path = path.as_ref();
        use rand_core::RngCore;
        let open = || {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?;
            check_file(&file)?;
            Ok::<_, io::Error>(file)
        };
        match open() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            result => return result,
        }
        // Publish only after the owner is set. Racing creators must all lock
        // the same file and a pre-existing name must never be replaced.
        let temp = path.with_file_name(format!(".rtk-lock-{:016x}", rand_core::OsRng.next_u64()));
        let created = super::create(&temp)?;
        let published = std::fs::hard_link(&temp, path);
        std::fs::remove_file(&temp)?;
        match published {
            Ok(()) => Ok(created),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => open(),
            Err(error) => Err(error),
        }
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
            return Err(refuse("it is a link or of another kind"));
        }
        let user = current_process_sid()?;
        let policy = GetSecurityInfo(
            file,
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner | SecurityInformation::Dacl,
        )?;
        let list = policy.dacl().ok_or_else(deny)?;
        // This account, and in a container the containers too.
        let mut allowed = vec![user.clone()];
        if in_container() {
            allowed.push(CONTAINERS.parse()?);
        }
        if policy.owner() != Some(&*user) {
            return Err(refuse("it belongs to another account"));
        }
        let open = || refuse("its permissions are not this account's alone");
        if list.len() as usize != allowed.len() {
            return Err(open());
        }
        for (place, sid) in (0..).zip(&allowed) {
            let ace = list.get_ace(place).ok_or_else(open)?;
            if ace.ace_type() != AceType::ACCESS_ALLOWED_ACE_TYPE
                || ace.sid() != Some(&**sid)
                || directory
                    && (!ace
                        .flags()
                        .contains(AceFlags::ObjectInherit | AceFlags::ContainerInherit)
                        || ace
                            .flags()
                            .intersects(AceFlags::InheritOnly | AceFlags::NoPropagateInherit))
            {
                return Err(open());
            }
        }
        Ok(())
    }

    fn dir_handle(path: &Path, rights: u32) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(READ_CONTROL | rights)
            .share_mode(
                windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
                    | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE,
            )
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    /// Provision only a newly created directory, and those above it that were missing: one made
    /// with the permissions of its parent would itself be refused here later. An existing
    /// directory must already be private. Never rewrite another application's permissions.
    pub fn directory(path: impl AsRef<Path>) -> io::Result<()> {
        let path = path.as_ref();
        if make(path)? {
            Ok(())
        } else {
            check_directory(path)
        }
    }

    /// Whether `path` was made now. One that was there already is not looked at.
    fn make(path: &Path) -> io::Result<bool> {
        let create = || match std::fs::create_dir(path) {
            Ok(()) => restrict_empty_directory(path)
                .map(|()| true)
                .map_err(|error| at("closing the new directory", path, &error)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error),
        };
        match (create(), path.parent()) {
            (Err(error), Some(parent))
                if error.kind() == io::ErrorKind::NotFound && !parent.as_os_str().is_empty() =>
            {
                make(parent)?;
                create()
            }
            (made, _) => made,
        }
        .map_err(|error| {
            if error.get_ref().is_some() {
                error
            } else {
                at("making the directory", path, &error)
            }
        })
    }

    /// Set the ACL on a newly allocated, empty directory owned by this user.
    /// Callers must own the directory and publish it only after this succeeds.
    pub fn restrict_empty_directory(path: &Path) -> io::Result<()> {
        let mut file = dir_handle(path, WRITE_DAC)?;
        let metadata = file.metadata()?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(deny());
        }
        let user = current_process_sid()?;
        let normalize = needs_owner(&file)?;
        if normalize {
            let owner_handle = dir_handle(path, WRITE_DAC | WRITE_OWNER)?;
            let metadata = owner_handle.metadata()?;
            if !metadata.is_dir()
                || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || !needs_owner(&owner_handle)?
            {
                return Err(deny());
            }
            file = owner_handle;
        }
        if std::fs::read_dir(path)?.next().is_some() {
            return Err(deny());
        }
        let sid = ConvertSidToStringSid(&user)?
            .into_string()
            .map_err(|_| deny())?;
        let container = if in_container() {
            format!("(A;OICI;FA;;;{CONTAINERS})")
        } else {
            String::new()
        };
        let policy: LocalBox<SecurityDescriptor> =
            format!("D:P(A;OICI;FA;;;{sid}){container}").parse()?;
        let acl = policy.dacl().ok_or_else(deny)?;
        SetSecurityInfo(
            &mut file,
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Dacl
                | SecurityInformation::ProtectedDacl
                | if normalize {
                    SecurityInformation::Owner
                } else {
                    SecurityInformation::empty()
                },
            normalize.then_some(&*user),
            None,
            Some(acl),
            None,
        )?;
        inspect(&file, true)
    }

    /// Inspect an existing directory without creating or repairing it.
    pub fn check_directory(path: &Path) -> io::Result<()> {
        dir_handle(path, 0)
            .and_then(|directory| inspect(&directory, true))
            .map_err(|error| at("checking the private directory", path, &error))
    }

    /// Verify the directory that will supply a new file's inherited ACL.
    pub fn check_parent(path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        check_directory(parent)
    }

    /// Validate the object just opened, independently of its file name.
    pub fn check_file(file: &File) -> io::Result<()> {
        inspect(file, false)
    }

    /// Open a regular, owner-only file without following a reparse point.
    pub fn open(path: impl AsRef<Path>) -> io::Result<File> {
        open_private(path.as_ref(), false)
    }

    pub(super) fn open_private(path: &Path, append: bool) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .append(append)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        check_file(&file)?;
        Ok(file)
    }
}
