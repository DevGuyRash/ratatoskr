//! Where the custodian of a daemon keeps what it makes while it serves: a session's sockets, each
//! session in a directory of its own, and its one small file. A process in capability mode has the
//! first made for it ([`crate::outside`]), and reaches the second from its open directory.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use crate::outside::{self, OutsideRoom};
use crate::{Error, Result};
use rtk_ipc::PeerListener;
use std::path::Path;

/// A session's directory for sockets. It is removed when this is dropped.
pub(crate) enum Room {
    Here(tempfile::TempDir),
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    Outside(OutsideRoom),
}
impl Room {
    pub async fn open(runtime: &Path, prefix: &str) -> Result<Self> {
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        if let Some(outside) = outside::held() {
            return Ok(Self::Outside(outside.room(prefix).await?));
        }
        Ok(Self::Here(
            tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(runtime)?,
        ))
    }
    pub fn path(&self) -> &Path {
        match self {
            Self::Here(directory) => directory.path(),
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::Outside(room) => room.path(),
        }
    }
    /// Listen on the socket `name` for `accounts`.
    pub async fn listen(&mut self, name: &str, accounts: &[u32]) -> Result<PeerListener> {
        match self {
            Self::Here(directory) => {
                Ok(PeerListener::bind_for(directory.path().join(name), accounts).await?)
            }
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::Outside(room) => room.listen(name, accounts).await,
        }
    }
    /// The file `name`, which every account can read and whose content only this process has.
    #[cfg(unix)]
    pub async fn readable(&mut self, name: &str) -> Result<std::fs::File> {
        match self {
            Self::Here(directory) => {
                use std::os::unix::fs::PermissionsExt;
                let file = rtk_crypto::private_fs::create(directory.path().join(name))?;
                file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
                Ok(file)
            }
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Self::Outside(room) => room.readable(name).await,
        }
    }
}

/// The largest file read from [`Kept`].
const MAX_FILE: u64 = 1024 * 1024;

/// The custodian's own directory, held open where the system's calls take an open one. Then the
/// names used in it need no path, and nobody can put another directory in its place.
pub(super) struct Kept {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    directory: std::os::fd::OwnedFd,
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    directory: std::path::PathBuf,
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
impl Kept {
    pub fn open(directory: &Path) -> Result<Self> {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(Self {
            directory: openat(CWD, directory, flags, Mode::empty())
                .map_err(std::io::Error::from)?,
        })
    }
    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        use rustix::fs::{Mode, OFlags, openat};
        use std::io::Read;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = match openat(&self.directory, name, flags, Mode::empty()) {
            Ok(file) => std::fs::File::from(file),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(std::io::Error::from(error).into()),
        };
        let mut bytes = Vec::new();
        file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(Error::malformed("custodian file"));
        }
        Ok(Some(bytes))
    }
    /// Replace the file `name` whole or not at all. One caller at a time.
    pub fn replace(&self, name: &str, bytes: &[u8]) -> Result<()> {
        use rustix::fs::{AtFlags, Mode, OFlags, fsync, openat, renameat, unlinkat};
        use std::io::Write;
        let written = format!(".{name}.new");
        let replacing = || -> std::io::Result<()> {
            // One that an ended process left.
            match unlinkat(&self.directory, &written, AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
            let mode = Mode::RUSR | Mode::WUSR;
            let mut file = std::fs::File::from(openat(&self.directory, &written, flags, mode)?);
            file.write_all(bytes)?;
            file.sync_all()?;
            renameat(&self.directory, &written, &self.directory, name)?;
            Ok(fsync(&self.directory)?)
        };
        Ok(replacing()?)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
impl Kept {
    pub fn open(directory: &Path) -> Result<Self> {
        Ok(Self {
            directory: directory.to_owned(),
        })
    }
    pub fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        use std::io::Read;
        let file = match std::fs::File::open(self.directory.join(name)) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(Error::malformed("custodian file"));
        }
        Ok(Some(bytes))
    }
    /// Replace the file `name` whole or not at all. One caller at a time.
    pub fn replace(&self, name: &str, bytes: &[u8]) -> Result<()> {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        file.persist(self.directory.join(name))
            .map_err(|error| error.error)?;
        rtk_crypto::private_fs::sync_directory(&self.directory)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_kept_is_replaced_whole_and_an_unfinished_one_is_not_read() {
        let directory = tempfile::tempdir().unwrap();
        let kept = Kept::open(directory.path()).unwrap();
        assert!(kept.read("pin").unwrap().is_none());
        std::fs::write(directory.path().join(".pin.new"), "cut off").unwrap();
        kept.replace("pin", b"one").unwrap();
        kept.replace("pin", b"two").unwrap();
        assert_eq!(kept.read("pin").unwrap().unwrap(), b"two");
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        {
            // It is the directory that was opened, whatever has its name since.
            let moved = directory.path().with_extension("moved");
            std::fs::rename(directory.path(), &moved).unwrap();
            kept.replace("pin", b"three").unwrap();
            assert_eq!(std::fs::read(moved.join("pin")).unwrap(), b"three");
            std::fs::rename(moved, directory.path()).unwrap();
        }
    }
}
