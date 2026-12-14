//! Tier F's sidecar-owned, write-protected file drop.

use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use rtk_proto::DispatchableMessage;
use rtk_types::{DeviceId, MessageRef};
use rtk_wake::NotificationFlags;
use serde::{Deserialize, Serialize};

use crate::AdapterError;

const MAGIC: &[u8; 8] = b"RTKDROP\0";
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_TEXT_BYTES: usize = 512 * 1024;
const MAX_FILES: usize = 256;
const MAX_QUEUE_BYTES: u64 = 64 * 1024 * 1024;

/// Local presentation stored in the drop. Reading this record does not verify a message;
/// authenticity depends on the sidecar-owned directory and the writer's typestate input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropContents {
    pub message: MessageRef,
    pub sender: DeviceId,
    pub text: String,
    /// Computed by the recipient endpoint, never taken from a sender-signed record.
    pub flags: NotificationFlags,
}

impl DropContents {
    fn validate(&self) -> Result<(), AdapterError> {
        if self.text.len() > MAX_TEXT_BYTES {
            return Err(AdapterError::RecordTooLarge);
        }
        Ok(())
    }
}

/// Confirmation of a local file write, not an agent receipt. Only an explicit agent
/// acknowledgment can produce `rtk_proto::ReceiptKind::AcknowledgedByAgent`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DropWritten {
    pub message: MessageRef,
    pub path: PathBuf,
}

/// A sidecar-owned directory. Use 0750 with an agent read group and a separate agent UID;
/// files are created 0600, then published 0440. Same-UID agents are outside this boundary:
/// they can chmod or delete files. Ancestors must be trusted and not writable by other users
/// (a root-owned sticky temporary directory is permitted). On Windows the
/// sidecar pins the directory chain and requires an owner-only DACL. An
/// agent running as the same account is outside this isolation boundary.
#[derive(Debug)]
pub struct FileDrop {
    root: PathBuf,
    #[cfg(windows)]
    _pins: Vec<File>,
}

impl FileDrop {
    /// Opens a protected directory, or creates its final component as 0700. To share it with
    /// an agent group, the operator provisions 0750 and the group before opening it.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, AdapterError> {
        let root = std::path::absolute(root)?;
        if root
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(AdapterError::PermissionDenied);
        }
        let parent = fs::canonicalize(root.parent().ok_or(AdapterError::PermissionDenied)?)?;
        #[cfg(not(windows))]
        ensure_ancestors_protected(&parent)?;
        #[cfg(windows)]
        let mut pins = pin_ancestors(&parent)?;
        // Keep the resolved parent for later I/O, so changing an accepted ancestor alias cannot
        // redirect an open inbox. The final component still must not be a symlink.
        let root = parent.join(root.file_name().ok_or(AdapterError::PermissionDenied)?);
        match fs::symlink_metadata(&root) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    fs::DirBuilder::new().mode(0o700).create(&root)?;
                }
                #[cfg(windows)]
                rtk_crypto::private_fs::directory(&root)?;
                #[cfg(not(any(unix, windows)))]
                fs::create_dir(&root)?;
            }
            Err(error) => return Err(error.into()),
        }
        #[cfg(windows)]
        pins.push(pin_directory(&root)?);
        ensure_directory_protected(&root)?;
        Ok(Self {
            root,
            #[cfg(windows)]
            _pins: pins,
        })
    }

    /// The sidecar-owned directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Writes one verified message atomically with a restrictive, agent-readable file mode.
    /// An unvalidated broker delivery cannot enter this writer:
    ///
    /// ```compile_fail
    /// use rtk_adapters::file_drop::FileDrop;
    /// fn write_unvalidated(drop: &FileDrop, message: &rtk_proto::UnvalidatedMessage) {
    ///     drop.write(message, rtk_wake::NotificationFlags::default()).unwrap();
    /// }
    /// ```
    pub fn write(
        &self,
        message: &DispatchableMessage,
        flags: NotificationFlags,
    ) -> Result<DropWritten, AdapterError> {
        ensure_directory_protected(&self.root)?;
        // Serialize cooperating sidecar writers, including separately opened instances.
        #[cfg(windows)]
        let _lock = writer_lock(&self.root)?;
        #[cfg(unix)]
        let directory =
            nix::fcntl::Flock::lock(File::open(&self.root)?, nix::fcntl::FlockArg::LockExclusive)
                .map_err(|(_, error)| AdapterError::Io(error.into()))?;
        // All writers hold the directory lock before creating a temporary file, so any
        // reserved temporary name visible now was orphaned by an earlier crash.
        let mut cleaned = false;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(".rtk-drop-"))
            {
                fs::remove_file(entry.path())?;
                cleaned = true;
            }
        }
        if cleaned {
            #[cfg(unix)]
            directory.sync_all()?;
        }
        let record = DropContents {
            message: message.message().annotation().statement.message_ref(),
            sender: message.message().header().statement.sender_device,
            text: crate::render_payload(message)?,
            flags,
        };
        record.validate()?;
        let payload = rtk_codec::to_vec(&record)?;
        if payload.len() > MAX_RECORD_BYTES {
            return Err(AdapterError::RecordTooLarge);
        }
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| AdapterError::RecordTooLarge)?
            .to_be_bytes();
        let mut framed = Vec::with_capacity(MAGIC.len() + payload_len.len() + payload.len());
        framed.extend_from_slice(MAGIC);
        framed.extend_from_slice(&payload_len);
        framed.extend_from_slice(&payload);
        let name = file_name(&record.message);
        let path = self.root.join(name);
        if fs::symlink_metadata(&path).is_ok() {
            let existing = Self::read(&path)?;
            if existing == record {
                return Ok(DropWritten {
                    message: record.message,
                    path,
                });
            }
            return Err(AdapterError::InvalidInput("conflicting file-drop record"));
        }
        self.check_capacity(framed.len() as u64)?;
        let mut temporary = tempfile::Builder::new()
            .prefix(".rtk-drop-")
            .tempfile_in(&self.root)?;
        #[cfg(windows)]
        rtk_crypto::private_fs::check_file(temporary.as_file())?;
        temporary.write_all(&framed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            // 0750 alone does not make new files inherit the directory's agent group.
            let group = nix::unistd::Gid::from_raw(fs::symlink_metadata(&self.root)?.gid());
            nix::unistd::fchown(temporary.as_file(), None, Some(group))
                .map_err(|error| AdapterError::Io(error.into()))?;
            temporary
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o440))?;
        }
        temporary.as_file().sync_all()?;
        temporary
            .persist_noclobber(&path)
            .map_err(|error| AdapterError::Io(error.error))?;
        #[cfg(unix)]
        directory.sync_all()?;
        Ok(DropWritten {
            message: record.message,
            path,
        })
    }

    /// Retires a local copy after acknowledgment/retention processing or burn. The endpoint
    /// authorizes retirement; removing the file also removes its local flag presentation.
    /// Repeating a retirement is a no-op. Space is available for later deliveries immediately.
    pub fn remove(&self, message: &MessageRef) -> Result<bool, AdapterError> {
        ensure_directory_protected(&self.root)?;
        #[cfg(windows)]
        let _lock = writer_lock(&self.root)?;
        #[cfg(unix)]
        let directory =
            nix::fcntl::Flock::lock(File::open(&self.root)?, nix::fcntl::FlockArg::LockExclusive)
                .map_err(|(_, error)| AdapterError::Io(error.into()))?;
        match fs::remove_file(self.root.join(file_name(message))) {
            Ok(()) => {
                #[cfg(unix)]
                directory.sync_all()?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Reads one framed file after checking the same record and size limits.
    pub fn read(path: impl AsRef<Path>) -> Result<DropContents, AdapterError> {
        let path = path.as_ref();
        if !fs::symlink_metadata(path)?.is_file() {
            return Err(AdapterError::PermissionDenied);
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(
                (nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits(),
            );
        }
        let file = options.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(AdapterError::PermissionDenied);
        }
        let mut framed = Vec::new();
        file.take((MAGIC.len() + 4 + MAX_RECORD_BYTES + 1) as u64)
            .read_to_end(&mut framed)?;
        if framed.len() > MAGIC.len() + 4 + MAX_RECORD_BYTES {
            return Err(AdapterError::RecordTooLarge);
        }
        if framed.len() < MAGIC.len() + 4 || &framed[..MAGIC.len()] != MAGIC {
            return Err(AdapterError::InvalidInput("invalid file-drop frame"));
        }
        let length_start = MAGIC.len();
        let length_end = length_start + 4;
        let length = u32::from_be_bytes(
            framed[length_start..length_end]
                .try_into()
                .map_err(|_| AdapterError::InvalidInput("invalid file-drop length"))?,
        ) as usize;
        if length > MAX_RECORD_BYTES || framed.len() != length_end + length {
            return Err(AdapterError::InvalidInput("invalid file-drop length"));
        }
        let record: DropContents = rtk_codec::from_slice_with_limits(
            &framed[length_end..],
            rtk_codec::Limits {
                max_size: MAX_RECORD_BYTES,
                max_depth: 16,
                max_seq_len: 4096,
            },
        )?;
        record.validate()?;
        Ok(record)
    }

    /// Lists regular framed records in stable filename order.
    pub fn records(&self) -> Result<Vec<PathBuf>, AdapterError> {
        ensure_directory_protected(&self.root)?;
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_file()
                && path.extension().and_then(|extension| extension.to_str()) == Some("msg")
            {
                if paths.len() >= MAX_FILES {
                    return Err(AdapterError::Overloaded);
                }
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }

    fn check_capacity(&self, incoming: u64) -> Result<(), AdapterError> {
        let mut count = 0;
        let mut bytes = incoming;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            #[cfg(windows)]
            if entry.file_name() == LOCK {
                continue;
            }
            count += 1;
            bytes = bytes.saturating_add(entry.metadata()?.len());
            if count >= MAX_FILES || bytes > MAX_QUEUE_BYTES {
                return Err(AdapterError::Overloaded);
            }
        }
        Ok(())
    }
}

fn file_name(message: &MessageRef) -> String {
    format!(
        "{:020}-{}.msg",
        message.seq.0,
        hex(message.header_digest.as_bytes())
    )
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(b"0123456789abcdef"[(byte >> 4) as usize]));
        output.push(char::from(b"0123456789abcdef"[(byte & 0x0f) as usize]));
    }
    output
}

fn ensure_directory_protected(root: &Path) -> Result<(), AdapterError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.is_dir()
            || metadata.uid() != nix::unistd::geteuid().as_raw()
            || metadata.mode() & 0o022 != 0
            || metadata.mode() & 0o700 != 0o700
        {
            return Err(AdapterError::PermissionDenied);
        }
        ensure_ancestors_protected(root.parent().ok_or(AdapterError::PermissionDenied)?)
    }
    #[cfg(windows)]
    {
        rtk_crypto::private_fs::check_directory(root).map_err(|_| AdapterError::PermissionDenied)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = root;
        Err(AdapterError::CapabilityAbsent("file-drop OS isolation"))
    }
}

#[cfg(windows)]
const LOCK: &str = ".rtk-inbox-lock";

#[cfg(windows)]
fn writer_lock(root: &Path) -> Result<File, AdapterError> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(root.join(LOCK))?;
    rtk_crypto::private_fs::check_file(&file)?;
    file.lock()?;
    Ok(file)
}

#[cfg(windows)]
fn pin_directory(path: &Path) -> Result<File, AdapterError> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    // Omit FILE_SHARE_DELETE so an earlier ancestor cannot be swapped while
    // opening a later one or while this sidecar holds an inbox.
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(AdapterError::PermissionDenied);
    }
    Ok(file)
}

#[cfg(windows)]
fn pin_ancestors(path: &Path) -> Result<Vec<File>, AdapterError> {
    let mut parents = path.ancestors().collect::<Vec<_>>();
    // The root of a volume has no parent directory entry to protect.
    parents.pop();
    parents.into_iter().rev().map(pin_directory).collect()
}

#[cfg(not(windows))]
fn ensure_ancestors_protected(path: &Path) -> Result<(), AdapterError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let path = fs::canonicalize(path)?;
        let owner = nix::unistd::geteuid().as_raw();
        for ancestor in path.ancestors() {
            let metadata = fs::symlink_metadata(ancestor)?;
            let sticky_root = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
            if !metadata.is_dir()
                || (metadata.uid() != owner && metadata.uid() != 0)
                || (metadata.mode() & 0o022 != 0 && !sticky_root)
            {
                return Err(AdapterError::PermissionDenied);
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(AdapterError::CapabilityAbsent("file-drop OS isolation"))
    }
}
