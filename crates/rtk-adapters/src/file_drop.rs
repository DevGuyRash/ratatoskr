//! Tier F's sidecar-owned, write-protected file drop (§11.6, §17.1).
//!
//! Each verified message is one JSON file, because the agents this tier is for can only read
//! files. The sender's text is one JSON string under `text_from_sender`, so it cannot close
//! its field or add another. How far its origin is established stands beside it, in fields the
//! writer takes from the verified message.
//!
//! The directory may hold files of others. The writer counts, reads and removes only files with
//! the names it makes, and removes only the records it wrote for its own agent.

use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use rtk_proto::DispatchableMessage;
use rtk_types::{DeviceId, Kind, MessageRef, PrincipalId};
use rtk_wake::NotificationFlags;
use serde::{Deserialize, Serialize};

use crate::AdapterError;
use crate::briefing::{OriginalAuthor, Trust};

const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_TEXT_BYTES: usize = 512 * 1024;
const MAX_ORIGIN_BYTES: usize = 4 * 1024;
/// JSON writes a control character in six bytes, so any text this long fits a record.
const SAFE_TEXT_BYTES: usize = 128 * 1024;
const MAX_FILES: usize = 256;
const MAX_QUEUE_BYTES: u64 = 64 * 1024 * 1024;

/// Local presentation stored in the drop. Reading this record does not verify a message;
/// authenticity depends on the sidecar-owned directory and the writer's typestate input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropContents {
    pub message: MessageRef,
    /// The agent this copy is for.
    pub to: Option<PrincipalId>,
    pub sender: DeviceId,
    /// The verified sender principal, where the sidecar supplied it.
    pub from: Option<PrincipalId>,
    /// The sender's delegate that wrote it (§12.5). The sender vouches for the name.
    pub on_behalf_of: Option<PrincipalId>,
    /// The original author, where the sender shared somebody else's message (§7.3).
    pub shared: Option<OriginalAuthor>,
    pub kind: Kind,
    /// How far the message's origin is established (§14.8).
    pub trust: Trust,
    /// What the endpoint knows of where content from outside the space came from.
    pub origin: Option<String>,
    /// Whether the host of the space can read the message (§3.5).
    pub host_readable: Option<bool>,
    #[serde(rename = "text_from_sender")]
    pub text: String,
    /// The length of the whole text, where only its beginning is here.
    pub cut_from_bytes: Option<usize>,
    /// Computed by the recipient endpoint, never taken from a sender-signed record.
    pub flags: NotificationFlags,
}

impl DropContents {
    fn cut(&mut self, limit: usize) {
        if self.text.len() > limit {
            self.cut_from_bytes.get_or_insert(self.text.len());
            self.text.truncate(self.text.floor_char_boundary(limit));
        }
    }

    fn encode(&self) -> Result<Vec<u8>, AdapterError> {
        let mut encoded = serde_json::to_vec_pretty(self)
            .map_err(|_| AdapterError::InvalidInput("file-drop record"))?;
        encoded.push(b'\n');
        Ok(encoded)
    }

    fn validate(&self) -> Result<(), AdapterError> {
        if self.text.len() > MAX_TEXT_BYTES {
            return Err(AdapterError::RecordTooLarge);
        }
        Ok(())
    }
}

/// What the endpoint shows of a message on its other surfaces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    /// The sender's text.
    pub text: String,
    /// The sender's delegate that wrote it.
    pub on_behalf_of: Option<PrincipalId>,
    /// The original author of a shared message.
    pub shared: Option<OriginalAuthor>,
    /// Where content from outside the space came from.
    pub origin: Option<String>,
    /// Whether the host of the space can read it.
    pub host_readable: Option<bool>,
    /// How far the endpoint trusts it. Without it, what the message states of itself is written.
    pub trust: Option<Trust>,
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
    agent: Option<PrincipalId>,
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
            agent: None,
            #[cfg(windows)]
            _pins: pins,
        })
    }

    /// This drop as `agent`'s: its records name the agent.
    pub fn for_agent(mut self, agent: PrincipalId) -> Self {
        self.agent = Some(agent);
        self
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
        let shown = Shown {
            text: crate::render_payload(message)?,
            ..Shown::default()
        };
        self.store(message, None, shown, flags)
    }

    /// As [`write`](Self::write), with what the endpoint shows of the message on its other
    /// surfaces. A secret still shows only its handle (§11.6).
    pub fn write_as(
        &self,
        message: &DispatchableMessage,
        from: PrincipalId,
        mut shown: Shown,
        flags: NotificationFlags,
    ) -> Result<DropWritten, AdapterError> {
        if let rtk_proto::DispatchPayload::Secret(_) = message.payload() {
            shown.text = crate::render_payload(message)?;
        }
        self.store(message, Some(from), shown, flags)
    }

    fn store(
        &self,
        message: &DispatchableMessage,
        from: Option<PrincipalId>,
        shown: Shown,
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
            if entry.file_type()?.is_file()
                && entry.file_name().to_str().is_some_and(is_temporary_name)
            {
                fs::remove_file(entry.path())?;
                cleaned = true;
            }
        }
        if cleaned {
            #[cfg(unix)]
            directory.sync_all()?;
        }
        let mut record = DropContents {
            message: message.message().annotation().statement.message_ref(),
            to: self.agent,
            sender: message.message().header().statement.sender_device,
            from,
            on_behalf_of: shown.on_behalf_of,
            shared: shown.shared,
            kind: message.message().header().statement.kind.clone(),
            trust: shown
                .trust
                .unwrap_or_else(|| message.message().body().lineage.trust_floor.into()),
            origin: shown.origin.map(|mut origin| {
                origin.truncate(origin.floor_char_boundary(MAX_ORIGIN_BYTES));
                origin
            }),
            host_readable: shown.host_readable,
            text: shown.text,
            cut_from_bytes: None,
            flags,
        };
        // A text too long for a file is there in part and says so: an agent that can only read
        // files would otherwise never learn of it.
        record.cut(MAX_TEXT_BYTES);
        let mut encoded = record.encode()?;
        if encoded.len() > MAX_RECORD_BYTES {
            record.cut(SAFE_TEXT_BYTES);
            encoded = record.encode()?;
        }
        if encoded.len() > MAX_RECORD_BYTES {
            return Err(AdapterError::RecordTooLarge);
        }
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
        self.check_capacity(encoded.len() as u64)?;
        let mut builder = tempfile::Builder::new();
        builder.prefix(TEMPORARY).rand_bytes(TEMPORARY_RANDOM);
        #[cfg(windows)]
        let mut temporary =
            builder.make_in(&self.root, |path| rtk_crypto::private_fs::create(path))?;
        #[cfg(not(windows))]
        let mut temporary = builder.tempfile_in(&self.root)?;
        temporary.write_all(&encoded)?;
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

    /// The record in `path`, one of [`records`](Self::records), if this writer made it for its
    /// own agent: it is addressed to that agent and its name is the one of its message.
    pub fn own_record(&self, path: &Path) -> Result<Option<DropContents>, AdapterError> {
        match Self::read(path) {
            Ok(record) => Ok(Some(record).filter(|record| {
                record.to == self.agent
                    && path.file_name() == Some(file_name(&record.message).as_ref())
            })),
            Err(AdapterError::InvalidInput(_) | AdapterError::RecordTooLarge) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Reads one file after checking the same record and size limits.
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
        let mut encoded = Vec::new();
        file.take(MAX_RECORD_BYTES as u64 + 1)
            .read_to_end(&mut encoded)?;
        if encoded.len() > MAX_RECORD_BYTES {
            return Err(AdapterError::RecordTooLarge);
        }
        let record: DropContents = serde_json::from_slice(&encoded)
            .map_err(|_| AdapterError::InvalidInput("file-drop record"))?;
        record.validate()?;
        Ok(record)
    }

    /// Lists the files with names this writer makes, in stable filename order. Any other file in
    /// the directory is somebody else's.
    pub fn records(&self) -> Result<Vec<PathBuf>, AdapterError> {
        ensure_directory_protected(&self.root)?;
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_file()
                && entry.file_name().to_str().is_some_and(is_record_name)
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
            if !entry.file_name().to_str().is_some_and(is_record_name) {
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

const TEMPORARY: &str = ".rtk-drop-";
const TEMPORARY_RANDOM: usize = 12;

fn is_temporary_name(name: &str) -> bool {
    name.strip_prefix(TEMPORARY).is_some_and(|random| {
        random.len() == TEMPORARY_RANDOM && random.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// Whether [`file_name`] makes this name for some message.
fn is_record_name(name: &str) -> bool {
    name.strip_suffix(".json")
        .and_then(|stem| stem.split_once('-'))
        .is_some_and(|(seq, digest)| {
            seq.len() == 20
                && seq.bytes().all(|b| b.is_ascii_digit())
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

fn file_name(message: &MessageRef) -> String {
    format!(
        "{:020}-{}.json",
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
    let file = rtk_crypto::private_fs::lock_file(root.join(LOCK))?;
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
