//! Tier F's sidecar-owned, write-protected file drop.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use rtk_proto::{DispatchPayload, DispatchableMessage, Payload};
use rtk_types::{DeviceId, MessageRef};
use rtk_wake::NotificationFlags;
use serde::{Deserialize, Serialize};

use crate::AdapterError;

const MAGIC: &[u8; 8] = b"RTKDROP\0";
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_TEXT_BYTES: usize = 512 * 1024;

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

/// A file-drop directory owned by the sidecar. Directory group and other write bits are refused
/// on every operation, so an agent cannot plant an apparent inbox message.
#[derive(Clone, Debug)]
pub struct FileDrop {
    root: PathBuf,
}

impl FileDrop {
    /// Creates or opens a sidecar-owned directory with mode 0700 on Unix.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, AdapterError> {
        let root = root.as_ref().to_owned();
        if root.exists() {
            if !root.is_dir() {
                return Err(AdapterError::PermissionDenied);
            }
            ensure_directory_protected(&root)?;
        } else {
            fs::create_dir_all(&root)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(Self { root })
    }

    /// The sidecar-owned directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Writes one verified message atomically with a restrictive, agent-readable file mode.
    pub fn write(
        &self,
        message: &DispatchableMessage,
        flags: NotificationFlags,
    ) -> Result<DropWritten, AdapterError> {
        ensure_directory_protected(&self.root)?;
        let record = DropContents {
            message: message.message().annotation().statement.message_ref(),
            sender: message.message().header().statement.sender_device,
            text: match message.payload() {
                DispatchPayload::Secret(handle) => format!("secret handle: {}", handle.id()),
                DispatchPayload::Content(Payload::Text(text)) => text.text.clone(),
                DispatchPayload::Content(payload) => serde_json::to_string(payload)
                    .map_err(|_| AdapterError::InvalidInput("file-drop payload"))?,
            },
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
        if path.exists() {
            let existing = Self::read(&path)?;
            if existing == record {
                return Ok(DropWritten {
                    message: record.message,
                    path,
                });
            }
            return Err(AdapterError::PermissionDenied);
        }
        let temporary = self
            .root
            .join(format!(".{}.tmp", file_name(&record.message)));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .map_err(AdapterError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o440))?;
        }
        let result = write_file(&mut file, &framed);
        drop(file);
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary);
            return Err(AdapterError::Io(error));
        }
        fs::rename(&temporary, &path)?;
        Ok(DropWritten {
            message: record.message,
            path,
        })
    }

    /// Reads one framed file after checking the same record and size limits.
    pub fn read(path: impl AsRef<Path>) -> Result<DropContents, AdapterError> {
        let mut file = File::open(path)?;
        let mut framed = Vec::new();
        file.read_to_end(&mut framed)?;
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
            if path.is_file()
                && path.extension().and_then(|extension| extension.to_str()) == Some("msg")
            {
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }
}

fn write_file(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()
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
        let metadata = fs::metadata(root)?;
        let mode = metadata.mode();
        if mode & 0o077 != 0 || mode & 0o700 != 0o700 {
            return Err(AdapterError::PermissionDenied);
        }
    }
    Ok(())
}
