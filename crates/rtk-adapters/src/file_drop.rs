//! Tier F's sidecar-owned, write-protected file drop.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_types::{EnforcementClass, HandleUse, MessageRef, SecretHandle, UseClass};
use serde::{Deserialize, Serialize};

use crate::AdapterError;

const MAGIC: &[u8; 8] = b"RTKDROP\0";
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_TEXT_BYTES: usize = 512 * 1024;

/// Domain-separated signature class for sidecar-verified file-drop records.
pub const FILE_DROP_STATEMENT: StatementClass =
    StatementClass::new("ratatoskr.file-drop", KeyClass::Device);

/// A file-drop message after the sidecar has verified the sender and message envelope.
/// There is deliberately no raw secret-value variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedDropMessage {
    /// The authenticated message reference.
    pub message: MessageRef,
    /// The content to render for the agent.
    pub payload: DropPayload,
    /// Local flags computed from the sealed body.
    pub mentioned: bool,
    /// Local flags computed from the sealed body.
    pub replied_to: bool,
}

impl VerifiedDropMessage {
    /// Builds a message for a sidecar write. The caller must have completed the receive
    /// validation pipeline before constructing this value.
    pub fn new(message: MessageRef, payload: DropPayload) -> Result<Self, AdapterError> {
        payload.validate()?;
        Ok(Self {
            message,
            payload,
            mentioned: false,
            replied_to: false,
        })
    }

    /// Sets the local flags included in the next briefing and file.
    pub const fn with_flags(mut self, mentioned: bool, replied_to: bool) -> Self {
        self.mentioned = mentioned;
        self.replied_to = replied_to;
        self
    }
}

/// A signed message received from the broker before the sidecar writes it to disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDropMessage {
    /// The message and handle-only payload.
    pub message: VerifiedDropMessage,
    /// The admitted sender device key.
    pub signer: VerifyingKey,
    /// The sender signature over the message record.
    pub signature: Signature,
}

impl SignedDropMessage {
    /// Signs one handle-only drop record with a device key.
    pub fn sign(message: VerifiedDropMessage, signer: &SigningKey) -> Result<Self, AdapterError> {
        message.payload.validate()?;
        let signature = signer.sign(FILE_DROP_STATEMENT, &message)?;
        Ok(Self {
            signer: signer.verifying_key(),
            signature,
            message,
        })
    }

    /// Verifies the sender signature before the record can reach the file writer.
    pub fn verify(&self) -> Result<&VerifiedDropMessage, AdapterError> {
        self.message.payload.validate()?;
        self.signer
            .verify(FILE_DROP_STATEMENT, &self.message, &self.signature)
            .map_err(|_| AdapterError::ListingSignatureInvalid)?;
        Ok(&self.message)
    }
}

/// The only payload forms that can enter a Tier F file. Secret envelopes are reduced to their
/// non-secret handle and use class before this value is serialized.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DropPayload {
    /// Untrusted message text.
    Text { text: String },
    /// A secret handle; the encrypted envelope and policy are never written.
    Secret {
        handle: SecretHandle,
        use_class: UseClass,
    },
}

impl DropPayload {
    fn validate(&self) -> Result<(), AdapterError> {
        match self {
            Self::Text { text } if text.len() > MAX_TEXT_BYTES => Err(AdapterError::RecordTooLarge),
            Self::Text { text }
                if text.chars().any(|character| {
                    character.is_control() && character != '\n' && character != '\t'
                }) =>
            {
                Err(AdapterError::InvalidInput(
                    "file-drop text contains control characters",
                ))
            }
            Self::Text { .. } | Self::Secret { .. } => Ok(()),
        }
    }

    /// Renders the value that an agent is allowed to read from the drop.
    pub fn render(&self) -> String {
        match self {
            Self::Text { text } => text.clone(),
            Self::Secret { handle, use_class } => {
                format!("secret handle: {}; use class: {use_class}", handle.id())
            }
        }
    }

    /// Returns the handle for a secret payload, if this is one.
    pub fn secret_handle(&self) -> Option<SecretHandle> {
        match self {
            Self::Secret { handle, .. } => Some(handle.clone()),
            Self::Text { .. } => None,
        }
    }
}

/// The durable framed record stored on disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DropRecord {
    message: VerifiedDropMessage,
}

/// A receipt for a file that the sidecar wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DropReceipt {
    /// The authenticated message reference.
    pub message: MessageRef,
    /// The path containing the framed record.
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
    pub fn write_verified(
        &self,
        message: &VerifiedDropMessage,
    ) -> Result<DropReceipt, AdapterError> {
        ensure_directory_protected(&self.root)?;
        message.payload.validate()?;
        let record = DropRecord {
            message: message.clone(),
        };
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
        let name = file_name(&message.message);
        let path = self.root.join(name);
        if path.exists() {
            let existing = Self::read(&path)?;
            if existing == *message {
                return Ok(DropReceipt {
                    message: message.message,
                    path,
                });
            }
            return Err(AdapterError::PermissionDenied);
        }
        let temporary = self
            .root
            .join(format!(".{}.tmp", file_name(&message.message)));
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
        Ok(DropReceipt {
            message: message.message,
            path,
        })
    }

    /// Verifies a sender-signed message and then writes only its verified, handle-only payload.
    pub fn write_signed(&self, message: &SignedDropMessage) -> Result<DropReceipt, AdapterError> {
        let message = message.verify()?;
        self.write_verified(message)
    }

    /// Reads one framed file after checking the same record and size limits.
    pub fn read(path: impl AsRef<Path>) -> Result<VerifiedDropMessage, AdapterError> {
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
        let record: DropRecord = rtk_codec::from_slice_with_limits(
            &framed[length_end..],
            rtk_codec::Limits {
                max_size: MAX_RECORD_BYTES,
                max_depth: 16,
                max_seq_len: 4096,
            },
        )?;
        record.message.payload.validate()?;
        Ok(record.message)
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

/// A helper for sidecars that receive a secret payload from `rtk-proto`: only the handle and
/// selected use class are copied into the file-drop representation.
pub fn secret_drop_message(
    message: MessageRef,
    handle: SecretHandle,
    use_class: UseClass,
) -> Result<VerifiedDropMessage, AdapterError> {
    VerifiedDropMessage::new(message, DropPayload::Secret { handle, use_class })
}

/// A helper for the normal text path.
pub fn text_drop_message(
    message: MessageRef,
    text: impl Into<String>,
) -> Result<VerifiedDropMessage, AdapterError> {
    VerifiedDropMessage::new(message, DropPayload::Text { text: text.into() })
}

/// Returns the handle-use marker carried by a secret drop.
pub fn handle_use(
    name: impl Into<String>,
    use_class: UseClass,
    enforcement: EnforcementClass,
) -> HandleUse {
    HandleUse {
        name: name.into(),
        class: use_class,
        enforcement,
    }
}
