//! The MLS delivery-service view of a message (RFC 9420 §6, Appendix A of the PRD).
//!
//! The broker is the MLS delivery service: it orders commits so every member applies them in the
//! same sequence, and fans out Welcomes and application messages. It does that from the public
//! framing alone and links no MLS key-schedule code: this module reads the cleartext prefix of an
//! `MLSMessage` (protocol version, wire format, group ID, epoch, content type and authenticated
//! data) and nothing else. Whether the ciphertext is well formed, who sent it, and what it says are
//! the endpoints' questions; they hold the keys.
//!
//! The reader is a bounded parser of untrusted input: it never allocates more than the input it
//! was given, never panics, and refuses anything it cannot read exactly.

use rtk_types::SpaceId;

/// `ProtocolVersion mls10`.
const MLS10: u16 = 1;

/// The wire formats an `MLSMessage` can carry (RFC 9420 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireFormat {
    /// `mls_public_message`.
    PublicMessage,
    /// `mls_private_message`.
    PrivateMessage,
    /// `mls_welcome`.
    Welcome,
    /// `mls_group_info`.
    GroupInfo,
    /// `mls_key_package`.
    KeyPackage,
}

/// What a framed message's content is (RFC 9420 `ContentType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    /// An application message.
    Application,
    /// A proposal.
    Proposal,
    /// A commit: sequencing it advances the group's epoch.
    Commit,
}

/// Who framed a public message (RFC 9420 `SenderType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderType {
    /// A member, by leaf index.
    Member,
    /// An external sender.
    External,
    /// A new member's proposal.
    NewMemberProposal,
    /// An external commit. Only a member replacing its own leaf may submit one (§4.6).
    NewMemberCommit,
}

/// The cleartext envelope of a group message: what the broker routes and orders on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// The group, which is the space.
    pub space: SpaceId,
    /// The epoch the message was framed in.
    pub epoch: u64,
    /// The content type.
    pub content_type: ContentType,
    /// The authenticated data: the RCE encoding of the sender-signed header.
    pub authenticated_data: Vec<u8>,
    /// The framing sender, for a public message; private messages encrypt it.
    pub sender: Option<SenderType>,
}

/// Why a message's framing could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FramingError {
    /// The bytes are not an `MLSMessage` this reader accepts (`malformed`).
    #[error("malformed MLS framing")]
    Malformed,
    /// Another wire format than the one the header declares (`header-mismatch`): a Welcome or a
    /// KeyPackage where a group message belongs.
    #[error("unexpected MLS wire format")]
    WrongWireFormat,
}

impl rtk_types::HasOutcome for FramingError {
    fn outcome(&self) -> rtk_types::Outcome {
        match self {
            FramingError::Malformed => rtk_types::Outcome::Malformed,
            FramingError::WrongWireFormat => rtk_types::Outcome::HeaderMismatch,
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], FramingError> {
        if self.bytes.len() < n {
            return Err(FramingError::Malformed);
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, FramingError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, FramingError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, FramingError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, FramingError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    /// A variable-length vector `<V>` (RFC 9420 §2.1.2): a 1-, 2- or 4-byte length whose two
    /// high bits give its size, minimally encoded, then that many bytes.
    fn vector(&mut self) -> Result<&'a [u8], FramingError> {
        let first = self.u8()?;
        let len = match first >> 6 {
            0 => usize::from(first & 0x3f),
            1 => {
                let second = self.u8()?;
                let len = (usize::from(first & 0x3f) << 8) | usize::from(second);
                if len < 0x40 {
                    return Err(FramingError::Malformed);
                }
                len
            }
            2 => {
                let rest = self.take(3)?;
                let len = (usize::from(first & 0x3f) << 24)
                    | (usize::from(rest[0]) << 16)
                    | (usize::from(rest[1]) << 8)
                    | usize::from(rest[2]);
                if len < 0x4000 {
                    return Err(FramingError::Malformed);
                }
                len
            }
            _ => return Err(FramingError::Malformed),
        };
        self.take(len)
    }

    fn finish(&self) -> Result<(), FramingError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(FramingError::Malformed)
        }
    }
}

fn wire_format(value: u16) -> Result<WireFormat, FramingError> {
    Ok(match value {
        1 => WireFormat::PublicMessage,
        2 => WireFormat::PrivateMessage,
        3 => WireFormat::Welcome,
        4 => WireFormat::GroupInfo,
        5 => WireFormat::KeyPackage,
        _ => return Err(FramingError::Malformed),
    })
}

fn content_type(value: u8) -> Result<ContentType, FramingError> {
    Ok(match value {
        1 => ContentType::Application,
        2 => ContentType::Proposal,
        3 => ContentType::Commit,
        _ => return Err(FramingError::Malformed),
    })
}

fn space(group_id: &[u8]) -> Result<SpaceId, FramingError> {
    let bytes: [u8; 16] = group_id.try_into().map_err(|_| FramingError::Malformed)?;
    Ok(SpaceId::from_bytes(bytes))
}

fn header(reader: &mut Reader<'_>) -> Result<WireFormat, FramingError> {
    if reader.u16()? != MLS10 {
        return Err(FramingError::Malformed);
    }
    wire_format(reader.u16()?)
}

/// Read the envelope of a group message: a `PrivateMessage`, read exactly, or the framed-content
/// prefix of a `PublicMessage` (its proposal or commit body is the endpoints' to parse).
pub fn read_envelope(bytes: &[u8]) -> Result<Envelope, FramingError> {
    let mut reader = Reader { bytes };
    match header(&mut reader)? {
        WireFormat::PrivateMessage => {
            let space = space(reader.vector()?)?;
            let epoch = reader.u64()?;
            let content_type = content_type(reader.u8()?)?;
            let authenticated_data = reader.vector()?.to_vec();
            let _encrypted_sender_data = reader.vector()?;
            let _ciphertext = reader.vector()?;
            reader.finish()?;
            Ok(Envelope {
                space,
                epoch,
                content_type,
                authenticated_data,
                sender: None,
            })
        }
        WireFormat::PublicMessage => {
            let space = space(reader.vector()?)?;
            let epoch = reader.u64()?;
            let sender = match reader.u8()? {
                1 => {
                    reader.u32()?;
                    SenderType::Member
                }
                2 => {
                    reader.u32()?;
                    SenderType::External
                }
                3 => SenderType::NewMemberProposal,
                4 => SenderType::NewMemberCommit,
                _ => return Err(FramingError::Malformed),
            };
            let authenticated_data = reader.vector()?.to_vec();
            let content_type = content_type(reader.u8()?)?;
            Ok(Envelope {
                space,
                epoch,
                content_type,
                authenticated_data,
                sender: Some(sender),
            })
        }
        _ => Err(FramingError::WrongWireFormat),
    }
}

/// Check that `bytes` is an `MLSMessage` carrying a Welcome. The Welcome itself is encrypted to
/// the invitee's KeyPackage; the broker only routes it.
pub fn check_welcome(bytes: &[u8]) -> Result<(), FramingError> {
    let mut reader = Reader { bytes };
    match header(&mut reader)? {
        WireFormat::Welcome if !reader.bytes.is_empty() => Ok(()),
        WireFormat::Welcome => Err(FramingError::Malformed),
        _ => Err(FramingError::WrongWireFormat),
    }
}

/// Public KeyPackage references of a Welcome (RFC 9420 §12.4.3.1, PRD §4.3). Checking
/// consent against these recipients at admission prevents substitution of another package.
pub fn welcome_references(bytes: &[u8]) -> Result<Vec<rtk_proto::KeyPackageRef>, FramingError> {
    let mut reader = Reader { bytes };
    if header(&mut reader)? != WireFormat::Welcome {
        return Err(FramingError::WrongWireFormat);
    }
    reader.u16()?; // ciphersuite
    let mut secrets = Reader {
        bytes: reader.vector()?,
    };
    let mut references = Vec::new();
    while !secrets.bytes.is_empty() {
        let reference = secrets
            .vector()?
            .try_into()
            .map_err(|_| FramingError::Malformed)?;
        secrets.vector()?; // HPKE encapsulated key
        secrets.vector()?; // encrypted group secrets
        references.push(rtk_proto::KeyPackageRef(reference));
    }
    reader.vector()?; // encrypted GroupInfo
    reader.finish()?;
    Ok(references)
}

/// §7.1. Only the epoch selected by the ordered space log can accept either
/// a commit or application ciphertext. Check deduplication before this gate.
pub fn check_epoch(presented: u64, current: u64) -> crate::BrokerResult<()> {
    if presented == current {
        Ok(())
    } else {
        Err(crate::BrokerError::refused(rtk_types::Outcome::EpochStale))
    }
}
