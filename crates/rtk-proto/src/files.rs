//! File-use commitments and submission-only HPKE envelopes (§§6.3, 7.9).
//! The signed message is stable across rotations. Each wrapping is signed
//! independently so a courier cannot choose the attempt's sealing time.
use crate::{BrokerId, MAX_ATTACHMENTS, ProtoError, Signed, SignedHeader, Statement};
use rtk_crypto::{
    FileOpening, HpkeEnvelope, KeyClass, SigningKey, StatementClass, VerifyingKey, X25519Public,
    X25519Secret,
};
use rtk_types::{DurationMs, Generation, Outcome, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const TRANSIT: DurationMs = DurationMs::from_days(7);
/// How far ahead of the sequencer a device's clock may run.
const CLOCK_SKEW: DurationMs = DurationMs::from_mins(5);
const INFO: &[u8] = b"ratatoskr.file-use/1";
// RCE framing, opening and list length fit in 64 bytes. Each fixed
// reference, field labels, enum discriminant and u64 need under 128.
const PADDED: usize = 64 + 128 * MAX_ATTACHMENTS;
const MISMATCH: ProtoError = ProtoError::HeaderMismatch("file_commitment");
const STALE: ProtoError = ProtoError::Refused(Outcome::PolicyInputStale);
const DENIED: ProtoError = ProtoError::Refused(Outcome::PolicyDenied);

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileEnd {
    Message,
    At(Timestamp),
    After(DurationMs),
}

impl FileEnd {
    pub fn deadline(self, accepted: Timestamp) -> Option<Timestamp> {
        match self {
            Self::Message => None,
            Self::At(at) => Some(at),
            Self::After(duration) => Some(accepted.saturating_add(duration)),
        }
    }
}

/// Ciphertext is freshly encrypted per upload. Its digest names a
/// write-once instance within the space and must never be recycled.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileUse {
    pub ciphertext_hash: [u8; 32],
    pub end: FileEnd,
}

pub fn commitment(opening: &FileOpening, uses: &[FileUse]) -> Result<[u8; 32], ProtoError> {
    if uses.is_empty() {
        return Err(MISMATCH);
    }
    let mut seen = std::collections::BTreeSet::new();
    if uses.len() > MAX_ATTACHMENTS || uses.iter().any(|u| !seen.insert(u.ciphertext_hash)) {
        return Err(DENIED);
    }
    Ok(opening.commitment(&rtk_codec::to_vec(uses)?))
}

/// Signed by the current space authority. The HPKE public key itself
/// identifies the rotation. Other purposes must use separate HPKE info.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencerKey {
    pub space: SpaceId,
    pub broker: BrokerId,
    pub generation: Generation,
    pub public: X25519Public,
    pub starts: Timestamp,
    pub expires: Timestamp,
}

impl Statement for SequencerKey {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sequencer-hpke/1", KeyClass::Broker)
    }
}

impl SequencerKey {
    pub fn retirement(&self) -> Timestamp {
        self.expires.saturating_add(TRANSIT)
    }

    /// Verify against the pinned authority, including the newest rotation
    /// already observed for this space and generation.
    pub fn verify_for_sealing(
        publication: &Signed<Self>,
        authority: &VerifyingKey,
        space: SpaceId,
        generation: Generation,
        newest: Option<&Self>,
        now: Timestamp,
    ) -> Result<Self, ProtoError> {
        let key = publication.verify(authority)?;
        if key.broker != BrokerId::from_key(authority)
            || key.space != space
            || key.generation != generation
            || now < key.starts
            || now >= key.expires
            || newest.is_some_and(|last| {
                last.space != space
                    || last.generation > generation
                    || (last.generation == generation
                        && (last.starts > key.starts || (last.starts == key.starts && last != key)))
            })
        {
            return Err(STALE);
        }
        Ok(*key)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInstruction {
    pub key: X25519Public,
    /// The sequencer generation it was sealed for. Every start of a server is a new one, and an
    /// instruction from before it is stale, not forged.
    pub generation: Generation,
    pub sealed_at: Timestamp,
    envelope: HpkeEnvelope,
}

impl Statement for FileInstruction {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.file-attempt/1", KeyClass::Device)
    }
}

fn aad(
    key: &SequencerKey,
    header: &SignedHeader,
    mls: &[u8],
    at: Timestamp,
) -> Result<Vec<u8>, ProtoError> {
    if key.space != header.statement.space {
        return Err(MISMATCH);
    }
    Ok(rtk_codec::to_vec(&(
        key,
        header.statement.sender_device,
        header.digest()?,
        rtk_crypto::sha256(mls),
        at,
    ))?)
}

impl FileInstruction {
    pub fn seal(
        key: &SequencerKey,
        header: &SignedHeader,
        mls: &[u8],
        opening: &FileOpening,
        uses: &[FileUse],
        now: Timestamp,
        device: &SigningKey,
    ) -> Result<Signed<Self>, ProtoError> {
        if now < key.starts || now >= key.expires {
            return Err(STALE);
        }
        if Some(commitment(opening, uses)?) != header.statement.file_commitment {
            return Err(MISMATCH);
        }
        let mut plaintext = Zeroizing::new(Vec::with_capacity(PADDED));
        plaintext.extend_from_slice(opening.expose_secret());
        rtk_codec::write_bytes(&mut plaintext, &rtk_codec::to_vec(uses)?);
        if plaintext.len() > PADDED {
            return Err(DENIED);
        }
        plaintext.resize(PADDED, 0);
        let envelope =
            rtk_crypto::hpke_seal(&key.public, INFO, &aad(key, header, mls, now)?, &plaintext)?;
        Signed::sign(
            Self {
                key: key.public,
                generation: key.generation,
                sealed_at: now,
                envelope,
            },
            device,
        )
    }

    /// The sequencer supplies the current generation's own record for the
    /// requested key. No clear declaration is needed after acceptance.
    pub fn open(
        instruction: Option<&Signed<Self>>,
        key: &SequencerKey,
        secret: &X25519Secret,
        header: &SignedHeader,
        mls: &[u8],
        device: &VerifyingKey,
        now: Timestamp,
    ) -> Result<Vec<FileUse>, ProtoError> {
        let expected = header.statement.file_commitment.ok_or(MISMATCH)?;
        let attempt = instruction
            .ok_or(MISMATCH)?
            .verify(device)
            .map_err(|_| MISMATCH)?;
        if attempt.key != key.public
            || secret.public_key() != key.public
            || attempt.generation != key.generation
            || attempt.sealed_at < key.starts
            || attempt.sealed_at >= key.expires
            || now >= key.retirement()
            || attempt.sealed_at > now.saturating_add(CLOCK_SKEW)
            || now > attempt.sealed_at.saturating_add(TRANSIT)
        {
            return Err(STALE);
        }
        if attempt.envelope.ciphertext.len() != PADDED + 16 {
            return Err(MISMATCH);
        }
        let bytes = rtk_crypto::hpke_open(
            secret,
            INFO,
            &aad(key, header, mls, attempt.sealed_at)?,
            &attempt.envelope,
        )
        .map_err(|_| MISMATCH)?;
        let (salt, mut rest) = bytes.split_at_checked(32).ok_or(MISMATCH)?;
        let opening = FileOpening::from_bytes(salt.try_into().map_err(|_| MISMATCH)?);
        let encoded = rtk_codec::read_bytes(&mut rest).map_err(|_| MISMATCH)?;
        if rest.iter().any(|&byte| byte != 0) {
            return Err(MISMATCH);
        }
        let uses: Vec<FileUse> = rtk_codec::from_slice_with_limits(
            encoded,
            rtk_codec::Limits {
                max_size: PADDED,
                max_depth: 8,
                max_seq_len: MAX_ATTACHMENTS,
            },
        )
        .map_err(|_| DENIED)?;
        if commitment(&opening, &uses)? != expected {
            return Err(MISMATCH);
        }
        Ok(uses)
    }
}
