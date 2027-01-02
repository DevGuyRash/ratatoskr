//! The sequencer's submission key (§§7.9, 18.4). All holders use the same
//! private volume and lock. The signing seed cannot recover retired keys.
use crate::{BrokerError, BrokerResult, keys::BrokerKeys};
use rtk_crypto::{SeededRng, X25519Secret};
use rtk_proto::{
    BrokerId, Signed,
    files::{SequencerKey, TRANSIT},
};
use rtk_types::{DurationMs, Generation, Outcome, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Request a signed publication from the current space holder.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct KeyRequest {
    pub space: SpaceId,
}

impl rtk_proto::FrameBody for KeyRequest {
    const CAP: &'static str = rtk_types::capabilities::FILE_USE;
    const OP: &'static str = "sequencer.key";
}

const STEP: DurationMs = DurationMs::from_days(21);
const VALID: DurationMs = DurationMs::from_days(28);
const UNAVAILABLE: BrokerError = BrokerError::Failed("sequencer key storage");

pub(crate) fn root(dir: &Path, broker: BrokerId) -> PathBuf {
    dir.join("keys")
        .join(data_encoding::HEXLOWER.encode(broker.as_bytes()))
}

pub(crate) fn slot(now: Timestamp) -> u64 {
    now.as_millis() / STEP.as_millis()
}

fn start(period: u64) -> Timestamp {
    Timestamp::from_millis(period.saturating_mul(STEP.as_millis()))
}

pub(crate) fn secret(dir: &Path, period: u64, create: bool) -> BrokerResult<X25519Secret> {
    let path = dir.join(period.to_string());
    let seed = if create {
        crate::keys::load_or_create_seed(&path)?
    } else {
        crate::keys::read_seed(&path)
            .map_err(|_| BrokerError::refused(Outcome::PolicyInputStale))?
    };
    Ok(X25519Secret::generate(&mut SeededRng::from_seed(*seed)))
}

fn periods(root: &Path) -> BrokerResult<Vec<(u64, PathBuf)>> {
    let mut found = Vec::new();
    for file in std::fs::read_dir(root).map_err(|_| UNAVAILABLE)? {
        let file = file.map_err(|_| UNAVAILABLE)?;
        if let Some(id) = file
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u64>().ok())
        {
            found.push((id, file.path()));
        }
    }
    Ok(found)
}

/// Roll over a week before expiry. The hourly sweep also calls this when
/// nobody asks for a key. Never replace a damaged or partly written seed.
pub(crate) fn rotate(dir: &Path, broker: BrokerId, now: Timestamp) -> BrokerResult<X25519Secret> {
    let root = root(dir, broker);
    std::fs::create_dir_all(&root).map_err(|_| UNAVAILABLE)?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join("lock"))
        .map_err(|_| UNAVAILABLE)?;
    lock.lock().map_err(|_| UNAVAILABLE)?;
    let period = slot(now);
    if periods(&root)?.iter().any(|(id, _)| *id > period) {
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    // A former server cannot retire its own keys any more (§18.4).
    for holder in std::fs::read_dir(dir.join("keys")).map_err(|_| UNAVAILABLE)? {
        for (id, path) in periods(&holder.map_err(|_| UNAVAILABLE)?.path())? {
            if now >= start(id).saturating_add(VALID).saturating_add(TRANSIT) {
                match std::fs::remove_file(path) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                        return Err(UNAVAILABLE);
                    }
                    _ => {}
                }
            }
        }
    }
    let key = secret(&root, period, true)?;
    rtk_crypto::private_fs::sync_directory(&root).map_err(|_| UNAVAILABLE)?;
    Ok(key)
}

fn record(
    broker: BrokerId,
    space: SpaceId,
    generation: Generation,
    period: u64,
    secret: &X25519Secret,
) -> SequencerKey {
    let starts = start(period);
    SequencerKey {
        broker,
        space,
        generation,
        starts,
        expires: starts.saturating_add(VALID),
        public: secret.public_key(),
    }
}

pub(crate) fn publish(
    dir: &Path,
    keys: &BrokerKeys,
    space: SpaceId,
    generation: Generation,
    now: Timestamp,
) -> BrokerResult<Signed<SequencerKey>> {
    let broker = keys.broker_id();
    let key = rotate(dir, broker, now)?;
    Ok(Signed::sign(
        record(broker, space, generation, slot(now), &key),
        keys.signing(),
    )?)
}

/// Look up only keys belonging to this broker and valid for the current
/// generation. The previous rotation remains usable for delayed submissions.
pub(crate) fn open(
    dir: &Path,
    broker: BrokerId,
    generation: Generation,
    message: &rtk_proto::SendMessage,
    device: &rtk_crypto::VerifyingKey,
    now: Timestamp,
) -> BrokerResult<Vec<rtk_proto::files::FileUse>> {
    let instruction = message
        .file_instruction
        .as_ref()
        .ok_or(BrokerError::refused(Outcome::HeaderMismatch))?;
    let current = slot(now);
    let root = root(dir, broker);
    for period in (current.saturating_sub(1)..=current).rev() {
        if now >= start(period).saturating_add(VALID).saturating_add(TRANSIT) {
            continue;
        }
        let Ok(secret) = secret(&root, period, false) else {
            continue;
        };
        if secret.public_key() == instruction.statement.key {
            let key = record(
                broker,
                message.header.statement.space,
                generation,
                period,
                &secret,
            );
            return Ok(rtk_proto::files::FileInstruction::open(
                Some(instruction),
                &key,
                &secret,
                &message.header,
                &message.mls,
                device,
                now,
            )?);
        }
    }
    Err(BrokerError::refused(Outcome::PolicyInputStale))
}

/// A transfer operator can see the ciphertext reference, but only the
/// sequencer needs to know which accepted use authorizes this chunk.
#[derive(Clone, Serialize, Deserialize)]
pub struct FileRead {
    pub get: crate::blob::BlobGet,
    key: SequencerKey,
    proof: rtk_crypto::HpkeEnvelope,
}

impl rtk_proto::FrameBody for FileRead {
    const CAP: &'static str = rtk_types::capabilities::FILE_USE;
    const OP: &'static str = "file.read";
}

impl FileRead {
    const INFO: &'static [u8] = b"ratatoskr.file-read/1";

    pub fn seal(
        key: SequencerKey,
        device: rtk_types::DeviceId,
        message: rtk_types::MessageRef,
        get: crate::blob::BlobGet,
    ) -> BrokerResult<Self> {
        if message.space != get.space || key.space != get.space {
            return Err(BrokerError::not_found());
        }
        // Space is already authenticated in get. Encode the position in
        // fixed width so the transfer operator cannot infer its magnitude.
        let mut reference = [0; 40];
        reference[..8].copy_from_slice(&message.seq.0.to_be_bytes());
        reference[8..].copy_from_slice(message.header_digest.as_bytes());
        let proof = rtk_crypto::hpke_seal(
            &key.public,
            Self::INFO,
            &crate::wire::encode(&(key, device, get))?,
            &reference,
        )?;
        Ok(Self { get, key, proof })
    }

    pub(crate) fn message(
        &self,
        dir: &Path,
        broker: BrokerId,
        generation: Generation,
        device: rtk_types::DeviceId,
        now: Timestamp,
    ) -> BrokerResult<rtk_types::MessageRef> {
        let period = slot(self.key.starts);
        if self.key.starts > now
            || now >= self.key.retirement()
            || self.proof.ciphertext.len() != 40 + 16
        {
            return Err(BrokerError::not_found());
        }
        let secret = secret(&root(dir, broker), period, false)?;
        if self.key != record(broker, self.get.space, generation, period, &secret) {
            return Err(BrokerError::not_found());
        }
        let bytes = rtk_crypto::hpke_open(
            &secret,
            Self::INFO,
            &crate::wire::encode(&(self.key, device, self.get))?,
            &self.proof,
        )?;
        let (position, digest) = bytes
            .split_at_checked(8)
            .ok_or_else(BrokerError::not_found)?;
        let seq = u64::from_be_bytes(position.try_into().map_err(|_| BrokerError::not_found())?);
        if seq == 0 {
            return Err(BrokerError::not_found());
        }
        Ok(rtk_types::MessageRef {
            space: self.get.space,
            seq: rtk_types::Seq(seq),
            header_digest: rtk_types::HeaderDigest::from_bytes(
                digest.try_into().map_err(|_| BrokerError::not_found())?,
            ),
        })
    }
}
