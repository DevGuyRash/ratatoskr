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

fn root(dir: &Path, broker: BrokerId) -> PathBuf {
    dir.join("keys")
        .join(data_encoding::HEXLOWER.encode(broker.as_bytes()))
}

fn slot(now: Timestamp) -> u64 {
    now.as_millis() / STEP.as_millis()
}

fn start(period: u64) -> Timestamp {
    Timestamp::from_millis(period.saturating_mul(STEP.as_millis()))
}

fn secret(dir: &Path, period: u64, create: bool) -> BrokerResult<X25519Secret> {
    let path = dir.join(period.to_string());
    let seed = if create {
        crate::keys::load_or_create_seed(&path)?
    } else {
        crate::keys::read_seed(&path)
            .map_err(|_| BrokerError::refused(Outcome::PolicyInputStale))?
    };
    Ok(X25519Secret::generate(&mut SeededRng::from_seed(*seed)))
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
    for file in std::fs::read_dir(&root).map_err(|_| UNAVAILABLE)? {
        let file = file.map_err(|_| UNAVAILABLE)?;
        if let Some(id) = file
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u64>().ok())
        {
            if id > period {
                return Err(BrokerError::refused(Outcome::PolicyInputStale));
            }
            if now >= start(id).saturating_add(VALID).saturating_add(TRANSIT) {
                std::fs::remove_file(file.path()).map_err(|_| UNAVAILABLE)?;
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
