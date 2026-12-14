//! Durable, value-free creator authority for §7.11. The policy issuer seed is HPKE-wrapped to
//! a key-store key; provider values and the custodian's private keys never enter this store.
use crate::{Error, Result};
use rtk_crypto::{HpkeEnvelope, KeyStore, OsRng, X25519Secret};
use rtk_custodian::protocol::{CreatorContext, GrantFacts};
use rtk_proto::{CeremonyConfirmation, Proposal, SecretEnvelope, SecretPayload, Signed};
use rtk_secrets::policy::{PolicyCredential, UsePolicy};
use rtk_types::{Outcome, SecretHandleId, Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::Write,
    path::Path,
    sync::{Arc, PoisonError, Weak},
};

const WRAP: &str = "rtkd.secret-policy-wrap";
const INFO: &[u8] = b"ratatoskr.daemon.secret-policy-issuer";
/// The writer lock of each secret's record that some task holds or awaits.
static WRITERS: std::sync::Mutex<BTreeMap<SecretHandleId, Weak<tokio::sync::Mutex<()>>>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Hold the writer lock of one secret's record across the custodian and broker calls of its
/// ceremony or reveal. Writers of other secrets, and every other proposal, never wait on it.
pub(crate) async fn lock(handle: SecretHandleId) -> tokio::sync::OwnedMutexGuard<()> {
    let writer = {
        let mut writers = WRITERS.lock().unwrap_or_else(PoisonError::into_inner);
        writers.retain(|_, writer| writer.strong_count() > 0);
        match writers.get(&handle).and_then(Weak::upgrade) {
            Some(writer) => writer,
            None => {
                let writer = Arc::new(tokio::sync::Mutex::new(()));
                writers.insert(handle, Arc::downgrade(&writer));
                writer
            }
        }
    };
    writer.lock_owned().await
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Record {
    pub space: rtk_types::SpaceId,
    pub creator: CreatorContext,
    pub policy: UsePolicy,
    pub issuer: HpkeEnvelope,
    pub proposal: Proposal,
    pub payload: Option<SecretPayload>,
    pub activation: Option<Signed<CeremonyConfirmation>>,
    pub grants: Vec<GrantFacts>,
    #[serde(default)]
    pub reveal: Option<Proposal>,
    /// The value sealed to the confirming device's key once `reveal` was confirmed.
    #[serde(default)]
    pub revealed: Option<SecretEnvelope>,
    /// The reveal's use-ledger record while its publication to the space is outstanding. Saved
    /// with `revealed`, so a crash between the two leaves an obligation to resume, not a reveal
    /// missing from the space's use ledger (§7.11 step 8).
    #[serde(default)]
    pub pending_ledger: Option<Signed<rtk_custodian::UseLedgerEntry>>,
    /// Where the reveal's use-ledger record was sequenced in the space.
    #[serde(default)]
    pub revealed_at: Option<rtk_types::Seq>,
}

pub(crate) fn load(state: &Path, handle: SecretHandleId) -> Result<Record> {
    let path = state.join("secret-policies").join(format!("{handle}.rce"));
    let bytes = std::fs::read(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Error::refused(Outcome::NotFound, "secret policy authority")
        } else {
            Error::Io(error)
        }
    })?;
    rtk_codec::from_slice_with_limits(
        &bytes,
        rtk_codec::Limits {
            max_size: rtk_custodian::protocol::MAX_CALL_BYTES,
            max_depth: 48,
            max_seq_len: 65536,
        },
    )
    .map_err(|_| Error::malformed("secret policy authority"))
}
pub(crate) fn save(state: &Path, record: &Record) -> Result<()> {
    let directory = state.join("secret-policies");
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    let bytes = rtk_codec::to_vec(record).map_err(super::custody::domain)?;
    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    file.persist(directory.join(format!("{}.rce", record.policy.handle)))
        .map_err(|error| Error::Io(error.error))?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}
/// The policy-issuer key store holds an exclusive lock while open: uses running at once in this
/// process take turns opening it, rather than finding it in use.
static AUTHORITY: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn wrap(state: &Path, handle: SecretHandleId, seed: &[u8; 32]) -> Result<HpkeEnvelope> {
    let _authority = AUTHORITY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let keys = super::custody::key_store(&state.join("secret-authority"))?;
    let key = match keys.agreement_key(WRAP).map_err(super::custody::domain)? {
        Some(key) => key,
        None => {
            let key = X25519Secret::generate(&mut OsRng);
            keys.put_agreement_key(WRAP, &key)
                .map_err(super::custody::domain)?;
            key
        }
    };
    rtk_crypto::hpke_seal(&key.public_key(), INFO, handle.as_bytes(), seed)
        .map_err(super::custody::domain)
}
pub(crate) fn credential(
    state: &Path,
    record: &Record,
    holder: [u8; 32],
    now: Timestamp,
) -> Result<Vec<u8>> {
    let _authority = AUTHORITY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let keys = super::custody::key_store(&state.join("secret-authority"))?;
    let key = keys
        .agreement_key(WRAP)
        .map_err(super::custody::domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "secret policy issuer"))?;
    let seed = rtk_crypto::hpke_open(&key, INFO, record.policy.handle.as_bytes(), &record.issuer)
        .map_err(super::custody::domain)?;
    let bytes: &[u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| Error::malformed("secret policy issuer"))?;
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(bytes);
    if issuer.root().map_err(super::custody::domain)? != record.creator.root {
        return Err(Error::refused(
            Outcome::SignatureInvalid,
            "secret policy issuer binding",
        ));
    }
    let credential = PolicyCredential::mint(
        record.policy.clone(),
        &issuer,
        holder,
        now,
        record
            .policy
            .expires
            .min(now.saturating_add(rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME)),
        &mut OsRng,
    )
    .map_err(super::custody::domain)?;
    Ok(credential.token().to_bytes())
}
