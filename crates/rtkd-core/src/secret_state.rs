//! Durable, value-free creator authority for §7.11. The policy issuer seed is HPKE-wrapped to
//! a key-store key; provider values and the custodian's private keys never enter this store.
use crate::{Error, Result};
use rtk_crypto::{FileKeyStore, HpkeEnvelope, KeyStore, OsRng, X25519Secret};
use rtk_custodian::protocol::{AcceptFacts, CreatorContext, GrantFacts};
use rtk_proto::{CeremonyConfirmation, Proposal, SecretEnvelope, SecretPayload, Signed};
use rtk_secrets::policy::{PolicyCredential, UsePolicy};
use rtk_types::{HasOutcome, Outcome, SecretHandleId, Timestamp};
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
    /// Statement keys of the other recipients' custodians, which sign a sequenced budget's
    /// reservations beside this one's.
    #[serde(default)]
    pub signers: Vec<Signer>,
    /// The custodians the value is sealed to.
    #[serde(default)]
    pub recipients: Vec<rtk_proto::CustodianRecipient>,
    /// This device's statement of the secret's policy issuer, for its recipients.
    #[serde(default)]
    pub authority: Option<Signed<rtk_proto::SecretAuthority>>,
    /// The generation before this one, where another device may hold it: the space's journal ends
    /// it before this one goes out.
    #[serde(default)]
    pub replaces: Option<rtk_types::Generation>,
    /// The journal carries that end.
    #[serde(default)]
    pub replaced: bool,
    /// The `secret` message it goes out in; none until the space's journal ended `replaces`.
    #[serde(default)]
    pub outbox: Option<rtk_sdk::OutboxId>,
    /// This device's custodian took this generation in once.
    #[serde(default)]
    pub held: bool,
    /// The exchange its activation started, until the secret is installed or the exchange is known
    /// to have created none (§10.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchanging: Option<Exchanging>,
    /// Installed exchanges whose sealed recovery copies still need acknowledgement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retire_exchanges: Vec<rtk_types::RequestId>,
}

/// An activated exchange: its journaled request, and what the person confirmed, which finishes the
/// secret once it is known what the issuer did.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Exchanging {
    pub request: rtk_types::RequestId,
    pub activation: Activation,
}

/// A person's activation of a secret, as this endpoint checked it.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Activation {
    pub confirmation: Signed<CeremonyConfirmation>,
    /// The controllers' grants it was confirmed with.
    pub signed: Vec<Signed<rtk_secrets::policy::ControllerGrant>>,
    /// One verified controller statement per recipient and clause. Older
    /// pending exchanges kept only the grants to this principal here.
    #[serde(rename = "own")]
    pub verified: Vec<GrantFacts>,
}

impl Record {
    /// What its standing is asked with.
    pub(crate) fn gift(&self) -> Result<rtk_sdk::SecretGift> {
        let authority = self
            .authority
            .as_ref()
            .ok_or_else(|| Error::malformed("secret policy authority"))?;
        rtk_sdk::SecretGift::new(&authority.statement, self.policy.expires)
            .map_err(super::custody::domain)
    }
}

/// A custodian and the key it signs its statements with, from KT.
pub(crate) type Signer = (rtk_crypto::X25519Public, rtk_crypto::VerifyingKey);

/// A secret another principal, or another device of this one, sealed to this device's custodian.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Received {
    /// The gift, by its creator's statement and the policy: what its standing is asked with.
    pub gift: rtk_sdk::SecretGift,
    pub message: rtk_types::MessageRef,
    /// The custodian has it. Before that only the issuer is kept, which the custodian may have
    /// pinned already.
    pub accepted: bool,
    pub policy: UsePolicy,
    /// Its envelope, until it is over: whatever custodian this device has then gets none.
    pub payload: Option<SecretPayload>,
    /// What this endpoint verified about it, as its custodian was told.
    pub facts: AcceptFacts,
    /// The creator controllers' pass-through grants to this principal, with their evidence.
    pub grants: Vec<GrantFacts>,
    /// The seed of this recipient's own token issuer for it.
    pub issuer: HpkeEnvelope,
}

const RECORDS: &str = "secret-policies";
const RECEIVED: &str = "secret-received";
/// The ends of this principal's own secrets, by handle ([`End`]).
const ENDS: &str = "secret-ends";
/// Rotations awaiting their activation (§7.11 "rotate"): the active generation's record stays
/// in place until the next one activates.
const ROTATIONS: &str = "secret-rotations";

pub(crate) fn load(state: &Path, handle: SecretHandleId) -> Result<Record> {
    load_from(state, RECORDS, handle)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "secret policy authority"))
}
/// The rotation of `handle` that waits for its activation, if any.
pub(crate) fn load_rotation(state: &Path, handle: SecretHandleId) -> Result<Option<Record>> {
    load_from(state, ROTATIONS, handle)
}
pub(crate) fn load_received(state: &Path, handle: SecretHandleId) -> Result<Option<Received>> {
    load_from(state, RECEIVED, handle)
}
pub(crate) fn save_received(state: &Path, received: &Received) -> Result<()> {
    save_in(state, RECEIVED, received.policy.handle, received)
}
pub(crate) fn remove_received(state: &Path, handle: SecretHandleId) -> Result<()> {
    match std::fs::remove_file(
        state
            .join(RECEIVED)
            .join(format!("{}.rce", handle.to_bare_string())),
    ) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(Error::Io(error)),
        _ => Ok(()),
    }
}
/// Every secret created here.
pub(crate) fn all_created(state: &Path) -> Result<Vec<Record>> {
    let mut all = Vec::new();
    for handle in handles(state, RECORDS)? {
        all.extend(load_from(state, RECORDS, handle)?);
    }
    Ok(all)
}
/// This principal ended a secret it created: by revoking it, by burning its message, or by leaving
/// its space. Written first, under the handle's lock, and kept apart from the secret's record: a
/// record can be replaced by a rotation and may be on another device of theirs.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct End {
    pub space: rtk_types::SpaceId,
    pub burned: bool,
    /// What the space's broker answered; none until it did.
    pub published: Option<Published>,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Published {
    /// The end is in the authority journal at this position.
    At(u64),
    /// Nobody of this principal is in the space: every holder ended the secret by itself.
    NobodyThere,
}
pub(crate) fn load_end(state: &Path, handle: SecretHandleId) -> Result<Option<End>> {
    load_from(state, ENDS, handle)
}
pub(crate) fn save_end(state: &Path, handle: SecretHandleId, end: &End) -> Result<()> {
    save_in(state, ENDS, handle, end)
}
pub(crate) fn all_ends(state: &Path) -> Result<Vec<(SecretHandleId, End)>> {
    let mut all = Vec::new();
    for handle in handles(state, ENDS)? {
        all.extend(load_end(state, handle)?.map(|end| (handle, end)));
    }
    Ok(all)
}
/// Refuse a secret that this principal ended, whatever else this device still holds of it.
pub(crate) fn require_not_ended(state: &Path, handle: SecretHandleId) -> Result<()> {
    match load_end(state, handle)? {
        Some(_) => Err(over()),
        None => Ok(()),
    }
}
/// Every secret received here, in custody or on its way there.
pub(crate) fn all_received(state: &Path) -> Result<Vec<Received>> {
    let mut all = Vec::new();
    for handle in handles(state, RECEIVED)? {
        all.extend(load_received(state, handle)?);
    }
    Ok(all)
}
fn load_from<T: Serialize + for<'de> Deserialize<'de>>(
    state: &Path,
    directory: &str,
    handle: SecretHandleId,
) -> Result<Option<T>> {
    let path = state
        .join(directory)
        .join(format!("{}.rce", handle.to_bare_string()));
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::Io(error)),
    };
    rtk_codec::from_slice_with_limits(
        &bytes,
        rtk_codec::Limits {
            max_size: rtk_custodian::protocol::MAX_CALL_BYTES,
            max_depth: 48,
            max_seq_len: 65536,
        },
    )
    .map(Some)
    .map_err(Error::unreadable("secret policy authority"))
}
pub(crate) fn save(state: &Path, record: &Record) -> Result<()> {
    save_in(state, RECORDS, record.policy.handle, record)
}
pub(crate) fn save_rotation(state: &Path, record: &Record) -> Result<()> {
    save_in(state, ROTATIONS, record.policy.handle, record)
}
/// Drop the record of a secret that was never created: its value was refused, or is gone. One its
/// creator activated is the creator's authority over a live secret, and stays.
pub(crate) async fn remove_unactivated(state: &Path, handle: SecretHandleId) -> Result<()> {
    let _write = lock(handle).await;
    match load(state, handle) {
        Ok(record) if record.activation.is_none() && record.exchanging.is_none() => {}
        Ok(_) => return Ok(()),
        Err(error) if error.outcome() == Outcome::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    let directory = state.join(RECORDS);
    match std::fs::remove_file(directory.join(format!("{}.rce", handle.to_bare_string()))) {
        Ok(()) => Ok(rtk_crypto::private_fs::sync_directory(directory)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
/// An end forbids activation but cannot discard the only route back to the
/// issuer. Every cleanup of an ended handle observes the same rule.
pub(crate) fn remove_rotation(state: &Path, handle: SecretHandleId) -> Result<()> {
    if load_rotation(state, handle)?.is_some_and(|rotation| rotation.exchanging.is_some()) {
        return Ok(());
    }
    finish_rotation(state, handle)
}

/// The activated generation is durable, or the exchange has been settled.
pub(crate) fn finish_rotation(state: &Path, handle: SecretHandleId) -> Result<()> {
    let directory = state.join(ROTATIONS);
    match std::fs::remove_file(directory.join(format!("{}.rce", handle.to_bare_string()))) {
        Ok(()) => Ok(rtk_crypto::private_fs::sync_directory(directory)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
/// The secrets with a record in `directory`. Only `<bare handle>.rce` files are records; another file
/// beside them is not one.
fn handles(state: &Path, directory: &str) -> Result<Vec<SecretHandleId>> {
    let entries = match std::fs::read_dir(state.join(directory)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut handles = Vec::new();
    for (index, entry) in entries.enumerate() {
        if index >= 4096 {
            return Err(Error::refused(
                Outcome::Overloaded,
                "secret proposal inventory",
            ));
        }
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "rce") {
            handles.extend(
                path.file_stem()
                    .and_then(|name| name.to_str())
                    .and_then(|name| SecretHandleId::from_bare_str(name).ok()),
            );
        }
    }
    Ok(handles)
}
/// The secrets with an exchange nobody has finished, and its request.
pub(crate) fn all_exchanging(state: &Path) -> Result<Vec<(SecretHandleId, rtk_types::RequestId)>> {
    let mut all = Vec::new();
    for directory in [RECORDS, ROTATIONS] {
        for handle in handles(state, directory)? {
            if let Some(record) = load_from::<Record>(state, directory, handle)? {
                all.extend(record.exchanging.map(|exchange| (handle, exchange.request)));
                all.extend(
                    record
                        .retire_exchanges
                        .into_iter()
                        .map(|request| (handle, request)),
                );
            }
        }
    }
    Ok(all)
}
/// The record of `handle` whose exchange is `request`, active or a rotation.
pub(crate) fn load_exchanging(
    state: &Path,
    handle: SecretHandleId,
    request: rtk_types::RequestId,
) -> Result<Option<Record>> {
    for directory in [RECORDS, ROTATIONS] {
        if let Some(record) = load_from::<Record>(state, directory, handle)?
            && (record.retire_exchanges.contains(&request)
                || record
                    .exchanging
                    .as_ref()
                    .is_some_and(|exchanging| exchanging.request == request))
        {
            return Ok(Some(record));
        }
    }
    Ok(None)
}
/// Save a record that waits for its activation where it is: in place, or as the rotation it is.
pub(crate) fn save_waiting(state: &Path, record: &Record) -> Result<()> {
    match load_rotation(state, record.policy.handle)? {
        Some(rotation) if rotation.proposal.id == record.proposal.id => {
            save_rotation(state, record)
        }
        _ => save(state, record),
    }
}
/// The first active record, then rotation, that `matches`.
pub(crate) fn find(state: &Path, matches: impl Fn(&Record) -> bool) -> Result<Option<Record>> {
    for directory in [RECORDS, ROTATIONS] {
        for handle in handles(state, directory)? {
            if let Some(record) = load_from(state, directory, handle)?
                && matches(&record)
            {
                return Ok(Some(record));
            }
        }
    }
    Ok(None)
}
fn save_in<T: Serialize>(
    state: &Path,
    directory: &str,
    handle: SecretHandleId,
    record: &T,
) -> Result<()> {
    let directory = state.join(directory);
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    let bytes = rtk_codec::to_vec(record).map_err(super::custody::domain)?;
    let path = directory.join(format!("{}.rce", handle.to_bare_string()));
    write_durably(&directory, &path, &bytes)
}
/// Replace the file `path` of `directory` as a whole; it survives a crash once this returns.
pub(crate) fn write_durably(directory: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| Error::Io(error.error))?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}
pub(crate) fn open_keys(path: &Path, create: bool) -> Result<Arc<FileKeyStore>> {
    if !create
        && (!path.join("keys.rce").try_exists()? || !path.join("machine.key").try_exists()?)
    {
        return Err(Error::refused(Outcome::NotFound, "secret policy issuer"));
    }
    let keys = super::custody::key_store(path)?;
    if keys
        .agreement_key(WRAP)
        .map_err(super::custody::domain)?
        .is_none()
    {
        if !create {
            return Err(Error::refused(Outcome::NotFound, "secret policy issuer"));
        }
        keys.put_agreement_key(WRAP, &X25519Secret::generate(&mut OsRng))
            .map_err(super::custody::domain)?;
    }
    Ok(keys)
}

fn wrapping_key(keys: &FileKeyStore) -> Result<X25519Secret> {
    keys.agreement_key(WRAP)
        .map_err(super::custody::domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "secret policy issuer"))
}

fn wrap(keys: &FileKeyStore, handle: SecretHandleId, seed: &[u8; 32]) -> Result<HpkeEnvelope> {
    rtk_crypto::hpke_seal(
        &wrapping_key(keys)?.public_key(),
        INFO,
        handle.as_bytes(),
        seed,
    )
    .map_err(super::custody::domain)
}

#[cfg(all(any(unix, windows), feature = "notify"))]
const WEBHOOK: &[u8] = b"ratatoskr.daemon.webhook-signing-key";
/// A webhook signing seed (§17.3), kept wrapped beside its registration.
#[cfg(all(any(unix, windows), feature = "notify"))]
pub(crate) fn wrap_webhook(
    keys: &FileKeyStore,
    registration: rtk_types::RegistrationId,
    seed: &[u8; 32],
) -> Result<HpkeEnvelope> {
    rtk_crypto::hpke_seal(
        &wrapping_key(keys)?.public_key(),
        WEBHOOK,
        registration.as_bytes(),
        seed,
    )
    .map_err(super::custody::domain)
}
#[cfg(all(any(unix, windows), feature = "notify"))]
pub(crate) fn open_webhook(
    keys: &FileKeyStore,
    registration: rtk_types::RegistrationId,
    sealed: &HpkeEnvelope,
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let seed = rtk_crypto::hpke_open(
        &wrapping_key(keys)?,
        WEBHOOK,
        registration.as_bytes(),
        sealed,
    )
    .map_err(super::custody::domain)?;
    let seed: &[u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| Error::malformed("webhook signing seed"))?;
    Ok(zeroize::Zeroizing::new(*seed))
}

/// The creator's per-secret policy issuer, opened from its wrapped seed and checked against the
/// capability root its custodian verifies policies under.
pub(crate) fn issuer(keys: &FileKeyStore, record: &Record) -> Result<rtk_policy::CapabilityIssuer> {
    open_issuer(
        keys,
        record.policy.handle,
        &record.issuer,
        record.creator.root,
    )
}
/// The issuer whose seed `wrapped` holds, checked against the root its custodian knows.
fn open_issuer(
    keys: &FileKeyStore,
    handle: SecretHandleId,
    wrapped: &HpkeEnvelope,
    root: rtk_policy::CapabilityRoot,
) -> Result<rtk_policy::CapabilityIssuer> {
    let key = wrapping_key(keys)?;
    let seed = rtk_crypto::hpke_open(&key, INFO, handle.as_bytes(), wrapped)
        .map_err(super::custody::domain)?;
    let bytes: &[u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| Error::malformed("secret policy issuer"))?;
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(bytes);
    if issuer.root().map_err(super::custody::domain)? != root {
        return Err(Error::refused(
            Outcome::SignatureInvalid,
            "secret policy issuer binding",
        ));
    }
    Ok(issuer)
}
/// A new policy issuer for `handle` and its wrapped seed.
pub(crate) fn new_issuer(
    keys: &FileKeyStore,
    handle: SecretHandleId,
) -> Result<(rtk_policy::CapabilityIssuer, HpkeEnvelope)> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rand_core::RngCore::try_fill_bytes(&mut OsRng, &mut *seed)
        .map_err(|_| Error::refused(Outcome::Failed, "policy entropy"))?;
    Ok((
        rtk_policy::CapabilityIssuer::from_bytes(&seed),
        wrap(keys, handle, &seed)?,
    ))
}
/// The capability token of a confirmed use policy for `holder`. The policy states its own expiry,
/// which the creator confirmed and §7.11 does not cap; every token minted from it stays within
/// the capability-token lifetime (§3.9), so a custodian cut off from its creator serves nothing
/// past that hour. Every token of a secret, for a use, a reveal or its bundle, is minted here.
fn token(
    policy: &UsePolicy,
    issuer: &rtk_policy::CapabilityIssuer,
    holder: [u8; 32],
    now: Timestamp,
) -> Result<Vec<u8>> {
    let credential = PolicyCredential::mint(
        policy.clone(),
        issuer,
        holder,
        now,
        token_expiry(policy, now),
        &mut OsRng,
    )
    .map_err(super::custody::domain)?;
    Ok(credential.token().to_bytes())
}
fn token_expiry(policy: &UsePolicy, now: Timestamp) -> Timestamp {
    policy
        .expires
        .min(now.saturating_add(rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME))
}
/// The fresh token one use, or one reveal, of an unexpired policy presents.
pub(crate) fn credential(
    keys: &FileKeyStore,
    record: &Record,
    holder: [u8; 32],
    now: Timestamp,
) -> Result<Vec<u8>> {
    token(&record.policy, &issuer(keys, record)?, holder, now)
}

/// Refuse a use whose form is not `bound` where `who` is a bridge: a bridge uses its credentials
/// "through the custodian's bound adapters" (§17.5, "Processes on an endpoint host"), and no
/// confirmation of another use changes that. The form decides and not the class, since a bound use
/// through an adapter no one reviewed is MRA-4 as well.
///
/// This daemon alone enforces it. Its custodian does not know whom it serves, and would serve such
/// a use to a bridge that was taken over, so `secret.put` refuses the policy as well.
pub(crate) fn require_bound(who: &crate::endpoint::EnrollAs, bound: bool) -> Result<()> {
    if bound || !matches!(who, crate::endpoint::EnrollAs::Bridge(_)) {
        return Ok(());
    }
    Err(Error::refused(
        Outcome::SecretUseDenied {
            reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
        },
        "a bridge uses a secret only through a bound adapter",
    ))
}

/// A secret this endpoint may use through its custodian: one it created for itself, or one it
/// received. Every use, by a tool's session or a worker, starts from this.
pub(crate) struct Usable {
    pub space: rtk_types::SpaceId,
    pub gift: rtk_sdk::SecretGift,
    pub policy: UsePolicy,
    /// The `secret` message sealed to this device's custodian; none before its activation.
    pub payload: Option<SecretPayload>,
    pub grants: Vec<GrantFacts>,
    /// What the custodian is told when it is handed the payload.
    pub facts: AcceptFacts,
    /// The creator's activation proposal, for a secret created here.
    pub proposal: Option<rtk_types::ProposalId>,
    /// The principals and the creating device a received secret descends from: it stops with
    /// them (§4.7).
    pub sources: Vec<(rtk_types::PrincipalId, Option<rtk_types::DeviceId>)>,
    issuer: HpkeEnvelope,
}
impl Usable {
    /// The secret `handle` as `me` may use it: `not-found` where it neither created nor received
    /// it, `policy-denied` where it created it for others only.
    pub(crate) async fn load(
        state: &Path,
        handle: SecretHandleId,
        me: rtk_types::PrincipalId,
        endpoint: &rtk_sdk::Endpoint,
    ) -> Result<Self> {
        require_not_ended(state, handle)?;
        if let Some(received) = load_received(state, handle)?.filter(|held| held.accepted) {
            let payload = received.payload.ok_or_else(over)?;
            return Ok(Self {
                space: received.gift.space,
                gift: received.gift,
                sources: vec![(received.gift.creator, Some(received.gift.device))],
                policy: received.policy,
                payload: Some(payload),
                grants: received.grants,
                facts: received.facts,
                proposal: None,
                issuer: received.issuer,
            });
        }
        let record = load(state, handle)?;
        if !record.policy.recipients.iter().any(|r| r.principal == me) {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this secret was sealed to others only",
            ));
        }
        let sequencer = endpoint.sequencer_key(record.space).await;
        let sequencer = sequencer.map_err(|error| {
            Error::refused(
                HasOutcome::outcome(&error),
                "the server of the secret's space",
            )
        })?;
        Ok(Self {
            space: record.space,
            gift: record.gift()?,
            facts: AcceptFacts {
                creator_root: record.creator.root,
                space: record.space,
                sequencer: Some(sequencer),
                twin_of: None,
                origin: crate::ops::secret::creation_origin(&record)?,
                relay_signers: record.signers.clone(),
                activation: None,
                recipient_root: None,
                held_before: record.held,
            },
            policy: record.policy,
            payload: record.payload,
            grants: record.grants,
            proposal: Some(record.proposal.id),
            sources: Vec::new(),
            issuer: record.issuer,
        })
    }

    /// The token one use or relay presents to the custodian: minted under the policy's own
    /// issuer by its creator, and by a recipient under its own, for exactly the policy it
    /// received. Neither outlives the hour of §3.9 nor the policy.
    pub(crate) fn credential(
        &self,
        keys: &FileKeyStore,
        me: rtk_types::PrincipalId,
        holder: [u8; 32],
        now: Timestamp,
    ) -> Result<Vec<u8>> {
        let handle = self.policy.handle;
        let Some(root) = self.facts.recipient_root else {
            let issuer = open_issuer(keys, handle, &self.issuer, self.facts.creator_root)?;
            return token(&self.policy, &issuer, holder, now);
        };
        let issuer = open_issuer(keys, handle, &self.issuer, root)?;
        let credential = PolicyCredential::mint_received(
            self.policy.clone(),
            me,
            &issuer,
            holder,
            now,
            token_expiry(&self.policy, now),
            &mut OsRng,
        )
        .map_err(super::custody::domain)?;
        Ok(credential.token().to_bytes())
    }

    /// The pass-through grant of the clause `name`, if its creator's controllers gave one.
    pub(crate) fn grant(&self, name: &str) -> Option<&GrantFacts> {
        self.grants
            .iter()
            .find(|grant| grant.grant.statement.use_name == name)
    }
}
/// Note that this device's custodian took in generation `generation` of `handle`: whenever it is
/// handed over again, the custodian is told so.
pub(crate) async fn note_held(
    state: &Path,
    handle: SecretHandleId,
    generation: rtk_types::Generation,
) -> Result<()> {
    let _write = lock(handle).await;
    if let Some(mut received) = load_received(state, handle)?
        && received.gift.generation == generation
    {
        if !received.facts.held_before {
            received.facts.held_before = true;
            save_received(state, &received)?;
        }
        return Ok(());
    }
    match load(state, handle) {
        Ok(mut record) if record.policy.generation == generation && !record.held => {
            record.held = true;
            save(state, &record)
        }
        Err(error) if error.outcome() != Outcome::NotFound => Err(error),
        _ => Ok(()),
    }
}
/// A secret that is over, whatever a restored custodian still holds of it.
pub(crate) fn over() -> Error {
    Error::refused(
        Outcome::SecretUseDenied { reason: None },
        "the secret has ended; ask whoever created it to give it again",
    )
}
/// The creator-signed policy bundle a secret is sealed under: the policy and a token that
/// authenticates it to the custodian (§7.11 "use policy"). No one holds that token's key.
pub(crate) fn policy_bundle(
    policy: &UsePolicy,
    issuer: &rtk_policy::CapabilityIssuer,
    now: Timestamp,
) -> Result<Vec<u8>> {
    let mut holder = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut holder);
    rtk_custodian::PolicyBundle {
        policy: policy.clone(),
        root: None,
        relays: Vec::new(),
        token: token(policy, issuer, holder, now)?,
        grant: None,
        activation: None,
        grants: Vec::new(),
    }
    .encode()
    .map_err(super::custody::domain)
}
/// The public part of a generated value, kept for `secret.get` (§7.11 "generate": only the
/// public part leaves the custodian). Stored beside, never inside, the policy records.
/// `None` removes a previous generation's.
pub(crate) fn save_public(
    state: &Path,
    handle: SecretHandleId,
    public: Option<&[u8]>,
) -> Result<()> {
    let directory = state.join("secret-public");
    let Some(public) = public else {
        return match std::fs::remove_file(
            directory.join(format!("{}.pub", handle.to_bare_string())),
        ) {
            Ok(()) => Ok(rtk_crypto::private_fs::sync_directory(directory)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        };
    };
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    file.write_all(public)?;
    file.as_file().sync_all()?;
    file.persist(directory.join(format!("{}.pub", handle.to_bare_string())))
        .map_err(|error| Error::Io(error.error))?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}
pub(crate) fn load_public(state: &Path, handle: SecretHandleId) -> Result<Option<Vec<u8>>> {
    match std::fs::read(
        state
            .join("secret-public")
            .join(format!("{}.pub", handle.to_bare_string())),
    ) {
        Ok(bytes) if bytes.len() <= 4096 => Ok(Some(bytes)),
        Ok(_) => Err(Error::malformed("secret public part")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}
