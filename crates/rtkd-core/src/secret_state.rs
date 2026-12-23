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
    /// The `secret` message it went out in: burning that ends the secret everywhere (§7.11).
    #[serde(default)]
    pub outbox: Option<rtk_sdk::OutboxId>,
    /// Its creator revoked it. The space's journal may not carry that yet.
    #[serde(default)]
    pub revoking: bool,
    /// It was revoked, or that message burned, and the space's journal carries the end.
    #[serde(default)]
    pub ended: bool,
}

/// A custodian and the key it signs its statements with, from KT.
pub(crate) type Signer = (rtk_crypto::X25519Public, rtk_crypto::VerifyingKey);

/// A secret another principal, or another device of this one, sealed to this device's custodian.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Received {
    /// The space it was created in, whose rights and revocations hold for it wherever a copy of
    /// its message was posted.
    pub space: rtk_types::SpaceId,
    pub message: rtk_types::MessageRef,
    /// The message is from the secret's creator, or a relayed share's from its relayer: burning
    /// it is theirs to do. Anybody else may post a copy.
    pub original: bool,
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
    /// The device that created it.
    pub device: rtk_types::DeviceId,
    /// The seed of this recipient's own token issuer for it.
    pub issuer: HpkeEnvelope,
    /// The custodian was told it is over: revoked, or its message burned.
    #[serde(default)]
    pub ended: bool,
}

const RECORDS: &str = "secret-policies";
const RECEIVED: &str = "secret-received";
/// The newest generation of each handle that its creator's messages named, by creator.
const NEWEST: &str = "secret-generations";
/// Secrets of other principals this version did not take in.
const DECLINED: &str = "secret-declined";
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
    match std::fs::remove_file(state.join(RECEIVED).join(format!("{handle}.rce"))) {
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
/// Note that `creator` sent generation `generation` of `handle`, whoever it was sealed to.
pub(crate) fn note_generation(
    state: &Path,
    handle: SecretHandleId,
    creator: rtk_types::PrincipalId,
    generation: rtk_types::Generation,
) -> Result<()> {
    let mut newest: std::collections::BTreeMap<_, _> =
        load_from(state, NEWEST, handle)?.unwrap_or_default();
    let known = newest.entry(creator).or_insert(generation);
    if *known > generation {
        return Ok(());
    }
    *known = generation;
    save_in(state, NEWEST, handle, &newest)
}
/// Whether `creator` sent a newer generation of `handle` than `generation`.
pub(crate) fn is_replaced(
    state: &Path,
    handle: SecretHandleId,
    creator: rtk_types::PrincipalId,
    generation: rtk_types::Generation,
) -> Result<bool> {
    let newest: Option<std::collections::BTreeMap<rtk_types::PrincipalId, rtk_types::Generation>> =
        load_from(state, NEWEST, handle)?;
    Ok(newest.is_some_and(|newest| {
        newest
            .get(&creator)
            .is_some_and(|known| *known > generation)
    }))
}
pub(crate) fn decline(state: &Path, handle: SecretHandleId) -> Result<()> {
    save_in(state, DECLINED, handle, &true)
}
/// Say why there is no secret `handle` here, where somebody else sent one.
pub(crate) fn require_not_declined(state: &Path, handle: SecretHandleId) -> Result<()> {
    match load_from::<bool>(state, DECLINED, handle)? {
        Some(_) => crate::secret_sharing::with_others(),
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
    let path = state.join(directory).join(format!("{handle}.rce"));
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
    .map_err(|_| Error::malformed("secret policy authority"))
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
        Ok(record) if record.activation.is_none() => {}
        Ok(_) => return Ok(()),
        Err(error) if error.outcome() == Outcome::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    let directory = state.join(RECORDS);
    match std::fs::remove_file(directory.join(format!("{handle}.rce"))) {
        Ok(()) => Ok(rtk_crypto::private_fs::sync_directory(directory)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
/// Drop a rotation once its generation is the active record.
pub(crate) fn remove_rotation(state: &Path, handle: SecretHandleId) -> Result<()> {
    let directory = state.join(ROTATIONS);
    match std::fs::remove_file(directory.join(format!("{handle}.rce"))) {
        Ok(()) => Ok(rtk_crypto::private_fs::sync_directory(directory)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
/// The secrets with a record in `directory`. Only `<handle>.rce` files are records; another file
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
                    .and_then(|name| name.parse::<SecretHandleId>().ok()),
            );
        }
    }
    Ok(handles)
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
    let path = directory.join(format!("{handle}.rce"));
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

/// A secret this endpoint may use through its custodian: one it created for itself, or one it
/// received. Every use, by a tool's session or a worker, starts from this.
pub(crate) struct Usable {
    pub space: rtk_types::SpaceId,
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
    pub(crate) fn load(
        state: &Path,
        handle: SecretHandleId,
        me: rtk_types::PrincipalId,
        sequencer: rtk_crypto::VerifyingKey,
    ) -> Result<Self> {
        if let Some(received) = load_received(state, handle)?.filter(|held| held.accepted) {
            let payload = received
                .payload
                .filter(|_| !received.ended)
                .ok_or_else(over)?;
            let mut sources = vec![(received.policy.creator, Some(received.device))];
            for relayer in relayers(&payload)? {
                sources.push((relayer, None));
            }
            return Ok(Self {
                space: received.space,
                policy: received.policy,
                payload: Some(payload),
                grants: received.grants,
                facts: received.facts,
                proposal: None,
                sources,
                issuer: received.issuer,
            });
        }
        require_not_declined(state, handle)?;
        let record = load(state, handle)?;
        if record.ended || record.revoking {
            return Err(over());
        }
        if !record.policy.recipients.iter().any(|r| r.principal == me) {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this secret was sealed to others only",
            ));
        }
        Ok(Self {
            space: record.space,
            facts: AcceptFacts {
                creator_root: record.creator.root,
                space: record.space,
                sequencer: Some(sequencer),
                twin_of: None,
                origin: crate::ops::secret::creation_origin(&record)?,
                relay_signers: record.signers.clone(),
                activation: None,
                recipient_root: None,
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
/// A secret its creator took back, whatever a restored custodian still holds of it.
pub(crate) fn over() -> Error {
    Error::refused(
        Outcome::SecretUseDenied { reason: None },
        "the secret is revoked or burned",
    )
}
/// The principals whose custodians relayed `payload`'s secret here.
pub(crate) fn relayers(payload: &SecretPayload) -> Result<Vec<rtk_types::PrincipalId>> {
    let bundle =
        rtk_custodian::PolicyBundle::decode(&payload.policy).map_err(super::custody::domain)?;
    let parents: Vec<_> = bundle
        .root
        .iter()
        .chain(bundle.relays.iter().map(|relay| &relay.statement.child))
        .flat_map(|policy| &policy.recipients)
        .collect();
    Ok(bundle
        .relays
        .iter()
        .filter_map(|relay| {
            parents
                .iter()
                .find(|r| r.custodian == relay.statement.source)
                .map(|r| r.principal)
        })
        .collect())
}
/// The creator-signed policy bundle a secret is sealed under: the policy and a token that
/// authenticates it to the custodian (§7.11 "use policy"). No one holds that token's key.
pub(crate) fn policy_bundle(
    policy: &UsePolicy,
    issuer: &rtk_policy::CapabilityIssuer,
    authority: Signed<rtk_proto::SecretAuthority>,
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
        authority: Some(authority),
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
        return match std::fs::remove_file(directory.join(format!("{handle}.pub"))) {
            Ok(()) => Ok(rtk_crypto::private_fs::sync_directory(directory)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        };
    };
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    file.write_all(public)?;
    file.as_file().sync_all()?;
    file.persist(directory.join(format!("{handle}.pub")))
        .map_err(|error| Error::Io(error.error))?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}
pub(crate) fn load_public(state: &Path, handle: SecretHandleId) -> Result<Option<Vec<u8>>> {
    match std::fs::read(state.join("secret-public").join(format!("{handle}.pub"))) {
        Ok(bytes) if bytes.len() <= 4096 => Ok(Some(bytes)),
        Ok(_) => Err(Error::malformed("secret public part")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}
