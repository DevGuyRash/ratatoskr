//! GD authentication. Bearer values never enter the durable registry; only hashes do.
//! Signed requests use the adopted RFC 9421 verifier and a transactionally persisted replay cache.
use crate::cursor::{Continuation, InboxCursor};
use crate::{
    Error, Result,
    classification::{Assistant, Classification},
};
use rtk_sdk::services::{
    Ed25519VerifyingKey, codec,
    crypto::{ComputePool, VerifyingKey},
    http_signatures,
    policy::{CapabilityToken, OperationRequest, Right},
    store::{EndpointStore, StoreError},
    types::{
        HasOutcome, OperatingParty, Outcome, PrincipalId, RequestId, SpaceId, ThreadId, Timestamp,
    },
};
use rtk_sdk::{DelegateContext, Endpoint};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, Weak},
};
use zeroize::Zeroizing;

/// A service outside this gateway that a delegate hands content to (§7.5, §17.4). One whose
/// operator nobody states counts as the host's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegateService {
    pub name: String,
    #[serde(default)]
    pub operator: Option<OperatingParty>,
    #[serde(default)]
    pub infrastructure: Option<OperatingParty>,
}
impl From<&str> for DelegateService {
    fn from(name: &str) -> Self {
        Self {
            name: name.into(),
            operator: None,
            infrastructure: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegateRegistration {
    pub principal: PrincipalId,
    pub holder: VerifyingKey,
    /// Required HTTP signature key; absent means bearer-class, with its complete rights ceiling.
    pub signature_key: Option<[u8; 32]>,
    pub space: SpaceId,
    /// The threads its capability is scoped to; it sees and touches no other.
    pub threads: BTreeSet<ThreadId>,
    /// What its capability was made with, for the operator to read. The capability decides.
    #[serde(default)]
    pub rights: BTreeSet<Right>,
    /// Exact accepted generations. A replacement never inherits an earlier grant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gifts: Vec<rtk_sdk::SecretGift>,
    pub assistant: Option<Assistant>,
    pub services: Vec<DelegateService>,
    /// The credential expiry when the trusted provisioner knows it. File-configured
    /// delegates may omit it; action-time Biscuit verification still enforces their token.
    #[serde(default)]
    pub expires: Option<Timestamp>,
}
impl DelegateRegistration {
    pub(crate) fn secret_scope(&self) -> Result<rtk_sdk::DelegateScope> {
        Ok(rtk_sdk::DelegateScope {
            space: self.space,
            threads: self.threads.clone(),
            rights: self.rights.clone(),
            expires: self.expires.ok_or(Outcome::PolicyDenied)?,
            secrets: self.gifts.iter().map(|gift| gift.handle).collect(),
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Record {
    credential_expiry: Timestamp,
    /// Whether its capability lets it claim requests for work. A record from before this was
    /// written down counts as if it did until its credential ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claims: Option<bool>,
    registration: DelegateRegistration,
    revoked: bool,
    /// Operator revocation is permanent and must not be cleared by a later assistant
    /// requalification.
    operator_revoked: bool,
    revoked_at: Option<Timestamp>,
}
/// Set once a delegate that may claim requests was let in.
const REQUESTS_OFFERED: &[u8] = b"requests/offered";
impl Record {
    fn listed(
        &self,
        tx: &rusqlite::Transaction<'_>,
        now: Timestamp,
    ) -> std::result::Result<bool, StoreError> {
        Ok(match &self.registration.assistant {
            Some(assistant) => classification(tx, assistant)?.permits_delegate(now),
            None => true,
        })
    }
    fn expired(&self, now: Timestamp) -> bool {
        self.credential_expiry <= now
            || self
                .registration
                .expires
                .is_some_and(|expiry| expiry <= now)
    }
}

fn decode_record(bytes: &[u8]) -> std::result::Result<Record, StoreError> {
    codec::from_slice(bytes).map_err(|e| StoreError::unreadable("delegate record", &e))
}
fn get_record(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8],
) -> std::result::Result<Option<Record>, StoreError> {
    let bytes: Option<Vec<u8>> = tx
        .query_row("SELECT value FROM endpoint_kv WHERE key=?1", [key], |row| {
            row.get(0)
        })
        .optional()
        .map_err(store_error)?;
    bytes.map(|bytes| decode_record(&bytes)).transpose()
}
fn active_record(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8],
    now: Timestamp,
) -> std::result::Result<Record, StoreError> {
    let record = get_record(tx, key)?.ok_or(StoreError::Refused(Outcome::PolicyDenied))?;
    check_active(tx, record, now)
}

fn check_active(
    tx: &rusqlite::Transaction<'_>,
    record: Record,
    now: Timestamp,
) -> std::result::Result<Record, StoreError> {
    if record.revoked || record.expired(now) {
        return Err(StoreError::Refused(Outcome::PolicyDenied));
    }
    if !record.listed(tx, now)? {
        return Err(StoreError::Refused(Outcome::UnsupportedForReachClass));
    }
    Ok(record)
}
#[derive(Clone)]
pub struct AuthStore {
    private: EndpointStore,
    compute: Arc<ComputePool>,
    endpoint: Endpoint,
    transitions: Arc<tokio::sync::Mutex<()>>,
    inflight: Arc<Mutex<BTreeMap<PrincipalId, Weak<tokio::sync::Semaphore>>>>,
}
pub struct Authenticated {
    pub registration: DelegateRegistration,
    token: CapabilityToken,
    pub(crate) _permit: Option<tokio::sync::OwnedSemaphorePermit>,
    /// The tools an OAuth token left of what the delegate may do. `None`: it came as itself.
    pub(crate) scopes: Option<BTreeSet<String>>,
}
impl Authenticated {
    pub(crate) fn credential_digest(&self) -> [u8; 32] {
        rtk_sdk::services::crypto::sha256(&Zeroizing::new(self.token.to_bytes()))
    }

    pub fn context(&self, request: RequestId) -> Result<DelegateContext> {
        Ok(DelegateContext::new(
            self.registration.principal,
            CapabilityToken::from_bytes(self.token.to_bytes())
                .map_err(|e| Error::from(e.outcome()))?,
            self.registration.holder,
            self.registration.signature_key.is_none(),
            request,
        ))
    }
}
fn store_error(_: rusqlite::Error) -> StoreError {
    StoreError::Refused(Outcome::JournalUnavailable)
}
fn get<T: serde::de::DeserializeOwned + Serialize>(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8],
) -> std::result::Result<Option<T>, StoreError> {
    let bytes: Option<Vec<u8>> = tx
        .query_row("SELECT value FROM endpoint_kv WHERE key=?1", [key], |r| {
            r.get(0)
        })
        .optional()
        .map_err(store_error)?;
    bytes
        .map(|b| codec::from_slice(&b).map_err(|e| StoreError::unreadable("delegate policy", &e)))
        .transpose()
}
fn put<T: Serialize>(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8],
    value: &T,
) -> std::result::Result<(), StoreError> {
    let bytes = codec::to_vec(value).map_err(|_| StoreError::Refused(Outcome::Malformed))?;
    tx.execute("INSERT INTO endpoint_kv(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",rusqlite::params![key,bytes]).map_err(store_error)?;
    Ok(())
}
fn sweep_records(
    tx: &rusqlite::Transaction<'_>,
    now: Timestamp,
) -> std::result::Result<(), StoreError> {
    let records = {
        let mut statement = tx
            .prepare("SELECT key,value FROM endpoint_kv WHERE key>=?1 AND key<?2")
            .map_err(store_error)?;
        let rows = statement
            .query_map(
                rusqlite::params![b"delegate/".as_slice(), b"delegate0".as_slice()],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .map_err(store_error)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(store_error)?
    };
    // Checkpoints belong to a principal in a space, not to an individual
    // credential. Finish the scan before retiring any shared state.
    let mut expired = BTreeSet::new();
    let mut live = BTreeSet::new();
    for (key, bytes) in records {
        let record = decode_record(&bytes)?;
        let pair = (record.registration.principal, record.registration.space);
        let elapsed = record.expired(now);
        if !record.revoked && !elapsed {
            live.insert(pair);
            continue;
        }
        if !record.revoked {
            expired.insert(pair);
        } else {
            // Revocation already cleared the checkpoints. Keep its tombstone
            // until credential expiry or, for a demotion, the retention deadline.
            let can_forget = if record.operator_revoked {
                elapsed
            } else {
                record.revoked_at.is_some_and(|at| {
                    now.saturating_since(at)
                        >= rtk_sdk::services::types::defaults::LEDGER_DETAIL_RETENTION
                })
            };
            if !can_forget {
                continue;
            }
        }
        tx.execute("DELETE FROM endpoint_kv WHERE key=?1", [&key])
            .map_err(store_error)?;
    }
    for &(principal, space) in expired.difference(&live) {
        forget_cursors(tx, principal, space)?;
    }
    Ok(())
}
fn credential_key(bytes: &[u8]) -> Vec<u8> {
    [
        b"delegate/".as_slice(),
        rtk_sdk::services::crypto::sha256(bytes).as_slice(),
    ]
    .concat()
}
// One budget per delegate, shared by all credentials, spaces and filter combinations.
// Keep at least two full-size checkpoints so an interrupted page can be retried.
const CHECKPOINTS: i64 = 64;
const CHECKPOINT_BYTES: usize = 16 * 1024 * 1024;

fn checkpoints(tx: &rusqlite::Transaction<'_>) -> std::result::Result<(), StoreError> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS inbox_checkpoints (
        position INTEGER PRIMARY KEY, principal BLOB NOT NULL, space BLOB NOT NULL,
        scope BLOB NOT NULL, id TEXT NOT NULL, digest BLOB NOT NULL, snapshot BLOB NOT NULL,
        UNIQUE(principal,space,scope,digest), UNIQUE(principal,space,scope,id)
    )",
    )
    .map_err(store_error)
}

fn forget_cursors(
    tx: &rusqlite::Transaction<'_>,
    principal: PrincipalId,
    space: SpaceId,
) -> std::result::Result<(), StoreError> {
    checkpoints(tx)?;
    tx.execute(
        "DELETE FROM inbox_checkpoints WHERE principal=?1 AND space=?2",
        rusqlite::params![principal.as_bytes(), space.as_bytes()],
    )
    .map_err(store_error)?;
    Ok(())
}

fn cursor_scope(
    auth: &Authenticated,
    args: &rtk_sdk::services::api::dto::InboxRequest,
) -> [u8; 32] {
    let mut scope = vec![u8::from(args.mentioned), u8::from(args.replied_to)];
    for thread in &auth.registration.threads {
        scope.extend(thread.as_bytes());
    }
    rtk_sdk::services::crypto::sha256(&scope)
}

fn save_checkpoint(
    tx: &rusqlite::Transaction<'_>,
    principal: PrincipalId,
    space: SpaceId,
    scope: [u8; 32],
    encoded: &[u8],
) -> std::result::Result<RequestId, StoreError> {
    if encoded.len() > CHECKPOINT_BYTES / 2 {
        return Err(StoreError::Refused(Outcome::Overloaded));
    }
    checkpoints(tx)?;
    let digest = rtk_sdk::services::crypto::sha256(encoded);
    let principal = principal.as_bytes();
    let space = space.as_bytes();
    // The digest stays private. Identical outputs reuse the same random handle.
    let id: String = tx.query_row(
        "INSERT INTO inbox_checkpoints(principal,space,scope,id,digest,snapshot)
         VALUES(?1,?2,?3,?4,?5,?6)
         ON CONFLICT(principal,space,scope,digest) DO UPDATE SET position=(SELECT max(position)+1 FROM inbox_checkpoints)
         RETURNING id",
        rusqlite::params![principal,space,scope,crate::server::random_request().to_string(),digest,encoded],
        |row| row.get(0)).map_err(store_error)?;
    tx.execute(
        "DELETE FROM inbox_checkpoints WHERE position IN (
        SELECT position FROM (
            SELECT position, row_number() OVER recent AS rank,
                sum(length(snapshot)) OVER recent AS bytes
            FROM inbox_checkpoints WHERE principal=?1
            WINDOW recent AS (ORDER BY position DESC)
        ) WHERE rank>?2 OR bytes>?3
    )",
        rusqlite::params![principal, CHECKPOINTS, CHECKPOINT_BYTES as i64],
    )
    .map_err(store_error)?;
    id.parse()
        .map_err(|_| StoreError::Refused(Outcome::JournalUnavailable))
}

impl AuthStore {
    pub(crate) async fn resume_inbox(
        &self,
        auth: &Authenticated,
        args: &rtk_sdk::services::api::dto::InboxRequest,
    ) -> Result<InboxCursor> {
        let id = match Continuation::parse(args.page.cursor.as_deref())? {
            Continuation::After(after) => return Ok(InboxCursor::start(after)),
            Continuation::Waiting(id) => id,
        };
        let scope = cursor_scope(auth, args);
        let principal = auth.registration.principal;
        let space = auth.registration.space;
        let private = self.private.clone();
        Ok(self
            .compute
            .submit(move || {
                private.with_txn(|tx| {
                    checkpoints(tx)?;
                    let bytes: Vec<u8> = tx.query_row(
                        "UPDATE inbox_checkpoints SET position=(SELECT max(position)+1 FROM inbox_checkpoints)
                         WHERE principal=?1 AND space=?2 AND scope=?3 AND id=?4 RETURNING snapshot",
                        rusqlite::params![principal.as_bytes(),space.as_bytes(),scope,id.to_string()],
                        |row| row.get(0)).optional().map_err(store_error)?
                        .ok_or(StoreError::Refused(Outcome::NotFound))?;
                    codec::from_slice(&bytes).map_err(|e| StoreError::unreadable("inbox checkpoint", &e))
                })
            })?
            .await??)
    }

    pub(crate) async fn save_inbox(
        &self,
        auth: &Authenticated,
        args: &rtk_sdk::services::api::dto::InboxRequest,
        cursor: InboxCursor,
    ) -> Result<String> {
        let credential = credential_key(&auth.token.to_bytes());
        let scope = cursor_scope(auth, args);
        let private = self.private.clone();
        let clock = self.endpoint.clock();
        Ok(self
            .compute
            .submit(move || {
                private.with_txn(|tx| {
                    let registration = active_record(tx, &credential, clock.now())?.registration;
                    if !cursor.pending() {
                        return Ok(Continuation::After(cursor.after.0).encode());
                    }
                    let encoded = codec::to_vec(&cursor)
                        .map_err(|_| StoreError::Refused(Outcome::Overloaded))?;
                    if cursor.block_count() > codec::Limits::DEFAULT.max_seq_len {
                        return Err(StoreError::Refused(Outcome::Overloaded));
                    }
                    let id = save_checkpoint(
                        tx,
                        registration.principal,
                        registration.space,
                        scope,
                        &encoded,
                    )?;
                    Ok(Continuation::Waiting(id).encode())
                })
            })?
            .await??)
    }
}
fn class_key(assistant: &Assistant) -> Vec<u8> {
    format!("assistant/{assistant:?}").into_bytes()
}
/// The signed record an assistant's classification was last taken from.
fn accepted_key(assistant: &Assistant) -> Vec<u8> {
    format!("examination/{assistant:?}").into_bytes()
}
fn classification(
    tx: &rusqlite::Transaction<'_>,
    assistant: &Assistant,
) -> std::result::Result<Classification, StoreError> {
    Ok(get(tx, &class_key(assistant))?
        .unwrap_or_else(|| Classification::unexamined(assistant.clone())))
}
impl AuthStore {
    pub fn new(private: EndpointStore, compute: Arc<ComputePool>, endpoint: Endpoint) -> Self {
        Self {
            private,
            compute,
            endpoint,
            transitions: Arc::new(tokio::sync::Mutex::new(())),
            inflight: Default::default(),
        }
    }
    /// Trusted provisioning API. HTTP delegates cannot call it. The SDK verifies scope and
    /// current member authority, including all token rights for bearer registrations.
    pub async fn register(
        &self,
        registration: DelegateRegistration,
        token: CapabilityToken,
    ) -> Result<()> {
        self.registration(registration, token, true).await?;
        self.offer_requests().await
    }

    /// Run the same admission rules before announcing and after the broker wait. Only the
    /// second pass grants access. Revocation remains available throughout that wait.
    pub(crate) async fn registration(
        &self,
        registration: DelegateRegistration,
        token: CapabilityToken,
        commit: bool,
    ) -> Result<()> {
        let _transition = self.transitions.lock().await;
        if registration.threads.is_empty()
            || registration.threads.len() > 64
            || registration.services.len() > 32
            || registration
                .services
                .iter()
                .any(|s| s.name.is_empty() || s.name.len() > 1024)
        {
            return Err(Outcome::Malformed.into());
        }
        if registration.signature_key.is_none() && registration.holder != self.endpoint.device_key()
        {
            return Err(Outcome::PolicyDenied.into());
        }
        if let Some(key) = registration.signature_key {
            if key != registration.holder.to_bytes() {
                return Err(Outcome::PolicyDenied.into());
            }
            Ed25519VerifyingKey::from_bytes(&key).map_err(|e| Error::from(e.outcome()))?;
        }
        if !registration.gifts.is_empty() {
            let scope = registration.secret_scope()?;
            if scope.secrets.len() != registration.gifts.len() {
                return Err(Outcome::Malformed.into());
            }
            self.endpoint.check_delegate_scope(scope).await?;
            for gift in &registration.gifts {
                if self
                    .endpoint
                    .gateway_secret(registration.space, gift.handle)
                    .await?
                    .gift
                    != *gift
                {
                    return Err(Outcome::NotFound.into());
                }
            }
        }
        let context = DelegateContext::new(
            registration.principal,
            CapabilityToken::from_bytes(token.to_bytes()).map_err(|e| Error::from(e.outcome()))?,
            registration.holder,
            registration.signature_key.is_none(),
            RequestId::from_bytes([0; 16]),
        );
        let delegated = self.endpoint.delegate(context);
        let mut allowed = false;
        // A capability that authorizes nothing in the named threads is not worth a credential.
        let asked: Vec<_> = ["send", rtk_sdk::GATEWAY_READ, "claim", "secret.use"]
            .into_iter()
            .flat_map(|op| registration.threads.iter().map(move |thread| (op, *thread)))
            .collect();
        for (op, thread) in asked {
            let checked = delegated
                .authorize(OperationRequest {
                    space: Some(registration.space),
                    thread: Some(thread),
                    ..OperationRequest::new(op, Vec::new())
                })
                .await;
            match checked {
                Ok(()) => {
                    allowed = true;
                    break;
                }
                Err(error)
                    if matches!(
                        error.outcome(),
                        Outcome::PolicyInputStale
                            | Outcome::PolicyStaleSyncRequired
                            | Outcome::JournalUnavailable
                            | Outcome::TargetUnavailable
                    ) =>
                {
                    return Err(error.into());
                }
                Err(_) => {}
            }
        }
        if !allowed {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "delegate provisioning authority refused",
            ));
        }
        let credential_expiry = delegated.credential_expiry(registration.space).await?;
        let mut claims = false;
        for thread in &registration.threads {
            claims |= delegated
                .authorize(OperationRequest {
                    space: Some(registration.space),
                    thread: Some(*thread),
                    ..OperationRequest::new("claim", Vec::new())
                })
                .await
                .is_ok();
        }
        let private = self.private.clone();
        let now = self.endpoint.now();
        let key = credential_key(&token.to_bytes());
        self.compute
            .submit(move || {
                private.with_txn(|tx| {
                    sweep_records(tx, now)?;
                    if credential_expiry <= now
                        || registration.expires.is_some_and(|end| end <= now)
                    {
                        return Err(StoreError::Refused(Outcome::PolicyDenied));
                    }
                    if let Some(assistant) = &registration.assistant
                        && !classification(tx, assistant)?.permits_delegate(now)
                    {
                        return Err(StoreError::Refused(Outcome::UnsupportedForReachClass));
                    }
                    if let Some(old) = get_record(tx, &key)? {
                        return if !old.revoked && old.registration == registration {
                            Ok(())
                        } else {
                            Err(StoreError::Refused(Outcome::PolicyDenied))
                        };
                    }
                    let mut statement = tx
                        .prepare("SELECT value FROM endpoint_kv WHERE key>=?1 AND key<?2")
                        .map_err(store_error)?;
                    let rows = statement
                        .query_map(
                            rusqlite::params![b"delegate/".as_slice(), b"delegate0".as_slice()],
                            |row| row.get::<_, Vec<u8>>(0),
                        )
                        .map_err(store_error)?;
                    let mut count = 0usize;
                    for bytes in rows {
                        let record = decode_record(&bytes.map_err(store_error)?)?;
                        if !record.revoked && !record.expired(now) {
                            count += 1;
                        }
                    }
                    if count >= 4096 {
                        return Err(StoreError::Refused(Outcome::Overloaded));
                    }
                    if !commit {
                        return Ok(());
                    }
                    put(
                        tx,
                        &key,
                        &Record {
                            credential_expiry,
                            claims: Some(claims),
                            registration,
                            revoked: false,
                            operator_revoked: false,
                            revoked_at: None,
                        },
                    )
                })
            })?
            .await??;
        Ok(())
    }

    /// Take in requests for work only while a delegate here may claim them.
    pub(crate) async fn review_requests(&self) -> Result<()> {
        let _transition = self.transitions.lock().await;
        self.offer_requests().await
    }

    /// An endpoint declines what others ask of it until its operator lists the operation
    /// (§12.9). Giving a delegate `claim` is that decision for ordinary requests for work, and it
    /// lasts as long as such a delegate does: the gateway itself executes none of them.
    async fn offer_requests(&self) -> Result<()> {
        let private = self.private.clone();
        let now = self.endpoint.now();
        let offered = self
            .compute
            .submit(move || {
                private.with_txn(|tx| {
                    let mut statement = tx
                        .prepare("SELECT value FROM endpoint_kv WHERE key>=?1 AND key<?2")
                        .map_err(store_error)?;
                    let rows = statement
                        .query_map(
                            rusqlite::params![b"delegate/".as_slice(), b"delegate0".as_slice()],
                            |row| row.get::<_, Vec<u8>>(0),
                        )
                        .map_err(store_error)?;
                    let mut live = false;
                    for bytes in rows {
                        let record = decode_record(&bytes.map_err(store_error)?)?;
                        live |= record.claims.unwrap_or(true)
                            && !record.revoked
                            && !record.expired(now)
                            && record.listed(tx, now)?;
                    }
                    // The records of those who could are deleted after they end.
                    let before = get::<bool>(tx, REQUESTS_OFFERED)?.is_some();
                    if live && !before {
                        put(tx, REQUESTS_OFFERED, &true)?;
                    }
                    Ok((live || before).then_some(live))
                })
            })?
            .await??;
        // Where nobody was ever let in to claim, what others ask is declined as before.
        if let Some(offered) = offered {
            self.endpoint
                .offer_operation("send".to_owned(), offered)
                .await?;
        }
        Ok(())
    }
    pub async fn classification(&self, assistant: Assistant) -> Result<Classification> {
        let private = self.private.clone();
        Ok(self
            .compute
            .submit(move || private.with_txn(|tx| classification(tx, &assistant)))?
            .await??)
    }
    /// The trusted release/evidence importer records the examined result; this method is
    /// deliberately absent from REST/MCP. Failed checks preserve the construction floor.
    /// Presenting the accepted record again changes nothing, a demotion since then included.
    pub async fn record_classification(
        &self,
        mut record: Classification,
        trust: rtk_sdk::services::kt::ReleaseTrust,
        release: rtk_sdk::services::kt::ReleaseUpdate,
    ) -> Result<()> {
        let _transition = self.transitions.lock().await;
        let clock = self.endpoint.clock();
        let private = self.private.clone();
        let qualified = self.compute
            .submit(move || {
                let now = clock.now();
                let digest = rtk_sdk::services::crypto::sha256(
                    &codec::to_vec(&record).map_err(|_| Error::from(Outcome::Malformed))?,
                );
                if release.artifact.digest != digest {
                    return Err(Error::from(Outcome::SignatureInvalid));
                }
                let accepted_key = accepted_key(&record.assistant);
                let accepted: Option<rtk_sdk::services::kt::ReleaseArtifact> =
                    private.with_txn(|tx| get(tx, &accepted_key))?;
                if accepted.as_ref() == Some(&release.artifact) {
                    return Ok(Default::default());
                }
                if accepted
                    .as_ref()
                    .is_some_and(|old| old.version == release.artifact.version)
                {
                    return Err(Error::new(
                        Outcome::PolicyDenied,
                        "a different examination record already has this version",
                    ));
                }
                rtk_sdk::services::kt::verify_release_update(
                    &release,
                    accepted.map_or(0, |old| old.version),
                    &trust.signers,
                    &trust.witnesses,
                    None,
                    now,
                    trust.max_staleness,
                    &trust.origin,
                    &trust.log_key,
                )
                .map_err(|e| Error::from(e.outcome()))?;
                private
                    .with_txn(|tx| {
                        let old = classification(tx, &record.assistant)?;
                        if let Some(demoted) = old.demoted_at {
                            let reexamined = matches!(record.reach,
                                crate::classification::Examination::Passed { at, .. } if at > demoted);
                            if !reexamined {
                                record.demoted_at = Some(demoted);
                            }
                        }
                        let mut qualified = std::collections::BTreeSet::new();
                        if record.permits_delegate(now) {
                            let mut statement = tx.prepare(
                                "SELECT value FROM endpoint_kv WHERE key>=?1 AND key<?2"
                            ).map_err(store_error)?;
                            let rows = statement.query_map(
                                rusqlite::params![b"delegate/".as_slice(), b"delegate0".as_slice()],
                                |row| row.get::<_, Vec<u8>>(0)
                            ).map_err(store_error)?;
                            for bytes in rows {
                                let registration = decode_record(&bytes.map_err(store_error)?)?;
                                if registration.registration.assistant.as_ref() == Some(&record.assistant)
                                    && !registration.operator_revoked
                                {
                                    qualified.insert(registration.registration.principal);
                                }
                            }
                        }
                        put(tx, &class_key(&record.assistant), &record)?;
                        put(tx, &accepted_key, &release.artifact)?;
                        Ok(qualified)
                    })
                    .map_err(Error::from)
            })?
            .await??;
        for principal in qualified {
            // Old bearer hashes remain revoked. A new credential can now be provisioned
            // for the same delegate identity after a fresh, verified examination.
            self.endpoint.set_delegate_revoked(principal, false).await?;
        }
        Ok(())
    }
    /// Whether a newer record than `release` was accepted for `assistant` already.
    pub(crate) async fn superseded(
        &self,
        assistant: &Assistant,
        release: &rtk_sdk::services::kt::ReleaseUpdate,
    ) -> Result<bool> {
        let key = accepted_key(assistant);
        let version = release.artifact.version;
        let private = self.private.clone();
        Ok(self
            .compute
            .submit(move || {
                private.with_txn(|tx| {
                    let accepted: Option<rtk_sdk::services::kt::ReleaseArtifact> = get(tx, &key)?;
                    Ok(accepted.is_some_and(|accepted| accepted.version > version))
                })
            })?
            .await??)
    }
    /// An operator's own failed check (A1: "not shown (date)"). It needs no signature, because
    /// it can only close what a signed record opened.
    pub async fn record_failed_examination(&self, assistant: Assistant) -> Result<()> {
        let _transition = self.transitions.lock().await;
        let at = self.endpoint.now();
        let private = self.private.clone();
        self.compute
            .submit(move || {
                private.with_txn(|tx| {
                    let mut record = classification(tx, &assistant)?;
                    record.reach = crate::classification::Examination::NotShown { at };
                    put(tx, &class_key(&assistant), &record)
                })
            })?
            .await??;
        Ok(())
    }
    /// Only an authenticated request's observed contract breach calls this. Availability,
    /// timeout and internal errors must not demote a classification or revoke its token.
    pub async fn contract_violation(
        &self,
        principal: PrincipalId,
        request: RequestId,
        reason: &'static str,
    ) -> Result<()> {
        let _transition = self.transitions.lock().await;
        self.endpoint.set_delegate_revoked(principal, true).await?;
        let private = self.private.clone();
        let now = self.endpoint.now();
        self.compute
            .submit(move || {
                private.with_txn(|tx| {
                    let mut statement = tx
                        .prepare("SELECT key,value FROM endpoint_kv WHERE key>=?1 AND key<?2")
                        .map_err(store_error)?;
                    let rows = statement
                        .query_map(
                            rusqlite::params![b"delegate/".as_slice(), b"delegate0".as_slice()],
                            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
                        )
                        .map_err(store_error)?;
                    for row in rows {
                        let (key, bytes) = row.map_err(store_error)?;
                        let mut record = decode_record(&bytes)?;
                        if record.registration.principal == principal {
                            forget_cursors(
                                tx,
                                record.registration.principal,
                                record.registration.space,
                            )?;
                            record.revoked = true;
                            record.revoked_at = Some(now);
                            if let Some(assistant) = &record.registration.assistant {
                                let mut c = classification(tx, assistant)?;
                                c.demote(now);
                                put(tx, &class_key(assistant), &c)?;
                            }
                            put(tx, &key, &record)?;
                        }
                    }
                    let key = [b"violation/".as_slice(), request.as_bytes()].concat();
                    put(tx, &key, &(principal, request, reason, now))
                })
            })?
            .await??;
        Ok(())
    }
    /// Admit only a live registered credential before buffering its body. The permit is
    /// held through the response (including a stream); idle delegate entries are discarded.
    pub(crate) async fn admit(
        &self,
        headers: &http::HeaderMap,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        let raw = match parse_authorization(headers) {
            Ok(raw) => raw,
            Err(error) if error.outcome == Outcome::PolicyDenied => return Ok(None),
            Err(error) => return Err(error),
        };
        let key = credential_key(&raw);
        let private = self.private.clone();
        let clock = self.endpoint.clock();
        let principal = self
            .compute
            .submit(move || {
                private.with_txn(|tx| {
                    let now = clock.now();
                    let Some(record) = get_record(tx, &key)? else {
                        // Issued capabilities always carry a root hint. Keep them local even
                        // after expiry has swept the hash. This hint never grants access.
                        if CapabilityToken::from_bytes(raw.to_vec())
                            .is_ok_and(|t| t.root_hint().is_some())
                        {
                            return Err(StoreError::Refused(Outcome::PolicyDenied));
                        }
                        return Ok(None);
                    };
                    Ok(Some(check_active(tx, record, now)?.registration.principal))
                })
            })?
            .await??;
        let Some(principal) = principal else {
            return Ok(None);
        };
        let limit = {
            let mut inflight = self
                .inflight
                .lock()
                .map_err(|_| Error::from(Outcome::Failed))?;
            inflight.retain(|_, limit| limit.strong_count() > 0);
            match inflight.get(&principal).and_then(Weak::upgrade) {
                Some(limit) => limit,
                None => {
                    let limit = Arc::new(tokio::sync::Semaphore::new(4));
                    inflight.insert(principal, Arc::downgrade(&limit));
                    limit
                }
            }
        };
        limit
            .try_acquire_owned()
            .map(Some)
            .map_err(|_| Outcome::Overloaded.into())
    }
    /// Recheck the exact credential after waits, including before dispatch and release.
    pub(crate) async fn require_grant(
        &self,
        auth: &Authenticated,
        gift: rtk_sdk::SecretGift,
    ) -> Result<()> {
        let token = Zeroizing::new(auth.token.to_bytes());
        let key = credential_key(&token);
        let private = self.private.clone();
        let clock = self.endpoint.clock();
        let (principal, space) = (auth.registration.principal, auth.registration.space);
        self.compute
            .submit(move || {
                private.with_txn(|tx| {
                    // A gift names the space it was made in, or an alias where it was carried in.
                    // Registration checked that it is held in the delegate's own.
                    let current = active_record(tx, &key, clock.now())?.registration;
                    if current.principal != principal
                        || current.space != space
                        || !current.gifts.contains(&gift)
                    {
                        return Err(StoreError::Refused(Outcome::NotFound));
                    }
                    Ok(())
                })
            })?
            .await??;
        // A file-provisioned credential may have an earlier caveat than its registration.
        let delegated = self
            .endpoint
            .delegate(auth.context(RequestId::from_bytes([0; 16]))?);
        for thread in &auth.registration.threads {
            for op in [rtk_sdk::GATEWAY_READ, "send", "claim", "secret.use"] {
                if delegated
                    .authorize(OperationRequest {
                        space: Some(space),
                        thread: Some(*thread),
                        ..OperationRequest::new(op, Vec::new())
                    })
                    .await
                    .is_ok()
                {
                    return Ok(());
                }
            }
        }
        Err(Outcome::PolicyDenied.into())
    }

    pub async fn authenticate(
        &self,
        method: http::Method,
        uri: http::Uri,
        headers: http::HeaderMap,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<Authenticated> {
        let raw = parse_authorization(&headers)?;
        let key = credential_key(&raw);
        let private = self.private.clone();
        let clock = self.endpoint.clock();
        let result = self
            .compute
            .submit(move || {
                private.with_txn(|tx| {
                    let now = clock.now();
                    let record = active_record(tx, &key, now)?;
                    if let Some(key) = record.registration.signature_key {
                        let nonce_key = [
                            b"nonce/".as_slice(),
                            record.registration.principal.as_bytes(),
                        ]
                        .concat();
                        let snapshot: Option<Vec<u8>> = get(tx, &nonce_key)?;
                        let mut cache = match snapshot {
                            Some(s) => http_signatures::ReplayCache::restore(&s, 4096, now),
                            None => http_signatures::ReplayCache::new(4096),
                        }
                        .map_err(|e| StoreError::Refused(e.outcome()))?;
                        let public = Ed25519VerifyingKey::from_bytes(&key)
                            .map_err(|e| StoreError::Refused(e.outcome()))?;
                        http_signatures::verify(
                            &http_signatures::Request {
                                method: &method,
                                uri: &uri,
                                headers: &headers,
                                body: &body,
                            },
                            &record.registration.principal.to_string(),
                            public,
                            http_signatures::Policy::default(),
                            &mut cache,
                            now,
                        )
                        .map_err(|e| StoreError::Refused(e.outcome()))?;
                        put(
                            tx,
                            &nonce_key,
                            &cache
                                .snapshot()
                                .map_err(|e| StoreError::Refused(e.outcome()))?,
                        )?;
                    }
                    Ok(record.registration)
                })
            })?
            .await??;
        let token =
            CapabilityToken::from_bytes(raw.to_vec()).map_err(|e| Error::from(e.outcome()))?;
        Ok(Authenticated {
            registration: result,
            token,
            _permit: None,
            scopes: None,
        })
    }
}
pub fn parse_authorization(headers: &http::HeaderMap) -> Result<Zeroizing<Vec<u8>>> {
    if headers.get_all(http::header::AUTHORIZATION).iter().count() != 1 {
        return Err(Outcome::PolicyDenied.into());
    }
    let value = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .ok_or(Outcome::PolicyDenied)?;
    let (scheme, value) = value.split_once(' ').ok_or(Outcome::PolicyDenied)?;
    if !scheme.eq_ignore_ascii_case("bearer") || value.is_empty() {
        return Err(Outcome::PolicyDenied.into());
    }
    if value.len() > rtk_sdk::services::policy::MAX_TOKEN_BYTES * 2 {
        return Err(Outcome::Malformed.into());
    }
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(value.as_bytes())
        .map_err(|_| Error::from(Outcome::PolicyDenied))?;
    if bytes.is_empty() || bytes.len() > rtk_sdk::services::policy::MAX_TOKEN_BYTES {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(Zeroizing::new(bytes))
}

impl AuthStore {
    /// Permanently revoke this principal's registrations and queued delegated operations.
    /// Returns the latest of them, if it had any.
    pub async fn revoke(&self, principal: PrincipalId) -> Result<Option<DelegateRegistration>> {
        let _transition = self.transitions.lock().await;
        self.endpoint.set_delegate_revoked(principal, true).await?;
        let ended = self
            .end(move |registration| registration.principal == principal)
            .await?;
        self.offer_requests().await?;
        Ok(ended)
    }

    /// End every registration for `space`, which this gateway no longer serves. The same
    /// principals go on in the other spaces they were given credentials for.
    pub(crate) async fn end_space(&self, space: SpaceId) -> Result<()> {
        let _transition = self.transitions.lock().await;
        self.end(move |registration| registration.space == space)
            .await?;
        self.offer_requests().await
    }

    /// Mark the registrations that `ended` names revoked for good; returns the one of them that
    /// would have lasted longest.
    async fn end(
        &self,
        ended: impl Fn(&DelegateRegistration) -> bool + Send + 'static,
    ) -> Result<Option<DelegateRegistration>> {
        let private = self.private.clone();
        let now = self.endpoint.now();
        Ok(self
            .compute
            .submit(move || {
                private.with_txn(|tx| {
                    let records = {
                        let mut statement = tx
                            .prepare("SELECT key,value FROM endpoint_kv WHERE key>=?1 AND key<?2")
                            .map_err(store_error)?;
                        let rows = statement
                            .query_map(
                                rusqlite::params![b"delegate/".as_slice(), b"delegate0".as_slice()],
                                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
                            )
                            .map_err(store_error)?;
                        rows.collect::<std::result::Result<Vec<_>, _>>()
                            .map_err(store_error)?
                    };
                    let mut latest: Option<DelegateRegistration> = None;
                    for (key, bytes) in records {
                        let mut record = decode_record(&bytes)?;
                        if ended(&record.registration) {
                            forget_cursors(
                                tx,
                                record.registration.principal,
                                record.registration.space,
                            )?;
                            record.revoked = true;
                            record.operator_revoked = true;
                            record.revoked_at = Some(now);
                            put(tx, &key, &record)?;
                            if latest
                                .as_ref()
                                .is_none_or(|held| held.expires < record.registration.expires)
                            {
                                latest = Some(record.registration);
                            }
                        }
                    }
                    Ok(latest)
                })
            })?
            .await??)
    }

    pub async fn registrations(&self) -> Result<Vec<DelegateRegistration>> {
        self.registered(true).await
    }

    /// Orphan cleanup must retire even a temporarily unlisted assistant.
    pub(crate) async fn registered(&self, listed_only: bool) -> Result<Vec<DelegateRegistration>> {
        let private = self.private.clone();
        let now = self.endpoint.now();
        Ok(self
            .compute
            .submit(move || {
                private.with_txn(|tx| {
                    sweep_records(tx, now)?;
                    let mut statement = tx
                        .prepare(
                            "SELECT value FROM endpoint_kv WHERE key>=?1 AND key<?2 ORDER BY key",
                        )
                        .map_err(store_error)?;
                    let rows = statement
                        .query_map(
                            rusqlite::params![b"delegate/".as_slice(), b"delegate0".as_slice()],
                            |r| r.get::<_, Vec<u8>>(0),
                        )
                        .map_err(store_error)?;
                    let mut result = Vec::new();
                    for bytes in rows {
                        let record = decode_record(&bytes.map_err(store_error)?)?;
                        if !record.revoked && (!listed_only || record.listed(tx, now)?) {
                            result.push(record.registration);
                        }
                    }
                    Ok(result)
                })
            })?
            .await??)
    }
}

impl AuthStore {
    /// A bearer in a URL proves possession but violates the R1 contract. Recognize only a
    /// credential this gateway actually issued; never log, echo or persist the supplied URL.
    pub async fn reject_url_credentials(&self, uri: &http::Uri) -> Result<bool> {
        if uri.to_string().len() > 2048 {
            return Err(Outcome::Malformed.into());
        }
        let parsed = url::Url::parse(&format!("https://gateway.invalid{uri}"))
            .map_err(|_| Error::from(Outcome::Malformed))?;
        let mut candidates = Vec::new();
        for (_, value) in parsed.query_pairs() {
            candidates.push(Zeroizing::new(value.into_owned()));
        }
        for value in parsed.path_segments().into_iter().flatten() {
            // Path segments retain percent escapes; use the URL crate's adopted decoder.
            let encoded = Zeroizing::new(format!("credential={value}"));
            if let Some((_, decoded)) = url::form_urlencoded::parse(encoded.as_bytes()).next() {
                candidates.push(Zeroizing::new(decoded.into_owned()));
            }
        }
        let private = self.private.clone();
        let principals = self
            .compute
            .submit(move || {
                private.with_txn(|tx| {
                    let mut principals = std::collections::BTreeSet::new();
                    for candidate in candidates {
                        let value = candidate.strip_prefix("Bearer ").unwrap_or(&candidate);
                        if let Ok(bytes) = data_encoding::BASE64URL_NOPAD.decode(value.as_bytes()) {
                            let bytes = Zeroizing::new(bytes);
                            if let Some(record) = get_record(tx, &credential_key(&bytes))?
                                && record.registration.signature_key.is_none()
                            {
                                principals.insert(record.registration.principal);
                            }
                        }
                    }
                    Ok(principals)
                })
            })?
            .await??;
        let found = !principals.is_empty();
        for principal in principals {
            let mut id = [0; 16];
            rtk_sdk::services::crypto::rand_core::RngCore::fill_bytes(
                &mut rtk_sdk::services::crypto::OsRng,
                &mut id,
            );
            self.contract_violation(principal, RequestId::from_bytes(id), "credential-in-url")
                .await?;
        }
        Ok(found)
    }
}
