//! Endpoint-local state over `rtk-store`'s [`EndpointStore`] (§5.1).
//!
//! Every read/decide/write sequence runs in one `BEGIN IMMEDIATE` transaction, and OpenMLS
//! state lives in the same database through [`MlsKv`] over that transaction, so MLS state
//! commits atomically with the outbox and history writes it belongs to and rolls back with them.
//! After a rollback nothing in memory survives: `rtk-mls` reloads its group from storage on
//! every call (docs/notes/openmls.md, reload rule).
//!
//! Records are RCE-encoded under a `kind` and an ordered binary key; payloads that carry key
//! material or plaintext (bodies, seeds) sit in a separate column read into zeroizing buffers.
//! The database is private (`0600`), deletes are secure (`secure_delete=ON`) and the WAL is
//! truncated after every commit, so burned plaintext does not linger.

use rtk_codec::Limits;
use rtk_mls::{KvError, MlsKv};
use rtk_store::{EndpointStore, StoreError, layout::Schema};
use rtk_types::{Outcome, Seq, SpaceId};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use zeroize::Zeroizing;

use crate::error::{Result, SdkError};

// The first released layout includes the adjacent files. Development revisions
// used a different namespace and are never treated as release numbers.
const ENDPOINT_STEPS: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS request_origins ON sdk_records(substr(key,17)) WHERE kind='request'",
];
const ENDPOINT_LAYOUT: i32 = 1 + ENDPOINT_STEPS.len() as i32;
pub(crate) const RECORD_VERSION_KEY: &[u8] = b"sdk-record-version";
pub(crate) const LABEL_INPUT_CACHE: &str = "label-input-cache";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mls_kv(k BLOB PRIMARY KEY NOT NULL, v BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sdk_records(
    kind TEXT NOT NULL,
    key BLOB NOT NULL,
    value BLOB NOT NULL,
    secret BLOB,
    PRIMARY KEY(kind, key)
) WITHOUT ROWID;
";

/// Decoding limits for the endpoint's own records: large, but bounded.
const STORED: Limits = Limits {
    max_size: 256 * 1024 * 1024,
    max_depth: 64,
    max_seq_len: 1 << 20,
};

/// Record kinds. Each names one collection in `sdk_records`.
pub(crate) mod kind {
    pub const SINGLETON: &str = "singleton";
    pub const PEER: &str = "peer";
    pub const DEVICE_PRINCIPAL: &str = "device-principal-cache";
    pub const ADMISSION: &str = "admission";
    pub const ADMISSION_DATA: &str = "admission-data";
    pub const SPACE: &str = "space";
    pub const THREAD: &str = "thread";
    pub const JOIN: &str = "join";
    pub const JOIN_REQUEST: &str = "join-request";
    pub const AIRLOCK: &str = "airlock";
    pub const DIRECT_PROPOSAL: &str = "direct-proposal";
    pub const THREAD_ORIGIN: &str = "thread-origin";
    pub const THREAD_TITLE_SOURCE: &str = "thread-title-source";
    pub const THREAD_TITLE_INDEX: &str = "thread-title-index";
    pub const ANDON: &str = "andon";
    pub const WELCOME: &str = "welcome";
    pub const MESSAGE: &str = "message";
    pub const AHEAD: &str = "ahead";
    pub const OUTBOX: &str = "outbox";
    pub const OUTBOX_ID: &str = "outbox-id";
    pub const INBOX: &str = "inbox";
    pub const COPY: &str = "copy";
    pub const CLAIM: &str = "claim";
    pub const RECEIPT_OUT: &str = "receipt-out";
    pub const DENIAL: &str = "denial";
    pub const BURN: &str = "burn";
    pub const BURN_FEED: &str = "burn-feed";
    pub const REQUEST: &str = "request";
    pub const EFFECT_KEY: &str = "effect-key";
    pub const ATTEMPT: &str = "attempt";
    pub const ATTEMPT_COPY: &str = "attempt-copy";
    pub const OUTCOME_DETAILS: &str = "outcome-details";
    pub const REGISTER: &str = "register";
    pub const APPROVAL: &str = "approval";
    pub const REACTION: &str = "reaction";
    pub const LOCATOR_KEY: &str = "locator-key";
    pub const LOCATOR_CURRENT: &str = "locator-current";
    pub const AUTO_REPLY: &str = "auto-reply";
    pub const IMPORT_PROGRESS: &str = "import-progress";
    pub const DENIAL_OUT: &str = "denial-out";
    pub const NOTICE: &str = "notice";
    /// Messages whose alarm or cancellation this endpoint applied when they were sequenced, by
    /// `space ‖ seq`: rights that change later do not change what one did.
    pub const TOOK_EFFECT: &str = "took-effect";
    pub const REMINDER: &str = "reminder";
    pub const EQUIVOCATION: &str = "equivocation";
    pub const PROPOSAL: &str = "proposal";
    /// This principal's identity journal entries with their sequencer receipts, by
    /// `principal ‖ position`.
    pub const IDENTITY_JOURNAL: &str = "identity-journal";
    /// Other principals' identity events received as broadcast notices or read from their
    /// journals, by `principal ‖ position`.
    pub const IDENTITY_NOTICE: &str = "identity-notice";
    /// Statements whose local effect was applied, by digest, with the refusal if it failed.
    pub const IDENTITY_EFFECT: &str = "identity-effect";
    /// The spaces each of this principal's identity events reached from this device, by
    /// `principal ‖ position ‖ space`.
    pub const IDENTITY_DELIVERED: &str = "identity-delivered";
    /// Changes this device made to its principal's device set, waiting to be journaled, in
    /// order.
    pub const DEVICE_SET_PENDING: &str = "device-set-pending";
    /// How far this endpoint has read other principals' identity journals, as their org's
    /// identity authority or as a member of their spaces, by principal.
    pub const AUTHORITY_CURSOR: &str = "authority-cursor";
    /// Live pinned org roots, by org.
    pub const ORG_ROOT: &str = "org-root";
    /// The partner orgs of the installed list, by org (§18.1).
    pub const PARTNER_ORG: &str = "partner-org";
    /// Installed external-key role bindings, by binding ID.
    pub const BINDING: &str = "binding";
    /// The installed external-key role bindings of other principals this endpoint is the org
    /// identity authority of, by `principal ‖ binding ID`.
    pub const PEER_BINDING: &str = "peer-binding";
    /// Attestation evidence awaiting its `RoleBinding` statement, by statement digest.
    pub const BINDING_EVIDENCE: &str = "binding-evidence";
    /// Consent manifests replaced by controller statements, by replacement time.
    pub const CONSENT_HISTORY: &str = "consent-history";
    /// Suspect statements whose consent effect was reverted, by digest.
    pub const SUSPECT_REVERTED: &str = "suspect-reverted";
    /// Link invitations this device issued and has not completed, by invitation digest.
    pub const LINK_INVITATION: &str = "link-invitation";
    /// Link invitations this device answered with an offer, by invitation digest.
    pub const LINK_ANSWERED: &str = "link-answered";
    /// Completed link approvals, by the digest of the offer they answer.
    pub const LINK_APPROVAL: &str = "link-approval";
    /// Enrollment tickets this device issued, by ticket ID.
    pub const ENROLLMENT_TICKET: &str = "enrollment-ticket";
    /// Redeemed tickets: the digest of the claim that redeemed each and its approval.
    pub const TICKET_REDEEMED: &str = "ticket-redeemed";
    /// Enrollment tickets that re-issue a principal, by ticket ID: the principal and the
    /// re-issuance its identity authority announced for it.
    pub const REISSUE_TICKET: &str = "reissue-ticket";
    /// Sealed grant awaiting redemption, indexed by the principal being replaced.
    pub const PENDING_REISSUE: &str = "pending-reissue";
    /// Principals already used in the complete key log when this authority resumed.
    pub const LOGGED_AT_RESTORE: &str = "logged-at-restore";
    /// Ticket presentations this device made and has not installed, by presentation digest.
    pub const TICKET_PRESENTED: &str = "ticket-presented";
    /// Certificates a recovery signer issued for this device, by principal, not yet installed.
    pub const RECOVERY_REQUESTED: &str = "recovery-requested";
    /// Recovery codes released to a native client, sealed to its key, by proposal.
    pub const RECOVERY_HANDOFF: &str = "recovery-handoff";
    /// Confirmed identity decisions whose sequencer steps have not completed, by proposal.
    pub const IDENTITY_AUTHORIZED: &str = "identity-authorized";
    /// Capability-token identifiers this endpoint revoked in a space, with the time from which no token
    /// they name can be live, until the revocation is sequenced.
    pub const GRANT_REVOKED: &str = "grant-revoked-until";
    /// The same for each revocation read in the log of a space, by space, position and identifier.
    pub const GRANT_REVOKED_AT: &str = "grant-revoked-at";
    pub const CEREMONY_EVIDENCE: &str = "ceremony-evidence";
    pub const APPROVAL_CONSUMED: &str = "approval-consumed";
    pub const APPROVAL_REVOKED: &str = "approval-revoked";
    /// Decisions members asked the space's approvers for, by space and request.
    pub const APPROVAL_ASK: &str = "approval-ask";
    /// What this endpoint's owner calls the principals they know, by principal.
    pub const CONTACT_ALIAS: &str = "contact-alias";
    pub const RECONCILIATION: &str = "reconciliation";
    pub const CONTRADICTION: &str = "contradiction";
    pub const REGISTER_INDEX: &str = "register-index";
    pub const SEQ_GENERATION: &str = "seq-generation";
    pub const SENDER_CHAIN: &str = "sender-chain";
    pub const CHAIN_EVIDENCE: &str = "chain-evidence";
    pub const DENIAL_SENT: &str = "denial-sent";
    pub const THREAD_SUBSCRIPTION: &str = "thread-subscription";
    pub const REPLIED_TO: &str = "replied-to";
    /// The latest reply by another member to each message of this principal.
    pub const ANSWERED: &str = "answered";
    pub const CO_DEVICES: &str = "co-devices";
    pub const MENTION_RESULT: &str = "mention-result";
    pub const SUBSCRIPTION_OFFER: &str = "subscription-offer";
    pub const QUOTE: &str = "quote";
    pub const REDACTION: &str = "redaction";
    /// The inbox entries still pending, by `space ‖ seq`.
    pub const INBOX_PENDING: &str = "inbox-pending";
    /// The outbox entries not yet accepted or failed, by `space ‖ order`.
    pub const OUTBOX_OPEN: &str = "outbox-open";
    /// Pending structured quotes, by target followed by outbox ID.
    pub const OUTBOX_QUOTE: &str = "outbox-quote";
    pub const OUTBOX_REDACTED: &str = "outbox-redacted";
}

/// The least key above every key that starts with `prefix`; none when no such key exists (an
/// empty or all-`0xff` prefix), so a prefix is read as a key range through the primary key.
pub(crate) fn upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.pop() {
        if last < u8::MAX {
            upper.push(last + 1);
            return Some(upper);
        }
    }
    None
}

/// `space ‖ seq` as an order-preserving key.
pub(crate) fn seq_key(space: SpaceId, seq: Seq) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(&seq.0.to_be_bytes());
    key
}

pub(crate) fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(value)?)
}

pub(crate) fn decode<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    Ok(from_store(bytes)?)
}

/// Work that a test bounds (§15.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    /// A record of this type was read from a store.
    Decoded(&'static str),
    /// A member's egress declaration was verified.
    Verified,
    /// The inputs of a space's label were put together anew.
    Assessed,
}

static WATCH: OnceLock<fn(Work)> = OnceLock::new();

/// For a test that bounds work: `watch` hears of all of it in this process. Nothing of it is logged.
pub fn watch_work(watch: fn(Work)) {
    let _ = WATCH.set(watch);
}

pub(crate) fn worked(work: Work) {
    if let Some(watch) = WATCH.get() {
        watch(work);
    }
}

fn from_store<T: Serialize + DeserializeOwned>(
    bytes: &[u8],
) -> std::result::Result<T, rtk_codec::Error> {
    worked(Work::Decoded(std::any::type_name::<T>()));
    rtk_codec::from_slice_with_limits(bytes, STORED)
}

/// A record this endpoint stored that does not decode. The endpoint wrote the bytes itself, so
/// this is a fault of its own storage (corrupt, or written by an incompatible version) and never
/// a verdict about a message; a retry reads the same bytes. It is a [`StoreError`], which the
/// receive path treats as the endpoint's own fault, where a [`SdkError::Codec`] from decoding
/// wire input is an item refusal.
pub(crate) fn undecodable(what: &str) -> SdkError {
    SdkError::Store(StoreError::Invalid(format!(
        "stored {what} does not decode"
    )))
}

/// A record this endpoint kept that its storage no longer returns, with nothing recorded to say
/// it was removed on purpose. Like [`undecodable`], a fault of its own storage and no verdict
/// about a message.
pub(crate) fn missing(what: &str) -> SdkError {
    SdkError::Store(StoreError::Invalid(format!("stored {what} is missing")))
}

/// A record this endpoint kept that no longer passes the check it passed when the endpoint stored
/// it (a commitment, a length, a key that must match another). Like [`undecodable`], a fault of
/// its own storage and no verdict about a message or an authority: nothing received from another
/// party is wrong, and a retry reads the same bytes.
pub(crate) fn corrupt(what: &str) -> SdkError {
    SdkError::Store(StoreError::Invalid(format!(
        "stored {what} fails its integrity check"
    )))
}

/// A record of this endpoint's own that the step in hand relies on, read back: `found`, or why it
/// is not there. Storage that does not return what this endpoint kept has failed ([`missing`]),
/// and says nothing about the message or the authority the step is deciding on. Only a record
/// the endpoint made of removing it on purpose, which `erased` looks for, makes the absence the
/// burn that [`Outcome::TargetBurned`] reports.
///
/// Every read of this endpoint's own persisted state that a step needs goes through this (or
/// through [`Tx::require`], where nothing can have been erased), and not through `ok_or` with an
/// outcome: an outcome built here would be recorded as the verdict it names, and be kept by the
/// request or message it was reached for after the storage reads again.
pub(crate) fn kept<T>(
    found: Option<T>,
    what: &str,
    erased: impl FnOnce() -> Result<bool>,
) -> Result<T> {
    match found {
        Some(value) => Ok(value),
        None if erased()? => Err(SdkError::Outcome(Outcome::TargetBurned)),
        None => Err(missing(what)),
    }
}

/// The `N` bytes of a stored key or seed: a length it was not stored with is a fault of this
/// endpoint's own storage ([`undecodable`]).
pub(crate) fn exact<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| undecodable(what))
}

/// Decode the stored record of `kind`.
pub(crate) fn stored<T: Serialize + DeserializeOwned>(kind: &str, bytes: &[u8]) -> Result<T> {
    from_store(bytes)
        .map_err(|error| StoreError::unreadable(&format!("{kind} record"), &error).into())
}

/// The body of a message this endpoint keeps, in its history or its outbox. It decoded when the
/// endpoint composed it or opened it, so bytes that no longer decode are a fault of the
/// endpoint's own storage ([`undecodable`]), never a verdict about the message.
pub(crate) fn stored_body(plaintext: &[u8]) -> Result<rtk_proto::SealedBody> {
    rtk_proto::SealedBody::from_plaintext(plaintext).map_err(|error| {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Storage,
            "a stored message body could not be decoded",
            invalid_option_tag = matches!(
                error,
                rtk_proto::ProtoError::Codec(rtk_codec::Error::InvalidOptionTag(_))
            )
        );
        undecodable("message body")
    })
}

/// The endpoint database.
#[derive(Clone)]
pub(crate) struct Db {
    store: EndpointStore,
    gate: Arc<Mutex<()>>,
}

// Only a new, empty store may acquire the current marker (§4.2, §22.8).
fn layout(db: &rusqlite::Connection) -> Result<Option<i32>> {
    if !db.table_exists(None, "sdk_records")? {
        return Ok(None);
    }
    let marker: Option<Vec<u8>> = db
        .query_row(
            "SELECT value FROM sdk_records WHERE kind=?1 AND key=?2",
            params![kind::SINGLETON, RECORD_VERSION_KEY],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(bytes) = marker {
        let version = stored::<u32>(kind::SINGLETON, &bytes)?;
        if matches!(version, 0 | 0x5254_4b01..=0x5254_4b05) {
            return Err(SdkError::IncompatibleInstallation);
        }
        return Ok(Some(
            Schema::Endpoint.validate(i64::from(version), ENDPOINT_LAYOUT)?,
        ));
    } else if !db.query_row("SELECT EXISTS(SELECT 1 FROM sdk_records)", [], |row| {
        row.get::<_, bool>(0)
    })? {
        return Ok(None);
    }
    Err(SdkError::IncompatibleInstallation)
}

impl crate::Endpoint {
    /// Check an existing endpoint before starting services or changing adjacent files.
    /// Opening the endpoint checks again in the initialization transaction.
    pub fn check_layout(path: &std::path::Path) -> Result<()> {
        let db = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        // An interrupted first setup can leave a database without SDK tables.
        layout(&db)?;
        Ok(())
    }
}

impl Db {
    pub(crate) fn new(store: EndpointStore, device_key: [u8; 32]) -> Result<Self> {
        let db = Db {
            store,
            gate: device_gate(device_key),
        };
        let migration = db.txn(|tx| {
            let version = layout(tx.raw())?;
            tx.raw().execute_batch(SCHEMA)?;
            if version.is_none() {
                tx.put(kind::SINGLETON, RECORD_VERSION_KEY, &1_u32)?;
            }
            let migration = Schema::Endpoint.start(version.unwrap_or(1), ENDPOINT_LAYOUT);
            for to in migration.steps() {
                tx.raw().execute_batch(ENDPOINT_STEPS[(to - 2) as usize])?;
                tx.put(kind::SINGLETON, RECORD_VERSION_KEY, &(to as u32))?;
                if layout(tx.raw())? != Some(to) {
                    return Err(SdkError::IncompatibleInstallation);
                }
                migration.step(to);
            }
            // Derived label inputs are disposable across builds; never migrate a cache layout.
            tx.delete_prefix(LABEL_INPUT_CACHE, &[])?;
            tx.delete_prefix(kind::DEVICE_PRINCIPAL, &[])?;
            Ok(migration)
        })?;
        migration.committed();
        Ok(db)
    }

    /// Run `apply` in one immediate transaction. A closure error rolls everything back, MLS
    /// state included. A storage `outcome-unknown` may have committed; checkpoint-pending proves
    /// it did. Callers reload durable state and retry only through their idempotency contract.
    pub(crate) fn txn<T>(&self, apply: impl FnOnce(&Tx<'_>) -> Result<T>) -> Result<T> {
        self.transaction(None, apply)
    }

    pub(crate) fn transaction<T>(
        &self,
        preview: Option<crate::endpoint::Preview>,
        apply: impl FnOnce(&Tx<'_>) -> Result<T>,
    ) -> Result<T> {
        // EndpointStore truncates the WAL after committing. SQLite serializes writes but
        // not that post-commit checkpoint against another independently opened handle.
        let _gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let mut failure = None;
        let run = |tx: &Transaction<'_>| {
            let lookup = record_lookup(tx);
            match apply(&Tx {
                tx,
                lookup: &lookup,
                looking: preview.is_some(),
                replay_checks: Default::default(),
            }) {
                Ok(value) => Ok(value),
                Err(error) => {
                    failure = Some(error);
                    Err(StoreError::Invalid("transaction rolled back".into()))
                }
            }
        };
        let result = if matches!(preview, Some(crate::endpoint::Preview::Evidence)) {
            self.store.simulate(run)
        } else if preview.is_some() {
            self.store.inspect(run)
        } else {
            self.store.with_txn(run)
        };
        match (result, failure) {
            (Ok(value), _) => Ok(value),
            (Err(_), Some(error)) => Err(error),
            (Err(error), None) => Err(error.into()),
        }
    }
}

/// One live endpoint transaction.
pub(crate) struct Tx<'a> {
    tx: &'a Transaction<'a>,
    lookup: &'a RecordLookup<'a>,
    /// This one only looks (§21.5): nothing may be saved in it, a cache included.
    pub(crate) looking: bool,
    /// Requests whose replay inputs may have ended in this transaction.
    pub(crate) replay_checks: std::cell::RefCell<std::collections::BTreeSet<Vec<u8>>>,
}

type RecordLookup<'a> = dyn Fn(&str, &[u8]) -> rusqlite::Result<Option<Vec<u8>>> + 'a;

// Keep the prepared statement inside its transaction. Prepare lazily because
// setup creates the table inside the first transaction. Never cache row data.
fn record_lookup(
    tx: &Transaction<'_>,
) -> impl Fn(&str, &[u8]) -> rusqlite::Result<Option<Vec<u8>>> {
    let cached = std::cell::Cell::new(None);
    move |kind, key| {
        let mut statement = match cached.take() {
            Some(statement) => statement,
            None => tx.prepare("SELECT value FROM sdk_records WHERE kind=?1 AND key=?2")?,
        };
        let value = statement
            .query_row(params![kind, key], |row| row.get(0))
            .optional()?;
        statement.clear_bindings();
        cached.set(Some(statement));
        Ok(value)
    }
}

impl Tx<'_> {
    pub(crate) fn raw(&self) -> &Transaction<'_> {
        self.tx
    }

    /// The record of `kind` under `key`.
    pub(crate) fn get<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        key: &[u8],
    ) -> Result<Option<T>> {
        let value = (self.lookup)(kind, key)?;
        value.map(|bytes| stored(kind, &bytes)).transpose()
    }

    /// The record of `kind` under `key` that a step of this endpoint relies on, where nothing it
    /// recorded can have removed it: see [`kept`].
    pub(crate) fn require<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        key: &[u8],
        what: &str,
    ) -> Result<T> {
        self.get(kind, key)?.ok_or_else(|| missing(what))
    }

    /// The secret column of the record of `kind` under `key`.
    pub(crate) fn get_secret(&self, kind: &str, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let value: Option<Option<Vec<u8>>> = self
            .tx
            .query_row(
                "SELECT secret FROM sdk_records WHERE kind=?1 AND key=?2",
                params![kind, key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value.flatten().map(Zeroizing::new))
    }

    /// Store `value` under `key`, keeping any secret column already there.
    pub(crate) fn put<T: Serialize + ?Sized>(
        &self,
        kind: &str,
        key: &[u8],
        value: &T,
    ) -> Result<()> {
        let bytes = encode(value)?;
        self.invalidate_derived_inputs(kind, key, Some(&bytes))?;
        self.tx.execute(
            "INSERT INTO sdk_records(kind,key,value,secret) VALUES (?1,?2,?3,NULL)
             ON CONFLICT(kind,key) DO UPDATE SET value=excluded.value",
            params![kind, key, bytes],
        )?;
        Ok(())
    }

    /// Store `value` and its secret column together.
    pub(crate) fn put_with_secret<T: Serialize + ?Sized>(
        &self,
        kind: &str,
        key: &[u8],
        value: &T,
        secret: Option<&[u8]>,
    ) -> Result<()> {
        let bytes = encode(value)?;
        self.invalidate_derived_inputs(kind, key, Some(&bytes))?;
        self.tx.execute(
            "INSERT INTO sdk_records(kind,key,value,secret) VALUES (?1,?2,?3,?4)
             ON CONFLICT(kind,key) DO UPDATE SET value=excluded.value, secret=excluded.secret",
            params![kind, key, bytes, secret],
        )?;
        Ok(())
    }

    /// Delete the secret column only (a burn keeps the metadata row).
    pub(crate) fn clear_secret(&self, kind: &str, key: &[u8]) -> Result<()> {
        self.tx.execute(
            "UPDATE sdk_records SET secret=NULL WHERE kind=?1 AND key=?2",
            params![kind, key],
        )?;
        Ok(())
    }

    /// Whether a record exists.
    pub(crate) fn exists(&self, kind: &str, key: &[u8]) -> Result<bool> {
        Ok(self
            .tx
            .query_row(
                "SELECT 1 FROM sdk_records WHERE kind=?1 AND key=?2",
                params![kind, key],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Whether any record of `kind` has a key that starts with `prefix`.
    pub(crate) fn any_with_prefix(&self, kind: &str, prefix: &[u8]) -> Result<bool> {
        let first: Option<Vec<u8>> = self
            .tx
            .query_row(
                "SELECT key FROM sdk_records WHERE kind=?1 AND key>=?2 ORDER BY key LIMIT 1",
                params![kind, prefix],
                |row| row.get(0),
            )
            .optional()?;
        Ok(first.is_some_and(|key| key.starts_with(prefix)))
    }

    pub(crate) fn delete(&self, kind: &str, key: &[u8]) -> Result<()> {
        self.invalidate_derived_inputs(kind, key, None)?;
        self.tx.execute(
            "DELETE FROM sdk_records WHERE kind=?1 AND key=?2",
            params![kind, key],
        )?;
        Ok(())
    }

    /// Delete every record of `kind` whose key starts with `prefix`.
    pub(crate) fn delete_prefix(&self, kind: &str, prefix: &[u8]) -> Result<()> {
        self.invalidate_derived_inputs(kind, prefix, None)?;
        match upper_bound(prefix) {
            Some(upper) => self.tx.execute(
                "DELETE FROM sdk_records WHERE kind=?1 AND key>=?2 AND key<?3",
                params![kind, prefix, upper],
            )?,
            None => self.tx.execute(
                "DELETE FROM sdk_records WHERE kind=?1 AND key>=?2",
                params![kind, prefix],
            )?,
        };
        Ok(())
    }

    /// PRD §3.5/§7.5: invalidate derived inputs in the same transaction as their evidence.
    /// Policy generation and roster epoch are checked by the cache reader. Evidence changes
    /// are rare, so invalidating all spaces avoids a second index of cross-space dependencies.
    fn invalidate_derived_inputs(
        &self,
        kind: &str,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<()> {
        if kind == kind::PEER {
            self.tx.execute(
                "DELETE FROM sdk_records WHERE kind=?1 AND NOT EXISTS(
                    SELECT 1 FROM sdk_records WHERE kind=?2 AND key=?3 AND value=?4)",
                params![kind::DEVICE_PRINCIPAL, kind, key, value],
            )?;
        }
        let relevant = matches!(
            kind,
            kind::PEER
                | kind::IDENTITY_JOURNAL
                | kind::IDENTITY_EFFECT
                | "member-posture"
                | "egress-sequenced"
                | "egress-org-attestation"
                | "gateway-inventory"
                | "label-admission"
                | "label-member-host-parties"
                | "label-current-devices"
                | kind::PARTNER_ORG
                | crate::operator_labels::HOME_ORIGIN
                | crate::transparency::OPERATORS
                | crate::operator_labels::FORWARDERS
                | "label-operator-signer"
                | "label-operator-effects"
                | "label-operator-parties"
                | "standing-plaintext-path"
                | "label-member-embedded"
                | "label-successor-origin"
                | crate::sequencer::ELSEWHERE
                | crate::succession::MOVES
                | crate::succession::fresh::ACTIVE
        ) || (kind == kind::SINGLETON
            && matches!(key, b"identity" | b"marks" | b"ceremony-client-release"));
        if relevant {
            self.tx.execute(
                "DELETE FROM sdk_records WHERE kind=?1 AND NOT EXISTS(
                    SELECT 1 FROM sdk_records WHERE kind=?2 AND key=?3 AND value=?4)",
                params![LABEL_INPUT_CACHE, kind, key, value],
            )?;
        }
        Ok(())
    }

    /// Every record of `kind` whose key starts with `prefix`, in key order. For collections
    /// that grow with history, use [`scan_after`](Self::scan_after) with a limit.
    pub(crate) fn scan<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, T)>> {
        self.scan_after(kind, prefix, None, usize::MAX)
    }

    /// Page through jobs independently of whether every payload still decodes.
    pub(crate) fn keys_after(
        &self,
        kind: &str,
        prefix: &[u8],
        after: &[u8],
        limit: usize,
    ) -> Result<Vec<Vec<u8>>> {
        let mut query = self.tx.prepare(
            "SELECT key FROM sdk_records WHERE kind=?1 AND key>?2 ORDER BY key LIMIT ?3",
        )?;
        let rows = query.query_map(
            params![
                kind,
                after.max(prefix),
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            |row| row.get(0),
        )?;
        let mut keys = Vec::new();
        for row in rows {
            let key: Vec<u8> = row?;
            if !key.starts_with(prefix) {
                break;
            }
            keys.push(key);
        }
        Ok(keys)
    }

    /// At most `limit` records of `kind` whose key starts with `prefix` and sorts after
    /// `after`, in key order: a bounded page read as a key range of the primary key.
    pub(crate) fn scan_after<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, T)>> {
        // The lower bound is the prefix, or the key after which the page starts.
        let lower = match after {
            Some(after) if after >= prefix => after,
            _ => prefix,
        };
        let exclusive = after.is_some_and(|after| after >= prefix);
        let upper = upper_bound(prefix);
        let sql = match (exclusive, upper.is_some()) {
            (false, true) => {
                "SELECT key, value FROM sdk_records WHERE kind=?1 AND key>=?2 AND key<?3
                 ORDER BY key LIMIT ?4"
            }
            (true, true) => {
                "SELECT key, value FROM sdk_records WHERE kind=?1 AND key>?2 AND key<?3
                 ORDER BY key LIMIT ?4"
            }
            (false, false) => {
                "SELECT key, value FROM sdk_records WHERE kind=?1 AND key>=?2 AND ?3 IS NULL
                 ORDER BY key LIMIT ?4"
            }
            (true, false) => {
                "SELECT key, value FROM sdk_records WHERE kind=?1 AND key>?2 AND ?3 IS NULL
                 ORDER BY key LIMIT ?4"
            }
        };
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut statement = self.tx.prepare(sql)?;
        let rows = statement.query_map(params![kind, lower, upper, limit], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (key, value) = row?;
            out.push((key, stored(kind, &value)?));
        }
        Ok(out)
    }

    /// The last record of `kind` whose key starts with `prefix`.
    pub(crate) fn last<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        prefix: &[u8],
    ) -> Result<Option<(Vec<u8>, T)>> {
        self.last_before(kind, prefix, upper_bound(prefix).as_deref())
    }

    /// The last record in the half-open key range, with an optional exclusive end.
    pub(crate) fn last_before<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        prefix: &[u8],
        end: Option<&[u8]>,
    ) -> Result<Option<(Vec<u8>, T)>> {
        let row: Option<(Vec<u8>, Vec<u8>)> = match end {
            Some(upper) => self.tx.query_row(
                "SELECT key, value FROM sdk_records WHERE kind=?1 AND key>=?2 AND key<?3
                 ORDER BY key DESC LIMIT 1",
                params![kind, prefix, upper],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ),
            None => self.tx.query_row(
                "SELECT key, value FROM sdk_records WHERE kind=?1 AND key>=?2
                 ORDER BY key DESC LIMIT 1",
                params![kind, prefix],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ),
        }
        .optional()?;
        row.map(|(key, value)| Ok((key, stored(kind, &value)?)))
            .transpose()
    }

    /// Delete every MLS record: a restored endpoint discards its MLS state (§4.6).
    pub(crate) fn discard_mls_state(&self) -> Result<()> {
        self.tx.execute("DELETE FROM mls_kv", [])?;
        Ok(())
    }
}

impl MlsKv for Tx<'_> {
    fn get(&self, key: &[u8]) -> std::result::Result<Option<Vec<u8>>, KvError> {
        self.tx
            .query_row("SELECT v FROM mls_kv WHERE k=?1", [key], |row| row.get(0))
            .optional()
            .map_err(|_| KvError::Unavailable)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> std::result::Result<(), KvError> {
        self.tx
            .execute(
                "INSERT INTO mls_kv(k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                params![key, value],
            )
            .map(|_| ())
            .map_err(|_| KvError::Unavailable)
    }

    fn delete(&self, key: &[u8]) -> std::result::Result<(), KvError> {
        self.tx
            .execute("DELETE FROM mls_kv WHERE k=?1", [key])
            .map(|_| ())
            .map_err(|_| KvError::Unavailable)
    }
}

fn device_gate(key: [u8; 32]) -> Arc<Mutex<()>> {
    type Gates = BTreeMap<[u8; 32], Weak<Mutex<()>>>;
    static GATES: OnceLock<Mutex<Gates>> = OnceLock::new();
    let mut gates = GATES
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    gates.retain(|_, gate| gate.strong_count() != 0);
    if let Some(gate) = gates.get(&key).and_then(Weak::upgrade) {
        return gate;
    }
    let gate = Arc::new(Mutex::new(()));
    gates.insert(key, Arc::downgrade(&gate));
    gate
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receive::{item_error, permanent_fault};
    use rtk_types::{HasOutcome, Outcome};

    #[test]
    fn repeated_reads_follow_writes_and_savepoint_rollback() {
        let db = Db::new(EndpointStore::in_memory().unwrap(), [19; 32]).unwrap();
        db.txn(|tx| {
            let read = |kind, key| tx.get::<u64>(kind, key);
            assert_eq!(read("first", b"a")?, None);
            tx.put("first", b"a", &7_u64)?;
            tx.put("first", b"b", &11_u64)?;
            tx.put("second", b"a", &13_u64)?;
            assert_eq!(read("first", b"a")?, Some(7));
            assert_eq!(read("first", b"b")?, Some(11));
            assert_eq!(read("second", b"a")?, Some(13));
            tx.raw().execute_batch("SAVEPOINT edit")?;
            tx.put("first", b"a", &17_u64)?;
            assert_eq!(read("first", b"a")?, Some(17));
            tx.raw().execute_batch("ROLLBACK TO edit; RELEASE edit")?;
            assert_eq!(read("first", b"a")?, Some(7));
            Ok(())
        })
        .unwrap();
    }

    /// Who runs the server of a space decides who counts as its host (§3.4), so a label computed
    /// before the space moved is not reused after it (§18.4).
    #[test]
    fn a_label_is_computed_anew_once_the_space_has_another_server() {
        let db = Db::new(EndpointStore::in_memory().unwrap(), [23; 32]).unwrap();
        db.txn(|tx| {
            for kind in [
                "label-successor-origin",
                crate::sequencer::ELSEWHERE,
                crate::succession::MOVES,
                crate::succession::fresh::ACTIVE,
            ] {
                tx.put(LABEL_INPUT_CACHE, b"space", &1_u64)?;
                tx.put("unrelated", b"space", &2_u64)?;
                assert!(tx.exists(LABEL_INPUT_CACHE, b"space")?);
                tx.put(kind, b"space", &2_u64)?;
                assert!(!tx.exists(LABEL_INPUT_CACHE, b"space")?, "{kind}");
            }
            Ok(())
        })
        .unwrap();
    }

    /// A record this endpoint stored that does not decode is the endpoint's own fault, whichever
    /// way it is read, and recurs on every read; the same bytes as wire input are the item's.
    #[test]
    fn a_stored_record_that_does_not_decode_is_this_endpoints_fault_and_wire_input_is_not() {
        let db = Db::new(EndpointStore::in_memory().unwrap(), [7; 32]).unwrap();
        db.txn(|tx| {
            tx.raw().execute(
                "INSERT INTO sdk_records(kind,key,value) VALUES (?1, x'01', x'ffff')",
                [kind::ANDON],
            )?;
            let faults = [
                tx.get::<(u64, bool)>(kind::ANDON, &[1]).map(drop),
                tx.scan::<(u64, bool)>(kind::ANDON, &[]).map(drop),
                tx.last::<(u64, bool)>(kind::ANDON, &[]).map(drop),
            ];
            for fault in faults {
                let error = fault.unwrap_err();
                assert!(!item_error(&error), "{error}");
                assert!(permanent_fault(&error));
                assert_eq!(error.outcome(), Outcome::Failed);
            }
            let wire = rtk_codec::from_slice::<(u64, bool)>(&[0xff, 0xff]);
            let error = SdkError::from(wire.unwrap_err());
            assert!(item_error(&error) && !permanent_fault(&error), "{error}");
            // The same holds for the body of a message it keeps; delivered as wire input, that
            // body is the item's.
            let error = stored_body(&[0xff, 0xff]).unwrap_err();
            assert!(!item_error(&error) && permanent_fault(&error), "{error}");
            let error =
                SdkError::from(rtk_proto::SealedBody::from_plaintext(&[0xff, 0xff]).unwrap_err());
            assert!(item_error(&error), "{error}");
            Ok(())
        })
        .unwrap();
    }
}
