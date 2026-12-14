//! Durable metadata-only accountability stream (PRD §9.3; spec 08 §9.3).
use crate::{BrokerError, BrokerResult};
use rtk_proto::{JournalHead, Scope, Signed};
use rtk_retention::audit::{AuditEvent, AuditHead, AuditLog, AuditRecord};
use rtk_store::{EndpointStore, StoreError};
use rtk_types::{Generation, HasOutcome};
use rusqlite::OptionalExtension;

#[derive(Clone)]
pub struct AuditStore {
    db: EndpointStore,
}
fn sql(error: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(error.to_string())
}
impl AuditStore {
    pub fn open(path: impl AsRef<std::path::Path>) -> BrokerResult<Self> {
        let db = EndpointStore::open(path)?;
        db.with_txn(|tx| {
            tx.execute_batch("CREATE TABLE IF NOT EXISTS audit_collection(scope BLOB PRIMARY KEY, authority INTEGER NOT NULL DEFAULT 1, messages INTEGER NOT NULL DEFAULT 1);").map_err(sql)?;
            Ok(())
        })?;
        db.with_txn(|tx| { tx.execute_batch("CREATE TABLE IF NOT EXISTS audit_heads(scope BLOB PRIMARY KEY, value BLOB NOT NULL); CREATE TABLE IF NOT EXISTS audit_records(scope BLOB NOT NULL, position INTEGER NOT NULL, source BLOB UNIQUE NOT NULL, record BLOB NOT NULL, PRIMARY KEY(scope,position));").map_err(sql)?; Ok(()) })?;
        Ok(Self { db })
    }

    pub(crate) fn collection_cursor(&self, scope: Scope, messages: bool) -> BrokerResult<u64> {
        Ok(self.db.with_txn(|tx| {
            let column = if messages { "messages" } else { "authority" };
            let cursor: Option<i64> = tx
                .query_row(
                    &format!("SELECT {column} FROM audit_collection WHERE scope=?1"),
                    [rtk_codec::to_vec(&scope).map_err(sql)?],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?;
            u64::try_from(cursor.unwrap_or(1)).map_err(sql)
        })?)
    }

    pub(crate) fn collected_through(
        &self,
        scope: Scope,
        messages: bool,
        next: u64,
    ) -> BrokerResult<()> {
        self.db.with_txn(|tx| {
            let column = if messages { "messages" } else { "authority" };
            tx.execute(&format!("INSERT INTO audit_collection(scope,{column}) VALUES(?1,?2) ON CONFLICT(scope) DO UPDATE SET {column}=MAX({column},excluded.{column})"),
                rusqlite::params![rtk_codec::to_vec(&scope).map_err(sql)?, i64::try_from(next).map_err(sql)?]).map_err(sql)?;
            Ok(())
        })?;
        Ok(())
    }

    /// Startup verifies complete chains. During publication, append validates every new
    /// link; recheck retained anchors by indexed position instead of replaying history.
    pub(crate) fn verify_anchors(
        &self,
        broker: &rtk_crypto::VerifyingKey,
        anchors: &[JournalHead],
    ) -> BrokerResult<()> {
        let heads = self
            .read_heads(Some(broker))?
            .into_iter()
            .map(|head| (head.scope, head))
            .collect::<std::collections::BTreeMap<_, _>>();
        for anchor in anchors {
            let current = heads
                .get(&anchor.scope)
                .ok_or_else(|| BrokerError::refused(rtk_types::Outcome::JournalUnavailable))?;
            if current.position < anchor.position || current.generation < anchor.generation {
                return Err(BrokerError::refused(rtk_types::Outcome::JournalUnavailable));
            }
            if anchor.position != 0 {
                let records = self.read(anchor.scope, anchor.position, 1)?;
                let record = records
                    .first()
                    .ok_or_else(|| BrokerError::refused(rtk_types::Outcome::JournalUnavailable))?;
                if record.verify(broker)?.entry.head() != *anchor {
                    return Err(BrokerError::refused(rtk_types::Outcome::JournalUnavailable));
                }
            }
        }
        Ok(())
    }
    /// Retry sources are stable source journal/message identities, distinct from the audit
    /// chain's own dedup key. One source can never append twice after a lost acknowledgment.
    pub fn append(
        &self,
        scope: Scope,
        source: [u8; 32],
        event: AuditEvent,
        generation: Generation,
        key: &rtk_crypto::SigningKey,
    ) -> BrokerResult<()> {
        self.db.with_txn(|tx| {
            if tx.query_row("SELECT 1 FROM audit_records WHERE source=?1", [source.as_slice()], |_| Ok(())).optional().map_err(sql)?.is_some() { return Ok(()); }
            let scope_bytes = rtk_codec::to_vec(&scope).map_err(sql)?;
            let prior: Option<Vec<u8>> = tx.query_row("SELECT value FROM audit_heads WHERE scope=?1", [&scope_bytes], |r| r.get(0)).optional().map_err(sql)?;
            let mut log = match prior { Some(bytes) => { let signed: Signed<AuditHead> = rtk_codec::from_slice(&bytes).map_err(sql)?; AuditLog::from_head(signed.verify(&key.verifying_key()).map_err(sql)?.head) }, None => AuditLog::new(scope) };
            let record = log.prepare(event, generation.max(log.head().generation), key).map_err(|e| StoreError::Refused(e.outcome()))?;
            log.apply(&record, &key.verifying_key()).map_err(|e| StoreError::Refused(e.outcome()))?;
            tx.execute("INSERT INTO audit_records(scope,position,source,record) VALUES(?1,?2,?3,?4)", rusqlite::params![scope_bytes, i64::try_from(record.statement.entry.position()).map_err(sql)?, source.as_slice(), rtk_codec::to_vec(&record).map_err(sql)?]).map_err(sql)?;
            tx.execute("INSERT INTO audit_heads(scope,value) VALUES(?1,?2) ON CONFLICT(scope) DO UPDATE SET value=excluded.value", rusqlite::params![scope_bytes, rtk_codec::to_vec(&log.signed_head(key).map_err(sql)?).map_err(sql)?]).map_err(sql)?;
            Ok(())
        })?;
        Ok(())
    }
    pub fn heads(&self) -> BrokerResult<Vec<JournalHead>> {
        self.read_heads(None)
    }

    fn read_heads(
        &self,
        broker: Option<&rtk_crypto::VerifyingKey>,
    ) -> BrokerResult<Vec<JournalHead>> {
        Ok(self.db.with_txn(|tx| {
            let mut query = tx
                .prepare("SELECT value FROM audit_heads ORDER BY scope")
                .map_err(sql)?;
            let mut rows = query.query([]).map_err(sql)?;
            let mut heads = Vec::new();
            while let Some(row) = rows.next().map_err(sql)? {
                let bytes: Vec<u8> = row.get(0).map_err(sql)?;
                let signed: Signed<AuditHead> = rtk_codec::from_slice(&bytes).map_err(sql)?;
                if let Some(broker) = broker {
                    signed.verify(broker).map_err(sql)?;
                }
                heads.push(signed.statement.head);
            }
            Ok(heads)
        })?)
    }

    /// Verify the complete stored chains and every independently retained prefix before
    /// serving or publishing a new head (PRD §9.3). A signed current head alone cannot
    /// establish that its records, or a previously witnessed prefix, still exist.
    pub fn verify(
        &self,
        broker: &rtk_crypto::VerifyingKey,
        witnessed: &[JournalHead],
    ) -> BrokerResult<()> {
        self.db.with_txn(|tx| {
            let mut query = tx
                .prepare("SELECT scope,value FROM audit_heads ORDER BY scope")
                .map_err(sql)?;
            let mut rows = query.query([]).map_err(sql)?;
            let mut seen = std::collections::BTreeSet::new();
            while let Some(row) = rows.next().map_err(sql)? {
                let scope_bytes: Vec<u8> = row.get(0).map_err(sql)?;
                let scope: Scope = rtk_codec::from_slice(&scope_bytes).map_err(sql)?;
                let bytes: Vec<u8> = row.get(1).map_err(sql)?;
                let signed: Signed<AuditHead> = rtk_codec::from_slice(&bytes).map_err(sql)?;
                let claimed = signed.verify(broker).map_err(sql)?;
                if claimed.broker != rtk_proto::BrokerId::from_key(broker)
                    || claimed.head.scope != scope
                {
                    return Err(StoreError::Refused(rtk_types::Outcome::JournalUnavailable));
                }
                let mut log = AuditLog::new(scope);
                let anchors: Vec<_> = witnessed.iter().filter(|h| h.scope == scope).collect();
                let mut matched = 0usize;
                for anchor in &anchors {
                    if anchor.position == 0 {
                        log.check_witnessed_head(anchor, &[], broker)
                            .map_err(|e| StoreError::Refused(e.outcome()))?;
                        matched += 1;
                    }
                }
                let mut records = tx
                    .prepare("SELECT record FROM audit_records WHERE scope=?1 ORDER BY position")
                    .map_err(sql)?;
                let mut records = records.query([&scope_bytes]).map_err(sql)?;
                while let Some(row) = records.next().map_err(sql)? {
                    let bytes: Vec<u8> = row.get(0).map_err(sql)?;
                    let record: Signed<AuditRecord> = rtk_codec::from_slice(&bytes).map_err(sql)?;
                    log.apply(&record, broker)
                        .map_err(|e| StoreError::Refused(e.outcome()))?;
                    for anchor in &anchors {
                        if anchor.position == log.head().position {
                            log.check_witnessed_head(anchor, &[], broker)
                                .map_err(|e| StoreError::Refused(e.outcome()))?;
                            matched += 1;
                        }
                    }
                }
                if log.head() != claimed.head || matched != anchors.len() {
                    return Err(StoreError::Refused(rtk_types::Outcome::JournalUnavailable));
                }
                seen.insert(scope);
            }
            if witnessed.iter().any(|head| !seen.contains(&head.scope)) {
                return Err(StoreError::Refused(rtk_types::Outcome::JournalUnavailable));
            }
            // An orphaned record is also a removed head, even before its first witnessing.
            let orphan: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM audit_records r LEFT JOIN audit_heads h ON r.scope=h.scope WHERE h.scope IS NULL)",
                [],
                |row| row.get(0),
            ).map_err(sql)?;
            if orphan {
                return Err(StoreError::Refused(rtk_types::Outcome::JournalUnavailable));
            }
            Ok(())
        })?;
        Ok(())
    }
    pub fn read(
        &self,
        scope: Scope,
        from: u64,
        max: usize,
    ) -> BrokerResult<Vec<Signed<AuditRecord>>> {
        if max > 256 {
            return Err(BrokerError::refused(rtk_types::Outcome::Malformed));
        }
        Ok(self.db.with_txn(|tx| {
            let mut query = tx.prepare("SELECT record FROM audit_records WHERE scope=?1 AND position>=?2 ORDER BY position LIMIT ?3").map_err(sql)?;
            let mut rows = query.query(rusqlite::params![rtk_codec::to_vec(&scope).map_err(sql)?, i64::try_from(from).map_err(sql)?, i64::try_from(max).map_err(sql)?]).map_err(sql)?;
            let mut records = Vec::new();
            while let Some(row) = rows.next().map_err(sql)? { let bytes: Vec<u8> = row.get(0).map_err(sql)?; records.push(rtk_codec::from_slice(&bytes).map_err(sql)?); }
            Ok(records)
        })?)
    }
}

pub(crate) async fn record<P, J>(
    shared: &std::sync::Arc<crate::context::Shared<P, J>>,
    scope: Scope,
    source: [u8; 32],
    event: AuditEvent,
    generation: Generation,
) -> BrokerResult<()>
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    let audit = shared.audit.clone();
    let keys = shared.keys.clone();
    crate::space::run_compute(shared, move || {
        audit.append(scope, source, event.clone(), generation, keys.signing())
    })
    .await
}

/// Replayable source collector: journal/message identities survive restart, and a burn proof
/// supplies the retained header if the ciphertext disappeared before the next collection.
pub(crate) async fn collect<P, J>(
    shared: &std::sync::Arc<crate::context::Shared<P, J>>,
) -> BrokerResult<()>
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    use rtk_retention::audit::{AuditKind as K, AuditSubject as S};
    // Finish each durable append before stopping. The cursor advances only after a
    // full page, so replay deduplicates its committed prefix by source on restart.
    for scope in shared.journals.authority.scopes().await? {
        shared.check_running()?;
        let audit = shared.audit.clone();
        let mut from =
            crate::space::run_compute(shared, move || audit.collection_cursor(scope, false))
                .await?;
        loop {
            shared.check_running()?;
            let entries = shared
                .journals
                .authority
                .read_from(scope, from, 128)
                .await?;
            if entries.is_empty() {
                break;
            }
            for entry in entries {
                shared.check_running()?;
                from = entry
                    .position()
                    .checked_add(1)
                    .ok_or_else(|| BrokerError::refused(rtk_types::Outcome::Overloaded))?;
                let (event, data) = crate::journal::authority_record(entry.body())?;
                let at = data
                    .burn_proof
                    .as_ref()
                    .map_or(shared.now(), |proof| proof.0.statement.time);
                let (kind, subject) = match event {
                    rtk_proto::AuthorityEvent::Burn(notice) => {
                        if let Some(proof) = &data.burn_proof {
                            record(
                                shared,
                                scope,
                                rtk_proto::tagged_digest(
                                    "ratatoskr.audit.sent",
                                    &(notice.space, notice.seq),
                                )?,
                                AuditEvent {
                                    kind: K::Sent,
                                    subject: S::Message(proof.1.statement.message_ref()),
                                    actor: Some(
                                        proof.0.statement.signed_header.statement.sender_device,
                                    ),
                                    at: proof.1.statement.delivered_at,
                                },
                                entry.generation(),
                            )
                            .await?;
                        }
                        (
                            K::Burned,
                            S::Message(rtk_types::MessageRef {
                                space: notice.space,
                                seq: notice.seq,
                                header_digest: notice.header_digest,
                            }),
                        )
                    }
                    rtk_proto::AuthorityEvent::RoleDowngrade { space, .. } => {
                        (K::RoleChanged, S::Space(space))
                    }
                    rtk_proto::AuthorityEvent::PolicyGeneration { space, .. } => {
                        (K::RoleChanged, S::Space(space))
                    }
                    rtk_proto::AuthorityEvent::ControllerSetChange(statement)
                    | rtk_proto::AuthorityEvent::ControllerVeto(statement) => (
                        K::ControllerSetChanged,
                        S::Principal(statement.statement.principal),
                    ),
                    rtk_proto::AuthorityEvent::DeviceRemoval { device, .. }
                    | rtk_proto::AuthorityEvent::CustodianKeyRevocation { device, .. } => {
                        (K::Revocation, S::Device(device))
                    }
                    rtk_proto::AuthorityEvent::Revocation { target, .. } => {
                        let subject = match target {
                            rtk_proto::RevocationTarget::Device { device, .. } => S::Device(device),
                            rtk_proto::RevocationTarget::Principal(principal)
                            | rtk_proto::RevocationTarget::ExternalBinding { principal, .. } => {
                                S::Principal(principal)
                            }
                            rtk_proto::RevocationTarget::Secret { space, .. } => S::Space(space),
                        };
                        (K::Revocation, subject)
                    }
                    rtk_proto::AuthorityEvent::VisibilityChange { target, visibility } => {
                        let subject = match target {
                            rtk_proto::VisibilityTarget::Space(space) => S::Space(space),
                            rtk_proto::VisibilityTarget::Principal(principal) => {
                                S::Principal(principal)
                            }
                        };
                        (
                            if visibility == rtk_types::Discoverability::Listed {
                                K::SpaceListed
                            } else {
                                K::SpaceUnlisted
                            },
                            subject,
                        )
                    }
                    rtk_proto::AuthorityEvent::LinkEnded { link, .. } => {
                        (K::LinkRevoked, S::Link(link))
                    }
                    rtk_proto::AuthorityEvent::RegistrationDeclared {
                        registration, kind, ..
                    } => (
                        match kind {
                            rtk_proto::RegistrationKind::Webhook => K::WebhookRegistered,
                            rtk_proto::RegistrationKind::Bridge => K::BridgeAttached,
                            rtk_proto::RegistrationKind::Notify => K::NotifyRegistered,
                        },
                        S::Registration(registration),
                    ),
                    rtk_proto::AuthorityEvent::RegistrationRemoved {
                        registration, kind, ..
                    } => (
                        match kind {
                            rtk_proto::RegistrationKind::Webhook => K::WebhookRemoved,
                            rtk_proto::RegistrationKind::Bridge => K::BridgeDetached,
                            rtk_proto::RegistrationKind::Notify => K::NotifyRemoved,
                        },
                        S::Registration(registration),
                    ),
                    _ => continue,
                };
                record(
                    shared,
                    scope,
                    entry.hash().0,
                    AuditEvent {
                        kind,
                        subject,
                        actor: None,
                        at,
                    },
                    entry.generation(),
                )
                .await?;
            }
            let audit = shared.audit.clone();
            crate::space::run_compute(shared, move || audit.collected_through(scope, false, from))
                .await?;
        }
        if let Scope::Space(space) = scope {
            let audit = shared.audit.clone();
            let mut from = rtk_types::Seq(
                crate::space::run_compute(shared, move || audit.collection_cursor(scope, true))
                    .await?,
            );
            loop {
                shared.check_running()?;
                let page = shared
                    .journals
                    .primary
                    .read_space_from(space, from, 128)
                    .await?;
                if page.is_empty() {
                    break;
                }
                for item in page {
                    shared.check_running()?;
                    from = rtk_types::Seq(
                        item.seq
                            .0
                            .checked_add(1)
                            .ok_or_else(|| BrokerError::refused(rtk_types::Outcome::Overloaded))?,
                    );
                    let message = crate::wire::LogRecord::decode(&item.ciphertext)?;
                    if let Some(sender) = message.sender() {
                        record(
                            shared,
                            scope,
                            rtk_proto::tagged_digest("ratatoskr.audit.sent", &(space, item.seq))?,
                            AuditEvent {
                                kind: K::Sent,
                                subject: S::Message(rtk_types::MessageRef {
                                    space,
                                    seq: item.seq,
                                    header_digest: message.digest()?,
                                }),
                                actor: Some(sender),
                                at: message.accepted_at(),
                            },
                            item.generation,
                        )
                        .await?;
                    }
                }
                let audit = shared.audit.clone();
                crate::space::run_compute(shared, move || {
                    audit.collected_through(scope, true, from.0)
                })
                .await?;
            }
        }
    }
    Ok(())
}
