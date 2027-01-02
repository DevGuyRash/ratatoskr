//! Durable metadata-only accountability stream (PRD §9.3; spec 08 §9.3).
use crate::{BrokerError, BrokerResult};
use rtk_proto::{JournalHead, Scope, Signed};
use rtk_retention::audit::{AuditEvent, AuditHead, AuditLog, AuditRecord};
use rtk_store::{EndpointStore, StoreError};
use rtk_types::{Generation, HasOutcome};
use rusqlite::OptionalExtension;

struct SourceEvent {
    source: [u8; 32],
    event: AuditEvent,
    generation: Generation,
}

#[derive(Clone, Copy)]
enum Stream {
    Authority,
    Messages,
    Observations,
}

impl Stream {
    fn column(self) -> &'static str {
        match self {
            Self::Authority => "authority",
            Self::Messages => "messages",
            Self::Observations => "observations",
        }
    }
}

#[derive(Clone)]
pub struct AuditStore {
    db: EndpointStore,
    pub(crate) past: std::sync::Arc<Vec<Tenure>>,
}

/// Immutable audit prefixes pinned by the sequenced transfer, one per former writer.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Tenure {
    /// Last message position under this key in the appointed space.
    pub through: rtk_types::Seq,
    /// The authority journal may already contain a burn whose public
    /// notice has not been assigned a message position yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<JournalHead>,
    pub key: rtk_crypto::VerifyingKey,
    pub heads: Vec<JournalHead>,
}
fn sql(error: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(error.to_string())
}
impl AuditStore {
    fn signer<'a>(
        &'a self,
        scope: Scope,
        position: u64,
        latest: &'a rtk_crypto::VerifyingKey,
    ) -> &'a rtk_crypto::VerifyingKey {
        self.past
            .iter()
            .find(|prior| {
                prior
                    .heads
                    .iter()
                    .any(|h| h.scope == scope && position <= h.position)
            })
            .map_or(latest, |prior| &prior.key)
    }
    fn verified_head(
        &self,
        bytes: &[u8],
        scope: Scope,
        broker: &rtk_crypto::VerifyingKey,
    ) -> Result<JournalHead, StoreError> {
        let signed: Signed<AuditHead> = rtk_codec::from_slice(bytes).map_err(sql)?;
        let broker = self.signer(scope, signed.statement.head.position, broker);
        let claimed = signed.verify(broker).map_err(sql)?;
        if claimed.broker != rtk_proto::BrokerId::from_key(broker) || claimed.head.scope != scope {
            return Err(StoreError::Refused(rtk_types::Outcome::JournalUnavailable));
        }
        Ok(claimed.head)
    }

    pub fn open(path: impl AsRef<std::path::Path>) -> BrokerResult<Self> {
        let db = EndpointStore::open(path)?;
        db.with_txn(|tx| {
            tx.execute_batch("CREATE TABLE IF NOT EXISTS audit_collection(scope BLOB PRIMARY KEY, authority INTEGER NOT NULL DEFAULT 1, messages INTEGER NOT NULL DEFAULT 1);").map_err(sql)?;
            let migrated: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('audit_collection') WHERE name='observations')",
                [], |row| row.get(0),
            ).map_err(sql)?;
            if !migrated {
                tx.execute_batch("ALTER TABLE audit_collection ADD COLUMN observations INTEGER NOT NULL DEFAULT 1").map_err(sql)?;
            }
            Ok(())
        })?;
        db.with_txn(|tx| { tx.execute_batch("CREATE TABLE IF NOT EXISTS audit_heads(scope BLOB PRIMARY KEY, value BLOB NOT NULL); CREATE TABLE IF NOT EXISTS audit_records(scope BLOB NOT NULL, position INTEGER NOT NULL, source BLOB UNIQUE NOT NULL, record BLOB NOT NULL, PRIMARY KEY(scope,position));").map_err(sql)?; Ok(()) })?;
        Ok(Self {
            db,
            past: Default::default(),
        })
    }

    fn collection_cursor(&self, scope: Scope, stream: Stream) -> BrokerResult<u64> {
        Ok(self.db.with_txn(|tx| {
            let column = stream.column();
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

    /// How many entries of the authority journal and messages of `space` this log never went
    /// through, where the journal and the messages end as given.
    pub(crate) fn unread(
        &self,
        space: rtk_types::SpaceId,
        authority: u64,
        messages: rtk_types::Seq,
    ) -> BrokerResult<u64> {
        let left = |stream, end: u64| -> BrokerResult<u64> {
            let next = self.collection_cursor(Scope::Space(space), stream)?;
            Ok(end.saturating_add(1).saturating_sub(next))
        };
        Ok(left(Stream::Authority, authority)?.saturating_add(left(Stream::Messages, messages.0)?))
    }

    /// Whether `entry` is from before the last move of its space. An appointed server starts a new
    /// generation. What a later burn proof says of a message is as old as that message.
    fn before_move(&self, scope: Scope, entry: &SourceEvent) -> bool {
        use rtk_retention::audit::{AuditKind as K, AuditSubject as S};
        self.past.iter().any(|tenure| {
            tenure.authority.is_some_and(|end| {
                end.scope == scope
                    && (entry.generation <= end.generation
                        || matches!(
                            (&entry.event.kind, &entry.event.subject),
                            (K::Sent | K::RoleChanged | K::WakeDenied, S::Message(message))
                                if message.seq <= tenure.through
                        ))
            })
        })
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
                if record
                    .verify(self.signer(anchor.scope, anchor.position, broker))?
                    .entry
                    .head()
                    != *anchor
                {
                    return Err(BrokerError::refused(rtk_types::Outcome::JournalUnavailable));
                }
            }
        }
        Ok(())
    }
    /// Whether the log has exactly this head, now or further back. Who signed it is checked with
    /// the whole log.
    pub(crate) fn holds(&self, head: &JournalHead) -> BrokerResult<bool> {
        if head.position == 0 {
            return Ok(true);
        }
        let records = self.read(head.scope, head.position, 1)?;
        Ok(records
            .first()
            .is_some_and(|record| record.statement.entry.head() == *head))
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
        self.append_page(
            scope,
            &[SourceEvent {
                source,
                event,
                generation,
            }],
            None,
            key,
        )
    }

    // Each bounded page, its signed head and the cursor are one commit. Concurrent
    // collectors can see overlapping pages, including a send recovered from a burn proof.
    fn append_page(
        &self,
        scope: Scope,
        events: &[SourceEvent],
        progress: Option<(Stream, u64)>,
        key: &rtk_crypto::SigningKey,
    ) -> BrokerResult<()> {
        let scope_bytes = rtk_codec::to_vec(&scope).map_err(sql)?;
        let verifier = key.verifying_key();
        self.db.with_txn(|tx| {
            let mut seen = tx.prepare("SELECT 1 FROM audit_records WHERE source=?1").map_err(sql)?;
            let mut insert = tx.prepare(
                "INSERT INTO audit_records(scope,position,source,record) VALUES(?1,?2,?3,?4)"
            ).map_err(sql)?;
            let mut chain = None;
            for entry in events {
                if seen.exists([entry.source.as_slice()]).map_err(sql)? {
                    continue;
                }
                let log = match &mut chain {
                    Some(log) => log,
                    None => {
                        let prior: Option<Vec<u8>> = tx.query_row(
                            "SELECT value FROM audit_heads WHERE scope=?1",
                            [&scope_bytes], |r| r.get(0),
                        ).optional().map_err(sql)?;
                        chain.insert(match prior {
                            Some(bytes) => AuditLog::from_head(self.verified_head(&bytes, scope, &verifier)?),
                            None => AuditLog::new(scope),
                        })
                    }
                };
                let generation = entry.generation.max(log.head().generation);
                let event = AuditEvent {
                    recorded_after_move: self.before_move(scope, entry),
                    ..entry.event.clone()
                };
                let record = log.prepare(event, generation, key)
                    .map_err(|e| StoreError::Refused(e.outcome()))?;
                log.apply(&record, &verifier).map_err(|e| StoreError::Refused(e.outcome()))?;
                insert.execute(rusqlite::params![
                    scope_bytes, i64::try_from(record.statement.entry.position()).map_err(sql)?,
                    entry.source.as_slice(), rtk_codec::to_vec(&record).map_err(sql)?
                ]).map_err(sql)?;
            }
            if let Some(log) = chain {
                let head = log.signed_head(key).map_err(sql)?;
                tx.execute(
                    "INSERT INTO audit_heads(scope,value) VALUES(?1,?2) ON CONFLICT(scope) DO UPDATE SET value=excluded.value",
                    rusqlite::params![scope_bytes, rtk_codec::to_vec(&head).map_err(sql)?],
                ).map_err(sql)?;
            }
            if let Some((stream, next)) = progress {
                let column = stream.column();
                tx.execute(&format!("INSERT INTO audit_collection(scope,{column}) VALUES(?1,?2) ON CONFLICT(scope) DO UPDATE SET {column}=MAX({column},excluded.{column})"),
                    rusqlite::params![scope_bytes, i64::try_from(next).map_err(sql)?]).map_err(sql)?;
            }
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
                .prepare("SELECT scope,value FROM audit_heads ORDER BY scope")
                .map_err(sql)?;
            let mut rows = query.query([]).map_err(sql)?;
            let mut heads = Vec::new();
            while let Some(row) = rows.next().map_err(sql)? {
                let bytes: Vec<u8> = row.get(1).map_err(sql)?;
                heads.push(if let Some(broker) = broker {
                    let scope: Vec<u8> = row.get(0).map_err(sql)?;
                    self.verified_head(&bytes, rtk_codec::from_slice(&scope).map_err(sql)?, broker)?
                } else {
                    rtk_codec::from_slice::<Signed<AuditHead>>(&bytes)
                        .map_err(sql)?
                        .statement
                        .head
                });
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
        for prior in self.past.iter() {
            self.verify_anchors(broker, &prior.heads)?;
        }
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
                let claimed = self.verified_head(&bytes, scope, broker)?;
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
                    log.apply(&record, self.signer(scope,record.statement.entry.position(),broker))
                        .map_err(|e| StoreError::Refused(e.outcome()))?;
                    for anchor in &anchors {
                        if anchor.position == log.head().position {
                            log.check_witnessed_head(anchor, &[], broker)
                                .map_err(|e| StoreError::Refused(e.outcome()))?;
                            matched += 1;
                        }
                    }
                }
                if log.head() != claimed || matched != anchors.len() {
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
        Ok(self.db.with_txn(|tx| read_records(tx, scope, from, max))?)
    }
}

/// Inspect an existing audit file without initializing or upgrading its schema (§9.3).
pub fn read_file(
    path: &std::path::Path,
    scope: Scope,
    from: u64,
) -> BrokerResult<Vec<Signed<AuditRecord>>> {
    let db =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(sql)?;
    Ok(read_records(&db, scope, from, 256)?)
}

fn read_records(
    db: &rusqlite::Connection,
    scope: Scope,
    from: u64,
    max: usize,
) -> Result<Vec<Signed<AuditRecord>>, StoreError> {
    let mut query = db.prepare("SELECT record FROM audit_records WHERE scope=?1 AND position>=?2 ORDER BY position LIMIT ?3").map_err(sql)?;
    let mut rows = query
        .query(rusqlite::params![
            rtk_codec::to_vec(&scope).map_err(sql)?,
            i64::try_from(from).map_err(sql)?,
            i64::try_from(max).map_err(sql)?
        ])
        .map_err(sql)?;
    let mut records = Vec::new();
    while let Some(row) = rows.next().map_err(sql)? {
        let bytes: Vec<u8> = row.get(0).map_err(sql)?;
        records.push(rtk_codec::from_slice(&bytes).map_err(sql)?);
    }
    Ok(records)
}

pub(crate) fn delivery_source(
    message: rtk_types::MessageRef,
    device: rtk_types::DeviceId,
) -> BrokerResult<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.audit.delivered",
        &(message, device),
    )?)
}

fn observed(
    space: rtk_types::SpaceId,
    row: rtk_store::audit::Observation,
    events: &mut Vec<SourceEvent>,
) -> BrokerResult<()> {
    use rtk_retention::audit::{AuditKind as K, AuditSubject as S};
    use rtk_store::audit::Action;
    let mut push = |source, kind, subject| {
        events.push(SourceEvent {
            source,
            event: AuditEvent {
                kind,
                subject,
                actor: Some(row.actor),
                at: row.at,
                recorded_after_move: false,
            },
            generation: row.generation,
        })
    };
    match row.action {
        Action::Reported(message, action) => push(
            rtk_proto::tagged_digest("ratatoskr.audit.send-decision", &(message, action))?,
            match action {
                rtk_proto::SendAudit::GrantIssued => K::GrantIssued,
                rtk_proto::SendAudit::Declassified => K::Declassified,
            },
            S::Message(message),
        ),
        Action::Delivered(message) => push(
            delivery_source(message, row.actor)?,
            K::Delivered,
            S::Message(message),
        ),
        Action::JoinDecision(request, recipient) => push(
            rtk_proto::tagged_digest(
                "ratatoskr.audit.join-decision",
                // A fresh exchange can reuse a request ID after the old one expires.
                &(space, request, recipient, row.at),
            )?,
            K::JoinRequestDecided,
            S::Principal(recipient),
        ),
        Action::LinkCreated {
            link,
            exports_content,
        } => {
            push(
                rtk_proto::tagged_digest("ratatoskr.audit.link-created", &(space, link))?,
                K::LinkCreated,
                S::Link(link),
            );
            if exports_content {
                push(
                    rtk_proto::tagged_digest("ratatoskr.audit.link-export", &(space, link))?,
                    K::Declassified,
                    S::Link(link),
                );
            }
        }
        Action::ExternalDelivery(attempt) => push(
            rtk_proto::tagged_digest("ratatoskr.audit.external-delivery", &(space, attempt))?,
            K::Declassified,
            S::Space(space),
        ),
    }
    Ok(())
}

/// Live entries and burn proofs name the same signed statement. Collect it once.
fn role_change(
    header: &rtk_proto::SignedHeader,
    target: rtk_types::MessageRef,
    at: rtk_types::Timestamp,
    generation: Generation,
    events: &mut Vec<SourceEvent>,
) -> BrokerResult<()> {
    if header.statement.claimed_state_change == Some(rtk_proto::StateChange::RoleChange) {
        events.push(SourceEvent {
            source: rtk_proto::tagged_digest("ratatoskr.audit.role-change", &target)?,
            event: AuditEvent {
                kind: rtk_retention::audit::AuditKind::RoleChanged,
                subject: rtk_retention::audit::AuditSubject::Message(target),
                actor: Some(header.statement.sender_device),
                at,
                recorded_after_move: false,
            },
            generation,
        });
    }
    Ok(())
}

fn wake_denied(
    target: rtk_types::MessageRef,
    sender: rtk_types::DeviceId,
    at: rtk_types::Timestamp,
    generation: Generation,
) -> BrokerResult<SourceEvent> {
    Ok(SourceEvent {
        source: rtk_proto::tagged_digest("ratatoskr.audit.wake-denied", &target)?,
        event: AuditEvent {
            kind: rtk_retention::audit::AuditKind::WakeDenied,
            subject: rtk_retention::audit::AuditSubject::Message(target),
            actor: Some(sender),
            at,
            recorded_after_move: false,
        },
        generation,
    })
}

async fn commit_page<P, J>(
    shared: &std::sync::Arc<crate::context::Shared<P, J>>,
    scope: Scope,
    events: Vec<SourceEvent>,
    stream: Stream,
    next: u64,
) -> BrokerResult<()>
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    shared.check_running()?;
    let audit = shared.audit.clone();
    let keys = shared.keys.clone();
    crate::space::run_compute(shared, move || {
        audit.append_page(scope, &events, Some((stream, next)), keys.signing())
    })
    .await
}

/// How far one scope was collected: the next journal entry, message and observation.
type Collected = [u64; 3];

/// Where this broker keeps [`Collected`] for `scope` in the primary, beside what it collects.
fn collected_key(broker: rtk_proto::BrokerId, scope: Scope) -> BrokerResult<rtk_proto::DedupKey> {
    Ok(crate::wire::state_key(
        "audit-collected",
        &crate::wire::encode(&(broker, scope))?,
    ))
}

/// How far each of `heads`' scopes was collected, as the primary knows it. The audit database lies
/// apart from the primary (§9.3) and can be further than one that was put back from a backup, and
/// that one numbers new messages from where the backup ends. So a collection goes on from the
/// earlier of the two. What it meets again has the source that it had.
async fn collected<P, J>(
    shared: &crate::context::Shared<P, J>,
    heads: &[JournalHead],
) -> BrokerResult<std::collections::BTreeMap<Scope, Collected>>
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    let mut found = std::collections::BTreeMap::new();
    for batch in heads.chunks(1_000) {
        let keys = batch
            .iter()
            .map(|head| collected_key(shared.keys.node_id(), head.scope))
            .collect::<BrokerResult<Vec<_>>>()?;
        let values = shared
            .journals
            .primary
            .states(rtk_store::JournalKind::Authority, Scope::Deployment, &keys)
            .await?;
        for (head, value) in batch.iter().zip(values) {
            if let Some(bytes) = value {
                found.insert(head.scope, crate::wire::decode(&bytes)?);
            }
        }
    }
    Ok(found)
}

/// Replayable source collector: journal/message identities survive restart, and a burn proof
/// supplies the retained header if the ciphertext disappeared before the next collection.
pub(crate) async fn collect<P, J>(
    shared: &std::sync::Arc<crate::context::Shared<P, J>>,
) -> BrokerResult<Vec<JournalHead>>
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    use rtk_retention::audit::{AuditKind as K, AuditSubject as S};
    // Shutdown can discard a page in preparation, but waits for a submitted commit.
    let heads = crate::witnessing::heads(shared, &shared.journals.authority).await?;
    let known = collected(shared, &heads).await?;
    for head in &heads {
        let scope = head.scope;
        shared.check_running()?;
        let before = known.get(&scope).copied().unwrap_or([1; 3]);
        let mut reached = before;
        let audit = shared.audit.clone();
        let mut from = crate::space::run_compute(shared, move || {
            audit.collection_cursor(scope, Stream::Authority)
        })
        .await?
        .min(before[0]);
        // Stop at the captured head. An idle scope needs no second remote
        // lookup, and an active one cannot keep extending the cycle.
        while from <= head.position {
            shared.check_running()?;
            let entries = shared
                .journals
                .authority
                .read_from(scope, from, (head.position - from + 1).min(128) as usize)
                .await?;
            if entries.is_empty() {
                return Err(BrokerError::refused(rtk_types::Outcome::JournalUnavailable));
            }
            let mut events = Vec::with_capacity(entries.len());
            for entry in entries {
                // Bound synchronous decoding to one record per poll even for a full page.
                tokio::task::yield_now().await;
                shared.check_running()?;
                from = entry
                    .position()
                    .checked_add(1)
                    .ok_or_else(|| BrokerError::refused(rtk_types::Outcome::Overloaded))?;
                // Only first publication counts. Handle aliases, key rotations
                // and republishing the same roster add no device.
                if scope == crate::kt::scope(&shared.keys)? {
                    let update = crate::kt::KtRecord::published(&shared.keys, &entry)?;
                    if let rtk_kt::LogUpdate::Listing {
                        identifier: rtk_kt::LookupIdentifier::Principal(principal),
                        entry: listed,
                        recorded_at,
                    } = update
                    {
                        for certificate in listed.devices {
                            let device = certificate.device;
                            events.push(SourceEvent {
                                source: rtk_proto::tagged_digest(
                                    "ratatoskr.audit.device-added",
                                    &(principal, device),
                                )?,
                                event: AuditEvent {
                                    kind: K::DeviceAdded,
                                    subject: S::Device(device),
                                    actor: None,
                                    at: recorded_at,
                                    recorded_after_move: false,
                                },
                                generation: entry.generation(),
                            });
                        }
                    }
                    continue;
                }
                if let Ok(record) =
                    crate::wire::decode::<crate::wire::PrincipalStatusSubmit>(entry.body())
                {
                    let status = record.status.statement;
                    events.push(SourceEvent {
                        source: rtk_proto::tagged_digest(
                            "ratatoskr.audit.probation",
                            &(status.principal, status.org, status.version),
                        )?,
                        event: AuditEvent {
                            kind: if status.probationary {
                                K::ProbationStarted
                            } else {
                                K::ProbationEnded
                            },
                            subject: S::Principal(status.principal),
                            actor: None,
                            at: status.issued_at,
                            recorded_after_move: false,
                        },
                        generation: entry.generation(),
                    });
                    continue;
                }
                let Some(mut said) = crate::journal::recorded_event(entry.body())? else {
                    continue;
                };
                shared
                    .journals
                    .prove(scope, std::slice::from_mut(&mut said))
                    .await?;
                let (event, data) = said;
                let mut at = data
                    .burn_proof
                    .as_ref()
                    .map(|proof| proof.0.statement.time)
                    .or(data.burned.map(|burned| burned.time))
                    .unwrap_or_else(|| shared.now());
                let (kind, subject) = match event {
                    rtk_proto::AuthorityEvent::Burn(notice) => {
                        if let Some(proof) = &data.burn_proof {
                            events.push(SourceEvent {
                                source: rtk_proto::tagged_digest(
                                    "ratatoskr.audit.sent",
                                    &proof.1.statement.message_ref(),
                                )?,
                                event: AuditEvent {
                                    kind: K::Sent,
                                    subject: S::Message(proof.1.statement.message_ref()),
                                    actor: Some(
                                        proof.0.statement.signed_header.statement.sender_device,
                                    ),
                                    at: proof.1.statement.delivered_at,
                                    recorded_after_move: false,
                                },
                                generation: entry.generation(),
                            });
                            role_change(
                                &proof.0.statement.signed_header,
                                proof.1.statement.message_ref(),
                                proof.1.statement.delivered_at,
                                entry.generation(),
                                &mut events,
                            )?;
                            if data
                                .delivery
                                .as_ref()
                                .is_some_and(|history| history.wake_denied)
                            {
                                events.push(wake_denied(
                                    proof.1.statement.message_ref(),
                                    proof.0.statement.signed_header.statement.sender_device,
                                    proof.1.statement.delivered_at,
                                    entry.generation(),
                                )?);
                            }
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
                    rtk_proto::AuthorityEvent::IdentityRecord {
                        principal,
                        ref record,
                    } => {
                        let Some(stamp) = data.sequenced_at else {
                            continue;
                        };
                        if !rtk_identity::IdentityRecord::decode(record)
                            .is_ok_and(|record| record.is_recovery_by_code())
                            || !crate::identity::recoveries(shared, principal)
                                .await?
                                .recorded_at(entry.position())
                        {
                            continue;
                        }
                        at = stamp;
                        (K::Recovery, S::Principal(principal))
                    }
                    rtk_proto::AuthorityEvent::SealedAuthority { space, ref record } => {
                        // The message (or its burn proof) supplies the role event
                        // with its actor and position. Do not count it twice.
                        let (_, said) = crate::closure::statement(record)?;
                        if let crate::wire::LogRecord::Message(sent) = said
                            && sent.header.statement.claimed_state_change
                                == Some(rtk_proto::StateChange::RoleChange)
                        {
                            continue;
                        }
                        (K::PolicyChanged, S::Space(space))
                    }
                    // The commit itself, in the log.
                    rtk_proto::AuthorityEvent::Membership { .. } => continue,
                    rtk_proto::AuthorityEvent::RoleDowngrade { space, .. } => {
                        (K::RoleChanged, S::Space(space))
                    }
                    rtk_proto::AuthorityEvent::PolicyGeneration { space, .. } => {
                        (K::PolicyChanged, S::Space(space))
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
                            rtk_proto::RevocationTarget::Secret { space, .. }
                            | rtk_proto::RevocationTarget::SecretThrough { space, .. } => {
                                S::Space(space)
                            }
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
                events.push(SourceEvent {
                    source: entry.hash().0,
                    event: AuditEvent {
                        kind,
                        subject,
                        actor: None,
                        at,
                        recorded_after_move: false,
                    },
                    generation: entry.generation(),
                });
            }
            commit_page(shared, scope, events, Stream::Authority, from).await?;
        }
        reached[0] = from;
        if let Scope::Space(space) = scope {
            let audit = shared.audit.clone();
            let mut from = rtk_types::Seq(
                crate::space::run_compute(shared, move || {
                    audit.collection_cursor(scope, Stream::Messages)
                })
                .await?
                .min(before[1]),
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
                let mut events = Vec::with_capacity(page.len());
                for item in page {
                    tokio::task::yield_now().await;
                    shared.check_running()?;
                    from = rtk_types::Seq(
                        item.seq
                            .0
                            .checked_add(1)
                            .ok_or_else(|| BrokerError::refused(rtk_types::Outcome::Overloaded))?,
                    );
                    let message = crate::wire::LogRecord::decode(&item.ciphertext)?;
                    if let Some(sender) = message.sender() {
                        let target = rtk_types::MessageRef {
                            space,
                            seq: item.seq,
                            header_digest: message.digest()?,
                        };
                        events.push(SourceEvent {
                            source: rtk_proto::tagged_digest("ratatoskr.audit.sent", &target)?,
                            event: AuditEvent {
                                kind: K::Sent,
                                subject: S::Message(target),
                                actor: Some(sender),
                                at: message.accepted_at(),
                                recorded_after_move: false,
                            },
                            generation: item.generation,
                        });
                        if let crate::wire::LogRecord::Message(sent) = &message {
                            role_change(
                                &sent.header,
                                target,
                                message.accepted_at(),
                                item.generation,
                                &mut events,
                            )?;
                        }
                        if message.wake_denied() {
                            events.push(wake_denied(
                                target,
                                sender,
                                message.accepted_at(),
                                item.generation,
                            )?);
                        }
                    }
                }
                commit_page(shared, scope, events, Stream::Messages, from.0).await?;
            }
            reached[1] = from.0;
            let audit = shared.audit.clone();
            let mut next = crate::space::run_compute(shared, move || {
                audit.collection_cursor(scope, Stream::Observations)
            })
            .await?
            .min(before[2]);
            loop {
                let mut events = Vec::new();
                for _ in 0..128 {
                    shared.check_running()?;
                    let Some(bytes) = shared
                        .journals
                        .primary
                        .read_register(space, rtk_store::audit::key(next))
                        .await?
                    else {
                        break;
                    };
                    observed(space, crate::wire::decode(&bytes)?, &mut events)?;
                    next = next
                        .checked_add(1)
                        .ok_or_else(|| BrokerError::refused(rtk_types::Outcome::Overloaded))?;
                }
                if events.is_empty() {
                    break;
                }
                commit_page(shared, scope, events, Stream::Observations, next).await?;
            }
            reached[2] = next;
        }
        if reached != before {
            use rtk_store::ApplyTxn;
            let mut tx = shared
                .journals
                .primary
                .begin_apply(rtk_store::JournalKind::Authority, Scope::Deployment, None)
                .await?;
            tx.put(
                collected_key(shared.keys.node_id(), scope)?,
                crate::wire::encode(&reached)?,
            )
            .await?;
            tx.commit().await?;
        }
    }
    Ok(heads)
}
