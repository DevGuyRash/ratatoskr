//! Fenced serving and journal-first revocation over both reference storage backends.
//! Cancellation drops the live transaction. A consumed POST is never re-served after commit,
//! even if the client loses the response. Broker-observed redemption is not proof of opening.
use crate::{Error, LinkVerb, Result, RetrievalMode, machine::*, pages};
use rtk_crypto::{ComputePool, SigningKey};
use rtk_proto::{
    AuthorityEvent, BrokerId, DedupKey, DisclosurePath, DisclosureState, Issuer, JournalEntry,
    LedgerId, LinkEnd, Receipt, ReceiptKind, ReceiptSubject, Scope, Signed,
};
use rtk_store::{
    ApplyFuture, ApplyTxn, JournalApplier, JournalKind, JournalStore, SequencerLease, StateTable,
    StoreError, StoreResult,
};
use rtk_types::{HasOutcome, LinkId, LinkLevel, Outcome, PrincipalId, SpaceId, Timestamp};
use std::sync::Arc;
use zeroize::Zeroizing;

/// All non-link authority events must be routed by the assembler to their own handler. This
/// handler refuses unfamiliar events, so a dedicated instance cannot silently skip authority.
pub fn apply_authority<'a, T: ApplyTxn>(tx: &'a mut T, entry: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move {
        let event = AuthorityEvent::from_body(entry.body())
            .map_err(|_| StoreError::Refused(Outcome::Malformed))?;
        let AuthorityEvent::LinkEnded { space, link, end } = event else {
            return Err(StoreError::Refused(Outcome::PolicyDenied));
        };
        if entry.scope() != Scope::Space(space) {
            return Err(StoreError::Refused(Outcome::Malformed));
        }
        // Keep a tombstone even when restoring a backup older than link creation.
        tx.put(ended_key(link), vec![1]).await?;
        tx.delete(box_key(link)).await?;
        if let Some(bytes) = tx
            .get_sequenced(StateTable::Registers, row_key(link))
            .await?
        {
            let mut row: LinkRecord = decode(&bytes)?;
            row.end(if end == LinkEnd::Revoked {
                State::Revoked
            } else {
                State::Expired
            });
            tx.put(gate_key(link), encode(&row.serving_gate())?).await?;
            tx.put_sequenced(StateTable::Registers, row_key(link), encode(&row)?)
                .await?;
        }
        Ok(())
    })
}

/// Current restore health is a required assembly input. Following backup restore it must come
/// from `rtk_store::decide_restore`, not a user/configuration assertion.
pub struct LinkStore<'a, P: JournalApplier, J> {
    pub primary: &'a P,
    pub authority: &'a J,
    pub space: SpaceId,
    pub lease: SequencerLease,
    pub restore: &'a rtk_store::RestoreDecision,
    pub clock: &'a dyn rtk_env::Clock,
    /// The broker's dispatcher for every authority category in this space, routing
    /// LinkEnded to apply_authority. A link-only deployment can pass apply_authority.
    pub apply:
        for<'b> fn(&'b mut <P as JournalApplier>::ApplyTxn, &'b JournalEntry) -> ApplyFuture<'b>,
}
impl<P: JournalApplier, J: JournalStore> LinkStore<'_, P, J> {
    pub(crate) async fn current(&self) -> Result<P::ApplyTxn> {
        if !matches!(self.restore, rtk_store::RestoreDecision::Serve) {
            return Err(Error::new(
                Outcome::JournalUnavailable,
                "authority restore incomplete",
            ));
        }
        loop {
            let tx = self
                .primary
                .begin_apply(
                    JournalKind::Authority,
                    Scope::Space(self.space),
                    Some(self.lease),
                )
                .await?;
            let head = self.authority.head(Scope::Space(self.space)).await?;
            if tx.head().position == head.position && tx.head().hash == head.hash {
                return Ok(tx);
            }
            if tx.head().position >= head.position {
                return Err(Error::new(
                    Outcome::JournalUnavailable,
                    "authority head mismatch",
                ));
            }
            drop(tx);
            rtk_store::replay_journal(
                self.primary,
                self.authority,
                JournalKind::Authority,
                Scope::Space(self.space),
                &self.apply,
            )
            .await?;
        }
    }
    /// The endpoint provides an MLS-sealed declaration. It is committed with the row as a
    /// durable outbox item; the broker sequences/fans it out using its normal message path.
    pub async fn create(&self, row: NewLink, sealed_declaration: Vec<u8>) -> Result<()> {
        let mut row = row.0;
        if row.declaration.space != self.space
            || sealed_declaration.is_empty()
            || sealed_declaration.len() > 1024 * 1024
        {
            return Err(Error::denied());
        }
        let mut tx = self.current().await?;
        if row.state(self.clock.now()) != State::Live {
            return Err(Error::hidden());
        }
        let id = row.declaration.link;
        // Keep ciphertext outside the RCE liveness record. Hidden responses do not parse it.
        let ciphertext = row.ciphertext.take();
        if tx.get(ended_key(id)).await?.is_some() {
            return Err(Error::hidden());
        }
        if let Some(old) = tx.get_sequenced(StateTable::Registers, row_key(id)).await? {
            let old: LinkRecord = decode(&old)?;
            if old == row {
                return Ok(());
            }
            return Err(Error::new(Outcome::CasConflict, "link ID already used"));
        }
        rtk_env::failpoint!("links.before_create")
            .map_err(|_| Error::new(Outcome::JournalUnavailable, "creation interrupted"))?;
        if let Some(ciphertext) = ciphertext {
            tx.put(box_key(id), ciphertext).await?;
        }
        tx.put_sequenced(StateTable::Registers, row_key(id), encode(&row)?)
            .await?;
        tx.put(gate_key(id), encode(&row.serving_gate())?).await?;
        tx.put_sequenced(
            StateTable::Registers,
            declaration_key(id),
            sealed_declaration,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn declaration_outbox(&self, id: LinkId) -> Result<Option<Vec<u8>>> {
        let mut tx = self.current().await?;
        Ok(tx
            .get_sequenced(StateTable::Registers, declaration_key(id))
            .await?)
    }
    /// Read the durably queued MLS deposit after its acceptance ordinal. The SDK sends it
    /// through its ordinary idempotent outbox path; the broker never opens these bytes.
    pub async fn deposit_outbox(&self, id: LinkId, redemption: u32) -> Result<Option<Vec<u8>>> {
        let mut tx = self.current().await?;
        Ok(tx
            .get_sequenced(StateTable::Registers, deposit_key(id, redemption)?)
            .await?)
    }
    pub async fn redemption_receipt(
        &self,
        id: LinkId,
        redemption: u32,
    ) -> Result<Option<Signed<Receipt>>> {
        let mut tx = self.current().await?;
        tx.get_sequenced(StateTable::Receipts, receipt_key(id, redemption)?)
            .await?
            .map(|b| decode(&b).map_err(Error::from))
            .transpose()
    }
    pub async fn inspect(&self, id: LinkId) -> Result<LinkRecord> {
        let mut tx = self.current().await?;
        let bytes = tx
            .get_sequenced(StateTable::Registers, row_key(id))
            .await?
            .ok_or_else(Error::hidden)?;
        let mut row: LinkRecord = decode(&bytes)?;
        if let Some(bytes) = tx
            .get_sequenced(StateTable::Receipts, fetch_key(id))
            .await?
        {
            let observations: FetchObservations = decode(&bytes)?;
            row.fetches = observations.count;
            for (ip, count) in observations.ips {
                *row.ips.entry(ip).or_default() += count;
            }
        }
        Ok(row)
    }
    /// Returns a uniform response after the same fixed response-time floor for all hidden
    /// states. Server bindings must not log request bodies, Authorization or fragments.
    pub async fn serve(
        &self,
        request: ServeRequest<'_>,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
        gateway_read: Option<&GatewayRead>,
    ) -> Result<http::Response<Zeroizing<Vec<u8>>>> {
        let release = tokio::time::Instant::now() + std::time::Duration::from_millis(25);
        let result = self.serve_inner(request, facts, broker, gateway_read).await;
        tokio::time::sleep_until(release).await;
        match result {
            Err(error) if error.outcome() == Outcome::NotFound => Ok(pages::not_found()),
            other => other,
        }
    }
    async fn serve_inner(
        &self,
        request: ServeRequest<'_>,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
        gateway_read: Option<&GatewayRead>,
    ) -> Result<http::Response<Zeroizing<Vec<u8>>>> {
        if !facts.rate_allowed {
            return Err(Error::new(Outcome::Overloaded, "link rate limit"));
        }
        if request.reader == rtk_types::ReachClass::R0 && request.method == Method::Post {
            return Err(Error::new(
                Outcome::UnsupportedForReachClass,
                "R0 cannot POST",
            ));
        }
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let gate: ServingGate = decode(
            &tx.get(gate_key(request.link))
                .await?
                .ok_or_else(Error::hidden)?,
        )?;
        gate.check(facts, now)?;
        // GET for once links and R0 are intentionally metadata-only. A repeatable L3
        // read must reject a bad header before decoding its potentially large scope.
        if request.reader != rtk_types::ReachClass::R0
            && (request.method == Method::Post || gate.mode == RetrievalMode::Repeatable)
        {
            gate.authorize_header(request.authorization, request.gateway)?;
        }
        let bytes = tx
            .get_sequenced(StateTable::Registers, row_key(request.link))
            .await?
            .ok_or_else(Error::hidden)?;
        let mut row: LinkRecord = decode(&bytes)?;
        row.check(facts, now)?;
        if request.reader == rtk_types::ReachClass::R0
            || (request.method == Method::Get && row.declaration.mode == RetrievalMode::Once)
            || row.declaration.level == LinkLevel::L0
        {
            return Ok(instructions(&row));
        }
        if !crate::pages::supports(request.reader, row.declaration.level, row.declaration.verb) {
            return Err(Error::new(
                Outcome::UnsupportedForReachClass,
                "reader cannot retrieve content",
            ));
        }
        let ticket_acquisition =
            matches!(row.declaration.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
                && request.method == Method::Post;
        let deposit_descriptor = row.declaration.verb == LinkVerb::Post
            && matches!(row.declaration.level, LinkLevel::L1 | LinkLevel::L2);
        let descriptor_acquisition = ticket_acquisition || deposit_descriptor;
        if row.declaration.verb != LinkVerb::View && !descriptor_acquisition {
            return Ok(instructions(&row));
        }
        if descriptor_acquisition
            && request.method == Method::Post
            && request.fresh_key.is_none_or(|key| key == [0; 32])
        {
            return Err(Error::malformed());
        }
        // Authentication already passed on the small projection above. The same storage
        // fence protects that projection and this row throughout the response transaction.
        let body = if row.declaration.level == LinkLevel::L3 {
            let read = gateway_read
                .filter(|r| r.link == request.link && r.expiry > now && r.space == self.space)
                .ok_or_else(|| {
                    Error::new(Outcome::JournalUnavailable, "gateway read needs disclosure")
                })?;
            let key = DedupKey(rtk_proto::tagged_digest(
                "ratatoskr.gateway.read/1",
                &read.ledger,
            )?);
            if tx.get_sequenced(StateTable::Receipts, key).await?.is_some() {
                return Err(Error::denied());
            }
            tx.put_sequenced(StateTable::Receipts, key, encode(&(request.link, now))?)
                .await?;
            read.body.clone()
        } else {
            {
                let ciphertext = tx
                    .get(box_key(request.link))
                    .await?
                    .ok_or_else(Error::hidden)?;
                if row.ciphertext_digest != Some(rtk_crypto::sha256(&ciphertext)) {
                    return Err(Error::malformed());
                }
                Zeroizing::new(ciphertext)
            }
        };
        if request.method == Method::Post && !descriptor_acquisition {
            row.redeem(
                request.fresh_key.ok_or_else(Error::malformed)?,
                request.ip,
                facts,
                now,
            )?;
            record_receipt(&mut tx, &row, request.ip, now, broker).await?;
        } else {
            observe_fetch(&mut tx, request.link, request.ip, now).await?;
        }
        if !row.ciphertext_available {
            tx.delete(box_key(request.link)).await?;
        }
        // Consumption and its receipt commit together. GET changes observation records only.
        if request.method == Method::Post && !descriptor_acquisition {
            tx.put_sequenced(StateTable::Registers, row_key(request.link), encode(&row)?)
                .await?;
            tx.put(gate_key(request.link), encode(&row.serving_gate())?)
                .await?;
        }
        tx.commit().await?;
        Ok(pages::response(
            200,
            if row.declaration.level == LinkLevel::L3 {
                "text/plain; charset=utf-8"
            } else {
                "application/octet-stream"
            },
            body.to_vec(),
        ))
    }
    /// Permission is the broker's current authenticated creator/right-holder/admin decision.
    pub async fn revoke(&self, id: LinkId, allowed: bool, expired: bool) -> Result<()> {
        if !allowed {
            return Err(Error::denied());
        }
        if !matches!(self.restore, rtk_store::RestoreDecision::Serve) {
            return Err(Error::new(
                Outcome::JournalUnavailable,
                "authority restore incomplete",
            ));
        }
        let event = AuthorityEvent::LinkEnded {
            space: self.space,
            link: id,
            end: if expired {
                LinkEnd::Expired
            } else {
                LinkEnd::Revoked
            },
        };
        rtk_store::commit_authority_event(
            self.primary,
            self.authority,
            self.lease,
            &event,
            move |tx| {
                Box::pin(async move {
                    if tx
                        .get_sequenced(StateTable::Registers, row_key(id))
                        .await?
                        .is_none()
                    {
                        return Err(StoreError::Refused(Outcome::NotFound));
                    }
                    Ok(())
                })
            },
            &self.apply,
        )
        .await?;
        Ok(())
    }
    /// The endpoint invokes this when its burn/consent/capability feeds invalidate a source.
    /// The same authoritative revocation stops the broker and every gateway; there is no timer
    /// or background poller here. Expiry remains an action-time check even before cleanup.
    pub async fn revoke_invalidated(&self, id: LinkId, facts: &ActionFacts) -> Result<bool> {
        let row = self.inspect(id).await?;
        if matches!(
            row.effective_state(facts, self.clock.now()),
            State::Burned | State::Revoked
        ) {
            self.revoke(id, true, false).await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Reserve the ticket for a proved fresh device. Retrying that same request returns
    /// the same pending notice; a second device cannot steal it. No Welcome is produced.
    pub async fn begin_ticket(
        &self,
        signed: &Signed<crate::ticket::Redemption>,
        credential: &crate::ticket::TicketCredential,
        facts: &ActionFacts,
        compute: &ComputePool,
    ) -> Result<crate::ticket::PendingTicket> {
        if !facts.rate_allowed {
            return Err(Error::new(Outcome::Overloaded, "link rate limit"));
        }
        let signed = signed.clone();
        let request = compute
            .submit(move || crate::ticket::Redemption::verify(&signed).cloned())?
            .await??;
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let mut row: LinkRecord = decode(
            &tx.get_sequenced(StateTable::Registers, row_key(request.link))
                .await?
                .ok_or_else(Error::hidden)?,
        )?;
        row.check(facts, now)?;
        if !matches!(row.declaration.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
            || row
                .credential_hash
                .is_none_or(|hash| !credential.matches(&hash))
            || row.declaration.verb == LinkVerb::JoinGuest && request.key_package.is_none()
        {
            return Err(Error::hidden());
        }
        if let Some(pending) = &row.pending {
            if pending == &request {
                let ciphertext = tx
                    .get(box_key(request.link))
                    .await?
                    .ok_or_else(Error::hidden)?;
                return Ok(crate::ticket::PendingTicket {
                    redemption: request,
                    ciphertext,
                });
            }
            return Err(Error::hidden());
        }
        let ciphertext = tx
            .get(box_key(request.link))
            .await?
            .ok_or_else(Error::hidden)?;
        row.pending = Some(request.clone());
        tx.put_sequenced(StateTable::Registers, row_key(request.link), encode(&row)?)
            .await?;
        tx.commit().await?;
        Ok(crate::ticket::PendingTicket {
            redemption: request,
            ciphertext,
        })
    }
    /// Call only after the endpoint has obtained a TicketGrant from the identity validator
    /// and ceremony. The committed receipt is the broker's observation, not MLS admission.
    pub async fn finish_ticket(
        &self,
        grant: crate::ticket::TicketGrant,
        ip: IpClass,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
    ) -> Result<crate::ticket::TicketGrant> {
        if !facts.rate_allowed {
            return Err(Error::new(Outcome::Overloaded, "link rate limit"));
        }
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let id = grant.redemption.link;
        let mut row: LinkRecord = decode(
            &tx.get_sequenced(StateTable::Registers, row_key(id))
                .await?
                .ok_or_else(Error::hidden)?,
        )?;
        row.check(facts, now)?;
        if grant.expiry <= now
            || row.pending.as_ref() != Some(&grant.redemption)
            || grant.declaration_digest
                != rtk_proto::tagged_digest("ratatoskr.link.grant/1", &row.declaration)?
        {
            return Err(Error::hidden());
        }
        row.redeem(grant.redemption.public_key.to_bytes(), ip, facts, now)?;
        row.pending = None;
        tx.delete(box_key(id)).await?;
        record_receipt(&mut tx, &row, ip, now, broker).await?;
        tx.put_sequenced(StateTable::Registers, row_key(id), encode(&row)?)
            .await?;
        tx.put(gate_key(id), encode(&row.serving_gate())?).await?;
        tx.commit().await?;
        Ok(grant)
    }
    /// Atomically enqueue the receiving endpoint's screened, MLS-sealed message and consume
    /// the per-link quota. The endpoint's screen and current facts precede each deposit.
    pub async fn deposit(
        &self,
        request: ServeRequest<'_>,
        deposit: &crate::dropbox::Deposit,
        screened: crate::dropbox::ScreenedDeposit,
        credential: Option<&crate::dropbox::DepositCredential>,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
    ) -> Result<u32> {
        if request.method != Method::Post {
            return Err(Error::denied());
        }
        if !facts.rate_allowed {
            return Err(Error::new(Outcome::Overloaded, "link rate limit"));
        }
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let mut row: LinkRecord = decode(
            &tx.get_sequenced(StateTable::Registers, row_key(request.link))
                .await?
                .ok_or_else(Error::hidden)?,
        )?;
        row.check(facts, now)?;
        row.authorize_header(request.authorization, request.gateway)?;
        if matches!(row.declaration.level, LinkLevel::L1 | LinkLevel::L2)
            && row
                .credential_hash
                .is_none_or(|hash| credential.is_none_or(|c| !c.matches(&hash)))
        {
            return Err(Error::hidden());
        }
        if !pages::supports(request.reader, row.declaration.level, LinkVerb::Post) {
            return Err(Error::new(
                Outcome::UnsupportedForReachClass,
                "deposit reader",
            ));
        }
        deposit.check(&row.declaration)?;
        if screened.link != request.link || screened.digest != deposit.digest()? {
            return Err(Error::denied());
        }
        row.redeem(
            request.fresh_key.ok_or_else(Error::malformed)?,
            request.ip,
            facts,
            now,
        )?;
        if !row.ciphertext_available {
            tx.delete(box_key(request.link)).await?;
        }
        let key = deposit_key(request.link, row.redemptions)?;
        tx.put_sequenced(StateTable::Registers, key, screened.sealed_message)
            .await?;
        record_receipt(&mut tx, &row, request.ip, now, broker).await?;
        tx.put_sequenced(StateTable::Registers, row_key(request.link), encode(&row)?)
            .await?;
        tx.put(gate_key(request.link), encode(&row.serving_gate())?)
            .await?;
        tx.commit().await?;
        Ok(row.redemptions)
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct FetchObservations {
    count: u64,
    ips: std::collections::BTreeMap<IpClass, u64>,
}
async fn observe_fetch<T: ApplyTxn>(
    tx: &mut T,
    id: LinkId,
    ip: IpClass,
    now: Timestamp,
) -> Result<()> {
    let mut observations: FetchObservations = match tx
        .get_sequenced(StateTable::Receipts, fetch_key(id))
        .await?
    {
        Some(b) => decode(&b)?,
        None => FetchObservations::default(),
    };
    observations.count = observations
        .count
        .checked_add(1)
        .ok_or_else(Error::denied)?;
    let count = observations.ips.entry(ip).or_default();
    *count = count.saturating_add(1);
    let event = DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.link.fetch/1",
        &(id, observations.count),
    )?);
    tx.put_sequenced(StateTable::Receipts, event, encode(&(id, ip, now))?)
        .await?;
    tx.put_sequenced(StateTable::Receipts, fetch_key(id), encode(&observations)?)
        .await?;
    Ok(())
}
fn fetch_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.fetch-count/1", id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}
pub struct ServeRequest<'a> {
    pub link: LinkId,
    pub method: Method,
    pub fresh_key: Option<[u8; 32]>,
    pub authorization: Option<&'a str>,
    pub gateway: Option<PrincipalId>,
    pub reader: rtk_types::ReachClass,
    pub ip: IpClass,
}
pub struct BrokerSigner<'a> {
    pub id: BrokerId,
    pub key: &'a SigningKey,
    pub compute: Arc<ComputePool>,
}
pub struct GatewayRead {
    link: LinkId,
    space: SpaceId,
    expiry: Timestamp,
    body: Zeroizing<Vec<u8>>,
    ledger: LedgerId,
}
impl GatewayRead {
    /// Call after the gateway's current authority, burn and author-consent checks and after
    /// its read disclosure is started in rtk-labels. An OPAQUE session is never a credential.
    pub fn authorized(
        declaration: &Declaration,
        ledger: &rtk_labels::DisclosureLedger,
        id: LedgerId,
        body: Zeroizing<Vec<u8>>,
        effect_key: &rtk_crypto::EffectKey,
        now: Timestamp,
    ) -> Result<Self> {
        let entry = ledger.entry(id).ok_or_else(|| {
            Error::new(Outcome::JournalUnavailable, "missing gateway read intent")
        })?;
        if declaration.level != LinkLevel::L3
            || entry.intent().path != DisclosurePath::GatewayRead
            || entry.intent().space != declaration.space
            || entry.state() != DisclosureState::Possible
            || !entry.live(now)
            || entry.intent().object != crate::machine::disclosed_object(declaration)
            || entry.intent().recipient_class != rtk_proto::RecipientClass::Gateway
            || body.len() > crate::linkbox::MAX_BOX_BYTES
        {
            return Err(Error::denied());
        }
        let commitment = rtk_crypto::args_commitment(
            effect_key,
            "link.gateway-read",
            &(
                declaration.link,
                &declaration.scope,
                rtk_crypto::sha256(&body),
            ),
            &declaration.space,
            &entry.attempt().effect_id,
        )?;
        if commitment != entry.attempt().args_commitment.0 {
            return Err(Error::denied());
        }
        Ok(Self {
            link: declaration.link,
            space: declaration.space,
            expiry: declaration
                .expiry
                .min(entry.intent().expiry.ok_or_else(Error::denied)?),
            body,
            ledger: id,
        })
    }
    /// Use a distinct ledger ID for every read. The commitment binds both the immutable
    /// scope and plaintext digest; the store consumes the intent at the response commit.
    pub fn disclosure_event(
        declaration: &Declaration,
        body: &[u8],
        id: LedgerId,
        mut attempt: rtk_proto::AttemptRecord,
        key: &rtk_crypto::EffectKey,
        signer: &SigningKey,
    ) -> Result<rtk_proto::AttemptEvent> {
        if declaration.level != LinkLevel::L3 {
            return Err(Error::denied());
        }
        attempt.disclosure_ref = Some(id);
        attempt.args_commitment = rtk_proto::ArgsCommitment(rtk_crypto::args_commitment(
            key,
            "link.gateway-read",
            &(
                declaration.link,
                &declaration.scope,
                rtk_crypto::sha256(body),
            ),
            &declaration.space,
            &attempt.effect_id,
        )?);
        let intent = rtk_proto::DisclosureIntent {
            ledger_id: id,
            attempt_id: attempt.attempt_id,
            space: declaration.space,
            object: crate::machine::disclosed_object(declaration),
            path: DisclosurePath::GatewayRead,
            recipient_class: rtk_proto::RecipientClass::Gateway,
            host_operated: declaration
                .gateway
                .as_ref()
                .is_none_or(|g| !g.declaration.independent()),
            actor: attempt.executor,
            time: attempt.time,
            expiry: Some(declaration.expiry),
        };
        Ok(rtk_proto::AttemptEvent::new(
            Signed::sign(attempt, signer)?,
            Some(Signed::sign(intent, signer)?),
            std::collections::BTreeSet::new(),
        )?)
    }
}
fn instructions(row: &LinkRecord) -> http::Response<Zeroizing<Vec<u8>>> {
    pages::Instructions {
        level: row.declaration.level,
        verb: row.declaration.verb,
        mode: row.declaration.mode,
        admission_key: row.declaration.admission_key,
    }
    .render(pages::Format::PlainText)
}
async fn record_receipt<T: ApplyTxn>(
    tx: &mut T,
    row: &LinkRecord,
    ip: IpClass,
    now: Timestamp,
    broker: &BrokerSigner<'_>,
) -> Result<()> {
    let receipt = Receipt::new(
        ReceiptKind::LinkRedeemed,
        ReceiptSubject::Link {
            link: row.declaration.link,
            ip_class: ip.as_str().into(),
        },
        Issuer::Broker(broker.id),
        now,
    )?;
    let signer = broker.key.clone();
    let signed = broker
        .compute
        .submit(move || Signed::sign(receipt, &signer))?
        .await??;
    let key = receipt_key(row.declaration.link, row.redemptions)?;
    tx.put_sequenced(StateTable::Receipts, key, encode(&signed)?)
        .await?;
    Ok(())
}
fn receipt_key(id: LinkId, redemption: u32) -> Result<DedupKey> {
    Ok(DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.link-redeemed",
        &(id, redemption),
    )?))
}
fn deposit_key(id: LinkId, redemption: u32) -> Result<DedupKey> {
    Ok(DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.link.deposit.outbox/1",
        &(id, redemption),
    )?))
}
pub fn row_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.row/1", id)
}
fn ended_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.end/1", id)
}
fn declaration_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.declaration/1", id)
}
fn key(domain: &[u8], id: LinkId) -> DedupKey {
    let mut bytes = domain.to_vec();
    bytes.extend_from_slice(id.as_bytes());
    DedupKey(rtk_crypto::sha256(&bytes))
}
fn encode<T: serde::Serialize>(value: &T) -> StoreResult<Vec<u8>> {
    rtk_codec::to_vec(value).map_err(|_| StoreError::Refused(Outcome::Malformed))
}
fn decode<T: serde::de::DeserializeOwned + serde::Serialize>(bytes: &[u8]) -> StoreResult<T> {
    rtk_codec::from_slice(bytes).map_err(|_| StoreError::Refused(Outcome::Malformed))
}

fn box_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.ciphertext/1", id)
}
fn gate_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.serving-gate/1", id)
}
