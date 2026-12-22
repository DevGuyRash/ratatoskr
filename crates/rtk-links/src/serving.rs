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
use std::sync::{Arc, Mutex, Weak};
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
        apply_link_end(tx, link, end).await
    })
}

/// The link domain's part of applying a `LinkEnded` authority event: a tombstone that outlives
/// even a restore from a backup older than the link's creation, the row's ending state, and the
/// ciphertext's deletion. An assembler whose own authority applier handles every other category
/// calls this from its `LinkEnded` arm so that revocation and replay agree.
pub async fn apply_link_end<T: ApplyTxn>(
    tx: &mut T,
    link: LinkId,
    end: LinkEnd,
) -> StoreResult<()> {
    let state = match end {
        LinkEnd::Revoked => State::Revoked,
        LinkEnd::Expired => State::Expired,
        LinkEnd::ServingRevoked => State::ServingRevoked,
    };
    tx.put(ended_key(link), vec![1]).await?;
    tx.delete(box_key(link)).await?;
    if let Some(bytes) = tx
        .get_sequenced(StateTable::Registers, row_key(link))
        .await?
    {
        let mut row: LinkRecord = decode(&bytes)?;
        if row.state == State::Live {
            row.end(state);
        }
        tx.put(gate_key(link), encode(&row.serving_gate())?).await?;
        tx.put_sequenced(StateTable::Registers, row_key(link), encode(&row)?)
            .await?;
    }
    Ok(())
}

/// Request-owned deposit reservations shared by one broker sequencer's store handles.
/// Dropping a request releases its reservation; durable quota stays in the primary store.
#[derive(Default)]
pub struct PendingDeposits(Mutex<Vec<(SpaceId, LinkId, Weak<()>)>>);

/// Current restore health is a required assembly input. Following backup restore it must come
/// from `rtk_store::decide_restore`, not a user/configuration assertion.
pub struct LinkStore<'a, P: JournalApplier, J> {
    pub primary: &'a P,
    pub authority: &'a J,
    pub space: SpaceId,
    pub lease: SequencerLease,
    pub restore: &'a rtk_store::RestoreDecision,
    pub clock: &'a dyn rtk_env::Clock,
    /// Share one list across this broker sequencer's LinkStore handles. Weak tokens reserve
    /// in-flight quota without storage locks; dropping the request releases its token.
    /// Durable quota and replay checks still run under the fence on both sides of screening.
    pub pending_deposits: &'a PendingDeposits,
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
    /// Receive the creator's signed frame and verify it against the broker's evidence projection.
    pub async fn create_request(
        &self,
        request: Signed<crate::wire::CreateRequest>,
        certificate: rtk_proto::DeviceCertificate,
        ledger: rtk_labels::DisclosureLedger,
        compute: &ComputePool,
    ) -> Result<()> {
        let now = self.clock.now();
        let (row, sealed) = compute
            .submit(move || {
                crate::wire::CreateRequest::verify(request, &certificate, &ledger, now)
            })?
            .await??;
        self.create(row, sealed).await
    }
    /// Create an L0 handle from the creating device's signed request (see
    /// [`crate::wire::CreateHandle`]); the broker's own journaled commit is its only ledger.
    pub async fn create_handle(
        &self,
        request: Signed<crate::wire::CreateHandle>,
        certificate: rtk_proto::DeviceCertificate,
        compute: &ComputePool,
    ) -> Result<()> {
        let now = self.clock.now();
        let (row, sealed) = compute
            .submit(move || crate::wire::CreateHandle::verify(request, &certificate, now))?
            .await??;
        self.create(row, sealed).await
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
        let ledger_key = DedupKey(rtk_proto::tagged_digest(
            "ratatoskr.link.creation-ledger/1",
            &row.declaration.ledger,
        )?);
        if tx
            .get_sequenced(StateTable::Registers, ledger_key)
            .await?
            .is_some()
        {
            return Err(Error::denied());
        }
        rtk_env::failpoint!("links.before_create")
            .map_err(|_| Error::new(Outcome::JournalUnavailable, "creation interrupted"))?;
        if let Some(ciphertext) = ciphertext {
            tx.put(box_key(id), ciphertext).await?;
        }
        index_link(
            &mut tx,
            row.declaration.space,
            id,
            row.declaration.expiry,
            self.clock.now(),
        )
        .await?;
        tx.put_sequenced(StateTable::Registers, ledger_key, encode(&id)?)
            .await?;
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
    /// The space's links in ID order after `after`, at most `limit` (the space index is
    /// bounded; see [`MAX_SPACE_LINKS`]). Each is read under the fence, so an entry whose row
    /// is gone is skipped rather than reported.
    pub async fn list(&self, after: Option<LinkId>, limit: usize) -> Result<Vec<LinkRecord>> {
        let mut tx = self.current().await?;
        let index: SpaceIndex = tx
            .get_sequenced(StateTable::Registers, index_key(self.space))
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?
            .unwrap_or_default();
        let ids: Vec<LinkId> = index
            .0
            .keys()
            .filter(|id| after.is_none_or(|after| **id > after))
            .take(limit.min(256))
            .copied()
            .collect();
        let mut rows = Vec::with_capacity(ids.len());
        for id in ids {
            let Some(bytes) = tx.get_sequenced(StateTable::Registers, row_key(id)).await? else {
                continue;
            };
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
            rows.push(row);
        }
        Ok(rows)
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
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        broker: &BrokerSigner<'_>,
    ) -> Result<http::Response<Zeroizing<Vec<u8>>>> {
        let result = uniform(async {
            let facts = facts.await?;
            self.serve_inner(request, &facts, broker).await
        })
        .await;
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
    ) -> Result<http::Response<Zeroizing<Vec<u8>>>> {
        if !facts.rate_allowed {
            return Err(Error::new(Outcome::Overloaded, "link rate limit"));
        }
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let gate: ServingGate = decode(
            &tx.get(gate_key(request.link))
                .await?
                .ok_or_else(Error::hidden)?,
        )?;
        gate.check(facts, now)?;
        // L3 bearer authentication and instructions belong to the named gateway. The
        // broker accepts only its signed device claims, never reader credentials.
        if gate.level == LinkLevel::L3 {
            return Err(Error::hidden());
        }
        let bytes = tx
            .get_sequenced(StateTable::Registers, row_key(request.link))
            .await?
            .ok_or_else(Error::hidden)?;
        let mut row: LinkRecord = decode(&bytes)?;
        row.check(facts, now)?;
        if (request.method == Method::Get && row.declaration.mode == RetrievalMode::Once)
            || row.declaration.level == LinkLevel::L0
        {
            return Ok(instructions(&row, facts));
        }
        let ticket_acquisition =
            matches!(row.declaration.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
                && request.method == Method::Post;
        let deposit_descriptor = row.declaration.verb == LinkVerb::Post
            && matches!(row.declaration.level, LinkLevel::L1 | LinkLevel::L2);
        let descriptor_acquisition = ticket_acquisition || deposit_descriptor;
        if row.declaration.verb != LinkVerb::View && !descriptor_acquisition {
            return Ok(instructions(&row, facts));
        }
        let ciphertext = tx
            .get(box_key(request.link))
            .await?
            .ok_or_else(Error::hidden)?;
        let expected = row.ciphertext_digest;
        let body = broker
            .compute
            .submit(move || {
                if expected != Some(rtk_crypto::sha256(&ciphertext)) {
                    return Err(Error::malformed());
                }
                Ok::<_, Error>(Zeroizing::new(ciphertext))
            })?
            .await??;
        if request.method == Method::Post && !descriptor_acquisition {
            row.redeem(request.ip, facts, now)?;
            record_receipt(&mut tx, &row, request.ip, now, broker).await?;
        } else {
            observe_fetch(&mut tx, request.link, request.ip).await?;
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
            "application/octet-stream",
            body.to_vec(),
        ))
    }
    /// Liveness/consumption authorization for a separately authenticated gateway. The frame
    /// and response contain no bearer value or plaintext. A new call is required on every read.
    pub async fn authorize_gateway(
        &self,
        signed: Signed<crate::gateway::ReadRequest>,
        certificate: rtk_proto::DeviceCertificate,
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        broker: &BrokerSigner<'_>,
    ) -> Result<Signed<crate::gateway::ReadPermit>> {
        uniform(async {
            let facts = facts.await?;
            self.authorize_gateway_inner(signed, certificate, &facts, broker)
                .await
        })
        .await
    }
    async fn authorize_gateway_inner(
        &self,
        signed: Signed<crate::gateway::ReadRequest>,
        certificate: rtk_proto::DeviceCertificate,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
    ) -> Result<Signed<crate::gateway::ReadPermit>> {
        let (request, principal) = broker
            .compute
            .submit(move || {
                signed.verify(&certificate.device_key)?;
                Ok::<_, Error>((signed.statement, certificate.principal))
            })?
            .await??;
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let mut row: LinkRecord = decode(
            &tx.get_sequenced(StateTable::Registers, row_key(request.link))
                .await?
                .ok_or_else(Error::hidden)?,
        )?;
        row.check(facts, now)?;
        let d = row.declaration.clone();
        let scope_digest = broker.compute.submit(move || d.scope.digest())?.await??;
        if request.space != self.space
            || request.expiry <= now
            || request.expiry > row.declaration.expiry
            || request.scope_digest != scope_digest
            || row.declaration.level != LinkLevel::L3
            || row.declaration.verb != LinkVerb::View
            || row
                .declaration
                .gateway
                .as_ref()
                .is_none_or(|g| g.principal != principal)
            || (request.method == Method::Get && row.declaration.mode == RetrievalMode::Once)
        {
            return Err(Error::hidden());
        }
        let key = DedupKey(rtk_proto::tagged_digest(
            "ratatoskr.gateway.read/1",
            &request.ledger,
        )?);
        if tx.get_sequenced(StateTable::Receipts, key).await?.is_some() {
            return Err(Error::hidden());
        }
        tx.put_sequenced(StateTable::Receipts, key, encode(&(request.link, now))?)
            .await?;
        if request.method == Method::Post {
            row.redeem(request.ip, facts, now)?;
            record_receipt(&mut tx, &row, request.ip, now, broker).await?;
            tx.put_sequenced(StateTable::Registers, row_key(request.link), encode(&row)?)
                .await?;
            tx.put(gate_key(request.link), encode(&row.serving_gate())?)
                .await?;
        } else {
            observe_fetch(&mut tx, request.link, request.ip).await?;
        }
        let key = broker.key.clone();
        let permit = broker
            .compute
            .submit(move || Signed::sign(crate::gateway::ReadPermit { request, at: now }, &key))?
            .await??;
        tx.commit().await?;
        Ok(permit)
    }
    /// Permission is the broker's current authenticated creator/right-holder/admin decision.
    pub async fn revoke(
        &self,
        id: LinkId,
        allowed: bool,
        expired: bool,
    ) -> Result<rtk_store::AppendOutcome> {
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
        let clock = self.clock;
        Ok(rtk_store::commit_authority_event(
            self.primary,
            self.authority,
            self.lease,
            &event,
            move |tx| {
                let now = clock.now();
                Box::pin(async move {
                    let bytes = tx
                        .get_sequenced(StateTable::Registers, row_key(id))
                        .await?
                        .ok_or(StoreError::Refused(Outcome::NotFound))?;
                    let row: LinkRecord = decode(&bytes)?;
                    if row.state != State::Live || (!expired && row.state(now) != State::Live) {
                        return Err(StoreError::Refused(Outcome::NotFound));
                    }
                    Ok(())
                })
            },
            &self.apply,
        )
        .await?)
    }
    /// Receive a signed invalidation from the creator endpoint. Certificate provenance comes
    /// from the broker's admitted device history; current loss of authority may itself be the cause.
    pub async fn invalidate(
        &self,
        signed: Signed<crate::wire::InvalidateLink>,
        certificate: rtk_proto::DeviceCertificate,
        compute: &ComputePool,
    ) -> Result<()> {
        let event = compute
            .submit(move || {
                signed.verify(&certificate.device_key)?;
                if signed.statement.device != certificate.device {
                    return Err(Error::denied());
                }
                Ok::<_, Error>((signed.statement, certificate.principal))
            })?
            .await??;
        let row = self.inspect(event.0.link).await?;
        if event.0.space != self.space
            || row.declaration.device != event.0.device
            || row.declaration.creator != event.1
        {
            return Err(Error::denied());
        }
        self.end_serving(event.0).await
    }
    async fn end_serving(&self, event: crate::wire::InvalidateLink) -> Result<()> {
        if !matches!(self.restore, rtk_store::RestoreDecision::Serve) {
            return Err(Error::new(
                Outcome::JournalUnavailable,
                "authority restore incomplete",
            ));
        }
        let id = event.link;
        let clock = self.clock;
        let event = AuthorityEvent::LinkEnded {
            space: self.space,
            link: id,
            end: LinkEnd::ServingRevoked,
        };
        rtk_store::commit_authority_event(
            self.primary,
            self.authority,
            self.lease,
            &event,
            move |tx| {
                let now = clock.now();
                Box::pin(async move {
                    let bytes = tx
                        .get_sequenced(StateTable::Registers, row_key(id))
                        .await?
                        .ok_or(StoreError::Refused(Outcome::NotFound))?;
                    let row: LinkRecord = decode(&bytes)?;
                    if row.state(now) != State::Live {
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
    /// Broker-local feed processing uses the same durable serving-revoked event as the wire path.
    pub async fn revoke_invalidated(&self, id: LinkId, facts: &ActionFacts) -> Result<bool> {
        let row = self.inspect(id).await?;
        if row.effective_state(facts, self.clock.now()) == State::ServingRevoked {
            let cause = if facts.burned {
                crate::wire::InvalidationCause::Burn
            } else if !facts.author_allows {
                crate::wire::InvalidationCause::AuthorTightening
            } else {
                crate::wire::InvalidationCause::CreatorAuthorityLost
            };
            self.end_serving(crate::wire::InvalidateLink {
                link: id,
                space: self.space,
                device: row.declaration.device,
                cause,
            })
            .await?;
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
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        compute: &ComputePool,
    ) -> Result<crate::ticket::PendingTicket> {
        uniform(async {
            let facts = facts.await?;
            self.begin_ticket_inner(signed, credential, &facts, compute)
                .await
        })
        .await
    }
    async fn begin_ticket_inner(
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
        signed: Signed<crate::wire::ConsumeTicket>,
        certificate: rtk_proto::DeviceCertificate,
        ip: IpClass,
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        broker: &BrokerSigner<'_>,
    ) -> Result<()> {
        uniform(async {
            let facts = facts.await?;
            self.finish_ticket_inner(signed, certificate, ip, &facts, broker)
                .await
        })
        .await
    }
    async fn finish_ticket_inner(
        &self,
        signed: Signed<crate::wire::ConsumeTicket>,
        certificate: rtk_proto::DeviceCertificate,
        ip: IpClass,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
    ) -> Result<()> {
        if !facts.rate_allowed {
            return Err(Error::new(Outcome::Overloaded, "link rate limit"));
        }
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let (grant, certificate) = broker
            .compute
            .submit(move || {
                signed.verify(&certificate.device_key)?;
                Ok::<_, Error>((signed.statement, certificate))
            })?
            .await??;
        let id = grant.redemption.link;
        let mut row: LinkRecord = decode(
            &tx.get_sequenced(StateTable::Registers, row_key(id))
                .await?
                .ok_or_else(Error::hidden)?,
        )?;
        row.check(facts, now)?;
        let declaration = row.declaration.clone();
        let digest = broker
            .compute
            .submit(move || rtk_proto::tagged_digest("ratatoskr.link.grant/1", &declaration))?
            .await??;
        if certificate.device != row.declaration.device
            || certificate.principal != row.declaration.creator
            || grant.device != certificate.device
            || grant.space != self.space
            || grant.expiry <= now
            || row.pending.as_ref() != Some(&grant.redemption)
            || grant.declaration_digest != digest
        {
            return Err(Error::hidden());
        }
        row.redeem(ip, facts, now)?;
        row.pending = None;
        tx.delete(box_key(id)).await?;
        record_receipt(&mut tx, &row, ip, now, broker).await?;
        tx.put_sequenced(StateTable::Registers, row_key(id), encode(&row)?)
            .await?;
        tx.put(gate_key(id), encode(&row.serving_gate())?).await?;
        tx.commit().await?;
        Ok(())
    }
    /// Admit and reserve quota under a short fence, then screen with no transaction open.
    /// Reopen the fence and recheck liveness, credentials, replay and quota before accepting.
    /// Refusal or cancellation releases the request's reservation, without an async cleanup
    /// task or a durable quota debit. The entire operation, including screening, is uniform.
    pub async fn deposit<F>(
        &self,
        request: ServeRequest<'_>,
        deposit: &crate::dropbox::Deposit,
        screen: impl FnOnce(Declaration, crate::dropbox::Deposit) -> F,
        credential: Option<&crate::dropbox::DepositCredential>,
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        broker: &BrokerSigner<'_>,
    ) -> Result<u32>
    where
        F: std::future::Future<
                Output = Result<(
                    crate::dropbox::ScreenedDeposit,
                    rtk_proto::DeviceCertificate,
                )>,
            >,
    {
        uniform(async {
            let facts = facts.await?;
            self.deposit_inner(request, deposit, screen, credential, &facts, broker, None)
                .await
        })
        .await
    }
    /// Gateway device-authenticated L3 posts carry no reader bearer. The broker checks the
    /// named gateway, ciphertext digest, liveness and replay ID before contacting the receiver.
    pub async fn deposit_gateway<F>(
        &self,
        signed: Signed<crate::gateway::PostRequest>,
        certificate: rtk_proto::DeviceCertificate,
        deposit: &crate::dropbox::Deposit,
        screen: impl FnOnce(Declaration, crate::dropbox::Deposit) -> F,
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        broker: &BrokerSigner<'_>,
    ) -> Result<Signed<crate::gateway::PostPermit>>
    where
        F: std::future::Future<
                Output = Result<(
                    crate::dropbox::ScreenedDeposit,
                    rtk_proto::DeviceCertificate,
                )>,
            >,
    {
        uniform(async {
            let facts = facts.await?;
            let (claim, principal) = broker
                .compute
                .submit(move || {
                    signed.verify(&certificate.device_key)?;
                    Ok::<_, Error>((signed.statement, certificate.principal))
                })?
                .await??;
            let request = ServeRequest {
                link: claim.link,
                method: Method::Post,
                authorization: None,
                gateway: None,
                ip: claim.ip,
            };
            let redemption = self
                .deposit_inner(
                    request,
                    deposit,
                    screen,
                    None,
                    &facts,
                    broker,
                    Some((&claim, principal)),
                )
                .await?;
            let at = self.clock.now();
            let key = broker.key.clone();
            Ok(broker
                .compute
                .submit(move || {
                    Signed::sign(
                        crate::gateway::PostPermit {
                            request: claim,
                            redemption,
                            at,
                        },
                        &key,
                    )
                })?
                .await??)
        })
        .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn deposit_inner<F>(
        &self,
        request: ServeRequest<'_>,
        deposit: &crate::dropbox::Deposit,
        screen: impl FnOnce(Declaration, crate::dropbox::Deposit) -> F,
        credential: Option<&crate::dropbox::DepositCredential>,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
        gateway: Option<(&crate::gateway::PostRequest, PrincipalId)>,
    ) -> Result<u32>
    where
        F: std::future::Future<
                Output = Result<(
                    crate::dropbox::ScreenedDeposit,
                    rtk_proto::DeviceCertificate,
                )>,
            >,
    {
        let (tx, row, _) = self
            .admit_deposit(&request, deposit, credential, facts, broker, gateway)
            .await?;
        let reservation = Arc::new(());
        {
            let mut pending = self.pending_deposits.0.lock().map_err(|_| {
                Error::new(Outcome::JournalUnavailable, "deposit admission unavailable")
            })?;
            pending.retain(|(_, _, entry)| entry.strong_count() != 0);
            let active = pending
                .iter()
                .filter(|(space, link, _)| *space == self.space && *link == request.link)
                .count();
            if row
                .declaration
                .uses
                .is_some_and(|uses| active >= uses.saturating_sub(row.redemptions) as usize)
            {
                return Err(Error::hidden());
            }
            pending.push((self.space, request.link, Arc::downgrade(&reservation)));
        }
        tx.commit().await?;
        let declaration = row.declaration.clone();
        let encrypted = deposit.clone();
        let (screened, receiver) = screen(declaration.clone(), encrypted.clone()).await?;
        let screened = broker
            .compute
            .submit(move || {
                screened.verify(&declaration, &encrypted, &receiver)?;
                Ok::<_, Error>(screened)
            })?
            .await??;
        let (mut tx, mut row, replay_key) = self
            .admit_deposit(&request, deposit, credential, facts, broker, gateway)
            .await?;
        let now = self.clock.now();
        if let Some(key) = replay_key {
            tx.put_sequenced(StateTable::Receipts, key, encode(&(request.link, now))?)
                .await?;
        }
        row.redeem(request.ip, facts, now)?;
        if !row.ciphertext_available {
            tx.delete(box_key(request.link)).await?;
        }
        let key = deposit_key(request.link, row.redemptions)?;
        tx.put_sequenced(StateTable::Registers, key, encode(&screened)?)
            .await?;
        record_receipt(&mut tx, &row, request.ip, now, broker).await?;
        tx.put_sequenced(StateTable::Registers, row_key(request.link), encode(&row)?)
            .await?;
        tx.put(gate_key(request.link), encode(&row.serving_gate())?)
            .await?;
        tx.commit().await?;
        Ok(row.redemptions)
    }
    #[allow(clippy::too_many_arguments)]
    async fn admit_deposit(
        &self,
        request: &ServeRequest<'_>,
        deposit: &crate::dropbox::Deposit,
        credential: Option<&crate::dropbox::DepositCredential>,
        facts: &ActionFacts,
        broker: &BrokerSigner<'_>,
        gateway: Option<(&crate::gateway::PostRequest, PrincipalId)>,
    ) -> Result<(P::ApplyTxn, LinkRecord, Option<DedupKey>)> {
        if request.method != Method::Post {
            return Err(Error::denied());
        }
        if !facts.rate_allowed {
            return Err(Error::new(Outcome::Overloaded, "link rate limit"));
        }
        let mut tx = self.current().await?;
        let now = self.clock.now();
        let row: LinkRecord = decode(
            &tx.get_sequenced(StateTable::Registers, row_key(request.link))
                .await?
                .ok_or_else(Error::hidden)?,
        )?;
        row.check(facts, now)?;
        if row.declaration.verb != LinkVerb::Post {
            return Err(Error::hidden());
        }
        let mut replay_key = None;
        if row.declaration.level == LinkLevel::L3 {
            let (claim, principal) = gateway.ok_or_else(Error::hidden)?;
            if claim.space != self.space
                || claim.expiry <= now
                || claim.expiry > row.declaration.expiry
                || row
                    .declaration
                    .gateway
                    .as_ref()
                    .is_none_or(|g| g.principal != principal)
            {
                return Err(Error::hidden());
            }
            let encrypted = deposit.clone();
            let digest = broker.compute.submit(move || encrypted.digest())?.await??;
            if digest != claim.deposit_digest {
                return Err(Error::hidden());
            }
            let key = DedupKey(rtk_proto::tagged_digest(
                "ratatoskr.gateway.post/1",
                &(principal, claim.request),
            )?);
            if tx.get_sequenced(StateTable::Receipts, key).await?.is_some() {
                return Err(Error::hidden());
            }
            replay_key = Some(key);
        } else if gateway.is_some() {
            return Err(Error::hidden());
        }
        if matches!(row.declaration.level, LinkLevel::L1 | LinkLevel::L2)
            && row
                .credential_hash
                .is_none_or(|hash| credential.is_none_or(|c| !c.matches(&hash)))
        {
            return Err(Error::hidden());
        }
        Ok((tx, row, replay_key))
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct FetchObservations {
    count: u64,
    ips: std::collections::BTreeMap<IpClass, u64>,
}
async fn observe_fetch<T: ApplyTxn>(tx: &mut T, id: LinkId, ip: IpClass) -> Result<()> {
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
    tx.put_sequenced(StateTable::Receipts, fetch_key(id), encode(&observations)?)
        .await?;
    Ok(())
}
fn fetch_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.fetch-count/1", id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Method {
    Get,
    Post,
}
pub struct ServeRequest<'a> {
    pub link: LinkId,
    pub method: Method,
    pub authorization: Option<&'a str>,
    pub gateway: Option<PrincipalId>,
    pub ip: IpClass,
}
pub struct BrokerSigner<'a> {
    pub id: BrokerId,
    pub key: &'a SigningKey,
    pub compute: Arc<ComputePool>,
}
pub struct GatewayRead {
    pub(crate) link: LinkId,
    pub(crate) space: SpaceId,
    pub(crate) expiry: Timestamp,
    pub(crate) body: Zeroizing<Vec<u8>>,
    pub(crate) ledger: LedgerId,
    pub(crate) scope_digest: [u8; 32],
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
            scope_digest: declaration.scope.digest()?,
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
pub(crate) fn instructions(
    row: &LinkRecord,
    facts: &ActionFacts,
) -> http::Response<Zeroizing<Vec<u8>>> {
    pages::Instructions {
        level: row.declaration.level,
        verb: row.declaration.verb,
        mode: row.declaration.mode,
        admission_key: facts.admission_key,
    }
    .render()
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

/// The most links one space's index keeps. Entries expired for longer than the ledger detail
/// retention (C1) are dropped to make room; a space with this many unexpired links refuses
/// another.
pub const MAX_SPACE_LINKS: usize = 4096;
/// The per-space link index: every link of a space with its serving expiry, in ID order.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct SpaceIndex(std::collections::BTreeMap<LinkId, Timestamp>);
fn index_key(space: SpaceId) -> DedupKey {
    DedupKey(rtk_crypto::sha256(
        &[b"ratatoskr.link.space-index/1".as_slice(), space.as_bytes()].concat(),
    ))
}
async fn index_link<T: ApplyTxn>(
    tx: &mut T,
    space: SpaceId,
    id: LinkId,
    expiry: Timestamp,
    now: Timestamp,
) -> Result<()> {
    let mut index: SpaceIndex = tx
        .get_sequenced(StateTable::Registers, index_key(space))
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or_default();
    if index.0.len() >= MAX_SPACE_LINKS {
        let horizon = now
            .checked_sub(rtk_types::defaults::LEDGER_DETAIL_RETENTION)
            .unwrap_or(Timestamp::UNIX_EPOCH);
        index.0.retain(|_, expiry| *expiry > horizon);
        if index.0.len() >= MAX_SPACE_LINKS {
            return Err(Error::new(Outcome::Overloaded, "space link limit"));
        }
    }
    index.0.insert(id, expiry);
    tx.put_sequenced(StateTable::Registers, index_key(space), encode(&index)?)
        .await?;
    Ok(())
}

fn box_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.ciphertext/1", id)
}
fn gate_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.serving-gate/1", id)
}

/// Covers fact lookup, validation, storage and every hidden result with one response floor.
pub(crate) async fn uniform<T>(
    operation: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    let release = tokio::time::Instant::now() + std::time::Duration::from_millis(25);
    let result = operation.await;
    tokio::time::sleep_until(release).await;
    result
}
