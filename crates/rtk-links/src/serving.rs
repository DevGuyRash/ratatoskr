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
        apply_link_end(tx, link, end).await
    })
}

/// The link domain's part of applying a `LinkEnded` authority event: a tombstone that outlives
/// even a restore from a backup older than the link's creation, the row's ending state, and the
/// deletion of the ciphertext and of every deposit and reservation still waiting on it. An
/// assembler whose own authority applier handles every other category calls this from its
/// `LinkEnded` arm so that revocation and replay agree.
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
        // A used-up join link can still be revoked: it stops answering its redeemers.
        let used = row.state == State::Consumed && row.declaration.verb == LinkVerb::JoinGuest;
        if row.state == State::Live || used {
            row.end(state);
        }
        tx.put(gate_key(link), encode(&row.serving_gate())?).await?;
        tx.put_sequenced(StateTable::Registers, row_key(link), encode(&row)?)
            .await?;
        crate::queue::end_waiting(tx, row.declaration.space, link).await?;
        crate::tickets::end_waiting(tx, row.declaration.space, link).await?;
    }
    Ok(())
}

/// Bounded index scan. A stored candidate still needs the broker's action-time checks.
pub struct InventoryRows<T> {
    pub tx: T,
    space: SpaceId,
    pub now: Timestamp,
    rows: std::collections::btree_map::IntoIter<LinkId, Timestamp>,
}
impl<T: ApplyTxn> InventoryRows<T> {
    pub async fn next_candidate(&mut self) -> Result<Option<LinkRecord>> {
        for (id, expiry) in self.rows.by_ref() {
            if expiry <= self.now {
                continue;
            }
            let bytes = self
                .tx
                .get_sequenced(StateTable::Registers, row_key(id))
                .await?
                .ok_or_else(|| Error::new(Outcome::JournalUnavailable, "missing indexed link"))?;
            let row: LinkRecord = decode(&bytes)?;
            let d = row.declaration();
            if d.link != id || d.space != self.space || d.expiry != expiry {
                return Err(Error::new(Outcome::Fenced, "link index mismatch"));
            }
            if row.state(self.now) == State::Live
                && !crate::tickets::creator_left(&mut self.tx, &row).await?
            {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }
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
            let mut tx = self
                .primary
                .begin_apply(
                    JournalKind::Authority,
                    Scope::Space(self.space),
                    Some(self.lease),
                )
                .await?;
            // Keep the scope fence across the comparison, including when a durable
            // revocation has yet to apply, without holding SQLite's shard writer.
            tx.release_writer().await?;
            let head = self.authority.head(Scope::Space(self.space)).await?;
            tx.reacquire_writer().await?;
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
        crate::tickets::bind_stay(&mut tx, &row.declaration).await?;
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
        rtk_store::audit::Observation {
            action: rtk_store::audit::Action::LinkCreated {
                link: id,
                exports_content: row.declaration.verb == LinkVerb::View
                    && row.declaration.level != LinkLevel::L0,
            },
            actor: row.declaration.device,
            at: self.clock.now(),
            generation: self.lease.generation,
        }
        .apply(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Scan candidates and their serving inputs under the same authority fence (§13.8).
    pub async fn inventory_rows(&self) -> Result<InventoryRows<P::ApplyTxn>> {
        let mut tx = self.current().await?;
        let index = space_index(&mut tx, self.space).await?;
        Ok(InventoryRows {
            tx,
            space: self.space,
            now: self.clock.now(),
            rows: index.0.into_iter(),
        })
    }
    /// The space's links in ID order after `after`, at most `limit` (the space index is
    /// bounded; see [`MAX_SPACE_LINKS`]). Each is read under the fence, so an entry whose row
    /// is gone is skipped rather than reported.
    pub async fn list(&self, after: Option<LinkId>, limit: usize) -> Result<Vec<LinkRecord>> {
        let mut tx = self.current().await?;
        let index = space_index(&mut tx, self.space).await?;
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
            project_departure(&mut tx, &mut row).await?;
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
    /// A bounded page under one store transaction, up to the inspected row's count.
    pub async fn redemption_page(
        &self,
        id: LinkId,
        after: u32,
        count: u32,
    ) -> Result<Vec<Signed<Receipt>>> {
        let mut tx = self.current().await?;
        let mut receipts = Vec::new();
        for index in after..count.min(after.saturating_add(128)) {
            let bytes = tx
                .get_sequenced(StateTable::Receipts, receipt_key(id, index + 1)?)
                .await?
                .ok_or_else(Error::malformed)?;
            receipts.push(decode(&bytes)?);
        }
        Ok(receipts)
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
        self.find(id).await?.ok_or_else(Error::hidden)
    }
    /// [`Self::inspect`] for a caller that must tell a link that is not there from one it could
    /// not read.
    pub async fn find(&self, id: LinkId) -> Result<Option<LinkRecord>> {
        let mut tx = self.current().await?;
        let Some(bytes) = tx.get_sequenced(StateTable::Registers, row_key(id)).await? else {
            return Ok(None);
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
        project_departure(&mut tx, &mut row).await?;
        Ok(Some(row))
    }
    /// Returns a uniform response after the same fixed response-time floor for all hidden
    /// states. Server bindings must not log request bodies, Authorization or fragments.
    pub async fn serve(
        &self,
        request: ServeRequest<'_>,
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        broker: &BrokerSigner<'_>,
    ) -> Result<http::Response<Zeroizing<Vec<u8>>>> {
        self.serve_matching(request, facts, broker, None).await
    }

    /// Check the requested representation under the same fence as the read and receipt.
    pub async fn serve_matching(
        &self,
        request: ServeRequest<'_>,
        facts: impl std::future::Future<Output = Result<ActionFacts>>,
        broker: &BrokerSigner<'_>,
        required: Option<crate::linkbox::ViewKind>,
    ) -> Result<http::Response<Zeroizing<Vec<u8>>>> {
        let result = uniform(async {
            let facts = facts.await?;
            self.serve_inner(request, &facts, broker, required).await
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
        required: Option<crate::linkbox::ViewKind>,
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
        project_departure(&mut tx, &mut row).await?;
        row.check(facts, now)?;
        if required.is_some() && required != row.view_kind {
            return Ok(pages::response(406, "text/plain", Vec::new()));
        }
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
        begin_effect();
        tx.commit().await?;
        Ok(pages::object(
            request.method,
            &row.declaration,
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
        begin_effect();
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
            webhook: None,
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
pub(crate) async fn record_receipt<T: ApplyTxn>(
    tx: &mut T,
    row: &LinkRecord,
    ip: IpClass,
    now: Timestamp,
    broker: &BrokerSigner<'_>,
) -> Result<Signed<Receipt>> {
    let signed = redemption_receipt(row, ip, now, broker).await?;
    let key = receipt_key(row.declaration.link, row.redemptions)?;
    tx.put_sequenced(StateTable::Receipts, key, encode(&signed)?)
        .await?;
    Ok(signed)
}
pub(crate) async fn redemption_receipt(
    row: &LinkRecord,
    ip: IpClass,
    now: Timestamp,
    broker: &BrokerSigner<'_>,
) -> Result<Signed<Receipt>> {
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
    Ok(signed)
}
pub(crate) fn receipt_key(id: LinkId, redemption: u32) -> Result<DedupKey> {
    Ok(DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.link-redeemed",
        &(id, redemption),
    )?))
}
/// A departure is already sequenced. Project it even for a creator whose
/// restored database predates the link, without overwriting a consumption.
async fn project_departure(tx: &mut impl ApplyTxn, row: &mut LinkRecord) -> Result<()> {
    if row.state == State::Live && crate::tickets::creator_left(tx, row).await? {
        row.state = State::ServingRevoked;
    }
    Ok(())
}

pub fn row_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.row/1", id)
}
pub(crate) fn ended_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.end/1", id)
}
fn declaration_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.declaration/1", id)
}
pub(crate) fn key(domain: &[u8], id: LinkId) -> DedupKey {
    let mut bytes = domain.to_vec();
    bytes.extend_from_slice(id.as_bytes());
    DedupKey(rtk_crypto::sha256(&bytes))
}
pub(crate) fn encode<T: serde::Serialize>(value: &T) -> StoreResult<Vec<u8>> {
    rtk_codec::to_vec(value).map_err(|_| StoreError::Refused(Outcome::Malformed))
}
pub(crate) fn decode<T: serde::de::DeserializeOwned + serde::Serialize>(
    bytes: &[u8],
) -> StoreResult<T> {
    rtk_codec::from_slice(bytes).map_err(|e| StoreError::unreadable("link record", &e))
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
async fn space_index<T: ApplyTxn>(tx: &mut T, space: SpaceId) -> Result<SpaceIndex> {
    let index: SpaceIndex = tx
        .get_sequenced(StateTable::Registers, index_key(space))
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or_default();
    if index.0.len() > MAX_SPACE_LINKS {
        return Err(Error::new(Outcome::Overloaded, "space link limit"));
    }
    Ok(index)
}
async fn index_link<T: ApplyTxn>(
    tx: &mut T,
    space: SpaceId,
    id: LinkId,
    expiry: Timestamp,
    now: Timestamp,
) -> Result<()> {
    let mut index = space_index(tx, space).await?;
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

pub(crate) fn box_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.ciphertext/1", id)
}
pub(crate) fn gate_key(id: LinkId) -> DedupKey {
    key(b"ratatoskr.link.serving-gate/1", id)
}

tokio::task_local! {
    // One request, including nested serving calls. No state passes to other tasks.
    static EFFECT: std::cell::Cell<bool>;
}

/// Stop timing out the lookup before handing off a commit or a request that might
/// consume a use. A late acknowledgement is never evidence of a missing link.
pub fn begin_effect() {
    let _ = EFFECT.try_with(|effect| effect.set(true));
}

/// Bound a single link lookup (§13.4, §13.9), starting before index lookup and actor
/// startup. The binding owns response padding. Nested store calls share this deadline.
/// Only wrap reads and serving calls that mark their first irreversible step.
pub async fn lookup_until<T>(
    deadline: tokio::time::Instant,
    operation: impl std::future::Future<Output = T>,
) -> Option<T> {
    // Each wrapper would hold the operation twice, as its argument and as what it awaits. A nested
    // serving call then takes more of its thread's stack than there is.
    let mut operation = Box::pin(operation);
    if EFFECT.try_with(|_| ()).is_ok() {
        return Some(operation.await);
    }
    EFFECT
        .scope(std::cell::Cell::new(false), async {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => {
                    if EFFECT.with(std::cell::Cell::get) {
                        Some(operation.await)
                    } else {
                        None
                    }
                }
                result = &mut operation => Some(result),
            }
        })
        .await
}

/// A standalone store call owns the response boundary. A binding that started
/// earlier holds the outer answer instead, including paths that never reach a store.
pub(crate) async fn uniform<T>(
    operation: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    let operation = Box::pin(operation);
    if EFFECT.try_with(|_| ()).is_ok() {
        return operation.await;
    }
    let release = tokio::time::Instant::now() + std::time::Duration::from_millis(25);
    let result = lookup_until(release, operation).await;
    tokio::time::sleep_until(release).await;
    result.unwrap_or_else(|| Err(Error::hidden()))
}
