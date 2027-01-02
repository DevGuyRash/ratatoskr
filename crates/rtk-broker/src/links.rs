//! Ordinary links on the broker (PRD §13.4, §13.5, §13.8): creation, serving, redemption,
//! metadata, revocation and invalidation for levels L0–L2 (L3 is served by [`crate::gateway`]).
//!
//! Two seams meet here. Authenticated members reach the handler as frames under `link.l0`,
//! `link.l1` or `link.l2` (the ops in [`rtk_links::endpoint`]): the session has already proved
//! the device, and the handler additionally requires that the caller is a current member who
//! may read the space, so a link of a space the caller cannot see is the uniform not-found.
//! Everyone else reaches `GET` and `POST` on `/l/<id>` through [`crate::LinkService`], which
//! the broker installs itself: the broker owns the URL rules, the headers and the rate limit
//! (see the server), and this module answers from [`rtk_links::serving::LinkStore`], the one
//! implementation of liveness, consumption and revocation under the space fence.
//!
//! A link's ID names no space (§13.4), so a deployment-scope index maps each created link to
//! its space; a link missing from it, expired, revoked, serving-revoked or consumed is the same
//! response in the same time. Action-time facts (§13.8) come from the broker's own authority
//! state: the creator is still a member whose device and principal are not revoked, the link
//! has not ended, and no included message was burned. What only an endpoint can know — a
//! tightening by an included author, loss of the creator's capability token — reaches the
//! broker as the creator endpoint's signed `link.invalidate`, which is journaled before it is
//! acknowledged.
pub(crate) mod deposits;
mod tickets;

use crate::context::{Caller, Shared};
use crate::router::LinkAnswer;
use crate::{BrokerError, BrokerResult, FrameService, ServiceRequest};
use rtk_links::{
    endpoint::{self, LinkInfo, LinkListQuery, LinkQuery, LinkRevoked},
    machine::{ActionFacts, IpClass, State},
    serving::{BrokerSigner, LinkStore, Method, ServeRequest},
};
use rtk_proto::{DedupKey, Frame, Refused, Scope, Signed};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, StateTable};
use rtk_types::{HasOutcome, LinkId, LinkLevel, Outcome, SpaceId, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock, Weak};

/// The capabilities ordinary links travel under (§4.1): one per level, so a session that did
/// not negotiate a level can only end serving of links of it.
const CAPABILITIES: [&str; 3] = ["link.l0", "link.l1", "link.l2"];

/// A ticket names its serving broker, not a space to locate or relay.
pub(crate) fn is_redemption(frame: &Frame) -> bool {
    frame.op == rtk_links::tickets::RELAY && CAPABILITIES.contains(&frame.cap.as_str())
}

const OPS: [&str; 12] = [
    endpoint::CREATE,
    endpoint::GET,
    endpoint::LIST,
    endpoint::INVENTORY,
    endpoint::REVOKE,
    endpoint::INVALIDATE,
    rtk_links::tickets::REDEEM,
    rtk_links::tickets::RELAY,
    rtk_links::tickets::POLL,
    rtk_links::tickets::CONSUME,
    rtk_links::tickets::ANSWER,
    rtk_links::tickets::REFUSE,
];
/// The most links one list reply carries.
const MAX_PAGE: u16 = 256;

pub(crate) struct Handler<P, J> {
    shared: OnceLock<Weak<Shared<P, J>>>,
    posters: Arc<deposits::Posters>,
    ticket_key: Arc<rtk_crypto::X25519Secret>,
}

pub(crate) fn register<P, J>(
    router: &mut crate::router::Router,
    posters: Arc<deposits::Posters>,
) -> BrokerResult<Arc<Handler<P, J>>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let handler = Arc::new(Handler {
        shared: OnceLock::new(),
        posters,
        ticket_key: Arc::new(rtk_crypto::X25519Secret::generate(&mut rtk_crypto::OsRng)),
    });
    for capability in CAPABILITIES {
        let capability: rtk_types::CapabilityId = capability
            .parse()
            .map_err(|_| BrokerError::Failed("link capability"))?;
        for op in OPS.into_iter().chain(rtk_links::deposits::OPS) {
            // A service the assembler registered for the same pair replaces this one.
            if router.route(&capability, op).is_none() {
                router.register(capability.clone(), op, handler.clone())?;
            }
        }
    }
    // An L3 link is created and served through [`crate::gateway`], but inspected, listed, ended
    // and received from like any other link (§13.8).
    let l3: rtk_types::CapabilityId = "link.l3"
        .parse()
        .map_err(|_| BrokerError::Failed("link capability"))?;
    for op in [
        endpoint::GET,
        endpoint::LIST,
        endpoint::INVENTORY,
        endpoint::REVOKE,
        endpoint::INVALIDATE,
    ]
    .into_iter()
    .chain(rtk_links::deposits::OPS)
    {
        if router.route(&l3, op).is_none() {
            router.register(l3.clone(), op, handler.clone())?;
        }
    }
    // A handle is created without an attempt to journal (§13.5): only under `link.l0`.
    let l0: rtk_types::CapabilityId = "link.l0"
        .parse()
        .map_err(|_| BrokerError::Failed("link capability"))?;
    if router.route(&l0, endpoint::CREATE_HANDLE).is_none() {
        router.register(l0, endpoint::CREATE_HANDLE, handler.clone())?;
    }
    Ok(handler)
}

/// Caller-supplied bytes alone cannot establish write-before-effect. The signed
/// creation request binds the link to this exact attempt and is verified by LinkStore.
pub(crate) async fn creation_ledger(
    evidence: &impl JournalStore,
    request: &rtk_links::wire::CreateRequest,
) -> BrokerResult<rtk_labels::DisclosureLedger> {
    let declaration = request.record.declaration();
    let event = rtk_proto::EvidenceEvent::Attempt(Box::new(request.attempt.clone()));
    let committed = evidence
        .find_dedup(Scope::Space(declaration.space), event.dedup_key()?)
        .await?
        .ok_or(BrokerError::refused(Outcome::JournalUnavailable))?;
    if committed.body() != event.to_body()? {
        return Err(BrokerError::refused(Outcome::JournalUnavailable));
    }
    let mut ledger = rtk_labels::DisclosureLedger::new(declaration.space);
    ledger
        .replay_for_exported_object(
            request.attempt.clone(),
            rtk_labels::ledger::ExportedObjectId::Link(declaration.link),
            rtk_types::Seq(committed.position()),
            &mut rtk_labels::LabelHistory::new(),
        )
        .map_err(|e| BrokerError::from_outcome(&e))?;
    Ok(ledger)
}

/// The deployment-scope index entry under which the holder of a drop box's bearer credential, and
/// nobody else, finds the box's space.
fn credential_key(link: LinkId, credential: [u8; 32]) -> BrokerResult<DedupKey> {
    Ok(DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.broker.deposit-credential/1",
        &(link, credential),
    )?))
}

/// Charge the same link across public, session and gateway requests. Do this before
/// lookup so the limit cannot distinguish a live ID from a missing one.
pub(super) fn permit_fetch<P, J>(shared: &Shared<P, J>, link: LinkId) -> bool
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let rate = shared.rates.link_fetches;
    let allowed = shared.limiter.allow(
        "links.fetch",
        &[(crate::limits::Subject::Link(link), rate)],
        shared.now(),
    );
    if !allowed {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Disclosure,
            "shared link fetch limit reached",
            limit = rate.count,
            window_ms = rate.per_ms
        );
    }
    allowed
}

/// The link that `id` names in a URL, in its one canonical spelling.
fn link_named(id: &str) -> Option<LinkId> {
    let bytes = data_encoding::BASE32_NOPAD.decode(id.as_bytes()).ok()?;
    let link = LinkId::from_bytes(bytes.try_into().ok()?);
    (data_encoding::BASE32_NOPAD.encode(link.as_bytes()) == id).then_some(link)
}

/// The deployment-scope index entry mapping a link to its space.
fn index_key(link: LinkId) -> BrokerResult<DedupKey> {
    Ok(DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.broker.link-space/1",
        &link,
    )?))
}

impl<P, J> Handler<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    pub(crate) fn attach(self: &Arc<Self>, shared: &Arc<Shared<P, J>>) -> BrokerResult<()> {
        self.shared
            .set(Arc::downgrade(shared))
            .map_err(|_| BrokerError::Failed("link handler already attached"))?;
        let sweep = self.clone().sweep(Arc::downgrade(shared));
        let cancel = shared.cancel.clone();
        shared.tracker.spawn(async move {
            tokio::select! {
                () = sweep => {}
                () = cancel.cancelled() => {}
            }
        });
        Ok(())
    }

    fn shared(&self) -> BrokerResult<Arc<Shared<P, J>>> {
        self.shared
            .get()
            .and_then(Weak::upgrade)
            .ok_or(BrokerError::refused(Outcome::TargetUnavailable))
    }

    /// Record which space `link` belongs to. Idempotent for the same space; a link ID that
    /// already names another space is never reassigned. The `credential` that posts to a drop box
    /// is found by its own entry, written with the link's.
    async fn index(
        &self,
        shared: &Shared<P, J>,
        link: LinkId,
        space: SpaceId,
        credential: Option<[u8; 32]>,
    ) -> BrokerResult<()> {
        let mut tx = shared
            .journals
            .primary
            .begin_apply(JournalKind::Authority, Scope::Deployment, None)
            .await?;
        if let Some(old) = tx.get(index_key(link)?).await?
            && crate::wire::decode::<SpaceId>(&old)? != space
        {
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        let entry = rtk_codec::to_vec(&space)?;
        if let Some(credential) = credential {
            tx.put(credential_key(link, credential)?, entry.clone())
                .await?;
        }
        tx.put(index_key(link)?, entry).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn space_of(&self, shared: &Shared<P, J>, link: LinkId) -> BrokerResult<SpaceId> {
        let mut tx = shared
            .journals
            .primary
            .begin_apply(JournalKind::Authority, Scope::Deployment, None)
            .await?;
        let bytes = tx
            .get(index_key(link)?)
            .await?
            .ok_or_else(BrokerError::not_found)?;
        crate::wire::decode(&bytes)
    }

    /// Make the space's actor exist and hold its lease without any caller (public fetches).
    async fn warm(&self, shared: &Arc<Shared<P, J>>, space: SpaceId) -> BrokerResult<()> {
        if !self.served_space(shared, space).await? {
            return Err(BrokerError::not_found());
        }
        Ok(())
    }

    async fn served_space(&self, shared: &Arc<Shared<P, J>>, space: SpaceId) -> BrokerResult<bool> {
        shared.journals.require_not_fail_closed()?;
        crate::space::exists(shared, space).await
    }

    async fn process(&self, request: &ServiceRequest) -> BrokerResult<Frame> {
        let shared = self.shared()?;
        shared.journals.require_not_fail_closed()?;
        let caller = &request.caller;
        if shared.caller_revoked(caller).await? {
            return Err(BrokerError::not_found());
        }
        let level = level_of(request.frame.cap.as_str())?;
        let restore = rtk_store::RestoreDecision::Serve;
        let signer = BrokerSigner {
            id: shared.broker_id(),
            key: shared.keys.signing(),
            compute: shared.journals.compute().clone(),
        };
        let body = match request.frame.op.as_str() {
            endpoint::CREATE => {
                let signed: Signed<rtk_links::wire::CreateRequest> =
                    crate::wire::decode(&request.frame.body)?;
                let declaration = signed.statement.record.declaration().clone();
                let credential = signed.statement.record.deposit_credential();
                if declaration.level != level
                    || declaration.creator != caller.principal
                    || declaration.device != caller.device
                {
                    return Err(BrokerError::not_found());
                }
                let space = declaration.space;
                check_creation(&shared, caller, space, level).await?;
                if !shared.limiter.allow_identity(
                    "links.create",
                    caller,
                    shared.rates.link_creations,
                    &shared.rates,
                    shared.now(),
                ) {
                    return Err(BrokerError::refused(Outcome::Overloaded));
                }
                let ledger =
                    crate::links::creation_ledger(&shared.journals.evidence, &signed.statement)
                        .await?;
                let store = store(&shared, space, &restore)?;
                store
                    .create_request(
                        signed,
                        caller.certificate.statement.clone(),
                        ledger,
                        &signer.compute,
                    )
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                // The row is durable; the index makes it servable. A retry after a crash
                // between the two finds the row (identical creation is idempotent) and
                // completes the index here.
                self.index(&shared, declaration.link, space, credential)
                    .await?;
                rtk_codec::to_vec(&declaration.link)?
            }
            endpoint::CREATE_HANDLE => {
                if level != LinkLevel::L0 {
                    return Err(BrokerError::refused(Outcome::CapabilityAbsent));
                }
                let signed: Signed<rtk_links::wire::CreateHandle> =
                    crate::wire::decode(&request.frame.body)?;
                let declaration = signed.statement.record.declaration().clone();
                if declaration.level != level
                    || declaration.creator != caller.principal
                    || declaration.device != caller.device
                {
                    return Err(BrokerError::not_found());
                }
                let space = declaration.space;
                check_creation(&shared, caller, space, level).await?;
                if !shared.limiter.allow_identity(
                    "links.create",
                    caller,
                    shared.rates.link_creations,
                    &shared.rates,
                    shared.now(),
                ) {
                    return Err(BrokerError::refused(Outcome::Overloaded));
                }
                // A handle exists only while its space is Unlisted or Listed (§13.9).
                if declaration.admission_key.is_none()
                    || declaration.admission_key != handle_key(&shared, space).await?
                {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                let store = store(&shared, space, &restore)?;
                store
                    .create_handle(
                        signed,
                        caller.certificate.statement.clone(),
                        &signer.compute,
                    )
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                self.index(&shared, declaration.link, space, None).await?;
                rtk_codec::to_vec(&declaration.link)?
            }
            endpoint::GET => {
                let query = verified::<LinkQuery>(request)?;
                let store = self
                    .member_store(&shared, caller, query.space, &restore)
                    .await?;
                let row = store
                    .inspect(query.link)
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                if row.declaration().level != level {
                    return Err(BrokerError::not_found());
                }
                rtk_codec::to_vec(&self.link_info(&shared, &row).await?)?
            }
            endpoint::INVENTORY => {
                // Only the visibility decision belongs in the short window.
                // A member may see the size of the inventory (§13.8).
                let (query, store) = lookup_frame(async {
                    let query = verified::<endpoint::InventoryQuery>(request)?;
                    let store = self
                        .member_store(&shared, caller, query.space, &restore)
                        .await?;
                    Ok((query, store))
                })
                .await?;
                let mut scan = store
                    .inventory_rows()
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                let room = RoomFacts::load(&mut scan.tx).await?;
                let mut candidates = Vec::new();
                while let Some(row) = scan
                    .next_candidate()
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?
                {
                    let d = row.declaration();
                    let facts = room.for_link(&mut scan.tx, d, shared.now()).await?;
                    // The broker can attest an L3 registration, never the gateway's private
                    // per-reader checks. Only check the public serving gate for other levels.
                    let open = if d.level == LinkLevel::L3 {
                        row.effective_state(&facts, scan.now) == State::Live
                    } else {
                        row.check(&facts, scan.now).is_ok()
                    };
                    if open {
                        candidates.push((d.device, d.link, endpoint::LiveLink::from(d)));
                    }
                }
                // Never acquire a principal fence while holding the space writer.
                drop(scan);
                let mut revoked = BTreeMap::new();
                let mut live = BTreeMap::new();
                for (device, id, item) in candidates {
                    let key = (item.creator, device);
                    let denied = match revoked.get(&key) {
                        Some(value) => *value,
                        None => {
                            let value = shared.is_revoked(item.creator, device).await?;
                            revoked.insert(key, value);
                            value
                        }
                    };
                    if !denied {
                        live.insert(id, item);
                    }
                }
                let inventory = endpoint::LinkInventory {
                    space: query.space,
                    nonce: query.nonce,
                    live,
                };
                let key = shared.keys.signing().clone();
                let signed = shared
                    .journals
                    .compute()
                    .submit(move || Signed::sign(inventory, &key))?
                    .await??;
                rtk_codec::to_vec(&signed)?
            }
            endpoint::LIST => {
                let query = verified::<LinkListQuery>(request)?;
                if query.limit == 0 || query.limit > MAX_PAGE {
                    return Err(BrokerError::refused(Outcome::Malformed));
                }
                let store = self
                    .member_store(&shared, caller, query.space, &restore)
                    .await?;
                let rows = store
                    .list(query.after, usize::from(query.limit))
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                let mut infos = Vec::with_capacity(rows.len());
                for row in &rows {
                    infos.push(self.link_info(&shared, row).await?);
                }
                rtk_codec::to_vec(&infos)?
            }
            endpoint::REVOKE => {
                let query = verified::<LinkQuery>(request)?;
                let rights = crate::session::member_of(&shared, caller, query.space).await?;
                if !crate::policy::holds(&rights, "read") {
                    return Err(BrokerError::not_found());
                }
                let store = store(&shared, query.space, &restore)?;
                let row = store
                    .inspect(query.link)
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                let declaration = row.declaration();
                // A used-up join link still answers its redeemers until it lapses, and its
                // revocation is on record like any other's.
                let revocable = match row.state(shared.now()) {
                    State::Live => true,
                    State::Consumed => declaration.verb == rtk_links::LinkVerb::JoinGuest,
                    _ => false,
                };
                if declaration.level != level || !revocable {
                    return Err(BrokerError::not_found());
                }
                // The creator, a holder of the level's right, or a space admin (§13.8).
                let allowed = declaration.creator == caller.principal
                    || crate::policy::holds(&rights, &format!("link:create:{level:?}"))
                    || crate::policy::holds(&rights, crate::policy::rights::ADMIN);
                if !allowed {
                    return Err(BrokerError::not_found());
                }
                self.end(
                    &shared,
                    query.space,
                    query.link,
                    rtk_proto::LinkEnd::Revoked,
                )
                .await?
            }
            endpoint::INVALIDATE => {
                let signed: Signed<rtk_links::wire::InvalidateLink> =
                    crate::wire::decode(&request.frame.body)?;
                let invalidation = signed.verify(&caller.key)?.clone();
                let store = self
                    .member_store(&shared, caller, invalidation.space, &restore)
                    .await?;
                let row = store
                    .inspect(invalidation.link)
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                let declaration = row.declaration();
                // Only the creating device's endpoint knows of a tightening or of the loss of
                // its own authority, and only it may end serving for them.
                if declaration.level != level
                    || row.state(shared.now()) != State::Live
                    || declaration.device != invalidation.device
                    || declaration.device != caller.device
                    || declaration.creator != caller.principal
                {
                    return Err(BrokerError::not_found());
                }
                self.end(
                    &shared,
                    invalidation.space,
                    invalidation.link,
                    rtk_proto::LinkEnd::ServingRevoked,
                )
                .await?
            }
            op if rtk_links::deposits::OPS.contains(&op) => {
                // An L0 handle takes no deposit.
                if level == LinkLevel::L0 {
                    return Err(BrokerError::refused(Outcome::CapabilityAbsent));
                }
                self.deposit_op(&shared, request, &signer).await?
            }
            rtk_links::tickets::REDEEM | rtk_links::tickets::RELAY => {
                self.redeem_in_session(&shared, request, &restore, &signer)
                    .await?
            }
            rtk_links::tickets::POLL
            | rtk_links::tickets::CONSUME
            | rtk_links::tickets::ANSWER
            | rtk_links::tickets::REFUSE => {
                self.ticket_op(&shared, request, &restore, &signer).await?
            }
            _ => return Err(BrokerError::refused(Outcome::CapabilityAbsent)),
        };
        Ok(Frame {
            cap: request.frame.cap.clone(),
            op: request.frame.op.clone(),
            corr: request.frame.corr,
            body,
        })
    }

    /// A device revocation can reach the broker before the room removes the leaf.
    /// List and explain agree with the inventory even during that interval.
    async fn link_info(
        &self,
        shared: &Shared<P, J>,
        row: &rtk_links::machine::LinkRecord,
    ) -> BrokerResult<LinkInfo> {
        let mut info = row.info(shared.now());
        let d = row.declaration();
        if info.state == State::Live
            && d.verb == rtk_links::LinkVerb::Enroll
            && shared.is_revoked(d.creator, d.device).await?
        {
            info.state = State::ServingRevoked;
        }
        Ok(info)
    }

    /// End `link` journal-first through the space's sequencer, whose authority applier is the
    /// broker's: the entry carries the broker's own record format, and replay after a restart
    /// or a restore reproduces the ending (§19). Returns the encoded [`LinkRevoked`].
    async fn end(
        &self,
        shared: &Arc<Shared<P, J>>,
        space: SpaceId,
        link: LinkId,
        end: rtk_proto::LinkEnd,
    ) -> BrokerResult<Vec<u8>> {
        let ack = crate::context::authority(shared)
            .end_link(space, link, end)
            .await?;
        self.posters.wake_link(link);
        let head = shared.journals.authority.head(Scope::Space(space)).await?;
        Ok(rtk_codec::to_vec(&LinkRevoked {
            generation: head.generation,
            position: ack.position,
        })?)
    }

    /// A store for `space` after requiring that `caller` is a current member who may read it.
    async fn member_store<'a>(
        &'a self,
        shared: &'a Arc<Shared<P, J>>,
        caller: &Caller,
        space: SpaceId,
        restore: &'a rtk_store::RestoreDecision,
    ) -> BrokerResult<LinkStore<'a, P, J>> {
        check_read(shared, caller, space).await?;
        store(shared, space, restore)
    }

    /// `GET` or `POST` on `/l/<id>` from anyone (§13.4), except a deposit, which
    /// [`Self::public_deposit`] takes. Every error is told as not found.
    async fn public_fetch(&self, request: crate::router::LinkRequest) -> BrokerResult<LinkAnswer> {
        let shared = self.shared()?;
        let link = link_named(&request.id).ok_or_else(BrokerError::not_found)?;
        let space = self.space_of(&shared, link).await?;
        self.warm(&shared, space).await?;
        let restore = rtk_store::RestoreDecision::Serve;
        let store = store(&shared, space, &restore)?;
        let row = store
            .inspect(link)
            .await
            .map_err(|e| BrokerError::from_outcome(&e))?;
        if row.declaration().level == LinkLevel::L3 {
            // L3 plaintext and instructions belong to the named gateway (§13.5).
            return Err(BrokerError::not_found());
        }
        let signer = BrokerSigner {
            id: shared.broker_id(),
            key: shared.keys.signing(),
            compute: shared.journals.compute().clone(),
        };
        let ip = ip_class(request.client);
        let snapshot = request.accept.as_deref() == Some(rtk_links::client::SNAPSHOT_BOX);
        // A nonempty POST other than the snapshot selector redeems a ticket.
        if request.post
            && !request.body.is_empty()
            && !(snapshot && request.body.as_ref() == rtk_links::client::SNAPSHOT_BOX.as_bytes())
        {
            return match row.declaration().verb {
                rtk_links::LinkVerb::JoinGuest | rtk_links::LinkVerb::Enroll => {
                    let submission = rtk_links::tickets::TicketSubmission::decode(&request.body)
                        .map_err(|e| BrokerError::from_outcome(&e))?;
                    self.redeem_ticket(&shared, &store, &signer, &row, submission, ip)
                        .await
                        .map(|body| {
                            LinkAnswer::Served(crate::router::LinkResponse {
                                content_type: rtk_links::tickets::ANSWER_CONTENT.to_owned(),
                                body: body.into(),
                            })
                        })
                }
                // A deposit carries its box's bearer.
                rtk_links::LinkVerb::Post | rtk_links::LinkVerb::View => Ok(LinkAnswer::NotFound),
            };
        }
        let facts = facts(&shared, row.declaration()).await?;
        let admission_key = facts.admission_key;
        let handle = request.accept.as_deref() == Some(rtk_links::client::HANDLE);
        if handle && (request.post || row.declaration().level != LinkLevel::L0) {
            return Ok(LinkAnswer::NotFound);
        }
        let response = store
            .serve_matching(
                ServeRequest {
                    link,
                    method: if request.post {
                        Method::Post
                    } else {
                        Method::Get
                    },
                    authorization: request.authorization.as_deref(),
                    gateway: None,
                    ip,
                },
                async { Ok(facts) },
                &signer,
                snapshot.then_some(rtk_links::linkbox::ViewKind::Snapshot),
            )
            .await
            .map_err(|e| BrokerError::from_outcome(&e))?;
        if response.status() == http::StatusCode::NOT_ACCEPTABLE {
            return Ok(LinkAnswer::NotAcceptable);
        }
        if response.status() != http::StatusCode::OK {
            return Ok(LinkAnswer::NotFound);
        }
        if handle {
            let page = rtk_links::client::AdmissionHandle {
                link,
                space,
                key: admission_key.ok_or_else(BrokerError::not_found)?,
            };
            return Ok(LinkAnswer::Served(crate::router::LinkResponse {
                content_type: rtk_links::client::HANDLE.to_owned(),
                body: rtk_codec::to_vec(&page)?.into(),
            }));
        }
        let content_type = response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let object = crate::router::LinkResponse {
            content_type,
            body: bytes::Bytes::copy_from_slice(response.body()),
        };
        Ok(match response.headers().get(rtk_net::fetch::LINK_GUIDE) {
            Some(guide) => LinkAnswer::Object(object, guide.clone()),
            None => LinkAnswer::Served(object),
        })
    }
}

/// Ordinary links and L3 share the same visibility and queueing rules.
pub(crate) async fn check_read<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    space: SpaceId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // The actor's queue is private too. Rule out strangers with the
    // same stored lookup for an absent space and for a private one.
    if crate::space::listed(shared, (caller.principal, caller.device), space)
        .await?
        .is_none_or(|entry| entry.key() != caller.key)
    {
        return Err(BrokerError::not_found());
    }
    let rights = crate::session::member_of(shared, caller, space).await?;
    if !crate::policy::holds(&rights, "read") {
        return Err(BrokerError::not_found());
    }
    Ok(())
}

/// Whether `caller` may make a link of `level` in `space` (§13.8). Its own endpoint judged the
/// request by the sealed grants. This refuses whoever sends a link without such an endpoint.
pub(crate) async fn check_creation<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    space: SpaceId,
    level: LinkLevel,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let rights = crate::session::member_of(shared, caller, space).await?;
    if !crate::policy::holds(&rights, "read") {
        return Err(BrokerError::not_found());
    }
    if !crate::policy::holds(&rights, &format!("link:create:{level:?}")) {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    Ok(())
}

/// The link store of `space`, under the lease this broker holds for it.
pub(crate) fn store<'a, P, J>(
    shared: &'a Shared<P, J>,
    space: SpaceId,
    restore: &'a rtk_store::RestoreDecision,
) -> BrokerResult<LinkStore<'a, P, J>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if shared.journals.mode() != crate::ServingMode::Serving {
        return Err(BrokerError::refused(Outcome::JournalUnavailable));
    }
    let lease = shared
        .leases
        .held(Scope::Space(space))
        .ok_or(BrokerError::refused(Outcome::Fenced))?;
    Ok(LinkStore {
        primary: &shared.journals.primary,
        authority: &shared.journals.authority,
        space,
        lease,
        restore,
        clock: shared.clock.as_ref(),
        apply: crate::journal::apply_authority::<P::ApplyTxn>,
    })
}

fn ip_class(client: crate::router::AddressClass) -> IpClass {
    match client {
        crate::router::AddressClass::Public => IpClass::Public,
        crate::router::AddressClass::Private => IpClass::Private,
        crate::router::AddressClass::Oblivious => IpClass::Oblivious,
    }
}

fn level_of(capability: &str) -> BrokerResult<LinkLevel> {
    Ok(match capability {
        "link.l0" => LinkLevel::L0,
        "link.l1" => LinkLevel::L1,
        "link.l2" => LinkLevel::L2,
        "link.l3" => LinkLevel::L3,
        _ => return Err(BrokerError::refused(Outcome::CapabilityAbsent)),
    })
}

/// A frame body signed by the caller's device key.
pub(super) fn verified<T>(request: &ServiceRequest) -> BrokerResult<T>
where
    T: rtk_proto::Statement + serde::Serialize + serde::de::DeserializeOwned + Clone,
{
    let signed: Signed<T> = crate::wire::decode(&request.frame.body)?;
    Ok(signed.verify(&request.caller.key)?.clone())
}

/// A handle follows the current sequenced admission key (§13.9), including
/// withdrawal during rotation and when the space returns to Private.
async fn handle_key<P, J>(
    shared: &Shared<P, J>,
    space: SpaceId,
) -> BrokerResult<Option<rtk_crypto::X25519Public>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.settle(Scope::Space(space)).await?;
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, Scope::Space(space), None)
        .await?;
    let policy = policy_in(&mut tx)
        .await?
        .ok_or_else(BrokerError::not_found)?;
    admission_key(&mut tx, &policy).await
}

async fn policy_in(tx: &mut impl ApplyTxn) -> BrokerResult<Option<crate::policy::SpacePolicy>> {
    tx.get(crate::journal::policy_key())
        .await?
        .map(|bytes| crate::wire::decode(&bytes))
        .transpose()
}

async fn admission_key(
    tx: &mut impl ApplyTxn,
    policy: &crate::policy::SpacePolicy,
) -> BrokerResult<Option<rtk_crypto::X25519Public>> {
    if policy.visibility == rtk_types::Discoverability::Private
        || crate::space::suspended(
            policy,
            tx.get_sequenced(StateTable::Registers, crate::space::withdrawn_key())
                .await?,
        )?
    {
        return Ok(None);
    }
    Ok(policy
        .card
        .as_ref()
        .and_then(|card| card.statement.admission_key))
}

/// Common serving inputs, read once per inventory under the space fence.
struct RoomFacts {
    roster: crate::wire::Roster,
    policy: Option<crate::policy::SpacePolicy>,
    closed: bool,
}
impl RoomFacts {
    async fn load(tx: &mut impl ApplyTxn) -> BrokerResult<Self> {
        let bytes = tx
            .get_sequenced(StateTable::Registers, crate::space::roster_key())
            .await?
            .ok_or_else(BrokerError::not_found)?;
        Ok(Self {
            roster: crate::wire::decode(&bytes)?,
            policy: policy_in(tx).await?,
            closed: tx
                .get_sequenced(StateTable::Registers, crate::closure::key())
                .await?
                .is_some(),
        })
    }

    async fn for_link(
        &self,
        tx: &mut impl ApplyTxn,
        d: &rtk_links::machine::Declaration,
        at: Timestamp,
    ) -> BrokerResult<ActionFacts> {
        let creator = self
            .roster
            .members
            .get(&d.device)
            .is_some_and(|member| member.principal == d.creator);
        let inviting = !matches!(
            d.verb,
            rtk_links::LinkVerb::JoinGuest | rtk_links::LinkVerb::Enroll
        ) || self.policy.as_ref().is_some_and(|policy| {
            crate::policy::holds(
                &policy.rights_at(d.creator, at),
                crate::policy::rights::INVITE,
            )
        });
        let ended = tx
            .get(crate::journal::link_ended_key(d.link))
            .await?
            .is_some();
        let mut burned = false;
        if let rtk_proto::ApprovalScope::Resolved(sources) = &d.scope {
            for batch in sources.chunks(128) {
                let keys: Vec<_> = batch
                    .iter()
                    .map(|(seq, _)| crate::journal::burn_key(*seq))
                    .collect();
                if tx.get_many(&keys).await?.iter().any(Option::is_some) {
                    burned = true;
                    break;
                }
            }
        }
        let admission_key = if d.level == LinkLevel::L0 {
            admission_key(tx, self.policy.as_ref().ok_or_else(BrokerError::not_found)?).await?
        } else {
            None
        };
        Ok(ActionFacts {
            creator_authorized: creator && inviting && !ended && !self.closed,
            revoked_capabilities: BTreeSet::new(),
            visible: d.level != LinkLevel::L0 || admission_key.is_some(),
            admission_key,
            rate_allowed: true,
            burned,
            author_allows: true,
            delegate_authorized: d.level != LinkLevel::L3,
            burn_synchronized: true,
        })
    }
}

/// Current action-time facts for `d` (§13.8) from the broker's own authority state. Facts only
/// an endpoint knows reach the broker as the creator's signed invalidation.
pub(super) async fn facts<P, J>(
    shared: &Shared<P, J>,
    d: &rtk_links::machine::Declaration,
) -> BrokerResult<ActionFacts>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    rtk_env::failpoint!("broker.link_facts")
        .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
    shared.journals.settle(Scope::Space(d.space)).await?;
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, Scope::Space(d.space), None)
        .await?;
    let mut facts = RoomFacts::load(&mut tx)
        .await?
        .for_link(&mut tx, d, shared.now())
        .await?;
    drop(tx);
    facts.creator_authorized &= !shared.is_revoked(d.creator, d.device).await?;
    Ok(facts)
}

/// Cover the whole authenticated lookup, including rights and actor startup.
/// The store marks any handoff to commit. A timeout is never a verdict on a
/// deposit that may have been submitted earlier.
pub(crate) async fn lookup_frame<T>(
    operation: impl Future<Output = BrokerResult<T>>,
) -> BrokerResult<T> {
    let release = tokio::time::Instant::now() + crate::server::LINK_LOOKUP;
    let answer = rtk_links::serving::lookup_until(release, operation)
        .await
        .unwrap_or_else(|| Err(BrokerError::refused(Outcome::TargetUnavailable)));
    if answer.is_err() {
        crate::session::hold_refusal(release).await;
    }
    answer
}

impl<P, J> FrameService for Handler<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    fn handle(&self, request: ServiceRequest) -> crate::Pending<'_, Vec<Frame>> {
        Box::pin(async move {
            use rtk_links::tickets;
            // On the heap: an unoptimized build copies a future into every wrapper it passes
            // through, and this one alone fills a worker's stack.
            let operation = Box::pin(self.process(&request));
            let result = match request.frame.op.as_str() {
                endpoint::GET
                | endpoint::LIST
                | tickets::POLL
                | tickets::RELAY
                | tickets::REDEEM
                | tickets::CONSUME
                | tickets::ANSWER => lookup_frame(operation).await,
                // Leave room for the response inside the SDK's 30 s domain call.
                endpoint::INVENTORY => {
                    tokio::time::timeout(std::time::Duration::from_secs(10), operation)
                        .await
                        .unwrap_or_else(|_| Err(BrokerError::refused(Outcome::TargetUnavailable)))
                }
                _ => operation.await,
            };
            match result {
                Ok(frame) => vec![frame],
                Err(error) => Frame::wrap(
                    request.frame.corr,
                    &Refused {
                        outcome: error.outcome(),
                    },
                )
                .into_iter()
                .collect(),
            }
        })
    }
}

impl<P, J> crate::router::LinkService for Handler<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    fn serve(&self, request: crate::router::LinkRequest) -> crate::Pending<'_, LinkAnswer> {
        // Start before the pool queues this future. The server pads refusals after
        // releasing the worker. A deposit timeout is no verdict on an earlier try.
        let deadline = tokio::time::Instant::now() + crate::server::LINK_LOOKUP;
        Box::pin(async move {
            if let Some(link) = link_named(&request.id)
                && let Ok(shared) = self.shared()
                && !permit_fetch(&shared, link)
            {
                return LinkAnswer::NotFound;
            }
            let deposit =
                request.post && !request.body.is_empty() && request.authorization.is_some();
            rtk_links::serving::lookup_until(
                deadline,
                Box::pin(async {
                    if deposit {
                        deposits::told(self.public_deposit(request).await)
                    } else {
                        self.public_fetch(request)
                            .await
                            .unwrap_or(LinkAnswer::NotFound)
                    }
                }),
            )
            .await
            .unwrap_or(if deposit {
                LinkAnswer::Busy
            } else {
                LinkAnswer::NotFound
            })
        })
    }

    fn interrupted(&self) -> LinkAnswer {
        LinkAnswer::Served(deposits::pending())
    }
}
