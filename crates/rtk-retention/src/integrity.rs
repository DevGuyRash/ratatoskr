//! Checkable burn authorization, sender chains and covering checkpoints (§8.6, §9.1).
use crate::{
    Error,
    error::require,
    policy::{BurnCause, BurnScope, Envelope, TriggerFacts, trigger_deadline},
};
use rtk_crypto::VerifyingKey;
use rtk_proto::{
    BurnAuthorization, BurnNotice, ChainHead, ChainLink, Checkpoint, CompactTombstone, Issuer,
    Receipt, ReceiptKind, ReceiptSubject, Signed, SignedAnnotation, SignedHeader, StateChange,
    Tombstone, tagged_digest,
};
use rtk_types::{
    BurnTrigger, DeviceId, HeaderDigest, MessageRef, PrincipalId, RequestId, Seq, SpaceId,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Authenticated device roster at the event's historical position, supplied by identity.
#[derive(Clone, Copy, Debug)]
pub struct DeviceAuthority {
    pub principal: PrincipalId,
    pub key: VerifyingKey,
}
pub type DeviceRoster = BTreeMap<DeviceId, DeviceAuthority>;

/// Put `authority` on the roster as a holder of `device`. Two principals can have one device number
/// (§4.1). The second stands at its qualified number, and [`holder`] finds it.
pub fn enroll(devices: &mut DeviceRoster, device: DeviceId, authority: DeviceAuthority) {
    let slot = match devices.get(&device) {
        Some(first) if first.principal != authority.principal => {
            rtk_proto::qualified_device(authority.principal, device)
        }
        _ => device,
    };
    devices.insert(slot, authority);
}

/// The holder of `device` whose key `verifies`, or else the one that had the number first, whose
/// key then fails the check that the caller makes with it.
pub fn holder(
    devices: &DeviceRoster,
    device: DeviceId,
    verifies: impl Fn(&VerifyingKey) -> bool,
) -> Option<&DeviceAuthority> {
    let first = devices.get(&device)?;
    if verifies(&first.key) {
        return Some(first);
    }
    devices
        .iter()
        .find(|(slot, other)| {
            other.principal != first.principal
                && **slot == rtk_proto::qualified_device(other.principal, device)
                && verifies(&other.key)
        })
        .map(|(_, other)| other)
        .or(Some(first))
}

/// Whether `principal` is a holder of `device`.
pub fn holds(devices: &DeviceRoster, device: DeviceId, principal: PrincipalId) -> bool {
    [device, rtk_proto::qualified_device(principal, device)]
        .iter()
        .any(|slot| {
            devices
                .get(slot)
                .is_some_and(|known| known.principal == principal)
        })
}

pub(crate) fn verify_sender<'a>(
    header: &'a SignedHeader,
    devices: &DeviceRoster,
) -> Result<&'a rtk_proto::PublicHeader, Error> {
    let device = holder(devices, header.statement.sender_device, |key| {
        header.verify(key).is_ok()
    })
    .ok_or(Error::Unverifiable("sender device missing from roster"))?;
    Ok(header.verify(&device.key)?)
}

/// Lifecycle decision supplied by the request driver, not deserializable client evidence.
/// That driver owns acceptance/lapse, authorization, disputes and resolution. This verifier
/// additionally checks the signed headers sequenced during this membership.
#[derive(Clone, Debug)]
pub struct RequestClosure {
    /// Transitions authenticated by the driver from the confirmed admission
    /// state, a verified force-close notice or a signed ancestor cancellation.
    pub authenticated: BTreeMap<HeaderDigest, Timestamp>,
    pub request: RequestId,
    pub transitions: Vec<HeaderDigest>,
    pub acceptance_or_lapse: Option<HeaderDigest>,
    pub window_end: Option<Timestamp>,
    pub operational_closed_at: Timestamp,
    pub dispute_closed_at: Option<Timestamp>,
}

/// A core signed message and its binding sequencer annotation.
#[derive(Clone, Copy)]
pub struct SequencedHeader<'a> {
    pub header: &'a SignedHeader,
    pub annotation: &'a SignedAnnotation,
}

/// The driver resolves historical policy, rights and lifecycle before constructing this
/// context. Never populate it from the tombstone's own claims. No tier-1 domain is called here.
pub struct BurnVerification<'a> {
    /// The sequencer signing the burn now.
    pub broker_key: &'a VerifyingKey,
    /// Ordered inclusive signing intervals pinned by verified appointments (§18.4).
    pub prior_sequencers: &'a [(Seq, VerifyingKey)],
    pub devices: &'a DeviceRoster,
    pub annotation: &'a SignedAnnotation,
    pub envelope: &'a Envelope,
    /// How far the caller has applied the policy that headers name. The sequencer counts it apart
    /// from the envelope's generation, so the two are not comparable (§4.10).
    pub applied_generation: rtk_types::Generation,
    pub effective_burn: &'a rtk_proto::HeaderBurnClass,
    pub recipient_endpoints: &'a BTreeSet<DeviceId>,
    pub receipts: &'a [Signed<Receipt>],
    pub authorized_burners: &'a BTreeSet<PrincipalId>,
    pub own_copy_principal: Option<PrincipalId>,
    pub secret_body: Option<&'a rtk_proto::SealedBody>,
    pub request_closure: Option<&'a RequestClosure>,
    pub state_messages: &'a [SequencedHeader<'a>],
    /// Digest of the space-close message authorized by the space-policy driver.
    pub authorized_space_close: Option<HeaderDigest>,
}

/// The outgoing sequencer owns its inclusive checkpoint. This same lookup
/// authenticates ordinary deliveries and retained burn evidence (§18.4).
pub fn annotation_key(
    seq: Seq,
    current: VerifyingKey,
    prior: impl IntoIterator<Item = (Seq, VerifyingKey)>,
) -> VerifyingKey {
    prior
        .into_iter()
        .find_map(|(end, key)| (seq <= end).then_some(key))
        .unwrap_or(current)
}

impl BurnVerification<'_> {
    fn signer_at(&self, seq: Seq) -> VerifyingKey {
        annotation_key(seq, *self.broker_key, self.prior_sequencers.iter().copied())
    }
}

/// Only successful verification constructs this token. Feed and quote APIs accept it rather
/// than an unverified tombstone. Keeping it never keeps content or an opening key.
#[derive(Clone, Debug)]
pub struct VerifiedTombstone {
    tombstone: Signed<Tombstone>,
    scope: BurnScope,
    principal: Option<PrincipalId>,
}
impl VerifiedTombstone {
    pub fn record(&self) -> &Signed<Tombstone> {
        &self.tombstone
    }
    pub fn scope(&self) -> BurnScope {
        self.scope
    }
    pub fn principal(&self) -> Option<PrincipalId> {
        self.principal
    }
    pub fn target(&self) -> Result<MessageRef, Error> {
        let t = &self.tombstone.statement;
        Ok(MessageRef {
            space: t.signed_header.statement.space,
            seq: t.seq,
            header_digest: t.signed_header.digest()?,
        })
    }
    pub fn notice(&self) -> Result<BurnNotice, Error> {
        if self.scope != BurnScope::Global {
            return Err(Error::Refused(rtk_types::Outcome::PolicyDenied));
        }
        Ok(self.tombstone.statement.notice()?)
    }
}

pub fn receipt_digest(receipt: &Signed<Receipt>) -> Result<[u8; 32], Error> {
    Ok(tagged_digest("ratatoskr.receipt-digest", receipt)?)
}

pub fn verify_tombstone(
    tombstone: &Signed<Tombstone>,
    context: &BurnVerification<'_>,
) -> Result<VerifiedTombstone, Error> {
    verify(tombstone, context, false)
}

/// [`verify_tombstone`] for a message whose signed header the caller authenticated when it took
/// it: its sender may have replaced the key it signed with since (§4.5).
pub fn verify_authenticated_tombstone(
    tombstone: &Signed<Tombstone>,
    context: &BurnVerification<'_>,
) -> Result<VerifiedTombstone, Error> {
    verify(tombstone, context, true)
}

fn verify(
    tombstone: &Signed<Tombstone>,
    context: &BurnVerification<'_>,
    header_authenticated: bool,
) -> Result<VerifiedTombstone, Error> {
    // A forged outer signature cannot implicate the broker. Missing historical inputs
    // require synchronization, not the stop-sending response for authenticated suppression.
    tombstone.verify(context.broker_key)?;
    context
        .annotation
        .verify(&context.signer_at(context.annotation.statement.seq))?;
    verify_tombstone_inner(tombstone, context, header_authenticated).map_err(|error| match error {
        Error::Unverifiable(_) => error,
        _ => Error::Contradicted("invalid tombstone authorization"),
    })
}

fn verify_tombstone_inner(
    tombstone: &Signed<Tombstone>,
    c: &BurnVerification<'_>,
    header_authenticated: bool,
) -> Result<VerifiedTombstone, Error> {
    let t = &tombstone.statement;
    let (cause, principal) = verify_authorization(t, c, header_authenticated)?;
    require(
        t.time >= c.envelope.floor_at(c.annotation.statement.delivered_at)?,
        "burn before floor",
    )?;
    Ok(VerifiedTombstone {
        tombstone: tombstone.clone(),
        scope: cause.scope(),
        principal,
    })
}

/// Prepare trigger facts from the same signed evidence used to verify tombstones. Unlike a
/// tombstone, a fired trigger can precede F: the copy machine hides it until the floor.
pub fn verify_trigger_authorization(
    header: &SignedHeader,
    authorization: &BurnAuthorization,
    c: &BurnVerification<'_>,
    now: Timestamp,
) -> Result<TriggerFacts, Error> {
    let record = Tombstone {
        seq: c.annotation.statement.seq,
        signed_header: header.clone(),
        burn_authorization: authorization.clone(),
        time: now,
    };
    let (cause, principal) =
        verify_authorization(&record, c, false).map_err(|error| match error {
            Error::Contradicted(_) => Error::Refused(rtk_types::Outcome::PolicyDenied),
            _ => error,
        })?;
    Ok(TriggerFacts {
        target: Some(c.annotation.statement.message_ref()),
        principal,
        at: Some(now),
        generation: Some(c.envelope.generation),
        event: Some(cause),
        read_attempts: 0,
        active_read: None,
    })
}

/// Whether `request` dates itself between its message and the burn, by the sequencer's time. Its
/// signer chooses that date. The sequencer refuses a burn by this rule before it takes it, because
/// every member that finds it broken holds that against the sequencer and stops the space (§8.6).
pub fn asked_in_time(
    request: &rtk_proto::BurnRequest,
    sequenced_at: Timestamp,
    burned_at: Timestamp,
) -> bool {
    (sequenced_at..=burned_at).contains(&request.requested_at)
}

fn verify_authorization(
    t: &Tombstone,
    c: &BurnVerification<'_>,
    header_authenticated: bool,
) -> Result<(BurnCause, Option<PrincipalId>), Error> {
    let h = &t.signed_header.statement;
    if !header_authenticated {
        let sender = holder(c.devices, h.sender_device, |key| {
            t.signed_header.verify(key).is_ok()
        })
        .ok_or(Error::Unverifiable("unknown sender"))?;
        t.signed_header.verify(&sender.key)?;
    }
    h.validate()?;
    let a = c.annotation.verify(&c.signer_at(t.seq))?;
    require(
        a.seq == t.seq
            && a.space == h.space
            && a.header_digest == t.signed_header.digest()?
            && t.seq.0 > 0,
        "annotation binding",
    )?;
    require(t.time >= a.delivered_at, "burn predates sequencing")?;
    if c.applied_generation < h.policy_generation {
        return Err(Error::Unverifiable("policy predates signed message"));
    }
    require(
        h.burn_class
            .triggers
            .triggers()
            .iter()
            .all(|tr| c.effective_burn.triggers.triggers().contains(tr)),
        "policy loosened signed trigger",
    )?;
    let receipt_index: BTreeMap<_, _> = c
        .receipts
        .iter()
        .map(|r| Ok((receipt_digest(r)?, r)))
        .collect::<Result<_, Error>>()?;
    let state_index: BTreeMap<_, _> = c
        .state_messages
        .iter()
        .map(|m| Ok((m.header.digest()?, *m)))
        .collect::<Result<_, Error>>()?;
    let target = a.message_ref();
    let triggers = c.effective_burn.triggers.triggers();
    let cause;
    let mut principal = None;
    match &t.burn_authorization {
        BurnAuthorization::TimeBased {
            sequenced_at,
            fired_at,
        } => {
            require(
                *sequenced_at == a.delivered_at
                    && *fired_at >= *sequenced_at
                    && *fired_at <= t.time,
                "invalid trigger times",
            )?;
            let mut due = None;
            if let Some(body) = c.secret_body {
                verify_body(h, body)?;
                let rtk_proto::Payload::Secret(secret) = &body.payload else {
                    return Err(Error::Invalid("expiry from nonsecret body"));
                };
                if secret.handle.expiry() <= *fired_at {
                    due = Some(BurnCause::SecretExpiry);
                }
            }
            for trigger in triggers {
                if trigger_deadline(*trigger, *sequenced_at)?.is_some_and(|at| at <= *fired_at) {
                    due = Some(BurnCause::Trigger(*trigger));
                }
            }
            cause = due.ok_or(
                if h.kind == rtk_types::Kind::Secret && c.secret_body.is_none() {
                    Error::Unverifiable("secret expiry body unavailable")
                } else {
                    Error::Contradicted("time trigger not due")
                },
            )?;
        }
        BurnAuthorization::AcknowledgmentBased { acknowledgments } => {
            cause = BurnCause::Trigger(BurnTrigger::AfterAck);
            require(
                triggers.contains(&BurnTrigger::AfterAck) && !c.recipient_endpoints.is_empty(),
                "ack trigger absent",
            )?;
            let receipts = resolve_receipts(
                acknowledgments,
                ReceiptKind::AcknowledgedByAgent,
                target,
                // The receipt names the message by its header digest, so none can predate it. Its
                // time is the recipient's own clock, which decides nothing here.
                Timestamp::from_millis(0)..=Timestamp::from_millis(u64::MAX),
                &receipt_index,
                c,
            )?;
            let issuers: BTreeSet<_> = receipts.iter().map(|(id, _)| *id).collect();
            require(
                issuers == *c.recipient_endpoints && receipts.len() == issuers.len(),
                "missing or duplicate acknowledgments",
            )?;
        }
        BurnAuthorization::PerPrincipal { view_claims } => {
            let limit = crate::policy::read_limit(c.effective_burn)
                .ok_or(Error::Contradicted("no read trigger"))?;
            require(limit > 0, "zero read limit")?;
            let receipts = resolve_receipts(
                view_claims,
                ReceiptKind::DispatchAttempted,
                target,
                a.delivered_at..=t.time,
                &receipt_index,
                c,
            )?;
            require(receipts.len() == limit as usize, "read count")?;
            let principals: BTreeSet<_> = receipts.iter().map(|(_, p)| *p).collect();
            require(principals.len() == 1, "views span principals")?;
            principal = principals.first().copied();
            cause = BurnCause::Trigger(if triggers.contains(&BurnTrigger::ViewOnce) {
                BurnTrigger::ViewOnce
            } else {
                BurnTrigger::AfterNReads { n: limit }
            });
        }
        BurnAuthorization::Projection(end) => {
            end.authorizes(&t.signed_header)?;
            cause = BurnCause::Explicit;
        }
        BurnAuthorization::Explicit(request) => {
            let d = holder(c.devices, request.statement.requester, |key| {
                request.verify(key).is_ok()
            })
            .ok_or(Error::Unverifiable("unknown burner"))?;
            let request = request.verify(&d.key)?;
            require(
                request.target == target && asked_in_time(request, a.delivered_at, t.time),
                "burn request binding",
            )?;
            if c.own_copy_principal == Some(d.principal) {
                require(
                    c.recipient_endpoints
                        .iter()
                        .any(|id| holds(c.devices, *id, d.principal)),
                    "own-copy nonrecipient",
                )?;
                cause = BurnCause::OwnCopy;
                principal = Some(d.principal);
            } else {
                cause = BurnCause::Explicit;
                require(
                    c.authorized_burners.contains(&d.principal),
                    "burn right missing",
                )?;
            }
        }
        BurnAuthorization::Ceiling { policy_generation } => {
            cause = BurnCause::Ceiling;
            require(
                *policy_generation == c.envelope.generation
                    && c.envelope
                        .ceiling_at(a.delivered_at)?
                        .is_some_and(|end| t.time >= end),
                "ceiling not in force or not due",
            )?;
        }
        BurnAuthorization::RequestClose {
            transitions,
            acceptance_or_lapse,
            window_end,
        } => {
            let close = c
                .request_closure
                .ok_or(Error::Unverifiable("missing request decision"))?;
            let dispute = acceptance_or_lapse.is_some() || window_end.is_some();
            cause = BurnCause::Trigger(if dispute {
                BurnTrigger::OnDisputeClose
            } else {
                BurnTrigger::OnOperationalClose
            });
            let closed_at = if dispute {
                close
                    .dispute_closed_at
                    .ok_or(Error::Contradicted("dispute not closed"))?
            } else {
                close.operational_closed_at
            };
            require(
                close.request == h.subject_request()
                    && closed_at <= t.time
                    && !transitions.is_empty()
                    && *transitions == close.transitions,
                "request transition binding",
            )?;
            let mut unique = BTreeSet::new();
            let mut operational = false;
            for digest in transitions {
                require(unique.insert(*digest), "duplicate transition")?;
                if let Some(at) = close.authenticated.get(digest) {
                    require(*at <= closed_at, "future request transition")?;
                    operational |=
                        transitions.first() == Some(digest) && *at == close.operational_closed_at;
                    continue;
                }
                let m = verify_state_message(*digest, h.space, &state_index, c)?;
                require(
                    m.header.statement.subject_request() == h.subject_request()
                        && m.annotation.statement.delivered_at <= closed_at,
                    "transition belongs to another request or future",
                )?;
                // Only the independently derived timeline can establish that the
                // holder declined last or the queued cancellation found no holder.
                operational |= match m.header.statement.claimed_state_change {
                    Some(StateChange::Decline | StateChange::CancelDescendants) => {
                        transitions.first() == Some(digest)
                            && m.annotation.statement.delivered_at == close.operational_closed_at
                    }
                    Some(StateChange::Complete | StateChange::Cancel | StateChange::DeadLetter) => {
                        true
                    }
                    _ => false,
                };
            }
            require(operational, "missing operational close")?;
            if dispute {
                require(
                    triggers.contains(&BurnTrigger::OnDisputeClose)
                        && *acceptance_or_lapse == close.acceptance_or_lapse
                        && *window_end == close.window_end,
                    "dispute proof mismatch",
                )?;
                let digest =
                    acceptance_or_lapse.ok_or(Error::Contradicted("missing acceptance/lapse"))?;
                let end = window_end.ok_or(Error::Contradicted("missing dispute window"))?;
                let at = if let Some(at) = close.authenticated.get(&digest) {
                    *at
                } else {
                    let record = verify_state_message(digest, h.space, &state_index, c)?;
                    require(
                        record.header.statement.subject_request() == h.subject_request(),
                        "acceptance belongs to another request",
                    )?;
                    record.annotation.statement.delivered_at
                };
                require(at <= end && end <= closed_at, "dispute window not closed")?;
            } else {
                require(
                    triggers.contains(&BurnTrigger::OnOperationalClose)
                        && acceptance_or_lapse.is_none()
                        && window_end.is_none(),
                    "operational proof mismatch",
                )?;
            }
        }
        BurnAuthorization::SpaceClose { close_statement } => {
            cause = BurnCause::Trigger(BurnTrigger::OnSpaceClose);
            let digest = c
                .authorized_space_close
                .ok_or(Error::Contradicted("space close unauthorized"))?;
            require(
                triggers.contains(&BurnTrigger::OnSpaceClose)
                    && *close_statement == *digest.as_bytes(),
                "space close binding",
            )?;
            let m = verify_state_message(digest, h.space, &state_index, c)?;
            require(
                m.annotation.statement.delivered_at >= a.delivered_at
                    && m.annotation.statement.delivered_at <= t.time,
                "space close time",
            )?;
        }
    }
    Ok((cause, principal))
}

fn resolve_receipts(
    refs: &[[u8; 32]],
    kind: ReceiptKind,
    target: MessageRef,
    window: std::ops::RangeInclusive<Timestamp>,
    index: &BTreeMap<[u8; 32], &Signed<Receipt>>,
    c: &BurnVerification<'_>,
) -> Result<Vec<(DeviceId, PrincipalId)>, Error> {
    require(!refs.is_empty(), "missing receipts")?;
    let mut used = BTreeSet::new();
    let mut result = Vec::new();
    for digest in refs {
        require(used.insert(*digest), "replayed receipt")?;
        let receipt = index
            .get(digest)
            .ok_or(Error::Unverifiable("receipt unavailable"))?;
        let Issuer::Device(device) = receipt.statement.issuer() else {
            return Err(Error::Contradicted(
                "broker cannot attest recipient observation",
            ));
        };
        require(
            c.recipient_endpoints.contains(&device),
            "nonrecipient receipt",
        )?;
        let authority = holder(c.devices, device, |key| receipt.verify(key).is_ok())
            .ok_or(Error::Unverifiable("unknown receipt device"))?;
        let r = receipt.verify(&authority.key)?;
        require(
            (r.kind() == kind || (kind.acknowledges() && r.kind().acknowledges()))
                && r.subject() == &ReceiptSubject::Message(target)
                && window.contains(&r.observed_at()),
            "receipt binding",
        )?;
        result.push((device, authority.principal));
    }
    Ok(result)
}

fn verify_state_message<'a>(
    digest: HeaderDigest,
    space: SpaceId,
    index: &BTreeMap<HeaderDigest, SequencedHeader<'a>>,
    c: &BurnVerification<'a>,
) -> Result<SequencedHeader<'a>, Error> {
    let m = index
        .get(&digest)
        .ok_or(Error::Unverifiable("state message missing"))?;
    let d = holder(c.devices, m.header.statement.sender_device, |key| {
        m.header.verify(key).is_ok()
    })
    .ok_or(Error::Unverifiable("state signer unknown"))?;
    m.header.verify(&d.key)?;
    let a = m
        .annotation
        .verify(&c.signer_at(m.annotation.statement.seq))?;
    require(
        m.header.statement.space == space && a.space == space && a.header_digest == digest,
        "state annotation mismatch",
    )?;
    Ok(*m)
}

/// One chain per sending device per space, with independently sequenced space positions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderChain {
    pub space: SpaceId,
    head: ChainHead,
    last_seq: Seq,
    base: Option<(Seq, ChainHead)>,
    // Only the range since the last compacted checkpoint; no content.
    links: BTreeMap<Seq, (HeaderDigest, ChainHead)>,
}
impl SenderChain {
    pub fn new(space: SpaceId, sender: DeviceId) -> Self {
        Self {
            space,
            head: ChainHead {
                sender,
                position: 0,
                link: ChainLink::GENESIS,
            },
            last_seq: Seq(0),
            base: None,
            links: BTreeMap::new(),
        }
    }
    pub fn head(&self) -> ChainHead {
        self.head
    }
    pub fn append(
        &mut self,
        message: SequencedHeader<'_>,
        devices: &DeviceRoster,
        broker: &VerifyingKey,
    ) -> Result<(), Error> {
        let annotation = message.annotation.verify(broker)?;
        if annotation.seq.0 == 0
            || annotation.space != message.header.statement.space
            || annotation.header_digest != message.header.digest()?
        {
            return Err(Error::Refused(rtk_types::Outcome::TargetMismatch));
        }
        self.append_header(annotation.seq, message.header, devices)
    }
    fn append_header(
        &mut self,
        seq: Seq,
        header: &SignedHeader,
        devices: &DeviceRoster,
    ) -> Result<(), Error> {
        verify_sender(header, devices)?.validate()?;
        if header.statement.space != self.space
            || header.statement.sender_device != self.head.sender
        {
            return Err(Error::Refused(rtk_types::Outcome::TargetMismatch));
        }
        if let Some((digest, _)) = self.links.get(&seq) {
            return require(
                *digest == header.digest()?,
                "two authenticated headers at one sequence",
            );
        }
        if self.base.is_some_and(|(position, _)| seq <= position) {
            return Err(Error::Unverifiable("header predates retained chain"));
        }
        require(
            seq > self.last_seq && header.statement.prev_link == self.head.link,
            "sender chain gap or mismatch",
        )?;
        let n = self
            .head
            .position
            .checked_add(1)
            .ok_or(Error::Invalid("chain overflow"))?;
        self.head = ChainHead {
            sender: self.head.sender,
            position: n,
            link: self.head.link.next(n, header)?,
        };
        self.links.insert(seq, (header.digest()?, self.head));
        self.last_seq = seq;
        Ok(())
    }
    pub fn append_tombstone(
        &mut self,
        t: &VerifiedTombstone,
        devices: &DeviceRoster,
    ) -> Result<(), Error> {
        self.append_header(
            t.record().statement.seq,
            &t.record().statement.signed_header,
            devices,
        )
    }
    pub fn compare_checkpoint(
        &self,
        checkpoint: &Signed<Checkpoint>,
        devices: &DeviceRoster,
    ) -> Result<(), Error> {
        self.compare_checkpoint_record(authenticate_checkpoint(checkpoint, devices)?)
    }
    fn compare_checkpoint_record(&self, checkpoint: &Checkpoint) -> Result<(), Error> {
        if checkpoint.space != self.space {
            return Err(Error::Invalid("checkpoint space mismatch"));
        }
        if self.base.is_some_and(|(seq, _)| checkpoint.position < seq) {
            return Err(Error::Unverifiable("checkpoint predates retained chain"));
        }
        let local = self
            .links
            .range(..=checkpoint.position)
            .next_back()
            .map(|(_, (_, head))| *head)
            .or(self.base.map(|(_, head)| head))
            .unwrap_or(ChainHead {
                sender: self.head.sender,
                position: 0,
                link: ChainLink::GENESIS,
            });
        let peer = checkpoint
            .chain_heads
            .iter()
            .find(|h| h.sender == self.head.sender);
        if peer.is_some_and(|h| *h == local) || (peer.is_none() && local.position == 0) {
            return Ok(());
        }
        if checkpoint.position > self.last_seq
            && peer.is_some_and(|h| h.position > self.head.position)
        {
            return Err(Error::Unverifiable(
                "chain behind checkpoint; fetch missing headers",
            ));
        }
        Err(Error::Contradicted(
            "checkpoint conflicts with verified chain prefix",
        ))
    }
    /// Discard covered metadata after storing the all-member proof and compact records.
    /// Later links and the live head are retained; older comparisons require the saved proof.
    pub fn prune(&mut self, proof: &CoveringCheckpoint) -> Result<(), Error> {
        self.prune_keeping(proof, |_| false)
    }
    /// Keep chain metadata for still-live covered messages until they burn. Already compacted
    /// tombstones lose their digest/ordinal metadata, leaving only the checkpoint and {seq,link}.
    pub fn prune_tombstones(
        &mut self,
        proof: &CoveringCheckpoint,
        compacted: &BTreeSet<Seq>,
    ) -> Result<(), Error> {
        self.prune_keeping(proof, |seq| !compacted.contains(&seq))
    }
    fn prune_keeping(
        &mut self,
        proof: &CoveringCheckpoint,
        keep: impl Fn(Seq) -> bool,
    ) -> Result<(), Error> {
        self.compare_checkpoint_record(&proof.checkpoint)?;
        let head = proof
            .checkpoint
            .chain_heads
            .iter()
            .find(|h| h.sender == self.head.sender)
            .copied()
            .ok_or(Error::Unverifiable(
                "sender absent from covering checkpoint",
            ))?;
        self.links
            .retain(|seq, _| *seq > proof.checkpoint.position || keep(*seq));
        self.base = Some((proof.checkpoint.position, head));
        self.last_seq = self.last_seq.max(proof.checkpoint.position);
        Ok(())
    }
    /// Resume beyond a compacted range ONLY from its all-member covering checkpoint.
    pub fn resume(proof: &CoveringCheckpoint, sender: DeviceId) -> Result<Self, Error> {
        let head = proof
            .checkpoint
            .chain_heads
            .iter()
            .find(|h| h.sender == sender)
            .copied()
            .ok_or(Error::Unverifiable("sender missing from checkpoint"))?;
        Ok(Self {
            space: proof.checkpoint.space,
            head,
            last_seq: proof.checkpoint.position,
            base: Some((proof.checkpoint.position, head)),
            links: BTreeMap::new(),
        })
    }
}

pub fn verify_checkpoint<'a>(
    signed: &'a Signed<Checkpoint>,
    devices: &DeviceRoster,
    expected_space: SpaceId,
    expected_epoch: u64,
    epoch_authenticator: [u8; 32],
) -> Result<&'a Checkpoint, Error> {
    let c = authenticate_checkpoint(signed, devices)?;
    if c.space != expected_space {
        return Err(Error::Invalid("checkpoint space mismatch"));
    }
    if c.epoch != expected_epoch {
        return Err(Error::Unverifiable("checkpoint epoch unavailable"));
    }
    require(
        c.epoch_authenticator == epoch_authenticator,
        "checkpoint epoch disagreement",
    )?;
    Ok(c)
}

fn authenticate_checkpoint<'a>(
    signed: &'a Signed<Checkpoint>,
    devices: &DeviceRoster,
) -> Result<&'a Checkpoint, Error> {
    let c = &signed.statement;
    let d = holder(devices, c.signer, |key| signed.verify(key).is_ok())
        .ok_or(Error::Unverifiable("checkpoint signer unknown"))?;
    signed.verify(&d.key)?;
    if !c.chain_heads.windows(2).all(|p| p[0].sender < p[1].sender)
        || c.chain_heads.iter().any(|h| h.position == 0)
    {
        return Err(Error::Invalid("noncanonical chain heads"));
    }
    Ok(c)
}

pub fn compare_checkpoints(
    a: &Signed<Checkpoint>,
    b: &Signed<Checkpoint>,
    devices: &DeviceRoster,
) -> Result<(), Error> {
    compare_checkpoint_records(
        authenticate_checkpoint(a, devices)?,
        authenticate_checkpoint(b, devices)?,
    )
}
fn compare_checkpoint_records(a: &Checkpoint, b: &Checkpoint) -> Result<(), Error> {
    if a.space != b.space {
        return Err(Error::Invalid("checkpoint space mismatch"));
    }
    if a.epoch == b.epoch {
        require(a.epoch_authenticator == b.epoch_authenticator, "epoch fork")?;
    }
    if a.position == b.position {
        require(a.chain_heads == b.chain_heads, "checkpoint fork")?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct CoveringCheckpoint {
    checkpoint: Checkpoint,
}
impl CoveringCheckpoint {
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }
}

/// Every current member principal, represented by one authenticated device, signs the same
/// coverage. Empty membership never vacuously authorizes compaction.
pub fn covering_checkpoint(
    checkpoints: &[Signed<Checkpoint>],
    members: &BTreeSet<PrincipalId>,
    devices: &DeviceRoster,
    space: SpaceId,
    epoch: u64,
    authenticator: [u8; 32],
) -> Result<CoveringCheckpoint, Error> {
    if members.is_empty() || checkpoints.is_empty() {
        return Err(Error::CompactionPending);
    }
    let mut signed_by = BTreeSet::new();
    let mut first = None;
    for signed in checkpoints {
        let c = verify_checkpoint(signed, devices, space, epoch, authenticator)?;
        let d = holder(devices, c.signer, |key| signed.verify(key).is_ok())
            .ok_or(Error::CompactionPending)?;
        require(members.contains(&d.principal), "nonmember checkpoint")?;
        signed_by.insert(d.principal);
        if let Some(f) = first {
            compare_checkpoint_records(f, c)?;
            if f.position != c.position {
                return Err(Error::CompactionPending);
            }
        } else {
            first = Some(c);
        }
    }
    if signed_by != *members {
        return Err(Error::CompactionPending);
    }
    Ok(CoveringCheckpoint {
        checkpoint: first.ok_or(Error::CompactionPending)?.clone(),
    })
}

/// Compact a fully verified sender range that ends at the covering checkpoint. The caller
/// stores the proof beside the compact records and resumes at the checkpoint, not by treating
/// unauthenticated `{seq, link}` pairs as independently verified headers.
pub fn compact_tombstones(
    enabled: bool,
    proof: &CoveringCheckpoint,
    chain: &SenderChain,
    tombstones: &[VerifiedTombstone],
) -> Result<Vec<CompactTombstone>, Error> {
    if !enabled {
        return Err(Error::Refused(rtk_types::Outcome::PolicyDenied));
    }
    chain.compare_checkpoint_record(&proof.checkpoint)?;
    let mut last = Seq(0);
    let mut compact = Vec::new();
    for t in tombstones {
        let record = &t.record().statement;
        require(
            record.seq > last
                && record.seq <= proof.checkpoint.position
                && record.signed_header.statement.space == chain.space,
            "compaction coverage mismatch",
        )?;
        let (digest, head) = chain
            .links
            .get(&record.seq)
            .ok_or(Error::Unverifiable("tombstone outside retained chain"))?;
        require(
            *digest == record.signed_header.digest()?,
            "tombstone outside verified chain",
        )?;
        compact.push(CompactTombstone {
            seq: record.seq,
            link: head.link,
        });
        last = record.seq;
    }
    Ok(compact)
}

/// Scheduling is a decision only; the driver performs the exchanges on all named paths.
pub fn checkpoint_required(
    now: Timestamp,
    last_exchange: Option<Timestamp>,
    cadence: rtk_types::DurationMs,
    requested: bool,
    policy_high_risk: bool,
) -> bool {
    requested
        || policy_high_risk
        || last_exchange.is_none_or(|last| now.checked_since(last).is_none_or(|age| age >= cadence))
}

/// Check actual sealed contents against the hiding commitment; no caller-supplied policy or
/// plaintext-match assertion can stand in for this binding.
pub(crate) fn verify_body(
    header: &rtk_proto::PublicHeader,
    body: &rtk_proto::SealedBody,
) -> Result<(), Error> {
    if body.payload.kind() != header.kind {
        return Err(Error::Refused(rtk_types::Outcome::HeaderMismatch));
    }
    rtk_crypto::verify_opening(
        &header.content_commitment,
        &body.franking_key,
        &header.commitment_input()?,
        &body.encode()?,
    )?;
    Ok(())
}
