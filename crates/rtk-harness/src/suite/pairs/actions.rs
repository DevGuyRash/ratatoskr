//! §23.3. Exercise the two requested operations on the same received message.
use super::*;
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, DeviceCertificate};
use rtk_types::{LinkLevel, ReachClass};

pub(super) fn ceremony(
    member: &DeviceCertificate,
    signer: &DeviceSigner,
    group: &GroupSnapshot,
    now: Timestamp,
) -> Result<(), Error> {
    use rtk_sdk::{
        CeremonyLabel, Separation, TypedDecision, make_proposal, render_proposal,
        verify_confirmation,
    };
    let expiry = now.saturating_add(DurationMs::from_mins(5));
    let proposal = make_proposal(
        member.principal,
        &TypedDecision::MentionPull {
            space: group.space,
            sender: p(1),
            generation: group.epoch,
            expires: expiry,
        },
        now,
        expiry,
    )?;
    let devices = rtk_identity::DeviceSet::from_initial(
        signer.sign_statement(member.clone())?,
        &member.device_key,
        None,
    )?;
    let confirmation = signer.sign_statement(CeremonyConfirmation {
        proposal: proposal.id,
        class: proposal.class,
        decision: CeremonyDecision::Confirm,
        rendered: render_proposal(&proposal)?.digest,
        channel: CeremonyChannel::SharedShell,
        device: member.device,
        confirmed_at: now,
    })?;
    if verify_confirmation(&proposal, &confirmation, &devices, Separation::Labeled, now)?
        != CeremonyLabel::WithoutSeparatedConfirmation
        || !refused(
            verify_confirmation(
                &proposal,
                &confirmation,
                &devices,
                Separation::Required,
                now,
            ),
            Outcome::SeparationRequired,
        )
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

pub(super) fn link(level: LinkLevel, reader: ReachClass, now: Timestamp) -> Result<(), Error> {
    use rtk_policy::{LinkRequest, LinkVerdict, OperationRegistry, evaluate_link};
    let decision = evaluate_link(
        &OperationRegistry::core(),
        &LinkRequest {
            level,
            reader,
            author_allows: true,
            now,
            expiry: Some(now.saturating_add(DurationMs::from_mins(1))),
            gateway: (level == LinkLevel::L3).then(super::super::links::reach::gateway_declaration),
            ..Default::default()
        },
    );
    let valid = {
        match (level, reader) {
            (LinkLevel::L3, ReachClass::R0) => refused(decision, Outcome::UnsupportedForReachClass),
            (LinkLevel::L3, _) => matches!(decision?.verdict, LinkVerdict::LabeledDowngrade(_)),
            (LinkLevel::L1 | LinkLevel::L2, ReachClass::R0 | ReachClass::R1) => {
                decision?.verdict == LinkVerdict::NotHostProof
            }
            _ => decision?.verdict == LinkVerdict::SafeOnOpeningPath,
        }
    };
    if !valid {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// Each member must recognize the destination and apply its delivery stance (§10.6, §17.6).
pub(super) fn platforms(class: &str) -> Result<&'static str, Error> {
    use rtk_delivery::OutboundKind::{BridgeChat, BridgeEmail, BridgePhone};
    use rtk_types::E3Stance::{AtLeastOnce, AtMostOnce};
    let (names, kind, stance): (&'static [&str], _, _) = match class {
        "chat" => (
            &["slack", "github", "discord", "teams", "matrix", "telegram"],
            BridgeChat,
            AtLeastOnce,
        ),
        "email" => (&["email"], BridgeEmail, AtMostOnce),
        "phone" => (&["sms", "voice"], BridgePhone, AtMostOnce),
        _ => return Err(Error::Malformed),
    };
    for name in names {
        let effect = rtk_sdk::platform_effect(name)?;
        if effect != kind || effect.default_stance() != stance || !effect.disclosure() {
            return Err(Error::Malformed);
        }
    }
    if !refused(
        rtk_sdk::platform_effect("unknown"),
        Outcome::CapabilityAbsent,
    ) {
        return Err(Error::Malformed);
    }
    names.first().copied().ok_or(Error::Malformed)
}

pub(super) fn notify(reference: MessageRef, rng: &mut SeededRng) -> Result<(), Error> {
    use rtk_bridges::notice::{Event, LocalAliases, Locator, Notice, OptIns};
    use rtk_links::locator::{LocatorKey, LocatorKind, LocatorTarget, native};
    let key = LocatorKey::generate(rng);
    let target = LocatorTarget {
        space: reference.space,
        kind: LocatorKind::Message,
        seq: reference.seq,
        header_digest: reference.header_digest,
    };
    let locator = Locator::parse(native(&key.seal(&target, rng)?))?;
    let mut aliases = LocalAliases::default();
    aliases.set_space(reference.space, "space".into())?;
    let notice = Notice::build(
        &aliases,
        reference.space,
        Event::Request,
        1,
        locator,
        Some(p(1)),
        OptIns::default(),
    )?;
    let body: serde_json::Value =
        serde_json::from_slice(&notice.bytes()?).map_err(|_| Error::Malformed)?;
    if body["event"] != "request" || body.get("sender_alias").is_some() {
        return Err(Error::Malformed);
    }
    Ok(())
}

pub(super) fn ping(reference: MessageRef, now: Timestamp) -> Result<(), Error> {
    use rtk_webhooks::cloudevents::{PingData, ping_event};
    let data = PingData {
        subscription: "pair".into(),
        space: reference.space.to_string(),
        cursor: Some(reference.seq.0),
        kind: Some("request".into()),
        wake_granted: None,
    };
    let event = ping_event("pair", "https://broker.example", now, data, true)?;
    let body: serde_json::Value =
        serde_json::from_slice(&event.to_json()?).map_err(|_| Error::Malformed)?;
    if body["data"]["subscription"] != "pair"
        || body["data"].get("cursor").is_some()
        || body["data"].get("kind").is_some()
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

pub(super) fn budget(partitioned: bool, digest: [u8; 32]) -> Result<(), Error> {
    if partitioned {
        use rtk_secrets::{
            CustodianId, SliceId,
            budget::{BudgetMode, BudgetPolicy, CountBudget, SliceGrant},
        };
        let custodian = CustodianId(digest);
        let id = SliceId([1; 16]);
        let mut budget = CountBudget::new(
            &BudgetPolicy {
                mode: BudgetMode::Partitioned,
                count: Some(1),
                slices: vec![SliceGrant {
                    id,
                    custodian,
                    size: 1,
                }],
                carry: None,
                grown: None,
            },
            [custodian].into(),
        )?;
        budget.spend_partitioned(custodian, id)?;
        if budget.remaining(custodian) != Some(0) || budget.spend_partitioned(custodian, id).is_ok()
        {
            return Err(Error::Malformed);
        }
    } else {
        use rtk_delivery::{CustodianRole, SpendRegister};
        let mut ledger = SpendRegister::new(1);
        ledger.reserve(Seq(1), Seq(0), 1, CustodianRole::Recipient)?;
        if !refused(
            ledger.reserve(Seq(2), Seq(0), 1, CustodianRole::Recipient),
            Outcome::CasConflict,
        ) || ledger
            .reserve(Seq(2), Seq(1), 1, CustodianRole::Recipient)
            .is_ok()
        {
            return Err(Error::Malformed);
        }
    }
    Ok(())
}

pub(super) fn secret(payload: &[u8], now: Timestamp, rng: &mut SeededRng) -> Result<(), Error> {
    use rtk_crypto::{FrankingKey, X25519Secret, hpke_open, hpke_seal};
    use rtk_proto::{Payload, SealedBody, SecretEnvelope, SecretPayload};
    use rtk_types::{SecretHandle, SecretHandleId, SecretKind};
    let recipient = X25519Secret::generate(rng);
    let carrier = X25519Secret::generate(rng);
    let id = SecretHandleId::from_bytes([3; 16]);
    let info = b"ratatoskr.secret-envelope";
    let envelope = hpke_seal(&recipient.public_key(), info, id.as_bytes(), payload)?;
    if hpke_open(&recipient, info, id.as_bytes(), &envelope)?.as_slice() != payload
        || !refused(
            hpke_open(&carrier, info, id.as_bytes(), &envelope),
            Outcome::DecryptFailed,
        )
    {
        return Err(Error::Malformed);
    }
    let body = SealedBody::new(
        Payload::Secret(SecretPayload {
            handle: SecretHandle::new(
                id,
                "pair".into(),
                SecretKind::Token,
                vec![],
                Some(1),
                now.saturating_add(DurationMs::from_hours(1)),
                vec![],
            ),
            envelopes: vec![SecretEnvelope {
                device: d(2),
                custodian_key: recipient.public_key(),
                envelope,
            }],
            policy: payload.to_vec(),
            authority: None,
        }),
        FrankingKey::generate(rng),
    );
    let Payload::Secret(projected) = rtk_sdk::SealedBodyView::of(&body, None, None).payload else {
        return Err(Error::Malformed);
    };
    if projected.handle.id() != id
        || !projected.envelopes.is_empty()
        || !projected.policy.is_empty()
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

pub(super) fn controller(
    principal: PrincipalId,
    now: Timestamp,
    rng: &mut SeededRng,
) -> Result<(), Error> {
    use rtk_proto::{
        ControllerSet, ControllerSetChange, ControllerStatement, ControllerStatementBody,
        KeyMaterial, SignedControllerStatement,
    };
    let a = SigningKey::generate(rng, KeyClass::Controller);
    let b = SigningKey::generate(rng, KeyClass::Controller);
    let key = |k: &SigningKey| KeyMaterial::Ed25519(k.verifying_key());
    let set = ControllerSet::new(1, vec![key(&a), key(&b)], 1, 2)?;
    let statement = ControllerStatement {
        principal,
        signed_at: now,
        body: ControllerStatementBody::ControllerChange {
            base_version: 1,
            change: ControllerSetChange::AddKey(key(&SigningKey::generate(
                rng,
                KeyClass::Controller,
            ))),
            proposed_at: now,
        },
    };
    for (signers, expected) in [(&[&a][..], 1), (&[&a, &b][..], 2)] {
        let signed = SignedControllerStatement::sign_ed25519(statement.clone(), signers)?;
        if rtk_identity::valid_controller_signature_count(
            &set,
            &signed,
            &[],
            now,
            now,
            now,
            DurationMs::from_hours(1),
            None,
        )? != expected
        {
            return Err(Error::Malformed);
        }
    }
    Ok(())
}

pub(super) fn journals(
    required: &BTreeSet<CapabilityId>,
    member: &DeviceCertificate,
    signer: &DeviceSigner,
    digest: [u8; 32],
    now: Timestamp,
    pg: Option<(
        &tokio::runtime::Runtime,
        &rtk_store_pg::PostgresPrimaryStore,
    )>,
) -> Result<(), Error> {
    use crate::store::{CommitFault, SqliteHarnessStore};
    use rtk_proto::{
        ArgsCommitment, AttemptEvent, AttemptRecord, AuthorityEvent, EvidenceEvent, RevocationId,
        RevocationTarget, Scope,
    };
    use rtk_store::{JournalKind, SequencerLease};
    let lease = SequencerLease::new(Generation(1), BrokerId(digest));
    let mut store = SqliteHarnessStore::new(
        Scope::Principal(p(1)),
        Scope::Space(space()),
        lease,
        member.device,
    )?;
    store.admit(member.device, member.device_key)?;
    for id in required {
        let (kind, head) = match id.as_str() {
            "journal.authority.first" => {
                let event = AuthorityEvent::Revocation {
                    id: RevocationId(digest[..16].try_into().map_err(|_| Error::Malformed)?),
                    target: RevocationTarget::Principal(p(1)),
                    compromised_since: None,
                    at: now,
                };
                let head = store.commit_authority(lease, &event, CommitFault::None)?;
                if store.authorize_principal(p(1)).is_ok() {
                    return Err(Error::Malformed);
                }
                (JournalKind::Authority, head)
            }
            "journal.evidence" => {
                let claim = store.acquire_claim(
                    request(),
                    member.device,
                    EffectClass::E3,
                    now,
                    DurationMs::from_mins(1),
                )?;
                let attempt = signer.sign_statement(AttemptRecord {
                    attempt_id: AttemptId::from_bytes(
                        digest[..16].try_into().map_err(|_| Error::Malformed)?,
                    ),
                    effect_id: EffectId::from_bytes(digest),
                    request_id: request(),
                    claim_generation: claim.claim_generation,
                    effect_class: EffectClass::E3,
                    executor: member.device,
                    time: now,
                    disclosure_ref: None,
                    args_commitment: ArgsCommitment(digest),
                })?;
                let event = EvidenceEvent::Attempt(Box::new(AttemptEvent::new(
                    attempt,
                    None,
                    BTreeSet::new(),
                )?));
                (
                    JournalKind::Evidence,
                    store.commit_evidence(lease, &event, claim, now, CommitFault::None)?,
                )
            }
            _ => continue,
        };
        if let Some((runtime, primary)) = pg {
            use rtk_store::{JournalApplier, PrimaryStore, SequencedTxn};
            let journal = crate::store::MemoryJournal::new(store.journal(kind).clone());
            let scope = store.journal(kind).scope;
            let claims = store.claims(Timestamp::UNIX_EPOCH)?;
            runtime.block_on(async {
                if kind == JournalKind::Evidence {
                    primary
                        .advance_generation(space(), lease.generation, lease.holder)
                        .await?;
                    let mut tx = primary.sequenced(space(), lease).await?;
                    for claim in claims {
                        tx.put_claim(claim).await?;
                    }
                    tx.commit().await?;
                }
                rtk_store::replay_journal(primary, &journal, kind, scope, &|tx, entry| {
                    crate::store::apply_entry(kind, tx, entry)
                })
                .await?;
                if primary.applied_head(kind, scope).await? != head {
                    return Err(Error::Malformed);
                }
                Ok(())
            })?;
        }
        if store.applied_head(kind)? != head
            || store.journal(kind).head != head
            || store.applied(kind)?.len() != 1
        {
            return Err(Error::Malformed);
        }
    }
    Ok(())
}

/// A bound-use adapter's closed operation set as it was compiled, and nothing beside it (§7.11).
pub(super) fn adapter(id: &str) -> Result<(), Error> {
    let manifest = rtk_custodian::adapter::built(id).ok_or(Error::Malformed)?;
    if manifest.operations.is_empty()
        || manifest.reflection.is_empty()
        || manifest
            .operations
            .iter()
            .any(|operation| manifest.operation(operation.name).is_err())
        || manifest.operation("undeclared").is_ok()
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// A reported message opens its commitment, and the broker's tag holds only where it was
/// accepted (§9.4).
pub(super) fn franking(payload: &[u8], rng: &mut SeededRng) -> Result<(), Error> {
    use rtk_crypto::{
        BrokerFrankingKey, FrankingContext, FrankingKey, broker_tag, commit, verify_broker_tag,
        verify_opening,
    };
    let key = FrankingKey::generate(rng);
    let broker = BrokerFrankingKey::generate(rng);
    let accepted = |seq| FrankingContext {
        sender: d(2),
        space: space(),
        epoch: 1,
        seq: Seq(seq),
    };
    let commitment = commit(&key, b"header", payload);
    let tag = broker_tag(&broker, &commitment, &accepted(1));
    if verify_opening(&commitment, &key, b"header", payload).is_err()
        || verify_opening(&commitment, &key, b"header", b"never sent").is_ok()
        || verify_broker_tag(&broker, &commitment, &accepted(1), &tag).is_err()
        || verify_broker_tag(&broker, &commitment, &accepted(2), &tag).is_ok()
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// A joined wake speaks for one message and one recipient, under the broker's signature (§11.5).
pub(super) fn wake_join(now: Timestamp, rng: &mut SeededRng) -> Result<(), Error> {
    use rtk_proto::{DeliveryAnnotation, WakeJoin};
    let broker = SigningKey::generate(rng, KeyClass::Broker);
    let sender = SigningKey::generate(rng, KeyClass::Device);
    let header = Signed::sign(super::super::retention::request_header(rng, now)?, &sender)?;
    let annotation = DeliveryAnnotation {
        space: header.statement.space,
        seq: Seq(1),
        generation: Generation(1),
        delivered_at: now,
        wake_granted: WakeLevel::None,
        wake_window: None,
        header_digest: header.digest()?,
        claim_exhausted: false,
        request_hop_limit: None,
        proven_parent: None,
        epoch: 1,
        readmitted: None,
        franking_tag: rtk_crypto::FrankingTag([0; 32]),
    };
    let join = Signed::sign(
        WakeJoin {
            wake_window: None,
            message: annotation.message_ref(),
            recipient: p(2),
            level: WakeLevel::Normal,
        },
        &broker,
    )?;
    let covers = |key: &SigningKey, recipient, annotation: &DeliveryAnnotation| {
        join.covers(
            &key.verifying_key(),
            recipient,
            &header.statement,
            annotation,
        )
    };
    let next = DeliveryAnnotation {
        seq: Seq(2),
        ..annotation.clone()
    };
    if !covers(&broker, p(2), &annotation)
        || covers(&broker, p(1), &annotation)
        || covers(&broker, p(2), &next)
        || covers(&sender, p(2), &annotation)
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// The sequencer reads what a message does with its files, for that message alone (§7.9).
pub(super) fn file_use(now: Timestamp, rng: &mut SeededRng) -> Result<(), Error> {
    use rtk_proto::files::{FileEnd, FileInstruction, FileUse, SequencerKey, commitment};
    let device = SigningKey::generate(rng, KeyClass::Device);
    let secret = rtk_crypto::X25519Secret::generate(rng);
    let key = SequencerKey {
        space: space(),
        broker: BrokerId([4; 32]),
        generation: Generation(1),
        public: secret.public_key(),
        starts: now,
        expires: now.saturating_add(DurationMs::from_hours(1)),
    };
    let opening = rtk_crypto::FileOpening::generate(rng);
    let uses = vec![FileUse {
        ciphertext_hash: [5; 32],
        end: FileEnd::Message,
    }];
    let mut header = super::super::retention::request_header(rng, now)?;
    header.file_commitment = Some(commitment(&opening, &uses)?);
    let header = Signed::sign(header, &device)?;
    let sealed = FileInstruction::seal(&key, &header, b"body", &opening, &uses, now, &device)?;
    let open = |body: &[u8]| {
        FileInstruction::open(
            Some(&sealed),
            &key,
            &secret,
            &header,
            body,
            &device.verifying_key(),
            now,
        )
    };
    if open(b"body")? != uses || open(b"another body").is_ok() {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// What the authority journal holds outlasts a primary that went back to its backup (§19).
pub(super) fn restore(digest: [u8; 32], now: Timestamp) -> Result<(), Error> {
    use rtk_proto::{AuthorityEvent, RevocationId, RevocationTarget};
    let mut checks = Checks::new();
    super::super::recovery::replay(
        &mut checks,
        now,
        AuthorityEvent::Revocation {
            id: RevocationId(digest[..16].try_into().map_err(|_| Error::Malformed)?),
            target: RevocationTarget::Principal(p(1)),
            compromised_since: None,
            at: now,
        },
    )?;
    if checks.iter().any(|(_, passed)| !passed) {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// One voter of two leaves the old sequencer in place; both replace and fence it (§18.3).
pub(super) fn succession(rng: &mut SeededRng) -> Result<(), Error> {
    use rtk_delivery::{
        Anchor, BindingVote, SequencerView, SuccessionPolicy, SuccessionQuorum, SuccessionSigner,
        SuccessionStatement,
    };
    let old = BrokerId([4; 32]);
    let statement = SuccessionStatement {
        selection: None,
        space: space(),
        new_broker: BrokerId([5; 32]),
        generation: Generation(2),
        anchor: Anchor {
            seq: Seq(1),
            hash: [6; 32],
        },
    };
    let mut devices = BTreeMap::new();
    let mut votes = Vec::new();
    for n in [1, 2] {
        let key = SigningKey::generate(rng, KeyClass::Device);
        devices.insert(
            d(n),
            SuccessionSigner {
                principal: p(n.into()),
                key: key.verifying_key(),
                verified_anchor: statement.anchor,
            },
        );
        votes.push(Signed::sign(
            BindingVote {
                device: d(n),
                decision: statement.clone(),
                retirement: None,
            },
            &key,
        )?);
    }
    let policy = SuccessionPolicy {
        space: space(),
        generation: Generation(1),
        eligible_brokers: [statement.new_broker].into(),
        quorum: SuccessionQuorum::Direct {
            first: p(1),
            second: p(2),
        },
        devices,
        released_by: Default::default(),
    };
    let mut view = SequencerView::new(space(), Generation(1), old);
    if view.succeed(&statement, &votes[..1], &policy).is_ok() || !view.accepts(old, Generation(1)) {
        return Err(Error::Malformed);
    }
    view.succeed(&statement, &votes, &policy)?;
    if !view.accepts(statement.new_broker, Generation(2)) || view.accepts(old, Generation(1)) {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// A recovery waits out its window, and a device that is left can still object (§4.6).
pub(super) fn recovery(
    member: &DeviceCertificate,
    signer: &DeviceSigner,
    now: Timestamp,
    rng: &mut SeededRng,
) -> Result<(), Error> {
    use rtk_identity::{
        DeviceControllerVeto, DeviceSet, RecoveryCode, RecoveryDecision, RecoveryEventKind,
        evaluate_recovery, recovery_event,
    };
    let devices = DeviceSet::from_initial(
        signer.sign_statement(member.clone())?,
        &member.device_key,
        Some(RecoveryCode::generate(rng).verifying_key()),
    )?;
    let event = recovery_event(
        member.principal,
        RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(d(3)),
        None,
        now,
        now,
        rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
    )?;
    let veto = signer.sign_statement(DeviceControllerVeto {
        signer: member.device_key,
        principal: member.principal,
        change: event.digest()?,
    })?;
    let decide =
        |at, vetoes: &[_]| evaluate_recovery(event.clone(), now.into(), at, vetoes, &[], &devices);
    if !matches!(decide(now, &[])?, RecoveryDecision::WindowOpen(_))
        || !matches!(
            decide(event.window_ends(), &[])?,
            RecoveryDecision::Applied(_)
        )
        || decide(event.window_ends(), &[(veto, now.into())])? != RecoveryDecision::Vetoed
    {
        return Err(Error::Malformed);
    }
    Ok(())
}
