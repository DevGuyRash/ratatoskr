//! Signed succession, independent witnesses and logged operator statements.
use super::*;
use rtk_kt::*;
use rtk_proto::BrokerId;

fn independence(n: u8) -> IndependenceStatement {
    IndependenceStatement {
        controlling_entity: format!("operator-{n}"),
        administrators: vec![format!("admin-{n}")],
        hosting_account: format!("hosting-{n}"),
        state_backend: format!("state-{n}"),
        infrastructure: vec![format!("infrastructure-{n}")],
    }
}
pub(super) fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    rights: &rtk_wake::WakeRights,
) -> Result<(rtk_delivery::Anchor, rtk_sdk::KtTrust), Error> {
    let keys: Vec<_> = (0..3)
        .map(|_| SigningKey::generate(rng, KeyClass::Device))
        .collect();
    let anchor = rtk_delivery::Anchor {
        seq: Seq(1),
        hash: [8; 32],
    };
    let statement = rtk_delivery::SuccessionStatement {
        selection: None,
        space: space(),
        new_broker: BrokerId([9; 32]),
        generation: Generation(2),
        anchor,
    };
    let policy = rtk_delivery::SuccessionPolicy {
        released_by: Default::default(),
        space: space(),
        generation: Generation(1),
        eligible_brokers: BTreeSet::from([statement.new_broker]),
        quorum: rtk_delivery::SuccessionQuorum::Admins {
            principals: BTreeSet::from([p(1), p(2), p(3)]),
            k: 2,
        },
        devices: keys
            .iter()
            .enumerate()
            .map(|(n, k)| {
                (
                    d(n as u8),
                    rtk_delivery::SuccessionSigner {
                        principal: p(n as u64 + 1),
                        key: k.verifying_key(),
                        verified_anchor: anchor,
                    },
                )
            })
            .collect(),
    };
    let votes = keys
        .iter()
        .enumerate()
        .map(|(n, k)| {
            Ok(rtk_proto::Signed::sign(
                rtk_delivery::BindingVote {
                    retirement: None,
                    device: d(n as u8),
                    decision: statement.clone(),
                },
                k,
            )?)
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let pairs = recovered_pair_quorums(rng, now, &keys[0], &statement, &votes, &policy)?;
    results
        .entry("H-FED-1")
        .or_default()
        .push(check(crate::coverage::PAIR_RECOVERY, pairs));
    let mut partitioned = true;
    for mask in 0..8 {
        let (left, right): (Vec<_>, Vec<_>) = votes
            .iter()
            .enumerate()
            .partition(|(n, _)| mask & (1 << n) != 0);
        let left = left.into_iter().map(|(_, v)| v.clone()).collect::<Vec<_>>();
        let right = right
            .into_iter()
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>();
        let winners =
            usize::from(rtk_delivery::verify_succession(&statement, &left, &policy).is_ok())
                + usize::from(rtk_delivery::verify_succession(&statement, &right, &policy).is_ok());
        partitioned &= winners == 1;
    }
    let mut wrong_anchor = statement.clone();
    wrong_anchor.anchor.hash[0] ^= 1;
    results.entry("H-FED-1").or_default().extend([
        check(
            "only one disjoint partition gathers a verified quorum",
            partitioned,
        ),
        check(
            "repeated signer cannot create quorum",
            rtk_delivery::verify_succession(
                &statement,
                &[votes[0].clone(), votes[0].clone()],
                &policy,
            )
            .is_err(),
        ),
        check(
            "quorum signatures bind anchor",
            rtk_delivery::verify_succession(&wrong_anchor, &votes, &policy).is_err(),
        ),
    ]);
    let verified_anchor = partition(results, rng, now, &statement, &votes, &policy)?;
    let distinct = vec![independence(1), independence(2)];
    let mut shared = distinct.clone();
    shared[1].controlling_entity = shared[0].controlling_entity.clone();
    let mut labels = label_input(now);
    labels.kt.independent_witnesses = count_independent(&shared, &[independence(0)]) as u64;
    results.entry("H-ADM-9").or_default().extend([
        check(
            "independent operators count separately",
            count_independent(&distinct, &[independence(0)]) == 2,
        ),
        check(
            "shared operators collapse before labeling",
            labels.kt.independent_witnesses == 1
                && rtk_labels::labels::evaluate(&labels, now).label
                    != ConfidentialityLabel::HostConfidential,
        ),
        check(
            "host operator is excluded",
            count_independent(&distinct, &[independence(1)]) == 1,
        ),
    ]);
    let broker_key = SigningKey::generate(rng, KeyClass::Broker);
    let statement = sign_operator_statement(
        OperatorStatement {
            operator: "operator".into(),
            jurisdiction: "US".into(),
            independence: independence(0),
            client_ip_retention: "none".into(),
            session_log_retention: "7d".into(),
            audit_log_retention: "90d".into(),
            delivery_record_retention: "7d".into(),
            link_webhook_log_retention: "none".into(),
            join_request_retention: "1d".into(),
            call_metadata_retention: "none".into(),
            roles: BTreeSet::from([OperatorRole::Gateway]),
            encryption_layer: None,
            at_rest_encryption: "volume encryption".into(),
            backup_retention_ms: Some(DurationMs::from_days(7).as_millis()),
            legal_demand_policy: "publish permitted requests".into(),
            transparency_report_cadence: "quarterly".into(),
            gateway_configs: vec![],
        },
        &broker_key,
    )?;
    let log_key = TransparencySigningKey::generate("rehearsal-log", NoteRole::Log, rng)?;
    let mut tree = ct_merkle::mem_backed_tree::MemoryBackedTree::<sha2::Sha256, Vec<u8>>::new();
    tree.push(statement.statement.digest()?.to_vec());
    let mut root = [0; 32];
    root.copy_from_slice(tree.root().as_bytes());
    let origin = "rehearsal.invalid/release";
    let mut note = CheckpointNote::sign(
        LogHead {
            origin: origin.into(),
            size: 1,
            root,
        },
        &log_key,
    )?;
    // §23.3 NG-05. The remote home returns the lookup proof, while witnesses
    // sign the log checkpoint independently of that response.
    use rtk_broker::federation::PeerMessage;
    let remote_origin = "remote.invalid/kt";
    let vrf = VrfKey::generate(rng);
    let vrf_public = vrf.public_key();
    let mut remote = TransparencyLog::open(remote_origin, vrf, MemoryStore::new())?;
    let handle = LookupIdentifier::Handle("member@remote.invalid".into());
    let member = SigningKey::generate(rng, KeyClass::Device);
    let candidate = Signed::sign(
        rtk_proto::DeviceCertificate {
            principal: p(2),
            device: d(2),
            device_key: member.verifying_key(),
            client_class: rtk_types::ClientClass::Native,
            key_custody: rtk_types::KeyCustody::PrincipalHeld,
            admitted_by: rtk_proto::Admitter::Device(d(2)),
            issued_at: now,
        },
        &member,
    )?;
    remote.append(
        handle.clone(),
        KtEntry {
            principal: p(2),
            devices: vec![candidate.statement.clone()],
            custodian_keys: vec![],
            credentials: vec![],
            controller_set: None,
            attributes: vec![KtAttribute::Handle(HandleBinding {
                handle: "member@remote.invalid".into(),
                principal: p(2),
                status: HandleStatus::Active,
                kt_position: 1,
                forward_until: None,
            })],
        },
        now,
    )?;
    let query = PeerMessage::Lookup {
        id: 3,
        identifier: handle.clone(),
    };
    let PeerMessage::Lookup { id, identifier } = PeerMessage::decode(&query.encode()?)? else {
        return Err(Error::Malformed);
    };
    let LookupResult::Found(answer) = remote.lookup(identifier)? else {
        return Err(Error::Malformed);
    };
    let response = PeerMessage::Found {
        id,
        response: Some(rtk_codec::to_vec(&*answer)?),
    };
    let PeerMessage::Found {
        id: 3,
        response: Some(encoded),
    } = PeerMessage::decode(&response.encode()?)?
    else {
        return Err(Error::Malformed);
    };
    let lookup: LookupResponse = rtk_codec::from_slice(&encoded)?;
    verify_lookup(&lookup, vrf_public)?;
    let remote_key = TransparencySigningKey::generate("remote-kt", NoteRole::Log, rng)?;
    let mut checkpoint = CheckpointNote::sign(remote.head(), &remote_key)?;
    let mut changed_response = lookup.clone();
    changed_response.entry.principal = p(8);
    remote.append(
        handle.clone(),
        lookup.entry.clone(),
        now.saturating_add(DurationMs::from_secs(1)),
    )?;
    let LookupResult::Found(newer) = remote.lookup(handle.clone())? else {
        return Err(Error::Malformed);
    };
    verify_lookup(&newer, vrf_public)?;
    let mut witnesses = Vec::new();
    for n in [1, 2] {
        let name = format!("witness-{n}");
        let key = TransparencySigningKey::generate(&name, NoteRole::Witness, rng)?;
        let declaration = SigningKey::generate(rng, KeyClass::Witness);
        witnesses.push(
            WitnessRecord {
                name: name.clone(),
                public_key: key.public_key(),
                declared_operator: format!("operator-{n}"),
                declared_infrastructure: format!("infrastructure-{n}"),
                cosigning_endpoint: format!("https://{name}.invalid"),
                independence: independence(n),
                declaration_key: declaration.verifying_key(),
                declaration_signature: None,
            }
            .sign_declaration(&declaration)?,
        );
        checkpoint = checkpoint.with_signature(
            Cosignature::sign(&key, &checkpoint, now)?.to_note_signature(&key.public_key()),
        )?;
        note = note.with_signature(
            Cosignature::sign(&key, &note, now)?.to_note_signature(&key.public_key()),
        )?;
    }
    let policy = WitnessPolicy::new(2, witnesses, independence(0))?;
    let bound = DurationMs::from_hours(1);
    let head_time = |expires: Timestamp| {
        Timestamp::from_millis(expires.as_millis().saturating_sub(bound.as_millis()))
    };
    let remote_label = |policy: &WitnessPolicy, at, proof: &LookupResponse| -> Result<_, Error> {
        let freshness = evaluate_freshness(
            &checkpoint,
            None,
            &[],
            policy,
            at,
            bound,
            remote_origin,
            &remote_key.public_key(),
        )?;
        let mut input = label_input(at);
        let fresh = freshness
            .require_fresh(at)
            .ok()
            .filter(|verified| verified.head() == &proof.head);
        input.kt.head_at = fresh.map(|h| head_time(h.expires_at()));
        input.kt.independent_witnesses = fresh.map_or(0, |h| h.counted() as u64);
        Ok((rtk_labels::labels::evaluate(&input, at).label, freshness))
    };
    let mut shared = policy.clone();
    shared.host_operator = independence(1);
    let late = now.saturating_add(DurationMs::from_hours(2));
    let (current, accepted) = remote_label(&policy, now, &lookup)?;
    let (expired, overdue) = remote_label(&policy, late, &lookup)?;
    let (dependent, insufficient) = remote_label(&shared, now, &lookup)?;
    let later = now.saturating_add(DurationMs::from_secs(1));
    let (mismatch, prior) = remote_label(&policy, later, &newer)?;
    results.entry("H-ADM-9").or_default().push(check(
        crate::coverage::REMOTE_TRUST,
        lookup.identifier == handle
            && lookup.entry.principal == p(2)
            && matches!(
                verify_lookup(&changed_response, vrf_public),
                Err(KtError::SignatureInvalid)
            )
            && checkpoint
                .verify_log_signature(&log_key.public_key())
                .is_err()
            && accepted.require_fresh(now)?.counted() == 2
            && current == ConfidentialityLabel::HostConfidential
            && matches!(
                overdue,
                KtFreshness::Stale {
                    reason: StaleReason::WitnessesTimely
                }
            )
            && expired != ConfidentialityLabel::HostConfidential
            && matches!(
                insufficient,
                KtFreshness::Stale {
                    reason: StaleReason::WitnessQuorum
                }
            )
            && shared.count_independent(&checkpoint, now, bound) == 1
            && dependent != ConfidentialityLabel::HostConfidential
            && prior.require_fresh(later)?.head() != &newer.head
            && mismatch != ConfidentialityLabel::HostConfidential,
    ));
    // NG-20 consumes the device and operator set from this exact federated reply.
    let witnessed = accepted.require_fresh(now)?;
    if let [device] = lookup.entry.devices.as_slice()
        && lookup.identifier == handle
        && lookup.entry.principal == candidate.statement.principal
        && *device == candidate.statement
        && witnessed.head() == &lookup.head
        && witnessed.counted() == policy.witnesses.len()
        && current == ConfidentialityLabel::HostConfidential
    {
        results.entry("H-FED-1").or_default().push(check(
            crate::coverage::REMOTE_ANYCAST,
            super::authority::federated_anycast(lookup.entry.principal, rights, now)?,
        ));
        super::membership::run(
            results,
            rng,
            now,
            member,
            candidate,
            rtk_identity::KtAdmissionEvidence {
                device: device.device,
                device_key: device.device_key,
                head_at: head_time(witnessed.expires_at()),
                witness_operators: policy
                    .witnesses
                    .iter()
                    .map(|w| w.declared_operator.clone())
                    .collect(),
                host_operator: Some(policy.host_operator.controlling_entity.clone()),
                identity_authority_operator: None,
            },
        )?;
    } else {
        results
            .entry("H-FED-1")
            .or_default()
            .push(check(crate::coverage::REMOTE_ANYCAST, false));
        results
            .entry("H-ADM-8")
            .or_default()
            .push(check(crate::coverage::FEDERATED_JOIN, false));
    }
    let fresh = evaluate_freshness(
        &note,
        None,
        &[],
        &policy,
        now,
        DurationMs::from_hours(1),
        origin,
        &log_key.public_key(),
    )?;
    let proof = tree.prove_inclusion(0).as_bytes().to_vec();
    let verify = |candidate: &SignedOperatorStatement, head: &KtFreshness| {
        verify_operator_statement(
            candidate,
            &broker_key.verifying_key(),
            head,
            0,
            &proof,
            origin,
            now,
        )
    };
    let mut changed = statement.clone();
    changed.statement.audit_log_retention = "forever".into();
    let tampered = verify(&changed, &fresh).is_err();
    let changed = sign_operator_statement(changed.statement, &broker_key)?;
    results.insert(
        "H-ADV-9",
        vec![
            check(
                "logged witnessed operator statement accepted",
                verify(&statement, &fresh).is_ok(),
            ),
            check("tampered operator statement rejected", tampered),
            check(
                "a valid broker signature cannot hide an unlogged retention change",
                changed.verify(&broker_key.verifying_key()).is_ok()
                    && matches!(verify(&changed, &fresh), Err(KtError::ReleaseNotLogged))
                    && verify(&statement, &fresh).is_ok(),
            ),
            check(
                "unchecked head never authenticates statement",
                verify(&statement, &KtFreshness::Unchecked).is_err(),
            ),
        ],
    );
    Ok((
        verified_anchor,
        rtk_sdk::KtTrust {
            origin: origin.into(),
            log_key: log_key.public_key(),
            vrf: VrfKey::from_secret(&[102; 32]).public_key(),
            witnesses: policy,
        },
    ))
}

// §18.4, §21.2 H-CNT-2 and H-FED-1. The last two commits exist on the old
// sequencer. Only the first message is covered by the elected successor's anchor.
fn partition(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    statement: &rtk_delivery::SuccessionStatement,
    votes: &[rtk_delivery::SuccessionVote],
    policy: &rtk_delivery::SuccessionPolicy,
) -> Result<rtk_delivery::Anchor, Error> {
    use crate::network::{Network, NetworkFaults, Packet};
    use rtk_delivery::{
        AnchorReconciliation, ClaimCoordinator, QuorumStatus, SendRequest, Sequencer,
        SequencerDecision, SequencerView, reconcile_after_anchor,
    };
    let old = BrokerId([1; 32]);
    let mut view = SequencerView::new(space(), Generation(1), old);
    let mut seq = Sequencer::new(space(), Generation(1), d(1), Default::default());
    seq.set_quorum(QuorumStatus::Established);
    let send = |n: u8| SendRequest {
        sender_device: d(3),
        space: space(),
        request: RequestId::from_bytes([4 - n; 16]),
        idempotency_key: rtk_proto::IdempotencyKey([n; 16]),
        generation: Generation(1),
        holder: d(1),
        header_digest: HeaderDigest::from_bytes([n; 32]),
    };
    let clock = rtk_env::ManualClock::new(now);
    let mut network = Network::new();
    for n in 1..=3 {
        let item = send(n);
        let decision = seq.accept(now, item.clone())?;
        seq.commit(item.clone(), &decision)?;
        network.send(
            Packet {
                request: item.request,
                from: d(3),
                to: d(n),
                bytes: rtk_codec::to_vec(&item)?,
                deadline: now.saturating_add(DurationMs::from_secs(1)),
            },
            &clock,
            rng,
            NetworkFaults {
                partition: n > 1,
                ..Default::default()
            },
        )?;
    }
    let events = network.finish(&clock);
    let now = rtk_env::Clock::now(&clock);
    let checks = results.entry("H-CNT-2").or_default();
    checks.push(check(
        "every scheduled send delivers or reports timed-out (state unknown)",
        Network::outcome(&events, send(1).request) == Some(Ok(()))
            && (2..=3).all(|n| {
                Network::outcome(&events, send(n).request) == Some(Err(Outcome::TimedOut))
            })
            && seq.scheduled().count() == 3,
    ));
    let pending = seq.accept(now, send(4))?;
    checks.push(check(
        "a grant requires an up-to-date issuer",
        seq.check_grant(Seq(3), Seq(2)).is_ok()
            && seq.check_grant(Seq(2), Seq(2)).is_ok()
            && refused(seq.check_grant(Seq(1), Seq(2)), Outcome::PolicyInputStale)
            && refused(seq.check_grant(Seq(4), Seq(2)), Outcome::PolicyInputStale),
    ));
    let mut claims = ClaimCoordinator::anycast(request(), BTreeSet::from([d(1)]))?;
    let lost = view.succeed(statement, &votes[..1], policy);
    checks.push(check(
        "the isolated signer cannot move the fence",
        lost.is_err() && view.accepts(old, Generation(1)) && view.anchor().is_none(),
    ));
    seq.set_quorum(QuorumStatus::Lost);
    claims.set_quorum(QuorumStatus::Lost);
    checks.push(check(
        "minority fences grants even for a current issuer",
        refused(seq.check_grant(Seq(3), Seq(2)), Outcome::Fenced),
    ));
    checks.push(check(
        "minority fences new claims, sends and uncommitted writes",
        refused(
            claims.acquire(d(1), now, DurationMs::from_secs(1)),
            Outcome::Fenced,
        ) && refused(seq.accept(now, send(4)), Outcome::Fenced)
            && refused(seq.commit(send(4), &pending), Outcome::Fenced)
            && seq.lookup(&send(4).key()).is_none(),
    ));
    view.succeed(statement, &votes[1..], policy)?;
    seq.reconcile_succession(&view, d(2))?;
    seq.set_quorum(QuorumStatus::Established);
    claims.set_quorum(QuorumStatus::Established);
    let checks = results.entry("H-FED-1").or_default();
    checks.push(check(
        "successor retains only the anchored queue and fences the old holder",
        view.accepts(statement.new_broker, Generation(2))
            && !view.accepts(old, Generation(1))
            && seq.next_seq() == Seq(2)
            && seq
                .scheduled()
                .map(|(s, k)| (*s, *k))
                .eq([(Seq(1), send(1).key())])
            && seq.lookup(&send(2).key()).is_none()
            && seq.lookup(&send(3).key()).is_none()
            && refused(seq.accept(now, send(4)), Outcome::Fenced)
            && claims.acquire(d(1), now, DurationMs::from_secs(1)).is_ok(),
    ));
    let successor = |n| SendRequest {
        generation: Generation(2),
        holder: d(2),
        ..send(n)
    };
    let prior = seq.accept(now, successor(1))?;
    let reconcile =
        |n, class| reconcile_after_anchor(Seq(n), statement.anchor, Some(class), false, false);
    checks.push(check(
        "pre-anchor retries stay deduplicated",
        matches!(prior, SequencerDecision::Deduplicated(a) if a.seq == Seq(1))
            && reconcile(1, EffectClass::E1) == AnchorReconciliation::Retain,
    ));
    if reconcile(2, EffectClass::E1) != AnchorReconciliation::RevalidateE1 {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    let message = MessageRef {
        space: space(),
        seq: Seq(2),
        header_digest: send(2).header_digest,
    };
    let effect = crate::trace::Contract::rehearsal(EffectClass::E1, E3Stance::AtMostOnce)
        .classification()?;
    let mut queue = rtk_delivery::DeliveryQueue::new(rtk_delivery::RetryPolicy::webhook(3, 2)?, 1)?;
    queue.enqueue(
        rtk_delivery::DeliveryItem {
            message,
            request: Some(send(2).request),
            effect,
            deadline: now.saturating_add(DurationMs::from_secs(60)),
        },
        now,
    )?;
    let mut decisions = rtk_delivery::DeliveryChecks {
        authority: Err(Outcome::PolicyDenied),
        budget: Ok(()),
        burn: Ok(()),
        consent: Ok(()),
        effect: Ok(effect),
    };
    checks.push(check(
        "post-anchor E1 fails under revoked authority",
        refused(queue.begin(message, &decisions, now), Outcome::PolicyDenied)
            && queue.next_ready(now) == Some(message),
    ));
    decisions.authority = Ok(());
    queue.begin(message, &decisions, now)?;
    let retry = seq.accept(now, successor(2))?;
    seq.commit(successor(2), &retry)?;
    checks.push(check(
        "post-anchor E1 revalidation permits a fresh acceptance",
        matches!(retry, SequencerDecision::Accepted(a) if a.seq == Seq(2) && a.generation == Generation(2)),
    ));
    view.anchor().ok_or(Error::Malformed)
}

// §23.3 NG-17. A replacement device can represent its existing principal.
// A reissued principal must earn membership again, even with a valid vote.
fn recovered_pair_quorums(
    rng: &mut SeededRng,
    now: Timestamp,
    first: &SigningKey,
    statement: &rtk_delivery::SuccessionStatement,
    votes: &[rtk_delivery::SuccessionVote],
    original: &rtk_delivery::SuccessionPolicy,
) -> Result<bool, Error> {
    use rtk_delivery::{SequencerView, SuccessionQuorum, SuccessionSigner};
    use rtk_identity::{
        DeviceSet, MembershipLock, RecoveryCode, RecoveryDecision, RecoveryEventKind,
        evaluate_recovery, recovery_event,
    };
    use rtk_proto::{Admitter, DeviceCertificate};
    use rtk_types::{ClientClass, KeyCustody};
    let code = RecoveryCode::generate(rng);
    let certificate = DeviceCertificate {
        principal: p(1),
        device: d(0),
        device_key: first.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::Device(d(0)),
        issued_at: now,
    };
    let mut devices = DeviceSet::from_initial(
        Signed::sign(certificate.clone(), first)?,
        &first.verifying_key(),
        Some(code.verifying_key()),
    )?;
    let replacement = SigningKey::generate(rng, KeyClass::Device);
    let recovered = DeviceCertificate {
        device: d(3),
        device_key: replacement.verifying_key(),
        admitted_by: Admitter::RecoverySigner(p(1)),
        ..certificate
    };
    let window = rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW;
    let recovery = recovery_event(
        p(1),
        RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(d(3)),
        None,
        now,
        now,
        window,
    )?;
    let end = recovery.window_ends();
    if !matches!(
        evaluate_recovery(recovery.clone(), now.into(), now, &[], &[], &devices)?,
        RecoveryDecision::WindowOpen(_)
    ) || !matches!(
        evaluate_recovery(recovery, now.into(), end, &[], &[], &devices)?,
        RecoveryDecision::Applied(_)
    ) {
        return Ok(false);
    }
    let issued = Signed {
        signature: code.sign(&recovered)?,
        statement: recovered,
    };
    let evidence = rtk_identity::DeviceProof::direct(&issued, &replacement)?;
    devices.admit_certificate(issued, &code.verifying_key(), &evidence, end)?;
    let reissued = recovery_event(
        p(4),
        RecoveryEventKind::IdentityReissued,
        Some(d(4)),
        Some(rtk_types::OrgId::from_bytes([1; 16])),
        now,
        now,
        window,
    )?;
    let new_key = SigningKey::generate(rng, KeyClass::Device);
    let mut policy = original.clone();
    policy.devices.insert(
        d(4),
        SuccessionSigner {
            principal: reissued.principal,
            key: new_key.verifying_key(),
            verified_anchor: statement.anchor,
        },
    );
    let recovered_vote = rtk_proto::Signed::sign(
        rtk_delivery::BindingVote {
            retirement: None,
            device: d(3),
            decision: statement.clone(),
        },
        &replacement,
    )?;
    let reissued_vote = rtk_proto::Signed::sign(
        rtk_delivery::BindingVote {
            retirement: None,
            device: d(4),
            decision: statement.clone(),
        },
        &new_key,
    )?;
    for (lock, quorum) in [
        (
            MembershipLock::Pair {
                first: p(1),
                second: p(2),
            },
            SuccessionQuorum::Direct {
                first: p(1),
                second: p(2),
            },
        ),
        (
            MembershipLock::BridgedPair {
                parties: [p(1), p(2), p(3)].into(),
            },
            SuccessionQuorum::Bridged {
                counterpart: p(1),
                represented: Some(p(2)),
                bridge: p(3),
            },
        ),
    ] {
        let mut policy = policy.clone();
        let mut impersonation = reissued_vote.clone();
        impersonation.statement.device = d(0);
        policy.quorum = quorum;
        let mut view = SequencerView::new(space(), Generation(1), BrokerId([1; 32]));
        if !refused(
            view.succeed(
                statement,
                &[recovered_vote.clone(), votes[1].clone()],
                &policy,
            ),
            Outcome::PolicyDenied,
        ) || !refused(
            view.succeed(statement, &[impersonation, votes[1].clone()], &policy),
            Outcome::PolicyDenied,
        ) {
            return Ok(false);
        }
        policy.devices.insert(
            d(3),
            SuccessionSigner {
                principal: devices.principal(),
                key: devices.device(d(3)).ok_or(Error::Malformed)?.current_key(),
                verified_anchor: statement.anchor,
            },
        );
        if !lock.permits(devices.principal())
            || lock.permits(reissued.principal)
            || reissued.principal_marking()
                != Some(rtk_identity::IdentityMarking::ReissuedNoContinuity)
            || !refused(
                view.succeed(
                    statement,
                    &[votes[1].clone(), votes[2].clone(), reissued_vote.clone()],
                    &policy,
                ),
                Outcome::PolicyDenied,
            )
            || !refused(
                view.succeed(
                    statement,
                    &[votes[0].clone(), recovered_vote.clone()],
                    &policy,
                ),
                Outcome::PolicyDenied,
            )
        {
            return Ok(false);
        }
        view.succeed(
            statement,
            &[recovered_vote.clone(), votes[1].clone()],
            &policy,
        )?;
        if !view.accepts(statement.new_broker, statement.generation) {
            return Ok(false);
        }
    }
    Ok(true)
}
