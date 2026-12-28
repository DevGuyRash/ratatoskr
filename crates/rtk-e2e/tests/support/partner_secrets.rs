//! PRD §7.11, §12.9, §18.1. Two live brokers. The two TLS custodians
//! run here with test placement and key-name declarations (see named_keys
//! for the independent evidence checks). Feed signatures and admissions are real.
use super::{
    Seat, World, client, joins, opened, operator,
    parties::{self, Party},
    sdk,
};
use rtk_api::{dto::*, ops};
use rtk_crypto::{KeyStore, OsRng, X25519Secret};
use rtk_custodian::Custodian;
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, PrincipalKind, Signed};
use rtk_testkit::canary::{Canary, CanaryScanner};
use rtk_types::{
    CustodianClass, DurationMs, EnforcementClass, HasOutcome, HeaderDigest, MessageRef, Outcome,
    RequestId, Seq,
};
use rtkd_core::{
    custody::{CustodianPeer, RemoteCustodian},
    process::ProcessRole,
    supervisor::{RestartPolicy, Supervisor, SupervisorPlan},
};
use serde_json::json;
use std::{sync::Arc, time::Duration};

#[test]
fn a_gift_survives_both_restarts_and_a_change_of_key_but_not_withdrawal() {
    run(false);
}

#[test]
fn a_carried_gift_works_outside_its_creating_space_until_withdrawal() {
    run(true);
}

fn run(carry: bool) {
    // Construct and poll the nested daemon and broker fixtures on the same
    // stack size as the system installation journeys in debug builds.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(16 * 1024 * 1024)
                .enable_all()
                .build()
                .unwrap()
                .block_on(journey(carry))
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

async fn journey(carry: bool) {
    let binary = tokio::task::spawn_blocking(|| {
        rtk_testkit::bin_path_with_features("rtkd", "rtkd", &["adapter-ci"])
    })
    .await
    .unwrap();
    let mut world = World::peered().await;
    let clock = sdk::OffClock::default();
    if carry {
        world.b_pki.clock = Arc::new(clock.clone());
    }
    let (maker, phone) = member(&world, false, 9201).await;
    let (receiver, decider) = member(&world, true, 9203).await;
    let (last, _) = member(&world, false, 9205).await;
    for (left, right) in [(&maker, &receiver), (&maker, &last), (&receiver, &last)] {
        sdk::introduce(&left.member, &right.member).await;
    }
    maker
        .member
        .endpoint
        .record_broker_operator_statement(
            rtk_kt::sign_operator_statement(operator(), &world.a_pki.broker).unwrap(),
            None,
            None,
        )
        .await
        .unwrap();
    let space = opened(
        &world,
        &maker,
        rtk_policy::SpaceTemplate::Team,
        rtk_sdk::SpaceKind::Group,
    )
    .await;
    for seat in [&last, &receiver] {
        seat.client.flush();
        joins(&maker, seat, space).await;
    }
    for seat in [&maker, &receiver, &last] {
        sdk::eventually(&seat.member.endpoint, || async {
            seat.member
                .endpoint
                .space_info(space)
                .await
                .unwrap()
                .devices
                .len()
                == 3
        })
        .await;
        sdk::confirm_growth(&seat.member, space).await;
        seat.member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
    }
    let source = if carry {
        let direct = opened(
            &world,
            &maker,
            rtk_policy::SpaceTemplate::Direct,
            rtk_sdk::SpaceKind::Direct {
                peer: receiver.member.principal,
            },
        )
        .await;
        joins(&maker, &receiver, direct).await;
        let origin = opened(
            &world,
            &maker,
            rtk_policy::SpaceTemplate::Team,
            rtk_sdk::SpaceKind::Group,
        )
        .await;
        joins(&maker, &last, origin).await;
        for (id, peer) in [(direct, &receiver), (origin, &last)] {
            for seat in [&maker, peer] {
                sdk::confirm_growth(&seat.member, id).await;
                seat.member
                    .endpoint
                    .acknowledge_membership(id, None)
                    .await
                    .unwrap();
            }
        }
        assert!(receiver.member.endpoint.space_info(origin).await.is_err());
        origin
    } else {
        space
    };
    let dirs = [(); 3].map(|_| rtk_testkit::private_tempdir().unwrap());
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(&binary),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        dirs[0].path().to_owned(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    let value = Canary::generate(&mut OsRng);
    let (mut network, provision, server) = destination(&value).await;
    if carry {
        network.clock = Arc::new(clock.clone());
    }
    let (holder, remote, mut serving) =
        parties::networked_custodian(dirs[1].path(), true, Some(network)).await;
    let (final_holder, other, mut other_serving) =
        parties::served_custodian(dirs[2].path(), true).await;
    let home = world
        .b_pki
        .connection(world.bobs().addr, world.env.ca.cert_der().to_vec());
    let [other_list, list] = world.partners();
    assert!(rtkd_core::partners::pin_custodian(&holder, &home.broker, other_list).is_err());
    let unsigned_change = Signed::sign(list.statement.clone(), &world.a_pki.root).unwrap();
    assert!(rtkd_core::partners::pin_custodian(&holder, &home.broker, unsigned_change).is_err());
    rtkd_core::partners::pin_custodian(&holder, &home.broker, list).unwrap();
    final_holder
        .pin_feed(world.a_pki.broker.verifying_key())
        .unwrap();
    let apart = |remote: RemoteCustodian| CustodianPeer::Remote(Arc::new(remote.assume_vouched()));
    let mut a = party(&world.a_pki, maker, CustodianPeer::Local(role)).await;
    let mut b = party(&world.b_pki, receiver, apart(remote)).await;
    let mut c = party(&world.a_pki, last, apart(other)).await;
    std::fs::write(
        a.state.path().join("custodian-network.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    publish(&world.a_pki, &mut a, &[&b, &c]).await;
    publish(&world.b_pki, &mut b, &[&a, &c]).await;
    publish(&world.a_pki, &mut c, &[&a, &b]).await;
    parties::stated(&[&a, &b, &c]).await;
    for p in [&a, &b, &c] {
        for device in [&phone, &decider] {
            p.endpoint()
                .record_posture(
                    device
                        .endpoint
                        .posture(device.device)
                        .await
                        .unwrap()
                        .unwrap(),
                )
                .await
                .unwrap();
        }
    }
    parties::confer(&a, &a, space, &["secret:create", "secret:share"]).await;
    parties::confer(&a, &b, space, &["secret:use", "secret:share"]).await;
    parties::confer(&a, &c, space, &["secret:use"]).await;

    if carry {
        parties::confer(&a, &a, source, &["secret:create", "secret:share"]).await;
        parties::confer(&a, &c, source, &["secret:share"]).await;
    }
    let mut metadata = parties::credential(
        source,
        value.value().len(),
        &[(b.member.principal, 8)],
        // Within one space, permit forwarding the envelope sealed to b, independently of relay to c.
        &if carry {
            vec![b.member.principal]
        } else {
            vec![b.member.principal, c.member.principal]
        },
    );
    metadata["policy"]["contained_uses"] = json!([]);
    metadata["policy"]["reveal"] = json!(SecretRevealPolicy::HumanRecipient);
    metadata["policy"]["bound_uses"] = json!([{
        "adapter":"github-actions","operation":"cancel_run","charged":false,"twin":null,
        "parameters":{"owner":{"kind":"enumeration","values":["acme"]},"repo":{"kind":"enumeration","values":["widgets"]},"run_id":{"kind":"integer","min":1,"max":100}},
        "destination":{"kind":"origin","origin":provision.destinations[0].origin},"rate":{"uses":10,"per":60000}
    }]);
    let plan = parties::put(&a, metadata).await.unwrap();
    parties::staged(&plan, value.value()).await;
    if carry {
        let (handle, accepted) = parties::confirm(&a, &phone, plan.proposal.unwrap()).await;
        assert!(matches!(accepted, Reply::Completed { .. }), "{accepted:?}");
        parties::eventually("carrier reads the sealed gift", || async {
            c.endpoint().secret_given(handle).await.unwrap().is_some()
        })
        .await;
        let message = c
            .endpoint()
            .secret_given(handle)
            .await
            .unwrap()
            .unwrap()
            .message;
        assert_eq!(message.space, source);
        assert!(c.remaining(handle).await.is_none());
        let input = SecretForwardRequest {
            message,
            space,
            thread: None,
        };
        parties::eventually("forward after the maker's first word", || async {
            let reply = c.daemon.call::<ops::SecretForward>(&input).await.reply;
            match reply {
                Reply::Completed { .. } => true,
                Reply::Reported {
                    outcome: Outcome::PolicyInputStale,
                    ..
                } => false,
                other => panic!("{other:?}"),
            }
        })
        .await;
        parties::eventually("outside custody", || async {
            b.remaining(handle).await == Some(8)
        })
        .await;
        let request = |n| SecretUseRequest {
            space,
            handle,
            request: RequestId::from_bytes([n; 16]),
            use_name: "bound:github-actions:cancel_run".into(),
            args: json!({"parameters":{"owner":"acme","repo":"widgets","run_id":42}}),
            deadline: b.endpoint().now().saturating_add(DurationMs::from_mins(3)),
        };
        let used = b.daemon.call::<ops::SecretUse>(&request(1)).await.reply;
        assert!(matches!(used, Reply::Completed { .. }), "{used:?}");
        tokio::time::timeout(sdk::WAIT, server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(b.remaining(handle).await, Some(7));
        // Keep the carrier online but stop passing on the maker's words.
        // A forged update and an authentic replay both cross the real gate.
        use rtk_custodian::protocol::{GateAnswer, GateCall};
        c.reception.abort();
        let _ = (&mut c.reception).await;
        let gift = a
            .endpoint()
            .secret_given(handle)
            .await
            .unwrap()
            .unwrap()
            .gift;
        let gift = gift.for_delivery().unwrap();
        let original = b.endpoint().carried_proof(gift).await.unwrap();
        let gate = b.daemon.context.custodian.as_ref().unwrap();
        let mut changed = original.clone();
        changed.statement.via = b.member.device;
        assert_eq!(
            gate.gate(GateCall::Standing(Box::new(changed)))
                .await
                .unwrap(),
            GateAnswer::Refused(Outcome::SignatureInvalid)
        );
        let revoked = parties::revoke(&a, handle).await;
        assert!(matches!(revoked, Reply::Completed { .. }), "{revoked:?}");
        assert_eq!(b.endpoint().carried_proof(gift).await.unwrap(), original);
        clock.advance(rtk_types::defaults::REVOCATION_FEED_FRESHNESS);
        clock.advance(DurationMs::from_secs(1));
        assert_eq!(
            b.endpoint()
                .require_secret_standing(gift)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyInputStale
        );
        assert_eq!(
            rtk_custodian::serve::answer_gate(&holder, GateCall::Standing(Box::new(original)))
                .await,
            GateAnswer::Refused(Outcome::PolicyInputStale)
        );
        let refused = b.daemon.call::<ops::SecretUse>(&request(2)).await.reply;
        assert!(matches!(refused, Reply::Reported { .. }), "{refused:?}");
        assert_eq!(
            holder
                .explain(handle)
                .await
                .unwrap()
                .handle
                .budget_remaining(),
            Some(7)
        );
        clock.set(0);
        c.reception = tokio::spawn(c.daemon.context.clone().run_secret_reception());
        parties::eventually("carried withdrawal", || async {
            holder
                .explain(handle)
                .await
                .is_ok_and(|r| r.revoked || r.burned)
        })
        .await;
        assert!(matches!(
            b.daemon.call::<ops::SecretUse>(&request(3)).await.reply,
            Reply::Reported {
                outcome: Outcome::SecretUseDenied { .. },
                ..
            }
        ));
    } else {
        restart(&mut world, 0, [&a, &b, &c]).await;
        // Keep the endpoint online for consent but hold the envelope back
        // from custody until the recipient has replaced its key.
        b.reception.abort();
        let _ = (&mut b.reception).await;
        let (handle, accepted) = parties::confirm(&a, &phone, plan.proposal.unwrap()).await;
        assert!(matches!(accepted, Reply::Completed { .. }), "{accepted:?}");
        restart(&mut world, 1, [&a, &b, &c]).await;
        rotate(&b, &holder).await;
        publish(&world.b_pki, &mut b, &[&a, &c]).await;
        parties::stated(&[&a, &b, &c]).await;
        // Leave the maker away after the recipient asks for the new envelope.
        a.reception.abort();
        let _ = (&mut a.reception).await;
        b.reception = tokio::spawn(b.daemon.context.clone().run_secret_reception());
        parties::eventually("a request to replace the retired key", || async {
            a.endpoint()
                .secret_delivery_requests()
                .await
                .unwrap()
                .iter()
                .any(|r| r.gift.handle == handle && r.next == Some(holder.identity().custodian_key))
        })
        .await;
        let changes = b.endpoint().changes();
        let before = *changes.borrow();
        tokio::time::sleep(Duration::from_secs(10)).await;
        let wakes = *changes.borrow() - before;
        assert!(wakes <= 60, "{wakes} wakes in 10 s waiting for the maker");
        assert_eq!(b.remaining(handle).await, None);
        let faults = ["repair.posture", "repair.class", "repair.no_custodian"];
        for fault in faults {
            rtk_env::failpoints::set(fault, rtk_env::failpoints::Action::Error);
        }
        a.reception = tokio::spawn(a.daemon.context.clone().run_secret_reception());
        for fault in faults {
            parties::eventually(fault, || async {
                assert_ne!(
                    b.endpoint().secret_delivery_notice(handle).await.unwrap(),
                    Some(Outcome::NotFound)
                );
                rtk_env::failpoint!(fault).is_ok()
            })
            .await;
        }
        parties::eventually("acceptance on the other server", || async {
            b.remaining(handle).await == Some(8)
        })
        .await;
        let message = b
            .endpoint()
            .secret_given(handle)
            .await
            .unwrap()
            .unwrap()
            .message;
        // The source is looked at before its recipients: one that is not there, and one that is
        // another message than the caller names.
        let absent = MessageRef {
            seq: Seq(message.seq.0 + 1000),
            ..message
        };
        let other = MessageRef {
            header_digest: HeaderDigest::from_bytes([0x5A; 32]),
            ..message
        };
        for (source, expected) in [
            (absent, Outcome::NotVisible),
            (other, Outcome::TargetMismatch),
        ] {
            let refused = forward(&b, source).await;
            assert!(
                matches!(&refused, Reply::Reported { outcome, .. } if *outcome == expected),
                "{expected:?}: {refused:?}"
            );
        }
        let forwarded = forward(&b, message).await;
        assert!(
            matches!(&forwarded, Reply::Reported { outcome: Outcome::UnsupportedForRecipient, reason: Some(reason), .. } if reason.contains("revocation")),
            "{forwarded:?}"
        );
        let old = holder.identity().custodian_key;
        rotate(&b, &holder).await;
        publish(&world.b_pki, &mut b, &[&a, &c]).await;
        parties::stated(&[&a, &b, &c]).await;
        assert_ne!(old, holder.identity().custodian_key);
        let request = |n| SecretUseRequest {
            space,
            handle,
            request: RequestId::from_bytes([n; 16]),
            use_name: "bound:github-actions:cancel_run".into(),
            args: json!({"parameters":{"owner":"acme","repo":"widgets","run_id":42}}),
            deadline: b.endpoint().now().saturating_add(DurationMs::from_mins(3)),
        };
        let sequencer = world.a.take().unwrap();
        let address = sequencer.addr;
        sequencer.stop().await;
        let refused = b.daemon.call::<ops::SecretUse>(&request(1)).await.reply;
        let stale = b.client.refresh_secret_authority(space).await.unwrap_err();
        assert_eq!(stale.outcome(), Outcome::PolicyInputStale);
        assert!(
            matches!(&refused,Reply::Reported{outcome:Outcome::PolicyInputStale,reason:Some(reason),..} if reason.contains("revocation")),
            "{refused:?}"
        );
        world.starts(0, address).await;
        reconnect([&a, &b, &c]).await;
        let used = b.daemon.call::<ops::SecretUse>(&request(2)).await.reply;
        assert!(matches!(used, Reply::Completed { .. }), "{used:?}");
        tokio::time::timeout(sdk::WAIT, server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(b.remaining(handle).await, Some(7));

        let key = X25519Secret::generate(&mut OsRng);
        let show = SecretRevealRequest {
            handle,
            recipient: b.member.principal,
            reveal_key: key.public_key().to_bytes(),
        };
        let view = reveal(&b, &show).await;
        assert!(view.sealed.is_none());
        restart(&mut world, 1, [&a, &b, &c]).await;
        let proposal = view.proposal.decode().unwrap();
        confirm_reveal(&b, &decider, &proposal).await;
        let response = reveal(&b, &show).await.sealed.unwrap().decode().unwrap();
        assert_eq!(response.device, decider.device);
        let decision: rtkd_core::ops::secret::RevealDecision =
            rtk_codec::from_slice(&proposal.decision).unwrap();
        let aad =
            rtk_custodian::reveal::reveal_aad(&decision.policy, b.member.principal, decider.device);
        let opened = rtk_crypto::hpke_open(
            &key,
            rtk_custodian::reveal::REVEAL_INFO,
            &aad,
            &response.envelope,
        )
        .unwrap();
        assert!(opened.as_slice() == value.value());
        drop(opened);

        assert_eq!(b.relay(handle, c.member.principal, 3, 51).await, Ok(3));
        restart(&mut world, 0, [&a, &b, &c]).await;
        parties::eventually("exact partition at both holders", || async {
            b.remaining(handle).await == Some(4) && c.remaining(handle).await == Some(3)
        })
        .await;
        let home = world.b.take().unwrap();
        let address = home.addr;
        home.stop().await;
        let missed = sent_and_burned(&a, space).await;
        let revoked = parties::revoke(&a, handle).await;
        assert!(matches!(revoked, Reply::Completed { .. }), "{revoked:?}");
        world.starts(1, address).await;
        reconnect([&a, &b, &c]).await;
        parties::eventually("the burn of a message that never came", || async {
            let row = b.endpoint().history_entry(missed).await.unwrap();
            row.is_some_and(|row| row.status == rtk_sdk::HistoryStatus::Burned)
        })
        .await;
        let refused = forward(&b, missed).await;
        assert!(
            matches!(
                &refused,
                Reply::Reported {
                    outcome: Outcome::BurnedBeforeDelivery,
                    ..
                }
            ),
            "{refused:?}"
        );
        for gate in [&holder, &final_holder] {
            parties::eventually("withdrawal in custody", || async {
                gate.explain(handle)
                    .await
                    .is_ok_and(|r| r.revoked || r.burned)
            })
            .await;
        }
        assert!(matches!(
            b.daemon.call::<ops::SecretUse>(&request(3)).await.reply,
            Reply::Reported {
                outcome: Outcome::SecretUseDenied { .. },
                ..
            }
        ));
        assert!(matches!(
            b.daemon.call::<ops::SecretReveal>(&show).await.reply,
            Reply::Reported {
                outcome: Outcome::SecretUseDenied { .. },
                ..
            }
        ));
    }
    let scanner = CanaryScanner::new([value]).unwrap();
    for party in [a, b, c] {
        let (member, state) = party.stop().await;
        assert!(scanner.scan_dir(state.path()).unwrap().is_empty());
        assert!(scanner.scan_dir(member.dir.path()).unwrap().is_empty());
    }
    serving.stop().await;
    other_serving.stop().await;
    supervisor.shutdown().await.unwrap();
    for dir in &dirs {
        assert!(scanner.scan_dir(dir.path()).unwrap().is_empty());
    }
    for broker in [world.a.take(), world.b.take()].into_iter().flatten() {
        broker.stop().await;
    }
    assert!(scanner.scan_dir(world.env.path(".")).unwrap().is_empty());
}

async fn member(world: &World, away: bool, seed: u64) -> (Seat, sdk::Member) {
    let (pki, server, index) = if away {
        (&world.b_pki, world.bobs(), 1)
    } else {
        (&world.a_pki, world.alices(), 0)
    };
    let mut member =
        sdk::Member::enroll_with_feeds(pki, seed, PrincipalKind::Human, pki.feeds_without_kt(1))
            .await;
    let phone = member.link_device(pki, seed + 1).await;
    let identity = member.endpoint.identity().await.unwrap();
    server
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(member.principal),
            rtk_kt::KtEntry {
                principal: member.principal,
                devices: member
                    .facts
                    .chain
                    .iter()
                    .map(|d| d.certificate.statement.clone())
                    .collect(),
                custodian_keys: vec![],
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: vec![],
            },
        )
        .await;
    let client = client(&world.env, pki, &member, server.addr);
    client.connected(sdk::WAIT).await.unwrap();
    client.refresh_authority().await.unwrap();
    member
        .endpoint
        .trust_partners(Some(world.partners()[index].clone()))
        .await
        .unwrap();
    (Seat { member, client }, phone)
}

async fn party(pki: &sdk::Pki, seat: Seat, peer: CustodianPeer) -> Party {
    let p = Party::connected(
        pki,
        seat.member,
        Arc::new(seat.client),
        rtk_testkit::private_tempdir().unwrap(),
        Some(peer),
    )
    .await;
    parties::eventually("device certification", || async {
        p.endpoint()
            .kt_entry(None, 1)
            .await
            .unwrap()
            .is_some_and(|entry| !entry.custodian_keys.is_empty())
    })
    .await;
    p
}

async fn publish(pki: &sdk::Pki, party: &mut Party, readers: &[&Party]) {
    let entry = party
        .endpoint()
        .kt_entry(party.entry.clone(), 1)
        .await
        .unwrap()
        .unwrap();
    party.entry = Some(entry.clone());
    party.member.facts.kt.push(pki.kt_entry(entry));
    if let Some(CustodianPeer::Remote(remote)) = &party.daemon.context.custodian {
        remote.assume_published();
    }
    let posture = pki.posture(party.endpoint(), 2, EnforcementClass::X1).await;
    for reader in readers.iter().copied().chain(std::iter::once(&*party)) {
        reader
            .endpoint()
            .record_principal(party.member.facts.clone())
            .await
            .unwrap();
        if reader
            .endpoint()
            .posture(party.member.device)
            .await
            .unwrap()
            .is_none_or(|held| held.statement.generation < posture.statement.generation)
        {
            reader
                .endpoint()
                .record_posture(posture.clone())
                .await
                .unwrap();
        }
    }
}

async fn reconnect(parties: [&Party; 3]) {
    for party in parties {
        party.client.connected(sdk::WAIT).await.unwrap();
        party.client.follow_partners().await.unwrap();
        party.client.flush();
    }
}
async fn restart(world: &mut World, index: usize, parties: [&Party; 3]) {
    let broker = if index == 0 {
        world.a.take()
    } else {
        world.b.take()
    }
    .unwrap();
    let address = broker.addr;
    broker.stop().await;
    world.starts(index, address).await;
    reconnect(parties).await;
}

async fn rotate(party: &Party, holder: &Custodian) {
    let sdk = party.endpoint();
    let device_key = sdk.device_key();
    holder
        .provision_device(party.member.device, device_key, &[])
        .await
        .unwrap();
    let next = holder.next_key().await.unwrap();
    let [old, new] = sdk
        .certify_rotation(holder.identity().custodian_key, next, CustodianClass::Sc1)
        .await
        .unwrap();
    let identity = holder
        .rotate_key(&rtk_custodian::KeyRotation {
            unopened: Vec::new(),
            old,
            new,
            device_key,
        })
        .await
        .unwrap();
    let digest = holder.statement().unwrap().statement.digest().unwrap();
    sdk.certify_custodian(
        next,
        identity.statement_key,
        identity.earlier,
        CustodianClass::Sc1,
        digest,
    )
    .await
    .unwrap();
    party
        .daemon
        .context
        .custodian
        .as_ref()
        .unwrap()
        .describe()
        .await
        .unwrap();
}

async fn forward(party: &Party, message: MessageRef) -> Reply<SecretForwardResult> {
    let request = SecretForwardRequest {
        message,
        space: message.space,
        thread: None,
    };
    party
        .daemon
        .call::<ops::SecretForward>(&request)
        .await
        .reply
}

/// A message of `party` that it burned at once: a member that is away never gets its content.
async fn sent_and_burned(party: &Party, space: rtk_types::SpaceId) -> MessageRef {
    let sdk = party.endpoint();
    let thread = sdk.space_info(space).await.unwrap().main_thread;
    let sent = sdk.send_text(space, thread, "gone".into()).await.unwrap();
    party.client.wait_accepted(sent, sdk::WAIT).await.unwrap();
    let message = sdk.sent_ref(sent).await.unwrap();
    let request = BurnRequest {
        message,
        preserve_for_report: Some(false),
    };
    let burned = party.daemon.call::<ops::Burn>(&request).await.reply;
    assert!(matches!(burned, Reply::Completed { .. }), "{burned:?}");
    message
}

async fn reveal(party: &Party, input: &SecretRevealRequest) -> SecretRevealView {
    match party.daemon.call::<ops::SecretReveal>(input).await.reply {
        Reply::Completed { result } => result,
        Reply::Reported { outcome, .. } => panic!("reveal refused with {outcome:?}"),
    }
}
async fn confirm_reveal(party: &Party, phone: &sdk::Member, proposal: &rtk_proto::Proposal) {
    let (_, rendered) = rtkd_core::ops::secret::render_reveal(proposal, phone.device, &[]).unwrap();
    let key = phone
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered,
            channel: CeremonyChannel::SeparateDevice,
            device: phone.device,
            confirmed_at: phone.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    let reply = party
        .daemon
        .call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            proposal: proposal.id,
            confirmation: Some(Rce::new(&confirmation).unwrap()),
        })
        .await
        .reply;
    assert!(matches!(reply, Reply::Completed { .. }), "{reply:?}");
}

struct Local;
impl rtk_net::Dns for Local {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<Vec<std::net::IpAddr>, rtk_net::Error>> + Send + 'a>,
    > {
        Box::pin(async { Ok(vec![std::net::Ipv4Addr::LOCALHOST.into()]) })
    }
}

/// The one endpoint authorized to receive this credential. No public network.
async fn destination(
    value: &Canary,
) -> (
    rtk_custodian::NetworkConfig,
    rtkd_core::custody::NetworkProvision,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ca = rtk_testkit::TestCa::new();
    let cert = ca.issue_localhost();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("https://{addr}");
    let mut policy = rtk_net::NetworkPolicy::default();
    policy
        .allowed_ports
        .insert((rtk_net::Protocol::Https, addr.port()));
    policy
        .internal_destinations
        .push(rtk_net::InternalDestination {
            origin: rtk_net::Origin::parse(&origin).unwrap(),
            addresses: [addr.ip()].into(),
        });
    let provision = rtkd_core::custody::NetworkProvision {
        ca: ca.cert_der().to_vec(),
        postgres: None,
        destinations: vec![rtkd_core::custody::PinnedDestination {
            origin,
            addresses: vec![addr.ip()],
            spki: rtk_net::tls::SpkiPin::from_certificate(&cert.chain()[0])
                .unwrap()
                .0,
        }],
    };
    let network = rtk_custodian::NetworkConfig {
        policy,
        dns: Arc::new(Local),
        roots: rtk_net::tls::TrustRoots::Private(vec![ca.cert_der()]),
        clock: Arc::new(rtk_env::SystemClock),
    };
    let expected = zeroize::Zeroizing::new(value.value().to_vec());
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cert.server_config()));
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = tls.accept(tcp).await.unwrap();
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        while !bytes.ends_with(b"\r\n\r\n") {
            assert!(bytes.len() < 16384);
            bytes.push(conn.read_u8().await.unwrap());
        }
        let request = std::str::from_utf8(&bytes).unwrap();
        assert!(request.starts_with("POST /repos/acme/widgets/actions/runs/42/cancel "));
        let auth = request
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .unwrap()
            .1
            .trim();
        assert!(
            auth.strip_prefix("Bearer ")
                .is_some_and(|v| v.as_bytes() == expected.as_slice())
        );
        conn.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
        conn.shutdown().await.unwrap();
    });
    (network, provision, task)
}
