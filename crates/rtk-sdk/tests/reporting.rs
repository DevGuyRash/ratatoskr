mod common;
#[path = "common/damage.rs"]
mod damage;
#[path = "common/world.rs"]
mod world;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use damage::{Damage, DamagedBody, DamagedCall};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{Audience, Payload, PrincipalKind};
use rtk_sdk::{
    AuthorityRules, BrokerClient, EffectOutcome, EffectRunner, EncryptedReport, REPORT_OPERATION,
    ReportPlan, ReportingPolicy, RequestSpec, SdkError, SpaceKind,
};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, WakeLevel};
use std::collections::BTreeSet;

async fn reporting<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
    timed: Option<(&rtk_env::ManualClock, bool)>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 6401, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 6402, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    broker.serve_evidence();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let host_recipient = bob
        .endpoint
        .accept_reports(
            true,
            DurationMs::from_days(1),
            pki.now().saturating_add(DurationMs::from_days(2)),
            "no onward disclosure".into(),
        )
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .declare_reporting(ReportingPolicy {
                space,
                recipient: Some(host_recipient),
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );

    let id = alice
        .endpoint
        .publish_authority(
            space,
            alice.principal,
            AuthorityRules {
                host_exports: true,
                rights: Some(
                    [
                        "read",
                        "send",
                        "claim",
                        "report",
                        "space:admin",
                        "grant:issue",
                        "request:root",
                        "declassify",
                    ]
                    .into_iter()
                    .map(|r| Right::new(r).unwrap())
                    .collect(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let recipient = bob
        .endpoint
        .accept_reports(
            true,
            DurationMs::from_days(1),
            pki.now().saturating_add(DurationMs::from_days(2)),
            "no onward disclosure".into(),
        )
        .await
        .unwrap();
    let id = alice
        .endpoint
        .declare_reporting(ReportingPolicy {
            space,
            recipient: Some(recipient),
        })
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .space_inventories(space)
            .await
            .unwrap()
            .declarations
            .iter()
            .any(|(_, entry)| {
                entry.statement.device == alice.device
                    && entry.statement.destinations.iter().any(|d| {
                        d.kind == rtk_labels::inventory::DestinationKind::Moderator
                            && d.name.contains(&bob.device.to_string())
                            && d.name.contains("no onward disclosure")
                    })
            })
    })
    .await;
    let grant = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            AuthorityRules {
                rights: Some(
                    ["read", "send"]
                        .into_iter()
                        .map(|r| Right::new(r).unwrap())
                        .collect(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let grant_seq = a.wait_accepted(grant, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= grant_seq
    })
    .await;
    let mut compose = rtk_sdk::Compose::new(
        space,
        thread,
        Payload::Text(rtk_proto::TextPayload {
            text: "verifiable reported content".into(),
            supersedes: None,
        }),
    );
    if let Some((_, relative)) = timed {
        let file = bob
            .endpoint
            .prepare_attachment(
                space,
                std::io::Cursor::new(b"brief".to_vec()),
                "brief.txt".into(),
                "text/plain".into(),
                5,
                &b,
            )
            .await
            .unwrap();
        compose.attachments.push(if relative {
            file.expire_after(DurationMs::from_secs(5)).unwrap()
        } else {
            file.expire_at(pki.now().saturating_add(DurationMs::from_secs(5)))
                .unwrap()
        });
    }
    let id = bob.endpoint.send(compose).await.unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    let source = bob.endpoint.sent_ref(id).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let mut file_key = None;
    if let Some((clock, expire_first)) = timed {
        assert_eq!(
            alice.endpoint.preservable(source).await.unwrap(),
            Some(bob.principal)
        );
        let bytes: zeroize::Zeroizing<Vec<u8>> = zeroize::Zeroizing::new(
            rusqlite::Connection::open(&alice.db)
                .unwrap()
                .query_row(
                    "SELECT secret FROM sdk_records WHERE kind='message' AND key=?1",
                    [DamagedBody::message_key(source)],
                    |row| row.get(0),
                )
                .unwrap(),
        );
        let body = rtk_proto::SealedBody::from_plaintext(&bytes).unwrap();
        file_key = Some(zeroize::Zeroizing::new(
            *body.attachments[0].sealed.key.expose_secret(),
        ));
        if expire_first {
            clock.advance(DurationMs::from_secs(5));
            assert!(alice.endpoint.body(source).await.unwrap().attachments[0].erased);
            assert_eq!(
                alice.endpoint.preservable(source).await.unwrap(),
                Some(bob.principal)
            );
        }
    }
    let plan = ReportPlan {
        source,
        preserve: true,
    };
    alice
        .endpoint
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().label,
        rtk_types::ConfidentialityLabel::Sealed
    );
    let system = alice.endpoint.report_system(plan.clone()).await.unwrap();
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            [Right::new("report").unwrap()].into_iter().collect(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: REPORT_OPERATION.into(),
            args: rtk_codec::to_vec(&plan).unwrap(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let runner = EffectRunner::new(alice.endpoint.clone());
    runner
        .claim(&a, space, request, Generation(1))
        .await
        .unwrap();
    // What Alice's own storage fails to return, or returns wrong, while the report is made is a
    // fault of Alice's storage, not a refusal of the report: a source that does not decode, one
    // that is gone, one that decodes but no longer opens the commitment it was validated under,
    // and the key of the effect. None fails the request for good, and none is kept as a result
    // of it: the report is made once the storage reads.
    let canary = b"verifiable reported content";
    let damage_attempt = || {
        let key = [space.as_bytes().as_slice(), request.as_bytes().as_slice()].concat();
        DamagedBody::record_changed(&alice, "attempt", key, |bytes| {
            let field = rtk_codec::to_vec("args_commitment").unwrap();
            let at = bytes.windows(field.len()).position(|w| w == field).unwrap() + field.len();
            // A fixed-array byte is encoded directly, so changing it keeps the record decodable.
            bytes[at] ^= 1;
        })
    };
    let damage_intent = || {
        let key = [space.as_bytes().as_slice(), request.as_bytes().as_slice()].concat();
        DamagedBody::record_changed(&alice, "attempt", key, |bytes| {
            let field = rtk_codec::to_vec("host_operated").unwrap();
            let at = bytes.windows(field.len()).position(|w| w == field).unwrap() + field.len();
            assert_eq!(bytes[at], 1);
            bytes[at] = 0;
        })
    };
    let damages: Vec<(&str, Damage<'_>)> = vec![
        (
            "a source that does not decode",
            Box::new(|| DamagedBody::undecodable(&alice, source)),
        ),
        (
            "a source that is gone",
            Box::new(|| DamagedBody::missing(&alice, source)),
        ),
        (
            "a source whose record is gone",
            Box::new(|| DamagedBody::record_missing(&alice, source)),
        ),
        (
            "a source that does not open its commitment",
            Box::new(|| {
                DamagedBody::new(&alice, source, |bytes| {
                    let at = bytes
                        .windows(canary.len())
                        .position(|w| w == canary)
                        .unwrap();
                    bytes[at] = b'V';
                })
            }),
        ),
        (
            "an effect key that is gone",
            Box::new(|| DamagedBody::effect_key_missing(&alice, space, request)),
        ),
        (
            "a stored signed attempt whose commitment is damaged",
            Box::new(damage_attempt),
        ),
        (
            "a stored signed disclosure whose recipient is damaged",
            Box::new(damage_intent),
        ),
    ];
    let unsent = damages.len();
    for (what, damage) in damages {
        let during = DamagedCall {
            inner: &system,
            damage,
        };
        let error = runner.run(&a, space, request, &during).await.unwrap_err();
        assert_eq!(
            error.outcome(),
            Outcome::TargetUnavailable,
            "{what}: {error:?}"
        );
    }
    // Each attempt sent its records into the space, and Alice's own copies of them come back to her
    // and are stored again. The last one has to be in before her records are damaged: a later one
    // would meet the damage, or undo it.
    let id = alice
        .endpoint
        .send_text(space, thread, "after the attempts".into())
        .await
        .unwrap();
    let last = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= last
    })
    .await;
    // The same signed baseline is used on resume, before the adapter is called.
    let damage = damage_attempt();
    let error = runner.run(&a, space, request, &system).await.unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    damage.lift();
    let damage = damage_intent();
    let error = runner.run(&a, space, request, &system).await.unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    damage.lift();
    // A resumed attempt can reconstruct its intent from the ledger. The signed attempt's
    // reference proves that this endpoint kept it, so a lost or damaged lookup is local too.
    let attempt = *runner
        .attempts(space, request)
        .await
        .unwrap()
        .last()
        .unwrap();
    let intent = alice
        .endpoint
        .disclosures(space, None, 10)
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.intent.statement.attempt_id == attempt)
        .unwrap()
        .intent;
    let intent_key = [
        space.as_bytes().as_slice(),
        intent.statement.ledger_id.as_bytes().as_slice(),
    ]
    .concat();
    for missing in [false, true] {
        let key = [space.as_bytes().as_slice(), request.as_bytes().as_slice()].concat();
        let log_damage = DamagedBody::record_changed(&alice, "attempt", key, |bytes| {
            let field = rtk_codec::to_vec("disclosure").unwrap();
            let next = rtk_codec::to_vec("duplicates").unwrap();
            let at = bytes.windows(field.len()).position(|w| w == field).unwrap() + field.len();
            let end = at
                + bytes[at..]
                    .windows(next.len())
                    .position(|w| w == next)
                    .unwrap();
            assert_eq!(bytes[at], 1, "stored intent is present");
            bytes.splice(at..end, [0]);
        });
        let intent_damage = if missing {
            DamagedBody::taken_out(&alice, "disclosure-intent", intent_key.clone())
        } else {
            DamagedBody::record_changed(&alice, "disclosure-intent", intent_key.clone(), |bytes| {
                let mut signed: rtk_proto::Signed<rtk_proto::DisclosureIntent> =
                    rtk_codec::from_slice(bytes).unwrap();
                signed.statement.host_operated = false;
                *bytes = rtk_codec::to_vec(&signed).unwrap();
            })
        };
        let error = runner.run(&a, space, request, &system).await.unwrap_err();
        assert!(matches!(error, SdkError::Store(_)), "{error:?}");
        intent_damage.lift();
        log_damage.lift();
    }
    // The copies Alice keeps of the arguments and of the effect key are the ones her request
    // message carries: a copy that differs was damaged, which is no more a refusal of the report
    // than a copy that is gone. It is met before the attempt, which is not made at all.
    for (what, damage) in [
        (
            "the arguments of the request",
            DamagedBody::request_args_changed as fn(_, _, _) -> _,
        ),
        ("the effect key", DamagedBody::effect_key_changed),
    ] {
        let damage = damage(&alice, space, request);
        let error = runner.run(&a, space, request, &system).await.unwrap_err();
        assert!(matches!(error, SdkError::Store(_)), "{what}: {error:?}");
        damage.lift();
    }
    let outcome = runner.run(&a, space, request, &system).await.unwrap();
    let EffectOutcome::Done { response, .. } = outcome else {
        panic!("preservation should complete")
    };
    let packet: EncryptedReport = rtk_codec::from_slice(&response.body).unwrap();
    // The pre-digest packet has no versioned envelope. One such item,
    // even supplied only as context, invalidates the entire bundle.
    #[derive(serde::Serialize)]
    struct LegacyPacket<'a> {
        source: rtk_types::MessageRef,
        recipient: rtk_types::DeviceId,
        expires: rtk_types::Timestamp,
        envelope: &'a rtk_crypto::HpkeEnvelope,
    }
    #[derive(serde::Serialize)]
    struct MixedBundle<'a> {
        reason: &'a rtk_crypto::HpkeEnvelope,
        reported: Vec<&'a EncryptedReport>,
        context: Vec<LegacyPacket<'a>>,
    }
    let mixed = rtk_codec::to_vec(&MixedBundle {
        reason: &packet.envelope,
        reported: vec![&packet],
        context: vec![LegacyPacket {
            source: packet.source,
            recipient: packet.recipient,
            expires: packet.expires,
            envelope: &packet.envelope,
        }],
    })
    .unwrap();
    assert!(rtk_codec::from_slice::<rtk_sdk::ReportBundle>(&mixed).is_err());
    assert!(
        !response
            .body
            .windows(b"verifiable reported content".len())
            .any(|b| b == b"verifiable reported content")
    );
    if let Some((clock, false)) = timed {
        clock.advance(DurationMs::from_secs(5));
        assert!(alice.endpoint.body(source).await.unwrap().attachments[0].erased);
    }
    if timed.is_some() {
        let draft = rtk_sdk::ReportDraft {
            reason: "expired file".into(),
            reported: vec![packet.clone()],
            context: vec![],
        };
        let id = alice
            .endpoint
            .send_report_packets(
                space,
                bob.principal,
                draft,
                rtk_types::RequestId::from_bytes([81; 16]),
                [82; 32],
            )
            .await
            .unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        let reference = alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let view = bob.endpoint.read_report(reference).await.unwrap();
        let verified = view.items[0].verified.as_ref().unwrap();
        let ended = &verified.body.as_ref().unwrap().attachments[0];
        assert!(ended.erased);
        assert_eq!(
            ended.expires_at,
            Some(verified.entry.at.saturating_add(DurationMs::from_secs(5)))
        );
    }
    alice.endpoint.burn_local(source).await.unwrap();
    assert_eq!(
        alice.endpoint.body(source).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    assert_eq!(
        alice.endpoint.preserved_report(source).await.unwrap(),
        packet
    );
    // It is good only while Bob is the moderator: nobody else can open it.
    let off = alice.endpoint.declare_moderator(space, None).await.unwrap();
    let off = a.wait_accepted(off, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= off
    })
    .await;
    assert_eq!(
        alice
            .endpoint
            .preserved_report(source)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    // Each attempt that was not sent left its intent on the ledger with no outcome; the attempt
    // that was made left its outcome.
    let evidence = alice.endpoint.disclosures(space, None, 10).await.unwrap();
    assert_eq!(evidence.len(), unsent + 1);
    let made: Vec<_> = evidence.iter().filter(|e| e.outcome.is_some()).collect();
    assert_eq!(made.len(), 1);
    assert!(made[0].intent.statement.host_operated);
    assert_eq!(
        made[0].outcome.as_ref().unwrap().statement.status,
        rtk_proto::OutcomeStatus::Done
    );
    eventually(&bob.endpoint, || async {
        !bob.endpoint
            .disclosures(space, None, 10)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    let report = bob.endpoint.open_report(packet).await.unwrap();
    if let Some(key) = file_key {
        assert!(
            report
                .encode()
                .unwrap()
                .windows(32)
                .any(|v| v == key.as_slice())
        );
        let mut frame = zeroize::Zeroizing::new(Vec::new());
        rtk_codec::write_bytes(&mut frame, report.plaintext());
        let projected = rtk_proto::SealedBody::from_plaintext(&frame).unwrap();
        assert!(projected.attachments[0].sealed.key.expose_secret() == key.as_slice());
    }
    let roster = [(
        bob.device,
        rtk_retention::integrity::DeviceAuthority {
            principal: bob.principal,
            key: bob.endpoint.device_key(),
        },
    )]
    .into_iter()
    .collect();
    let verified = rtk_retention::report::verify_report(
        &report,
        &roster,
        &pki.broker.verifying_key(),
        &rtk_crypto::BrokerFrankingKey::generate(&mut rtk_crypto::SeededRng::from_u64(77)),
    )
    .unwrap();
    assert_eq!(verified.message, source);
    assert_eq!(verified.evidence, rtk_types::EvidenceStatus::Unreviewed);
    assert!(
        report
            .plaintext()
            .windows(b"verifiable reported content".len())
            .any(|b| b == b"verifiable reported content")
    );
    assert!(matches!(
        bob.endpoint.body(source).await.unwrap().payload,
        Payload::Text(_)
    ));
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reporting_on_sqlite() {
    let pki = common::system_pki();
    reporting(&pki, &pki.sqlite_broker(), None).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reporting_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    reporting(&pki, &broker, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn report_discloses_the_exact_key_before_and_after_file_expiry() {
    use rtk_env::Clock;
    for expire_first in [false, true] {
        let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::SystemClock.now()));
        let pki = Pki::new(clock.clone());
        reporting(&pki, &pki.sqlite_broker(), Some((&clock, expire_first))).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn report_discloses_the_exact_key_on_postgresql() {
    use rtk_env::Clock;
    for expire_first in [false, true] {
        let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::SystemClock.now()));
        let pki = Pki::new(clock.clone());
        let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
            return;
        };
        reporting(&pki, &broker, Some((&clock, expire_first))).await;
    }
}

/// PRD §§9.4, 18.1. Device numbers belong to a principal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moderator_leaves_another_members_device_number_behind() {
    let mut world = world::world().await;
    let space = world::bare_space(&world).await;
    world.pki.same_number = Some(*world.alice.device.as_bytes());
    let (bob, client) = world::second_member(&world, space, 6403).await;
    assert_eq!(world.alice.device, bob.device);
    assert_ne!(world.alice.principal, bob.principal);
    let alice = &world.alice.endpoint;
    for (endpoint, session) in [(alice, &world.client), (&bob.endpoint, &client)] {
        let id = endpoint
            .offer_reports(
                space,
                false,
                DurationMs::from_days(1),
                world.pki.now().saturating_add(DurationMs::from_days(2)),
                "no onward disclosure".into(),
            )
            .await
            .unwrap();
        session.wait_accepted(id, WAIT).await.unwrap();
    }
    eventually(alice, || async {
        alice.report_offers(space).await.unwrap().len() == 2
    })
    .await;
    let id = alice
        .declare_moderator(space, Some(bob.principal))
        .await
        .unwrap();
    world.client.wait_accepted(id, WAIT).await.unwrap();
    eventually(alice, || async {
        alice
            .report_recipient(space)
            .await
            .unwrap()
            .is_some_and(|r| r.principal == bob.principal)
    })
    .await;
    let id = alice
        .remove_member_device(space, bob.principal, bob.device)
        .await
        .unwrap();
    world.client.wait_accepted(id, WAIT).await.unwrap();
    eventually(alice, || async {
        alice.report_recipient(space).await.unwrap().is_none()
    })
    .await;
    let remaining = alice.report_offers(space).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].principal, world.alice.principal);
    client.stop().await.unwrap();
    world::shutdown(world).await;
}
