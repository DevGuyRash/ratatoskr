//! Complete cross-post/projection path: consent, ceremony, durable effect, separately keyed
//! delivery and source burn. The blob binding uses real TLS on both broker store backends.
mod common;
#[path = "common/damage.rs"]
mod damage;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use damage::{Damage, DamagedBody, DamagedCall};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{
    ApprovalDecision, Audience, CeremonyChannel, CeremonyDecision, DerivativeValue, Payload,
    PrincipalKind, TextPayload,
};
use rtk_sdk::{
    AuthorityRules, BrokerClient, Compose, EffectOutcome, EffectRunner, ExportSelection,
    RequestSpec, SdkError, SpaceKind,
};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, RequestId, SpaceId, WakeLevel};
use std::collections::BTreeSet;

/// The executor's approval of the export request, through the ceremony. Each approval is for its
/// own expiry: the attempt that was not sent has spent the request's approvals, and another
/// attempt needs a new one.
async fn approve(
    pki: &Pki,
    alice: &Member,
    a: &BrokerClient,
    space: SpaceId,
    request: RequestId,
    minutes: u64,
) {
    let ask = alice
        .endpoint
        .approval_request(space, request)
        .await
        .unwrap();
    let SdkError::CeremonyRequired(proposal) = alice
        .endpoint
        .approve(
            ask,
            ApprovalDecision::Approve,
            pki.now().saturating_add(DurationMs::from_mins(minutes)),
        )
        .await
        .unwrap_err()
    else {
        panic!("ceremony required")
    };
    let rendered = alice.endpoint.proposal(proposal).await.unwrap();
    let confirmed = alice
        .endpoint
        .confirm_proposal(
            rendered.proposal,
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let id = alice
        .endpoint
        .approve_with_ceremony(proposal, confirmed)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
}

#[derive(Clone, Copy)]
enum Poll {
    First,
    Floor,
    Failure,
    Removed,
    RemovedWithDamagedTime,
    RemovedWithProof,
    RemovedWithFiles,
}

async fn derivatives<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
    ahead: Option<common::OffClock>,
    clock: common::OffClock,
    polling: Option<Poll>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 6101, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 6102, PrincipalKind::Human).await;
    let carol = Member::enroll(pki, 6103, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    broker.serve_evidence();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let source = bob
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &bob, &b, &alice, source).await;
    let destination = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &carol, destination).await;
    let source_thread = bob.endpoint.space_info(source).await.unwrap().main_thread;
    let thread = alice
        .endpoint
        .space_info(destination)
        .await
        .unwrap()
        .main_thread;
    let rights: BTreeSet<Right> = [
        "read",
        "send",
        "claim",
        "approval:sign",
        "approval:verify",
        "declassify",
        "project",
    ]
    .into_iter()
    .map(|r| Right::new(r).unwrap())
    .collect();
    let id = bob
        .endpoint
        .publish_authority(
            source,
            alice.principal,
            AuthorityRules {
                rights: Some(rights.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(source).await.unwrap().cursor >= seq
    })
    .await;
    // Explicit author consent is required, and the message policy remains independently binding.
    let id = bob
        .endpoint
        .publish_derivative_consent(source, DerivativeValue::Allow)
        .await
        .unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(source).await.unwrap().cursor >= seq
    })
    .await;
    let blobs = common::blobs::Blobs::start(pki).await;
    let data = b"projection attachment canary".repeat(4000);
    let attachment = bob
        .endpoint
        .prepare_attachment(
            source,
            std::io::Cursor::new(data.clone()),
            "data.txt".into(),
            "text/plain".into(),
            data.len() as u64,
            &blobs,
        )
        .await
        .unwrap();
    let source_hash = attachment.info().ciphertext_hash;
    let mut compose = Compose::new(
        source,
        source_thread,
        Payload::Text(TextPayload {
            text: "selected source".into(),
            supersedes: None,
        }),
    );
    compose.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new(vec![rtk_types::BurnTrigger::AfterDuration {
            after: DurationMs::from_mins(10),
        }]),
        hide_until_floor: false,
    });
    compose.derivative_policy.project = DerivativeValue::Allow;
    compose.derivative_policy.cross_post = DerivativeValue::Allow;
    compose.attachments.push(attachment);
    if let Some(clock) = &ahead {
        clock.set(120_000);
    }
    let id = bob.endpoint.send(compose).await.unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    let message = bob.endpoint.sent_ref(id).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(source).await.unwrap().cursor >= seq
    })
    .await;
    let mut plan = ExportSelection {
        separate_export: false,
        sources: vec![message],
        destination,
        thread,
        selection_rule: "the explicitly selected source".into(),
        audience: [alice.principal, carol.principal].into_iter().collect(),
        projection: true,
    };
    assert_eq!(
        alice
            .endpoint
            .export_system(plan.clone())
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied,
        "bare project and declassify rights do not authorize an unscoped disclosure"
    );
    let id = bob
        .endpoint
        .publish_authority(
            source,
            alice.principal,
            AuthorityRules {
                rights: Some(rights),
                export_grants: ["project", "declassify"]
                    .into_iter()
                    .map(|right| rtk_sdk::ExportGrant {
                        right: Right::new(right).unwrap(),
                        source_thread: Some(source_thread),
                        destination,
                        audience: plan.audience.clone(),
                        issued_at: pki.now(),
                        expiry: pki.now().saturating_add(DurationMs::from_mins(10)),
                    })
                    .collect(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(source).await.unwrap().cursor >= seq
    })
    .await;
    let mut wrong_audience = plan.clone();
    wrong_audience.audience.remove(&carol.principal);
    assert_eq!(
        alice
            .endpoint
            .export_system(wrong_audience)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyInputStale
    );
    let other_thread = bob
        .endpoint
        .create_thread(source, "outside the grant".into())
        .await
        .unwrap();
    let id = bob
        .endpoint
        .send_text(source, other_thread, "outside source scope".into())
        .await
        .unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(source).await.unwrap().cursor >= seq
    })
    .await;
    let mut wrong_source = plan.clone();
    wrong_source.sources = vec![bob.endpoint.sent_ref(id).await.unwrap()];
    assert_eq!(
        alice
            .endpoint
            .export_system(wrong_source)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        alice
            .endpoint
            .export_system(plan.clone())
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    // The signed manifest and sealed body share one aggregate limit across all sources.
    // The first source has one attachment; these sources take the total to 64, then 65.
    let small_data = b"bounded projection attachment";
    let mut extra_sources = Vec::new();
    for count in [63, 1] {
        let mut compose = Compose::new(
            source,
            source_thread,
            Payload::Text(TextPayload {
                text: format!("source with {count} attachments"),
                supersedes: None,
            }),
        );
        compose.derivative_policy.project = DerivativeValue::Allow;
        for index in 0..count {
            compose.attachments.push(
                bob.endpoint
                    .prepare_attachment(
                        source,
                        std::io::Cursor::new(small_data.to_vec()),
                        format!("part-{index}.txt"),
                        "text/plain".into(),
                        small_data.len() as u64,
                        &blobs,
                    )
                    .await
                    .unwrap(),
            );
        }
        let id = bob.endpoint.send(compose).await.unwrap();
        let seq = b.wait_accepted(id, WAIT).await.unwrap();
        eventually(&alice.endpoint, || async {
            alice.endpoint.space_info(source).await.unwrap().cursor >= seq
        })
        .await;
        extra_sources.push(bob.endpoint.sent_ref(id).await.unwrap());
    }
    let mut oversized = plan.clone();
    oversized.sources.extend(&extra_sources);
    assert_eq!(
        alice
            .endpoint
            .export_system_with_blobs(oversized, data.len() as u64, &blobs)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::Malformed,
        "65 attachments across valid sources are refused before exporting"
    );
    plan.sources.push(extra_sources[0]);
    let system = alice
        .endpoint
        .export_system_with_blobs(plan.clone(), data.len() as u64, &blobs)
        .await
        .unwrap();
    let capability = bob
        .endpoint
        .grant_capability(
            source,
            bob.endpoint.device_key(),
            [Right::new("declassify").unwrap()].into_iter().collect(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    let (id, request) = bob
        .endpoint
        .request(RequestSpec {
            space: source,
            thread: source_thread,
            op: "fork".into(),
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
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(source).await.unwrap().cursor >= seq
    })
    .await;
    let runner = EffectRunner::new(alice.endpoint.clone());
    runner
        .claim(&a, source, request, Generation(1))
        .await
        .unwrap();
    assert_eq!(
        runner
            .run(&a, source, request, &system)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    // The ceremony is the one that conforms to a verified client release.
    alice
        .endpoint
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    approve(pki, &alice, &a, source, request, 10).await;
    // What Alice's own storage fails to return while the export is made is a fault of her
    // storage, not a refusal of the export: the source's body or its record, and the record of the
    // destination. The call is not sent, the request is not failed for good, and the export is
    // made once the storage reads. A device whose clock is off by more than two may differ cannot
    // read the journal, which a second try needs, so there only the first try is made.
    let damages: Vec<(&str, Damage<'_>)> = vec![
        (
            "a source that is gone",
            Box::new(|| DamagedBody::missing(&alice, message)),
        ),
        (
            "a source whose record is gone",
            Box::new(|| DamagedBody::record_missing(&alice, message)),
        ),
        (
            "a destination whose record is gone",
            Box::new(|| DamagedBody::space_record_missing(&alice, destination)),
        ),
    ];
    let tries = if ahead.is_some() { 0 } else { damages.len() };
    for (round, (what, damage)) in damages.into_iter().take(tries).enumerate() {
        let during = DamagedCall {
            inner: &system,
            damage,
        };
        let error = runner.run(&a, source, request, &during).await.unwrap_err();
        assert_eq!(
            error.outcome(),
            Outcome::TargetUnavailable,
            "{what}: {error:?}"
        );
        approve(pki, &alice, &a, source, request, 11 + round as u64).await;
    }
    let end = broker.ends(message).await.unwrap();
    if ahead.is_some() {
        // The ten-minute source still appears to be in the future at execution.
        assert!(
            alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_mins(10))
                < end
        );
    }
    let EffectOutcome::Done { response, .. } =
        runner.run(&a, source, request, &system).await.unwrap()
    else {
        panic!("export must complete")
    };
    let exported: rtk_sdk::OutboxId = rtk_codec::from_slice(&response.body).unwrap();
    let seq = a.wait_accepted(exported, WAIT).await.unwrap();
    let copy = alice.endpoint.sent_ref(exported).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol.endpoint.space_info(destination).await.unwrap().cursor >= seq
    })
    .await;
    let content = carol.endpoint.derived_content(copy).await.unwrap();
    assert_eq!(broker.ends(copy).await, Some(end));
    assert_eq!(
        broker.send_audit(copy).await,
        content
            .manifest
            .statement
            .declassified
            .then_some(rtk_proto::SendAudit::Declassified)
    );
    assert_eq!(content.manifest.statement.selection, plan);
    let public = broker
        .log(destination)
        .await
        .into_iter()
        .find(|d| d.annotation.statement.message_ref() == copy)
        .unwrap()
        .header;
    if let Some(case) = polling {
        use rtk_broker::wire::{ProjectionStatus, ops};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering::SeqCst},
        };
        let queries = Arc::new(AtomicUsize::new(0));
        let attempts = Arc::new(AtomicUsize::new(0));
        let binding = content.manifest.statement.binding.unwrap();
        let status = ProjectionStatus {
            end: rtk_proto::Signed::sign(
                rtk_proto::ProjectionEnd {
                    checked_at: pki.now(),
                    burned: true,
                    selection: rtk_proto::ProjectionEnd::selection(binding.salt, &plan.sources)
                        .unwrap(),
                    sequencer: pki.broker.verifying_key(),
                },
                &pki.broker,
            )
            .unwrap(),
        };
        let count = queries.clone();
        broker.answer(
            ops::CHECK_PROJECTION,
            Box::new(move |_, _, _| {
                count.fetch_add(1, SeqCst);
                Ok(rtk_codec::to_vec(&status).unwrap())
            }),
        );
        let count = attempts.clone();
        broker.answer(
            ops::PROJECTION_BURN,
            Box::new(move |_, _, _| {
                count.fetch_add(1, SeqCst);
                Err(Outcome::PolicyDenied)
            }),
        );
        if matches!(case, Poll::First) {
            c.burn_copies().await.unwrap();
            assert_eq!(
                queries.load(SeqCst),
                0,
                "the initial check reveals the arrival time"
            );
        }
        if matches!(case, Poll::Floor) {
            let generation = alice
                .endpoint
                .space_info(destination)
                .await
                .unwrap()
                .policy_generation;
            let (change, _) = alice
                .endpoint
                .change_space_policy(
                    destination,
                    generation,
                    rtk_sdk::space_management::PolicyChange {
                        retention: rtk_types::RetentionClass::new(
                            DurationMs::from_secs(180),
                            Some(DurationMs::from_days(30)),
                        ),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let seq = a.wait_accepted(change, WAIT).await.unwrap();
            eventually(&carol.endpoint, || async {
                carol.endpoint.space_info(destination).await.unwrap().cursor >= seq
            })
            .await;
        }
        clock.advance(DurationMs::from_secs(65));
        if matches!(case, Poll::RemovedWithFiles) {
            let feed = pki.global_burn(broker, &alice, copy, 2).await;
            carol.endpoint.apply_feeds(feed).await.unwrap();
            assert!(
                !carol
                    .endpoint
                    .message_tombstones(copy)
                    .await
                    .unwrap()
                    .is_empty()
            );
            let count = attempts.clone();
            broker.answer(
                ops::REMOVE_PROJECTION_FILES,
                Box::new(move |_, _, frame| {
                    let files = frame
                        .open::<rtk_broker::wire::RemoveProjectionFiles>()
                        .unwrap();
                    assert_eq!(files.seq, copy.seq);
                    assert!(!files.hashes.is_empty());
                    count.fetch_add(1, SeqCst);
                    Ok(rtk_codec::to_vec(&rtk_broker::wire::Accepted {
                        seq: None,
                        data: None,
                    })
                    .unwrap())
                }),
            );
        } else if !matches!(case, Poll::Removed | Poll::RemovedWithDamagedTime) {
            c.burn_copies().await.unwrap();
            assert_eq!(queries.load(SeqCst), 1);
        }
        let before = attempts.load(SeqCst);
        if matches!(case, Poll::RemovedWithProof) {
            assert_eq!(
                before, 1,
                "the destination has received a verified burn attempt"
            );
        }
        if matches!(
            case,
            Poll::Removed
                | Poll::RemovedWithDamagedTime
                | Poll::RemovedWithProof
                | Poll::RemovedWithFiles
        ) {
            let removal = alice
                .endpoint
                .remove_device(destination, carol.device)
                .await
                .unwrap();
            a.wait_accepted(removal, WAIT).await.unwrap();
            eventually(&carol.endpoint, || async {
                carol.endpoint.space_info(destination).await.unwrap().state
                    == rtk_sdk::SpaceState::Removed
            })
            .await;
            clock.advance(DurationMs::from_secs(20));
            // A check while away unschedules the copy. Leave the schedule in place
            // when testing a Welcome that needs to replace a damaged visit.
            if !matches!(case, Poll::RemovedWithDamagedTime) {
                c.burn_copies().await.unwrap();
                assert_eq!(
                    queries.load(SeqCst) + attempts.load(SeqCst),
                    if matches!(case, Poll::Removed | Poll::RemovedWithFiles) {
                        0
                    } else {
                        1 + before
                    }
                );
            }
            // The old session must not consume the new Add before the Welcome.
            c.stop().await.unwrap();
            let invite = alice
                .endpoint
                .invite(destination, carol.principal)
                .await
                .unwrap();
            let offer = match carol.endpoint.consider_invitation(invite).await.unwrap() {
                rtk_sdk::JoinDecision::Offer(offer) => *offer,
                rtk_sdk::JoinDecision::Held { .. } => {
                    common::accept_from_airlock(&carol, destination).await
                }
                rtk_sdk::JoinDecision::Declined => panic!("return declined"),
            };
            let pending = alice.endpoint.admit(offer).await.unwrap();
            a.wait_accepted(pending.commit, WAIT).await.unwrap();
            let welcome = alice.endpoint.welcome(pending).await.unwrap();
            if matches!(case, Poll::RemovedWithDamagedTime) {
                // Only the reverse index was damaged while Carol was away.
                DamagedBody::record_changed(
                    &carol,
                    "projection-check-time",
                    DamagedBody::message_key(copy),
                    |bytes| bytes.clear(),
                );
            }
            carol.endpoint.accept_welcome(welcome).await.unwrap();
            let back = BrokerClient::start(carol.endpoint.clone(), broker.connector());
            back.connected(WAIT).await.unwrap();
            clock.advance(DurationMs::from_secs(20));
            back.burn_copies().await.unwrap();
            back.close().await;
            if matches!(case, Poll::RemovedWithDamagedTime) {
                assert_eq!(
                    queries.load(SeqCst),
                    1,
                    "one new visit replaced the old one"
                );
            }
            assert_eq!(
                attempts.load(SeqCst),
                before + 1,
                "old copy after readmission"
            );
        } else if matches!(case, Poll::Floor) {
            for _ in 0..4 {
                clock.advance(DurationMs::from_secs(2));
                c.burn_copies().await.unwrap();
            }
            assert_eq!(attempts.load(SeqCst), 0, "premature burn under a floor");
            clock.advance(DurationMs::from_secs(150));
            c.burn_copies().await.unwrap();
            assert_eq!(attempts.load(SeqCst), 1);
        } else if matches!(case, Poll::Failure) {
            assert_eq!(before, 1);
            for _ in 0..2 {
                clock.advance(DurationMs::from_secs(2));
                c.burn_copies().await.unwrap();
            }
            assert_eq!(attempts.load(SeqCst), 1, "refusal must back off");
            clock.advance(DurationMs::from_secs(10));
            c.burn_copies().await.unwrap();
            assert_eq!(attempts.load(SeqCst), 2);
            clock.advance(DurationMs::from_secs(6));
            c.burn_copies().await.unwrap();
            assert_eq!(attempts.load(SeqCst), 2, "the second wait grows");
        }
        a.close().await;
        b.close().await;
        c.close().await;
        return;
    }
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
    let capture = seen.clone();
    broker.answer(
        rtk_broker::wire::ops::CHECK_PROJECTION,
        Box::new(move |_, _, frame| {
            let check = frame.open::<rtk_broker::wire::CheckProjection>().unwrap();
            *capture.lock().unwrap() = Some((check, frame.body.clone()));
            Err(Outcome::PolicyDenied)
        }),
    );
    clock.advance(DurationMs::from_secs(65));
    assert_eq!(c.burn_copies().await.unwrap(), 0);
    let (question, bytes) = seen.lock().unwrap().take().unwrap();
    assert_eq!(question.sources, plan.sources);
    let query = serde_json::to_value(&question).unwrap();
    let limits = carol
        .endpoint
        .message_disclosures(copy)
        .await
        .unwrap()
        .limits;
    let transition = serde_json::to_value(public.statement.claimed_state_change).unwrap();
    let fields = transition["follow-burn"].as_object().unwrap();
    assert_eq!(
        (
            query.as_object().unwrap().len(),
            fields.len(),
            limits
                .iter()
                .any(|s| s.contains("Projection deletion is pending")),
            limits.iter().any(|s| s.contains("could not be checked"))
        ),
        (2, 2, false, true),
        "question, public grant, deletion pending, failed check"
    );
    assert!(query.get("salt").is_some() && query.get("sources").is_some());
    assert!(
        !bytes
            .windows(32)
            .any(|w| w == copy.header_digest.as_bytes())
    );
    assert!(fields.contains_key("grant") && fields.contains_key("files"));
    let shown = content.manifest.statement.without_source();
    assert!(
        serde_json::to_value(shown)
            .unwrap()
            .get("binding")
            .is_none()
    );
    let binding = content.manifest.statement.binding.unwrap();
    assert_eq!(question.salt, binding.salt);
    assert_ne!(binding.opening, question.salt);
    let selection = rtk_proto::ProjectionEnd::selection(question.salt, &question.sources).unwrap();
    let status = rtk_proto::Signed::sign(
        rtk_proto::ProjectionEnd {
            checked_at: pki.now(),
            burned: false,
            selection,
            sequencer: pki.broker.verifying_key(),
        },
        &pki.broker,
    )
    .unwrap();
    assert!(
        serde_json::to_value(&status.statement)
            .unwrap()
            .get("copy")
            .is_none()
    );
    let mut proof = rtk_proto::ProjectionProof {
        answer: status,
        opening: question.salt,
    };
    assert!(proof.check_binding(&public).is_err());
    proof.opening = binding.opening;
    proof.check_binding(&public).unwrap();
    assert!(proof.authorizes(&public).is_err());
    let damage = DamagedBody::record_changed(
        &carol,
        "projection-manifest",
        DamagedBody::message_key(copy),
        damage::alter_signature::<rtk_sdk::ProjectionManifest>,
    );
    let error = carol.endpoint.projection_manifest(copy).await.unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
    damage.lift();
    assert_eq!(
        carol.endpoint.projection_manifest(copy).await.unwrap(),
        content.manifest
    );
    assert_eq!(content.manifest.statement.attachments.len(), 64);
    assert_eq!(content.payloads.len(), 2);
    content
        .manifest
        .verify(&alice.endpoint.device_key())
        .unwrap();
    assert!(matches!(&content.payloads[0], Payload::Text(t) if t.text == "selected source"));
    assert_eq!(
        content.text().unwrap().as_deref(),
        Some("selected source\nsource with 63 attachments")
    );
    assert_eq!(
        carol
            .endpoint
            .search(destination, "selected source".into(), 10)
            .await
            .unwrap(),
        vec![copy],
        "copied prose is indexed as readable content, without indexing its binary manifest"
    );
    assert_ne!(
        content.manifest.statement.attachments[0].ciphertext_hash,
        source_hash
    );
    assert_eq!(
        &*carol
            .endpoint
            .read_attachment(copy, 0, data.len() as u64, &blobs)
            .await
            .unwrap(),
        &data
    );
    assert_eq!(
        &*carol
            .endpoint
            .read_attachment(copy, 63, small_data.len() as u64, &blobs)
            .await
            .unwrap(),
        small_data
    );
    assert!(!blobs.has_plaintext(b"projection attachment canary"));
    // A recipient can summarize the copy it was admitted to without joining the original
    // source space. The copy's authenticated foreign lineage remains attached to the digest.
    assert!(carol.endpoint.space_info(source).await.is_err());
    let consent = alice
        .endpoint
        .publish_derivative_consent(destination, DerivativeValue::WithinSpace)
        .await
        .unwrap();
    let seq = a.wait_accepted(consent, WAIT).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol.endpoint.space_info(destination).await.unwrap().cursor >= seq
    })
    .await;
    common::declare_summarizer(&alice, &a, destination, &carol).await;
    let digest = carol
        .endpoint
        .summarize(
            destination,
            thread,
            vec![copy],
            "digest of the authorized copy".into(),
        )
        .await
        .unwrap();
    c.wait_accepted(digest, WAIT).await.unwrap();
    let digest = carol.endpoint.sent_ref(digest).await.unwrap();
    let digest_body = carol.endpoint.body(digest).await.unwrap();
    assert!(digest_body.lineage.derived_from.contains(&copy));
    assert!(digest_body.lineage.derived_from.contains(&message));
    assert_eq!(
        digest_body.lineage.trust_floor,
        rtk_proto::TrustFloor::External
    );
    let Payload::Control(rtk_proto::ControlPayload::Domain { body, .. }) = digest_body.payload
    else {
        panic!("summary control")
    };
    let digest_content: rtk_sdk::SummaryContent = rtk_codec::from_slice(&body).unwrap();
    assert_eq!(
        digest_content.lineage.derived_from,
        digest_body.lineage.derived_from
    );
    carol.endpoint.burn_local(copy).await.unwrap();
    assert_eq!(
        carol.endpoint.body(digest).await.unwrap_err().outcome(),
        Outcome::TargetBurned,
        "a managed digest inherits the copy's source burn"
    );
    assert!(carol.endpoint.projection_manifest(copy).await.is_err());
    assert!(
        !carol
            .snapshot()
            .windows(32)
            .any(|bytes| bytes == content.manifest.statement.content_digest),
        "burn removes the recipient's digest oracle as well as its message"
    );

    let EffectOutcome::Done {
        response: repeated, ..
    } = runner.run(&a, source, request, &system).await.unwrap()
    else {
        panic!("export remains complete");
    };
    // The idempotency contract is the same destination copy. A concurrent erasure update
    // from Carol may legitimately advance the space cursor without creating another copy.
    assert_eq!(
        rtk_codec::from_slice::<rtk_sdk::OutboxId>(&repeated.body).unwrap(),
        exported
    );
    assert_eq!(alice.endpoint.sent_ref(exported).await.unwrap(), copy);
    alice.endpoint.burn_local(message).await.unwrap();
    assert_eq!(
        alice
            .endpoint
            .derived_content(copy)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    // The projector has erased its copy, but the retained destination reference lets the
    // broker driver propagate a global source burn through the ordinary signed burn API.
    let inventory = alice
        .endpoint
        .projection_inventory(source, None, 10)
        .await
        .unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].message, copy);
    assert_eq!(inventory[0].sources, plan.sources);
    assert!(
        !alice
            .snapshot()
            .windows(32)
            .any(|bytes| bytes == content.manifest.statement.content_digest),
        "the projector retains routing references, not a content-derived manifest"
    );
    let burn = alice
        .endpoint
        .request_burn(inventory[0].message)
        .await
        .unwrap();
    burn.verify(&alice.endpoint.device_key()).unwrap();
    assert_eq!(burn.statement.target, copy);
    a.close().await;
    b.close().await;
    c.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn projections_on_sqlite() {
    let clock = common::OffClock::default();
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    derivatives(&pki, &pki.sqlite_broker(), None, clock, None).await;
    // Only the sequencer runs ahead. The projector must use the source's
    // sequenced date even when its own clock has not reached that date yet.
    let readers = common::OffClock::default();
    let mut pki = Pki::new(std::sync::Arc::new(readers.clone()));
    let ahead = common::OffClock::default();
    let clock = std::mem::replace(&mut pki.clock, std::sync::Arc::new(ahead.clone()));
    let broker = pki.sqlite_broker();
    pki.clock = clock;
    derivatives(&pki, &broker, Some(ahead), readers, None).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn projections_on_postgresql() {
    let readers = common::OffClock::default();
    let pki = Pki::new(std::sync::Arc::new(readers.clone()));
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    derivatives(&pki, &broker, None, readers, None).await;
}

async fn poll(case: Poll) {
    // Stay behind MLS time when a returning reader generates a new KeyPackage.
    let clock = common::OffClock::new(-120_000);
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    derivatives(&pki, &pki.sqlite_broker(), None, clock, Some(case)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn projection_defers_the_first_question() {
    poll(Poll::First).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn projection_waits_for_the_floor() {
    poll(Poll::Floor).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn projection_backs_off_after_refusal() {
    poll(Poll::Failure).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn projection_stops_checks_after_removal() {
    poll(Poll::Removed).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_projection_check_time_does_not_block_readmission() {
    poll(Poll::RemovedWithDamagedTime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn projection_stops_burns_after_removal() {
    poll(Poll::RemovedWithProof).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn projection_resumes_file_cleanup_after_readmission() {
    poll(Poll::RemovedWithFiles).await;
}
