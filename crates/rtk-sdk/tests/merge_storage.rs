//! Stored inputs to composed work remain endpoint faults (PRD P8, §6.6–§6.7, §10.1, §14.8).
mod common;
#[path = "common/damage.rs"]
mod damage;

use common::{Member, Pki, WAIT};
use damage::DamagedBody;
use rtk_proto::{Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose, SdkError, SpaceKind};
use rtk_types::{DurationMs, MessageRef, SpaceId, ThreadId};

async fn source(seed: u64) -> (Pki, Member, SpaceId, ThreadId, MessageRef) {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, seed, PrincipalKind::Agent).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    common::declare_summarizer(&member, &client, space, &member).await;
    let id = member
        .endpoint
        .send_text(space, thread, "retained source".into())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let reference = member.endpoint.sent_ref(id).await.unwrap();
    let consent = member
        .endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::WithinSpace)
        .await
        .unwrap();
    client.wait_accepted(consent, WAIT).await.unwrap();
    client.close().await;
    member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    (pki, member, space, thread, reference)
}

fn storage(error: SdkError) {
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
}

fn text(space: SpaceId, thread: ThreadId) -> Compose {
    Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "derived message".into(),
            supersedes: None,
        }),
    )
}

#[tokio::test]
async fn summary_does_not_report_a_lost_source_body_as_burned() {
    let (_pki, member, space, thread, reference) = source(9601).await;
    for malformed in [false, true] {
        let damage = if malformed {
            DamagedBody::undecodable(&member, reference)
        } else {
            DamagedBody::missing(&member, reference)
        };
        storage(
            member
                .endpoint
                .summarize(space, thread, vec![reference], "summary".into())
                .await
                .unwrap_err(),
        );
        damage.lift();
    }
    member
        .endpoint
        .summarize(space, thread, vec![reference], "summary".into())
        .await
        .unwrap();
}

#[tokio::test]
async fn composed_lineage_does_not_report_a_lost_source_body_as_a_dependency_verdict() {
    let (_pki, member, space, thread, reference) = source(9602).await;
    let compose = || {
        let mut compose = text(space, thread);
        compose.derived_from.insert(reference);
        compose
    };
    let damage = DamagedBody::missing(&member, reference);
    storage(member.endpoint.send(compose()).await.unwrap_err());
    damage.lift();
    member.endpoint.send(compose()).await.unwrap();
}

#[tokio::test]
async fn composing_a_quote_does_not_report_a_lost_target_body_as_burned() {
    let (_pki, member, space, thread, reference) = source(9603).await;
    let compose = || {
        let mut compose = text(space, thread);
        let excerpt = rtk_proto::Excerpt::Text("retained source".into());
        compose.reply_to = Some(reference);
        compose.quote = Some(rtk_proto::Quote {
            excerpt_digest: rtk_retention::derivatives::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
        compose
    };
    let damage = DamagedBody::missing(&member, reference);
    storage(member.endpoint.send(compose()).await.unwrap_err());
    damage.lift();
    member.endpoint.send(compose()).await.unwrap();
}

#[tokio::test]
async fn fork_planning_does_not_report_a_lost_source_body_as_burned() {
    let (pki, member, _space, _thread, reference) = source(9604).await;
    let damage = DamagedBody::missing(&member, reference);
    storage(
        member
            .endpoint
            .fork_space(
                vec![reference],
                pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::space_management::CreationOptions {
                    name: "source fault fork".into(),
                    policy: None,
                    confidentiality: rtk_types::Confidentiality::Sealed,
                    discoverability: rtk_types::Discoverability::Private,
                    default_burn: None,
                    retention: None,
                    group: rtk_mls::GroupPolicy::default(),
                    witness_k: None,
                    kt_max_staleness: None,
                    verified_within: None,
                },
                false,
            )
            .await
            .unwrap_err(),
    );
    damage.lift();
    member.endpoint.message_trace(reference).await.unwrap();
}

#[tokio::test]
async fn a_kept_commit_reveal_round_with_a_lost_or_malformed_body_is_a_storage_fault() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 9605, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let round = rtk_types::RequestId::from_bytes([96; 16]);
    let id = member
        .endpoint
        .coordinate(
            space,
            rtk_delivery::CoordinationCommand::CreateRound {
                round,
                participants: [member.principal].into(),
                commit_deadline: pki.now().saturating_add(DurationMs::from_mins(5)),
                reveal_deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.close().await;
    let key = [space.as_bytes().as_slice(), round.as_bytes()].concat();
    for malformed in [false, true] {
        let damage = DamagedBody::of(&member, "coordination-round", key.clone(), |bytes| {
            assert!(!bytes.is_empty());
            malformed.then(|| vec![0xff, 0xff])
        });
        storage(
            member
                .endpoint
                .coordination(space, round)
                .await
                .unwrap_err(),
        );
        damage.lift();
    }
    assert!(matches!(
        member.endpoint.coordination(space, round).await.unwrap(),
        rtk_delivery::CoordinationView::Round { .. }
    ));
}

async fn workflow_evidence(kind: &'static str, seed: u64) {
    use rtk_crypto::KeyStore;
    use rtk_proto::{AttemptRecord, OutcomeRecord, ReconciliationRecord, Signed};
    use rtk_types::{EffectClass, Generation, RequestId, WakeLevel};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let capability = member
        .endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(30))
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let (id, request) = member
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space,
            thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(30)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.close().await;
    let effect = rtk_crypto::effect_id(&space, &request, b"");
    let attempt = rtk_types::AttemptId::from_bytes([97; 16]);
    let signer = member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let record = Signed::sign(
        AttemptRecord {
            attempt_id: attempt,
            effect_id: effect,
            request_id: request,
            claim_generation: Generation(1),
            effect_class: EffectClass::E1,
            executor: member.device,
            time: pki.now(),
            disclosure_ref: None,
            args_commitment: rtk_proto::ArgsCommitment([97; 32]),
        },
        &signer,
    )
    .unwrap();
    let outcome = Signed::sign(
        OutcomeRecord {
            attempt_id: attempt,
            effect_id: effect,
            request_id: request,
            claim_generation: Generation(1),
            executor: member.device,
            time: pki.now(),
            status: rtk_proto::OutcomeStatus::Done,
            details_seq: Some(rtk_types::Seq(1)),
            disclosure_state: None,
        },
        &signer,
    )
    .unwrap();
    let resolution = Signed::sign(
        ReconciliationRecord {
            attempt_id: attempt,
            effect_id: effect,
            request_id: request,
            resolution: rtk_proto::Resolution::ConfirmedDone,
            reconciler: member.device,
            time: pki.now(),
            ceremony: None,
            next_attempt_epoch: None,
        },
        &signer,
    )
    .unwrap();
    let attempt_key = [effect.as_bytes().as_slice(), attempt.as_bytes()].concat();
    let outcome_key = [space.as_bytes().as_slice(), attempt.as_bytes()].concat();
    let reconciliation_key = [
        space.as_bytes().as_slice(),
        request.as_bytes(),
        attempt.as_bytes(),
    ]
    .concat();
    let db = rusqlite::Connection::open(&member.db).unwrap();
    db.execute(
        "INSERT INTO sdk_records(kind,key,value) VALUES (?1,?2,?3)",
        rusqlite::params![
            "attempt-copy",
            attempt_key,
            rtk_codec::to_vec(&record).unwrap()
        ],
    )
    .unwrap();
    let (key, change): (Vec<u8>, fn(&mut Vec<u8>)) = if kind == "reconciliation" {
        db.execute(
            "INSERT INTO sdk_records(kind,key,value) VALUES (?1,?2,?3)",
            rusqlite::params![
                kind,
                reconciliation_key,
                rtk_codec::to_vec(&resolution).unwrap()
            ],
        )
        .unwrap();
        (
            reconciliation_key,
            damage::alter_signature::<ReconciliationRecord>,
        )
    } else {
        db.execute(
            "INSERT INTO sdk_records(kind,key,value) VALUES (?1,?2,?3)",
            rusqlite::params![
                "recovered-outcome",
                outcome_key,
                rtk_codec::to_vec(&outcome).unwrap()
            ],
        )
        .unwrap();
        if kind == "attempt-copy" {
            (attempt_key, damage::alter_signature::<AttemptRecord>)
        } else {
            (outcome_key, damage::alter_signature::<OutcomeRecord>)
        }
    };
    drop(db);
    let command = || rtk_delivery::CoordinationCommand::CreateWorkflow {
        workflow: RequestId::from_bytes([98; 16]),
        steps: vec![rtk_delivery::WorkflowStep {
            request,
            effect_class: EffectClass::E1,
            compensation: None,
            dependencies: Default::default(),
        }],
    };
    let damage = DamagedBody::record_changed(&member, kind, key, change);
    storage(
        member
            .endpoint
            .coordinate(space, command())
            .await
            .unwrap_err(),
    );
    damage.lift();
    member.endpoint.coordinate(space, command()).await.unwrap();
}

#[tokio::test]
async fn workflow_creation_checks_the_stored_attempt_signature() {
    workflow_evidence("attempt-copy", 9606).await;
}

#[tokio::test]
async fn workflow_creation_checks_the_stored_outcome_signature() {
    workflow_evidence("recovered-outcome", 9607).await;
}

#[tokio::test]
async fn workflow_creation_checks_the_stored_reconciliation_signature() {
    workflow_evidence("reconciliation", 9608).await;
}
