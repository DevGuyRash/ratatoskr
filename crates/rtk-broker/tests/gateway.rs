//! Normal-launcher L3 handlers, through a TLS/PoP session on each primary backend.
#![cfg(all(feature = "gateway-links", feature = "postgres"))]
mod common;
use common::*;
use rtk_broker::gateway::GatewayPost;
use rtk_links::{
    LinkLevel, LinkVerb, RetrievalMode,
    deposits::{self, DepositAccept, DepositHead, DepositPoll, DepositResult},
    dropbox::{Deposit, DepositAcceptance},
    gateway::{PostAnswer, PostRequest},
    machine::*,
};
use rtk_proto::{EvidenceEvent, Frame, LedgerId, Scope, Signed};
use rtk_store::{
    ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, SequencerLease,
};
use rtk_types::{DurationMs, Generation, LinkId, Outcome, Seq};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

/// A space whose owner may make web links. No role holds that right unless it is given (§13.8).
async fn publishing_space(client: &mut Client) -> rtk_types::SpaceId {
    let space = create_space(client).await;
    let mut policy = rtk_broker::SpacePolicy::new_private(client.id.principal);
    policy.generation = Generation(2);
    let right = rtk_policy::Right::new("link:create:L3").unwrap();
    policy.roles.get_mut("owner").unwrap().insert(right);
    let change = rtk_broker::wire::PolicyChange { space, policy };
    assert!(!client.call(&change).await.is::<rtk_proto::Refused>());
    space
}

async fn seed<P, J>(
    primary: P,
    authority: J,
    evidence: J,
    space: rtk_types::SpaceId,
    id: &Identity,
    broker: &TestBroker,
    verb: LinkVerb,
) -> (Declaration, Signed<rtk_links::wire::CreateRequest>)
where
    P: PrimaryStore + JournalApplier,
    J: JournalStore,
{
    let now = common::now();
    let spec = CreateSpec {
        id: LinkId::from_bytes(random16()),
        creator: id.principal,
        device: id.device,
        space,
        ledger: LedgerId::from_bytes(random16()),
        level: LinkLevel::L3,
        verb,
        mode: Some(RetrievalMode::Repeatable),
        expiry: Some(now.saturating_add(DurationMs::from_mins(5))),
        uses: None,
        sources: Vec::new(),
        gateway: Some(NamedGateway {
            principal: id.principal,
            origin: "https://gateway.example".into(),
            declaration: rtk_policy::GatewayDeclaration {
                operator: Some("test operator".into()),
                infrastructure: Some("test infrastructure".into()),
                host_independent: false,
            },
        }),
        shortener: None,
        approve_on_redeem: false,
        join_target: None,
        guest_threads: BTreeSet::new(),
        enrollment_org: None,
        receiver: (verb == LinkVerb::Post).then(|| DropReceiver {
            principal: id.principal,
            age_recipient: rtk_crypto::classic_age_identity().to_public().to_string(),
            secret: false,
        }),
        reader: rtk_types::ReachClass::R1,
        admission_key: None,
    };
    let rights = ["link:create:L3", "declassify"]
        .into_iter()
        .map(|r| rtk_policy::Right::new(r).unwrap())
        .collect();
    let draft = resolve(
        spec,
        &CreationAuthority {
            rights,
            level_enabled: true,
            creator_active: true,
            creator_revocation_ids: vec![vec![1]],
            source_label: rtk_types::ConfidentialityLabel::Sealed,
            ceiling_at: None,
            locked: false,
            gateway_accepted: true,
            approved_scope: None,
            confirmed_scope: None,
        },
        now,
        &rtk_policy::OperationRegistry::core(),
        &Default::default(),
    )
    .unwrap();
    let confirmation = draft.declaration().confirmation_scope().unwrap();
    let scope = draft.declaration().scope.digest().unwrap();
    let plan = draft.authorize(Some(confirmation), Some(scope)).unwrap();
    let declaration = plan.declaration().clone();
    let key = rtk_crypto::EffectKey::generate(&mut rtk_crypto::OsRng);
    let attempt = rtk_proto::AttemptRecord {
        attempt_id: rtk_types::AttemptId::from_bytes(random16()),
        effect_id: rtk_types::EffectId::from_bytes([4; 32]),
        request_id: rtk_types::RequestId::from_bytes(random16()),
        claim_generation: Generation(1),
        effect_class: rtk_types::EffectClass::E1,
        executor: id.device,
        time: now,
        disclosure_ref: None,
        args_commitment: rtk_proto::ArgsCommitment([0; 32]),
    };
    let event = plan.disclosure_event(attempt, &key, &id.key).unwrap();
    let journal_event = EvidenceEvent::Attempt(Box::new(event.clone()));
    let scope = Scope::Space(space);
    evidence
        .advance_generation(scope, Generation(1), broker.id)
        .await
        .unwrap();
    let head = evidence.head(scope).await.unwrap();
    evidence
        .append_cas(
            scope,
            head.position + 1,
            SequencerLease::new(Generation(1), broker.id),
            head.hash,
            journal_event.dedup_key().unwrap(),
            journal_event.to_body().unwrap(),
        )
        .await
        .unwrap();
    let mut evidence_head = evidence.head(scope).await.unwrap();
    for index in 0..130u8 {
        let event = EvidenceEvent::ApprovalConsumption(rtk_proto::ApprovalConsumption {
            approval: rtk_proto::ApprovalDigest([index; 32]),
            request_id: rtk_types::RequestId::from_bytes([index; 16]),
            consumer: id.device,
            time: now,
        });
        let outcome = evidence
            .append_cas(
                scope,
                evidence_head.position + 1,
                SequencerLease::new(Generation(1), broker.id),
                evidence_head.hash,
                event.dedup_key().unwrap(),
                event.to_body().unwrap(),
            )
            .await
            .unwrap();
        evidence_head = match outcome {
            rtk_store::AppendOutcome::Committed(head) => head,
            rtk_store::AppendOutcome::Deduplicated(entry) => entry.head(),
        };
    }
    let mut ledger = rtk_labels::DisclosureLedger::new(space);
    ledger
        .replay_for_exported_object(
            event.clone(),
            rtk_labels::ledger::ExportedObjectId::Link(plan.declaration().link),
            Seq(head.position + 1),
            &mut rtk_labels::LabelHistory::new(),
        )
        .unwrap();
    let credential = GatewayCredential::generate(&mut rtk_crypto::OsRng);
    let row = NewLink::new(
        plan.activate(&ledger, &key, now).unwrap(),
        None,
        Some(credential.verifier()),
    )
    .unwrap();
    let request = row.into_request(vec![1, 2, 3], event, &id.key).unwrap();
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, None)
        .await
        .unwrap();
    for index in 0..4098u64 {
        let mut request = [0; 16];
        request[..8].copy_from_slice(&index.to_be_bytes());
        tx.put_claim(rtk_store::SeqClaim {
            request: rtk_types::RequestId::from_bytes(request),
            generation: Generation(1),
            executor: id.device,
            executor_key: id.key.verifying_key(),
            effect_class: rtk_types::EffectClass::E1,
            claimable_at: now,
            closed_at: (index < 4097).then_some(now),
        })
        .await
        .unwrap();
    }
    // Foreign claims at the same or a higher generation cannot authenticate local work.
    // Preserve the closed history while adding both live foreign-executor cases.
    let foreign = rtk_types::DeviceId::from_bytes([89; 16]);
    for (index, generation) in [(4098u64, Generation(1)), (4099u64, Generation(2))] {
        let mut request = [0; 16];
        request[..8].copy_from_slice(&index.to_be_bytes());
        tx.put_claim(rtk_store::SeqClaim {
            request: rtk_types::RequestId::from_bytes(request),
            generation,
            executor: foreign,
            executor_key: id.key.verifying_key(),
            effect_class: rtk_types::EffectClass::E1,
            claimable_at: now,
            closed_at: None,
        })
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let _ = authority;
    (declaration, request)
}
async fn scenario(env: Env) {
    let broker = env.start(Start::default()).await;
    let identity = env.org.identity();
    let mut client = Client::connect_offering(
        broker.addr,
        &env.ca,
        &identity,
        &["link.l3".parse().unwrap()],
    )
    .await;
    let space = publishing_space(&mut client).await;
    let stores = Stores::main(&env);
    let (declaration, creation) = match env.backend {
        Backend::Sqlite => {
            seed(
                rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap(),
                rtk_store::SqliteJournalStore::open(env.path(&stores.authority)).unwrap(),
                rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap(),
                space,
                &identity,
                &broker,
                LinkVerb::View,
            )
            .await
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let primary =
                rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 8))
                    .await
                    .unwrap();
            let authority = rtk_store_pg::PostgresJournalStore::from_pool(
                pg.pool(&stores.authority, 8),
                &primary,
            )
            .await
            .unwrap();
            let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                pg.pool(&stores.evidence, 8),
                &primary,
            )
            .await
            .unwrap();
            seed(
                primary,
                authority,
                evidence,
                space,
                &identity,
                &broker,
                LinkVerb::View,
            )
            .await
        }
    };
    let frame = client.corr_frame(Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::CREATE.into(),
        corr: 0,
        body: rtk_codec::to_vec(&creation).unwrap(),
    });
    let created = client.call_frame(frame).await;
    assert!(
        !created.is::<rtk_proto::Refused>(),
        "{:?}",
        created.open::<rtk_proto::Refused>()
    );
    assert_eq!(
        rtk_codec::from_slice::<LinkId>(&created.body).unwrap(),
        declaration.link
    );
    let state = rtk_broker::gateway::DeviceState {
        device: identity.device,
        generation: 7,
        epochs: vec![(space, 0)],
    };
    let state = Signed::sign(state, &identity.key).unwrap();
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.register".into(),
        corr: 0,
        body: rtk_codec::to_vec(&state).unwrap(),
    });
    let ack = client.call_frame(frame).await;
    assert!(!ack.is::<rtk_proto::Refused>());
    let stale = Signed::sign(
        rtk_broker::gateway::DeviceState {
            device: identity.device,
            generation: 6,
            epochs: vec![(space, 0)],
        },
        &identity.key,
    )
    .unwrap();
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.register".into(),
        corr: 0,
        body: rtk_codec::to_vec(&stale).unwrap(),
    });
    assert!(!client.call_frame(frame).await.is::<rtk_proto::Refused>());
    let query = Signed::sign(
        rtk_broker::gateway::StartupQuery {
            nonce: [17; 32],
            local: state,
        },
        &identity.key,
    )
    .unwrap();
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.startup".into(),
        corr: 0,
        body: rtk_codec::to_vec(&query).unwrap(),
    });
    let answer = client.call_frame(frame).await;
    let evidence: Signed<rtk_broker::gateway::StartupEvidence> =
        rtk_codec::from_slice(&answer.body).unwrap();
    assert_eq!(evidence.verify(&broker.key).unwrap().generation, 7);
    assert_eq!(evidence.statement.nonce, [17; 32]);
    let query = Signed::sign(
        rtk_broker::gateway::SyncRequest {
            space,
            nonce: [18; 32],
            after: 0,
        },
        &identity.key,
    )
    .unwrap();
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.evidence".into(),
        corr: 0,
        body: rtk_codec::to_vec(&query).unwrap(),
    });
    let answer = client.call_frame(frame).await;
    let evidence: rtk_broker::gateway::EvidencePage = rtk_codec::from_slice(&answer.body).unwrap();
    assert_eq!(evidence.head.verify(&broker.key).unwrap().nonce, [18; 32]);
    assert!(evidence.head.statement.claims.is_empty());
    assert_eq!(evidence.entries.len(), 128);
    assert_eq!(evidence.entries.last().unwrap().position(), 128);
    assert!(
        rtk_broker::gateway::evidence_event(&evidence.entries[0])
            .unwrap()
            .is_some()
    );
    let query = Signed::sign(
        rtk_broker::gateway::SyncRequest {
            space,
            nonce: [19; 32],
            after: 128,
        },
        &identity.key,
    )
    .unwrap();
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.evidence".into(),
        corr: 0,
        body: rtk_codec::to_vec(&query).unwrap(),
    });
    let answer = client.call_frame(frame).await;
    let evidence: rtk_broker::gateway::EvidencePage = rtk_codec::from_slice(&answer.body).unwrap();
    assert_eq!(evidence.head.verify(&broker.key).unwrap().nonce, [19; 32]);
    let mut request = [0; 16];
    request[..8].copy_from_slice(&4097u64.to_be_bytes());
    assert_eq!(
        evidence.head.statement.claims,
        [(rtk_types::RequestId::from_bytes(request), Generation(1))].into()
    );
    assert_eq!(evidence.entries.len(), 3);
    assert_eq!(evidence.entries.first().unwrap().position(), 129);
    assert!(
        rtk_broker::gateway::evidence_event(&evidence.entries[0])
            .unwrap()
            .is_some()
    );
    let lookup = Signed::sign(
        rtk_broker::gateway::LinkLookup {
            space,
            link: declaration.link,
        },
        &identity.key,
    )
    .unwrap();
    let frame = client.corr_frame(Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::INSPECT.into(),
        corr: 0,
        body: rtk_codec::to_vec(&lookup).unwrap(),
    });
    let answer = client.call_frame(frame).await;
    let current: rtk_links::machine::LinkRecord = rtk_codec::from_slice(&answer.body).unwrap();
    assert_eq!(current.declaration(), &declaration);

    // POST is a distinct gateway handler path. This package posts to a view link, so the broker
    // must reject it after authenticating the outer device signature; the lower link service owns
    // the detailed deposit refusal.
    let deposit = Deposit {
        link: declaration.link,
        receiver: identity.principal,
        depositor: None,
        secret: false,
        ciphertext: Vec::new(),
    };
    let claim = Signed::sign(
        PostRequest {
            request: rtk_types::RequestId::from_bytes(random16()),
            link: declaration.link,
            space,
            deposit_digest: [0; 32],
            expiry: declaration.expiry,
            ip: rtk_links::machine::IpClass::Public,
        },
        &identity.key,
    )
    .unwrap();
    let package = GatewayPost { claim, deposit };
    let frame = client.corr_frame(Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::POST.into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(package, &identity.key).unwrap()).unwrap(),
    });
    assert_eq!(
        client
            .call_frame(frame)
            .await
            .open::<rtk_proto::Refused>()
            .unwrap()
            .outcome,
        Outcome::NotFound
    );

    let outsider = env.org.identity();
    let mut outsider_client = Client::connect_offering(
        broker.addr,
        &env.ca,
        &outsider,
        &["link.l3".parse().unwrap()],
    )
    .await;
    let lookup = Signed::sign(
        rtk_broker::gateway::LinkLookup {
            space,
            link: declaration.link,
        },
        &outsider.key,
    )
    .unwrap();
    let frame = outsider_client.corr_frame(Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::INSPECT.into(),
        corr: 0,
        body: rtk_codec::to_vec(&lookup).unwrap(),
    });
    assert_eq!(
        outsider_client
            .call_frame(frame)
            .await
            .open::<rtk_proto::Refused>()
            .unwrap()
            .outcome,
        Outcome::NotFound
    );
    let outsider_evidence = Signed::sign(
        rtk_broker::gateway::SyncRequest {
            space,
            nonce: [33; 32],
            after: 0,
        },
        &outsider.key,
    )
    .unwrap();
    let frame = outsider_client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.evidence".into(),
        corr: 0,
        body: rtk_codec::to_vec(&outsider_evidence).unwrap(),
    });
    assert_eq!(
        outsider_client
            .call_frame(frame)
            .await
            .open::<rtk_proto::Refused>()
            .unwrap()
            .outcome,
        Outcome::NotFound
    );
    // A member with read authority still cannot inspect another gateway's declaration or
    // create a link in another creator's name.
    add_members(&mut client, space, 0, &[&outsider]).await;
    for (op, body) in [
        (
            rtk_broker::gateway::INSPECT,
            rtk_codec::to_vec(&lookup).unwrap(),
        ),
        (
            rtk_broker::gateway::CREATE,
            rtk_codec::to_vec(&creation).unwrap(),
        ),
    ] {
        let frame = outsider_client.corr_frame(Frame {
            cap: "link.l3".parse().unwrap(),
            op: op.into(),
            corr: 0,
            body,
        });
        assert_eq!(
            outsider_client
                .call_frame(frame)
                .await
                .open::<rtk_proto::Refused>()
                .unwrap()
                .outcome,
            Outcome::NotFound,
            "{op}"
        );
    }
    outsider_client.close().await;
    let request = rtk_links::gateway::ReadRequest {
        link: declaration.link,
        space,
        scope_digest: declaration.scope.digest().unwrap(),
        ledger: LedgerId::from_bytes(random16()),
        expiry: declaration.expiry,
        method: rtk_links::serving::Method::Get,
        ip: IpClass::Public,
    };
    let signed = Signed::sign(request.clone(), &identity.key).unwrap();
    let frame = client.corr_frame(Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::READ.into(),
        corr: 0,
        body: rtk_codec::to_vec(&signed).unwrap(),
    });
    let answer = client.call_frame(frame.clone()).await;
    assert!(
        !answer.is::<rtk_proto::Refused>(),
        "{:?}",
        answer.open::<rtk_proto::Refused>()
    );
    let permit: Signed<rtk_links::gateway::ReadPermit> =
        rtk_codec::from_slice(&answer.body).unwrap();
    assert_eq!(permit.verify(&broker.key).unwrap().request, request);
    let replay = client.corr_frame(frame);
    assert_eq!(
        client
            .call_frame(replay)
            .await
            .open::<rtk_proto::Refused>()
            .unwrap()
            .outcome,
        Outcome::NotFound
    );
    broker
        .running
        .authority()
        .end_link(space, declaration.link, rtk_proto::LinkEnd::Revoked)
        .await
        .unwrap();
    let signed = Signed::sign(
        rtk_links::gateway::ReadRequest {
            ledger: LedgerId::from_bytes(random16()),
            ..request
        },
        &identity.key,
    )
    .unwrap();
    let frame = client.corr_frame(Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::READ.into(),
        corr: 0,
        body: rtk_codec::to_vec(&signed).unwrap(),
    });
    assert_eq!(
        client
            .call_frame(frame)
            .await
            .open::<rtk_proto::Refused>()
            .unwrap()
            .outcome,
        Outcome::NotFound
    );
    drop(client);
    broker.stop().await;
}
async fn post_scenario(env: Env) {
    let broker = env.start(Start::default()).await;
    let identity = env.org.identity();
    let mut client = Client::connect_offering(
        broker.addr,
        &env.ca,
        &identity,
        &["link.l3".parse().unwrap()],
    )
    .await;
    let space = publishing_space(&mut client).await;
    let stores = Stores::main(&env);
    let (declaration, creation) = match env.backend {
        Backend::Sqlite => {
            seed(
                rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap(),
                rtk_store::SqliteJournalStore::open(env.path(&stores.authority)).unwrap(),
                rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap(),
                space,
                &identity,
                &broker,
                LinkVerb::Post,
            )
            .await
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let primary =
                rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 8))
                    .await
                    .unwrap();
            let authority = rtk_store_pg::PostgresJournalStore::from_pool(
                pg.pool(&stores.authority, 8),
                &primary,
            )
            .await
            .unwrap();
            let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                pg.pool(&stores.evidence, 8),
                &primary,
            )
            .await
            .unwrap();
            seed(
                primary,
                authority,
                evidence,
                space,
                &identity,
                &broker,
                LinkVerb::Post,
            )
            .await
        }
    };
    let frame = client.corr_frame(Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::CREATE.into(),
        corr: 0,
        body: rtk_codec::to_vec(&creation).unwrap(),
    });
    assert_eq!(
        rtk_codec::from_slice::<LinkId>(&client.call_frame(frame).await.body).unwrap(),
        declaration.link
    );
    let deposit = Deposit::seal_external(&declaration, b"external drop-box input").unwrap();
    let request = PostRequest {
        request: rtk_types::RequestId::from_bytes(random16()),
        link: declaration.link,
        space,
        deposit_digest: deposit.digest().unwrap(),
        expiry: declaration.expiry,
        ip: IpClass::Public,
    };
    let accepted = Signed::sign(
        DepositAcceptance::of(&deposit, &identity.certificate.statement).unwrap(),
        &identity.key,
    )
    .unwrap();
    let package = Signed::sign(
        GatewayPost {
            claim: Signed::sign(request.clone(), &identity.key).unwrap(),
            deposit,
        },
        &identity.key,
    )
    .unwrap();
    let frame = client.corr_frame(Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::POST.into(),
        corr: 0,
        body: rtk_codec::to_vec(&package).unwrap(),
    });
    // The gateway is answered while the post still waits, so its session goes on.
    let post = |answer: &Frame| rtk_codec::from_slice::<PostAnswer>(&answer.body).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), client.call_frame(frame.clone()))
        .await
        .expect("a post that waits holds up nothing");
    assert_eq!(post(&reply), PostAnswer::Waiting);
    let claim = Signed::sign(request.clone(), &identity.key).unwrap();
    let standing = Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::STANDING.into(),
        corr: 0,
        body: rtk_codec::to_vec(&claim).unwrap(),
    };
    let ask = client.corr_frame(standing.clone());
    assert_eq!(post(&client.call_frame(ask).await), PostAnswer::Waiting);
    // The receiver takes the deposit like any other in the queue. Here it is the gateway's own
    // device, which has one session.
    {
        let op = |op: &str, body: Vec<u8>| Frame {
            cap: "link.l3".parse().unwrap(),
            op: op.into(),
            corr: 0,
            body,
        };
        let head = loop {
            let poll = Signed::sign(DepositPoll { space }, &identity.key).unwrap();
            let frame = client.corr_frame(op(deposits::POLL, rtk_codec::to_vec(&poll).unwrap()));
            let answer = client.call_frame(frame).await;
            let heads: Vec<DepositHead> = rtk_codec::from_slice(&answer.body).unwrap();
            if let Some(head) = heads.first() {
                break *head;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(head.link, declaration.link);
        let accept = DepositAccept {
            space,
            link: head.link,
            task: head.id,
            acceptance: accepted,
        };
        let accept = Signed::sign(accept, &identity.key).unwrap();
        let frame = client.corr_frame(op(deposits::ACCEPT, rtk_codec::to_vec(&accept).unwrap()));
        let answer = client.call_frame(frame).await;
        let result: DepositResult = rtk_codec::from_slice(&answer.body).unwrap();
        assert!(matches!(
            result,
            DepositResult::Redeemed { redemption: 1, .. }
        ));
    }
    let ask = client.corr_frame(standing);
    let PostAnswer::Redeemed(permit) = post(&client.call_frame(ask).await) else {
        panic!("the receiver took it")
    };
    assert_eq!(permit.verify(&broker.key).unwrap().request, request);
    // The same request again is the redemption it already had.
    let replay = client.corr_frame(frame);
    let PostAnswer::Redeemed(again) = post(&client.call_frame(replay).await) else {
        panic!("a repeated post is the same deposit")
    };
    assert_eq!(again.verify(&broker.key).unwrap().redemption, 1);
    // A post that this gateway never made stands nowhere.
    let other = PostRequest {
        request: rtk_types::RequestId::from_bytes(random16()),
        ..request
    };
    let other = Signed::sign(other, &identity.key).unwrap();
    let ask = client.corr_frame(Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::STANDING.into(),
        corr: 0,
        body: rtk_codec::to_vec(&other).unwrap(),
    });
    assert_eq!(post(&client.call_frame(ask).await), PostAnswer::Gone);

    // A live member and declared gateway loses both read and evidence access when read is
    // removed from its current role, even though its device/session remains valid.
    let mut policy = rtk_broker::SpacePolicy::new_private(identity.principal);
    policy.generation = Generation(3);
    policy
        .roles
        .get_mut("owner")
        .unwrap()
        .remove(&rtk_policy::Right::new("read").unwrap());
    let changed = client
        .call(&rtk_broker::wire::PolicyChange { space, policy })
        .await;
    assert!(
        !changed.is::<rtk_proto::Refused>(),
        "{:?}",
        changed.open::<rtk_proto::Refused>()
    );
    let query = Signed::sign(
        rtk_broker::gateway::SyncRequest {
            space,
            nonce: [35; 32],
            after: 0,
        },
        &identity.key,
    )
    .unwrap();
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.evidence".into(),
        corr: 0,
        body: rtk_codec::to_vec(&query).unwrap(),
    });
    assert_eq!(
        client
            .call_frame(frame)
            .await
            .open::<rtk_proto::Refused>()
            .unwrap()
            .outcome,
        Outcome::NotFound
    );
    let lookup = Signed::sign(
        rtk_broker::gateway::LinkLookup {
            space,
            link: declaration.link,
        },
        &identity.key,
    )
    .unwrap();
    let frame = client.corr_frame(Frame {
        cap: "link.l3".parse().unwrap(),
        op: rtk_broker::gateway::INSPECT.into(),
        corr: 0,
        body: rtk_codec::to_vec(&lookup).unwrap(),
    });
    assert_eq!(
        client
            .call_frame(frame)
            .await
            .open::<rtk_proto::Refused>()
            .unwrap()
            .outcome,
        Outcome::NotFound
    );
    client.close().await;
    broker.stop().await;
}
/// A receiver that asks for nothing any more, and a broker that restarted since the deposit was
/// posted: what lapsed goes all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_broker_deletes_what_lapsed_unasked() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let identity = env.org.identity();
    let l3 = ["link.l3".parse().unwrap()];
    let mut client = Client::connect_offering(broker.addr, &env.ca, &identity, &l3).await;
    let space = publishing_space(&mut client).await;
    let stores = Stores::main(&env);
    let primary = rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap();
    let (declaration, creation) = seed(
        primary.clone(),
        rtk_store::SqliteJournalStore::open(env.path(&stores.authority)).unwrap(),
        rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap(),
        space,
        &identity,
        &broker,
        LinkVerb::Post,
    )
    .await;
    let op = |op: &str, body: Vec<u8>| Frame {
        cap: "link.l3".parse().unwrap(),
        op: op.into(),
        corr: 0,
        body,
    };
    let creation = rtk_codec::to_vec(&creation).unwrap();
    let frame = client.corr_frame(op(rtk_broker::gateway::CREATE, creation));
    client.call_frame(frame).await;
    let deposit = Deposit::seal_external(&declaration, b"nobody comes for it").unwrap();
    let claim = PostRequest {
        request: rtk_types::RequestId::from_bytes(random16()),
        link: declaration.link,
        space,
        deposit_digest: deposit.digest().unwrap(),
        expiry: declaration.expiry,
        ip: IpClass::Public,
    };
    let claim = Signed::sign(claim, &identity.key).unwrap();
    let package = Signed::sign(GatewayPost { claim, deposit }, &identity.key).unwrap();
    let package = rtk_codec::to_vec(&package).unwrap();
    let frame = client.corr_frame(op(rtk_broker::gateway::POST, package));
    let answer = client.call_frame(frame).await;
    let answer: PostAnswer = rtk_codec::from_slice(&answer.body).unwrap();
    assert_eq!(answer, PostAnswer::Waiting);
    let waits = async || {
        rtk_links::queue::first_lapse(&primary, space)
            .await
            .unwrap()
            .is_some()
    };
    assert!(waits().await);
    drop(client);
    broker.stop().await;

    let later = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_mins(1));
    let broker = env
        .start(Start {
            clock: Some(Arc::new(rtk_env::ManualClock::new(later))),
            ..Start::default()
        })
        .await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while waits().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the lapsed deposit is deleted");
    broker.stop().await;
}

on_both! { l3_normal_handlers => scenario; l3_gateway_post => post_scenario; }
