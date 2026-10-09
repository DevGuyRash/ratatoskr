//! The serial commit points (§15.1 rule 64): preparation runs in parallel, but every decision at
//! a commit point is made once, in one order. Eight or more contenders meet at each point the
//! broker holds (sequencing within a space, MLS commit ordering, claim grants, role and grant
//! changes, consent changes and other appends to one scope's authority journal,
//! burn-versus-delivery decisions, and appends to one request's execution-evidence journal),
//! and each point yields one serial winner with no decision lost or doubled. On SQLite and on
//! PostgreSQL over real TLS 1.3.

mod common;

use common::*;
use rtk_broker::SpacePolicy;
use rtk_broker::wire::{AuthorityAck, BurnSubmit, ConsentFilterSubmit, PolicyChange, RevokeSubmit};
use rtk_proto::{
    AttemptAck, BurnRequest, ConsentManifest, Frame, RevocationId, RevocationTarget, Scope,
    SendAccepted, StateChange,
};
use rtk_types::{EffectClass, Generation, MessageRef, Outcome, Timestamp};

on_both! {
    each_commit_point_yields_one_serial_winner => serial_commit_points;
}

/// How many contenders meet at each point.
const CONTENDERS: usize = 8;

/// Split replies into the accepted (`T`) and the refusals.
fn split<T: rtk_proto::FrameBody>(replies: &[Frame]) -> (Vec<T>, Vec<Outcome>) {
    let mut accepted = Vec::new();
    let mut refusals = Vec::new();
    for reply in replies {
        match open_or_refusal::<T>(reply) {
            Ok(body) => accepted.push(body),
            Err(outcome) => refusals.push(outcome),
        }
    }
    (accepted, refusals)
}

async fn scope_entries(env: &Env, db: Db, scope: &Scope) -> Vec<i64> {
    let scope = SqlParam::Bytes(rtk_codec::to_vec(scope).unwrap());
    let mut positions: Vec<i64> = env
        .query_pairs(
            db,
            "SELECT position, position FROM journal_entries WHERE scope = $1",
            &[scope],
        )
        .await
        .into_iter()
        .map(|(position, _)| position)
        .collect();
    positions.sort_unstable();
    positions
}

async fn serial_commit_points(env: Env) {
    let broker = env.start(Start::default()).await;
    // The owner's principal on eight devices; eight workers, each its own principal.
    let owner_ids: Vec<Identity> = {
        let first = env.org.identity();
        let mut ids = vec![first.clone()];
        ids.extend((1..CONTENDERS).map(|_| env.org.device_of(first.principal)));
        ids
    };
    let worker_ids: Vec<Identity> = (0..CONTENDERS).map(|_| env.org.identity()).collect();
    let mut owners = Vec::new();
    for id in &owner_ids {
        owners.push(Client::connect(broker.addr, &env.ca, id).await);
    }
    let mut workers = Vec::new();
    for id in &worker_ids {
        workers.push(Client::connect(broker.addr, &env.ca, id).await);
    }
    let space = create_space(&mut owners[0]).await;
    let members: Vec<&Identity> = owner_ids[1..].iter().chain(&worker_ids).collect();
    add_members(&mut owners[0], space, 0, &members).await;

    // 1. Sequencing within a space: every client sends at once; one gap-free order.
    let sends = owners
        .iter_mut()
        .chain(workers.iter_mut())
        .map(|client| async move {
            let mut seqs = Vec::new();
            for i in 0..4 {
                let accepted = send_text(client, space, 1, format!("m{i}").as_bytes()).await;
                seqs.push(accepted.annotation.statement.seq.0);
            }
            seqs
        });
    let mut seqs: Vec<u64> = futures::future::join_all(sends)
        .await
        .into_iter()
        .flatten()
        .collect();
    seqs.sort_unstable();
    let first = seqs[0];
    assert_eq!(
        seqs,
        (first..first + seqs.len() as u64).collect::<Vec<_>>(),
        "every send sequenced once, without gaps"
    );

    // 2. MLS commit ordering: eight path updates framed in the same epoch; one ends it.
    let commits = workers
        .iter_mut()
        .zip(&worker_ids)
        .map(|(client, id)| async move {
            client
                .call(&commit(id, space, 1, Generation(1), &[], &[]))
                .await
        });
    let replies = futures::future::join_all(commits).await;
    let (accepted, refusals) = split::<SendAccepted>(&replies);
    assert_eq!(accepted.len(), 1, "one commit per epoch");
    assert!(
        refusals
            .iter()
            .all(|outcome| *outcome == Outcome::EpochStale)
    );
    let epoch = 2;

    // 3. Claim grants: eight workers claim one request at the same generation.
    let request = Spec::request(EffectClass::E3);
    let root = message(&owner_ids[0], space, epoch, &request, b"work");
    open_or_refusal::<SendAccepted>(&owners[0].call(&root).await).unwrap();
    let claims = workers.iter_mut().zip(&worker_ids).map(|(client, id)| {
        let claim = Spec::claim(request.request, StateChange::Claim, Generation(1));
        async move {
            client
                .call(&message(id, space, epoch, &claim, b"mine"))
                .await
        }
    });
    let replies = futures::future::join_all(claims).await;
    let (accepted, refusals) = split::<SendAccepted>(&replies);
    assert_eq!(accepted.len(), 1, "one claim generation is valid");
    assert!(refusals.iter().all(|outcome| *outcome == Outcome::Fenced));
    let holder = replies
        .iter()
        .position(|reply| reply.open::<SendAccepted>().is_ok())
        .unwrap();

    // 4. Appends to one request's execution-evidence journal: the holder sends four retries of
    // one attempt and four distinct attempts at once, over HTTPS (one session, concurrent
    // requests). The retries land once; positions are gap-free.
    let holder_id = worker_ids[holder].clone();
    workers.remove(holder).close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&holder_id).await.unwrap();
    let retried = attempt(
        &holder_id,
        space,
        request.request,
        Generation(1),
        EffectClass::E3,
    );
    let mut appends = vec![retried; 4];
    appends.extend((0..4).map(|_| {
        attempt(
            &holder_id,
            space,
            request.request,
            Generation(1),
            EffectClass::E3,
        )
    }));
    let appends = appends.into_iter().enumerate().map(|(corr, append)| {
        let https = &https;
        async move {
            let frame = Frame::wrap(corr as u64 + 1, &append).unwrap();
            https.frames(vec![frame]).await.remove(0)
        }
    });
    let replies = futures::future::join_all(appends).await;
    let (acks, refusals) = split::<AttemptAck>(&replies);
    assert!(refusals.is_empty(), "{refusals:?}");
    let retry_acks: Vec<&AttemptAck> = acks[..4].iter().collect();
    assert_eq!(
        retry_acks.iter().filter(|ack| !ack.deduplicated).count(),
        1,
        "a retried attempt is appended once"
    );
    assert!(
        retry_acks
            .iter()
            .all(|ack| ack.position == retry_acks[0].position)
    );
    let mut positions: Vec<u64> = acks
        .iter()
        .filter(|ack| !ack.deduplicated)
        .map(|ack| ack.position)
        .collect();
    positions.sort_unstable();
    assert_eq!(positions, (1..=5).collect::<Vec<_>>());
    assert_eq!(
        env.query_count(Db::Evidence, "SELECT count(*) FROM journal_entries", &[])
            .await,
        5
    );

    // 5. Burn versus delivery: eight devices holding `burn` burn one message at once; one burn
    // decides it, and every requester gets that burn's result.
    let target = send_text(&mut workers[0], space, epoch, b"to burn").await;
    let space_scope = Scope::Space(space);
    let before = scope_entries(&env, Db::Authority, &space_scope).await;
    let burns = owners.iter_mut().zip(&owner_ids).map(|(client, id)| {
        let burn = BurnSubmit {
            request: rtk_proto::Signed::sign(
                BurnRequest {
                    target: MessageRef {
                        space,
                        seq: target.annotation.statement.seq,
                        header_digest: target.annotation.statement.header_digest,
                    },
                    requester: id.device,
                    requested_at: now(),
                },
                &id.key,
            )
            .unwrap(),
        };
        async move { client.call(&burn).await }
    });
    let replies = futures::future::join_all(burns).await;
    let (acks, refusals) = split::<AuthorityAck>(&replies);
    assert!(refusals.is_empty(), "{refusals:?}");
    assert_eq!(
        acks.iter().filter(|ack| !ack.deduplicated).count(),
        1,
        "one burn"
    );
    assert!(acks.iter().all(|ack| ack.position == acks[0].position));
    let after = scope_entries(&env, Db::Authority, &space_scope).await;
    assert_eq!(after.len(), before.len() + 1, "one burn entry");

    // 6. Appends to one scope's authority journal: the owner's eight devices each revoke a
    // different spare device of the owner at once; every revocation is appended once, in one
    // gap-free order.
    let spares: Vec<Identity> = (0..CONTENDERS)
        .map(|_| env.org.device_of(owner_ids[0].principal))
        .collect();
    let revocations = owners.iter_mut().zip(&spares).map(|(client, spare)| {
        let revoke = RevokeSubmit {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Device {
                principal: spare.principal,
                device: spare.device,
            },
            compromised_since: None,
            requested_at: now(),
        };
        async move { client.call(&revoke).await }
    });
    let replies = futures::future::join_all(revocations).await;
    let (acks, refusals) = split::<AuthorityAck>(&replies);
    assert!(refusals.is_empty(), "{refusals:?}");
    let mut positions: Vec<u64> = acks.iter().map(|ack| ack.position).collect();
    positions.sort_unstable();
    assert_eq!(positions, (1..=CONTENDERS as u64).collect::<Vec<_>>());
    let principal_scope = Scope::Principal(owner_ids[0].principal);
    assert_eq!(
        scope_entries(&env, Db::Authority, &principal_scope).await,
        (1..=CONTENDERS as i64).collect::<Vec<_>>()
    );

    // 7. Consent changes: the same eight devices publish eight different filters as version 1
    // at once; one is version 1, the rest are stale.
    let filters = owners.iter_mut().enumerate().map(|(i, client)| {
        let submit = ConsentFilterSubmit {
            version: 1,
            projection: consent_filter(
                &owner_ids[i],
                broker.id,
                ConsentManifest {
                    principal: owner_ids[0].principal,
                    version: 1,
                    base_version: None,
                    rules: Vec::new(),
                    issued_at: Timestamp::from_millis(now().as_millis() + i as u64),
                },
            ),
        };
        async move { client.call(&submit).await }
    });
    let replies = futures::future::join_all(filters).await;
    let (acks, refusals) = split::<AuthorityAck>(&replies);
    assert_eq!(acks.len(), 1, "one version 1");
    assert_eq!(acks[0].position, CONTENDERS as u64 + 1);
    assert!(
        refusals
            .iter()
            .all(|outcome| *outcome == Outcome::PolicyInputStale)
    );

    // 8. Role and grant changes: the owner's devices each propose generation 2 at once; one
    // becomes generation 2, the rest are stale, and the space's authority journal holds it once.
    let before = scope_entries(&env, Db::Authority, &space_scope).await;
    let changes = owners.iter_mut().enumerate().map(|(i, client)| {
        let mut policy = SpacePolicy::new_private(owner_ids[0].principal);
        policy.generation = Generation(2);
        policy.max_hops = 2 + i as u32;
        async move { client.call(&PolicyChange { space, policy }).await }
    });
    let replies = futures::future::join_all(changes).await;
    let (acks, refusals) = split::<AuthorityAck>(&replies);
    assert_eq!(acks.len(), 1, "one generation 2");
    assert!(
        refusals
            .iter()
            .all(|outcome| *outcome == Outcome::PolicyInputStale)
    );
    let after = scope_entries(&env, Db::Authority, &space_scope).await;
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(*after.last().unwrap() as u64, acks[0].position);

    for client in owners.into_iter().chain(workers) {
        client.close().await;
    }
    broker.stop().await;
}
