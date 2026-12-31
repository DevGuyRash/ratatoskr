//! Ordinary links on the broker (PRD §13.4, §13.8): creation by a journaled attempt, serving
//! over real TLS, `once` redemption, metadata, revocation and invalidation, and restart, on both
//! primary backends. The creation ledger always comes from the evidence journal the broker
//! itself holds, never from the client's copy of the attempt.
#![cfg(all(feature = "gateway-links", feature = "postgres"))]
mod common;
use common::*;
#[path = "support/live_links.rs"]
mod live_links;
use live_links::{call, make, url};
use rtk_links::{
    LinkLevel, RetrievalMode,
    endpoint::{self, LinkInfo, LinkListQuery, LinkQuery, LinkRevoked},
    machine::{IpClass, State},
    wire::InvalidateLink,
};
use rtk_proto::{Scope, Signed};
use rtk_store::JournalStore;
use rtk_types::{Generation, LinkId, Outcome};

/// A member whose client asks no endpoint of its own whether it may: the broker makes no link of a
/// level that the member holds no right for (§12.2, §13.8).
async fn unentitled(env: Env) {
    let broker = env.start(Start::default()).await;
    let (owner_id, member_id) = (env.org.identity(), env.org.identity());
    let offers: Vec<rtk_types::CapabilityId> = vec!["link.l1".parse().unwrap()];
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let space = create_space(&mut owner).await;
    common::add_members(&mut owner, space, 0, &[&member_id]).await;
    let mut member = Client::connect_offering(broker.addr, &env.ca, &member_id, &offers).await;
    let stores = Stores::main(&env);
    let (level, mode) = (LinkLevel::L1, RetrievalMode::Repeatable);
    let made = match env.backend {
        Backend::Sqlite => {
            let evidence = rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap();
            evidence
                .advance_generation(Scope::Space(space), Generation(1), broker.id)
                .await
                .unwrap();
            make(&evidence, space, &member_id, broker.id, level, mode, true).await
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let primary =
                rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 8))
                    .await
                    .unwrap();
            let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                pg.pool(&stores.evidence, 8),
                &primary,
            )
            .await
            .unwrap();
            evidence
                .advance_generation(Scope::Space(space), Generation(1), broker.id)
                .await
                .unwrap();
            make(&evidence, space, &member_id, broker.id, level, mode, true).await
        }
    };
    let creation = rtk_codec::to_vec(&made.creation).unwrap();
    let refused = call::<LinkId>(&mut member, level, endpoint::CREATE, creation.clone()).await;
    assert_eq!(refused.unwrap_err(), Outcome::PolicyDenied);

    let mut policy = rtk_broker::SpacePolicy::new_private(owner_id.principal);
    policy.generation = Generation(2);
    let right = rtk_policy::Right::new("link:create:L1").unwrap();
    policy.roles.get_mut("member").unwrap().insert(right);
    let change = rtk_broker::wire::PolicyChange { space, policy };
    assert!(!owner.call(&change).await.is::<rtk_proto::Refused>());
    let created = call::<LinkId>(&mut member, level, endpoint::CREATE, creation).await;
    assert_eq!(created.unwrap(), made.declaration.link);
    owner.close().await;
    member.close().await;
    broker.stop().await;
}

async fn lifecycle(env: Env) {
    let broker = env.start(Start::default()).await;
    let identity = env.org.identity();
    let offers: Vec<rtk_types::CapabilityId> =
        ["link.l1", "link.l2"].map(|c| c.parse().unwrap()).to_vec();
    let mut client = Client::connect_offering(broker.addr, &env.ca, &identity, &offers).await;
    let space = create_space(&mut client).await;
    let stores = Stores::main(&env);
    let (repeatable, once, unjournaled) = match env.backend {
        Backend::Sqlite => {
            let evidence = rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap();
            evidence
                .advance_generation(Scope::Space(space), Generation(1), broker.id)
                .await
                .unwrap();
            let a = make(
                &evidence,
                space,
                &identity,
                broker.id,
                LinkLevel::L1,
                RetrievalMode::Repeatable,
                true,
            )
            .await;
            let b = make(
                &evidence,
                space,
                &identity,
                broker.id,
                LinkLevel::L1,
                RetrievalMode::Once,
                true,
            )
            .await;
            let c = make(
                &evidence,
                space,
                &identity,
                broker.id,
                LinkLevel::L1,
                RetrievalMode::Repeatable,
                false,
            )
            .await;
            (a, b, c)
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let primary =
                rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 8))
                    .await
                    .unwrap();
            let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                pg.pool(&stores.evidence, 8),
                &primary,
            )
            .await
            .unwrap();
            evidence
                .advance_generation(Scope::Space(space), Generation(1), broker.id)
                .await
                .unwrap();
            let a = make(
                &evidence,
                space,
                &identity,
                broker.id,
                LinkLevel::L1,
                RetrievalMode::Repeatable,
                true,
            )
            .await;
            let b = make(
                &evidence,
                space,
                &identity,
                broker.id,
                LinkLevel::L1,
                RetrievalMode::Once,
                true,
            )
            .await;
            let c = make(
                &evidence,
                space,
                &identity,
                broker.id,
                LinkLevel::L1,
                RetrievalMode::Repeatable,
                false,
            )
            .await;
            (a, b, c)
        }
    };

    // A creation whose attempt the evidence journal never held is refused: the client's own
    // copy of the attempt is not write-before-effect.
    let refused = call::<LinkId>(
        &mut client,
        LinkLevel::L1,
        endpoint::CREATE,
        rtk_codec::to_vec(&unjournaled.creation).unwrap(),
    )
    .await;
    assert_eq!(refused.unwrap_err(), Outcome::JournalUnavailable);
    let https = Https::new(broker.addr, &env.ca);
    assert_eq!(
        https
            .request("GET", &url(unjournaled.declaration.link), Vec::new(), &[])
            .await
            .status,
        404
    );

    // A creation under the wrong capability names no level the session negotiated for it.
    let wrong = call::<LinkId>(
        &mut client,
        LinkLevel::L2,
        endpoint::CREATE,
        rtk_codec::to_vec(&repeatable.creation).unwrap(),
    )
    .await;
    assert!(wrong.is_err());

    for made in [&repeatable, &once] {
        let created = call::<LinkId>(
            &mut client,
            LinkLevel::L1,
            endpoint::CREATE,
            rtk_codec::to_vec(&made.creation).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(created, made.declaration.link);
        // Creation is idempotent: the identical request answers the same link.
        let again = call::<LinkId>(
            &mut client,
            LinkLevel::L1,
            endpoint::CREATE,
            rtk_codec::to_vec(&made.creation).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(again, made.declaration.link);
    }

    use rtk_retention::audit::{AuditKind, AuditSubject};
    let created: Vec<_> = broker
        .audited(space)
        .await
        .into_iter()
        .filter(|event| event.kind == AuditKind::LinkCreated)
        .map(|event| event.subject)
        .collect();
    assert_eq!(
        created,
        [
            AuditSubject::Link(repeatable.declaration.link),
            AuditSubject::Link(once.declaration.link)
        ]
    );
    // A repeatable box is served by GET without consuming anything (§13.4).
    for _ in 0..2 {
        let reply = https
            .request("GET", &url(repeatable.declaration.link), Vec::new(), &[])
            .await;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, repeatable.ciphertext);
        assert_eq!(reply.headers["referrer-policy"], "no-referrer");
        assert_eq!(reply.headers["x-robots-tag"], "noindex");
        assert_eq!(reply.headers["cache-control"], "no-store");
        assert!(reply.headers.get("set-cookie").is_none());
        assert!(reply.headers.get("location").is_none());
    }
    let info: LinkInfo = call(
        &mut client,
        LinkLevel::L1,
        endpoint::GET,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkQuery {
                    space,
                    link: repeatable.declaration.link,
                },
                &identity.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(info.declaration, repeatable.declaration);
    assert_eq!(info.fetches, 2);
    assert_eq!(info.state, State::Live);
    assert_eq!(info.redemptions, 0);
    assert_eq!(
        info.ip_classes.get(&IpClass::Private),
        Some(&2),
        "only a coarse class of the loopback caller is recorded"
    );

    // A once box answers a GET with instructions and consumes only on the first POST.
    let instructions = https
        .request("GET", &url(once.declaration.link), Vec::new(), &[])
        .await;
    assert_eq!(instructions.status, 200);
    assert_ne!(instructions.body, once.ciphertext);
    let first = https
        .request("POST", &url(once.declaration.link), Vec::new(), &[])
        .await;
    assert_eq!(first.status, 200);
    assert_eq!(first.body, once.ciphertext);
    let second = https
        .request("POST", &url(once.declaration.link), Vec::new(), &[])
        .await;
    let unknown = https
        .request(
            "POST",
            &url(LinkId::from_bytes(random16())),
            Vec::new(),
            &[],
        )
        .await;
    assert_eq!(second.status, 404);
    assert_eq!(second.status, unknown.status);
    assert_eq!(second.body, unknown.body);
    assert_eq!(
        second.headers.get("content-type"),
        unknown.headers.get("content-type")
    );

    // Both are listed, in ID order, with their states.
    let list: Vec<LinkInfo> = call(
        &mut client,
        LinkLevel::L1,
        endpoint::LIST,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkListQuery {
                    space,
                    after: None,
                    limit: 10,
                },
                &identity.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(list.len(), 2);
    let consumed = list
        .iter()
        .find(|info| info.declaration.link == once.declaration.link)
        .unwrap();
    assert_eq!(consumed.state, State::Consumed);
    assert_eq!(consumed.redemptions, 1);
    assert!(!consumed.ciphertext_present);

    // A non-member sees nothing of the space's links (§13.9).
    let stranger = env.org.identity();
    let mut outsider = Client::connect_offering(broker.addr, &env.ca, &stranger, &offers).await;
    let hidden = call::<LinkInfo>(
        &mut outsider,
        LinkLevel::L1,
        endpoint::GET,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkQuery {
                    space,
                    link: repeatable.declaration.link,
                },
                &stranger.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await;
    assert_eq!(hidden.unwrap_err(), Outcome::NotFound);
    let revoked_by_outsider = call::<LinkRevoked>(
        &mut outsider,
        LinkLevel::L1,
        endpoint::REVOKE,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkQuery {
                    space,
                    link: repeatable.declaration.link,
                },
                &stranger.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await;
    assert_eq!(revoked_by_outsider.unwrap_err(), Outcome::NotFound);
    assert_eq!(
        https
            .request("GET", &url(repeatable.declaration.link), Vec::new(), &[])
            .await
            .status,
        200,
        "an outsider's revocation attempt changed nothing"
    );
    outsider.close().await;

    // The creator revokes journal-first; serving ends at once and stays ended after a restart.
    let revoked: LinkRevoked = call(
        &mut client,
        LinkLevel::L1,
        endpoint::REVOKE,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkQuery {
                    space,
                    link: repeatable.declaration.link,
                },
                &identity.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(revoked.position > 0);
    let gone = https
        .request("GET", &url(repeatable.declaration.link), Vec::new(), &[])
        .await;
    assert_eq!(gone.status, 404);
    assert_eq!(gone.body, unknown.body);
    // Revoking again is refused: a link that has ended cannot end twice.
    let twice = call::<LinkRevoked>(
        &mut client,
        LinkLevel::L1,
        endpoint::REVOKE,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkQuery {
                    space,
                    link: repeatable.declaration.link,
                },
                &identity.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await;
    assert!(twice.is_err());

    // The creator endpoint ends serving after a burn, a tightening or loss of authority.
    let more = {
        let stores = Stores::main(&env);
        match env.backend {
            Backend::Sqlite => {
                let evidence =
                    rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap();
                make(
                    &evidence,
                    space,
                    &identity,
                    broker.id,
                    LinkLevel::L1,
                    RetrievalMode::Repeatable,
                    true,
                )
                .await
            }
            Backend::Postgres => {
                let pg = env.pg.as_ref().unwrap();
                let primary =
                    rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 8))
                        .await
                        .unwrap();
                let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                    pg.pool(&stores.evidence, 8),
                    &primary,
                )
                .await
                .unwrap();
                make(
                    &evidence,
                    space,
                    &identity,
                    broker.id,
                    LinkLevel::L1,
                    RetrievalMode::Repeatable,
                    true,
                )
                .await
            }
        }
    };
    call::<LinkId>(
        &mut client,
        LinkLevel::L1,
        endpoint::CREATE,
        rtk_codec::to_vec(&more.creation).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        https
            .request("GET", &url(more.declaration.link), Vec::new(), &[])
            .await
            .status,
        200
    );
    call::<LinkRevoked>(
        &mut client,
        LinkLevel::L1,
        endpoint::INVALIDATE,
        rtk_codec::to_vec(
            &Signed::sign(
                InvalidateLink {
                    link: more.declaration.link,
                    space,
                    device: identity.device,
                    cause: rtk_links::wire::InvalidationCause::Burn,
                },
                &identity.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        https
            .request("GET", &url(more.declaration.link), Vec::new(), &[])
            .await
            .status,
        404
    );
    let live = {
        let stores = Stores::main(&env);
        match env.backend {
            Backend::Sqlite => {
                let evidence =
                    rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap();
                make(
                    &evidence,
                    space,
                    &identity,
                    broker.id,
                    LinkLevel::L1,
                    RetrievalMode::Repeatable,
                    true,
                )
                .await
            }
            Backend::Postgres => {
                let pg = env.pg.as_ref().unwrap();
                let primary =
                    rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 8))
                        .await
                        .unwrap();
                let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                    pg.pool(&stores.evidence, 8),
                    &primary,
                )
                .await
                .unwrap();
                make(
                    &evidence,
                    space,
                    &identity,
                    broker.id,
                    LinkLevel::L1,
                    RetrievalMode::Repeatable,
                    true,
                )
                .await
            }
        }
    };
    call::<LinkId>(
        &mut client,
        LinkLevel::L1,
        endpoint::CREATE,
        rtk_codec::to_vec(&live.creation).unwrap(),
    )
    .await
    .unwrap();
    client.close().await;
    broker.stop().await;
    env.before_first_audit();

    let mut restart = Start::default();
    restart.rates.link_fetches.count = 4;
    let broker = env.start(restart).await;
    let replay = broker.audited(space).await;
    for made in [&repeatable, &once, &live] {
        for kind in [AuditKind::LinkCreated, AuditKind::Declassified] {
            let matching: Vec<_> = replay
                .iter()
                .filter(|event| {
                    event.kind == kind && event.subject == AuditSubject::Link(made.declaration.link)
                })
                .collect();
            assert_eq!(matching.len(), 1);
            assert_eq!(matching[0].actor, Some(identity.device));
        }
    }
    assert!(
        !replay
            .iter()
            .any(|e| e.subject == AuditSubject::Link(unjournaled.declaration.link))
    );
    let https = Https::new(broker.addr, &env.ca);
    let served = https
        .request("GET", &url(live.declaration.link), Vec::new(), &[])
        .await;
    assert_eq!(served.status, 200, "a live link survives a restart");
    assert_eq!(served.body, live.ciphertext);
    for ended in [&repeatable, &once, &more] {
        let reply = https
            .request("GET", &url(ended.declaration.link), Vec::new(), &[])
            .await;
        assert_eq!(reply.status, 404, "ended links stay ended after a restart");
    }
    let limited = https
        .request("GET", &url(live.declaration.link), Vec::new(), &[])
        .await;
    assert_eq!(limited.status, 429);
    assert_eq!(limited.headers["referrer-policy"], "no-referrer");
    assert_eq!(limited.headers["x-robots-tag"], "noindex");
    let mut other = Https::new(broker.addr, &env.ca);
    other.local_address = Some([127, 0, 0, 2].into());
    // One successful read before the three ended links, then three from a new address.
    for _ in 0..3 {
        assert_eq!(
            other
                .request("GET", &url(live.declaration.link), Vec::new(), &[])
                .await
                .status,
            200
        );
    }
    let exhausted = other
        .request("GET", &url(live.declaration.link), Vec::new(), &[])
        .await;
    assert_eq!(exhausted.status, 404);
    assert_eq!(exhausted.headers["referrer-policy"], "no-referrer");
    assert_eq!(exhausted.headers["x-robots-tag"], "noindex");
    broker.stop().await;
}

on_both! {
    ordinary_links_are_created_served_redeemed_listed_revoked_and_invalidated => lifecycle;
    a_member_without_the_right_makes_no_link_at_the_broker => unentitled;
}

/// Fill the inventory projection in one transaction. Duplicating a valid
/// snapshot row keeps the per-link end and source burn checks in the timed
/// request, without measuring thousands of unrelated creation ceremonies.
async fn fill_inventory(primary: &impl rtk_store::JournalApplier, sample: &live_links::Made) {
    use rtk_links::serving::{MAX_SPACE_LINKS, row_key};
    use rtk_store::{ApplyTxn, JournalKind, StateTable};
    let space = sample.declaration.space;
    let mut tx = primary
        .begin_apply(JournalKind::Authority, Scope::Space(space), None)
        .await
        .unwrap();
    let mut index = std::collections::BTreeMap::new();
    let mut row = serde_json::to_value(&sample.creation.statement.record).unwrap();
    row["ciphertext"] = serde_json::Value::Null;
    for i in 1..=MAX_SPACE_LINKS {
        let link = LinkId::from_bytes((i as u128).to_be_bytes());
        row["declaration"]["link"] = serde_json::to_value(link).unwrap();
        let record: rtk_links::machine::LinkRecord = serde_json::from_value(row.clone()).unwrap();
        tx.put_sequenced(
            StateTable::Registers,
            row_key(link),
            rtk_codec::to_vec(&record).unwrap(),
        )
        .await
        .unwrap();
        index.insert(link, sample.declaration.expiry);
    }
    let key = rtk_proto::DedupKey(rtk_crypto::sha256(
        &[b"ratatoskr.link.space-index/1".as_slice(), space.as_bytes()].concat(),
    ));
    tx.put_sequenced(
        StateTable::Registers,
        key,
        rtk_codec::to_vec(&index).unwrap(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// PRD §13.8. Measure complete signed queries through the authenticated
/// broker binding. The visibility deadline is not a limit on the scan.
async fn full_inventory(env: Env) {
    use rtk_links::serving::MAX_SPACE_LINKS;
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let offers = ["link.l1".parse().unwrap()];
    let mut client = Client::connect_offering(broker.addr, &env.ca, &id, &offers).await;
    let space = create_space(&mut client).await;
    let sample = make(
        &rtk_store::SqliteJournalStore::in_memory().unwrap(),
        space,
        &id,
        broker.id,
        LinkLevel::L1,
        RetrievalMode::Repeatable,
        false,
    )
    .await;
    let stores = Stores::main(&env);
    match env.backend {
        Backend::Sqlite => {
            let primary = rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap();
            fill_inventory(&primary, &sample).await;
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let primary =
                rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 2))
                    .await
                    .unwrap();
            fill_inventory(&primary, &sample).await;
        }
    }
    for run in 1..=3 {
        let nonce = [run; 32];
        let query = Signed::sign(endpoint::InventoryQuery { space, nonce }, &id.key).unwrap();
        let body = rtk_codec::to_vec(&query).unwrap();
        let started = std::time::Instant::now();
        let answer = call::<Signed<endpoint::LinkInventory>>(
            &mut client,
            LinkLevel::L1,
            endpoint::INVENTORY,
            body,
        )
        .await;
        let elapsed = started.elapsed();
        eprintln!(
            "{:?} full inventory run {run} took {elapsed:?}, over 250 ms = {}, refusal = {:?}",
            env.backend,
            elapsed > std::time::Duration::from_millis(250),
            answer.as_ref().err()
        );
        let signed = answer.unwrap();
        let inventory = signed.verify(&broker.key).unwrap();
        assert_eq!((inventory.space, inventory.nonce), (space, nonce));
        assert_eq!(inventory.live.len(), MAX_SPACE_LINKS);
        for (i, (link, item)) in inventory.live.iter().enumerate() {
            assert_eq!(*link, LinkId::from_bytes(((i + 1) as u128).to_be_bytes()));
            assert_eq!(item.creator, id.principal);
            assert_eq!(item.level, LinkLevel::L1);
        }
    }
    client.close().await;
    broker.stop().await;
}

on_both! {
    authenticated_inventory_includes_all_4096_live_links => full_inventory;
}
