//! Discovery and non-discoverability (§13.1, §13.3, §13.9, §3.8): the directory lists only what
//! a right holder deliberately listed, principals list themselves with declared availability,
//! join requests and the abuse controls, nothing else is enumerable and every not-found is
//! uniform, KT answers exact-match lookups only, and the signed, logged operator statement.
//! Every scenario runs on SQLite and on PostgreSQL.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rtk_broker::SpacePolicy;
use rtk_broker::config::{Rate, RateLimits};
use rtk_broker::wire::{
    Accepted, AuthorityAck, CardAck, CardEdit, CardPublish, CardRead, CardState, CardUnlist,
    JoinRequestSubmit, Notice, NoticeDeliver, PolicyChange, SpaceCreate,
};
use rtk_policy::Right;
use rtk_proto::{
    Card, CardAvailability, CardSubject, CursorRead, Frame, JoinMode, SessionResume, Signed,
};
use rtk_types::{Discoverability, DurationMs, Generation, Outcome, Seq, SpaceId, WakeTier};

on_both! {
    the_directory_lists_only_what_a_right_holder_listed => directory;
    principal_and_space_publication_share_identity_and_org_limits => card_limits;
    operator_suppression_survives_edits_and_replay => moderation;
    principals_list_themselves_with_declared_availability => availability;
    principal_cards_are_rebuilt_from_journals_without_the_primary => card_restore;
    enrollment_links_restrict_a_principal_in_a_trusted_org => principal_probation;
    a_principal_lists_and_unlists_again_and_its_listing_survives_restarts => relisting;
    a_card_published_through_a_crash_is_listed_after_it => card_through_crash;
    join_requests_are_rate_limited_per_identity_and_org => join_requests;
    joins_are_rate_limited_per_joining_identity => joins;
    nothing_is_enumerable_and_every_not_found_is_uniform => non_discoverability;
    kt_answers_exact_matches_only => key_transparency;
    operator_kt_bootstrap_survives_restart_and_closes_on_conflict => bootstrap_kt;
    the_operator_statement_is_signed_and_declares_storage => operator_statement;
    the_operator_statement_is_served_with_its_release_log_inclusion => statement_inclusion;
    join_cap_counts_only_live_requests_and_retries_are_idempotent => join_cap;
    join_polls_do_not_acquire_a_writer_session => join_poll_reads_while_a_writer_is_held;
    a_welcome_outlives_the_deadline_of_its_request => welcome_is_kept;
}

async fn bootstrap_kt(env: Env) {
    let identity = env.org.identity();
    let mut entry = kt_entry_of(
        identity.principal,
        &identity.credential,
        &[&identity.certificate],
    );
    let state = env.path("operator-bootstrap");
    broker_directory(&state);
    let document = state.join("kt-bootstrap-0.rce");
    std::fs::write(&document, rtk_codec::to_vec(&entry).unwrap()).unwrap();
    let path = write_config(&env, &state, "");
    let mut config = rtk_broker::BrokerConfig::load(&path).unwrap();
    let mut previous = None;
    for _ in 0..2 {
        let broker = rtk_broker::launch(&config, false).await.unwrap();
        let reply = Https::new(broker.local_addr, &env.ca)
            .request(
                "POST",
                "/v1/kt/lookup",
                rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Principal(identity.principal))
                    .unwrap(),
                &[],
            )
            .await;
        assert_eq!(reply.status, 200);
        let response: rtk_kt::LookupResponse = rtk_codec::from_slice(&reply.body).unwrap();
        assert_eq!(response.entry, entry);
        assert_eq!(
            response.head.size, 1,
            "a restart must not append the bootstrap again"
        );
        if let Some(head) = previous {
            assert_eq!(response.head, head);
        }
        previous = Some(response.head);
        Client::connect(broker.local_addr, &env.ca, &identity)
            .await
            .close()
            .await;
        broker.shutdown().await;
    }
    entry.devices.clear();
    std::fs::write(&document, rtk_codec::to_vec(&entry).unwrap()).unwrap();
    config.server.listen = ([127, 0, 0, 1], rtk_testkit::free_port()).into();
    assert!(matches!(
        rtk_broker::launch(&config, false).await,
        Err(rtk_broker::BrokerError::Config(_))
    ));
    assert!(
        tokio::net::TcpStream::connect(config.server.listen)
            .await
            .is_err(),
        "failed bootstrap must close the listener and owned broker tasks"
    );
    std::fs::write(&document, [255u8]).unwrap();
    assert!(rtk_broker::launch(&config, false).await.is_err());
    assert!(
        tokio::net::TcpStream::connect(config.server.listen)
            .await
            .is_err()
    );
}

/// Search the directory over HTTPS; the cards returned.
async fn search(https: &Https, query: &str) -> Vec<Signed<Card>> {
    let reply = https
        .request("GET", &format!("/v1/directory?q={query}"), Vec::new(), &[])
        .await;
    assert_eq!(reply.status, 200);
    rtk_codec::from_slice(&reply.body).unwrap()
}

fn names(cards: &[Signed<Card>]) -> BTreeSet<String> {
    cards
        .iter()
        .map(|card| card.statement.name.clone())
        .collect()
}

/// The next policy notice a member receives.
async fn policy_notice(client: &mut Client) -> SpacePolicy {
    loop {
        let frame = client.next(WAIT).await.expect("a notice");
        if let Ok(NoticeDeliver {
            notice: Notice::Policy(policy),
            ..
        }) = frame.open::<NoticeDeliver>()
        {
            return *policy;
        }
    }
}

fn right(name: &str) -> Right {
    Right::new(name).unwrap()
}

/// Nothing is listed by default (T-DIR-1); listing takes `list` and stepping to Unlisted takes
/// `space:admin` (DISC-13.9-VISIBILITY, T-AX-2), each a sequenced policy generation every member
/// sees; search covers card fields only (T-DIR-7); stepping back removes the card for future
/// searches; a probationary identity cannot list (T-DIR-3); listings survive a restart.
async fn directory(env: Env) {
    let probation = Org::new(true);
    let start = || Start {
        trust: Some(vec![env.org.anchor.clone(), probation.anchor.clone()]),
        ..Start::default()
    };
    let broker = env.start(start()).await;
    let https = Https::new(broker.addr, &env.ca);
    assert!(
        search(&https, "").await.is_empty(),
        "nothing listed by default"
    );

    let owner_id = env.org.identity();
    let steward_id = env.org.identity();
    let member_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut steward = Client::connect(broker.addr, &env.ca, &steward_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let space = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(owner_id.principal);
    policy.roles.insert(
        "steward".into(),
        ["space:admin", "send", "read"]
            .map(right)
            .into_iter()
            .collect(),
    );
    policy.roles.insert(
        "curator".into(),
        ["list", "send", "read"].map(right).into_iter().collect(),
    );
    policy
        .assignments
        .insert(steward_id.principal, BTreeSet::from(["steward".to_owned()]));
    policy
        .assignments
        .insert(member_id.principal, BTreeSet::from(["curator".to_owned()]));
    let reply = owner
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy: policy.clone(),
            retention: None,
        })
        .await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&reply).unwrap();
    add_members(&mut owner, space, 0, &[&steward_id, &member_id]).await;
    for client in [&mut owner, &mut steward, &mut member] {
        resume(client, space, 0).await;
    }
    assert_eq!(
        policy_notice(&mut owner).await.generation,
        Generation(1),
        "the creation is a sequenced policy generation"
    );
    send_text(&mut owner, space, 1, b"the word zebra is only in a message").await;

    let mut next = policy.clone();
    next.generation = Generation(2);
    next.visibility = Discoverability::Unlisted;
    next.join_mode = JoinMode::RequestToJoin;
    let reply = member
        .call(&PolicyChange {
            space,
            policy: next.clone(),
        })
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::PolicyDenied,
        "an Unlisted handle takes `space:admin`"
    );
    let reply = steward
        .call(&PolicyChange {
            space,
            policy: next.clone(),
        })
        .await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
    for client in [&mut owner, &mut steward, &mut member] {
        let seen = policy_notice(client).await;
        assert_eq!(seen.visibility, Discoverability::Unlisted);
    }
    assert!(
        search(&https, "").await.is_empty(),
        "unlisted is not listed"
    );

    let mut listed = next.clone();
    listed.generation = Generation(3);
    listed.visibility = Discoverability::Listed;
    listed.join_mode = JoinMode::RequestToJoin;
    listed.card = Some(space_card(&steward_id, space, "Rust Guild", "systems talk"));
    let reply = steward
        .call(&PolicyChange {
            space,
            policy: listed.clone(),
        })
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::PolicyDenied,
        "listing needs `list`"
    );
    // `list` alone is enough for it, and for nothing beside it.
    listed.card = Some(space_card(&member_id, space, "Rust Guild", "systems talk"));
    let mut beside = listed.clone();
    beside.assignments.insert(
        member_id.principal,
        BTreeSet::from(["curator".to_owned(), "steward".to_owned()]),
    );
    let reply = member
        .call(&PolicyChange {
            space,
            policy: beside,
        })
        .await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);
    let reply = member
        .call(&PolicyChange {
            space,
            policy: listed.clone(),
        })
        .await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
    for client in [&mut owner, &mut steward, &mut member] {
        let seen = policy_notice(client).await;
        assert_eq!(
            seen.visibility,
            Discoverability::Listed,
            "every member sees it"
        );
    }
    assert_eq!(
        names(&search(&https, "").await),
        BTreeSet::from(["Rust Guild".into()])
    );
    assert_eq!(
        names(&search(&https, "guild").await).len(),
        1,
        "card fields"
    );
    assert!(
        search(&https, "zebra").await.is_empty(),
        "never message content"
    );

    // Another space, Listed from creation.
    let other = SpaceId::from_bytes(random16());
    let mut created = SpacePolicy::new_private(owner_id.principal);
    created.visibility = Discoverability::Listed;
    created.join_mode = JoinMode::RequestToJoin;
    created.card = Some(space_card(&owner_id, other, "Tea Room", "biscuits"));
    let reply = owner
        .call(&SpaceCreate {
            space: other,
            epoch: 0,
            policy: created,
            retention: None,
        })
        .await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&reply).unwrap();
    assert_eq!(names(&search(&https, "").await).len(), 2);

    // A probationary identity cannot list a space or itself.
    let newcomer_id = probation.identity();
    let mut newcomer = Client::connect(broker.addr, &env.ca, &newcomer_id).await;
    let third = SpaceId::from_bytes(random16());
    let mut wanted = SpacePolicy::new_private(newcomer_id.principal);
    wanted.visibility = Discoverability::Listed;
    wanted.join_mode = JoinMode::RequestToJoin;
    wanted.card = Some(space_card(&newcomer_id, third, "Spam", "spam"));
    let reply = newcomer
        .call(&SpaceCreate {
            space: third,
            epoch: 0,
            policy: wanted,
            retention: None,
        })
        .await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);
    let reply = newcomer
        .call(&CardPublish {
            card: principal_card(&newcomer_id, 1, WakeTier::D, "Spam"),
        })
        .await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);

    // Stepping back leaves admission reachable by exact ID and removes all directory exposure.
    let mut back = listed.clone();
    back.generation = Generation(4);
    back.visibility = Discoverability::Unlisted;
    // Whoever changes the visibility signs the card that goes with it.
    back.card = Some(space_card(&owner_id, space, "Rust Guild", "systems talk"));
    let expected = back.card.clone().unwrap();
    let reply = owner
        .call(&PolicyChange {
            space,
            policy: back,
        })
        .await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
    assert_eq!(
        names(&search(&https, "").await),
        BTreeSet::from(["Tea Room".into()])
    );

    let reply = member.call(&rtk_broker::wire::JoinCardRead { space }).await;
    let response = open_or_refusal::<Accepted>(&reply).unwrap();
    let direct: Signed<Card> = rtk_codec::from_slice(&response.data.unwrap()).unwrap();
    assert_eq!(direct, expected);

    for client in [owner, steward, member, newcomer] {
        client.close().await;
    }
    broker.stop().await;
    let broker = env.start(start()).await;
    let https = Https::new(broker.addr, &env.ca);
    assert_eq!(
        names(&search(&https, "").await),
        BTreeSet::from(["Tea Room".into()]),
        "listings are rebuilt from the journal at start"
    );
    broker.stop().await;
}

async fn card_limits(env: Env) {
    // One answer is bounded, and a searcher reads on from its end.
    let listed = rtk_broker::Directory::default();
    for _ in 0..rtk_broker::DIRECTORY_BATCH + 3 {
        let id = env.org.identity();
        let card = principal_card(&id, 1, WakeTier::B, "reviewer");
        listed.set(CardSubject::Principal(id.principal), Some(card));
    }
    let first = listed.search("review", 0);
    let rest = listed.search("review", first.len());
    assert_eq!((first.len(), rest.len()), (rtk_broker::DIRECTORY_BATCH, 3));
    assert!(rest.iter().all(|card| !first.contains(card)));

    let other = Org::new(false);
    let broker = env
        .start(Start {
            trust: Some(vec![env.org.anchor.clone(), other.anchor.clone()]),
            rates: RateLimits {
                card_creation: Rate {
                    count: 1,
                    per_ms: 3_600_000,
                },
                org_multiplier: 2,
                ..RateLimits::default()
            },
            ..Start::default()
        })
        .await;
    let owner = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(owner.principal);
    policy.visibility = Discoverability::Listed;
    policy.join_mode = JoinMode::RequestToJoin;
    policy.card = Some(space_card(&owner, space, "forum", "public"));
    let mut admin_only = policy.clone();
    assert!(
        admin_only
            .roles
            .get_mut("owner")
            .unwrap()
            .remove(&right("list"))
    );
    let denied = client
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy: admin_only,
            retention: None,
        })
        .await;
    assert_eq!(refused(&denied), Outcome::PolicyDenied);
    let create = SpaceCreate {
        space,
        epoch: 0,
        policy,
        retention: None,
    };
    for _ in 0..2 {
        open_or_refusal::<rtk_broker::wire::SpaceCreated>(&client.call(&create).await).unwrap();
    }
    let publish = |id: &Identity| CardPublish {
        card: principal_card(id, 1, WakeTier::B, "reviewer"),
    };
    assert_eq!(
        refused(&client.call(&publish(&owner)).await),
        Outcome::Overloaded
    );
    client.close().await;
    for (identity, allowed) in [
        (env.org.identity(), true),
        (env.org.identity(), false),
        (other.identity(), true),
    ] {
        let mut client = Client::connect(broker.addr, &env.ca, &identity).await;
        let reply = client.call(&publish(&identity)).await;
        if allowed {
            open_or_refusal::<CardAck>(&reply).unwrap();
        } else {
            assert_eq!(refused(&reply), Outcome::Overloaded);
        }
        client.close().await;
    }
    broker.stop().await;
}

async fn moderation(env: Env) {
    let id = env.org.identity();
    let other = env.org.identity();
    let space = SpaceId::from_bytes(random16());
    let suppressed_cards = vec![
        CardSubject::Principal(id.principal),
        CardSubject::Space(space),
    ];
    for version in 1..=2 {
        let broker = env
            .start(Start {
                suppressed_cards: suppressed_cards.clone(),
                ..Start::default()
            })
            .await;
        let https = Https::new(broker.addr, &env.ca);
        assert!(search(&https, "hidden").await.is_empty());
        for (identity, name) in [(&id, "hidden"), (&other, "visible")] {
            let mut client = Client::connect(broker.addr, &env.ca, identity).await;
            if identity.principal == id.principal {
                if version == 1 {
                    let mut policy = SpacePolicy::new_private(id.principal);
                    policy.visibility = Discoverability::Listed;
                    policy.confidentiality = rtk_types::Confidentiality::Transparent;
                    policy.join_mode = JoinMode::RequestToJoin;
                    policy.card = Some(space_card(&id, space, "hidden space", "hidden"));
                    open_or_refusal::<rtk_broker::wire::SpaceCreated>(
                        &client
                            .call(&SpaceCreate {
                                space,
                                epoch: 0,
                                policy,
                                retention: None,
                            })
                            .await,
                    )
                    .unwrap();
                }
                let reply = client.call(&rtk_broker::wire::JoinCardRead { space }).await;
                assert_eq!(refused(&reply), Outcome::NotFound);
            }
            open_or_refusal::<CardAck>(
                &client
                    .call(&CardPublish {
                        card: principal_card(identity, version, WakeTier::D, name),
                    })
                    .await,
            )
            .unwrap();
            client.close().await;
        }
        let hex = data_encoding::HEXLOWER.encode(space.as_bytes());
        let feed = https
            .request("GET", &format!("/v1/feeds/{hex}.json"), Vec::new(), &[])
            .await;
        assert_eq!(feed.status, 200);
        assert!(!std::str::from_utf8(&feed.body).unwrap().contains("hidden"));
        assert_eq!(
            names(&search(&https, "").await),
            BTreeSet::from(["visible".to_owned()])
        );
        broker.stop().await;
    }
    let broker = env.start(Start::default()).await;
    let restored = search(&Https::new(broker.addr, &env.ca), "hidden").await;
    assert_eq!(restored.len(), 2);
    assert_eq!(
        restored
            .iter()
            .find(|c| c.statement.subject == CardSubject::Principal(id.principal))
            .unwrap()
            .statement
            .version,
        2
    );
    broker.stop().await;
}

async fn card_restore(env: Env) {
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    for version in 1..=2 {
        open_or_refusal::<CardAck>(
            &client
                .call(&CardPublish {
                    card: principal_card(&id, version, WakeTier::D, "Recovered"),
                })
                .await,
        )
        .unwrap();
    }
    client.close().await;
    broker.stop().await;
    let backup = Stores::named(&env, "empty-backup").await;
    let stores = Stores {
        primary: backup.primary,
        ..Stores::main(&env)
    };
    let broker = env
        .start_with(&stores, env.seed, Start::default(), None)
        .await;
    let listed = search(&Https::new(broker.addr, &env.ca), "recovered").await;
    assert_eq!(
        listed.len(),
        1,
        "the journal must rebuild the card without the original primary"
    );
    assert_eq!(
        listed[0].statement.version, 2,
        "card updates are replayable too"
    );
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    assert!(
        retry_after(
            &client
                .call(&CardPublish {
                    card: principal_card(&id, 3, WakeTier::A, "Recovered"),
                })
                .await
        )
        .is_some(),
        "restore preserves the availability rate history"
    );
    client.close().await;
    broker.stop().await;
}

/// §13.5 enroll links make their principal probationary, independently of its org. Only the
/// pinned identity authority may set or release that restriction, and restore cannot lose it.
async fn principal_probation(env: Env) {
    let broker = env.start(Start::default()).await;
    let issuer_id = env.org.identity();
    let linked_id = env.org.identity();
    let mut issuer = Client::connect(broker.addr, &env.ca, &issuer_id).await;
    let status = env.org.principal_status(linked_id.principal, 1, true);
    let mut forged = status.clone();
    forged.status.statement.probationary = false;
    assert_eq!(
        refused(&issuer.call(&forged).await),
        Outcome::SignatureInvalid
    );
    let ack: AuthorityAck = open_or_refusal(&issuer.call(&status).await).unwrap();
    let retry: AuthorityAck = open_or_refusal(&issuer.call(&status).await).unwrap();
    assert_eq!(retry.position, ack.position);
    assert!(retry.deduplicated);
    let mut linked = Client::connect(broker.addr, &env.ca, &linked_id).await;
    let publish = CardPublish {
        card: principal_card(&linked_id, 1, WakeTier::D, "Link enrollee"),
    };
    assert_eq!(refused(&linked.call(&publish).await), Outcome::PolicyDenied);
    // Nor does it attach a bridge, even in a space of its own whose roles let it.
    let mut policy = SpacePolicy::new_private(linked_id.principal);
    policy
        .roles
        .get_mut("owner")
        .unwrap()
        .insert(right("bridge:attach"));
    let own_space = || SpaceCreate {
        space: SpaceId::from_bytes(random16()),
        epoch: 0,
        policy: policy.clone(),
        retention: None,
    };
    let create = own_space();
    let created = linked.call(&create).await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&created).unwrap();
    let bridge = rtk_broker::wire::BridgeDeclare {
        space: create.space,
        registration: rtk_types::RegistrationId::from_bytes([7; 16]),
    };
    assert_eq!(refused(&linked.call(&bridge).await), Outcome::PolicyDenied);
    // Nor is it the bridge that a trusted member attaches.
    let hosting = SpaceId::from_bytes(random16());
    let mut trusted_policy = SpacePolicy::new_private(issuer_id.principal);
    let owner = trusted_policy.roles.get_mut("owner").unwrap();
    owner.extend(["bridge:attach", "invite"].map(right));
    let created = issuer
        .call(&SpaceCreate {
            space: hosting,
            epoch: 0,
            policy: trusted_policy,
            retention: None,
        })
        .await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&created).unwrap();
    let trusted_id = env.org.identity();
    let mut trusted = Client::connect(broker.addr, &env.ca, &trusted_id).await;
    for (byte, id, outcome) in [
        (8, &linked_id, Some(Outcome::PolicyDenied)),
        (9, &trusted_id, None),
    ] {
        let registration = rtk_types::RegistrationId::from_bytes([byte; 16]);
        let declare = rtk_broker::wire::BridgeDeclare {
            space: hosting,
            registration,
        };
        open_or_refusal::<AuthorityAck>(&issuer.call(&declare).await).unwrap();
        let invite = rtk_broker::wire::BridgeHandoffSubmit {
            space: hosting,
            registration,
            recipient: Some(id.principal),
            invitation: Some(vec![1; 16]),
            offer: None,
            welcome: None,
        };
        open_or_refusal::<Accepted>(&issuer.call(&invite).await).unwrap();
        let offer = rtk_broker::wire::BridgeHandoffSubmit {
            recipient: None,
            invitation: None,
            offer: Some(vec![2; 16]),
            ..invite
        };
        let bridge = if outcome.is_some() {
            &mut linked
        } else {
            &mut trusted
        };
        let reply = open_or_refusal::<Accepted>(&bridge.call(&offer).await);
        assert_eq!(reply.err(), outcome);
    }
    trusted.close().await;
    open_or_refusal::<CardAck>(
        &issuer
            .call(&CardPublish {
                card: principal_card(&issuer_id, 1, WakeTier::D, "Regular enrollee"),
            })
            .await,
    )
    .unwrap();
    issuer.close().await;
    linked.close().await;
    broker.stop().await;

    let backup = Stores::named(&env, "probation-backup").await;
    let stores = Stores {
        primary: backup.primary,
        ..Stores::main(&env)
    };
    let broker = env
        .start_with(&stores, env.seed, Start::default(), None)
        .await;
    let mut issuer = Client::connect(broker.addr, &env.ca, &issuer_id).await;
    let mut linked = Client::connect(broker.addr, &env.ca, &linked_id).await;
    assert_eq!(
        refused(&linked.call(&publish).await),
        Outcome::PolicyDenied,
        "journal replay retains probation"
    );
    let release = env.org.principal_status(linked_id.principal, 2, false);
    open_or_refusal::<AuthorityAck>(&issuer.call(&release).await).unwrap();
    // The same reason answers a request that was under way, and nobody knows how that one ended.
    assert_eq!(
        linked.ended(WAIT).await,
        Some(Some(Outcome::OutcomeUnknown { reason: None }))
    );
    let mut linked = Client::connect(broker.addr, &env.ca, &linked_id).await;
    open_or_refusal::<CardAck>(&linked.call(&publish).await).unwrap();
    // The first space went with the primary that was lost.
    let create = own_space();
    let created = linked.call(&create).await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&created).unwrap();
    let bridge = rtk_broker::wire::BridgeDeclare {
        space: create.space,
        ..bridge
    };
    open_or_refusal::<AuthorityAck>(&linked.call(&bridge).await)
        .expect("released from probation, its role decides");
    let replay: AuthorityAck = open_or_refusal(&issuer.call(&release).await).unwrap();
    assert!(
        replay.deduplicated,
        "an exact retry returns its earlier result"
    );
    open_or_refusal::<CardAck>(
        &linked
            .call(&CardPublish {
                card: principal_card(&linked_id, 2, WakeTier::D, "Still connected"),
            })
            .await,
    )
    .expect("a status retry must not end a fresh session");
    assert_eq!(
        refused(
            &issuer
                .call(&env.org.principal_status(linked_id.principal, 1, true))
                .await
        ),
        Outcome::PolicyInputStale
    );
    // The audit log says when it began and when it ended.
    let scope = rtk_proto::Scope::Principal(linked_id.principal);
    let mut chain = rtk_retention::audit::AuditLog::new(scope);
    let mut said = Vec::new();
    for record in broker.running.audit_records(scope).await.unwrap() {
        said.push(chain.apply(&record, &broker.key).unwrap().kind);
    }
    use rtk_retention::audit::AuditKind;
    said.retain(|kind| {
        matches!(
            kind,
            AuditKind::ProbationStarted | AuditKind::ProbationEnded
        )
    });
    assert_eq!(
        said,
        [AuditKind::ProbationStarted, AuditKind::ProbationEnded]
    );
    linked.close().await;
    issuer.close().await;
    broker.stop().await;
}

/// A principal lists itself by publishing its own card (DISC-13.1-AVAILABILITY): the entry
/// carries only the wake tier class; a second availability change inside an hour is refused
/// and succeeds after it (T-DIR-4); starting and stopping the agent changes nothing published
/// (T-DIR-5); unlisting removes the card.
async fn availability(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let https = Https::new(broker.addr, &env.ca);
    let agent_id = env.org.identity();
    let mut agent = Client::connect(broker.addr, &env.ca, &agent_id).await;

    let reply = agent
        .call(&CardPublish {
            card: principal_card(&agent_id, 1, WakeTier::D, "Reviewer"),
        })
        .await;
    let ack: CardAck = open_or_refusal(&reply).unwrap();
    assert_eq!(ack.version, 1);
    assert!(
        ack.position.is_some(),
        "listing is a journaled visibility change"
    );
    let listed = search(&https, "reviewer").await;
    assert_eq!(listed.len(), 1);
    let entry = &listed[0].statement;
    assert_eq!(entry.subject, CardSubject::Principal(agent_id.principal));
    assert_eq!(
        entry.availability,
        Some(CardAvailability {
            wake_tier: Some(WakeTier::D),
            declared_enforcement: None,
            declared_reach: None,
        }),
        "only the wake tier class"
    );
    listed[0].verify(&agent_id.key.verifying_key()).unwrap();

    // A description edit is not an availability change.
    let mut renamed = principal_card(&agent_id, 2, WakeTier::D, "Reviewer");
    renamed.statement.description = "reviews Rust".into();
    let renamed = Signed::sign(renamed.statement, &agent_id.key).unwrap();
    let ack: CardAck = open_or_refusal(&agent.call(&CardPublish { card: renamed }).await).unwrap();
    assert_eq!(ack.position, None);
    let reply = agent
        .call(&CardPublish {
            card: principal_card(&agent_id, 3, WakeTier::A, "Reviewer"),
        })
        .await;
    let delay = retry_after(&reply).expect("a second availability change within the hour");
    assert!(delay <= DurationMs::from_millis(3_600_000));
    let stale = agent
        .call(&CardPublish {
            card: principal_card(&agent_id, 2, WakeTier::D, "Reviewer"),
        })
        .await;
    assert_eq!(
        refused(&stale),
        Outcome::PolicyInputStale,
        "versions only grow"
    );

    // The agent stops and starts: nothing published changes.
    let before = rtk_codec::to_vec(&search(&https, "").await).unwrap();
    agent.close().await;
    let mut agent = Client::connect(broker.addr, &env.ca, &agent_id).await;
    let after = rtk_codec::to_vec(&search(&https, "").await).unwrap();
    assert_eq!(before, after, "no activity feed");

    clock.advance(DurationMs::from_millis(3_600_001));
    let ack: CardAck = open_or_refusal(
        &agent
            .call(&CardPublish {
                card: principal_card(&agent_id, 3, WakeTier::A, "Reviewer"),
            })
            .await,
    )
    .unwrap();
    assert_eq!(ack.version, 3);
    let entry = search(&https, "").await;
    assert_eq!(
        entry[0].statement.availability.and_then(|a| a.wake_tier),
        Some(WakeTier::A)
    );

    let ack: CardAck = open_or_refusal(&agent.call(&CardUnlist { version: 3 }).await).unwrap();
    assert!(ack.position.is_some());
    assert!(
        search(&https, "").await.is_empty(),
        "unlisted for the future"
    );
    agent.close().await;
    broker.stop().await;
}

/// Each listing and unlisting of a principal is its own journaled visibility change (§13.9): a
/// principal lists, unlists, lists again under a new version, unlists and lists again, and each
/// step takes effect, also after the broker restarts. Unlisting keeps the card's version and
/// availability history: listing again needs a higher version than any before, and may not
/// change the declared availability within the hour; an identical resubmission is a retry.
async fn relisting(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let broker = env.start(start()).await;
    let https = Https::new(broker.addr, &env.ca);
    let agent_id = env.org.identity();
    let mut agent = Client::connect(broker.addr, &env.ca, &agent_id).await;
    let publish = |version, tier| CardPublish {
        card: principal_card(&agent_id, version, tier, "Relister"),
    };

    let mut positions = BTreeSet::new();
    let first = publish(1, WakeTier::D);
    let ack: CardAck = open_or_refusal(&agent.call(&first).await).unwrap();
    positions.insert(ack.position.unwrap());
    let again: CardAck = open_or_refusal(&agent.call(&first).await).unwrap();
    assert_eq!(again.position, None, "an identical resubmission is a retry");
    assert_eq!(
        refused(&agent.call(&publish(1, WakeTier::D)).await),
        Outcome::PolicyInputStale,
        "another card at the same version"
    );
    let ack: CardAck = open_or_refusal(&agent.call(&CardUnlist { version: 1 }).await).unwrap();
    positions.insert(ack.position.unwrap());
    assert!(search(&https, "relister").await.is_empty());
    assert_eq!(
        refused(&agent.call(&first).await),
        Outcome::PolicyInputStale,
        "the unlisted version is spent, even resubmitted identically"
    );
    // An edit is never a listing (§23.3), and the principal still reads its own last card.
    let edit = CardEdit {
        card: publish(2, WakeTier::D).card,
    };
    assert_eq!(refused(&agent.call(&edit).await), Outcome::NotFound);
    assert!(search(&https, "relister").await.is_empty());
    let own: CardState = open_or_refusal(&agent.call(&CardRead {}).await).unwrap();
    assert!(!own.listed);
    assert_eq!(own.card, Some(first.card.clone()));
    assert_eq!(
        own.availability_editable_at,
        Some(rtk_env::Clock::now(&*clock).saturating_add(DurationMs::from_hours(1)))
    );
    let changed = agent.call(&publish(2, WakeTier::A)).await;
    assert!(
        retry_after(&changed).is_some(),
        "unlisting does not reset the hourly availability limit"
    );
    let ack: CardAck = open_or_refusal(&agent.call(&publish(2, WakeTier::D)).await).unwrap();
    positions.insert(ack.position.expect("listing again is a new event"));
    assert_eq!(search(&https, "relister").await.len(), 1);
    let ack: CardAck = open_or_refusal(&agent.call(&CardUnlist { version: 2 }).await).unwrap();
    positions.insert(ack.position.expect("unlisting again is a new event"));
    assert!(search(&https, "relister").await.is_empty());
    clock.advance(DurationMs::from_millis(3_600_001));
    let ack: CardAck = open_or_refusal(&agent.call(&publish(3, WakeTier::A)).await).unwrap();
    positions.insert(ack.position.unwrap());
    assert_eq!(
        positions.len(),
        5,
        "five distinct journal positions: {positions:?}"
    );
    agent.close().await;
    broker.stop().await;

    let broker = env.start(start()).await;
    let https = Https::new(broker.addr, &env.ca);
    let listed = search(&https, "relister").await;
    assert_eq!(listed.len(), 1, "listed after the restart");
    assert_eq!(listed[0].statement.version, 3);
    let mut agent = Client::connect(broker.addr, &env.ca, &agent_id).await;
    open_or_refusal::<CardAck>(&agent.call(&CardUnlist { version: 3 }).await).unwrap();
    agent.close().await;
    broker.stop().await;
    let broker = env.start(start()).await;
    let https = Https::new(broker.addr, &env.ca);
    assert!(
        search(&https, "relister").await.is_empty(),
        "unlisted after the restart"
    );
    broker.stop().await;
}

/// A broker process that dies right after a listing's durable journal append (before applying
/// it) lists the principal with its journaled card once restarted (JNL-19-STARTUP-REPAIR).
async fn card_through_crash(env: Env) {
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let agent_id = env.org.identity();
    let process = Process::spawn(&config, Some("journal.after_append=crash"), false).await;
    let mut agent = Client::connect(process.addr, &env.ca, &agent_id).await;
    let card = principal_card(&agent_id, 1, WakeTier::D, "Survivor");
    assert!(
        agent
            .try_call(&CardPublish { card: card.clone() })
            .await
            .is_none(),
        "the broker died before acknowledging"
    );
    let mut process = process;
    assert!(!process.exit().await.success());

    let process = Process::spawn(&config, None, false).await;
    let https = Https::new(process.addr, &env.ca);
    let listed = search(&https, "survivor").await;
    assert_eq!(listed, vec![card], "the listing and its card both survived");
    process.stop().await;
}

/// How often one principal joins spaces is limited, whoever admits it (§13.3). It is charged for
/// what its own device signed, once each: not for being named, not for a signature that whoever
/// admitted it uses again, and not for a commit that is refused for somebody else in it.
async fn joins(env: Env) {
    let broker = env
        .start(Start {
            rates: RateLimits {
                joins: Rate {
                    count: 2,
                    per_ms: 3_600_000,
                },
                ..RateLimits::default()
            },
            ..Start::default()
        })
        .await;
    let (rival_id, owner_id) = (env.org.identity(), env.org.identity());
    let (busy, idle) = (env.org.identity(), env.org.identity());
    for id in [&busy, &idle] {
        broker
            .running
            .kt_append(
                rtk_kt::LookupIdentifier::Principal(id.principal),
                kt_entry_of(id.principal, &id.credential, &[&id.certificate]),
            )
            .await;
    }
    let mut rival = Client::connect(broker.addr, &env.ca, &rival_id).await;
    for round in 0..3 {
        let space = create_space(&mut rival).await;
        let add = commit(&rival_id, space, 0, Generation(1), &[&busy], &[]);
        let reply = rival.call(&add).await;
        assert_eq!(
            retry_after(&reply).is_some(),
            round == 2,
            "what nobody signed for is the committer's own"
        );
    }
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let joins = |space, id: &Identity| permitted_commit(&owner_id, id, space, 0, broker.id);
    let accepted =
        |reply: &rtk_proto::Frame| open_or_refusal::<rtk_proto::SendAccepted>(reply).unwrap();
    let space = create_space(&mut owner).await;
    let first = joins(space, &busy);
    accepted(&owner.call(&first).await);
    // Removed and added again by what it signed the first time.
    let remove = commit(&owner_id, space, 1, Generation(1), &[], &[busy.device]);
    accepted(&owner.call(&remove).await);
    let mut again = commit(&owner_id, space, 2, Generation(1), &[&busy], &[]);
    again.consents = first.consents.clone();
    again.permissions = first.permissions.clone();
    again.welcome = first.welcome.clone();
    accepted(&owner.call(&again).await);
    let space = create_space(&mut owner).await;
    accepted(&owner.call(&joins(space, &busy)).await);
    let space = create_space(&mut owner).await;
    assert!(
        retry_after(&owner.call(&joins(space, &busy)).await).is_some(),
        "a third space within the hour that it agreed to join"
    );
    // Whoever is refused together with it is charged nothing.
    for _ in 0..3 {
        let mut both = commit(&owner_id, space, 0, Generation(1), &[&idle, &busy], &[]);
        permit(&mut both, &[&idle, &busy], space, broker.id);
        assert!(retry_after(&owner.call(&both).await).is_some());
    }
    for _ in 0..2 {
        let space = create_space(&mut owner).await;
        accepted(&owner.call(&joins(space, &idle)).await);
    }
    rival.close().await;
    owner.close().await;
    broker.stop().await;
}

/// Join requests go only to Listed or Unlisted spaces that accept them and land as notices in
/// the members' airlock; an invite-only space refuses them (T-JM-2). Exceeding the per-identity
/// join-request rate is refused `not-admitted` while an identity of another org is unaffected,
/// and a probationary identity gets a smaller rate (DISC-13.3-ABUSE, T-JR-3). A probationary
/// member never multicasts a wake: one waking two principals is denied `no-right` for both,
/// while its wake of one principal is granted.
async fn join_requests(env: Env) {
    let other_org = Org::new(false);
    let probation = Org::new(true);
    let rates = RateLimits {
        join_requests: Rate {
            count: 4,
            per_ms: 3_600_000,
        },
        ..RateLimits::default()
    };
    let broker = env
        .start(Start {
            rates,
            trust: Some(vec![
                env.org.anchor.clone(),
                other_org.anchor.clone(),
                probation.anchor.clone(),
            ]),
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let open = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(owner_id.principal);
    policy.visibility = Discoverability::Listed;
    policy.join_mode = JoinMode::RequestToJoin;
    policy.card = Some(space_card(&owner_id, open, "Open", "join us"));
    let reply = owner
        .call(&SpaceCreate {
            space: open,
            epoch: 0,
            policy,
            retention: None,
        })
        .await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&reply).unwrap();
    resume(&mut owner, open, 0).await;
    policy_notice(&mut owner).await;

    let plain_id = env.org.identity();
    let mut plain_member = Client::connect(broker.addr, &env.ca, &plain_id).await;
    add_members(&mut owner, open, 0, &[&plain_id]).await;
    let closed = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(owner_id.principal);
    policy.visibility = Discoverability::Listed;
    policy.join_mode = JoinMode::InviteOnly;
    policy.card = Some(space_card(&owner_id, closed, "Closed", "invite only"));
    let reply = owner
        .call(&SpaceCreate {
            space: closed,
            epoch: 0,
            policy,
            retention: None,
        })
        .await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&reply).unwrap();
    let private = create_space(&mut owner).await;

    let requester_id = env.org.identity();
    let mut requester = Client::connect(broker.addr, &env.ca, &requester_id).await;
    let submit = |space: SpaceId, n: u8| JoinRequestSubmit {
        space,
        sealed: vec![n; 48],
        request: rtk_types::RequestId::from_bytes([n; 16]),
        response: None,
        recipient: None,
    };
    let reply = requester.call(&submit(closed, 0)).await;
    assert_eq!(refused(&reply), Outcome::NotAdmitted, "invite-only");
    let reply = requester.call(&submit(private, 0)).await;
    assert_eq!(
        refused(&reply),
        Outcome::NotFound,
        "a private space does not exist"
    );
    for n in 1..=4u8 {
        let reply = requester.call(&submit(open, n)).await;
        let accepted: Accepted = open_or_refusal(&reply).unwrap();
        assert!(accepted.seq.is_some());
    }
    let reply = requester.call(&submit(open, 5)).await;
    assert_eq!(refused(&reply), Outcome::NotAdmitted, "per-identity rate");

    let mut stranger = Client::connect(broker.addr, &env.ca, &other_org.identity()).await;
    let reply = stranger.call(&submit(open, 6)).await;
    open_or_refusal::<Accepted>(&reply).expect("another org is unaffected");

    let mut newcomer = Client::connect(broker.addr, &env.ca, &probation.identity()).await;
    let reply = newcomer.call(&submit(open, 7)).await;
    open_or_refusal::<Accepted>(&reply).unwrap();
    let reply = newcomer.call(&submit(open, 8)).await;
    assert_eq!(
        refused(&reply),
        Outcome::NotAdmitted,
        "a probationary identity gets a quarter of the rate"
    );

    // The owner's airlock: every accepted request, as untrusted data naming its requester.
    let mut requesters = Vec::new();
    while requesters.len() < 6 {
        let frame = owner.next(WAIT).await.expect("join-request notices");
        if let Ok(NoticeDeliver {
            notice: Notice::JoinRequest {
                requester, sealed, ..
            },
            annotation,
            ..
        }) = frame.open::<NoticeDeliver>()
        {
            annotation.verify(&broker.key).unwrap();
            assert_eq!(sealed.len(), 48);
            requesters.push(requester);
        }
    }
    assert_eq!(
        requesters
            .iter()
            .filter(|p| **p == requester_id.principal)
            .count(),
        4
    );

    // A response handoff is authorized by the approver's admission right and remains available
    // to the requester after the submitting session has gone away. A plain member cannot inject
    // or replace the handoff for the same request.
    let request = rtk_types::RequestId::from_bytes([1; 16]);
    let invalid = JoinRequestSubmit {
        space: open,
        request,
        sealed: Vec::new(),
        response: Some(vec![9; 32]),
        recipient: Some(requester_id.principal),
    };
    assert_eq!(
        refused(&plain_member.call(&invalid).await),
        Outcome::PolicyDenied,
        "membership alone does not grant admit or invite"
    );
    let poll = JoinRequestSubmit {
        response: None,
        recipient: None,
        ..invalid.clone()
    };
    assert_eq!(
        refused(&plain_member.call(&poll).await),
        Outcome::PolicyDenied,
        "a foreign member cannot poll another request"
    );
    let response = vec![7; 32];
    let reply = owner
        .call(&JoinRequestSubmit {
            space: open,
            sealed: Vec::new(),
            request,
            response: Some(response.clone()),
            recipient: Some(requester_id.principal),
        })
        .await;
    open_or_refusal::<Accepted>(&reply).expect("authorized response handoff");
    let reply = requester
        .call(&JoinRequestSubmit {
            space: open,
            sealed: Vec::new(),
            request,
            response: None,
            recipient: None,
        })
        .await;
    assert_eq!(
        open_or_refusal::<Accepted>(&reply).unwrap().data,
        Some(response)
    );
    let mut plain = Client::connect(broker.addr, &env.ca, &other_org.identity()).await;
    let reply = plain
        .call(&JoinRequestSubmit {
            space: open,
            sealed: Vec::new(),
            request,
            response: Some(vec![8; 32]),
            recipient: Some(requester_id.principal),
        })
        .await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);

    let mut first = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut second = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (team, _) = space_with(&mut owner, &mut [&mut newcomer, &mut first, &mut second]).await;
    let both = Spec::text().wake(
        rtk_types::WakeLevel::Normal,
        [first.id.principal, second.id.principal],
    );
    let reply = newcomer
        .call(&message(
            &newcomer.id.clone(),
            team,
            1,
            &both,
            b"everyone up",
        ))
        .await;
    let accepted: rtk_proto::SendAccepted = open_or_refusal(&reply).unwrap();
    assert_eq!(
        accepted.wake.as_ref().map(ToString::to_string).as_deref(),
        Some("wake-denied: no-right"),
        "a probationary identity never multicasts"
    );
    let one = Spec::text().wake(rtk_types::WakeLevel::Normal, [first.id.principal]);
    let reply = newcomer
        .call(&message(&newcomer.id.clone(), team, 1, &one, b"you up"))
        .await;
    let accepted: rtk_proto::SendAccepted = open_or_refusal(&reply).unwrap();
    assert_eq!(accepted.wake, None, "one principal is no multicast");

    for client in [owner, requester, stranger, newcomer, first, second] {
        client.close().await;
    }
    broker.stop().await;
}

/// A probe: the frame it sends for a space, and what it is.
type Probe = dyn Fn(SpaceId) -> (Frame, &'static str);

/// No API enumerates spaces, principals or rosters for a non-member (DISC-13.9-NONDISCOVERABLE,
/// SEC-24-T37): a private space and an unknown identifier get byte-identical refusals on every
/// operation, both held to the uniform not-found time, and no listing endpoint exists.
async fn non_discoverability(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let private = create_space(&mut owner).await;
    send_text(&mut owner, private, 0, b"members only").await;
    let unknown = SpaceId::from_bytes(random16());

    let mut prober = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let prober_id = prober.id.clone();
    let probes: Vec<Box<Probe>> = vec![
        Box::new(|space| {
            (
                Frame::wrap(0, &rtk_broker::wire::BridgeHandoffRead { space }).unwrap(),
                "bridge handoffs",
            )
        }),
        Box::new(|space| {
            (
                Frame::wrap(
                    0,
                    &CursorRead {
                        space,
                        after: Seq(0),
                        max: 8,
                    },
                )
                .unwrap(),
                "cursor read",
            )
        }),
        Box::new(|space| {
            (
                Frame::wrap(
                    0,
                    &SessionResume {
                        cursors: vec![rtk_proto::Cursor {
                            space,
                            after: Seq(0),
                        }],
                    },
                )
                .unwrap(),
                "resume",
            )
        }),
        Box::new(move |space| {
            (
                Frame::wrap(0, &message(&prober_id, space, 0, &Spec::text(), b"x")).unwrap(),
                "send",
            )
        }),
        Box::new(|space| {
            (
                Frame::wrap(
                    0,
                    &JoinRequestSubmit {
                        space,
                        sealed: vec![1; 8],
                        request: rtk_types::RequestId::from_bytes([1; 16]),
                        response: None,
                        recipient: None,
                    },
                )
                .unwrap(),
                "join request",
            )
        }),
    ];
    for probe in &probes {
        let mut answers = Vec::new();
        for space in [private, unknown] {
            let (mut frame, what) = probe(space);
            frame.corr = 77;
            let started = std::time::Instant::now();
            prober.send_frames(vec![frame]).await;
            let reply = prober.response(77).await.unwrap();
            let took = started.elapsed();
            assert!(
                took >= Duration::from_millis(25),
                "{what}: held to the uniform time ({took:?})"
            );
            assert_eq!(refused(&reply), Outcome::NotFound, "{what}");
            answers.push(reply.encode().unwrap());
        }
        assert_eq!(answers[0], answers[1], "byte-identical refusals");
    }

    let https = Https::new(broker.addr, &env.ca);
    let baseline = https.request("GET", "/v1/unknown", Vec::new(), &[]).await;
    for path in [
        "/v1/spaces",
        "/v1/principals",
        "/v1/roster",
        "/v1/kt/entries",
        "/v1/directory/all",
        "/v1/handles",
    ] {
        let reply = https.request("GET", path, Vec::new(), &[]).await;
        assert_eq!(reply.status, 404, "{path}");
        assert_eq!(reply.body, baseline.body, "{path}");
    }
    owner.close().await;
    prober.close().await;
    broker.stop().await;
}

/// KT serving (§7.6, §13.9): an exact-match lookup returns a proof the client verifies against
/// the broker's VRF key and log; the checkpoint is signed by the log key; a consistency proof
/// links two heads; an unknown principal, a prefix and an unknown handle all get the same
/// not-found, and no listing exists (SEC-24-T37-NO-PEOPLE-SEARCH).
async fn key_transparency(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let entry = |id: &Identity| rtk_kt::KtEntry {
        principal: id.principal,
        devices: vec![id.certificate.statement.clone()],
        custodian_keys: Vec::new(),
        credentials: vec![id.credential.statement.clone()],
        controller_set: None,
        attributes: Vec::new(),
    };
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(alice.principal),
            entry(&alice),
        )
        .await;
    let https = Https::new(broker.addr, &env.ca);
    let first_head = rtk_kt::CheckpointNote::from_note(
        https
            .request("GET", "/v1/kt/checkpoint", Vec::new(), &[])
            .await
            .body,
    )
    .unwrap();
    first_head.verify_log_signature(&broker.kt_log).unwrap();

    let bob = env.org.identity();
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(bob.principal),
            entry(&bob),
        )
        .await;

    let lookup = |identifier: rtk_kt::LookupIdentifier| {
        let https = &https;
        async move {
            https
                .request(
                    "POST",
                    "/v1/kt/lookup",
                    rtk_codec::to_vec(&identifier).unwrap(),
                    &[],
                )
                .await
        }
    };
    let found = lookup(rtk_kt::LookupIdentifier::Principal(alice.principal)).await;
    assert_eq!(found.status, 200);
    let response: rtk_kt::LookupResponse = rtk_codec::from_slice(&found.body).unwrap();
    let verified = rtk_kt::verify_lookup(&response, broker.kt_vrf).unwrap();
    assert_eq!(verified.principal, alice.principal);

    let head = rtk_kt::CheckpointNote::from_note(
        https
            .request("GET", "/v1/kt/checkpoint", Vec::new(), &[])
            .await
            .body,
    )
    .unwrap();
    head.verify_log_signature(&broker.kt_log).unwrap();
    let old = first_head.head();
    let proof = https
        .request(
            "GET",
            &format!(
                "/v1/kt/consistency?size={}&root={}",
                old.size,
                data_encoding::HEXLOWER.encode(&old.root)
            ),
            Vec::new(),
            &[],
        )
        .await;
    assert_eq!(proof.status, 200);
    rtk_kt::verify_consistency(old, head.head(), &proof.body).unwrap();

    let unknown = lookup(rtk_kt::LookupIdentifier::Principal(
        rtk_types::PrincipalId::from_bytes(random16()),
    ))
    .await;
    let prefix = lookup(rtk_kt::LookupIdentifier::Handle("ali".into())).await;
    let handle = lookup(rtk_kt::LookupIdentifier::Handle("alice@example.org".into())).await;
    for reply in [&unknown, &prefix, &handle] {
        assert_eq!(reply.status, 404);
        assert_eq!(reply.body, unknown.body);
    }
    broker.stop().await;
}

/// The broker publishes a signed operator statement (§3.8) declaring its storage encryption
/// at rest and its backup retention *B* (STO-19-AT-REST-BACKUP-RETENTION), with every retention
/// category.
async fn operator_statement(env: Env) {
    let broker = env.start(Start::default()).await;
    let https = Https::new(broker.addr, &env.ca);
    let reply = https
        .request("GET", "/v1/operator-statement", Vec::new(), &[])
        .await;
    assert_eq!(reply.status, 200);
    let signed: rtk_kt::SignedOperatorStatement = rtk_codec::from_slice(&reply.body).unwrap();
    signed.verify(&broker.key).unwrap();
    let statement = &signed.statement;
    let expected = operator();
    assert_eq!(statement.at_rest_encryption, expected.at_rest_encryption);
    assert_eq!(statement.backup_retention_ms, Some(30 * 86_400_000));
    for fact in [
        "14 days",
        "28 days",
        "7 days",
        "24 hours",
        "file associations for up to 30 days after removal",
    ] {
        assert!(statement.delivery_record_retention.contains(fact));
    }
    assert_eq!(statement.client_ip_retention, expected.client_ip_retention);
    assert_eq!(
        statement.join_request_retention,
        expected.join_request_retention
    );
    assert_eq!(statement.legal_demand_policy, expected.legal_demand_policy);
    broker.stop().await;
}

/// The operator statement is entered in the release transparency log (§3.8, E-7.8-4): the broker
/// serves the log's inclusion of exactly its statement, which an endpoint checks against a fresh,
/// witnessed head of the release log. An inclusion of anything else does not start the broker,
/// and a broker without an external line has its own signed record log.
async fn statement_inclusion(env: Env) {
    let broker = env.start(Start::default()).await;
    let https = Https::new(broker.addr, &env.ca);
    let reply = https
        .request("GET", "/v1/operator-statement/inclusion", Vec::new(), &[])
        .await;
    assert_eq!(reply.status, 200);
    let first: rtk_broker::OperatorInclusion = rtk_codec::from_slice(&reply.body).unwrap();
    first
        .checkpoint
        .verify_log_signature(&broker.kt_log)
        .unwrap();
    assert_eq!(first.log_index, 0);
    rtk_kt::verify_inclusion(
        first.checkpoint.head(),
        0,
        &rtk_broker::operator_statement(&operator())
            .digest()
            .unwrap(),
        &first.inclusion_proof,
    )
    .unwrap();
    broker.stop().await;

    let origin = "rtk.test/releases";
    let release = rtk_crypto::sha256(b"release 1.0.0");
    let digest = rtk_broker::operator_statement(&operator())
        .digest()
        .unwrap();
    let log = cosigned_log(origin, &[release.to_vec(), digest.to_vec()], &log_key(7));
    let inclusion = rtk_broker::OperatorInclusion {
        origin: origin.into(),
        checkpoint: log.note.clone(),
        log_index: 1,
        inclusion_proof: log.proofs[1].clone(),
    };
    // The release's entry stands in for the statement's: it proves nothing about this broker.
    let other = rtk_broker::OperatorInclusion {
        log_index: 0,
        inclusion_proof: log.proofs[0].clone(),
        ..inclusion.clone()
    };
    let refused = env
        .try_start(Start {
            inclusion: Some(other),
            ..Start::default()
        })
        .await;
    assert!(matches!(refused, Err(rtk_broker::BrokerError::Config(_))));

    let broker = env
        .start(Start {
            inclusion: Some(inclusion.clone()),
            ..Start::default()
        })
        .await;
    let https = Https::new(broker.addr, &env.ca);
    let reply = https
        .request("GET", "/v1/operator-statement", Vec::new(), &[])
        .await;
    let signed: rtk_kt::SignedOperatorStatement = rtk_codec::from_slice(&reply.body).unwrap();
    let reply = https
        .request("GET", "/v1/operator-statement/inclusion", Vec::new(), &[])
        .await;
    assert_eq!(reply.status, 200);
    let served: rtk_broker::OperatorInclusion = rtk_codec::from_slice(&reply.body).unwrap();
    assert_eq!(served, inclusion);
    let freshness = rtk_kt::evaluate_freshness(
        &served.checkpoint,
        None,
        &[],
        &log.policy,
        now(),
        DurationMs::from_secs(3600),
        origin,
        &log_key(7).public_key(),
    )
    .unwrap();
    rtk_kt::verify_operator_statement(
        &signed,
        &broker.key,
        &freshness,
        served.log_index,
        &served.inclusion_proof,
        origin,
        now(),
    )
    .unwrap();
    broker.stop().await;

    // The broker process takes the inclusion of its configured statement from its configuration.
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let base = std::fs::read_to_string(&config).unwrap();
    // The broker previously made the same declaration under an earlier
    // key. Returning to it must refresh its signature for later readers.
    let prior =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Broker);
    let past = rtk_broker::BrokerConfig::parse(&base.replace("7 days", "9 days")).unwrap();
    let past =
        rtk_kt::sign_operator_statement(rtk_broker::operator_statement(&past.operator), &prior)
            .unwrap();
    std::fs::write(
        state.join("operator-statements.rce"),
        rtk_codec::to_vec(&vec![(past.statement.digest().unwrap(), past)]).unwrap(),
    )
    .unwrap();
    let mut previous: Option<rtk_kt::LogHead> = None;
    for (days, index) in [(7, 0), (7, 0), (9, 1), (7, 2)] {
        std::fs::write(&config, base.replace("7 days", &format!("{days} days"))).unwrap();
        let process = Process::spawn(&config, None, false).await;
        let https = Https::new(process.addr, &env.ca);
        let reply = https
            .request("GET", "/v1/operator-statement/inclusion", Vec::new(), &[])
            .await;
        assert_eq!(reply.status, 200);
        let proof: rtk_broker::OperatorInclusion = rtk_codec::from_slice(&reply.body).unwrap();
        let reply = https
            .request("GET", "/v1/operator-statement", Vec::new(), &[])
            .await;
        let signed: rtk_kt::SignedOperatorStatement = rtk_codec::from_slice(&reply.body).unwrap();
        assert_eq!(signed.statement.client_ip_retention, format!("{days} days"));
        assert_eq!(proof.log_index, index);
        let head = proof.checkpoint.head();
        assert_eq!(head.size, index + 1);
        rtk_kt::verify_inclusion(
            head,
            index,
            &signed.statement.digest().unwrap(),
            &proof.inclusion_proof,
        )
        .unwrap();
        if let Some(old) = previous {
            let path = format!(
                "/v1/operator-statement/consistency?size={}&root={}",
                old.size,
                data_encoding::HEXLOWER.encode(&old.root)
            );
            let reply = https.request("GET", &path, Vec::new(), &[]).await;
            assert_eq!(reply.status, 200);
            rtk_kt::verify_consistency(&old, head, &reply.body).unwrap();
        }
        previous = Some(head.clone());
        // A monitor that saw only the first terms reads what was said since, with proofs (§3.8).
        let reply = https
            .request(
                "GET",
                "/v1/operator-statement/earlier?after=0",
                Vec::new(),
                &[],
            )
            .await;
        assert_eq!(reply.status, 200);
        let earlier: Vec<rtk_broker::OperatorEntry> = rtk_codec::from_slice(&reply.body).unwrap();
        assert_eq!(earlier.len() as u64, index.saturating_sub(1));
        for entry in earlier {
            let said = entry.statement.unwrap();
            let keys =
                rtk_broker::BrokerKeys::load_or_create(&state, rtk_broker::KT_KEY_NAME).unwrap();
            said.verify(&keys.verifying_key()).unwrap();
            assert_eq!(said.statement.client_ip_retention, "9 days");
            rtk_kt::verify_inclusion(
                head,
                entry.log_index,
                &said.statement.digest().unwrap(),
                &entry.inclusion_proof,
            )
            .unwrap();
        }
        process.stop().await;
    }
    let operator = rtk_broker::config::BrokerConfig::load(&config)
        .unwrap()
        .operator;
    let digest = rtk_broker::operator_statement(&operator).digest().unwrap();
    let log = cosigned_log(origin, &[release.to_vec(), digest.to_vec()], &log_key(7));
    let inclusion = rtk_broker::OperatorInclusion {
        origin: origin.into(),
        checkpoint: log.note,
        log_index: 1,
        inclusion_proof: log.proofs[1].clone(),
    };
    std::fs::write(
        state.join("inclusion.rce"),
        rtk_codec::to_vec(&inclusion).unwrap(),
    )
    .unwrap();
    let cadence = "transparency_report_cadence = \"yearly\"\n";
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains(cadence));
    std::fs::write(
        &config,
        text.replace(
            cadence,
            &format!("{cadence}inclusion = \"inclusion.rce\"\n"),
        ),
    )
    .unwrap();
    let process = Process::spawn(&config, None, false).await;
    let reply = Https::new(process.addr, &env.ca)
        .request("GET", "/v1/operator-statement/inclusion", Vec::new(), &[])
        .await;
    assert_eq!(reply.status, 200);
    let served: rtk_broker::OperatorInclusion = rtk_codec::from_slice(&reply.body).unwrap();
    assert_eq!(served, inclusion);
    process.stop().await;
    std::fs::write(&config, base).unwrap();
    assert!(!Process::refused(&config).await.0.success());
}

async fn join_cap(env: Env) {
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let clock = Arc::new(rtk_env::ManualClock::new(now));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            limits: rtk_broker::config::Limits {
                space_mailbox: 2,
                airlock_window_ms: DurationMs::from_days(21).as_millis(),
                ..Default::default()
            },
            rates: RateLimits {
                join_requests: Rate {
                    count: 100,
                    per_ms: 1000,
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .await;
    let owner_id = env.org.identity();
    let requester_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut requester = Client::connect(broker.addr, &env.ca, &requester_id).await;
    let space = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(owner_id.principal);
    policy.visibility = Discoverability::Listed;
    policy.join_mode = JoinMode::RequestToJoin;
    policy.card = Some(space_card(
        &owner_id,
        space,
        "Join cap",
        "bounded live airlock",
    ));
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(
        &owner
            .call(&SpaceCreate {
                space,
                epoch: 0,
                policy,
                retention: None,
            })
            .await,
    )
    .unwrap();
    let submit = |n| JoinRequestSubmit {
        space,
        request: rtk_types::RequestId::from_bytes([n; 16]),
        sealed: vec![n; 48],
        response: None,
        recipient: None,
    };
    for n in [1, 2] {
        open_or_refusal::<Accepted>(&requester.call(&submit(n)).await).unwrap();
    }
    open_or_refusal::<Accepted>(&requester.call(&submit(1)).await)
        .expect("retry succeeds while at the cap");
    assert_eq!(
        refused(&requester.call(&submit(3)).await),
        Outcome::Overloaded
    );
    let decline = JoinRequestSubmit {
        space,
        request: submit(1).request,
        sealed: Vec::new(),
        response: Some(b"ratatoskr.join.declined".to_vec()),
        recipient: Some(requester_id.principal),
    };
    open_or_refusal::<Accepted>(&owner.call(&decline).await).unwrap();
    open_or_refusal::<Accepted>(&owner.call(&decline).await)
        .expect("a repeated decision is idempotent");
    use rtk_retention::audit::{AuditKind, AuditSubject};
    let events = broker.audited(space).await;
    let decisions: Vec<_> = events
        .iter()
        .filter(|event| event.kind == AuditKind::JoinRequestDecided)
        .collect();
    assert_eq!(decisions.len(), 1);
    assert_eq!(
        decisions[0].subject,
        AuditSubject::Principal(requester_id.principal)
    );
    assert_eq!(decisions[0].actor, Some(owner_id.device));
    open_or_refusal::<Accepted>(&requester.call(&submit(3)).await)
        .expect("decline releases a live slot");
    // Closing and opening fresh authenticated sessions avoids expiring the session itself.
    owner.close().await;
    requester.close().await;
    clock.advance(DurationMs::from_days(14));
    let mut requester = Client::connect(broker.addr, &env.ca, &requester_id).await;
    assert_eq!(
        refused(&requester.call(&submit(4)).await),
        Outcome::Overloaded
    );
    requester.close().await;
    clock.advance(DurationMs::from_days(7));
    let mut requester = Client::connect(broker.addr, &env.ca, &requester_id).await;
    open_or_refusal::<Accepted>(&requester.call(&submit(4)).await)
        .expect("expired entries release live slots");
    requester.close().await;
    broker.stop().await;
    env.before_first_audit();
    let broker = env.start(Start::default()).await;
    let recovered = broker.audited(space).await;
    assert_eq!(
        recovered
            .iter()
            .filter(|e| e.kind == AuditKind::JoinRequestDecided)
            .collect::<Vec<_>>(),
        decisions
    );
    broker.stop().await;
}

/// A request lapses after 14 days (§13.9). Whoever was let in before that and was away finds the
/// Welcome for 14 days more. Whoever was not let in finds nothing, and neither does whoever was
/// removed meanwhile.
async fn welcome_is_kept(env: Env) {
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let clock = Arc::new(rtk_env::ManualClock::new(now));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            rates: RateLimits {
                join_requests: Rate {
                    count: 100,
                    per_ms: 1000,
                },
                ..Default::default()
            },
            ..Default::default()
        })
        .await;
    let owner_id = env.org.identity();
    let requester_id = env.org.identity();
    let removed_id = env.org.identity();
    let waiting_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut requester = Client::connect(broker.addr, &env.ca, &requester_id).await;
    let mut removed = Client::connect(broker.addr, &env.ca, &removed_id).await;
    let mut waiting = Client::connect(broker.addr, &env.ca, &waiting_id).await;
    let space = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(owner_id.principal);
    policy.visibility = Discoverability::Listed;
    policy.join_mode = JoinMode::RequestToJoin;
    policy.card = Some(space_card(&owner_id, space, "Kept", "for who is away"));
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(
        &owner
            .call(&SpaceCreate {
                space,
                epoch: 0,
                policy,
                retention: None,
            })
            .await,
    )
    .unwrap();
    let step =
        |n: u8, sealed: &[u8], answer: Option<(&str, rtk_types::PrincipalId)>| JoinRequestSubmit {
            space,
            request: rtk_types::RequestId::from_bytes([n; 16]),
            sealed: sealed.to_vec(),
            response: answer.map(|(said, _)| said.as_bytes().to_vec()),
            recipient: answer.map(|(_, to)| to),
        };
    for (n, asks) in [(1, &mut requester), (2, &mut removed), (3, &mut waiting)] {
        let to = asks.id.principal;
        open_or_refusal::<Accepted>(&asks.call(&step(n, &[n; 48], None)).await).unwrap();
        let invitation = step(n, &[], Some(("invitation", to)));
        open_or_refusal::<Accepted>(&owner.call(&invitation).await).unwrap();
        if n != 3 {
            let offer = step(n, &[], Some(("offer", owner_id.principal)));
            open_or_refusal::<Accepted>(&asks.call(&offer).await).unwrap();
        }
    }
    add_members(&mut owner, space, 0, &[&requester_id, &removed_id]).await;
    for (n, to) in [(1, &requester_id), (2, &removed_id)] {
        let welcome = step(n, &[], Some(("welcome", to.principal)));
        open_or_refusal::<Accepted>(&owner.call(&welcome).await).unwrap();
    }
    let remove = commit(
        &owner_id,
        space,
        1,
        Generation(1),
        &[],
        &[removed_id.device],
    );
    open_or_refusal::<rtk_proto::SendAccepted>(&owner.call(&remove).await).unwrap();
    for client in [owner, requester, removed, waiting] {
        client.close().await;
    }

    clock.advance(DurationMs::from_days(14));
    // Making room for another request drops what lapsed, and not what is kept.
    let other_id = env.org.identity();
    let mut other = Client::connect(broker.addr, &env.ca, &other_id).await;
    open_or_refusal::<Accepted>(&other.call(&step(4, &[4; 48], None)).await).unwrap();
    other.close().await;
    let mut requester = Client::connect(broker.addr, &env.ca, &requester_id).await;
    let kept: Accepted =
        open_or_refusal(&requester.call(&step(1, &[], None)).await).expect("the Welcome is kept");
    assert_eq!(kept.data.as_deref(), Some(&b"welcome"[..]));
    requester.close().await;
    for (n, id) in [(2, &removed_id), (3, &waiting_id)] {
        let mut client = Client::connect(broker.addr, &env.ca, id).await;
        let nothing = client.call(&step(n, &[], None)).await;
        assert_eq!(refused(&nothing), Outcome::NotFound, "request {n}");
        client.close().await;
    }

    clock.advance(DurationMs::from_days(14));
    let mut requester = Client::connect(broker.addr, &env.ca, &requester_id).await;
    let gone = requester.call(&step(1, &[], None)).await;
    assert_eq!(refused(&gone), Outcome::NotFound);
    requester.close().await;
    broker.stop().await;
}

async fn join_poll_reads_while_a_writer_is_held(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let requester_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut requester = Client::connect(broker.addr, &env.ca, &requester_id).await;
    let space = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(owner_id.principal);
    policy.visibility = Discoverability::Listed;
    policy.join_mode = JoinMode::RequestToJoin;
    policy.card = Some(space_card(
        &owner_id,
        space,
        "Read polls",
        "no writer fence",
    ));
    let created: rtk_broker::wire::SpaceCreated = open_or_refusal(
        &owner
            .call(&SpaceCreate {
                space,
                epoch: 0,
                policy,
                retention: None,
            })
            .await,
    )
    .unwrap();
    let request = rtk_types::RequestId::from_bytes([82; 16]);
    open_or_refusal::<Accepted>(
        &requester
            .call(&JoinRequestSubmit {
                space,
                request,
                sealed: vec![82; 48],
                response: None,
                recipient: None,
            })
            .await,
    )
    .unwrap();
    let reply_bytes = vec![83; 32];
    open_or_refusal::<Accepted>(
        &owner
            .call(&JoinRequestSubmit {
                space,
                request,
                sealed: vec![],
                response: Some(reply_bytes.clone()),
                recipient: Some(requester_id.principal),
            })
            .await,
    )
    .unwrap();
    async fn exercise<P: rtk_store::PrimaryStore>(
        primary: P,
        client: &mut Client,
        space: SpaceId,
        request: rtk_types::RequestId,
        lease: rtk_store::SequencerLease,
        expected: Vec<u8>,
    ) {
        let writer = primary.sequenced(space, lease).await.unwrap();
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            client.call(&JoinRequestSubmit {
                space,
                request,
                sealed: vec![],
                response: None,
                recipient: None,
            }),
        )
        .await;
        drop(writer);
        let response: Accepted =
            open_or_refusal(&response.expect("a join poll must not acquire the writer session"))
                .unwrap();
        assert_eq!(response.data, Some(expected));
    }
    let lease = rtk_store::SequencerLease::new(created.generation, broker.id);
    let stores = Stores::main(&env);
    match env.backend {
        Backend::Sqlite => {
            exercise(
                rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap(),
                &mut requester,
                space,
                request,
                lease,
                reply_bytes,
            )
            .await
        }
        Backend::Postgres => {
            exercise(
                rtk_store_pg::PostgresPrimaryStore::from_pool(
                    env.pg.as_ref().unwrap().pool(&stores.primary, 4),
                )
                .await
                .unwrap(),
                &mut requester,
                space,
                request,
                lease,
                reply_bytes,
            )
            .await
        }
    }
    owner.close().await;
    requester.close().await;
    broker.stop().await;
}
