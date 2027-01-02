//! The journal is the commit point (§19): an authority event whose durable append landed is in
//! force even when applying it to the primary failed, and nothing acts on the primary's stale
//! view in between. The test sets failpoints in this process, so this binary holds this one
//! test, which runs SQLite and then PostgreSQL, and nothing else hits the failpoints.

mod common;

use common::*;
use rtk_broker::SpacePolicy;
use rtk_broker::wire::{AuthorityAck, PolicyChange, RevokeSubmit};
use rtk_env::failpoints::{self, Action};
use rtk_proto::{CursorEnd, CursorRead, RevocationId, RevocationTarget, SendAccepted};
use rtk_testkit::boxed;
use rtk_types::{Generation, Outcome, Seq};

/// The next policy generation, in which `member` holds a role without `send`.
fn without_send(owner: &Identity, member: &Identity, generation: u64) -> SpacePolicy {
    let mut policy = SpacePolicy::new_private(owner.principal);
    policy.generation = Generation(generation);
    policy.roles.insert(
        "reader".into(),
        [rtk_policy::Right::new("read").unwrap()]
            .into_iter()
            .collect(),
    );
    policy
        .assignments
        .insert(member.principal, ["reader".to_owned()].into());
    policy
}

async fn scenario(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let (space, added) = space_with(&mut owner, &mut [&mut member]).await;
    let text = |generation| Spec {
        policy_generation: Generation(generation),
        ..Spec::text()
    };

    // A status committed before its session-close effect failed must restrict the still-live
    // session at the next action boundary, including principal operations outside space actors.
    let status = env.org.principal_status(member_id.principal, 1, true);
    failpoints::set("broker.after_authority_commit", Action::Error);
    assert_eq!(
        refused(&owner.call(&status).await),
        Outcome::JournalUnavailable
    );
    failpoints::remove("broker.after_authority_commit");
    assert_eq!(
        refused(
            &member
                .call(&rtk_broker::wire::CardPublish {
                    card: principal_card(&member_id, 1, rtk_types::WakeTier::D, "Restricted"),
                })
                .await
        ),
        Outcome::PolicyDenied
    );

    // The append lands and its application fails: the event is committed (the append is the
    // commit point), so it is answered as committed and in force at once.
    failpoints::set("journal.after_append", Action::Error);
    let reply = owner
        .call(&PolicyChange {
            space,
            policy: without_send(&owner_id, &member_id, 2),
        })
        .await;
    failpoints::remove("journal.after_append");
    let ack: AuthorityAck = open_or_refusal(&reply).expect("committed at its append");
    assert!(!ack.deduplicated);
    let reply = member
        .call(&message(&member_id, space, 1, &text(1), b"old view"))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::PolicyInputStale,
        "the old policy generation is gone"
    );
    let reply = member
        .call(&message(&member_id, space, 1, &text(2), b"no send"))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::PolicyDenied,
        "the downgrade is in force"
    );

    // The append lands and nothing can apply it: the space refuses everything that depends on
    // its policy until the journal is applied, then the new generation is in force.
    failpoints::set("journal.after_domain_write", Action::Error);
    let mut generation_three = without_send(&owner_id, &member_id, 3);
    generation_three.max_hops = 3;
    let reply = owner
        .call(&PolicyChange {
            space,
            policy: generation_three,
        })
        .await;
    assert_eq!(refused(&reply), Outcome::JournalUnavailable);
    let reply = owner
        .call(&message(&owner_id, space, 1, &text(2), b"stale view"))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::JournalUnavailable,
        "nothing is decided from the stale view"
    );
    let read = member
        .call(&CursorRead {
            space,
            after: Seq(added),
            max: 8,
        })
        .await;
    assert!(
        read.open::<CursorEnd>().is_ok() || Item::from_frame(&read).is_some(),
        "cursor reads are served"
    );
    failpoints::remove("journal.after_domain_write");
    let reply = owner
        .call(&message(&owner_id, space, 1, &text(2), b"stale view"))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::PolicyInputStale,
        "once applied, the third generation is in force"
    );
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message(&owner_id, space, 1, &text(3), b"current"))
            .await,
    )
    .unwrap();
    assert!(!accepted.deduplicated);

    // A revocation whose append lands but cannot be applied: the principal's sessions cannot be
    // judged (fail closed) until it is applied, then the device is revoked.
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    failpoints::set("journal.after_domain_write", Action::Error);
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: laptop_id.principal,
            device: phone_id.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    assert_eq!(
        refused(&laptop.call(&revoke).await),
        Outcome::JournalUnavailable
    );
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &phone_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::JournalUnavailable),
        "the device's standing cannot be judged"
    );
    failpoints::remove("journal.after_domain_write");
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &phone_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied),
        "the committed revocation is in force"
    );
    let ack: AuthorityAck = open_or_refusal(&laptop.call(&revoke).await).unwrap();
    assert!(ack.deduplicated, "the retry gets the committed event");

    laptop.close().await;
    owner.close().await;
    member.close().await;
    broker.stop().await;
}

// The blocked worker must hand its local tasks and I/O driver back to
// Tokio before signalling arrival. The close uses a new TLS connection.
fn hold_commit(name: &str) -> failpoints::SleepHandle {
    failpoints::set_sleep_with(name, 60_000, |wait| tokio::task::block_in_place(wait))
}

async fn close_during_pause(https: &Https, pause: &failpoints::SleepHandle) {
    use rtk_proto::Frame;
    // The serial driver runs on the test thread, outside the worker pool.
    // Wait here before doing any database I/O on the paused runtime.
    assert!(pause.wait_until_held(WAIT));
    https
        .frames(vec![
            Frame::wrap(2, &rtk_proto::SessionClose { reason: None }).unwrap(),
        ])
        .await;
    // A successful POST alone could carry a refused close. A new
    // authenticated poll must no longer find this session.
    let poll = https.authed("GET", "/v1/poll?wait_ms=1", Vec::new()).await;
    assert_eq!(poll.status, 401, "the session must be gone before release");
    assert!(pause.is_held(), "the session closed during the pause");
}

/// Closing an HTTPS session while its authority append is durable must not expose the old
/// policy. Observe the durable row and hold application until the session closes.
async fn cancelled_authority(env: Env) {
    use rtk_proto::Frame;
    use std::sync::Arc;
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let member_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    owner.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&owner_id).await.unwrap();
    let https = Arc::new(https);
    let scope = SqlParam::Bytes(rtk_codec::to_vec(&rtk_proto::Scope::Space(space)).unwrap());
    let sql = "SELECT count(*) FROM journal_entries WHERE scope = $1";
    let before = env
        .query_count(Db::Authority, sql, std::slice::from_ref(&scope))
        .await;
    let pause = hold_commit("journal.after_append");
    let client = https.clone();
    let change = PolicyChange {
        space,
        policy: without_send(&owner_id, &member_id, 2),
    };
    let pending =
        tokio::spawn(async move { client.frames(vec![Frame::wrap(1, &change).unwrap()]).await });
    close_during_pause(&https, &pause).await;
    assert!(
        env.query_count(Db::Authority, sql, std::slice::from_ref(&scope))
            .await
            > before,
        "commit is durable before release"
    );
    assert!(pause.is_held());
    failpoints::remove("journal.after_append");
    pending.await.unwrap();
    let response = member
        .call(&message(
            &member_id,
            space,
            1,
            &Spec::text(),
            b"must obey the committed downgrade",
        ))
        .await;
    assert_eq!(refused(&response), Outcome::PolicyInputStale);
    let mut current = Spec::text();
    current.policy_generation = Generation(2);
    assert_eq!(
        refused(
            &member
                .call(&message(
                    &member_id,
                    space,
                    1,
                    &current,
                    b"denied under current policy"
                ))
                .await
        ),
        Outcome::PolicyDenied
    );
    member.close().await;
    broker.stop().await;
}

async fn revoked_session_after_interrupted_close(env: Env) {
    use rtk_proto::Frame;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Service(AtomicUsize);
    impl rtk_broker::FrameService for Service {
        fn handle(
            &self,
            request: rtk_broker::ServiceRequest,
        ) -> rtk_broker::Pending<'_, Vec<Frame>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { vec![request.frame] })
        }
    }
    let service = Arc::new(Service(AtomicUsize::new(0)));
    let cap: rtk_types::CapabilityId = rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap();
    let broker = env
        .start(Start {
            services: vec![(cap.clone(), "service.effect", service.clone())],
            ..Start::default()
        })
        .await;
    for delivery in [false, true] {
        let id = env.org.identity();
        let mut https = Https::new(broker.addr, &env.ca);
        https.establish(&id).await.unwrap();
        let operation = Frame {
            cap: cap.clone(),
            op: "service.effect".into(),
            corr: 8,
            body: Vec::new(),
        };
        let mut owner = None;
        if delivery {
            let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
            let space = create_space(&mut sender).await;
            let joined = add_members(&mut sender, space, 0, &[&id]).await;
            https
                .frames(vec![
                    Frame::wrap(
                        1,
                        &rtk_proto::SessionResume {
                            cursors: vec![rtk_proto::Cursor {
                                space,
                                after: Seq(joined),
                            }],
                        },
                    )
                    .unwrap(),
                ])
                .await;
            assert!(https.poll(50).await.is_empty());
            send_text(&mut sender, space, 1, b"queued before revocation").await;
            owner = Some(sender);
        } else {
            https.frames(vec![operation.clone()]).await;
            assert_eq!(service.0.load(Ordering::SeqCst), 1);
        }
        failpoints::set("broker.after_authority_commit", Action::Error);
        let reply = https
            .frames(vec![
                Frame::wrap(
                    2,
                    &RevokeSubmit {
                        id: RevocationId::from_bytes(random16()),
                        target: RevocationTarget::Device {
                            principal: id.principal,
                            device: id.device,
                        },
                        compromised_since: None,
                        requested_at: now(),
                    },
                )
                .unwrap(),
            ])
            .await;
        failpoints::remove("broker.after_authority_commit");
        assert_eq!(refused(&reply[0]), Outcome::JournalUnavailable);
        let replies = if delivery {
            https.poll(1).await
        } else {
            https.frames(vec![operation]).await
        };
        assert!(
            replies
                .iter()
                .all(|frame| frame.open::<rtk_proto::Deliver>().is_err())
        );
        assert!(replies.iter().any(|frame| {
            frame
                .open::<rtk_proto::Refused>()
                .is_ok_and(|reply| reply.outcome == Outcome::PolicyDenied)
                || frame.open::<rtk_proto::SessionClose>().is_ok()
        }));
        assert_eq!(
            service.0.load(Ordering::SeqCst),
            1,
            "revoked authority never reaches the service"
        );
        if let Some(owner) = owner {
            owner.close().await;
        }
    }
    broker.stop().await;
}

/// A revocation committed through an apply failure still reaches a peer after restoring an
/// older primary (§18.6, §19). The credential required for federation comes from the journal.
async fn revocation_through_a_failed_apply(env: Env) {
    use common::peers::{PeerCa, Site, wait_peered};
    let ca = PeerCa::new();
    let b_org = Org::new(false);
    let mut a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let b_site = Site::other(&env, &ca, "b.peers.test", b_org.id, "b.example").await;
    let options = || Start {
        trust: Some(vec![env.org.anchor.clone(), b_org.anchor.clone()]),
        ..Start::default()
    };
    let a = a_site
        .start(&env, vec![b_site.as_peer(&ca)], options())
        .await;
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let mut laptop = Client::connect(a.addr, &env.ca, &laptop_id).await;
    failpoints::set("journal.after_domain_write", Action::Error);
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: laptop_id.principal,
            device: phone_id.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    assert_eq!(
        refused(&laptop.call(&revoke).await),
        Outcome::JournalUnavailable
    );
    failpoints::remove("journal.after_domain_write");
    assert_eq!(
        Client::establish(a.addr, &env.ca, &phone_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied),
        "committed, and applied once the journal could be"
    );

    laptop.close().await;
    a.stop().await;
    let backup = Stores::named(&env, "revocation-backup").await;
    a_site.stores.primary = backup.primary;
    let a = a_site
        .start(&env, vec![b_site.as_peer(&ca)], options())
        .await;
    assert_eq!(
        Client::establish(a.addr, &env.ca, &phone_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied),
        "the journal reconstructs revocation state in an older primary"
    );
    let b = b_site
        .start(&env, vec![a_site.as_peer(&ca)], options())
        .await;
    wait_peered(&a, b_site.id()).await;
    let scope = SqlParam::Bytes(
        rtk_codec::to_vec(&rtk_proto::Scope::Principal(laptop_id.principal)).unwrap(),
    );
    let deadline = tokio::time::Instant::now() + WAIT;
    while env
        .query_count_in(
            &b_site.stores,
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            std::slice::from_ref(&scope),
        )
        .await
        < 1
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the revocation reached the peer that linked up later"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    a.stop().await;
    b.stop().await;
}

/// A peer's revocation that this broker could not apply for a passing reason (its journal was
/// unavailable) is not dropped while the link stays up (§18.6): the link is reset, and the
/// revocation sent again when the peer links up commits.
async fn foreign_revocation_through_an_unavailable_journal(env: Env) {
    use common::peers::{FakePeer, PeerCa, Site, wait_peered};
    let f_org = Org::new(false);
    let ca = PeerCa::new();
    let a_site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let key = FakePeer::key_below(a_site.id());
    let cert = ca.issue("f.peers.test");
    let pin = rtk_broker::federation::Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: std::net::SocketAddr::from(([127, 0, 0, 1], rtk_testkit::free_port())),
        roots: vec![ca.root()],
        orgs: [f_org.id].into(),
        kt: peer_kt([f_org.id]),
        handle_domains: Default::default(),
    };
    let a = a_site
        .start(
            &env,
            vec![pin],
            Start {
                trust: Some(vec![env.org.anchor.clone(), f_org.anchor.clone()]),
                ..Start::default()
            },
        )
        .await;
    let mut fake = FakePeer::connect(&a_site, &ca, &cert, key.clone(), None).await;
    wait_peered(&a, fake.id).await;
    let dave = f_org.identity();
    let message = rtk_broker::federation::PeerMessage::Authority {
        issuer: None,
        route: rtk_broker::federation::Route {
            message: [7; 32],
            path: vec![fake.id],
            hops_left: rtk_broker::federation::MAX_HOPS,
        },
        credential: Box::new(dave.credential.clone()),
        event: Box::new(rtk_proto::AuthorityEvent::Revocation {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Principal(dave.principal),
            compromised_since: None,
            at: now(),
        }),
    };
    failpoints::set("journal.before_append", Action::Error);
    fake.send(&message).await;
    let deadline = tokio::time::Instant::now() + WAIT;
    while a.running.peered(fake.id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a revocation that could not apply reset the link"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    failpoints::remove("journal.before_append");
    drop(fake);
    let mut fake = FakePeer::connect(&a_site, &ca, &cert, key, None).await;
    fake.send(&message).await;
    let scope =
        SqlParam::Bytes(rtk_codec::to_vec(&rtk_proto::Scope::Principal(dave.principal)).unwrap());
    let deadline = tokio::time::Instant::now() + WAIT;
    while env
        .query_count(
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            std::slice::from_ref(&scope),
        )
        .await
        < 1
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "sent again over the new link, it commits"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    drop(fake);
    a.stop().await;
}

async fn pending_e1_blocks_stale_writes(env: Env) {
    use rtk_broker::budget::{BudgetSlice, Settlement};
    use rtk_broker::wire::{BudgetSettle, BudgetSettled, SettlementApprovals};
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut client).await;
    let mut policy = SpacePolicy::new_private(id.principal);
    policy.generation = Generation(2);
    policy.budgets.insert(
        "compute".into(),
        BudgetSlice {
            ceiling: 10,
            concurrency: 2,
        },
    );
    open_or_refusal::<AuthorityAck>(&client.call(&PolicyChange { space, policy }).await).unwrap();
    let reserve = |amount| {
        let spec = Spec {
            policy_generation: Generation(2),
            ..Spec::text()
        };
        let header = altered_header(&id, space, &spec, b"reservation", |h| {
            h.budget_claim = Some(rtk_proto::BudgetClaim {
                ledger: "compute".into(),
                amount,
            });
        });
        message_with(header, space, 0, b"reservation")
    };
    let first = reserve(6);
    open_or_refusal::<SendAccepted>(&client.call(&first).await).unwrap();
    let operation = BudgetSettle {
        space,
        ledger: "compute".into(),
        request: first.header.statement.request_id,
        settlement: Settlement::Usage { actual: 1 },
        idempotency_key: rtk_proto::IdempotencyKey(random16()),
        approvals: Some(SettlementApprovals {
            approvals_through: None,
            digests: [rtk_proto::ApprovalDigest(rtk_crypto::sha256(
                b"pending E1 approval",
            ))]
            .into(),
        }),
    };
    failpoints::set("journal.after_domain_write", Action::Error);
    assert_eq!(
        refused(&client.call(&operation).await),
        Outcome::OutcomeUnknown { reason: None }
    );
    let next = reserve(9);
    assert_eq!(
        refused(&client.call(&next).await),
        Outcome::JournalUnavailable,
        "an unapplied E1 blocks every following write"
    );
    failpoints::remove("journal.after_domain_write");
    open_or_refusal::<SendAccepted>(&client.call(&next).await).unwrap();
    let retry = open_or_refusal::<BudgetSettled>(&client.call(&operation).await).unwrap();
    assert!(retry.deduplicated);
    assert_eq!((retry.reserved, retry.settled, retry.disputed), (0, 1, 0));
    failpoints::set("journal.before_append", Action::Error);
    let ordinary = BudgetSettle {
        approvals: None,
        space,
        ledger: "compute".into(),
        request: next.header.statement.request_id,
        settlement: Settlement::Usage { actual: 1 },
        idempotency_key: rtk_proto::IdempotencyKey(random16()),
    };
    let done = open_or_refusal::<BudgetSettled>(&client.call(&ordinary).await).unwrap();
    assert_eq!(
        (done.reserved, done.settled, done.disputed),
        (0, 2, 0),
        "an ordinary E1 settlement does not need approval-journal availability"
    );
    failpoints::remove("journal.before_append");
    client.close().await;
    broker.stop().await;
}

async fn standing_read_during_revocation() {
    use rtk_proto::Frame;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Service(AtomicUsize);
    impl rtk_broker::FrameService for Service {
        fn handle(
            &self,
            request: rtk_broker::ServiceRequest,
        ) -> rtk_broker::Pending<'_, Vec<Frame>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { vec![request.frame] })
        }
    }
    let service = Arc::new(Service(AtomicUsize::new(0)));
    let cap: rtk_types::CapabilityId = rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap();
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(
        &env,
        Start {
            services: vec![(cap.clone(), "service.effect", service.clone())],
            ..Start::default()
        },
    )
    .await;
    for interrupted in [true, false] {
        let device = env.org.identity();
        let other = env.org.device_of(device.principal);
        let mut controller = Client::connect(broker.addr, &env.ca, &other).await;
        let mut https = Https::new(broker.addr, &env.ca);
        https.establish(&device).await.unwrap();
        let operation = Frame {
            cap: cap.clone(),
            op: "service.effect".into(),
            corr: 8,
            body: vec![],
        };
        let (read, resume) = primary.hold_standing(rtk_proto::Scope::Principal(device.principal));
        let apply = async {
            tokio::time::timeout(WAIT, read).await.unwrap().unwrap();
            let point = if interrupted {
                "journal.after_domain_write"
            } else {
                "broker.after_authority_commit"
            };
            failpoints::set(point, Action::Error);
            let response = controller
                .call(&RevokeSubmit {
                    id: RevocationId::from_bytes(random16()),
                    target: RevocationTarget::Principal(device.principal),
                    compromised_since: None,
                    requested_at: now(),
                })
                .await;
            failpoints::remove(point);
            assert_eq!(refused(&response), Outcome::JournalUnavailable);
            resume.send(()).unwrap();
        };
        let (reply, ()) = tokio::join!(https.frames(vec![operation.clone()]), apply);
        assert!(reply.iter().all(|frame| {
            frame
                .open::<rtk_proto::Refused>()
                .is_ok_and(|r| r.outcome == Outcome::PolicyDenied)
                || frame.open::<rtk_proto::SessionClose>().is_ok()
        }));
        assert_eq!(service.0.load(Ordering::SeqCst), 0);
        controller.close().await;
    }
    let mut fresh = Https::new(broker.addr, &env.ca);
    fresh.establish(&env.org.identity()).await.unwrap();
    fresh
        .frames(vec![Frame {
            cap,
            op: "service.effect".into(),
            corr: 9,
            body: vec![],
        }])
        .await;
    assert_eq!(service.0.load(Ordering::SeqCst), 1);
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authority_event_is_in_force_from_its_append_and_nothing_acts_before_it_applies() {
    boxed(standing_read_during_revocation).await;
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let env = Env::new(backend).await.unwrap();
        boxed(|| unapplied_burn(env)).await;
        let env = Env::new(backend).await.unwrap();
        boxed(|| cancelled_send(env)).await;
        let env = Env::new(backend).await.unwrap();
        boxed(|| unavailable_poll(env)).await;
        if let Some(env) = Env::new(backend).await {
            boxed(|| pending_e1_blocks_stale_writes(env)).await;
        }
        if let Some(env) = Env::new(backend).await {
            boxed(|| revoked_session_after_interrupted_close(env)).await;
        }
        if let Some(env) = Env::new(backend).await {
            boxed(|| cancelled_authority(env)).await;
        }
        if let Some(env) = Env::new(backend).await {
            boxed(|| scenario(env)).await;
        }
        if let Some(env) = Env::new(backend).await {
            boxed(|| revocation_through_a_failed_apply(env)).await;
        }
        if let Some(env) = Env::new(backend).await {
            boxed(|| foreign_revocation_through_an_unavailable_journal(env)).await;
        }
    }
}

/// Closing the caller after commit cannot cancel live fan-out, offline wakes, or the actor.
async fn cancelled_send(env: Env) {
    use rtk_broker::wire::{Accepted, PushPlatform, PushRegister};
    use rtk_proto::Frame;
    use std::sync::Arc;
    let push = Arc::new(rtk_broker::RecordingPush::new());
    let broker = env
        .start(Start {
            push: Some(push.clone()),
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let online_id = env.org.identity();
    let offline_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut online = Client::connect(broker.addr, &env.ca, &online_id).await;
    let mut offline = Client::connect(broker.addr, &env.ca, &offline_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut online, &mut offline]).await;
    open_or_refusal::<Accepted>(
        &offline
            .call(&PushRegister {
                platform: PushPlatform::Apns,
                token: b"test-device".to_vec(),
            })
            .await,
    )
    .unwrap();
    offline.close().await;
    let before = send_text(&mut owner, space, 1, b"before").await;
    items_through(&mut online, before.annotation.statement.seq.0, WAIT).await;
    owner.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&owner_id).await.unwrap();
    let https = Arc::new(https);
    let spec = Spec::text().wake(rtk_types::WakeLevel::Normal, [offline_id.principal]);
    let request = message(&owner_id, space, 1, &spec, b"committed before close");
    let pause = hold_commit("broker.after_send_commit");
    let caller = https.clone();
    let pending =
        tokio::spawn(async move { caller.frames(vec![Frame::wrap(1, &request).unwrap()]).await });
    let seq = before.annotation.statement.seq.0 + 1;
    close_during_pause(&https, &pause).await;
    assert!(
        env.query_count(
            Db::Primary,
            "SELECT count(*) FROM space_log WHERE space_id = $1 AND seq = $2",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Int(seq as i64),
            ],
        )
        .await
            > 0,
        "commit is durable before release"
    );
    assert!(pause.is_held());
    failpoints::remove("broker.after_send_commit");
    pending.await.unwrap();
    let delivered = items_through(&mut online, seq, WAIT).await;
    assert_eq!(
        delivered.last().and_then(Item::body),
        Some(b"committed before close".to_vec())
    );
    assert_eq!(push.pings().len(), 1);
    assert_eq!(
        push.pings()[0].device,
        (offline_id.principal, offline_id.device)
    );
    let next = send_text(&mut online, space, 1, b"actor remains").await;
    assert_eq!(
        next.annotation.statement.generation,
        before.annotation.statement.generation
    );
    assert_eq!(next.annotation.statement.seq.0, seq + 1);
    online.close().await;
    broker.stop().await;
}

/// SEC-8.5-SEQUENCER-BURN and §19: both the initial apply and automatic repair fail after
/// the journal append. Cursor recovery and an already subscribed HTTPS recipient must never
/// release that ciphertext, and the next delivery batch must repair and publish the notice.
async fn unapplied_burn(env: Env) {
    use rtk_proto::{BurnRequest, Cursor, Frame, SessionResume, Signed};
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let reader_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &reader_id).await;
    let (space, added) = space_with(&mut owner, &mut [&mut reader]).await;
    reader.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&reader_id).await.unwrap();
    https
        .frames(vec![
            Frame::wrap(
                1,
                &SessionResume {
                    cursors: vec![Cursor {
                        space,
                        after: Seq(added),
                    }],
                },
            )
            .unwrap(),
        ])
        .await;
    assert!(https.poll(50).await.is_empty());
    let burned = send_text(&mut owner, space, 1, b"must never escape").await;
    let kept = send_text(&mut owner, space, 1, b"surviving ciphertext").await;
    items_through(&mut owner, kept.annotation.statement.seq.0, WAIT).await;
    let target = burned.annotation.statement.message_ref();
    failpoints::set("journal.after_domain_write", Action::Error);
    let reply = owner
        .call(&rtk_broker::wire::BurnSubmit {
            request: Signed::sign(
                BurnRequest {
                    target,
                    requester: owner_id.device,
                    requested_at: now(),
                },
                &owner_id.key,
            )
            .unwrap(),
        })
        .await;
    assert_eq!(refused(&reply), Outcome::JournalUnavailable);
    // Application remains broken: recovery reads consult the committed journal itself.
    let frames = https
        .frames(vec![
            Frame::wrap(
                2,
                &CursorRead {
                    space,
                    after: Seq(added),
                    max: 16,
                },
            )
            .unwrap(),
        ])
        .await;
    assert!(frames.iter().any(|f| f.open::<CursorEnd>().is_ok()));
    let bodies: Vec<_> = frames
        .iter()
        .filter_map(Item::from_frame)
        .filter_map(|i| i.body())
        .collect();
    assert_eq!(bodies, vec![b"surviving ciphertext".to_vec()]);
    failpoints::remove("journal.after_domain_write");
    // No intervening command repairs the actor: the Deliver batch itself must do so.
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut bodies = Vec::new();
    let mut noticed = false;
    while !noticed || bodies.is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "burn notice and surviving item arrive"
        );
        for item in https.poll(100).await.iter().filter_map(Item::from_frame) {
            noticed |= matches!(item, Item::Notice(_));
            bodies.extend(item.body());
        }
    }
    assert_eq!(bodies, vec![b"surviving ciphertext".to_vec()]);
    assert_eq!(
        broker
            .running
            .delivery_outcome(target, reader_id.device)
            .await,
        Some(rtk_retention::copy::CopyState::BurnedBeforeDelivery)
    );
    owner.close().await;
    broker.stop().await;
}

async fn unavailable_poll(env: Env) {
    use rtk_proto::{Cursor, Frame, SessionResume};
    use std::time::Duration;
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut client).await;
    add_members(&mut client, space, 0, &[&env.org.device_of(id.principal)]).await;
    send_text(&mut client, space, 1, b"pending catch-up").await;
    client.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&id).await.unwrap();
    https
        .frames(vec![
            Frame::wrap(
                1,
                &SessionResume {
                    cursors: vec![Cursor {
                        space,
                        after: Seq(0),
                    }],
                },
            )
            .unwrap(),
        ])
        .await;
    failpoints::set("broker.session_standing", Action::Error);
    let page = tokio::time::timeout(Duration::from_secs(2), https.poll(100))
        .await
        .expect("an unavailable catch-up respects the long-poll deadline");
    assert!(page.is_empty());
    let mut events = https.events().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), events.recv())
            .await
            .is_err()
    );
    failpoints::remove("broker.session_standing");
    let frame = tokio::time::timeout(WAIT, events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        Item::from_frame(&frame).is_some(),
        "SSE retries after recovery"
    );
    drop(events);
    broker.stop().await;
}
