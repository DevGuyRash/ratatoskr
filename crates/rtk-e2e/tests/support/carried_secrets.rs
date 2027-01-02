//! PRD §7.11 S1 carry, "Revoke and burn", through running daemons: a gift waits quietly for its
//! giver, is used on for longer than any one word of the giver's lasts, and leaves the recipient's
//! custody through a carrier that may no longer share it. All clocks but that of the giver's own
//! custodian process are one, and the test moves it.
use crate::parties::{self, Party, eventually};
use crate::{deployment::Deployment, sdk};
use rtk_api::{dto::*, ops};
use rtk_crypto::OsRng;
use rtk_proto::PrincipalKind;
use rtk_sdk::{SecretStanding, SpaceKind};
use rtk_testkit::canary::Canary;
use rtk_types::{DurationMs, EnforcementClass, KeyCustody, Outcome, RequestId, SpaceId};
use rtkd_core::custody::{CustodianPeer, RemoteCustodian};
use rtkd_core::process::ProcessRole;
use rtkd_core::supervisor::{RestartPolicy, Supervisor, SupervisorPlan};
use serde_json::json;
use std::{sync::Arc, time::Duration};

#[test]
fn a_carried_gift_waits_is_kept_and_ends_by_the_daemons_alone() {
    // Nested daemons need the stack that the system installation journeys have in debug builds.
    const STACK: usize = 16 * 1024 * 1024;
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(journey())
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

/// How often `party`'s daemon is woken in 10 s.
async fn wakes(party: &Party) -> u64 {
    let changes = party.endpoint().changes();
    let before = *changes.borrow();
    tokio::time::sleep(Duration::from_secs(10)).await;
    *changes.borrow() - before
}

/// The giver takes `secret:share` in `space` from `party`, whose daemon learns it.
async fn unshare(giver: &Party, party: &Party, space: SpaceId) {
    let view = giver
        .endpoint()
        .authority_view(space, party.member.principal)
        .await;
    let mut rights = view.unwrap().rights;
    assert!(rights.remove(&rtk_policy::Right::new("secret:share").unwrap()));
    let rules = rtk_sdk::AuthorityRules {
        rights: Some(rights),
        ..Default::default()
    };
    let sent = giver
        .endpoint()
        .publish_authority(space, party.member.principal, rules)
        .await
        .unwrap();
    giver.client.wait_accepted(sent, sdk::WAIT).await.unwrap();
    eventually("the carrier to lose its right", || async {
        let state = party
            .endpoint()
            .secret_gate_state(space, "secret:share".into())
            .await;
        state.is_ok_and(|state| !state.authority_allowed)
    })
    .await;
}

async fn journey() {
    let rtkd = tokio::task::spawn_blocking(|| {
        rtk_testkit::bin_path_with_features("rtkd", "rtkd", &["adapter-ci"])
    })
    .await
    .unwrap();
    let clock = sdk::OffClock::default();
    let world = Deployment::start_on(Arc::new(clock.clone())).await;
    let member = |seed| world.member(seed, PrincipalKind::Human, KeyCustody::PrincipalHeld);
    let mut giver = member(9401).await;
    let phone = giver.link_device(&world.pki, 9402).await;
    let homes = [(); 3].map(|()| rtk_testkit::private_tempdir().unwrap());
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(&rtkd),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        homes[0].path().to_owned(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    let value = Canary::generate(&mut OsRng);
    let (mut network, provision, server) = parties::destination(&value).await;
    network.clock = Arc::new(clock.clone());
    let (custody, b_peer, _serving) =
        parties::networked_custodian(homes[1].path(), true, Some(network)).await;
    let (_, c_peer) = parties::separate_custodian(homes[2].path(), true).await;
    custody.pin_feed(world.pki.broker.verifying_key()).unwrap();
    let apart = |remote: RemoteCustodian| CustodianPeer::Remote(Arc::new(remote.assume_vouched()));
    let mut a = Party::start(&world, giver, Some(CustodianPeer::Local(role))).await;
    let mut b = Party::start(&world, member(9403).await, Some(apart(b_peer))).await;
    let mut c = Party::start(&world, member(9405).await, Some(apart(c_peer))).await;
    std::fs::write(
        a.state.path().join("custodian-network.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    for (left, right) in [(&a, &b), (&a, &c), (&b, &c)] {
        sdk::introduce(&left.member, &right.member).await;
    }
    for party in [&a, &b, &c] {
        eventually("this device's custodian to be certified", || async {
            let entry = party.endpoint().kt_entry(None, 1).await.unwrap();
            entry.is_some_and(|entry| !entry.custodian_keys.is_empty())
        })
        .await;
    }
    // The recipient is in no space with the source, and talks to the giver directly.
    let source = parties::team(&world, &a, &[&c]).await;
    let delivery = parties::team(&world, &b, &[&c]).await;
    let kind = SpaceKind::Direct {
        peer: b.member.principal,
    };
    let template = world.pki.template(rtk_policy::SpaceTemplate::Direct);
    let direct = a.endpoint().create_space(template, kind).await.unwrap();
    world.publish(&a.member, &a.client, direct).await;
    world.join(&a.member, &a.client, &b.member, direct).await;
    for party in [&a, &b] {
        sdk::confirm_growth(&party.member, direct).await;
        party
            .endpoint()
            .acknowledge_membership(direct, None)
            .await
            .unwrap();
    }
    parties::publish(&world, &mut [&mut a, &mut b, &mut c]).await;
    for party in [&a, &b, &c] {
        let declared = world
            .pki
            .posture(party.endpoint(), 2, EnforcementClass::X1)
            .await;
        for reader in [&a, &b, &c] {
            let endpoint = reader.endpoint();
            endpoint.record_posture(declared.clone()).await.unwrap();
        }
        let posture = phone.endpoint.posture(phone.device).await.unwrap().unwrap();
        party.endpoint().record_posture(posture).await.unwrap();
    }
    parties::confer(&a, &a, source, &["secret:create", "secret:share"]).await;
    parties::confer(&a, &c, source, &["secret:share"]).await;
    parties::confer(&b, &b, delivery, &["secret:use"]).await;

    let to = b.member.principal;
    let mut metadata = parties::credential(source, value.value().len(), &[(to, 1)], &[to]);
    metadata["policy"]["contained_uses"] = json!([]);
    metadata["policy"]["bound_uses"] = json!([{
        "adapter": "github-actions", "operation": "cancel_run", "charged": false, "twin": null,
        "parameters": {
            "owner": {"kind": "enumeration", "values": ["acme"]},
            "repo": {"kind": "enumeration", "values": ["widgets"]},
            "run_id": {"kind": "integer", "min": 1, "max": 100},
        },
        "destination": {"kind": "origin", "origin": provision.destinations[0].origin},
        "rate": {"uses": 10, "per": 60_000},
    }]);
    let plan = parties::put(&a, metadata).await.unwrap();
    parties::staged(&plan, value.value()).await;
    let (handle, given) = parties::confirm(&a, &phone, plan.proposal.unwrap()).await;
    assert!(matches!(given, Reply::Completed { .. }), "{given:?}");
    eventually("the gift at its carrier", || async {
        let Some(given) = c.endpoint().secret_given(handle).await.unwrap() else {
            return false;
        };
        // A member reads the feed when it wants to do something with a gift.
        c.client.refresh_authority().await.unwrap();
        let standing = c.endpoint().secret_standing(given.gift).await.unwrap();
        matches!(standing, SecretStanding::Stands { .. })
    })
    .await;

    let panel = c
        .daemon
        .call::<ops::SecurityAnswer>(&SecurityQuestion::Secret { handle })
        .await;
    let Reply::Completed { result } = panel.reply else {
        panic!("missing carrier answer")
    };
    assert!(
        matches!(result.answer(), rtk_labels::TypedAnswer::CarriedSecret { handle: held, mode, .. }
        if *held == handle && mode == "S1")
    );
    assert!(result.text().contains("cannot open"));
    assert!(!result.not_established().is_empty());

    // ---- A space that keeps messages longer than the gift lasts takes none (§8.4) ----
    let strict = parties::team(&world, &b, &[&c]).await;
    let base = b.endpoint().space_info(strict).await.unwrap();
    let change = rtk_sdk::space_management::PolicyChange {
        retention: rtk_types::RetentionClass::new(DurationMs::from_days(400), None),
        ..Default::default()
    };
    let (change, _) = b
        .endpoint()
        .change_space_policy(strict, base.policy_generation, change)
        .await
        .unwrap();
    b.client.wait_accepted(change, sdk::WAIT).await.unwrap();
    eventually("the carrier to learn the floor", || async {
        let now = c.endpoint().space_info(strict).await.unwrap();
        now.policy_generation > base.policy_generation
    })
    .await;
    let message = c
        .endpoint()
        .secret_given(handle)
        .await
        .unwrap()
        .unwrap()
        .message;
    let request = SecretForwardRequest {
        message,
        space: strict,
        thread: None,
    };
    let kept = c.daemon.call::<ops::SecretForward>(&request).await.reply;
    assert!(
        matches!(
            &kept,
            Reply::Reported {
                outcome: Outcome::BurnConflictsRetentionFloor,
                ..
            }
        ),
        "{kept:?}"
    );

    // ---- The giver is away when it is handed over: both say so, and nobody is kept awake ----
    a.reception.abort();
    let _ = (&mut a.reception).await;
    let given = c.endpoint().secret_given(handle).await.unwrap().unwrap();
    let forwarded = c
        .daemon
        .call::<ops::SecretForward>(&SecretForwardRequest {
            message: given.message,
            space: delivery,
            thread: None,
        })
        .await
        .reply;
    assert!(
        matches!(&forwarded, Reply::Completed { result } if result.note.contains("cannot be used yet")),
        "{forwarded:?}"
    );
    eventually("why the recipient waits", || async {
        let request = SecretRequest { handle };
        let shown = b.daemon.call::<ops::SecretGet>(&request).await.reply;
        matches!(
            &shown,
            Reply::Reported { outcome: Outcome::PolicyInputStale, reason: Some(reason), .. }
                if reason.contains("a space you are not in")
        )
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (waiting, carrying) = tokio::join!(wakes(&b), wakes(&c));
    assert!(
        waiting <= 60 && carrying <= 60,
        "in 10 s without the giver: {waiting} wakes of the recipient, {carrying} of the carrier"
    );
    assert_eq!(b.remaining(handle).await, None);
    a.reception = tokio::spawn(a.daemon.context.clone().run_secret_reception());
    eventually("custody once the giver is back", || async {
        b.remaining(handle).await == Some(1)
    })
    .await;

    // ---- The daemons renew it past the time that any one word lasts ----
    let gift = given.gift.for_delivery().unwrap();
    let first = b.endpoint().carried_proof(gift).await.unwrap();
    let bound = rtk_types::defaults::REVOCATION_FEED_FRESHNESS;
    let mut last = first.statement.as_of;
    while last.saturating_since(first.statement.as_of) <= bound {
        clock.advance(DurationMs::from_secs(125));
        eventually("the giver's next word", || async {
            let word = b.endpoint().carried_proof(gift).await.unwrap();
            word.statement.as_of > last
        })
        .await;
        last = b
            .endpoint()
            .carried_proof(gift)
            .await
            .unwrap()
            .statement
            .as_of;
    }
    let request = SecretUseRequest {
        space: delivery,
        handle,
        request: RequestId::from_bytes([1; 16]),
        use_name: "bound:github-actions:cancel_run".into(),
        args: json!({"parameters": {"owner": "acme", "repo": "widgets", "run_id": 42}}),
        deadline: b.endpoint().now().saturating_add(DurationMs::from_mins(3)),
    };
    let preview = async |call: &SecretUseRequest| {
        let reply = b
            .daemon
            .call::<ops::Preflight>(&PreflightRequest {
                action: PreflightAction::SecretUse(call.clone()),
                cached_only: true,
            })
            .await
            .reply;
        let Reply::Completed { result } = reply else {
            panic!("{reply:?}")
        };
        assert_eq!(result.secrets.len(), 1);
        result.secrets[0].outcome.clone()
    };
    // A read-only observer sees every committed change to this database,
    // including writes to unrelated tables and writes still in the WAL.
    let observer = rusqlite::Connection::open_with_flags(
        homes[1].path().join("custodian.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let version = |db: &rusqlite::Connection| {
        db.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    let before = custody.explain(handle).await.unwrap();
    let original = version(&observer);
    for _ in 0..100 {
        assert_eq!(preview(&request).await, None);
    }
    assert_eq!(
        version(&observer),
        original,
        "preflight changed the custodian store"
    );
    assert_eq!(b.remaining(handle).await, Some(1));
    let after = custody.explain(handle).await.unwrap();
    assert_eq!(after.ledger, before.ledger);
    assert_eq!(after.remaining_bits, before.remaining_bits);
    // A refusal belongs to the receiving space even when the gift names an alias.
    let invalid = SecretUseRequest {
        request: RequestId::from_bytes([3; 16]),
        use_name: "not-granted".into(),
        ..request.clone()
    };
    let refused = b.daemon.call::<ops::SecretUse>(&invalid).await.reply;
    assert!(matches!(
        refused,
        Reply::Reported {
            outcome: Outcome::SecretUseDenied { .. },
            ..
        }
    ));
    let recorded = custody.explain(handle).await.unwrap();
    assert!(recorded.ledger.iter().any(|entry| {
        let row = &entry.statement;
        row.seq > after.ledger.last().map_or(0, |e| e.statement.seq)
            && matches!(row.outcome, Some(Outcome::SecretUseDenied { .. }))
            && row
                .scope
                .as_ref()
                .is_some_and(|scope| scope.space == delivery)
    }));
    assert_eq!(b.remaining(handle).await, Some(1));
    let used = b.daemon.call::<ops::SecretUse>(&request).await.reply;
    assert!(matches!(used, Reply::Completed { .. }), "{used:?}");
    tokio::time::timeout(sdk::WAIT, server)
        .await
        .unwrap()
        .unwrap();
    assert!(!custody.explain(handle).await.unwrap().burned);
    assert_eq!(b.remaining(handle).await, Some(0));
    let next = SecretUseRequest {
        request: RequestId::from_bytes([2; 16]),
        ..request
    };
    assert_eq!(preview(&next).await, Some(Outcome::SecretBudgetExhausted));

    // ---- A carrier that lost its right still brings the burn, which deletes the envelope ----
    unshare(&a, &c, source).await;
    parties::burn_by_daemon(&a, given.message).await;
    eventually("the recipient's custodian to delete it", || async {
        custody.explain(handle).await.unwrap().burned
    })
    .await;
    for party in [a, b, c] {
        party.stop().await;
    }
    supervisor.shutdown().await.unwrap();
}
