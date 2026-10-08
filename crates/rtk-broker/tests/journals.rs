//! The authority and execution-evidence journals (§19, §10.3): a crash between a journal append
//! and its application is repaired before the restarted broker serves; a broken authority chain
//! starts the broker fail-closed with cursor reads only; an incomplete evidence journal marks
//! the open E2/E3 requests `outcome-unknown: evidence-gap` and refuses new attempts; an
//! unavailable journal refuses E2/E3 at runtime and refuses a start. Crashes are real process
//! aborts at named failpoints. Every scenario runs on SQLite and on PostgreSQL.

mod common;

use common::*;
use rtk_broker::ServingMode;
use rtk_broker::wire::{AuthorityAck, PolicyChange, RevokeSubmit, SpaceCreate};
use rtk_proto::{AttemptAck, CursorEnd, CursorRead, RevocationId, RevocationTarget, Scope};
use rtk_types::{EffectClass, Generation, Outcome, Seq, UnknownReason};

on_both! {
    a_crash_between_append_and_apply_is_repaired_before_serving => crash_after_append;
    a_broken_authority_chain_starts_fail_closed_with_cursor_reads_only => broken_authority_chain;
    an_incomplete_evidence_journal_marks_evidence_gaps => evidence_gap;
    an_unavailable_journal_refuses_e2_e3_and_refuses_a_start => journal_unavailable;
}

fn scope_bytes(scope: Scope) -> SqlParam {
    SqlParam::Bytes(rtk_codec::to_vec(&scope).unwrap())
}

/// A broker process aborts right after a revocation's durable journal append, before the
/// primary applied it (AT-JNL-3). The restarted broker applies the entry before it serves
/// anything: the revoked device cannot open a session, and the requester's retry of the same
/// request gets the journal's earlier result.
async fn crash_after_append(env: Env) {
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);

    let process = Process::spawn(&config, Some("journal.after_append=crash"), false).await;
    assert_eq!(process.mode, "Serving");
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    let phone = Client::connect(process.addr, &env.ca, &phone_id).await;
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: laptop_id.principal,
            device: phone_id.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    assert!(
        laptop.try_call(&revoke).await.is_none(),
        "the broker died before acknowledging"
    );
    let mut process = process;
    let status = process.exit().await;
    assert!(!status.success(), "aborted at the failpoint");
    drop(phone);

    // Durable in the authority journal, not applied to the primary.
    let scope = scope_bytes(Scope::Principal(laptop_id.principal));
    let appended = env
        .query_count(
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            std::slice::from_ref(&scope),
        )
        .await;
    assert_eq!(appended, 1, "the append is durable");
    let applied = env
        .query_count(
            Db::Primary,
            "SELECT count(*) FROM journal_progress WHERE kind = 'authority' AND scope = $1 AND position > 0",
            std::slice::from_ref(&scope),
        )
        .await;
    assert_eq!(applied, 0, "the primary had not applied it");

    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    let refused = Client::establish(process.addr, &env.ca, &phone_id, Binding::Exporter)
        .await
        .err();
    assert_eq!(
        refused,
        Some(Outcome::PolicyDenied),
        "the revocation is in force before anything is served"
    );
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    let reply = laptop.call(&revoke).await;
    let ack: AuthorityAck = open_or_refusal(&reply).unwrap();
    assert!(ack.deduplicated, "the retry gets the earlier result");
    assert_eq!(ack.position, 1);
    let appended = env
        .query_count(
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            &[scope],
        )
        .await;
    assert_eq!(appended, 1, "applied once, appended once");
    laptop.close().await;
    process.stop().await;
}

/// An authority journal with an entry missing from its hash chain cannot be shown complete: the
/// broker starts fail-closed (AT-RST-4). Sessions and cursor reads work; sends, space creation
/// and authority events are refused with `journal-unavailable`.
async fn broken_authority_chain(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let sent = send_text(&mut alice, space, 1, b"before the damage").await;
    let mut policy = rtk_broker::SpacePolicy::new_private(alice_id.principal);
    policy.generation = Generation(2);
    policy.max_hops = 4;
    let reply = alice.call(&PolicyChange { space, policy }).await;
    let ack: AuthorityAck = open_or_refusal(&reply).unwrap();
    assert_eq!(ack.position, 2);
    alice.close().await;
    bob.close().await;
    broker.stop().await;

    let removed = env
        .execute(
            Db::Authority,
            "DELETE FROM journal_entries WHERE scope = $1 AND position = 2",
            &[scope_bytes(Scope::Space(space))],
        )
        .await;
    assert_eq!(removed, 1);

    let broker = env.start(Start::default()).await;
    assert_eq!(broker.mode, ServingMode::FailClosed);
    assert!(
        broker
            .report
            .failures
            .iter()
            .any(|(_, scope, _)| *scope == Scope::Space(space)),
        "the report names the broken scope: {:?}",
        broker.report.failures
    );
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let read = bob.frame(&CursorRead {
        space,
        after: Seq(added - 1),
        max: 16,
    });
    let corr = read.corr;
    bob.send_frames(vec![read]).await;
    let mut frames = Vec::new();
    while frames
        .last()
        .and_then(|f: &rtk_proto::Frame| f.open::<CursorEnd>().ok())
        .is_none()
    {
        frames.push(bob.response(corr).await.expect("the cursor read completes"));
    }
    assert!(
        Item::from_frame(&frames[0]).is_some(),
        "cursor reads are served"
    );
    let read: Vec<Item> = frames.iter().filter_map(Item::from_frame).collect();
    assert!(
        read.iter()
            .any(|item| item.seq() == sent.annotation.statement.seq.0),
        "the stored message is readable"
    );
    let reply = bob
        .call(&message(&bob_id, space, 1, &Spec::text(), b"no"))
        .await;
    assert_eq!(refused(&reply), Outcome::JournalUnavailable);
    let reply = bob
        .call(&SpaceCreate {
            space: rtk_types::SpaceId::from_bytes(random16()),
            epoch: 0,
            policy: rtk_broker::SpacePolicy::new_private(bob_id.principal),
        })
        .await;
    assert_eq!(refused(&reply), Outcome::JournalUnavailable);
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Principal(bob_id.principal),
        compromised_since: None,
        requested_at: now(),
    };
    let reply = bob.call(&revoke).await;
    assert_eq!(refused(&reply), Outcome::JournalUnavailable);
    bob.close().await;
    broker.stop().await;
}

/// An execution-evidence journal that lost its tail cannot be shown complete (AT-RST-6): every
/// open E2/E3 request is marked `outcome-unknown: evidence-gap` in the restore report and stays
/// so (an attempt for it gets that outcome, so nothing re-executes it), new attempts are refused
/// with `journal-unavailable`, and ordinary messages keep flowing.
async fn evidence_gap(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let attempted = request_and_claim(&mut bob, space, EffectClass::E3).await;
    let reply = bob
        .call(&attempt(
            &bob_id,
            space,
            attempted,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    let ack: AttemptAck = open_or_refusal(&reply).unwrap();
    assert_eq!(ack.position, 1, "acknowledged once durable in the journal");
    let claimed = request_and_claim(&mut bob, space, EffectClass::E2).await;
    let e1 = request_and_claim(&mut bob, space, EffectClass::E1).await;
    alice.close().await;
    bob.close().await;
    broker.stop().await;

    let removed = env
        .execute(
            Db::Evidence,
            "DELETE FROM journal_entries WHERE scope = $1",
            &[scope_bytes(Scope::Space(space))],
        )
        .await;
    assert_eq!(removed, 1, "the evidence journal lost its tail");

    let broker = env.start(Start::default()).await;
    assert_eq!(broker.mode, ServingMode::EvidenceGap);
    let gap = Outcome::OutcomeUnknown {
        reason: Some(UnknownReason::EvidenceGap),
    };
    let mut marked: Vec<_> = broker
        .report
        .evidence_gaps
        .iter()
        .map(|(s, g)| {
            assert_eq!(*s, space);
            assert_eq!(g.outcome, gap);
            assert_eq!(g.outcome.to_string(), "outcome-unknown: evidence-gap");
            g.request_id
        })
        .collect();
    marked.sort();
    let mut expected = vec![attempted, claimed];
    expected.sort();
    assert_eq!(marked, expected, "every open E2/E3 request, and no E1 one");
    assert!(!marked.contains(&e1));

    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let reply = bob
        .call(&attempt(
            &bob_id,
            space,
            attempted,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    assert_eq!(refused(&reply), gap, "never re-executed");
    let fresh = request_and_claim(&mut bob, space, EffectClass::E3).await;
    let reply = bob
        .call(&attempt(
            &bob_id,
            space,
            fresh,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::JournalUnavailable,
        "new E2/E3 attempts are refused"
    );
    send_text(&mut alice, space, 1, b"messages still flow").await;
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// A broker whose journal store cannot be reached refuses to start; a running broker whose
/// journal append fails refuses the E2/E3 attempt with `journal-unavailable` while ordinary
/// messages continue (GATE-EVIDENCE-FAILCLOSED, AT-JNL-7).
async fn journal_unavailable(env: Env) {
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let text = std::fs::read_to_string(&config).unwrap();
    let unreachable = match env.backend {
        Backend::Sqlite => {
            let missing = env.path("no-such-directory").join("authority.db");
            let original = format!("path = \"{}\"", env.path("authority.db").display());
            text.replace(&original, &format!("path = \"{}\"", missing.display()))
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let original = pg.conninfo(&pg.authority);
            let closed = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let dead = original.replace(
                &format!("port={}", pg.cluster.primary().port()),
                &format!("port={closed}"),
            );
            text.replace(&original, &dead)
        }
    };
    assert_ne!(unreachable, text);
    let broken = state.join("unreachable.toml");
    std::fs::write(&broken, unreachable).unwrap();
    let (status, _) = Process::refused(&broken).await;
    assert!(!status.success(), "no start without the journal store");

    let process = Process::spawn(&config, Some("journal.before_append=error"), false).await;
    assert_eq!(process.mode, "Serving");
    let alice_id = env.org.identity();
    let mut alice = Client::connect(process.addr, &env.ca, &alice_id).await;
    let space = rtk_types::SpaceId::from_bytes(random16());
    let reply = alice
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy: rtk_broker::SpacePolicy::new_private(alice_id.principal),
        })
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::JournalUnavailable,
        "a policy generation is an authority event"
    );
    alice.close().await;
    process.stop().await;

    // With the journal back, a space exists; then the journal fails again.
    let process = Process::spawn(&config, None, false).await;
    let mut alice = Client::connect(process.addr, &env.ca, &alice_id).await;
    let bob_id = env.org.identity();
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let request = request_and_claim(&mut bob, space, EffectClass::E2).await;
    alice.close().await;
    bob.close().await;
    process.stop().await;

    let process = Process::spawn(&config, Some("journal.before_append=error"), false).await;
    let mut alice = Client::connect(process.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let reply = bob
        .call(&attempt(
            &bob_id,
            space,
            request,
            Generation(1),
            EffectClass::E2,
        ))
        .await;
    assert_eq!(refused(&reply), Outcome::JournalUnavailable);
    resume(&mut bob, space, 0).await;
    let sent = send_text(&mut alice, space, 1, b"E1 work continues").await;
    let got = items_through(&mut bob, sent.annotation.statement.seq.0, WAIT).await;
    assert_eq!(
        got.last().and_then(Item::body),
        Some(b"E1 work continues".to_vec())
    );
    alice.close().await;
    bob.close().await;
    process.stop().await;
}
