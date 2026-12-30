//! SEC-15.4-REAL-RUNTIME-FAULTS: real broker aborts, durable stores and TLS clients.
use super::{common::*, support};
use rtk_broker::wire::{AuthorityAck, RevokeSubmit};
use rtk_proto::{AttemptAck, CursorEnd, CursorRead, RevocationId, RevocationTarget, Scope};
use rtk_types::{EffectClass, Generation, Outcome, Seq, UnknownReason};

async fn journal_boundaries(backend: Backend) {
    for boundary in [
        "journal.before_append",
        "journal.after_append",
        "journal.after_domain_write",
        "journal.after_apply",
        "broker.after_authority_commit",
    ] {
        let env = Env::new(backend).await.expect("PostgreSQL is required");
        let config = write_config(&env, &env.path("broker"), "");
        let laptop = env.org.identity();
        let phone = env.org.device_of(laptop.principal);
        let (mut process, address, mode) = support::Process::broker(
            &config,
            &env.path("captures"),
            Some(&format!("{boundary}=crash")),
            false,
        )
        .await;
        assert_eq!(mode, "Serving");
        let mut client = Client::connect(address, &env.ca, &laptop).await;
        Client::connect(address, &env.ca, &phone)
            .await
            .close()
            .await;
        let revoke = RevokeSubmit {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Device {
                principal: laptop.principal,
                device: phone.device,
            },
            compromised_since: None,
            requested_at: now(),
        };
        assert!(
            client.try_call(&revoke).await.is_none(),
            "{boundary} must abort before acknowledgment"
        );
        assert!(!process.wait().await.success());
        assert!(
            String::from_utf8_lossy(&process.stderr())
                .contains(&format!("rtk failpoint {boundary}: crash")),
            "the requested boundary actually fired"
        );
        drop(client);
        drop(process);
        let scope =
            SqlParam::Bytes(rtk_codec::to_vec(&Scope::Principal(laptop.principal)).unwrap());
        let appended = env
            .query_count(
                Db::Authority,
                "SELECT count(*) FROM journal_entries WHERE scope = $1",
                std::slice::from_ref(&scope),
            )
            .await;
        let durable = boundary != "journal.before_append";
        assert_eq!(
            appended,
            i64::from(durable),
            "journal durability at {boundary}"
        );
        let (process, address, mode) =
            support::Process::broker(&config, &env.path("captures"), None, false).await;
        assert_eq!(mode, "Serving");
        let phone_result = Client::establish(address, &env.ca, &phone, Binding::Exporter).await;
        if durable {
            assert_eq!(phone_result.err(), Some(Outcome::PolicyDenied));
        } else {
            phone_result.unwrap().close().await;
        }
        let mut client = Client::connect(address, &env.ca, &laptop).await;
        let ack: AuthorityAck = open_or_refusal(&client.call(&revoke).await).unwrap();
        assert_eq!(ack.position, 1);
        assert_eq!(ack.deduplicated, durable);
        let retry: AuthorityAck = open_or_refusal(&client.call(&revoke).await).unwrap();
        assert!(retry.deduplicated);
        assert_eq!(retry.position, 1);
        assert_eq!(
            env.query_count(
                Db::Authority,
                "SELECT count(*) FROM journal_entries WHERE scope = $1",
                &[scope]
            )
            .await,
            1
        );
        assert_eq!(
            Client::establish(address, &env.ca, &phone, Binding::Exporter)
                .await
                .err(),
            Some(Outcome::PolicyDenied)
        );
        client.close().await;
        drop(process);
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn journal_crash_boundaries_sqlite() {
    journal_boundaries(Backend::Sqlite).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn journal_crash_boundaries_postgres() {
    journal_boundaries(Backend::Postgres).await;
}

async fn journal_loss(backend: Backend, authority: bool) {
    let env = Env::new(backend).await.expect("PostgreSQL is required");
    let config = write_config(&env, &env.path("broker"), "");
    let (process, address, _) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    let alice = env.org.identity();
    let bob = env.org.identity();
    let mut a = Client::connect(address, &env.ca, &alice).await;
    let mut b = Client::connect(address, &env.ca, &bob).await;
    let (space, added) = space_with(&mut a, &mut [&mut b]).await;
    let request = request_and_claim(&mut b, space, EffectClass::E3).await;
    let evidence = attempt(&bob, space, request, Generation(1), EffectClass::E3);
    let ack: AttemptAck = open_or_refusal(&b.call(&evidence).await).unwrap();
    assert_eq!(ack.position, 1);
    a.close().await;
    b.close().await;
    drop(process);
    if !authority {
        // §21.3 PB-B after a durable E3 attempt. Keep both journals for one
        // recovery, then lose only the execution journal on the next restart.
        let phone = env.org.device_of(alice.principal);
        let (mut process, address, mode) = support::Process::broker(
            &config,
            &env.path("captures"),
            Some("journal.after_append=crash"),
            false,
        )
        .await;
        assert_eq!(mode, "Serving");
        let mut a = Client::connect(address, &env.ca, &alice).await;
        Client::connect(address, &env.ca, &phone)
            .await
            .close()
            .await;
        let revoke = RevokeSubmit {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Device {
                principal: alice.principal,
                device: phone.device,
            },
            compromised_since: None,
            requested_at: now(),
        };
        assert!(a.try_call(&revoke).await.is_none());
        assert!(!process.wait().await.success());
        assert!(
            String::from_utf8_lossy(&process.stderr())
                .contains("rtk failpoint journal.after_append: crash")
        );
        drop(a);
        drop(process);
        let (process, address, mode) =
            support::Process::broker(&config, &env.path("captures"), None, false).await;
        assert_eq!(mode, "Serving");
        assert_eq!(
            Client::establish(address, &env.ca, &phone, Binding::Exporter)
                .await
                .err(),
            Some(Outcome::PolicyDenied)
        );
        let mut a = Client::connect(address, &env.ca, &alice).await;
        let authority_ack: AuthorityAck = open_or_refusal(&a.call(&revoke).await).unwrap();
        assert!(authority_ack.deduplicated);
        assert_eq!(authority_ack.position, 1);
        let mut b = Client::connect(address, &env.ca, &bob).await;
        let retry: AttemptAck = open_or_refusal(&b.call(&evidence).await).unwrap();
        assert!(retry.deduplicated);
        assert_eq!(retry.position, ack.position);
        assert_eq!(retry.attempt_id, ack.attempt_id);
        a.close().await;
        b.close().await;
        drop(process);
    }
    let scope = SqlParam::Bytes(rtk_codec::to_vec(&Scope::Space(space)).unwrap());
    let db = if authority {
        Db::Authority
    } else {
        Db::Evidence
    };
    assert!(
        env.execute(db, "DELETE FROM journal_entries WHERE scope = $1", &[scope])
            .await
            > 0
    );
    let (process, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "FailClosed");
    let gap = Outcome::OutcomeUnknown {
        reason: Some(UnknownReason::EvidenceGap),
    };
    let mut b = Client::connect(address, &env.ca, &bob).await;
    assert_eq!(refused(&b.call(&evidence).await), gap);
    assert_eq!(
        refused(
            &b.call(&message(&bob, space, 1, &Spec::text(), b"refuse dispatch"))
                .await
        ),
        gap
    );
    let read = b
        .call(&CursorRead {
            space,
            after: Seq(added),
            max: 16,
        })
        .await;
    assert!(Item::from_frame(&read).is_some() || read.open::<CursorEnd>().is_ok());
    let reply = Https::new(address, &env.ca)
        .request("GET", "/v1/directory?q=", Vec::new(), &[])
        .await;
    assert_eq!(reply.status, 503);
    assert_eq!(reply.body, b"outcome-unknown: evidence-gap");
    b.close().await;
    drop(process);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_authority_and_evidence_fail_closed_sqlite() {
    journal_loss(Backend::Sqlite, true).await;
    journal_loss(Backend::Sqlite, false).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_authority_and_evidence_fail_closed_postgres() {
    journal_loss(Backend::Postgres, true).await;
    journal_loss(Backend::Postgres, false).await;
}

async fn attempt_boundaries(backend: Backend) {
    let env = Env::new(backend).await.expect("PostgreSQL is required");
    let config = write_config(&env, &env.path("broker"), "");
    let captures = env.path("captures");
    let alice = env.org.identity();
    let bob = env.org.identity();
    for class in [EffectClass::E2, EffectClass::E3] {
        for boundary in [
            "journal.before_append",
            "journal.after_append",
            "journal.after_domain_write",
            "journal.after_apply",
        ] {
            // Only arm the crash once setup, membership and the claim have committed.
            let (process, address, mode) =
                support::Process::broker(&config, &captures, None, false).await;
            assert_eq!(mode, "Serving");
            let mut a = Client::connect(address, &env.ca, &alice).await;
            let mut b = Client::connect(address, &env.ca, &bob).await;
            let (space, _) = space_with(&mut a, &mut [&mut b]).await;
            let request = request_and_claim(&mut b, space, class).await;
            let append = attempt(&bob, space, request, Generation(1), class);
            let rtk_proto::EvidenceEvent::Attempt(event) = &append.event else {
                unreachable!()
            };
            let expected = event.record().statement.attempt_id;
            a.close().await;
            b.close().await;
            drop(process);

            let (mut process, address, mode) = support::Process::broker(
                &config,
                &captures,
                Some(&format!("{boundary}=crash")),
                false,
            )
            .await;
            assert_eq!(mode, "Serving");
            let mut b = Client::connect(address, &env.ca, &bob).await;
            assert!(b.try_call(&append).await.is_none(), "{class:?} {boundary}");
            assert!(!process.wait().await.success());
            assert!(
                String::from_utf8_lossy(&process.stderr())
                    .contains(&format!("rtk failpoint {boundary}: crash"))
            );
            drop(b);
            drop(process);

            let scope = [SqlParam::Bytes(
                rtk_codec::to_vec(&Scope::Space(space)).unwrap(),
            )];
            let count = "SELECT count(*) FROM journal_entries WHERE scope = $1";
            let assert_applied = async |applied: bool| {
                // The attempt itself, and that it is the request's latest: a decision about an
                // earlier one is refused by that (§10.2).
                for (sql, rows) in [
                    (
                        "SELECT count(*) FROM journal_state WHERE kind = 'evidence' AND scope = $1",
                        2,
                    ),
                    (
                        "SELECT count(*) FROM journal_progress WHERE kind = 'evidence' AND scope = $1 AND position = 1",
                        1,
                    ),
                ] {
                    assert_eq!(
                        env.query_count(Db::Primary, sql, &scope).await,
                        if applied { rows } else { 0 },
                        "{class:?} {boundary}: {sql}"
                    );
                }
            };
            // The summary and cursor share a transaction, which is still open
            // at after_domain_write and committed at after_apply.
            assert_applied(boundary == "journal.after_apply").await;
            let durable = boundary != "journal.before_append";
            assert_eq!(
                env.query_count(Db::Evidence, count, &scope).await,
                i64::from(durable),
                "{class:?} {boundary}"
            );
            let (process, address, mode) =
                support::Process::broker(&config, &captures, None, false).await;
            assert_eq!(mode, "Serving");
            let mut b = Client::connect(address, &env.ca, &bob).await;
            for deduplicated in [durable, true] {
                let ack: AttemptAck = open_or_refusal(&b.call(&append).await).unwrap();
                assert_eq!(ack.attempt_id, expected);
                assert_eq!(ack.position, 1);
                assert_eq!(ack.deduplicated, deduplicated, "{class:?} {boundary}");
            }
            b.close().await;
            drop(process);
            assert_eq!(env.query_count(Db::Evidence, count, &scope).await, 1);
            assert_applied(true).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attempt_crash_boundaries_sqlite() {
    attempt_boundaries(Backend::Sqlite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attempt_crash_boundaries_postgres() {
    attempt_boundaries(Backend::Postgres).await;
}
