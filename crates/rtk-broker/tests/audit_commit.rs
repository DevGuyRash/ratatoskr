//! §9.3 audit atomicity. One test owns the process-wide store failpoints.
#![cfg(feature = "postgres")]
mod common;

use common::*;
use rtk_broker::wire::{KeptReports, Report, ReportsRead};
use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Receipts, Signed};
use rtk_retention::audit::{AuditKind, AuditSubject};
use rtk_types::Outcome;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_and_audit_survive_the_same_commit_without_retry() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        let broker = env.start(Start::default()).await;
        let sender = env.org.identity();
        let recipient = env.org.identity();
        let mut alice = Client::connect(broker.addr, &env.ca, &sender).await;
        let mut bob = Client::connect(broker.addr, &env.ca, &recipient).await;
        let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
        let first = send_text(&mut alice, space, 1, b"rolled back").await;
        let second = send_text(&mut alice, space, 1, b"committed").await;
        alice.close().await;
        bob.close().await;
        let receipt = |message| {
            Signed::sign(
                Receipt::new(
                    ReceiptKind::DeliveredToEndpoint,
                    ReceiptSubject::Message(message),
                    Issuer::Device(recipient.device),
                    now(),
                )
                .unwrap(),
                &recipient.key,
            )
            .unwrap()
        };
        let target = second.annotation.statement.message_ref();
        let committed = receipt(target);
        for (boundary, signed, expected) in [
            (
                "sequenced.before_commit",
                receipt(first.annotation.statement.message_ref()),
                Outcome::Failed,
            ),
            (
                "sequenced.after_commit",
                committed.clone(),
                Outcome::OutcomeUnknown { reason: None },
            ),
        ] {
            // Isolate each fault from the original delivery stream and the other failed call.
            let mut bob = Client::connect(broker.addr, &env.ca, &recipient).await;
            rtk_env::failpoints::set(boundary, rtk_env::failpoints::Action::Error);
            let response = bob
                .try_call(&Receipts {
                    receipts: vec![signed],
                })
                .await;
            rtk_env::failpoints::remove(boundary);
            assert_eq!(response.as_ref().map(refused), Some(expected), "{boundary}");
            bob.close().await;
        }
        broker.stop().await;
        let broker = env.start(Start::default()).await;
        let mut alice = Client::connect(broker.addr, &env.ca, &sender).await;
        let reports: KeptReports =
            open_or_refusal(&alice.call(&ReportsRead { space, taken: 0 }).await).unwrap();
        assert_eq!(reports.reports, [Report::Receipt(committed)]);
        let delivered: Vec<_> = broker
            .audited(space)
            .await
            .into_iter()
            .filter(|event| event.kind == AuditKind::Delivered)
            .map(|event| (event.actor, event.subject))
            .collect();
        assert_eq!(
            delivered,
            [(Some(recipient.device), AuditSubject::Message(target))]
        );
        alice.close().await;
        broker.stop().await;
    }
}
