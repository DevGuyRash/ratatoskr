//! §9.3 audit atomicity. One test owns the process-wide store failpoints.
#![cfg(feature = "postgres")]
mod common;

use common::*;
use rtk_broker::wire::{KeptReports, Report, ReportsRead};
use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Receipts, Signed};
use rtk_retention::audit::{AuditKind, AuditSubject};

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
        for (boundary, signed) in [
            (
                "sequenced.before_commit",
                receipt(first.annotation.statement.message_ref()),
            ),
            ("sequenced.after_commit", committed.clone()),
        ] {
            rtk_env::failpoints::set(boundary, rtk_env::failpoints::Action::Error);
            let response = bob
                .call(&Receipts {
                    receipts: vec![signed],
                })
                .await;
            rtk_env::failpoints::remove(boundary);
            assert!(response.open::<rtk_proto::Refused>().is_ok());
        }
        bob.close().await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authenticated_declassification_is_collected_once_at_acceptance() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        let broker = env.start(Start::default()).await;
        let sender = env.org.identity();
        let mut alice = Client::connect(broker.addr, &env.ca, &sender).await;
        let recipient = env.org.identity();
        let mut bob = Client::connect(broker.addr, &env.ca, &recipient).await;
        let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
        bob.close().await;
        let mut spec = Spec::text();
        spec.kind = rtk_types::Kind::External;
        let mut copy = message(&sender, space, 1, &spec, b"sealed projection");
        copy.audit = Some(rtk_proto::SendAudit::Declassified);
        let accepted: rtk_proto::SendAccepted = open_or_refusal(&alice.call(&copy).await).unwrap();
        let again: rtk_proto::SendAccepted = open_or_refusal(&alice.call(&copy).await).unwrap();
        assert!(again.deduplicated);
        let exported: Vec<_> = broker
            .audited(space)
            .await
            .into_iter()
            .filter(|event| event.kind == AuditKind::Declassified)
            .map(|event| (event.actor, event.subject))
            .collect();
        assert_eq!(
            exported,
            [(
                Some(sender.device),
                AuditSubject::Message(accepted.annotation.statement.message_ref())
            )]
        );
        alice.close().await;
        broker.stop().await;
    }
}
