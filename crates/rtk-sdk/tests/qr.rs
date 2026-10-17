//! SDK QR transport: bounded, unordered scans, duplicate scans, timeout, signed import.
mod common;
use common::{Member, Pki, WAIT, direct_space, introduce};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, QrReceiver};
use rtk_types::{DurationMs, HasOutcome, Outcome, Seq, Timestamp};
use std::sync::Arc;

async fn round_trip<P, J>(pki: &Pki, clock: &ManualClock, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 4701, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 4702, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    b.close().await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "QR payload ".repeat(800))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    a.close().await;
    let sequences = alice.endpoint.export_qr(space, Seq(0)).await.unwrap();
    assert!(sequences[0].len() > 1);
    let mut receiver = QrReceiver::new(bob.endpoint.clone());
    bob.endpoint
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            bundle_max_qr_parts: 1,
            bundle_reassembly_timeout: DurationMs::from_secs(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        receiver.scan(&sequences[0][0]).await.unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::BundleMaxQrParts
        }
    );
    bob.endpoint
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            bundle_reassembly_timeout: DurationMs::from_secs(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(receiver.scan(&sequences[0][0]).await.unwrap().is_none());
    clock.advance(DurationMs::from_secs(2));
    assert_eq!(
        receiver.scan(&sequences[0][1]).await.unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::BundleReassemblyTimeout
        }
    );
    for sequence in &sequences {
        assert!(sequence.len() <= 256);
        for (index, part) in sequence.iter().rev().enumerate() {
            assert!(part.len() <= 4096);
            let result = receiver.scan(part).await.unwrap();
            if index + 1 < sequence.len() {
                assert!(result.is_none());
                assert!(receiver.scan(part).await.unwrap().is_none());
                assert!(bob.endpoint.inbox_entry(message).await.unwrap().is_none());
            } else {
                assert!(
                    result
                        .unwrap()
                        .items
                        .iter()
                        .all(|item| item.outcome.is_none())
                );
            }
        }
    }
    let body = bob.endpoint.body(message).await.unwrap();
    let rtk_proto::Payload::Text(text) = body.payload else {
        panic!("text")
    };
    assert_eq!(text.text, "QR payload ".repeat(800));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qr_bundles_on_sqlite() {
    let clock = ManualClock::new(Timestamp::from_millis(
        SystemClock.now().as_millis() - 60_000,
    ));
    let pki = Pki::new(Arc::new(clock.clone()));
    round_trip(&pki, &clock, &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qr_bundles_on_postgresql() {
    let clock = ManualClock::new(Timestamp::from_millis(
        SystemClock.now().as_millis() - 60_000,
    ));
    let pki = Pki::new(Arc::new(clock.clone()));
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    round_trip(&pki, &clock, &broker).await;
}
