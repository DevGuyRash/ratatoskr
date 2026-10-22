//! PRD §15.3 W2 and §3.5/§7.5: count actual record decodes and declaration verification
//! while applying broker-sequenced content, independently of wall-clock scheduling.
mod common;

use common::{Member, WAIT, eventually, introduce};
use rtk_labels::inventory::EgressDeclaration;
use rtk_policy::SpaceTemplate;
use rtk_proto::{Deliver, PrincipalKind};
use rtk_sdk::{BrokerClient, SpaceKind};
use rtk_types::{DurationMs, SpaceId};
use std::sync::{
    Arc, Once,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static COUNTING: AtomicBool = AtomicBool::new(false);
static DECODES: AtomicUsize = AtomicUsize::new(0);
static VERIFICATIONS: AtomicUsize = AtomicUsize::new(0);
static REBUILDS: AtomicUsize = AtomicUsize::new(0);

struct Work;
impl tracing::Subscriber for Work {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        matches!(
            metadata.target(),
            "rtk_sdk::decode" | "rtk_sdk::egress::verify" | "rtk_sdk::label_inputs"
        )
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if !COUNTING.load(Ordering::Relaxed) {
            return;
        }
        match event.metadata().target() {
            "rtk_sdk::decode" => {
                struct PrincipalDecode;
                impl tracing::field::Visit for PrincipalDecode {
                    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                        if field.name() == "record_type"
                            && value == std::any::type_name::<rtk_sdk::PrincipalFacts>()
                        {
                            DECODES.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {
                    }
                }
                event.record(&mut PrincipalDecode);
            }
            "rtk_sdk::egress::verify" => {
                VERIFICATIONS.fetch_add(1, Ordering::Relaxed);
            }
            "rtk_sdk::label_inputs" => {
                REBUILDS.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}
fn start_counting() {
    static INIT: Once = Once::new();
    INIT.call_once(|| tracing::subscriber::set_global_default(Work).unwrap());
    DECODES.store(0, Ordering::Relaxed);
    VERIFICATIONS.store(0, Ordering::Relaxed);
    REBUILDS.store(0, Ordering::Relaxed);
    COUNTING.store(true, Ordering::Relaxed);
}
fn stop_counting() -> (usize, usize, usize) {
    COUNTING.store(false, Ordering::Relaxed);
    (
        DECODES.load(Ordering::Relaxed),
        VERIFICATIONS.load(Ordering::Relaxed),
        REBUILDS.load(Ordering::Relaxed),
    )
}

async fn declaring_space(
    count: usize,
) -> (Member, SpaceId, Vec<Deliver>, Arc<rtk_env::ManualClock>) {
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let mut members = Vec::new();
    for i in 0..count {
        members.push(Member::enroll(&pki, 11_000 + i as u64, PrincipalKind::Agent).await);
    }
    for i in 0..count {
        for j in i + 1..count {
            introduce(&members[i], &members[j]).await;
        }
    }
    let space = members[0]
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let mut clients = Vec::new();
    for (i, member) in members.iter().enumerate() {
        let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        clients.push(client);
        if i != 0 {
            common::join(&pki, &members[0], &clients[0], member, space).await;
        }
    }
    for (member, client) in members.iter().zip(&clients) {
        let d = EgressDeclaration {
            space,
            member: member.principal,
            device: member.device,
            policy_generation: member
                .endpoint
                .space_info(space)
                .await
                .unwrap()
                .policy_generation,
            issued_at: pki.now(),
            refresh_interval: DurationMs::from_secs(1),
            destinations: vec![],
            persists_plaintext_to_disk: true,
            user_backup: false,
            backup_includes_custodian_keys: false,
            unmediated_paths: vec![],
            unknown_paths: vec![],
        };
        let id = member
            .endpoint
            .publish_egress_declaration(d, None)
            .await
            .unwrap();
        let seq = client.wait_accepted(id, WAIT).await.unwrap();
        eventually(&members[1].endpoint, || async {
            members[1].endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
    }
    assert_eq!(
        members[1]
            .endpoint
            .space_inventories(space)
            .await
            .unwrap()
            .declarations
            .len(),
        count
    );
    // Keep the sender connected to produce real sequenced items. Apply them explicitly to
    // one disconnected recipient so the count excludes send-side work and other recipients.
    for client in clients.drain(1..) {
        client.close().await;
    }
    let cursor = members[1].endpoint.space_info(space).await.unwrap().cursor;
    let thread = members[0]
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    for i in 0..4 {
        let id = members[0]
            .endpoint
            .send_text(space, thread, format!("counted content {i}"))
            .await
            .unwrap();
        clients[0].wait_accepted(id, WAIT).await.unwrap();
    }
    clients.remove(0).close().await;
    let deliveries: Vec<_> = broker
        .log(space)
        .await
        .into_iter()
        .filter(|d| d.annotation.statement.seq > cursor)
        .collect();
    assert_eq!(deliveries.len(), 4);
    (members.remove(1), space, deliveries, clock)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn applied_item_decodes_scale_linearly_at_two_and_eight_declaring_members() {
    let _serial = SERIAL.lock().await;
    let mut counts = Vec::new();
    for n in [2, 8] {
        let (member, space, deliveries, _) = declaring_space(n).await;
        let mut ordinary = Vec::new();
        let mut changed = Vec::new();
        for (i, delivery) in deliveries.into_iter().enumerate() {
            if i >= 2 {
                member
                    .endpoint
                    .record_member_embedded_sequencer(i == 2)
                    .await
                    .unwrap();
            }
            start_counting();
            let reports = member.endpoint.process_delivery(delivery).await.unwrap();
            let (decodes, _, rebuilds) = stop_counting();
            assert_eq!(reports.len(), 1);
            assert!(reports[0].denial.is_none());
            assert_eq!(
                rebuilds,
                usize::from(i >= 2),
                "unchanged inputs must be reused"
            );
            if i < 2 {
                ordinary.push(decodes);
            } else {
                changed.push(decodes);
            }
        }
        assert_eq!(
            member
                .endpoint
                .space_info(space)
                .await
                .unwrap()
                .members
                .len(),
            n
        );
        counts.push((
            *ordinary.iter().max().unwrap(),
            *changed.iter().max().unwrap(),
        ));
    }
    eprintln!(
        "PrincipalFacts decodes/item (ordinary, evidence changed), 2 members: {:?}; 8 members: {:?}",
        counts[0], counts[1]
    );
    assert!(
        counts[0].0 > 0 && counts[0].1 > 0,
        "the decode counter must observe real work"
    );
    assert!(
        counts[1].0 <= 4 * counts[0].0,
        "ordinary work grew faster than membership: {counts:?}"
    );
    assert!(
        counts[1].1 <= 4 * counts[0].1,
        "recomputed work grew faster than membership: {counts:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unchanged_verified_declarations_do_not_repeat_signature_verification() {
    let _serial = SERIAL.lock().await;
    let (member, space, _, _) = declaring_space(2).await;
    start_counting();
    for _ in 0..3 {
        assert_eq!(
            member
                .endpoint
                .space_inventories(space)
                .await
                .unwrap()
                .declarations
                .len(),
            2
        );
    }
    let (decodes, verifications, _) = stop_counting();
    assert!(decodes >= 6, "the reads must actually load declarations");
    assert_eq!(
        verifications, 0,
        "verified-declaration caching must remain effective"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cached_inputs_expire_at_the_exact_freshness_boundary_and_after_clock_correction() {
    let _serial = SERIAL.lock().await;
    let (member, _, deliveries, clock) = declaring_space(2).await;
    let issued_at = member.endpoint.now();
    // Declaration age is inclusive through its one-second refresh interval (§7.5).
    for (delivery, (elapsed, expected_rebuilds)) in
        deliveries
            .into_iter()
            .zip([(999, 0), (1_000, 0), (1_001, 1), (0, 1)])
    {
        clock.set(issued_at.saturating_add(DurationMs::from_millis(elapsed)));
        start_counting();
        let reports = member.endpoint.process_delivery(delivery).await.unwrap();
        let (_, _, rebuilds) = stop_counting();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].denial.is_none());
        assert_eq!(rebuilds, expected_rebuilds, "elapsed={elapsed}ms");
    }
}
