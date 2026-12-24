#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! A bridge process's rounds (PRD §17.5, §17.6): they take an attachment from invitation to
//! mirroring, and a fault in one step never stops another.
#[path = "support/deployment.rs"]
mod deployment;
#[path = "support/enrollment.rs"]
mod enrollment;
#[path = "support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "support/world.rs"]
mod world;
use rtk_bridges::{
    Platform,
    bridge::Adoption,
    inbound::{Inbound, InboundSource},
    outbound::operation_descriptors,
    registration::Registration,
    service::Service,
};
use rtk_types::Outcome;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use world::{NoFiles, SERIAL, Scenario, until};

/// Hands over the events it is given, or fails as a platform connection does.
#[derive(Default)]
struct Platform_ {
    down: AtomicBool,
    events: Mutex<Vec<rtk_bridges::ingest::VerifiedEvent>>,
}
struct Connection(Arc<Platform_>);
impl InboundSource for Connection {
    type Ack = ();
    async fn next(
        &self,
        _: &Registration,
    ) -> rtk_bridges::Result<Vec<(rtk_bridges::Result<Inbound>, ())>> {
        if self.0.down.load(Ordering::SeqCst) {
            return Err(Outcome::TargetUnavailable.into());
        }
        Ok(std::mem::take(&mut *self.0.events.lock().unwrap())
            .into_iter()
            .map(|event| (Ok(Inbound::Event(event)), ()))
            .collect())
    }
    async fn commit(&self, _: &Registration, _: Vec<()>) -> rtk_bridges::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rounds_take_an_attachment_from_invitation_to_mirroring_and_isolate_faults() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let platform = Arc::new(Platform_::default());
    let service = Service {
        bridge: s.bridge.clone(),
        source: Connection(platform.clone()),
        files: NoFiles,
        spaces: vec![s.space],
        pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
    };
    // The bridge answers the invitation it finds at the broker.
    let first = service.round().await;
    assert_eq!(first.handoffs[0].1.as_ref().unwrap().answered, [s.id]);
    assert!(first.attachments.is_empty(), "nothing is adopted yet");
    // The attacher admits it; the next round joins the space.
    rtk_bridges::attach::admit_offers(&s.alice.endpoint, &s.a, None, &s.attacher_store, s.space)
        .await
        .unwrap();
    assert!(service.round().await.handoffs[0].1.as_ref().unwrap().joined);
    for human in [&s.bob, &s.carol] {
        world::acknowledge_growth(human, s.space, s.member.principal).await;
    }
    rtk_bridges::attach::publish(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    // Once the announcement is sequenced the round adopts it.
    let adopted = until(&s.member.endpoint, || async {
        let round = service.round().await;
        let adopted = round.adopted.unwrap();
        (!adopted.is_empty()).then_some(adopted)
    })
    .await;
    assert_eq!(adopted, [Adoption::Adopted(s.id)]);
    // Bob opts in and speaks; a platform user speaks; the platform connection then fails.
    s.opts_in(&s.bob, &s.b).await;
    s.says(&s.bob, &s.b, "out to the platform").await;
    let event = s
        .slack_event("ev-1", "U-human", "channel", "ts-1", "in from the platform")
        .await;
    platform.events.lock().unwrap().push(event);
    let round = service.round().await;
    let attachment = &round.attachments[0];
    assert_eq!(attachment.mirror.as_ref().unwrap().posted, 1);
    assert_eq!(attachment.inbound.as_ref().unwrap().accepted, 1);
    assert_eq!(s.texts(), ["out to the platform"]);
    // With the platform connection down, mirroring still runs.
    platform.down.store(true, Ordering::SeqCst);
    s.says(&s.bob, &s.b, "still going out").await;
    let round = service.round().await;
    let attachment = &round.attachments[0];
    assert_eq!(attachment.mirror.as_ref().unwrap().posted, 1);
    assert_eq!(
        attachment.inbound.as_ref().unwrap().deferred,
        Some(Outcome::TargetUnavailable),
        "the fault is reported where it happened"
    );
    assert_eq!(s.texts(), ["out to the platform", "still going out"]);
    // A removed attachment is not served again.
    rtk_bridges::attach::detach(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    let round = service.round().await;
    assert!(round.attachments.is_empty() || round.attachments[0].mirror.is_err());
    assert_eq!(s.fake.count(), 2);
}
