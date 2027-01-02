//! Two members of one space whose devices have the same number (PRD §4.1). A person chooses the
//! number of their own device, so whatever a member is told, shown or allowed has to go by the
//! person as well.
mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::BTreeSet;

use common::{Member, WAIT, eventually};
use rtk_labels::labels::{AdmissionPolicy, SpaceLabelPolicy};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Audience, Payload, qualified_device};
use rtk_sdk::space_management::PolicyChange;
use rtk_sdk::{
    BrokerClient, Compose, EffectOutcome, EffectRunner, REPORT_OPERATION, ReportDraft, ReportPlan,
    RequestSpec, SdkError, SignalKind,
};
use rtk_types::{
    DurationMs, Generation, HasOutcome, MessageRef, Outcome, RequestId, Seq, SpaceId, WakeLevel,
};

/// A space of Alice's with two others in it who have one device number.
struct Shared {
    world: world::World,
    space: SpaceId,
    first: Member,
    first_client: BrokerClient,
    second: Member,
    second_client: BrokerClient,
}

impl Shared {
    /// `template` with the admission that `labels` ask for, before either of the two joins.
    async fn new(seed: u64, template: SpaceTemplate, labels: Option<SpaceLabelPolicy>) -> Self {
        let mut world = world::world().await;
        let space = world::bare_space_of(&world, template).await;
        if let Some(labels) = labels {
            change_labels(&world.alice, &world.client, space, labels)
                .await
                .unwrap();
        }
        world.pki.same_number = Some([64; 16]);
        let (first, first_client) = world::second_member(&world, space, seed).await;
        let (second, second_client) = world::second_member(&world, space, seed + 1).await;
        assert_eq!(first.device, second.device);
        assert_ne!(first.principal, second.principal);
        let shared = Self {
            world,
            space,
            first,
            first_client,
            second,
            second_client,
        };
        let joined = shared
            .alice()
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .cursor;
        shared.all_read(joined).await;
        shared
    }
    fn alice(&self) -> &Member {
        &self.world.alice
    }
    async fn all_read(&self, seq: Seq) {
        for member in [self.alice(), &self.first, &self.second] {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(self.space).await.unwrap().cursor >= seq
            })
            .await;
        }
    }
    /// Alice's answer to whether the admission of `who` lets the host satisfy it.
    async fn open_admission(&self, who: &Member) -> bool {
        let held = self.alice().endpoint.space_inventories(self.space).await;
        held.unwrap()
            .roster
            .members
            .iter()
            .find(|member| member.certificate.principal == who.principal)
            .unwrap()
            .admission
            .host_satisfiable()
    }
    async fn close(self) {
        for client in [self.first_client, self.second_client] {
            client.stop().await.unwrap();
        }
        world::shutdown(self.world).await;
    }
}

/// `who` gives `space` other label rules. Returns where the change stands in the log.
async fn change_labels(
    who: &Member,
    client: &BrokerClient,
    space: SpaceId,
    labels: SpaceLabelPolicy,
) -> rtk_sdk::Result<Seq> {
    let info = who.endpoint.space_info(space).await?;
    let change = PolicyChange {
        labels: Some(labels),
        ..Default::default()
    };
    let changed = who
        .endpoint
        .change_space_policy(space, info.policy_generation, change);
    let (id, _) = changed.await?;
    Ok(client.wait_accepted(id, WAIT).await.unwrap())
}

/// §11.3. The mark that an open admission leaves is taken off the member it was vouched for and off
/// nobody else, and a bare number doesn't say who that is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admission_is_vouched_for_by_person() {
    let open = SpaceLabelPolicy {
        admission: AdmissionPolicy::Open,
        ..Default::default()
    };
    let t = Shared::new(15_600, SpaceTemplate::Announce, Some(open)).await;
    assert!(t.open_admission(&t.first).await);
    assert!(t.open_admission(&t.second).await);

    let alice = &t.alice().endpoint;
    let unclear = alice.reattest_admission(t.space, t.second.device, None);
    assert!(matches!(unclear.await, Err(SdkError::Invalid(_))));
    let whom = Some(t.second.principal);
    let vouched = alice.reattest_admission(t.space, t.second.device, whom);
    let vouched = vouched.await.unwrap();
    let seq = t.world.client.wait_accepted(vouched, WAIT).await.unwrap();
    t.all_read(seq).await;
    assert!(!t.open_admission(&t.second).await);
    assert!(
        t.open_admission(&t.first).await,
        "nobody vouched for the first holder"
    );
    t.close().await;
}

/// §7.7. What one of the two states about the space is compared as theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_comparison_counts_for_the_person_who_made_it() {
    let t = Shared::new(15_610, SpaceTemplate::Team, None).await;
    let thread = t.alice().endpoint.space_info(t.space).await.unwrap();
    let view = t.second.endpoint.comparison(t.space).await.unwrap();
    let stated = Payload::Checkpoint(view.checkpoint);
    let sent = t
        .second
        .endpoint
        .send(Compose::new(t.space, thread.main_thread, stated));
    let seq = t
        .second_client
        .wait_accepted(sent.await.unwrap(), WAIT)
        .await;
    t.all_read(seq.unwrap()).await;
    let compared = async |who: &Member| {
        let info = t.alice().endpoint.space_info(t.space).await.unwrap();
        let classes = info.member_classes.iter();
        let mut of = classes.filter(|class| class.principal == who.principal);
        matches!(
            of.next().unwrap().comparison,
            Some(rtk_kt::VerificationState::Verified { .. })
        )
    };
    assert!(compared(&t.second).await);
    assert!(
        !compared(&t.first).await,
        "the first holder stated nothing yet"
    );
    t.close().await;
}

/// §12.3, §12.5. Each of the two mints under a key of their own, and what one changes is judged by
/// that one's rights.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rights_and_issuer_keys_belong_to_the_person() {
    let t = Shared::new(15_620, SpaceTemplate::Team, None).await;
    for member in [&t.first, &t.second] {
        let minted =
            member
                .endpoint
                .request_capability(t.space, "send".into(), DurationMs::from_mins(5));
        minted.await.unwrap();
    }
    let places = [
        (t.first.device, t.first.principal),
        (
            qualified_device(t.second.principal, t.second.device),
            t.second.principal,
        ),
    ];
    for member in [t.alice(), &t.first, &t.second] {
        eventually(&member.endpoint, || async {
            let policy = member.endpoint.managed_policy(t.space).await.unwrap();
            places.iter().all(|(place, principal)| {
                let issuer = policy.issuers.get(place);
                issuer.is_some_and(|issuer| issuer.statement.principal == *principal)
            })
        })
        .await;
    }

    world::give_role(&t.world, t.space, &t.second, &["space:admin"]).await;
    let alice = &t.alice().endpoint;
    let given = alice.space_info(t.space).await.unwrap();
    t.all_read(given.cursor).await;
    let open = SpaceLabelPolicy {
        admission: AdmissionPolicy::Open,
        ..Default::default()
    };
    let refused = change_labels(&t.first, &t.first_client, t.space, open.clone()).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyDenied);
    let seq = change_labels(&t.second, &t.second_client, t.space, open)
        .await
        .unwrap();
    t.all_read(seq).await;
    for member in [t.alice(), &t.first, &t.second] {
        let policy = member.endpoint.managed_policy(t.space).await.unwrap();
        assert_eq!(policy.labels.admission, AdmissionPolicy::Open);
    }
    t.close().await;
}

/// §13.9. Each of the two who may admit gets the key that join requests are sealed to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_holders_of_a_number_read_join_requests() {
    let mut t = Shared::new(15_640, SpaceTemplate::Team, None).await;
    for member in [&t.first, &t.second] {
        let rights = ["read", "send", "admit"].map(|right| rtk_policy::Right::new(right).unwrap());
        let rules = rtk_sdk::AuthorityRules {
            rights: Some(rights.into()),
            ..Default::default()
        };
        let alice = &t.alice().endpoint;
        let given = alice.publish_authority(t.space, member.principal, rules);
        let seq = t.world.client.wait_accepted(given.await.unwrap(), WAIT);
        t.all_read(seq.await.unwrap()).await;
    }
    for (member, client) in [
        (t.alice(), &t.world.client),
        (&t.first, &t.first_client),
        (&t.second, &t.second_client),
    ] {
        let published = member.endpoint.publish_admission_receiver(t.space);
        let seq = client.wait_accepted(published.await.unwrap(), WAIT).await;
        t.all_read(seq.unwrap()).await;
    }
    let shared = t.alice().endpoint.rotate_admission_key(t.space).await;
    let seq = t.world.client.wait_accepted(shared.unwrap(), WAIT).await;
    t.all_read(seq.unwrap()).await;

    t.world.pki.same_number = None;
    let outsider = Member::enroll(&t.world.pki, 15_650, rtk_proto::PrincipalKind::Human).await;
    let key = t.alice().endpoint.admission_public_key(t.space).await;
    let key = key.unwrap();
    let package = rtk_proto::KeyPackageRef([1; 32]);
    let asked = outsider
        .endpoint
        .seal_join_request(key.clone(), package, "let me in".into());
    let asked = asked.await.unwrap();
    for member in [t.alice(), &t.first, &t.second] {
        common::introduce(member, &outsider).await;
        let held = member.endpoint.admission_public_key(t.space).await;
        assert_eq!(held.unwrap(), key);
        let read = member.endpoint.open_join_request(asked.clone()).await;
        assert_eq!(read.unwrap().requester, outsider.principal);
    }
    t.close().await;
}

/// Alice reports `source` to the declared moderator. Returns the report's own message.
async fn report(t: &Shared, source: MessageRef, moderator: &Member) -> MessageRef {
    let (alice, client) = (&t.alice().endpoint, &t.world.client);
    let now = t.world.pki.now();
    alice
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, now, &[1, 2]),
            0,
        )
        .await
        .unwrap();
    let plan = ReportPlan {
        source,
        preserve: false,
    };
    let system = alice.report_system(plan.clone()).await.unwrap();
    let lifetime = DurationMs::from_mins(10);
    let capability = alice
        .request_capability(t.space, REPORT_OPERATION.into(), lifetime)
        .await
        .unwrap();
    let info = alice.space_info(t.space).await.unwrap();
    let (id, request) = alice
        .request(RequestSpec {
            space: t.space,
            thread: info.main_thread,
            op: REPORT_OPERATION.into(),
            args: rtk_codec::to_vec(&plan).unwrap(),
            capability,
            deadline: now.saturating_add(lifetime),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let runner = EffectRunner::new(alice.clone());
    runner
        .claim(client, t.space, request, Generation(1))
        .await
        .unwrap();
    let made = runner.run(client, t.space, request, &system).await.unwrap();
    let EffectOutcome::Done { response, .. } = made else {
        panic!("the report was refused")
    };
    let draft = ReportDraft {
        reason: "not fit for the space".into(),
        reported: vec![rtk_codec::from_slice(&response.body).unwrap()],
        context: vec![],
    };
    let (key, intent) = (RequestId::from_bytes([83; 16]), [84; 32]);
    let id = alice
        .send_report_packets(t.space, moderator.principal, draft, key, intent)
        .await
        .unwrap();
    let seq = client.wait_accepted(id, WAIT).await.unwrap();
    t.all_read(seq).await;
    alice.sent_ref(id).await.unwrap()
}

/// §11.9. Both offer to receive reports, and both offers stand. The one who is declared reads the
/// report, and what it proves counts against the one who wrote the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_goes_to_one_holder_about_the_other() {
    let t = Shared::new(15_630, SpaceTemplate::Team, None).await;
    let alice = &t.alice().endpoint;
    for (member, client) in [(&t.first, &t.first_client), (&t.second, &t.second_client)] {
        let (kept, until) = (DurationMs::from_mins(30), DurationMs::from_hours(1));
        let until = t.world.pki.now().saturating_add(until);
        let offer = member
            .endpoint
            .offer_reports(t.space, false, kept, until, "none".into());
        let seq = client.wait_accepted(offer.await.unwrap(), WAIT).await;
        t.all_read(seq.unwrap()).await;
    }
    let offers = alice.report_offers(t.space).await.unwrap();
    let offered: BTreeSet<_> = offers.iter().map(|offer| offer.principal).collect();
    assert_eq!(offered, [t.first.principal, t.second.principal].into());

    let declared = alice.declare_moderator(t.space, Some(t.first.principal));
    let declared = t.world.client.wait_accepted(declared.await.unwrap(), WAIT);
    t.all_read(declared.await.unwrap()).await;
    let recipient = t.second.endpoint.report_recipient(t.space).await.unwrap();
    assert_eq!(recipient.unwrap().principal, t.first.principal);

    let thread = alice.space_info(t.space).await.unwrap().main_thread;
    let said = t
        .second
        .endpoint
        .send_text(t.space, thread, "the message in question".into())
        .await
        .unwrap();
    let seq = t.second_client.wait_accepted(said, WAIT).await.unwrap();
    t.all_read(seq).await;
    let source = t.second.endpoint.sent_ref(said).await.unwrap();

    let report = report(&t, source, &t.first).await;
    assert!(t.second.endpoint.read_report(report).await.is_err());
    let read = t.first.endpoint.read_report(report).await.unwrap();
    let proved = read.items[0].verified.as_ref().unwrap();
    assert_eq!(proved.entry.message, source);
    let seen = t
        .first
        .endpoint
        .reputation_observations(Some(t.space))
        .await;
    let about: Vec<_> = seen
        .unwrap()
        .into_iter()
        .filter(|view| view.signal.kind == SignalKind::VerifiedReport)
        .map(|view| view.signal.subject)
        .collect();
    assert_eq!(about, [t.second.principal]);
    t.close().await;
}
