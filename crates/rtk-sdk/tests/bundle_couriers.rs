//! What somebody without a connection writes goes to the sequencer in a file that another member
//! carries (PRD §5.1), and counts there as if its author had sent it.
mod common;
#[path = "common/world.rs"]
mod world;

use common::{Member, WAIT};
use rtk_proto::{BundleItem, Payload, UnverifiedBundle};
use rtk_sdk::{BrokerClient, OutboxStatus};
use rtk_types::{HasOutcome, MessageRef, Outcome, Seq, SpaceId, ThreadId};
use world::World;

/// Alice, Bob and their space, both with a connection.
struct Pair {
    world: World,
    space: SpaceId,
    thread: ThreadId,
    bob: Member,
    b: BrokerClient,
}

impl Pair {
    async fn new(seed: u64) -> Self {
        let world = world::world().await;
        let space = world::bare_space(&world).await;
        let (bob, b) = world::second_member(&world, space, seed).await;
        let info = world.alice.endpoint.space_info(space).await.unwrap();
        Self {
            world,
            space,
            thread: info.main_thread,
            bob,
            b,
        }
    }
    async fn cursor(&self, member: &Member) -> Seq {
        let info = member.endpoint.space_info(self.space).await;
        info.unwrap().cursor
    }
    async fn bob_writes(&self, text: &str) -> rtk_sdk::OutboxId {
        let sent = self
            .bob
            .endpoint
            .send_text(self.space, self.thread, text.into());
        sent.await.unwrap()
    }
    /// What Bob holds from `after` on, and what he could not send, in one file.
    async fn file_of_bob(&self, after: Seq) -> Vec<u8> {
        let files = self.bob.endpoint.export_bundle(
            self.space,
            after,
            rtk_proto::MAX_BUNDLE_LEN,
            rtk_proto::MAX_BUNDLE_ITEMS,
        );
        let mut files = files.await.unwrap();
        assert_eq!(files.len(), 1);
        files.remove(0)
    }
    async fn close(self) {
        self.b.close().await;
        world::shutdown(self.world).await;
    }
}

async fn reads(member: &Member, message: MessageRef, text: &str) {
    let read = async || member.endpoint.body(message).await;
    common::eventually(&member.endpoint, || async { read().await.is_ok() }).await;
    let body = read().await.unwrap();
    assert!(matches!(body.payload, Payload::Text(held) if held.text == text));
}

/// Bob gets a new device key while Alice is away, and then loses his own connection. Alice's device
/// has heard of no other key than his first one, and takes his file, which was signed with the new
/// one: what he sent before, and, once she is back, what he could not send himself (§4.5, §5.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_signed_with_a_new_key_is_taken_and_carried() {
    let mut pair = Pair::new(15_301).await;
    let alice_was_at = pair.cursor(&pair.world.alice).await;
    pair.world.client.stop().await.unwrap();
    let bob = &pair.bob.endpoint;
    let old = bob.device_key();
    let rotate = rtk_sdk::identity_ops::IdentityDecision::RotateDevice {
        device: pair.bob.device,
    };
    let proposal = bob.prepare_identity_decision(rotate).await.unwrap();
    let confirmation = common::confirmed(&pair.bob, proposal).await;
    let rotated = bob.confirm_identity(&pair.b, proposal, confirmation).await;
    rotated.unwrap();
    assert_ne!(bob.device_key(), old);
    let sent = pair.bob_writes("under the new key").await;
    pair.b.wait_accepted(sent, WAIT).await.unwrap();
    let sent = bob.sent_ref(sent).await.unwrap();
    pair.b.stop().await.unwrap();
    let waiting = pair.bob_writes("carried by somebody else").await;
    let file = pair.file_of_bob(alice_was_at).await;
    let shown = UnverifiedBundle::decode(&file).unwrap();
    assert!(!shown.is_signed_by(&old) && shown.is_signed_by(&bob.device_key()));

    // Without a connection she reads what is in it, and cannot pass anything on.
    let alice = &pair.world.alice.endpoint;
    let taken = alice.import_bundle(file.clone()).await.unwrap();
    let left = taken.items.iter().filter_map(|item| item.outcome.clone());
    assert_eq!(left.collect::<Vec<_>>(), [Outcome::CapabilityAbsent]);
    reads(&pair.world.alice, sent, "under the new key").await;

    pair.world.client = world::connect(&pair.world, &pair.world.alice);
    pair.world.client.connected(WAIT).await.unwrap();
    let carried = pair.world.client.import_bundle(file.clone()).await;
    let carried = carried.unwrap().items;
    assert!(carried.iter().all(|item| item.outcome.is_none()));
    pair.b = world::connect(&pair.world, &pair.bob);
    pair.b.wait_accepted(waiting, WAIT).await.unwrap();
    let waiting = bob.sent_ref(waiting).await.unwrap();
    reads(&pair.world.alice, waiting, "carried by somebody else").await;

    // The key's history proves itself: with another one in its place the file is nobody's.
    let bundle = UnverifiedBundle::decode(&file).unwrap();
    let forged = bundle.verify(&bob.device_key()).unwrap();
    let forged = forged.proving_exporter(b"not a proof".to_vec());
    let refused = alice.import_bundle(forged.encode().unwrap()).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::Malformed);
    pair.close().await;
}

/// A file that Bob wrote with his first key is still his after he got a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_signed_before_a_new_key_is_still_read() {
    let pair = Pair::new(15_311).await;
    let sent = pair.bob_writes("under the first key").await;
    pair.b.wait_accepted(sent, WAIT).await.unwrap();
    let file = pair.file_of_bob(Seq(0)).await;
    let bob = &pair.bob.endpoint;
    let rotate = rtk_sdk::identity_ops::IdentityDecision::RotateDevice {
        device: pair.bob.device,
    };
    let proposal = bob.prepare_identity_decision(rotate).await.unwrap();
    let confirmation = common::confirmed(&pair.bob, proposal).await;
    let rotated = bob.confirm_identity(&pair.b, proposal, confirmation).await;
    rotated.unwrap();
    let last = pair.cursor(&pair.bob).await;
    let alice = &pair.world.alice;
    common::eventually(&alice.endpoint, || async {
        pair.cursor(alice).await >= last
    })
    .await;
    for reader in [alice, &pair.bob] {
        let taken = reader.endpoint.import_bundle(file.clone()).await.unwrap();
        assert!(taken.items.iter().all(|item| item.outcome.is_none()));
    }
    let status = bob.outbox_status(sent).await.unwrap();
    assert!(matches!(status, OutboxStatus::Accepted { .. }));
    pair.close().await;
}

/// Alice admits Carol while she has no connection. Bob carries her file to the sequencer, which takes
/// the commit as if she had sent it, and Carol is a member (§5.1, §4.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admission_made_without_a_connection_is_carried() {
    let mut pair = Pair::new(15_321).await;
    let space = pair.space;
    let carol = Member::enroll(&pair.world.pki, 15_325, rtk_proto::PrincipalKind::Agent).await;
    let c = world::session(&pair.world, &carol).await;
    let alice = &pair.world.alice;
    common::introduce(alice, &carol).await;
    common::introduce(&pair.bob, &carol).await;
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let offer = match carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&carol, space).await,
        rtk_sdk::JoinDecision::Declined => panic!("the invitee's manifest allows the join"),
    };
    alice
        .endpoint
        .prepare_introductions(&pair.world.client, None, space, carol.principal)
        .await
        .unwrap();
    pair.world.client.stop().await.unwrap();
    let pending = alice.endpoint.admit(offer).await.unwrap();
    let after = pair.cursor(alice).await;
    let files = alice.endpoint.export_bundle(
        space,
        after,
        rtk_proto::MAX_BUNDLE_LEN,
        rtk_proto::MAX_BUNDLE_ITEMS,
    );
    let files = files.await.unwrap();
    assert_eq!(files.len(), 1);
    let shown = UnverifiedBundle::decode(&files[0]).unwrap();
    let shown = shown.verify(&alice.endpoint.device_key()).unwrap();
    let commits = shown.items().iter();
    let commits = commits.filter(|item| matches!(item, BundleItem::SignedCommit(_)));
    assert_eq!(commits.count(), 1);

    // Carrying it twice changes nothing.
    for _ in 0..2 {
        let carried = pair.b.import_bundle(files[0].clone()).await.unwrap();
        assert!(carried.items.iter().all(|item| item.outcome.is_none()));
    }
    let info = async |member: &Member| member.endpoint.space_info(space).await.unwrap();
    let before = info(&pair.world.alice).await.epoch;
    common::eventually(&pair.bob.endpoint, || async {
        info(&pair.bob).await.epoch == before + 1
    })
    .await;

    pair.world.client = world::connect(&pair.world, &pair.world.alice);
    let client = &pair.world.client;
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
    let alice = &pair.world.alice;
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    let words = pair.bob_writes("welcome").await;
    pair.b.wait_accepted(words, WAIT).await.unwrap();
    let words = pair.bob.endpoint.sent_ref(words).await.unwrap();
    reads(&carol, words, "welcome").await;
    c.close().await;
    pair.close().await;
}
