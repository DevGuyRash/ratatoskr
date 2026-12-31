//! A change of name is an event in every space its principal shared at that time (PRD §25 F4).
mod common;
#[path = "common/world.rs"]
mod world;

use common::{HANDLE_DOMAIN, Member, WAIT};
use rtk_kt::{KtAttribute, KtEntry};
use rtk_policy::SpaceTemplate;
use rtk_sdk::{Endpoint, SpaceKind};
use rtk_types::{SpaceId, Timestamp};
use world::World;

fn renamed(from: &str, to: &str, domain: &str, at: Timestamp) -> KtAttribute {
    KtAttribute::HandleRename {
        from: format!("{from}@{domain}"),
        to: format!("{to}@{domain}"),
        organization_initiated: false,
        at,
    }
}

/// Alice reads in the log everything `member` was called.
async fn alice_reads(world: &World, member: &Member, renames: &[KtAttribute]) {
    let mut facts = member.facts.clone();
    let certificate = facts.chain[0].certificate.statement.clone();
    let proof = world.pki.kt_with_attributes(certificate, renames.to_vec());
    facts.kt.push(proof);
    world.alice.endpoint.record_principal(facts).await.unwrap();
}

async fn new_names(endpoint: &Endpoint, space: SpaceId) -> Vec<String> {
    let info = endpoint.space_info(space).await.unwrap();
    info.handle_changes.into_iter().map(|one| one.to).collect()
}

/// Bob gets a new name and leaves, and gets another one elsewhere. Carol had been renamed before she
/// came, and is again afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_shows_the_names_changed_while_their_owners_were_members() {
    let world = world::world().await;
    let space = world::bare_space(&world).await;
    let (bob, b) = world::second_member(&world, space, 15_411).await;
    let now = || world.pki.now();
    let mut of_bob = vec![renamed("bob", "robert", HANDLE_DOMAIN, now())];
    alice_reads(&world, &bob, &of_bob).await;
    let mut of_carol = vec![renamed("carol", "caroline", HANDLE_DOMAIN, now())];
    let (carol, c) = world::second_member(&world, space, 15_412).await;
    alice_reads(&world, &carol, &of_carol).await;
    of_carol.push(renamed("caroline", "lina", HANDLE_DOMAIN, now()));
    alice_reads(&world, &carol, &of_carol).await;
    let here = [
        format!("robert@{HANDLE_DOMAIN}"),
        format!("lina@{HANDLE_DOMAIN}"),
    ];
    let alice = &world.alice.endpoint;
    assert_eq!(new_names(alice, space).await, here);

    let out = alice.remove_device(space, bob.device).await.unwrap();
    world.client.wait_accepted(out, WAIT).await.unwrap();
    of_bob.push(renamed("robert", "rob", HANDLE_DOMAIN, now()));
    alice_reads(&world, &bob, &of_bob).await;
    assert_eq!(new_names(alice, space).await, here);
    c.close().await;
    b.close().await;
    world::shutdown(world).await;
}

/// One of Alice's spaces cannot take a message when her local name changes. Bob hears of it in the
/// other one at once, and the first shows it once it is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_that_could_not_be_told_of_a_local_name_is_told_later() {
    let world = world::world().await;
    let alice = &world.alice.endpoint;
    let space = world::bare_space(&world).await;
    let (bob, b) = world::second_member(&world, space, 15_421).await;
    let template = world.pki.template(SpaceTemplate::Team);
    let waiting = alice.create_space(template, SpaceKind::Group).await;
    let waiting = waiting.unwrap();

    let identity = alice.identity().await.unwrap();
    let credential = world.alice.facts.credential.statement.clone();
    let entry = KtEntry {
        principal: world.alice.principal,
        devices: vec![identity.certificate.statement],
        custodian_keys: Vec::new(),
        controller_set: credential.controller_set.clone(),
        credentials: vec![credential],
        attributes: vec![renamed("alice", "ali", "local.invalid", world.pki.now())],
    };
    alice.share_local_renames(entry.clone()).await.unwrap();
    let name = ["ali@local.invalid"];
    common::eventually(&bob.endpoint, || async {
        new_names(&bob.endpoint, space).await == name
    })
    .await;
    assert!(new_names(alice, waiting).await.is_empty());

    alice.publish_space(&world.client, waiting).await.unwrap();
    alice.tell_local_renames().await.unwrap();
    common::eventually(alice, || async { new_names(alice, waiting).await == name }).await;
    // Neither space hears it twice. Nothing leaves while this counts.
    world.client.stop().await.unwrap();
    let queued = alice.outbox_batch(100).await.unwrap().len();
    alice.share_local_renames(entry).await.unwrap();
    alice.tell_local_renames().await.unwrap();
    assert_eq!(alice.outbox_batch(100).await.unwrap().len(), queued);
    b.close().await;
    world::shutdown(world).await;
}
