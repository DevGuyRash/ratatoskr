//! A partner's revocation that no authority key held here proves (PRD §3.1, §18.6): it takes no
//! effect, holds up nothing behind it, and is not lost, whenever this broker stops and however many
//! there are. It takes effect once the organization's authority key is known here. Both stores.

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use common::counting;
use common::peers::{FakePeer, PeerCa, Site, wait_peered};
use common::*;
use rtk_broker::TrustAnchor;
use rtk_broker::federation::{FederationSettings, MAX_HOPS, Peer, PeerMessage, Route};
use rtk_broker::wire::{AuthorityAck, OrgRootSubmit};
use rtk_crypto::{KeyClass, OsRng, SigningKey};
use rtk_identity::{
    IdentityAuthorityKeyCertificate, OrgRootRotation, OrgRootStatement, OrgSigners,
    SignedOrgRootRotation,
};
use rtk_proto::{
    AuthorityEvent, BrokerId, DedupKey, EntryHash, PrincipalCredential, RevocationId,
    RevocationTarget, Scope, Signed,
};
use rtk_store::{JournalApplier, JournalKind};
use rtk_types::{DeviceId, PrincipalId, Timestamp};

on_both! {
    a_retired_issuer_requires_a_proven_root => carried_issuer;
    a_revocation_survives_a_verified_root_rotation => earlier_root;
    an_unproven_revocation_waits_through_restarts_for_the_key => waits_for_the_key;
    revocations_past_the_bound_are_asked_for_again => past_the_bound;
    a_new_key_fetches_what_was_turned_away => fetched_by_its_key;
}

/// How many unproven revocations a broker keeps for one peer.
const KEPT: usize = 256;

fn signer_set(signers: &[SigningKey]) -> OrgSigners {
    OrgSigners::new(signers.iter().map(SigningKey::verifying_key).collect(), 2).unwrap()
}

/// An entry of the partner's journal, in the scope of `principal`.
struct Entry {
    principal: PrincipalId,
    position: u64,
    message: PeerMessage,
}

impl Entry {
    /// What it revokes.
    fn target(&self) -> RevocationTarget {
        let PeerMessage::Authority { event, .. } = &self.message else {
            unreachable!("an entry is an authority event");
        };
        let AuthorityEvent::Revocation { target, .. } = &**event else {
            unreachable!("an entry is a revocation");
        };
        target.clone()
    }
}

/// Wait until `there`, with `fake` heard from meanwhile, as a broker is.
async fn talk_until(fake: &mut FakePeer, what: &str, there: impl AsyncFn() -> bool) {
    tokio::time::timeout(WAIT, async {
        let mut beat = tokio::time::interval(Duration::from_secs(1));
        while !there().await {
            tokio::select! {
                _ = beat.tick() => fake.send(&PeerMessage::Ping).await,
                () = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }
    })
    .await
    .expect(what);
}

/// Up to where the broker that `fake` connected to has the partner's journal of `principal`.
fn has(fake: &FakePeer, principal: PrincipalId) -> Option<u64> {
    let resumed = fake.resumed.get(&Scope::Principal(principal));
    resumed.map(|(position, _)| *position)
}

/// A scripted peer that homes an org, whose identity authority also signs with a key that the broker
/// does not know at first.
struct Partner {
    ca: PeerCa,
    site: Site,
    key: SigningKey,
    cert: common::peers::PeerCert,
    pin: Peer,
    org: Org,
    unknown: SigningKey,
    signers: Vec<SigningKey>,
}

impl Partner {
    fn new(env: &Env) -> Self {
        let ca = PeerCa::new();
        let mut org = Org::new(false);
        let signers: Vec<_> = (0..2)
            .map(|_| SigningKey::generate(&mut OsRng, KeyClass::IdentityAuthority))
            .collect();
        org.anchor.signers = Some(signer_set(&signers));
        let site = Site::main(env, &ca, "a.peers.test", env.org.id, "a.example");
        let key = FakePeer::key_below(site.id());
        let cert = ca.issue("f.peers.test");
        let pin = Peer {
            key: key.verifying_key(),
            name: "f.peers.test".into(),
            address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
            roots: vec![ca.root()],
            orgs: [org.id].into(),
            kt: peer_kt([org.id]),
            handle_domains: Default::default(),
        };
        Self {
            ca,
            site,
            key,
            cert,
            pin,
            org,
            unknown: SigningKey::generate(&mut OsRng, KeyClass::IdentityAuthority),
            signers,
        }
    }

    /// The unknown key as `root` certifies it.
    fn certified(&self, root: &SigningKey) -> IdentityAuthorityKeyCertificate {
        IdentityAuthorityKeyCertificate::sign(
            self.org.id,
            self.unknown.verifying_key(),
            Timestamp::UNIX_EPOCH,
            FAR,
            root,
        )
        .unwrap()
    }

    /// The org's anchor with the unknown key in it.
    fn complete_anchor(&self) -> TrustAnchor {
        let mut anchor = self.org.anchor.clone();
        anchor.authorities.push(self.certified(&self.org.root));
        anchor
    }

    /// The org rotates its root while the broker runs, and the new one certifies the unknown key.
    async fn rotate(&self, client: &mut Client) {
        let root = SigningKey::generate(&mut OsRng, KeyClass::OrgRoot);
        let mut rotation = SignedOrgRootRotation::sign(
            OrgRootRotation {
                org: self.org.id,
                old_root: self.org.root.verifying_key(),
                new_root: root.verifying_key(),
                generation: 1,
                issued_at: now(),
                agreed_by: signer_set(&self.signers),
                signers: signer_set(&self.signers),
                authorities: vec![self.certified(&root)],
            },
            &self.org.root,
            &root,
        )
        .unwrap();
        for key in &self.signers {
            rotation.add_signer(key).unwrap();
        }
        let statement = OrgRootStatement::Rotation { rotation };
        let taken = client.call(&OrgRootSubmit { statement }).await;
        let _: AuthorityAck = open_or_refusal(&taken).unwrap();
    }

    fn options(&self, env: &Env, anchor: TrustAnchor) -> Start {
        Start {
            trust: Some(vec![env.org.anchor.clone(), anchor]),
            ..Start::default()
        }
    }

    async fn start(&self, env: &Env, anchor: TrustAnchor) -> TestBroker {
        let options = self.options(env, anchor);
        self.site.start(env, vec![self.pin.clone()], options).await
    }

    async fn start_counting(
        &self,
        env: &Env,
    ) -> (
        TestBroker,
        counting::Counting<rtk_store::SqlitePrimaryStore>,
        counting::Counting<rtk_store::SqliteJournalStore>,
    ) {
        let settings = FederationSettings {
            listen: self.site.address(),
            identity: self.site.cert.identity(),
            peers: vec![self.pin.clone()],
        };
        let options = self.options(env, self.org.anchor.clone());
        counting::start_with(env, options, Some(settings)).await
    }

    /// What the partner's journal has of a new person: one of their devices revoked, with a credential
    /// the known key signed, and then the person, with one the unknown key signed.
    fn unproven(&self) -> [Entry; 2] {
        self.signed_by(&self.unknown)
    }

    /// The same, with `key` for the unknown one.
    fn signed_by(&self, key: &SigningKey) -> [Entry; 2] {
        let person = self.org.identity();
        let second = Signed::sign(person.credential.statement.clone(), key).unwrap();
        self.device_and_person(&person.credential, &second)
    }

    /// A revocation of a device of the person with `credential`, and then one of the person, which
    /// comes with `second`.
    fn device_and_person(
        &self,
        credential: &Signed<PrincipalCredential>,
        second: &Signed<PrincipalCredential>,
    ) -> [Entry; 2] {
        let principal = credential.statement.principal_id;
        let device = DeviceId::from_bytes(random16());
        let device = RevocationTarget::Device { principal, device };
        [
            self.entry(1, device, credential),
            self.entry(2, RevocationTarget::Principal(principal), second),
        ]
    }

    /// Another new person, whose credential the known key signed.
    fn proven(&self) -> Entry {
        let person = self.org.identity();
        let target = RevocationTarget::Principal(person.principal);
        self.entry(1, target, &person.credential)
    }

    fn entry(
        &self,
        position: u64,
        target: RevocationTarget,
        credential: &Signed<PrincipalCredential>,
    ) -> Entry {
        let event = AuthorityEvent::Revocation {
            id: RevocationId::from_bytes(random16()),
            target,
            compromised_since: None,
            at: now(),
        };
        Entry {
            principal: credential.statement.principal_id,
            position,
            message: PeerMessage::Authority {
                issuer: None,
                route: Route {
                    message: event.dedup_key().unwrap().0,
                    path: vec![BrokerId::from_key(&self.key.verifying_key())],
                    hops_left: MAX_HOPS,
                },
                credential: Box::new(credential.clone()),
                event: Box::new(event),
            },
        }
    }

    /// Link up and replay `entries`, with a checkpoint behind each batch, as a broker does.
    async fn replay(&self, broker: &TestBroker, entries: &[Entry]) -> FakePeer {
        self.replay_to(&self.site, broker, entries).await
    }

    /// The same with `broker` at `site`.
    async fn replay_to(&self, site: &Site, broker: &TestBroker, entries: &[Entry]) -> FakePeer {
        // The link before this one must not pass for it.
        wait_unpeered(broker, BrokerId::from_key(&self.key.verifying_key())).await;
        let mut fake =
            FakePeer::connect_unsynced(site, &self.ca, &self.cert, self.key.clone()).await;
        for batch in entries.chunks(128) {
            let mut positions = BTreeMap::new();
            for entry in batch {
                fake.send(&entry.message).await;
                let applied = (entry.position, EntryHash([1; 32]));
                positions.insert(Scope::Principal(entry.principal), applied);
            }
            fake.send(&PeerMessage::AuthorityPosition { positions })
                .await;
        }
        fake.send(&PeerMessage::AuthoritySynced).await;
        fake.finish_sync().await.expect("the replay handshake");
        // The broker writes each entry down for good before the next, which takes as long as its disk does.
        for entry in entries {
            if let target @ RevocationTarget::Device { .. } = entry.target() {
                let authority = broker.running.authority();
                let revoked = async || authority.revoked(target.clone()).await.unwrap();
                talk_until(&mut fake, "the replay goes on", revoked).await;
            }
        }
        // It takes the barrier after everything before it.
        let id = fake.id;
        talk_until(&mut fake, "the link is up", async || {
            broker.running.peered(id)
        })
        .await;
        fake
    }
}

/// Wait until the link to `peer` is down, for less time than a broker waits for a silent peer.
async fn wait_unpeered(broker: &TestBroker, peer: BrokerId) {
    tokio::time::timeout(Duration::from_secs(25), async {
        while broker.running.peered(peer) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the link ends");
}

async fn in_force(broker: &TestBroker, principal: PrincipalId) -> bool {
    broker
        .running
        .authority()
        .revoked(RevocationTarget::Principal(principal))
        .await
        .unwrap()
}

/// Wait until what `entry` revokes is.
async fn wait_revoked(broker: &TestBroker, entry: &Entry) {
    let target = entry.target();
    tokio::time::timeout(WAIT, async {
        let authority = broker.running.authority();
        while !authority.revoked(target.clone()).await.unwrap() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the revocation takes effect");
}

async fn wait_in_force(broker: &TestBroker, principal: PrincipalId) {
    tokio::time::timeout(WAIT, async {
        while !in_force(broker, principal).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the revocation takes effect");
}

async fn earlier_root(env: Env) {
    let partner = Partner::new(&env);
    let broker = partner.start(&env, partner.org.anchor.clone()).await;
    let mut entry = partner.proven();
    let PeerMessage::Authority { issuer, .. } = &mut entry.message else {
        unreachable!()
    };
    *issuer = Some(Box::new(partner.org.anchor.authorities[0].clone()));
    let mut client = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    partner.rotate(&mut client).await;
    client.close().await;
    broker.stop().await;
    // Recover the rotation from the journal before the first replay.
    let broker = partner.start(&env, partner.org.anchor.clone()).await;
    let principal = entry.principal;
    let peer = partner.replay(&broker, &[entry]).await;
    wait_in_force(&broker, principal).await;
    drop(peer);
    broker.stop().await;
}

async fn carried_issuer(env: Env) {
    let partner = Partner::new(&env);
    let broker = partner.start(&env, partner.org.anchor.clone()).await;
    let [_, mut valid] = partner.unproven();
    let [_, mut wrong] = partner.unproven();
    let other = SigningKey::generate(&mut OsRng, KeyClass::OrgRoot);
    for (entry, root) in [(&mut valid, &partner.org.root), (&mut wrong, &other)] {
        let PeerMessage::Authority { issuer, .. } = &mut entry.message else {
            unreachable!()
        };
        *issuer = Some(Box::new(partner.certified(root)));
    }
    let (accepted, refused) = (valid.principal, wrong.principal);
    let peer = partner.replay(&broker, &[wrong, valid]).await;
    wait_in_force(&broker, accepted).await;
    assert!(!in_force(&broker, refused).await);
    drop(peer);
    broker.stop().await;
}

/// The broker stops after its checkpoint passed the entry, so the partner never sends it again.
async fn waits_for_the_key(env: Env) {
    let partner = Partner::new(&env);
    let mut entries = Vec::from(partner.unproven());
    entries.push(partner.proven());
    let (unproven, proven) = (entries[0].principal, entries[2].principal);
    let known = partner.org.anchor.clone();

    let broker = partner.start(&env, known.clone()).await;
    let fake = partner.replay(&broker, &entries).await;
    wait_in_force(&broker, proven).await;
    assert!(!in_force(&broker, unproven).await, "nothing proves it");
    drop(fake);
    broker.stop().await;

    // Started again without the key: it still waits, and the partner has nothing to send.
    let broker = partner.start(&env, known).await;
    let fake = partner.replay(&broker, &[]).await;
    assert_eq!(has(&fake, unproven), Some(2), "the checkpoint is behind it");
    assert_eq!(has(&fake, proven), Some(1));
    assert!(!in_force(&broker, unproven).await, "nothing proves it");
    drop(fake);
    broker.stop().await;

    // The operator pinned the key. The partner does not even connect.
    let broker = partner.start(&env, partner.complete_anchor()).await;
    wait_in_force(&broker, unproven).await;
    broker.stop().await;
}

/// One more than are kept. It is neither in force nor forgotten, what is behind it applies, and the
/// partner is asked for it until there is room. The key arrives while the broker runs.
async fn past_the_bound(env: Env) {
    let partner = Partner::new(&env);
    let mut entries: Vec<_> = (0..=KEPT).flat_map(|_| partner.unproven()).collect();
    entries.push(partner.proven());
    let (kept, rest) = entries.split_at(2 * KEPT);
    let (first, over, proven) = (kept[0].principal, rest[0].principal, rest[2].principal);

    let broker = partner.start(&env, partner.org.anchor.clone()).await;
    let fake = partner.replay(&broker, &entries).await;
    wait_in_force(&broker, proven).await;
    drop(fake);

    // No checkpoint passed the one that found no room, so the partner sends it again.
    let fake = partner.replay(&broker, rest).await;
    assert_eq!(has(&fake, first), Some(2));
    assert_eq!(has(&fake, over), None);
    for entry in &entries[..=2 * KEPT] {
        assert!(
            !in_force(&broker, entry.principal).await,
            "nothing proves it"
        );
    }

    // Everything kept takes effect, and the link starts over for the one that was turned away.
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    partner.rotate(&mut alice).await;
    for entry in kept {
        wait_in_force(&broker, entry.principal).await;
    }
    wait_unpeered(&broker, fake.id).await;
    drop(fake);
    // Its first entry is in force from before, though the new root certifies the key no more that
    // proved it.
    let fake = partner.replay(&broker, &rest[..2]).await;
    assert_eq!(has(&fake, over), None);
    wait_in_force(&broker, over).await;
    drop(fake);
    let fake = partner.replay(&broker, &[]).await;
    assert_eq!(has(&fake, over), Some(2), "it is settled");
    drop(fake);
    alice.close().await;
    broker.stop().await;
}

/// As many as are kept wait for a key that never comes, so nothing makes room. The key of one that was
/// turned away comes, while the link stands: the partner is asked again, once.
async fn fetched_by_its_key(env: Env) {
    let partner = Partner::new(&env);
    let lost = SigningKey::generate(&mut OsRng, KeyClass::IdentityAuthority);
    let mut entries: Vec<_> = (0..KEPT).flat_map(|_| partner.signed_by(&lost)).collect();
    entries.extend(partner.unproven());
    entries.extend(partner.signed_by(&lost));
    let rest = &entries[2 * KEPT..];
    let (kept, provable, over) = (entries[0].principal, rest[0].principal, rest[2].principal);

    let broker = partner.start(&env, partner.org.anchor.clone()).await;
    let fake = partner.replay(&broker, &entries).await;
    assert!(!in_force(&broker, provable).await, "nothing proves it");
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    partner.rotate(&mut alice).await;
    alice.close().await;
    wait_unpeered(&broker, fake.id).await;
    drop(fake);

    let mut fake = partner.replay(&broker, rest).await;
    assert_eq!(has(&fake, provable), None);
    wait_in_force(&broker, provable).await;
    // The other one is turned away once more, and that alone asks for nothing: not at once, and not
    // when the keys are compared again.
    for _ in 0..12 {
        fake.send(&PeerMessage::Ping).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(broker.running.peered(fake.id), "the keys are the same");
    }
    for principal in [kept, over] {
        assert!(!in_force(&broker, principal).await, "nothing proves it");
    }
    drop(fake);
    broker.stop().await;
}

/// A partner of a deployment with two nodes, and the second of them. The partner dials both.
async fn beside(env: &Env) -> (Partner, Site) {
    let mut partner = Partner::new(env);
    let mut second = Site::other(env, &partner.ca, "b.peers.test", env.org.id, "a.example").await;
    second.stores = Stores {
        state: second.stores.state,
        ..Stores::main(env)
    };
    partner.key = FakePeer::key_below(partner.site.id().min(second.id()));
    partner.pin.key = partner.key.verifying_key();
    (partner, second)
}

/// Start both nodes of [`beside`], which share their leases as well, the second with its stores counted.
async fn nodes(
    env: &Env,
    partner: &Partner,
    second: &Site,
) -> (
    TestBroker,
    TestBroker,
    counting::Counting<rtk_store_pg::PostgresPrimaryStore>,
    counting::Counting<rtk_store_pg::PostgresJournalStore>,
) {
    let options = Start {
        node: true,
        ..partner.options(env, partner.org.anchor.clone())
    };
    let peers = vec![partner.pin.clone()];
    let first = partner
        .site
        .start(env, peers.clone(), options.clone())
        .await;
    let (other, primary, journal) = counting::start_site(env, second, peers, options).await;
    (first, other, primary, journal)
}

/// The key under which a deployment keeps what `label` and `id` name.
fn place(label: &str, id: &[u8]) -> DedupKey {
    let mut input = Vec::new();
    rtk_codec::write_bytes(&mut input, label.as_bytes());
    rtk_codec::write_bytes(&mut input, id);
    DedupKey(rtk_crypto::sha256(&input))
}

/// Wait until a store tells `point`, which it does where `what` is.
async fn reached(point: tokio::sync::oneshot::Receiver<()>, what: &str) {
    let told = tokio::time::timeout(WAIT, point).await;
    told.expect(what).expect(what);
}

/// Wait until something is stored at `place` in the deployment, or nothing any more.
async fn wait_kept(primary: &impl JournalApplier, place: DedupKey, kept: bool) {
    tokio::time::timeout(WAIT, async {
        while primary
            .state(JournalKind::Authority, Scope::Deployment, place)
            .await
            .unwrap()
            .is_some()
            != kept
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the store changes");
}

/// Whether the node at `site` has the lease of `principal`.
async fn has_lease(env: &Env, site: &Site, principal: PrincipalId) -> bool {
    let pg = env.pg.as_ref().unwrap();
    let leases = pg.cluster.connect(&pg.leases).await;
    let scope = rtk_codec::to_vec(&Scope::Principal(principal)).unwrap();
    let holder = "SELECT holder FROM broker_leases WHERE scope = $1";
    let row = leases.query_one(holder, &[&scope]).await.unwrap();
    row.get::<_, Vec<u8>>(0) == site.id().as_bytes()
}

/// PRD §18.6, §7.11: a peer that broadcasts the end of a secret ends nothing by it, because only the
/// sequencer of the secret's space can say so. Its link stands, and a revocation right behind it on the
/// same link takes effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_behind_a_broadcast_secret_end_takes_effect_on_the_same_link() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let broker = partner.start(&env, partner.org.anchor.clone()).await;
    let mut fake = partner.replay(&broker, &[]).await;
    let person = partner.org.identity();
    let (space, handle) = (
        rtk_types::SpaceId::from_bytes(random16()),
        rtk_types::SecretHandleId::from_bytes(random16()),
    );
    let ends = [
        RevocationTarget::Secret { space, handle },
        RevocationTarget::SecretThrough {
            space,
            handle,
            through: rtk_types::Generation(1),
        },
    ];
    for (position, end) in (1..).zip(&ends) {
        let end = partner.entry(position, end.clone(), &person.credential);
        fake.send(&end.message).await;
    }
    let behind = partner.proven();
    fake.send(&behind.message).await;
    wait_revoked(&broker, &behind).await;
    assert!(broker.running.peered(fake.id), "the link was not reset");
    for end in ends {
        assert!(!broker.running.authority().revoked(end).await.unwrap());
    }
    drop(fake);
    broker.stop().await;
}

/// The key comes to the node with the lease while the other, which judged the revocation without it,
/// has not written it down yet. Nothing changes after that, and it takes effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_kept_after_the_key_came_is_judged_by_the_node_with_the_lease() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let (first, other, primary, _) = nodes(&env, &partner, &second).await;
    let [device, person] = partner.unproven();
    let mut to_first = partner.replay(&first, &[]).await;
    to_first.send(&device.message).await;
    wait_revoked(&first, &device).await;

    let mut fake = partner.replay_to(&second, &other, &[]).await;
    let (about_to_keep, keep) = primary.hold_next_apply(Scope::Deployment);
    fake.send(&person.message).await;
    reached(about_to_keep, "it is judged and about to be kept").await;
    let mut alice = Client::connect(first.addr, &env.ca, &env.org.identity()).await;
    partner.rotate(&mut alice).await;
    alice.close().await;
    // The first node looks at once and finds nothing.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!in_force(&first, person.principal).await);
    keep.send(()).unwrap();
    wait_in_force(&first, person.principal).await;
    assert!(first.running.peered(to_first.id));
    assert!(other.running.peered(fake.id), "on the link it came over");
    drop((to_first, fake));
    first.stop().await;
    other.stop().await;
}

/// A proven revocation comes to the node without the lease. The other applies it, and neither that nor
/// a repeat ends the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_at_the_node_without_the_lease_takes_effect() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let (first, other, primary, journal) = nodes(&env, &partner, &second).await;
    let known = partner.org.identity().credential;
    let [device, person] = partner.device_and_person(&known, &known);
    let mut to_first = partner.replay(&first, &[]).await;
    to_first.send(&device.message).await;
    wait_revoked(&first, &device).await;

    let mut fake = partner.replay_to(&second, &other, &[]).await;
    fake.send(&person.message).await;
    wait_in_force(&other, person.principal).await;
    let list = place("proven-revocations", &[]);
    wait_kept(&primary, list, false).await;
    let scope = Scope::Principal(person.principal);
    journal.take_lookups();
    journal.take_reads();
    fake.send(&person.message).await;
    let behind = partner.proven();
    fake.send(&behind.message).await;
    wait_in_force(&other, behind.principal).await;
    assert!(journal.take_lookups().contains(&scope));
    assert!(
        !journal.take_reads().contains(&(scope, 1)),
        "repeat scanned from genesis"
    );
    assert_eq!(env.journal_head(Db::Authority, scope).await.position, 2);
    assert!(
        primary
            .state(JournalKind::Authority, Scope::Deployment, list)
            .await
            .unwrap()
            .is_none()
    );
    assert!(other.running.peered(fake.id), "on the link it came over");
    drop((to_first, fake));
    first.stop().await;
    other.stop().await;
}

/// The node with the lease stops when the other one has put a proven revocation into the list and before
/// it has read that. The other takes the lease over and applies it, without hearing of it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proven_revocation_outlasts_the_node_with_the_lease() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let options = Start {
        node: true,
        ..partner.options(&env, partner.org.anchor.clone())
    };
    let peers = vec![partner.pin.clone()];
    let (first, reads, _) =
        counting::start_site(&env, &partner.site, peers.clone(), options.clone()).await;
    let (other, writes, _) = counting::start_site(&env, &second, peers, options).await;
    let known = partner.org.identity().credential;
    let [device, person] = partner.device_and_person(&known, &known);
    let mut to_first = partner.replay(&first, &[]).await;
    to_first.send(&device.message).await;
    wait_revoked(&first, &device).await;
    assert!(has_lease(&env, &partner.site, person.principal).await);

    let list = place("proven-revocations", &[]);
    let (about_to_read, read) = reads.hold_next_state(Scope::Deployment, list);
    reached(about_to_read, "it looks at the list").await;
    let mut fake = partner.replay_to(&second, &other, &[]).await;
    fake.send(&person.message).await;
    wait_kept(&writes, list, true).await;
    assert!(!in_force(&other, person.principal).await);
    drop(to_first);
    // The first poll of the stop comes first, so what is read after it is not applied any more.
    tokio::join!(first.stop(), async { read.send(()).unwrap() });
    wait_in_force(&other, person.principal).await;
    assert!(has_lease(&env, &second, person.principal).await);
    let pg = env.pg.as_ref().unwrap();
    let journal = pg.cluster.connect(&pg.authority).await;
    let scope = rtk_codec::to_vec(&Scope::Principal(person.principal)).unwrap();
    let generations = "SELECT generation FROM journal_entries WHERE scope = $1 ORDER BY position";
    let rows = journal.query(generations, &[&scope]).await.unwrap();
    let rows: Vec<i64> = rows.iter().map(|row| row.get(0)).collect();
    assert!(matches!(rows[..], [device, person] if device < person));
    assert!(other.running.peered(fake.id), "on the link it came over");
    drop(fake);
    other.stop().await;
}

/// The node with the lease has no peers at all: it trusts the partner's organization, and took what
/// that says of the person. A proven revocation that comes to the other node is in force there too,
/// while both run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_reaches_a_node_without_peers_that_has_the_lease() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let options = Start {
        node: true,
        ..partner.options(&env, partner.org.anchor.clone())
    };
    let (alone, peered) = (&partner.site, &second);
    let first = env
        .start_with(&alone.stores, alone.seed, options.clone(), None)
        .await;
    let other = peered.start(&env, vec![partner.pin.clone()], options).await;

    let person = partner.proven();
    let mut alice = Client::connect(first.addr, &env.ca, &env.org.identity()).await;
    let status = partner.org.principal_status(person.principal, 1, false);
    let taken = alice.call(&status).await;
    let _: AuthorityAck = open_or_refusal(&taken).unwrap();
    alice.close().await;
    assert!(has_lease(&env, alone, person.principal).await);

    let mut fake = partner.replay_to(peered, &other, &[]).await;
    fake.send(&person.message).await;
    wait_in_force(&first, person.principal).await;
    assert!(
        has_lease(&env, alone, person.principal).await,
        "the other node could not apply it"
    );
    assert!(other.running.peered(fake.id), "on the link it came over");
    drop(fake);
    first.stop().await;
    other.stop().await;
}

/// One node keeps a revocation and holds the lease of the person. The other takes the key in, and
/// may not apply it. The first does, with the link it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_taken_by_another_node_proves_what_this_one_keeps() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let (first, other, ..) = nodes(&env, &partner, &second).await;

    // The device's revocation is in force, which gives the first node the lease.
    let entries = partner.unproven();
    let unproven = entries[0].principal;
    let mut fake = partner.replay(&first, &entries).await;
    wait_revoked(&first, &entries[0]).await;
    assert!(!in_force(&first, unproven).await, "nothing proves it");
    assert!(has_lease(&env, &partner.site, unproven).await);

    let mut alice = Client::connect(other.addr, &env.ca, &env.org.identity()).await;
    partner.rotate(&mut alice).await;
    alice.close().await;
    wait_in_force(&first, unproven).await;
    assert!(
        has_lease(&env, &partner.site, unproven).await,
        "the other node could not apply it"
    );
    fake.send(&PeerMessage::Ping).await;
    assert!(first.running.peered(fake.id), "on the link it came over");
    drop(fake);
    first.stop().await;
    other.stop().await;
}

/// While the keys stay the same, what is kept is judged with every link and not in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_kept_is_not_judged_over_and_over() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let settings = FederationSettings {
        listen: partner.site.address(),
        identity: partner.site.cert.identity(),
        peers: vec![partner.pin.clone()],
    };
    let options = partner.options(&env, partner.org.anchor.clone());
    let (broker, _, authority) = counting::start_with(&env, options, Some(settings)).await;
    let entries = partner.unproven();
    drop(partner.replay(&broker, &entries).await);

    // Give the first periodic look time to judge the changed set. Neither an unchanged
    // link nor a reconnect should make us search again with the same keys.
    let judged = Scope::Principal(entries[0].principal);
    tokio::time::sleep(Duration::from_secs(12)).await;
    authority.take_lookups();
    let mut fake = partner.replay(&broker, &[]).await;
    // Longer than the time between two looks at the keys.
    for _ in 0..12 {
        fake.send(&PeerMessage::Ping).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(broker.running.peered(fake.id));
    assert!(!authority.take_lookups().contains(&judged));
    drop(fake);
    broker.stop().await;
}

/// The key that proves a revocation is replaced after one node verified it and before that node finds
/// that the other has the lease. The proof counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_outlasts_its_key() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let (first, other, _, journal) = nodes(&env, &partner, &second).await;
    let known = partner.org.identity().credential;
    let [device, person] = partner.device_and_person(&known, &known);
    let mut to_first = partner.replay(&first, &[]).await;
    to_first.send(&device.message).await;
    wait_revoked(&first, &device).await;

    let mut fake = partner.replay_to(&second, &other, &[]).await;
    // The first read of the person's journal by this node is the one for the lease.
    let (verified, go_on) = journal.hold_head(Scope::Principal(person.principal));
    fake.send(&person.message).await;
    reached(verified, "it is verified and about to be applied").await;
    let mut alice = Client::connect(first.addr, &env.ca, &env.org.identity()).await;
    partner.rotate(&mut alice).await;
    alice.close().await;
    go_on.send(()).unwrap();
    wait_in_force(&first, person.principal).await;
    assert!(other.running.peered(fake.id), "on the link it came over");
    drop((to_first, fake));
    first.stop().await;
    other.stop().await;
}

/// Two servers speak for the partner's organization. The node with the lease does not know the one that
/// sends the revocation to the other node, which passes it on to its own peers all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proven_revocation_reaches_a_node_that_does_not_know_its_peer() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let key = FakePeer::key_below(partner.site.id().min(second.id()));
    let cert = partner.ca.issue("q.peers.test");
    let pin = Peer {
        key: key.verifying_key(),
        name: "q.peers.test".into(),
        ..partner.pin.clone()
    };
    let q = Org::new(false);
    let options = Start {
        node: true,
        trust: Some(vec![
            env.org.anchor.clone(),
            partner.org.anchor.clone(),
            q.anchor.clone(),
        ]),
        ..Start::default()
    };
    // The first node trusts this key for the sender's org. On the other node the
    // downstream connection speaks for a different organization.
    let peers = vec![
        partner.pin.clone(),
        Peer {
            orgs: [q.id].into(),
            kt: peer_kt([q.id]),
            ..pin.clone()
        },
    ];
    let (first, reads, _) =
        counting::start_site(&env, &partner.site, vec![pin], options.clone()).await;
    let (other, writes, _) = counting::start_site(&env, &second, peers, options).await;

    let known = partner.org.identity().credential;
    let [mut device, person] = partner.device_and_person(&known, &known);
    let mut to_first =
        FakePeer::connect(&partner.site, &partner.ca, &cert, key.clone(), None).await;
    wait_peered(&first, to_first.id).await;
    if let PeerMessage::Authority { route, .. } = &mut device.message {
        route.path = vec![to_first.id];
    }
    to_first.send(&device.message).await;
    wait_revoked(&first, &device).await;

    let list = place("proven-revocations", &[]);
    let (paused, resume) = reads.hold_next_state(Scope::Deployment, list);
    reached(paused, "owner before handoff").await;
    let mut neighbor = FakePeer::connect(&second, &partner.ca, &cert, key, None).await;
    wait_peered(&other, neighbor.id).await;
    let mut fake = partner.replay_to(&second, &other, &[]).await;
    fake.send(&person.message).await;
    wait_kept(&writes, list, true).await;
    assert!(!received(&mut neighbor, person.target(), Duration::from_secs(2)).await);
    assert!(!in_force(&other, person.principal).await);
    resume.send(()).unwrap();
    wait_in_force(&first, person.principal).await;
    assert!(other.running.peered(fake.id), "on the link it came over");
    assert!(received(&mut neighbor, person.target(), WAIT).await);
    drop((to_first, neighbor, fake));
    first.stop().await;
    other.stop().await;
}

/// The store holds as many unprovable revocations as it takes. A proven one comes only to the node that
/// may not apply it, and finds its way all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proven_revocation_needs_no_room_among_the_unproven() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let (first, other, ..) = nodes(&env, &partner, &second).await;
    let known = partner.org.identity().credential;
    let [device, person] = partner.device_and_person(&known, &known);
    let mut entries: Vec<_> = (0..KEPT).flat_map(|_| partner.unproven()).collect();
    let full = entries[0].principal;
    entries.push(device);
    let to_first = partner.replay(&first, &entries).await;
    wait_revoked(&first, &entries[2 * KEPT]).await;

    let mut fake = partner.replay_to(&second, &other, &[]).await;
    fake.send(&person.message).await;
    wait_in_force(&other, person.principal).await;
    assert!(!in_force(&other, full).await, "nothing proves it");
    assert!(other.running.peered(fake.id), "on the link it came over");
    drop((to_first, fake));
    first.stop().await;
    other.stop().await;
}

/// Nothing changes for minutes. What is kept is judged again all the same, and what was turned away is
/// asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_waits_is_looked_at_again_without_a_change() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let settings = FederationSettings {
        listen: partner.site.address(),
        identity: partner.site.cert.identity(),
        peers: vec![partner.pin.clone()],
    };
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let options = Start {
        clock: Some(clock.clone()),
        ..partner.options(&env, partner.org.anchor.clone())
    };
    let (broker, _, authority) = counting::start_with(&env, options, Some(settings)).await;
    let entries: Vec<_> = (0..=KEPT).flat_map(|_| partner.unproven()).collect();
    let mut fake = FakePeer::connect_unsynced(
        &partner.site,
        &partner.ca,
        &partner.cert,
        partner.key.clone(),
    )
    .await;
    for entry in &entries {
        fake.send(&entry.message).await;
    }
    // A committed marker puts us strictly past the first overflow, still in replay.
    let marker = partner.proven();
    fake.send(&marker.message).await;
    talk_until(&mut fake, "past overflow", async || {
        in_force(&broker, marker.principal).await
    })
    .await;
    let judged = Scope::Principal(entries[0].principal);
    authority.take_lookups();
    clock.advance(rtk_types::DurationMs::from_mins(5));
    talk_until(&mut fake, "judged during replay", async || {
        authority.take_lookups().contains(&judged)
    })
    .await;
    let tail = partner.proven();
    fake.send(&tail.message).await;
    talk_until(&mut fake, "the same replay reached its tail", async || {
        in_force(&broker, tail.principal).await
    })
    .await;
    fake.send(&PeerMessage::AuthoritySynced).await;
    fake.finish_sync().await.expect("the replay handshake");
    wait_peered(&broker, fake.id).await;
    wait_unpeered(&broker, fake.id).await;
    drop(fake);
    let retry = partner.replay(&broker, &entries[2 * KEPT..]).await;
    assert_eq!(has(&retry, entries[2 * KEPT].principal), None);
    drop(retry);
    broker.stop().await;
}

/// Two nodes of one deployment each take an entry when there is room for one, and both have come as
/// far as the transaction before either writes. One is kept. The other is asked for again, also when
/// the key comes in at the node that did not turn it away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_do_not_both_fill_the_last_place() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let (first, other, ..) = nodes(&env, &partner, &second).await;
    let nodes = [(&partner.site, first), (&second, other)];
    let entries: Vec<_> = (1..KEPT).flat_map(|_| partner.unproven()).collect();
    drop(partner.replay(&nodes[0].1, &entries).await);

    let last = [partner.unproven(), partner.unproven()];
    let mut links = Vec::new();
    for ((site, broker), [device, person]) in nodes.iter().zip(&last) {
        let mut fake = partner.replay_to(site, broker, &[]).await;
        fake.send(&device.message).await;
        wait_revoked(broker, device).await;
        links.push((fake, person));
    }
    let pg = env.pg.as_ref().unwrap();
    let mut blocker = pg.cluster.connect(&pg.primary).await;
    let observer = pg.cluster.connect(&pg.primary).await;
    let tx = blocker.transaction().await.unwrap();
    tx.query(
        "SELECT * FROM journal_progress WHERE scope = $1 FOR UPDATE",
        &[&rtk_codec::to_vec(&Scope::Deployment).unwrap()],
    )
    .await
    .unwrap();
    for (fake, person) in &mut links {
        fake.send(&person.message).await;
    }
    tokio::time::timeout(WAIT, async {
        let blocked = "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                       AND wait_event_type = 'Lock' AND query LIKE '%journal_progress%'";
        while observer
            .query_one(blocked, &[])
            .await
            .unwrap()
            .get::<_, i64>(0)
            < 2
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("both nodes are about to write");
    tx.commit().await.unwrap();

    let mut turned_away = Vec::new();
    for ((mut fake, person), (site, broker)) in links.into_iter().zip(&nodes) {
        let positions = [(Scope::Principal(person.principal), (2, EntryHash([1; 32])))];
        fake.send(&PeerMessage::AuthorityPosition {
            positions: positions.into(),
        })
        .await;
        // The broker takes this one after the checkpoint.
        let behind = partner.proven();
        fake.send(&behind.message).await;
        wait_in_force(broker, behind.principal).await;
        drop(fake);
        let fake = partner.replay_to(site, broker, &[]).await;
        turned_away.push(has(&fake, person.principal).is_none());
    }
    assert_ne!(turned_away[0], turned_away[1], "one place was left");

    let away = usize::from(turned_away[1]);
    let ((site, broker), (_, other)) = (&nodes[away], &nodes[1 - away]);
    let fake = partner.replay_to(site, broker, &last[away]).await;
    let mut alice = Client::connect(other.addr, &env.ca, &env.org.identity()).await;
    partner.rotate(&mut alice).await;
    alice.close().await;
    wait_unpeered(broker, fake.id).await;
    drop(fake);
    let fake = partner.replay_to(site, broker, &last[away]).await;
    wait_in_force(broker, last[away][0].principal).await;
    drop(fake);
    for (_, broker) in nodes {
        broker.stop().await;
    }
}

/// The store fails when a proven revocation is applied, and the partner does not send it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proven_revocation_outlasts_a_failure_of_the_store() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let settings = FederationSettings {
        listen: partner.site.address(),
        identity: partner.site.cert.identity(),
        peers: vec![partner.pin.clone()],
    };
    let options = partner.options(&env, partner.org.anchor.clone());
    let (broker, primary, _) = counting::start_with(&env, options, Some(settings)).await;
    let known = partner.org.identity().credential;
    let [_, person] = partner.device_and_person(&known, &known);
    let mut fake = partner.replay(&broker, &[]).await;
    let failed = primary.fail_next_apply(Scope::Principal(person.principal));
    fake.send(&person.message).await;
    reached(failed, "applying it failed").await;
    wait_unpeered(&broker, fake.id).await;
    drop(fake);
    wait_in_force(&broker, person.principal).await;
    wait_kept(&primary, place("proven-revocations", &[]), false).await;
    broker.stop().await;
}

/// The store fails at each of the two writes about a kept entry: when it is put aside, which ends the
/// link before any checkpoint, and when it is forgotten, after it took effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_between_two_writes_loses_no_unproven_revocation() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let settings = FederationSettings {
        listen: partner.site.address(),
        identity: partner.site.cert.identity(),
        peers: vec![partner.pin.clone()],
    };
    let options = partner.options(&env, partner.org.anchor.clone());
    let entries = partner.unproven();
    let unproven = entries[0].principal;
    let scope = Scope::Principal(unproven);

    let (broker, primary, _) = counting::start_with(&env, options, Some(settings)).await;
    let mut fake = FakePeer::connect(
        &partner.site,
        &partner.ca,
        &partner.cert,
        partner.key.clone(),
        None,
    )
    .await;
    wait_peered(&broker, fake.id).await;
    let failed = primary.fail_next_apply(Scope::Deployment);
    fake.send(&entries[1].message).await;
    let behind = (entries[1].position, EntryHash([1; 32]));
    let positions = [(scope, behind)].into();
    fake.send(&PeerMessage::AuthorityPosition { positions })
        .await;
    reached(failed, "putting it aside failed").await;
    wait_unpeered(&broker, fake.id).await;
    drop(fake);
    let fake = partner.replay(&broker, &entries).await;
    assert_eq!(has(&fake, unproven), None, "it is asked for again");
    drop(fake);

    // Registering the organization's scope is a write of the deployment too, and comes before. It is
    // judged again after the failure, and is in force already.
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let failed = primary.fail_apply_after(scope, Scope::Deployment);
    partner.rotate(&mut alice).await;
    alice.close().await;
    reached(failed, "forgetting it failed").await;
    assert!(in_force(&broker, unproven).await, "applied before that");
    let kept = place(
        "unproven-revocations",
        BrokerId::from_key(&partner.key.verifying_key()).as_bytes(),
    );
    wait_kept(&primary, kept, false).await;
    broker.stop().await;
    let entries_of_scope = "SELECT count(*) FROM journal_entries WHERE scope = $1";
    let encoded = [SqlParam::Bytes(rtk_codec::to_vec(&scope).unwrap())];
    assert_eq!(
        env.query_count(Db::Authority, entries_of_scope, &encoded)
            .await,
        2,
        "the device, and the person once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_joining_during_handoff_gets_the_committed_revocation() {
    let env = Env::new(Backend::Postgres).await.expect("PostgreSQL");
    let (partner, second) = beside(&env).await;
    let key = FakePeer::key_below(second.id());
    let cert = partner.ca.issue("q.peers.test");
    let q = Org::new(false);
    let neighbor_pin = Peer {
        key: key.verifying_key(),
        name: "q.peers.test".into(),
        orgs: [q.id].into(),
        kt: peer_kt([q.id]),
        ..partner.pin.clone()
    };
    let options = Start {
        node: true,
        trust: Some(vec![
            env.org.anchor.clone(),
            partner.org.anchor.clone(),
            q.anchor.clone(),
        ]),
        ..Start::default()
    };
    let (owner, reads, _) = counting::start_site(
        &env,
        &partner.site,
        vec![partner.pin.clone()],
        options.clone(),
    )
    .await;
    let (other, writes, _) = counting::start_site(
        &env,
        &second,
        vec![partner.pin.clone(), neighbor_pin],
        options,
    )
    .await;
    let known = partner.org.identity().credential;
    let [device, person] = partner.device_and_person(&known, &known);
    let mut first = partner.replay(&owner, &[]).await;
    first.send(&device.message).await;
    wait_revoked(&owner, &device).await;
    assert!(has_lease(&env, &partner.site, person.principal).await);

    let list = place("proven-revocations", &[]);
    let (paused, resume) = reads.hold_next_state(Scope::Deployment, list);
    reached(paused, "owner about to read pending work").await;
    let mut sender = partner.replay_to(&second, &other, &[]).await;
    sender.send(&person.message).await;
    wait_kept(&writes, list, true).await;
    let mut neighbor = FakePeer::connect(&second, &partner.ca, &cert, key, None).await;
    wait_peered(&other, neighbor.id).await;
    assert!(!in_force(&owner, person.principal).await);
    resume.send(()).unwrap();
    wait_in_force(&owner, person.principal).await;
    wait_kept(&writes, list, false).await;
    assert!(received(&mut neighbor, person.target(), Duration::from_secs(18)).await);
    drop((first, sender, neighbor));
    owner.stop().await;
    other.stop().await;
}

async fn received(peer: &mut FakePeer, target: RevocationTarget, wait: Duration) -> bool {
    tokio::time::timeout(wait, async {
        while let Some(message) = peer.recv(wait).await {
            if let PeerMessage::Authority { event, .. } = message
                && matches!(*event, AuthorityEvent::Revocation { target: got, .. } if got == target)
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_revocation_reaches_an_idle_device_and_a_live_peer_at_another_node() {
    local_revocation(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_journaled_removal_outlasts_its_writer() {
    local_revocation(true).await;
}

/// Graceful shutdown drains tracked appends. Kill the writer's runtime instead,
/// while its durable append is still held before primary application.
fn isolated_writer<T>(start: impl Future<Output = T>) -> (T, impl FnOnce()) {
    tokio::task::block_in_place(|| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let writer = runtime.block_on(start);
        (writer, move || {
            tokio::task::block_in_place(|| drop(runtime))
        })
    })
}

async fn local_revocation(stop: bool) {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let options = Start {
        node: true,
        ..partner.options(&env, partner.org.anchor.clone())
    };
    let ((owner, _, journal), crash) = isolated_writer(counting::start_site(
        &env,
        &partner.site,
        vec![partner.pin.clone()],
        options.clone(),
    ));
    let other = second.start(&env, vec![partner.pin.clone()], options).await;
    let local = env.org.identity();
    let spare = env.org.device_of(local.principal);
    let mut client = Client::connect(owner.addr, &env.ca, &local).await;
    let mut idle = Client::connect(other.addr, &env.ca, &spare).await;
    let target = RevocationTarget::Device {
        principal: local.principal,
        device: spare.device,
    };
    let revoke = rtk_broker::wire::RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: target.clone(),
        compromised_since: None,
        requested_at: now(),
    };
    let scope = Scope::Principal(local.principal);
    let before = env.journal_head(Db::Authority, scope).await.position;
    let (appended, apply) = journal.hold_after_append(scope);
    if stop {
        {
            let call = client.call(&revoke);
            tokio::pin!(call);
            tokio::select! {
                _ = &mut call => panic!("answered before apply"),
                () = reached(appended, "journaled") => {}
            }
        }
        crash();
        // One 10 s lease plus polling and scheduling margin. Include the
        // handshake. No retry, restart or new write.
        let (told, ended) = tokio::time::timeout(Duration::from_secs(18), async {
            assert_eq!(
                env.journal_head(Db::Authority, scope).await.position,
                before + 1
            );
            tokio::join!(
                async {
                    let mut peer = partner.replay_to(&second, &other, &[]).await;
                    received(&mut peer, target, WAIT).await
                },
                idle.ended(WAIT)
            )
        })
        .await
        .expect("the partner and idle device both learn within 18 seconds");
        assert!(
            told,
            "survivor did not tell the partner, session ended with {ended:?}"
        );
        assert_eq!(ended, Some(Some(rtk_types::Outcome::PolicyDenied)));
        assert_eq!(
            Client::establish(other.addr, &env.ca, &spare, Binding::Exporter)
                .await
                .err(),
            Some(rtk_types::Outcome::PolicyDenied)
        );
        other.stop().await;
        return;
    }
    let (response, mut neighbor) = tokio::join!(client.call(&revoke), async {
        reached(appended, "the independent journal committed").await;
        let mut peer = partner.replay_to(&second, &other, &[]).await;
        let (early, ended) = tokio::join!(
            received(&mut peer, target.clone(), Duration::from_secs(2)),
            idle.ended(Duration::from_secs(2)),
        );
        assert!(!early, "replay or live delivery overtook apply");
        assert_eq!(ended, None);
        apply.send(()).unwrap();
        peer
    });
    open_or_refusal::<AuthorityAck>(&response).unwrap();
    let ordinary = Duration::from_secs(5);
    let (told, ended) = tokio::join!(
        received(&mut neighbor, target, ordinary),
        idle.ended(ordinary)
    );
    assert!(told);
    assert_eq!(ended, Some(Some(rtk_types::Outcome::PolicyDenied)));
    client.close().await;
    drop((neighbor, idle));
    owner.stop().await;
    crash();
    other.stop().await;
}

/// The owner cannot drain requests. The 257th proof waits at the receiver,
/// with a checkpoint and an unrelated marker behind it on the same link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_handoff_backpressures_the_peer_without_losing_the_tail() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let options = Start {
        node: true,
        ..partner.options(&env, partner.org.anchor.clone())
    };
    let (owner, reads, _) = counting::start_site(
        &env,
        &partner.site,
        vec![partner.pin.clone()],
        options.clone(),
    )
    .await;
    let (other, writes, journal) =
        counting::start_site(&env, &second, vec![partner.pin.clone()], options).await;
    let known = partner.org.identity().credential;
    let scope = Scope::Principal(known.statement.principal_id);
    let device = || partner.device_and_person(&known, &known)[0].message.clone();
    let [first, _] = partner.device_and_person(&known, &known);
    let mut to_owner = partner.replay(&owner, &[]).await;
    to_owner.send(&first.message).await;
    wait_revoked(&owner, &first).await;
    let index = place("proven-revocations", &[]);
    let (paused, resume) = reads.hold_next_state(Scope::Deployment, index);
    reached(paused, "owner paused").await;
    let mut sender = partner.replay_to(&second, &other, &[]).await;
    journal.take_lookups();
    for _ in 0..257 {
        sender.send(&device()).await;
    }
    let tail = partner.proven();
    sender
        .send(&PeerMessage::AuthorityPosition {
            positions: [(scope, (258, EntryHash([2; 32])))].into(),
        })
        .await;
    sender.send(&tail.message).await;
    let mut attempts = 0;
    tokio::time::timeout(WAIT, async {
        while attempts < 257 {
            attempts += journal
                .take_lookups()
                .iter()
                .filter(|&&seen| seen == scope)
                .count();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("all proofs reached the fenced writer");
    let bytes = writes
        .state(JournalKind::Authority, Scope::Deployment, index)
        .await
        .unwrap()
        .unwrap();
    let pending: BTreeMap<DedupKey, (Scope, BrokerId, u64)> =
        rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(pending.len(), 256);
    for key in pending.keys().take(2) {
        assert!(
            writes
                .state(JournalKind::Authority, Scope::Deployment, *key)
                .await
                .unwrap()
                .is_some()
        );
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(attempts, 257);
    assert!(
        !journal.take_lookups().contains(&scope),
        "non-owner retried queued requests"
    );
    assert!(!in_force(&other, tail.principal).await);
    resume.send(()).unwrap();
    wait_in_force(&other, tail.principal).await;
    wait_kept(&writes, index, false).await;
    assert_eq!(env.journal_head(Db::Authority, scope).await.position, 258);
    assert!(other.running.peered(sender.id));
    drop((to_owner, sender));
    owner.stop().await;
    other.stop().await;
}

/// At 128 entries the RCE count grows by a byte. Size the last credential
/// from the observed length of one stored entry, without decoding broker state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_byte_limit_includes_the_longer_count_at_128_entries() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let settings = FederationSettings {
        listen: partner.site.address(),
        identity: partner.site.cert.identity(),
        peers: vec![partner.pin.clone()],
    };
    let options = partner.options(&env, partner.org.anchor.clone());
    let (broker, primary, _) = counting::start_with(&env, options, Some(settings)).await;
    let mut fake = partner.replay(&broker, &[]).await;
    let key = place("unproven-revocations", fake.id.as_bytes());
    let length = async || {
        primary
            .state(JournalKind::Authority, Scope::Deployment, key)
            .await
            .unwrap()
            .unwrap()
            .len()
    };
    let credential = partner.org.identity().credential.statement;
    let make = |n| {
        let mut statement = credential.clone();
        statement.handle = Some("x".repeat(n));
        let signed = Signed::sign(statement, &partner.unknown).unwrap();
        partner.entry(
            1,
            RevocationTarget::Principal(credential.principal_id),
            &signed,
        )
    };
    fake.send(&make(1).message).await;
    wait_kept(&primary, key, true).await;
    let one = length().await - 1;
    for _ in 1..127 {
        fake.send(&make(1).message).await;
    }
    let barrier = partner.proven();
    fake.send(&barrier.message).await;
    wait_revoked(&broker, &barrier).await;
    let before = length().await;
    assert_eq!(before, 1 + 127 * one);
    const LIMIT: usize = 512 * 1024;
    // The original handle used two bytes including its length. The new length
    // alone takes three bytes. Leave exactly one more byte for the vector count.
    let exact = LIMIT - before - (one - 2) - 3 - 1;
    for (size, expected) in [(exact + 1, before), (exact, LIMIT)] {
        fake.send(&make(size).message).await;
        let barrier = partner.proven();
        fake.send(&barrier.message).await;
        wait_revoked(&broker, &barrier).await;
        assert_eq!(length().await, expected);
    }
    drop(fake);
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_sessions_share_one_applied_cursor() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let (owner, other, primary, _) = nodes(&env, &partner, &second).await;
    let mut clients = Vec::new();
    for _ in 0..64 {
        let identity = env.org.identity();
        clients.push(Client::connect(other.addr, &env.ca, &identity).await);
    }
    // Admission checks standing before SESSION_READY. An empty delivery
    // queue needs no second check, so measure from the last ready session.
    assert!(
        clients
            .iter()
            .all(|client| primary.standing_reads(Scope::Principal(client.id.principal)) > 0)
    );
    let before = primary.revocation_reads();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let after = primary.revocation_reads();
    let queries = (after.0 - before.0, after.1 - before.1);
    assert!(
        matches!(queries, (1..=3, 0)),
        "index and standing queries for 64 idle sessions: {queries:?}"
    );
    drop(clients);
    other.stop().await;
    owner.stop().await;
}

/// Two proofs fit individually but not together. Another peer still queues
/// work, and the blocked link cannot run past its checkpoint after replacement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proof_bytes_are_shared_per_peer_and_waiting_ends_with_the_link() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let q = Org::new(false);
    let key = FakePeer::key_below(partner.site.id().min(second.id()));
    let cert = partner.ca.issue("q.peers.test");
    let pin = Peer {
        key: key.verifying_key(),
        name: "q.peers.test".into(),
        orgs: [q.id].into(),
        kt: peer_kt([q.id]),
        ..partner.pin.clone()
    };
    let options = Start {
        node: true,
        trust: Some(vec![
            env.org.anchor.clone(),
            partner.complete_anchor(),
            q.anchor.clone(),
        ]),
        ..Start::default()
    };
    let pins = vec![partner.pin.clone(), pin];
    let (owner, reads, _) =
        counting::start_site(&env, &partner.site, pins.clone(), options.clone()).await;
    let (other, writes, journal) = counting::start_site(&env, &second, pins, options).await;
    let mut first = partner.replay(&owner, &[]).await;
    let mut known = partner.org.identity().credential.statement;
    let scope = Scope::Principal(known.principal_id);
    known.controller_set = Some(
        rtk_proto::ControllerSet::new(
            1,
            vec![rtk_proto::KeyMaterial::Ssh("x".repeat(4 << 20))],
            1,
            1,
        )
        .unwrap(),
    );
    let large = Signed::sign(known, &partner.unknown).unwrap();
    let [initial, _] = partner.device_and_person(&large, &large);
    first.send(&initial.message).await;
    wait_revoked(&owner, &initial).await;
    let mut q_first = FakePeer::connect(&partner.site, &partner.ca, &cert, key.clone(), None).await;
    let local = q.identity().credential;
    let [mut d, mut p] = partner.device_and_person(&local, &local);
    for entry in [&mut d, &mut p] {
        if let PeerMessage::Authority { route, .. } = &mut entry.message {
            route.path = vec![q_first.id];
        }
    }
    q_first.send(&d.message).await;
    wait_revoked(&owner, &d).await;
    let index = place("proven-revocations", &[]);
    let (paused, resume) = reads.hold_next_state(Scope::Deployment, index);
    reached(paused, "owner paused").await;
    let mut sender = partner.replay_to(&second, &other, &[]).await;
    let mut q_second = FakePeer::connect(&second, &partner.ca, &cert, key, None).await;
    journal.take_lookups();
    let [one, two] = partner.device_and_person(&large, &large);
    sender.send(&one.message).await;
    sender.send(&two.message).await;
    sender
        .send(&PeerMessage::AuthorityPosition {
            positions: [(scope, (3, EntryHash([2; 32])))].into(),
        })
        .await;
    let tail = partner.proven();
    sender.send(&tail.message).await;
    tokio::time::timeout(WAIT, async {
        let mut attempts = 0;
        while attempts < 2 {
            attempts += journal
                .take_lookups()
                .iter()
                .filter(|&&s| s == scope)
                .count();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("second proof reached the fenced writer");
    q_second.send(&p.message).await;
    tokio::time::timeout(WAIT, async {
        loop {
            let bytes = writes
                .state(JournalKind::Authority, Scope::Deployment, index)
                .await
                .unwrap()
                .unwrap();
            let pending: BTreeMap<DedupKey, (Scope, BrokerId, u64)> =
                rtk_codec::from_slice(&bytes).unwrap();
            if pending.values().any(|v| v.1 == q_second.id) {
                assert_eq!(pending.len(), 2);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the second peer has room");
    let mut replacement = FakePeer::connect(
        &second,
        &partner.ca,
        &partner.cert,
        partner.key.clone(),
        None,
    )
    .await;
    assert_eq!(has(&replacement, one.principal), None);
    resume.send(()).unwrap();
    wait_revoked(&owner, &one).await;
    wait_revoked(&owner, &p).await;
    wait_kept(&writes, index, false).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!in_force(&other, tail.principal).await);
    assert!(!in_force(&other, two.principal).await);
    replacement.send(&two.message).await;
    wait_revoked(&owner, &two).await;
    drop((first, sender, replacement, q_first, q_second));
    owner.stop().await;
    other.stop().await;
}

/// A successful standing read can be older than the cursor when the session
/// becomes visible. No further journal activity should be needed to close it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registration_overlapping_an_applied_page_cannot_miss_it() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let (owner, other, primary, _) = nodes(&env, &partner, &second).await;
    let local = env.org.identity();
    let spare = env.org.device_of(local.principal);
    let mut client = Client::connect(owner.addr, &env.ca, &local).await;
    // Pause as the idle node claims its first device, after the entire standing
    // check (including any concurrent repair retries) has returned.
    let (checked, publish) = primary.hold_next_apply(Scope::Deployment);
    let revoke = rtk_broker::wire::RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: local.principal,
            device: spare.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    let mut idle = Https::new(other.addr, &env.ca);
    let (admission, ()) = tokio::join!(idle.establish(&spare), async {
        reached(checked, "device claim before the removal").await;
        assert!(primary.standing_reads(Scope::Principal(local.principal)) > 0);
        open_or_refusal::<AuthorityAck>(&client.call(&revoke).await).unwrap();
        let polls = primary.revocation_reads().0;
        tokio::time::timeout(Duration::from_secs(5), async {
            while primary.revocation_reads().0 < polls + 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the watcher advanced beyond the removal");
        publish.send(()).unwrap();
    });
    admission.expect("the initial check preceded the removal");
    // No delivery task and no further action on this HTTPS session. Wait for
    // another two cursor reads, then test whether the session itself is gone.
    let polls = primary.revocation_reads().0;
    tokio::time::timeout(WAIT, async {
        while primary.revocation_reads().0 < polls + 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the watcher revisited overlapping registrations");
    let body = rtk_codec::to_vec(&Vec::<rtk_proto::Frame>::new()).unwrap();
    assert_eq!(idle.authed("POST", "/v1/frames", body).await.status, 401);
    client.close().await;
    other.stop().await;
    owner.stop().await;
}

/// §19 step 4 is common to space authority and execution evidence. Stop the
/// same server with an unapplied space creation and an unapplied E3 attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_space_journals_outlast_their_writer() {
    use rtk_types::{EffectClass, Generation, SpaceId};
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let options = Start {
        node: true,
        ..partner.options(&env, partner.org.anchor.clone())
    };
    let peers = vec![partner.pin.clone()];
    let ((owner, _, authority, evidence), crash) = isolated_writer(counting::start_site_journals(
        &env,
        &partner.site,
        peers.clone(),
        options.clone(),
    ));
    let (other, primary, _) = counting::start_site(&env, &second, peers, options).await;
    let mut creator = Client::connect(owner.addr, &env.ca, &env.org.identity()).await;
    let mut worker = Client::connect(owner.addr, &env.ca, &env.org.identity()).await;
    let (busy, _) = space_with(&mut creator, &mut [&mut worker]).await;
    let request = request_and_claim(&mut worker, busy, EffectClass::E3).await;
    let open = attempt(&worker.id, busy, request, Generation(1), EffectClass::E3);
    let new = SpaceId::from_bytes(random16());
    let create = rtk_broker::wire::SpaceCreate {
        space: new,
        epoch: 0,
        policy: rtk_broker::SpacePolicy::new_private(creator.id.principal),
        retention: None,
    };
    let (created, _a) = authority.hold_after_append(Scope::Space(new));
    let (attempted, _e) = evidence.hold_after_append(Scope::Space(busy));
    let frame = worker.frame(&open);
    worker.send_frames(vec![frame]).await;
    reached(attempted, "evidence committed").await;
    let frame = creator.frame(&create);
    creator.send_frames(vec![frame]).await;
    reached(created, "authority committed").await;
    crash();
    tokio::time::timeout(Duration::from_secs(18), async {
        for (kind, db, space) in [
            (JournalKind::Authority, Db::Authority, new),
            (JournalKind::Evidence, Db::Evidence, busy),
        ] {
            let scope = Scope::Space(space);
            let committed = env.journal_head(db, scope).await;
            assert!(committed.position > 0);
            loop {
                let applied = primary.applied_head(kind, scope).await.unwrap();
                if applied.position == committed.position {
                    assert_eq!(applied.hash, committed.hash);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    })
    .await
    .expect("both journals applied without another write");
    other.stop().await;
}

/// §19. One unavailable object head must not keep another person's applied
/// position behind, or stop delivery to a partner. Both writes lose their writer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_object_head_does_not_block_a_healthy_scope() {
    use rtk_store::{ObjectJournalStore, ObjectKey};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let pg = env.pg.as_ref().unwrap();
    let primary =
        rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&partner.site.stores.primary, 16))
            .await
            .unwrap();
    let (endpoint, _, server, client) = rtk_testkit::s3::fake_s3().await;
    let unavailable = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));
    let bad = env.org.identity();
    let good = env.org.identity();
    let bad_scope = Scope::Principal(bad.principal);
    let transport = {
        let down = unavailable.clone();
        let hit = failed.clone();
        let encoded = rtk_codec::to_vec(&bad_scope).unwrap();
        let head = format!(
            "/{}/head",
            encoded
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        move |request: http::Request<Vec<u8>>| {
            let client = client.clone();
            let fault = down.load(SeqCst)
                && request.method() == http::Method::GET
                && request.uri().path().ends_with(&head);
            let hit = hit.clone();
            async move {
                if fault {
                    hit.store(true, SeqCst);
                    return Ok(http::Response::builder()
                        .status(503)
                        .body(Vec::new())
                        .unwrap());
                }
                let signed = rtk_testkit::s3::sign_request(request.try_into().unwrap());
                let received = client.execute(signed).await.unwrap();
                let mut response = http::Response::builder().status(received.status());
                *response.headers_mut().unwrap() = received.headers().clone();
                Ok(response
                    .body(received.bytes().await.unwrap().to_vec())
                    .unwrap())
            }
        }
    };
    let index = Arc::new(rtk_store_pg::PostgresObjectIndex(
        pg.pool(&partner.site.stores.primary, 4),
    ));
    let start = async |site: &Site| {
        let open = async |kind: JournalKind| {
            let name = kind.name();
            let key = ObjectKey::new(zeroize::Zeroizing::new([7; 32]));
            counting::Counting::new(
                ObjectJournalStore::new(&format!("{endpoint}/{name}"), transport.clone(), key)
                    .await
                    .unwrap()
                    .with_index(kind, index.clone()),
            )
        };
        let authority = open(JournalKind::Authority).await;
        let broker = env
            .run(
                primary.clone(),
                authority.clone(),
                open(JournalKind::Evidence).await,
                Start {
                    node: true,
                    ..partner.options(&env, partner.org.anchor.clone())
                },
                true,
                site.seed,
                &site.stores.state,
                Some(FederationSettings {
                    listen: site.address(),
                    identity: site.cert.identity(),
                    peers: vec![partner.pin.clone()],
                }),
            )
            .await
            .unwrap();
        (broker, authority)
    };
    let ((owner, journal), crash) = isolated_writer(start(&partner.site));
    let (other, _) = start(&second).await;
    let mut peer = partner.replay_to(&second, &other, &[]).await;
    let mut pending = Vec::new();
    let mut targets = Vec::new();
    for local in [&bad, &good] {
        let mut writer = Client::connect(owner.addr, &env.ca, local).await;
        let target = RevocationTarget::Device {
            principal: local.principal,
            device: env.org.device_of(local.principal).device,
        };
        let frame = writer.frame(&rtk_broker::wire::RevokeSubmit {
            id: RevocationId::from_bytes(random16()),
            target: target.clone(),
            compromised_since: None,
            requested_at: now(),
        });
        let (appended, apply) = journal.hold_after_append(Scope::Principal(local.principal));
        writer.send_frames(vec![frame]).await;
        reached(appended, "journaled in object store").await;
        pending.push((writer, apply));
        targets.push(target);
    }
    unavailable.store(true, SeqCst);
    crash();
    assert!(received(&mut peer, targets[1].clone(), Duration::from_secs(18)).await);
    assert!(failed.load(SeqCst), "the unrelated GET failed");
    assert_eq!(
        primary
            .applied_head(JournalKind::Authority, bad_scope)
            .await
            .unwrap()
            .position,
        0
    );
    unavailable.store(false, SeqCst);
    assert!(received(&mut peer, targets[0].clone(), Duration::from_secs(6)).await);
    drop((pending, peer));
    other.stop().await;
    server.abort();
    let _ = server.await;
}

/// A runtime of its own stands for the machine a server runs on: shut down, everything on it is
/// gone at once and its connections close. Not driven any more, it is frozen with them open.
fn on<T>(machine: &tokio::runtime::Runtime, work: impl Future<Output = T>) -> T {
    tokio::task::block_in_place(|| machine.block_on(work))
}

async fn list(broker: &TestBroker, who: &Identity) {
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(who.principal),
            kt_entry_of(who.principal, &who.credential, &[&who.certificate]),
        )
        .await;
}

fn removal(target: RevocationTarget) -> rtk_broker::wire::RevokeSubmit {
    rtk_broker::wire::RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target,
        compromised_since: None,
        requested_at: now(),
    }
}

/// A survivor must never advance the writer's own tenure, even after lease expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_writer_restarts_beside_the_survivor_and_publishes_again() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let options = Start {
        node: true,
        ..partner.options(&env, partner.org.anchor.clone())
    };
    let peers = vec![partner.pin.clone()];
    let ((owner, _, authority), crash) = isolated_writer(counting::start_site(
        &env,
        &partner.site,
        peers.clone(),
        options.clone(),
    ));
    let scope = rtk_broker::KtLog::CLUSTER_SCOPE;
    let (alice, bob) = (env.org.identity(), env.org.identity());
    list(&owner, &alice).await;
    let (other, primary, _) =
        counting::start_site(&env, &second, peers.clone(), options.clone()).await;
    let (appended, release) = authority.hold_after_append(scope);
    {
        let call = list(&owner, &bob);
        tokio::pin!(call);
        tokio::select! {
            () = &mut call => panic!("listed before the apply"),
            () = reached(appended, "journaled") => {}
        }
    }
    crash();
    drop((owner, release));
    let before = env.journal_head(Db::Authority, scope).await;
    // Leave the survivor running past expiry, even if it repaired immediately.
    tokio::time::sleep(Duration::from_secs(13)).await;
    let after = env.journal_head(Db::Authority, scope).await;
    let applied = primary
        .applied_head(JournalKind::Authority, scope)
        .await
        .unwrap();
    let again = partner.site.start(&env, peers, options).await;
    list(&again, &env.org.identity()).await;
    let published = env.journal_head(Db::Authority, scope).await;
    assert_eq!(before, after);
    assert_eq!(applied.position, before.position);
    assert_eq!(published.position, before.position + 1);
    again.stop().await;
    other.stop().await;
}

/// One server, whose primary store fails once just after the append.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_server_retries_after_the_append_and_tells_idle_and_reconnecting_peers() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let settings = FederationSettings {
        listen: partner.site.address(),
        identity: partner.site.cert.identity(),
        peers: vec![partner.pin.clone()],
    };
    let options = partner.options(&env, partner.org.anchor.clone());
    let (broker, primary, journal) = counting::start_with(&env, options, Some(settings)).await;
    let local = env.org.identity();
    let spare = env.org.device_of(local.principal);
    let mut client = Client::connect(broker.addr, &env.ca, &local).await;
    let mut idle = Client::connect(broker.addr, &env.ca, &spare).await;
    let mut peer = partner.replay(&broker, &[]).await;
    let target = RevocationTarget::Device {
        principal: local.principal,
        device: spare.device,
    };
    let scope = Scope::Principal(local.principal);
    let (appended, release) = journal.hold_after_append(scope);
    let answer = {
        let request = removal(target.clone());
        let call = client.call(&request);
        tokio::pin!(call);
        tokio::select! {
            _ = &mut call => panic!("answered before the apply"),
            () = reached(appended, "journaled") => {}
        }
        let failed = primary.fail_applies(scope, rtk_types::Outcome::JournalUnavailable, 1);
        drop(release); // Lose the append response, then the immediate replay.
        reached(failed, "the replay failed once").await;
        call.await
    };
    assert_eq!(refused(&answer), rtk_types::Outcome::JournalUnavailable);
    let journaled = env.journal_head(Db::Authority, scope).await.position;
    let wait = Duration::from_secs(18);
    let (told, ended) = tokio::join!(received(&mut peer, target.clone(), wait), idle.ended(wait));
    let applied = primary
        .applied_head(JournalKind::Authority, scope)
        .await
        .unwrap()
        .position;
    assert_eq!(journaled, 1);
    assert_eq!(applied, journaled);
    assert!(told);
    assert_eq!(ended, Some(Some(rtk_types::Outcome::PolicyDenied)));
    let id = peer.id;
    drop(peer);
    wait_unpeered(&broker, id).await;
    let mut peer = partner.replay(&broker, &[]).await;
    assert!(received(&mut peer, target, Duration::from_secs(8)).await);
    drop((peer, client, idle));
    broker.stop().await;
}

/// A machine freezes after the append with its transaction open. Later another server dies after an
/// append for somebody else. The third one has to finish that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frozen_writer_cannot_block_another_gap_or_its_own_recovery() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let mut third = Site::other(&env, &partner.ca, "c.peers.test", env.org.id, "a.example").await;
    third.stores = Stores {
        state: third.stores.state,
        ..Stores::main(&env)
    };
    let options = Start {
        node: true,
        ..partner.options(&env, partner.org.anchor.clone())
    };
    let frozen = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (first, _, first_journal) = on(
        &frozen,
        counting::start_site(
            &env,
            &partner.site,
            vec![partner.pin.clone()],
            options.clone(),
        ),
    );
    let ((last, _, last_journal), crash) = isolated_writer(counting::start_site(
        &env,
        &third,
        vec![partner.pin.clone()],
        options.clone(),
    ));
    let (other, primary, _) =
        counting::start_site(&env, &second, vec![partner.pin.clone()], options).await;
    let mut people = [env.org.identity(), env.org.identity()];
    people.sort_by_key(|who| rtk_codec::to_vec(&Scope::Principal(who.principal)).unwrap());
    let [a, b] = people;
    let applied = async |who: &Identity| {
        primary
            .applied_head(JournalKind::Authority, Scope::Principal(who.principal))
            .await
            .unwrap()
            .position
    };
    let cut = async |broker: &TestBroker, who: &Identity, appended| {
        let mut client = Client::connect(broker.addr, &env.ca, who).await;
        let request = removal(RevocationTarget::Device {
            principal: who.principal,
            device: env.org.device_of(who.principal).device,
        });
        {
            let call = client.call(&request);
            tokio::pin!(call);
            tokio::select! {
                _ = &mut call => panic!("answered before the apply"),
                () = reached(appended, "journaled") => {}
            }
        }
        client
    };
    let (appended, hold_a) = first_journal.hold_after_append(Scope::Principal(a.principal));
    let client_a = on(&frozen, cut(&first, &a, appended));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (appended, hold_b) = last_journal.hold_after_append(Scope::Principal(b.principal));
    let client_b = cut(&last, &b, appended).await;
    crash();
    // The first connection still owns its row. The second must finish independently.
    tokio::time::timeout(Duration::from_secs(7), async {
        while applied(&b).await == 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("a later scope progresses while the earlier one is locked");
    tokio::time::timeout(Duration::from_secs(18), async {
        while applied(&a).await == 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the database releases the frozen transaction");
    hold_a.send(()).unwrap();
    // Drive the original runtime again. Its obsolete transaction cannot apply twice.
    on(&frozen, async {
        tokio::time::sleep(Duration::from_secs(2)).await
    });
    let changes = primary.revocations(Some(0), 10).await.unwrap();
    for who in [&a, &b] {
        assert_eq!(applied(who).await, 1);
        assert_eq!(
            changes
                .iter()
                .filter(|(_, scope, _)| *scope == Scope::Principal(who.principal))
                .count(),
            1
        );
    }
    frozen.shutdown_background();
    drop((first, last, client_a, client_b, hold_b));
    other.stop().await;
}

/// A small question behind a single large event can pass the stalled
/// worker. Two large events must backpressure this link in wire order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_incoming_authority_queue_charges_bytes_before_reading_more() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let settings = FederationSettings {
        listen: partner.site.address(),
        identity: partner.site.cert.identity(),
        peers: vec![partner.pin.clone()],
    };
    let options = partner.options(&env, partner.complete_anchor());
    let (broker, _, journal) = counting::start_with(&env, options, Some(settings)).await;
    let mut peer = partner.replay(&broker, &[]).await;
    let held = partner.proven();
    let (paused, release) = journal.hold_after_append(Scope::Principal(held.principal));
    peer.send(&held.message).await;
    reached(paused, "the receiver is processing the preceding event").await;
    let mut known = partner.org.identity().credential.statement;
    known.controller_set = Some(
        rtk_proto::ControllerSet::new(
            1,
            vec![rtk_proto::KeyMaterial::Ssh("x".repeat(4 << 20))],
            1,
            1,
        )
        .unwrap(),
    );
    let large = Signed::sign(known, &partner.unknown).unwrap();
    let [one, two] = partner.device_and_person(&large, &large);
    let query = |id| PeerMessage::JournalRead {
        id,
        principal: held.principal,
        after: 0,
        space: rtk_types::SpaceId::from_bytes(random16()),
        reader: held.principal,
        evidence: Vec::new(),
    };
    peer.send(&one.message).await;
    peer.send(&query(1)).await;
    assert!(matches!(
        peer.recv(WAIT).await,
        Some(PeerMessage::Journal { id: 1, .. })
    ));
    peer.send(&two.message).await;
    peer.send(&query(2)).await;
    assert!(peer.recv(Duration::from_secs(2)).await.is_none());
    release.send(()).unwrap();
    assert!(matches!(
        peer.recv(WAIT).await,
        Some(PeerMessage::Journal { id: 2, .. })
    ));
    wait_revoked(&broker, &two).await;
    drop(peer);
    broker.stop().await;
}

/// A local confirmation behind a stopped index. All subsequent pages stay full
/// because another node commits before we let this node read each next page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_order_excluded_rows_keep_filling_pages() {
    full_pages(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_order_announced_rows_keep_filling_pages() {
    full_pages(false).await;
}

async fn withdraw(env: &Env, broker: &TestBroker) -> (Scope, DeviceId) {
    let person = env.org.identity();
    let device = env.org.device_of(person.principal).device;
    let mut client = Client::connect(broker.addr, &env.ca, &person).await;
    let revoke = rtk_broker::wire::RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: person.principal,
            device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    let ack: AuthorityAck = open_or_refusal(&client.call(&revoke).await).unwrap();
    assert!(!ack.deduplicated);
    client.close().await;
    (Scope::Principal(person.principal), device)
}

async fn full_pages(excluded: bool) {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let (partner, second) = beside(&env).await;
    let mut options = Start {
        node: true,
        ..partner.options(&env, partner.org.anchor.clone())
    };
    options.limits.catch_up_page = 1;
    let peers = vec![partner.pin.clone()];
    let first = partner
        .site
        .start(&env, peers.clone(), options.clone())
        .await;
    let (other, primary, _) = counting::start_site(&env, &second, peers, options).await;
    let mut source = partner.replay(&first, &[]).await;
    let mut peer = partner.replay_to(&second, &other, &[]).await;
    let held = primary.hold_revocations().await;
    let (_, device) = withdraw(&env, &other).await;
    let mut pages = primary.pace_revocations();
    let mut append = async || {
        if excluded {
            let entry = partner.proven();
            source.send(&entry.message).await;
            wait_revoked(&first, &entry).await;
        } else {
            withdraw(&env, &first).await;
        }
    };
    append().await;
    append().await;
    peer.send(&PeerMessage::Lookup {
        id: 412,
        identifier: rtk_kt::LookupIdentifier::Principal(partner.org.identity().principal),
    })
    .await;
    assert!(peer.recv(QUIET).await.is_none(), "passed the confirmation");
    drop(held);
    let mut advanced = 0;
    tokio::time::timeout(Duration::from_secs(6), async {
        let fill = async {
            while let Some(page) = pages.recv().await {
                append().await;
                advanced += 1;
                let _ = page.send(());
            }
        };
        let read = async {
            let Some(PeerMessage::Authority { event, .. }) = peer.recv(WAIT).await else {
                panic!("local revocation must go first");
            };
            assert!(matches!(*event, AuthorityEvent::Revocation {
                target: RevocationTarget::Device { device: d, .. }, ..
            } if d == device));
            loop {
                match peer.recv(WAIT).await {
                    Some(PeerMessage::Found { id: 412, .. }) => break,
                    Some(PeerMessage::Authority { .. }) if !excluded => {}
                    _ => panic!("unexpected traffic or reset"),
                }
            }
        };
        tokio::select! {
            () = fill => panic!("page reader stopped"),
            () = read => {}
        }
    })
    .await
    .expect("full pages silenced the queued answer");
    assert!(advanced >= 2);
    assert!(other.running.peered(peer.id));
    drop((source, peer, pages));
    other.stop().await;
    first.stop().await;
}

fn checkpoint_key(partner: &Partner, scope: Scope) -> DedupKey {
    let mut input = Vec::new();
    let peer = BrokerId::from_key(&partner.pin.key);
    for part in [
        b"ratatoskr.federation.replay-checkpoint-v2".as_slice(),
        partner.site.id().as_bytes(),
        peer.as_bytes(),
        &rtk_codec::to_vec(&partner.pin.orgs).unwrap(),
    ] {
        rtk_codec::write_bytes(&mut input, part);
    }
    let id = rtk_codec::to_vec(&(rtk_crypto::sha256(&input), scope)).unwrap();
    place("replay-position", &id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_order_resume_with_many_principals() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let (broker, primary, _) = partner.start_counting(&env).await;
    for _ in 0..12 {
        let (scope, _) = withdraw(&env, &broker).await;
        primary.delay_single_read(checkpoint_key(&partner, scope));
    }
    let mut peer = FakePeer::greet(
        &partner.site,
        &partner.ca,
        &partner.cert,
        partner.key.clone(),
        None,
        false,
    )
    .await
    .unwrap();
    peer.expect_resume(Duration::from_secs(10)).await;
    drop(peer);
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_order_repeated_withdrawal_leaves_ordinary_traffic_open() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let (broker, primary, _) = partner.start_counting(&env).await;
    let entry = partner.proven();
    let mut peer = partner.replay(&broker, &[]).await;
    peer.send(&entry.message).await;
    wait_revoked(&broker, &entry).await;
    // Lose the checkpoint. The next link covers the first withdrawal in its snapshot.
    drop(peer);
    let mut peer = partner.replay(&broker, &[]).await;
    let held = primary.hold_revocations().await;
    peer.send(&entry.message).await;
    let scope = Scope::Principal(entry.principal);
    peer.send(&PeerMessage::AuthorityPosition {
        positions: BTreeMap::from([(scope, (entry.position, EntryHash([1; 32])))]),
    })
    .await;
    wait_kept(&primary, checkpoint_key(&partner, scope), true).await;
    peer.send(&PeerMessage::Lookup {
        id: 413,
        identifier: rtk_kt::LookupIdentifier::Principal(partner.org.identity().principal),
    })
    .await;
    assert!(matches!(
        peer.recv(Duration::from_secs(3)).await,
        Some(PeerMessage::Found { id: 413, .. })
    ));
    drop((held, peer));
    broker.stop().await;
}

#[derive(Clone, Copy)]
enum Stall {
    Checkpoint,
    Cursor,
    Snapshot,
    Resume,
    EarlyReady,
    ReadyDuringReplay,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_order_checkpoint_deadline() {
    replay_after(Stall::Checkpoint).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_order_cursor_deadline() {
    replay_after(Stall::Cursor).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_order_snapshot_deadline() {
    replay_after(Stall::Snapshot).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_order_resume_deadline() {
    replay_after(Stall::Resume).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_order_ready_before_resume() {
    replay_after(Stall::EarlyReady).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_order_ready_during_replay() {
    replay_after(Stall::ReadyDuringReplay).await;
}

async fn replay_after(stall: Stall) {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let (broker, primary, journal) = partner.start_counting(&env).await;
    let (scope, device) = withdraw(&env, &broker).await;
    let mut gate = None;
    let blocked = match stall {
        Stall::Checkpoint => {
            Some(primary.hold_next_state(Scope::Deployment, checkpoint_key(&partner, scope)))
        }
        Stall::Cursor => {
            gate = Some(primary.hold_revocations().await);
            None
        }
        Stall::Snapshot | Stall::ReadyDuringReplay => Some(journal.hold_journal_read(scope)),
        Stall::Resume | Stall::EarlyReady => None,
    };
    let mut peer = FakePeer::greet(
        &partner.site,
        &partner.ca,
        &partner.cert,
        partner.key.clone(),
        None,
        false,
    )
    .await
    .unwrap();
    match stall {
        Stall::Resume => peer.send(&PeerMessage::Ping).await,
        Stall::EarlyReady => {
            peer.send(&PeerMessage::AuthoritySynced).await;
            peer.send(&PeerMessage::AuthorityReady).await;
        }
        _ => {
            peer.send(&PeerMessage::AuthorityResume {
                positions: BTreeMap::new(),
            })
            .await
        }
    }
    let release = if let Some((paused, release)) = blocked {
        reached(paused, "the startup read began").await;
        Some(release)
    } else {
        None
    };
    if matches!(stall, Stall::ReadyDuringReplay) {
        peer.send(&PeerMessage::AuthorityReady).await;
    }
    let wait = if matches!(stall, Stall::EarlyReady | Stall::ReadyDuringReplay) {
        3
    } else {
        15
    };
    peer.expect_reset(Duration::from_secs(wait)).await;
    assert!(!broker.running.peered(peer.id));
    drop((gate, release, peer));
    let mut resumed = partner.replay(&broker, &[]).await;
    let Some(PeerMessage::Authority { event, .. }) = resumed.recv(WAIT).await else {
        panic!("reconnect did not replay");
    };
    assert!(matches!(*event, AuthorityEvent::Revocation {
        target: RevocationTarget::Device { device: d, .. }, ..
    } if d == device));
    drop(resumed);
    broker.stop().await;
}

/// No read takes ten seconds and the peer stays responsive. A queue of
/// slow reads still has to release a confirmed withdrawal or end the link.
#[tokio::test]
async fn peer_order_a_confirmation_cannot_wait_for_unlimited_slow_reads() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let partner = Partner::new(&env);
    let (broker, primary, journal) = partner.start_counting(&env).await;
    let mut peer = partner.replay(&broker, &[]).await;
    let held = primary.hold_revocations().await;
    let mut rows = Vec::new();
    for _ in 0..12 {
        rows.push(withdraw(&env, &broker).await);
    }
    let last = rows.last().unwrap().1;
    let mut read = journal.hold_journal_read(rows[0].0);
    drop(held);
    rtk_testkit::with_paused_time(async {
        for (index, row) in rows.iter().enumerate() {
            let (started, release) = read;
            tokio::select! {
                result = started => result.unwrap(),
                frame = peer.recv(WAIT) => {
                    assert!(frame.is_none() && index >= 6);
                    return;
                }
            }
            peer.send(&PeerMessage::Ping).await;
            tokio::time::advance(Duration::from_secs(6)).await;
            read = journal.hold_journal_read(rows[(index + 1) % rows.len()].0);
            let _ = release.send(());
            let Some(PeerMessage::Authority { event, .. }) = peer.recv(WAIT).await else {
                assert!(index >= 6 && !broker.running.peered(peer.id));
                return;
            };
            assert!(matches!(*event, AuthorityEvent::Revocation {
                target: RevocationTarget::Device { device, .. }, ..
            } if device == row.1));
        }
        panic!("a confirmed withdrawal waited over a minute on a live link");
    })
    .await;
    drop(peer);
    let mut next = partner.replay(&broker, &[]).await;
    for _ in 0..rows.len() {
        let Some(PeerMessage::Authority { event, .. }) = next.recv(WAIT).await else {
            panic!("missing replay after reset")
        };
        if matches!(*event, AuthorityEvent::Revocation {
            target: RevocationTarget::Device { device, .. }, ..
        } if device == last)
        {
            drop(next);
            broker.stop().await;
            return;
        }
    }
    panic!("lost the last withdrawal");
}
