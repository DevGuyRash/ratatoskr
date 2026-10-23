//! Ordinary links end to end between an endpoint and the real broker (PRD §13.4–13.8,
//! §13.10, §10.3): the creation runs under the EffectRunner with its disclosure journaled before
//! anything is sealed, the declaration is in the room before the broker serves, the holder opens
//! the served box natively with the fragment alone, and serving ends on revocation, on a burn of
//! an included message and on the loss of the creator's authority.

mod common;

use std::sync::Arc;

use common::{Member, WAIT, loopback_network};
use rtk_broker::config::OperatorConfig;
use rtk_broker::{BrokerBuilder, BrokerKeys, Leases, ProviderPush, TrustAnchor};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::{linkbox, machine::State, snapshot::Snapshot, urls::OpenUrl};
use rtk_net::{Destination, Limits};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{
    BrokerClient, SpaceKind, WssConnector,
    links::{DropSpec, LinkCreate, LinkCredential},
};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_testkit::TestCa;
use rtk_types::{DurationMs, HasOutcome, LinkLevel, MessageRef, Outcome, SpaceId};

struct World {
    pki: common::Pki,
    alice: Member,
    client: BrokerClient,
    broker: rtk_broker::Broker<SqlitePrimaryStore, SqliteJournalStore>,
    ca: TestCa,
    port: u16,
    _dir: tempfile::TempDir,
}

impl World {
    fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    /// The network of a holder with no membership: it trusts the test CA and nothing else.
    fn holder(&self) -> rtk_net::Network {
        loopback_network(&self.ca, self.pki.clock.clone(), &[self.port])
    }

    /// Fetch the served box exactly as `rtk open` does: only the public URL leaves the host.
    async fn fetch(&self, url: &str, redeem: bool) -> Result<Vec<u8>, rtk_links::Error> {
        let mut open = OpenUrl::parse(url).unwrap();
        rtk_links::client::fetch_box(&self.holder(), &mut open, redeem)
            .await
            .map(|bytes| bytes.to_vec())
    }
}

async fn world() -> World {
    let mut pki = common::system_pki();
    // The endpoint pins the broker's key: derive both from one seed.
    let mut seed = [0u8; 32];
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &[31; 32],
        b"ratatoskr.broker.signing",
        &mut seed,
    )
    .unwrap();
    pki.broker = SigningKey::generate(&mut SeededRng::from_seed(seed), KeyClass::Broker);
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new();
    let keys = BrokerKeys::from_seed(&[31; 32], "sdk-links-test").unwrap();
    let leases = Leases::single(keys.broker_id());
    let broker = BrokerBuilder::new(
        SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap(),
        SqliteJournalStore::open(dir.path().join("authority.db")).unwrap(),
        SqliteJournalStore::open(dir.path().join("evidence.db")).unwrap(),
        keys,
        leases,
        pki.clock.clone(),
        Arc::new(ca.issue_localhost().server_config()),
        "127.0.0.1:0".parse().unwrap(),
        rtk_broker::operator_statement(&OperatorConfig {
            independence: Default::default(),
            gateway_configs: Vec::new(),
            operator: "SDK integration fixture".into(),
            jurisdiction: "test".into(),
            client_ip_retention: "test lifetime".into(),
            session_log_retention: "test lifetime".into(),
            audit_log_retention: "test lifetime".into(),
            delivery_record_retention: "test lifetime".into(),
            link_webhook_log_retention: "test lifetime".into(),
            join_request_retention: "test lifetime".into(),
            call_metadata_retention: "test lifetime".into(),
            at_rest_encryption: "test fixture only".into(),
            backup_retention_days: None,
            legal_demand_policy: "test fixture only".into(),
            transparency_report_cadence: "test fixture only".into(),
            roles: Vec::new(),
            inclusion: None,
        }),
        Arc::new(ProviderPush::new(None, None)),
        dir.path().join("state"),
    )
    .trust(vec![TrustAnchor {
        org: pki.org,
        root: pki.root.verifying_key(),
        authorities: vec![pki.authority_cert.clone()],
        namespace: None,
        probationary: false,
    }])
    .start()
    .await
    .unwrap();
    let identity = alice.endpoint.identity().await.unwrap();
    broker
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(alice.principal),
            rtk_kt::KtEntry {
                principal: alice.principal,
                devices: vec![identity.certificate.statement.clone()],
                custodian_keys: Vec::new(),
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: Vec::new(),
            },
            pki.now(),
        )
        .unwrap();
    let port = broker.local_addr().port();
    let client = BrokerClient::start_bootstrap(
        alice.endpoint.clone(),
        WssConnector::new(
            loopback_network(&ca, pki.clock.clone(), &[port]),
            Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
            Limits::default(),
        ),
    );
    client.connected(WAIT).await.unwrap();
    client.register_endpoint_state().await.unwrap();
    World {
        pki,
        alice,
        client,
        broker,
        ca,
        port,
        _dir: dir,
    }
}

async fn space_with_message(world: &World, text: &str) -> (SpaceId, MessageRef) {
    let endpoint = &world.alice.endpoint;
    let space = endpoint
        .create_space(world.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    endpoint.publish_space(&world.client, space).await.unwrap();
    world.client.register_endpoint_state().await.unwrap();
    world.client.flush();
    let info = endpoint.space_info(space).await.unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        info.main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    );
    // The author allows a snapshot of this message; the default policy denies it.
    compose.derivative_policy.snapshot = rtk_proto::DerivativeValue::Allow;
    let outbox = endpoint.send(compose).await.unwrap();
    world.client.wait_accepted(outbox, WAIT).await.unwrap();
    // The author publishes that a snapshot of its messages is allowed (§12.9).
    let consent = endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    world.client.wait_accepted(consent, WAIT).await.unwrap();
    let message = endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .rfind(|entry| entry.kind == rtk_types::Kind::Text)
        .expect("the message was accepted")
        .message;
    (space, message)
}

fn view(space: SpaceId, messages: Vec<MessageRef>, level: LinkLevel, world: &World) -> LinkCreate {
    LinkCreate {
        space,
        level,
        verb: rtk_links::LinkVerb::View,
        mode: rtk_links::RetrievalMode::Repeatable,
        messages,
        expiry: world.pki.now().saturating_add(DurationMs::from_hours(2)),
        rights: Default::default(),
        paste: false,
        drop: None,
    }
}

struct Made {
    space: SpaceId,
    message: MessageRef,
    prepared: rtk_sdk::links::LinkPrepared,
    created: rtk_sdk::links::LinkCreated,
    url: String,
}

/// Create a link of `level` and `mode` over a fresh space holding one snapshot-allowed message.
async fn made(
    world: &World,
    level: LinkLevel,
    mode: rtk_links::RetrievalMode,
    pass: Option<&str>,
) -> Made {
    let (space, message) = space_with_message(world, "the quarterly numbers").await;
    made_over(world, space, message, level, mode, pass).await
}

async fn made_over(
    world: &World,
    space: SpaceId,
    message: MessageRef,
    level: LinkLevel,
    mode: rtk_links::RetrievalMode,
    pass: Option<&str>,
) -> Made {
    let endpoint = &world.alice.endpoint;
    let mut input = view(space, vec![message], level, world);
    input.mode = mode;
    let pass = pass.map(|p| zeroize::Zeroizing::new(p.as_bytes().to_vec()));
    // The author's published consent is applied once the broker's delivery reaches this device.
    let prepared = std::sync::Mutex::new(None);
    common::eventually(endpoint, || async {
        match endpoint
            .prepare_link(input.clone(), world.origin(), pass.clone())
            .await
        {
            Ok(value) => {
                *prepared.lock().unwrap() = Some(value);
                true
            }
            Err(_) => false,
        }
    })
    .await;
    let prepared = prepared.into_inner().unwrap().unwrap();
    let created = world.client.create_link(prepared.link).await.unwrap();
    let credential = created
        .credential
        .as_ref()
        .expect("the creator keeps the factor");
    let url = LinkCredential::parse(credential)
        .unwrap()
        .share_url()
        .unwrap()
        .to_string();
    Made {
        space,
        message,
        prepared,
        created,
        url,
    }
}

impl World {
    /// Open the box a holder fetched with only the URL, verifying its provenance against the
    /// creator's certificate.
    async fn open(&self, made: &Made, boxed: &[u8], pass: Option<&str>) -> Result<Vec<u8>, String> {
        let pass = pass.map(|p| rtk_crypto::Passphrase::new(p.to_owned()));
        let fragment = OpenUrl::parse(&made.url).unwrap().fragment;
        let unverified = linkbox::decrypt(boxed, &fragment, pass.as_ref())
            .map_err(|error| format!("{:?}", error.outcome()))?;
        let certificate = self
            .alice
            .endpoint
            .identity()
            .await
            .unwrap()
            .certificate
            .statement;
        let opened = unverified
            .verify(&certificate, made.prepared.link)
            .map_err(|error| format!("{:?}", error.outcome()))?;
        Ok(opened.content.to_vec())
    }

    async fn serving(&self, made: &Made) -> bool {
        self.fetch(&made.url, false).await.is_ok()
    }

    async fn state(&self, made: &Made) -> State {
        self.client
            .link_get(made.space, made.prepared.link, self.origin())
            .await
            .unwrap()
            .state
    }
}

async fn shutdown(world: World) {
    world.client.stop().await.ok();
    world.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_link_is_journaled_declared_served_opened_and_revoked() {
    let world = world().await;
    let (space, message) = space_with_message(&world, "the quarterly numbers").await;
    let endpoint = &world.alice.endpoint;
    let input = view(space, vec![message], LinkLevel::L1, &world);
    let first = std::sync::Mutex::new(None);
    common::eventually(endpoint, || async {
        match endpoint
            .prepare_link(input.clone(), world.origin(), None)
            .await
        {
            Ok(value) => {
                *first.lock().unwrap() = Some(value);
                true
            }
            Err(_) => false,
        }
    })
    .await;
    let prepared = first.into_inner().unwrap().unwrap();
    // Preparing again with the same input is the same creation, not a second link.
    let again = endpoint
        .prepare_link(input.clone(), world.origin(), None)
        .await
        .unwrap();
    assert_eq!(again.link, prepared.link);
    assert_eq!(again.request, prepared.request);

    let created = world.client.create_link(prepared.link).await.unwrap();
    assert_eq!(created.summary.declaration.link, prepared.link);
    assert_eq!(created.summary.state, State::Live);
    assert!(created.summary.public_url.contains("/l/"));
    assert!(
        !created.summary.public_url.contains('#'),
        "the key is never part of the public URL"
    );

    // The disclosure intent reached the broker's evidence journal before the box existed: the
    // creator's own ledger entry for it is in force.
    let disclosures = endpoint.disclosures(space, None, 100).await.unwrap();
    assert!(
        disclosures
            .iter()
            .any(|entry| entry.intent.statement.ledger_id == created.summary.declaration.ledger),
        "write-before-effect: the link's ledger entry exists"
    );
    // The declaration is in the room: the creation's `link-created` control is accepted.
    let history = endpoint.history(space).await.unwrap();
    assert!(
        history
            .iter()
            .any(|entry| matches!(entry.kind, rtk_types::Kind::Control))
    );

    // The credential is the private handoff; a holder needs only the URL it carries.
    let credential = created.credential.expect("the creator keeps the factor");
    let credential = LinkCredential::parse(&credential).unwrap();
    let url = credential.share_url().unwrap();
    assert!(url.contains('#'), "the key travels in the fragment");
    let boxed = world.fetch(&url, false).await.unwrap();
    let opened = linkbox::decrypt(&boxed, &OpenUrl::parse(&url).unwrap().fragment, None).unwrap();
    let certificate = endpoint.identity().await.unwrap().certificate.statement;
    let opened = opened.verify(&certificate, prepared.link).unwrap();
    let snapshot = Snapshot::decode(&opened.content).unwrap();
    assert_eq!(snapshot.messages.len(), 1);
    assert!(
        matches!(&snapshot.messages[0].payload, rtk_proto::Payload::Text(t) if t.text == "the quarterly numbers")
    );
    assert!(snapshot.skipped.is_empty());

    // The metadata the broker holds, read back by the creator.
    let info = world
        .client
        .link_get(space, prepared.link, world.origin())
        .await
        .unwrap();
    assert!(info.fetches >= 1, "the fetch above was observed");
    assert_eq!(info.state, State::Live);
    let list = world
        .client
        .link_list(space, None, 10, world.origin())
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].declaration.link, prepared.link);

    // Revocation ends serving at once; the same fetch is now the uniform not-found.
    let revoked = world
        .client
        .revoke_link(space, prepared.link)
        .await
        .unwrap();
    assert!(revoked.position > 0);
    let error = world.fetch(&url, false).await.unwrap_err();
    assert_eq!(error.outcome(), Outcome::NotFound);
    let info = world
        .client
        .link_get(space, prepared.link, world.origin())
        .await
        .unwrap();
    assert_eq!(info.state, State::Revoked);
    // The private factor is gone from the creator, too: nothing can re-open a revoked link.
    assert!(
        endpoint
            .link_credential(prepared.link)
            .await
            .unwrap()
            .is_none()
    );
    // Revoking twice returns the same receipt.
    assert_eq!(
        world
            .client
            .revoke_link(space, prepared.link)
            .await
            .unwrap(),
        revoked
    );
    shutdown(world).await;
}

/// `once` mode (§13.4): a `GET` returns only instructions and never consumes; one successful
/// `POST` returns the box and deletes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_once_link_is_redeemed_by_exactly_one_post_and_never_by_a_get() {
    let world = world().await;
    let made = made(&world, LinkLevel::L1, rtk_links::RetrievalMode::Once, None).await;
    // A preview bot's GET consumes nothing: it sees instructions, not a box.
    assert!(world.fetch(&made.url, false).await.is_err());
    assert_eq!(world.state(&made).await, State::Live);
    let boxed = world.fetch(&made.url, true).await.unwrap();
    let content = world.open(&made, &boxed, None).await.unwrap();
    assert!(Snapshot::is_snapshot(&content));
    assert_eq!(world.state(&made).await, State::Consumed);
    let second = world.fetch(&made.url, true).await.unwrap_err();
    assert_eq!(second.outcome(), Outcome::NotFound);
    shutdown(world).await;
}

/// L2 (§13.4): the passphrase layer is inside the identity layer and the passphrase never
/// leaves the client, so without it the fragment key alone opens nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_l2_link_opens_only_with_its_passphrase() {
    let world = world().await;
    let made = made(
        &world,
        LinkLevel::L2,
        rtk_links::RetrievalMode::Repeatable,
        Some("correct horse battery staple"),
    )
    .await;
    let boxed = world.fetch(&made.url, false).await.unwrap();
    assert!(world.open(&made, &boxed, None).await.is_err());
    assert!(world.open(&made, &boxed, Some("wrong")).await.is_err());
    let content = world
        .open(&made, &boxed, Some("correct horse battery staple"))
        .await
        .unwrap();
    assert!(Snapshot::is_snapshot(&content));
    // The passphrase is gone from the creator once the link is revoked.
    world
        .client
        .revoke_link(made.space, made.prepared.link)
        .await
        .unwrap();
    shutdown(world).await;
}

/// Declassification never overrides an author's restriction (§13.8): a message whose author did
/// not allow a snapshot is skipped, and the snapshot says it skipped it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_its_author_did_not_allow_is_skipped_and_the_snapshot_says_so() {
    let world = world().await;
    let (space, allowed) = space_with_message(&world, "allowed").await;
    let endpoint = &world.alice.endpoint;
    let info = endpoint.space_info(space).await.unwrap();
    // The default derivative policy of a message denies a snapshot.
    let outbox = endpoint
        .send_text(space, info.main_thread, "withheld".into())
        .await
        .unwrap();
    world.client.wait_accepted(outbox, WAIT).await.unwrap();
    let withheld = endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .rfind(|entry| entry.kind == rtk_types::Kind::Text)
        .unwrap()
        .message;
    assert_ne!(withheld, allowed);
    let mut input = view(space, vec![allowed, withheld], LinkLevel::L1, &world);
    input.mode = rtk_links::RetrievalMode::Repeatable;
    let prepared = {
        let slot = std::sync::Mutex::new(None);
        common::eventually(endpoint, || async {
            match endpoint
                .prepare_link(input.clone(), world.origin(), None)
                .await
            {
                Ok(value) => {
                    *slot.lock().unwrap() = Some(value);
                    true
                }
                Err(_) => false,
            }
        })
        .await;
        slot.into_inner().unwrap().unwrap()
    };
    assert_eq!(prepared.declaration.skipped, vec![withheld]);
    let created = world.client.create_link(prepared.link).await.unwrap();
    let made = Made {
        space,
        message: allowed,
        url: LinkCredential::parse(created.credential.as_ref().unwrap())
            .unwrap()
            .share_url()
            .unwrap()
            .to_string(),
        prepared,
        created,
    };
    let boxed = world.fetch(&made.url, false).await.unwrap();
    let snapshot = Snapshot::decode(&world.open(&made, &boxed, None).await.unwrap()).unwrap();
    assert_eq!(snapshot.messages.len(), 1);
    assert_eq!(snapshot.messages[0].message, allowed);
    assert_eq!(
        snapshot.skipped,
        vec![withheld],
        "the snapshot says what it skipped"
    );
    assert_eq!(made.created.summary.declaration.skipped, vec![withheld]);
    shutdown(world).await;
}

/// The rights ceiling (§13.5): no link can grant `invite`, and every link expires within its
/// level's maximum (§13.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_cannot_grant_a_ceiling_right_and_cannot_outlive_its_level() {
    let world = world().await;
    let (space, message) = space_with_message(&world, "x").await;
    let endpoint = &world.alice.endpoint;
    let mut input = view(space, vec![message], LinkLevel::L1, &world);
    input.rights = [rtk_policy::Right::new("invite").unwrap()].into();
    // The ceiling is refused before anything else is looked at.
    let error = endpoint
        .prepare_link(input.clone(), world.origin(), None)
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::PolicyDenied);
    let mut late = view(space, vec![message], LinkLevel::L1, &world);
    late.expiry = world.pki.now().saturating_add(DurationMs::from_days(40));
    let error = endpoint
        .prepare_link(late, world.origin(), None)
        .await
        .unwrap_err();
    assert!(
        matches!(error.outcome(), Outcome::BoundViolated { .. }),
        "{:?}",
        error.outcome()
    );
    shutdown(world).await;
}

/// The creator's endpoint ends serving (§13.8) when an included author tightens consent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tightening_by_an_included_author_ends_serving() {
    let world = world().await;
    let made = made(
        &world,
        LinkLevel::L1,
        rtk_links::RetrievalMode::Repeatable,
        None,
    )
    .await;
    assert!(world.serving(&made).await);
    assert!(world.client.enforce_links().await.unwrap().is_empty());
    let tightened = world
        .alice
        .endpoint
        .publish_derivative_consent(made.space, rtk_proto::DerivativeValue::Deny)
        .await
        .unwrap();
    world.client.wait_accepted(tightened, WAIT).await.unwrap();
    let ended = std::sync::Mutex::new(Vec::new());
    common::eventually(&world.alice.endpoint, || async {
        let found = world.client.enforce_links().await.unwrap();
        let mut ended = ended.lock().unwrap();
        ended.extend(found);
        !ended.is_empty()
    })
    .await;
    assert_eq!(*ended.lock().unwrap(), vec![made.prepared.link]);
    assert!(!world.serving(&made).await);
    assert_eq!(world.state(&made).await, State::ServingRevoked);
    // It stays ended: another sweep finds nothing to do.
    assert!(world.client.enforce_links().await.unwrap().is_empty());
    shutdown(world).await;
}

/// The creator's endpoint ends serving when its own authority is lost: its token is revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loss_of_the_creators_authority_ends_serving() {
    let world = world().await;
    let made = made(
        &world,
        LinkLevel::L1,
        rtk_links::RetrievalMode::Repeatable,
        None,
    )
    .await;
    assert!(world.serving(&made).await);
    let mut feeds = world.pki.feeds(2).statement;
    feeds.revoked_tokens = made
        .created
        .summary
        .declaration
        .creator_revocation_ids
        .clone();
    world
        .alice
        .endpoint
        .apply_feeds(rtk_proto::Signed::sign(feeds, &world.pki.broker).unwrap())
        .await
        .unwrap();
    assert_eq!(
        world.client.enforce_links().await.unwrap(),
        vec![made.prepared.link]
    );
    assert!(!world.serving(&made).await);
    assert_eq!(world.state(&made).await, State::ServingRevoked);
    shutdown(world).await;
}

/// A burn of an included message ends serving (§13.8, §8.4): the broker refuses at once, from
/// its own burn state, and the creator's endpoint records the ending.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_of_an_included_message_ends_serving() {
    let world = world().await;
    let made = made(
        &world,
        LinkLevel::L1,
        rtk_links::RetrievalMode::Repeatable,
        None,
    )
    .await;
    assert!(world.serving(&made).await);
    let request = world
        .alice
        .endpoint
        .request_burn(made.message)
        .await
        .unwrap();
    world.client.burn(request).await.unwrap();
    // The broker's own authority state refuses first.
    common::eventually(&world.alice.endpoint, || async {
        !world.serving(&made).await
    })
    .await;
    // The creator's endpoint applies the burn feed and then ends serving for the same cause.
    let ended = std::sync::Mutex::new(Vec::new());
    common::eventually(&world.alice.endpoint, || async {
        world.client.synchronize_burns().await.ok();
        let found = world.client.enforce_links().await.unwrap();
        let mut ended = ended.lock().unwrap();
        ended.extend(found);
        !ended.is_empty()
    })
    .await;
    assert_eq!(*ended.lock().unwrap(), vec![made.prepared.link]);
    shutdown(world).await;
}

// ---------------------------------------------------------------------------------------------
// Drop boxes (PRD §13.5, §13.8): a stranger deposits ciphertext, the creator's endpoint screens
// it into the room, and the broker redeems only once the screened message is in hand.
// ---------------------------------------------------------------------------------------------

async fn bare_space(world: &World) -> SpaceId {
    bare_space_of(world, SpaceTemplate::Team).await
}

async fn bare_space_of(world: &World, template: SpaceTemplate) -> SpaceId {
    let endpoint = &world.alice.endpoint;
    let space = endpoint
        .create_space(world.pki.template(template), SpaceKind::Group)
        .await
        .unwrap();
    endpoint.publish_space(&world.client, space).await.unwrap();
    world.client.register_endpoint_state().await.unwrap();
    world.client.flush();
    space
}

fn drop_input(space: SpaceId, level: LinkLevel, uses: u32, world: &World) -> LinkCreate {
    LinkCreate {
        space,
        level,
        verb: rtk_links::LinkVerb::Post,
        mode: rtk_links::RetrievalMode::Repeatable,
        messages: Vec::new(),
        expiry: world.pki.now().saturating_add(DurationMs::from_hours(2)),
        rights: Default::default(),
        paste: false,
        drop: Some(DropSpec {
            uses,
            secret_receiver: None,
        }),
    }
}

struct Dropbox {
    space: SpaceId,
    link: rtk_types::LinkId,
    url: String,
}

async fn made_drop(world: &World, input: LinkCreate, pass: Option<&str>) -> Dropbox {
    let endpoint = &world.alice.endpoint;
    let space = input.space;
    let pass = pass.map(|p| zeroize::Zeroizing::new(p.as_bytes().to_vec()));
    // The space's authority reaches this device with the broker's first deliveries.
    let slot = std::sync::Mutex::new(None);
    common::eventually(endpoint, || async {
        match endpoint
            .prepare_link(input.clone(), world.origin(), pass.clone())
            .await
        {
            Ok(value) => {
                *slot.lock().unwrap() = Some(value);
                true
            }
            Err(_) => false,
        }
    })
    .await;
    let prepared = slot.into_inner().unwrap().unwrap();
    let created = world.client.create_link(prepared.link).await.unwrap();
    let url = LinkCredential::parse(created.credential.as_ref().unwrap())
        .unwrap()
        .share_url()
        .unwrap()
        .to_string();
    Dropbox {
        space,
        link: prepared.link,
        url,
    }
}

impl World {
    /// What a stranger with `curl` and `age` does first: fetch the box with only the URL and
    /// open its descriptor, verified against the creator's certificate.
    async fn descriptor(&self, boxed: &Dropbox) -> rtk_links::dropbox::OpenedDropBox {
        let ciphertext = self.fetch(&boxed.url, false).await.unwrap();
        let fragment = OpenUrl::parse(&boxed.url).unwrap().fragment;
        let certificate = self
            .alice
            .endpoint
            .identity()
            .await
            .unwrap()
            .certificate
            .statement;
        rtk_links::dropbox::open_box(&ciphertext, &fragment, None, &certificate, boxed.link)
            .unwrap()
    }

    /// `curl --data-binary @deposit -H "Authorization: Bearer …" $URL`, with nobody screening.
    async fn post_only(
        &self,
        link: rtk_types::LinkId,
        bearer: Option<&str>,
        body: Vec<u8>,
    ) -> rtk_net::HttpResponse {
        let url = format!(
            "{}/l/{}",
            self.origin(),
            data_encoding::BASE32_NOPAD.encode(link.as_bytes())
        );
        let mut request = rtk_net::HttpRequest::new(
            http::Method::POST,
            Destination::parse(&url).unwrap(),
            zeroize::Zeroizing::new(body),
        );
        if let Some(bearer) = bearer {
            request.headers.insert(
                http::header::AUTHORIZATION,
                http::HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
            );
        }
        request.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/age"),
        );
        self.holder()
            .send(
                request,
                Limits {
                    absolute: DurationMs::from_secs(65),
                    ..Default::default()
                },
                rtk_net::SendProgress::default(),
            )
            .await
            .unwrap()
    }

    /// The same, while the receiving endpoint screens in the background as its driver would.
    async fn deposit(
        &self,
        link: rtk_types::LinkId,
        bearer: Option<&str>,
        body: Vec<u8>,
    ) -> rtk_net::HttpResponse {
        let drive = async {
            loop {
                let _ = self.client.drive_deposits().await;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        };
        tokio::select! {
            response = self.post_only(link, bearer, body) => response,
            () = drive => unreachable!("the driver runs until the deposit is answered"),
        }
    }

    async fn externals(&self, space: SpaceId) -> usize {
        self.alice
            .endpoint
            .history(space)
            .await
            .unwrap()
            .into_iter()
            .filter(|entry| entry.kind == rtk_types::Kind::External)
            .count()
    }

    async fn redemptions(&self, boxed: &Dropbox) -> u32 {
        self.client
            .link_get(boxed.space, boxed.link, self.origin())
            .await
            .unwrap()
            .redemptions
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_drop_box_screens_a_strangers_deposit_into_the_room_as_external() {
    let world = world().await;
    let space = bare_space(&world).await;
    let boxed = made_drop(&world, drop_input(space, LinkLevel::L1, 2, &world), None).await;
    let descriptor = world.descriptor(&boxed).await;
    assert!(!descriptor.receiver.secret);
    assert_eq!(descriptor.receiver.principal, world.alice.principal);
    let bearer = descriptor.credential.expose_for_redemption();
    let first = descriptor.seal_external(b"first deposit").unwrap();

    // Without the factor, or with another, the answer is the uniform not-found and nothing
    // is queued, redeemed or screened.
    assert_eq!(
        world
            .deposit(boxed.link, None, first.ciphertext.clone())
            .await
            .status,
        404
    );
    let stranger = rtk_links::dropbox::DepositCredential::generate(&mut rtk_crypto::OsRng);
    assert_eq!(
        world
            .deposit(
                boxed.link,
                Some(stranger.expose_for_redemption().as_str()),
                first.ciphertext.clone()
            )
            .await
            .status,
        404
    );
    assert_eq!(world.redemptions(&boxed).await, 0);

    // With the factor the receiving endpoint screens it into the room as kind `external`.
    let answer = world
        .deposit(boxed.link, Some(bearer.as_str()), first.ciphertext.clone())
        .await;
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    let committed: rtk_links::deposits::DepositCommitted =
        rtk_codec::from_slice(&answer.body).unwrap();
    let broker = world.pki.broker.verifying_key();
    committed.annotation.verify(&broker).unwrap();
    assert!(matches!(
        committed.receipt.verify(&broker).unwrap().subject(),
        rtk_proto::ReceiptSubject::Link { link, .. } if *link == boxed.link
    ));
    let visible = world
        .alice
        .endpoint
        .visible_message(committed.annotation.statement.message_ref())
        .await
        .unwrap();
    assert_eq!(visible.kind, rtk_types::Kind::External);
    match visible.payload {
        rtk_proto::Payload::External(external) => {
            assert_eq!(external.content, b"first deposit");
            assert_eq!(
                external.source,
                format!(
                    "link:{}",
                    data_encoding::BASE32_NOPAD.encode(boxed.link.as_bytes())
                )
            );
        }
        other => panic!("expected an external message, got {other:?}"),
    }
    assert_eq!(world.redemptions(&boxed).await, 1);

    // The same ciphertext again is the same deposit, not a second redemption.
    let replay = world
        .deposit(boxed.link, Some(bearer.as_str()), first.ciphertext.clone())
        .await;
    assert_eq!(replay.status, 200);
    let again: rtk_links::deposits::DepositCommitted = rtk_codec::from_slice(&replay.body).unwrap();
    assert_eq!(again.annotation, committed.annotation);
    assert_eq!(world.redemptions(&boxed).await, 1);

    // A second deposit uses the quota; a third finds the box spent.
    let second = descriptor.seal_external(b"second deposit").unwrap();
    assert_eq!(
        world
            .deposit(boxed.link, Some(bearer.as_str()), second.ciphertext)
            .await
            .status,
        200
    );
    assert_eq!(world.redemptions(&boxed).await, 2);
    let third = descriptor.seal_external(b"third deposit").unwrap();
    assert_eq!(
        world
            .deposit(boxed.link, Some(bearer.as_str()), third.ciphertext)
            .await
            .status,
        404
    );
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_drop_box_takes_no_deposit() {
    let world = world().await;
    let space = bare_space(&world).await;
    let boxed = made_drop(&world, drop_input(space, LinkLevel::L1, 4, &world), None).await;
    let descriptor = world.descriptor(&boxed).await;
    let bearer = descriptor.credential.expose_for_redemption();
    world.client.revoke_link(space, boxed.link).await.unwrap();
    let late = descriptor.seal_external(b"too late").unwrap();
    assert_eq!(
        world
            .deposit(boxed.link, Some(bearer.as_str()), late.ciphertext)
            .await
            .status,
        404
    );
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_deposit_reaches_the_custodian_hand_off_authenticated_by_its_depositor() {
    let world = world().await;
    let space = bare_space(&world).await;
    // The receiver's custodian prepared this key; the endpoint never holds the matching secret.
    let custodian = age::x25519::Identity::generate();
    let receiver = rtk_links::machine::DropReceiver {
        principal: world.alice.principal,
        age_recipient: custodian.to_public().to_string(),
        secret: true,
    };
    let mut input = drop_input(space, LinkLevel::L1, 2, &world);
    input.drop = Some(DropSpec {
        uses: 2,
        secret_receiver: Some(receiver),
    });
    let boxed = made_drop(&world, input, None).await;

    // The depositor opens the box natively and posts a deposit sealed to that key.
    let endpoint = &world.alice.endpoint;
    let info = endpoint
        .open_drop_box(&boxed.url, None, &world.holder())
        .await
        .unwrap();
    assert!(info.receiver.secret);
    assert_eq!(
        endpoint.known_drop_box(boxed.link).await.unwrap(),
        Some(info)
    );
    let sealed = age::encrypt(&custodian.to_public(), b"the sealed secret value").unwrap();
    let network = world.holder();
    let post = endpoint.post_deposit(
        boxed.link,
        sealed.clone(),
        rtk_types::RequestId::from_bytes([7; 16]),
        &network,
    );
    // What the receiver's custodian does: take the task, learn who deposited, ingest the sealed
    // ciphertext, and answer with a payload that names a handle and carries envelopes only.
    let custody = async {
        loop {
            let tasks = world.client.poll_secret_deposits(space).await.unwrap();
            if let Some(task) = tasks.into_iter().next() {
                assert_eq!(task.deposit.ciphertext, sealed);
                assert!(task.deposit.secret);
                let certificate = world.client.secret_depositor(&task).await.unwrap();
                assert_eq!(certificate.principal, world.alice.principal);
                let mut rng = rtk_crypto::SeededRng::from_u64(9);
                let key = rtk_crypto::X25519Secret::generate(&mut rng);
                let envelope =
                    rtk_crypto::hpke_seal(&key.public_key(), b"envelope", b"", b"value").unwrap();
                let payload = rtk_proto::SecretPayload {
                    handle: rtk_types::SecretHandle::new(
                        rtk_types::SecretHandleId::from_bytes([5; 16]),
                        "deposited token".into(),
                        rtk_types::SecretKind::Token,
                        Vec::new(),
                        None,
                        world.pki.now().saturating_add(DurationMs::from_days(1)),
                        Vec::new(),
                    ),
                    envelopes: vec![rtk_proto::SecretEnvelope {
                        device: world.alice.endpoint.device(),
                        custodian_key: key.public_key(),
                        envelope,
                    }],
                    policy: vec![1, 2, 3],
                };
                world
                    .client
                    .land_secret_deposit(task, certificate, payload)
                    .await
                    .unwrap();
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        // The held message goes out once the broker commits the redemption.
        loop {
            world.client.drive_deposits().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    let annotation = tokio::select! {
        annotation = post => annotation.unwrap(),
        () = custody => unreachable!("the custodian hand-off runs until the deposit is answered"),
    };
    let visible = world
        .alice
        .endpoint
        .visible_message(annotation.statement.message_ref())
        .await
        .unwrap();
    assert_eq!(visible.kind, rtk_types::Kind::Secret);
    assert_eq!(world.redemptions(&boxed).await, 1);
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_deposit_from_a_depositor_the_endpoint_cannot_authenticate_is_not_handed_over() {
    let world = world().await;
    let space = bare_space(&world).await;
    let custodian = age::x25519::Identity::generate();
    let receiver = rtk_links::machine::DropReceiver {
        principal: world.alice.principal,
        age_recipient: custodian.to_public().to_string(),
        secret: true,
    };
    let mut input = drop_input(space, LinkLevel::L1, 2, &world);
    input.drop = Some(DropSpec {
        uses: 2,
        secret_receiver: Some(receiver),
    });
    let boxed = made_drop(&world, input, None).await;
    let descriptor = world.descriptor(&boxed).await;
    let bearer = descriptor.credential.expose_for_redemption();
    // A poster with the box's factor but no principal the endpoint knows signs for a made-up
    // one: the task is queued, and the endpoint cannot resolve the depositor, so it never
    // reaches the custodian.
    let key = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(77),
        rtk_crypto::KeyClass::Device,
    );
    let depositor = rtk_types::PrincipalId::from_bytes([77; 16]);
    let ciphertext = age::encrypt(&custodian.to_public(), b"forged value").unwrap();
    let deposit = rtk_links::dropbox::Deposit {
        link: boxed.link,
        receiver: world.alice.principal,
        depositor: Some(depositor),
        secret: true,
        ciphertext,
    };
    let authorization = rtk_proto::Signed::sign(
        rtk_links::dropbox::DepositorAuthorization {
            link: boxed.link,
            depositor,
            device: rtk_types::DeviceId::from_bytes([77; 16]),
            digest: deposit.digest().unwrap(),
        },
        &key,
    )
    .unwrap();
    let body = rtk_codec::to_vec(&rtk_links::deposits::SecretDepositSubmission {
        deposit,
        authorization,
    })
    .unwrap();
    let probe = async {
        loop {
            let tasks = world.client.poll_secret_deposits(space).await.unwrap();
            if let Some(task) = tasks.into_iter().next() {
                let error = world.client.secret_depositor(&task).await.unwrap_err();
                assert_eq!(error.outcome(), Outcome::PolicyInputStale);
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    let post = world.deposit(boxed.link, Some(bearer.as_str()), body);
    // The poster is never told success: the custodian never ingests, so the broker times out.
    tokio::select! {
        () = probe => {}
        response = post => panic!("a forged depositor was answered: {}", response.status),
    }
    assert_eq!(world.redemptions(&boxed).await, 0);
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_screened_deposit_is_not_in_the_room_until_the_broker_has_committed_its_redemption() {
    let world = world().await;
    let space = bare_space(&world).await;
    let boxed = made_drop(&world, drop_input(space, LinkLevel::L1, 2, &world), None).await;
    let descriptor = world.descriptor(&boxed).await;
    let bearer = descriptor.credential.expose_for_redemption();
    let sealed = descriptor.seal_external(b"held until receipted").unwrap();
    let post = world.post_only(boxed.link, Some(bearer.as_str()), sealed.ciphertext);
    let steps = async {
        // The endpoint screens and offers the message; the broker commits the redemption.
        loop {
            world.client.screen_deposits().await.unwrap();
            if world.redemptions(&boxed).await == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        // The endpoint has not released the message, so it is not in the room however long its
        // outbox runs: a deposit never lands ahead of its receipt.
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert_eq!(world.externals(space).await, 0);
        world.client.release_deposits().await.unwrap();
    };
    let (response, ()) = tokio::join!(post, steps);
    assert_eq!(response.status, 200);
    assert_eq!(world.externals(space).await, 1);
    shutdown(world).await;
}

fn handle_input(space: SpaceId, world: &World) -> LinkCreate {
    LinkCreate {
        space,
        level: LinkLevel::L0,
        verb: rtk_links::LinkVerb::View,
        mode: rtk_links::RetrievalMode::Repeatable,
        messages: Vec::new(),
        expiry: world.pki.now().saturating_add(DurationMs::from_hours(2)),
        rights: Default::default(),
        paste: false,
        drop: None,
    }
}

impl World {
    /// A bare `GET` or `POST` of a public URL: all an R0 or R1 client does.
    async fn plain(&self, url: &str, post: bool) -> rtk_net::HttpResponse {
        let request = rtk_net::HttpRequest::new(
            if post {
                http::Method::POST
            } else {
                http::Method::GET
            },
            Destination::parse(url).unwrap(),
            zeroize::Zeroizing::new(Vec::new()),
        );
        self.holder()
            .send(request, Limits::default(), rtk_net::SendProgress::default())
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_l0_handle_serves_instructions_and_the_admission_key_to_every_reader_and_never_a_box() {
    let world = world().await;
    // A handle exists only while its space is unlisted or listed (§13.9).
    let space = bare_space_of(&world, SpaceTemplate::Paste).await;
    let endpoint = &world.alice.endpoint;
    // The first handle of a space publishes its admission key (§13.9); a second finds it.
    world.client.ensure_admission_key(space).await.unwrap();
    let key = endpoint.admission_public_key(space).await.unwrap();
    world.client.ensure_admission_key(space).await.unwrap();
    assert_eq!(endpoint.admission_public_key(space).await.unwrap(), key);

    let prepared = endpoint
        .prepare_link(handle_input(space, &world), world.origin(), None)
        .await
        .unwrap();
    let created = world.client.create_link(prepared.link).await.unwrap();
    assert!(
        created.credential.is_none(),
        "a handle has no key and no factor"
    );
    assert_eq!(created.summary.declaration.admission_key, Some(key.public));
    let advertised = data_encoding::BASE64URL_NOPAD.encode(&key.public.to_bytes());
    for post in [false, true] {
        let page = world.plain(&created.summary.public_url, post).await;
        assert_eq!(page.status, 200);
        let text = String::from_utf8(page.body.to_vec()).unwrap();
        assert!(text.contains("L0 grants no content or authority"), "{text}");
        assert!(
            text.contains(&advertised),
            "the page names the admission key"
        );
        assert!(!page.body.starts_with(b"age-encryption.org"));
    }
    // Stepping the space back to Private invalidates the handle for the future (§13.9) and no
    // new one is made, but the creator can still end the one it has.
    let policy = endpoint.managed_policy(space).await.unwrap();
    let (change, _) = endpoint
        .change_space_policy(
            space,
            policy.generation,
            rtk_sdk::space_management::PolicyChange {
                discoverability: Some(rtk_types::Discoverability::Private),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    world.client.wait_accepted(change, WAIT).await.unwrap();
    endpoint
        .publish_managed_policy(&world.client, space)
        .await
        .unwrap();
    assert_eq!(
        world.plain(&created.summary.public_url, false).await.status,
        404
    );
    let again = endpoint
        .prepare_link(handle_input(space, &world), world.origin(), None)
        .await;
    assert_eq!(
        again.err().map(|e| e.outcome()),
        Some(Outcome::PolicyDenied)
    );
    world
        .client
        .revoke_link(space, prepared.link)
        .await
        .unwrap();
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verb_is_refused_on_a_level_that_does_not_offer_it_with_the_policys_own_outcome() {
    let world = world().await;
    let space = bare_space_of(&world, SpaceTemplate::Paste).await;
    let endpoint = &world.alice.endpoint;
    let receiver = endpoint.publish_admission_receiver(space).await.unwrap();
    world.client.wait_accepted(receiver, WAIT).await.unwrap();
    let rotation = endpoint.rotate_admission_key(space).await.unwrap();
    world.client.wait_accepted(rotation, WAIT).await.unwrap();
    let refuse = |input: LinkCreate| {
        let endpoint = endpoint.clone();
        let origin = world.origin();
        async move {
            endpoint
                .prepare_link(input, origin, None)
                .await
                .err()
                .map(|error| error.outcome())
        }
    };
    // Post is offered on L1, L2 and (through the gateway) L3, never on a handle.
    let mut post_on_a_handle = handle_input(space, &world);
    post_on_a_handle.verb = rtk_links::LinkVerb::Post;
    post_on_a_handle.drop = Some(DropSpec {
        uses: 1,
        secret_receiver: None,
    });
    assert_eq!(refuse(post_on_a_handle).await, Some(Outcome::PolicyDenied));
    // Forms the PRD offers but this endpoint does not build are absent, not malformed.
    let mut gateway = handle_input(space, &world);
    gateway.level = LinkLevel::L3;
    assert_eq!(refuse(gateway).await, Some(Outcome::CapabilityAbsent));
    for verb in [rtk_links::LinkVerb::JoinGuest, rtk_links::LinkVerb::Enroll] {
        let mut ticket = drop_input(space, LinkLevel::L1, 1, &world);
        ticket.verb = verb;
        ticket.drop = None;
        assert_eq!(refuse(ticket).await, Some(Outcome::CapabilityAbsent));
    }
    // A drop box without a quota, or a snapshot with one, is malformed.
    let mut unbounded = drop_input(space, LinkLevel::L1, 1, &world);
    unbounded.drop = None;
    assert_eq!(refuse(unbounded).await, Some(Outcome::Malformed));
    shutdown(world).await;
}
