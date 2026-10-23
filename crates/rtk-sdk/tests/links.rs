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
use rtk_sdk::{BrokerClient, SpaceKind, WssConnector, links::LinkCreate, links::LinkCredential};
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
