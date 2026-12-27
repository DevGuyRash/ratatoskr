//! How long a look-up may take (§13.9). Until the broker knows that the caller may see what they ask
//! for, the answer comes within a fixed time. From then on a slow store costs a member nothing, and a
//! store that never answers does not hold the caller's place for as long as the session lasts. Each
//! operation says itself when it knows, so each is asked here. The search has its test in `posts.rs`, a
//! journal that a partner keeps in `federation.rs`, and the invited bridge in `rtk-bridges`.

mod common;

use common::peers::{FakePeer, PeerCa, Site, wait_peered};
use common::*;
use rtk_broker::blob::{BlobGet, BlobPut, BlobSeal};
use rtk_broker::endpoint_evidence::SyncRequest;
use rtk_broker::endpoint_feeds::FeedQuery;
use rtk_broker::wire;
use rtk_policy::Right;
use rtk_proto::{CursorRead, Frame, Signed, Statement};
use rtk_types::{Generation, LinkId, Outcome, RegistrationId, Seq, SpaceId};
use std::time::{Duration, Instant};

/// Whoever pauses the broker at a named point does it alone: the first visit of anybody counts.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Where the broker stops once an operation knows that the caller may see the answer.
const KNOWN: &str = "broker.visible";

type Ask = Box<dyn Fn(&Client) -> Frame>;

fn nonce() -> [u8; 32] {
    [random16(), random16()].concat().try_into().unwrap()
}

fn signed<T: Statement + serde::Serialize>(client: &Client, op: &str, statement: T) -> Frame {
    Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: op.into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(statement, &client.id.key).unwrap()).unwrap(),
    }
}

fn wrapped<B: rtk_proto::FrameBody>(body: B) -> impl Fn(&Client) -> Frame {
    move |_| Frame::wrap(0, &body).unwrap()
}

fn refusal(frame: &Frame) -> Option<Outcome> {
    let refused = frame.open::<rtk_proto::Refused>();
    refused.ok().map(|refused| refused.outcome)
}

async fn accepted<B: rtk_proto::FrameBody>(client: &mut Client, body: B) {
    let reply = client.call(&body).await;
    assert_eq!(refusal(&reply), None);
}

/// The answer to `ask` is the same when it takes `slow` longer from the moment the caller's right is
/// known. The roster read that the time limit makes on its own stalls as well, so that nothing but the
/// operation's own word can end the limit.
async fn outlasts<S>(
    client: &mut Client,
    primary: &counting::Counting<S>,
    space: SpaceId,
    slow: Duration,
    name: &str,
    ask: impl Fn(&Client) -> Frame,
) -> Result<(), String>
where
    counting::Counting<S>: Clone + Send + 'static,
{
    let frame = client.corr_frame(ask(client));
    let plain = refusal(&client.call_frame(frame).await);
    let until = Instant::now() + WAIT / 2;
    loop {
        let store = primary.clone();
        rtk_env::failpoints::pause_once(KNOWN, async move {
            let (_, roster) = store.hold_next_register_read(space);
            tokio::time::sleep(slow).await;
            let _ = roster.send(());
        });
        let started = Instant::now();
        let frame = client.corr_frame(ask(client));
        let answer = refusal(&client.call_frame(frame).await);
        if answer == plain && started.elapsed() >= slow {
            return Ok(());
        }
        // On a busy machine the decision itself can come too late. Then nothing was shown yet.
        if Instant::now() >= until {
            let took = started.elapsed();
            return Err(format!(
                "{name}: {answer:?} after {took:?} instead of {plain:?}"
            ));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_may_take_longer_once_the_caller_is_known_to_see_it() {
    let _alone = ALONE.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    // Others read a member's journal through a space once the log names the member's device and that
    // device has permitted it.
    let member = bob.id.clone();
    let named = wire::KtPublication {
        org: env.org.id,
        entry: kt_entry_of(member.principal, &member.credential, &[&member.certificate]),
        previous: None,
        journal: 0,
        issued_at: now(),
    };
    let publication = env.org.sign_kt(named);
    accepted(&mut bob, wire::KtPublish { publication }).await;
    upgrade_journal(&mut bob, &member, space, broker.id).await;
    let other = member.principal;
    bob.close().await;

    let notify = RegistrationId::from_bytes(random16());
    let declared = wire::NotifyDeclare {
        space,
        registration: notify,
    };
    accepted(&mut alice, declared).await;
    let mut policy = rtk_broker::SpacePolicy::new_private(alice.id.principal);
    policy.generation = Generation(2);
    let right = Right::new(rtk_broker::policy::rights::WEBHOOK_EGRESS).unwrap();
    policy.roles.get_mut("owner").unwrap().insert(right);
    accepted(&mut alice, wire::PolicyChange { space, policy }).await;
    let webhook = RegistrationId::from_bytes(random16());
    let declared = wire::WebhookDeclare {
        space,
        registration: webhook,
        ingest: false,
    };
    accepted(&mut alice, declared).await;
    let (chunks, sealed) =
        rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, b"a small file").unwrap();
    let blob = sealed.ciphertext_hash;
    for (index, chunk) in chunks.iter().enumerate() {
        let put = BlobPut {
            space,
            blob,
            index: index as u32,
            chunk: chunk.clone(),
        };
        accepted(&mut alice, put).await;
    }
    let seal = BlobSeal {
        space,
        blob,
        chunks: chunks.len() as u32,
    };
    accepted(&mut alice, seal).await;

    let mut asked: Vec<(&str, Ask)> = Vec::new();
    let mut ask = |name, frame: Ask| asked.push((name, frame));
    ask(
        "endpoint.feeds",
        Box::new(move |client: &Client| {
            let query = FeedQuery {
                nonce: nonce(),
                device: client.id.device,
                spaces: vec![space],
                cursors: Vec::new(),
            };
            signed(client, "endpoint.feeds", query)
        }),
    );
    ask(
        "burn.sync",
        Box::new(move |client: &Client| {
            let query = rtk_broker::burn_feed::Query {
                space,
                after: 0,
                nonce: nonce(),
            };
            signed(client, "burn.sync", query)
        }),
    );
    ask(
        "endpoint.evidence",
        Box::new(move |client: &Client| {
            let query = SyncRequest {
                space,
                nonce: nonce(),
                after: 0,
            };
            signed(client, "endpoint.evidence", query)
        }),
    );
    let query = wire::ApprovalConsumptionQuery {
        space,
        approval: rtk_proto::ApprovalDigest([7; 32]),
    };
    ask("approval consumption", Box::new(wrapped(query)));
    let query = wire::BridgeGet {
        space,
        registration: RegistrationId::from_bytes(random16()),
        device: alice.id.device,
    };
    ask("bridge", Box::new(wrapped(query)));
    let query = wire::BridgeHandoffRead { space };
    ask("bridge handoffs", Box::new(wrapped(query)));
    let query = wire::AuthorityHeadsRead { space, after: 0 };
    ask("authority heads", Box::new(wrapped(query)));
    let query = wire::LinkDiagnosticRead {
        space,
        link: LinkId::from_bytes(random16()),
    };
    ask("link diagnosis", Box::new(wrapped(query)));
    let query = wire::NotifyGet {
        space,
        registration: notify,
    };
    ask("notify registration", Box::new(wrapped(query)));
    let query = wire::WebhookGet {
        space,
        registration: webhook,
        after: Seq(0),
    };
    ask("webhook registration", Box::new(wrapped(query)));
    let query = BlobGet {
        space,
        blob,
        index: 0,
    };
    ask("attachment", Box::new(wrapped(query)));
    let query = wire::IdentityLogRead {
        principal: other,
        after: 0,
        authority: None,
        space: Some(space),
        org: Some(env.org.id),
    };
    ask("another member's journal", Box::new(wrapped(query)));
    let mut cut_off = Vec::new();
    for (name, ask) in asked {
        let slow = Duration::from_millis(600);
        let answered = outlasts(&mut alice, &primary, space, slow, name, ask).await;
        cut_off.extend(answered.err());
    }
    assert!(cut_off.is_empty(), "{cut_off:#?}");
    alice.close().await;
    broker.stop().await;
}

/// With partners the time limit covers cursor reads too, and is longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_page_may_take_longer_on_a_server_with_partners() {
    let _alone = ALONE.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let partner = Org::new(false);
    let ca = PeerCa::new();
    let site = Site::main(&env, &ca, "a.peers.test", env.org.id, "a.example");
    let key = FakePeer::key_below(site.id());
    let settings = rtk_broker::federation::FederationSettings {
        listen: site.address(),
        identity: site.cert.identity(),
        peers: vec![rtk_broker::federation::Peer {
            key: key.verifying_key(),
            name: "f.peers.test".into(),
            address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
            roots: vec![ca.root()],
            orgs: [partner.id].into(),
            kt: peer_kt([partner.id]),
            handle_domains: Default::default(),
        }],
    };
    let options = Start {
        trust: Some(vec![env.org.anchor.clone(), partner.anchor.clone()]),
        ..Start::default()
    };
    let (broker, primary, _) = counting::start_with(&env, options, Some(settings)).await;
    let cert = ca.issue("f.peers.test");
    let fake = FakePeer::connect(&site, &ca, &cert, key, None).await;
    wait_peered(&broker, fake.id).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    send_text(&mut alice, space, 0, b"a page").await;
    let read = CursorRead {
        space,
        after: Seq(0),
        max: 10,
    };
    let slow = Duration::from_millis(1500);
    outlasts(&mut alice, &primary, space, slow, "cursor", wrapped(read))
        .await
        .unwrap();
    alice.close().await;
    drop(fake);
    broker.stop().await;
}

/// A read that hangs after the decision ends too, and the caller's next request about the space runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_that_hangs_gives_its_place_back() {
    let _alone = ALONE.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    let read = wire::AuthorityHeadsRead { space, after: 0 };
    let until = Instant::now() + 2 * WAIT;
    loop {
        rtk_env::failpoints::pause_once(KNOWN, std::future::pending());
        let started = Instant::now();
        let frame = client_frame(&mut alice, &read);
        let corr = alice.send_frames(vec![frame]).await[0];
        let answer = alice.response_within(corr, 2 * WAIT).await.unwrap();
        assert_eq!(refusal(&answer), Some(Outcome::TargetUnavailable));
        // A decision that came too late on a busy machine shows nothing.
        if started.elapsed() >= Duration::from_secs(30) {
            break;
        }
        assert!(Instant::now() < until, "nothing hung");
    }
    let next = alice.call(&read).await;
    assert_eq!(refusal(&next), None);
    alice.close().await;
    broker.stop().await;
}

fn client_frame(client: &mut Client, body: &impl rtk_proto::FrameBody) -> Frame {
    client.corr_frame(Frame::wrap(0, body).unwrap())
}
