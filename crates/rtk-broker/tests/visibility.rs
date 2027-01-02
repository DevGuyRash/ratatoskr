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
use rtk_types::{Generation, Outcome, RegistrationId, Seq, SpaceId};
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
async fn outlasts(
    client: &mut Client,
    space: SpaceId,
    slow: Duration,
    name: &str,
    ask: impl Fn(&Client) -> Frame,
) -> Result<(), String> {
    let (entered, mut roster) = tokio::sync::oneshot::channel();
    rtk_env::failpoints::pause_once("broker.visibility_roster", async move {
        let _ = entered.send(());
        std::future::pending().await
    });
    let (marked, mut decided) = tokio::sync::oneshot::channel();
    rtk_env::failpoints::pause_once(KNOWN, async move {
        let _ = marked.send(());
        tokio::time::sleep(slow).await;
    });
    let started = Instant::now();
    let frame = client.corr_frame(ask(client));
    let answer = client.call_frame(frame).await;
    let elapsed = started.elapsed();
    if roster.try_recv().is_err() || decided.try_recv().is_err() || elapsed < slow {
        return Err(format!(
            "{name} answered after {elapsed:?} with {:?}",
            refusal(&answer)
        ));
    }
    let correct = match name {
        "endpoint.feeds" => {
            rtk_codec::from_slice::<Signed<rtk_broker::endpoint_feeds::FeedSnapshot>>(&answer.body)
                .is_ok_and(|s| s.statement.spaces == [space] && s.statement.feeds.is_some())
        }
        "burn.sync" => rtk_codec::from_slice::<Signed<rtk_broker::burn_feed::Page>>(&answer.body)
            .is_ok_and(|s| s.statement.query.space == space),
        "endpoint.evidence" => {
            rtk_codec::from_slice::<rtk_broker::endpoint_evidence::EvidencePage>(&answer.body)
                .is_ok_and(|p| p.head.statement.space == space)
        }
        "approval consumption" => answer
            .open::<wire::ApprovalConsumptionStatus>()
            .is_ok_and(|s| !s.consumed),
        "bridge" | "link diagnosis" => refusal(&answer) == Some(Outcome::NotFound),
        "bridge handoffs" => answer
            .open::<wire::BridgeHandoffs>()
            .is_ok_and(|h| h == Default::default()),
        "authority heads" => answer
            .open::<wire::AuthorityHeads>()
            .is_ok_and(|s| !s.heads.is_empty()),
        "notify registration" | "webhook registration" => answer
            .open::<wire::NotifyStatus>()
            .is_ok_and(|s| !s.removed),
        "attachment" | "attachment of a message" => answer
            .open::<rtk_broker::blob::BlobChunk>()
            .is_ok_and(|b| b.index == 0 && !b.chunk.is_empty()),
        "another member's journal" | "own journal" => {
            answer.open::<wire::IdentityLog>().is_ok_and(|p| {
                p.progress
                    .is_some_and(|proof| proof.statement.through == p.through)
            })
        }
        "cursor" => answer
            .open::<rtk_proto::CursorEnd>()
            .is_ok_and(|e| e.space == space && e.through > Seq(0)),
        _ => false,
    };
    correct
        .then_some(())
        .ok_or_else(|| format!("{name} got {} {:?}", answer.op, refusal(&answer)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_may_take_longer_once_the_caller_is_known_to_see_it() {
    let _alone = ALONE.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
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
    // One file is not in a message yet, so its uploader names it alone. The other was sent.
    let mut uploads = Vec::new();
    for bytes in [b"a small file".as_slice(), b"a sent file"] {
        let (chunks, sealed) = rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, bytes).unwrap();
        let blob = sealed.ciphertext_hash;
        for (index, chunk) in chunks.iter().enumerate() {
            let put = BlobPut {
                cards: None,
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
        uploads.push(blob);
    }
    let (blob, sent) = (uploads[0], uploads[1]);
    let mut send = message(&alice.id, space, 1, &Spec::text(), b"with a file");
    attach(&mut alice, &mut send, &[(sent, None)], now()).await;
    let reply = alice.call(&send).await;
    let reply = open_or_refusal::<rtk_proto::SendAccepted>(&reply).unwrap();
    let target = reply.annotation.statement.message_ref();
    let sent = read_for(&mut alice, target, sent).await;

    let mut asked: Vec<(&str, Ask)> = Vec::new();
    let mut ask = |name, frame: Ask| asked.push((name, frame));
    ask(
        "endpoint.feeds",
        Box::new(move |client: &Client| {
            let query = FeedQuery {
                control_after: None,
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
                witnessed: None,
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
    #[cfg(feature = "gateway-links")]
    {
        let query = wire::LinkDiagnosticRead {
            after: 0,
            space,
            link: rtk_types::LinkId::from_bytes(random16()),
        };
        ask("link diagnosis", Box::new(wrapped(query)));
    }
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
    ask("attachment of a message", Box::new(wrapped(sent)));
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
        let answered = outlasts(&mut alice, space, slow, name, ask).await;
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
    let (broker, _, _) = counting::start_with(&env, options, Some(settings)).await;
    let cert = ca.issue("f.peers.test");
    let fake = FakePeer::connect(&site, &ca, &cert, key, None).await;
    wait_peered(&broker, fake.id).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    send_text(&mut alice, space, 0, b"a page").await;
    let read = CursorRead {
        space,
        after: Seq(0),
        max: 0,
    };
    let slow = Duration::from_millis(1500);
    outlasts(&mut alice, space, slow, "cursor", wrapped(read))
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
    for frame in [
        Frame::wrap(0, &read).unwrap(),
        Frame::wrap(
            0,
            &wire::IdentityLogRead {
                principal: alice.id.principal,
                after: 0,
                authority: None,
                space: None,
                org: Some(env.org.id),
            },
        )
        .unwrap(),
    ] {
        rtk_env::failpoints::pause_once(KNOWN, std::future::pending());
        let started = Instant::now();
        let frame = alice.corr_frame(frame);
        let corr = alice.send_frames(vec![frame]).await[0];
        let answer = alice.response_within(corr, 2 * WAIT).await.unwrap();
        assert_eq!(refusal(&answer), Some(Outcome::TargetUnavailable));
        assert!(started.elapsed() >= Duration::from_secs(30), "nothing hung");
    }
    let next = alice.call(&read).await;
    assert_eq!(refusal(&next), None);
    alice.close().await;
    broker.stop().await;
}

fn client_frame(client: &mut Client, body: &impl rtk_proto::FrameBody) -> Frame {
    client.corr_frame(Frame::wrap(0, body).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_cursor_releases_its_lane_after_a_stalled_page() {
    let _alone = ALONE.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    send_text(&mut alice, space, 0, b"the page").await;
    let read = CursorRead {
        space,
        after: Seq(0),
        max: 1,
    };
    let (seen, release) = primary.hold_before_page(space, Seq(1));
    let frame = client_frame(&mut alice, &read);
    let corr = alice.send_frames(vec![frame]).await[0];
    tokio::time::timeout(WAIT, seen).await.unwrap().unwrap();
    let answer = tokio::time::timeout(
        Duration::from_secs(40),
        alice.response_within(corr, 2 * WAIT),
    )
    .await
    .ok()
    .flatten();
    let cancelled = release.is_closed();
    let _ = release.send(());
    let outcome = answer.as_ref().and_then(refusal);
    alice.close().await;
    broker.stop().await;
    assert_eq!(
        (outcome, cancelled),
        (Some(Outcome::TargetUnavailable), true)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handoff_timeout_frees_the_actor_for_another_member() {
    let _alone = ALONE.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let next = wire::BridgeHandoffRead { space };
    bob.call(&next)
        .await
        .open::<wire::BridgeHandoffs>()
        .unwrap();
    // Stop only the admitted read inside the space actor. Leave its store and other callers live.
    let (entered, seen) = tokio::sync::oneshot::channel();
    let (release, held) = tokio::sync::oneshot::channel::<()>();
    rtk_env::failpoints::pause_once(KNOWN, async move {
        let _ = entered.send(());
        let _ = held.await;
    });
    let frame = client_frame(&mut alice, &next);
    let corr = alice.send_frames(vec![frame]).await[0];
    tokio::time::timeout(WAIT, seen).await.unwrap().unwrap();
    let reply = alice.response_within(corr, 2 * WAIT).await.unwrap();
    assert_eq!(refusal(&reply), Some(Outcome::TargetUnavailable));
    let answer = tokio::time::timeout(Duration::from_secs(5), bob.call(&next)).await;
    let _ = release.send(());
    alice.close().await;
    bob.close().await;
    broker.stop().await;
    answer
        .expect("another member still waits for the actor")
        .open::<wire::BridgeHandoffs>()
        .unwrap();
}
