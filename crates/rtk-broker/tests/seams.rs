//! The seams other services plug into (§13.4, §15.1, §17.3): link fetches through a link
//! service, socketless members through frame sinks, and the bounded worker pools both run in.
//! The services here are test doubles holding the `rtk-links` and `rtk-webhooks` contracts; what
//! is proven is the broker's side: URL rules, headers, the uniform not-found, the frames a
//! socketless member gets, and that a failing sink holds only its share of its own pool while
//! sequencing goes on. Every scenario runs on SQLite and on PostgreSQL over real TLS 1.3.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rtk_broker::config::Limits;
use rtk_broker::wire::{AuthorityAck, RevokeSubmit};
use rtk_broker::{FrameSink, LinkAnswer, LinkRequest, LinkResponse, LinkService, PoolClass};
use rtk_proto::{Cursor, Frame, RevocationId, RevocationTarget};
use rtk_types::{DeviceId, Outcome, Seq, SpaceId};

on_both! {
    links_are_served_through_the_link_service_behind_one_uniform_not_found => links;
    every_locator_opens_one_static_page => locator_page;
    a_registered_service_is_negotiated_and_reached => frame_service;
    services_commit_their_authority_events_journal_first => hosted_authority;
    a_socketless_member_gets_its_frames_through_a_sink => socketless_member;
    failing_sinks_hold_only_their_share_of_their_own_pool => pool_isolation;
}

/// `GET /r` (§6.12, DM-6.12-R-PAGE) answers every web-form locator with one static page, byte for
/// byte, whatever follows `/r` (the locator itself stays in the fragment, which never reaches
/// the server); the page runs no script and loads nothing, and only `GET` is served.
async fn locator_page(env: Env) {
    let broker = env.start(Start::default()).await;
    let https = Https::new(broker.addr, &env.ca);
    let baseline = https.request("GET", "/r", Vec::new(), &[]).await;
    assert_eq!(baseline.status, 200);
    let page = String::from_utf8(baseline.body.clone()).unwrap();
    assert!(page.contains("rtk open"));
    assert!(
        !page.to_lowercase().contains("<script"),
        "no script reads the fragment"
    );
    assert!(!page.contains("src="), "nothing is loaded");
    assert_eq!(baseline.headers["referrer-policy"], "no-referrer");
    assert_eq!(
        baseline.headers["content-security-policy"],
        "default-src 'none'"
    );
    for path in ["/r/", "/r/k1.c2VhbGVk", "/r?utm=1", "/r/nested/path?x=y"] {
        let reply = https.request("GET", path, Vec::new(), &[]).await;
        assert_eq!(reply.status, 200, "{path}");
        assert_eq!(reply.body, baseline.body, "{path}");
        for name in [
            "content-type",
            "cache-control",
            "referrer-policy",
            "x-robots-tag",
        ] {
            assert_eq!(
                reply.headers.get(name),
                baseline.headers.get(name),
                "{path} {name}"
            );
        }
    }
    let not_found = https.request("GET", "/no-such-page", Vec::new(), &[]).await;
    for (method, path) in [("POST", "/r"), ("GET", "/rx")] {
        let reply = https.request(method, path, Vec::new(), &[]).await;
        assert_eq!(reply.status, 404, "{method} {path}");
        assert_eq!(reply.body, not_found.body);
    }
    broker.stop().await;
}

/// A frame service double for `link.l1` `link.create`: answers with the capabilities its
/// request's session selected, and counts its calls.
#[derive(Default)]
struct Creator {
    calls: AtomicUsize,
}

impl rtk_broker::FrameService for Creator {
    fn handle(
        &self,
        request: rtk_broker::ServiceRequest,
    ) -> Pin<Box<dyn Future<Output = Vec<Frame>> + Send + '_>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(request.frame.op, "link.create");
            let selected: Vec<String> = request
                .selection
                .ids
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect();
            vec![Frame {
                cap: request.frame.cap.clone(),
                op: "link.created".into(),
                corr: 0,
                body: rtk_codec::to_vec(&(request.caller.device, selected)).unwrap(),
            }]
        })
    }
}

/// A service registered for an optional capability (§23.4) is offered by the broker, so a
/// session that offers it too selects it and reaches the service through it; a session that did
/// not select it gets `capability-absent` and the service is not called. A capability that is
/// not registered and active cannot be registered for a service at all.
async fn frame_service(env: Env) {
    let l1: rtk_types::CapabilityId = "link.l1".parse().unwrap();
    let creator = Arc::new(Creator::default());
    let broker = env
        .start(Start {
            services: vec![(l1.clone(), "link.create", creator.clone())],
            ..Start::default()
        })
        .await;
    let request = |client: &mut Client| {
        client.corr_frame(Frame {
            cap: "link.l1".parse().unwrap(),
            op: "link.create".into(),
            corr: 0,
            body: Vec::new(),
        })
    };
    let id = env.org.identity();
    let mut selecting =
        Client::connect_offering(broker.addr, &env.ca, &id, std::slice::from_ref(&l1)).await;
    let frame = request(&mut selecting);
    let reply = selecting.call_frame(frame).await;
    assert_eq!(reply.op, "link.created");
    let (device, selected): (DeviceId, Vec<String>) = rtk_codec::from_slice(&reply.body).unwrap();
    assert_eq!(
        device, id.device,
        "the service sees the authenticated caller"
    );
    assert!(selected.contains(&"link.l1".to_owned()), "{selected:?}");
    assert_eq!(creator.calls.load(Ordering::SeqCst), 1);
    selecting.close().await;

    let mut plain = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let frame = request(&mut plain);
    let reply = plain.call_frame(frame).await;
    assert_eq!(refused(&reply), Outcome::CapabilityAbsent);
    assert_eq!(
        creator.calls.load(Ordering::SeqCst),
        1,
        "not reached without selection"
    );
    plain.close().await;

    let mut router = rtk_broker::Router::default();
    let unknown: rtk_types::CapabilityId = "no.such.capability".parse().unwrap();
    assert!(
        router.register(unknown, "op", creator.clone()).is_err(),
        "an unregistered capability is never offered"
    );
    router.register(l1, "op", creator.clone()).unwrap();
    broker.stop().await;
}

/// A link service double holding the `rtk-links` contract for revocation: it serves its links
/// until the authority journal says they ended, and its frame service ends a link (or removes a
/// webhook registration) through the broker's authority journal.
struct Revocable {
    links: Mutex<std::collections::BTreeMap<String, (SpaceId, rtk_types::LinkId)>>,
}

struct Published;
impl rtk_broker::registration::DeclarationPublisher for Published {
    async fn publish(
        &self,
        space: SpaceId,
        _: &rtk_proto::ControlPayload,
    ) -> rtk_broker::BrokerResult<rtk_types::MessageRef> {
        Ok(rtk_types::MessageRef {
            space,
            seq: Seq(1),
            header_digest: rtk_types::HeaderDigest::from_bytes([1; 32]),
        })
    }
}

impl LinkService for Revocable {
    fn serve(&self, request: LinkRequest) -> Pin<Box<dyn Future<Output = LinkAnswer> + Send + '_>> {
        Box::pin(async move {
            let known = self.links.lock().unwrap().get(&request.id).copied();
            let Some((space, link)) = known else {
                return LinkAnswer::NotFound;
            };
            match request.authority.link_ended(space, link).await {
                Ok(None) => LinkAnswer::Served(LinkResponse {
                    content_type: "text/plain".into(),
                    body: Bytes::from_static(b"live"),
                }),
                // Ended, or its state cannot be read: never served.
                _ => LinkAnswer::NotFound,
            }
        })
    }
}

impl rtk_broker::FrameService for Revocable {
    fn handle(
        &self,
        request: rtk_broker::ServiceRequest,
    ) -> Pin<Box<dyn Future<Output = Vec<Frame>> + Send + '_>> {
        Box::pin(async move {
            let (space, id): (SpaceId, [u8; 16]) =
                rtk_codec::from_slice(&request.frame.body).unwrap();
            if request.frame.op == "registration.replay" {
                let mut after = 0;
                let mut found = None;
                loop {
                    let events = request
                        .authority
                        .committed(rtk_proto::Scope::Space(space), after, 1)
                        .await
                        .unwrap();
                    if events.is_empty() {
                        break;
                    }
                    for event in events {
                        after = event.head.position;
                        if let rtk_broker::AuthorityChange::Core(change) = event.change
                            && let rtk_proto::AuthorityEvent::RegistrationRemoved {
                                registration,
                                ..
                            } = *change
                            && registration.as_bytes() == &id
                        {
                            found = Some(event.head.position);
                        }
                    }
                }
                let state = request
                    .authority
                    .registration_removed(space, rtk_types::RegistrationId::from_bytes(id))
                    .await
                    .unwrap();
                assert_eq!(state.is_some(), found.is_some());
                return vec![Frame {
                    cap: request.frame.cap,
                    op: "replayed".into(),
                    corr: 0,
                    body: rtk_codec::to_vec(&found).unwrap(),
                }];
            }
            let acked = match request.frame.op.as_str() {
                "link.revoke" => {
                    request
                        .authority
                        .end_link(
                            space,
                            rtk_types::LinkId::from_bytes(id),
                            rtk_proto::LinkEnd::Revoked,
                        )
                        .await
                }
                _ => {
                    use rtk_webhooks::registration::RegistrationJournal as _;
                    let registration = rtk_types::RegistrationId::from_bytes(id);
                    let journal = rtk_broker::registration::RegistrationJournal::new(
                        request.authority.clone(),
                        space,
                        registration,
                        rtk_proto::RegistrationKind::Webhook,
                        Published,
                    );
                    let declaration = rtk_proto::ControlPayload::Domain {
                        name: "fixture.sealed".into(),
                        body: vec![],
                    };
                    journal.declare(&declaration).await.unwrap();
                    assert!(
                        journal
                            .remove(&rtk_proto::AuthorityEvent::RegistrationRemoved {
                                space,
                                registration,
                                kind: rtk_proto::RegistrationKind::Bridge,
                            })
                            .await
                            .is_err(),
                        "a bound journal cannot remove another registration kind"
                    );
                    journal
                        .remove(&rtk_proto::AuthorityEvent::RegistrationRemoved {
                            space,
                            registration,
                            kind: rtk_proto::RegistrationKind::Webhook,
                        })
                        .await
                        .unwrap();
                    assert!(
                        journal.declare(&declaration).await.is_err(),
                        "a removed registration cannot republish"
                    );
                    request
                        .authority
                        .remove_registration(
                            space,
                            registration,
                            rtk_proto::RegistrationKind::Webhook,
                        )
                        .await
                }
            };
            let body = match acked {
                Ok(ack) => rtk_codec::to_vec(&Some(ack.position)).unwrap(),
                Err(error) => rtk_codec::to_vec(&Option::<u64>::None)
                    .unwrap()
                    .into_iter()
                    .chain(
                        rtk_types::HasOutcome::outcome(&error)
                            .to_string()
                            .into_bytes(),
                    )
                    .collect(),
            };
            vec![Frame {
                cap: request.frame.cap.clone(),
                op: "done".into(),
                corr: 0,
                body,
            }]
        })
    }
}

/// A hosted service commits the authority events it owns through the broker (§19 categories
/// 10 and 11): a link's revocation and a webhook registration's removal are journal-first in
/// their space's scope, in force once acknowledged (the link is no longer served), and still in
/// force after the broker restarts, from the journal; a space the broker does not sequence is
/// the uniform not-found.
async fn hosted_authority(env: Env) {
    let l1: rtk_types::CapabilityId = "link.l1".parse().unwrap();
    let service = Arc::new(Revocable {
        links: Mutex::new(Default::default()),
    });
    let start = || Start {
        links: Some(service.clone()),
        services: vec![
            (l1.clone(), "link.revoke", service.clone()),
            (l1.clone(), "registration.remove", service.clone()),
            (l1.clone(), "registration.replay", service.clone()),
        ],
        ..Start::default()
    };
    let broker = env.start(start()).await;
    let owner_id = env.org.identity();
    let mut owner =
        Client::connect_offering(broker.addr, &env.ca, &owner_id, std::slice::from_ref(&l1)).await;
    let space = create_space(&mut owner).await;
    let link = rtk_types::LinkId::from_bytes(random16());
    service
        .links
        .lock()
        .unwrap()
        .insert("revocable".into(), (space, link));
    let https = Https::new(broker.addr, &env.ca);
    assert_eq!(
        https
            .request("GET", "/l/revocable", Vec::new(), &[])
            .await
            .status,
        200
    );

    let call = |client: &mut Client, op: &str, space: SpaceId, id: [u8; 16]| {
        client.corr_frame(Frame {
            cap: "link.l1".parse().unwrap(),
            op: op.into(),
            corr: 0,
            body: rtk_codec::to_vec(&(space, id)).unwrap(),
        })
    };
    let frame = call(&mut owner, "link.revoke", space, *link.as_bytes());
    let reply = owner.call_frame(frame).await;
    let position: Option<u64> = rtk_codec::from_slice(&reply.body).unwrap();
    assert!(position.is_some(), "acknowledged once journaled");
    let gone = https.request("GET", "/l/revocable", Vec::new(), &[]).await;
    assert_eq!(gone.status, 404, "a revoked link is not served");
    let registration = random16();
    let frame = call(&mut owner, "registration.remove", space, registration);
    let reply = owner.call_frame(frame).await;
    let removed: Option<u64> = rtk_codec::from_slice(&reply.body).unwrap();
    assert!(removed.is_some());
    let other_registration = random16();
    let frame = call(&mut owner, "registration.remove", space, other_registration);
    let reply = owner.call_frame(frame).await;
    let other_removed: Option<u64> = rtk_codec::from_slice(&reply.body).unwrap();
    assert!(other_removed.is_some());
    let elsewhere = call(
        &mut owner,
        "link.revoke",
        SpaceId::from_bytes(random16()),
        random16(),
    );
    let reply = owner.call_frame(elsewhere).await;
    assert!(
        String::from_utf8_lossy(&reply.body).contains("not-found"),
        "a space this broker does not sequence"
    );
    let journaled = env
        .query_count(
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            &[SqlParam::Bytes(
                rtk_codec::to_vec(&rtk_proto::Scope::Space(space)).unwrap(),
            )],
        )
        .await;
    assert_eq!(journaled, 4, "the policy, the link's end and both removals");
    owner.close().await;
    broker.stop().await;

    let broker = env.start(start()).await;
    let mut owner =
        Client::connect_offering(broker.addr, &env.ca, &owner_id, std::slice::from_ref(&l1)).await;
    for (id, position) in [(registration, removed), (other_registration, other_removed)] {
        let frame = call(&mut owner, "registration.replay", space, id);
        let reply = owner.call_frame(frame).await;
        assert_eq!(
            rtk_codec::from_slice::<Option<u64>>(&reply.body).unwrap(),
            position,
            "every independent removal survives service replay"
        );
    }
    owner.close().await;
    let https = Https::new(broker.addr, &env.ca);
    assert_eq!(
        https
            .request("GET", "/l/revocable", Vec::new(), &[])
            .await
            .status,
        404,
        "still revoked after a restart"
    );
    broker.stop().await;
}

/// A link service double: `rep` is a `repeatable` box (every `GET` serves it), `once` a
/// `once` box (a `GET` gets instructions, the first `POST` the box, later ones nothing),
/// `slow` waits until released, `busy` takes no more, and what is posted to `deposit*` is answered
/// once somebody took it; anything else is unknown.
struct Boxes {
    redeemed: AtomicBool,
    calls: AtomicUsize,
    posted: Mutex<Vec<Bytes>>,
    release: tokio::sync::Semaphore,
    taken: Arc<tokio::sync::Semaphore>,
}

impl Default for Boxes {
    fn default() -> Self {
        Self {
            redeemed: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
            posted: Mutex::new(Vec::new()),
            release: tokio::sync::Semaphore::new(0),
            taken: Arc::new(tokio::sync::Semaphore::new(0)),
        }
    }
}

impl LinkService for Boxes {
    fn serve(&self, request: LinkRequest) -> Pin<Box<dyn Future<Output = LinkAnswer> + Send + '_>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = |content_type: &str, body: &'static [u8]| {
                LinkAnswer::Served(LinkResponse {
                    content_type: content_type.into(),
                    body: Bytes::from_static(body),
                })
            };
            match (request.id.as_str(), request.post) {
                ("rep", false) => answer("application/octet-stream", b"age-box:rep"),
                ("once", false) => answer("text/plain; charset=utf-8", b"POST to redeem"),
                ("once", true) => {
                    self.posted.lock().unwrap().push(request.body);
                    if self.redeemed.swap(true, Ordering::SeqCst) {
                        LinkAnswer::NotFound
                    } else {
                        answer("application/octet-stream", b"age-box:once")
                    }
                }
                ("slow", _) => {
                    self.release.acquire().await.unwrap().forget();
                    answer("text/plain", b"late")
                }
                ("busy", true) => LinkAnswer::Busy,
                (id, true) if id.starts_with("deposit") => {
                    let taken = self.taken.clone();
                    let says = |body: &'static [u8]| LinkResponse {
                        content_type: "text/plain".into(),
                        body: Bytes::from_static(body),
                    };
                    LinkAnswer::Later {
                        answer: Box::pin(async move {
                            taken.acquire().await.unwrap().forget();
                            LinkAnswer::Served(says(b"taken"))
                        }),
                        meanwhile: says(b"waiting"),
                    }
                }
                _ => LinkAnswer::NotFound,
            }
        })
    }

    fn interrupted(&self) -> LinkAnswer {
        LinkAnswer::Served(LinkResponse {
            content_type: "text/plain".into(),
            body: Bytes::from_static(b"perhaps"),
        })
    }
}

/// The response's headers other than `date`.
fn headers_without_date(reply: &Reply) -> Vec<(String, Vec<u8>)> {
    let mut headers: Vec<_> = reply
        .headers
        .iter()
        .filter(|(name, _)| *name != http::header::DATE)
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect();
    headers.sort();
    headers
}

/// Link fetches (LINK-13.4-RETRIEVAL, LINK-13.4-UNIFORM-NOTFOUND): a `repeatable` box serves on
/// every `GET`; a `once` box answers a `GET` with instructions and serves exactly one of eight
/// concurrent `POST`s; every answer carries the no-referrer, noindex and no-store headers. An
/// unknown link, a redeemed one, a malformed ID and a URL with a query (which would carry a
/// credential) all get one not-found, identical to every other in status, headers and body and
/// held to the same floor, and a query never reaches the service. A link that stalls fills only
/// its caller's share of the links pool: the next fetch from there is refused `overloaded` while
/// other links serve, and while this one is fetched from another address. Posters that wait for somebody else's decision hold no worker, however many they are.
/// Without a link service every link is not found.
async fn links(env: Env) {
    let boxes = Arc::new(Boxes::default());
    let broker = env
        .start(Start {
            links: Some(boxes.clone()),
            ..Start::default()
        })
        .await;
    let share = Limits::default().pool_per_sink;
    let https = Https::new(broker.addr, &env.ca);
    for _ in 0..2 {
        let reply = https.request("GET", "/l/rep", Vec::new(), &[]).await;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"age-box:rep");
        let header = |name: &str| {
            reply
                .headers
                .get(name)
                .map(|v| v.to_str().unwrap().to_owned())
        };
        assert_eq!(header("referrer-policy").as_deref(), Some("no-referrer"));
        assert_eq!(header("x-robots-tag").as_deref(), Some("noindex"));
        assert_eq!(header("cache-control").as_deref(), Some("no-store"));
        assert!(header("strict-transport-security").is_some());
        assert!(header("location").is_none(), "never a redirect");
    }
    let instructions = https.request("GET", "/l/once", Vec::new(), &[]).await;
    assert_eq!(instructions.status, 200);
    assert_eq!(instructions.body, b"POST to redeem");

    let redemptions = (0..8u8).map(|i| {
        let https = &https;
        async move { https.request("POST", "/l/once", vec![i; 32], &[]).await }
    });
    let replies = futures::future::join_all(redemptions).await;
    let served: Vec<_> = replies.iter().filter(|reply| reply.status == 200).collect();
    assert_eq!(served.len(), 1, "exactly one redemption");
    assert_eq!(served[0].body, b"age-box:once");
    assert_eq!(
        boxes.posted.lock().unwrap().len(),
        8,
        "each POST body reached the service"
    );

    let baseline = https.request("GET", "/v1/unknown", Vec::new(), &[]).await;
    assert_eq!(baseline.status, 404);
    let calls = boxes.calls.load(Ordering::SeqCst);
    let mut not_found = replies
        .iter()
        .filter(|reply| reply.status != 200)
        .collect::<Vec<_>>();
    assert_eq!(not_found.len(), 7);
    let mut probes = Vec::new();
    for (method, path) in [
        ("GET", "/l/unknown"),
        ("POST", "/l/unknown"),
        ("POST", "/l/once"),
        ("GET", "/l/a.b"),
        ("GET", "/l/rep?key=secret"),
        ("GET", &format!("/l/{}", "x".repeat(129))),
    ] {
        let started = tokio::time::Instant::now();
        let reply = https.request(method, path, Vec::new(), &[]).await;
        assert!(
            started.elapsed() >= Duration::from_millis(25),
            "{method} {path} is held to the uniform time"
        );
        probes.push(reply);
    }
    not_found.extend(probes.iter());
    for reply in not_found {
        assert_eq!(reply.status, baseline.status);
        assert_eq!(headers_without_date(reply), headers_without_date(&baseline));
        assert_eq!(reply.body, baseline.body);
    }
    assert_eq!(
        boxes.calls.load(Ordering::SeqCst),
        calls + 3,
        "malformed IDs and queries never reach the service"
    );

    let stalled: Vec<_> = (0..share)
        .map(|_| {
            let https = Https::new(broker.addr, &env.ca);
            tokio::spawn(async move { https.request("GET", "/l/slow", Vec::new(), &[]).await })
        })
        .collect();
    let deadline = tokio::time::Instant::now() + WAIT;
    while boxes.calls.load(Ordering::SeqCst) < calls + 3 + share {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the stalled fetches arrived"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let refused = https.request("GET", "/l/slow", Vec::new(), &[]).await;
    assert_eq!(refused.status, 503, "past the link's share of the pool");
    assert_eq!(refused.body, b"overloaded");
    assert!(refused.headers.contains_key("retry-after"));
    let other = https.request("GET", "/l/rep", Vec::new(), &[]).await;
    assert_eq!(other.status, 200, "other links still serve");
    let mut neighbour = Https::new(broker.addr, &env.ca);
    neighbour.local_address = Some([127, 0, 0, 2].into());
    let calls = boxes.calls.load(Ordering::SeqCst);
    let served = neighbour.request("GET", "/l/slow", Vec::new(), &[]);
    let release = async {
        while boxes.calls.load(Ordering::SeqCst) == calls {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        boxes.release.add_permits(share + 1);
    };
    let (served, ()) = tokio::time::timeout(WAIT, async { tokio::join!(served, release) })
        .await
        .expect("another address has a share of its own");
    assert_eq!(served.status, 200);
    for stalled in stalled {
        assert_eq!(stalled.await.unwrap().status, 200);
    }

    let calls = boxes.calls.load(Ordering::SeqCst);
    let workers = Limits::default().pool_workers;
    let posters: Vec<_> = (0..=workers)
        .map(|n| {
            let https = Https::new(broker.addr, &env.ca);
            tokio::spawn(async move {
                let path = format!("/l/deposit{n}");
                https.request("POST", &path, vec![1], &[]).await
            })
        })
        .collect();
    let deadline = tokio::time::Instant::now() + WAIT;
    while boxes.calls.load(Ordering::SeqCst) < calls + workers + 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "every post reaches the service while the others wait"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let other = https.request("GET", "/l/rep", Vec::new(), &[]).await;
    assert_eq!(other.status, 200, "waiting posters stall no other link");
    boxes.taken.add_permits(workers + 1);
    for poster in posters {
        let reply = poster.await.unwrap();
        assert_eq!((reply.status, reply.body.as_slice()), (200, &b"taken"[..]));
    }
    let busy = https.request("POST", "/l/busy", vec![1], &[]).await;
    assert_eq!(busy.status, 503);
    assert!(busy.headers.contains_key("retry-after"));
    // A poster still waiting when the broker stops is told what is true, not "not found".
    let https = Https::new(broker.addr, &env.ca);
    let calls = boxes.calls.load(Ordering::SeqCst);
    let left = tokio::spawn(async move { https.request("POST", "/l/deposit", vec![1], &[]).await });
    // Nor is one whose post the service was still busy with; a reader only found nothing.
    let busy = |method: &'static str, body: Vec<u8>| {
        let https = Https::new(broker.addr, &env.ca);
        tokio::spawn(async move { https.request(method, "/l/slow", body, &[]).await })
    };
    let (posting, reading) = (busy("POST", vec![1]), busy("GET", Vec::new()));
    while boxes.calls.load(Ordering::SeqCst) < calls + 3 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    broker.stop().await;
    let left = left.await.unwrap();
    assert_eq!((left.status, left.body.as_slice()), (200, &b"waiting"[..]));
    let posting = posting.await.unwrap();
    assert_eq!(
        (posting.status, posting.body.as_slice()),
        (200, &b"perhaps"[..])
    );
    assert_eq!(reading.await.unwrap().status, 404);

    let plain = env.start(Start::default()).await;
    let reply = Https::new(plain.addr, &env.ca)
        .request("GET", "/l/rep", Vec::new(), &[])
        .await;
    assert_eq!(reply.status, 404);
    assert_eq!(reply.body, baseline.body);
    plain.stop().await;
}

/// A sink double: it records what it is handed (or hangs, never taking anything).
struct Recorder {
    key: Vec<u8>,
    hang: bool,
    frames: tokio::sync::mpsc::Sender<(DeviceId, Frame)>,
}

impl Recorder {
    fn new(key: &[u8], hang: bool) -> (Arc<Self>, tokio::sync::mpsc::Receiver<(DeviceId, Frame)>) {
        let (frames, received) = tokio::sync::mpsc::channel(1_024);
        (
            Arc::new(Self {
                key: key.to_vec(),
                hang,
                frames,
            }),
            received,
        )
    }
}

impl FrameSink for Recorder {
    fn key(&self) -> Vec<u8> {
        self.key.clone()
    }

    fn deliver(
        &self,
        device: DeviceId,
        frames: Vec<Frame>,
        _: rtk_broker::Authority,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async move {
            if self.hang {
                std::future::pending::<()>().await;
            }
            for frame in frames {
                if self.frames.send((device, frame)).await.is_err() {
                    return false;
                }
            }
            true
        })
    }
}

/// Items a sink received for `device`, until one at `seq` arrives.
async fn sunk_through(
    received: &mut tokio::sync::mpsc::Receiver<(DeviceId, Frame)>,
    device: DeviceId,
    seq: u64,
) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    while items.last().is_none_or(|item| item.seq() < seq) {
        let (to, frame) = tokio::time::timeout(WAIT, received.recv())
            .await
            .expect("the sink receives within the wait")
            .expect("the sink is attached");
        assert_eq!(to, device);
        items.extend(Item::from_frame(&frame));
    }
    items
}

fn from(space: SpaceId, after: u64) -> Vec<Cursor> {
    vec![Cursor {
        space,
        after: Seq(after),
    }]
}

/// A socketless member (TRN-5-MEMBER-WEBHOOK: the broker side of the member delivery webhook)
/// gets, through its sink, the frames a WSS session carries: its Welcome and every message in
/// order, with the broker's annotations. A second sink for the device is refused
/// `device-duplicate` without flagging it; when the device connects the sink session ends and
/// the connection is no clone; a sink attached again resumes from the member's cursor; a
/// non-member's subscription is refused; revoking the device ends its sink session.
async fn socketless_member(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let member = env.org.identity();
    let spare = env.org.device_of(member.principal);
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let space = create_space(&mut owner).await;
    let added = add_members(&mut owner, space, 0, &[&member]).await;

    let (sink, mut received) = Recorder::new(b"https://member.example/hook", false);
    let attached = broker
        .running
        .attach_sink(PoolClass::Webhooks, &member, from(space, 0), sink)
        .await
        .expect("a member's sink attaches");
    let first = send_text(&mut owner, space, 1, b"one").await;
    let second = send_text(&mut owner, space, 1, b"two").await;
    let seq = second.annotation.statement.seq.0;
    let got = sunk_through(&mut received, member.device, seq).await;
    assert!(matches!(got[0], Item::Welcome(_)));
    assert_eq!(got[0].seq(), added);
    assert_seqs(
        &got[1..],
        &broker.key,
        &[first.annotation.statement.seq.0, seq],
    );
    assert_eq!(got[2].body().unwrap(), b"two");

    let (again, _) = Recorder::new(b"https://member.example/hook", false);
    assert_eq!(
        broker
            .running
            .attach_sink(PoolClass::Webhooks, &member, from(space, seq), again)
            .await
            .err(),
        Some(Outcome::DeviceDuplicate)
    );
    let connected = Client::connect(broker.addr, &env.ca, &member).await;
    assert_eq!(
        attached.ended().await,
        Outcome::TimedOut,
        "the connection takes over"
    );
    connected.close().await;

    let (sink, mut received) = Recorder::new(b"https://member.example/hook", false);
    let attached = broker
        .running
        .attach_sink(PoolClass::Webhooks, &member, from(space, seq), sink)
        .await
        .expect("attached again after the connection closed");
    let third = send_text(&mut owner, space, 1, b"three").await;
    let got = sunk_through(
        &mut received,
        member.device,
        third.annotation.statement.seq.0,
    )
    .await;
    assert_seqs(&got, &broker.key, &[third.annotation.statement.seq.0]);

    let (stranger_sink, _) = Recorder::new(b"https://stranger.example/hook", false);
    let stranger = env.org.identity();
    assert_eq!(
        broker
            .running
            .attach_sink(
                PoolClass::Webhooks,
                &stranger,
                from(space, 0),
                stranger_sink
            )
            .await
            .err(),
        Some(Outcome::NotFound)
    );

    let mut spare_client = Client::connect(broker.addr, &env.ca, &spare).await;
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: member.principal,
            device: member.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    open_or_refusal::<AuthorityAck>(&spare_client.call(&revoke).await).unwrap();
    assert_eq!(attached.ended().await, Outcome::PolicyDenied);
    spare_client.close().await;
    owner.close().await;
    broker.stop().await;
}

/// Worker pool isolation (SEC-15.1-WORKER-POOLS, the broker side of AT-SCL-8): fifty member
/// sinks that never answer fill the webhooks pool's workers and queue, and every sink past
/// them is ended `overloaded` at once; meanwhile acceptance latency stays as it was without
/// them, and a sink in another pool (bridges) still gets its frames.
async fn pool_isolation(env: Env) {
    let limits = Limits {
        compute_threads: 2,
        pool_workers: 4,
        pool_queue: 4,
        ..Limits::default()
    };
    let broker = env
        .start(Start {
            limits,
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let members: Vec<Identity> = (0..51).map(|_| env.org.identity()).collect();
    let space = create_space(&mut owner).await;
    let refs: Vec<&Identity> = members.iter().collect();
    add_members(&mut owner, space, 0, &refs).await;

    async fn latencies(owner: &mut Client, space: SpaceId, count: usize) -> Vec<Duration> {
        let mut out = Vec::new();
        for i in 0..count {
            let started = tokio::time::Instant::now();
            send_text(owner, space, 1, format!("m{i}").as_bytes()).await;
            out.push(started.elapsed());
        }
        out.sort();
        out
    }
    let baseline = latencies(&mut owner, space, 30).await;

    let mut sessions = Vec::new();
    for (i, member) in members[..50].iter().enumerate() {
        let (sink, _received) = Recorder::new(format!("https://sink{i}.example/").as_bytes(), true);
        sessions.push(
            broker
                .running
                .attach_sink(PoolClass::Webhooks, member, from(space, 0), sink)
                .await
                .expect("attached"),
        );
    }
    let mut overloaded = 0;
    for session in &sessions {
        if let Ok(reason) = tokio::time::timeout(QUIET, session.ended()).await {
            assert_eq!(reason, Outcome::Overloaded);
            overloaded += 1;
        }
    }
    assert_eq!(overloaded, 42, "four run, four wait, the rest are refused");

    let (bridge, mut bridged) = Recorder::new(b"platform.example", false);
    let bridge_member = &members[50];
    let _bridge = broker
        .running
        .attach_sink(PoolClass::Bridges, bridge_member, from(space, 0), bridge)
        .await
        .expect("a bridge sink attaches");
    let with_sinks = latencies(&mut owner, space, 30).await;
    let last = send_text(&mut owner, space, 1, b"last").await;
    let got = sunk_through(
        &mut bridged,
        bridge_member.device,
        last.annotation.statement.seq.0,
    )
    .await;
    assert_eq!(
        got.last().unwrap().body().unwrap(),
        b"last",
        "the bridges pool is unaffected"
    );

    let median = |sorted: &[Duration]| sorted[sorted.len() / 2];
    assert!(
        median(&with_sinks) <= median(&baseline) * 3 + Duration::from_millis(20)
            && *with_sinks.last().unwrap() < Duration::from_secs(2),
        "acceptance unchanged within noise: {baseline:?} then {with_sinks:?}"
    );
    owner.close().await;
    broker.stop().await;
}
