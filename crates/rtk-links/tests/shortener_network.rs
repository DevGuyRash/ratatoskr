mod common;
#[path = "../../rtk-net/tests/common/mod.rs"]
mod net;
use common::*;
use rtk_crypto::EffectKey;
use rtk_delivery::effect::*;
use rtk_links::{shortener::*, urls::*, *};
use rtk_net::{Destination, HttpRequest, HttpResponse, Limits, Network, Origin, SendProgress};
use rtk_proto::{ArgsCommitment, AttemptEvent, Signed};
use rtk_types::*;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

#[derive(Default)]
struct FakeState {
    rows: BTreeMap<String, (String, serde_json::Value)>,
    requests: Vec<(String, Vec<u8>)>,
    lose_next: bool,
    box_: Vec<u8>,
    revoked: bool,
    leak: Option<&'static str>,
    version: String,
}
struct Fake {
    origin: Origin,
    state: Arc<Mutex<FakeState>>,
    task: tokio::task::JoinHandle<()>,
}
impl Fake {
    async fn start(ca: &net::Ca) -> Self {
        let listener = net::listener().await;
        let origin = net::destination(&listener, "https", "/").origin().clone();
        let state = Arc::new(Mutex::new(FakeState {
            box_: cipher(),
            version: "4.4.0".into(),
            ..FakeState::default()
        }));
        let shared = state.clone();
        let origin_text = origin.as_str().to_owned();
        let acceptor = tokio_rustls::TlsAcceptor::from(ca.server());
        let task = tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(tcp).await.unwrap();
                let (headers, body) = net::read_http(&mut stream).await;
                let mut line = headers.lines().next().unwrap().split_whitespace();
                let method: http::Method = line.next().unwrap().parse().unwrap();
                let uri: http::Uri = line.next().unwrap().parse().unwrap();
                if let Some(response) = pages::serve_locator(&method, &uri) {
                    let headers: Vec<_> = response
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
                        .collect();
                    net::write_http(
                        &mut stream,
                        response.status().as_u16(),
                        &headers,
                        response.body(),
                    )
                    .await;
                    continue;
                }
                let (status, location, response, lose) = {
                    let mut state = shared.lock().unwrap();
                    let mut line = headers.lines().next().unwrap().split_whitespace();
                    let method = line.next().unwrap();
                    let path = line.next().unwrap();
                    state
                        .requests
                        .push((format!("{method} {path}"), body.clone()));
                    let key = headers
                        .lines()
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(n, _)| n.eq_ignore_ascii_case("x-api-key"))
                                .map(|(_, v)| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    let mut location = None;
                    let mut lose = false;
                    let (status, value) = if path.starts_with("/l/") {
                        if state.revoked {
                            (404, pages::NOT_FOUND.to_vec())
                        } else {
                            (200, state.box_.clone())
                        }
                    } else if !path.starts_with("/rest/") {
                        let slug = path.trim_start_matches('/');
                        if let Some((_, row)) = state.rows.get(slug) {
                            location = Some(row["longUrl"].as_str().unwrap().to_owned());
                            (302, vec![])
                        } else {
                            (404, vec![])
                        }
                    } else if path == "/rest/health" {
                        (
                            200,
                            serde_json::to_vec(&serde_json::json!({"version": state.version}))
                                .unwrap(),
                        )
                    } else if key.is_empty() {
                        (401, vec![])
                    } else if path == "/rest/v3/short-urls" && method == "POST" {
                        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let slug = value["customSlug"].as_str().unwrap().to_owned();
                        assert!(!value["longUrl"].as_str().unwrap().contains('#'));
                        assert!(value["maxVisits"].as_u64().unwrap() > 0);
                        assert!(value["validUntil"].as_str().unwrap().ends_with('Z'));
                        if let std::collections::btree_map::Entry::Vacant(entry) =
                            state.rows.entry(slug.clone())
                        {
                            let row = serde_json::json!({"shortCode":slug,"shortUrl":format!("{origin_text}/{slug}"),"longUrl":value["longUrl"],"meta":{"validUntil":value["validUntil"],"maxVisits":value["maxVisits"]},"hasRedirectRules":false});
                            entry.insert((key, row.clone()));
                            lose = state.lose_next;
                            state.lose_next = false;
                            (200, serde_json::to_vec(&row).unwrap())
                        } else {
                            // shlink v3 reports an occupied custom slug as a 400 problem,
                            // not only as a conventional HTTP 409 conflict.
                            (400, br#"{"type":"https://shlink.io/api/error/non-unique-slug","title":"Invalid custom slug","status":400}"#.to_vec())
                        }
                    } else if path.starts_with("/rest/v3/short-urls?") && method == "GET" {
                        let rows: Vec<_> = state
                            .rows
                            .values()
                            .filter(|(owner, _)| owner == &key || state.leak == Some("list"))
                            .map(|(_, r)| r.clone())
                            .collect();
                        (
                            200,
                            serde_json::to_vec(&serde_json::json!({"shortUrls":{"data":rows}}))
                                .unwrap(),
                        )
                    } else {
                        let slug = path
                            .strip_prefix("/rest/v3/short-urls/")
                            .unwrap_or("")
                            .split('/')
                            .next()
                            .unwrap();
                        match state.rows.get(slug).cloned() {
                            Some((owner, row))
                                if owner == key
                                    || state.leak
                                        == Some(if path.ends_with("/visits") {
                                            "visits"
                                        } else {
                                            method
                                        }) =>
                            {
                                if method == "DELETE" {
                                    if owner == key {
                                        state.rows.remove(slug);
                                    }
                                    (204, vec![])
                                } else {
                                    (200, serde_json::to_vec(&row).unwrap())
                                }
                            }
                            _ => (404, vec![]),
                        }
                    };
                    (status, location, value, lose)
                };
                if !lose {
                    let hs: Vec<_> = location
                        .as_ref()
                        .map(|v| vec![("location", v.as_str())])
                        .unwrap_or_default();
                    net::write_http(&mut stream, status, &hs, &response).await;
                }
            }
        });
        Self {
            origin,
            state,
            task,
        }
    }
    async fn stop(self) {
        self.task.abort();
        assert!(self.task.await.unwrap_err().is_cancelled());
    }
}
struct Custodian;
impl ShlinkCustodian for Custodian {
    async fn send(
        &self,
        network: &Network,
        key: &SecretHandle,
        mut request: BoundRequest,
        progress: SendProgress,
    ) -> Result<HttpResponse> {
        if request.request.method != http::Method::GET && request.permit.is_none() {
            return Err(Error::new(Outcome::JournalUnavailable, "no attempt"));
        }
        let value = if key.id().as_bytes()[0] == 1 {
            "principal-a"
        } else {
            "principal-b"
        };
        request
            .request
            .headers
            .insert("x-api-key", http::HeaderValue::from_static(value));
        Ok(network
            .send(request.request, Limits::webhook(), progress)
            .await?)
    }
}
fn handle(n: u8) -> SecretHandle {
    SecretHandle::new(
        SecretHandleId::from_bytes([n; 16]),
        "shlink".into(),
        SecretKind::Token,
        vec![],
        None,
        NOW.saturating_add(DurationMs::from_days(30)),
        vec![],
    )
}

fn checks() -> EffectChecks {
    EffectChecks {
        authority: Ok(()),
        budget: Ok(()),
        burn: Ok(()),
        consent: Ok(()),
        current_holder: device(),
        claim_generation: Generation(1),
        lease_expires: NOW.saturating_add(DurationMs::from_hours(1)),
        deadline: NOW.saturating_add(DurationMs::from_hours(1)),
        evidence_complete: true,
        broker_regressed: false,
    }
}
fn machine<A: serde::Serialize + ?Sized>(
    class: EffectClassification,
    effect: EffectId,
    op: &str,
    args: &A,
    origin: &Origin,
    journaled: bool,
) -> (EffectMachine, EffectKey) {
    let key = effect_key();
    let mut record = attempt(1);
    record.effect_id = effect;
    record.effect_class = class.class();
    record.args_commitment = ArgsCommitment(
        rtk_crypto::args_commitment(&key, op, args, &origin.as_str(), &effect).unwrap(),
    );
    let request = record.request_id;
    let event = AttemptEvent::new(
        Signed::sign(record, &signer()).unwrap(),
        None,
        Default::default(),
    )
    .unwrap();
    let mut m = EffectMachine::new(effect, request, class).unwrap();
    let event = m
        .prepare(
            event,
            &SignerBinding {
                device: device(),
                key: signer().verifying_key(),
            },
            &key,
            op,
            args,
            &origin.as_str(),
            &checks(),
            NOW,
        )
        .unwrap();
    if journaled {
        m.journal_result(event.dedup_key().unwrap(), JournalResult::DurableApplied)
            .unwrap();
    }
    (m, key)
}
async fn probe(
    network: &Network,
    origin: &Origin,
    method: http::Method,
    path: &str,
    key: &'static str,
) -> HttpResponse {
    let mut request = HttpRequest::new(
        method,
        Destination::parse(&format!("{}{path}", origin.as_str())).unwrap(),
        Zeroizing::new(vec![]),
    );
    request
        .headers
        .insert("x-api-key", http::HeaderValue::from_static(key));
    network
        .send(request, Limits::webhook(), SendProgress::default())
        .await
        .unwrap()
}

#[tokio::test]
async fn shlink_journal_boundary_retries_key_isolation_and_native_fragment_hygiene() {
    let ca = net::Ca::new();
    let server = Fake::start(&ca).await;
    let network = net::network(
        &ca,
        std::slice::from_ref(&server.origin),
        net::FakeDns::loopback(),
    );
    let endpoint = EndpointShlink::attach(
        server.origin.clone(),
        handle(1),
        creator(),
        Custodian,
        Hosting::OwnInstance,
        true,
        DurationMs::from_days(30),
    )
    .unwrap();
    assert_eq!(endpoint.classification().unwrap().class(), EffectClass::E2);
    let mut s = spec(41, LinkLevel::L1, LinkVerb::View);
    s.shortener = Some(server.origin.as_str().into());
    let plan = machine::prepare(s.clone(), &authority_for(&s), NOW, &registry()).unwrap();
    let long = PublicLinkUrl::new(server.origin.clone(), id(41)).unwrap();
    let effect = EffectId::from_bytes([44; 32]);
    let command = endpoint
        .prepare(plan.declaration(), &long, effect, 12)
        .unwrap();
    let (mut blocked, key) = machine(
        endpoint.classification().unwrap(),
        effect,
        "shortener.create",
        &command,
        &server.origin,
        false,
    );
    assert!(
        endpoint
            .create(
                &network,
                &command,
                EffectCall {
                    machine: &mut blocked,
                    key: &key,
                    checks: &checks(),
                    now: NOW
                }
            )
            .await
            .is_err()
    );
    assert!(server.state.lock().unwrap().requests.is_empty());
    let (mut m, key) = machine(
        endpoint.classification().unwrap(),
        effect,
        "shortener.create",
        &command,
        &server.origin,
        true,
    );
    let short = endpoint
        .create(
            &network,
            &command,
            EffectCall {
                machine: &mut m,
                key: &key,
                checks: &checks(),
                now: NOW,
            },
        )
        .await
        .unwrap();
    let (mut retry, key) = machine(
        endpoint.classification().unwrap(),
        effect,
        "shortener.create",
        &command,
        &server.origin,
        true,
    );
    assert_eq!(
        endpoint
            .create(
                &network,
                &command,
                EffectCall {
                    machine: &mut retry,
                    key: &key,
                    checks: &checks(),
                    now: NOW
                }
            )
            .await
            .unwrap()
            .as_str(),
        short.as_str()
    );
    assert_eq!(server.state.lock().unwrap().rows.len(), 1);
    let other = EndpointShlink::attach(
        server.origin.clone(),
        handle(2),
        PrincipalId::from_bytes([99; 16]),
        Custodian,
        Hosting::OwnInstance,
        true,
        DurationMs::from_days(30),
    )
    .unwrap();
    for leak in ["GET", "list", "PATCH", "DELETE", "visits"] {
        server.state.lock().unwrap().leak = Some(leak);
        assert!(
            conformance(&endpoint, &other, &network, &command, &server.origin, true)
                .await
                .is_err(),
            "probe must catch {leak}"
        );
    }
    server.state.lock().unwrap().leak = None;
    let proof = conformance(&endpoint, &other, &network, &command, &server.origin, false)
        .await
        .unwrap();
    assert_eq!(proof.version(), "4.4.0");
    assert!(
        EndpointShlink::attach(
            server.origin.clone(),
            handle(2),
            creator(),
            Custodian,
            Hosting::SharedOperator(proof.clone()),
            true,
            DurationMs::from_days(30)
        )
        .is_err()
    );
    let shared = EndpointShlink::attach(
        server.origin.clone(),
        handle(1),
        creator(),
        Custodian,
        Hosting::SharedOperator(proof),
        true,
        DurationMs::from_days(30),
    )
    .unwrap();
    server.state.lock().unwrap().version = "4.5.0".into();
    assert!(shared.lookup(&network, &command).await.is_err());
    server.state.lock().unwrap().version = "4.4.0".into();
    assert!(shared.lookup(&network, &command).await.unwrap().is_some());
    // Reconciliation binds the long URL even when every other shlink field is correct.
    server
        .state
        .lock()
        .unwrap()
        .rows
        .get_mut(command.slug())
        .unwrap()
        .1["longUrl"] = serde_json::json!("https://other.example/l/AAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert!(endpoint.lookup(&network, &command).await.is_err());
    server
        .state
        .lock()
        .unwrap()
        .rows
        .get_mut(command.slug())
        .unwrap()
        .1["longUrl"] = serde_json::json!(long.as_str());
    // Native redirect handling carries the fragment only in the client's zeroizing object.
    let fragment = Fragment::generate(server.origin.clone());
    let url = fragment.share(short.as_str()).unwrap();
    let mut open = OpenUrl::parse(&url).unwrap();
    let fetched = client::fetch_box(&network, &mut open, false).await;
    // Shared-origin shorteners still resolve a noncanonical slug to the pinned /l path.
    assert!(fetched.is_ok());
    let url = fragment.share(long.as_str()).unwrap();
    let mut open = OpenUrl::parse(&url).unwrap();
    client::fetch_box(&network, &mut open, false).await.unwrap();
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|(target, body)| !target.contains('#')
                && !String::from_utf8_lossy(body).contains("AGE-SECRET"))
    );
    // Broker revocation wins even while the short mapping remains.
    server.state.lock().unwrap().revoked = true;
    assert_eq!(
        client::fetch_box(&network, &mut open, false)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotFound
    );
    let delete_effect = EffectId::from_bytes([45; 32]);
    let (mut m, key) = machine(
        endpoint.classification().unwrap(),
        delete_effect,
        "shortener.delete",
        short.as_str(),
        &server.origin,
        true,
    );
    endpoint
        .delete(
            &network,
            &short,
            EffectCall {
                machine: &mut m,
                key: &key,
                checks: &checks(),
                now: NOW,
            },
        )
        .await
        .unwrap();
    assert!(endpoint.lookup(&network, &command).await.unwrap().is_none());
    let e3 = EndpointShlink::attach(
        server.origin.clone(),
        handle(1),
        creator(),
        Custodian,
        Hosting::OwnInstance,
        false,
        DurationMs::ZERO,
    )
    .unwrap();
    assert_eq!(e3.classification().unwrap().class(), EffectClass::E3);
    for verb in [LinkVerb::JoinGuest, LinkVerb::Enroll] {
        let mut d = plan.declaration().clone();
        d.verb = verb;
        assert!(endpoint.prepare(&d, &long, effect, 1).is_err());
    }
    assert!(PublicLinkUrl::parse(&format!("{}/r", server.origin.as_str())).is_err());
    // Lost response after the fake has committed is uncertain; lookup reconciles it.
    server.state.lock().unwrap().lose_next = true;
    let effect = EffectId::from_bytes([46; 32]);
    let command = endpoint
        .prepare(plan.declaration(), &long, effect, 1)
        .unwrap();
    let (mut m, key) = machine(
        endpoint.classification().unwrap(),
        effect,
        "shortener.create",
        &command,
        &server.origin,
        true,
    );
    assert_eq!(
        endpoint
            .create(
                &network,
                &command,
                EffectCall {
                    machine: &mut m,
                    key: &key,
                    checks: &checks(),
                    now: NOW
                }
            )
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    assert!(endpoint.lookup(&network, &command).await.unwrap().is_some());
    server.stop().await;
}

#[tokio::test]
async fn locator_pages_are_byte_identical_over_real_tls() {
    let ca = net::Ca::new();
    let server = Fake::start(&ca).await;
    let network = net::network(
        &ca,
        std::slice::from_ref(&server.origin),
        net::FakeDns::loopback(),
    );
    for path in ["/r", "/r/anything", "/r?ignored=yes"] {
        let response = probe(&network, &server.origin, http::Method::GET, path, "").await;
        assert_eq!(response.body.as_slice(), pages::LOCATOR_PAGE.as_bytes());
        assert_eq!(response.status, http::StatusCode::OK);
        assert_eq!(response.headers["referrer-policy"], "no-referrer");
        assert_eq!(response.headers["cache-control"], "no-store");
        assert_eq!(response.headers["x-robots-tag"], "noindex");
        assert_eq!(
            response.headers["content-security-policy"],
            pages::locator_page().headers()["content-security-policy"]
        );
        assert!(!response.headers.contains_key("set-cookie"));
    }
    server.stop().await;
}

async fn conformance(
    owner: &EndpointShlink<Custodian>,
    other: &EndpointShlink<Custodian>,
    network: &Network,
    command: &ShortenCommand,
    origin: &Origin,
    personal_only: bool,
) -> Result<IsolationConformance> {
    let (mut edit, ek) = machine(
        other.classification()?,
        EffectId::from_bytes([80; 32]),
        "shortener.probe-edit",
        command.slug(),
        origin,
        true,
    );
    let (mut delete, dk) = machine(
        other.classification()?,
        EffectId::from_bytes([81; 32]),
        "shortener.probe-delete",
        command.slug(),
        origin,
        true,
    );
    let dir = tempfile::tempdir().unwrap();
    let listing = dir.path().join("qualification.json");
    let result = owner
        .qualify_shared(
            &listing,
            network,
            other,
            command,
            EffectCall {
                machine: &mut edit,
                key: &ek,
                checks: &checks(),
                now: NOW,
            },
            EffectCall {
                machine: &mut delete,
                key: &dk,
                checks: &checks(),
                now: NOW,
            },
        )
        .await;
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(listing).unwrap()).unwrap();
    assert_eq!(record["version"], "4.4.0");
    assert_eq!(record["origin"], origin.as_str());
    assert_eq!(
        record["hosting"],
        if personal_only {
            "personal-only"
        } else {
            "shared-operator"
        }
    );
    result
}
