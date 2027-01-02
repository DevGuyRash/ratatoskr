//! Bound HTTP uses through the custodian against the `acme` fake of Appendix G, over TLS on
//! loopback with rtk-testkit's test CA: the credential placed at the pinned origin, typed
//! projections, journaled E3 effects and their crash recovery, concurrency, scrubbing, exchange
//! with a twin, twin-gated reads, and the charged credential predicate.
mod common;

use common::*;
use rtk_crypto::{KeyClass, SigningKey, rand_core::OsRng};
use rtk_custodian::adapter::ParamMap;
use rtk_custodian::protocol::{
    AttemptReport, ExchangeEnd, ExchangeSpec, GateAnswer, GateCall, IngestAnswer, TwinExchange,
    UseAnswer, UseCall,
};
use rtk_custodian::serve::answer_gate;
use rtk_custodian::{Custodian, LedgerEvent};
use rtk_proto::custody::AndonScope;
use rtk_proto::{ExtKey, ExternalClass, IngestOrigin, Signed, UseEffect, UseResult};
use rtk_secrets::policy::{Destination, Parameter, ParameterRule, UseClause, UsePolicy};
use rtk_types::{
    AttemptId, DurationMs, EffectClass, Generation, MraClass, Outcome, RequestId, SecretKind,
    Timestamp, UseClass,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The `acme` destination: bearer keys it accepts, and the misbehaviors a test asks for.
#[derive(Default)]
struct Acme {
    keys: Vec<String>,
    /// Tokens the issuer hands out for codes `c1` and `c2`.
    issued: Vec<String>,
    /// `get_order`'s `total_cents` reflects the key's first digit.
    reflect: bool,
    /// Override `get_order`'s reply for each credential independently.
    read_replies: BTreeMap<String, serde_json::Value>,
    /// Of every four reads the first two disagree and the last two fail.
    failing_reissue: Option<usize>,
    /// `create_order` returns this as the order `id`.
    echo: Option<String>,
    redirect: bool,
    oversize: bool,
    order_refusal: Option<u16>,
    hangup: bool,
    /// The one key whose requests are read and never answered.
    unanswered: Option<String>,
    delay_ms: u64,
    /// While set, orders meet in flight: the first one's answer waits on it until the next
    /// order arrives, which releases it.
    meet: Option<Arc<tokio::sync::Notify>>,
    meeting: bool,
    orders: u64,
    twin_scope: Option<String>,
    lose_second: bool,
    pause_reads: Option<Arc<tokio::sync::Notify>>,
    close_calls: usize,
    omit_subject: bool,
    omit_scope: bool,
    /// The account's API keys as `GET /v1/keys` lists them, by issuer identifier.
    listed: Vec<String>,
    /// `GET /v1/keys` fails.
    listing_fails: bool,
}

fn acme(state: Arc<Mutex<Acme>>) -> impl Fn(&Seen) -> Reply + Send + Sync + 'static {
    move |seen| {
        let mut s = state.lock().unwrap();
        if seen.method == "POST" && seen.path == "/close" {
            s.close_calls += 1;
            if s.close_calls == 2 {
                return Reply::Hangup;
            }
            let form = std::str::from_utf8(&seen.body).unwrap();
            let key = form
                .strip_prefix("idempotency_key=")
                .unwrap()
                .split('&')
                .next()
                .unwrap();
            return Reply::Json(200, json!({"idempotency_key":key,"credential":"revoked"}));
        }
        if seen.method == "POST" && seen.path == "/token" {
            let body = String::from_utf8_lossy(&seen.body).into_owned();
            let code = body
                .split('&')
                .find_map(|kv| kv.strip_prefix("code="))
                .unwrap_or_default();
            let number = code.strip_prefix('c').and_then(|n| n.parse::<usize>().ok());
            let index = number.and_then(|n| n.checked_sub(1));
            let Some((index, token)) =
                index.and_then(|index| Some((index, s.issued.get(index)?.clone())))
            else {
                return Reply::Json(400, json!({"error": "invalid_grant"}));
            };
            s.keys.push(token.clone());
            if index == 1 && s.lose_second {
                return Reply::Hangup;
            }
            return Reply::Json(
                200,
                json!({"access_token": token, "token_type": "bearer", "expires_in": 3600, "sub":if s.omit_subject { None } else { Some("account-1") }, "scope":if s.omit_scope { None } else { Some(if index == 1 { s.twin_scope.as_deref().unwrap_or("orders:read") } else { "orders:read" }) }}),
            );
        }
        let key = seen
            .authorization
            .as_deref()
            .and_then(|a| a.strip_prefix("Bearer "))
            .map(str::to_owned);
        let Some(key) = key.filter(|k| s.keys.contains(k)) else {
            return Reply::Json(401, json!({"error": "unauthorized"}));
        };
        if s.hangup || s.unanswered.as_ref() == Some(&key) {
            return Reply::Hangup;
        }
        let reply = if let Some(order) = seen.path.strip_prefix("/v1/orders/") {
            if let Some(count) = s.failing_reissue.as_mut() {
                *count += 1;
                if (*count - 1) % 4 >= 2 {
                    return Reply::Json(500, json!({"error": "unavailable"}));
                }
            }
            if let Some(body) = s.read_replies.get(&key) {
                return Reply::Json(200, body.clone());
            }
            let cents = if s.reflect {
                i64::from(key.as_bytes()[5] - b'0')
            } else {
                4200
            };
            Reply::Json(
                200,
                json!({"id": order, "status": "paid", "total_cents": cents, "items": ["sku-1"],
                       "request_id": data_encoding::HEXLOWER.encode(&random16())}),
            )
        } else if seen.path == "/v1/orders" && seen.method == "POST" {
            if let Some(status) = s.order_refusal {
                return Reply::Json(status, json!({}));
            }
            if s.hangup {
                return Reply::Hangup;
            }
            if s.redirect {
                return Reply::Raw(
                    302,
                    vec![("location", "https://elsewhere.test/".into())],
                    vec![],
                );
            }
            if s.oversize {
                return Reply::Json(201, json!({"outcome": "created", "id": "x".repeat(70_000)}));
            }
            s.orders += 1;
            let id = s
                .echo
                .clone()
                .unwrap_or_else(|| format!("ord-{}", s.orders));
            let reply = Reply::Json(201, json!({"outcome": "created", "id": id}));
            if let Some(meet) = s.meet.clone() {
                s.meeting = !s.meeting;
                if s.meeting {
                    return Reply::Wait(meet, Box::new(reply));
                }
                meet.notify_one();
            }
            reply
        } else if seen.path == "/v1/keys" && seen.method == "GET" {
            if s.listing_fails {
                return Reply::Json(500, json!({"error": "unavailable"}));
            }
            let keys: Vec<_> = s.listed.iter().map(|id| json!({"id": id})).collect();
            Reply::Json(200, json!({"keys": keys}))
        } else if let Some(prefix) = seen.path.strip_prefix("/v1/keys/verify-prefix/") {
            Reply::Json(200, json!({"match": key.starts_with(prefix)}))
        } else {
            Reply::Json(404, json!({"error": "not found"}))
        };
        if seen.path.starts_with("/v1/orders/")
            && let Some(pause) = s.pause_reads.take()
        {
            return Reply::Wait(pause, Box::new(reply));
        }
        match s.delay_ms {
            0 => reply,
            ms => Reply::Delayed(ms, Box::new(reply)),
        }
    }
}

struct World {
    env: Env,
    fake: Fake,
    acme: Arc<Mutex<Acme>>,
    creator: Creator,
    custodian: Custodian,
}

impl World {
    async fn start(reviewed: bool) -> Self {
        Self::with_store(reviewed, None).await
    }
    async fn with_store(reviewed: bool, store: Option<rtk_custodian::StoreConfig>) -> Self {
        let mut env = Env::new();
        env.key_store = key_file(env.dir.path());
        let state = Arc::new(Mutex::new(Acme::default()));
        let ca = rtk_testkit::TestCa::new();
        let fake = Fake::start(&ca, acme(state.clone())).await;
        let mut config = env.config();
        if let Some(store) = store {
            config.store = store;
        }
        config.network = Some(network(&ca, &[fake.origin.as_str()], env.clock.clone()));
        std::fs::write(env.dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
        std::fs::write(env.dir.path().join("origin"), &fake.origin).unwrap();
        if reviewed {
            config.reviewed_adapters = [common::reviewed("acme-http")].into();
        }
        let custodian = Custodian::open(config).await.unwrap();
        if reviewed {
            review_read(&custodian, &fake.origin);
        }
        Self {
            env,
            fake,
            acme: state,
            creator: Creator::new(1),
            custodian,
        }
    }

    fn key(&self) -> rtk_crypto::X25519Public {
        self.custodian.identity().custodian_key
    }

    /// A bearer key the fake accepts, imported under `uses`.
    async fn secret(&self, uses: Vec<UseClause>, count: Option<u64>) -> (UsePolicy, Vec<u8>) {
        let value = bearer();
        self.acme
            .lock()
            .unwrap()
            .keys
            .push(String::from_utf8(value.clone()).unwrap());
        let policy = policy(
            &self.creator,
            self.key(),
            SecretKind::Token,
            uses,
            count,
            self.env.now(),
        );
        import(
            &self.custodian,
            &self.creator,
            &policy,
            &value,
            self.env.now(),
        )
        .await;
        (policy, value)
    }

    fn orders_sent(&self) -> usize {
        self.fake
            .seen()
            .iter()
            .filter(|s| s.method == "POST" && s.path == "/v1/orders")
            .count()
    }
}

/// An issuer-shaped bearer key: a public prefix and 32 random hex digits (H well above M).
fn bearer() -> Vec<u8> {
    let mut value = b"acme_".to_vec();
    value.extend(data_encoding::HEXLOWER.encode(&random16()).bytes());
    value
}

fn create_order(destination: Destination) -> UseClause {
    let mut clause = bound(
        "acme-http",
        "create_order",
        "acme",
        destination,
        MraClass::Mra3,
        EffectClass::E3,
    );
    clause.parameters = BTreeMap::from([
        ("sku".to_owned(), ParameterRule::Text { max_bytes: 32 }),
        (
            "quantity".to_owned(),
            ParameterRule::Integer { min: 1, max: 1000 },
        ),
    ]);
    clause
}

fn order(quantity: i64) -> rtk_custodian::adapter::ParamMap {
    params(&[
        ("sku", text("widget")),
        ("quantity", Parameter::Integer(quantity)),
    ])
}

fn journaled() -> UseEffect {
    UseEffect::Journaled {
        class: ExternalClass::E3,
        attempt_id: AttemptId::from_bytes(random16()),
        ext_key: ExtKey(random32()),
        claim_generation: Some(rtk_types::Generation(3)),
    }
}

fn json_of(output: &[u8]) -> serde_json::Value {
    serde_json::from_slice(output).unwrap()
}

/// SEC-7.11-ADAPTER-HTTP, SEC-7.11-USE-PIPELINE, SEC-7.11-USE-LEDGER, DMN-17.5-CRED-ROUTING,
/// SEC-22.8-TYPED-ADAPTERS, MED-10.6-SECRET: the custodian builds the request from the typed
/// operation, places the credential in the one header the manifest names, sends it to the
/// pinned origin with the journaled external key, and returns only the typed projection.
#[tokio::test]
async fn a_bound_http_use_places_the_credential_at_the_pinned_origin_and_returns_the_projection() {
    let world = World::start(true).await;
    let (policy, value) = world
        .secret(vec![create_order(world.fake.destination())], Some(10))
        .await;
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    let effect = journaled();
    let UseEffect::Journaled {
        attempt_id,
        ext_key,
        ..
    } = effect
    else {
        unreachable!()
    };
    let call = cell.call(
        &world.creator,
        &policy,
        "bound:acme-http:create_order",
        &order(2),
        effect,
        None,
        world.env.now(),
    );
    let answer = world.custodian.use_secret(call).await;
    let output = json_of(&done(&answer));
    assert_eq!(output, json!({"outcome": "created", "id": "ord-1"}));
    assert!(never_the_value(&answer, &value));
    let seen = world.fake.seen();
    assert_eq!(seen.len(), 1);
    let request = &seen[0];
    assert_eq!(
        (request.method.as_str(), request.path.as_str()),
        ("POST", "/v1/orders")
    );
    assert_eq!(
        request.authorization.as_deref(),
        Some(
            ["Bearer ", std::str::from_utf8(&value).unwrap()]
                .concat()
                .as_str()
        )
    );
    assert_eq!(
        request.idempotency.as_deref(),
        Some(data_encoding::HEXLOWER.encode(&ext_key.0).as_str())
    );
    // An outside system that checks fences can refuse whoever held an earlier claim.
    let fence = ("fencing-token".to_owned(), "3".to_owned());
    assert!(request.headers.contains(&fence), "{:?}", request.headers);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&request.body).unwrap(),
        json!({"sku": "widget", "quantity": 2})
    );
    // The signed use-ledger entry records the use, its slice ordinal and its attempt.
    let entry = answer
        .ledger
        .as_ref()
        .unwrap()
        .verify(&world.custodian.identity().statement_key)
        .unwrap();
    assert_eq!(entry.event, LedgerEvent::Use);
    assert_eq!(entry.use_class, Some(UseClass::Mediated(MraClass::Mra3)));
    assert_eq!(entry.use_name, "bound:acme-http:create_order");
    let encoded = serde_json::to_value(entry).unwrap();
    let signed: rtk_proto::Signed<rtk_proto::Receipt> =
        serde_json::from_value(encoded["receipt"].clone()).expect("secret-used receipt");
    let receipt = signed
        .verify(&world.custodian.identity().statement_key)
        .unwrap();
    assert_eq!(receipt.kind(), rtk_proto::ReceiptKind::SecretUsed);
    assert!(receipt.kind().is_claim());
    assert_eq!(
        rtk_custodian::UseLedgerEntry::verify_receipt(
            answer.ledger.as_ref().unwrap(),
            &world.custodian.identity().statement_key,
        )
        .unwrap(),
        Some(receipt)
    );
    let panel = world.custodian.explain(policy.handle).await.unwrap();
    assert!(panel.ledger.contains(answer.ledger.as_ref().unwrap()));
    assert_eq!(receipt.observed_at(), entry.at);
    assert_eq!(
        receipt.subject(),
        &rtk_proto::ReceiptSubject::SecretUse {
            handle: policy.handle,
            use_name: "bound:acme-http:create_order".into(),
            destination: world.fake.origin.clone(),
        }
    );
    assert_eq!(entry.destination, world.fake.origin);
    assert_eq!(entry.attempt, Some(attempt_id));
    assert_eq!(entry.outcome, None);
    assert!(!entry.reveal_equivalent && !entry.echo_detected);
    // A dropped reply can be recovered exactly, including the original
    // signature. A different principal cannot discharge this obligation.
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    use rtk_custodian::serve::answer_gate;
    let destinations = async |principal, space| {
        answer_gate(
            &world.custodian,
            GateCall::UsedDestinations { principal, space },
        )
        .await
    };
    assert_eq!(
        destinations(principal(AGENT), space()).await,
        GateAnswer::UsedDestinations(vec![world.fake.origin.clone()])
    );
    assert_eq!(
        destinations(principal(7), space()).await,
        GateAnswer::UsedDestinations(vec![])
    );
    assert_eq!(
        destinations(principal(AGENT), rtk_types::SpaceId::from_bytes([8; 16])).await,
        GateAnswer::UsedDestinations(vec![])
    );
    let pending = GateCall::Unposted {
        principal: principal(AGENT),
        after: 0,
    };
    let queued = |owner| GateCall::Queued {
        principal: owner,
        sequences: vec![entry.seq],
    };
    for owner in [principal(7), principal(AGENT)] {
        let GateAnswer::Ledger(page) = answer_gate(&world.custodian, pending.clone()).await else {
            panic!("pending use")
        };
        assert_eq!(
            page.as_slice(),
            std::slice::from_ref(answer.ledger.as_ref().unwrap())
        );
        assert!(matches!(
            answer_gate(&world.custodian, queued(owner)).await,
            GateAnswer::Done
        ));
    }
    assert!(
        matches!(answer_gate(&world.custodian,pending).await,GateAnswer::Ledger(page) if page.is_empty())
    );

    // Refusals, each typed and recorded: an E3 operation without a journaled attempt, a
    // parameter outside the clause, an operation the policy never granted.
    let mut refusals = Vec::new();
    for (name, params, effect) in [
        (
            "bound:acme-http:create_order",
            order(2),
            UseEffect::Internal,
        ),
        ("bound:acme-http:create_order", order(0), journaled()),
        ("bound:acme-http:get_order", order(1), journaled()),
    ] {
        let call = cell.call(
            &world.creator,
            &policy,
            name,
            &params,
            effect,
            None,
            world.env.now(),
        );
        refusals.push(refusal(&world.custodian.use_secret(call).await));
    }
    let outside = Outcome::SecretUseDenied {
        reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
    };
    assert_eq!(
        refusals,
        vec![Outcome::JournalUnavailable, outside.clone(), outside]
    );
    assert_eq!(
        world.orders_sent(),
        1,
        "no refused use reached the destination"
    );

    // A passport is single-use.
    let replay = cell.call(
        &world.creator,
        &policy,
        "bound:acme-http:create_order",
        &order(2),
        journaled(),
        None,
        world.env.now(),
    );
    let first = world.custodian.use_secret(replay.clone()).await;
    assert!(never_the_value(&first, &value));
    assert!(matches!(
        world.custodian.use_secret(replay).await.result,
        UseResult::Refused(_)
    ));
    assert_eq!(world.orders_sent(), 2);

    let explanation = world.custodian.explain(policy.handle).await.unwrap();
    assert_eq!(explanation.handle.budget_remaining(), Some(8));
    assert_eq!(
        explanation.spent_bits, 0.0,
        "an MRA-3 write is released uncharged"
    );
    let outcomes: Vec<_> = explanation
        .ledger
        .iter()
        .filter(|e| e.statement.event == LedgerEvent::Use)
        .map(|e| e.statement.outcome.clone())
        .collect();
    assert_eq!(
        outcomes,
        vec![
            None,
            Some(Outcome::JournalUnavailable),
            Some(Outcome::SecretUseDenied {
                reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter)
            }),
            Some(Outcome::SecretUseDenied {
                reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter)
            }),
            None,
            Some(Outcome::SecretUseDenied { reason: None })
        ],
        "every admitted use and admission refusal is in the use ledger"
    );
    assert!(
        explanation
            .residuals
            .iter()
            .any(|r| r.contains("reviewed, not tested"))
    );
}

/// §7.11, §3.9: the policy's own expiry, which the creator confirmed, may be far beyond the
/// capability-token lifetime. Every token minted from it still ends within its hour, so a
/// custodian that only holds an earlier token refuses once that hour has passed; a creator that
/// is still there mints the next one and the same confirmed credential goes on working. A stale
/// revocation feed and a revocation stop it whatever the policy's expiry.
#[tokio::test]
async fn a_credential_outlives_its_tokens_until_it_is_revoked() {
    let world = World::start(true).await;
    let mut policy = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![create_order(world.fake.destination())],
        None,
        world.env.now(),
    );
    policy.expires = world.env.now().saturating_add(DurationMs::from_days(90));
    let value = bearer();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    import(
        &world.custodian,
        &world.creator,
        &policy,
        &value,
        world.env.now(),
    )
    .await;
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    let call = || {
        cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            world.env.now(),
        )
    };
    let first = call();
    let token = first.token.clone();
    done(&world.custodian.use_secret(first).await);

    world.env.clock.advance(
        rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME.saturating_add(DurationMs::from_secs(1)),
    );
    // Everything else about this use is fresh: only the token is an hour old.
    let mut cut_off = call();
    cut_off.token = token;
    refusal(&world.custodian.use_secret(cut_off).await);
    assert_eq!(world.orders_sent(), 1);
    done(&world.custodian.use_secret(call()).await);
    assert_eq!(world.orders_sent(), 2);

    // Long after, but still within the policy: the feed bound still decides.
    world.env.clock.advance(DurationMs::from_hours(20));
    let mut stale = call();
    stale.facts.revocation_as_of = rtk_types::Timestamp::from_millis(
        world.env.now().as_millis() - policy.revocation_freshness.as_millis() - 1,
    );
    refusal(&world.custodian.use_secret(stale).await);
    done(&world.custodian.use_secret(call()).await);
    world.custodian.revoke(policy.handle).await.unwrap();
    refusal(&world.custodian.use_secret(call()).await);
    assert_eq!(world.orders_sent(), 3);
}

/// SEC-7.11-ADAPTER-HTTP (network policy): a destination outside the operator's network policy
/// is refused before anything is sent.
#[tokio::test]
async fn a_destination_outside_the_network_policy_is_refused_before_sending() {
    let world = World::start(true).await;
    let unlisted = Destination::Origin {
        origin: "https://localhost:9".into(),
        identity_pin: world.fake.pin,
    };
    let (policy, _) = world.secret(vec![create_order(unlisted)], Some(3)).await;
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let call = cell.call(
        &world.creator,
        &policy,
        "bound:acme-http:create_order",
        &order(1),
        journaled(),
        None,
        world.env.now(),
    );
    assert_eq!(
        refusal(&world.custodian.use_secret(call).await),
        Outcome::SecretUseDenied { reason: None }
    );
    assert!(world.fake.seen().is_empty());
}

/// SEC-7.11-ADAPTER-REVIEW, SEC-22.3-ADAPTER-OPACITY-GATE, DEC-E1-ADAPTER-QUEUE,
/// DMN-17.5-ADAPTER-PRIORITY: an adapter without a recorded independent review admits no
/// mediated use, is never labeled opaque, and shows its evidence status; the E1 queue entries
/// not built fall back to labeled pass-through.
#[tokio::test]
async fn an_unreviewed_adapter_is_never_labeled_opaque_and_admits_no_mediated_use() {
    let world = World::start(false).await;
    let (policy, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(3))
        .await;
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let call = cell.call(
        &world.creator,
        &policy,
        "bound:acme-http:create_order",
        &order(1),
        journaled(),
        None,
        world.env.now(),
    );
    assert_eq!(
        refusal(&world.custodian.use_secret(call).await),
        Outcome::SecretUseDenied {
            reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter)
        }
    );
    assert!(world.fake.seen().is_empty());
    let label = world
        .custodian
        .explain(policy.handle)
        .await
        .unwrap()
        .handle
        .labels()
        .iter()
        .find(|l| l.starts_with("bound:acme-http:create_order: adapter"))
        .cloned()
        .unwrap();
    assert!(label.contains("unreviewed") && label.contains("reveal-equivalent (MRA-4)"));

    let evidence = world.custodian.adapters();
    let queue: Vec<_> = evidence
        .iter()
        .filter(|e| (1..=8).contains(&e.queue))
        .collect();
    let mut positions = queue.iter().map(|e| e.queue).collect::<Vec<_>>();
    assert!(positions.windows(2).all(|p| p[0] <= p[1]));
    positions.dedup();
    assert_eq!(
        positions,
        (1..=8).collect::<Vec<_>>(),
        "every E1 queue position is reported, in order"
    );
    assert!(queue.iter().all(|e| match e.status {
        rtk_custodian::adapter::AdapterStatus::NotBuilt => e.label.contains("pass-through"),
        rtk_custodian::adapter::AdapterStatus::Built =>
            !e.opacity_claim && e.evidence == rtk_types::EvidenceStatus::Unreviewed,
    }));
    let acme = evidence
        .iter()
        .find(|e| e.id == "secret.adapter.acme-http")
        .unwrap();
    assert_eq!(acme.evidence, rtk_types::EvidenceStatus::Unreviewed);
    assert!(!acme.opacity_claim);

    // A recorded review changes the label and admits the reviewed class.
    let reviewed = World::start(true).await;
    let acme = reviewed
        .custodian
        .adapters()
        .into_iter()
        .find(|e| e.id == "secret.adapter.acme-http")
        .unwrap();
    assert_eq!(acme.evidence, rtk_types::EvidenceStatus::Reviewed);
    assert!(acme.opacity_claim);
}

/// SEC-7.11-ADAPTER-HTTP: no redirect is followed. An E3 call answered with one, or whose answer is
/// oversized or lost, may have taken effect: it is `outcome-unknown`, never retried.
#[tokio::test]
async fn redirects_are_not_followed_and_lost_or_oversized_answers_are_outcome_unknown() {
    let world = World::start(true).await;
    let (policy, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(10))
        .await;
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    let use_it = |effect| {
        cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            effect,
            None,
            world.env.now(),
        )
    };
    world.acme.lock().unwrap().redirect = true;
    assert_eq!(
        refusal(&world.custodian.use_secret(use_it(journaled())).await),
        Outcome::OutcomeUnknown { reason: None }
    );
    assert_eq!(world.fake.seen().len(), 1, "the redirect was not followed");
    let entries = world.custodian.ledger(policy.handle, 0).await.unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.statement.event == LedgerEvent::Use)
    );
    assert!(entries.iter().all(|e| e.statement.receipt.is_none()));
    world.acme.lock().unwrap().redirect = false;

    world.acme.lock().unwrap().oversize = true;
    assert_eq!(
        refusal(&world.custodian.use_secret(use_it(journaled())).await),
        Outcome::OutcomeUnknown { reason: None }
    );
    world.acme.lock().unwrap().oversize = false;

    world.acme.lock().unwrap().hangup = true;
    let effect = journaled();
    assert_eq!(
        refusal(&world.custodian.use_secret(use_it(effect)).await),
        Outcome::OutcomeUnknown { reason: None }
    );
    world.acme.lock().unwrap().hangup = false;
    // A retry of the same effect epoch is never sent again: E3 at-most-once.
    let before = world.fake.seen().len();
    assert_eq!(
        refusal(&world.custodian.use_secret(use_it(effect)).await),
        Outcome::OutcomeUnknown { reason: None }
    );
    assert_eq!(world.fake.seen().len(), before);
}

/// SEC-7.11-JOURNAL-E2E3, MED-10.6-SECRET: an E3 use binds to its journaled key before it is
/// sent. Killing the custodian at each boundary and retrying under the same key never spends
/// twice and never sends twice: a use admitted but not sent is sent once on retry; one whose
/// call may have started is `outcome-unknown`, left for the endpoint's reconciler.
#[tokio::test]
async fn an_e3_use_resumes_after_a_crash_without_a_second_spend_or_call() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(Mutex::new(Acme::default()));
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, acme(state.clone())).await;
    std::fs::write(dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
    std::fs::write(dir.path().join("origin"), &fake.origin).unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(START));
    let open = || async {
        let mut config = child_config(dir.path(), clock.clone());
        config.network = Some(network(&ca, &[fake.origin.as_str()], clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let creator = Creator::new(1);
    let custodian = open().await;
    let value = bearer();
    state
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let policy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![create_order(fake.destination())],
        Some(10),
        START,
    );
    import(&custodian, &creator, &policy, &value, START).await;
    let cell = Cell::each_of(&custodian, START, 10).await;
    drop(custodian);
    let orders = || {
        fake.seen()
            .iter()
            .filter(|s| s.path == "/v1/orders")
            .count()
    };
    let attempt = |effect| {
        cell.call(
            &creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            effect,
            None,
            START,
        )
    };

    // Killed after admission, before anything was sent: the retry sends it once.
    let effect = journaled();
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(attempt(effect))),
        "custodian.use.after_admit",
    )
    .await;
    assert_eq!(orders(), 0);
    let custodian = open().await;
    let mut stopped = attempt(effect);
    stopped.facts.andon_clear = false;
    assert_eq!(
        refusal(&custodian.use_secret(stopped).await),
        Outcome::PolicyDenied
    );
    assert_eq!(
        orders(),
        0,
        "a resumed operation must pass current admission"
    );
    let answer = custodian.use_secret(attempt(effect)).await;
    assert_eq!(json_of(&done(&answer))["outcome"], "created");
    assert_eq!(orders(), 1);
    assert_mediated_label(&custodian, &creator, &policy, &cell, fake.destination()).await;
    let replay_cell = Cell::each_use(&custodian, START).await;
    let replay = replay_cell.call(
        &creator,
        &policy,
        "bound:acme-http:create_order",
        &order(1),
        effect,
        None,
        START,
    );
    assert_eq!(done(&custodian.use_secret(replay).await), done(&answer));
    assert_mediated_label(
        &custodian,
        &creator,
        &policy,
        &replay_cell,
        fake.destination(),
    )
    .await;
    // A later retry of the finished use answers from the stored result.
    assert_eq!(
        done(&custodian.use_secret(attempt(effect)).await),
        done(&answer)
    );
    assert_eq!(orders(), 1);
    drop(custodian);

    // Killed after the binding said the call may start: E3 never infers "not called".
    let effect = journaled();
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(attempt(effect))),
        "custodian.use.after_calling",
    )
    .await;
    let custodian = open().await;
    assert_eq!(
        refusal(&custodian.use_secret(attempt(effect)).await),
        Outcome::OutcomeUnknown { reason: None }
    );
    assert_eq!(orders(), 1);
    drop(custodian);

    // Killed after the destination answered, before the result was recorded.
    let effect = journaled();
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(attempt(effect))),
        "custodian.use.after_call",
    )
    .await;
    assert_eq!(orders(), 2);
    let custodian = open().await;
    assert_eq!(
        refusal(&custodian.use_secret(attempt(effect)).await),
        Outcome::OutcomeUnknown { reason: None }
    );
    assert_eq!(orders(), 2, "the call is never made again");
    drop(custodian);

    // Killed before the admission's commit reached the store: nothing happened, so even the
    // same passport is admitted, once, on retry.
    let first_try = attempt(journaled());
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(first_try.clone())),
        "custodian.store.before_commit",
    )
    .await;
    let custodian = open().await;
    done(&custodian.use_secret(first_try).await);
    assert_eq!(orders(), 3);
    // Four effects, four spends: no retry spent again.
    let explanation = custodian.explain(policy.handle).await.unwrap();
    assert_eq!(explanation.handle.budget_remaining(), Some(6));
    drop(custodian);
    for _ in 0..2 {
        let custodian = open().await;
        let entries = custodian.ledger(policy.handle, 0).await.unwrap();
        let mut spends = Vec::new();
        for entry in entries {
            if let Some(rtk_secrets::budget::SpendStamp::Partitioned { ordinal, .. }) =
                entry.statement.stamp
            {
                assert!(entry.statement.attempt.is_some());
                spends.push((ordinal, entry.statement.outcome));
            }
        }
        let unknown = Some(Outcome::OutcomeUnknown { reason: None });
        assert_eq!(
            spends,
            [(1, None), (2, unknown.clone()), (3, unknown), (4, None)]
        );
        assert_eq!(orders(), 3);
    }

    // A fifth admission spends before sending. A burn rules out the retry
    // that would otherwise complete the record.
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(attempt(journaled()))),
        "custodian.use.after_admit",
    )
    .await;
    let custodian = open().await;
    custodian.burn(policy.handle).await.unwrap();
    drop(custodian);
    let custodian = open().await;
    let entries = custodian.ledger(policy.handle, 0).await.unwrap();
    let last: Vec<_> = entries
        .iter()
        .filter(|entry| {
            matches!(
                entry.statement.stamp,
                Some(rtk_secrets::budget::SpendStamp::Partitioned { ordinal: 5, .. })
            )
        })
        .collect();
    assert_eq!(last.len(), 1);
    assert_eq!(
        last[0].statement.outcome,
        Some(Outcome::SecretUseDenied { reason: None })
    );
    assert_eq!(orders(), 3);
}

/// The custodian database files of `dir`, copied as an operator's snapshot of a stopped (here,
/// crashed) custodian: the store and any log not yet folded into it.
fn snapshot(dir: &std::path::Path) -> tempfile::TempDir {
    let backup = tempfile::tempdir().unwrap();
    for name in ["custodian.db", "custodian.db-wal"] {
        let from = dir.join(name);
        if from.exists() {
            std::fs::copy(from, backup.path().join(name)).unwrap();
        }
    }
    backup
}

/// Wait until a dropped custodian's store connection closed: SQLite then folds its log into the
/// store and removes it.
async fn closed(dir: &std::path::Path) {
    let log = dir.join("custodian.db-wal");
    tokio::time::timeout(Duration::from_secs(10), async {
        while log.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the custodian store closed");
}

/// Put a [`snapshot`] back in place of the stopped custodian's database.
fn restore(dir: &std::path::Path, backup: &tempfile::TempDir) {
    for name in ["custodian.db", "custodian.db-wal", "custodian.db-shm"] {
        let (from, to) = (backup.path().join(name), dir.join(name));
        let _ = std::fs::remove_file(&to);
        if from.exists() {
            std::fs::copy(from, to).unwrap();
        }
    }
}

/// B5 (§7.11 restoration, single-use passports): a restored E3 binding admitted before the
/// snapshot never performs its effect again. Killed after admission, the effect is sent once on
/// an ordinary restart; once the custodian detects a restore of the earlier database, a fresh
/// passport for the same journaled effect is `outcome-unknown`, and a restore of a finished
/// result answers from it. The destination receives one call.
#[tokio::test]
async fn a_restored_e3_binding_never_performs_its_effect_again() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(Mutex::new(Acme::default()));
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, acme(state.clone())).await;
    std::fs::write(dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
    std::fs::write(dir.path().join("origin"), &fake.origin).unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(START));
    let open = || async {
        let mut config = child_config(dir.path(), clock.clone());
        config.network = Some(network(&ca, &[fake.origin.as_str()], clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let creator = Creator::new(1);
    let custodian = open().await;
    let value = bearer();
    state
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let policy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![create_order(fake.destination())],
        Some(10),
        START,
    );
    import(&custodian, &creator, &policy, &value, START).await;
    let cell = Cell::each_use(&custodian, START).await;
    drop(custodian);
    let orders = || {
        fake.seen()
            .iter()
            .filter(|s| s.path == "/v1/orders")
            .count()
    };
    let effect = journaled();
    let attempt = |cell: &Cell| {
        cell.call(
            &creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            effect,
            None,
            START,
        )
    };
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(attempt(&cell))),
        "custodian.use.after_admit",
    )
    .await;
    assert_eq!(orders(), 0);
    // The operator's copy holds the admitted, unsent effect.
    let admitted = snapshot(dir.path());
    // An ordinary restart resumes it: sent once.
    let custodian = open().await;
    let answer = custodian.use_secret(attempt(&cell)).await;
    assert_eq!(json_of(&done(&answer))["outcome"], "created");
    assert_eq!(orders(), 1);
    drop(custodian);
    closed(dir.path()).await;
    let finished = snapshot(dir.path());
    // The restored binding admitted before the snapshot: never sent again.
    restore(dir.path(), &admitted);
    let custodian = open().await;
    let fresh = Cell::each_use(&custodian, START).await;
    assert_eq!(
        refusal(&custodian.use_secret(attempt(&fresh)).await),
        Outcome::OutcomeUnknown { reason: None }
    );
    assert_eq!(orders(), 1);
    drop(custodian);
    closed(dir.path()).await;
    // A restored finished result still answers its retry.
    restore(dir.path(), &finished);
    let custodian = open().await;
    let fresh = Cell::each_use(&custodian, START).await;
    assert_eq!(
        done(&custodian.use_secret(attempt(&fresh)).await),
        done(&answer)
    );
    assert_eq!(orders(), 1, "the destination received one call");
}

/// R7-B2 (§7.11 Tier L; H is conditional on everything public about the value): a Tier L value
/// longer than the comparison bound is never compared, and a use resumed after a crash is no
/// exception. Killed after admission, before anything was sent, the retry under the same key is
/// refused `capability-absent`, and the destination never sees a request.
#[tokio::test]
async fn a_resumed_use_never_compares_a_tier_l_value_longer_than_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, acme(Arc::new(Mutex::new(Acme::default())))).await;
    std::fs::write(dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
    std::fs::write(dir.path().join("origin"), &fake.origin).unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(START));
    let open = || async {
        let mut config = child_config(dir.path(), clock.clone());
        config.network = Some(network(&ca, &[fake.origin.as_str()], clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let creator = Creator::new(1);
    let custodian = open().await;
    // A long human-shaped passphrase: estimated at Tier L whatever its length.
    let value: Vec<u8> = b"correct horse battery staple "
        .iter()
        .copied()
        .cycle()
        .take(rtk_custodian::scrub::WHOLE_VALUE_BOUND + 44)
        .collect();
    let policy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![create_order(fake.destination())],
        Some(10),
        START,
    );
    import(&custodian, &creator, &policy, &value, START).await;
    let cell = Cell::register(&custodian, START).await;
    drop(custodian);
    let effect = journaled();
    let attempt = || {
        cell.call(
            &creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            effect,
            None,
            START,
        )
    };
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(attempt())),
        "custodian.use.after_admit",
    )
    .await;
    let custodian = open().await;
    assert_eq!(
        refusal(&custodian.use_secret(attempt()).await),
        Outcome::CapabilityAbsent
    );
    assert!(fake.seen().is_empty());
}

/// A destination that signals each request as it arrives and answers it with `reply` only when
/// released.
async fn held_back(
    ca: &rtk_testkit::TestCa,
    reply: impl Fn() -> Reply + Send + Sync + 'static,
) -> (Fake, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let fake = Fake::start(ca, {
        let (entered, release) = (entered.clone(), release.clone());
        move |seen| {
            // The custodian's AF5 listing at acceptance is answered at once: only uses wait.
            if seen.path == "/v1/keys" {
                return Reply::Json(200, json!({"keys": []}));
            }
            entered.notify_one();
            Reply::Wait(release.clone(), Box::new(reply()))
        }
    })
    .await;
    (fake, entered, release)
}

/// R8-B4 (§7.11 Tier L; §7.11 scrubbing: every match is recorded): a delivery into the cell that
/// fails after the reply arrived is decided with the release's check. A Tier L order read under
/// the adapter's ordinary MRA-3 class reaches the destination, and its cell is destroyed while
/// the reply, which holds the value, is held back. The read is refused as a failed delivery is
/// (`secret-use-denied`), with the echo in its signed use record, and the lineage's comparisons
/// end: the next read, from a new cell, is refused `bound-violated: N_try` before the
/// destination sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_reply_is_checked_when_its_cell_is_destroyed_in_flight() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    // Short and human-shaped: estimated at Tier L.
    let key = "acme_42";
    let (fake, entered, release) = held_back(&ca, move || {
        Reply::Json(
            200,
            json!({"id": "o1", "status": "paid", "total_cents": 4200, "items": ["sku-1"], "request_id": key}),
        )
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[fake.origin.as_str()], env.clock.clone()));
    config
        .reviewed_adapters
        .insert(common::reviewed("acme-http"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let clause = get_order(fake.destination(), MraClass::Mra3, None);
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        env.now(),
    );
    import(&custodian, &creator, &p, key.as_bytes(), env.now()).await;
    let read = |cell: &Cell| {
        cell.call(
            &creator,
            &p,
            &clause.name,
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            env.now(),
        )
    };
    let cell = Cell::register(&custodian, env.now()).await;
    let running = tokio::spawn({
        let (custodian, call) = (custodian.clone(), read(&cell));
        async move { custodian.use_secret(call).await }
    });
    // Bounded waits are hang guards only.
    tokio::time::timeout(Duration::from_secs(120), entered.notified())
        .await
        .expect("the read reaches the destination");
    custodian.destroy_cell(cell.id).await.unwrap();
    release.notify_one();
    let answer = tokio::time::timeout(Duration::from_secs(120), running)
        .await
        .expect("the read finishes")
        .unwrap();
    assert_eq!(refusal(&answer), Outcome::SecretUseDenied { reason: None });
    assert!(answer.ledger.unwrap().statement.echo_detected);
    let fresh = Cell::register(&custodian, env.now()).await;
    assert_eq!(
        refusal(&custodian.use_secret(read(&fresh)).await),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::NTry
        }
    );
    assert_eq!(fake.seen().len(), 1);
}

/// R8-B4, a resumed use: killed after admission, a Tier L E3 order is sent when it is retried,
/// and its cell is destroyed while the destination holds back a reply holding the value. The
/// retry is refused `outcome-unknown`, as a resumed use's failed delivery is, with the echo in
/// its signed use record, and the next order, from a new cell, is refused `bound-violated:
/// N_try` before the destination sees it.
#[tokio::test]
async fn a_resumed_tier_l_reply_is_checked_when_its_cell_is_destroyed_in_flight() {
    let dir = tempfile::tempdir().unwrap();
    let ca = rtk_testkit::TestCa::new();
    let key = "acme_42";
    let (fake, entered, release) = held_back(&ca, move || {
        Reply::Json(201, json!({"outcome": "created", "id": key}))
    })
    .await;
    std::fs::write(dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
    std::fs::write(dir.path().join("origin"), &fake.origin).unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(START));
    let open = || async {
        let mut config = child_config(dir.path(), clock.clone());
        config.network = Some(network(&ca, &[fake.origin.as_str()], clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let creator = Creator::new(1);
    let custodian = open().await;
    let policy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![create_order(fake.destination())],
        Some(10),
        START,
    );
    import(&custodian, &creator, &policy, key.as_bytes(), START).await;
    let cell = Cell::register(&custodian, START).await;
    drop(custodian);
    let place = |cell: &Cell, effect| {
        cell.call(
            &creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            effect,
            None,
            START,
        )
    };
    let effect = journaled();
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(place(&cell, effect))),
        "custodian.use.after_admit",
    )
    .await;
    assert!(fake.seen().is_empty());
    let custodian = open().await;
    let running = tokio::spawn({
        let (custodian, call) = (custodian.clone(), place(&cell, effect));
        async move { custodian.use_secret(call).await }
    });
    // Bounded waits are hang guards only.
    tokio::time::timeout(Duration::from_secs(120), entered.notified())
        .await
        .expect("the retry reaches the destination");
    custodian.destroy_cell(cell.id).await.unwrap();
    release.notify_one();
    let answer = tokio::time::timeout(Duration::from_secs(120), running)
        .await
        .expect("the retry finishes")
        .unwrap();
    assert!(
        matches!(
            answer.result,
            UseResult::Refused(Outcome::OutcomeUnknown { .. })
        ),
        "{:?}",
        answer.result
    );
    assert!(answer.ledger.unwrap().statement.echo_detected);
    let fresh = Cell::register(&custodian, START).await;
    assert_eq!(
        refusal(&custodian.use_secret(place(&fresh, journaled())).await),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::NTry
        }
    );
    assert_eq!(fake.seen().len(), 1);
}

/// A resumed use's rejection is checked for an echo toward a Tier H value too (§7.11 scrubbing:
/// every match is recorded), as a bound use's is. Killed after admission, an order is sent when
/// it is retried, and the destination answers it `declined` with the value in the reply: the
/// adapter rejects the reply and releases nothing, and the retry's signed use record still
/// holds the echo.
#[tokio::test]
async fn a_resumed_rejection_records_the_echo_it_discards() {
    let dir = tempfile::tempdir().unwrap();
    let ca = rtk_testkit::TestCa::new();
    // High-entropy: estimated at Tier H.
    let key = "Zk9vQ2mX7pLw4nRtY8cHj3Bd6FsA1eGu5oVi";
    let fake = Fake::start(&ca, move |_| {
        Reply::Json(
            201,
            json!({"outcome": "declined", "id": "o1", "detail": key}),
        )
    })
    .await;
    std::fs::write(dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
    std::fs::write(dir.path().join("origin"), &fake.origin).unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(START));
    let open = || async {
        let mut config = child_config(dir.path(), clock.clone());
        config.network = Some(network(&ca, &[fake.origin.as_str()], clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let creator = Creator::new(1);
    let custodian = open().await;
    let policy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![create_order(fake.destination())],
        Some(10),
        START,
    );
    import(&custodian, &creator, &policy, key.as_bytes(), START).await;
    assert_eq!(custodian.explain(policy.handle).await.unwrap().cap, 48);
    let cell = Cell::register(&custodian, START).await;
    drop(custodian);
    let place = |effect| {
        cell.call(
            &creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            effect,
            None,
            START,
        )
    };
    let effect = journaled();
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(place(effect))),
        "custodian.use.after_admit",
    )
    .await;
    assert!(fake.seen().is_empty());
    let custodian = open().await;
    let answer = custodian.use_secret(place(effect)).await;
    assert_eq!(fake.seen().len(), 1);
    assert_eq!(refusal(&answer), Outcome::OutcomeUnknown { reason: None });
    assert!(answer.ledger.unwrap().statement.echo_detected);
    assert!(
        !custodian
            .explain(policy.handle)
            .await
            .unwrap()
            .advice
            .is_empty(),
        "the creator is told to rotate"
    );
}

/// R10-1 (§7.11 fixed schema refusal and scrubbing; §17.5 typed outcomes): a resumed Tier H/M
/// rejection delivers nothing, even when the cell was destroyed while the provider held its
/// reply. The provider answered a success the adapter does not know, so the response and signed
/// record are `outcome-unknown` (§10.2). They record an echo only when the reply held the value, and replay after reopening sends nothing and creates no second use record.
#[tokio::test]
async fn a_resumed_rejection_stays_unknown_when_its_cell_is_destroyed_in_flight() {
    for (key, cap) in [
        ("Zk9vQ2mX7pLw4nRtY8cHj3Bd6FsA1eGu5oVi", 48),
        ("Xc7Lp2Qm9Vr4Tn8Wb3Hj", 38),
    ] {
        for echo in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let ca = rtk_testkit::TestCa::new();
            let (fake, entered, release) = held_back(&ca, move || {
                let mut body = json!({"outcome": "declined", "id": "o1"});
                if echo {
                    body["detail"] = json!(key);
                }
                Reply::Json(201, body)
            })
            .await;
            std::fs::write(dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
            std::fs::write(dir.path().join("origin"), &fake.origin).unwrap();
            let clock = Arc::new(rtk_env::ManualClock::new(START));
            let open = || async {
                let mut config = child_config(dir.path(), clock.clone());
                config.network = Some(network(&ca, &[fake.origin.as_str()], clock.clone()));
                Custodian::open(config).await.unwrap()
            };
            let creator = Creator::new(1);
            let custodian = open().await;
            let policy = policy(
                &creator,
                custodian.identity().custodian_key,
                SecretKind::Token,
                vec![create_order(fake.destination())],
                Some(10),
                START,
            );
            import(&custodian, &creator, &policy, key.as_bytes(), START).await;
            assert_eq!(custodian.explain(policy.handle).await.unwrap().cap, cap);
            let cell = Cell::register(&custodian, START).await;
            drop(custodian);
            let effect = journaled();
            let place = |cell: &Cell| {
                cell.call(
                    &creator,
                    &policy,
                    "bound:acme-http:create_order",
                    &order(1),
                    effect,
                    None,
                    START,
                )
            };
            crash_in_child(
                dir.path(),
                "crash_child",
                &ChildCall::Use(Box::new(place(&cell))),
                "custodian.use.after_admit",
            )
            .await;
            assert!(fake.seen().is_empty());
            let custodian = open().await;
            let running = tokio::spawn({
                let (custodian, call) = (custodian.clone(), place(&cell));
                async move { custodian.use_secret(call).await }
            });
            tokio::time::timeout(Duration::from_secs(120), entered.notified())
                .await
                .expect("the retry reaches the provider before the cell is destroyed");
            custodian.destroy_cell(cell.id).await.unwrap();
            release.notify_one();
            let answer = tokio::time::timeout(Duration::from_secs(120), running)
                .await
                .expect("the rejected retry finishes")
                .unwrap();
            assert_eq!(refusal(&answer), Outcome::OutcomeUnknown { reason: None });
            assert!(never_the_value(&answer, key.as_bytes()));
            let signed = answer.ledger.as_ref().unwrap();
            let entry = signed.verify(&custodian.identity().statement_key).unwrap();
            assert_eq!(
                entry.outcome,
                Some(Outcome::OutcomeUnknown { reason: None })
            );
            assert_eq!(entry.echo_detected, echo);
            assert_eq!(entry.event, LedgerEvent::Use);
            assert_eq!(fake.seen().len(), 1);
            drop(custodian);

            let custodian = open().await;
            let fresh = Cell::register(&custodian, START).await;
            assert_eq!(
                refusal(&custodian.use_secret(place(&fresh)).await),
                Outcome::OutcomeUnknown { reason: None }
            );
            assert_eq!(fake.seen().len(), 1, "replay repeats no external effect");
            assert_eq!(
                custodian.ledger(policy.handle, entry.seq).await.unwrap(),
                vec![signed.clone()],
                "replay preserves the signed record without recording a second use"
            );
        }
    }
}

/// The child process of the crash tests in this file.
#[tokio::test]
async fn crash_child() {
    run_child().await;
}

/// SEC-15.1-CUSTODIAN-CONCURRENCY: uses of different handles proceed in parallel while uses of
/// one partitioned slice serialize at the commit and never over-decrement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uses_of_different_handles_run_in_parallel_and_one_slice_never_over_decrements() {
    let world = World::start(true).await;
    let (first, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(5))
        .await;
    let (second, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(5))
        .await;
    let cell = Cell::each_of(&world.custodian, world.env.now(), 14).await;
    let call = |policy: &UsePolicy| {
        cell.call(
            &world.creator,
            policy,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            world.env.now(),
        )
    };
    // Uses of different handles are in flight at the destination together: the first order's
    // answer waits there until the second order arrives. Run one after the other, neither would
    // ever be answered; the bounded wait only guards against that hang.
    world.acme.lock().unwrap().meet = Some(Arc::new(tokio::sync::Notify::new()));
    let (a, b) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(
            world.custodian.use_secret(call(&first)),
            world.custodian.use_secret(call(&second))
        )
    })
    .await
    .expect("uses of different handles ran one after the other");
    done(&a);
    done(&b);
    world.acme.lock().unwrap().meet = None;

    // Four uses left on the first slice; twelve contend for them.
    let calls: Vec<UseCall> = (0..12).map(|_| call(&first)).collect();
    let mut tasks = tokio::task::JoinSet::new();
    for c in calls {
        let custodian = world.custodian.clone();
        tasks.spawn(async move { custodian.use_secret(c).await });
    }
    let mut performed = 0;
    let mut exhausted = 0;
    while let Some(answer) = tasks.join_next().await {
        match answer.unwrap().result {
            UseResult::Done { .. } => performed += 1,
            UseResult::Refused(Outcome::SecretBudgetExhausted) => exhausted += 1,
            UseResult::Refused(other) => panic!("unexpected refusal {other}"),
        }
    }
    assert_eq!((performed, exhausted), (4, 8));
    assert_eq!(world.orders_sent(), 2 + 4);
}

/// SEC-7.11-SCRUB, SEC-7.11-REVOKE-BURN (advice): the value echoed raw, base64, hex or
/// URL-encoded is replaced by the handle and recorded as `secret-echo-detected`; scrubbing is
/// labeled advisory and the creator is told to rotate at the source.
#[tokio::test]
async fn scrubbing_replaces_every_echoed_encoding_and_says_it_is_advisory() {
    let world = World::start(true).await;
    // A key with characters that URL encoding changes.
    let value = [
        b"ak+/".as_slice(),
        data_encoding::HEXLOWER.encode(&random16()[..12]).as_bytes(),
    ]
    .concat();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let policy = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![create_order(world.fake.destination())],
        Some(10),
        world.env.now(),
    );
    import(
        &world.custodian,
        &world.creator,
        &policy,
        &value,
        world.env.now(),
    )
    .await;
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    let url: String = value
        .iter()
        .map(|&b| match b {
            b'+' => "%2B".to_owned(),
            b'/' => "%2F".to_owned(),
            other => (other as char).to_string(),
        })
        .collect();
    let encodings = [
        String::from_utf8(value.clone()).unwrap(),
        data_encoding::BASE64.encode(&value),
        data_encoding::HEXLOWER.encode(&value),
        url,
    ];
    let handle = policy.handle.to_string();
    for echoed in encodings {
        world.acme.lock().unwrap().echo = Some(format!("o-{echoed}"));
        let call = cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            world.env.now(),
        );
        let answer = world.custodian.use_secret(call).await;
        let UseResult::Done {
            output,
            echo_detected,
            ..
        } = &answer.result
        else {
            panic!("performed: {:?}", answer.result);
        };
        assert!(*echo_detected, "{echoed}");
        let output = String::from_utf8(output.clone()).unwrap();
        assert!(output.contains(&handle), "{output}");
        assert!(!output.contains(&echoed), "{output}");
        assert!(answer.ledger.unwrap().statement.echo_detected);
    }
    let explanation = world.custodian.explain(policy.handle).await.unwrap();
    assert!(
        explanation
            .advice
            .iter()
            .any(|a| a.starts_with(rtk_custodian::lifecycle::ROTATE_AT_SOURCE))
    );
    assert!(
        explanation
            .handle
            .labels()
            .iter()
            .any(|l| l == rtk_custodian::scrub::SCRUBBING_IS_ADVISORY)
    );
}

fn get_order(
    destination: Destination,
    class: MraClass,
    twin: Option<rtk_secrets::VersionId>,
) -> UseClause {
    let mut clause = bound(
        "acme-http",
        "get_order",
        "acme",
        destination,
        class,
        EffectClass::E1,
    );
    clause.parameters =
        BTreeMap::from([("order".to_owned(), ParameterRule::Text { max_bytes: 32 })]);
    clause.twin = twin;
    clause
}

/// Exchange a primary and its twin at the fake issuer and hand both to the custodian, with the
/// primary's `get_order` twin-gated (Appendix G AT-G0).
async fn exchanged_pair(world: &World) -> (UsePolicy, UsePolicy) {
    let (primary, twin, _, armed) = exchange_pair(world).await;
    armed.unwrap();
    (primary, twin)
}
async fn exchange_pair(
    world: &World,
) -> (
    UsePolicy,
    UsePolicy,
    rtk_proto::SecretPayload,
    rtk_custodian::Result<rtk_types::SecretHandle>,
) {
    let (primary, twin, request, spec) = pair_request(world);
    let redeemed = || {
        let seen = world.fake.seen();
        seen.iter().filter(|s| s.path == "/token").count()
    };
    let before = redeemed();
    let answer = world
        .custodian
        .exchange(&world.creator.context(), request.clone(), spec.clone())
        .await;
    let IngestAnswer::Sealed {
        payload,
        exposure,
        twin: Some(twin_payload),
        ..
    } = answer.clone()
    else {
        panic!("exchanged with a twin: {answer:?}");
    };
    assert_eq!(
        exposure,
        vec!["the issuer and the custodian, and nothing on the agent's side".to_owned()]
    );
    // E3 at-most-once: the same journaled exchange answers from its stored result and never
    // redeems a code twice.
    assert_eq!(
        world
            .custodian
            .exchange(&world.creator.context(), request, spec)
            .await,
        answer
    );
    assert_eq!(redeemed() - before, 2);
    // The companion has no independent use. The primary delivery carries both.
    assert!(
        world
            .custodian
            .accept(twin_payload, world.creator.facts(IngestOrigin::Exchange))
            .await
            .is_err()
    );
    let armed = world
        .custodian
        .accept(payload.clone(), world.creator.facts(IngestOrigin::Exchange))
        .await;
    (primary, twin, payload, armed)
}

/// SEC-7.11-CREATE-GEN-EXCH (exchange), APX-G-TWIN-GATED-READ (AT-G0, AT-G1): reads run under
/// the primary and its twin concurrently; only fields that match are released, the volatile
/// `request_id` never is, and ordinary reads are uncharged.
#[tokio::test]
async fn twin_gated_reads_release_only_matching_fields_and_are_uncharged() {
    let world = World::start(true).await;
    let (primary, _) = exchanged_pair(&world).await;
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    for n in 0..5 {
        let call = cell.call(
            &world.creator,
            &primary,
            "bound:acme-http:get_order",
            &params(&[("order", text(&format!("o{n}")))]),
            UseEffect::Internal,
            None,
            world.env.now(),
        );
        let output = json_of(&done(&world.custodian.use_secret(call).await));
        assert_eq!(
            output,
            json!({"id": format!("o{n}"), "status": "paid", "total_cents": 4200, "items": ["sku-1"]})
        );
    }
    let reads: Vec<_> = world
        .fake
        .seen()
        .into_iter()
        .filter(|s| s.path.starts_with("/v1/orders/"))
        .collect();
    assert_eq!(reads.len(), 10, "each read ran under both credentials");
    let keys: BTreeSet<_> = reads.iter().map(|s| s.authorization.clone()).collect();
    assert_eq!(keys.len(), 2);
    let explanation = world.custodian.explain(primary.handle).await.unwrap();
    assert_eq!(explanation.spent_bits, 0.0);
    assert!(
        explanation
            .handle
            .labels()
            .iter()
            .any(|label| { label == "worst admissible compared field p_f = 1" })
    );
}

/// Appendix G from one end to the other, at one destination and on one key: the exchanged pair, a
/// hundred reads at ten a minute, forty-eight probes of the declared predicate and the
/// forty-ninth that is never sent, then a fresh pair in place of the first.
#[tokio::test]
async fn appendix_g_runs_from_the_exchanged_pair_to_its_replacement() {
    let world = World::start(true).await;
    let read_name = "bound:acme-http:get_order";
    let (mut primary, mut twin, _, mut spec) = pair_request(&world);
    primary.uses[0].rate = Some(rtk_secrets::budget::Rate {
        count: 10,
        per: rtk_types::DurationMs::from_mins(1),
    });
    primary.uses.push(predicate(world.fake.destination()));
    let put = async |primary: &UsePolicy, spec: &ExchangeSpec| {
        let now = world.env.now();
        let request = world
            .creator
            .request(primary, IngestOrigin::Exchange, world.key(), 0, now);
        let answer = world
            .custodian
            .exchange(&world.creator.context(), request, spec.clone())
            .await;
        world
            .custodian
            .accept(sealed(answer), world.creator.facts(IngestOrigin::Exchange))
            .await
            .unwrap();
    };
    put(&primary, &spec).await;
    let handle = primary.handle;
    let shown = async || world.custodian.explain(handle).await.unwrap();
    let first = shown().await;
    assert_eq!((first.cap, first.spent_bits), (48, 0.0));

    // The agent's one cell holds no veiled value, so nothing but the probes is ever charged.
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let ask = async |policy: &UsePolicy, name: &str, parameter: (&str, &str)| {
        let call = cell.call(
            &world.creator,
            policy,
            name,
            &params(&[(parameter.0, text(parameter.1))]),
            UseEffect::Internal,
            None,
            world.env.now(),
        );
        world.custodian.use_secret(call).await
    };
    for minute in 0..10 {
        if minute > 0 {
            world
                .env
                .clock
                .advance(rtk_types::DurationMs::from_secs(61));
        }
        for n in 0..10 {
            let order = format!("o{}", 10 * minute + n);
            let answer = ask(&primary, read_name, ("order", &order)).await;
            assert_eq!(
                json_of(&done(&answer)),
                json!({"id": order, "status": "paid", "total_cents": 4200, "items": ["sku-1"]})
            );
        }
        refusal(&ask(&primary, read_name, ("order", "one-too-many")).await);
    }
    let reads: Vec<_> = world
        .fake
        .seen()
        .into_iter()
        .filter(|seen| seen.path.starts_with("/v1/orders/"))
        .collect();
    assert_eq!(reads.len(), 200, "each of the hundred under both keys");
    assert!(reads.iter().all(|read| !read.path.contains("one-too-many")));
    assert_eq!(shown().await.spent_bits, 0.0);
    let (mut recorded, mut after) = (0, 0);
    loop {
        let page = world.custodian.ledger(primary.handle, after).await.unwrap();
        let Some(last) = page.last() else { break };
        after = last.statement.seq + 1;
        recorded += page
            .iter()
            .filter(|entry| {
                entry.statement.event == LedgerEvent::Use
                    && entry.statement.use_name == read_name
                    && entry.statement.outcome.is_none()
            })
            .count();
    }
    assert_eq!(recorded, 100);

    let probe_name = "bound:acme-http:verify_key_prefix";
    for k in 1..=48u32 {
        let answer = ask(&primary, probe_name, ("prefix", &format!("{k:02x}"))).await;
        done(&answer);
        assert_eq!(shown().await.spent_bits, f64::from(k));
        assert_eq!(probes(&world.fake), k as usize);
    }
    let answer = ask(&primary, probe_name, ("prefix", "31")).await;
    assert_eq!(refusal(&answer), Outcome::SecretBudgetExhausted);
    assert_eq!(probes(&world.fake), 48, "the destination never sees it");
    assert_eq!(shown().await.spent_bits, 48.0);

    // The issuer mints a fresh pair: a budget of its own, and the first key stays in the sum.
    let now = world.env.now();
    world.acme.lock().unwrap().issued = [0, 1]
        .map(|n| format!("acme_{n}{}", data_encoding::HEXLOWER.encode(&random16())))
        .to_vec();
    for policy in [&mut primary, &mut twin] {
        policy.generation = Generation(2);
        policy.lineage = rtk_types::LineageId::from_bytes(random16());
    }
    twin.expires = now.saturating_add(rtk_types::DurationMs::from_mins(10));
    primary.uses[0].twin = Some(rtk_custodian::ingest::version_id(
        twin.handle,
        twin.generation,
    ));
    twin.uses[0].twin = Some(rtk_custodian::ingest::version_id(
        primary.handle,
        primary.generation,
    ));
    spec.ext_key = ExtKey(random32());
    spec.attempt_id = AttemptId::from_bytes(random16());
    spec.twin.as_mut().unwrap().request =
        world
            .creator
            .request(&twin, IngestOrigin::Exchange, world.key(), 0, now);
    put(&primary, &spec).await;
    let second = shown().await;
    assert_eq!((second.cap, second.spent_bits), (48, 0.0));
    let labels = second.handle.labels().join("\n");
    assert!(
        labels.contains("(v2), independent; previous key unevidenced")
            && labels.contains("2^−80 + 2^−128"),
        "{labels}"
    );
    // The rate is the use's, and a replacement doesn't start its minute anew.
    world
        .env
        .clock
        .advance(rtk_types::DurationMs::from_secs(61));
    done(&ask(&primary, read_name, ("order", "o1")).await);
}

/// §3.2, §3.6, §7.11: what a custodian answers for its conditions follows from the secrets it holds:
/// one bound to a write, one compared with a twin, one placed into a request as it is.
#[tokio::test]
async fn assurance_tells_a_bound_a_twin_gated_and_a_contained_secret_apart() {
    use rtk_custodian::assurance::{CustodyCondition, CustodyCondition::*, CustodyFact};
    use rtk_secrets::policy::{ContainedForm, UseForm};
    let world = World::start(true).await;
    let agent = principal(AGENT);
    let facts = async || {
        world
            .custodian
            .assurance(agent, Some(space()))
            .await
            .unwrap()
    };
    let of = |facts: &[CustodyFact], condition: CustodyCondition| {
        let fact = facts.iter().find(|fact| fact.condition == condition);
        fact.unwrap_or_else(|| panic!("{condition:?}: {facts:?}"))
            .clone()
    };
    let bounds = [
        ReflectionCurrent,
        TwinIndependent,
        ComparedCovered,
        RevealAcknowledged,
    ];

    // Without a secret there is nothing to see, which is not the same as a condition that holds.
    let empty = facts().await;
    for condition in bounds.into_iter().chain([ClosedSet, AdapterReviewed]) {
        assert_eq!(of(&empty, condition).holds, None, "{condition:?}");
    }
    let class = of(&empty, CustodianClass);
    assert_eq!(class.holds, None, "a class nobody attested is not known");

    let write = create_order(world.fake.destination());
    let (bound_policy, _) = world.secret(vec![write.clone()], Some(5)).await;
    let bound_only = facts().await;
    assert_eq!(of(&bound_only, ClosedSet).holds, Some(true));
    assert_eq!(of(&bound_only, ReflectionCurrent).holds, Some(true));
    for condition in [TwinIndependent, ComparedCovered, RevealAcknowledged] {
        assert_eq!(of(&bound_only, condition).holds, None, "{condition:?}");
    }

    let (twin_gated, _) = exchanged_pair(&world).await;
    let mut contained = write;
    contained.name = "http-header".into();
    contained.form = UseForm::Contained {
        form: ContainedForm::HttpHeader,
        position: "authorization".into(),
        method: Some("GET".into()),
        path_prefix: Some("/v1/".into()),
    };
    contained.parameters = BTreeMap::from([(
        "content_sha256".to_owned(),
        ParameterRule::Text { max_bytes: 64 },
    )]);
    contained.class = rtk_types::UseClass::Mediated(MraClass::Mra4);
    let now = world.env.now();
    let mut pass_through = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![contained],
        Some(5),
        now,
    );
    pass_through.acknowledgments.reveal_equivalent = true;
    import(
        &world.custodian,
        &world.creator,
        &pass_through,
        &bearer(),
        now,
    )
    .await;
    let all = facts().await;
    for condition in bounds {
        assert_eq!(of(&all, condition).holds, Some(true), "{condition:?}");
    }
    // Nothing was used yet, so no passport and no destination was checked.
    for condition in [PassportCurrent, DestinationMatches] {
        assert_eq!(
            (of(&all, condition).holds, of(&all, condition).at),
            (None, None)
        );
    }

    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let read = cell.call(
        &world.creator,
        &twin_gated,
        "bound:acme-http:get_order",
        &params(&[("order", text("o1"))]),
        UseEffect::Internal,
        None,
        world.env.now(),
    );
    done(&world.custodian.use_secret(read).await);
    let used = facts().await;
    for condition in [PassportCurrent, DestinationMatches] {
        let fact = of(&used, condition);
        assert_eq!(fact.holds, Some(true));
        assert_eq!(fact.at, Some(world.env.now()));
    }
    // A value that left in another form is not recognized, so this stays open for good.
    assert_eq!(of(&used, ValueInside).holds, None);

    // Another principal and another space learn nothing of these secrets.
    let stranger = world.custodian.assurance(principal(9), None).await.unwrap();
    assert_eq!(of(&stranger, ClosedSet).holds, None);
    let elsewhere = rtk_types::SpaceId::from_bytes([77; 16]);
    let elsewhere = world.custodian.assurance(agent, Some(elsewhere)).await;
    assert_eq!(of(&elsewhere.unwrap(), ClosedSet).holds, None);
    for facts in [&all, &used] {
        let shown = format!("{facts:?}");
        for private in [
            world.fake.origin.as_str(),
            &format!("{:?}", bound_policy.handle),
        ] {
            assert!(!shown.contains(private), "{shown}");
        }
    }
}

/// R10-2 (§7.11 scrubbing and fixed schema refusal): both twin executions scan their own
/// credential, including raw fields discarded by projection. Two schema rejections are the one
/// fixed `failed`, and only one is a mismatch (MRA-2), whichever credential got it. Either
/// execution's echo is in the signed use record. Successful pairs keep the same matched
/// projection and also record an echo from either discarded raw field.
#[tokio::test]
async fn twin_gated_replies_record_either_credentials_echo_even_when_rejected() {
    for rejected in [[true, true], [true, false], [false, true], [false, false]] {
        for echo_from in [None, Some(0), Some(1)] {
            let world = World::start(true).await;
            let (primary, _) = exchanged_pair(&world).await;
            assert_eq!(
                world.custodian.explain(primary.handle).await.unwrap().cap,
                48
            );
            let keys = world.acme.lock().unwrap().issued.clone();
            let replies = keys
                .iter()
                .enumerate()
                .map(|(index, key)| {
                    let mut body = json!({
                        "id": "o1", "status": "paid", "total_cents": 4200, "items": ["sku-1"],
                        "request_id": "request-o1"
                    });
                    if rejected[index] {
                        body["status"] = json!(17);
                    }
                    if echo_from == Some(index) {
                        body["detail"] = json!(key);
                    }
                    (key.clone(), body)
                })
                .collect();
            world.acme.lock().unwrap().read_replies = replies;
            let cell = Cell::register(&world.custodian, world.env.now()).await;
            let call = cell.call(
                &world.creator,
                &primary,
                "bound:acme-http:get_order",
                &params(&[("order", text("o1"))]),
                UseEffect::Internal,
                None,
                world.env.now(),
            );
            let answer = world.custodian.use_secret(call).await;
            let failed = rejected[0] && rejected[1];
            let differed = rejected[0] != rejected[1];
            if failed {
                assert_eq!(refusal(&answer), Outcome::Failed);
            } else if differed {
                assert_eq!(done(&answer), rtk_custodian::protocol::SEALED);
            } else {
                assert_eq!(
                    json_of(&done(&answer)),
                    json!({"id": "o1", "status": "paid", "total_cents": 4200, "items": ["sku-1"]})
                );
                assert!(matches!(
                    answer.result,
                    UseResult::Done { echo_detected, .. } if echo_detected == echo_from.is_some()
                ));
            }
            for key in &keys {
                assert!(never_the_value(&answer, key.as_bytes()));
            }
            let signed = answer.ledger.as_ref().unwrap();
            let entry = signed
                .verify(&world.custodian.identity().statement_key)
                .unwrap();
            assert_eq!(entry.outcome, failed.then_some(Outcome::Failed));
            assert_eq!(entry.echo_detected, echo_from.is_some());
            assert_eq!(entry.use_class, Some(UseClass::Mediated(MraClass::Mra2)));
            assert_eq!(
                world
                    .custodian
                    .ledger(primary.handle, entry.seq)
                    .await
                    .unwrap(),
                vec![signed.clone()]
            );
            let reads: Vec<_> = world
                .fake
                .seen()
                .into_iter()
                .filter(|s| s.path == "/v1/orders/o1")
                .collect();
            assert_eq!(
                reads.len(),
                if differed { 4 } else { 2 },
                "only a difference reissues the pair, and once"
            );
            let explanation = world.custodian.explain(primary.handle).await.unwrap();
            assert_eq!(explanation.spent_bits, f64::from(u8::from(differed)));
            assert_eq!(
                reads
                    .iter()
                    .map(|s| s.authorization.as_ref())
                    .collect::<BTreeSet<_>>()
                    .len(),
                2,
                "the two executions present distinct credentials"
            );
        }
    }
}

/// §7.11 MRA-2. Whether the destination's answer is one the adapter takes can depend on the
/// credential, so an answer refused for one of the two keys only is a mismatch, also one that is too
/// long. Afterwards the secret reads nothing more, or each read would tell it again, until a new
/// pair replaces it. A connection that ends before an answer stays an ordinary failure.
#[tokio::test]
async fn an_answer_refused_for_one_twin_alone_seals_the_read_until_a_new_pair() {
    for too_long in [false, true] {
        let world = World::start(true).await;
        let (primary, twin) = exchanged_pair(&world).await;
        let cell = Cell::each_use(&world.custodian, world.env.now()).await;
        let read = async || {
            let call = cell.call(
                &world.creator,
                &primary,
                "bound:acme-http:get_order",
                &params(&[("order", text("o1"))]),
                UseEffect::Internal,
                None,
                world.env.now(),
            );
            world.custodian.use_secret(call).await
        };
        let sent = || {
            let seen = world.fake.seen();
            seen.iter().filter(|s| s.path == "/v1/orders/o1").count()
        };
        let shown = async |handle| world.custodian.explain(handle).await.unwrap();
        let says = |explanation: &rtk_custodian::Explanation, words: &str| {
            let labels = explanation.handle.labels();
            labels.iter().any(|label| label.contains(words))
        };

        let one = world.acme.lock().unwrap().issued[0].clone();
        world.acme.lock().unwrap().unanswered = Some(one.clone());
        for _ in 0..3 {
            refusal(&read().await);
        }
        assert_eq!(sent(), 6);
        assert_eq!(shown(primary.handle).await.spent_bits, 0.0);
        world.acme.lock().unwrap().unanswered = None;
        done(&read().await);
        let before = shown(primary.handle).await;
        assert!(says(&before, "counts as a failure, not as a difference"));
        assert!(!says(&before, "were answered differently twice"));

        let mut body = json!({
            "id": "o1", "status": "paid", "total_cents": 4200, "items": ["sku-1"],
            "request_id": "request-o1"
        });
        if too_long {
            body["request_id"] = json!("x".repeat(70_000));
        } else {
            body["status"] = json!(17);
        }
        world.acme.lock().unwrap().read_replies = BTreeMap::from([(one, body)]);
        let reads = sent();
        for _ in 0..3 {
            assert_eq!(done(&read().await), rtk_custodian::protocol::SEALED);
        }
        assert_eq!(
            sent(),
            reads + 4,
            "the pair, once more, and then no request"
        );
        for handle in [primary.handle, twin.handle] {
            assert_eq!(shown(handle).await.spent_bits, 1.0);
        }
        let after = shown(primary.handle).await;
        for words in [
            "were answered differently twice",
            "No more reads are made with it",
            "replace the secret with a newly issued pair",
        ] {
            assert!(says(&after, words), "{words}: {:?}", after.handle.labels());
        }
    }
}

/// §7.11, Appendix G: a journaled read that nobody answered is made again under its key, and the
/// answer is released like a first one. It is compared with the twin, and what a mismatch dropped
/// stays dropped.
#[tokio::test]
async fn a_read_made_again_is_compared_and_released_like_the_first() {
    let world = World::start(true).await;
    let (primary, _) = exchanged_pair(&world).await;
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    let read = async |order: &str, effect| {
        let call = cell.call(
            &world.creator,
            &primary,
            "bound:acme-http:get_order",
            &params(&[("order", text(order))]),
            effect,
            None,
            world.env.now(),
        );
        world.custodian.use_secret(call).await
    };
    let sent = |order: &str| {
        let path = format!("/v1/orders/{order}");
        let seen = world.fake.seen();
        seen.iter().filter(|s| s.path == path).count()
    };
    let key = world.acme.lock().unwrap().issued[0].clone();
    let unanswered = async |order: &str, effect| {
        world.acme.lock().unwrap().unanswered = Some(key.clone());
        let lost = read(order, effect).await;
        assert_eq!(refusal(&lost), Outcome::TargetUnavailable);
        assert!(lost.retry_ready, "a read has no outcome to find out");
        world.acme.lock().unwrap().unanswered = None;
    };

    let effect = journaled();
    unanswered("o1", effect).await;
    assert_eq!(sent("o1"), 2);
    world.acme.lock().unwrap().reflect = true;
    let answer = done(&read("o1", effect).await);
    assert_eq!(answer, rtk_custodian::protocol::SEALED);
    assert_eq!(sent("o1"), 6, "the pair again, and once more");
    let spent = async || {
        let shown = world.custodian.explain(primary.handle).await.unwrap();
        shown.spent_bits
    };
    assert_eq!(spent().await, 1.0);

    // The read goes on without its twin, and without the field that differed.
    let effect = journaled();
    unanswered("o2", effect).await;
    let answer = json_of(&done(&read("o2", effect).await));
    assert_eq!(answer["status"], "paid");
    assert_eq!(answer.get("total_cents"), None, "{answer}");
    assert_eq!(sent("o2"), 2);
    let stored = json_of(&done(&read("o2", effect).await));
    assert_eq!(stored, answer);
    assert_eq!(sent("o2"), 2, "a finished read is not made again");
    assert_eq!(spent().await, 1.0);
}

/// §7.11 CI-1′: what a twin confirmed says nothing of the value to the cell it enters, now or
/// handed out again. What was released without a comparison does.
#[tokio::test]
async fn a_twin_confirmed_answer_costs_the_cell_nothing() {
    let world = World::start(true).await;
    let (primary, _) = exchanged_pair(&world).await;
    let read = async |cell: &Cell, effect| {
        let order = params(&[("order", text("o1"))]);
        let name = "bound:acme-http:get_order";
        let now = world.env.now();
        let call = cell.call(&world.creator, &primary, name, &order, effect, None, now);
        done(&world.custodian.use_secret(call).await)
    };
    for (reflect, cost) in [(false, 0.0), (true, 1.0)] {
        if reflect {
            // The mismatch itself is charged, and leaves the read without its twin.
            world.acme.lock().unwrap().reflect = true;
            let cell = Cell::register(&world.custodian, world.env.now()).await;
            read(&cell, UseEffect::Internal).await;
        }
        let effect = journaled();
        for _ in 0..2 {
            let cell = Cell::register(&world.custodian, world.env.now()).await;
            read(&cell, effect).await;
            let charged = charged_by_a_probe(
                &world.custodian,
                &world.creator,
                &primary,
                &cell,
                world.fake.destination(),
                world.env.now(),
            )
            .await;
            assert_eq!(charged, cost);
        }
    }
}

/// APX-G-TWIN-GATED-READ (AT-G7): a destination that reflects the credential makes the pair
/// disagree; the pair is re-issued once, then the agent receives `sealed`, each lineage is
/// charged one bit, and the creator is told to rotate at the source.
#[tokio::test]
async fn a_reflecting_destination_is_sealed_after_one_reissue() {
    let world = World::start(true).await;
    let (primary, _) = exchanged_pair(&world).await;
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    world.acme.lock().unwrap().reflect = true;
    let call = cell.call(
        &world.creator,
        &primary,
        "bound:acme-http:get_order",
        &params(&[("order", text("o1"))]),
        UseEffect::Internal,
        None,
        world.env.now(),
    );
    let output = done(&world.custodian.use_secret(call).await);
    assert_eq!(output, rtk_custodian::protocol::SEALED);
    let reads = world
        .fake
        .seen()
        .iter()
        .filter(|s| s.path.starts_with("/v1/orders/"))
        .count();
    assert_eq!(reads, 4, "the mismatching pair was re-issued exactly once");
    let explanation = world.custodian.explain(primary.handle).await.unwrap();
    assert_eq!(explanation.spent_bits, 1.0);
    assert!(
        explanation
            .advice
            .iter()
            .any(|a| a.starts_with(rtk_custodian::lifecycle::ROTATE_AT_SOURCE))
    );
    // The reflected field is never released afterwards.
    let call = cell.call(
        &world.creator,
        &primary,
        "bound:acme-http:get_order",
        &params(&[("order", text("o2"))]),
        UseEffect::Internal,
        None,
        world.env.now(),
    );
    let answer = world.custodian.use_secret(call).await;
    if let UseResult::Done { output, .. } = &answer.result {
        assert!(!String::from_utf8_lossy(output).contains("total_cents"));
    }
}

/// §7.11, baseline control: a mismatch alone never touches the adapter. A person's verdict does, once
/// the custodian saw the mismatch with two of the principals they call independent.
#[tokio::test]
async fn an_adapter_is_quarantined_only_by_a_verdict_on_a_reproduced_mismatch() {
    use rtk_secrets::twin::Escalation;
    let mut world = World::start(true).await;
    world.acme.lock().unwrap().reflect = true;
    let state = world.env.dir.path().to_owned();
    let verdict = |baseline: &str, reviewer: &str| {
        let verdict = serde_json::json!([{
            "adapter": "acme-http", "field": "total_cents",
            "principals": [common::principal(1), common::principal(2)],
            "baseline": baseline, "reviewer": reviewer, "date": "2026-01-01",
        }]);
        std::fs::write(
            state.join(rtk_custodian::adapter::reflection::FILE),
            verdict.to_string(),
        )
        .unwrap();
    };
    for (n, reproduced) in [(1, false), (2, true)] {
        world.creator = Creator::new(n);
        let (primary, _) = exchanged_pair(&world).await;
        let cell = Cell::register(&world.custodian, world.env.now()).await;
        let read = |order: &str| {
            cell.call(
                &world.creator,
                &primary,
                "bound:acme-http:get_order",
                &params(&[("order", text(order))]),
                UseEffect::Internal,
                None,
                world.env.now(),
            )
        };
        let output = done(&world.custodian.use_secret(read("o1")).await);
        assert_eq!(output, rtk_custodian::protocol::SEALED);
        let advice = world
            .custodian
            .explain(primary.handle)
            .await
            .unwrap()
            .advice;
        assert!(
            advice
                .iter()
                .any(|a| a.contains("total_cents") && a.contains("reflection-verdicts.json")),
            "{advice:?}"
        );
        if !reproduced {
            verdict("value-rotation-changed", "a reviewer");
            assert_eq!(
                world.custodian.judge_reflection(&state).await.unwrap(),
                [Escalation::HumanReviewAlarm],
                "one principal is no reproduction"
            );
            continue;
        }
        for (baseline, reviewer) in [
            ("undetermined", "a reviewer"),
            ("value-rotation-changed", " "),
        ] {
            verdict(baseline, reviewer);
            assert_eq!(
                world.custodian.judge_reflection(&state).await.unwrap(),
                [Escalation::HumanReviewAlarm]
            );
        }
        verdict("value-rotation-unchanged", "a reviewer");
        assert_eq!(
            world.custodian.judge_reflection(&state).await.unwrap(),
            [Escalation::BenignDrop]
        );
        let answer = world.custodian.use_secret(read("o2")).await;
        if let UseResult::Done { output, .. } = &answer.result {
            assert!(!String::from_utf8_lossy(output).contains("total_cents"));
        }
        verdict("value-rotation-changed", "a reviewer");
        assert_eq!(
            world.custodian.judge_reflection(&state).await.unwrap(),
            [Escalation::AdapterQuarantined]
        );
        let sent = world.fake.seen().len();
        refusal(&world.custodian.use_secret(read("o3")).await);
        assert_eq!(world.fake.seen().len(), sent, "nothing is sent any more");
    }
}

/// A key whose estimated min-entropy is 84 bits: Q_L = min(48, 84 − 80) = 4 bits.
fn low_entropy_key() -> Vec<u8> {
    let mut value = b"0a".to_vec();
    value.extend(data_encoding::HEXLOWER.encode(&random16()).bytes().take(19));
    value
}

fn predicate(destination: Destination) -> UseClause {
    let mut clause = bound(
        "acme-http",
        "verify_key_prefix",
        "acme",
        destination,
        MraClass::Mra3,
        EffectClass::E1,
    );
    clause.charged = true;
    clause.parameters =
        BTreeMap::from([("prefix".to_owned(), ParameterRule::Text { max_bytes: 64 })]);
    clause
}

fn probes(fake: &Fake) -> usize {
    fake.seen()
        .iter()
        .filter(|s| s.path.starts_with("/v1/keys/verify-prefix/"))
        .count()
}

/// The released symbol of a charged observable (big-endian, first eight bytes).
fn symbol(output: &[u8]) -> u64 {
    u64::from_be_bytes(output[..8].try_into().unwrap())
}

/// APX-G-CHARGED-PREDICATE (AT-G4): each probe reserves its full charge before the request is
/// sent; at Q_L the next probe is never sent and answers `secret-budget-exhausted` at its
/// scheduled time.
#[tokio::test]
async fn the_charged_predicate_reserves_before_sending_and_stops_at_q_l() {
    let world = World::start(true).await;
    let value = low_entropy_key();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let policy = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![predicate(world.fake.destination())],
        None,
        world.env.now(),
    );
    import(
        &world.custodian,
        &world.creator,
        &policy,
        &value,
        world.env.now(),
    )
    .await;
    assert_eq!(world.custodian.explain(policy.handle).await.unwrap().cap, 4);
    let unspent = world.custodian.explain(policy.handle).await.unwrap();
    let shown = |symbol: u64| {
        let mut observable = symbol.to_be_bytes().to_vec();
        observable.resize(16, 0);
        let json = rtk_custodian::adapter::readable(&policy.uses[0], &observable).unwrap();
        serde_json::from_slice::<serde_json::Value>(&json).unwrap()["match"].clone()
    };
    assert_eq!(shown(1), "match");
    assert_eq!(shown(0), "no match, or the call failed");
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let probe = |prefix: &str| {
        cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:verify_key_prefix",
            &params(&[("prefix", text(prefix))]),
            UseEffect::Internal,
            None,
            world.env.now(),
        )
    };
    let started = Instant::now();
    let matched = done(&world.custodian.use_secret(probe("0a")).await);
    assert!(
        started.elapsed() >= Duration::from_millis(400),
        "emitted at its bucket"
    );
    assert_eq!(matched.len(), 16, "a fixed-length observable");
    assert_eq!(symbol(&matched), 1);
    assert_eq!(
        symbol(&done(&world.custodian.use_secret(probe("ff")).await)),
        0
    );
    for prefix in ["0a0", "0a1"] {
        done(&world.custodian.use_secret(probe(prefix)).await);
    }
    let explanation = world.custodian.explain(policy.handle).await.unwrap();
    assert_eq!(
        (explanation.spent_bits, explanation.remaining_bits),
        (4.0, 0.0)
    );
    // The panel carries the ledger signed: anybody who kept an earlier one can tell a rollback.
    let key = world.custodian.identity().statement_key;
    let earlier = unspent.leak_ledger.verify(&key).unwrap();
    let later = explanation.leak_ledger.verify(&key).unwrap();
    assert_eq!((earlier.spent_factor, later.spent_factor), (1, 16));
    later.verify_successor(earlier).unwrap();
    assert!(earlier.verify_successor(later).is_err());
    assert_eq!(probes(&world.fake), 4);

    let started = Instant::now();
    let answer = world.custodian.use_secret(probe("0a")).await;
    assert_eq!(refusal(&answer), Outcome::SecretBudgetExhausted);
    assert!(
        started.elapsed() >= Duration::from_millis(400),
        "answered at the scheduled time"
    );
    assert_eq!(
        probes(&world.fake),
        4,
        "the destination never saw probe five"
    );
    let explanation = world.custodian.explain(policy.handle).await.unwrap();
    assert_eq!(explanation.spent_bits, 4.0);
}

/// §7.11 CI-4′, AT-50, AT-51: whoever lost a charged answer repeats the call under its key, from
/// another cell and after a restart, and gets the stored bytes. Nothing is computed, sent or charged
/// again, and the answer that took the last of the budget is still there.
#[tokio::test]
async fn a_lost_charged_answer_is_handed_out_again_under_its_key() {
    let world = World::start(true).await;
    let value = low_entropy_key();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let policy = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![predicate(world.fake.destination())],
        None,
        world.env.now(),
    );
    let now = world.env.now();
    import(&world.custodian, &world.creator, &policy, &value, now).await;
    let probe = |cell: &Cell, prefix: &str, ext_key| {
        cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:verify_key_prefix",
            &params(&[("prefix", text(prefix))]),
            UseEffect::Journaled {
                class: ExternalClass::E2,
                attempt_id: AttemptId::from_bytes(random16()),
                ext_key,
                claim_generation: None,
            },
            None,
            now,
        )
    };
    let caller = principal(AGENT);
    let key = ExtKey(random32());
    let first = Cell::register(&world.custodian, now).await;
    assert_eq!(
        world.custodian.attempt_report(caller, key).await.unwrap(),
        AttemptReport::Absent
    );
    let lost = done(&world.custodian.use_secret(probe(&first, "0a", key)).await);
    assert_eq!(symbol(&lost), 1);
    for prefix in ["ff", "fe", "fd"] {
        let other = probe(&first, prefix, ExtKey(random32()));
        done(&world.custodian.use_secret(other).await);
    }
    let spent = world.custodian.explain(policy.handle).await.unwrap();
    assert_eq!((spent.spent_bits, spent.remaining_bits), (4.0, 0.0));

    world.custodian.destroy_cell(first.id).await.unwrap();
    assert_eq!(
        world.custodian.attempt_report(caller, key).await.unwrap(),
        AttemptReport::Kept {
            until: policy.expires
        }
    );
    let second = Cell::register(&world.custodian, now).await;
    for _ in 0..2 {
        let again = done(&world.custodian.use_secret(probe(&second, "0a", key)).await);
        assert_eq!(again, lost, "the stored bytes");
    }
    let another = world.custodian.use_secret(probe(&second, "ff", key)).await;
    assert!(
        matches!(another.result, UseResult::Refused(_)),
        "the key names one call"
    );
    let fresh = probe(&second, "0a", ExtKey(random32()));
    assert_eq!(
        refusal(&world.custodian.use_secret(fresh).await),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(probes(&world.fake), 4, "the destination heard no more");
    let after = world.custodian.explain(policy.handle).await.unwrap();
    assert_eq!(after.spent_bits, 4.0);
    drop(world.custodian);
    let reopened = world.env.open().await;
    assert_eq!(
        reopened.attempt_report(caller, key).await.unwrap(),
        AttemptReport::Kept {
            until: policy.expires
        }
    );
}

/// §7.11 CI-1′, CI-2: an uncertified answer kept in a short-lived cell leaves the main cell's
/// charges as they were. In the cell that holds one, everything the cell supplies toward a
/// destination is charged too, and nothing goes out that no budget covers.
#[tokio::test]
async fn bytes_from_a_cell_that_holds_a_projection_are_charged_and_a_separate_cell_avoids_it() {
    let world = World::start(true).await;
    let mut probing = predicate(world.fake.destination());
    let prefixes = ["0a", "0b", "0c", "0d"].map(str::to_owned);
    probing.parameters = BTreeMap::from([(
        "prefix".to_owned(),
        ParameterRule::Enumeration(prefixes.into()),
    )]);
    let (policy, _) = world
        .secret(
            vec![create_order(world.fake.destination()), probing],
            Some(20),
        )
        .await;
    let now = world.env.now();
    let main = Cell::register(&world.custodian, now).await;
    let aside = Cell::register(&world.custodian, now).await;
    let order_from = |cell: &Cell| {
        cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            now,
        )
    };
    let probe = || {
        main.call(
            &world.creator,
            &policy,
            "bound:acme-http:verify_key_prefix",
            &params(&[("prefix", text("0a"))]),
            UseEffect::Internal,
            None,
            now,
        )
    };
    let spent = async || {
        world
            .custodian
            .explain(policy.handle)
            .await
            .unwrap()
            .spent_bits
    };

    done(&world.custodian.use_secret(order_from(&aside)).await);
    world.custodian.destroy_cell(aside.id).await.unwrap();
    assert!(matches!(
        world.custodian.use_secret(order_from(&aside)).await.result,
        UseResult::Refused(_)
    ));
    done(&world.custodian.use_secret(probe()).await);
    assert_eq!(spent().await, 1.0, "the main cell's charge is unchanged");

    done(&world.custodian.use_secret(order_from(&main)).await);
    assert_eq!(spent().await, 1.0, "it held nothing when it asked");
    done(&world.custodian.use_secret(probe()).await);
    assert_eq!(spent().await, 4.0, "one bit answered, two bits supplied");
    let sent = world.fake.seen().len();
    let answer = world.custodian.use_secret(order_from(&main)).await;
    assert_eq!(refusal(&answer), Outcome::SecretBudgetExhausted);
    assert!(answer.before_call);
    assert_eq!(world.fake.seen().len(), sent, "free text was not sent");
    assert_eq!(spent().await, 4.0);
}

/// §7.11, §25 C2: a rotation that lowers a lineage's ceiling leaves what is still unspent usable.
#[tokio::test]
async fn a_lowered_ceiling_keeps_the_unspent_bits_usable() {
    let world = World::start(true).await;
    let now = world.env.now();
    let keys = [low_entropy_key(), low_entropy_key()];
    for key in &keys {
        let key = String::from_utf8(key.clone()).unwrap();
        world.acme.lock().unwrap().keys.push(key);
    }
    let first = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![predicate(world.fake.destination())],
        None,
        now,
    );
    import(&world.custodian, &world.creator, &first, &keys[0], now).await;
    let cell = Cell::register(&world.custodian, now).await;
    let probe = |policy: &UsePolicy| {
        cell.call(
            &world.creator,
            policy,
            "bound:acme-http:verify_key_prefix",
            &params(&[("prefix", text("0a"))]),
            UseEffect::Internal,
            None,
            now,
        )
    };
    done(&world.custodian.use_secret(probe(&first)).await);

    let mut second = first.clone();
    second.generation = Generation(2);
    second.q_l = Some(2);
    import(&world.custodian, &world.creator, &second, &keys[1], now).await;
    let explanation = world.custodian.explain(first.handle).await.unwrap();
    assert_eq!(
        (
            explanation.cap,
            explanation.spent_bits,
            explanation.remaining_bits
        ),
        (2, 1.0, 1.0)
    );
    done(&world.custodian.use_secret(probe(&second)).await);
    let answer = world.custodian.use_secret(probe(&second)).await;
    assert_eq!(refusal(&answer), Outcome::SecretBudgetExhausted);
    assert_eq!(probes(&world.fake), 2);
}

/// SEC-7.11-CI4-COMMIT, APX-G-CHARGED-PREDICATE (AT-G6): killed between reserve and commit,
/// the custodian settles the release at restart as `sealed` with the reservation charged
/// (over-charge, never under-charge) and nothing computed; killed between commit and emit, it
/// emits the stored result. Neither is ever computed again.
#[tokio::test]
async fn a_crash_inside_a_charged_release_over_charges_and_never_recomputes() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(Mutex::new(Acme::default()));
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, acme(state.clone())).await;
    std::fs::write(dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
    std::fs::write(dir.path().join("origin"), &fake.origin).unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(START));
    let open = || async {
        let mut config = child_config(dir.path(), clock.clone());
        config.network = Some(network(&ca, &[fake.origin.as_str()], clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let creator = Creator::new(1);
    let custodian = open().await;
    let value = low_entropy_key();
    state
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let policy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![predicate(fake.destination())],
        None,
        START,
    );
    import(&custodian, &creator, &policy, &value, START).await;
    let cell = Cell::register(&custodian, START).await;
    let probe = || {
        cell.call(
            &creator,
            &policy,
            "bound:acme-http:verify_key_prefix",
            &params(&[("prefix", text("0a"))]),
            UseEffect::Internal,
            None,
            START,
        )
    };
    done(&custodian.use_secret(probe()).await);
    drop(custodian);

    let reserved = probe();
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(reserved.clone())),
        "custodian.release.after_reserve",
    )
    .await;
    let custodian = open().await;
    let explanation = custodian.explain(policy.handle).await.unwrap();
    assert_eq!(explanation.spent_bits, 2.0, "the reservation stays charged");
    assert_eq!(
        probes(&fake),
        1,
        "nothing was computed for the crashed probe"
    );
    // The same passport is never computed again.
    assert!(matches!(
        custodian.use_secret(reserved).await.result,
        UseResult::Refused(_)
    ));
    assert_eq!(probes(&fake), 1);
    drop(custodian);

    let committed = probe();
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(committed.clone())),
        "custodian.release.after_commit",
    )
    .await;
    assert_eq!(probes(&fake), 2);
    let custodian = open().await;
    let explanation = custodian.explain(policy.handle).await.unwrap();
    assert_eq!(explanation.spent_bits, 3.0, "charged exactly once");
    assert!(matches!(
        custodian.use_secret(committed).await.result,
        UseResult::Refused(_)
    ));
    assert_eq!(probes(&fake), 2);
}

/// A use answer must never contain the value.
fn never_the_value(answer: &UseAnswer, value: &[u8]) -> bool {
    let encoded = rtk_codec::to_vec(answer).unwrap();
    !encoded.windows(value.len()).any(|w| w == value)
}

/// SEC-7.11-USE-PIPELINE: a failure at each step of `secret.use` yields that step's typed
/// outcome, is recorded, and releases nothing; only admitted uses reach the destination.
#[tokio::test]
async fn each_step_of_the_use_pipeline_refuses_with_its_own_outcome() {
    let world = World::start(true).await;
    let (policy, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(2))
        .await;
    let cell = Cell::each_of(&world.custodian, world.env.now(), 32).await;
    let now = world.env.now();
    let call = |effect| {
        cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            effect,
            None,
            now,
        )
    };
    // 0. Path class: S2 toward an X0 path is unsupported for the recipient.
    let mut x0 = call(journaled());
    x0.facts.enforcement = rtk_types::EnforcementClass::X0;
    // 2. Policy: a token bound to another holder does not verify.
    let mut stolen = call(journaled());
    let other = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::rand_core::OsRng,
        rtk_crypto::KeyClass::Session,
    );
    stolen.token = world.creator.token(&policy, &other.verifying_key(), now);
    // 3. Authority: the effective authority does not allow it.
    let mut unauthorized = call(journaled());
    unauthorized.facts.authority_allowed = false;
    // 3. A stale revocation feed is not current enough to act on.
    let mut stale = call(journaled());
    stale.facts.revocation_as_of = rtk_types::Timestamp::from_millis(0);
    // 4. Journal: an E3 operation without its journaled attempt.
    let unjournaled = call(UseEffect::Internal);
    let mut outcomes = Vec::new();
    for c in [x0, stolen, unauthorized, stale, unjournaled] {
        outcomes.push(refusal(&world.custodian.use_secret(c).await));
    }
    assert_eq!(outcomes[0], Outcome::UnsupportedForRecipient);
    assert!(
        matches!(
            outcomes[1],
            Outcome::PolicyDenied | Outcome::SecretUseDenied { .. } | Outcome::SignatureInvalid
        ),
        "{}",
        outcomes[1]
    );
    assert_eq!(outcomes[2], Outcome::PolicyDenied);
    assert_eq!(outcomes[3], Outcome::PolicyInputStale);
    assert_eq!(outcomes[4], Outcome::JournalUnavailable);
    assert!(
        world.fake.seen().is_empty(),
        "no refused use reached the destination"
    );

    // 6. Perform: the destination fails; the one fixed typed error, the use spent.
    world.acme.lock().unwrap().keys.clear();
    assert_eq!(
        refusal(&world.custodian.use_secret(call(journaled())).await),
        Outcome::Failed
    );
    let key = world.fake.seen()[0].authorization.clone().unwrap();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(key.trim_start_matches("Bearer ").to_owned());
    done(&world.custodian.use_secret(call(journaled())).await);
    // 5. Spend: the slice is empty.
    assert_eq!(
        refusal(&world.custodian.use_secret(call(journaled())).await),
        Outcome::SecretBudgetExhausted
    );
    // 1. Live: a revoked handle is no longer usable.
    world.custodian.revoke(policy.handle).await.unwrap();
    assert_eq!(
        refusal(&world.custodian.use_secret(call(journaled())).await),
        Outcome::SecretUseDenied { reason: None }
    );
    assert_eq!(world.fake.seen().len(), 2);
    // 8. Record: every admitted use and every admission refusal is in the use ledger.
    let recorded: Vec<_> = world
        .custodian
        .ledger(policy.handle, 0)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.statement.event == LedgerEvent::Use)
        .map(|e| e.statement.outcome)
        .collect();
    assert!(recorded.contains(&Some(Outcome::Failed)));
    assert!(recorded.contains(&None));
    assert!(recorded.contains(&Some(Outcome::SecretBudgetExhausted)));
}

/// SEC-7.11-ROTATE: a non-independent rotation keeps the handle and its lineage ledger, the new
/// generation's policy governs from then on, the old generation is unusable, and an older
/// generation is never accepted again.
#[tokio::test]
async fn a_rotation_keeps_the_lineage_and_retires_the_old_generation() {
    let world = World::start(true).await;
    let value = bearer();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let now = world.env.now();
    let first = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![create_order(world.fake.destination())],
        Some(5),
        now,
    );
    let first_payload = import_payload(&world.custodian, &world.creator, &first, &value, now).await;
    world
        .custodian
        .accept(
            first_payload.clone(),
            world.creator.facts(IngestOrigin::Import),
        )
        .await
        .unwrap();
    let cell = Cell::each_use(&world.custodian, now).await;
    done(
        &world
            .custodian
            .use_secret(cell.call(
                &world.creator,
                &first,
                "bound:acme-http:create_order",
                &order(1),
                journaled(),
                None,
                now,
            ))
            .await,
    );
    assert_eq!(
        world
            .custodian
            .explain(first.handle)
            .await
            .unwrap()
            .handle
            .budget_remaining(),
        Some(4)
    );

    // The operator rotates the key at its source: generation 2, same handle and lineage.
    let rotated_value = bearer();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(rotated_value.clone()).unwrap());
    let mut second = first.clone();
    second.generation = Generation(2);
    import(
        &world.custodian,
        &world.creator,
        &second,
        &rotated_value,
        now,
    )
    .await;
    let explanation = world.custodian.explain(first.handle).await.unwrap();
    assert_eq!(
        explanation.handle.budget_remaining(),
        Some(5),
        "use counts do not carry over unless the new policy says so"
    );
    assert!(
        explanation
            .ledger
            .iter()
            .any(|e| e.statement.event == LedgerEvent::Rotation)
    );

    // The old generation's token no longer verifies; the new one's does, with the new value.
    let old = cell.call(
        &world.creator,
        &first,
        "bound:acme-http:create_order",
        &order(1),
        journaled(),
        None,
        now,
    );
    assert!(matches!(
        world.custodian.use_secret(old).await.result,
        UseResult::Refused(_)
    ));
    done(
        &world
            .custodian
            .use_secret(cell.call(
                &world.creator,
                &second,
                "bound:acme-http:create_order",
                &order(1),
                journaled(),
                None,
                now,
            ))
            .await,
    );
    let last = world.fake.seen().pop().unwrap();
    assert_eq!(
        last.authorization.unwrap(),
        ["Bearer ", std::str::from_utf8(&rotated_value).unwrap()].concat()
    );

    // Generation 1's message, delivered again, is refused as stale.
    assert_eq!(
        world
            .custodian
            .accept(first_payload, world.creator.facts(IngestOrigin::Import))
            .await
            .unwrap_err()
            .outcome,
        Outcome::EpochStale
    );
}

/// §7.11. A top-up that hides how much it adds is refused, and the generation it names is held from
/// then on: the older one is not used beside it.
#[tokio::test]
async fn a_refused_top_up_ends_the_generation_before_it() {
    let world = World::start(true).await;
    let now = world.env.now();
    let (first, value) = world
        .secret(vec![create_order(world.fake.destination())], Some(5))
        .await;
    let cell = Cell::each_use(&world.custodian, now).await;
    let order = || {
        cell.call(
            &world.creator,
            &first,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            now,
        )
    };
    done(&world.custodian.use_secret(order()).await);
    let mut second = first.clone();
    second.generation = Generation(2);
    let slice = &mut second.budget.slices[0];
    slice.size = 50;
    second.budget.count = Some(50);
    second.budget.carry = Some([(slice.id, 1)].into());
    let payload = import_payload(&world.custodian, &world.creator, &second, &value, now).await;
    assert_eq!(
        world
            .custodian
            .accept(payload, world.creator.facts(IngestOrigin::Import))
            .await
            .unwrap_err()
            .outcome,
        Outcome::PolicyDenied
    );
    assert_eq!(
        refusal(&world.custodian.use_secret(order()).await),
        Outcome::EpochStale
    );
    assert_eq!(world.orders_sent(), 1);
}

/// Whether the handle panel shows "authority possibly live".
async fn possibly_live(custodian: &Custodian, handle: rtk_types::SecretHandleId) -> bool {
    custodian
        .explain(handle)
        .await
        .unwrap()
        .handle
        .labels()
        .contains(&rtk_secrets::labels::AUTHORITY_POSSIBLY_LIVE.to_owned())
}

/// The counts of every AF5 detection in the signed use ledger of `handle`.
async fn detections(custodian: &Custodian, handle: rtk_types::SecretHandleId) -> Vec<u64> {
    custodian
        .ledger(handle, 0)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|entry| match entry.statement.event {
            LedgerEvent::AuthorityDetected { count } => Some(count),
            _ => None,
        })
        .collect()
}

/// SEC-7.11-ORP-AF (AF5, AT-71): "The custodian diffs issuer-side authority sets ... against
/// what the gate created, at least every `orp-monitor-cadence`." What the gate created comes
/// from its own record: the inventory the custodian listed with the credential when it accepted
/// it, before any use. A key minted at the issuer after the activation is detected at the first
/// listing, within the cadence, recorded in the signed use ledger, and held "authority possibly
/// live" in the permanent issuance quarantine: an issuer that stops listing it is no evidence
/// that it is dead, and a key it lists again is not detected twice.
#[tokio::test]
async fn af5_reports_from_the_first_listing_what_the_gate_did_not_create() {
    let world = World::start(true).await;
    world.acme.lock().unwrap().listed = vec!["key-1".into()];
    let (policy, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(5))
        .await;
    assert_eq!(
        world.fake.listings(),
        1,
        "listed at acceptance, before any use"
    );
    // A key minted at the issuer outside the gate, after the credential became usable.
    world.acme.lock().unwrap().listed.push("key-2".into());
    world.custodian.monitor_authority().await.unwrap();
    assert_eq!(world.fake.listings(), 1, "not listed again at once");
    // Listed again a minute before its cadence runs out: a pass that starts late and takes
    // its longest still lists it within the cadence.
    world
        .env
        .clock
        .advance(rtk_types::defaults::ORP_MONITOR_CADENCE.saturating_sub(DurationMs::from_mins(1)));
    world.custodian.monitor_authority().await.unwrap();
    assert_eq!(world.fake.listings(), 2);
    assert_eq!(detections(&world.custodian, policy.handle).await, vec![1]);
    assert!(possibly_live(&world.custodian, policy.handle).await);
    // The issuer stops listing it, then lists it again: still possibly live, detected once.
    for listed in [vec!["key-1"], vec!["key-1", "key-2"]] {
        world.acme.lock().unwrap().listed = listed.into_iter().map(str::to_owned).collect();
        world
            .env
            .clock
            .advance(rtk_types::defaults::ORP_MONITOR_CADENCE);
        world.custodian.monitor_authority().await.unwrap();
        assert!(possibly_live(&world.custodian, policy.handle).await);
        assert_eq!(detections(&world.custodian, policy.handle).await, vec![1]);
    }
}

/// §7.11 R-IND′: a replaced value whose issuer confirms nothing is tried where it was used, with
/// the request it was last used for, until the destination has refused it without a break for the
/// issuer's propagation bound. That evidence is provisional, and the handle says so.
#[tokio::test]
async fn a_replaced_value_refused_for_the_propagation_bound_is_probe_evidenced() {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let world = World::start(true).await;
    let tokens = [0, 1].map(|n| format!("acme_{n}{}", data_encoding::HEXLOWER.encode(&random16())));
    world.acme.lock().unwrap().issued = tokens.to_vec();
    let creator = &world.creator;
    let first = policy(
        creator,
        world.key(),
        SecretKind::Token,
        vec![get_order(world.fake.destination(), MraClass::Mra3, None)],
        None,
        world.env.now(),
    );
    let mut second = first.clone();
    second.generation = Generation(2);
    second.lineage = rtk_types::LineageId::from_bytes(random16());
    let put = async |policy: &UsePolicy, code: &str| {
        let request = creator.request(
            policy,
            IngestOrigin::Exchange,
            world.key(),
            0,
            world.env.now(),
        );
        let spec = ExchangeSpec {
            token_url: format!("{}/token", world.fake.origin),
            client_id: "ratatoskr".into(),
            code: code.into(),
            redirect_uri: "https://localhost/callback".into(),
            code_verifier: None,
            twin: None,
            attempt_id: AttemptId::from_bytes(random16()),
            ext_key: ExtKey(random32()),
            settlement_url: None,
        };
        let answer = world
            .custodian
            .exchange(&creator.context(), request, spec)
            .await;
        world
            .custodian
            .accept(sealed(answer), creator.facts(IngestOrigin::Exchange))
            .await
            .unwrap();
    };
    put(&first, "c1").await;
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    done(
        &world
            .custodian
            .use_secret(cell.call(
                creator,
                &first,
                "bound:acme-http:get_order",
                &params(&[("order", text("o7"))]),
                UseEffect::Internal,
                None,
                world.env.now(),
            ))
            .await,
    );
    put(&second, "c2").await;

    let bound = rtk_types::DurationMs::from_mins(10);
    let ask = async |principal, client_id: Option<String>| {
        rtk_custodian::serve::answer_gate(
            &world.custodian,
            GateCall::RetireReplaced {
                handle: first.handle,
                generation: first.generation,
                creator: principal,
                client_id,
                propagation: Some(bound),
                tell: None,
            },
        )
        .await
    };
    assert!(matches!(
        ask(principal(7), None).await,
        GateAnswer::Refused(_)
    ));
    assert!(matches!(
        ask(creator.principal, Some("ratatoskr".into())).await,
        GateAnswer::Refused(Outcome::Malformed)
    ));
    assert!(matches!(
        ask(creator.principal, None).await,
        GateAnswer::Done
    ));
    let probes = || {
        world
            .fake
            .seen()
            .iter()
            .filter(|seen| {
                seen.path == "/v1/orders/o7"
                    && seen.authorization == Some(format!("Bearer {}", tokens[0]))
            })
            .count()
            - 1
    };
    let evidenced = async || {
        let shown = world.custodian.explain(first.handle).await.unwrap();
        shown
            .handle
            .labels()
            .iter()
            .any(|label| label.contains("probe-evidenced, not issuer-confirmed"))
    };
    // Two probes are never further apart than half the bound.
    let pass = async || {
        let wait = rtk_types::DurationMs::from_mins(5);
        world.env.clock.advance(
            wait.checked_add(rtk_types::DurationMs::from_secs(1))
                .unwrap(),
        );
        world.custodian.probe_replaced_values().await.unwrap();
    };
    world.custodian.probe_replaced_values().await.unwrap();
    assert_eq!(probes(), 0, "the first probe waits too");
    let revoke = || {
        let mut acme = world.acme.lock().unwrap();
        acme.keys.retain(|key| *key != tokens[0]);
    };
    pass().await;
    assert_eq!(probes(), 1);
    // The run of refusals starts again when the old value is taken once more.
    revoke();
    pass().await;
    pass().await;
    world.acme.lock().unwrap().keys.push(tokens[0].clone());
    pass().await;
    revoke();
    pass().await;
    pass().await;
    assert_eq!(probes(), 6);
    assert!(!evidenced().await, "refused for only half the bound");
    pass().await;
    assert!(evidenced().await);
    pass().await;
    assert_eq!(probes(), 7, "a value with evidence is tried no more");
    // The new value was never sent in its place, and still works.
    assert!(world.acme.lock().unwrap().keys.contains(&tokens[1]));
}

/// SEC-7.11-ORP-AF: without a record from acceptance (its listing failed), nothing the issuer
/// lists counts as created by the gate: the first listing that succeeds reports every item.
#[tokio::test]
async fn af5_without_an_acceptance_inventory_reports_everything_listed() {
    let world = World::start(true).await;
    world.acme.lock().unwrap().listing_fails = true;
    let (policy, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(5))
        .await;
    assert!(!possibly_live(&world.custodian, policy.handle).await);
    {
        let mut acme = world.acme.lock().unwrap();
        acme.listing_fails = false;
        acme.listed = vec!["key-1".into(), "key-2".into()];
    }
    world
        .env
        .clock
        .advance(rtk_types::defaults::ORP_MONITOR_CADENCE);
    world.custodian.monitor_authority().await.unwrap();
    assert_eq!(detections(&world.custodian, policy.handle).await, vec![2]);
    assert!(possibly_live(&world.custodian, policy.handle).await);
}

/// §7.11 R-IND′: the issuer tells the creator's custodian that a replaced value is revoked, and every
/// custodian that held a copy shows it on that custodian's signed word, and on nobody else's.
#[tokio::test]
async fn the_issuers_confirmation_reaches_a_custodian_that_held_a_copy() {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let world = World::start(true).await;
    let (first, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(5))
        .await;
    let mut second = first.clone();
    second.generation = Generation(2);
    let value = bearer();
    import(
        &world.custodian,
        &world.creator,
        &second,
        &value,
        world.env.now(),
    )
    .await;
    let makers =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
    let another_key =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
    let said = |handle, by| rtk_custodian::UseLedgerEntry {
        receipt: None,
        readers: Default::default(),
        scope: Some(rtk_custodian::LedgerScope {
            space: rtk_types::SpaceId::from_bytes(random16()),
            principal: by,
            generation: first.generation,
            grantee: None,
            grant_digest: None,
        }),
        seq: 0,
        handle,
        use_class: None,
        event: rtk_custodian::LedgerEvent::IssuerConfirmed,
        use_name: String::new(),
        destination: String::new(),
        stamp: None,
        at: world.env.now(),
        outcome: None,
        reveal_equivalent: false,
        echo_detected: false,
        attempt: None,
        on_behalf_of: None,
    };
    let tell = async |entry: rtk_custodian::UseLedgerEntry, key| {
        let entry = Box::new(rtk_proto::Signed::sign(entry, &makers).unwrap());
        rtk_custodian::serve::answer_gate(
            &world.custodian,
            GateCall::IssuerConfirmed { entry, key },
        )
        .await
    };
    let shown = async || {
        let held = world.custodian.explain(first.handle).await.unwrap();
        let labels = held.handle.labels();
        labels
            .iter()
            .any(|label| label == rtk_secrets::labels::ISSUER_CONFIRMED)
    };
    let key = makers.verifying_key();
    let another = rtk_types::SecretHandleId::from_bytes(random16());
    let creator = world.creator.principal;
    for (entry, key, refusal) in [
        (
            said(first.handle, creator),
            another_key.verifying_key(),
            Outcome::SignatureInvalid,
        ),
        (said(first.handle, principal(7)), key, Outcome::NotFound),
        (said(another, creator), key, Outcome::NotFound),
    ] {
        let answer = tell(entry, key).await;
        assert!(
            matches!(&answer, GateAnswer::Refused(outcome) if *outcome == refusal),
            "{answer:?}"
        );
        assert!(!shown().await);
    }
    for _ in 0..2 {
        let answer = tell(said(first.handle, creator), key).await;
        assert!(matches!(answer, GateAnswer::Done), "{answer:?}");
        assert!(shown().await);
    }
}

/// SEC-7.11-ORP-AF with SEC-7.11-ROTATE: a rotation launders no authority. A newer generation
/// keeps the record its destination has had since the handle was first accepted, so a key minted
/// at the issuer while the older generation was usable is still reported after the rotation.
#[tokio::test]
async fn af5_keeps_reporting_authority_minted_before_a_rotation() {
    let world = World::start(true).await;
    world.acme.lock().unwrap().listed = vec!["key-1".into()];
    let (first, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(5))
        .await;
    world.acme.lock().unwrap().listed.push("key-2".into());
    let rotated = bearer();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(rotated.clone()).unwrap());
    let mut second = first.clone();
    second.generation = Generation(2);
    import(
        &world.custodian,
        &world.creator,
        &second,
        &rotated,
        world.env.now(),
    )
    .await;
    world
        .env
        .clock
        .advance(rtk_types::defaults::ORP_MONITOR_CADENCE);
    world.custodian.monitor_authority().await.unwrap();
    assert_eq!(detections(&world.custodian, first.handle).await, vec![1]);
    assert!(possibly_live(&world.custodian, first.handle).await);
}

/// SEC-7.11-ORP-AF: every destination where an adapter lists enumerable authority is watched,
/// not only the first one a policy names. Listings run concurrently, each within its own
/// deadline: an issuer slower than that deadline delays no other destination's listing, a pass
/// over several slow issuers takes about one deadline, and the slow one is listed again, and
/// its mint detected, once it answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn af5_watches_every_destination_and_a_slow_issuer_delays_no_other() {
    let mut env = Env::new();
    env.key_store = key_file(env.dir.path());
    let ca = rtk_testkit::TestCa::new();
    let (first, second) = (
        Arc::new(Mutex::new(Acme::default())),
        Arc::new(Mutex::new(Acme::default())),
    );
    let fast = Fake::start(&ca, acme(first.clone())).await;
    let slow = Fake::start(&ca, acme(second.clone())).await;
    let mut config = env.config();
    config.network = Some(network(
        &ca,
        &[fast.origin.as_str(), slow.origin.as_str()],
        env.clock.clone(),
    ));
    config.reviewed_adapters = [common::reviewed("acme-http")].into();
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut handles = Vec::new();
    for _ in 0..3 {
        let value = bearer();
        for state in [&first, &second] {
            state
                .lock()
                .unwrap()
                .keys
                .push(String::from_utf8(value.clone()).unwrap());
        }
        // One credential, two destinations: an order write at one origin, a read at the other.
        let policy = policy(
            &creator,
            custodian.identity().custodian_key,
            SecretKind::Token,
            vec![
                create_order(fast.destination()),
                get_order(slow.destination(), MraClass::Mra3, None),
            ],
            Some(5),
            env.now(),
        );
        import(&custodian, &creator, &policy, &value, env.now()).await;
        handles.push(policy.handle);
    }
    assert_eq!(fast.listings(), 3, "each credential's first destination");
    assert_eq!(slow.listings(), 3, "and its second");
    // Every listing at the slow issuer now outlasts the listing deadline.
    second.lock().unwrap().delay_ms = 15_000;
    second.lock().unwrap().listed = vec!["minted".into()];
    env.clock.advance(rtk_types::defaults::ORP_MONITOR_CADENCE);
    let started = Instant::now();
    custodian.monitor_authority().await.unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(14),
        "three slow listings ran side by side within one deadline: {elapsed:?}"
    );
    assert_eq!(
        fast.listings(),
        6,
        "the slow issuer delayed no other listing"
    );
    assert_eq!(slow.listings(), 6, "the slow issuer was asked");
    for handle in &handles {
        assert!(detections(&custodian, *handle).await.is_empty());
    }
    // It answers again: still due, it is listed at the next pass and its mint detected.
    second.lock().unwrap().delay_ms = 0;
    custodian.monitor_authority().await.unwrap();
    assert_eq!(fast.listings(), 6, "the fast destination is not due again");
    assert_eq!(slow.listings(), 9);
    for handle in &handles {
        assert_eq!(detections(&custodian, *handle).await, vec![1]);
    }
}

/// SEC-7.11-ORP-AF: the custodian admits no more watched destinations than it can list within
/// the cadence when every listing takes its whole deadline (128); the credential that would
/// exceed that is refused `overloaded`, and nothing of it is held.
#[tokio::test]
async fn af5_refuses_more_destinations_than_it_can_list_within_the_cadence() {
    let world = World::start(true).await;
    let destination = |index: usize| Destination::Origin {
        origin: format!("https://issuer-{index}.test"),
        identity_pin: [9; 32],
    };
    let accept = |index: usize| {
        let world = &world;
        async move {
            let policy = policy(
                &world.creator,
                world.key(),
                SecretKind::Token,
                vec![
                    create_order(destination(2 * index)),
                    get_order(destination(2 * index + 1), MraClass::Mra3, None),
                ],
                Some(5),
                world.env.now(),
            );
            // Generated in custody: no import counts against N_import.
            let request = world.creator.request(
                &policy,
                IngestOrigin::Generate,
                world.key(),
                0,
                world.env.now(),
            );
            let payload = sealed(
                world
                    .custodian
                    .generate(
                        &world.creator.context(),
                        request,
                        rtk_custodian::protocol::GenerateSpec::Token { bytes: 32 },
                    )
                    .await,
            );
            (
                policy.handle,
                world
                    .custodian
                    .accept(payload, world.creator.facts(IngestOrigin::Generate))
                    .await,
            )
        }
    };
    // Two destinations each: 64 credentials fill the 128 watched destinations.
    for index in 0..64 {
        accept(index).await.1.unwrap();
    }
    let (handle, refused) = accept(64).await;
    assert_eq!(refused.unwrap_err().outcome, Outcome::Overloaded);
    assert!(world.custodian.explain(handle).await.is_err());
}

/// SEC-7.11-ORP-AF: the limit is on the destinations the monitor lists, not on how many
/// credentials a custodian ever held. A revoked, burned or expired credential is never listed
/// again, so its destinations are free for a new credential at once; the live ones stay capped.
#[tokio::test]
async fn af5_frees_the_destinations_of_a_revoked_burned_or_expired_credential() {
    let world = World::start(true).await;
    let destination = |index: usize| Destination::Origin {
        origin: format!("https://issuer-{index}.test"),
        identity_pin: [9; 32],
    };
    let accept = |index: usize, lifetime: DurationMs| {
        let world = &world;
        async move {
            let mut policy = policy(
                &world.creator,
                world.key(),
                SecretKind::Token,
                vec![
                    create_order(destination(2 * index)),
                    get_order(destination(2 * index + 1), MraClass::Mra3, None),
                ],
                Some(5),
                world.env.now(),
            );
            policy.expires = world.env.now().saturating_add(lifetime);
            let request = world.creator.request(
                &policy,
                IngestOrigin::Generate,
                world.key(),
                0,
                world.env.now(),
            );
            let payload = sealed(
                world
                    .custodian
                    .generate(
                        &world.creator.context(),
                        request,
                        rtk_custodian::protocol::GenerateSpec::Token { bytes: 32 },
                    )
                    .await,
            );
            world
                .custodian
                .accept(payload, world.creator.facts(IngestOrigin::Generate))
                .await
                .map(|_| policy.handle)
                .map_err(|error| error.outcome)
        }
    };
    let day = DurationMs::from_days(1);
    // 64 credentials, two destinations each, fill the 128; one of them expires within the hour.
    let mut held = Vec::new();
    for index in 0..63 {
        held.push(accept(index, day).await.unwrap());
    }
    accept(63, DurationMs::from_mins(60)).await.unwrap();
    assert_eq!(accept(64, day).await, Err(Outcome::Overloaded));
    world.custodian.revoke(held[0]).await.unwrap();
    accept(65, day)
        .await
        .expect("a revoked credential frees its destinations");
    assert_eq!(accept(66, day).await, Err(Outcome::Overloaded));
    world.custodian.burn(held[1]).await.unwrap();
    accept(67, day)
        .await
        .expect("a burned credential frees its destinations");
    assert_eq!(accept(68, day).await, Err(Outcome::Overloaded));
    world.env.clock.advance(DurationMs::from_mins(61));
    accept(69, day)
        .await
        .expect("an expired credential frees its destinations");
    assert_eq!(accept(70, day).await, Err(Outcome::Overloaded));
}

/// Run `pass` with the injected clock following real time, as the monitor's driver lives it.
async fn in_real_time<T>(
    clock: &rtk_env::ManualClock,
    pass: impl std::future::Future<Output = T>,
) -> T {
    tokio::pin!(pass);
    let started = Instant::now();
    let mut followed = 0;
    let mut follow = || {
        let elapsed = started.elapsed().as_millis() as u64;
        clock.advance(DurationMs::from_millis(elapsed - followed));
        followed = elapsed;
    };
    loop {
        tokio::select! {
            output = &mut pass => {
                follow();
                return output;
            }
            () = tokio::time::sleep(Duration::from_millis(20)) => follow(),
        }
    }
}

/// SEC-7.11-ORP-AF (AF5): every destination is listed "at least every `orp-monitor-cadence`",
/// whatever the passes around it do. A pass lists what is due when it starts. Here a healthy
/// destination falls due just after one starts, behind passes as long as they can be: 127
/// issuers that never answer within the listing deadline, the healthy one last in every pass,
/// and the driver's wake-up interval between passes. It is still listed within its cadence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn af5_lists_a_healthy_destination_within_its_cadence_behind_the_longest_passes() {
    let mut env = Env::new();
    env.key_store = key_file(env.dir.path());
    let ca = rtk_testkit::TestCa::new();
    // An issuer that answers no listing within the deadline once the credentials are held.
    let stalled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let slow = Fake::start(&ca, {
        let stalled = stalled.clone();
        move |_: &Seen| {
            let reply = Reply::Json(503, json!({"error": "unavailable"}));
            if stalled.load(std::sync::atomic::Ordering::SeqCst) {
                Reply::Delayed(15_000, Box::new(reply))
            } else {
                reply
            }
        }
    })
    .await;
    // A healthy issuer, which notes on the custodian's clock when it is asked.
    let healthy = Arc::new(Mutex::new(Acme::default()));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let fast = Fake::start(&ca, {
        let (answer, asked, clock) = (acme(healthy.clone()), asked.clone(), env.clock.clone());
        move |seen: &Seen| {
            if seen.path == "/v1/keys" {
                asked
                    .lock()
                    .unwrap()
                    .push(rtk_env::Clock::now(clock.as_ref()));
            }
            answer(seen)
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(
        &ca,
        &[fast.origin.as_str(), slow.origin.as_str()],
        env.clock.clone(),
    ));
    config.reviewed_adapters = [common::reviewed("acme-http")].into();
    let custodian = Custodian::open(config).await.unwrap();
    let key = custodian.identity().custodian_key;
    let creator = Creator::new(1);
    // 127 credentials for the stalled issuer, generated in custody.
    for _ in 0..127 {
        let policy = policy(
            &creator,
            key,
            SecretKind::Token,
            vec![create_order(slow.destination())],
            Some(5),
            env.now(),
        );
        let request = creator.request(&policy, IngestOrigin::Generate, key, 0, env.now());
        let payload = sealed(
            custodian
                .generate(
                    &creator.context(),
                    request,
                    rtk_custodian::protocol::GenerateSpec::Token { bytes: 32 },
                )
                .await,
        );
        custodian
            .accept(payload, creator.facts(IngestOrigin::Generate))
            .await
            .unwrap();
    }
    // 61 s later the healthy credential, with the last handle: every pass lists it last.
    env.clock.advance(DurationMs::from_secs(61));
    let value = bearer();
    healthy
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let mut last = policy(
        &creator,
        key,
        SecretKind::Token,
        vec![create_order(fast.destination())],
        Some(5),
        env.now(),
    );
    last.handle = rtk_types::SecretHandleId::from_bytes([0xff; 16]);
    import(&custodian, &creator, &last, &value, env.now()).await;
    assert_eq!(asked.lock().unwrap().len(), 1, "listed at acceptance");
    // The stalled credentials fall due, and a pass starts while the healthy one is 239 s old.
    stalled.store(true, std::sync::atomic::Ordering::SeqCst);
    env.clock.advance(DurationMs::from_secs(239));
    in_real_time(&env.clock, custodian.monitor_authority())
        .await
        .unwrap();
    // The driver sleeps its 20 s wake-up interval, then runs its next pass.
    env.clock.advance(DurationMs::from_secs(20));
    in_real_time(&env.clock, custodian.monitor_authority())
        .await
        .unwrap();
    let mut times = asked.lock().unwrap().clone();
    times.push(env.now());
    for pair in times.windows(2) {
        let waited = pair[1].checked_since(pair[0]).unwrap();
        assert!(
            waited <= rtk_types::defaults::ORP_MONITOR_CADENCE,
            "the healthy destination went {} ms without a listing: {times:?}",
            waited.as_millis()
        );
    }
}

/// SEC-7.11-ROTATE: a rotation is the creator's own. A newer generation of a held handle that is
/// signed under another root than the held generation's replaces nothing: it is refused, and
/// the held generation keeps working.
#[tokio::test]
async fn a_rotation_signed_under_another_root_replaces_nothing() {
    let world = World::start(true).await;
    let value = bearer();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let now = world.env.now();
    let first = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![create_order(world.fake.destination())],
        Some(5),
        now,
    );
    import(&world.custodian, &world.creator, &first, &value, now).await;
    // The same principal, but a policy issuer the held generation was never signed by.
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(&[0x5a; 32]);
    let other = Creator {
        principal: world.creator.principal,
        root: issuer.root().unwrap(),
        issuer,
    };
    let mut second = first.clone();
    second.generation = Generation(2);
    let payload = import_payload(&world.custodian, &other, &second, &bearer(), now).await;
    assert_eq!(
        world
            .custodian
            .accept(payload, other.facts(IngestOrigin::Import))
            .await
            .unwrap_err()
            .outcome,
        Outcome::PolicyDenied
    );
    let cell = Cell::register(&world.custodian, now).await;
    done(
        &world
            .custodian
            .use_secret(cell.call(
                &world.creator,
                &first,
                "bound:acme-http:create_order",
                &order(1),
                journaled(),
                None,
                now,
            ))
            .await,
    );
    assert_eq!(
        world.fake.seen().pop().unwrap().authorization.unwrap(),
        ["Bearer ", std::str::from_utf8(&value).unwrap()].concat(),
        "the held generation's value is still the one used"
    );
}

/// MED-10.6-SECRET, SEC-7.11-CREATE-GEN-EXCH: an exchange is an E3 effect. It is bound to the
/// endpoint's journaled key before the issuer is called; killed after binding, the retry under
/// that key is `outcome-unknown` and the code is never redeemed by the custodian again. A new
/// effect epoch, after reconciliation, redeems once.
#[tokio::test]
async fn an_exchange_is_bound_before_the_issuer_is_called_and_never_redeemed_twice() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(Mutex::new(Acme::default()));
    state.lock().unwrap().issued = vec![format!(
        "acme_{}",
        data_encoding::HEXLOWER.encode(&random16())
    )];
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, acme(state.clone())).await;
    std::fs::write(dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
    std::fs::write(dir.path().join("origin"), &fake.origin).unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(START));
    let open = || async {
        let mut config = child_config(dir.path(), clock.clone());
        config.network = Some(network(&ca, &[fake.origin.as_str()], clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let creator = Creator::new(1);
    let custodian = open().await;
    let key = custodian.identity().custodian_key;
    drop(custodian);
    let policy = policy(
        &creator,
        key,
        SecretKind::Token,
        vec![create_order(fake.destination())],
        Some(3),
        START,
    );
    let request = creator.request(&policy, IngestOrigin::Exchange, key, 0, START);
    let spec = |ext_key: [u8; 32]| ExchangeSpec {
        token_url: format!("{}/token", fake.origin),
        client_id: "ratatoskr".into(),
        code: "c1".into(),
        redirect_uri: "https://localhost/callback".into(),
        code_verifier: None,
        twin: None,
        attempt_id: AttemptId::from_bytes(random16()),
        ext_key: ExtKey(ext_key),
        settlement_url: None,
    };
    let tokens = || fake.seen().iter().filter(|s| s.path == "/token").count();
    // No issuer effect occurs before authorization of a shared exchange.
    let mut shared = policy.clone();
    let target = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::OsRng).public_key();
    shared.recipients[0].custodian = target.into();
    shared.budget.slices[0].custodian = target.into();
    shared.recipients[0].device = Some(rtk_types::DeviceId::from_bytes([AGENT; 16]));
    let offered = creator.request(&shared, IngestOrigin::Exchange, target, 0, START);
    let home = open().await;
    assert!(matches!(
        home.exchange(&creator.context(), offered, spec(random32()))
            .await,
        IngestAnswer::Refused(Outcome::CeremonyRequired | Outcome::CapabilityAbsent)
    ));
    assert_eq!(tokens(), 0);
    drop(home);
    let first = random32();
    crash_in_child(
        dir.path(),
        "crash_child",
        &ChildCall::Exchange(Box::new((creator.context(), request.clone(), spec(first)))),
        "custodian.exchange.after_bind",
    )
    .await;
    assert_eq!(tokens(), 0);
    let custodian = open().await;
    assert_eq!(
        custodian
            .exchange(&creator.context(), request.clone(), spec(first))
            .await,
        IngestAnswer::Refused(Outcome::OutcomeUnknown { reason: None })
    );
    assert_eq!(
        tokens(),
        0,
        "never redeemed under a key that may have been sent"
    );
    // The code is credential material: no Debug rendering of the exchange shows it.
    let mut shown = spec(random32());
    shown.code = "a-code-never-shown".into();
    assert!(!format!("{shown:?}").contains("a-code-never-shown"));
    // A first redemption under a fresh key needs its code; without one nothing is sent.
    let mut codeless = spec(random32());
    codeless.code = "".into();
    assert_eq!(
        custodian
            .exchange(&creator.context(), request.clone(), codeless)
            .await,
        IngestAnswer::Refused(Outcome::Malformed)
    );
    assert_eq!(tokens(), 0);
    let issued = random32();
    let answer = custodian
        .exchange(&creator.context(), request.clone(), spec(issued))
        .await;
    assert!(matches!(answer, IngestAnswer::Sealed { .. }));
    drop(custodian);
    let custodian = open().await;
    let owner = creator.context().principal;
    let acknowledge = async |principal| {
        rtk_custodian::serve::answer_gate(
            &custodian,
            rtk_custodian::protocol::GateCall::RetireExchange {
                principal,
                handle: policy.handle,
                ext_key: ExtKey(issued),
            },
        )
        .await
    };
    assert!(matches!(
        acknowledge(principal(7)).await,
        rtk_custodian::protocol::GateAnswer::Refused(_)
    ));
    assert!(matches!(
        custodian
            .attempt_report(owner, ExtKey(issued))
            .await
            .unwrap(),
        AttemptReport::Done { created: Some(_) }
    ));
    for _ in 0..2 {
        assert!(matches!(
            acknowledge(owner).await,
            rtk_custodian::protocol::GateAnswer::Done
        ));
    }
    drop(custodian);
    let custodian = open().await;
    assert!(matches!(
        custodian
            .attempt_report(owner, ExtKey(issued))
            .await
            .unwrap(),
        AttemptReport::Done { created: None }
    ));
    assert!(matches!(
        custodian
            .exchange(&creator.context(), request, spec(issued))
            .await,
        IngestAnswer::Refused(_)
    ));
    assert_eq!(tokens(), 1);
}

/// §10.6, the secret creation row: the custodian says how an exchange ended without calling
/// anybody. One it does not know the end of is closed at the issuer by its own key, on the
/// issuer's plain word about that very key and on nothing less.
#[tokio::test]
async fn an_exchange_nobody_knows_the_end_of_is_closed_at_its_issuer() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    // What the issuer answers: at its token endpoint, and when it is asked to close a key.
    let token = Arc::new(Mutex::new((500, json!({"error": "server_error"}))));
    let closing = Arc::new(Mutex::new((200, json!({}))));
    let fake = {
        let (token, closing) = (token.clone(), closing.clone());
        Fake::start(&ca, move |seen| {
            let (status, body) = match seen.path.as_str() {
                "/token" => token.lock().unwrap().clone(),
                "/close" => closing.lock().unwrap().clone(),
                path => panic!("an unexpected call to {path}"),
            };
            Reply::Json(status, body)
        })
        .await
    };
    let mut config = env.config();
    config.reviewed_adapters.insert(reviewed("acme-http"));
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let principal = creator.context().principal;
    let close_url = format!("{}/close", fake.origin);
    let exchange = async |ext_key: ExtKey, settlement_url: Option<String>| {
        let own = custodian.identity().custodian_key;
        let policy = policy(
            &creator,
            own,
            SecretKind::Token,
            vec![get_order(fake.destination(), MraClass::Mra3, None)],
            None,
            env.now(),
        );
        custodian
            .exchange(
                &creator.context(),
                creator.request(&policy, IngestOrigin::Exchange, own, 0, env.now()),
                ExchangeSpec {
                    token_url: format!("{}/token", fake.origin),
                    client_id: "a client".into(),
                    code: "c1".into(),
                    redirect_uri: "https://localhost/callback".into(),
                    code_verifier: None,
                    twin: None,
                    attempt_id: AttemptId::from_bytes(random16()),
                    ext_key,
                    settlement_url,
                },
            )
            .await
    };
    let calls = |path: &str| fake.seen().iter().filter(|s| s.path == path).count();
    let unknown = IngestAnswer::Refused(Outcome::OutcomeUnknown { reason: None });
    let hex = |key: &ExtKey| data_encoding::HEXLOWER.encode(&key.0);

    // The key goes to the issuer itself and to nobody else.
    let elsewhere = Some("https://elsewhere.example/close".to_owned());
    assert_eq!(
        exchange(ExtKey(random32()), elsewhere).await,
        IngestAnswer::Refused(Outcome::Malformed)
    );
    assert_eq!(calls("/token"), 0);

    // A 500 does not say that nothing was issued.
    let key = ExtKey(random32());
    assert_eq!(exchange(key, Some(close_url.clone())).await, unknown);
    assert_eq!(
        fake.seen().last().unwrap().idempotency,
        Some(hex(&key)),
        "the issuer learns the key it may be asked to close"
    );
    assert_eq!(
        custodian.attempt_report(principal, key).await.unwrap(),
        AttemptReport::Unknown
    );
    let close = async |principal, key, url: &str| {
        custodian
            .close_exchange(principal, key, url, "a client")
            .await
            .unwrap()
    };
    // Whatever is not the issuer's word about this key settles nothing.
    for answer in [
        (200, json!({})),
        (
            404,
            json!({"idempotency_key": hex(&key), "credential": "revoked"}),
        ),
        (
            200,
            json!({"idempotency_key": hex(&ExtKey(random32())), "credential": "revoked"}),
        ),
        (
            200,
            json!({"idempotency_key": hex(&key), "credential": "active"}),
        ),
    ] {
        *closing.lock().unwrap() = answer.clone();
        assert_eq!(
            close(principal, key, &close_url).await,
            ExchangeEnd::Unknown,
            "{answer:?}"
        );
    }
    for (word, end) in [
        ("revoked", ExchangeEnd::Revoked),
        ("never-issued", ExchangeEnd::NeverIssued),
    ] {
        *closing.lock().unwrap() = (
            200,
            json!({"idempotency_key": hex(&key), "credential": word}),
        );
        assert_eq!(close(principal, key, &close_url).await, end);
    }
    assert_eq!(
        String::from_utf8(fake.seen().last().unwrap().body.clone()).unwrap(),
        format!("idempotency_key={}&client_id=a%20client", hex(&key))
    );
    // Nobody else's exchange is closed, nor at another place than the exchange named.
    let asked = calls("/close");
    let other = rtk_types::PrincipalId::from_bytes([9; 16]);
    assert_eq!(close(other, key, &close_url).await, ExchangeEnd::Unknown);
    assert_eq!(
        close(principal, key, &format!("{}/other", fake.origin)).await,
        ExchangeEnd::Unknown
    );

    // An issuer that offers no such thing is never asked, and never sees the key.
    let plain = ExtKey(random32());
    assert_eq!(exchange(plain, None).await, unknown);
    assert_eq!(fake.seen().last().unwrap().idempotency, None);
    assert_eq!(
        close(principal, plain, &close_url).await,
        ExchangeEnd::Unknown
    );

    // A refusal and an issued credential are both known here. Neither is closed.
    let refused = ExtKey(random32());
    *token.lock().unwrap() = (400, json!({"error": "invalid_grant"}));
    assert_eq!(
        exchange(refused, Some(close_url.clone())).await,
        IngestAnswer::Refused(Outcome::PolicyDenied)
    );
    assert_eq!(
        custodian.attempt_report(principal, refused).await.unwrap(),
        AttemptReport::Refused(Outcome::PolicyDenied)
    );
    // A token whose issuer names no expiry is taken from its creator's own exchange, and whoever is
    // shown it reads how long it lives (§7.11 AF5).
    let lasts = |answer: &IngestAnswer| match answer {
        IngestAnswer::Sealed { payload, .. } => payload
            .handle
            .labels()
            .iter()
            .any(|label| label == rtk_custodian::lifecycle::LIVES_UNTIL_REVOKED),
        refused => panic!("{refused:?}"),
    };
    let value = data_encoding::HEXLOWER.encode(&random32());
    *token.lock().unwrap() = (200, json!({"access_token": value}));
    assert!(lasts(&exchange(ExtKey(random32()), None).await));
    let issued = ExtKey(random32());
    let value = data_encoding::HEXLOWER.encode(&random32());
    *token.lock().unwrap() = (200, json!({"access_token": value, "expires_in": 3600}));
    let answer = exchange(issued, Some(close_url.clone())).await;
    assert!(matches!(answer, IngestAnswer::Sealed { .. }), "{answer:?}");
    assert!(!lasts(&answer));
    let redeemed = calls("/token");
    let IngestAnswer::Sealed { payload, .. } = &answer else {
        unreachable!()
    };
    let handle = rtk_custodian::PolicyBundle::decode(&payload.policy)
        .unwrap()
        .policy
        .handle;
    assert_eq!(
        custodian.attempt_report(principal, issued).await.unwrap(),
        AttemptReport::Done {
            created: Some(Box::new(answer))
        }
    );
    assert_eq!(
        custodian.attempt_report(other, issued).await.unwrap(),
        AttemptReport::Absent,
        "only whoever made the call is told"
    );
    for key in [refused, issued] {
        assert_eq!(
            close(principal, key, &close_url).await,
            ExchangeEnd::Unknown
        );
    }
    assert_eq!(calls("/close"), asked);
    custodian.revoke(handle).await.unwrap();
    *closing.lock().unwrap() = (
        200,
        json!({"idempotency_key": hex(&issued), "credential": "never-issued"}),
    );
    assert_eq!(
        close(principal, issued, &close_url).await,
        ExchangeEnd::Unknown
    );
    *closing.lock().unwrap() = (
        200,
        json!({"idempotency_key": hex(&issued), "credential": "revoked"}),
    );
    assert_eq!(
        custodian
            .close_exchange(principal, issued, &close_url, "other")
            .await
            .unwrap(),
        ExchangeEnd::Unknown
    );
    assert_eq!(
        close(principal, issued, &close_url).await,
        ExchangeEnd::Revoked
    );
    assert_eq!(
        close(principal, issued, &close_url).await,
        ExchangeEnd::Revoked
    );
    assert_eq!(calls("/close"), asked + 2);
    assert_eq!(
        custodian.attempt_report(principal, issued).await.unwrap(),
        AttemptReport::ExchangeRevoked
    );
    assert_eq!(calls("/token"), redeemed, "asking redeems nothing");
}

/// SEC-7.11-ADAPTER-REVIEW (reflection-declaration harness, AT-G8): run against a fake of the
/// destination under two test credentials, the harness reports every projected field through
/// which the destination returns a function of the credential, and names the broken condition.
#[tokio::test]
async fn the_reflection_harness_reports_fields_that_reflect_the_credential() {
    let adapter = rtk_custodian::adapter::harness::compiled("acme-http").unwrap();
    let clause = create_order(Destination::Origin {
        origin: "https://api.acme.test".into(),
        identity_pin: [0; 32],
    });
    let honest = rtk_custodian::adapter::harness::check_reflection(
        adapter.as_ref(),
        "create_order",
        &order(1),
        &clause,
        [b"first-test-credential", b"second-test-credential"],
        |_| rtk_custodian::adapter::harness::FakeResponse {
            status: 201,
            body: br#"{"outcome":"created","id":"ord-7"}"#.to_vec(),
        },
    )
    .unwrap();
    assert!(honest.broken.is_empty());
    assert_eq!(honest.condition(), None);
    // A reflecting variant puts a function of the credential in the order id.
    let reflecting = rtk_custodian::adapter::harness::check_reflection(
        adapter.as_ref(),
        "create_order",
        &order(1),
        &clause,
        [b"first-test-credential", b"second-test-credential"],
        |request| {
            let credential = request
                .headers
                .iter()
                .find(|(name, _)| name == "authorization")
                .map(|(_, value)| value.len())
                .unwrap_or_default();
            rtk_custodian::adapter::harness::FakeResponse {
                status: 201,
                body: format!(r#"{{"outcome":"created","id":"ord-{credential}"}}"#).into_bytes(),
            }
        },
    )
    .unwrap();
    assert_eq!(reflecting.broken, vec!["id".to_owned()]);
    assert!(
        reflecting
            .condition()
            .unwrap()
            .contains("opacity fails for this adapter")
    );
}

/// SEC-24-T35-SECRET-OPACITY-CLASSES, SEC-22.8-TYPED-ADAPTERS: an unreviewed adapter's use is
/// admitted only as reveal-equivalent MRA-4 and only with the creator's controller grant from a
/// completed ceremony; an operation the adapter's schema does not define is refused.
#[tokio::test]
async fn an_unreviewed_adapter_use_needs_the_creator_reveal_equivalent_grant() {
    let world = World::start(false).await;
    let mut pass_through = create_order(world.fake.destination());
    pass_through.class = rtk_types::UseClass::Mediated(MraClass::Mra4);
    let mut undefined = create_order(world.fake.destination());
    undefined.name = "bound:acme-http:delete_order".into();
    undefined.form = rtk_secrets::policy::UseForm::Bound {
        adapter: "acme-http".into(),
        operation: "delete_order".into(),
        domain: "acme".into(),
    };
    let value = bearer();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let now = world.env.now();
    let mut policy = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![pass_through.clone(), undefined],
        Some(5),
        now,
    );
    policy.acknowledgments.reveal_equivalent = true;
    import(&world.custodian, &world.creator, &policy, &value, now).await;
    let cell = Cell::register(&world.custodian, now).await;
    let call = || {
        cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            now,
        )
    };
    assert_eq!(
        refusal(&world.custodian.use_secret(call()).await),
        Outcome::CeremonyRequired
    );
    let controller = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::rand_core::OsRng,
        rtk_crypto::KeyClass::Controller,
    );
    let grant = rtk_secrets::policy::SignedGrant::sign(
        rtk_secrets::policy::ControllerGrant {
            kind: rtk_secrets::policy::ControllerGrantKind::PassThrough,
            creator: world.creator.principal,
            handle: policy.handle,
            generation: policy.generation,
            recipient: principal(AGENT),
            destination: pass_through.destination.clone(),
            use_name: pass_through.name.clone(),
            expires: now
                .checked_add(rtk_types::DurationMs::from_mins(60))
                .unwrap(),
            acknowledgment: "acknowledged: reveal-equivalent".into(),
        },
        &controller,
    )
    .unwrap();
    let mut granted = call();
    granted.facts.grant = Some(rtk_custodian::protocol::GrantFacts {
        grant,
        key: Some(controller.verifying_key()),
        passkey: None,
        human: true,
        separation: rtk_types::ControllerSeparation::Cc1,
        user_verified: true,
        ceremony_completed: true,
    });
    let answer = world.custodian.use_secret(granted).await;
    done(&answer);
    assert!(
        answer.ledger.unwrap().statement.reveal_equivalent,
        "a pass-through-class use is labeled reveal-equivalent"
    );
    // The schema has no `delete_order`: the operation is outside the adapter.
    let call = cell.call(
        &world.creator,
        &policy,
        "bound:acme-http:delete_order",
        &order(1),
        journaled(),
        None,
        now,
    );
    assert_eq!(
        refusal(&world.custodian.use_secret(call).await),
        Outcome::SecretUseDenied {
            reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter)
        }
    );
}

mod untrusted_responses {
    use super::*;
    use proptest::prelude::*;

    fn json_value() -> impl Strategy<Value = serde_json::Value> {
        let leaf = prop_oneof![
            Just(serde_json::Value::Null),
            any::<bool>().prop_map(serde_json::Value::from),
            any::<i64>().prop_map(serde_json::Value::from),
            "[ -~]{0,80}".prop_map(serde_json::Value::from),
        ];
        leaf.prop_recursive(3, 32, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(serde_json::Value::from),
                proptest::collection::btree_map(
                    prop_oneof![
                        Just("outcome".to_owned()),
                        Just("id".to_owned()),
                        Just("extra".to_owned()),
                        "[a-z_]{1,8}"
                    ],
                    inner,
                    0..5
                )
                .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        /// A destination's answer is untrusted: whatever it returns, the typed projection
        /// yields only declared fields of declared types, or the one fixed error.
        #[test]
        fn a_destination_answer_projects_only_declared_fields(
            status in 100u16..600,
            body in json_value(),
            raw in proptest::collection::vec(any::<u8>(), 0..256),
            use_raw in any::<bool>(),
        ) {
            let adapter = rtk_custodian::adapter::harness::compiled("acme-http").unwrap();
            let clause = create_order(Destination::Origin {
                origin: "https://api.acme.test".into(),
                identity_pin: [0; 32],
            });
            let bytes = if use_raw { raw } else { serde_json::to_vec(&body).unwrap() };
            let report = rtk_custodian::adapter::harness::check_reflection(
                adapter.as_ref(),
                "create_order",
                &order(1),
                &clause,
                [b"first-credential", b"second-credential"],
                |_| rtk_custodian::adapter::harness::FakeResponse { status, body: bytes.clone() },
            );
            let report = report.unwrap();
            prop_assert!(report.broken.is_empty());
            prop_assert_eq!(report.condition(), None);

            use rtk_custodian::adapter::{Finish, PlanInput, StepResult};
            use rtk_types::{HasOutcome, PrincipalId, Timestamp};
            let manifest = adapter.manifest();
            let input = PlanInput {
                model_reservation: None,
                operation: manifest.operation("create_order").unwrap(),
                params: &order(1),
                content: None,
                clause: &clause,
                domain: manifest.domain,
                caller: PrincipalId::from_bytes([0; 16]),
                now: Timestamp::from_millis(0),
                expires: Timestamp::from_millis(1000),
                ext_key: None,
                fence: None,
            };
            // Always exercise a successful projection, even when the arbitrary input is invalid.
            let example = serde_json::to_vec(&json!({"outcome":"created","id":"ord-7","extra":body})).unwrap();
            for (code, data, required) in [(201, &example, true), (status, &bytes, false)] {
                match adapter.finish(&input, StepResult::Http {status: code, body: data}) {
                    Ok(Finish::Output(projection)) => {
                        prop_assert!((200..300).contains(&code));
                        let source: serde_json::Value = serde_json::from_slice(data).unwrap();
                        let released: serde_json::Value = serde_json::from_slice(&projection.release(|_| true)).unwrap();
                        prop_assert!(matches!(source["outcome"].as_str(), Some("created" | "rejected")));
                        prop_assert!(source["id"].as_str().is_some_and(|id| id.len() <= 64));
                        let allowed = json!({"outcome": source["outcome"], "id": source["id"]});
                        prop_assert_eq!(released, allowed);
                    }
                    Err(error) => {
                        prop_assert!(!required);
                        prop_assert_eq!(error.outcome(), Outcome::Failed);
                    }
                    _ => prop_assert!(false, "unexpected adapter completion"),
                }
            }
        }
    }
}

#[test]
fn reflection_harness_checks_volatile_fields_released_by_twinless_reads() {
    let adapter = rtk_custodian::adapter::harness::compiled("acme-http").unwrap();
    let clause = get_order(
        Destination::Origin {
            origin: "https://api.acme.test".into(),
            identity_pin: [0; 32],
        },
        MraClass::Mra3,
        None,
    );
    let report = rtk_custodian::adapter::harness::check_reflection(
        adapter.as_ref(),
        "get_order",
        &params(&[("order", text("o1"))]),
        &clause,
        [b"first-credential", b"second-credential"],
        |request| {
            let credential = &request
                .headers
                .iter()
                .find(|(n, _)| n == "authorization")
                .unwrap()
                .1;
            rtk_custodian::adapter::harness::FakeResponse {
                status: 200,
                body: serde_json::to_vec(
                    &json!({"id":"o1", "status":"paid", "total_cents":42,"items":["sku-1"],
                    "request_id": data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(credential))}),
                )
                .unwrap(),
            }
        },
    )
    .unwrap();
    assert_eq!(report.broken, vec!["request_id"]);
}

#[tokio::test]
async fn dot_segments_cannot_leave_the_reviewed_http_template() {
    let world = World::start(true).await;
    let (policy, _) = world
        .secret(
            vec![get_order(world.fake.destination(), MraClass::Mra3, None)],
            None,
        )
        .await;
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    for order in [".", ".."] {
        let answer = world
            .custodian
            .use_secret(cell.call(
                &world.creator,
                &policy,
                "bound:acme-http:get_order",
                &params(&[("order", text(order))]),
                UseEffect::Internal,
                None,
                world.env.now(),
            ))
            .await;
        assert_eq!(
            refusal(&answer),
            rtk_custodian::adapter::schema::outside().outcome
        );
    }
    assert!(world.fake.seen().is_empty());
    done(
        &world
            .custodian
            .use_secret(cell.call(
                &world.creator,
                &policy,
                "bound:acme-http:get_order",
                &params(&[("order", text("order.1"))]),
                UseEffect::Internal,
                None,
                world.env.now(),
            ))
            .await,
    );
    assert_eq!(world.fake.seen()[0].path, "/v1/orders/order.1");
}

async fn twin_recovery_and_duplicate_checks(world: &World) {
    let (primary, twin, envelope, armed) = exchange_pair(world).await;
    armed.unwrap();
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    let call = || {
        cell.call(
            &world.creator,
            &primary,
            "bound:acme-http:get_order",
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            world.env.now(),
        )
    };
    world.acme.lock().unwrap().hangup = true;
    assert!(matches!(
        world.custodian.use_secret(call()).await.result,
        UseResult::Refused(_)
    ));
    world.acme.lock().unwrap().hangup = false;
    done(&world.custodian.use_secret(call()).await);
    assert_eq!(
        world
            .custodian
            .explain(primary.handle)
            .await
            .unwrap()
            .spent_bits,
        0.0
    );
    world.acme.lock().unwrap().reflect = true;
    assert_eq!(
        done(&world.custodian.use_secret(call()).await),
        rtk_custodian::protocol::SEALED
    );
    let reads = world.fake.seen().len();
    world
        .custodian
        .accept(envelope, world.creator.facts(IngestOrigin::Exchange))
        .await
        .unwrap();
    let answer = world.custodian.use_secret(call()).await;
    if let UseResult::Done { output, .. } = answer.result {
        assert!(!String::from_utf8_lossy(&output).contains("total_cents"));
    }
    assert!(
        world.fake.seen().len() <= reads + 1,
        "duplicate never rearms the quarantined pair"
    );
    assert_eq!(
        world
            .custodian
            .explain(twin.handle)
            .await
            .unwrap()
            .spent_bits,
        1.0
    );
}
#[tokio::test]
async fn twin_failures_resolve_and_duplicates_keep_quarantine_on_sqlite() {
    twin_recovery_and_duplicate_checks(&World::start(true).await).await;
}
#[cfg(feature = "postgres")]
#[tokio::test]
async fn twin_failures_resolve_and_duplicates_keep_quarantine_on_postgres() {
    let cluster = rtk_testkit::PgCluster::start()
        .await
        .expect("PostgreSQL available");
    let db = cluster.create_database().await;
    let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
        cluster.config(&db),
        tokio_postgres::NoTls,
    ))
    .max_size(4)
    .runtime(deadpool_postgres::Runtime::Tokio1)
    .build()
    .unwrap();
    twin_recovery_and_duplicate_checks(
        &World::with_store(true, Some(rtk_custodian::StoreConfig::Postgres(pool))).await,
    )
    .await;
}
#[tokio::test]
async fn twin_revocation_and_expiry_are_checked_before_either_credential_is_sent() {
    for revoke in [true, false] {
        let world = World::start(true).await;
        let (primary, twin) = exchanged_pair(&world).await;
        if revoke {
            world.custodian.revoke(twin.handle).await.unwrap();
        } else {
            world
                .env
                .clock
                .advance(rtk_types::DurationMs::from_mins(11));
        }
        let cell = Cell::register(&world.custodian, world.env.now()).await;
        let before = world.fake.seen().len();
        let answer = world
            .custodian
            .use_secret(cell.call(
                &world.creator,
                &primary,
                "bound:acme-http:get_order",
                &params(&[("order", text("o1"))]),
                UseEffect::Internal,
                None,
                world.env.now(),
            ))
            .await;
        assert!(matches!(refusal(&answer), Outcome::SecretUseDenied { .. }));
        assert_eq!(world.fake.seen().len(), before);
    }
}

#[tokio::test]
async fn twin_scope_requires_authenticated_subject_and_scope_equality() {
    for evidence in ["scope-mismatch", "no-subject", "no-scope"] {
        let world = World::start(true).await;
        {
            let mut state = world.acme.lock().unwrap();
            state.omit_subject = evidence == "no-subject";
            state.omit_scope = evidence == "no-scope";
            if evidence == "scope-mismatch" {
                state.twin_scope = Some("orders:write".into());
            }
        }
        let (_, _, request, spec) = pair_request(&world);
        let answer = world
            .custodian
            .exchange(&world.creator.context(), request, spec.clone())
            .await;
        assert!(matches!(
            answer,
            IngestAnswer::Refused(Outcome::TwinNotIndependent)
        ));
        assert!(matches!(
            world
                .custodian
                .attempt_report(world.creator.principal, spec.ext_key)
                .await
                .unwrap(),
            AttemptReport::Unknown
        ));
    }
}
#[tokio::test]
async fn a_child_crash_with_a_pending_twin_retains_charge_and_allows_a_fresh_read() {
    pending_twin_crash(None).await;
}
async fn pending_twin_crash(store: Option<(rtk_custodian::StoreConfig, String)>) {
    let (store, connection) = store.map_or((None, None), |(s, c)| (Some(s), Some(c)));
    let world = World::with_store(true, store).await;
    if let Some(connection) = connection {
        std::fs::write(world.env.dir.path().join("postgres-connection"), connection).unwrap();
    }
    let (primary, _) = exchanged_pair(&world).await;
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let World {
        mut env,
        fake,
        creator,
        custodian,
        acme: _,
    } = world;
    drop(custodian);
    env.key_store = Arc::new(rtk_crypto::MemoryKeyStore::new());
    let call = || {
        cell.call(
            &creator,
            &primary,
            "bound:acme-http:get_order",
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            env.now(),
        )
    };
    crash_in_child(
        env.dir.path(),
        "crash_child",
        &ChildCall::Use(Box::new(call())),
        "custodian.twin.after_prepare",
    )
    .await;
    let ca = std::fs::read(env.dir.path().join("ca.der")).unwrap();
    let mut config = child_config(env.dir.path(), env.clock.clone());
    config.network = Some(network_with_root(
        ca.into(),
        &[&fake.origin],
        env.clock.clone(),
    ));
    let custodian = Custodian::open(config).await.unwrap();
    review_read(&custodian, &fake.origin);
    assert_eq!(
        custodian.explain(primary.handle).await.unwrap().spent_bits,
        1.0
    );
    done(&custodian.use_secret(call()).await);
    assert_eq!(
        custodian.explain(primary.handle).await.unwrap().spent_bits,
        1.0
    );
}

#[tokio::test]
async fn exchanged_credentials_and_unused_tokens_never_escape_the_issuer_decoder() {
    let value = data_encoding::HEXLOWER.encode(&random32());
    let valid = serde_json::to_vec(&json!({"access_token":value,"expires_in":60,
        "refresh_token":data_encoding::HEXLOWER.encode(&random32()), "unknown":{"credential":value}})).unwrap();
    let invalid = vec![
        serde_json::to_vec(&json!({"access_token":"x".repeat(16385),"refresh_token":value}))
            .unwrap(),
        format!(r#"{{"access_token":"{value}","access_token":"{value}"}}"#).into_bytes(),
    ];
    let escaped =
        br#"{"access_\u0074oken":"escaped\u0041credential\/part","expires_in":60,"refresh_token":"unused\u0041"}"#
            .to_vec();
    for (index, (body, expected_success)) in [(valid, true), (escaped, true)]
        .into_iter()
        .chain(
            [
                json!({"access_token":value,"token_type":"bot","expires_in":"3599","scope":null}),
                json!({"access_token":value,"expires_in":3600.0,"sub":null}),
                json!({"access_token":value,"expires_in":null,"ext_expires_in":null}),
                json!({"access_token":value,"expires_in":value,"scope":[]}),
            ]
            .into_iter()
            .map(|body| (serde_json::to_vec(&body).unwrap(), true)),
        )
        // This issuer reports a minting scope without a subject. The signed policy
        // grants only ordinary custody, so no usable envelope may leave the exchange.
        .chain([(
            serde_json::to_vec(&json!({"access_token":value,"scope":"read issue:keys"})).unwrap(),
            false,
        )])
        .chain(invalid.into_iter().map(|b| (b, false)))
        .enumerate()
    {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let expected = if index == 1 {
            "escapedAcredential/part"
        } else {
            &value
        };
        let authorization = format!("Bearer {expected}");
        let fake = Fake::start(&ca, move |seen| {
            if seen.path == "/token" {
                return Reply::Raw(200, vec![], body.clone());
            }
            assert_eq!(seen.authorization.as_deref(), Some(authorization.as_str()));
            Reply::Json(
                200,
                json!({"id":"o1","status":"paid","total_cents":1,"items":["sku-1"],"request_id":"r1"}),
            )
        })
        .await;
        std::fs::write(
            env.dir.path().join("custody-policy.json"),
            json!({"minting_scopes":{(fake.origin.clone()):["issue:keys"]}}).to_string(),
        )
        .unwrap();
        let mut config = env.config();
        config.reviewed_adapters.insert(reviewed("acme-http"));
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        let custodian = Custodian::open(config).await.unwrap();
        let creator = Creator::new(1);
        let p = policy(
            &creator,
            custodian.identity().custodian_key,
            SecretKind::Token,
            vec![get_order(fake.destination(), MraClass::Mra3, None)],
            None,
            env.now(),
        );
        let answer = custodian
            .exchange(
                &creator.context(),
                creator.request(
                    &p,
                    IngestOrigin::Exchange,
                    custodian.identity().custodian_key,
                    0,
                    env.now(),
                ),
                ExchangeSpec {
                    token_url: format!("{}/token", fake.origin),
                    client_id: "client".into(),
                    code: "one-use-code".into(),
                    redirect_uri: "https://localhost/callback".into(),
                    code_verifier: None,
                    twin: None,
                    attempt_id: AttemptId::from_bytes(random16()),
                    ext_key: ExtKey(random32()),
                    settlement_url: None,
                },
            )
            .await;
        assert_eq!(
            matches!(answer, IngestAnswer::Sealed { .. }),
            expected_success
        );
        let encoded = rtk_codec::to_vec(&answer).unwrap();
        assert!(!encoded.windows(value.len()).any(|w| w == value.as_bytes()));
        if expected_success {
            custodian
                .accept(sealed(answer), creator.facts(IngestOrigin::Exchange))
                .await
                .unwrap();
            let cell = Cell::register(&custodian, env.now()).await;
            done(
                &custodian
                    .use_secret(cell.call(
                        &creator,
                        &p,
                        "bound:acme-http:get_order",
                        &params(&[("order", text("o1"))]),
                        UseEffect::Internal,
                        None,
                        env.now(),
                    ))
                    .await,
            );
        }
    }
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn a_postgres_child_crash_with_a_pending_twin_retains_charge_and_allows_a_fresh_read() {
    let cluster = rtk_testkit::PgCluster::start()
        .await
        .expect("PostgreSQL available");
    let db = cluster.create_database().await;
    let config = cluster.config(&db);
    let connection = format!(
        "host=127.0.0.1 port={} user=postgres dbname={db}",
        config.get_ports()[0]
    );
    let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
        config,
        tokio_postgres::NoTls,
    ))
    .max_size(4)
    .runtime(deadpool_postgres::Runtime::Tokio1)
    .build()
    .unwrap();
    pending_twin_crash(Some((
        rtk_custodian::StoreConfig::Postgres(pool),
        connection,
    )))
    .await;
}

#[tokio::test]
async fn twin_uses_the_actual_revocation_snapshot_and_recovers_for_a_fresh_call() {
    let world = World::start(true).await;
    let (primary, _) = exchanged_pair(&world).await;
    let snapshot = world.env.now();
    world.env.clock.advance(rtk_types::DurationMs::from_mins(2));
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let make = || {
        cell.call(
            &world.creator,
            &primary,
            "bound:acme-http:get_order",
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            world.env.now(),
        )
    };
    let before = world.fake.seen().len();
    let mut stale = make();
    stale.facts.revocation_as_of = snapshot;
    assert_eq!(
        refusal(&world.custodian.use_secret(stale).await),
        Outcome::PolicyInputStale
    );
    assert_eq!(world.fake.seen().len(), before);
    done(&world.custodian.use_secret(make()).await);
    assert_eq!(world.fake.seen().len(), before + 2);
}

#[tokio::test]
async fn a_pre_send_twin_failure_resolves_the_reservation_in_process() {
    const CHILD: &str = "RTK_FIX2_TWIN_FAILURE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_pre_send_twin_failure_resolves_the_reservation_in_process",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let world = World::start(true).await;
    let (primary, _) = exchanged_pair(&world).await;
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let make = || {
        cell.call(
            &world.creator,
            &primary,
            "bound:acme-http:get_order",
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            world.env.now(),
        )
    };
    let before = world.fake.seen().len();
    rtk_env::failpoints::set(
        "custodian.twin.after_prepare",
        rtk_env::failpoints::Action::Error,
    );
    assert_eq!(
        refusal(&world.custodian.use_secret(make()).await),
        Outcome::Failed
    );
    rtk_env::failpoints::remove("custodian.twin.after_prepare");
    assert_eq!(world.fake.seen().len(), before);
    done(&world.custodian.use_secret(make()).await);
    assert_eq!(world.fake.seen().len(), before + 2);
    assert_eq!(
        world
            .custodian
            .explain(primary.handle)
            .await
            .unwrap()
            .spent_bits,
        0.0
    );
}

/// Observe Λ through the next charged use of a different credential in the cell that made the latest
/// call.
async fn assert_mediated_label(
    custodian: &Custodian,
    creator: &Creator,
    primary: &UsePolicy,
    cell: &Cell,
    destination: Destination,
) {
    assert_eq!(
        charged_by_a_probe(custodian, creator, primary, cell, destination, START).await,
        1.0,
        "replayed/resumed output must label its receiving cell"
    );
}

/// What a charged probe with another secret in `cell` costs `primary`: one bit if an answer that
/// entered the cell before may say something of its value, and nothing otherwise (CI-1′).
async fn charged_by_a_probe(
    custodian: &Custodian,
    creator: &Creator,
    primary: &UsePolicy,
    cell: &Cell,
    destination: Destination,
    now: rtk_types::Timestamp,
) -> f64 {
    // A cell that holds a projection is charged for what it chooses too. Here it has no choice.
    let mut probing = predicate(destination);
    probing.parameters = BTreeMap::from([(
        "prefix".to_owned(),
        ParameterRule::Enumeration(["a".to_owned()].into()),
    )]);
    let probe = policy(
        creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![probing],
        None,
        now,
    );
    import(
        custodian,
        creator,
        &probe,
        data_encoding::HEXLOWER.encode(&random32()).as_bytes(),
        now,
    )
    .await;
    let before = custodian.explain(primary.handle).await.unwrap().spent_bits;
    done(
        &custodian
            .use_secret(cell.latest().call_again(
                creator,
                &probe,
                "bound:acme-http:verify_key_prefix",
                &params(&[("prefix", text("a"))]),
                UseEffect::Internal,
                None,
                now,
            ))
            .await,
    );
    custodian.explain(primary.handle).await.unwrap().spent_bits - before
}

#[tokio::test]
async fn a_failed_charged_commit_settles_without_leaving_a_cell_barrier() {
    const CHILD: &str = "RTK_FIX2_RELEASE_FAILURE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_failed_charged_commit_settles_without_leaving_a_cell_barrier",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let world = World::start(true).await;
    let value = bearer();
    world
        .acme
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let p = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![predicate(world.fake.destination())],
        None,
        world.env.now(),
    );
    import(
        &world.custodian,
        &world.creator,
        &p,
        &value,
        world.env.now(),
    )
    .await;
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let make = || {
        cell.call(
            &world.creator,
            &p,
            "bound:acme-http:verify_key_prefix",
            &params(&[("prefix", text("a"))]),
            UseEffect::Internal,
            None,
            world.env.now(),
        )
    };
    rtk_env::failpoints::set(
        "custodian.release.after_reserve",
        rtk_env::failpoints::Action::Error,
    );
    assert_eq!(
        refusal(&world.custodian.use_secret(make()).await),
        Outcome::Failed
    );
    rtk_env::failpoints::remove("custodian.release.after_reserve");
    assert_eq!(world.fake.seen().len(), 0);
    assert_eq!(
        world.custodian.explain(p.handle).await.unwrap().spent_bits,
        1.0
    );
    done(&world.custodian.use_secret(make()).await);
    assert_eq!(world.fake.seen().len(), 1);
    assert_eq!(
        world.custodian.explain(p.handle).await.unwrap().spent_bits,
        2.0
    );
}

/// §10.2: another holder takes the custodian's store over while the destination has the order.
/// This custodian can no longer record how the use ended: that is `outcome-unknown`, and not the
/// `fenced` of its store, which would say that nothing had happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_effect_of_a_custodian_fenced_during_the_call_is_unknown() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let state = Arc::new(Mutex::new(Acme::default()));
    let service = acme(state.clone());
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    let fake = Fake::start(&ca, {
        let (entered, release) = (entered.clone(), release.clone());
        move |seen| {
            let reply = service(seen);
            if seen.path == "/v1/orders" {
                entered.notify_one();
                return Reply::Wait(release.clone(), Box::new(reply));
            }
            reply
        }
    })
    .await;
    let open = || async {
        let mut config = env.config();
        config.network = Some(network(&ca, &[fake.origin.as_str()], env.clock.clone()));
        config
            .reviewed_adapters
            .insert(common::reviewed("acme-http"));
        Custodian::open(config).await.unwrap()
    };
    let custodian = open().await;
    let creator = Creator::new(1);
    let value = bearer();
    state
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![create_order(fake.destination())],
        None,
        env.now(),
    );
    import(&custodian, &creator, &p, &value, env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let order = cell.call(
        &creator,
        &p,
        "bound:acme-http:create_order",
        &order(1),
        journaled(),
        None,
        env.now(),
    );
    let running = tokio::spawn({
        let custodian = custodian.clone();
        async move { custodian.use_secret(order).await }
    });
    // Bounded waits are hang guards only.
    tokio::time::timeout(Duration::from_secs(120), entered.notified())
        .await
        .expect("the order reaches the destination");
    let next = open().await;
    next.take_over().await.unwrap();
    release.notify_one();
    let answer = running.await.unwrap();
    assert_eq!(custodian.halted().await, Some(Outcome::Fenced));
    assert!(
        matches!(refusal(&answer), Outcome::OutcomeUnknown { .. }),
        "{:?}",
        answer.result
    );
    assert!(answer.in_doubt());
}

/// Starts a use that pauses at a failpoint. The pause blocks its thread, and the custodian runs a
/// use as a task of the runtime it is called on, so this use gets a runtime of its own: on a worker
/// of the test's it could hold up whatever that worker was to run next, for as long as it pauses.
fn paused_use(custodian: &Custodian, call: UseCall) -> tokio::task::JoinHandle<UseAnswer> {
    let custodian = custodian.clone();
    tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(custodian.use_secret(call))
    })
}

/// §10.2, CI-4′: while a charged use holds its cell's release open, nothing else enters the cell.
/// An order in the same cell reaches the destination and its answer cannot be delivered: it is
/// `outcome-unknown`, never a refusal that says that nothing happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_effect_whose_answer_a_busy_cell_cannot_take_is_unknown() {
    // Failpoints are process-global; keep the held release from other tests.
    const CHILD: &str = "RTK_BUSY_CELL_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "an_effect_whose_answer_a_busy_cell_cannot_take_is_unknown",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let state = Arc::new(Mutex::new(Acme::default()));
    let fake = Fake::start(&ca, acme(state.clone())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[fake.origin.as_str()], env.clock.clone()));
    config
        .reviewed_adapters
        .insert(common::reviewed("acme-http"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let value = bearer();
    state
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![
            predicate(fake.destination()),
            create_order(fake.destination()),
        ],
        None,
        env.now(),
    );
    import(&custodian, &creator, &p, &value, env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let charged = cell.call(
        &creator,
        &p,
        "bound:acme-http:verify_key_prefix",
        &params(&[("prefix", text("a"))]),
        UseEffect::Internal,
        None,
        env.now(),
    );
    let pause = rtk_env::failpoints::set_sleep("custodian.release.after_reserve", 120_000);
    let running = paused_use(&custodian, charged);
    let pause = tokio::task::spawn_blocking(move || {
        assert!(pause.wait_until_held(Duration::from_secs(120)));
        pause
    })
    .await
    .expect("the charged use opens its release");
    let answer = custodian
        .use_secret(cell.call(
            &creator,
            &p,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            env.now(),
        ))
        .await;
    assert!(
        pause.is_held(),
        "the charged release must still be paused when the order answers"
    );
    rtk_env::failpoints::remove("custodian.release.after_reserve");
    assert!(
        fake.seen().iter().any(|seen| seen.path == "/v1/orders"),
        "the destination took the order"
    );
    assert!(
        matches!(refusal(&answer), Outcome::OutcomeUnknown { .. }),
        "{:?}",
        answer.result
    );
    done(&running.await.unwrap());
}

/// CI-2 and CI-4′: a destroyed receiver leaves its debit intact and cannot prevent startup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destroying_a_cell_after_commit_does_not_block_reopen() {
    // Failpoints are process-global; isolate the commit-to-emission pause from other tests.
    const CHILD: &str = "RTK_DESTROYED_RELEASE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "destroying_a_cell_after_commit_does_not_block_reopen",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(Mutex::new(Acme::default()));
    let ca = rtk_testkit::TestCa::new();
    let entered = Arc::new(tokio::sync::Notify::new());
    let service = acme(state.clone());
    let fake = Fake::start(&ca, {
        let entered = entered.clone();
        move |seen| {
            entered.notify_one();
            service(seen)
        }
    })
    .await;
    std::fs::write(dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
    std::fs::write(dir.path().join("origin"), &fake.origin).unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(START));
    let open = || async {
        let mut config = child_config(dir.path(), clock.clone());
        config.network = Some(network(&ca, &[fake.origin.as_str()], clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let creator = Creator::new(1);
    let custodian = open().await;
    let value = bearer();
    state
        .lock()
        .unwrap()
        .keys
        .push(String::from_utf8(value.clone()).unwrap());
    let policy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![predicate(fake.destination())],
        None,
        START,
    );
    import(&custodian, &creator, &policy, &value, START).await;
    let cell = Cell::register(&custodian, START).await;
    let make = || {
        cell.call(
            &creator,
            &policy,
            "bound:acme-http:verify_key_prefix",
            &params(&[("prefix", text("a"))]),
            UseEffect::Internal,
            None,
            START,
        )
    };

    // Hold the committed release before emission until destruction finishes.
    let pause = rtk_env::failpoints::set_sleep("custodian.release.after_commit", 120_000);
    let running = paused_use(&custodian, make());
    tokio::time::timeout(Duration::from_secs(120), entered.notified())
        .await
        .expect("charged use reaches the destination");
    let pause = tokio::task::spawn_blocking(move || {
        assert!(pause.wait_until_held(Duration::from_secs(120)));
        pause
    })
    .await
    .expect("the release commits");
    assert_eq!(
        custodian.explain(policy.handle).await.unwrap().spent_bits,
        1.0
    );
    custodian.destroy_cell(cell.id).await.unwrap();
    assert!(pause.is_held(), "destroy before emission");
    clock.advance(rtk_types::DurationMs::from_secs(1));
    rtk_env::failpoints::remove("custodian.release.after_commit");
    let answer = tokio::time::timeout(Duration::from_secs(120), running)
        .await
        .expect("the use finishes")
        .unwrap();
    assert_eq!(
        refusal(&answer),
        Outcome::SecretUseDenied { reason: None },
        "the destroyed receiving cell makes delivery fail, but the charge remains settled"
    );

    drop(custodian);
    let reopened = open().await;
    assert_eq!(reopened.halted().await, None);
    assert_eq!(
        reopened.explain(policy.handle).await.unwrap().spent_bits,
        1.0
    );
    assert_eq!(
        probes(&fake),
        1,
        "recovery never recomputes the observation"
    );
    let replacement = Cell::register(&reopened, START).await;
    let call = replacement.call(
        &creator,
        &policy,
        "bound:acme-http:verify_key_prefix",
        &params(&[("prefix", text("a"))]),
        UseEffect::Internal,
        None,
        START,
    );
    assert_eq!(symbol(&done(&reopened.use_secret(call).await)), 1);
    assert_eq!(
        reopened.explain(policy.handle).await.unwrap().spent_bits,
        2.0
    );
    assert_eq!(probes(&fake), 2);
}

/// Spec 12 §4.3 and §6 items 15–16: the custodian states which refusals sent nothing. A use it
/// refuses at admission says so (`before_call`); a use whose call reached the destination and
/// then failed does not, though its answer is a refusal like any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_admission_refusal_says_nothing_was_sent() {
    // Failpoints are process-global; isolate the post-call failure from other tests.
    const CHILD: &str = "RTK_BEFORE_CALL_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "only_an_admission_refusal_says_nothing_was_sent",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let world = World::start(true).await;
    let (p, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(1))
        .await;
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    let place = || {
        cell.call(
            &world.creator,
            &p,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            world.env.now(),
        )
    };
    // The call reaches the destination; the custodian fails after it.
    rtk_env::failpoints::set(
        "custodian.use.after_call",
        rtk_env::failpoints::Action::Error,
    );
    let failed = world.custodian.use_secret(place()).await;
    rtk_env::failpoints::remove("custodian.use.after_call");
    assert_eq!(
        world.fake.seen().len(),
        1,
        "the order reached the destination"
    );
    assert!(matches!(failed.result, UseResult::Refused(_)));
    let debit = &failed
        .ledger
        .as_ref()
        .expect("signed even after a lost result")
        .statement;
    assert!(matches!(
        debit.stamp,
        Some(rtk_secrets::budget::SpendStamp::Partitioned { ordinal: 1, .. })
    ));
    assert_eq!(
        debit.outcome,
        Some(Outcome::OutcomeUnknown { reason: None })
    );
    assert!(
        !failed.before_call,
        "a failure after the call never says nothing was sent"
    );
    // The single use is spent: the next is refused at admission, and nothing is sent.
    let refused = world.custodian.use_secret(place()).await;
    assert_eq!(world.fake.seen().len(), 1);
    assert!(
        matches!(refused.result, UseResult::Refused(_)),
        "{refused:?}"
    );
    assert!(refused.before_call, "an admission refusal sent nothing");
}

#[tokio::test]
async fn only_a_proved_refusal_survives_as_evidence_of_non_delivery() {
    let world = World::start(true).await;
    let (policy, _) = world
        .secret(vec![create_order(world.fake.destination())], None)
        .await;
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let mut records = Vec::new();
    for status in [404, 408, 425, 429, 500] {
        world.acme.lock().unwrap().order_refusal = Some(status);
        let effect = journaled();
        let UseEffect::Journaled { ext_key, .. } = effect else {
            unreachable!()
        };
        let call = cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            effect,
            None,
            world.env.now(),
        );
        let answer = world.custodian.use_secret(call).await;
        let expected = if status == 404 {
            assert_eq!(refusal(&answer), Outcome::Failed);
            AttemptReport::Refused(Outcome::Failed)
        } else {
            assert!(matches!(refusal(&answer), Outcome::OutcomeUnknown { .. }));
            AttemptReport::Unknown
        };
        records.push((ext_key, expected));
    }
    drop(world.custodian);
    let reopened = world.env.open().await;
    for (key, expected) in records {
        assert_eq!(
            reopened
                .attempt_report(principal(AGENT), key)
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            reopened.attempt_report(principal(7), key).await.unwrap(),
            AttemptReport::Absent
        );
    }
}

#[tokio::test]
async fn a_rate_refusal_identifies_the_limit_and_keeps_the_next_ordinal() {
    let world = World::start(true).await;
    let mut clause = create_order(world.fake.destination());
    clause.rate = Some(rtk_secrets::budget::Rate {
        count: 1,
        per: DurationMs::from_mins(1),
    });
    let (policy, _) = world.secret(vec![clause], Some(2)).await;
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    let call = || {
        cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            world.env.now(),
        )
    };
    let first = world.custodian.use_secret(call()).await;
    assert!(matches!(
        first.result,
        UseResult::Done {
            ledger_ordinal: 1,
            ..
        }
    ));
    let preview = world.custodian.explain(policy.handle).await.unwrap();
    let refused = world.custodian.use_secret(call()).await;
    let reason = refusal(&refused);
    assert_eq!(reason.to_string(), "secret-use-denied: rate-limit");
    assert_eq!(
        preview.rate_refusals,
        vec![("bound:acme-http:create_order".to_owned(), reason.clone())]
    );
    assert_eq!(refused.ledger.unwrap().statement.outcome, Some(reason));
    assert_eq!(world.orders_sent(), 1);
    world.env.clock.advance(DurationMs::from_mins(1));
    assert!(
        world
            .custodian
            .explain(policy.handle)
            .await
            .unwrap()
            .rate_refusals
            .is_empty()
    );
    let next = world.custodian.use_secret(call()).await;
    assert!(matches!(
        next.result,
        UseResult::Done {
            ledger_ordinal: 2,
            ..
        }
    ));
    assert_eq!(world.orders_sent(), 2);
}

/// A custodian that has read one signed page of its secret's space. The secret has one external
/// use, `create_order`, which the policy declares E3.
struct Judged {
    world: World,
    policy: UsePolicy,
    broker: SigningKey,
    cell: Cell,
}
impl Judged {
    async fn start(space: &SignedSpace) -> Self {
        let judged = Self::unread().await;
        judged.read(space).await;
        judged
    }
    async fn unread() -> Self {
        let world = World::start(true).await;
        let broker = SigningKey::generate(&mut OsRng, KeyClass::Broker);
        let (policy, _) = world
            .secret(vec![create_order(world.fake.destination())], Some(100))
            .await;
        world.custodian.stand_apart();
        world.custodian.pin_feed(broker.verifying_key()).unwrap();
        // Each order's answer is an uncertified one, so no other use follows in its cell (CI-2).
        let cell = Cell::each_of(&world.custodian, world.env.now(), 32).await;
        Self {
            world,
            policy,
            broker,
            cell,
        }
    }
    async fn query(&self) -> rtk_proto::endpoint_feeds::FeedQuery {
        let handle = self.policy.handle;
        let GateAnswer::Feed(query) =
            answer_gate(&self.world.custodian, GateCall::Feed { handle }).await
        else {
            panic!("expected custody challenge")
        };
        query
    }
    async fn apply(&self, page: GateCall) {
        assert_eq!(
            answer_gate(&self.world.custodian, page).await,
            GateAnswer::Done
        );
    }
    async fn read(&self, space: &SignedSpace) {
        let mut query = self.query().await;
        // The custodian asks for the rest, or from another place on.
        for _ in 0..=space.controls.len() + 2 {
            let page = space.page(self.policy.handle, query, &self.broker, self.now());
            match answer_gate(&self.world.custodian, page).await {
                GateAnswer::Feed(next) => query = next,
                answer => return assert_eq!(answer, GateAnswer::Done),
            }
        }
        panic!("the custodian never has enough");
    }
    fn now(&self) -> Timestamp {
        self.world.env.now()
    }
    /// A call whose cell only claims to have journaled an attempt.
    fn claimed(&self) -> UseCall {
        self.cell.call(
            &self.world.creator,
            &self.policy,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            self.now(),
        )
    }
    fn proven(&self) -> UseCall {
        journaled_call(self.claimed(), &self.cell, &self.broker, self.now())
    }
    /// A call whose attempt `edit` made wrong before it was signed.
    fn with(&self, edit: impl FnOnce(&mut Attempt)) -> UseCall {
        let call = self.claimed();
        let mut attempt = Attempt::of(&call, self.now());
        edit(&mut attempt);
        attempt.shown(call, &self.cell, &self.broker)
    }
    /// The recorded answer the gate gets, and how many orders reached the destination by then.
    async fn ask(&self, call: UseCall) -> (UseAnswer, usize) {
        let GateAnswer::Use(answer) =
            answer_gate(&self.world.custodian, GateCall::Use(Box::new(call))).await
        else {
            panic!("expected a recorded answer")
        };
        (answer, self.world.orders_sent())
    }
    async fn refused(&self, call: UseCall, why: Outcome) {
        let before = self.world.orders_sent();
        let (answer, sent) = self.ask(call).await;
        assert_eq!(refusal(&answer), why);
        assert_eq!(sent, before, "a refused use must not reach the destination");
    }
    async fn done(&self, call: UseCall) {
        let before = self.world.orders_sent();
        let (answer, sent) = self.ask(call).await;
        done(&answer);
        assert_eq!(sent, before + 1);
    }
}

/// §7.11 step 4, §10.3. A cell can sign an arbitrary attempt ID, and the gate can say that it was
/// journaled. Only the sequencer's receipt for exactly this use, by a device of the caller, counts.
#[tokio::test]
async fn only_the_journals_receipt_for_this_very_use_proves_its_attempt() {
    let judged = Judged::start(&SignedSpace::default()).await;
    let stale = judged
        .policy
        .revocation_freshness
        .saturating_add(DurationMs::from_mins(5));

    judged
        .refused(judged.claimed(), Outcome::JournalUnavailable)
        .await;
    // Signed by somebody else than the sequencer this custodian knows.
    let other = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    let forged = journaled_call(judged.claimed(), &judged.cell, &other, judged.now());
    judged.refused(forged, Outcome::JournalUnavailable).await;
    // The receipt of one attempt beside a passport that names another.
    let mut moved = judged.claimed();
    moved.attempt = judged.proven().attempt;
    judged.refused(moved, Outcome::PolicyDenied).await;
    // A valid cell signature cannot omit or change the journaled claim fence.
    for fence in [None, Some(Generation(2))] {
        let mut wrong = judged.proven();
        let UseEffect::Journaled {
            claim_generation, ..
        } = &mut wrong.passport.statement.effect
        else {
            unreachable!()
        };
        *claim_generation = fence;
        let key = &judged.cell.of(&wrong).key;
        wrong.passport = Signed::sign(wrong.passport.statement, key).unwrap();
        judged.refused(wrong, Outcome::PolicyDenied).await;
    }
    // Real receipts for something else: another member's, another order, another secret or class.
    let handle = rtk_types::SecretHandleId::from_bytes(random16());
    let name = "bound:acme-http:create_order";
    for call in [
        judged.with(|a| a.executor = 3),
        judged.with(|a| a.request = RequestId::from_bytes(random16())),
        judged.with(|a| {
            a.args = rtk_codec::to_vec(&(judged.policy.handle, name, order(2))).unwrap();
        }),
        judged.with(|a| a.args = rtk_codec::to_vec(&(handle, name, order(1))).unwrap()),
        // A confined tool's request that no session of this custodian took in.
        judged.with(|a| {
            let content = Some([7u8; 32]);
            let mounted = (judged.policy.handle, name, None::<ParamMap>, content);
            a.args = rtk_codec::to_vec(&mounted).unwrap();
        }),
    ] {
        judged.refused(call, Outcome::PolicyDenied).await;
    }
    // An attempt of a weaker class is not the one that an E3 use has to have in the journal.
    let weaker = judged.with(|a| a.class = EffectClass::E2);
    judged.refused(weaker, Outcome::JournalUnavailable).await;
    // Another operation that uses a secret says in its arguments nothing of the use. Its attempt
    // commits to the use all the same, and holds for no other.
    let shorten = |attempt: &mut Attempt| {
        attempt.op = "link.shorten".into();
        attempt.args = b"https://example.test/long".to_vec();
    };
    for uses in [
        None,
        Some(rtk_custodian::adapter::use_digest(judged.policy.handle, name, &order(2)).unwrap()),
        Some(rtk_custodian::adapter::use_digest(handle, name, &order(1)).unwrap()),
    ] {
        let other = judged.with(|attempt| {
            shorten(attempt);
            attempt.uses = uses;
        });
        judged.refused(other, Outcome::PolicyDenied).await;
    }
    judged.done(judged.with(shorten)).await;
    // What was opened is not what was committed.
    let mut opened = judged.proven();
    opened.attempt.as_mut().unwrap().opening.target.push('x');
    judged.refused(opened, Outcome::PolicyDenied).await;
    // One that lay about for longer than the space's rights are trusted.
    let old = judged.proven();
    judged.world.env.clock.advance(stale);
    judged.read(&SignedSpace::default()).await;
    let mut late = judged.claimed();
    late.attempt = old.attempt;
    late.passport.statement.request_id = old.passport.statement.request_id;
    late.passport.statement.effect = old.passport.statement.effect;
    let key = &judged.cell.of(&late).key;
    late.passport = Signed::sign(late.passport.statement, key).unwrap();
    judged.refused(late, Outcome::PolicyInputStale).await;

    judged.done(judged.proven()).await;
}

/// §7.11 step 3, §12.1. The gate says that the caller may, and that nothing is stopped. What the
/// space's signed page says decides, and what the page names and the gate withholds refuses.
#[tokio::test]
async fn a_right_or_a_stop_counts_as_the_space_signed_it_and_not_as_the_gate_says() {
    let judged = Judged::unread().await;
    judged
        .refused(judged.proven(), Outcome::PolicyInputStale)
        .await;
    let member = |n| principal(n);
    let agent = AndonScope::Principal(member(AGENT));

    let mut without = SignedSpace::default();
    without.grants.users.remove(&member(AGENT));
    let mut expired = SignedSpace::default();
    expired
        .grants
        .users
        .insert(member(AGENT), Some(judged.now()));
    let mut left = SignedSpace::default();
    left.members.remove(&device_of(AGENT));
    let mut stopped = SignedSpace::default();
    stopped.stop(OPERATOR, agent, true, judged.now());
    let mut all_stopped = SignedSpace::default();
    all_stopped.stop(OPERATOR, AndonScope::Space, true, judged.now());
    let mut kept = stopped.clone();
    // Somebody without the right cannot let it go on.
    kept.stop(3, agent, false, judged.now());
    for space in [&without, &expired, &left, &stopped, &all_stopped, &kept] {
        // What another custodian saw is nothing to this one.
        let judged = Judged::start(space).await;
        judged.refused(judged.proven(), Outcome::PolicyDenied).await;
    }

    // Somebody else's stop, one by a member who may not, and one that was taken back.
    let mut clear = SignedSpace::default();
    clear.stop(
        OPERATOR,
        AndonScope::Principal(member(3)),
        true,
        judged.now(),
    );
    clear.stop(3, agent, true, judged.now());
    clear.stop(OPERATOR, agent, true, judged.now());
    clear.stop(OPERATOR, agent, false, judged.now());
    judged.read(&clear).await;
    judged.done(judged.proven()).await;
}

/// §7.11 step 3. The gate chooses what it shows beside the page, and only that.
#[tokio::test]
async fn a_gate_that_hides_a_stop_or_swaps_the_grants_gets_no_use() {
    let judged = Judged::start(&SignedSpace::default()).await;
    let handle = judged.policy.handle;
    let mut stopped = SignedSpace::default();
    stopped.stop(OPERATOR, AndonScope::Space, true, judged.now());

    type Edit = fn(&mut Option<Box<rtk_proto::custody::Openings>>);
    let hides: Edit = |shown| shown.as_mut().unwrap().controls.clear();
    let lies: Edit = |shown| {
        let mut other = SignedSpace::default();
        other.control(OPERATOR, "rtk-sdk.nothing", vec![], START);
        shown.as_mut().unwrap().controls = other.openings().controls;
    };
    let swaps: Edit = |shown| {
        let users = &mut shown.as_mut().unwrap().grants.users;
        users.insert(principal(99), None);
    };
    let withholds: Edit = |shown| *shown = None;
    for edit in [hides, lies, swaps, withholds] {
        let query = judged.query().await;
        let mut page = stopped.page(handle, query, &judged.broker, judged.now());
        let GateCall::ApplyFeed { openings, .. } = &mut page else {
            unreachable!()
        };
        edit(openings);
        // The page itself counts: its revocations must not wait for the grants.
        judged.apply(page).await;
        judged
            .refused(judged.proven(), Outcome::PolicyInputStale)
            .await;
    }
    // Grants that a former member signed, and that nobody here read while they were one.
    let mut former = stopped.clone();
    former.grants.users.remove(&principal(9));
    former.members.remove(&device_of(OPERATOR));
    judged.read(&former).await;
    judged
        .refused(judged.proven(), Outcome::PolicyInputStale)
        .await;
    // The stop was real, and only its end ends it.
    stopped.stop(OPERATOR, AndonScope::Space, false, judged.now());
    judged.read(&stopped).await;
    judged.done(judged.proven()).await;
}

/// §7.11 step 3. Whoever signs new grants says what they like about the stops. One that this
/// custodian saw goes on until the control that lifts it, by somebody who may.
#[tokio::test]
async fn new_grants_cannot_leave_out_a_stop_that_nobody_lifted() {
    let agent = AndonScope::Principal(principal(AGENT));
    let mut space = SignedSpace::default();
    space.stop(OPERATOR, agent, true, START);
    let judged = Judged::start(&space).await;
    judged.refused(judged.proven(), Outcome::PolicyDenied).await;

    // The new grants say nothing of it. Then their signer takes the right to stop from whoever did.
    space.sign_again(BTreeMap::new());
    judged.read(&space).await;
    judged.refused(judged.proven(), Outcome::PolicyDenied).await;
    space.grants.operators = [(principal(3), None)].into();
    judged.read(&space).await;
    judged.refused(judged.proven(), Outcome::PolicyDenied).await;
    // Somebody who may not lift it.
    space.stop(4, agent, false, judged.now());
    judged.read(&space).await;
    judged.refused(judged.proven(), Outcome::PolicyDenied).await;

    // One that came and went between two pages is taken in from the controls before the grants.
    space.stop(3, agent, false, judged.now());
    judged.read(&space).await;
    judged.done(judged.proven()).await;
    space.stop(3, AndonScope::Space, true, judged.now());
    space.sign_again(BTreeMap::new());
    judged.read(&space).await;
    judged.refused(judged.proven(), Outcome::PolicyDenied).await;

    // A page that others follow admits nobody.
    space.stop(3, AndonScope::Space, false, judged.now());
    let last = space.controls.last().unwrap().0.seq;
    space.control(4, "rtk-sdk.nothing", vec![], judged.now());
    space.per_page = 1;
    let query = judged.query().await;
    let page = space.page(judged.policy.handle, query, &judged.broker, judged.now());
    let GateAnswer::Feed(next) = answer_gate(&judged.world.custodian, page).await else {
        panic!("the custodian did not ask for the rest")
    };
    assert_eq!(next.control_after, Some(last));
    judged
        .refused(judged.proven(), Outcome::PolicyInputStale)
        .await;
    judged.read(&space).await;
    judged.done(judged.proven()).await;
}

/// §7.11 step 3. While no publisher's program runs, the controls behind the grants only grow. The
/// custodian reads any number of them, a page at a time, and what an early one took stays taken.
#[tokio::test]
async fn any_number_of_controls_behind_the_grants_is_read_in_pages() {
    const LEAVER: u8 = 3;
    let mut space = SignedSpace {
        per_page: 8,
        ..SignedSpace::default()
    };
    space.role(OPERATOR, &[LEAVER], false, START);
    for _ in 0..300 {
        space.control(4, "rtk-sdk.nothing", vec![], START);
    }
    let judged = Judged::start(&SignedSpace::default()).await;
    judged.read(&space).await;
    judged.done(judged.proven()).await;

    // What takes the caller's right is on the first of the new pages, and the last says nothing of it.
    space.role(OPERATOR, &[AGENT], false, START);
    for _ in 0..20 {
        space.control(4, "rtk-sdk.nothing", vec![], START);
    }
    judged.read(&space).await;
    judged.refused(judged.proven(), Outcome::PolicyDenied).await;
    // Nor does it come back with a page that has nothing new.
    judged.read(&space).await;
    judged.refused(judged.proven(), Outcome::PolicyDenied).await;

    // Grants from the middle of what was read already: everything behind them counts once more.
    let mut middle = space.clone();
    middle.anchored_at = rtk_types::Seq(200);
    middle.grants.users.insert(principal(LEAVER), None);
    judged.read(&middle).await;
    judged.refused(judged.proven(), Outcome::PolicyDenied).await;
    middle.sign_again(BTreeMap::new());
    judged.read(&middle).await;
    judged.done(judged.proven()).await;
}

/// §3.9, §7.11 step 3. A right that ends, and a member who leaves, stop that member's uses at once,
/// and nobody else's, however long no publisher signs new grants.
#[tokio::test]
async fn what_is_taken_away_ends_at_once_and_everybody_else_works_on() {
    const OTHER: u8 = 3;
    // A role that others lose, something given, and the word of somebody who may take nothing.
    let mut space = SignedSpace::default();
    space.role(OPERATOR, &[OTHER], false, START);
    space.role(4, &[AGENT], false, START);
    space.role(OPERATOR, &[], true, START);
    let mut without = space.clone();
    without.role(OPERATOR, &[AGENT], false, START);
    let judged = Judged::start(&space).await;
    judged.done(judged.proven()).await;
    judged
        .world
        .env
        .clock
        .advance(judged.policy.revocation_freshness);
    judged.world.env.clock.advance(DurationMs::from_mins(5));
    judged.read(&space).await;
    judged.done(judged.proven()).await;
    judged.read(&without).await;
    judged.refused(judged.proven(), Outcome::PolicyDenied).await;
    // New grants say what is left.
    without.sign_again(BTreeMap::new());
    judged.read(&without).await;
    judged.done(judged.proven()).await;

    // One that does not say whom it concerns may concern anybody.
    let mut untold = SignedSpace::default();
    untold.control(OPERATOR, rtk_proto::custody::ROLE_CONTROL, vec![1], START);
    let judged = Judged::start(&untold).await;
    judged
        .refused(judged.proven(), Outcome::PolicyInputStale)
        .await;
    // Nor does its sender know whom somebody else gave something in the meantime.
    let mut crossed = SignedSpace::default();
    crossed.role(5, &[], true, START);
    crossed.role(OPERATOR, &[OTHER], false, START);
    crossed.grants.editors.insert(principal(5), None);
    let judged = Judged::start(&crossed).await;
    judged
        .refused(judged.proven(), Outcome::PolicyInputStale)
        .await;

    // Somebody leaves: whoever signed the grants, somebody else, whoever gave the caller the right,
    // and the caller, who came back since.
    let judged = Judged::start(&SignedSpace::default()).await;
    let mut left = SignedSpace::default();
    left.members.remove(&device_of(OPERATOR));
    left.members.remove(&device_of(OTHER));
    judged.read(&left).await;
    judged.done(judged.proven()).await;
    let mut granted = SignedSpace::default();
    granted.granted(AGENT, OTHER);
    let mut returned = SignedSpace::default();
    returned.members.insert(device_of(AGENT), member(AGENT, 6));
    judged.read(&granted).await;
    judged.done(judged.proven()).await;
    granted.members.remove(&device_of(OTHER));
    for space in [granted, returned] {
        judged.read(&space).await;
        judged.refused(judged.proven(), Outcome::PolicyDenied).await;
    }
}

/// §6.9, §7.11 step 4. Where a space asks for approvals before an external effect, the custodian
/// counts the signed ones the attempt consumed.
#[tokio::test]
async fn the_custodian_counts_the_approvals_an_attempt_consumed() {
    let mut space = SignedSpace::default();
    space.grants.approvals_on_e3 = true;
    space.grants.threshold = 2;
    for approver in [AGENT, 3, 4] {
        space.grants.approvers.insert(principal(approver), None);
    }
    let judged = Judged::start(&space).await;
    let now = judged.now();
    let approved = |by: &[u8], op: &str| {
        judged.with(|attempt| {
            attempt.approvals = by
                .iter()
                .map(|member| {
                    let approval = rtk_proto::Approval {
                        space_id: common::space(),
                        policy_generation: rtk_types::Generation(1),
                        op_id: op.into(),
                        op_digest: rtk_proto::operation_digest(op, &attempt.args).unwrap(),
                        args_digest: rtk_proto::args_digest(&attempt.args).unwrap(),
                        scope_digest: attempt.scope.digest().unwrap(),
                        request_id: attempt.request,
                        request_generation: rtk_types::Generation(1),
                        approver_principal: principal(*member),
                        decision: rtk_proto::ApprovalDecision::Approve,
                        not_before: now,
                        expiry: now.saturating_add(DurationMs::from_mins(5)),
                    };
                    Signed::sign(approval, &DEVICE).unwrap()
                })
                .collect();
        })
    };
    // Whoever asked for it approves nothing, whichever member uses the secret, and the request that
    // the gate shows is the one that was journaled.
    let approved_for = |requester: u8, requested: Option<RequestId>, by: &[u8]| {
        let mut call = approved(by, "secret.use");
        let proof = call.attempt.as_mut().unwrap();
        let mut request = proof.request.statement.clone();
        request.sender_device = device_of(requester);
        request.request_id = requested.unwrap_or(request.request_id);
        proof.request = Signed::sign(request, &DEVICE).unwrap();
        call
    };
    let other = Some(RequestId::from_bytes(random16()));
    for lacking in [
        approved_for(3, None, &[3, 4]),
        approved_for(5, other, &[3, 4]),
        approved(&[], "secret.use"),
        approved(&[3], "secret.use"),
        // The caller's own, one of a member who may not approve, and two of something else.
        approved(&[AGENT, 3], "secret.use"),
        approved(&[3, 5], "secret.use"),
        approved(&[3, 4], "message.send"),
    ] {
        judged.refused(lacking, Outcome::PolicyDenied).await;
    }
    judged.done(approved(&[3, 4], "secret.use")).await;
    judged.done(approved_for(5, None, &[3, 4])).await;
}

/// §3.9, §7.11. The gate always claims a current feed. Only a complete page
/// continuing the custodian's own challenge and journal can open the gate.
#[tokio::test]
async fn a_carrier_cannot_renew_or_skip_the_custodians_revocation_feed() {
    use rtk_crypto::{KeyClass, SigningKey, rand_core::OsRng};
    use rtk_custodian::{
        protocol::{GateAnswer, GateCall},
        serve::answer_gate,
    };
    use rtk_proto::{EntryHash, FeedHead, Scope, Signed, endpoint_feeds::*};

    let world = World::start(true).await;
    let c = &world.custodian;
    let broker = SigningKey::generate(&mut OsRng, KeyClass::Broker);

    let (policy, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(10))
        .await;
    let handle = policy.handle;
    let cell = Cell::each_use(c, world.env.now()).await;
    let call = || {
        let call = cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            world.env.now(),
        );
        journaled_call(call, &cell, &broker, world.env.now())
    };
    let ask = async || {
        let GateAnswer::Feed(query) = answer_gate(c, GateCall::Feed { handle }).await else {
            panic!("missing custodian challenge")
        };
        assert_eq!(query.spaces, vec![space()]);
        assert_eq!(query.device, rtk_types::DeviceId::from_bytes([AGENT; 16]));
        query
    };
    let snapshot =
        |q: &FeedQuery, signer: &SigningKey, position, complete: bool, revoked_secrets, logs| {
            let head = FeedHead {
                position,
                hash: [4; 32],
            };
            let at = world.env.now();
            let snapshot = FeedSnapshot {
                custody: Some(SignedSpace::default().head(space(), q.control_after)),
                home: None,
                nonce: q.nonce,
                device: q.device,
                spaces: q.spaces.clone(),
                after: q.cursors.clone(),
                cursors: vec![FeedCursor {
                    scope: Scope::Space(space()),
                    position,
                    hash: EntryHash([3; 32]),
                }],
                feeds: complete.then(|| {
                    Signed::sign(
                        AuthorityFeeds {
                            revocation_head: Some((head, at)),
                            burn_head: Some((head, at)),
                            revoked_tokens: vec![],
                            tombstones: vec![],
                            kt_head: None,
                            kt_at: None,
                        },
                        signer,
                    )
                    .unwrap()
                }),
                revoked_secrets,
                burns: vec![],
                logs,
            };
            GateCall::ApplyFeed {
                admission: None,
                handle,
                openings: Some(SignedSpace::default().openings()),
                snapshot: rtk_codec::to_vec(&Signed::sign(snapshot, signer).unwrap()).unwrap(),
            }
        };
    let page = |q: &FeedQuery, signer: &SigningKey, position, complete, ends| {
        snapshot(
            q,
            signer,
            position,
            complete,
            ends,
            vec![(space(), rtk_types::Seq(5))],
        )
    };
    let stale = async || {
        assert_eq!(
            refusal(&c.use_secret(call()).await),
            Outcome::PolicyInputStale
        )
    };
    c.stand_apart();
    stale().await;
    c.pin_feed(broker.verifying_key()).unwrap();
    stale().await;
    let start = ask().await;
    // Two uses fetch the same challenge. The first advances custody before
    // the second reply reaches the gate, even before verification begins.
    let concurrent = ask().await;
    assert_eq!(concurrent.nonce, start.nonce);
    let other = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    assert!(matches!(
        answer_gate(c, page(&start, &other, 1, true, vec![])).await,
        GateAnswer::Refused(Outcome::SignatureInvalid)
    ));
    assert!(matches!(
        answer_gate(c, page(&start, &broker, 1, false, vec![])).await,
        GateAnswer::Feed(_)
    ));
    let next = ask().await;
    assert_eq!(next.cursors[0].position, 1);
    assert!(matches!(
        answer_gate(c, page(&concurrent, &other, 2, true, vec![])).await,
        GateAnswer::Refused(Outcome::SignatureInvalid)
    ));
    assert!(matches!(
        answer_gate(c, page(&concurrent, &broker, 2, true, vec![])).await,
        GateAnswer::Refused(Outcome::PolicyInputStale)
    ));
    assert_eq!(ask().await, next);
    stale().await;
    let mut skipped = next.clone();
    skipped.cursors[0].position = 2;
    assert!(matches!(
        answer_gate(c, page(&skipped, &broker, 3, true, vec![])).await,
        GateAnswer::Refused(_)
    ));
    stale().await;
    let end = RevokedSecret {
        space: space(),
        handle,
        issuer: policy.creator,
        through: None,
    };
    let good = page(
        &next,
        &broker,
        2,
        true,
        vec![RevokedSecret {
            issuer: principal(AGENT),
            ..end
        }],
    );
    assert!(matches!(
        answer_gate(c, good.clone()).await,
        GateAnswer::Done
    ));
    assert!(matches!(
        c.use_secret(call()).await.result,
        UseResult::Done { .. }
    ));
    world.env.clock.advance(policy.revocation_freshness);
    world.env.clock.advance(DurationMs::from_millis(1));
    assert!(matches!(answer_gate(c, good).await, GateAnswer::Refused(_)));
    stale().await;
    let last = ask().await;
    assert_eq!(last.cursors[0].position, 2);
    assert!(matches!(
        answer_gate(c, snapshot(&last, &broker, 3, true, vec![], vec![])).await,
        GateAnswer::Done
    ));
    // A closed log grants no new read credit, but its journal still ends the secret.
    stale().await;
    let closed = ask().await;
    assert_eq!(closed.cursors[0].position, 3);
    assert!(matches!(
        answer_gate(c, snapshot(&closed, &broker, 4, true, vec![end], vec![])).await,
        GateAnswer::Done
    ));
    assert!(c.explain(handle).await.unwrap().revoked);
    assert!(matches!(
        c.use_secret(call()).await.result,
        UseResult::Refused(_)
    ));
    assert_eq!(world.orders_sent(), 1);
    drop(world.custodian);
    let reopened = world.env.open().await;
    reopened.pin_feed(broker.verifying_key()).unwrap();
    assert!(reopened.explain(handle).await.unwrap().revoked);
    assert_eq!(
        reopened
            .ledger(handle, 0)
            .await
            .unwrap()
            .iter()
            .filter(|e| e.statement.event == LedgerEvent::Revocation)
            .count(),
        1
    );
}

/// §3.9, §7.11 "Offline". What was read of ended secrets ages by the time that passes. A clock that is
/// set back makes it no younger, also for a custodian that was started again, and after a restart of
/// the machine nobody can tell its age.
#[cfg(feature = "remote-custodian")]
#[tokio::test]
async fn neither_a_clock_set_back_nor_a_restart_makes_a_read_feed_younger() {
    let world = World::start(true).await;
    let c = &world.custodian;
    let reports_fresh = async || {
        use rtk_custodian::assurance::CustodyCondition;
        let bound = CustodyCondition::Bound(rtk_types::Param::RevocationFeedFreshness);
        c.assurance(principal(AGENT), None)
            .await
            .unwrap()
            .into_iter()
            .find(|fact| fact.condition == bound)
            .unwrap()
            .holds
    };
    let clock = &world.env.clock;
    let broker = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    let (policy, _) = world
        .secret(vec![create_order(world.fake.destination())], Some(10))
        .await;
    let calls = |cell: &Cell| {
        let call = cell.call(
            &world.creator,
            &policy,
            "bound:acme-http:create_order",
            &order(1),
            journaled(),
            None,
            world.env.now(),
        );
        journaled_call(call, cell, &broker, world.env.now())
    };
    c.pin_feed(broker.verifying_key()).unwrap();
    let cell = Cell::each_use(c, world.env.now()).await;
    fixture_feed(c, policy.handle, &broker, world.env.now()).await;
    done(&c.use_secret(calls(&cell)).await);

    let past = |passes: bool| {
        let read = world.env.now();
        if passes {
            clock.advance(policy.revocation_freshness);
            clock.advance(DurationMs::from_secs(1));
        } else {
            clock.restart();
        }
        clock.set(read);
    };
    for passes in [true, false] {
        assert_eq!(reports_fresh().await, Some(true));
        past(passes);
        assert_eq!(reports_fresh().await, Some(false));
        assert_eq!(
            refusal(&c.use_secret(calls(&cell)).await),
            Outcome::PolicyInputStale,
            "time passed: {passes}"
        );
        fixture_feed(c, policy.handle, &broker, world.env.now()).await;
        done(&c.use_secret(calls(&cell)).await);
    }
    assert_eq!(world.orders_sent(), 3);

    drop(world.custodian);
    let reopened = world.env.open().await;
    reopened.pin_feed(broker.verifying_key()).unwrap();
    let cell = Cell::each_use(&reopened, world.env.now()).await;
    past(true);
    assert_eq!(
        refusal(&reopened.use_secret(calls(&cell)).await),
        Outcome::PolicyInputStale
    );
}

#[tokio::test]
async fn a_carrier_cannot_choose_another_spaces_feed_at_delivery() {
    let world = World::start(true).await;
    let c = &world.custodian;
    let policy = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![create_order(world.fake.destination())],
        Some(3),
        world.env.now(),
    );
    let payload = import_payload(c, &world.creator, &policy, &bearer(), world.env.now()).await;
    let mut facts = world.creator.facts(IngestOrigin::Import);
    facts.space = rtk_types::SpaceId::from_bytes([7; 16]);
    assert!(matches!(c.accept(payload,facts).await,Err(e) if e.outcome==Outcome::DecryptFailed));
}

#[tokio::test]
async fn custody_refresh_requests_wait_for_half_the_signed_lifetime() {
    use rtk_crypto::{KeyClass, SigningKey, rand_core::OsRng};
    use rtk_custodian::{
        protocol::{GateAnswer, GateCall},
        serve::answer_gate,
    };
    let world = World::start(true).await;
    let broker = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    let c = &world.custodian;
    let mut held = Vec::new();
    for _ in 0..8 {
        let (policy, _) = world
            .secret(vec![create_order(world.fake.destination())], Some(10))
            .await;
        held.push(policy.handle);
    }
    c.pin_feed(broker.verifying_key()).unwrap();
    let refresh = async || {
        let mut requests = 0;
        for &handle in &held {
            match answer_gate(c, GateCall::RefreshFeed { handle }).await {
                GateAnswer::Done => continue,
                GateAnswer::Feed(q) => {
                    requests += 1;
                    let page = SignedSpace::default().page(handle, q, &broker, world.env.now());
                    assert_eq!(answer_gate(c, page).await, GateAnswer::Done);
                }
                _ => panic!("scheduled feed refused"),
            }
        }
        requests
    };
    assert_eq!(refresh().await, 8);
    for _ in 0..4 {
        world.env.clock.advance(DurationMs::from_secs(30));
        assert_eq!(refresh().await, 0);
    }
    world.env.clock.advance(DurationMs::from_secs(30));
    assert_eq!(refresh().await, 8);
}

fn pair_request(world: &World) -> (UsePolicy, UsePolicy, rtk_proto::IngestRequest, ExchangeSpec) {
    {
        let mut acme = world.acme.lock().unwrap();
        acme.issued = vec![
            format!("acme_0{}", data_encoding::HEXLOWER.encode(&random16())),
            format!("acme_1{}", data_encoding::HEXLOWER.encode(&random16())),
        ];
    }
    let now = world.env.now();
    let mut twin = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![get_order(world.fake.destination(), MraClass::Mra3, None)],
        None,
        now,
    );
    twin.revocation_freshness = rtk_types::DurationMs::from_mins(1);
    twin.handle = rtk_types::SecretHandleId::from_bytes(random16());
    twin.expires = now.saturating_add(rtk_types::DurationMs::from_mins(10));
    let twin_version = rtk_custodian::ingest::version_id(twin.handle, Generation(1));
    let primary = policy(
        &world.creator,
        world.key(),
        SecretKind::Token,
        vec![get_order(
            world.fake.destination(),
            MraClass::Mra2,
            Some(twin_version),
        )],
        None,
        now,
    );
    twin.uses[0].class = UseClass::Mediated(MraClass::Mra2);
    twin.uses[0].twin = Some(rtk_custodian::ingest::version_id(
        primary.handle,
        primary.generation,
    ));
    let spec = ExchangeSpec {
        token_url: format!("{}/token", world.fake.origin),
        client_id: "ratatoskr".into(),
        code: "c1".into(),
        redirect_uri: "https://localhost/callback".into(),
        code_verifier: None,
        twin: Some(Box::new(TwinExchange {
            request: world
                .creator
                .request(&twin, IngestOrigin::Exchange, world.key(), 0, now),
            code: "c2".into(),
            code_verifier: None,
        })),
        attempt_id: AttemptId::from_bytes(random16()),
        ext_key: ExtKey(random32()),
        settlement_url: Some(format!("{}/close", world.fake.origin)),
    };
    let request = world
        .creator
        .request(&primary, IngestOrigin::Exchange, world.key(), 0, now);
    (primary, twin, request, spec)
}

#[tokio::test]
async fn a_lost_second_issue_leaves_two_independently_recoverable_keys() {
    let world = World::start(true).await;
    let (_, _, request, spec) = pair_request(&world);
    world.acme.lock().unwrap().lose_second = true;
    for _ in 0..2 {
        assert!(matches!(
            world
                .custodian
                .exchange(&world.creator.context(), request.clone(), spec.clone())
                .await,
            IngestAnswer::Refused(Outcome::OutcomeUnknown { .. })
        ));
    }
    let issued: Vec<_> = world
        .fake
        .seen()
        .into_iter()
        .filter(|r| r.path == "/token")
        .map(|r| r.idempotency.unwrap())
        .collect();
    assert_eq!(issued.len(), 2);
    assert!(issued[0] != issued[1]);
    for expected in [
        ExchangeEnd::Unknown,
        ExchangeEnd::Revoked,
        ExchangeEnd::Revoked,
    ] {
        assert_eq!(
            world
                .custodian
                .close_exchange(
                    world.creator.principal,
                    spec.ext_key,
                    spec.settlement_url.as_deref().unwrap(),
                    &spec.client_id
                )
                .await
                .unwrap(),
            expected
        );
    }
    assert_eq!(world.acme.lock().unwrap().close_calls, 3);
    assert!(matches!(
        world
            .custodian
            .attempt_report(world.creator.principal, spec.ext_key)
            .await
            .unwrap(),
        AttemptReport::ExchangeRevoked
    ));
}

#[tokio::test]
async fn an_adapter_review_setting_does_not_enable_twin_issuance() {
    let mut world = World::start(true).await;
    let env = Env::new();
    let mut config = env.config();
    config.reviewed_adapters.insert(reviewed("acme-http"));
    world.custodian = Custodian::open(config).await.unwrap();
    let (_, _, request, spec) = pair_request(&world);
    assert!(matches!(
        world
            .custodian
            .exchange(&world.creator.context(), request, spec)
            .await,
        IngestAnswer::Refused(Outcome::CapabilityAbsent)
    ));
    assert!(world.fake.seen().is_empty());
}

#[tokio::test]
async fn a_delivered_pair_needs_both_original_envelopes_and_the_minting_statement() {
    let world = World::start(true).await;
    let (primary, _, request, spec) = pair_request(&world);
    let IngestAnswer::Sealed { payload, .. } = world
        .custodian
        .exchange(&world.creator.context(), request, spec)
        .await
    else {
        panic!("issued pair")
    };
    let facts = world.creator.facts(IngestOrigin::Exchange);
    let mut altered = payload.clone();
    let mut bundle = rtk_custodian::PolicyBundle::decode(&altered.policy).unwrap();
    bundle.pair.as_mut().unwrap().companion = None;
    altered.policy = bundle.encode().unwrap();
    assert!(
        world
            .custodian
            .accept(altered, facts.clone())
            .await
            .is_err()
    );
    let mut altered = payload.clone();
    let mut bundle = rtk_custodian::PolicyBundle::decode(&altered.policy).unwrap();
    bundle.pair.as_mut().unwrap().proof.statement.same_scope = false;
    altered.policy = bundle.encode().unwrap();
    assert!(
        world
            .custodian
            .accept(altered, facts.clone())
            .await
            .is_err()
    );
    world.custodian.accept(payload, facts).await.unwrap();
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let call = cell.call(
        &world.creator,
        &primary,
        "bound:acme-http:get_order",
        &params(&[("order", text("o1"))]),
        UseEffect::Internal,
        None,
        world.env.now(),
    );
    done(&world.custodian.use_secret(call).await);
    assert_eq!(
        world
            .fake
            .seen()
            .iter()
            .filter(|r| r.path == "/v1/orders/o1")
            .count(),
        2
    );
}

#[tokio::test]
async fn revoke_during_the_first_pair_withholds_the_answer_and_prevents_reissue() {
    let world = World::start(true).await;
    let (primary, twin) = exchanged_pair(&world).await;
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let call = cell.call(
        &world.creator,
        &primary,
        "bound:acme-http:get_order",
        &params(&[("order", text("o1"))]),
        UseEffect::Internal,
        None,
        world.env.now(),
    );
    let release = Arc::new(tokio::sync::Notify::new());
    {
        let mut state = world.acme.lock().unwrap();
        state.reflect = true;
        state.pause_reads = Some(release.clone());
    }
    let running = tokio::spawn({
        let holder = world.custodian.clone();
        async move { holder.use_secret(call).await }
    });
    let reads = || {
        world
            .fake
            .seen()
            .iter()
            .filter(|r| r.path == "/v1/orders/o1")
            .count()
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while reads() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    world.custodian.revoke(twin.handle).await.unwrap();
    release.notify_one();
    let answer = running.await.unwrap();
    refusal(&answer);
    assert_eq!(reads(), 2);
    assert!(answer.ledger.is_some());
}

/// R-IND′: a value its issuer has ended is evidenced dead, also at a recipient's custodian, which
/// never spoke with the issuer. Two live ones are the limit, so the third token comes in only then.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn a_recipient_counts_a_replaced_token_only_until_its_issuer_ends_it() {
    use rtk_types::DeviceId;
    let world = World::start(true).await;
    world.custodian.vouch_for_recipients();
    world.acme.lock().unwrap().issued = (0..3)
        .map(|n| format!("acme_{n}{}", data_encoding::HEXLOWER.encode(&random16())))
        .collect();
    let env = Env::new();
    let receiver = Custodian::open(env.config()).await.unwrap();
    let key = receiver.identity().custodian_key;
    let mut facts = world.creator.facts(IngestOrigin::Exchange);
    facts
        .relay_signers
        .push((world.key(), world.custodian.identity().statement_key));
    let mut token = policy(
        &world.creator,
        key,
        SecretKind::Token,
        vec![get_order(world.fake.destination(), MraClass::Mra3, None)],
        None,
        env.now(),
    );
    token.recipients[0].device = Some(DeviceId::from_bytes([AGENT; 16]));
    for generation in 1..=3 {
        if generation == 3 {
            // The issuer's hour is over for the first two.
            for clock in [&world.env.clock, &env.clock] {
                clock.advance(rtk_types::DurationMs::from_mins(61));
            }
        }
        let now = env.now();
        token.generation = Generation(generation);
        token.lineage = rtk_types::LineageId::from_bytes(random16());
        token.expires = now.saturating_add(rtk_types::DurationMs::from_mins(30));
        let device = device_key();
        let mut confirmed = world
            .creator
            .confirm_with_grants(&device, &token, &[], now)
            .statement;
        confirmed.class = rtk_proto::CeremonyClass::SecretActivation;
        let approval = rtk_custodian::ingest::CreationApproval {
            confirmation: rtk_proto::Signed::sign(confirmed, &device).unwrap(),
            device_key: device.verifying_key(),
            grants: vec![],
            delivery: Default::default(),
        };
        let spec = ExchangeSpec {
            token_url: format!("{}/token", world.fake.origin),
            client_id: "ratatoskr".into(),
            code: format!("c{generation}").as_str().into(),
            redirect_uri: "https://localhost/callback".into(),
            code_verifier: None,
            twin: None,
            attempt_id: AttemptId::from_bytes(random16()),
            ext_key: ExtKey(random32()),
            settlement_url: None,
        };
        let request = world
            .creator
            .request(&token, IngestOrigin::Exchange, key, 0, now);
        let answer = world
            .custodian
            .exchange_confirmed(&world.creator.context(), request, spec, Some(&approval))
            .await;
        receiver
            .accept(sealed(answer), facts.clone())
            .await
            .unwrap_or_else(|error| panic!("generation {generation}: {error:?}"));
        let labels = receiver
            .explain(token.handle)
            .await
            .unwrap()
            .handle
            .labels()
            .join("\n");
        assert_eq!(
            labels.contains("previous key unevidenced"),
            generation == 2,
            "generation {generation}: {labels}"
        );
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn another_holder_checks_both_versions_and_rotates_both_envelopes() {
    use rtk_crypto::{X25519Secret, rand_core::OsRng};
    use rtk_types::{CustodianClass, DeviceId};
    let world = World::start(true).await;
    world.custodian.vouch_for_recipients();
    let env = Env::new();
    let mut config = env.config();
    let ca = std::fs::read(world.env.dir.path().join("ca.der")).unwrap();
    config.network = Some(network_with_root(
        ca.into(),
        &[&world.fake.origin],
        env.clock.clone(),
    ));
    let receiver = Custodian::open(config).await.unwrap();
    review_read(&receiver, &world.fake.origin);
    let key = receiver.identity().custodian_key;
    let (mut primary, mut other, _, mut spec) = pair_request(&world);
    for p in [&mut primary, &mut other] {
        p.recipients[0].custodian = key.into();
        p.recipients[0].device = Some(DeviceId::from_bytes([AGENT; 16]));
    }
    let request = |p: &UsePolicy| {
        world
            .creator
            .request(p, IngestOrigin::Exchange, key, 0, env.now())
    };
    spec.twin.as_mut().unwrap().request = request(&other);
    let device = device_key();
    let mut confirmed = world
        .creator
        .confirm_with_grants(&device, &primary, &[], env.now())
        .statement;
    confirmed.class = rtk_proto::CeremonyClass::SecretActivation;
    let approval = rtk_custodian::ingest::CreationApproval {
        confirmation: rtk_proto::Signed::sign(confirmed, &device).unwrap(),
        device_key: device.verifying_key(),
        grants: vec![],
        delivery: Default::default(),
    };
    let IngestAnswer::Sealed { payload, .. } = world
        .custodian
        .exchange_confirmed(
            &world.creator.context(),
            request(&primary),
            spec,
            Some(&approval),
        )
        .await
    else {
        panic!("pair issuance")
    };
    let mut facts = world.creator.facts(IngestOrigin::Exchange);
    assert!(
        receiver
            .accept(payload.clone(), facts.clone())
            .await
            .is_err()
    );
    facts
        .relay_signers
        .push((world.key(), world.custodian.identity().statement_key));
    receiver
        .accept(payload.clone(), facts.clone())
        .await
        .unwrap();
    let signer = device_key();
    let id = DeviceId::from_bytes([AGENT; 16]);
    receiver
        .provision_device(principal(AGENT), id, signer.verifying_key(), &[])
        .await
        .unwrap();
    let certify = |custodian_key| {
        rtk_proto::Signed::sign(
            rtk_proto::CustodianKeyCertificate {
                device: id,
                custodian_key,
                custodian_class: CustodianClass::Sc1,
                issued_at: env.now(),
            },
            &signer,
        )
        .unwrap()
    };
    receiver
        .rotate_key(&rtk_custodian::KeyRotation {
            unopened: Vec::new(),
            old: certify(key),
            new: certify(receiver.next_key().await.unwrap()),
            device_key: signer.verifying_key(),
        })
        .await
        .unwrap();
    let cell = Cell::register(&receiver, env.now()).await;
    let call = |p: &UsePolicy| {
        cell.call(
            &world.creator,
            p,
            "bound:acme-http:get_order",
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            env.now(),
        )
    };
    refusal(&receiver.use_secret(call(&other)).await);
    done(&receiver.use_secret(call(&primary)).await);
    assert_eq!(
        world
            .fake
            .seen()
            .iter()
            .filter(|r| r.path == "/v1/orders/o1")
            .count(),
        2
    );
    let recovery = X25519Secret::generate(&mut OsRng);
    let standing = [(principal(AGENT), primary.handle, primary.generation)]
        .into_iter()
        .collect();
    let backup = || {
        receiver.backup_custody(
            recovery.public_key(),
            rtk_custodian::keys::BACKUP_DECLARATION,
            &standing,
        )
    };
    assert_eq!(backup().await.unwrap().1.included.len(), 1);
    receiver.burn(other.handle).await.unwrap();
    let coverage = backup().await.unwrap().1;
    assert!(coverage.included.is_empty());
    assert!(coverage.omitted_secrets.contains(&primary.handle));
    refusal(&receiver.use_secret(call(&primary)).await);
}

#[tokio::test]
async fn a_repeated_exchanged_value_is_never_a_pair_or_an_installable_result() {
    let world = World::start(true).await;
    let (_, _, request, spec) = pair_request(&world);
    {
        let mut fake = world.acme.lock().unwrap();
        fake.issued[1] = fake.issued[0].clone();
    }
    let answer = world
        .custodian
        .exchange(&world.creator.context(), request, spec.clone())
        .await;
    assert!(matches!(
        answer,
        IngestAnswer::Refused(Outcome::TwinNotDistinct)
    ));
    assert!(matches!(
        world
            .custodian
            .attempt_report(world.creator.principal, spec.ext_key)
            .await
            .unwrap(),
        AttemptReport::Unknown
    ));
}

#[tokio::test]
async fn a_rotation_cannot_reuse_an_old_companion_version_or_issue_under_an_old_attempt() {
    let w = World::start(true).await;
    let (old, second, original, armed) = exchange_pair(&w).await;
    armed.unwrap();
    let (mut new, mut other, _, mut spec) = pair_request(&w);
    new.handle = old.handle;
    other.handle = second.handle;
    new.generation = Generation(2);
    other.generation = Generation(2);
    other.uses[0].twin = Some(rtk_custodian::ingest::version_id(
        new.handle,
        new.generation,
    ));
    let request = |p: &UsePolicy| {
        w.creator
            .request(p, IngestOrigin::Exchange, w.key(), 0, w.env.now())
    };
    spec.twin.as_mut().unwrap().request = request(&other);
    new.uses[0].twin = old.uses[0].twin;
    let exchange = async |p: &UsePolicy, spec: ExchangeSpec| {
        w.custodian
            .exchange(&w.creator.context(), request(p), spec)
            .await
    };
    assert!(matches!(
        exchange(&new, spec.clone()).await,
        IngestAnswer::Refused(Outcome::TwinNotIndependent)
    ));
    assert_eq!(
        w.fake.seen().iter().filter(|r| r.path == "/token").count(),
        2
    );
    new.uses[0].twin = Some(rtk_custodian::ingest::version_id(
        other.handle,
        other.generation,
    ));
    let IngestAnswer::Sealed { payload, .. } = exchange(&new, spec.clone()).await else {
        panic!("new generation")
    };
    spec.twin.as_mut().unwrap().request = request(&second);
    assert!(matches!(
        exchange(&new, spec).await,
        IngestAnswer::Refused(_)
    ));
    assert_eq!(
        w.fake.seen().iter().filter(|r| r.path == "/token").count(),
        4
    );
    let facts = || w.creator.facts(IngestOrigin::Exchange);
    w.custodian.accept(payload, facts()).await.unwrap();
    assert!(w.custodian.accept(original, facts()).await.is_err());
    let cell = Cell::register(&w.custodian, w.env.now()).await;
    let call = |p: &UsePolicy| {
        cell.call(
            &w.creator,
            p,
            "bound:acme-http:get_order",
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            w.env.now(),
        )
    };
    refusal(&w.custodian.use_secret(call(&old)).await);
    done(&w.custodian.use_secret(call(&new)).await);
}

#[tokio::test]
async fn neither_import_nor_generation_can_create_one_half_of_a_pair() {
    let world = World::start(true).await;
    let (policy, _, _, _) = pair_request(&world);
    let request = |origin, len| {
        world
            .creator
            .request(&policy, origin, world.key(), len, world.env.now())
    };
    let creator = world.creator.context();
    assert!(matches!(
        world
            .custodian
            .generate(
                &creator,
                request(IngestOrigin::Generate, 0),
                rtk_custodian::protocol::GenerateSpec::Token { bytes: 32 }
            )
            .await,
        IngestAnswer::Refused(Outcome::CapabilityAbsent)
    ));
    assert!(matches!(
        world
            .custodian
            .put(
                &creator,
                request(IngestOrigin::Import, 32),
                zeroize::Zeroizing::new(random32().to_vec())
            )
            .await,
        IngestAnswer::Refused(Outcome::CapabilityAbsent)
    ));
    assert!(world.fake.seen().is_empty());
}

/// D3. The reference read includes text too long for its charged alphabet. After
/// quarantine a single uncharged send is never an alternative to the pair.
#[tokio::test]
async fn a_high_value_read_never_releases_a_single_unpriced_response() {
    let world = World::start(true).await;
    let (mut primary, mut second, _, mut spec) = pair_request(&world);
    primary.high_value = true;
    second.high_value = true;
    let request = |policy| {
        world.creator.request(
            policy,
            IngestOrigin::Exchange,
            world.key(),
            0,
            world.env.now(),
        )
    };
    spec.twin.as_mut().unwrap().request = request(&second);
    let IngestAnswer::Sealed { payload, .. } = world
        .custodian
        .exchange(&world.creator.context(), request(&primary), spec)
        .await
    else {
        panic!("high-value pair not issued")
    };
    world
        .custodian
        .accept(payload, world.creator.facts(IngestOrigin::Exchange))
        .await
        .unwrap();
    let cell = Cell::register(&world.custodian, world.env.now()).await;
    let call = || {
        cell.call(
            &world.creator,
            &primary,
            "bound:acme-http:get_order",
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            world.env.now(),
        )
    };
    let reads = || {
        world
            .fake
            .seen()
            .iter()
            .filter(|s| s.path == "/v1/orders/o1")
            .count()
    };
    assert_eq!(
        json_of(&done(&world.custodian.use_secret(call()).await))["status"],
        "paid"
    );
    assert_eq!(reads(), 2);
    world.acme.lock().unwrap().reflect = true;
    assert_eq!(
        done(&world.custodian.use_secret(call()).await),
        rtk_custodian::protocol::SEALED
    );
    assert_eq!(reads(), 6);
    for handle in [primary.handle, second.handle] {
        assert_eq!(
            world.custodian.explain(handle).await.unwrap().spent_bits,
            1.0
        );
    }
    world.acme.lock().unwrap().reflect = false;
    refusal(&world.custodian.use_secret(call()).await);
    assert_eq!(reads(), 6);
}

async fn exchange_scoped_token(
    env: &Env,
    home: &Custodian,
    creator: &Creator,
    issuer: &Fake,
    signed_floor: bool,
) -> UsePolicy {
    let key = home.identity().custodian_key;
    let mut p = policy(
        creator,
        key,
        SecretKind::Token,
        vec![get_order(issuer.destination(), MraClass::Mra3, None)],
        None,
        env.now(),
    );
    p.evidence.destination_mints = signed_floor;
    let answer = home
        .exchange(
            &creator.context(),
            creator.request(&p, IngestOrigin::Exchange, key, 0, env.now()),
            ExchangeSpec {
                token_url: format!("{}/token", issuer.origin),
                client_id: "client".into(),
                code: "one-use-code".into(),
                redirect_uri: "https://localhost/callback".into(),
                code_verifier: None,
                twin: None,
                attempt_id: AttemptId::from_bytes(random16()),
                ext_key: ExtKey(random32()),
                settlement_url: None,
            },
        )
        .await;
    home.accept(sealed(answer), creator.facts(IngestOrigin::Exchange))
        .await
        .unwrap();
    p
}

async fn scoped_issuer(ca: &rtk_testkit::TestCa) -> Fake {
    Fake::start(ca, |seen| {
        if seen.path == "/token" {
            return Reply::Json(200, json!({"access_token":data_encoding::HEXLOWER.encode(&random32()),"scope":"read issue:keys"}));
        }
        Reply::Json(200, json!({"id":"o1","status":"paid","total_cents":1,"items":["sku-1"],"request_id":"r1"}))
    }).await
}

#[tokio::test]
async fn existing_subjectless_scope_counts_after_restart() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = scoped_issuer(&ca).await;
    let creator = Creator::new(1);
    let open = async || {
        let mut config = env.config();
        config.conformance.facts.claimed = rtk_types::CustodianClass::Sc2;
        config.reviewed_adapters.insert(reviewed("acme-http"));
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let home = open().await;
    let p = exchange_scoped_token(&env, &home, &creator, &fake, false).await;
    let get = async |home: &Custodian| {
        let cell = Cell::register(home, env.now()).await;
        home.use_secret(cell.call(
            &creator,
            &p,
            "bound:acme-http:get_order",
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            env.now(),
        ))
        .await
    };
    done(&get(&home).await);
    drop(home);
    env.closed().await;
    std::fs::write(
        env.dir.path().join("custody-policy.json"),
        json!({"minting_scopes":{(fake.origin.clone()):["issue:keys"]}}).to_string(),
    )
    .unwrap();
    let home = open().await;
    let before = fake.seen().len();
    assert_eq!(refusal(&get(&home).await), Outcome::UnsupportedForRecipient);
    assert_eq!(fake.seen().len(), before);
    let shown = home.explain(p.handle).await.unwrap();
    assert!(
        shown
            .handle
            .labels()
            .iter()
            .any(|label| label.contains("issuer scope") && label.contains("SC-1"))
    );
}

/// §7.11 "Sender-constrained credentials": where the issuer binds its token to a key, the
/// custodian holds that key too, and every use of the token proves it, also after a restart.
/// The issuer and the API here each demand a nonce of their own, and take no proof twice.
#[tokio::test]
async fn a_token_the_issuer_binds_is_used_only_with_its_key() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let token = format!("bound_{}", data_encoding::HEXLOWER.encode(&random16()));
    let now = env.now().as_millis() / 1000;
    let fake = Fake::start(
        &ca,
        dpop::server(token.clone(), now, || {
            Reply::Json(
                200,
                json!({"id":"o1","status":"paid","total_cents":1,"items":["sku-1"],"request_id":"r1"}),
            )
        }),
    )
    .await;
    let creator = Creator::new(1);
    let open = async || {
        let mut config = env.config();
        config.reviewed_adapters.insert(reviewed("acme-http"));
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let home = open().await;
    let p = exchange_scoped_token(&env, &home, &creator, &fake, false).await;
    let get = async |home: &Custodian| {
        let cell = Cell::register(home, env.now()).await;
        home.use_secret(cell.call(
            &creator,
            &p,
            "bound:acme-http:get_order",
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            env.now(),
        ))
        .await
    };
    let output = done(&get(&home).await);
    drop(home);
    env.closed().await;
    let home = open().await;
    assert_eq!(done(&get(&home).await), output);
    // Each of the three requests was sent once without the nonce and once with it.
    let sent: Vec<_> = fake.seen().into_iter().map(|seen| seen.path).collect();
    assert_eq!(
        sent,
        [
            "/token",
            "/token",
            "/v1/orders/o1",
            "/v1/orders/o1",
            "/v1/orders/o1",
            "/v1/orders/o1"
        ]
    );
}

#[tokio::test]
async fn signed_destination_floor_covers_a_minting_scope() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = scoped_issuer(&ca).await;
    std::fs::write(
        env.dir.path().join("custody-policy.json"),
        json!({"minting":[fake.origin], "minting_scopes":{(fake.origin.clone()):["issue:keys"]}})
            .to_string(),
    )
    .unwrap();
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("acme-http"));
    let home = Custodian::open(config).await.unwrap();
    exchange_scoped_token(&env, &home, &Creator::new(1), &fake, true).await;
    assert_eq!(fake.seen().len(), 1);
}

#[tokio::test]
async fn a_mismatch_is_remembered_when_the_reissue_fails() {
    let world = World::start(true).await;
    let (primary, twin) = exchanged_pair(&world).await;
    let cell = Cell::each_use(&world.custodian, world.env.now()).await;
    {
        let mut acme = world.acme.lock().unwrap();
        acme.reflect = true;
        acme.failing_reissue = Some(0);
    }
    let call = || {
        cell.call(
            &world.creator,
            &primary,
            "bound:acme-http:get_order",
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            world.env.now(),
        )
    };
    refusal(&world.custodian.use_secret(call()).await);
    let reads = || {
        world
            .fake
            .seen()
            .iter()
            .filter(|s| s.path == "/v1/orders/o1")
            .count()
    };
    assert_eq!(reads(), 4);
    assert_eq!(
        done(&world.custodian.use_secret(call()).await),
        rtk_custodian::protocol::SEALED
    );
    assert_eq!(reads(), 6);
    for handle in [primary.handle, twin.handle] {
        assert_eq!(
            world.custodian.explain(handle).await.unwrap().spent_bits,
            1.0
        );
    }
}

/// §22.3, §25 E1: a review counts only for this build, complete and signed by the release
/// threshold. Then the custodian offers the operation's own class, and counts are called enforced
/// only once the custodian itself was reviewed.
#[tokio::test]
async fn a_component_review_counts_with_its_threshold_its_build_and_its_rehearsal() {
    use rtk_custodian::adapter::review::{Acceptance, Component, Review, Reviews};
    use rtk_custodian::protocol::{GateAnswer, GateCall};

    let first = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::OsRng,
        rtk_crypto::KeyClass::ReleaseSigner,
    );
    let second = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::OsRng,
        rtk_crypto::KeyClass::ReleaseSigner,
    );
    let signers =
        rtk_kt::ReleaseSignerSet::new(vec![first.verifying_key(), second.verifying_key()], 2)
            .unwrap();
    let log = "fixture/log";
    let passed = |component| Review {
        reviewer: "fixture".into(),
        date: "2026-01-01".into(),
        declaration_reviewed: true,
        reflection_rehearsed: true,
        ..Review::of(component)
    };
    let sign = |review: &Review, keys: &[&rtk_crypto::SigningKey]| Acceptance {
        review: review.clone(),
        signatures: keys
            .iter()
            .map(|key| rtk_kt::sign_release(key, log, 0, &review.artifact().unwrap()).unwrap())
            .collect(),
    };
    let both = [&first, &second];
    let adapter = passed(Component::Adapter {
        id: "acme-http".into(),
    });

    let clause = create_order(Destination::Origin {
        origin: "https://acme.example".into(),
        identity_pin: [0; 32],
    });
    let mut contained = clause.clone();
    contained.form = rtk_secrets::policy::UseForm::Contained {
        form: rtk_secrets::policy::ContainedForm::HttpHeader,
        position: "authorization".into(),
        method: Some("GET".into()),
        path_prefix: Some("/orders".into()),
    };
    contained.class = UseClass::Mediated(MraClass::Mra4);
    let surface = passed(Component::Surface {
        origin: "https://acme.example".into(),
        method: "GET".into(),
        path_prefix: "/orders".into(),
    });
    let classes = async |reviews: Reviews| {
        let env = Env::new();
        let mut config = env.config();
        config.reviewed_adapters = reviews;
        let custodian = Custodian::open(config).await.unwrap();
        let mut proposed = clause.clone();
        proposed.class = UseClass::Mediated(MraClass::Mra4);
        match rtk_custodian::serve::answer_gate(
            &custodian,
            GateCall::AdmissibleClasses {
                uses: vec![proposed, contained.clone()],
            },
        )
        .await
        {
            GateAnswer::AdmissibleClasses(classes) => classes,
            other => panic!("{other:?}"),
        }
    };
    let pass_through = UseClass::Mediated(MraClass::Mra4);
    let reviewed = UseClass::Mediated(MraClass::Mra3);

    let mut unrehearsed = adapter.clone();
    unrehearsed.reflection_rehearsed = false;
    let mut other_build = adapter.clone();
    other_build.build = "acme-http@00".into();
    let mut open = adapter.clone();
    open.open_findings.push("one".into());
    for refused in [
        sign(&adapter, &[&first]),
        sign(&unrehearsed, &both),
        sign(&other_build, &both),
        sign(&open, &both),
    ] {
        let reviews = Reviews::verified(&[refused], &signers, log);
        assert_eq!(classes(reviews).await, [pass_through, pass_through]);
    }
    let reviews = Reviews::verified(&[sign(&adapter, &both)], &signers, log);
    assert_eq!(classes(reviews).await, [reviewed, pass_through]);
    let reviews = Reviews::verified(&[sign(&surface, &both)], &signers, log);
    assert_eq!(classes(reviews).await, [pass_through, reviewed]);

    // What the handle says of a count follows the custodian's own review.
    let custody = sign(&passed(Component::Custody), &both);
    for (records, enforced) in [(vec![], false), (vec![custody], true)] {
        let env = Env::new();
        let mut config = env.config();
        config.reviewed_adapters = Reviews::verified(&records, &signers, log);
        let custodian = Custodian::open(config).await.unwrap();
        let creator = Creator::new(1);
        let mut clause = clause.clone();
        clause.class = pass_through;
        let mut policy = policy(
            &creator,
            custodian.identity().custodian_key,
            SecretKind::Token,
            vec![clause],
            Some(3),
            env.now(),
        );
        // §7.11: a pass-through use by an agent needs its creator's word.
        policy.acknowledgments.reveal_equivalent = true;
        let handle = import(&custodian, &creator, &policy, &bearer(), env.now()).await;
        let labels = handle.labels().join("\n");
        assert_eq!(
            labels.contains("Enforced-conditional"),
            enforced,
            "{labels}"
        );
        assert_eq!(
            labels.contains("unproven in this build"),
            !enforced,
            "{labels}"
        );
    }
}

/// PRD §7.11 R-IND′. Each half of a pair replaces a value in its own slot. A creator who waived the
/// limit read another sum for the second half than this custodian holds, so nothing is issued.
#[tokio::test]
async fn a_pair_is_not_requested_on_another_recovery_sum_than_was_shown() {
    let world = World::start(true).await;
    let (primary, mut twin, request, mut spec) = pair_request(&world);
    twin.acknowledgments.accept_unevidenced_recovery = true;
    twin.acknowledgments.recovery = Some(rtk_secrets::registry::RecoveryDisclosure {
        probability_bits: 0.5f64.to_bits(),
        live: 1,
        guarantee_available: true,
    });
    let second = spec.twin.as_mut().unwrap();
    second.request = world.creator.request(
        &twin,
        IngestOrigin::Exchange,
        world.key(),
        0,
        world.env.now(),
    );
    let refused = world
        .custodian
        .exchange(&world.creator.context(), request, spec)
        .await;
    assert!(
        matches!(refused, IngestAnswer::Refused(Outcome::PolicyInputStale)),
        "{refused:?}"
    );
    assert!(world.fake.seen().iter().all(|seen| seen.path != "/token"));
    assert!(world.custodian.explain(primary.handle).await.is_err());
}
