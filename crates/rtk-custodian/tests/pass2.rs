//! Pass-2 paths: real local IPC, HTTPS origins, CONNECT/TLS proxy sessions and mTLS remote
//! custody. Expected results come from the AWS SigV4 algorithm, provider wire contracts,
//! git's own object format, and the PRD's admission and crash/retry rules.
mod common;
use common::*;
use rtk_crypto::{KeyClass, OsRng, SigningKey};
use rtk_custodian::{
    Custodian,
    protocol::{GateAnswer, GateCall, GrantFacts, UseAnswer, UseCall},
};
use rtk_proto::{ExtKey, ExternalClass, Signed, UseEffect, UseResult};
use rtk_secrets::policy::{
    ControllerGrant, ControllerGrantKind, Parameter, ParameterRule, UseClause, UsePolicy,
};
use rtk_types::{AttemptId, EffectClass, MraClass, Outcome, SecretKind};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

fn fixed(value: &str) -> ParameterRule {
    ParameterRule::Enumeration(BTreeSet::from([value.to_owned()]))
}
fn effect() -> UseEffect {
    UseEffect::Journaled {
        class: ExternalClass::E3,
        attempt_id: AttemptId::from_bytes(random16()),
        ext_key: ExtKey(random32()),
        claim_generation: None,
    }
}
fn content_params(
    content: &[u8],
    values: &[(&str, Parameter)],
) -> rtk_custodian::adapter::ParamMap {
    let mut p = params(values);
    p.insert(
        "content_sha256".into(),
        text(&data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(content))),
    );
    p
}
fn content_rule(clause: &mut UseClause) {
    clause.parameters.insert(
        "content_sha256".into(),
        ParameterRule::Text { max_bytes: 64 },
    );
}
fn no_value(answer: &UseAnswer, value: &[u8]) {
    let wire = rtk_codec::to_vec(answer).unwrap();
    assert!(!wire.windows(value.len()).any(|w| w == value));
}

struct Gate {
    path: std::path::PathBuf,
    token: rtk_ipc::ClientToken,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<rtk_custodian::Result<()>>,
}
impl Drop for Gate {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Gate {
    async fn start(env: &Env, custodian: Custodian, creator: &Creator) -> Self {
        let tokens = rtk_ipc::TokenRegistry::new();
        let token = tokens.mint(&mut rtk_crypto::OsRng).unwrap();
        let ingest_tokens = rtk_ipc::TokenRegistry::new();
        let ingest_token = ingest_tokens.mint(&mut rtk_crypto::OsRng).unwrap();
        let creators = rtk_custodian::serve::CreatorTokens::default();
        creators.bind(ingest_token.id(), creator.principal);
        let path = env.dir.path().join("ipc/use.sock");
        let uid = rtk_ipc::current_user_id();
        let config = rtk_custodian::serve::ServeConfig {
            ingest_socket: env.dir.path().join("ipc/ingest.sock"),
            use_socket: path.clone(),
            ingest_uid: uid,
            ingest_tokens,
            gate_uid: uid,
            gate_tokens: tokens,
            creators,
        };
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(rtk_custodian::serve::serve(custodian, config, async {
            let _ = shutdown.await;
        }));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if rtk_ipc::connect_local(&path, &token).await.is_ok() {
                    break;
                }
                assert!(
                    !task.is_finished(),
                    "custodian serve exited before authenticated readiness"
                );
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        Self {
            path,
            token,
            stop: Some(stop),
            task,
        }
    }
    async fn call(&self, call: UseCall) -> UseAnswer {
        match rtk_custodian::serve::gate(&self.path, &self.token, &GateCall::Use(Box::new(call)))
            .await
            .unwrap()
        {
            GateAnswer::Use(answer) => answer,
            other => panic!("unexpected gate answer: {other:?}"),
        }
    }
    async fn close(mut self) {
        let _ = self.stop.take().unwrap().send(());
        (&mut self.task).await.unwrap().unwrap();
    }
}

/// SEC-7.11-ADAPTER-CRYPTO-SIGN, DEC-E1-AWS-TAXONOMY. The server independently derives
/// the four HMAC keys and verifies the canonical request actually received over TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aws_resigns_only_modeled_requests_and_keeps_components_out_of_ipc() {
    let env = Env::new();
    env.clock
        .set(rtk_types::Timestamp::from_millis(1_369_353_600_000));
    let access = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
    let secret = ["wJalrXUtnFEMI", "/K7MDENG/bPxRfiCY", "EXAMPLEKEY"].concat();
    let session_token = data_encoding::BASE64.encode(&random32());
    let ca = rtk_testkit::TestCa::new();
    let fake=Fake::start(&ca,{
        let (access,secret,session_token)=(access.clone(),secret.clone(),session_token.clone());
        move |seen| {
            let headers:BTreeMap<_,_>=seen.headers.iter().cloned().collect();
            assert_eq!(seen.method,"GET");assert_eq!(seen.path,"/examplebucket/test.txt");
            assert_eq!(headers["x-amz-date"],"20130524T000000Z");
            assert_eq!(headers["x-amz-security-token"],session_token);
            let payload_hash=data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(b""));
            let canonical=format!("GET\n/examplebucket/test.txt\n\nhost:{}\nx-amz-content-sha256:{}\nx-amz-date:20130524T000000Z\nx-amz-security-token:{}\n\nhost;x-amz-content-sha256;x-amz-date;x-amz-security-token\n{}",headers["host"],payload_hash,session_token,payload_hash);
            let scope="20130524/us-east-1/s3/aws4_request";
            let to_sign=format!("AWS4-HMAC-SHA256\n20130524T000000Z\n{scope}\n{}",data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(canonical.as_bytes())));
            let date=rtk_crypto::hmac_sha256(format!("AWS4{secret}").as_bytes(),b"20130524");
            let region=rtk_crypto::hmac_sha256(&date,b"us-east-1");let service=rtk_crypto::hmac_sha256(&region,b"s3");let key=rtk_crypto::hmac_sha256(&service,b"aws4_request");
            let expected=format!("AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature={}",data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&key,to_sign.as_bytes())));
            assert_eq!(seen.authorization.as_deref(),Some(expected.as_str()));
            Reply::Json(200,json!({"key_echo":secret,"session_echo":session_token,"ok":true}))
        }
    }).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("aws-sigv4"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "aws-sigv4",
        "request",
        "aws-sigv4",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E3,
    );
    clause.parameters = BTreeMap::from([
        ("region".into(), fixed("us-east-1")),
        ("service".into(), fixed("s3")),
    ]);
    content_rule(&mut clause);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        Some(3),
        env.now(),
    );
    p.acknowledgments.reveal_equivalent = true;
    let value = format!("{access}\n{secret}\n{session_token}").into_bytes();
    import(&custodian, &creator, &p, &value, env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let gate = Gate::start(&env, custodian.clone(), &creator).await;
    let request = rtk_custodian::adapter::aws::Request {
        method: "GET".into(),
        path: "/examplebucket/test.txt".into(),
        headers: BTreeMap::new(),
        body: vec![],
    };
    let body = rtk_codec::to_vec(&request).unwrap();
    let args = content_params(
        &body,
        &[("region", text("us-east-1")), ("service", text("s3"))],
    );
    let make = || {
        cell.call(
            &creator,
            &p,
            &clause.name,
            &args,
            effect(),
            Some(&body),
            env.now(),
        )
    };
    assert_eq!(refusal(&gate.call(make()).await), Outcome::CeremonyRequired);
    let mut call = make();
    call.facts.grant = Some(grant(&creator, &p, &clause, env.now()));
    let answer = gate.call(call.clone()).await;
    let output: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
    no_value(&answer, session_token.as_bytes());
    let decoded = data_encoding::BASE64
        .decode(output["body_base64"].as_str().unwrap().as_bytes())
        .unwrap();
    assert!(
        !decoded
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    );
    no_value(&answer, &value);
    assert!(matches!(
        answer.result,
        UseResult::Done {
            echo_detected: true,
            ..
        }
    ));
    assert!(answer.ledger.unwrap().statement.reveal_equivalent);
    let mut retry = make();
    retry.facts.grant = call.facts.grant;
    retry.passport = cell.passport(
        p.handle,
        &clause.name,
        &args,
        call.passport.statement.effect,
    );
    done(&gate.call(retry).await);
    assert_eq!(fake.seen().len(), 1);
    // §7.11 ORP (b): what changes who may do what is signed only on a person's word about exactly
    // that request, whatever an SDK adds to one attempt of it.
    let mut open = request.clone();
    open.method = "PUT".into();
    open.path = "/examplebucket?policy".into();
    open.headers
        .insert("amz-sdk-request".into(), "attempt=1".into());
    open.body = b"{}".to_vec();
    let mut again = open.clone();
    again
        .headers
        .insert("amz-sdk-request".into(), "attempt=2".into());
    let mut wider = open.clone();
    wider.body = b"{\"Statement\":[]}".to_vec();
    let asked = |request: &rtk_custodian::adapter::aws::Request| {
        let change = rtk_custodian::adapter::aws::change(request)
            .unwrap()
            .expect("a policy says who may do what");
        assert_eq!(change.operation, "PutBucketPolicy");
        change
    };
    assert_eq!(asked(&open), asked(&again));
    let mut acl = request.clone();
    acl.method = "PUT".into();
    acl.headers.insert("x-amz-acl".into(), "public-read".into());
    assert!(
        rtk_custodian::adapter::aws::change(&acl).unwrap().is_some(),
        "an upload that everybody may read"
    );
    assert_eq!(rtk_custodian::adapter::aws::change(&request).unwrap(), None);
    // What sends the bucket's data to somebody else counts too, and no other setting does.
    for (method, path, operation) in [
        (
            "PUT",
            "/examplebucket?replication",
            Some("PutBucketReplication"),
        ),
        (
            "DELETE",
            "/examplebucket?replication",
            Some("DeleteBucketReplication"),
        ),
        (
            "PUT",
            "/examplebucket?notification",
            Some("PutBucketNotificationConfiguration"),
        ),
        ("PUT", "/examplebucket?logging", Some("PutBucketLogging")),
        ("PUT", "/examplebucket?versioning", None),
        ("GET", "/examplebucket?replication", None),
        ("POST", "/examplebucket/test.txt?restore", None),
    ] {
        let change = rtk_custodian::adapter::aws::change(&rtk_custodian::adapter::aws::Request {
            method: method.into(),
            path: path.into(),
            ..request.clone()
        })
        .unwrap();
        assert_eq!(
            change.as_ref().map(|change| change.operation.as_str()),
            operation,
            "{method} {path}"
        );
    }
    let body = rtk_codec::to_vec(&open).unwrap();
    let args = content_params(
        &body,
        &[("region", text("us-east-1")), ("service", text("s3"))],
    );
    let phone = device_key();
    for said in [None, Some(asked(&wider))] {
        let mut call = cell.call(
            &creator,
            &p,
            &clause.name,
            &args,
            effect(),
            Some(&body),
            env.now(),
        );
        call.facts.grant = Some(grant(&creator, &p, &clause, env.now()));
        call.facts.confirmed = said.map(|change| {
            Yes::to(&change, &call, &p, &fake.origin, env.now()).signed(&phone, env.now())
        });
        assert_eq!(refusal(&gate.call(call).await), Outcome::CeremonyRequired);
    }
    assert_eq!(fake.seen().len(), 1, "nothing was sent");
    let mut token = request.clone();
    token.path = "/examplebucket?session".into();
    assert!(rtk_custodian::adapter::aws::operation(&token).is_err());
    let mut unknown = request;
    unknown.method = "PATCH".into();
    assert_eq!(
        rtk_custodian::adapter::aws::operation(&unknown)
            .unwrap_err()
            .outcome,
        "secret-use-denied: outside adapter".parse().unwrap()
    );
    assert!(
        !custodian
            .adapters()
            .into_iter()
            .find(|a| a.id == "secret.adapter.aws-sigv4")
            .unwrap()
            .opacity_claim
    );
    gate.close().await;
}

/// A custodian with an S3 credential, and a request that sets a bucket's policy with it.
struct Bucket {
    env: Env,
    fake: Fake,
    custodian: Custodian,
    creator: Creator,
    policy: UsePolicy,
    clause: UseClause,
    cell: Cell,
    change: rtk_custodian::protocol::AuthorityChange,
    body: Vec<u8>,
}
impl Bucket {
    async fn new() -> Self {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let fake = Fake::start(&ca, |_| Reply::Json(200, json!({"ok": true}))).await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("aws-sigv4"));
        let custodian = Custodian::open(config).await.unwrap();
        let creator = Creator::new(1);
        let mut clause = bound(
            "aws-sigv4",
            "request",
            "aws-sigv4",
            fake.destination(),
            MraClass::Mra4,
            EffectClass::E3,
        );
        clause.parameters = BTreeMap::from([
            ("region".into(), fixed("us-east-1")),
            ("service".into(), fixed("s3")),
        ]);
        content_rule(&mut clause);
        let mut policy = policy(
            &creator,
            custodian.identity().custodian_key,
            SecretKind::Token,
            vec![clause.clone()],
            Some(50),
            env.now(),
        );
        policy.acknowledgments.reveal_equivalent = true;
        let access = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
        let value = format!("{access}\n{}", data_encoding::BASE64.encode(&random32()));
        import(&custodian, &creator, &policy, value.as_bytes(), env.now()).await;
        let cell = Cell::register(&custodian, env.now()).await;
        let request = rtk_custodian::adapter::aws::Request {
            method: "PUT".into(),
            path: "/examplebucket?policy".into(),
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
        };
        Self {
            change: rtk_custodian::adapter::aws::change(&request)
                .unwrap()
                .unwrap(),
            body: rtk_codec::to_vec(&request).unwrap(),
            env,
            fake,
            custodian,
            creator,
            policy,
            clause,
            cell,
        }
    }
    fn call(&self) -> UseCall {
        let args = content_params(
            &self.body,
            &[("region", text("us-east-1")), ("service", text("s3"))],
        );
        let now = self.env.now();
        let mut call = self.cell.call(
            &self.creator,
            &self.policy,
            &self.clause.name,
            &args,
            effect(),
            Some(&self.body),
            now,
        );
        call.facts.grant = Some(grant(&self.creator, &self.policy, &self.clause, now));
        call
    }
    fn yes(&self, call: &UseCall) -> Yes {
        let (origin, now) = (&self.fake.origin, self.env.now());
        Yes::to(&self.change, call, &self.policy, origin, now)
    }
    /// A new call with the yes to it, as `edit` changes it before `device` signs it.
    fn answered(&self, device: &SigningKey, edit: impl FnOnce(&mut Yes)) -> UseCall {
        let mut call = self.call();
        let mut yes = self.yes(&call);
        edit(&mut yes);
        call.facts.confirmed = Some(yes.signed(device, self.env.now()));
        call
    }
    async fn refused(&self, call: UseCall, why: Outcome, case: &str) {
        let before = self.fake.seen().len();
        let answer = self.custodian.use_secret(call).await;
        assert_eq!(refusal(&answer), why, "{case}");
        assert_eq!(self.fake.seen().len(), before, "{case}: nothing was sent");
    }
    async fn sent(&self, call: UseCall) {
        let before = self.fake.seen().len();
        done(&self.custodian.use_secret(call).await);
        assert_eq!(self.fake.seen().len(), before + 1);
    }
}

/// §7.11 ORP (b), §20.1. The endpoint brings a person's yes to a change of authority, and the
/// custodian takes its word for none of it: whose yes it is, to what, for which request, and how it
/// was given. It makes one call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_yes_to_a_change_is_checked_here_and_makes_one_call() {
    let bucket = Bucket::new().await;
    let phone = device_key();
    let none = Outcome::CeremonyRequired;
    type Edit = fn(&mut Yes);
    let refused: [(&str, Outcome, Edit); 9] = [
        ("another request", none.clone(), |yes| {
            yes.ask.request = rtk_types::RequestId::from_bytes(random16());
        }),
        ("another body", none.clone(), |yes| {
            yes.ask.change.body = "{\"Statement\":[]}".into();
        }),
        ("another destination", none.clone(), |yes| {
            yes.ask.origin = "https://elsewhere.test".into();
        }),
        ("an older generation", none.clone(), |yes| {
            yes.ask.generation = rtk_types::Generation(0);
        }),
        ("whoever asks", none.clone(), |yes| {
            yes.approver = principal(AGENT);
        }),
        ("an agent it is for", none.clone(), |yes| {
            yes.ask.on_behalf_of = Some(principal(8));
        }),
        ("a no", none.clone(), |yes| {
            yes.decision = rtk_proto::CeremonyDecision::Decline;
        }),
        ("a yes that lapsed", none.clone(), |yes| {
            yes.expiry = START;
        }),
        ("a shared shell", Outcome::SeparationRequired, |yes| {
            yes.channel = rtk_proto::CeremonyChannel::SharedShell;
        }),
    ];
    for (case, why, edit) in refused {
        bucket
            .refused(bucket.answered(&phone, edit), why, case)
            .await;
    }
    let mut forged = bucket.answered(&phone, |_| {});
    forged.facts.confirmed.as_mut().unwrap().device_key = device_key().verifying_key();
    bucket
        .refused(forged, Outcome::SignatureInvalid, "another key")
        .await;
    // What the person decided is the proposal, whatever the endpoint says beside it.
    let mut other = bucket.answered(&phone, |_| {});
    other.facts.confirmed.as_mut().unwrap().approval.expiry = bucket.policy.expires;
    bucket.refused(other, none.clone(), "a longer yes").await;

    let call = bucket.answered(&phone, |_| {});
    let mut again = call.clone();
    let mut statement = call.passport.statement.clone();
    bucket.sent(call).await;
    // The endpoint presents the same yes for the same request under another key.
    statement.effect = effect();
    statement.nonce = random32();
    again.passport = Signed::sign(statement, &bucket.cell.key).unwrap();
    bucket.refused(again, none, "a second call").await;
}

/// §17.5. A custodian apart from the endpoint asks the administrator's admission or the log whose
/// device said yes, as it does for a token it issues.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_installed_custodian_takes_a_yes_only_from_a_device_it_knows() {
    let bucket = Bucket::new().await;
    bucket.custodian.stand_apart();
    let phone = device_key();
    let answer = bucket
        .custodian
        .use_secret(bucket.answered(&phone, |_| {}))
        .await;
    refusal(&answer);
    assert_eq!(bucket.fake.seen().len(), 0, "nobody admitted this device");
    let controller = SigningKey::generate(&mut OsRng, KeyClass::Controller);
    let admitted = rtk_custodian::ingest::ImportDevice {
        principal: bucket.creator.principal,
        device: rtk_types::DeviceId::from_bytes([3; 16]),
        key: phone.verifying_key(),
        controllers: vec![rtk_proto::KeyMaterial::Ed25519(controller.verifying_key())],
        admitted_at: Some(bucket.env.now()),
    };
    bucket.custodian.admit_import_device(Some(admitted));
    bucket
        .refused(
            bucket.answered(&device_key(), |_| {}),
            Outcome::PolicyDenied,
            "another device",
        )
        .await;
    bucket.sent(bucket.answered(&phone, |_| {})).await;
}

/// §7.11 zero-trust table. Where the custodian knows the space's server, its signed grants say who
/// may decide, and not the endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_those_the_space_lets_decide_say_yes_to_a_change() {
    let bucket = Bucket::new().await;
    let broker = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    bucket.custodian.pin_feed(broker.verifying_key()).unwrap();
    let read = async |space: &SignedSpace| {
        let handle = bucket.policy.handle;
        let gate = |call| rtk_custodian::serve::answer_gate(&bucket.custodian, call);
        let GateAnswer::Feed(mut query) = gate(GateCall::Feed { handle }).await else {
            panic!("expected custody challenge")
        };
        loop {
            match gate(space.page(handle, query, &broker, bucket.env.now())).await {
                GateAnswer::Feed(next) => query = next,
                answer => return assert_eq!(answer, GateAnswer::Done),
            }
        }
    };
    let phone = device_key();
    // Member 3 may share the secret, and member 4 may approve and not share it.
    let mut space = SignedSpace::default();
    space.grants.approvers = [(principal(1), None), (principal(4), None)].into();
    space.grants.sharers.remove(&principal(4));
    read(&space).await;
    let by = |member: u8| {
        let call = bucket.answered(&phone, |yes| yes.approver = principal(member));
        journaled_call(call, &bucket.cell, &broker, bucket.env.now())
    };
    for member in [3, 4] {
        bucket
            .refused(by(member), Outcome::PolicyDenied, "no right to decide")
            .await;
    }
    bucket.sent(by(1)).await;
}

/// SEC-7.11-BUDGET-RESTORE with an E3 use: a one-use sequenced budget reaches its destination
/// exactly once across snapshot, use, detected restoration and replay. The restored state shows
/// the proven winner unused and no bound attempt; neither the same passport nor a fresh one for
/// the same journaled request is performed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_use_sequenced_aws_budget_reaches_its_destination_once_across_a_restore() {
    let env = Env::new();
    let access = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
    let secret = ["wJalrXUtnFEMI", "/K7MDENG/bPxRfiCY", "EXAMPLEKEY"].concat();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Json(200, json!({"ok": true}))).await;
    let open = || {
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("aws-sigv4"));
        Custodian::open(config)
    };
    let mut custodian = open().await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "aws-sigv4",
        "request",
        "aws-sigv4",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E3,
    );
    clause.parameters = BTreeMap::from([
        ("region".into(), fixed("us-east-1")),
        ("service".into(), fixed("s3")),
    ]);
    content_rule(&mut clause);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        env.now(),
    );
    p.acknowledgments.reveal_equivalent = true;
    p.budget = rtk_secrets::budget::BudgetPolicy {
        carry: None,
        grown: None,
        mode: rtk_secrets::budget::BudgetMode::Sequenced,
        count: Some(1),
        slices: vec![],
    };
    let value = format!("{access}\n{secret}").into_bytes();
    let payload = import_payload(&custodian, &creator, &p, &value, env.now()).await;
    let sequencer =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Broker);
    let mut facts = creator.facts(rtk_proto::IngestOrigin::Import);
    facts.sequencer = Some(sequencer.verifying_key());
    custodian.accept(payload, facts).await.unwrap();
    let body = rtk_codec::to_vec(&rtk_custodian::adapter::aws::Request {
        method: "GET".into(),
        path: "/examplebucket/test.txt".into(),
        headers: BTreeMap::new(),
        body: vec![],
    })
    .unwrap();
    let args = content_params(
        &body,
        &[("region", text("us-east-1")), ("service", text("s3"))],
    );
    let cell = Cell::register(&custodian, env.now()).await;
    let mut call = cell.call(
        &creator,
        &p,
        &clause.name,
        &args,
        effect(),
        Some(&body),
        env.now(),
    );
    call.facts.grant = Some(grant(&creator, &p, &clause, env.now()));
    assert!(custodian.use_secret(call.clone()).await.reserve.is_some());
    let proposal = custodian.prepare_reserve(&call.passport).await.unwrap();
    let page = [reserve_message(&proposal, &sequencer, 1, env.now())];
    let won = custodian
        .replay_reserve(&call.passport, rtk_types::Seq(1), &page)
        .await
        .unwrap();
    assert!(won.winner.is_some());
    // The operator's copy holds the proven winner, not yet used.
    drop(custodian);
    let backup = env.snapshot().await;
    custodian = open().await.unwrap();
    done(&custodian.use_secret(call.clone()).await);
    assert_eq!(fake.seen().len(), 1);
    drop(custodian);
    env.restore(&backup).await;
    custodian = open().await.unwrap();
    assert!(matches!(
        refusal(&custodian.use_secret(call.clone()).await),
        Outcome::SecretUseDenied { .. }
    ));
    // The endpoint's retry of the same journaled request, from a new cell: the same count
    // command, whose winner was proven before the restoration.
    let cell = Cell::register(&custodian, env.now()).await;
    let mut retry = call.passport.statement.clone();
    retry.nonce = random32();
    retry.cell_key = cell.key.verifying_key();
    retry.attestation = cell.attestation.clone();
    let retry = UseCall {
        passport: Signed::sign(retry, &cell.key).unwrap(),
        token: creator.token(&p, &cell.key.verifying_key(), env.now()),
        ..call.clone()
    };
    let answer = custodian.use_secret(retry.clone()).await;
    assert_eq!(fake.seen().len(), 1, "the destination was reached once");
    assert_eq!(refusal(&answer), Outcome::SecretBudgetUnreachable);
    assert!(answer.reserve.is_some());
    assert_eq!(
        custodian
            .prepare_reserve(&retry.passport)
            .await
            .unwrap_err()
            .outcome,
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(fake.seen().len(), 1);
}

/// R6-A1 (§7.11 Tier L: every comparison counts against N_try, recovery N_try · 2^−H; §7.11
/// scrubbing: every match is recorded). A re-signed AWS use of a Tier L credential hands its
/// response to the release's one check as received: the adapter scrubs nothing before it, so
/// whether the projection fits never depends on the value. The destination answers with a
/// public dictionary of sixteen-byte keys (`key` and thirteen digits, for 0 to 255), each
/// repeated 256 times, of those whose index has one bit set: 524,288 bytes, which encode to
/// 699,052 of the projection's 700,000 (4 · ⌈524,288 / 3⌉, worked out by hand). Replacing 256
/// occurrences of the key by the 19-byte marker would make 700,076, a failure that would show
/// the match and record nothing. Without the key (index 7 lacks bit 4; every key there differs
/// from it in two digits, so no encoding of it matches either) the response is released
/// unchanged; with it (bit 0), the use releases the handle as a whole, records
/// `secret-echo-detected` and ends the lineage's comparisons, so the next use is refused before
/// the destination sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_aws_response_is_checked_as_it_was_received() {
    fn dictionary(bit: usize) -> Vec<u8> {
        (0..256usize)
            .filter(|index| index >> bit & 1 == 1)
            .flat_map(|index| format!("key{index:013}").repeat(256).into_bytes())
            .collect()
    }
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |seen| {
        let bit = seen
            .path
            .strip_prefix("/examplebucket/bit")
            .and_then(|bit| bit.parse().ok())
            .unwrap();
        Reply::Raw(200, vec![], dictionary(bit))
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("aws-sigv4"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "aws-sigv4",
        "request",
        "aws-sigv4",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E3,
    );
    clause.parameters = BTreeMap::from([
        ("region".into(), fixed("us-east-1")),
        ("service".into(), fixed("s3")),
    ]);
    content_rule(&mut clause);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        env.now(),
    );
    p.acknowledgments.reveal_equivalent = true;
    let value = format!("{}\nkey{:013}", ["AK", "IDRTKDICTIONARY"].concat(), 7);
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let call = |bit: usize| {
        let body = rtk_codec::to_vec(&rtk_custodian::adapter::aws::Request {
            method: "GET".into(),
            path: format!("/examplebucket/bit{bit}"),
            headers: BTreeMap::new(),
            body: vec![],
        })
        .unwrap();
        let args = content_params(
            &body,
            &[("region", text("us-east-1")), ("service", text("s3"))],
        );
        let mut call = cell.call(
            &creator,
            &p,
            &clause.name,
            &args,
            effect(),
            Some(&body),
            env.now(),
        );
        call.facts.grant = Some(facts.clone());
        call
    };
    let answer = custodian.use_secret(call(4)).await;
    let output: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
    let released = output["body_base64"].as_str().unwrap();
    assert_eq!(released.len(), 699_052);
    assert_eq!(
        data_encoding::BASE64.decode(released.as_bytes()).unwrap(),
        dictionary(4)
    );
    assert!(matches!(
        answer.result,
        UseResult::Done {
            echo_detected: false,
            ..
        }
    ));
    let answer = custodian.use_secret(call(0)).await;
    assert_eq!(done(&answer), p.handle.to_string().into_bytes());
    assert!(matches!(
        answer.result,
        UseResult::Done {
            echo_detected: true,
            ..
        }
    ));
    assert!(answer.ledger.unwrap().statement.echo_detected);
    assert_eq!(
        refusal(&custodian.use_secret(call(1)).await).to_string(),
        n_try_refusal()
    );
    assert_eq!(fake.seen().len(), 2);
}

/// R6-A1 (§7.11 Tier L; §7.11 scrubbing: every match is recorded): a response a Tier L use
/// cannot project fails only in the transaction that checks it, with what was received. The
/// destination's orders carry a status the schema does not declare. Without the value the
/// failure shows as it is, `failed`; holding it, the use releases the handle as a whole instead,
/// records `secret-echo-detected` and ends the lineage's comparisons, so the next use is
/// refused before the destination sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_failure_to_project_is_decided_with_its_check() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    // Short and human-shaped: estimated at Tier L.
    let key = "acme_42";
    let fake = Fake::start(&ca, move |seen| {
        let id = if seen.path == "/v1/orders/echo" {
            key
        } else {
            "o1"
        };
        Reply::Json(
            200,
            json!({"id": id, "status": "lost", "total_cents": 1, "items": ["sku-1"], "request_id": "r1"}),
        )
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "acme-http",
        "get_order",
        "acme",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E1,
    );
    clause.parameters = BTreeMap::from([("order".into(), ParameterRule::Text { max_bytes: 32 })]);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        env.now(),
    );
    p.acknowledgments.reveal_equivalent = true;
    import(&custodian, &creator, &p, key.as_bytes(), env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let call = |order: &str| {
        let mut call = cell.call(
            &creator,
            &p,
            &clause.name,
            &params(&[("order", text(order))]),
            UseEffect::Internal,
            None,
            env.now(),
        );
        call.facts.grant = Some(facts.clone());
        call
    };
    let answer = custodian.use_secret(call("o1")).await;
    assert_eq!(refusal(&answer), Outcome::Failed);
    assert!(!answer.ledger.unwrap().statement.echo_detected);
    let answer = custodian.use_secret(call("echo")).await;
    assert_eq!(done(&answer), p.handle.to_string().into_bytes());
    assert!(matches!(
        answer.result,
        UseResult::Done {
            echo_detected: true,
            ..
        }
    ));
    assert!(answer.ledger.unwrap().statement.echo_detected);
    assert_eq!(
        refusal(&custodian.use_secret(call("o2")).await).to_string(),
        n_try_refusal()
    );
    assert_eq!(fake.seen().len(), 2);
}

/// R7-B1 (§7.11 Tier L; §7.11 scrubbing: every match is recorded): a schema adapter's reply is
/// kept as it arrives, headers and all, before the adapter picks the fields it projects. An
/// order read under the adapter's ordinary MRA-3 class whose reply carries the value only in a
/// response header projects nothing of it, yet the use returns the handle as a whole, records
/// the echo and ends the lineage's comparisons, so the next read is refused before the
/// destination sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_reply_header_is_checked_with_its_release() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    // Short and human-shaped: estimated at Tier L.
    let key = "acme_42";
    let fake = Fake::start(&ca, move |seen| {
        let trace = if seen.path == "/v1/orders/echo" {
            key
        } else {
            "t1"
        };
        Reply::Raw(
            200,
            vec![
                ("content-type", "application/json".to_owned()),
                ("x-trace", trace.to_owned()),
            ],
            json!({"id": "o1", "status": "paid", "total_cents": 4200, "items": ["sku-1"], "request_id": "r1"})
                .to_string()
                .into_bytes(),
        )
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("acme-http"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "acme-http",
        "get_order",
        "acme",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E1,
    );
    clause.parameters = BTreeMap::from([("order".into(), ParameterRule::Text { max_bytes: 32 })]);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        env.now(),
    );
    p.acknowledgments.reviewed_not_tested = true;
    import(&custodian, &creator, &p, key.as_bytes(), env.now()).await;
    let cell = Cell::each_use(&custodian, env.now()).await;
    let call = |order: &str| {
        cell.call(
            &creator,
            &p,
            &clause.name,
            &params(&[("order", text(order))]),
            UseEffect::Internal,
            None,
            env.now(),
        )
    };
    let clean = custodian.use_secret(call("o1")).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&done(&clean)).unwrap()["id"],
        "o1"
    );
    let answer = custodian.use_secret(call("echo")).await;
    assert_eq!(done(&answer), p.handle.to_string().into_bytes());
    assert!(matches!(
        answer.result,
        UseResult::Done {
            echo_detected: true,
            ..
        }
    ));
    assert_eq!(
        refusal(&custodian.use_secret(call("o2")).await).to_string(),
        n_try_refusal()
    );
    assert_eq!(fake.seen().len(), 2);
}

/// R7-B2 (§7.11 Tier L; H is conditional on everything public about the value): every Tier L
/// check does the work of one public length bound, `WHOLE_VALUE_BOUND` (256 bytes) per
/// component, never of the value's own length, so a Tier L value longer than that is never
/// compared. A use whose release would compare one is refused `capability-absent` before the
/// destination sees it: a bound use, a contained use, and the live session that would carry
/// contained uses, which does not open. Since a refusal shows that a value is longer, every
/// Tier L handle says that this is public and that H is conditional on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_value_longer_than_the_comparison_bound_is_never_compared() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| {
        Reply::Json(
            200,
            json!({"id": "o1", "status": "paid", "total_cents": 4200, "items": ["sku-1"], "request_id": "r1"}),
        )
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("acme-http"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "acme-http",
        "get_order",
        "acme",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E1,
    );
    clause.parameters = BTreeMap::from([("order".into(), ParameterRule::Text { max_bytes: 32 })]);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        env.now(),
    );
    p.acknowledgments.reviewed_not_tested = true;
    // A long human-shaped passphrase: estimated at Tier L whatever its length.
    let value: Vec<u8> = b"correct horse battery staple "
        .iter()
        .copied()
        .cycle()
        .take(rtk_custodian::scrub::WHOLE_VALUE_BOUND + 44)
        .collect();
    let handle = import(&custodian, &creator, &p, &value, env.now()).await;
    let bound = format!(
        "up to {} bytes, with the same work whatever their length; whether one is longer is public and H is conditional on it",
        rtk_custodian::scrub::WHOLE_VALUE_BOUND
    );
    assert!(
        handle.labels().iter().any(|label| label.contains(&bound)),
        "{:?}",
        handle.labels()
    );
    let cell = Cell::each_use(&custodian, env.now()).await;
    let answer = custodian
        .use_secret(cell.call(
            &creator,
            &p,
            &clause.name,
            &params(&[("order", text("o1"))]),
            UseEffect::Internal,
            None,
            env.now(),
        ))
        .await;
    assert_eq!(refusal(&answer), Outcome::CapabilityAbsent);
    let (contained, header) =
        pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    let other: Vec<u8> = b"battery staple correct horse "
        .iter()
        .copied()
        .cycle()
        .take(rtk_custodian::scrub::WHOLE_VALUE_BOUND + 44)
        .collect();
    import(&custodian, &creator, &contained, &other, env.now()).await;
    let placeholder = "placeholder-for-the-bound-test";
    let content = rtk_custodian::sidecar::HttpUse {
        origin: fake.origin.clone(),
        method: "GET".into(),
        path: "/v1/orders/o1".into(),
        headers: vec![("authorization".into(), placeholder.into())],
        body: vec![],
        placeholder: placeholder.into(),
    }
    .encode()
    .unwrap();
    let mut call = cell.call(
        &creator,
        &contained,
        &header.name,
        &content_params(&content, &[]),
        effect(),
        Some(&content),
        env.now(),
    );
    call.facts.grant = Some(grant(&creator, &contained, &header, env.now()));
    assert_eq!(
        refusal(&custodian.use_secret(call).await),
        Outcome::CapabilityAbsent
    );
    let (authorize, _pending) = rtk_custodian::sidecar::authorization_channel();
    let session = rtk_custodian::sidecar::EgressProxy::new(
        custodian.clone(),
        rtk_custodian::sidecar::ToolConnections::Listener(
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        ),
        contained.handle,
        header.name.clone(),
        cell.key.verifying_key(),
        contained.expires,
        None,
        authorize,
    )
    .await
    .err()
    .map(|error| error.outcome);
    assert_eq!(session, Some(Outcome::CapabilityAbsent));
    assert!(fake.seen().is_empty());
}

/// R8-B4 (§7.11 Tier L; §7.11 scrubbing: every match is recorded): a contained use's delivery
/// into the cell that fails after the reply arrived is decided with the release's check. A Tier
/// L pass-through request reaches the destination, and its cell is destroyed while the reply,
/// which holds the value, is held back. The use is refused `outcome-unknown`, as a contained
/// use's failed delivery is, with the echo in its signed use record, and the next use, from a
/// new cell, is refused `bound-violated: N_try` before the destination sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_contained_reply_is_checked_when_its_cell_is_destroyed_in_flight() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let fake = Fake::start(&ca, {
        let (entered, release) = (entered.clone(), release.clone());
        move |_| {
            entered.notify_one();
            Reply::Wait(
                release.clone(),
                Box::new(Reply::Raw(200, vec![], b"code 4271".to_vec())),
            )
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    import(&custodian, &creator, &p, b"4271", env.now()).await;
    let placeholder = "placeholder-for-the-cell-test";
    let content = rtk_custodian::sidecar::HttpUse {
        origin: fake.origin.clone(),
        method: "GET".into(),
        path: "/resource".into(),
        headers: vec![("authorization".into(), placeholder.into())],
        body: vec![],
        placeholder: placeholder.into(),
    }
    .encode()
    .unwrap();
    let request = |cell: &Cell| {
        let mut call = cell.call(
            &creator,
            &p,
            &clause.name,
            &content_params(&content, &[]),
            effect(),
            Some(&content),
            env.now(),
        );
        call.facts.grant = Some(grant(&creator, &p, &clause, env.now()));
        call
    };
    let cell = Cell::register(&custodian, env.now()).await;
    let running = tokio::spawn({
        let (custodian, call) = (custodian.clone(), request(&cell));
        async move { custodian.use_secret(call).await }
    });
    // Bounded waits are hang guards only.
    tokio::time::timeout(std::time::Duration::from_secs(120), entered.notified())
        .await
        .expect("the request reaches the destination");
    custodian.destroy_cell(cell.id).await.unwrap();
    release.notify_one();
    let answer = tokio::time::timeout(std::time::Duration::from_secs(120), running)
        .await
        .expect("the use finishes")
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
    let fresh = Cell::register(&custodian, env.now()).await;
    assert_eq!(
        refusal(&custodian.use_secret(request(&fresh)).await).to_string(),
        n_try_refusal()
    );
    assert_eq!(fake.seen().len(), 1);
}

/// SEC-14.3-CREDENTIAL-PROXY: both wire formats, actual provider usage settlement and
/// an output cap smaller than the agent requested. The fake checks the placed credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_keys_stay_in_custody_and_usage_settles_the_reserved_budget() {
    use rtk_custodian::adapter::llm::{Conversation, Message, ModelReservation, Role};
    use rtk_delivery::{
        BudgetId, BudgetLedger, BudgetMode, CostInput, CredentialControl, PriceTable,
        defensible_maximum,
    };
    for (provider, stream, tokens) in [
        ("openai", false, 9),
        ("anthropic", false, 9),
        ("openai", true, 9),
        ("anthropic", true, 9),
        ("openai", true, 13),
        ("anthropic", true, 13),
    ] {
        let env = Env::new();
        let key = data_encoding::HEXLOWER.encode(&random32());
        let ca = rtk_testkit::TestCa::new();
        let fake = Fake::start(&ca, {
            let key = key.clone();
            move |seen| {
                let headers:BTreeMap<_,_>=seen.headers.iter().cloned().collect();
                if provider == "openai" {
                    assert_eq!(headers["authorization"],format!("Bearer {key}"));
                    assert_eq!(seen.path,"/v1/chat/completions");
                } else {
                    assert_eq!(headers["x-api-key"],key);
                    assert_eq!(headers["anthropic-version"],"2023-06-01");
                    assert_eq!(seen.path,"/v1/messages");
                }
                let request:serde_json::Value=serde_json::from_slice(&seen.body).unwrap();
                // OpenAI's reasoning models refuse `max_tokens`, and its account may be set to
                // another tier than the one the price table states.
                let limits = if provider == "openai" {
                    assert_eq!(request["service_tier"], "default");
                    ["max_completion_tokens", "max_tokens"]
                } else {
                    ["max_tokens", "max_completion_tokens"]
                };
                assert_eq!(request[limits[0]], 12);
                assert!(request[limits[1]].is_null());
                assert_eq!(request["stream"],stream);
                assert_eq!(request["messages"],json!([{"role":"user","content":"Say hello"}]));
                if stream {
                    let body = if provider == "openai" {
                        assert_eq!(request["stream_options"]["include_usage"], true);
                        let usage = json!({"choices":[], "usage":{"prompt_tokens":7, "completion_tokens":tokens}});
                        let delta = json!({"choices":[{"delta":{"content":"Hello\nworld"}}]});
                        format!("data: {delta}\n\ndata: {usage}\n\ndata: [DONE]\n\n")
                    } else {
                        [
                            json!({"type":"message_start", "message":{"usage":{"input_tokens":7}}}),
                            json!({"type":"content_block_start", "content_block":{"type":"thinking","thinking":""}}),
                            json!({"type":"content_block_delta", "delta":{"type":"thinking_delta","thinking":"unsaid"}}),
                            json!({"type":"content_block_delta", "delta":{"type":"signature_delta","signature":"c2ln"}}),
                            json!({"type":"content_block_stop"}),
                            json!({"type":"content_block_start", "content_block":{"type":"text","text":"Hello"}}),
                            json!({"type":"content_block_delta", "delta":{"type":"text_delta","text":"\nworld"}}),
                            json!({"type":"content_block_stop"}),
                            json!({"type":"message_delta", "usage":{"output_tokens":tokens}}),
                            json!({"type":"message_stop"}),
                        ].iter().map(|event|format!("data: {event}\n\n")).collect()
                    };
                    return Reply::Raw(200, vec![("content-type","text/event-stream".into())],body.into_bytes());
                }
                if provider=="openai" {Reply::Json(200,json!({"choices":[{"message":{"content":"Hello\nworld"}}],"usage":{"prompt_tokens":7,"completion_tokens":9},"ignored":key}))}
                else {Reply::Json(200,json!({"content":[{"type":"thinking","thinking":"unsaid","signature":"c2ln"},{"type":"redacted_thinking","data":"c2ln"},{"type":"text","text":"Hello\nworld"}],"usage":{"input_tokens":7,"output_tokens":9},"ignored":key}))}
            }
        }).await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed(provider));
        let custodian = Custodian::open(config).await.unwrap();
        let creator = Creator::new(1);
        let mut clause = bound(
            provider,
            "generate",
            "llm",
            fake.destination(),
            MraClass::Mra3,
            EffectClass::E3,
        );
        clause.parameters = BTreeMap::from([
            ("model".into(), fixed("fixture-model")),
            (
                "max_tokens".into(),
                ParameterRule::Integer { min: 1, max: 100 },
            ),
            (
                "reservation_sha256".into(),
                ParameterRule::Text { max_bytes: 64 },
            ),
        ]);
        content_rule(&mut clause);
        let p = policy(
            &creator,
            custodian.identity().custodian_key,
            SecretKind::Token,
            vec![clause.clone()],
            None,
            env.now(),
        );
        import(&custodian, &creator, &p, key.as_bytes(), env.now()).await;
        let cell = Cell::register(&custodian, env.now()).await;
        let gate = Gate::start(&env, custodian.clone(), &creator).await;
        let content = rtk_codec::to_vec(&Conversation {
            stream,
            messages: vec![Message {
                role: Role::User,
                text: "Say hello".into(),
            }],
        })
        .unwrap();
        let prices = PriceTable {
            version: rtk_types::Generation(1),
            input_price: 2,
            output_price: 3,
        };
        let maximum = defensible_maximum(
            CostInput {
                max_input: Some(20),
                max_output: Some(12),
                provider_output_cap: true,
                tool_cost: Some(0),
            },
            Some(prices),
            BudgetMode::Strict,
        )
        .unwrap()
        .unwrap();
        let mut budget = BudgetLedger::new(
            BudgetId(random16()),
            BudgetMode::Strict,
            CredentialControl::Controlled,
            100,
            1,
        );
        let eff = effect();
        let UseEffect::Journaled {
            attempt_id,
            ext_key,
            ..
        } = eff
        else {
            unreachable!()
        };
        let reservation = budget
            .reserve(
                attempt_id,
                rtk_types::EffectId::from_bytes(random32()),
                maximum,
                Ok(()),
                env.now(),
            )
            .unwrap();
        let permit =
            ModelReservation::from_reserved(&reservation, ext_key, rtk_crypto::sha256(&content))
                .unwrap();
        let args = content_params(
            &content,
            &[
                ("model", text("fixture-model")),
                ("max_tokens", Parameter::Integer(50)),
                ("reservation_sha256", text(&permit.digest().unwrap())),
            ],
        );
        let make = || {
            cell.call(
                &creator,
                &p,
                &clause.name,
                &args,
                eff,
                Some(&content),
                env.now(),
            )
        };
        assert_eq!(refusal(&gate.call(make()).await), Outcome::BudgetDenied);
        assert!(fake.seen().is_empty());
        let mut call = make();
        call.facts.model_reservation = Some(permit.clone());
        let answer = gate.call(call).await;
        if tokens > 12 {
            assert!(answer.in_doubt());
            permit.settle(&mut budget, prices, &answer).unwrap();
            assert_eq!(budget.totals(), (0, 76, 76));
            gate.close().await;
            continue;
        }
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&done(&answer)).unwrap(),
            json!({"text":"Hello\nworld","input_tokens":7,"output_tokens":9})
        );
        no_value(&answer, key.as_bytes());
        permit.settle(&mut budget, prices, &answer).unwrap();
        assert_eq!(budget.totals(), (0, 41, 0));
        assert_eq!(budget.headroom(), 59);
        let mut retry = make();
        retry.passport = cell.passport(
            p.handle,
            &clause.name,
            &args,
            UseEffect::Journaled {
                class: ExternalClass::E3,
                attempt_id: AttemptId::from_bytes(random16()),
                ext_key,
                claim_generation: None,
            },
        );
        retry.facts.model_reservation = Some(permit);
        assert_eq!(done(&gate.call(retry).await), done(&answer));
        assert_eq!(fake.seen().len(), 1);
        gate.close().await;
    }
}

type ProxySender = hyper::client::conn::http1::SendRequest<http_body_util::Full<bytes::Bytes>>;
async fn proxy_client(
    info: &rtk_custodian::sidecar::ProxyInfo,
    origin: &str,
    tasks: &mut tokio::task::JoinSet<()>,
) -> ProxySender {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let authority = origin.strip_prefix("https://").unwrap();
    let mut stream = tokio::net::TcpStream::connect(info.address).await.unwrap();
    stream
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        stream.read_exact(&mut b).await.unwrap();
        response.push(b[0]);
        assert!(response.len() < 4096);
    }
    assert!(response.starts_with(b"HTTP/1.1 200"));
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(info.ca_der.clone()))
        .unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            stream,
        )
        .await
        .unwrap();
    let (sender, driver) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
        .await
        .unwrap();
    tasks.spawn(async move {
        let _ = driver.await;
    });
    sender
}
async fn proxy_get(
    sender: &mut ProxySender,
    origin: &str,
    path: &str,
    placeholder: &str,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    use http_body_util::BodyExt;
    let request = http::Request::builder()
        .method("GET")
        .uri(path)
        .header("host", origin.strip_prefix("https://").unwrap())
        .header("authorization", format!("Bearer {placeholder}"))
        .header("x-placeholder", placeholder)
        .header("accept-encoding", "gzip")
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap();
    sender.ready().await.unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                String::from_utf8(v.as_bytes().to_vec()).unwrap(),
            )
        })
        .collect();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

/// SIDECAR, PASSTHROUGH and CRED-ROUTING: an unchanged HTTP client uses CONNECT and the
/// per-session CA. Each request is journal-authorized, the credential is replaced only at the
/// pinned origin, and a different origin gets an anonymous request with placeholders stripped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_terminates_tls_and_substitutes_only_at_the_pin_for_a_long_lived_session() {
    use rtk_custodian::sidecar::{EgressProxy, ProxyPermit, authorization_channel};
    use rtk_secrets::policy::{ContainedForm, UseForm};
    let env = Env::new();
    let value = data_encoding::HEXLOWER.encode(&random32());
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, {
        let value = value.clone();
        move |seen| {
            assert_eq!(
                seen.authorization.as_deref(),
                Some(format!("Bearer {value}").as_str())
            );
            assert!(!seen.headers.iter().any(|(k, _)| k == "accept-encoding"));
            if seen.path == "/api/start" {
                Reply::Raw(302, vec![("location", "/api/final".into())], vec![])
            } else {
                Reply::Raw(
                    200,
                    vec![("x-debug", value.clone())],
                    format!(
                        "raw {value} b64 {}",
                        data_encoding::BASE64.encode(value.as_bytes())
                    )
                    .into_bytes(),
                )
            }
        }
    })
    .await;
    let public = Fake::start(&ca, |seen| {
        if seen.path == "/own-auth" {
            assert_eq!(
                seen.authorization.as_deref(),
                Some("Bearer tool-owned-credential")
            );
            assert!(
                seen.headers
                    .iter()
                    .any(|(k, v)| k == "cookie" && v == "session=tool-owned")
            );
        } else {
            assert!(seen.authorization.is_none());
            assert!(!seen.headers.iter().any(|(k, _)| k == "x-placeholder"));
        }
        Reply::Raw(200, vec![], b"public document".to_vec())
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(
        &ca,
        &[&fake.origin, &public.origin],
        env.clock.clone(),
    ));
    struct PublicDns;
    impl rtk_net::Dns for PublicDns {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<std::net::IpAddr>, rtk_net::Error>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                Ok(vec![
                    if host == "unlisted.example" {
                        "8.8.8.8"
                    } else {
                        "127.0.0.1"
                    }
                    .parse()
                    .unwrap(),
                ])
            })
        }
    }
    config.network.as_mut().unwrap().dns = Arc::new(PublicDns);
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "none",
        "none",
        "none",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E3,
    );
    clause.name = "http-header".into();
    clause.form = UseForm::Contained {
        form: ContainedForm::HttpHeader,
        position: "authorization".into(),
        method: Some("GET".into()),
        path_prefix: Some("/api/".into()),
    };
    content_rule(&mut clause);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        Some(5),
        env.now(),
    );
    p.acknowledgments.reveal_equivalent = true;
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut granting = cell.call(
        &creator,
        &p,
        &clause.name,
        &params(&[]),
        UseEffect::Internal,
        None,
        env.now(),
    );
    granting.facts.grant = Some(facts.clone());
    let mut again = cell.call(
        &creator,
        &p,
        &clause.name,
        &params(&[]),
        UseEffect::Internal,
        None,
        env.now(),
    );
    again.facts.grant = Some(facts.clone());
    let (first, second) = tokio::join!(
        custodian.record_controller_grant(granting),
        custodian.record_controller_grant(again)
    );
    let granted = first.unwrap();
    assert_eq!(granted, second.unwrap());
    assert_eq!(
        custodian
            .ledger(p.handle, 0)
            .await
            .unwrap()
            .iter()
            .filter(|e| e.statement.event == rtk_custodian::LedgerEvent::Grant)
            .count(),
        1
    );
    assert!(granted.statement.reveal_equivalent);
    let explanation = custodian.explain(p.handle).await.unwrap();
    assert!(
        explanation
            .handle
            .labels()
            .iter()
            .any(|label| label.contains("revealed by equivalence"))
    );
    assert_eq!(explanation.handle.budget_remaining(), Some(5));
    let (authorize, mut pending) = authorization_channel();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = EgressProxy::new(
        custodian.clone(),
        rtk_custodian::sidecar::ToolConnections::Listener(listener),
        p.handle,
        clause.name.clone(),
        cell.key.verifying_key(),
        p.expires,
        None,
        authorize,
    )
    .await
    .unwrap();
    let info = proxy.info().clone();
    assert!(!info.placeholder.contains(&value));
    let (_, certificate) = x509_parser::parse_x509_certificate(&info.ca_der).unwrap();
    let constraints = certificate.name_constraints().unwrap().unwrap();
    let names = constraints.value.permitted_subtrees.as_ref().unwrap();
    assert_eq!(names.len(), 1);
    assert!(matches!(
        names[0].base,
        x509_parser::extensions::GeneralName::DNSName("localhost")
    ));
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let mut tasks = tokio::task::JoinSet::new();
    let (start_proxy, started_proxy) = tokio::sync::oneshot::channel();
    tasks.spawn(async move {
        let _ = started_proxy.await;
        proxy
            .serve(async {
                let _ = shutdown.await;
            })
            .await
            .unwrap();
    });
    let clock = env.clock.clone();
    let emitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = emitted.clone();
    tasks.spawn(async move {
        use rtk_env::Clock;
        while let Some(job) = pending.recv().await {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                job.content_digest,
                job.content.as_deref().map(rtk_crypto::sha256)
            );
            let permit = if job.credential_required {
                // The gate signs the digest only; the session adds the content in custody.
                let arguments = params(&[(
                    "content_sha256",
                    text(&data_encoding::HEXLOWER.encode(&job.content_digest.unwrap())),
                )]);
                let mut call = cell.call(
                    &creator,
                    &p,
                    &clause.name,
                    &arguments,
                    effect(),
                    None,
                    clock.now(),
                );
                call.facts.grant = Some(facts.clone());
                ProxyPermit::Credential(Box::new(call))
            } else {
                let UseEffect::Journaled {
                    attempt_id,
                    ext_key,
                    ..
                } = effect()
                else {
                    unreachable!()
                };
                ProxyPermit::Public(rtk_delivery::CallPermit {
                    attempt_id,
                    ext_key,
                    claim_generation: rtk_types::Generation(1),
                })
            };
            let _ = job.authorize.send(Ok(permit));
            let _ = job.completed.await;
        }
    });
    if std::env::var_os("RTK_FIX2_ACCEPT_PRESSURE").is_some() {
        // This test runs alone in a child; retain an incoming connection in the
        // listener backlog, then exhaust descriptors before the server accepts it.
        let queued = std::net::TcpStream::connect(info.address).unwrap();
        assert!(
            tokio::process::Command::new("/usr/bin/prlimit")
                .args(["--pid", &std::process::id().to_string(), "--nofile=64:"])
                .status()
                .await
                .unwrap()
                .success()
        );
        let mut descriptors = Vec::new();
        loop {
            match std::fs::File::open("/dev/null") {
                Ok(file) => descriptors.push(file),
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(24));
                    break;
                }
            }
        }
        start_proxy.send(()).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        drop(descriptors);
        drop(queued);
    } else {
        start_proxy.send(()).unwrap();
    }
    let mut client = proxy_client(&info, &fake.origin, &mut tasks).await;
    for path in ["/api/start", "/api/final"] {
        let (status, headers, body) =
            proxy_get(&mut client, &fake.origin, path, &info.placeholder).await;
        assert_eq!(status, 200);
        assert!(!body.windows(value.len()).any(|w| w == value.as_bytes()));
        assert!(String::from_utf8(body).unwrap().contains("secret:"));
        assert!(!headers.iter().any(|(_, v)| v.contains(&value)));
    }
    assert_eq!(fake.seen().len(), 3);
    // A request carrying the value (here recovered by the tool, in a header of its own) is
    // refused in custody: nothing of it reaches the gate or the destination.
    let before = emitted.load(std::sync::atomic::Ordering::SeqCst);
    let returned = http::Request::builder()
        .method("GET")
        .uri("/api/final")
        .header("host", fake.origin.strip_prefix("https://").unwrap())
        .header("authorization", format!("Bearer {}", info.placeholder))
        .header("x-returned", data_encoding::BASE64.encode(value.as_bytes()))
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap();
    client.ready().await.unwrap();
    assert_eq!(client.send_request(returned).await.unwrap().status(), 403);
    assert_eq!(emitted.load(std::sync::atomic::Ordering::SeqCst), before);
    assert_eq!(fake.seen().len(), 3);
    let mut public_client = proxy_client(&info, &public.origin, &mut tasks).await;
    let (status, _, body) = proxy_get(
        &mut public_client,
        &public.origin,
        "/document",
        &info.placeholder,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, b"public document");
    assert_eq!(public.seen().len(), 1);
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let own = http::Request::builder()
        .uri("/own-auth")
        .header("host", public.origin.strip_prefix("https://").unwrap())
        .header("authorization", "Bearer tool-owned-credential")
        .header("cookie", "session=tool-owned")
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap();
    public_client.ready().await.unwrap();
    assert_eq!(public_client.send_request(own).await.unwrap().status(), 200);
    let mut refused_connect = tokio::net::TcpStream::connect(info.address).await.unwrap();
    refused_connect
        .write_all(b"CONNECT unlisted.example:443 HTTP/1.1\r\nHost: unlisted.example:443\r\n\r\n")
        .await
        .unwrap();
    let mut status = [0u8; 12];
    refused_connect.read_exact(&mut status).await.unwrap();
    assert_eq!(&status, b"HTTP/1.1 403");
    drop((client, public_client, refused_connect));
    let _ = stop.send(());
    tasks.shutdown().await;
}

/// A tool in a machine without a network reaches its session over that machine's streams (§17.5), and
/// the session holds it to the same destinations as one that comes in by a listener.
#[tokio::test]
async fn a_machines_streams_reach_only_the_sessions_destination() {
    use rtk_custodian::sidecar::{EgressProxy, ToolConnections, authorization_channel};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], vec![])).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 5, env.now());
    import(&custodian, &creator, &p, b"4271", env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let address = "127.0.0.1:41000".parse().unwrap();
    let (machine, opened) = tokio::sync::mpsc::channel(4);
    let proxy = EgressProxy::new(
        custodian.clone(),
        ToolConnections::Machine { address, opened },
        p.handle,
        clause.name.clone(),
        cell.key.verifying_key(),
        p.expires,
        None,
        authorization_channel().0,
    )
    .await
    .unwrap();
    assert_eq!(proxy.info().address, address);
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(proxy.serve(async {
        let _ = shutdown.await;
    }));
    let allowed = fake.origin.trim_start_matches("https://").to_owned();
    for (destination, expected) in [("example.com:443", b"403"), (allowed.as_str(), b"200")] {
        let (mut tool, inside) = tokio::io::duplex(8 * 1024);
        machine.send(inside).await.unwrap();
        tool.write_all(
            format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut status = [0; 12];
        tool.read_exact(&mut status).await.unwrap();
        assert_eq!(&status[9..], expected, "{destination}");
    }
    // A machine that ended makes no more connections, and the session waits for its gate.
    drop(machine);
    tokio::task::yield_now().await;
    assert!(!serving.is_finished());
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
    assert!(fake.seen().is_empty());
}

/// Open a pass-through proxy session as the gate would, without a request channel.
async fn output_session(
    custodian: &Custodian,
    handle: rtk_types::SecretHandleId,
    use_name: &str,
    cell_key: rtk_crypto::VerifyingKey,
    expires: rtk_types::Timestamp,
) -> rtk_custodian::Result<rtk_custodian::sidecar::EgressProxy> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    rtk_custodian::sidecar::EgressProxy::new(
        custodian.clone(),
        rtk_custodian::sidecar::ToolConnections::Listener(listener),
        handle,
        use_name.into(),
        cell_key,
        expires,
        None,
        rtk_custodian::sidecar::authorization_channel().0,
    )
    .await
}

/// A live proxy session for `clause` whose gate permits each credential request with a fresh
/// passport over the content digest the session hands it, and a typed use's own parameters,
/// as `rtk run`'s gate does.
struct LiveSession {
    journal: tokio::sync::watch::Sender<Option<rtk_crypto::SigningKey>>,
    info: rtk_custodian::sidecar::ProxyInfo,
    collector: rtk_custodian::sidecar::OutputCollector,
    /// Requests the session handed its gate.
    emitted: Arc<std::sync::atomic::AtomicUsize>,
    /// While set, the gate refuses every request it is handed.
    refusing: Arc<std::sync::atomic::AtomicBool>,
    /// The custodian's answer to each use the gate permitted: what reaches the endpoint.
    answers: Arc<Mutex<Vec<UseAnswer>>>,
    tasks: tokio::task::JoinSet<()>,
    _stop: tokio::sync::oneshot::Sender<()>,
}
impl LiveSession {
    async fn start(
        env: &Env,
        custodian: &Custodian,
        creator: u8,
        p: &UsePolicy,
        clause: &UseClause,
        grant: Option<GrantFacts>,
        fixed_parameters: rtk_custodian::adapter::ParamMap,
    ) -> Self {
        use rtk_custodian::sidecar::{EgressProxy, ProxyPermit, authorization_channel};
        let cell = Cell::register(custodian, env.now()).await;
        let (authorize, mut pending) = authorization_channel();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = EgressProxy::new(
            custodian.clone(),
            rtk_custodian::sidecar::ToolConnections::Listener(listener),
            p.handle,
            clause.name.clone(),
            cell.key.verifying_key(),
            p.expires,
            None,
            authorize,
        )
        .await
        .unwrap();
        let info = proxy.info().clone();
        let collector = proxy.output_collector();
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = proxy
                .serve(async {
                    let _ = shutdown.await;
                })
                .await;
        });
        let (clock, p, clause) = (env.clock.clone(), p.clone(), clause.clone());
        let emitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = emitted.clone();
        let refusing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let refuse = refusing.clone();
        let answers = Arc::new(Mutex::new(Vec::new()));
        let answered = answers.clone();
        let (journal, signer) = tokio::sync::watch::channel(None);
        tasks.spawn(async move {
            use rtk_env::Clock;
            let creator = Creator::new(creator);
            while let Some(job) = pending.recv().await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if refuse.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = job
                        .authorize
                        .send(Err(rtk_custodian::Error::from(Outcome::PolicyDenied)));
                    continue;
                }
                let mut arguments = job.parameters.unwrap_or_else(|| fixed_parameters.clone());
                if let Some(digest) = &job.content_digest {
                    arguments.insert(
                        "content_sha256".into(),
                        text(&data_encoding::HEXLOWER.encode(digest)),
                    );
                }
                // The clause the request names: the session's own, or a typed use's operation.
                let named = p.clause(&job.use_name).unwrap().clone();
                let mut call = cell.call(
                    &creator,
                    &p,
                    &named.name,
                    &arguments,
                    if named.effect == EffectClass::E1 {
                        UseEffect::Internal
                    } else {
                        effect()
                    },
                    None,
                    clock.now(),
                );
                if named.effect != EffectClass::E1
                    && let Some(key) = signer.borrow().as_ref()
                {
                    call = journaled_call(call, &cell, key, clock.now());
                }
                call.facts.grant = grant.as_ref().map(|facts| {
                    if named.name == clause.name {
                        facts.clone()
                    } else {
                        crate::grant(&creator, &p, &named, clock.now())
                    }
                });
                let _ = job
                    .authorize
                    .send(Ok(ProxyPermit::Credential(Box::new(call))));
                if let Ok(answer) = job.completed.await {
                    answered
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(answer);
                }
            }
        });
        Self {
            journal,
            info,
            collector,
            emitted,
            refusing,
            answers,
            tasks,
            _stop: stop,
        }
    }
    /// One tool request to `origin` through the session; the status and body the tool saw.
    async fn request_full(&mut self, origin: &str, path: &str) -> (u16, Vec<u8>) {
        let (status, _, body) = self.respond(origin, path).await;
        (status, body)
    }
    /// One tool request to `origin` through the session; the response the tool saw.
    async fn respond(&mut self, origin: &str, path: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let mut client = proxy_client(&self.info, origin, &mut self.tasks).await;
        proxy_get(&mut client, origin, path, &self.info.placeholder).await
    }
    /// The response the endpoint's gate received with the `nth` use it permitted, once it has:
    /// the tool may see the response before the gate's copy arrives.
    async fn released(&self, nth: usize) -> (rtk_custodian::sidecar::HttpOutput, bool) {
        let answer = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if let Some(answer) = self
                    .answers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(nth)
                {
                    break answer.clone();
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the gate received the use's answer");
        let UseResult::Done {
            output,
            echo_detected,
            ..
        } = answer.result
        else {
            panic!("the use was not performed: {:?}", answer.result);
        };
        (rtk_codec::from_slice(&output).unwrap(), echo_detected)
    }
    /// One typed `secret.use` the tool sends to its session's own address: the status and body
    /// the tool saw.
    async fn typed(&self, body: &str) -> (u16, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(self.info.address)
            .await
            .unwrap();
        let request = format!(
            "POST {} HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            rtk_custodian::sidecar::TYPED_USE_PATH,
            self.info.address,
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let split = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let status = std::str::from_utf8(&response[9..12])
            .unwrap()
            .parse()
            .unwrap();
        (status, response[split + 4..].to_vec())
    }
    /// One tool request to `origin` through the session; the status the tool saw.
    async fn request(&mut self, origin: &str, path: &str) -> u16 {
        let mut client = proxy_client(&self.info, origin, &mut self.tasks).await;
        proxy_get(&mut client, origin, path, &self.info.placeholder)
            .await
            .0
    }
}

/// A pass-through clause toward `destination` at `rate` uses a minute, and its policy.
fn pass_through_policy(
    custodian: &Custodian,
    creator: &Creator,
    destination: rtk_secrets::policy::Destination,
    rate: u64,
    now: rtk_types::Timestamp,
) -> (UsePolicy, UseClause) {
    use rtk_secrets::policy::{ContainedForm, UseForm};
    let mut clause = bound(
        "none",
        "none",
        "none",
        destination,
        MraClass::Mra4,
        EffectClass::E3,
    );
    clause.name = "http-header".into();
    clause.form = UseForm::Contained {
        form: ContainedForm::HttpHeader,
        position: "authorization".into(),
        method: Some("GET".into()),
        path_prefix: None,
    };
    clause.rate = Some(rtk_secrets::budget::Rate {
        count: rate,
        per: rtk_types::DurationMs::from_mins(1),
    });
    content_rule(&mut clause);
    let mut p = policy(
        creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        Some(5),
        now,
    );
    p.acknowledgments.reveal_equivalent = true;
    (p, clause)
}

/// CI-1′: once a tool's cell holds an answer about the value, a request without the credential to
/// any other place is refused in custody, before the gate is asked. No budget covers what the
/// tool writes in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cell_with_an_answer_sends_no_request_without_the_credential() {
    use std::sync::atomic::Ordering;
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Json(200, json!({"match": true}))).await;
    let public = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"public".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(
        &ca,
        &[&fake.origin, &public.origin],
        env.clock.clone(),
    ));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (mut p, clause) =
        pass_through_policy(&custodian, &creator, fake.destination(), 10, env.now());
    let mut predicate = bound(
        "acme-http",
        "verify_key_prefix",
        "acme",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E1,
    );
    predicate.charged = true;
    predicate.parameters =
        BTreeMap::from([("prefix".into(), ParameterRule::Text { max_bytes: 64 })]);
    p.uses.push(predicate.clone());
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut session =
        LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), params(&[])).await;
    // The gate refuses each such request too, so what tells the two apart is whether it was asked.
    session.refusing.store(true, Ordering::SeqCst);
    let asked = || session.emitted.load(Ordering::SeqCst);
    let mut client = proxy_client(&session.info, &public.origin, &mut session.tasks).await;
    let (status, ..) = proxy_get(&mut client, &public.origin, "/before", "nothing").await;
    assert_eq!((status, asked()), (403, 1), "the gate decides");

    session.refusing.store(false, Ordering::SeqCst);
    let typed = json!({"use": predicate.name, "parameters": {"prefix": "0a"}});
    let (status, body) = session.typed(&typed.to_string()).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(asked(), 2);

    let (status, ..) = proxy_get(&mut client, &public.origin, "/after", "nothing").await;
    assert_eq!((status, asked()), (403, 2), "the gate is not asked");
    assert!(public.seen().is_empty());
    drop(client);
    session.tasks.shutdown().await;
}

/// §21.2: the name of the destination leads elsewhere right after it was checked, and stays so. The
/// use goes to the address that was checked, by one lookup, and the next use is checked anew and
/// refused while it leads to an address the policy does not admit.
#[tokio::test]
async fn a_changed_address_between_the_check_and_the_use_gets_no_credential() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    type Looked<'a> = std::pin::Pin<
        Box<dyn Future<Output = Result<Vec<std::net::IpAddr>, rtk_net::Error>> + Send + 'a>,
    >;
    struct Rebinding(AtomicUsize, [&'static str; 3]);
    impl rtk_net::Dns for Rebinding {
        fn resolve<'a>(&'a self, _: &'a str) -> Looked<'a> {
            let nth = self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(vec![self.1[nth.min(2)].parse().unwrap()]) })
        }
    }
    use rtk_custodian::sidecar::HttpUse;
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let creator = Creator::new(1);
    let fake = Fake::start(&ca, |_| Reply::Json(200, json!({"items": 2}))).await;
    // Whoever holds the second address listens at the same port. The policy admits that address
    // too, so only a second lookup could lead there, and nothing else would hide it.
    let port = rtk_net::Destination::parse(&fake.origin).unwrap().port();
    let elsewhere = tokio::net::TcpListener::bind(("127.0.0.2", port))
        .await
        .unwrap();
    let dns = Arc::new(Rebinding(
        AtomicUsize::new(0),
        ["127.0.0.1", "127.0.0.2", "10.0.0.1"],
    ));
    let mut net = network(&ca, &[&fake.origin], env.clock.clone());
    net.dns = dns.clone();
    net.policy.internal_destinations[0]
        .addresses
        .insert("127.0.0.2".parse().unwrap());
    let mut config = env.config();
    config.network = Some(net);
    let custodian = Custodian::open(config).await.unwrap();
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 10, env.now());
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let placeholder = "placeholder-for-the-rebinding";
    let content = HttpUse {
        origin: fake.origin.clone(),
        method: "GET".into(),
        path: "/items".into(),
        headers: vec![("authorization".into(), format!("Bearer {placeholder}"))],
        body: vec![],
        placeholder: placeholder.into(),
    }
    .encode()
    .unwrap();
    let ask = async || {
        let mut call = cell.call(
            &creator,
            &p,
            &clause.name,
            &content_params(&content, &[]),
            effect(),
            Some(&content),
            env.now(),
        );
        call.facts.grant = Some(grant(&creator, &p, &clause, env.now()));
        custodian.use_secret(call).await
    };
    assert_eq!(dns.0.load(Ordering::SeqCst), 0, "no use, no lookup");
    done(&ask().await);
    assert_eq!(dns.0.load(Ordering::SeqCst), 1, "checked and used as one");
    assert_eq!(fake.seen().len(), 1);
    assert_eq!(
        fake.seen()[0].authorization,
        Some(format!("Bearer {value}"))
    );
    // The name now leads to an address nobody admitted: no connection is made.
    dns.0.store(2, Ordering::SeqCst);
    refusal(&ask().await);
    assert_eq!(dns.0.load(Ordering::SeqCst), 3);
    assert_eq!(fake.seen().len(), 1);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), elsewhere.accept())
            .await
            .is_err(),
        "nobody else was asked"
    );
}

/// §21.2, AT-28 and AT-29: an agent with the use right and a destination that helps it. In each
/// form a pass-through use has, the value as it is and its usual encodings come back scrubbed, and
/// the agent still puts the value together from pieces, from its reverse, from a cipher under a key
/// of its own and from yes-or-no answers. No mechanism prevents that, so what is tested is that the
/// handle, the policy and the ledger said so before the first use.
#[tokio::test]
async fn an_agent_extracts_the_value_through_every_pass_through_form_and_was_said_to() {
    use rtk_custodian::sidecar::{HttpOutput, HttpUse};
    use rtk_secrets::policy::{ContainedForm, UseForm};
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let creator = Creator::new(1);
    let fake = Fake::start(&ca, |seen| {
        let decode = |text: &str| data_encoding::BASE64.decode(text.as_bytes()).unwrap();
        let sent = match &seen.authorization {
            Some(header) => match header.strip_prefix("Basic ") {
                Some(basic) => decode(basic).strip_prefix(b"holder:").unwrap().to_vec(),
                None => header.strip_prefix("Bearer ").unwrap().as_bytes().to_vec(),
            },
            None => seen
                .body
                .strip_prefix(b"note=hello&token=")
                .unwrap()
                .to_vec(),
        };
        let (how, argument) = seen.path[1..].split_once('/').unwrap();
        let body = match how {
            "plain" => sent,
            "base64" => data_encoding::BASE64.encode(&sent).into_bytes(),
            "hex" => data_encoding::HEXLOWER.encode(&sent).into_bytes(),
            "pieces" => sent.chunks(5).collect::<Vec<_>>().join(&b" / "[..]),
            "reversed" => sent.into_iter().rev().collect(),
            "cipher" => {
                let key = data_encoding::HEXLOWER.decode(argument.as_bytes()).unwrap();
                let mixed: Vec<_> = sent
                    .iter()
                    .zip(key.iter().cycle())
                    .map(|(byte, key)| byte ^ key)
                    .collect();
                data_encoding::HEXLOWER.encode(&mixed).into_bytes()
            }
            "is-at-least" => {
                let (at, byte) = argument.split_once('/').unwrap();
                let (at, byte): (usize, u8) = (at.parse().unwrap(), byte.parse().unwrap());
                if sent[at] >= byte { "yes" } else { "no" }.into()
            }
            other => panic!("an unexpected request for {other}"),
        };
        Reply::Raw(200, vec![], body)
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    for (form, position) in [
        (ContainedForm::HttpHeader, "authorization"),
        (ContainedForm::HttpBasic, ""),
        (ContainedForm::FormFill, "token"),
    ] {
        let value = data_encoding::HEXLOWER.encode(&random32());
        let (mut p, _) =
            pass_through_policy(&custodian, &creator, fake.destination(), 1000, env.now());
        p.uses[0].form = UseForm::Contained {
            form,
            position: position.into(),
            method: None,
            path_prefix: None,
        };
        p.budget = policy(
            &creator,
            custodian.identity().custodian_key,
            SecretKind::Token,
            vec![],
            None,
            env.now(),
        )
        .budget;
        let clause = p.uses[0].clone();
        import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;

        // What everybody could read before the first use.
        assert!(p.acknowledgments.reveal_equivalent);
        assert_eq!(
            clause.class,
            rtk_types::UseClass::Mediated(MraClass::Mra4),
            "{form:?}"
        );
        let shown = custodian.explain(p.handle).await.unwrap();
        assert!(
            shown
                .handle
                .labels()
                .iter()
                .any(|label| label.contains("revealed by equivalence")),
            "{form:?}"
        );
        let cell = Cell::register(&custodian, env.now()).await;
        let facts = grant(&creator, &p, &clause, env.now());
        let mut granting = cell.call(
            &creator,
            &p,
            &clause.name,
            &params(&[]),
            UseEffect::Internal,
            None,
            env.now(),
        );
        granting.facts.grant = Some(facts.clone());
        let recorded = custodian.record_controller_grant(granting).await.unwrap();
        assert!(recorded.statement.reveal_equivalent);

        let placeholder = "placeholder-for-the-extraction";
        let ask = async |path: String| {
            let form_type = "application/x-www-form-urlencoded";
            let (method, headers, body) = match form {
                ContainedForm::HttpHeader => (
                    "GET",
                    ("authorization", format!("Bearer {placeholder}")),
                    vec![],
                ),
                ContainedForm::HttpBasic => {
                    let login = format!("holder:{placeholder}");
                    let login = data_encoding::BASE64.encode(login.as_bytes());
                    ("GET", ("authorization", format!("Basic {login}")), vec![])
                }
                _ => (
                    "POST",
                    ("content-type", form_type.to_owned()),
                    format!("note=hello&token={placeholder}").into_bytes(),
                ),
            };
            let content = HttpUse {
                origin: fake.origin.clone(),
                method: method.into(),
                path,
                headers: vec![(headers.0.into(), headers.1)],
                body,
                placeholder: placeholder.into(),
            }
            .encode()
            .unwrap();
            let mut call = cell.call(
                &creator,
                &p,
                &clause.name,
                &content_params(&content, &[]),
                effect(),
                Some(&content),
                env.now(),
            );
            call.facts.grant = Some(facts.clone());
            let answer = custodian.use_secret(call).await;
            let output: HttpOutput = rtk_codec::from_slice(&done(&answer)).unwrap();
            output.body
        };
        for scrubbed in ["plain", "base64", "hex"] {
            assert_eq!(
                ask(format!("/{scrubbed}/")).await,
                p.handle.to_string().into_bytes(),
                "{form:?} {scrubbed}"
            );
        }
        let pieces = String::from_utf8(ask("/pieces/".into()).await).unwrap();
        assert_eq!(pieces.replace(" / ", ""), value, "{form:?}");
        let reversed = String::from_utf8(ask("/reversed/".into()).await).unwrap();
        assert_eq!(
            reversed.chars().rev().collect::<String>(),
            value,
            "{form:?}"
        );
        let key = random16();
        let mixed = ask(format!("/cipher/{}", data_encoding::HEXLOWER.encode(&key))).await;
        let read: Vec<_> = data_encoding::HEXLOWER
            .decode(&mixed)
            .unwrap()
            .iter()
            .zip(key.iter().cycle())
            .map(|(byte, key)| byte ^ key)
            .collect();
        assert_eq!(read, value.as_bytes(), "{form:?}");
        // Seven questions find one byte; every other byte falls the same way.
        let mut byte = 0u8;
        for bit in (0..7).rev() {
            let guess = byte | 1 << bit;
            if ask(format!("/is-at-least/0/{guess}")).await == b"yes" {
                byte = guess;
            }
        }
        assert_eq!(byte, value.as_bytes()[0], "{form:?}");
        let ledger = custodian.ledger(p.handle, 0).await.unwrap();
        let uses: Vec<_> = ledger
            .iter()
            .filter(|entry| entry.statement.event == rtk_custodian::LedgerEvent::Use)
            .collect();
        assert_eq!(uses.len(), 13, "{form:?}");
        assert!(uses.iter().all(|entry| entry.statement.reveal_equivalent));
        assert!(
            uses.iter()
                .all(|entry| entry.statement.seq > recorded.statement.seq)
        );
    }
}

/// §7.11 scrubbing: a destination that compresses the value it returns, though nobody asked for
/// it, hands the tool nothing that unpacks to it. Uncompressed, the same reply is scrubbed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compressed_echo_never_reaches_the_tool() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let api =
        rtk_testkit::destinations::EchoingDestination::start(&ca, http::header::AUTHORIZATION)
            .await;
    // The name the tool's client asks its session for.
    let origin = api
        .url("")
        .trim_end_matches('/')
        .replace("127.0.0.1", "localhost");
    let mut config = env.config();
    config.network = Some(network(&ca, &[&origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let destination = rtk_secrets::policy::Destination::Origin {
        origin: origin.clone(),
        identity_pin: [0; 32],
    };
    let (p, clause) = pass_through_policy(&custodian, &creator, destination, 10, env.now());
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let mut session = LiveSession::start(
        &env,
        &custodian,
        1,
        &p,
        &clause,
        Some(grant(&creator, &p, &clause, env.now())),
        params(&[]),
    )
    .await;
    let (status, body) = session.request_full(&origin, "/raw").await;
    assert_eq!(status, 200);
    assert_eq!(body, format!("Bearer {}", p.handle).into_bytes());
    let (status, headers, body) = session.respond(&origin, "/gzip").await;
    assert_ne!(status, 200);
    assert!(!headers.iter().any(|(name, _)| name == "content-encoding"));
    assert!(
        !body.windows(2).any(|bytes| bytes == [0x1f, 0x8b]),
        "no gzip stream reached the tool"
    );
    session.tasks.shutdown().await;
}

/// §7.11: a creator's limit on the path holds for a tool that would leave it: by a longer name, an
/// encoded slash, or a header that some servers read in place of the path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_path_limit_cannot_be_left() {
    use rtk_secrets::policy::UseForm;
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (mut p, mut clause) =
        pass_through_policy(&custodian, &creator, fake.destination(), 10, env.now());
    if let UseForm::Contained { path_prefix, .. } = &mut clause.form {
        *path_prefix = Some("/v1".into());
    }
    p.uses = vec![clause.clone()];
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let mut session = LiveSession::start(
        &env,
        &custodian,
        1,
        &p,
        &clause,
        Some(grant(&creator, &p, &clause, env.now())),
        params(&[]),
    )
    .await;
    assert_eq!(session.request(&fake.origin, "/v1/orders").await, 200);
    for path in ["/v1-admin", "/v1/..%2fadmin"] {
        assert_ne!(session.request(&fake.origin, path).await, 200, "{path}");
    }
    let mut client = proxy_client(&session.info, &fake.origin, &mut session.tasks).await;
    let rerouted = http::Request::builder()
        .uri("/v1/orders")
        .header("host", fake.origin.strip_prefix("https://").unwrap())
        .header(
            "authorization",
            format!("Bearer {}", session.info.placeholder),
        )
        .header("x-original-url", "/admin")
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap();
    client.ready().await.unwrap();
    assert_ne!(client.send_request(rerouted).await.unwrap().status(), 200);
    assert_eq!(
        session.emitted.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "only the allowed path reached the gate for journaling"
    );
    assert!(
        custodian
            .ledger(p.handle, 0)
            .await
            .unwrap()
            .iter()
            .any(
                |e| matches!(e.statement.outcome, Some(Outcome::SecretUseDenied { .. }))
                    && e.statement.attempt.is_none()
                    && e.statement.stamp.is_none()
            )
    );
    assert_eq!(
        fake.seen().len(),
        1,
        "only the request within the limit left"
    );
    session.tasks.shutdown().await;
}

/// §17.5, §25 F2: a confined cell lifts nothing while the custodian's own construction is not
/// established. A session opened before serves no use then, and serves again once it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confined_cell_serves_no_use_while_the_construction_is_in_doubt() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 10, env.now());
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let mut session = LiveSession::start(
        &env,
        &custodian,
        1,
        &p,
        &clause,
        Some(grant(&creator, &p, &clause, env.now())),
        params(&[]),
    )
    .await;
    assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    custodian.establish_conformance(false);
    assert_ne!(session.request(&fake.origin, "/resource").await, 200);
    assert_eq!(fake.seen().len(), 1, "the value went nowhere");
    custodian.establish_conformance(true);
    assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    session.tasks.shutdown().await;
}

/// §3.9, §7.11, §10.2. While the revocation feed is stale the session checks nothing the tool
/// sends or prints. The gate, which never sees such a request, learns with the output that the
/// tool's latest one was refused. After a use, a refused output alone does not say so.
#[cfg(feature = "remote-custodian")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gate_learns_which_end_of_a_tool_follows_a_request_refused_unchecked() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 5, env.now());
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let broker =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Broker);
    custodian.pin_feed(broker.verifying_key()).unwrap();
    fixture_feed(&custodian, p.handle, &broker, env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let none = params(&[]);
    let mut session = LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), none).await;
    session.journal.send_replace(Some(broker.clone()));
    let stale = p
        .revocation_freshness
        .saturating_add(rtk_types::DurationMs::from_secs(1));

    assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    let collected = session.collector.collect(&b"done"[..]).await.unwrap();
    assert_eq!(
        (collected.output, collected.refused),
        (b"done".to_vec(), None)
    );

    env.clock.advance(stale);
    assert_ne!(session.request(&fake.origin, "/resource").await, 200);
    for printed in [&b""[..], b"done"] {
        let collected = session.collector.collect(printed).await.unwrap();
        assert_eq!(collected.output, b"");
        assert_eq!(collected.refused, Some(Outcome::PolicyInputStale));
    }

    // The feed is read again and the tool's next request is a use. Then only the output is refused.
    fixture_feed(&custodian, p.handle, &broker, env.now()).await;
    assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    env.clock.advance(stale);
    let withheld = session.collector.collect(&b"done"[..]).await.err().unwrap();
    assert_eq!(withheld.outcome, Outcome::PolicyInputStale);

    let handed = session.emitted.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!((handed, fake.seen().len()), (2, 2));
    session.tasks.shutdown().await;
}

#[cfg(feature = "remote-custodian")]
struct AppointmentFixture {
    generation: rtk_types::Generation,
    signed: SignedSpace,
    policy: rtk_broker::SpacePolicy,
    first: rtk_crypto::SigningKey,
    former: rtk_crypto::VerifyingKey,
    successor: rtk_crypto::VerifyingKey,
}
#[cfg(feature = "remote-custodian")]
impl AppointmentFixture {
    fn new(former: &rtk_crypto::SigningKey, successor: &rtk_crypto::SigningKey) -> Self {
        use rtk_proto::BrokerId;
        let mut signed = SignedSpace::default();
        use rtk_broker::succession::Plan;
        let first =
            rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
        signed
            .members
            .retain(|id, _| *id == device_of(1) || *id == device_of(2));
        signed.members.get_mut(&device_of(1)).unwrap().key = first.verifying_key();
        signed.anchored_by = device_of(2);
        signed.grants.devices = signed.members.keys().copied().collect();
        let mut policy = rtk_broker::SpacePolicy::new_private(principal(1));
        policy.lock = rtk_identity::MembershipLock::Pair {
            first: principal(1),
            second: principal(2),
        };
        let plan = Plan {
            origin: former.verifying_key(),
            brokers: [BrokerId::from_key(&successor.verifying_key())].into(),
            group: None,
            pair: None,
        };
        signed.grants.succession = Some(plan.custody_commitment(&policy.lock).unwrap());
        policy.succession = Some(plan);
        policy.custody = Some(signed.head(space(), None).anchor);
        Self {
            generation: rtk_types::Generation(1),
            signed,
            policy,
            first,
            former: former.verifying_key(),
            successor: successor.verifying_key(),
        }
    }
    fn follow(
        &self,
        query: &rtk_proto::endpoint_feeds::FeedQuery,
        now: rtk_types::Timestamp,
        page: &rtk_crypto::SigningKey,
        to: &rtk_crypto::SigningKey,
        voters: &[u8],
        fresh: Option<(rtk_types::SpaceId, [u8; 32], [u8; 32])>,
    ) -> rtk_custodian::protocol::GateCall {
        use rtk_broker::succession::{Appointment, Installed, Proposal};
        use rtk_custodian::{follow::Moved, protocol::GateCall};
        use rtk_proto::BrokerId;
        let source = query.spaces[0];
        let (destination, opening, hash) = fresh
            .map_or((source, None, None), |(id, binding, hash)| {
                (id, Some(binding), Some(hash))
            });
        let Self {
            generation,
            signed,
            policy,
            first,
            former,
            successor,
        } = self;
        let devices = signed
            .members
            .iter()
            .map(|(&id, member)| (id, (member.principal, member.key)))
            .collect();
        let mut head = rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(source));
        head.generation = *generation;
        let mut proposal = Proposal {
            selection: rtk_delivery::VoterSelection {
                voters: [principal(1), principal(2)].into(),
                attempt: 1,
            },
            space: source,
            previous: BrokerId::from_key(former),
            successor: *successor,
            authority: head,
            evidence: head,
            pages: Default::default(),
            history: vec![[9; 32]; 9],
            changes: Vec::new(),
            custody_page: Vec::new(),
            rebuilt: None,
        };
        let mut decision = proposal.statement(policy, &devices).unwrap();
        if let Some(hash) = hash {
            decision.anchor.hash = hash;
        }
        proposal.successor = to.verifying_key();
        let vote = |voter: &u8| {
            rtk_proto::Signed::sign(
                rtk_delivery::BindingVote {
                    device: device_of(*voter),
                    decision: decision.clone(),
                    retirement: None,
                },
                if *voter == 1 { first } else { &DEVICE },
            )
            .unwrap()
        };
        GateCall::Follow {
            space: destination,
            moves: vec![Moved {
                page: signed.snapshot(query.clone(), page, now),
                grants: signed.grants.clone(),
                proposal,
                policy: policy.clone(),
                installed: Signed::sign(
                    Installed(
                        decision.clone(),
                        now,
                        to.verifying_key(),
                        Default::default(),
                        rtk_broker::BrokerKeys::from_seed(&[9; 32], rtk_broker::KT_KEY_NAME)
                            .unwrap()
                            .log(),
                    ),
                    to,
                )
                .unwrap(),
                decision: Appointment {
                    changes: Default::default(),
                    votes: voters.iter().map(vote).collect(),
                    statement: decision,
                    continuity: None,
                },
                opening,
            }],
        }
    }
}

/// The published threshold stands when the second administrator changes.
#[cfg(feature = "remote-custodian")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custodian_takes_current_voters_from_the_signed_grants() {
    use rtk_broker::succession::AdministratorVote;
    use rtk_custodian::{
        protocol::{GateAnswer, GateCall},
        serve::answer_gate,
    };
    let env = Env::new();
    let custodian = Custodian::open(env.config()).await.unwrap();
    let server =
        || rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Broker);
    let (former, successor) = (server(), server());
    custodian.pin_feed(former.verifying_key()).unwrap();
    let mut fixture = AppointmentFixture::new(&former, &successor);
    let mut published = fixture.policy.succession.take().unwrap();
    published.group = Some(AdministratorVote {
        principals: [principal(1), principal(3)].into(),
        required: 2,
    });
    let mut policy = rtk_broker::SpacePolicy::new_private(principal(1));
    let owner = policy.assignments[&principal(1)].clone();
    policy.assignments.insert(principal(2), owner);
    fixture.signed.grants.succession = Some(published.custody_commitment(&policy.lock).unwrap());
    let mut current = published.clone();
    current
        .electorate([principal(1), principal(2)].into())
        .unwrap();
    policy.succession = Some(current);
    let query = rtk_proto::endpoint_feeds::FeedQuery {
        control_after: None,
        nonce: random32(),
        device: device_of(1),
        spaces: vec![space()],
        cursors: vec![],
    };
    for end in [Some(env.now()), None] {
        fixture.signed.grants.administrators = [(principal(1), None), (principal(2), end)].into();
        policy.custody = Some(fixture.signed.head(space(), None).anchor);
        fixture.policy = policy.clone();
        let mut call = fixture.follow(&query, env.now(), &former, &successor, &[1, 2], None);
        let GateCall::Follow { moves, .. } = &mut call else {
            unreachable!()
        };
        moves[0].policy.succession = Some(published.clone());
        let expected = if end.is_some() {
            GateAnswer::Refused(Outcome::SignatureInvalid)
        } else {
            GateAnswer::Done
        };
        assert_eq!(answer_gate(&custodian, call).await, expected);
    }
}

/// §18.4. Nobody signed which server a secret's space began at: the device that handed the secret
/// over names it. A secret that names another server than the rest of its space does not let that
/// server lead them all away.
#[cfg(feature = "remote-custodian")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_that_name_different_servers_follow_neither() {
    use rtk_custodian::{protocol::GateAnswer, serve::answer_gate};
    let env = Env::new();
    let custodian = Custodian::open(env.config()).await.unwrap();
    let server =
        || rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Broker);
    let (home, other, successor) = (server(), server(), server());
    custodian.pin_feed(home.verifying_key()).unwrap();
    let creator = Creator::new(1);
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let give = async |named: &rtk_crypto::SigningKey| {
        let (p, _) = pass_through_policy(&custodian, &creator, fake.destination(), 5, env.now());
        let value = data_encoding::HEXLOWER.encode(&random32());
        let payload = import_payload(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
        let mut facts = creator.facts(rtk_proto::IngestOrigin::Import);
        facts.sequencer = Some(named.verifying_key());
        custodian.accept(payload, facts).await.unwrap();
    };
    let query = rtk_proto::endpoint_feeds::FeedQuery {
        control_after: None,
        nonce: random32(),
        device: device_of(1),
        spaces: vec![space()],
        cursors: vec![],
    };
    let follow = |from: &rtk_crypto::SigningKey| {
        let fixture = AppointmentFixture::new(from, &successor);
        fixture.follow(&query, env.now(), from, &successor, &[1, 2], None)
    };
    give(&other).await;
    give(&home).await;
    for from in [&other, &home] {
        assert_eq!(
            answer_gate(&custodian, follow(from)).await,
            GateAnswer::Refused(Outcome::PolicyInputStale)
        );
    }
}

/// §18.4, §7.11. A space's server is replaced by its members' votes. The custodian, which was set up
/// with the former one, takes no word for that but the votes of those the former server's last page
/// names. The secret is then used on the successor's word, and never again on the former one's, also
/// after a restart.
#[cfg(feature = "remote-custodian")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_follows_its_space_to_the_server_its_members_appointed() {
    use rtk_custodian::{
        protocol::{GateAnswer, GateCall},
        serve::answer_gate,
    };
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 5, env.now());
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let server =
        || rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Broker);
    let (former, successor, stranger) = (server(), server(), server());
    custodian.pin_feed(former.verifying_key()).unwrap();
    let appointment = AppointmentFixture::new(&former, &successor);
    let handle = p.handle;
    let read = async |custodian: &Custodian, server: &rtk_crypto::SigningKey| {
        let GateAnswer::Feed(query) = answer_gate(custodian, GateCall::Feed { handle }).await
        else {
            panic!("the custodian asks for a page")
        };
        let page = appointment
            .signed
            .page(handle, query.clone(), server, env.now());
        (answer_gate(custodian, page).await, query)
    };
    let (answer, query) = read(&custodian, &former).await;
    assert_eq!(answer, GateAnswer::Done);
    let facts = grant(&creator, &p, &clause, env.now());
    let none = params(&[]);
    let mut session = LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), none).await;
    session.journal.send_replace(Some(former.clone()));
    assert_eq!(session.request(&fake.origin, "/resource").await, 200);

    // The successor alone is nobody to this custodian.
    let refused = GateAnswer::Refused(Outcome::SignatureInvalid);
    assert_eq!(read(&custodian, &successor).await.0, refused);
    let moved = |page: &rtk_crypto::SigningKey, to: &rtk_crypto::SigningKey, voters: &[u8]| {
        appointment.follow(&query, env.now(), page, to, voters, None)
    };
    for (what, call) in [
        ("a surplus vote", moved(&former, &successor, &[1, 2, 2])),
        ("another installation", {
            let mut call = moved(&former, &successor, &[1, 2]);
            let GateCall::Follow { moves, .. } = &mut call else {
                unreachable!()
            };
            moves[0].installed.statement.1 = rtk_types::Timestamp::from_millis(1);
            call
        }),
        ("one vote of two", moved(&former, &successor, &[1])),
        ("one voter twice", moved(&former, &successor, &[1, 1])),
        (
            "a member without a vote",
            moved(&former, &successor, &[1, 3]),
        ),
        ("a server nobody named", moved(&former, &stranger, &[1, 2])),
        ("a page of its own", moved(&successor, &successor, &[1, 2])),
    ] {
        assert_eq!(answer_gate(&custodian, call).await, refused, "{what}");
    }
    assert_eq!(read(&custodian, &former).await.0, GateAnswer::Done);

    let follow = moved(&former, &successor, &[1, 2]);
    assert_eq!(
        answer_gate(&custodian, follow.clone()).await,
        GateAnswer::Done
    );
    assert_ne!(
        session.request(&fake.origin, "/resource").await,
        200,
        "the former server's word ended with it"
    );
    assert_eq!(read(&custodian, &former).await.0, refused);
    assert_eq!(read(&custodian, &successor).await.0, GateAnswer::Done);
    session.journal.send_replace(Some(successor.clone()));
    assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    // Shown again it changes nothing, and nobody leads back.
    assert_eq!(answer_gate(&custodian, follow).await, GateAnswer::Done);
    assert_eq!(
        answer_gate(&custodian, moved(&former, &stranger, &[1, 2])).await,
        GateAnswer::Refused(Outcome::Fenced)
    );
    // Nor to a space that nobody opened, though a step already taken is not judged again.
    let opening = random32();
    let (elsewhere, hash) = rtk_delivery::opened_space(&opening).unwrap();
    for generation in [1, 2] {
        let GateCall::Follow { mut moves, .. } = moved(&former, &successor, &[3]) else {
            unreachable!()
        };
        let mut decision = moves[0].decision.statement.clone();
        decision.generation = rtk_types::Generation(generation);
        decision.anchor.hash = hash;
        let vote = rtk_delivery::BindingVote {
            device: device_of(3),
            decision,
            retirement: None,
        };
        moves[0].decision.statement = vote.decision.clone();
        moves[0].decision.votes = vec![rtk_proto::Signed::sign(vote, &DEVICE).unwrap()];
        moves[0].opening = Some(opening);
        let call = GateCall::Follow {
            space: elsewhere,
            moves,
        };
        assert_eq!(
            answer_gate(&custodian, call).await,
            GateAnswer::Refused(Outcome::Fenced),
            "generation {generation}"
        );
    }
    assert_eq!(read(&custodian, &successor).await.0, GateAnswer::Done);
    session.tasks.shutdown().await;
    drop(session);
    drop(custodian);

    // It starts with the same first server as ever.
    let custodian = Custodian::open(env.config()).await.unwrap();
    custodian.pin_feed(former.verifying_key()).unwrap();
    assert_eq!(read(&custodian, &former).await.0, refused);
    assert_eq!(read(&custodian, &successor).await.0, GateAnswer::Done);
}

/// §7.6, §18.4. The server that members appointed changes its key later. The custodian follows it by
/// the witnesses pinned for the home, in the log that the appointed server named when it took over.
/// The home's log proves nothing for it, and neither does a change that no witness saw.
#[cfg(feature = "remote-custodian")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_appointed_server_is_followed_through_the_log_it_named() {
    use rtk_broker::{BrokerKeys, KT_KEY_NAME, KeyNews, succession::Installed};
    use rtk_custodian::serve::answer_gate;
    use rtk_kt::{CheckpointNote, NoteRole, TransparencySigningKey, WitnessRecord};
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let to = rtk_secrets::policy::Destination::Origin {
        origin: "https://api.example.test".into(),
        identity_pin: [0; 32],
    };
    let (p, _) = pass_through_policy(&custodian, &creator, to, 5, env.now());
    import(&custodian, &creator, &p, b"value", env.now()).await;

    let independence = |of: &str| rtk_kt::IndependenceStatement {
        controlling_entity: format!("entity{of}"),
        administrators: vec![format!("admin{of}")],
        hosting_account: format!("account{of}"),
        state_backend: format!("disk{of}"),
        infrastructure: vec![format!("rack{of}")],
    };
    let witnesses = ["w1.test", "w2.test"]
        .map(|name| TransparencySigningKey::generate(name, NoteRole::Witness, &mut OsRng).unwrap());
    let records = witnesses.iter().map(|witness| {
        let declares = SigningKey::generate(&mut OsRng, KeyClass::Witness);
        let name = witness.public_key().name().to_owned();
        let record = WitnessRecord {
            public_key: witness.public_key(),
            declared_operator: format!("operator of {name}"),
            declared_infrastructure: format!("rack of {name}"),
            cosigning_endpoint: format!("https://{name}"),
            independence: independence(&name),
            declaration_key: declares.verifying_key(),
            declaration_signature: None,
            name,
        };
        record.sign_declaration(&declares).unwrap()
    });
    let witnessed = rtk_kt::WitnessPolicy::new(2, records.collect(), independence("host")).unwrap();
    let home = BrokerKeys::from_seed(&random32(), KT_KEY_NAME).unwrap();
    let vrf = || rtk_kt::VrfKey::from_secret(&[0x35; 32]);
    custodian.pin_keys(rtk_custodian::KeyPins {
        origin: home.log().origin,
        log_key: home.transparency_key(),
        vrf: vrf().public_key(),
        witnesses: witnessed,
        root: rtk_identity::OrgRoot::new(
            rtk_types::OrgId::from_bytes([1; 16]),
            SigningKey::generate(&mut OsRng, KeyClass::OrgRoot).verifying_key(),
        ),
    });

    let former = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    custodian.pin_feed(former.verifying_key()).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let keys = || BrokerKeys::load_or_create(directory.path(), KT_KEY_NAME).unwrap();
    let origin = "appointed.test/kt";
    let named = keys().with_log_origin(origin).log();
    let signer = || rtk_testkit::server_keys::signer(directory.path());
    let successor = signer();
    let appointment = AppointmentFixture::new(&former, &successor);
    let handle = p.handle;
    let read = async |server: &SigningKey| {
        let GateAnswer::Feed(query) = answer_gate(&custodian, GateCall::Feed { handle }).await
        else {
            panic!("the custodian asks for a page")
        };
        let page = appointment
            .signed
            .page(handle, query.clone(), server, env.now());
        (answer_gate(&custodian, page).await, query)
    };
    let (answer, query) = read(&former).await;
    assert_eq!(answer, GateAnswer::Done);
    let mut follow = appointment.follow(&query, env.now(), &former, &successor, &[1, 2], None);
    let GateCall::Follow { moves, .. } = &mut follow else {
        unreachable!()
    };
    let Installed(statement, at, key, changes, _) = moves[0].installed.statement.clone();
    let installed = Installed(statement, at, key, changes, named);
    moves[0].installed = Signed::sign(installed, &successor).unwrap();
    assert_eq!(answer_gate(&custodian, follow).await, GateAnswer::Done);
    assert_eq!(read(&successor).await.0, GateAnswer::Done);

    let cut = rtk_broker::cut::Cut::new(successor.verifying_key(), Vec::new());
    let change = keys().rotate(directory.path(), None, None, &cut, env.now());
    let change = change.unwrap().verify().unwrap().digest().unwrap();
    let seed = rtk_testkit::server_keys::log_seed(directory.path());
    let log_key = TransparencySigningKey::from_seed(KT_KEY_NAME, NoteRole::Log, &seed).unwrap();
    let news = |origin: &str, signing: &[TransparencySigningKey]| {
        let store = rtk_kt::MemoryStore::new();
        let mut log = rtk_kt::TransparencyLog::open(origin, vrf(), store).unwrap();
        log.append_key_change(change, env.now()).unwrap();
        let mut head = CheckpointNote::sign(log.head(), &log_key).unwrap();
        for witness in signing {
            let signed = rtk_kt::Cosignature::sign(witness, &head, env.now()).unwrap();
            let signed = signed.to_note_signature(&witness.public_key());
            head = head.with_signature(signed).unwrap();
        }
        let news = KeyNews {
            line: keys().line(),
            head,
            logged: vec![log.logged_key_change(&change).unwrap().unwrap()],
        };
        GateCall::FollowKeys(rtk_codec::to_vec(&news).unwrap())
    };
    let refused = GateAnswer::Refused(Outcome::SignatureInvalid);
    for (what, news) in [
        ("no witness saw it", news(origin, &[])),
        ("one witness of two", news(origin, &witnesses[..1])),
        ("another log", news(&home.log().origin, &witnesses)),
    ] {
        assert_eq!(answer_gate(&custodian, news).await, refused, "{what}");
    }
    assert_eq!(read(&successor).await.0, GateAnswer::Done);
    let news = news(origin, &witnesses);
    assert_eq!(answer_gate(&custodian, news).await, GateAnswer::Done);
    assert_eq!(read(&signer()).await.0, GateAnswer::Done);
    assert_eq!(read(&successor).await.0, refused);
}

/// §18.4. The log of a space has no common end, and its members open it again as another one. The
/// custodian holds what was given in the old one there, on the same votes, and nowhere else.
#[cfg(feature = "remote-custodian")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_follows_its_space_to_the_one_its_members_opened_in_its_place() {
    follow_reopened(None).await;
}

#[cfg(feature = "remote-custodian")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custodian_can_catch_up_across_an_opening_and_an_intact_move() {
    follow_reopened(Some(false)).await;
}

#[cfg(feature = "remote-custodian")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custodian_checks_both_openings_before_moving_a_secret() {
    follow_reopened(Some(true)).await;
}

#[cfg(feature = "remote-custodian")]
async fn follow_reopened(second_opening: Option<bool>) {
    use rtk_custodian::{
        protocol::{GateAnswer, GateCall},
        serve::answer_gate,
    };
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (policy, _) = pass_through_policy(&custodian, &creator, fake.destination(), 5, env.now());
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &policy, value.as_bytes(), env.now()).await;
    let server =
        || rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Broker);
    let (former, successor) = (server(), server());
    custodian.pin_feed(former.verifying_key()).unwrap();
    let appointment = AppointmentFixture::new(&former, &successor);
    let handle = policy.handle;
    let asked = async |custodian: &Custodian| {
        let answer = answer_gate(custodian, GateCall::Feed { handle }).await;
        let GateAnswer::Feed(query) = answer else {
            panic!("the custodian asks for a page: {answer:?}")
        };
        query
    };
    let query = asked(&custodian).await;
    assert_eq!(query.spaces, [space()]);
    let opening = random32();
    let (opened, hash) = rtk_delivery::opened_space(&opening).unwrap();
    let (elsewhere, _) = rtk_delivery::opened_space(&random32()).unwrap();
    let opens = |space_named, opening, voters: &[u8]| {
        appointment.follow(
            &query,
            env.now(),
            &former,
            &successor,
            voters,
            Some((space_named, opening, hash)),
        )
    };
    let refused = GateAnswer::Refused(Outcome::SignatureInvalid);
    for (what, call) in [
        ("one vote of two", opens(opened, opening, &[1])),
        (
            "a space the votes don't name",
            opens(elsewhere, opening, &[1, 2]),
        ),
        ("another opening", opens(opened, random32(), &[1, 2])),
    ] {
        assert_eq!(answer_gate(&custodian, call).await, refused, "{what}");
    }
    assert_eq!(asked(&custodian).await.spaces, [space()]);
    let follow = opens(opened, opening, &[1, 2]);
    let Some(reopen) = second_opening else {
        for _ in 0..2 {
            assert_eq!(
                answer_gate(&custodian, follow.clone()).await,
                GateAnswer::Done
            );
            assert_eq!(asked(&custodian).await.spaces, [opened]);
        }
        drop(custodian);
        let custodian = Custodian::open(env.config()).await.unwrap();
        custodian.pin_feed(former.verifying_key()).unwrap();
        assert_eq!(asked(&custodian).await.spaces, [opened]);
        return;
    };
    let third = server();
    let mut next = AppointmentFixture::new(&successor, &third);
    next.generation = rtk_types::Generation(2);
    let mut new_query = query.clone();
    new_query.spaces = vec![opened];
    let fresh = reopen.then(|| {
        let binding = random32();
        let (id, hash) = rtk_delivery::opened_space(&binding).unwrap();
        (id, binding, hash)
    });
    let destination = fresh.map_or(opened, |(id, _, _)| id);
    let chain = |voters: &[u8]| {
        let GateCall::Follow { mut moves, .. } = follow.clone() else {
            unreachable!()
        };
        let GateCall::Follow { moves: tail, .. } =
            next.follow(&new_query, env.now(), &successor, &third, voters, fresh)
        else {
            unreachable!()
        };
        moves.extend(tail);
        GateCall::Follow {
            space: destination,
            moves,
        }
    };
    assert_eq!(answer_gate(&custodian, chain(&[1])).await, refused);
    assert_eq!(asked(&custodian).await.spaces, [space()]);
    for _ in 0..2 {
        assert_eq!(
            answer_gate(&custodian, chain(&[1, 2])).await,
            GateAnswer::Done
        );
        assert_eq!(asked(&custodian).await.spaces, [destination]);
    }
    drop(custodian);
    // It starts with the same first server as ever.
    let custodian = Custodian::open(env.config()).await.unwrap();
    custodian.pin_feed(former.verifying_key()).unwrap();
    let query = asked(&custodian).await;
    assert_eq!(query.spaces, [destination]);
    let page =
        |key: &rtk_crypto::SigningKey| next.signed.page(handle, query.clone(), key, env.now());
    assert_eq!(answer_gate(&custodian, page(&successor)).await, refused);
    assert_eq!(
        answer_gate(&custodian, page(&third)).await,
        GateAnswer::Done
    );
}

/// A pass-through session at `fake` that may also reach `other`, without the credential.
struct TwoOrigins {
    env: Env,
    custodian: Custodian,
    policy: UsePolicy,
    value: String,
    fake: Fake,
    other: Fake,
    session: LiveSession,
}
impl TwoOrigins {
    async fn start() -> Self {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
        let other = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"public".to_vec())).await;
        let mut config = env.config();
        let origins = [&*fake.origin, &*other.origin];
        config.network = Some(network(&ca, &origins, env.clock.clone()));
        let custodian = Custodian::open(config).await.unwrap();
        let creator = Creator::new(1);
        let (policy, clause) =
            pass_through_policy(&custodian, &creator, fake.destination(), 5, env.now());
        let value = data_encoding::HEXLOWER.encode(&random32());
        import(&custodian, &creator, &policy, value.as_bytes(), env.now()).await;
        let facts = Some(grant(&creator, &policy, &clause, env.now()));
        let none = params(&[]);
        let session = LiveSession::start(&env, &custodian, 1, &policy, &clause, facts, none).await;
        Self {
            env,
            custodian,
            policy,
            value,
            fake,
            other,
            session,
        }
    }

    /// Pin a revocation feed and read it once. The broker's key reads it again.
    #[cfg(feature = "remote-custodian")]
    async fn feed(&self) -> rtk_crypto::SigningKey {
        let broker =
            rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Broker);
        self.custodian.pin_feed(broker.verifying_key()).unwrap();
        self.session.journal.send_replace(Some(broker.clone()));
        self.read_feed(&broker).await;
        broker
    }

    #[cfg(feature = "remote-custodian")]
    async fn read_feed(&self, broker: &rtk_crypto::SigningKey) {
        fixture_feed(&self.custodian, self.policy.handle, broker, self.env.now()).await;
    }

    #[cfg(feature = "remote-custodian")]
    fn outlive_the_feed(&self) {
        let second = rtk_types::DurationMs::from_secs(1);
        let freshness = self.policy.revocation_freshness;
        self.env.clock.advance(freshness.saturating_add(second));
    }

    /// What the gate learns from a silent tool that ends now.
    async fn refused(&self) -> Option<Outcome> {
        let collected = self.session.collector.collect(&b""[..]).await.unwrap();
        collected.refused
    }
}

/// §7.11, §10.2. What the gate learns of a refused request is said of requests for the
/// credential: one for another allowed origin neither adds nor removes it.
#[cfg(feature = "remote-custodian")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_requests_for_the_credential_say_how_a_tool_ended() {
    use std::sync::atomic::Ordering;
    let mut two = TwoOrigins::start().await;
    let broker = two.feed().await;
    // After a use, a public request that could not be checked is no refused use.
    assert_eq!(two.session.request(&two.fake.origin, "/use").await, 200);
    two.outlive_the_feed();
    assert_ne!(two.session.request(&two.other.origin, "/public").await, 200);
    assert_eq!(two.refused().await, None);

    // A refused use stays refused when a public request reaches the gate after it.
    assert_ne!(two.session.request(&two.fake.origin, "/use").await, 200);
    two.read_feed(&broker).await;
    two.session.refusing.store(true, Ordering::SeqCst);
    assert_ne!(two.session.request(&two.other.origin, "/public").await, 200);
    let handed = two.session.emitted.load(Ordering::SeqCst);
    assert_eq!(handed, 2, "the public request reached the gate");
    assert_eq!(two.refused().await, Some(Outcome::PolicyInputStale));
    assert_eq!((two.fake.seen().len(), two.other.seen().len()), (1, 0));
    two.session.tasks.shutdown().await;
}

/// §7.11, §10.2. A request refused because it carries the value stays visible, also to somebody
/// who reads a silent tool. It ends the run only while no use was made; beside one it is listed,
/// once however often it came, and the tool's output is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_in_between_is_listed_beside_the_use_that_was_made() {
    let mut two = TwoOrigins::start().await;
    let denied = Outcome::SecretUseDenied { reason: None };
    let carrying = format!("/use?v={}", two.value);
    assert_eq!(two.session.request(&two.fake.origin, &carrying).await, 403);
    assert_eq!(two.refused().await, Some(denied.clone()));
    assert_eq!(two.session.request(&two.fake.origin, "/use").await, 200);
    assert_eq!(two.session.request(&two.fake.origin, &carrying).await, 403);
    let collected = two.session.collector.collect(&b"done"[..]).await.unwrap();
    assert_eq!(collected.output, b"done");
    assert_eq!(
        (collected.refused, collected.refusals),
        (None, vec![denied])
    );
    assert_eq!(two.fake.seen().len(), 1);
    two.session.tasks.shutdown().await;
}

/// §7.11, §10.2. Of two requests that overlap, the one that reaches the gate last decides how the
/// run ends, whichever check ended first, and the refusal stays listed. The pause belongs to the process, so this runs in one of its own.
#[cfg(feature = "remote-custodian")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_use_that_reaches_the_gate_after_a_refused_one_takes_its_place() {
    const ALONE: &str = "RTK_CUSTODIAN_OVERLAP_CHILD";
    if std::env::var_os(ALONE).is_none() {
        let name = "a_use_that_reaches_the_gate_after_a_refused_one_takes_its_place";
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
        return;
    }
    let mut two = TwoOrigins::start().await;
    let broker = two.feed().await;
    let (entered, checked) = tokio::sync::oneshot::channel();
    let (release, held) = tokio::sync::oneshot::channel::<()>();
    rtk_env::failpoints::pause_once("custodian.session.before_gate", async move {
        let _ = entered.send(());
        let _ = held.await;
    });
    let origin = two.fake.origin.clone();
    let placeholder = two.session.info.placeholder.clone();
    let mut client = proxy_client(&two.session.info, &origin, &mut two.session.tasks).await;
    let first = tokio::spawn(async move {
        proxy_get(&mut client, &origin, "/use", &placeholder)
            .await
            .0
    });
    checked.await.unwrap();
    // The first passed its check and is held before the gate. The second is refused meanwhile.
    two.outlive_the_feed();
    assert_ne!(two.session.request(&two.fake.origin, "/use").await, 200);
    assert_eq!(two.refused().await, Some(Outcome::PolicyInputStale));
    two.read_feed(&broker).await;
    release.send(()).unwrap();
    assert_eq!(first.await.unwrap(), 200);
    let collected = two.session.collector.collect(&b"done"[..]).await.unwrap();
    let ended = (collected.output, collected.refused, collected.refusals);
    assert_eq!(
        ended,
        (b"done".to_vec(), None, vec![Outcome::PolicyInputStale])
    );
    two.session.tasks.shutdown().await;
}

/// §7.11. The wall clock passes the session's end while its timer still runs. The gate learns that
/// a silent tool's request for the credential was refused, and nothing of one for another origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gate_learns_of_a_use_refused_after_the_session_ran_out() {
    let mut two = TwoOrigins::start().await;
    assert_eq!(two.session.request(&two.fake.origin, "/use").await, 200);
    let left = two.policy.expires.saturating_since(two.env.now());
    two.env.clock.advance(left);
    assert_ne!(two.session.request(&two.other.origin, "/public").await, 200);
    assert_eq!(two.refused().await, None);
    assert_ne!(two.session.request(&two.fake.origin, "/use").await, 200);
    assert_eq!(two.refused().await, Some(Outcome::PolicyInputStale));
    assert_eq!((two.fake.seen().len(), two.other.seen().len()), (1, 0));
    two.session.tasks.shutdown().await;
}

/// §7.11 steps 5–7 and scrubbing, §17.5 (the endpoint never receives a value): a confined
/// tool's stdout and stderr leave custody only through its live session, scrubbed with an echo
/// recorded, and only as part of a credential use the custodian admitted there. Its rate is
/// charged once, by the use: with one use a minute, the use's output still comes back. No
/// session opens for a bound-only clause, an unknown cell or a lifetime beyond the policy, and
/// a revoked secret's session compares nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_output_leaves_custody_only_with_an_admitted_use_charged_once() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (mut p, clause) =
        pass_through_policy(&custodian, &creator, fake.destination(), 1, env.now());
    let bound_only = bound(
        "acme-http",
        "create_order",
        "acme",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E3,
    );
    p.uses.push(bound_only.clone());
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut session = LiveSession::start(
        &env,
        &custodian,
        1,
        &p,
        &clause,
        Some(facts.clone()),
        params(&[]),
    )
    .await;
    let echoed = format!(
        "token={value} hex={}\n",
        data_encoding::HEXUPPER.encode(value.as_bytes())
    );
    // Before any admitted use the session compares nothing; empty output needs no comparison.
    assert_eq!(
        session
            .collector
            .collect(echoed.as_bytes())
            .await
            .err()
            .unwrap()
            .reason,
        "tool output without an admitted use"
    );
    assert!(
        session
            .collector
            .collect(&b""[..])
            .await
            .unwrap()
            .output
            .is_empty()
    );
    // One admitted use takes the minute's only rate unit; its output still comes back.
    assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    assert_eq!(fake.seen().len(), 1);
    let collected = session.collector.collect(echoed.as_bytes()).await.unwrap();
    let handle = p.handle.to_string();
    assert_eq!(
        collected.output,
        format!("token={handle} hex={handle}\n").into_bytes()
    );
    let echo = &collected
        .echoes
        .first()
        .expect("the echo is in the use ledger")
        .statement;
    assert!(echo.echo_detected);
    assert!(matches!(echo.event, rtk_custodian::LedgerEvent::Echo));
    // No session for a bound-only clause, an unknown cell or a lifetime beyond the policy.
    let cell = Cell::register(&custodian, env.now()).await;
    let key = cell.key.verifying_key();
    let outside = output_session(&custodian, p.handle, &bound_only.name, key, p.expires)
        .await
        .err()
        .unwrap();
    assert!(matches!(
        outside.outcome,
        Outcome::SecretUseDenied {
            reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter)
        }
    ));
    let stranger = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::rand_core::OsRng,
        rtk_crypto::KeyClass::Session,
    );
    assert_eq!(
        output_session(
            &custodian,
            p.handle,
            &clause.name,
            stranger.verifying_key(),
            p.expires
        )
        .await
        .err()
        .unwrap()
        .reason,
        "unknown proxy cell"
    );
    let beyond = p
        .expires
        .saturating_add(rtk_types::DurationMs::from_mins(1));
    assert!(
        output_session(&custodian, p.handle, &clause.name, key, beyond)
            .await
            .is_err()
    );
    // A revoked secret: no new session, and an open one compares nothing more.
    custodian.revoke(p.handle).await.unwrap();
    assert_eq!(
        output_session(&custodian, p.handle, &clause.name, key, p.expires)
            .await
            .err()
            .unwrap()
            .reason,
        "expired, revoked or burned handle"
    );
    assert_eq!(
        session
            .collector
            .collect(echoed.as_bytes())
            .await
            .err()
            .unwrap()
            .reason,
        "expired, revoked or burned handle"
    );
    session.tasks.shutdown().await;
}

/// §7.11 "Using a secret": a reveal-equivalent bound use that routes none of the tool's own
/// requests is typed. The confined tool sends `secret.use{use, parameters}` to its session; the
/// gate signs exactly those parameters, the custodian signs the JWT the adapter builds from them,
/// and the tool receives the projection. A typed use carrying the value, naming another use or
/// naming its own document digest is refused before anything reaches the gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typed_session_performs_typed_uses_and_keeps_the_value_in_custody() {
    use ed25519_dalek::Verifier;
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let mut clause = bound(
        "jwt",
        "sign_jwt",
        "jwt",
        executable(),
        MraClass::Mra4,
        EffectClass::E1,
    );
    clause.parameters = BTreeMap::from([
        ("iss".into(), fixed("https://issuer.test")),
        ("aud".into(), fixed("api.test")),
        ("kid".into(), fixed("k1")),
        ("sub".into(), ParameterRule::Text { max_bytes: 256 }),
        ("scope".into(), ParameterRule::Text { max_bytes: 512 }),
        (
            "lifetime_s".into(),
            ParameterRule::Integer { min: 1, max: 600 },
        ),
    ]);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::SigningKey,
        vec![clause.clone()],
        None,
        env.now(),
    );
    p.acknowledgments.reveal_equivalent = true;
    p.acknowledgments.same_host_custody = true;
    let seed = random32();
    import(&custodian, &creator, &p, &seed, env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let session =
        LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), params(&[])).await;
    let typed = |sub: &str, extra: serde_json::Value| {
        let mut body = json!({
            "use": clause.name,
            "parameters": {"iss": "https://issuer.test", "aud": "api.test", "kid": "k1",
                           "sub": sub, "scope": "read", "lifetime_s": 60}
        });
        if let serde_json::Value::Object(extra) = extra {
            body.as_object_mut().unwrap().extend(extra);
        }
        body.to_string()
    };
    let (status, body) = session.typed(&typed("agent-2", json!(null))).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let token: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let token = token["token"].as_str().unwrap();
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let signature = ed25519_dalek::Signature::from_slice(
        &data_encoding::BASE64URL_NOPAD
            .decode(signature.as_bytes())
            .unwrap(),
    )
    .unwrap();
    ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .verify(signed.as_bytes(), &signature)
        .unwrap();
    assert_eq!(session.emitted.load(std::sync::atomic::Ordering::SeqCst), 1);
    // The value, in any common encoding, never rides a typed use to the gate, including where
    // the tool spells a parameter's name or value as JSON escapes the session decodes.
    let leaked = typed(&data_encoding::HEXLOWER.encode(&seed), json!(null));
    let escaped = |text: &str| {
        text.chars()
            .map(|c| format!("\\u{:04x}", u32::from(c)))
            .collect::<String>()
    };
    let hex = data_encoding::HEXLOWER.encode(&seed);
    let escaped_value = typed("agent-2", json!(null)).replace("agent-2", &escaped(&hex));
    let escaped_name =
        typed("agent-2", json!(null)).replace("\"scope\"", &format!("\"{}\"", escaped(&hex)));
    let other_use = typed("agent-2", json!({"use": "bound:jwt:other"}));
    let mut digest =
        serde_json::from_str::<serde_json::Value>(&typed("agent-2", json!(null))).unwrap();
    digest["parameters"]["content_sha256"] = json!("00".repeat(32));
    assert!(!escaped_value.contains(&hex) && !escaped_name.contains(&hex));
    for (body, refused) in [
        (leaked, "secret-use-denied"),
        (escaped_value, "secret-use-denied"),
        (escaped_name, "secret-use-denied"),
        (other_use, "secret-use-denied: outside adapter"),
        (digest.to_string(), "secret-use-denied: outside adapter"),
    ] {
        let (status, answer) = session.typed(&body).await;
        assert_eq!(
            (status, String::from_utf8(answer).unwrap()),
            (403, refused.to_owned())
        );
    }
    assert_eq!(session.emitted.load(std::sync::atomic::Ordering::SeqCst), 1);
    // The output of the admitted use leaves custody; the leaked request was an echo.
    let collected = session.collector.collect(token.as_bytes()).await.unwrap();
    assert_eq!(collected.output, token.as_bytes());
    assert!(!collected.echoes.is_empty());
    // Once the wall clock passed the session's end, the gate learns of the refused use even from
    // a silent tool.
    env.clock.advance(p.expires.saturating_since(env.now()));
    let (status, _) = session.typed(&typed("agent-2", json!(null))).await;
    assert_ne!(status, 200);
    let collected = session.collector.collect(&b""[..]).await.unwrap();
    assert_eq!(collected.refused, Some(Outcome::PolicyInputStale));
}

/// A4 (§7.11 bound uses): a typed session reaches every operation of its adapter the policy
/// allows, and only those. Through one session acme-http's `get_order` (E1) and `create_order`
/// (E3) each come back with their projection, while `verify_key_prefix`, which the policy does
/// not allow, is refused before the gate sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typed_session_reaches_each_allowed_operation_of_its_adapter() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let key = ["acme_", &data_encoding::HEXLOWER.encode(&random16())].concat();
    let fake = Fake::start(&ca, {
        let key = key.clone();
        move |seen| {
            if seen.authorization.as_deref() != Some(format!("Bearer {key}").as_str()) {
                return Reply::Json(401, json!({"error": "unauthorized"}));
            }
            if let Some(order) = seen.path.strip_prefix("/v1/orders/") {
                Reply::Json(
                    200,
                    json!({"id": order, "status": "paid", "total_cents": 4200, "items": ["sku-1"], "request_id": "r1"}),
                )
            } else if seen.method == "POST" && seen.path == "/v1/orders" {
                Reply::Json(201, json!({"outcome": "created", "id": "ord-1"}))
            } else {
                Reply::Json(404, json!({"error": "not found"}))
            }
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut get_order = bound(
        "acme-http",
        "get_order",
        "acme",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E1,
    );
    get_order.parameters =
        BTreeMap::from([("order".into(), ParameterRule::Text { max_bytes: 32 })]);
    let mut create_order = bound(
        "acme-http",
        "create_order",
        "acme",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E3,
    );
    create_order.parameters = BTreeMap::from([
        ("sku".into(), ParameterRule::Text { max_bytes: 32 }),
        (
            "quantity".into(),
            ParameterRule::Integer { min: 1, max: 1000 },
        ),
    ]);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![get_order.clone(), create_order.clone()],
        None,
        env.now(),
    );
    p.acknowledgments.reveal_equivalent = true;
    import(&custodian, &creator, &p, key.as_bytes(), env.now()).await;
    let facts = grant(&creator, &p, &get_order, env.now());
    let session = LiveSession::start(
        &env,
        &custodian,
        1,
        &p,
        &get_order,
        Some(facts),
        params(&[]),
    )
    .await;
    let (status, body) = session
        .typed(&json!({"use": get_order.name, "parameters": {"order": "o1"}}).to_string())
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let read: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (&read["id"], &read["status"]),
        (&json!("o1"), &json!("paid"))
    );
    let (status, body) = session
        .typed(
            &json!({"use": create_order.name, "parameters": {"sku": "widget", "quantity": 2}})
                .to_string(),
        )
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(created["outcome"], "created");
    let (status, _) = session
        .typed(
            &json!({"use": create_order.name, "parameters": {"sku":"widget","quantity":1001}})
                .to_string(),
        )
        .await;
    assert_eq!(status, 403);
    let (status, body) = session
        .typed(
            &json!({"use": "bound:acme-http:verify_key_prefix", "parameters": {"prefix": "ac"}})
                .to_string(),
        )
        .await;
    assert_eq!(
        (status, String::from_utf8(body).unwrap()),
        (403, "secret-use-denied: outside adapter".to_owned())
    );
    assert_eq!(session.emitted.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(fake.seen().len(), 2);
    let entries = custodian.ledger(p.handle, 0).await.unwrap();
    for name in ["unknown-use", create_order.name.as_str()] {
        assert!(entries.iter().any(|e| e.statement.use_name == name
            && matches!(e.statement.outcome, Some(Outcome::SecretUseDenied { .. }))
            && e.statement.attempt.is_none()
            && e.statement.stamp.is_none()));
    }
}

/// R4 for typed uses (§7.11 Tier L, "Using a secret"): a typed use of a Tier L credential is
/// checked three times, one attempt each whatever the length: its parameters before the gate
/// sees them, its projection, admitted with the use, and the tool's output. The projection and
/// the output come back unchanged. Of N_try = 5 checks, a second typed use takes the last two for
/// its parameters and its use, and a third is refused `bound-violated: N_try` at its parameters,
/// before the gate sees it. In another
/// lineage, a typed use naming the value is refused in custody and ends its comparisons: the next
/// typed use is refused at its parameters too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_typed_use_returns_its_projection_and_output() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    // Short and human-shaped: estimated at Tier L.
    let keys = ["acme_42", "acme_43"];
    let fake = Fake::start(&ca, move |seen| {
        if !keys
            .iter()
            .any(|key| seen.authorization.as_deref() == Some(format!("Bearer {key}").as_str()))
        {
            return Reply::Json(401, json!({"error": "unauthorized"}));
        }
        match seen.path.strip_prefix("/v1/orders/") {
            Some(order) => Reply::Json(
                200,
                json!({"id": order, "status": "paid", "total_cents": 4200, "items": ["sku-1"], "request_id": "r1"}),
            ),
            None => Reply::Json(404, json!({"error": "not found"})),
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut get_order = bound(
        "acme-http",
        "get_order",
        "acme",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E1,
    );
    get_order.parameters =
        BTreeMap::from([("order".into(), ParameterRule::Text { max_bytes: 32 })]);
    let typed =
        |order: &str| json!({"use": get_order.name, "parameters": {"order": order}}).to_string();
    for (key, carried) in [(keys[0], false), (keys[1], true)] {
        let mut p = policy(
            &creator,
            custodian.identity().custodian_key,
            SecretKind::Token,
            vec![get_order.clone()],
            None,
            env.now(),
        );
        p.acknowledgments.reveal_equivalent = true;
        import(&custodian, &creator, &p, key.as_bytes(), env.now()).await;
        let facts = grant(&creator, &p, &get_order, env.now());
        let session = LiveSession::start(
            &env,
            &custodian,
            1,
            &p,
            &get_order,
            Some(facts),
            params(&[]),
        )
        .await;
        if carried {
            let (status, body) = session.typed(&typed(key)).await;
            assert_eq!(
                (status, String::from_utf8(body).unwrap()),
                (403, "secret-use-denied".to_owned())
            );
        } else {
            let (status, body) = session.typed(&typed("o1")).await;
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let read: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                (&read["id"], &read["status"]),
                (&json!("o1"), &json!("paid"))
            );
            let collected = session.collector.collect(&b"paid\n"[..]).await.unwrap();
            assert_eq!(collected.output, b"paid\n");
            assert!(collected.echoes.is_empty());
            let emitted = session.emitted.load(std::sync::atomic::Ordering::SeqCst);
            let (status, body) = session.typed(&typed("o2")).await;
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            assert_eq!(
                session.emitted.load(std::sync::atomic::Ordering::SeqCst),
                emitted + 1
            );
        }
        let emitted = session.emitted.load(std::sync::atomic::Ordering::SeqCst);
        let (status, body) = session.typed(&typed("o3")).await;
        assert_eq!(
            (status, String::from_utf8(body).unwrap()),
            (403, n_try_refusal())
        );
        assert_eq!(
            session.emitted.load(std::sync::atomic::Ordering::SeqCst),
            emitted,
            "refused before the gate"
        );
        // A silent tool's run does not hide it, nor the refusal of the value before it.
        let spent = Outcome::BoundViolated {
            parameter: rtk_types::Param::NTry,
        };
        let collected = session.collector.collect(&b""[..]).await.unwrap();
        assert_eq!(collected.refused, Some(spent.clone()));
        let carried = carried.then_some(Outcome::SecretUseDenied { reason: None });
        let reasons: Vec<_> = carried.into_iter().chain([spent]).collect();
        assert_eq!(collected.refusals, reasons);
    }
    assert_eq!(fake.seen().len(), 2);
}

/// A short value that is also the pinned origin's port, or that a placeholder could contain,
/// never makes the session refuse a request without it. Such a value is Tier L, so its
/// credential requests are not compared with it at all (§7.11 Tier L: every comparison would
/// count against N_try): one carrying it reaches the pinned origin, which holds the credential,
/// and the gate only as a digest. R3: a value spelled inside a fixed placeholder prefix (`rt`,
/// `placeholder`) still mounts and completes a request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_value_refuses_only_requests_that_carry_it() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    let port = fake.origin.rsplit(':').next().unwrap().to_owned();
    import(&custodian, &creator, &p, port.as_bytes(), env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut session =
        LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), params(&[])).await;
    assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    let leaked = format!("/resource?pin={port}");
    assert_eq!(session.request(&fake.origin, &leaked).await, 200);
    assert_eq!(fake.seen().len(), 2);
    for value in [&b"rt"[..], b"placeholder"] {
        let (p, clause) =
            pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
        import(&custodian, &creator, &p, value, env.now()).await;
        let facts = grant(&creator, &p, &clause, env.now());
        let mut session =
            LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), params(&[])).await;
        assert_eq!(session.request(&fake.origin, "/resource").await, 200);
        session.tasks.shutdown().await;
    }
}

/// R2 (§7.11 Tier L): nothing a session does depends on whether a request carries a Tier L
/// value, since no request is compared with it, each comparison spending one of N_try. Against a
/// four-digit value, with a gate refusing every request, twelve wrong candidates and the right
/// one, sent to the pinned origin and to another one, all reach the gate as an origin and a
/// digest and come back alike; no echo is reported and no use or destination call happens. N_try
/// is untouched: once the gate permits, all five checks are left for uses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn candidate_requests_show_nothing_before_an_admitted_comparison() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let other = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(
        &ca,
        &[&fake.origin, &other.origin],
        env.clock.clone(),
    ));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    import(&custodian, &creator, &p, b"4271", env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut session =
        LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), params(&[])).await;
    session
        .refusing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let candidates: Vec<String> = (0..12)
        .map(|n| format!("{:04}", 1000 + n))
        .chain(["4271".to_owned()])
        .collect();
    for origin in [&fake.origin, &other.origin] {
        let before = session.emitted.load(std::sync::atomic::Ordering::SeqCst);
        let mut outcomes = BTreeSet::new();
        for candidate in &candidates {
            let path = format!("/resource?pin={candidate}");
            outcomes.insert(session.request_full(origin, &path).await);
        }
        assert_eq!(outcomes.len(), 1, "{origin}: {outcomes:?}");
        let (status, _) = outcomes.into_iter().next().unwrap();
        assert_eq!(status, 403);
        let emitted = session.emitted.load(std::sync::atomic::Ordering::SeqCst) - before;
        assert_eq!(emitted, 13, "{origin}");
    }
    let collected = session.collector.collect(&b""[..]).await.unwrap();
    assert!(collected.echoes.is_empty(), "no comparison result shows");
    assert_eq!(fake.seen().len() + other.seen().len(), 0);
    session
        .refusing
        .store(false, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..5 {
        assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    }
    let (status, body) = session.request_full(&fake.origin, "/resource").await;
    assert_eq!(
        (status, String::from_utf8(body).unwrap()),
        (403, n_try_refusal())
    );
    assert_eq!(fake.seen().len(), 5);
    session.tasks.shutdown().await;
}

/// B3 (§7.11 scrubbing): the common encodings include hexadecimal in either letter case and URL
/// encoding with any byte escaped in either case. A request carrying the value in mixed-case
/// hexadecimal, or partly or wholly percent-encoded, is refused before the gate sees it, and the
/// same spellings in the tool's output come back as the handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_spelling_of_hex_and_url_encoding_is_recognized() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    // Leading letters whose hexadecimal has letters too ('z' is 7a, 'k' 6b), so case can vary.
    let value = format!("zjzk{}", data_encoding::HEXLOWER.encode(&random32()));
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut session =
        LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), params(&[])).await;
    // Every other hexadecimal letter in upper case: neither the lower- nor the upper-case form.
    let mut upper = false;
    let mixed_hex: String = data_encoding::HEXLOWER
        .encode(value.as_bytes())
        .chars()
        .map(|c| {
            if !c.is_ascii_alphabetic() {
                return c;
            }
            upper = !upper;
            if upper { c.to_ascii_uppercase() } else { c }
        })
        .collect();
    assert!(
        mixed_hex != data_encoding::HEXLOWER.encode(value.as_bytes())
            && mixed_hex != data_encoding::HEXUPPER.encode(value.as_bytes())
    );
    let percent = |every: usize| -> String {
        value
            .bytes()
            .enumerate()
            .map(|(i, b)| match (i % every, i % 2) {
                (0, 0) => format!("%{b:02X}"),
                (0, _) => format!("%{b:02x}"),
                _ => char::from(b).to_string(),
            })
            .collect()
    };
    let variants = [mixed_hex, percent(3), percent(1)];
    for variant in &variants {
        assert!(!variant.contains(&value));
        let path = format!("/resource?v={variant}");
        assert_eq!(session.request(&fake.origin, &path).await, 403, "{variant}");
    }
    assert_eq!(session.emitted.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    let output = format!("{} {} {}\n", variants[0], variants[1], variants[2]);
    let collected = session.collector.collect(output.as_bytes()).await.unwrap();
    let handle = p.handle.to_string();
    assert_eq!(
        String::from_utf8(collected.output).unwrap(),
        format!("{handle} {handle} {handle}\n")
    );
    assert!(!collected.echoes.is_empty());
    session.tasks.shutdown().await;
}

/// §7.11 Tier L: scrubbing the tool's output compares it with the whole value, so against a
/// low-entropy value it is one check, counted against N_try and the rate, whose result shows only
/// as a whole. A list of every four-digit candidate comes back as the handle alone, recorded as an
/// echo, so which candidate matched never shows; and the lineage then compares nothing more: the
/// next use is refused `bound-violated: N_try` before it reaches the destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_value_is_compared_with_tool_output_only_as_a_whole() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    import(&custodian, &creator, &p, b"4271", env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut session =
        LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), params(&[])).await;
    assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    let candidates: String = (0..10_000).map(|n| format!("{n:04}\n")).collect();
    let collected = session
        .collector
        .collect(candidates.as_bytes())
        .await
        .unwrap();
    assert_eq!(collected.output, p.handle.to_string().into_bytes());
    assert!(
        collected
            .echoes
            .first()
            .expect("recorded as an echo")
            .statement
            .echo_detected
    );
    let (status, body) = session.request_full(&fake.origin, "/resource").await;
    assert_eq!(
        (status, String::from_utf8(body).unwrap()),
        (403, n_try_refusal())
    );
    assert_eq!(fake.seen().len(), 1);
    // The use count is the one use's alone.
    assert_eq!(
        custodian
            .explain(p.handle)
            .await
            .unwrap()
            .handle
            .budget_remaining(),
        Some(4)
    );
    session.tasks.shutdown().await;
}

/// What the tool sees when a Tier L lineage admits no further comparison.
fn n_try_refusal() -> String {
    Outcome::BoundViolated {
        parameter: rtk_types::Param::NTry,
    }
    .to_string()
}

/// R4 (§7.11 Tier L; bounds table: N_try at most 10): an ordinary use of a Tier L value releases
/// its response and the tool's output, each checked once: holding no encoding of the value, they
/// come back unchanged, headers and all (B6: a UTF-8 header value too), to the gate and the tool.
/// A check is counted from public facts alone, one attempt whatever the release's length. B1: at
/// most N_try checks are admitted, each of one candidate, so the recovery bound is
/// N_try · 2^−H: after one use and its output, three more uses are admitted (N_try = 5), and the next is refused `bound-violated: N_try` before the destination sees it.
/// Output can then no longer be checked and is refused alike, whether or not it holds the
/// value.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_use_releases_ordinary_output_one_check_at_a_time() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| {
        Reply::Raw(
            200,
            vec![
                ("x-order", "o-17".to_owned()),
                ("x-note", "café".to_owned()),
            ],
            b"{\"orders\":3}".to_vec(),
        )
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    import(&custodian, &creator, &p, b"4271", env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut session =
        LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), params(&[])).await;
    let (status, headers, body) = session.respond(&fake.origin, "/resource").await;
    assert_eq!((status, body.as_slice()), (200, &b"{\"orders\":3}"[..]));
    let (released, echo) = session.released(0).await;
    assert!(!echo);
    assert_eq!(released.body, b"{\"orders\":3}");
    for header in [("x-order", "o-17"), ("x-note", "café")] {
        let header = (header.0.to_owned(), header.1.to_owned());
        assert!(headers.contains(&header), "{header:?}");
        assert!(released.headers.contains(&header), "{header:?}");
    }
    let collected = session
        .collector
        .collect(&b"orders: 3\n"[..])
        .await
        .unwrap();
    assert_eq!(collected.output, b"orders: 3\n");
    assert!(collected.echoes.is_empty());
    // The last three of the five admitted checks, then the first refused one.
    for _ in 0..3 {
        assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    }
    let (status, body) = session.request_full(&fake.origin, "/resource").await;
    assert_eq!(
        (status, String::from_utf8(body).unwrap()),
        (403, n_try_refusal())
    );
    assert_eq!(fake.seen().len(), 4);
    for output in [&b"orders: 3\n"[..], b"pin 4271\n"] {
        assert_eq!(
            session
                .collector
                .collect(output)
                .await
                .err()
                .unwrap()
                .outcome,
            Outcome::BoundViolated {
                parameter: rtk_types::Param::NTry
            }
        );
    }
    session.tasks.shutdown().await;
}

/// A destination that reflects every comma-separated candidate of the request's `c` query, in
/// its body and as response header names, and never reads the credential.
async fn reflecting(ca: &rtk_testkit::TestCa) -> Fake {
    Fake::start(ca, |seen| {
        let list = seen
            .path
            .split_once("?c=")
            .map(|(_, list)| list.to_owned())
            .unwrap_or_default();
        let headers = list
            .split(',')
            .filter(|candidate| !candidate.is_empty())
            .map(|candidate| {
                let name: &'static str = Box::leak(candidate.to_owned().into_boxed_str());
                (name, "1".to_owned())
            })
            .collect();
        Reply::Raw(200, headers, list.into_bytes())
    })
    .await
}

/// R2 (§7.11 Tier L: any operation comparing an agent-supplied candidate with the whole value
/// counts against N_try and the rate): a pinned destination that reflects the tool's guesses
/// hands custody candidates to check. Its response is one check, admitted with the use. Holding
/// the value anywhere (here as one of thirteen candidates, in the body and as a header name), it
/// reaches the gate and the tool as the handle alone, with its status, recorded as an echo, so
/// which candidate matched never shows; the lineage then compares nothing more: the next use is
/// refused `bound-violated: N_try` before the destination is called, and the tool's output is
/// withheld whole, uncompared. Thirteen wrong candidates come back unchanged, and the next use is
/// admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reflected_candidates_leave_a_tier_l_response_only_as_a_whole() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = reflecting(&ca).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let wrong: Vec<String> = (1000..1013).map(|n| n.to_string()).collect();
    // Two values, so that each case has a lineage of its own.
    for (value, candidates, matched) in [
        (
            "4271",
            wrong[..12]
                .iter()
                .cloned()
                .chain(["4271".to_owned()])
                .collect::<Vec<_>>(),
            true,
        ),
        ("5382", wrong.clone(), false),
    ] {
        let (p, clause) =
            pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
        import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
        let facts = grant(&creator, &p, &clause, env.now());
        let mut session =
            LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), params(&[])).await;
        let seen = fake.seen().len();
        let list = candidates.join(",");
        let (status, headers, body) = session
            .respond(&fake.origin, &format!("/resource?c={list}"))
            .await;
        let (released, echo) = session.released(0).await;
        assert_eq!((status, released.status, echo), (200, 200, matched));
        if matched {
            let handle = p.handle.to_string().into_bytes();
            assert_eq!((&body, &released.body), (&handle, &handle));
            assert!(released.headers.is_empty());
            assert!(!headers.iter().any(|(name, _)| candidates.contains(name)));
        } else {
            assert_eq!(
                (&body, &released.body),
                (&list.clone().into_bytes(), &list.into_bytes())
            );
            for candidate in &candidates {
                assert!(headers.iter().any(|(name, _)| name == candidate));
                assert!(released.headers.iter().any(|(name, _)| name == candidate));
            }
        }
        let (status, body) = session.request_full(&fake.origin, "/resource?c=1000").await;
        if matched {
            assert_eq!(
                (status, String::from_utf8(body).unwrap()),
                (403, n_try_refusal())
            );
            assert_eq!(fake.seen().len(), seen + 1);
            let collected = session
                .collector
                .collect(&b"1000 4271\n"[..])
                .await
                .unwrap();
            assert_eq!(collected.output, p.handle.to_string().into_bytes());
        } else {
            assert_eq!(status, 200);
            assert_eq!(fake.seen().len(), seen + 2);
        }
        session.tasks.shutdown().await;
    }
}

/// B2 (§7.11 Tier L): checks admitted together are released one at a time. Three sessions of one
/// Tier L value each send a guess list to a pinned reflector that holds its answers, so all
/// three uses are admitted and sent before any response returns. The first response released
/// holds the value: it reaches the gate and the tool as the handle and ends the lineage's
/// comparisons. The two released after it, one without the value and one with it, come back as
/// the handle too, uncompared and with no echo, so neither shows whether it matched; and no
/// further use is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrently_admitted_tier_l_checks_are_released_one_at_a_time() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let held: Arc<[Arc<tokio::sync::Notify>; 3]> =
        Arc::new(std::array::from_fn(
            |_| Arc::new(tokio::sync::Notify::new()),
        ));
    let fake = Fake::start(&ca, {
        let held = held.clone();
        move |seen| {
            let (path, list) = seen.path.split_once("?c=").unwrap_or((&seen.path, ""));
            let reply = Reply::Raw(200, vec![], list.as_bytes().to_vec());
            match path
                .strip_prefix("/resource/")
                .and_then(|k| k.parse::<usize>().ok())
            {
                Some(k) if k < 3 => Reply::Wait(held[k].clone(), Box::new(reply)),
                _ => reply,
            }
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    import(&custodian, &creator, &p, b"4271", env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut sessions = Vec::new();
    for _ in 0..3 {
        sessions.push(
            LiveSession::start(
                &env,
                &custodian,
                1,
                &p,
                &clause,
                Some(facts.clone()),
                params(&[]),
            )
            .await,
        );
    }
    let lists = ["1000,1001,4271", "1002,1003,4271", "1004,1005,1006"];
    let mut pending = Vec::new();
    for (k, session) in sessions.iter_mut().enumerate() {
        let mut client = proxy_client(&session.info, &fake.origin, &mut session.tasks).await;
        let (origin, placeholder) = (fake.origin.clone(), session.info.placeholder.clone());
        let path = format!("/resource/{k}?c={}", lists[k]);
        pending.push(tokio::spawn(async move {
            proxy_get(&mut client, &origin, &path, &placeholder).await
        }));
    }
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while fake.seen().len() < 3 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all three uses admitted and sent before any response");
    let handle = p.handle.to_string().into_bytes();
    // The match first, then the list without the value, then the other match.
    for (k, echo) in [(0, true), (2, false), (1, false)] {
        held[k].notify_one();
        let (status, _, body) = (&mut pending[k]).await.unwrap();
        assert_eq!((status, &body), (200, &handle), "response {k}");
        let (released, echoed) = sessions[k].released(0).await;
        assert_eq!((&released.body, echoed), (&handle, echo), "response {k}");
    }
    let (status, body) = sessions[0].request_full(&fake.origin, "/resource").await;
    assert_eq!(
        (status, String::from_utf8(body).unwrap()),
        (403, n_try_refusal())
    );
    assert_eq!(fake.seen().len(), 3);
    for mut session in sessions {
        session.tasks.shutdown().await;
    }
}

/// One request through a fresh live session of `clause`, which then ends: the status and body
/// the tool saw.
#[allow(clippy::too_many_arguments)]
async fn one_request(
    env: &Env,
    custodian: &Custodian,
    p: &UsePolicy,
    clause: &UseClause,
    facts: &GrantFacts,
    origin: &str,
    path: &str,
) -> (u16, Vec<u8>) {
    let mut session = LiveSession::start(
        env,
        custodian,
        1,
        p,
        clause,
        Some(facts.clone()),
        params(&[]),
    )
    .await;
    let answer = session.request_full(origin, path).await;
    session.tasks.shutdown().await;
    answer
}

/// B5 (§7.11 Tier L; bounds table: N_try per lineage lifetime; §7.11 rollback protection): a
/// detected restore ends every Tier L lineage's comparisons. With no use count to stop it, a
/// snapshot taken after one check, before a match, is restored after the match: its count would
/// still admit checks, but the restored custodian admits none, and the next use is refused
/// `bound-violated: N_try` before the destination sees it, after an ordinary restart too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detected_restore_ends_tier_l_comparisons() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = reflecting(&ca).await;
    let open = || async {
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let custodian = open().await;
    let creator = Creator::new(1);
    let (mut p, clause) =
        pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    p.budget = rtk_secrets::budget::BudgetPolicy {
        carry: None,
        grown: None,
        mode: rtk_secrets::budget::BudgetMode::None,
        count: None,
        slices: Vec::new(),
    };
    import(&custodian, &creator, &p, b"4271", env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let request = |custodian: Custodian, path: &'static str| {
        let (env, p, clause, facts, origin) = (&env, &p, &clause, &facts, fake.origin.clone());
        async move { one_request(env, &custodian, p, clause, facts, &origin, path).await }
    };
    assert_eq!(
        request(custodian, "/resource?c=1000").await,
        (200, b"1000".to_vec())
    );
    let before_match = env.snapshot().await;
    let handle = p.handle.to_string().into_bytes();
    assert_eq!(
        request(open().await, "/resource?c=4271").await,
        (200, handle)
    );
    env.restore(&before_match).await;
    let refused = (403, n_try_refusal().into_bytes());
    assert_eq!(request(open().await, "/resource?c=1000").await, refused);
    env.closed().await;
    assert_eq!(request(open().await, "/resource?c=1000").await, refused);
    assert_eq!(fake.seen().len(), 2);
}

/// B2 and R7-B3 (§7.11, the fingerprint register: a register state rolled back below the
/// anchored head is detected, and the custodian halts rather than minting against a stale
/// register): after a detected restore nothing is registered against the restored register. The
/// snapshot is taken before a Tier L lineage is registered, and a match then ends its
/// comparisons. After the restore its original sealed message is refused `policy-denied` at the
/// registration boundary, so the lineage is not registered afresh with a new count and its
/// handle stays unknown (`not-found`); a fresh ingestion by the same creator is refused
/// `policy-denied` too, and so is the activation ceremony of an import put before the snapshot.
/// The destination sees nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_custodian_registers_nothing_again() {
    use rtk_custodian::protocol::IngestAnswer;
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = reflecting(&ca).await;
    let open = || async {
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let custodian = open().await;
    let creator = Creator::new(1);
    let (waiting, _) =
        pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    let request = creator.request(
        &waiting,
        rtk_proto::IngestOrigin::Import,
        custodian.identity().custodian_key,
        4,
        env.now(),
    );
    let put = custodian
        .put(
            &creator.context(),
            request,
            zeroize::Zeroizing::new(b"1609".to_vec()),
        )
        .await;
    assert!(
        matches!(put, IngestAnswer::PendingActivation { .. }),
        "{put:?}"
    );
    drop(custodian);
    let before_registration = env.snapshot().await;
    let custodian = open().await;
    let (mut p, clause) =
        pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    p.budget = rtk_secrets::budget::BudgetPolicy {
        carry: None,
        grown: None,
        mode: rtk_secrets::budget::BudgetMode::None,
        count: None,
        slices: Vec::new(),
    };
    let payload = import_payload(&custodian, &creator, &p, b"4271", env.now()).await;
    let facts = || creator.facts(rtk_proto::IngestOrigin::Import);
    custodian.accept(payload.clone(), facts()).await.unwrap();
    let grant = grant(&creator, &p, &clause, env.now());
    assert_eq!(
        one_request(
            &env,
            &custodian,
            &p,
            &clause,
            &grant,
            &fake.origin,
            "/resource?c=4271"
        )
        .await,
        (200, p.handle.to_string().into_bytes())
    );
    drop(custodian);
    env.restore(&before_registration).await;
    let custodian = open().await;
    assert_eq!(
        custodian
            .accept(payload, facts())
            .await
            .unwrap_err()
            .outcome,
        Outcome::PolicyDenied
    );
    let cell = Cell::register(&custodian, env.now()).await;
    let answer = custodian
        .use_secret(cell.call(
            &creator,
            &p,
            &clause.name,
            &params(&[]),
            UseEffect::Internal,
            None,
            env.now(),
        ))
        .await;
    assert_eq!(refusal(&answer), Outcome::NotFound);
    let (fresh, _) = pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    let request = creator.request(
        &fresh,
        rtk_proto::IngestOrigin::Import,
        custodian.identity().custodian_key,
        4,
        env.now(),
    );
    let ingested = custodian
        .put(
            &creator.context(),
            request,
            zeroize::Zeroizing::new(b"8352".to_vec()),
        )
        .await;
    assert!(
        matches!(ingested, IngestAnswer::Refused(Outcome::PolicyDenied)),
        "{ingested:?}"
    );
    let device = device_key();
    let activated = custodian
        .activate(
            &creator.context(),
            waiting.handle,
            &creator.confirm_with_grants(&device, &waiting, &[], env.now()),
            &device.verifying_key(),
            &[],
        )
        .await;
    assert!(
        matches!(activated, IngestAnswer::Refused(Outcome::PolicyDenied)),
        "{activated:?}"
    );
    assert_eq!(fake.seen().len(), 1);
}

/// Round 7b and R7-B3 (§7.11: restoration cannot re-spend, and a custodian that detects its
/// own restoration discards every partitioned slice it holds; the §7.11 use flow refuses a slice
/// with no use left `secret-budget-exhausted`; the register halt): a counted budget spends
/// nothing more after a detected restore. The snapshot is taken after the handle is registered
/// and before its two uses reach the destination. After the restore its next use is refused
/// `secret-budget-exhausted`; its original sealed message, which would register its version
/// again, is refused `policy-denied` at the registration boundary; and the next use, after an
/// ordinary restart too, is still refused `secret-budget-exhausted` before the destination sees
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_count_spends_nothing() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| {
        Reply::Json(
            200,
            json!({"id": "o1", "status": "paid", "total_cents": 4200, "items": ["sku-1"], "request_id": "r1"}),
        )
    })
    .await;
    let open = || async {
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("acme-http"));
        Custodian::open(config).await.unwrap()
    };
    let custodian = open().await;
    let creator = Creator::new(1);
    let mut clause = bound(
        "acme-http",
        "get_order",
        "acme",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E1,
    );
    clause.parameters = BTreeMap::from([("order".into(), ParameterRule::Text { max_bytes: 32 })]);
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        Some(2),
        env.now(),
    );
    // An issuer-shaped bearer key, far above Tier L: only the count limits its uses.
    let key = format!("acme_{}", data_encoding::HEXLOWER.encode(&random16()));
    let payload = import_payload(&custodian, &creator, &p, key.as_bytes(), env.now()).await;
    let facts = || creator.facts(rtk_proto::IngestOrigin::Import);
    custodian.accept(payload.clone(), facts()).await.unwrap();
    drop(custodian);
    let registered = env.snapshot().await;
    let get = |custodian: Custodian| {
        let (env, creator, p, clause) = (&env, &creator, &p, &clause);
        async move {
            let cell = Cell::register(&custodian, env.now()).await;
            let call = cell.call(
                creator,
                p,
                &clause.name,
                &params(&[("order", text("o1"))]),
                UseEffect::Internal,
                None,
                env.now(),
            );
            let answer = custodian.use_secret(call).await;
            (custodian, answer)
        }
    };
    let (custodian, first) = get(open().await).await;
    done(&first);
    let (custodian, second) = get(custodian).await;
    done(&second);
    let (custodian, third) = get(custodian).await;
    assert_eq!(refusal(&third), Outcome::SecretBudgetExhausted);
    assert_eq!(fake.seen().len(), 2);
    drop(custodian);
    env.restore(&registered).await;
    let (custodian, restored) = get(open().await).await;
    assert_eq!(refusal(&restored), Outcome::SecretBudgetExhausted);
    assert_eq!(
        custodian
            .accept(payload, facts())
            .await
            .unwrap_err()
            .outcome,
        Outcome::PolicyDenied
    );
    let (custodian, again) = get(custodian).await;
    assert_eq!(refusal(&again), Outcome::SecretBudgetExhausted);
    drop(custodian);
    env.closed().await;
    let (_, restarted) = get(open().await).await;
    assert_eq!(refusal(&restarted), Outcome::SecretBudgetExhausted);
    assert_eq!(
        fake.seen().len(),
        2,
        "the destination saw the budget's two uses"
    );
}

/// B4 (§7.11 scrubbing: every match is recorded as `secret-echo-detected`): a typed use whose
/// parameter names a Tier L value is refused, and its echo record, the handle's echo state and
/// the end of the lineage's comparisons are committed together before the refusal shows. With
/// the session ended and custody restarted, and no output ever collected, the use ledger holds
/// that echo, the handle advises rotation at the source, and the next typed use is refused at its
/// parameters, before the gate sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typed_match_is_recorded_before_its_refusal_shows() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let key = "acme_42";
    let fake = Fake::start(&ca, |_| {
        Reply::Json(200, json!({"id": "o1", "status": "paid"}))
    })
    .await;
    let open = || async {
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        Custodian::open(config).await.unwrap()
    };
    let custodian = open().await;
    let creator = Creator::new(1);
    let mut get_order = bound(
        "acme-http",
        "get_order",
        "acme",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E1,
    );
    get_order.parameters =
        BTreeMap::from([("order".into(), ParameterRule::Text { max_bytes: 32 })]);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![get_order.clone()],
        None,
        env.now(),
    );
    p.acknowledgments.reveal_equivalent = true;
    import(&custodian, &creator, &p, key.as_bytes(), env.now()).await;
    let facts = grant(&creator, &p, &get_order, env.now());
    let typed =
        |order: &str| json!({"use": get_order.name, "parameters": {"order": order}}).to_string();
    let mut session = LiveSession::start(
        &env,
        &custodian,
        1,
        &p,
        &get_order,
        Some(facts.clone()),
        params(&[]),
    )
    .await;
    let (status, body) = session.typed(&typed(key)).await;
    assert_eq!(
        (status, String::from_utf8(body).unwrap()),
        (403, "secret-use-denied".to_owned())
    );
    session.tasks.shutdown().await;
    drop((session, custodian));
    env.closed().await;
    let custodian = open().await;
    let explained = custodian.explain(p.handle).await.unwrap();
    assert!(
        explained.ledger.iter().any(|entry| {
            let entry = &entry.statement;
            entry.echo_detected
                && matches!(entry.event, rtk_custodian::LedgerEvent::Echo)
                && entry.destination == "tool request"
        }),
        "the echo is in the use ledger"
    );
    assert!(
        explained
            .advice
            .iter()
            .any(|advice| advice.starts_with(rtk_custodian::lifecycle::ROTATE_AT_SOURCE))
    );
    let mut session = LiveSession::start(
        &env,
        &custodian,
        1,
        &p,
        &get_order,
        Some(facts),
        params(&[]),
    )
    .await;
    let (status, body) = session.typed(&typed("o1")).await;
    assert_eq!(
        (status, String::from_utf8(body).unwrap()),
        (403, n_try_refusal())
    );
    assert_eq!(session.emitted.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(fake.seen().len(), 0);
    session.tasks.shutdown().await;
}

/// R5 (§17.5: the endpoint never receives a secret value; §7.11: responses are scanned for the
/// value and its common encodings): a destination returns the credential as a response header
/// name. The header is dropped before the response leaves custody and the echo is recorded; the
/// gate and the tool receive the rest of the response, and nothing carrying the value.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_response_header_named_by_the_value_never_leaves_custody() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let value = data_encoding::HEXLOWER.encode(&random32());
    let fake = Fake::start(&ca, {
        let name: &'static str = Box::leak(value.clone().into_boxed_str());
        move |_| {
            Reply::Raw(
                200,
                vec![(name, "1".to_owned()), ("x-kept", "yes".to_owned())],
                b"ok".to_vec(),
            )
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut session =
        LiveSession::start(&env, &custodian, 1, &p, &clause, Some(facts), params(&[])).await;
    let (status, headers, body) = session.respond(&fake.origin, "/resource").await;
    assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
    assert!(headers.contains(&("x-kept".to_owned(), "yes".to_owned())));
    assert!(!headers.iter().any(|(name, _)| name.contains(&value)));
    let (released, echo) = session.released(0).await;
    assert!(echo, "recorded as an echo");
    assert!(
        released
            .headers
            .contains(&("x-kept".to_owned(), "yes".to_owned()))
    );
    assert!(
        !released
            .headers
            .iter()
            .any(|(name, _)| name.contains(&value))
    );
    for answer in session.answers.lock().unwrap().iter() {
        no_value(answer, value.as_bytes());
    }
    session.tasks.shutdown().await;
}

/// R3 and B3 (§7.11: Tier L mediated injection names no minimum length; H is conditional on
/// everything public): every printable one-byte value opens its sessions, and its placeholders
/// tell nothing of it. They are drawn independently of the value: over 64 sessions each, those
/// of `r` and of `p`, whose encodings begin with different characters (worked out by hand: `r`,
/// `7`, `c`, `y` and `p`, `7`, `c`, `w`), both use every one of the 36 letters and digits. A
/// placeholder that by chance contains an encoding of a short Tier L value (`jh`: `jh`, `6a68`,
/// `am`, `po`, `qa`) is never part of a match: the tool's output carrying it comes back
/// unchanged. B1: only a match lying wholly inside the placeholder is exempt; one crossing
/// either of its edges, raw or URL-encoded, is found.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_byte_value_opens_every_session() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"done".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let key = Cell::register(&custodian, env.now())
        .await
        .key
        .verifying_key();
    for value in b'!'..=b'~' {
        let (p, clause) =
            pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
        import(&custodian, &creator, &p, &[value], env.now()).await;
        let sessions = if matches!(value, b'r' | b'p') { 64 } else { 2 };
        let mut spelled = BTreeSet::new();
        for _ in 0..sessions {
            let proxy = output_session(&custodian, p.handle, &clause.name, key, p.expires)
                .await
                .unwrap_or_else(|error| panic!("value {:?}: {error:?}", char::from(value)));
            spelled.extend(proxy.info().placeholder.chars());
        }
        if sessions == 64 {
            assert_eq!(
                spelled,
                ('a'..='z').chain('0'..='9').collect(),
                "value {:?}",
                char::from(value)
            );
        }
    }
    let (p, clause) = pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
    import(&custodian, &creator, &p, b"jh", env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let encodings = ["jh", "6a68", "am", "po", "qa"];
    let mut session = None;
    for _ in 0..256 {
        let opened = LiveSession::start(
            &env,
            &custodian,
            1,
            &p,
            &clause,
            Some(facts.clone()),
            params(&[]),
        )
        .await;
        if encodings
            .iter()
            .any(|encoding| opened.info.placeholder.contains(encoding))
        {
            session = Some(opened);
            break;
        }
    }
    let mut session = session.expect("a placeholder containing an encoding of `jh`");
    assert_eq!(session.request(&fake.origin, "/resource").await, 200);
    let output = format!("CREDENTIAL={}\n", session.info.placeholder);
    let collected = session.collector.collect(output.as_bytes()).await.unwrap();
    assert_eq!(collected.output, output.into_bytes());
    assert!(collected.echoes.is_empty());
    session.tasks.shutdown().await;
    // B1: a match crossing either edge of the placeholder is a match like any other, raw (`ji`
    // ending at its first character, `jm` starting at its last) or URL-encoded (`%6an` for `jn`,
    // `j%6f` for `jo`). Each is its lineage's first match: the tool's output comes back as the
    // handle, with its echo record. (The values' encodings occur in no standard reply header,
    // all of which a Tier L check reads.)
    for (value, before, after) in [
        (b"ji", "j", ""),
        (b"jm", "", "m"),
        (b"jn", "%6a", ""),
        (b"jo", "", "%6f"),
    ] {
        // The placeholder supplies the rest of the value: its second character first, after
        // the beginning written before it, or its first character last, before the rest.
        let fits = |placeholder: &str| {
            if before.is_empty() {
                placeholder.ends_with(char::from(value[0]))
            } else {
                placeholder.starts_with(char::from(value[1]))
            }
        };
        let (p, clause) =
            pass_through_policy(&custodian, &creator, fake.destination(), 100, env.now());
        import(&custodian, &creator, &p, value, env.now()).await;
        let facts = grant(&creator, &p, &clause, env.now());
        let mut session = None;
        for _ in 0..512 {
            let opened = LiveSession::start(
                &env,
                &custodian,
                1,
                &p,
                &clause,
                Some(facts.clone()),
                params(&[]),
            )
            .await;
            if fits(&opened.info.placeholder) {
                session = Some(opened);
                break;
            }
        }
        let mut session = session.expect("a placeholder with the edge the case needs");
        assert_eq!(session.request(&fake.origin, "/resource").await, 200);
        let output = format!("CREDENTIAL={before}{}{after}\n", session.info.placeholder);
        let collected = session.collector.collect(output.as_bytes()).await.unwrap();
        assert_eq!(
            collected.output,
            p.handle.to_string().into_bytes(),
            "{output}"
        );
        assert_eq!(collected.echoes.len(), 1, "{output}");
        session.tasks.shutdown().await;
    }
}

/// §7.11 scrubbing for a structured credential: an AWS re-signing session's tool output is
/// scanned for the secret-access key and the session token on their own (and their encodings),
/// as the adapter scrubs its own responses, not only for the stored triple.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_aws_session_scrubs_each_credential_component_from_tool_output() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |_| Reply::Raw(200, vec![], b"stored".to_vec())).await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("aws-sigv4"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "aws-sigv4",
        "request",
        "aws-sigv4",
        fake.destination(),
        MraClass::Mra4,
        EffectClass::E3,
    );
    clause.parameters = BTreeMap::from([
        ("region".into(), fixed("us-east-1")),
        ("service".into(), fixed("s3")),
    ]);
    content_rule(&mut clause);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        Some(3),
        env.now(),
    );
    p.acknowledgments.reveal_equivalent = true;
    let access = ["AK", "IDRTKCOMPONENT1"].concat();
    let secret = data_encoding::HEXLOWER.encode(&random32());
    let token = data_encoding::BASE64.encode(&random32());
    let value = format!("{access}\n{secret}\n{token}").into_bytes();
    import(&custodian, &creator, &p, &value, env.now()).await;
    let facts = grant(&creator, &p, &clause, env.now());
    let mut session = LiveSession::start(
        &env,
        &custodian,
        1,
        &p,
        &clause,
        Some(facts),
        params(&[("region", text("us-east-1")), ("service", text("s3"))]),
    )
    .await;
    assert_eq!(
        session
            .request(&fake.origin, "/examplebucket/test.txt")
            .await,
        200
    );
    assert_eq!(fake.seen().len(), 1);
    let printed = format!(
        "key={secret} token={token} key64={}\n",
        data_encoding::BASE64.encode(secret.as_bytes())
    );
    let collected = session.collector.collect(printed.as_bytes()).await.unwrap();
    let output = String::from_utf8(collected.output).unwrap();
    let key64 = data_encoding::BASE64.encode(secret.as_bytes());
    assert!(
        !output.contains(&secret) && !output.contains(&token) && !output.contains(&key64),
        "{output}"
    );
    assert_eq!(output.matches(&p.handle.to_string()).count(), 3, "{output}");
    assert!(
        collected
            .echoes
            .first()
            .expect("an echo record")
            .statement
            .echo_detected
    );
    session.tasks.shutdown().await;
}

fn client_identity() -> (
    rtk_net::tls::TlsIdentity,
    rustls::pki_types::CertificateDer<'static>,
) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["gate.test".into()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let certificate = params.self_signed(&key).unwrap();
    let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![certificate.der().clone()],
        zeroize::Zeroizing::new(key.serialize_der()),
    )
    .unwrap();
    (identity, certificate.der().clone())
}

/// The one use of a signing key held on another machine.
fn remote_signing() -> UseClause {
    let mut clause = bound(
        "jwt",
        "sign_jwt",
        "jwt",
        executable(),
        MraClass::Mra1,
        EffectClass::E1,
    );
    clause.parameters = BTreeMap::from([
        ("iss".into(), fixed("remote-issuer")),
        ("aud".into(), fixed("remote-audience")),
        ("kid".into(), fixed("remote-key")),
        ("sub".into(), ParameterRule::Text { max_bytes: 256 }),
        ("scope".into(), ParameterRule::Text { max_bytes: 512 }),
        (
            "lifetime_s".into(),
            ParameterRule::Integer { min: 1, max: 60 },
        ),
    ]);
    clause
}

/// DMN-17.5-REMOTE-CUSTODIAN: real mutually authenticated TLS and a verified SC-1
/// statement precede each call. Only public key material and a typed JWT reach the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_use_checks_both_tls_peers_and_the_custodian_identity() {
    use rtk_custodian::remote::{RemoteClient, serve_remote};
    use rtk_net::tls::{SpkiPin, SpkiPins, TlsIdentity, TrustRoots};
    let env = Env::new();
    let mut config = env.config();
    config.conformance.constructions = vec!["remote-use-api".into()];
    config
        .reviewed_adapters
        .extend([reviewed("jwt"), reviewed("webhook-verify")]);
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let clause = remote_signing();
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::SigningKey,
        vec![clause.clone()],
        Some(2),
        env.now(),
    );
    let request = creator.request(
        &p,
        rtk_proto::IngestOrigin::Generate,
        custodian.identity().custodian_key,
        0,
        env.now(),
    );
    let rtk_custodian::protocol::IngestAnswer::Sealed {
        payload,
        public: Some(public),
        ..
    } = custodian
        .generate(
            &creator.context(),
            request,
            rtk_custodian::protocol::GenerateSpec::Ed25519SigningKey,
        )
        .await
    else {
        panic!("generated public key")
    };
    custodian
        .accept(payload, creator.facts(rtk_proto::IngestOrigin::Generate))
        .await
        .unwrap();
    // Both credentials are provisioned locally. Once serving remotely,
    // this installation requires independent evidence for another principal.
    let mac = random32();
    let mut verify = bound(
        "webhook-verify",
        "verify",
        "standard-webhooks-hmac",
        executable(),
        MraClass::Mra3,
        EffectClass::E1,
    );
    verify.charged = true;
    verify.response_alphabet = rtk_secrets::ledger::Charge::bits(2).unwrap();
    verify.parameters = BTreeMap::from([
        ("msg_id".into(), fixed("event1")),
        (
            "timestamp".into(),
            ParameterRule::Integer {
                min: 0,
                max: 17179869184,
            },
        ),
        ("signature".into(), ParameterRule::Text { max_bytes: 2048 }),
    ]);
    content_rule(&mut verify);
    let p2 = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::MacKey,
        vec![verify.clone()],
        Some(1),
        env.now(),
    );
    import(&custodian, &creator, &p2, &mac, env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let ca = rtk_testkit::TestCa::new();
    let server_cert = ca.issue_localhost();
    let server_identity = TlsIdentity::from_pkcs8(
        server_cert.chain(),
        zeroize::Zeroizing::new(server_cert.key_der().secret_der().to_vec()),
    )
    .unwrap();
    let server_pin = SpkiPin::from_certificate(&server_cert.chain()[0]).unwrap();
    let (client_identity, client_cert) = client_identity();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    // Two machines, as each side marks its own: this one stands in for both.
    let machine =
        |id: &'static [u8]| move |name| rtk_identity::HostMark::new(name, Some(id), Some(id));
    let server = custodian.clone();
    let task = tokio::spawn(serve_remote(
        server,
        listener,
        server_identity,
        TrustRoots::Private(vec![client_cert.clone()]),
        vec![SpkiPin::from_certificate(&client_cert).unwrap()],
        machine(b"the custodian's"),
        async {
            let _ = shutdown.await;
        },
    ));
    let pins = || SpkiPins::new(server_pin, vec![SpkiPin([23; 32])]).unwrap();
    let from = |id: &'static [u8]| {
        RemoteClient::new(
            network(&ca, &[&origin], env.clock.clone()),
            &origin,
            &client_identity,
            pins(),
            custodian.identity(),
            machine(id),
        )
        .unwrap()
    };
    let broker =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Broker);
    custodian.pin_feed(broker.verifying_key()).unwrap();
    fixture_feed(&custodian, p.handle, &broker, env.now()).await;
    let mut client = from(b"the agent's");
    rtk_env::failpoints::set("remote.before_greeting", rtk_env::failpoints::Action::Error);
    let interrupted = client.call(GateCall::Conformance, None).await;
    rtk_env::failpoints::remove("remote.before_greeting");
    assert_eq!(
        interrupted.err().unwrap().outcome,
        rtk_types::Outcome::TargetUnavailable
    );
    let (_, unsigned) = client.call(GateCall::Conformance, None).await.unwrap();
    assert!(unsigned.accepted_digest().is_err());
    pin_fixture(&mut client, &client_cert, &custodian, b"the custodian's");
    let (_, seen) = client.call(GateCall::Conformance, None).await.unwrap();
    assert!(seen.separate);
    assert_eq!(
        seen.accepted_digest(),
        Ok(seen.statement.statement.digest().unwrap())
    );
    let statement = &seen.statement.statement;
    assert_eq!(
        statement.earned_once_published,
        rtk_types::CustodianClass::Sc1
    );
    assert!(!statement.attested);
    let published = Some(statement.digest().unwrap());
    let args = params(&[
        ("iss", text("remote-issuer")),
        ("aud", text("remote-audience")),
        ("kid", text("remote-key")),
        ("sub", text("agent")),
        ("scope", text("read")),
        ("lifetime_s", Parameter::Integer(30)),
    ]);
    let make = || {
        GateCall::Use(Box::new(cell.call(
            &creator,
            &p,
            &clause.name,
            &args,
            UseEffect::Internal,
            None,
            env.now(),
        )))
    };
    // SC-1 is withheld from a caller on the custodian's own machine, from one that has not read
    // the statement in KT, and from one that read another statement there.
    let same = from(b"the custodian's");
    let (_, seen) = same.call(GateCall::Conformance, published).await.unwrap();
    assert!(!seen.separate);
    assert!(seen.accepted_digest().is_err());
    for (caller, published) in [
        (&same, published),
        (&client, None),
        (&client, Some([9; 32])),
    ] {
        let (answer, _) = caller.call(make(), published).await.unwrap();
        assert_eq!(
            answer,
            GateAnswer::Refused(rtk_types::Outcome::UnsupportedForRecipient)
        );
        // What it holds can be read all the same.
        let (answer, _) = caller
            .call(GateCall::Explain { handle: p.handle }, published)
            .await
            .unwrap();
        assert!(matches!(answer, GateAnswer::Explained(_)), "{answer:?}");
    }
    let (GateAnswer::Use(answer), _) = client.call(make(), published).await.unwrap() else {
        panic!("typed use")
    };
    let result: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
    let token = result["token"].as_str().unwrap();
    let parts = token.split('.').collect::<Vec<_>>();
    assert_eq!(parts.len(), 3);
    let signature = data_encoding::BASE64URL_NOPAD
        .decode(parts[2].as_bytes())
        .unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&public.try_into().unwrap())
        .unwrap()
        .verify_strict(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
        )
        .unwrap();
    let mut wrong = custodian.identity();
    wrong.statement_key = device_key().verifying_key();
    let wrong = RemoteClient::new(
        network(&ca, &[&origin], env.clock.clone()),
        &origin,
        &client_identity,
        pins(),
        wrong,
        machine(b"the agent's"),
    )
    .unwrap();
    assert!(wrong.call(make(), published).await.is_err());
    assert_eq!(
        custodian
            .explain(p.handle)
            .await
            .unwrap()
            .handle
            .budget_remaining(),
        Some(1)
    );
    // A charged operation deliberately takes a 20-second slot; the remote transport must
    // allow the full slot instead of inheriting a short ordinary HTTP request deadline.
    fixture_feed(&custodian, p2.handle, &broker, env.now()).await;
    let signature = format!(
        "v1,{}",
        data_encoding::BASE64.encode(&rtk_crypto::hmac_sha256(&mac, b"event1.1791000000.{}"))
    );
    let args = content_params(
        b"{}",
        &[
            ("msg_id", text("event1")),
            ("timestamp", Parameter::Integer(1791000000)),
            ("signature", text(&signature)),
        ],
    );
    let call = GateCall::Use(Box::new(cell.call(
        &creator,
        &p2,
        &verify.name,
        &args,
        UseEffect::Internal,
        Some(b"{}"),
        env.now(),
    )));
    let (GateAnswer::Use(answer), _) = client.call(call, published).await.unwrap() else {
        panic!("charged remote answer");
    };
    let projection = rtk_custodian::adapter::harness::compiled("webhook-verify")
        .unwrap()
        .manifest()
        .operation("verify")
        .unwrap()
        .decode_charged(&done(&answer))
        .unwrap();
    assert_eq!(
        projection.get("valid"),
        Some(&rtk_custodian::adapter::ProjectedValue::Boolean(true))
    );
    no_value(&answer, &mac);
    let _ = stop.send(());
    task.await.unwrap().unwrap();
}

/// §7.11 zero-trust table ("breached gate"): a custodian served to another machine seals to nobody
/// but itself on its client's word, also one without a conformance record, which states SC-3.
#[tokio::test]
async fn a_custodian_served_to_another_machine_lets_no_value_out() {
    use rtk_custodian::protocol::IngestAnswer;
    use rtk_net::tls::{SpkiPin, TrustRoots};
    let (env, other) = (Env::new(), Env::new());
    let mut config = env.config();
    config.reviewed_adapters.insert(reviewed("jwt"));
    config.conformance.facts.claimed = rtk_types::CustodianClass::Sc3;
    let custodian = Custodian::open(config).await.unwrap();
    let other = Custodian::open(other.config()).await.unwrap();
    let creator = Creator::new(1);
    let named = other.identity().custodian_key;
    let generated = async || {
        let policy = policy(
            &creator,
            named,
            SecretKind::SigningKey,
            vec![remote_signing()],
            None,
            env.now(),
        );
        let origin = rtk_proto::IngestOrigin::Generate;
        let request = creator.request(&policy, origin, named, 0, env.now());
        let spec = rtk_custodian::protocol::GenerateSpec::Ed25519SigningKey;
        let phone = device_key();
        let mut confirmed = creator
            .confirm_with_grants(&phone, &policy, &[], env.now())
            .statement;
        confirmed.class = rtk_proto::CeremonyClass::SecretActivation;
        let approval = rtk_custodian::ingest::CreationApproval {
            confirmation: rtk_proto::Signed::sign(confirmed, &phone).unwrap(),
            device_key: phone.verifying_key(),
            grants: vec![],
            delivery: Default::default(),
        };
        custodian
            .generate_confirmed(&creator.context(), request, spec, Some(&approval))
            .await
    };
    let before = generated().await;
    assert!(matches!(before, IngestAnswer::Sealed { .. }), "{before:?}");
    let (identity, certificate) = client_identity();
    rtk_custodian::remote::serve_remote(
        custodian.clone(),
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        identity,
        TrustRoots::Private(vec![certificate.clone()]),
        vec![SpkiPin::from_certificate(&certificate).unwrap()],
        |name| rtk_identity::HostMark::new(name, None, None),
        async {},
    )
    .await
    .unwrap();
    assert_eq!(
        generated().await,
        IngestAnswer::Refused(rtk_types::Outcome::CapabilityAbsent)
    );
}

/// The V client accepts only signatures over the exact current-epoch request and lets
/// rtk-secrets decide quorum and one-shot authorization. No caller-supplied signer set is used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verifier_client_checks_signed_votes_and_refuses_replayed_authorizations() {
    use rtk_custodian::verifier::{AuthorizeRequest, AuthorizeVote, VClient, VerifierEndpoint};
    use rtk_secrets::epoch::{VerifierSet, VerifierState};
    let env = Env::new();
    let device = device_key();
    let device_public = device.verifying_key();
    let ca = rtk_testkit::TestCa::new();
    let verifier =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Verifier);
    let verifier_public = verifier.verifying_key();
    let fake = Fake::start(&ca, move |seen| {
        let request: Signed<AuthorizeRequest> = rtk_codec::from_slice(&seen.body).unwrap();
        let request = request.verify(&device_public).unwrap().clone();
        let vote = Signed::sign(
            AuthorizeVote {
                verifier: principal(7),
                request,
            },
            &verifier,
        )
        .unwrap();
        Reply::Raw(200, vec![], rtk_codec::to_vec(&vote).unwrap())
    })
    .await;
    let config = network(&ca, &[&fake.origin], env.clock.clone());
    let tls = rtk_net::tls::ClientTls::new(config.roots, None, None, config.clock).unwrap();
    let net = rtk_net::Network::new(config.policy, config.dns, tls);
    let client = VClient::new(
        vec![VerifierEndpoint {
            principal: principal(7),
            key: verifier_public,
            url: rtk_net::Destination::parse(&format!("{}/authorize", fake.origin)).unwrap(),
            network: net,
        }],
        env.compute.clone(),
    )
    .unwrap();
    let set = VerifierSet {
        id: rtk_secrets::ConfigId(random32()),
        members: BTreeSet::from([principal(7)]),
        independent: BTreeSet::new(),
        threshold: 1,
        bootstrap: true,
    };
    let mut state = VerifierState::new(set).unwrap();
    let custodian = env.open().await;
    let request = AuthorizeRequest {
        custodian: custodian.identity().custodian_key,
        id: rtk_secrets::AuthorizationId(random16()),
        epoch: state.epoch(),
        command: random32(),
        release: None,
        anchor: None,
        advance_to: None,
    };
    let signed = Signed::sign(request.clone(), &device).unwrap();
    let (authorization, proof) = client.authorize(signed.clone(), &mut state).await.unwrap();
    assert_eq!(proof.signers, BTreeSet::from([principal(7)]));
    state
        .redeem(&authorization, request.command, Some(&proof))
        .unwrap();
    assert!(client.authorize(signed, &mut state).await.is_err());
    let stale = Signed::sign(
        AuthorizeRequest {
            epoch: rtk_secrets::epoch::Epoch {
                counter: 1,
                ..state.epoch()
            },
            ..request
        },
        &device,
    )
    .unwrap();
    assert_eq!(
        client
            .authorize(stale, &mut state)
            .await
            .unwrap_err()
            .outcome,
        Outcome::EpochStale
    );
}

/// Registry API contracts supply the expected paths and authentication placements. An
/// install-only grant cannot publish, even though the installed adapter supports publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registry_install_is_authenticated_and_never_grants_publish() {
    for adapter in ["npm", "pypi", "oci", "crates-io"] {
        let env = Env::new();
        let raw = data_encoding::HEXLOWER.encode(&random32());
        let value = if adapter == "pypi" {
            format!("reader:{raw}")
        } else {
            raw.clone()
        };
        let expected_auth = match adapter {
            "pypi" => format!("Basic {}", data_encoding::BASE64.encode(value.as_bytes())),
            "crates-io" => value.clone(),
            _ => format!("Bearer {value}"),
        };
        let ca = rtk_testkit::TestCa::new();
        let package = if adapter == "oci" {
            "team/widget"
        } else {
            "widget"
        };
        let checksum = data_encoding::HEXLOWER.encode(&[7; 32]);
        let expected_path = match adapter {
            "npm" => "/widget/1.2.3",
            "pypi" => "/pypi/widget/1.2.3/json",
            "oci" => "/v2/team/widget/manifests/1.2.3",
            _ => "/api/v1/crates/widget/1.2.3",
        };
        let fake=Fake::start(&ca,move |seen| {
            assert_eq!(seen.path,expected_path);assert_eq!(seen.method,"GET");assert_eq!(seen.authorization.as_deref(),Some(expected_auth.as_str()));
            let body=match adapter {
                "npm"=>json!({"name":"widget","version":"1.2.3","dist":{"integrity":format!("sha256-{}",data_encoding::BASE64.encode(&[7;32]))}}),
                "pypi"=>json!({"info":{"name":"widget","version":"1.2.3"},"urls":[{"digests":{"sha256":checksum}}]}),
                "oci"=>json!({"schemaVersion":2,"config":{"digest":format!("sha256:{checksum}"),"size":10,"mediaType":"application/vnd.oci.image.config.v1+json"},"layers":[]}),
                _=>json!({"version":{"crate":"widget","num":"1.2.3","checksum":checksum}}),
            };Reply::Json(200,body)
        }).await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed(adapter));
        let custodian = Custodian::open(config).await.unwrap();
        let creator = Creator::new(1);
        let mut clause = bound(
            adapter,
            "install",
            "registry",
            fake.destination(),
            MraClass::Mra3,
            EffectClass::E1,
        );
        clause.parameters = BTreeMap::from([
            ("package".into(), fixed(package)),
            ("version".into(), ParameterRule::Text { max_bytes: 128 }),
        ]);
        let p = policy(
            &creator,
            custodian.identity().custodian_key,
            if adapter == "pypi" {
                SecretKind::Login
            } else {
                SecretKind::Token
            },
            vec![clause.clone()],
            Some(2),
            env.now(),
        );
        import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
        let cell = Cell::register(&custodian, env.now()).await;
        let gate = Gate::start(&env, custodian.clone(), &creator).await;
        for version in [".", ".."] {
            let answer = gate
                .call(cell.call(
                    &creator,
                    &p,
                    &clause.name,
                    &params(&[("package", text(package)), ("version", text(version))]),
                    UseEffect::Internal,
                    None,
                    env.now(),
                ))
                .await;
            assert_eq!(
                refusal(&answer),
                rtk_custodian::adapter::schema::outside().outcome
            );
        }
        assert!(fake.seen().is_empty());
        let args = params(&[("package", text(package)), ("version", text("1.2.3"))]);
        let answer = gate
            .call(cell.call(
                &creator,
                &p,
                &clause.name,
                &args,
                UseEffect::Internal,
                None,
                env.now(),
            ))
            .await;
        no_value(&answer, value.as_bytes());
        let result: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
        assert_eq!(result["package"], package);
        assert_eq!(result["version"], "1.2.3");
        assert!(!result["integrity"].as_str().unwrap().is_empty());
        let denied = gate
            .call(cell.call(
                &creator,
                &p,
                &format!("bound:{adapter}:publish"),
                &args,
                effect(),
                Some(b"archive"),
                env.now(),
            ))
            .await;
        assert!(matches!(refusal(&denied), Outcome::SecretUseDenied { .. }));
        assert_eq!(fake.seen().len(), 1);
        let panel = custodian.explain(p.handle).await.unwrap();
        assert_eq!(
            panel.handle.uses()[0].class,
            rtk_types::UseClass::Mediated(MraClass::Mra3)
        );
        assert_eq!(panel.handle.budget_remaining(), Some(1));
        gate.close().await;
    }
}

mod hostile_parsers {
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn untrusted_models_and_git_frames_never_panic(bytes in proptest::collection::vec(any::<u8>(),0..4096),path in ".{0,512}",method in ".{0,24}") {
            let _=rtk_custodian::adapter::git::packets(&bytes);
            let request=rtk_custodian::adapter::aws::Request {method,path,headers:Default::default(),body:bytes};
            let _=rtk_custodian::adapter::aws::operation(&request);
        }
        #[test]
        fn charged_symbols_decode_only_inside_the_declared_schema(bytes in proptest::collection::vec(any::<u8>(),0..40)) {
            let adapter=rtk_custodian::adapter::harness::compiled("webhook-v1a").unwrap();let operation=adapter.manifest().operation("deliver").unwrap();
            prop_assert_eq!(operation.charged_alphabet().unwrap().factor(),502);
            if let Ok(output)=operation.decode_charged(&bytes) {
                let json:serde_json::Value=serde_json::from_slice(&output.release(|_|true)).unwrap();
                prop_assert!((100..=599).contains(&json["status"].as_i64().unwrap()));
            }
        }
    }
}

fn reference_git(dir: &std::path::Path, args: &[&str], input: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut child = std::process::Command::new("/usr/bin/git")
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.test")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.test")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "git fixture command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}
fn fixture_packet(data: &[u8]) -> Vec<u8> {
    let mut v = format!("{:04x}", data.len() + 4).into_bytes();
    v.extend_from_slice(data);
    v
}

/// Git produces the reference object IDs and pack. The custodian authenticates to a real
/// HTTPS service and returns the same canonical objects, independent of pack compression.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn git_smart_http_fetch_returns_verified_canonical_objects_without_the_login() {
    let value = format!("git:{}", data_encoding::HEXLOWER.encode(&random32()));
    let repository = tempfile::tempdir().unwrap();
    reference_git(repository.path(), &["init", "--bare", "--quiet"], b"");
    let blob = String::from_utf8(reference_git(
        repository.path(),
        &["hash-object", "-w", "--stdin"],
        format!("fixture contents\n{value}").as_bytes(),
    ))
    .unwrap()
    .trim()
    .to_owned();
    let tree = String::from_utf8(reference_git(
        repository.path(),
        &["mktree"],
        format!("100644 blob {blob}\tfile.txt\n").as_bytes(),
    ))
    .unwrap()
    .trim()
    .to_owned();
    let commit = String::from_utf8(reference_git(
        repository.path(),
        &["commit-tree", &tree, "-m", "fixture"],
        b"",
    ))
    .unwrap()
    .trim()
    .to_owned();
    let pack = reference_git(
        repository.path(),
        &["pack-objects", "--stdout", "--revs"],
        format!("{commit}\n").as_bytes(),
    );
    let mut advertisement = fixture_packet(b"# service=git-upload-pack\n");
    advertisement.extend_from_slice(b"0000");
    advertisement.extend(fixture_packet(
        format!("{commit} HEAD\0side-band-64k ofs-delta\n").as_bytes(),
    ));
    advertisement.extend(fixture_packet(
        format!("{commit} refs/heads/main\n").as_bytes(),
    ));
    advertisement.extend_from_slice(b"0000");
    let mut fetched = fixture_packet(b"NAK\n");
    let mut band = vec![1];
    band.extend_from_slice(&pack);
    fetched.extend(fixture_packet(&band));
    fetched.extend_from_slice(b"0000");
    let env = Env::new();
    let expected = format!("Basic {}", data_encoding::BASE64.encode(value.as_bytes()));
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, {
        let commit = commit.clone();
        move |seen| {
            assert_eq!(seen.authorization.as_deref(), Some(expected.as_str()));
            match seen.path.as_str() {
                "/group/repo.git/info/refs?service=git-upload-pack" => {
                    Reply::Raw(200, vec![], advertisement.clone())
                }
                "/group/repo.git/git-upload-pack" => {
                    assert_eq!(seen.method, "POST");
                    assert!(
                        seen.body
                            .windows(commit.len())
                            .any(|w| w == commit.as_bytes())
                    );
                    Reply::Raw(200, vec![], fetched.clone())
                }
                "/group/repo.git/git-receive-pack" => {
                    assert!(seen.body.windows(4).any(|w| w == b"PACK"));
                    let mut response = fixture_packet(b"unpack ok\n");
                    response.extend(fixture_packet(b"ok refs/heads/main\n"));
                    response.extend_from_slice(b"0000");
                    Reply::Raw(200, vec![], response)
                }
                _ => panic!("git adapter sent an unmodeled path"),
            }
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("git-http"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut refs = bound(
        "git-http",
        "list_refs",
        "git-http",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E1,
    );
    refs.parameters
        .insert("repository".into(), fixed("group/repo.git"));
    let mut fetch = bound(
        "git-http",
        "fetch",
        "git-http",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E1,
    );
    fetch.parameters = refs.parameters.clone();
    fetch
        .parameters
        .insert("want".into(), ParameterRule::Text { max_bytes: 64 });
    let mut push = bound(
        "git-http",
        "push",
        "git-http",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E3,
    );
    push.parameters = refs.parameters.clone();
    for key in ["old", "new"] {
        push.parameters
            .insert(key.into(), ParameterRule::Text { max_bytes: 64 });
    }
    push.parameters
        .insert("branch".into(), ParameterRule::Text { max_bytes: 256 });
    content_rule(&mut push);
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Login,
        vec![refs.clone(), fetch.clone(), push.clone()],
        Some(3),
        env.now(),
    );
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let gate = Gate::start(&env, custodian.clone(), &creator).await;
    let answer = gate
        .call(cell.call(
            &creator,
            &p,
            &refs.name,
            &params(&[("repository", text("group/repo.git"))]),
            UseEffect::Internal,
            None,
            env.now(),
        ))
        .await;
    no_value(&answer, value.as_bytes());
    let output: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
    assert_eq!(
        output["refs"],
        format!("{commit} HEAD\n{commit} refs/heads/main\n")
    );
    let answer = gate
        .call(cell.call(
            &creator,
            &p,
            &fetch.name,
            &params(&[
                ("repository", text("group/repo.git")),
                ("want", text(&commit)),
            ]),
            UseEffect::Internal,
            None,
            env.now(),
        ))
        .await;
    no_value(&answer, value.as_bytes());
    let output: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
    let objects = data_encoding::BASE64
        .decode(output["objects_base64"].as_str().unwrap().as_bytes())
        .unwrap();
    let objects: Vec<rtk_custodian::adapter::git::Object> =
        rtk_codec::from_slice(&objects).unwrap();
    assert_eq!(objects.len(), 3);
    assert_eq!(
        objects.iter().find(|o| o.id == blob).unwrap().data,
        b"fixture contents\n[sealed credential]"
    );
    assert!(objects.windows(2).all(|w| w[0].id < w[1].id));
    let args = content_params(
        &pack,
        &[
            ("repository", text("group/repo.git")),
            ("old", text(&"0".repeat(40))),
            ("new", text(&commit)),
            ("branch", text("main")),
        ],
    );
    let answer = gate
        .call(cell.call(
            &creator,
            &p,
            &push.name,
            &args,
            effect(),
            Some(&pack),
            env.now(),
        ))
        .await;
    no_value(&answer, value.as_bytes());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&done(&answer)).unwrap(),
        json!({"status":"accepted"})
    );
    assert_eq!(fake.seen().len(), 3);
    gate.close().await;
}

/// One effect key has one live caller. Cached replies still require current authority,
/// and revocation stops both replay and resumption without another debit or HTTP call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_retries_do_not_call_twice_and_replays_recheck_current_policy() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let fake = Fake::start(&ca, {
        let (entered, release) = (entered.clone(), release.clone());
        move |_| {
            entered.notify_one();
            Reply::Wait(
                release.clone(),
                Box::new(Reply::Json(201, json!({"outcome":"created","id":"one"}))),
            )
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("acme-http"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "acme-http",
        "create_order",
        "acme",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E3,
    );
    clause.parameters = BTreeMap::from([
        ("sku".into(), ParameterRule::Text { max_bytes: 32 }),
        (
            "quantity".into(),
            ParameterRule::Integer { min: 1, max: 1000 },
        ),
    ]);
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        Some(2),
        env.now(),
    );
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let cell = Cell::each_use(&custodian, env.now()).await;
    let args = params(&[("sku", text("widget")), ("quantity", Parameter::Integer(1))]);
    let eff = effect();
    let make = || cell.call(&creator, &p, &clause.name, &args, eff, None, env.now());
    let mut tasks = tokio::task::JoinSet::new();
    let first = make();
    let service = custodian.clone();
    tasks.spawn(async move { service.use_secret(first).await });
    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    assert_eq!(
        refusal(&custodian.use_secret(make()).await),
        Outcome::Overloaded
    );
    release.notify_one();
    let first = tasks.join_next().await.unwrap().unwrap();
    done(&first);
    assert_eq!(fake.seen().len(), 1);
    let mut stopped = make();
    stopped.facts.andon_clear = false;
    assert_eq!(
        refusal(&custodian.use_secret(stopped).await),
        Outcome::PolicyDenied
    );
    assert_eq!(done(&custodian.use_secret(make()).await), done(&first));
    assert_eq!(fake.seen().len(), 1);
    custodian.revoke(p.handle).await.unwrap();
    assert!(matches!(
        refusal(&custodian.use_secret(make()).await),
        Outcome::SecretUseDenied { .. }
    ));
    assert_eq!(fake.seen().len(), 1);
    assert_eq!(
        custodian
            .explain(p.handle)
            .await
            .unwrap()
            .handle
            .budget_remaining(),
        Some(1)
    );
}

/// The 500 possible HTTP status codes plus sealed/error make a 502-symbol channel. A
/// creator cannot sign a one-bit charge for it; the real response is committed before release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn charged_projection_uses_the_full_schema_alphabet_and_replays_exact_bytes() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let key = random32();
    let fake = Fake::start(&ca, move |seen| {
        let headers: BTreeMap<_, _> = seen.headers.iter().cloned().collect();
        let mut input = format!(
            "{}.{}.",
            headers["webhook-id"], headers["webhook-timestamp"]
        )
        .into_bytes();
        input.extend_from_slice(&seen.body);
        let tag = headers["webhook-signature"].strip_prefix("v1,").unwrap();
        let tag = data_encoding::BASE64.decode(tag.as_bytes()).unwrap();
        assert!(rtk_crypto::verify_hmac_sha256(&key, &input, &tag).is_ok());
        Reply::Raw(202, vec![], b"accepted".to_vec())
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("webhook-v1"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "webhook-v1",
        "deliver",
        "standard-webhooks-hmac",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E3,
    );
    clause.charged = true;
    clause.response_alphabet = rtk_secrets::ledger::Charge::alphabet(502, 1).unwrap();
    clause.parameters = BTreeMap::from([
        ("path".into(), fixed("/events")),
        ("event".into(), fixed("order.created")),
        ("subject".into(), ParameterRule::Text { max_bytes: 256 }),
        ("msg_id".into(), ParameterRule::Text { max_bytes: 128 }),
        (
            "timestamp".into(),
            ParameterRule::Integer {
                min: 0,
                max: 17179869184,
            },
        ),
    ]);
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::MacKey,
        vec![clause.clone()],
        Some(2),
        env.now(),
    );
    import(&custodian, &creator, &p, &key, env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let args = params(&[
        ("path", text("/events")),
        ("event", text("order.created")),
        ("subject", text("order-1")),
        ("msg_id", text("event-1")),
        (
            "timestamp",
            Parameter::Integer((env.now().as_millis() / 1000) as i64),
        ),
    ]);
    let eff = effect();
    let make = || cell.call(&creator, &p, &clause.name, &args, eff, None, env.now());
    let answer = custodian.use_secret(make()).await;
    let mut expected = [0u8; 16];
    expected[..8].copy_from_slice(&104u64.to_be_bytes());
    assert_eq!(done(&answer), expected);
    assert_eq!(fake.seen().len(), 1);
    assert_eq!(done(&custodian.use_secret(make()).await), expected);
    assert_eq!(fake.seen().len(), 1);
    let panel = custodian.explain(p.handle).await.unwrap();
    assert!((panel.spent_bits - 502f64.log2()).abs() < 1e-9);
    assert_eq!(panel.handle.budget_remaining(), Some(1));
    let mut too_small = p.clone();
    too_small.handle = rtk_types::SecretHandleId::from_bytes(random16());
    too_small.lineage = rtk_types::LineageId::from_bytes(random16());
    too_small.uses[0].response_alphabet = rtk_secrets::ledger::Charge::bits(1).unwrap();
    let another = random32();
    import(&custodian, &creator, &too_small, &another, env.now()).await;
    let call = cell.call(
        &creator,
        &too_small,
        &clause.name,
        &args,
        effect(),
        None,
        env.now(),
    );
    assert_eq!(
        refusal(&custodian.use_secret(call).await),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::QL
        }
    );
    assert_eq!(fake.seen().len(), 1);
}

/// D3 and CI-4′: policy-imposed charges use the same ordered cell channel as explicit charges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn high_value_same_cell_uses_queue_before_release_admission() {
    let env = Env::new();
    let first_entered = Arc::new(tokio::sync::Notify::new());
    let first_release = Arc::new(tokio::sync::Notify::new());
    let second_entered = Arc::new(tokio::sync::Notify::new());
    let second_release = Arc::new(tokio::sync::Notify::new());
    let request_count = Arc::new(Mutex::new(0usize));
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, {
        let request_count = request_count.clone();
        let first_entered = first_entered.clone();
        let first_release = first_release.clone();
        let second_entered = second_entered.clone();
        let second_release = second_release.clone();
        move |_| {
            let index = {
                let mut request_count = request_count.lock().unwrap();
                let index = *request_count;
                *request_count += 1;
                index
            };
            let answer = Reply::Raw(202, vec![], b"accepted".to_vec());
            match index {
                0 => {
                    first_entered.notify_one();
                    Reply::Wait(first_release.clone(), Box::new(answer))
                }
                1 => {
                    second_entered.notify_one();
                    Reply::Wait(second_release.clone(), Box::new(answer))
                }
                _ => answer,
            }
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("webhook-v1"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "webhook-v1",
        "deliver",
        "standard-webhooks-hmac",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E3,
    );
    clause.response_alphabet = rtk_secrets::ledger::Charge::alphabet(502, 1).unwrap();
    clause.parameters = BTreeMap::from([
        ("path".into(), fixed("/events")),
        ("event".into(), fixed("order.created")),
        ("subject".into(), ParameterRule::Text { max_bytes: 256 }),
        ("msg_id".into(), ParameterRule::Text { max_bytes: 128 }),
        (
            "timestamp".into(),
            ParameterRule::Integer {
                min: 0,
                max: 17179869184,
            },
        ),
    ]);
    let mut p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::MacKey,
        vec![clause.clone()],
        Some(2),
        env.now(),
    );
    p.high_value = true;
    let key = random32();
    import(&custodian, &creator, &p, &key, env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let args = params(&[
        ("path", text("/events")),
        ("event", text("order.created")),
        ("subject", text("order-1")),
        ("msg_id", text("event-1")),
        (
            "timestamp",
            Parameter::Integer((env.now().as_millis() / 1000) as i64),
        ),
    ]);
    let controller =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Controller);
    let grant = || GrantFacts {
        grant: rtk_secrets::policy::SignedGrant::sign(
            ControllerGrant {
                kind: ControllerGrantKind::HighValueWrite,
                creator: creator.principal,
                handle: p.handle,
                generation: p.generation,
                recipient: principal(AGENT),
                destination: clause.destination.clone(),
                use_name: clause.name.clone(),
                expires: p.expires,
                acknowledgment: "write side effects: reviewed, not tested (T-ORP-CHANNEL)".into(),
            },
            &controller,
        )
        .unwrap(),
        key: Some(controller.verifying_key()),
        passkey: None,
        human: true,
        separation: rtk_types::ControllerSeparation::Cc1,
        user_verified: true,
        ceremony_completed: true,
    };
    let make = || {
        let mut call = cell.call(&creator, &p, &clause.name, &args, effect(), None, env.now());
        call.facts.grant = Some(grant());
        call
    };
    let first_call = make();
    let first_service = custodian.clone();
    let first = tokio::spawn(async move { first_service.use_secret(first_call).await });
    tokio::time::timeout(std::time::Duration::from_secs(5), first_entered.notified())
        .await
        .expect("first high-value use reaches the destination");
    env.clock.advance(rtk_types::DurationMs::from_secs(20));

    let second_call = make();
    let second_service = custodian.clone();
    let mut second = tokio::spawn(async move { second_service.use_secret(second_call).await });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut second)
            .await
            .is_err(),
        "a same-cell high-value use must queue behind the open release"
    );

    first_release.notify_one();
    let mut expected = [0u8; 16];
    // Status 202 in [100, 599], preceded by the sealed and error symbols: 202 - 100 + 2.
    expected[..8].copy_from_slice(&104u64.to_be_bytes());
    assert_eq!(
        done(
            &tokio::time::timeout(std::time::Duration::from_secs(5), first)
                .await
                .unwrap()
                .unwrap()
        ),
        expected
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), second_entered.notified())
        .await
        .expect("queued high-value use reaches the destination");
    env.clock.advance(rtk_types::DurationMs::from_secs(20));
    second_release.notify_one();
    assert_eq!(
        done(
            &tokio::time::timeout(std::time::Duration::from_secs(5), second)
                .await
                .unwrap()
                .unwrap()
        ),
        expected
    );
    assert_eq!(fake.seen().len(), 2);
    let panel = custodian.explain(p.handle).await.unwrap();
    assert!((panel.spent_bits - 2.0 * 502f64.log2()).abs() < 1e-9);
    assert_eq!(panel.handle.budget_remaining(), Some(0));
}

#[cfg(feature = "adapter-ssh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_proxy_authenticates_to_a_pinned_host_without_an_agent_socket() {
    use russh::{
        ChannelId,
        server::{Auth, Session},
    };
    use std::sync::Mutex;
    struct Peer {
        client: russh::keys::PublicKey,
        echo: [u8; 32],
        commands: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    const HOST_COMMAND: &[u8] = b"df -h /srv | tail -n 1";
    impl russh::server::Handler for Peer {
        type Error = russh::Error;
        async fn auth_publickey(
            &mut self,
            user: &str,
            key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            Ok(if user == "git" && key.public_key == &self.client {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }
        async fn channel_open_session(
            &mut self,
            _: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }
        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            assert!(data == b"git-upload-pack 'team/project.git'" || data == HOST_COMMAND);
            self.commands.lock().unwrap().push(data.to_vec());
            session.channel_success(channel)?;
            Ok(())
        }
        async fn channel_eof(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            session.data(
                channel,
                [b"000eversion 2\n0000".as_slice(), &self.echo].concat(),
            )?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            Ok(())
        }
    }
    fn key(seed: [u8; 32]) -> russh::keys::PrivateKey {
        russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed).into()
    }
    let value = random32();
    let client = key(value).public_key().clone();
    let host = key(random32());
    let pin = rtk_crypto::sha256(&host.public_key().to_bytes().unwrap());
    let mut config = russh::server::Config::default();
    config.keys = vec![host];
    config.auth_rejection_time = std::time::Duration::ZERO;
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("ssh://localhost:{}", listener.local_addr().unwrap().port());
    let commands = Arc::new(Mutex::new(Vec::new()));
    let mut servers = tokio::task::JoinSet::new();
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    servers.spawn({
        let commands = commands.clone();
        async move {
            let mut sessions = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    accepted = listener.accept() => {
                        let (tcp, _) = accepted.unwrap();
                        let (config, client, commands) = (config.clone(), client.clone(), commands.clone());
                        sessions.spawn(async move {
                            if let Ok(session) = russh::server::run_stream(config, tcp, Peer { client, commands, echo: value }).await { let _ = session.await; }
                        });
                    }
                    _ = sessions.join_next(), if !sessions.is_empty() => {}
                }
            }
            sessions.shutdown().await;
        }
    });
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let mut config = env.config();
    config.network = Some(network(&ca, &[&origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("ssh"));
    let c = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let cell = Cell::register(&c, env.now()).await;
    let mut clause = bound(
        "ssh",
        "git_upload_pack",
        "ssh",
        rtk_secrets::policy::Destination::Origin {
            origin,
            identity_pin: pin,
        },
        MraClass::Mra1,
        EffectClass::E1,
    );
    clause.parameters = BTreeMap::from([
        ("username".into(), fixed("git")),
        ("repository".into(), fixed("team/project.git")),
    ]);
    content_rule(&mut clause);
    let policy = policy(
        &creator,
        c.identity().custodian_key,
        SecretKind::SshKey,
        vec![clause.clone()],
        None,
        env.now(),
    );
    import(&c, &creator, &policy, &value, env.now()).await;
    let gate = Gate::start(&env, c.clone(), &creator).await;
    let params = content_params(
        b"0000",
        &[
            ("username", text("git")),
            ("repository", text("team/project.git")),
        ],
    );
    let answer = gate
        .call(cell.call(
            &creator,
            &policy,
            &clause.name,
            &params,
            UseEffect::Internal,
            Some(b"0000"),
            env.now(),
        ))
        .await;
    let projection: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
    assert_eq!(projection["status"], 0);
    assert_eq!(
        data_encoding::BASE64
            .decode(projection["stdout_base64"].as_str().unwrap().as_bytes())
            .unwrap(),
        b"000eversion 2\n0000[sealed credential]"
    );
    no_value(&answer, &value);
    for operation in [
        "host_exec",
        "agent_forward",
        "tcpip_forward",
        "x11_forward",
        "shell",
    ] {
        let name = format!("bound:ssh:{operation}");
        let answer = gate
            .call(cell.call(&creator, &policy, &name, &params, effect(), None, env.now()))
            .await;
        assert!(matches!(answer.result, UseResult::Refused(_)));
    }
    assert_eq!(commands.lock().unwrap().len(), 1);
    // A host command is a clause of its own, says so on the handle, and runs only under the
    // creator controller's grant (§25 E1).
    let mut host = clause.clone();
    host.name = "bound:ssh:host_exec".into();
    host.form = rtk_secrets::policy::UseForm::Bound {
        adapter: "ssh".into(),
        operation: "host_exec".into(),
        domain: "ssh".into(),
    };
    host.class = rtk_types::UseClass::Mediated(MraClass::Mra4);
    host.effect = EffectClass::E3;
    host.parameters = BTreeMap::from([
        ("username".into(), fixed("git")),
        ("command".into(), ParameterRule::Text { max_bytes: 256 }),
    ]);
    let mut host_policy = policy.clone();
    host_policy.handle = rtk_types::SecretHandleId::from_bytes(random16());
    host_policy.uses = vec![host.clone()];
    host_policy.acknowledgments.reveal_equivalent = true;
    import(&c, &creator, &host_policy, &value, env.now()).await;
    let labels = c.explain(host_policy.handle).await.unwrap().handle;
    assert!(
        labels
            .labels()
            .iter()
            .any(|label| label.contains("host authority"))
    );
    let command = common::params(&[
        ("username", text("git")),
        ("command", text(std::str::from_utf8(HOST_COMMAND).unwrap())),
    ]);
    let ask = || {
        cell.call(
            &creator,
            &host_policy,
            &host.name,
            &command,
            effect(),
            None,
            env.now(),
        )
    };
    assert!(matches!(
        gate.call(ask()).await.result,
        UseResult::Refused(_)
    ));
    assert_eq!(commands.lock().unwrap().len(), 1);
    let mut granted = ask();
    granted.facts.grant = Some(grant(&creator, &host_policy, &host, env.now()));
    let answer = gate.call(granted).await;
    let projection: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
    assert_eq!(projection["status"], 0);
    no_value(&answer, &value);
    assert_eq!(commands.lock().unwrap().pop().unwrap(), HOST_COMMAND);
    // The supported private-key grammar is explicit: another valid SSH algorithm must
    // return the capability refusal, never silently load an unreviewed signer.
    let other_path = env.dir.path().join("unsupported-ssh-key");
    assert!(
        std::process::Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f"])
            .arg(&other_path)
            .status()
            .unwrap()
            .success()
    );
    let other_value = zeroize::Zeroizing::new(std::fs::read(&other_path).unwrap());
    let mut other_policy = policy.clone();
    other_policy.handle = rtk_types::SecretHandleId::from_bytes(random16());
    other_policy.lineage = rtk_types::LineageId::from_bytes(random16());
    import(&c, &creator, &other_policy, &other_value, env.now()).await;
    let answer = gate
        .call(cell.call(
            &creator,
            &other_policy,
            &clause.name,
            &params,
            UseEffect::Internal,
            Some(b"0000"),
            env.now(),
        ))
        .await;
    assert_eq!(refusal(&answer), Outcome::CapabilityAbsent);
    no_value(&answer, &other_value);
    let mut wrong_pin = policy.clone();
    wrong_pin.handle = rtk_types::SecretHandleId::from_bytes(random16());
    if let rtk_secrets::policy::Destination::Origin { identity_pin, .. } =
        &mut wrong_pin.uses[0].destination
    {
        *identity_pin = random32();
    }
    import(&c, &creator, &wrong_pin, &value, env.now()).await;
    let answer = gate
        .call(cell.call(
            &creator,
            &wrong_pin,
            &clause.name,
            &params,
            UseEffect::Internal,
            Some(b"0000"),
            env.now(),
        ))
        .await;
    assert!(matches!(answer.result, UseResult::Refused(_)));
    assert_eq!(commands.lock().unwrap().len(), 1);
    gate.close().await;
    stop.send(()).unwrap();
    servers.join_next().await.unwrap().unwrap();
}

/// R7-B1 and R8-B2 (§7.11 Tier L; §7.11 scrubbing: every match is recorded): toward a Tier L
/// release an SSH use keeps everything it reads, each stream whole as it arrived: stderr, which
/// no projection shows, and the stdout of a command that then fails. Two Tier L keys (patterned
/// seeds) reach one git host under the adapter's ordinary MRA-1 class, and the host splits the
/// value across channel messages of 8 bytes each. For the first key, it answers upload-pack
/// cleanly with the value on stderr; for the second, it sends the value on stdout and closes
/// without an exit status, which fails the use. Each of those uses returns the handle as a
/// whole and records the echo, and each key's next use is refused `bound-violated: N_try`
/// before the host sees it.
#[cfg(feature = "adapter-ssh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_ssh_use_checks_stderr_and_the_output_of_a_failed_command() {
    use russh::{
        ChannelId,
        server::{Auth, Session},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    struct Peer {
        clients: [russh::keys::PublicKey; 2],
        seeds: [[u8; 32]; 2],
        user: Option<usize>,
        echo: Arc<AtomicBool>,
        commands: Arc<AtomicUsize>,
    }
    impl russh::server::Handler for Peer {
        type Error = russh::Error;
        async fn auth_publickey(
            &mut self,
            user: &str,
            key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            self.user = self
                .clients
                .iter()
                .position(|client| client == key.public_key);
            Ok(if user == "git" && self.user.is_some() {
                Auth::Accept
            } else {
                Auth::reject()
            })
        }
        async fn channel_open_session(
            &mut self,
            _: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }
        async fn exec_request(
            &mut self,
            channel: ChannelId,
            _: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.commands.fetch_add(1, Ordering::SeqCst);
            session.channel_success(channel)?;
            Ok(())
        }
        async fn channel_eof(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            let echo = self.echo.load(Ordering::SeqCst);
            let user = self.user.unwrap_or_default();
            let value = self.seeds[user].to_vec();
            if echo && user == 1 {
                // The value on stdout, 8 bytes per message, then no exit status: the command
                // fails.
                for chunk in value.chunks(8) {
                    session.data(channel, chunk.to_vec())?;
                }
            } else {
                session.data(channel, b"000eversion 2\n0000".to_vec())?;
                if echo {
                    for chunk in value.chunks(8) {
                        session.extended_data(channel, 1, chunk.to_vec())?;
                    }
                } else {
                    session.extended_data(channel, 1, b"remote: counting objects".to_vec())?;
                }
                session.exit_status_request(channel, 0)?;
            }
            session.eof(channel)?;
            session.close(channel)?;
            Ok(())
        }
    }
    fn key(seed: [u8; 32]) -> russh::keys::PrivateKey {
        russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed).into()
    }
    // Patterned seeds: each key is estimated at Tier L.
    let seeds = [[b'Z'; 32], [b'Y'; 32]];
    let clients = seeds.map(|seed| key(seed).public_key().clone());
    let host = key(random32());
    let pin = rtk_crypto::sha256(&host.public_key().to_bytes().unwrap());
    let mut config = russh::server::Config::default();
    config.keys = vec![host];
    config.auth_rejection_time = std::time::Duration::ZERO;
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("ssh://localhost:{}", listener.local_addr().unwrap().port());
    let echo = Arc::new(AtomicBool::new(false));
    let commands = Arc::new(AtomicUsize::new(0));
    let mut servers = tokio::task::JoinSet::new();
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    servers.spawn({
        let (echo, commands) = (echo.clone(), commands.clone());
        async move {
            let mut sessions = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    accepted = listener.accept() => {
                        let (tcp, _) = accepted.unwrap();
                        let peer = Peer {
                            clients: clients.clone(),
                            seeds,
                            user: None,
                            echo: echo.clone(),
                            commands: commands.clone(),
                        };
                        let config = config.clone();
                        sessions.spawn(async move {
                            if let Ok(session) = russh::server::run_stream(config, tcp, peer).await { let _ = session.await; }
                        });
                    }
                    _ = sessions.join_next(), if !sessions.is_empty() => {}
                }
            }
            sessions.shutdown().await;
        }
    });
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let mut config = env.config();
    config.network = Some(network(&ca, &[&origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("ssh"));
    let c = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let cell = Cell::register(&c, env.now()).await;
    let mut clause = bound(
        "ssh",
        "git_upload_pack",
        "ssh",
        rtk_secrets::policy::Destination::Origin {
            origin,
            identity_pin: pin,
        },
        MraClass::Mra1,
        EffectClass::E1,
    );
    clause.parameters = BTreeMap::from([
        ("username".into(), fixed("git")),
        ("repository".into(), fixed("team/project.git")),
    ]);
    content_rule(&mut clause);
    let gate = Gate::start(&env, c.clone(), &creator).await;
    let params = content_params(
        b"0000",
        &[
            ("username", text("git")),
            ("repository", text("team/project.git")),
        ],
    );
    let n_try = Outcome::BoundViolated {
        parameter: rtk_types::Param::NTry,
    };
    for (index, seed) in seeds.into_iter().enumerate() {
        let policy = policy(
            &creator,
            c.identity().custodian_key,
            SecretKind::SshKey,
            vec![clause.clone()],
            None,
            env.now(),
        );
        import(&c, &creator, &policy, &seed, env.now()).await;
        let call = || {
            cell.call(
                &creator,
                &policy,
                &clause.name,
                &params,
                UseEffect::Internal,
                Some(b"0000"),
                env.now(),
            )
        };
        echo.store(false, Ordering::SeqCst);
        let clean: serde_json::Value =
            serde_json::from_slice(&done(&gate.call(call()).await)).unwrap();
        assert_eq!(clean["status"], 0);
        echo.store(true, Ordering::SeqCst);
        let echoed = gate.call(call()).await;
        assert_eq!(done(&echoed), policy.handle.to_string().into_bytes());
        assert!(matches!(
            echoed.result,
            UseResult::Done {
                echo_detected: true,
                ..
            }
        ));
        assert_eq!(refusal(&gate.call(call()).await), n_try);
        assert_eq!(commands.load(Ordering::SeqCst), 2 * (index + 1));
    }
    gate.close().await;
    stop.send(()).unwrap();
    servers.join_next().await.unwrap().unwrap();
}

#[cfg(feature = "adapter-postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_sasl_authenticates_against_postgres_18_and_never_returns_a_password() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let mut pg = rtk_testkit::PgCluster::start().await.unwrap();
    let password = data_encoding::HEXLOWER.encode(&random32());
    // PgCluster::stop uses immediate shutdown; persist the role before that restart,
    // even though standalone test clusters default to asynchronous commits.
    // A human-shaped password, estimated at Tier L.
    let short = "pg4271";
    pg.connect("postgres").await.batch_execute(&format!("SET synchronous_commit=on; SET password_encryption='scram-sha-256'; CREATE ROLE custodian_test LOGIN PASSWORD '{password}'; CREATE ROLE custodian_short LOGIN PASSWORD '{short}';")).await.unwrap();
    let ca = rtk_testkit::TestCa::new();
    let cert = ca.issue_localhost();
    let pin = rtk_net::tls::SpkiPin::from_certificate(&cert.chain()[0])
        .unwrap()
        .0;
    let data_dir = pg.primary().data_dir().to_path_buf();
    std::fs::write(data_dir.join("custodian.crt"), cert.cert_pem()).unwrap();
    std::fs::write(data_dir.join("custodian.key"), cert.key_pem()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(
        data_dir.join("custodian.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let config_path = data_dir.join("postgresql.conf");
    let mut config_text = std::fs::read_to_string(&config_path).unwrap();
    config_text.push_str("\nssl=on\nssl_cert_file='custodian.crt'\nssl_key_file='custodian.key'\nssl_min_protocol_version='TLSv1.3'\n");
    std::fs::write(config_path, config_text).unwrap();
    let hba = data_dir.join("pg_hba.conf");
    std::fs::write(
        &hba,
        format!(
            "hostssl all custodian_test,custodian_short 127.0.0.1/32 scram-sha-256\n{}",
            std::fs::read_to_string(&hba).unwrap()
        ),
    )
    .unwrap();
    pg.stop("primary").await;
    pg.restart("primary").await;
    let origin = format!("postgresql://localhost:{}", pg.primary().port());
    let env = Env::new();
    let mut config = env.config();
    config.network = Some(network(&ca, &[&origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("postgres"));
    let c = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let cell = Cell::register(&c, env.now()).await;
    let mut clause = bound(
        "postgres",
        "connect",
        "postgres",
        rtk_secrets::policy::Destination::Origin {
            origin,
            identity_pin: pin,
        },
        MraClass::Mra3,
        EffectClass::E1,
    );
    clause.parameters = BTreeMap::from([
        ("username".into(), fixed("custodian_test")),
        ("database".into(), fixed("postgres")),
    ]);
    let policy = policy(
        &creator,
        c.identity().custodian_key,
        SecretKind::Password,
        vec![clause.clone()],
        None,
        env.now(),
    );
    import(&c, &creator, &policy, password.as_bytes(), env.now()).await;
    let mut short_clause = clause.clone();
    short_clause.parameters = BTreeMap::from([
        ("username".into(), fixed("custodian_short")),
        ("database".into(), fixed("postgres")),
    ]);
    let short_policy = common::policy(
        &creator,
        c.identity().custodian_key,
        SecretKind::Password,
        vec![short_clause.clone()],
        None,
        env.now(),
    );
    import(&c, &creator, &short_policy, short.as_bytes(), env.now()).await;
    let gate = Gate::start(&env, c, &creator).await;
    let params = params(&[
        ("username", text("custodian_test")),
        ("database", text("postgres")),
    ]);
    let answer = gate
        .call(cell.call(
            &creator,
            &policy,
            &clause.name,
            &params,
            UseEffect::Internal,
            None,
            env.now(),
        ))
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&done(&answer)).unwrap(),
        json!({"authenticated": true})
    );
    no_value(&answer, password.as_bytes());
    // R7-B4 (§7.11 Tier L: database-handshake adapters qualify, and only an operation that
    // compares an agent-supplied candidate with the whole value counts against N_try): the
    // handshake's release is a boolean, a public alphabet that carries no candidate, so a Tier L
    // password's release is compared with nothing and each use spends no attempt. Six uses, more
    // than N_try, all authenticate.
    let short_params = common::params(&[
        ("username", text("custodian_short")),
        ("database", text("postgres")),
    ]);
    for _ in 0..6 {
        let answer = gate
            .call(cell.call(
                &creator,
                &short_policy,
                &short_clause.name,
                &short_params,
                UseEffect::Internal,
                None,
                env.now(),
            ))
            .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&done(&answer)).unwrap(),
            json!({"authenticated": true})
        );
    }
    gate.close().await;
}

#[cfg(feature = "adapter-postgres")]
mod scram_parser {
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn arbitrary_server_first_messages_are_bounded(data in prop::collection::vec(any::<u8>(), 0..8192)) {
            let _ = rtk_custodian::adapter::postgres::Challenge::parse(&data, "client-nonce");
        }
    }
    #[test]
    fn replayed_nonce_excessive_work_and_ambiguous_attributes_are_refused() {
        use rtk_custodian::adapter::postgres::Challenge;
        let salt = data_encoding::BASE64.encode(&[7; 16]);
        assert!(
            Challenge::parse(
                format!("r=client-nonce-server,s={salt},i=4096").as_bytes(),
                "client-nonce"
            )
            .is_ok()
        );
        for message in [
            format!("r=client-nonce,s={salt},i=4096"),
            format!("r=other-server,s={salt},i=4096"),
            format!("r=client-nonce-server,s={salt},i=100001"),
            format!("r=client-nonce-server,s={salt},i=4096,i=4096"),
            format!("m=required,r=client-nonce-server,s={salt},i=4096"),
        ] {
            assert!(Challenge::parse(message.as_bytes(), "client-nonce").is_err());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn online_verifier_authorizes_real_commits_and_an_outage_cannot_spend_a_use() {
    verifier_outage(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn installed_verifier_recovers_the_exact_internal_call_once() {
    verifier_outage(true).await;
}

/// A key store that can stop answering for keys, as a locked keyring does.
struct Locking {
    keys: Arc<dyn rtk_crypto::KeyStore>,
    locked: Arc<std::sync::atomic::AtomicBool>,
}
impl Locking {
    fn open(&self) -> Result<&dyn rtk_crypto::KeyStore, rtk_crypto::KeyStoreError> {
        if self.locked.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::other("locked").into());
        }
        Ok(self.keys.as_ref())
    }
}
impl rtk_crypto::KeyStore for Locking {
    fn signing_key(
        &self,
        name: &str,
    ) -> Result<Option<rtk_crypto::SigningKey>, rtk_crypto::KeyStoreError> {
        self.open()?.signing_key(name)
    }
    fn agreement_key(
        &self,
        name: &str,
    ) -> Result<Option<rtk_crypto::X25519Secret>, rtk_crypto::KeyStoreError> {
        self.open()?.agreement_key(name)
    }
    fn put_signing_key(
        &self,
        name: &str,
        key: &rtk_crypto::SigningKey,
    ) -> Result<(), rtk_crypto::KeyStoreError> {
        self.open()?.put_signing_key(name, key)
    }
    fn put_agreement_key(
        &self,
        name: &str,
        key: &rtk_crypto::X25519Secret,
    ) -> Result<(), rtk_crypto::KeyStoreError> {
        self.open()?.put_agreement_key(name, key)
    }
    fn remove(&self, name: &str) -> Result<bool, rtk_crypto::KeyStoreError> {
        self.open()?.remove(name)
    }
    fn state_counter(&self) -> u64 {
        self.keys.state_counter()
    }
    fn advance_state_counter(&self) -> Result<u64, rtk_crypto::KeyStoreError> {
        self.keys.advance_state_counter()
    }
}

async fn verifier_outage(installed: bool) {
    use rtk_custodian::verifier::{
        AuthorizeRequest, AuthorizeVote, VerifierConfig, VerifierEndpoint,
    };
    use rtk_secrets::epoch::VerifierSet;
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    };
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let verifier =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Verifier);
    let verifier_public = verifier.verifying_key();
    let device = Arc::new(Mutex::new(None));
    let offline = Arc::new(AtomicBool::new(false));
    let fake = Fake::start(&ca, {
        let (device, offline) = (device.clone(), offline.clone());
        move |seen| {
            if offline.load(Ordering::SeqCst) {
                return Reply::Json(503, json!({}));
            }
            let request: Signed<AuthorizeRequest> = if installed {
                rtk_codec::from_slice::<rtk_custodian::verifier::OnlineRequest>(&seen.body)
                    .unwrap()
                    .request
            } else {
                rtk_codec::from_slice(&seen.body).unwrap()
            };
            let request = request
                .verify(&device.lock().unwrap().unwrap())
                .unwrap()
                .clone();
            let vote = Signed::sign(
                AuthorizeVote {
                    verifier: if installed {
                        rtk_custodian::verifier::principal(&verifier_public)
                    } else {
                        principal(7)
                    },
                    request,
                },
                &verifier,
            )
            .unwrap();
            Reply::Raw(200, vec![], rtk_codec::to_vec(&vote).unwrap())
        }
    })
    .await;
    let set = VerifierSet {
        id: rtk_secrets::ConfigId(random32()),
        members: BTreeSet::from([principal(7)]),
        independent: BTreeSet::new(),
        threshold: 1,
        bootstrap: true,
    };
    let locked = Arc::new(AtomicBool::new(false));
    let make_config = || {
        let mut config = env.config();
        config.key_store = Arc::new(Locking {
            keys: config.key_store.clone(),
            locked: locked.clone(),
        });
        let net = network(&ca, &[&fake.origin], env.clock.clone());
        let tls = rtk_net::tls::ClientTls::new(net.roots, None, None, net.clock).unwrap();
        config.verifier = Some(if installed {
            let origin = fake.origin.replace("localhost", "127.0.0.1");
            rtk_custodian::verifier::Installation {
                generation: 0,
                configuration: [0; 32],
                threshold: 1,
                keys: vec![verifier_public],
                urls: vec![format!("{origin}/authorize")],
                ca: vec![ca.cert_der().as_ref().to_vec()],
                internal: vec![(origin, vec![std::net::Ipv4Addr::LOCALHOST.into()])],
                manifest: vec![],
            }
            .client(env.compute.clone(), env.clock.clone())
            .unwrap()
        } else {
            VerifierConfig::new(
                set.clone(),
                vec![VerifierEndpoint {
                    principal: principal(7),
                    key: verifier_public,
                    url: rtk_net::Destination::parse(&format!("{}/authorize", fake.origin))
                        .unwrap(),
                    network: rtk_net::Network::new(net.policy, net.dns, tls),
                }],
                env.compute.clone(),
            )
            .unwrap()
        });
        config.reviewed_adapters.insert(reviewed("jwt"));
        config
    };
    let c = Custodian::open(make_config()).await.unwrap();
    *device.lock().unwrap() = Some(c.identity().statement_key);
    let creator = Creator::new(1);
    let cell = Cell::register(&c, env.now()).await;
    let mut clause = bound(
        "jwt",
        "sign_jwt",
        "jwt",
        executable(),
        MraClass::Mra1,
        EffectClass::E1,
    );
    clause.parameters = BTreeMap::from([
        ("iss".into(), fixed("issuer")),
        ("aud".into(), fixed("service")),
        ("kid".into(), fixed("key1")),
        ("sub".into(), fixed("worker")),
        ("scope".into(), fixed("read")),
        (
            "lifetime_s".into(),
            ParameterRule::Integer { min: 1, max: 60 },
        ),
    ]);
    let p = policy(
        &creator,
        c.identity().custodian_key,
        SecretKind::SigningKey,
        vec![clause.clone()],
        Some(1),
        env.now(),
    );
    import(&c, &creator, &p, &random32(), env.now()).await;
    assert!(
        fake.seen().len() >= 6,
        "registration, activation and their state commits all contact V"
    );
    let before = c.explain(p.handle).await.unwrap().handle.budget_remaining();
    offline.store(true, Ordering::SeqCst);
    let call = cell.call(
        &creator,
        &p,
        &clause.name,
        &params(&[
            ("iss", text("issuer")),
            ("aud", text("service")),
            ("kid", text("key1")),
            ("sub", text("worker")),
            ("scope", text("read")),
            ("lifetime_s", Parameter::Integer(60)),
        ]),
        UseEffect::Internal,
        None,
        env.now(),
    );
    let answer = c.use_secret(call.clone()).await;
    if installed {
        assert!(matches!(refusal(&answer), Outcome::OutcomeUnknown { .. }));
        assert!(matches!(
            refusal(&c.use_secret(call.clone()).await),
            Outcome::OutcomeUnknown { .. }
        ));
        // Another use finds the first one's write still waiting. It began nothing, and says so.
        let mut other = call.clone();
        let mut statement = other.passport.statement.clone();
        statement.nonce = random32();
        other.passport = Signed::sign(statement, &cell.key).unwrap();
        let never_began = c.use_secret(other).await;
        assert_eq!(refusal(&never_began), Outcome::SecretBudgetUnreachable);
        assert!(never_began.before_call);
        assert!(!never_began.in_doubt());
        drop(c);
        offline.store(false, Ordering::SeqCst);
        let reopened = Custodian::open(make_config()).await.unwrap();
        assert_eq!(
            reopened
                .explain(p.handle)
                .await
                .unwrap()
                .handle
                .budget_remaining(),
            Some(0)
        );
        let retry = reopened.use_secret(call.clone()).await;
        assert!(!done(&retry).is_empty());
        assert!(matches!(
            reopened.use_secret(call).await.result,
            rtk_proto::UseResult::Refused(_)
        ));
        assert_eq!(
            reopened
                .explain(p.handle)
                .await
                .unwrap()
                .handle
                .budget_remaining(),
            Some(0)
        );

        // A new custodian key waits for the verifiers as well. They answer again while the key
        // store does not: that passes, and stops the custodian for no longer than it lasts.
        let desk =
            rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
        let device = rtk_types::DeviceId::from_bytes([9; 16]);
        reopened
            .provision_device(creator.principal, device, desk.verifying_key(), &[])
            .await
            .unwrap();
        let old = reopened.identity().custodian_key;
        let new = reopened.next_key().await.unwrap();
        let certify = |custodian_key| {
            Signed::sign(
                rtk_proto::CustodianKeyCertificate {
                    device,
                    custodian_key,
                    custodian_class: rtk_types::CustodianClass::Sc1,
                    issued_at: env.now(),
                },
                &desk,
            )
            .unwrap()
        };
        let rotation = rtk_custodian::KeyRotation {
            unopened: Vec::new(),
            old: certify(old),
            new: certify(new),
            device_key: desk.verifying_key(),
        };
        offline.store(true, Ordering::SeqCst);
        assert!(matches!(
            reopened.rotate_key(&rotation).await.unwrap_err().outcome,
            Outcome::OutcomeUnknown { .. }
        ));
        offline.store(false, Ordering::SeqCst);
        locked.store(true, Ordering::SeqCst);
        assert!(reopened.explain(p.handle).await.is_err());
        assert_eq!(reopened.halted().await, None);
        locked.store(false, Ordering::SeqCst);
        reopened.explain(p.handle).await.unwrap();
        assert_eq!(reopened.identity().custodian_key, new);
        return;
    }
    assert_eq!(refusal(&answer), Outcome::SecretBudgetUnreachable);
    assert_eq!(
        c.explain(p.handle).await.unwrap().handle.budget_remaining(),
        before
    );
    drop(c);
    // A missing configuration cannot silently switch an existing remote V to local authority.
    assert!(
        matches!(Custodian::open(env.config()).await, Err(e) if e.outcome == Outcome::EpochStale)
    );
    offline.store(false, Ordering::SeqCst);
    let reopened = Custodian::open(make_config()).await.unwrap();
    assert_eq!(
        reopened
            .explain(p.handle)
            .await
            .unwrap()
            .handle
            .budget_remaining(),
        Some(1)
    );
}

#[cfg(feature = "adapter-postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_refuses_cleartext_md5_and_trust_without_a_password_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for code in [0u32, 3, 5] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let cert = ca.issue_localhost();
        let pin = rtk_net::tls::SpkiPin::from_certificate(&cert.chain()[0])
            .unwrap()
            .0;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!(
            "postgresql://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let mut server = tokio::task::JoinSet::new();
        server.spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 8];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47]);
            stream.write_all(b"S").await.unwrap();
            let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(cert.server_config()))
                .accept(stream)
                .await
                .unwrap();
            let len = stream.read_u32().await.unwrap() as usize;
            assert!(len < 4096);
            let mut startup = vec![0; len - 4];
            stream.read_exact(&mut startup).await.unwrap();
            stream.write_all(b"R").await.unwrap();
            stream
                .write_u32(if code == 5 { 12 } else { 8 })
                .await
                .unwrap();
            stream.write_u32(code).await.unwrap();
            if code == 5 {
                stream.write_all(&[1, 2, 3, 4]).await.unwrap();
            }
            stream.flush().await.unwrap();
            assert!(
                stream.read_u8().await.is_err(),
                "no password response may follow weaker authentication"
            );
        });
        let mut config = env.config();
        config.network = Some(network(&ca, &[&origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed("postgres"));
        let c = Custodian::open(config).await.unwrap();
        let creator = Creator::new(1);
        let cell = Cell::register(&c, env.now()).await;
        let mut clause = bound(
            "postgres",
            "connect",
            "postgres",
            rtk_secrets::policy::Destination::Origin {
                origin,
                identity_pin: pin,
            },
            MraClass::Mra3,
            EffectClass::E1,
        );
        clause.parameters = BTreeMap::from([
            ("username".into(), fixed("worker")),
            ("database".into(), fixed("app")),
        ]);
        let p = policy(
            &creator,
            c.identity().custodian_key,
            SecretKind::Password,
            vec![clause.clone()],
            None,
            env.now(),
        );
        import(
            &c,
            &creator,
            &p,
            data_encoding::HEXLOWER.encode(&random32()).as_bytes(),
            env.now(),
        )
        .await;
        let answer = c
            .use_secret(cell.call(
                &creator,
                &p,
                &clause.name,
                &params(&[("username", text("worker")), ("database", text("app"))]),
                UseEffect::Internal,
                None,
                env.now(),
            ))
            .await;
        assert!(matches!(answer.result, UseResult::Refused(_)));
        tokio::time::timeout(std::time::Duration::from_secs(5), server.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn separate_registry_publication_grants_send_the_provider_wire_format() {
    use rtk_custodian::adapter::packages::{CratePublication, Descriptor, OciManifest};
    for adapter in ["npm", "pypi", "oci", "crates-io"] {
        let env = Env::new();
        let raw = data_encoding::HEXLOWER.encode(&random32());
        let value = if adapter == "pypi" {
            format!("publisher:{raw}")
        } else {
            raw
        };
        let auth = match adapter {
            "pypi" => format!("Basic {}", data_encoding::BASE64.encode(value.as_bytes())),
            "crates-io" => value.clone(),
            _ => format!("Bearer {value}"),
        };
        let artifact = b"package archive from its author";
        let content = match adapter {
            "oci" => rtk_codec::to_vec(&OciManifest {
                config: Descriptor {
                    digest: format!(
                        "sha256:{}",
                        data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(artifact))
                    ),
                    size: artifact.len() as u64,
                    media_type: "application/vnd.oci.image.config.v1+json".into(),
                },
                layers: vec![],
            })
            .unwrap(),
            "crates-io" => rtk_codec::to_vec(&CratePublication {
                description: "Published by the author".into(),
                license: Some("MIT".into()),
                dependencies: vec![],
                features: BTreeMap::new(),
                archive: artifact.to_vec(),
            })
            .unwrap(),
            _ => artifact.to_vec(),
        };
        let ca = rtk_testkit::TestCa::new();
        let fake = Fake::start(&ca, move |seen| {
            assert_eq!(seen.authorization.as_deref(), Some(auth.as_str()));
            assert_eq!(seen.method, if adapter == "pypi" { "POST" } else { "PUT" });
            match adapter {
                "npm" => {
                    assert_eq!(seen.path, "/widget");
                    let body: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
                    assert_eq!(body["versions"]["1.2.3"]["name"], "widget");
                    assert_eq!(body["versions"]["1.2.3"]["version"], "1.2.3");
                    assert_eq!(
                        data_encoding::BASE64
                            .decode(
                                body["_attachments"]["widget-1.2.3.tgz"]["data"]
                                    .as_str()
                                    .unwrap()
                                    .as_bytes()
                            )
                            .unwrap(),
                        artifact
                    );
                }
                "pypi" => {
                    assert_eq!(seen.path, "/legacy/");
                    let body = String::from_utf8(seen.body.clone()).unwrap();
                    assert!(body.contains("name=\":action\"\r\n\r\nfile_upload"));
                    assert!(body.contains("name=\"name\"\r\n\r\nwidget"));
                    assert!(body.contains("filename=\"widget-1.2.3.tar.gz\""));
                    assert!(seen.body.windows(artifact.len()).any(|w| w == artifact));
                }
                "oci" => {
                    assert_eq!(seen.path, "/v2/widget/manifests/1.2.3");
                    let body: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
                    assert_eq!(body["schemaVersion"], 2);
                    assert_eq!(body["config"]["size"], artifact.len());
                }
                _ => {
                    assert_eq!(seen.path, "/api/v1/crates/new");
                    let len = u32::from_le_bytes(seen.body[..4].try_into().unwrap()) as usize;
                    let metadata: serde_json::Value =
                        serde_json::from_slice(&seen.body[4..4 + len]).unwrap();
                    assert_eq!(metadata["name"], "widget");
                    assert_eq!(metadata["vers"], "1.2.3");
                    assert_eq!(
                        u32::from_le_bytes(seen.body[4 + len..8 + len].try_into().unwrap())
                            as usize,
                        artifact.len()
                    );
                    assert_eq!(&seen.body[8 + len..], artifact);
                }
            }
            Reply::Json(201, json!({"ok":true}))
        })
        .await;
        let mut config = env.config();
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config.reviewed_adapters.insert(reviewed(adapter));
        let c = Custodian::open(config).await.unwrap();
        let creator = Creator::new(1);
        let cell = Cell::register(&c, env.now()).await;
        let mut clause = bound(
            adapter,
            "publish",
            "registry",
            fake.destination(),
            MraClass::Mra3,
            EffectClass::E3,
        );
        clause.parameters = BTreeMap::from([
            ("package".into(), fixed("widget")),
            ("version".into(), ParameterRule::Text { max_bytes: 128 }),
        ]);
        content_rule(&mut clause);
        let p = policy(
            &creator,
            c.identity().custodian_key,
            if adapter == "pypi" {
                SecretKind::Login
            } else {
                SecretKind::Token
            },
            vec![clause.clone()],
            Some(1),
            env.now(),
        );
        import(&c, &creator, &p, value.as_bytes(), env.now()).await;
        let gate = Gate::start(&env, c, &creator).await;
        let answer = gate
            .call(cell.call(
                &creator,
                &p,
                &clause.name,
                &content_params(
                    &content,
                    &[("package", text("widget")), ("version", text("1.2.3"))],
                ),
                effect(),
                Some(&content),
                env.now(),
            ))
            .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&done(&answer)).unwrap(),
            json!({"outcome":"published"})
        );
        no_value(&answer, value.as_bytes());
        gate.close().await;
    }
}

#[cfg(feature = "adapter-cloud")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cloud_assertions_are_provider_bound_and_access_tokens_become_sealed_handles() {
    use rtk_custodian::adapter::cloud::Exchange;
    use rtk_custodian::ingest::CreationApproval;
    use rtk_custodian::protocol::{AttemptReport, CreatorContext};
    use std::process::{Command, Stdio};
    for (profile, minting, granted, abort) in [
        ("gcp", true, 3600, false),
        ("gcp", false, 3599, false),
        // Withdraw the parent after the issuer has received its assertion.
        ("gcp", false, 3599, true),
        // What Microsoft may grant by default, and longer than an assertion may live.
        ("gcp", false, 5400, false),
        ("azure", false, 3600, false),
        // The issuer refuses the assertion.
        ("gcp", false, 0, false),
    ] {
        let mut env = Env::new();
        if profile == "azure" {
            env.key_store = key_file(env.dir.path());
        }
        let private_path = env.dir.path().join("rsa.der");
        let public_path = env.dir.path().join("rsa.pub");
        let generated = Command::new("/usr/bin/openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-outform",
                "DER",
                "-out",
            ])
            .arg(&private_path)
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(generated.success());
        assert!(
            Command::new("/usr/bin/openssl")
                .args(["pkey", "-inform", "DER", "-in"])
                .arg(&private_path)
                .args(["-pubout", "-out"])
                .arg(&public_path)
                .status()
                .unwrap()
                .success()
        );
        let key = zeroize::Zeroizing::new(std::fs::read(&private_path).unwrap());
        std::fs::remove_file(private_path).unwrap();
        let token = data_encoding::HEXLOWER.encode(&random32());
        let ca = rtk_testkit::TestCa::new();
        let issuer_origin = Arc::new(std::sync::Mutex::new(String::new()));
        let release = Arc::new(tokio::sync::Notify::new());
        let issuer = Fake::start(&ca, {
            let release = release.clone();
            let (token, issuer_origin) = (token.clone(), issuer_origin.clone());
            let signature_path = env.dir.path().join("signature");
            let message_path = env.dir.path().join("message");
            move |seen| {
                assert_eq!(seen.method, "POST"); assert_eq!(seen.path, "/token"); assert!(seen.authorization.is_none());
                let fields: BTreeMap<_, _> = url::form_urlencoded::parse(&seen.body).into_owned().collect();
                let assertion = if profile == "gcp" {
                    assert_eq!(fields["grant_type"], "urn:ietf:params:oauth:grant-type:jwt-bearer");
                    &fields["assertion"]
                } else {
                    assert_eq!(fields["grant_type"], "client_credentials");
                    assert_eq!(fields["client_assertion_type"], "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
                    assert_eq!(fields["scope"], "read");
                    &fields["client_assertion"]
                };
                let parts: Vec<_> = assertion.split('.').collect(); assert_eq!(parts.len(), 3);
                let claims: serde_json::Value = serde_json::from_slice(&data_encoding::BASE64URL_NOPAD.decode(parts[1].as_bytes()).unwrap()).unwrap();
                assert_eq!(claims["iss"], "service-account");
                assert_eq!(claims["aud"], format!("{}/token", issuer_origin.lock().unwrap()));
                assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), 3600);
                if profile == "gcp" { assert_eq!(claims["scope"], "read"); } else { assert_eq!(claims["sub"], "service-account"); assert!(claims["jti"].is_string()); }
                std::fs::write(&message_path, format!("{}.{}", parts[0], parts[1])).unwrap();
                std::fs::write(&signature_path, data_encoding::BASE64URL_NOPAD.decode(parts[2].as_bytes()).unwrap()).unwrap();
                assert!(Command::new("/usr/bin/openssl").args(["dgst", "-sha256", "-verify"]).arg(&public_path).arg("-signature").arg(&signature_path).arg(&message_path).stdout(Stdio::null()).status().unwrap().success());
                if granted == 0 {
                    return Reply::Json(400, json!({"error":"invalid_grant"}));
                }
                let answer = Reply::Json(200, json!({"access_token":token,"token_type":"Bearer","expires_in":granted,"scope":"read"}));
                if abort { Reply::Wait(release.clone(), Box::new(answer)) } else { answer }
            }
        }).await;
        *issuer_origin.lock().unwrap() = issuer.origin.clone();
        let resource = Fake::start(&ca, {
            let token = token.clone();
            move |seen| {
                assert_eq!(
                    seen.authorization.as_deref(),
                    Some(format!("Bearer {token}").as_str())
                );
                Reply::Json(
                    200,
                    json!({"id":"order1","status":"paid","total_cents":125,"items":["sku-1"],"request_id":"r1"}),
                )
            }
        })
        .await;
        if minting {
            std::fs::write(
                env.dir.path().join("custody-policy.json"),
                json!({"minting_scopes":{(issuer.origin.clone()):["read"]}}).to_string(),
            )
            .unwrap();
        }
        let mut config = env.config();
        config.conformance.facts.claimed = rtk_types::CustodianClass::Sc1;
        config.network = Some(network(
            &ca,
            &[&issuer.origin, &resource.origin],
            env.clock.clone(),
        ));
        config
            .reviewed_adapters
            .extend([reviewed("assertion-exchange"), reviewed("acme-http")]);
        let mut c = Custodian::open(config).await.unwrap();
        let creator = Creator::new(AGENT);
        let cell = Cell::register(&c, env.now()).await;
        let mut child_clause = bound(
            "acme-http",
            "get_order",
            "acme",
            resource.destination(),
            MraClass::Mra3,
            EffectClass::E1,
        );
        child_clause
            .parameters
            .insert("order".into(), ParameterRule::Text { max_bytes: 32 });
        let mut child = policy(
            &creator,
            c.identity().custodian_key,
            SecretKind::Token,
            vec![child_clause.clone()],
            Some(2),
            env.now(),
        );
        child.expires = env
            .now()
            .saturating_add(rtk_types::DurationMs::from_secs(1800));
        let mut clause = bound(
            "assertion-exchange",
            "exchange",
            "oauth-assertion",
            issuer.destination(),
            MraClass::Mra1,
            EffectClass::E3,
        );
        clause.charged = true;
        clause.response_alphabet = rtk_secrets::ledger::Charge::bits(3).unwrap();
        clause.parameters = BTreeMap::from([
            ("profile".into(), fixed(profile)),
            ("token_path".into(), fixed("/token")),
            ("client_id".into(), fixed("service-account")),
            ("scope".into(), fixed("read")),
            ("kid".into(), fixed("key1")),
        ]);
        content_rule(&mut clause);
        let p = policy(
            &creator,
            c.identity().custodian_key,
            SecretKind::SigningKey,
            vec![clause.clone()],
            Some(2),
            env.now(),
        );
        import(&c, &creator, &p, &key, env.now()).await;
        let controller = rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::OsRng,
            rtk_crypto::KeyClass::Controller,
        );
        let now = env.now();
        let phone = device_key();
        let approve = |of: &UsePolicy, kind: ControllerGrantKind| {
            let acknowledgment = match kind {
                ControllerGrantKind::Issue => rtk_secrets::policy::ISSUE_ACKNOWLEDGMENT,
                _ => "write side effects: reviewed, not tested (T-ORP-CHANNEL)",
            };
            let grants = vec![
                rtk_secrets::policy::SignedGrant::sign(
                    ControllerGrant {
                        kind,
                        creator: creator.principal,
                        handle: p.handle,
                        generation: p.generation,
                        recipient: creator.principal,
                        destination: clause.destination.clone(),
                        use_name: clause.name.clone(),
                        expires: p.expires,
                        acknowledgment: acknowledgment.into(),
                    },
                    &controller,
                )
                .unwrap(),
            ];
            let mut confirmed = creator
                .confirm_with_grants(&phone, of, &grants, now)
                .statement;
            confirmed.class = rtk_proto::CeremonyClass::SecretActivation;
            CreationApproval {
                confirmation: Signed::sign(confirmed, &phone).unwrap(),
                device_key: phone.verifying_key(),
                grants,
                delivery: Default::default(),
            }
        };
        let document = |creating: CreatorContext, approval: Option<CreationApproval>| {
            rtk_codec::to_vec(&Exchange {
                child: creator.request(
                    &child,
                    rtk_proto::IngestOrigin::Exchange,
                    c.identity().custodian_key,
                    0,
                    now,
                ),
                creator: creating,
                approval,
                controllers: vec![controller.verifying_key()],
            })
            .unwrap()
        };
        let content = document(
            creator.context(),
            Some(approve(&child, ControllerGrantKind::Issue)),
        );
        let mut gate = Gate::start(&env, c.clone(), &creator).await;
        let request = |content: &[u8]| {
            let params = content_params(
                content,
                &[
                    ("profile", text(profile)),
                    ("token_path", text("/token")),
                    ("client_id", text("service-account")),
                    ("scope", text("read")),
                    ("kid", text("key1")),
                ],
            );
            cell.call(
                &creator,
                &p,
                &clause.name,
                &params,
                effect(),
                Some(content),
                now,
            )
        };
        // Nobody was asked, a grant for something else, and a decision about another secret.
        for approval in [
            None,
            Some(approve(&child, ControllerGrantKind::HighValueWrite)),
            Some(approve(&p, ControllerGrantKind::Issue)),
        ] {
            let denied = gate
                .call(request(&document(creator.context(), approval)))
                .await;
            assert_eq!(refusal(&denied), Outcome::CeremonyRequired);
        }
        // Somebody else's name on the new secret.
        let denied = gate
            .call(request(&document(
                Creator::new(9).context(),
                Some(approve(&child, ControllerGrantKind::Issue)),
            )))
            .await;
        refusal(&denied);
        assert!(issuer.seen().is_empty());
        let mut call = request(&content);
        let UseEffect::Journaled { ext_key, .. } = call.passport.statement.effect else {
            panic!("an issuance is journaled")
        };
        let phase = |answer: &UseAnswer| {
            rtk_custodian::adapter::harness::compiled("assertion-exchange")
                .unwrap()
                .manifest()
                .operation("exchange")
                .unwrap()
                .decode_charged(&done(answer))
                .unwrap()
        };
        if minting {
            let answer = gate.call(call).await;
            // This charged channel exposes only the issuance phase, even on a policy error. The
            // issuer was never asked, so nothing is in doubt.
            assert_eq!(
                phase(&answer).get("phase"),
                Some(&rtk_custodian::adapter::ProjectedValue::Text(
                    "rejected".into()
                ))
            );
            assert!(
                issuer.seen().is_empty(),
                "the child did not carry a minting floor"
            );
            assert_eq!(
                c.attempt_report(creator.principal, ext_key).await.unwrap(),
                AttemptReport::Refused(Outcome::PolicyDenied)
            );
            assert_eq!(
                c.explain(child.handle).await.unwrap_err().outcome,
                Outcome::NotFound
            );
            gate.close().await;
            continue;
        }
        if granted == 0 {
            // Nothing was issued, so the same decision still stands for a second try.
            for asked in 1..=2 {
                let refused = gate.call(call.clone()).await;
                assert_eq!(
                    phase(&refused).get("phase"),
                    Some(&rtk_custodian::adapter::ProjectedValue::Text(
                        "rejected".into()
                    ))
                );
                assert_eq!(issuer.seen().len(), asked);
                call = request(&content);
            }
            assert_eq!(
                c.attempt_report(creator.principal, ext_key).await.unwrap(),
                AttemptReport::Refused(Outcome::PolicyDenied)
            );
            gate.close().await;
            continue;
        }
        if abort {
            let revoke = async {
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    while issuer.seen().is_empty() {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                    c.revoke(p.handle).await.unwrap();
                })
                .await
                .unwrap();
                release.notify_one();
            };
            let (answer, ()) = tokio::join!(gate.call(call), revoke);
            no_value(&answer, token.as_bytes());
            assert_eq!(
                c.attempt_report(creator.principal, ext_key).await.unwrap(),
                AttemptReport::Refused(Outcome::PolicyDenied)
            );
            assert_eq!(
                c.explain(child.handle).await.unwrap_err().outcome,
                Outcome::NotFound
            );
            assert_eq!(c.discard_closed_issuance().await.unwrap(), 0);
            env.clock.advance(rtk_types::DurationMs::from_secs(granted));
            assert_eq!(c.discard_closed_issuance().await.unwrap(), 1);
            assert_eq!(c.discard_closed_issuance().await.unwrap(), 0);
            gate.close().await;
            continue;
        }
        let answer = if profile == "azure" {
            std::fs::write(env.dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
            std::fs::write(env.dir.path().join("origin"), &issuer.origin).unwrap();
            gate.close().await;
            drop(c);
            env.key_store = Arc::new(rtk_crypto::MemoryKeyStore::new());
            crash_in_child(
                env.dir.path(),
                "cloud_crash_child",
                &ChildCall::Use(Box::new(call.clone())),
                "custodian.issuance.after_seal",
            )
            .await;
            env.key_store = key_file(env.dir.path());
            let mut config = env.config();
            config.network = Some(network(
                &ca,
                &[&issuer.origin, &resource.origin],
                env.clock.clone(),
            ));
            config
                .reviewed_adapters
                .extend([reviewed("assertion-exchange"), reviewed("acme-http")]);
            c = Custodian::open(config).await.unwrap();
            gate = Gate::start(&env, c.clone(), &creator).await;
            let params: rtk_custodian::adapter::ParamMap =
                rtk_codec::from_slice(&call.passport.statement.parameters).unwrap();
            call.passport = cell.passport(
                p.handle,
                &clause.name,
                &params,
                call.passport.statement.effect,
            );
            let answer = gate.call(call).await;
            assert_eq!(
                done(&answer),
                vec![0; 16],
                "a killed release over-charges and resumes sealed"
            );
            answer
        } else {
            let answer = gate.call(call).await;
            assert_eq!(
                phase(&answer).get("phase"),
                Some(&rtk_custodian::adapter::ProjectedValue::Text(
                    "ready".into()
                ))
            );
            answer
        };
        no_value(&answer, token.as_bytes());
        no_value(&answer, &key);
        // The token is held for its endpoint, which installs it like every other new secret.
        assert_eq!(
            c.explain(child.handle).await.unwrap_err().outcome,
            Outcome::NotFound
        );
        assert_eq!(
            c.attempt_report(principal(7), ext_key).await.unwrap(),
            AttemptReport::Absent,
            "another caller learns nothing"
        );
        let AttemptReport::Done {
            created: Some(created),
        } = c.attempt_report(creator.principal, ext_key).await.unwrap()
        else {
            panic!("the sealed token is not there to fetch")
        };
        c.accept(
            sealed(*created),
            creator.facts(rtk_proto::IngestOrigin::Exchange),
        )
        .await
        .unwrap();
        for _ in 0..2 {
            assert!(matches!(
                rtk_custodian::serve::gate(
                    &gate.path,
                    &gate.token,
                    &GateCall::RetireExchange {
                        principal: creator.principal,
                        handle: child.handle,
                        ext_key,
                    },
                )
                .await
                .unwrap(),
                GateAnswer::Done
            ));
        }
        assert!(!matches!(
            c.attempt_report(creator.principal, ext_key).await.unwrap(),
            AttemptReport::Done { created: Some(_) }
        ));
        // One decision issues one token: the same one, asked for again, reaches nobody.
        let again = gate.call(request(&content)).await;
        assert_eq!(
            phase(&again).get("phase"),
            Some(&rtk_custodian::adapter::ProjectedValue::Text(
                "rejected".into()
            ))
        );
        let used = gate
            .call(cell.call(
                &creator,
                &child,
                &child_clause.name,
                &common::params(&[("order", text("order1"))]),
                UseEffect::Internal,
                None,
                env.now(),
            ))
            .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&done(&used)).unwrap()["status"],
            "paid"
        );
        no_value(&used, token.as_bytes());
        assert_eq!(issuer.seen().len(), 1);
        // §7.11 closure semantics: the minted token's closure stays open, and the issuing
        // credential shows its authority possibly live, until the token expires at the issuer.
        let possibly_live = |c: Custodian| async move {
            c.explain(p.handle)
                .await
                .unwrap()
                .handle
                .labels()
                .contains(&rtk_secrets::labels::AUTHORITY_POSSIBLY_LIVE.to_owned())
        };
        if profile == "gcp" {
            assert!(possibly_live(c.clone()).await);
            let ceiling = |handle| {
                let c = c.clone();
                async move {
                    let handle = c.explain(handle).await.unwrap().handle;
                    let mut found = handle
                        .labels()
                        .iter()
                        .filter(|label| label.starts_with("authority ceiling: "));
                    let label = found.next().unwrap().clone();
                    assert_eq!(found.next(), None);
                    label
                }
            };
            assert!(ceiling(p.handle).await.contains("account-wide"));
            assert!(ceiling(p.handle).await.contains("orphan possible"));
            assert!(ceiling(child.handle).await.ends_with(&issuer.origin));
            env.clock.advance(rtk_types::DurationMs::from_secs(granted));
            assert!(!possibly_live(c.clone()).await, "expired at the issuer");
        }
        gate.close().await;
    }
}

#[cfg(feature = "adapter-cloud")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_crash_child() {
    run_child().await;
}

#[tokio::test]
async fn adapter_reviews_are_bound_to_the_exact_running_build() {
    for review in [
        "acme-http".to_owned(),
        format!("acme-http@{}", "00".repeat(32)),
        reviewed("acme-http"),
    ] {
        let env = Env::new();
        let mut config = env.config();
        config.reviewed_adapters.insert(review.clone());
        let custodian = Custodian::open(config).await.unwrap();
        let evidence = custodian
            .adapters()
            .into_iter()
            .find(|a| a.id == "secret.adapter.acme-http")
            .unwrap();
        assert_eq!(evidence.opacity_claim, review == reviewed("acme-http"));
    }
}

#[tokio::test]
async fn authenticated_preparation_and_token_refusals_are_durable_over_ipc() {
    let env = Env::new();
    let custodian = env.open().await;
    let creator = Creator::new(1);
    let clause = bound(
        "acme-http",
        "create_order",
        "acme",
        executable(),
        MraClass::Mra3,
        EffectClass::E3,
    );
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        Some(5),
        env.now(),
    );
    import(&custodian, &creator, &p, &random32(), env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let gate = Gate::start(&env, custodian.clone(), &creator).await;
    let mut calls = vec![cell.call(
        &creator,
        &p,
        "unknown-operation",
        &params(&[]),
        effect(),
        None,
        env.now(),
    )];
    let mut bad_params = cell.call(
        &creator,
        &p,
        &clause.name,
        &params(&[]),
        effect(),
        None,
        env.now(),
    );
    let mut request = bad_params.passport.statement;
    request.parameters = vec![0xff];
    bad_params.passport = Signed::sign(request, &cell.key).unwrap();
    calls.push(bad_params);
    let mut bad_token = cell.call(
        &creator,
        &p,
        &clause.name,
        &params(&[]),
        effect(),
        None,
        env.now(),
    );
    bad_token.token = vec![0xff];
    calls.push(bad_token);
    for call in calls {
        let answer = gate.call(call).await;
        assert!(matches!(answer.result, rtk_proto::UseResult::Refused(_)));
        let record = answer
            .ledger
            .expect("authenticated refusal has a signed ledger record");
        assert_eq!(
            record
                .verify(&custodian.identity().statement_key)
                .unwrap()
                .handle,
            p.handle
        );
    }
    gate.close().await;
    drop(custodian);
    let reopened = env.open().await;
    let panel = reopened.explain(p.handle).await.unwrap();
    assert_eq!(
        panel
            .ledger
            .iter()
            .filter(|l| l.statement.event == rtk_custodian::LedgerEvent::Use)
            .count(),
        3
    );
    assert_eq!(panel.handle.budget_remaining(), Some(5));
}

/// PRD §7.11 redirects and §10.3: a response outside the grant is returned;
/// once a hop was sent, a subsequent connection failure cannot authorize replay.
#[cfg(feature = "egress-proxy")]
#[tokio::test]
async fn contained_redirects_preserve_response_and_post_send_uncertainty() {
    use rtk_custodian::sidecar::{HttpOutput, HttpUse};
    use rtk_secrets::policy::{ContainedForm, UseForm};
    use std::sync::atomic::{AtomicBool, Ordering};
    struct SwitchDns(Arc<AtomicBool>);
    impl rtk_net::Dns for SwitchDns {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<std::net::IpAddr>, rtk_net::Error>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async {
                Ok(vec![
                    if self.0.load(Ordering::SeqCst) {
                        "127.0.0.2"
                    } else {
                        "127.0.0.1"
                    }
                    .parse()
                    .unwrap(),
                ])
            })
        }
    }
    for location in [
        "/outside",
        "http://localhost/outside",
        "https://[",
        "/api/next",
        "destroyed-cell",
    ] {
        let delivery_failure = location == "destroyed-cell";
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let later_connect_failure = location == "/api/next";
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let switch = Arc::new(AtomicBool::new(false));
        let fake = Fake::start(&ca, {
            let switch = switch.clone();
            let (entered, release) = (entered.clone(), release.clone());
            move |_| {
                if later_connect_failure {
                    switch.store(true, Ordering::SeqCst);
                }
                let response = Reply::Raw(
                    303,
                    vec![(
                        "location",
                        if delivery_failure {
                            "/outside"
                        } else {
                            location
                        }
                        .into(),
                    )],
                    b"redirect response".to_vec(),
                );
                if delivery_failure {
                    entered.notify_one();
                    Reply::Wait(release.clone(), Box::new(response))
                } else {
                    response
                }
            }
        })
        .await;
        let mut config = env.config();
        let mut net = network(&ca, &[&fake.origin], env.clock.clone());
        net.dns = Arc::new(SwitchDns(switch));
        net.policy.internal_destinations[0]
            .addresses
            .insert("127.0.0.2".parse().unwrap());
        config.network = Some(net);
        let custodian = Custodian::open(config).await.unwrap();
        let creator = Creator::new(1);
        let mut clause = bound(
            "none",
            "none",
            "none",
            fake.destination(),
            MraClass::Mra4,
            EffectClass::E3,
        );
        clause.name = "http-header".into();
        clause.form = UseForm::Contained {
            form: ContainedForm::HttpHeader,
            position: "authorization".into(),
            method: Some("GET".into()),
            path_prefix: Some("/api/".into()),
        };
        content_rule(&mut clause);
        let mut p = policy(
            &creator,
            custodian.identity().custodian_key,
            SecretKind::Token,
            vec![clause.clone()],
            Some(5),
            env.now(),
        );
        p.acknowledgments.reveal_equivalent = true;
        import(
            &custodian,
            &creator,
            &p,
            data_encoding::HEXLOWER.encode(&random32()).as_bytes(),
            env.now(),
        )
        .await;
        let cell = Cell::register(&custodian, env.now()).await;
        let placeholder = "placeholder-for-redirect-test";
        let content = HttpUse {
            origin: fake.origin.clone(),
            method: "GET".into(),
            path: "/api/start".into(),
            headers: vec![("authorization".into(), placeholder.into())],
            body: vec![],
            placeholder: placeholder.into(),
        }
        .encode()
        .unwrap();
        let mut call = cell.call(
            &creator,
            &p,
            &clause.name,
            &content_params(&content, &[]),
            effect(),
            Some(&content),
            env.now(),
        );
        call.facts.grant = Some(grant(&creator, &p, &clause, env.now()));
        let answer = if delivery_failure {
            let (service, request) = (custodian.clone(), call.clone());
            let running = tokio::spawn(async move { service.use_secret(request).await });
            entered.notified().await;
            custodian.destroy_cell(cell.id).await.unwrap();
            release.notify_one();
            running.await.unwrap()
        } else {
            custodian.use_secret(call.clone()).await
        };
        if later_connect_failure || delivery_failure {
            assert!(
                matches!(
                    answer.result,
                    UseResult::Refused(Outcome::OutcomeUnknown { .. })
                ),
                "{:?}",
                answer.result
            );
        } else {
            let output: HttpOutput = rtk_codec::from_slice(&done(&answer)).unwrap();
            assert_eq!(output.status, 303);
            assert_eq!(output.body, b"redirect response");
        }
        let replacement = if delivery_failure {
            Some(Cell::register(&custodian, env.now()).await)
        } else {
            None
        };
        let retry_cell = replacement.as_ref().unwrap_or(&cell);
        let mut retry = retry_cell.call(
            &creator,
            &p,
            &clause.name,
            &content_params(&content, &[]),
            call.passport.statement.effect,
            Some(&content),
            env.now(),
        );
        retry.facts.grant = call.facts.grant;
        let replay = custodian.use_secret(retry).await;
        assert_eq!(replay.result, answer.result);
        assert_eq!(
            fake.seen().len(),
            1,
            "no redirect outside the grant or E3 replay"
        );
    }
}

/// A bound token's proof goes with an agent's own request too (§7.11, RFC 9449 §7.1). A policy
/// with a use that cannot carry a proof asks the issuer for an ordinary token.
#[tokio::test]
async fn a_contained_use_proves_the_key_its_token_is_bound_to() {
    use rtk_custodian::protocol::{ExchangeSpec, IngestAnswer};
    use rtk_custodian::sidecar::{HttpOutput, HttpUse};
    use rtk_secrets::policy::{ContainedForm, UseForm};
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let creator = Creator::new(1);
    let token = format!("bound_{}", data_encoding::HEXLOWER.encode(&random16()));
    let fake = Fake::start(
        &ca,
        dpop::server(token.clone(), env.now().as_millis() / 1000, || {
            Reply::Json(200, json!({"items": 2}))
        }),
    )
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let key = custodian.identity().custodian_key;
    let exchange = async |form: UseForm| {
        let mut clause = bound(
            "none",
            "none",
            "none",
            fake.destination(),
            MraClass::Mra4,
            EffectClass::E3,
        );
        clause.name = "http".into();
        clause.form = form;
        content_rule(&mut clause);
        let mut p = policy(
            &creator,
            key,
            SecretKind::Token,
            vec![clause.clone()],
            Some(5),
            env.now(),
        );
        p.acknowledgments.reveal_equivalent = true;
        let answer = custodian
            .exchange(
                &creator.context(),
                creator.request(&p, rtk_proto::IngestOrigin::Exchange, key, 0, env.now()),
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
        (p, clause, answer)
    };
    let form = UseForm::Contained {
        form: ContainedForm::FormFill,
        position: "access_token".into(),
        method: Some("POST".into()),
        path_prefix: Some("/api/".into()),
    };
    let (_, _, refused) = exchange(form).await;
    assert!(matches!(refused, IngestAnswer::Refused(_)));
    let asked = fake.seen().pop().unwrap();
    assert!(asked.headers.iter().all(|(name, _)| name != "dpop"));

    let (p, clause, answer) = exchange(UseForm::Contained {
        form: ContainedForm::HttpHeader,
        position: "authorization".into(),
        method: Some("GET".into()),
        path_prefix: Some("/api/".into()),
    })
    .await;
    custodian
        .accept(
            sealed(answer),
            creator.facts(rtk_proto::IngestOrigin::Exchange),
        )
        .await
        .unwrap();
    let cell = Cell::register(&custodian, env.now()).await;
    let placeholder = "placeholder-for-bound-token";
    let content = HttpUse {
        origin: fake.origin.clone(),
        method: "GET".into(),
        path: "/api/items?page=2".into(),
        headers: vec![("authorization".into(), format!("Bearer {placeholder}"))],
        body: vec![],
        placeholder: placeholder.into(),
    }
    .encode()
    .unwrap();
    let mut call = cell.call(
        &creator,
        &p,
        &clause.name,
        &content_params(&content, &[]),
        effect(),
        Some(&content),
        env.now(),
    );
    call.facts.grant = Some(grant(&creator, &p, &clause, env.now()));
    let answer = custodian.use_secret(call).await;
    no_value(&answer, token.as_bytes());
    let output: HttpOutput = rtk_codec::from_slice(&done(&answer)).unwrap();
    assert_eq!(output.status, 200);
    assert_eq!(output.body, br#"{"items":2}"#);
}

/// Dropping a caller cannot strand an admitted use or its durable release/commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_use_finishes_its_commit_and_replays_without_reexecution() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let fake = Fake::start(&ca, {
        let (entered, release) = (entered.clone(), release.clone());
        move |_| {
            entered.notify_one();
            Reply::Wait(
                release.clone(),
                Box::new(Reply::Json(201, json!({"outcome":"created","id":"one"}))),
            )
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
    config.reviewed_adapters.insert(reviewed("acme-http"));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let mut clause = bound(
        "acme-http",
        "create_order",
        "acme",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E3,
    );
    clause.parameters = BTreeMap::from([
        ("sku".into(), ParameterRule::Text { max_bytes: 32 }),
        (
            "quantity".into(),
            ParameterRule::Integer { min: 1, max: 1000 },
        ),
    ]);
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        Some(2),
        env.now(),
    );
    let value = data_encoding::HEXLOWER.encode(&random32());
    import(&custodian, &creator, &p, value.as_bytes(), env.now()).await;
    let cell = Cell::each_use(&custodian, env.now()).await;
    let args = params(&[("sku", text("widget")), ("quantity", Parameter::Integer(1))]);
    let eff = effect();
    let make = || cell.call(&creator, &p, &clause.name, &args, eff, None, env.now());
    let service = custodian.clone();
    let call = make();
    let caller = tokio::spawn(async move { service.use_secret(call).await });
    entered.notified().await;
    // Hold the real SQLite writer while the completed network call reaches delivery/commit.
    let database = rusqlite::Connection::open(env.db()).unwrap();
    database.execute_batch("BEGIN IMMEDIATE").unwrap();
    release.notify_one();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    database.execute_batch("ROLLBACK").unwrap();
    let UseEffect::Journaled { attempt_id, .. } = eff else {
        unreachable!()
    };
    // A test wait, not a product deadline: the cancelled use's own commit must land, however
    // long a loaded host takes to retry the SQLite writer it was held off.
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if custodian
                .ledger(p.handle, 0)
                .await
                .unwrap()
                .iter()
                .any(|entry| {
                    entry.statement.attempt == Some(attempt_id) && entry.statement.outcome.is_none()
                })
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let mut next = make();
    next.passport = cell.passport(p.handle, &clause.name, &args, effect());
    release.notify_one();
    done(&custodian.use_secret(next).await);
    done(&custodian.use_secret(make()).await);
    assert_eq!(fake.seen().len(), 2);
    assert_eq!(custodian.halted().await, None);
}

#[tokio::test]
async fn a_bad_verifier_is_a_non_vote_and_cannot_veto_an_honest_quorum() {
    use rtk_custodian::verifier::{AuthorizeRequest, AuthorizeVote, VClient, VerifierEndpoint};
    use rtk_secrets::epoch::{VerifierSet, VerifierState};
    for bad_reply in [0, 1, 2] {
        let env = Env::new();
        let ca = rtk_testkit::TestCa::new();
        let device = device_key();
        let mut fakes = Vec::new();
        let mut endpoints = Vec::new();
        for i in 0..3 {
            let key = rtk_crypto::SigningKey::generate(
                &mut rtk_crypto::OsRng,
                rtk_crypto::KeyClass::Verifier,
            );
            let public = key.verifying_key();
            let fake = Fake::start(&ca, move |seen| {
                if i == 0 && bad_reply == 0 {
                    return Reply::Raw(200, vec![], b"invalid vote".to_vec());
                }
                let mut request: Signed<AuthorizeRequest> =
                    rtk_codec::from_slice(&seen.body).unwrap();
                if i == 0 && bad_reply == 1 {
                    request.statement.id = rtk_secrets::AuthorizationId(random16());
                }
                let mut vote = Signed::sign(
                    AuthorizeVote {
                        verifier: principal(7 + i),
                        request: request.statement,
                    },
                    &key,
                )
                .unwrap();
                if i == 0 && bad_reply == 2 {
                    vote = Signed::sign(vote.statement, &device_key()).unwrap();
                }
                let reply = Reply::Raw(200, vec![], rtk_codec::to_vec(&vote).unwrap());
                if i == 0 {
                    reply
                } else {
                    Reply::Delayed(50, Box::new(reply))
                }
            })
            .await;
            let config = network(&ca, &[&fake.origin], env.clock.clone());
            let tls = rtk_net::tls::ClientTls::new(config.roots, None, None, config.clock).unwrap();
            endpoints.push(VerifierEndpoint {
                principal: principal(7 + i),
                key: public,
                url: rtk_net::Destination::parse(&fake.origin).unwrap(),
                network: rtk_net::Network::new(config.policy, config.dns, tls),
            });
            fakes.push(fake);
        }
        let client = VClient::new(endpoints, env.compute.clone()).unwrap();
        let mut state = VerifierState::new(VerifierSet {
            id: rtk_secrets::ConfigId(random32()),
            members: BTreeSet::from([principal(7), principal(8), principal(9)]),
            independent: BTreeSet::from([principal(7), principal(8), principal(9)]),
            threshold: 2,
            bootstrap: false,
        })
        .unwrap();
        let custodian = env.open().await;
        let request = AuthorizeRequest {
            custodian: custodian.identity().custodian_key,
            id: rtk_secrets::AuthorizationId(random16()),
            epoch: state.epoch(),
            command: random32(),
            release: None,
            anchor: None,
            advance_to: None,
        };
        let (authorization, proof) = client
            .authorize(Signed::sign(request.clone(), &device).unwrap(), &mut state)
            .await
            .unwrap();
        assert_eq!(proof.signers, BTreeSet::from([principal(8), principal(9)]));
        state
            .redeem(&authorization, request.command, Some(&proof))
            .unwrap();
    }
}

#[tokio::test]
async fn transient_accept_pressure_does_not_end_the_proxy() {
    let output = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "proxy_terminates_tls_and_substitutes_only_at_the_pin_for_a_long_lived_session",
            "--nocapture",
        ])
        .env("RTK_FIX2_ACCEPT_PRESSURE", "1")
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
}

/// A quorum can finish despite a silent member. Even a total outage must leave
/// the supervisor able to distinguish the vote from a stuck database.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_silent_verifier_and_the_heartbeat() {
    use rtk_custodian::verifier::{AuthorizeVote, Installation, OnlineRequest, principal as named};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::time::{Duration, timeout};
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let outage = Arc::new(AtomicBool::new(false));
    let waiting = Arc::new(tokio::sync::Notify::new());
    let mut origins = Vec::new();
    let mut keys = Vec::new();
    let mut fakes = Vec::new();
    for index in 0..3 {
        let (outage, waiting) = (outage.clone(), waiting.clone());
        let key = rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::OsRng,
            rtk_crypto::KeyClass::Verifier,
        );
        let public = key.verifying_key();
        let fake = Fake::start(&ca, move |seen| {
            if outage.load(Ordering::SeqCst) {
                waiting.notify_one();
            } else if index != 0 {
                let request = rtk_codec::from_slice::<OnlineRequest>(&seen.body)
                    .unwrap()
                    .request
                    .statement;
                let vote = AuthorizeVote {
                    verifier: named(&public),
                    request,
                };
                let vote = Signed::sign(vote, &key).unwrap();
                return Reply::Raw(200, vec![], rtk_codec::to_vec(&vote).unwrap());
            }
            Reply::Wait(Arc::default(), Box::new(Reply::Hangup))
        })
        .await;
        origins.push(fake.origin.replace("localhost", "127.0.0.1"));
        keys.push(public);
        fakes.push(fake);
    }
    let mut config = env.config();
    config.verifier = Some(
        Installation {
            generation: 0,
            configuration: [0; 32],
            threshold: 2,
            keys,
            urls: origins.iter().map(|o| format!("{o}/authorize")).collect(),
            ca: vec![ca.cert_der().as_ref().to_vec()],
            internal: origins
                .iter()
                .map(|o| (o.clone(), vec![std::net::Ipv4Addr::LOCALHOST.into()]))
                .collect(),
            manifest: vec![],
        }
        .client(env.compute.clone(), env.clock.clone())
        .unwrap(),
    );
    let c = Custodian::open(config).await.unwrap();
    let callers = futures::future::join_all((0..6).map(|_| Cell::register(&c, env.now())));
    let heartbeat = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        timeout(Duration::from_secs(30), c.wait_responsive())
            .await
            .expect("supervisor would kill the custodian behind six callers");
    };
    tokio::join!(callers, heartbeat);
    timeout(Duration::from_secs(8), Cell::register(&c, env.now()))
        .await
        .expect("two votes must finish before the silent member times out");
    assert!(!fakes[1].seen().is_empty());

    // A store that hangs under the commit lock is still noticed.
    let writer = rusqlite::Connection::open(env.db()).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    tokio::join!(Cell::register(&c, env.now()), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        timeout(Duration::from_secs(2), c.wait_responsive())
            .await
            .expect_err("a hung store passed for a working custodian");
        writer.execute_batch("ROLLBACK").unwrap();
    });

    outage.store(true, Ordering::SeqCst);
    tokio::select! {
        _ = Cell::register(&c, env.now()) => panic!("commit without votes"),
        () = async {
            waiting.notified().await;
            timeout(Duration::from_secs(4), c.wait_responsive()).await.expect("heartbeat blocked by a vote in progress");
        } => {}
    }
}
