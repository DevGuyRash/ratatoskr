//! Key-bound uses (MRA-1): signing and MAC adapters whose objects the custodian builds from
//! typed fields, decryption adapters over CCA-secure formats, single-use passports across a
//! restart, slice discard after a restore, and relay to another principal's custodian.
mod common;

use common::*;
use rtk_crypto::rand_core::OsRng;
use rtk_custodian::Custodian;
use rtk_custodian::protocol::{GenerateSpec, IngestAnswer, RelayCall, RelayNarrowing, UseCall};
use rtk_proto::{
    CustodianRecipient, ExtKey, ExternalClass, IngestOrigin, RelayRequest, RelayTarget, UseEffect,
    UseResult,
};
use rtk_secrets::budget::{BudgetMode, BudgetPolicy, SliceGrant};
use rtk_secrets::policy::{Parameter, ParameterRule, Recipient, RelayPolicy, UseClause, UsePolicy};
use rtk_secrets::{CustodianId, SliceId};
use rtk_types::{
    AttemptId, CustodianClass, DeviceId, EffectClass, EnforcementClass, MraClass, Outcome,
    RequestId, SecretKind,
};
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::Arc;

const REVIEWED: [&str; 9] = [
    "acme-http",
    "jwt",
    "git-commit",
    "sshsig",
    "webhook-v1",
    "webhook-verify",
    "age-decrypt",
    "hpke-decrypt",
    "openpgp-decrypt",
];

async fn open(env: &Env) -> Custodian {
    let mut config = env.config();
    config.reviewed_adapters = REVIEWED.iter().map(|a| reviewed(a)).collect();
    let custodian = Custodian::open(config).await.unwrap();
    custodian.vouch_for_recipients();
    custodian
}

fn enumeration(value: &str) -> ParameterRule {
    ParameterRule::Enumeration(BTreeSet::from([value.to_owned()]))
}

fn clause(
    adapter: &str,
    operation: &str,
    domain: &str,
    class: MraClass,
    rules: &[(&str, ParameterRule)],
) -> UseClause {
    let mut clause = bound(
        adapter,
        operation,
        domain,
        executable(),
        class,
        EffectClass::E1,
    );
    clause.parameters = rules
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect();
    clause
}

fn sha256_hex(content: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(content))
}

/// Generate an Ed25519 key inside the custodian under `uses`; returns the policy and the
/// public key, the only part that leaves.
async fn generated_key(
    env: &Env,
    custodian: &Custodian,
    creator: &Creator,
    uses: Vec<UseClause>,
    count: Option<u64>,
) -> (UsePolicy, [u8; 32]) {
    let key = custodian.identity().custodian_key;
    let policy = policy(creator, key, SecretKind::SigningKey, uses, count, env.now());
    let request = creator.request(&policy, IngestOrigin::Generate, key, 0, env.now());
    let IngestAnswer::Sealed {
        payload, public, ..
    } = custodian
        .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
        .await
    else {
        panic!("generated");
    };
    custodian
        .accept(payload, creator.facts(IngestOrigin::Generate))
        .await
        .unwrap();
    (policy, public.unwrap().try_into().unwrap())
}

fn jwt_clause() -> UseClause {
    clause(
        "jwt",
        "sign_jwt",
        "jwt",
        MraClass::Mra1,
        &[
            ("iss", enumeration("https://issuer.test")),
            ("aud", enumeration("api.test")),
            ("kid", enumeration("k1")),
            ("sub", ParameterRule::Text { max_bytes: 256 }),
            ("scope", ParameterRule::Text { max_bytes: 512 }),
            ("lifetime_s", ParameterRule::Integer { min: 1, max: 86400 }),
        ],
    )
}

fn jwt_params(lifetime: i64) -> rtk_custodian::adapter::ParamMap {
    params(&[
        ("iss", text("https://issuer.test")),
        ("aud", text("api.test")),
        ("kid", text("k1")),
        ("sub", text("agent-2")),
        ("scope", text("read")),
        ("lifetime_s", Parameter::Integer(lifetime)),
    ])
}

fn jwt_call(
    cell: &Cell,
    creator: &Creator,
    policy: &UsePolicy,
    lifetime: i64,
    env: &Env,
) -> UseCall {
    cell.call(
        creator,
        policy,
        "bound:jwt:sign_jwt",
        &jwt_params(lifetime),
        UseEffect::Internal,
        None,
        env.now(),
    )
}

/// PRD §15.4. What a custodian allows and refuses follows from the policy, the caller, the counts and
/// the leakage budget alone, whichever store keeps them: each decision is made again from its record.
async fn decisions_follow_from_their_records(store: Option<rtk_custodian::StoreConfig>) {
    let env = Env::new();
    let mut config = env.config();
    config.reviewed_adapters = REVIEWED.iter().map(|a| reviewed(a)).collect();
    if let Some(store) = store {
        config.store = store;
    }
    let custodian = Custodian::open(config).await.unwrap();
    custodian.vouch_for_recipients();
    let trace = Arc::new(rtk_env::MemorySink::new());
    assert!(custodian.trace_decisions(trace.clone()));
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let mut policy = policy(
        &creator,
        key,
        SecretKind::SigningKey,
        vec![jwt_clause()],
        Some(2),
        env.now(),
    );
    policy.relay = Some(RelayPolicy {
        targets: vec![RelayTarget::Principal(principal(3))],
        maximum_depth: 1,
        approvers: Default::default(),
    });
    let request = creator.request(&policy, IngestOrigin::Generate, key, 0, env.now());
    let IngestAnswer::Sealed { payload, .. } = custodian
        .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
        .await
    else {
        panic!("generated");
    };
    let facts = creator.facts(IngestOrigin::Generate);
    custodian.accept(payload, facts).await.unwrap();
    let cell = Cell::register(&custodian, env.now()).await;
    for _ in 0..2 {
        done(
            &custodian
                .use_secret(jwt_call(&cell, &creator, &policy, 60, &env))
                .await,
        );
    }
    let third = jwt_call(&cell, &creator, &policy, 60, &env);
    assert!(matches!(
        custodian.use_secret(third).await.result,
        UseResult::Refused(_)
    ));
    // Nothing is left to hand on either.
    let other = Env::new();
    let other = open(&other).await.identity().custodian_key;
    let mut child = policy.clone();
    child.depth = 1;
    child.relay = None;
    child.recipients = vec![Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: other.into(),
    }];
    child.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Partitioned,
        count: Some(1),
        slices: vec![SliceGrant {
            id: SliceId(random16()),
            custodian: other.into(),
            size: 1,
        }],
    };
    let holder = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Session);
    let relay = RelayCall {
        approved_by: None,
        intent: [0; 32],
        after: rtk_types::Seq(1),
        evidence: None,
        request: RelayRequest {
            handle: policy.handle,
            to: RelayTarget::Principal(principal(3)),
            recipient: CustodianRecipient {
                principal: principal(3),
                device: DeviceId::from_bytes([3; 16]),
                custodian_key: other,
            },
            uses: Some(1),
            narrowing: rtk_codec::to_vec(&RelayNarrowing { child }).unwrap(),
            request_id: RequestId::from_bytes(random16()),
        },
        caller: principal(AGENT),
        token: creator.token(&policy, &holder.verifying_key(), env.now()),
        holder: holder.verifying_key().to_bytes(),
        facts: gate_facts(env.now()),
        consent: true,
        role_membership_verified: false,
        recipient_custody: CustodianClass::Sc1,
        recipient_attested: false,
        recipient_enforcement: EnforcementClass::X1,
        recipient_is_agent: true,
    };
    assert!(custodian.relay(relay).await.is_err());
    let (allowed, refused) = decided_again(&trace);
    assert_eq!(allowed, 2);
    assert!(refused >= 2, "a third use and a relay, {refused}");
}

#[tokio::test]
async fn decisions_follow_from_their_records_sqlite() {
    decisions_follow_from_their_records(None).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn decisions_follow_from_their_records_postgres() {
    let cluster = match rtk_testkit::PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let database = cluster.create_database().await;
    let config = cluster.config(&database);
    let manager = deadpool_postgres::Manager::new(config, tokio_postgres::NoTls);
    let pool = deadpool_postgres::Pool::builder(manager)
        .max_size(4)
        .runtime(deadpool_postgres::Runtime::Tokio1)
        .build()
        .unwrap();
    let store = rtk_custodian::StoreConfig::Postgres(pool);
    decisions_follow_from_their_records(Some(store)).await;
}

/// §4.9, §7.11. Restore both agents on a fresh custodian. Each key must still
/// perform its own signed use, only from its own recipient's cell.
#[tokio::test]
async fn shared_custody_backup_restores_each_agents_signing_key() {
    use rtk_custodian::{backup, keys::BACKUP_DECLARATION};
    let env = Env::new();
    let service = open(&env).await;
    let creator = Creator::new(1);
    let key = service.identity().custodian_key;
    let mut standing = BTreeSet::new();
    let mut agents = Vec::new();
    for n in [AGENT, 3, 4] {
        let mut policy = policy(
            &creator,
            key,
            SecretKind::SigningKey,
            vec![jwt_clause()],
            None,
            env.now(),
        );
        policy.recipients[0].principal = principal(n);
        let mut request = creator.request(&policy, IngestOrigin::Generate, key, 0, env.now());
        request.recipients[0].principal = principal(n);
        request.recipients[0].device = DeviceId::from_bytes([n; 16]);
        let IngestAnswer::Sealed {
            payload, public, ..
        } = service
            .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
            .await
        else {
            panic!("generated");
        };
        service
            .accept(payload, creator.facts(IngestOrigin::Generate))
            .await
            .unwrap();
        // An assessment by another principal cannot put the third key in the backup.
        standing.insert((
            principal(if n == 4 { AGENT } else { n }),
            policy.handle,
            policy.generation,
        ));
        agents.push((principal(n), policy, public.unwrap()));
    }
    let code = rtk_crypto::X25519Secret::generate(&mut OsRng);
    let (sealed, coverage) = service
        .backup_custody(code.public_key(), BACKUP_DECLARATION, &standing)
        .await
        .unwrap();
    assert_eq!(coverage.included.len(), 2);
    assert_eq!(coverage.omitted, BTreeSet::from([principal(4)]));
    let fresh = Env::new();
    let seed = backup::unwrap_key(&sealed, &code).unwrap();
    let opened =
        backup::RestoredCustody::open(&sealed, &seed, fresh.key_store.as_ref(), &mut OsRng)
            .unwrap();
    let mut config = fresh.config();
    config.reviewed_adapters = REVIEWED.iter().map(|a| reviewed(a)).collect();
    let restored = Custodian::open_restored(config, &opened).await.unwrap();
    assert!(
        restored
            .inventory(principal(4), None)
            .await
            .unwrap()
            .is_empty()
    );
    for (who, policy, public) in &agents[..2] {
        let cell = Cell::register_for(&restored, *who, fresh.now()).await;
        for (owner, other, _) in &agents[..2] {
            let answer = restored
                .use_secret(jwt_call(&cell, &creator, other, 600, &fresh))
                .await;
            if who != owner {
                assert!(matches!(answer.result, UseResult::Refused(_)));
                continue;
            }
            assert_eq!(other.handle, policy.handle);
            let output: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
            let (signed, encoded) = output["token"].as_str().unwrap().rsplit_once('.').unwrap();
            let bytes = data_encoding::BASE64URL_NOPAD
                .decode(encoded.as_bytes())
                .unwrap();
            let signature = ed25519_dalek::Signature::from_slice(&bytes).unwrap();
            let key: [u8; 32] = public.clone().try_into().unwrap();
            ed25519_dalek::VerifyingKey::from_bytes(&key)
                .unwrap()
                .verify_strict(signed.as_bytes(), &signature)
                .unwrap();
        }
    }
}

/// SEC-7.11-MRA1, SEC-7.11-ADAPTER-CRYPTO-SIGN, APX-F-NO-RAW-CRYPTO: a key-bound use returns
/// only a token the gate built from typed claims, verifiable with the public key; the policy
/// pins issuer, audience and key ID, and no token outlives the policy.
#[tokio::test]
async fn a_jwt_use_returns_only_a_token_built_from_typed_claims() {
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let (policy, public) =
        generated_key(&env, &custodian, &creator, vec![jwt_clause()], None).await;
    let panel = custodian.explain(policy.handle).await.unwrap();
    assert!(panel.handle.labels().iter().any(|line| line
        == "your agent can cause the gate to sign JWTs with typed claims as https://issuer.test within budget"));
    let cell = Cell::register(&custodian, env.now()).await;
    let answer = custodian
        .use_secret(jwt_call(&cell, &creator, &policy, 600, &env))
        .await;
    let output: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
    let token = output["token"].as_str().unwrap();
    let mut parts = token.split('.');
    let (header, claims, signature) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );
    let decode = |part: &str| {
        data_encoding::BASE64URL_NOPAD
            .decode(part.as_bytes())
            .unwrap()
    };
    let signature = ed25519_dalek::Signature::from_slice(&decode(signature)).unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&public)
        .unwrap()
        .verify_strict(format!("{header}.{claims}").as_bytes(), &signature)
        .unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&decode(claims)).unwrap();
    let iat = env.now().as_millis() / 1000;
    assert_eq!(
        claims,
        json!({"aud": "api.test", "exp": iat + 600, "iat": iat, "iss": "https://issuer.test",
               "scope": "read", "sub": "agent-2"})
    );
    let header: serde_json::Value = serde_json::from_slice(&decode(header)).unwrap();
    assert_eq!(header, json!({"alg": "EdDSA", "kid": "k1", "typ": "JWT"}));

    // An issuer the policy does not pin, or a token outliving the policy, is outside the adapter.
    let outside = Outcome::SecretUseDenied {
        reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
    };
    let mut forged = jwt_params(600);
    forged.insert("iss".into(), text("https://other.test"));
    let call = cell.call(
        &creator,
        &policy,
        "bound:jwt:sign_jwt",
        &forged,
        UseEffect::Internal,
        None,
        env.now(),
    );
    assert_eq!(refusal(&custodian.use_secret(call).await), outside);
    env.clock
        .advance(rtk_types::DurationMs::from_mins(24 * 60 - 5));
    let late = jwt_call(&cell, &creator, &policy, 3600, &env);
    assert_eq!(refusal(&custodian.use_secret(late).await), outside);
    // Agent-chosen bytes are never signed: a document offered to the JWT operation is refused.
    let mut with_content = jwt_call(&cell, &creator, &policy, 60, &env);
    with_content.content = Some(serde_bytes::ByteBuf::from(b"raw bytes to sign".to_vec()));
    assert_eq!(refusal(&custodian.use_secret(with_content).await), outside);
}

/// A clock that moves on by a second whenever it is read, as a slow machine's does between two
/// readings.
struct Moving(Arc<rtk_env::ManualClock>);
impl rtk_env::Clock for Moving {
    fn now(&self) -> rtk_types::Timestamp {
        self.0.advance(rtk_types::DurationMs::from_secs(1));
        self.0.now()
    }
}

/// SEC-7.11-ADAPTER-CRYPTO-SIGN: the token says the time that was signed, however long the use took
/// between its plan and its signature.
#[tokio::test]
async fn a_token_of_a_slow_use_still_verifies() {
    let env = Env::new();
    let mut config = env.config();
    config.reviewed_adapters = REVIEWED.iter().map(|a| reviewed(a)).collect();
    config.clock = Arc::new(Moving(env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let (policy, public) =
        generated_key(&env, &custodian, &creator, vec![jwt_clause()], None).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let answer = custodian
        .use_secret(jwt_call(&cell, &creator, &policy, 600, &env))
        .await;
    let output: serde_json::Value = serde_json::from_slice(&done(&answer)).unwrap();
    let (signed, signature) = output["token"].as_str().unwrap().rsplit_once('.').unwrap();
    let signature = data_encoding::BASE64URL_NOPAD
        .decode(signature.as_bytes())
        .unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&public)
        .unwrap()
        .verify_strict(
            signed.as_bytes(),
            &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
        )
        .expect("the claims are the ones that were signed");
}

/// APX-F-NO-RAW-CRYPTO: a policy naming a raw `sign`, `mac` or `decrypt` use is refused at
/// creation; keys exist only behind bound adapters.
#[tokio::test]
async fn raw_sign_mac_and_decrypt_uses_are_refused_at_creation() {
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    for raw in ["sign", "mac", "decrypt"] {
        let valid = policy(
            &creator,
            key,
            SecretKind::SigningKey,
            vec![jwt_clause()],
            None,
            env.now(),
        );
        // The creator's token is genuine; only the policy names a raw operation.
        let mut request = creator.request(&valid, IngestOrigin::Generate, key, 0, env.now());
        let mut bundle = rtk_custodian::PolicyBundle::decode(&request.policy).unwrap();
        bundle.policy.uses[0].name = raw.into();
        request.policy = bundle.encode().unwrap();
        assert_eq!(
            custodian
                .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
                .await,
            IngestAnswer::Refused(Outcome::PolicyDenied)
        );
    }
}

fn ssh_public(public: [u8; 32]) -> ssh_key::PublicKey {
    ssh_key::PublicKey::new(
        ssh_key::public::KeyData::Ed25519(ssh_key::public::Ed25519PublicKey(public)),
        "",
    )
}

/// SEC-7.11-ADAPTER-CRYPTO-SIGN: a git commit object built from typed fields with the author
/// fixed by the policy, and an sshsig in the policy's one namespace, both verify against the
/// public key; the private key never leaves.
#[tokio::test]
async fn git_commit_and_sshsig_signatures_verify_against_the_public_key() {
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let cell = Cell::register(&custodian, env.now()).await;

    let git = clause(
        "git-commit",
        "sign_commit",
        "git-commit",
        MraClass::Mra1,
        &[
            ("tree", ParameterRule::Text { max_bytes: 64 }),
            ("parents", ParameterRule::Text { max_bytes: 520 }),
            ("author_name", enumeration("Build Bot")),
            ("author_email", enumeration("bot@example.test")),
            (
                "timestamp",
                ParameterRule::Integer {
                    min: 0,
                    max: 17179869184,
                },
            ),
            ("timezone", enumeration("+0000")),
            ("content_sha256", ParameterRule::Text { max_bytes: 64 }),
        ],
    );
    let (policy, public) = generated_key(&env, &custodian, &creator, vec![git], None).await;
    let message = b"Release 1.0\n";
    let tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    let parent = "a".repeat(40);
    let call = cell.call(
        &creator,
        &policy,
        "bound:git-commit:sign_commit",
        &params(&[
            ("tree", text(tree)),
            ("parents", text(&parent)),
            ("author_name", text("Build Bot")),
            ("author_email", text("bot@example.test")),
            ("timestamp", Parameter::Integer(1_791_000_000)),
            ("timezone", text("+0000")),
            ("content_sha256", text(&sha256_hex(message))),
        ]),
        UseEffect::Internal,
        Some(message),
        env.now(),
    );
    let output: serde_json::Value =
        serde_json::from_slice(&done(&custodian.use_secret(call).await)).unwrap();
    let signed = output["commit"].as_str().unwrap();
    let identity = "Build Bot <bot@example.test> 1791000000 +0000";
    let unsigned = format!(
        "tree {tree}\nparent {parent}\nauthor {identity}\ncommitter {identity}\n\nRelease 1.0\n"
    );
    let start = signed.find("\ngpgsig ").unwrap() + "\ngpgsig ".len();
    let end = signed.find("\n\n").unwrap();
    let armored = signed[start..end].replace("\n ", "\n");
    assert_eq!(
        format!(
            "{}{}",
            &signed[..start - "gpgsig ".len()],
            &signed[end + 1..]
        ),
        unsigned
    );
    let signature = ssh_key::SshSig::from_pem(armored.as_bytes()).unwrap();
    ssh_public(public)
        .verify("git", unsigned.as_bytes(), &signature)
        .unwrap();
    // The policy fixes the author: another identity is outside the adapter.
    let call = cell.call(
        &creator,
        &policy,
        "bound:git-commit:sign_commit",
        &params(&[
            ("tree", text(tree)),
            ("parents", text(&parent)),
            ("author_name", text("Someone Else")),
            ("author_email", text("bot@example.test")),
            ("timestamp", Parameter::Integer(1_791_000_000)),
            ("timezone", text("+0000")),
            ("content_sha256", text(&sha256_hex(message))),
        ]),
        UseEffect::Internal,
        Some(message),
        env.now(),
    );
    assert!(matches!(
        custodian.use_secret(call).await.result,
        UseResult::Refused(Outcome::SecretUseDenied { .. })
    ));

    let sshsig = clause(
        "sshsig",
        "sign",
        "sshsig",
        MraClass::Mra1,
        &[
            ("content_sha256", ParameterRule::Text { max_bytes: 64 }),
            ("namespace", enumeration("release-artifacts@example.test")),
        ],
    );
    let (policy, public) = generated_key(&env, &custodian, &creator, vec![sshsig], None).await;
    let document = b"artifact digest list\n";
    let call = cell.call(
        &creator,
        &policy,
        "bound:sshsig:sign",
        &params(&[
            ("content_sha256", text(&sha256_hex(document))),
            ("namespace", text("release-artifacts@example.test")),
        ]),
        UseEffect::Internal,
        Some(document),
        env.now(),
    );
    let output: serde_json::Value =
        serde_json::from_slice(&done(&custodian.use_secret(call).await)).unwrap();
    let signature = ssh_key::SshSig::from_pem(output["signature"].as_str().unwrap()).unwrap();
    ssh_public(public)
        .verify("release-artifacts@example.test", document, &signature)
        .unwrap();
    assert!(
        ssh_public(public)
            .verify("git", document, &signature)
            .is_err(),
        "the signature is bound to the policy's one namespace"
    );
    // A document that does not match its declared digest is refused.
    let call = cell.call(
        &creator,
        &policy,
        "bound:sshsig:sign",
        &params(&[
            ("content_sha256", text(&sha256_hex(b"something else"))),
            ("namespace", text("release-artifacts@example.test")),
        ]),
        UseEffect::Internal,
        Some(document),
        env.now(),
    );
    assert!(matches!(
        custodian.use_secret(call).await.result,
        UseResult::Refused(Outcome::SecretUseDenied { .. })
    ));
}

fn webhook_delivery(sink: &Fake) -> UseClause {
    let mut deliver = clause(
        "webhook-v1",
        "deliver",
        "standard-webhooks-hmac",
        MraClass::Mra3,
        &[
            ("path", enumeration("/hooks")),
            ("msg_id", ParameterRule::Text { max_bytes: 128 }),
            (
                "timestamp",
                ParameterRule::Integer {
                    min: 0,
                    max: 17179869184,
                },
            ),
            ("event", enumeration("order.created")),
            ("subject", ParameterRule::Text { max_bytes: 256 }),
        ],
    );
    deliver.destination = sink.destination();
    deliver.effect = EffectClass::E3;
    deliver
}

/// SEC-7.11-ADAPTER-CRYPTO-SIGN (Standard Webhooks), the ingest `verify-mac` operation: the
/// custodian signs the delivery it sends to the one pinned sink (the signature is never
/// returned), and verifies a provider's signature, returning only the verdict.
#[tokio::test]
async fn webhook_deliveries_are_signed_for_the_pinned_sink_and_verify_mac_returns_a_verdict() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let sink = Fake::start(&ca, |_| Reply::Json(200, json!({}))).await;
    let mut config = env.config();
    config.reviewed_adapters = REVIEWED.iter().map(|a| reviewed(a)).collect();
    config.network = Some(network(&ca, &[sink.origin.as_str()], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let raw = random32();
    // The Standard Webhooks secret format, assembled at run time.
    let value = [
        ["whs", "ec_"].concat().into_bytes(),
        data_encoding::BASE64.encode(&raw).into_bytes(),
    ]
    .concat();
    let deliver = webhook_delivery(&sink);
    let verify = clause(
        "webhook-verify",
        "verify",
        "standard-webhooks-hmac",
        MraClass::Mra3,
        &[
            ("msg_id", ParameterRule::Text { max_bytes: 128 }),
            (
                "timestamp",
                ParameterRule::Integer {
                    min: 0,
                    max: 17179869184,
                },
            ),
            ("signature", ParameterRule::Text { max_bytes: 2048 }),
            ("content_sha256", ParameterRule::Text { max_bytes: 64 }),
        ],
    );
    let hex = || ParameterRule::Text { max_bytes: 64 };
    let verify_body = clause(
        "webhook-verify",
        "verify_body",
        "standard-webhooks-hmac",
        MraClass::Mra3,
        &[("signature", hex()), ("content_sha256", hex())],
    );
    let verify_stripe = clause(
        "webhook-verify",
        "verify_stripe",
        "standard-webhooks-hmac",
        MraClass::Mra3,
        &[
            (
                "timestamp",
                ParameterRule::Integer {
                    min: 0,
                    max: 17179869184,
                },
            ),
            ("signature", hex()),
            ("content_sha256", hex()),
        ],
    );
    let policy = policy(
        &creator,
        key,
        SecretKind::MacKey,
        vec![deliver, verify, verify_body, verify_stripe],
        None,
        env.now(),
    );
    import(&custodian, &creator, &policy, &value, env.now()).await;
    let panel = custodian.explain(policy.handle).await.unwrap();
    let labels = panel.handle.labels();
    assert!(labels.iter().any(|line| line.contains("only the verdict")));
    assert!(
        labels
            .iter()
            .any(|line| line.contains("sign webhook payloads"))
    );
    assert!(!labels.iter().any(|line| line.contains("sign verdicts")));
    let cell = Cell::each_use(&custodian, env.now()).await;
    let payload = br#"{"subject":"order-1","type":"order.created"}"#;
    let mut call = cell.call(
        &creator,
        &policy,
        "bound:webhook-v1:deliver",
        &params(&[
            ("path", text("/hooks")),
            ("msg_id", text("msg_1")),
            ("timestamp", Parameter::Integer(1_791_000_000)),
            ("event", text("order.created")),
            ("subject", text("order-1")),
        ]),
        UseEffect::Journaled {
            class: ExternalClass::E3,
            attempt_id: AttemptId::from_bytes(random16()),
            ext_key: ExtKey(random32()),
            claim_generation: None,
        },
        None,
        env.now(),
    );
    let mut raw_call = call.clone();
    raw_call.content = Some(br#"{"admin":true}"#.to_vec().into());
    assert_eq!(
        refusal(&custodian.use_secret(raw_call).await),
        rtk_custodian::adapter::schema::outside().outcome
    );
    assert!(sink.seen().is_empty());
    let mut fresh = call.passport.statement.clone();
    fresh.nonce = random32();
    call.passport = rtk_proto::Signed::sign(fresh, &cell.key).unwrap();
    let output: serde_json::Value =
        serde_json::from_slice(&done(&custodian.use_secret(call).await)).unwrap();
    assert_eq!(
        output,
        json!({"status": 200}),
        "only the sink's status returns"
    );
    let delivery = sink.seen().pop().unwrap();
    assert_eq!(
        (delivery.method.as_str(), delivery.path.as_str()),
        ("POST", "/hooks")
    );
    assert_eq!(delivery.body, payload);
    assert_eq!(
        delivery.authorization, None,
        "no credential is placed on a signed delivery"
    );
    let header = |name: &str| {
        delivery
            .headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    let expected = rtk_crypto::hmac_sha256(
        &raw,
        b"msg_1.1791000000.{\"subject\":\"order-1\",\"type\":\"order.created\"}",
    );
    assert_eq!(
        header("webhook-signature"),
        format!("v1,{}", data_encoding::BASE64.encode(&expected))
    );
    assert_eq!(header("webhook-id"), "msg_1");

    // verify-mac: a full tag verifies; any other is `false`; only the verdict leaves.
    for (signature, valid) in [
        (
            format!("v1,{}", data_encoding::BASE64.encode(&expected)),
            true,
        ),
        (
            format!("v1,{}", data_encoding::BASE64.encode(&[0u8; 32])),
            false,
        ),
    ] {
        let call = cell.call(
            &creator,
            &policy,
            "bound:webhook-verify:verify",
            &params(&[
                ("msg_id", text("msg_1")),
                ("timestamp", Parameter::Integer(1_791_000_000)),
                ("signature", text(&signature)),
                ("content_sha256", text(&sha256_hex(payload))),
            ]),
            UseEffect::Internal,
            Some(payload),
            env.now(),
        );
        let output: serde_json::Value =
            serde_json::from_slice(&done(&custodian.use_secret(call).await)).unwrap();
        assert_eq!(output, json!({"valid": valid}));
    }

    // Senders with a convention of their own (§25 E4) use the secret's text as the key, though it
    // looks like one that encodes its key.
    let at = Parameter::Integer(1_791_000_000);
    let timed = [b"1791000000.".as_slice(), payload].concat();
    for (operation, key, signed, valid) in [
        ("verify_body", value.as_slice(), payload.as_slice(), true),
        ("verify_body", raw.as_slice(), payload.as_slice(), false),
        ("verify_stripe", value.as_slice(), timed.as_slice(), true),
        ("verify_stripe", value.as_slice(), payload.as_slice(), false),
    ] {
        let tag = data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(key, signed));
        let mut given = vec![
            ("signature", text(&tag)),
            ("content_sha256", text(&sha256_hex(payload))),
        ];
        if operation == "verify_stripe" {
            given.push(("timestamp", at.clone()));
        }
        let call = cell.call(
            &creator,
            &policy,
            &format!("bound:webhook-verify:{operation}"),
            &params(&given),
            UseEffect::Internal,
            Some(payload),
            env.now(),
        );
        let output: serde_json::Value =
            serde_json::from_slice(&done(&custodian.use_secret(call).await)).unwrap();
        assert_eq!(output, json!({"valid": valid}), "{operation}");
    }
}

/// §17.3 `compat-hmac`, §7.11 "The object" and "Where the output goes": the gate signs a whole egress
/// event for the one sink its creator pinned, dates it itself, and gives back only the status. It
/// signs nothing else, and repeats a lost call only for a registration that accepts a second one.
#[tokio::test]
async fn a_whole_egress_event_is_signed_and_sent_from_custody() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let sink = Fake::start(&ca, |seen| {
        let lost = seen
            .headers
            .iter()
            .any(|(name, value)| name == "webhook-id" && value.starts_with("lost"));
        if lost {
            Reply::Hangup
        } else {
            Reply::Raw(503, vec![], b"busy".to_vec())
        }
    })
    .await;
    let mut config = env.config();
    config.reviewed_adapters = REVIEWED.iter().map(|a| reviewed(a)).collect();
    config.network = Some(network(&ca, &[sink.origin.as_str()], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let raw = random32();
    let value = [
        ["whs", "ec_"].concat().into_bytes(),
        data_encoding::BASE64.encode(&raw).into_bytes(),
    ]
    .concat();
    let mut deliver = clause(
        "webhook-v1",
        "deliver_event",
        "standard-webhooks-hmac",
        MraClass::Mra3,
        &[
            ("path", enumeration("/hook")),
            ("msg_id", ParameterRule::Text { max_bytes: 128 }),
            ("repeat", ParameterRule::Boolean),
            ("content_sha256", ParameterRule::Text { max_bytes: 64 }),
        ],
    );
    deliver.destination = sink.destination();
    deliver.effect = EffectClass::E3;
    let policy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::MacKey,
        vec![deliver],
        None,
        env.now(),
    );
    import(&custodian, &creator, &policy, &value, env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let none = rtk_types::BurnClass::none();
    let event = |id: &str| {
        rtk_webhooks::event::FrozenEvent::egress(
            rtk_webhooks::event::Egress {
                id: rtk_webhooks::event::EventId::new(id).unwrap(),
                source: "ratatoskr:principal/one",
                created: env.now(),
                message: rtk_types::MessageRef {
                    space: rtk_types::SpaceId::from_bytes([1; 16]),
                    seq: rtk_types::Seq(1),
                    header_digest: rtk_types::HeaderDigest::from_bytes([1; 32]),
                },
                ledger: rtk_proto::LedgerId([1; 16]),
                provenance: "member",
                kind: &rtk_types::Kind::Text,
                content: rtk_webhooks::event::Content::Text("deploy finished"),
                attachment_handles: &[],
                burn: &none,
                burn_by: None,
            },
            None,
        )
        .unwrap()
    };
    let send = async |id: &str, path: &str, repeat: bool, ext_key: ExtKey, payload: &[u8]| {
        custodian
            .use_secret(cell.call(
                &creator,
                &policy,
                "bound:webhook-v1:deliver_event",
                &params(&[
                    ("path", text(path)),
                    ("msg_id", text(id)),
                    ("repeat", Parameter::Boolean(repeat)),
                    ("content_sha256", text(&sha256_hex(payload))),
                ]),
                UseEffect::Journaled {
                    class: ExternalClass::E3,
                    attempt_id: AttemptId::from_bytes(random16()),
                    ext_key,
                    claim_generation: None,
                },
                Some(payload),
                env.now(),
            ))
            .await
    };

    // Not this event's envelope, or not this sink: nothing is signed and nothing leaves.
    let good = event("event-1");
    for (id, path, payload) in [
        ("event-2", "/hook", good.bytes()),
        ("event-1", "/admin", good.bytes()),
        (
            "event-1",
            "/hook",
            br#"{"transfer":"everything"}"#.as_slice(),
        ),
    ] {
        assert_eq!(
            refusal(&send(id, path, false, ExtKey(random32()), payload).await),
            rtk_custodian::adapter::schema::outside().outcome
        );
    }
    assert!(sink.seen().is_empty());

    // The status is the sink's own, whatever it is, and all that comes back.
    let output: serde_json::Value = serde_json::from_slice(&done(
        &send("event-1", "/hook", false, ExtKey(random32()), good.bytes()).await,
    ))
    .unwrap();
    assert_eq!(output, json!({"status": 503}));
    let seen = sink.seen().pop().unwrap();
    let header = |name: &str| {
        seen.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .unwrap()
    };
    assert_eq!(seen.body, good.bytes());
    assert_eq!(header("content-type"), good.content_type());
    let stamped = (env.now().as_millis() / 1000).to_string();
    assert_eq!(header("webhook-timestamp"), stamped, "the gate's own time");
    let mut signed = format!("event-1.{stamped}.").into_bytes();
    signed.extend_from_slice(good.bytes());
    assert_eq!(
        header("webhook-signature"),
        format!(
            "v1,{}",
            data_encoding::BASE64.encode(&rtk_crypto::hmac_sha256(&raw, &signed))
        )
    );

    // An answer that never came: a new attempt sends again only where a repeat is harmless.
    for (id, repeat, sent) in [("lost-1", false, 1), ("lost-2", true, 2)] {
        let before = sink.seen().len();
        let (lost, key) = (event(id), ExtKey(random32()));
        for _ in 0..2 {
            assert!(matches!(
                refusal(&send(id, "/hook", repeat, key, lost.bytes()).await),
                Outcome::OutcomeUnknown { .. }
            ));
        }
        assert_eq!(sink.seen().len() - before, sent, "{id}");
    }
}

fn decrypt_clause(adapter: &str) -> UseClause {
    clause(
        adapter,
        "decrypt",
        adapter,
        MraClass::Mra1,
        &[("content_sha256", ParameterRule::Text { max_bytes: 64 })],
    )
}

async fn decrypt(
    custodian: &Custodian,
    cell: &Cell,
    creator: &Creator,
    policy: &UsePolicy,
    adapter: &str,
    ciphertext: &[u8],
    env: &Env,
) -> UseResult {
    let call = cell.call(
        creator,
        policy,
        &format!("bound:{adapter}:decrypt"),
        &params(&[("content_sha256", text(&sha256_hex(ciphertext)))]),
        UseEffect::Internal,
        Some(ciphertext),
        env.now(),
    );
    custodian.use_secret(call).await.result
}

fn plaintext(result: &UseResult) -> Vec<u8> {
    let UseResult::Done { output, .. } = result else {
        panic!("decrypted: {result:?}");
    };
    let output: serde_json::Value = serde_json::from_slice(output).unwrap();
    data_encoding::BASE64
        .decode(output["plaintext"].as_str().unwrap().as_bytes())
        .unwrap()
}

fn age_encrypt(recipient: &dyn age::Recipient, message: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient)).unwrap();
    let mut out = Vec::new();
    let mut writer = encryptor.wrap_output(&mut out).unwrap();
    writer.write_all(message).unwrap();
    writer.finish().unwrap();
    out
}

/// SEC-7.11-ADAPTER-DECRYPT: age, HPKE and integrity-protected OpenPGP decrypt with a sealed
/// key and return the plaintext, the key's read right; every failure — a mauled or foreign
/// ciphertext, a passphrase-encrypted age file, garbage — is the one `decrypt-failed`.
#[tokio::test]
async fn decryption_adapters_return_plaintext_and_collapse_every_failure() {
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let cell = Cell::register(&custodian, env.now()).await;
    let message = b"the deploy credentials rotate on Friday";
    let failed = UseResult::Refused(Outcome::DecryptFailed);
    let decryption_policy = |adapter: &str| {
        policy(
            &creator,
            key,
            SecretKind::DecryptionKey,
            vec![decrypt_clause(adapter)],
            None,
            env.now(),
        )
    };

    // age (X25519 recipients only).
    let identity = rtk_crypto::classic_age_identity();
    let age_policy = decryption_policy("age-decrypt");
    use age::secrecy::ExposeSecret;
    let secret = identity.to_string();
    import(
        &custodian,
        &creator,
        &age_policy,
        secret.expose_secret().as_bytes(),
        env.now(),
    )
    .await;
    let ciphertext = age_encrypt(&identity.to_public(), message);
    let result = decrypt(
        &custodian,
        &cell,
        &creator,
        &age_policy,
        "age-decrypt",
        &ciphertext,
        &env,
    )
    .await;
    assert_eq!(plaintext(&result), message);
    let mut mauled = ciphertext.clone();
    let last = mauled.len() - 1;
    mauled[last] ^= 1;
    let foreign = age_encrypt(&rtk_crypto::classic_age_identity().to_public(), message);
    let passphrase = {
        use std::io::Write;
        let encryptor = age::Encryptor::with_user_passphrase(age::secrecy::SecretString::from(
            "correct horse".to_owned(),
        ));
        let mut out = Vec::new();
        let mut writer = encryptor.wrap_output(&mut out).unwrap();
        writer.write_all(message).unwrap();
        writer.finish().unwrap();
        out
    };
    for bad in [mauled, foreign, passphrase, b"not an age file".to_vec()] {
        assert_eq!(
            decrypt(
                &custodian,
                &cell,
                &creator,
                &age_policy,
                "age-decrypt",
                &bad,
                &env
            )
            .await,
            failed
        );
    }

    // HPKE (X25519, HKDF-SHA256, ChaCha20-Poly1305; info is the adapter domain).
    use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
    let mut hpke = hpke_rs::Hpke::<hpke_rs_rust_crypto::HpkeRustCrypto>::new(
        hpke_rs::Mode::Base,
        KemAlgorithm::DhKem25519,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    );
    // The private key's raw bytes, and its public key computed from the same generator output.
    let seed = random32();
    let mut private = [0u8; 32];
    rtk_crypto::rand_core::RngCore::fill_bytes(
        &mut rtk_crypto::SeededRng::from_seed(seed),
        &mut private,
    );
    let public = hpke_rs::HpkePublicKey::new(
        rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_seed(seed))
            .public_key()
            .to_bytes()
            .to_vec(),
    );
    let hpke_policy = decryption_policy("hpke-decrypt");
    import(&custodian, &creator, &hpke_policy, &private, env.now()).await;
    let (enc, ct) = hpke
        .seal(&public, b"hpke-decrypt", b"", message, None, None, None)
        .unwrap();
    let ciphertext = [enc.as_slice(), ct.as_slice()].concat();
    let result = decrypt(
        &custodian,
        &cell,
        &creator,
        &hpke_policy,
        "hpke-decrypt",
        &ciphertext,
        &env,
    )
    .await;
    assert_eq!(plaintext(&result), message);
    let (enc, ct) = hpke
        .seal(&public, b"another-domain", b"", message, None, None, None)
        .unwrap();
    let wrong_domain = [enc.as_slice(), ct.as_slice()].concat();
    for bad in [wrong_domain, ciphertext[..31].to_vec()] {
        assert_eq!(
            decrypt(
                &custodian,
                &cell,
                &creator,
                &hpke_policy,
                "hpke-decrypt",
                &bad,
                &env
            )
            .await,
            failed
        );
    }

    // OpenPGP with integrity protection (SEIPD), Curve25519 keys.
    use pgp::composed::{
        ArmorOptions, EncryptionCaps, KeyType, MessageBuilder, SecretKeyParamsBuilder,
        SubkeyParamsBuilder,
    };
    use pgp::crypto::ecc_curve::ECCCurve;
    use pgp::crypto::sym::SymmetricKeyAlgorithm;
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Agent <agent@example.test>".into())
        .subkeys(vec![
            SubkeyParamsBuilder::default()
                .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
                .can_encrypt(EncryptionCaps::All)
                .build()
                .unwrap(),
        ]);
    let mut rng = rtk_crypto::SeededRng::from_u64(120);
    let secret_key = params.build().unwrap().generate(&mut rng).unwrap();
    let armored = secret_key
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    let public_key = secret_key.to_public_key();
    let pgp_policy = decryption_policy("openpgp-decrypt");
    import(
        &custodian,
        &creator,
        &pgp_policy,
        armored.as_bytes(),
        env.now(),
    )
    .await;
    let mut builder = MessageBuilder::from_bytes("", message.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES128);
    builder
        .encrypt_to_key(&mut rng, &public_key.public_subkeys[0])
        .unwrap();
    let ciphertext = builder.to_vec(&mut rng).unwrap();
    let result = decrypt(
        &custodian,
        &cell,
        &creator,
        &pgp_policy,
        "openpgp-decrypt",
        &ciphertext,
        &env,
    )
    .await;
    assert_eq!(plaintext(&result), message);
    let mut mauled = ciphertext.clone();
    let last = mauled.len() - 1;
    mauled[last] ^= 1;
    for bad in [mauled, b"-----BEGIN PGP MESSAGE-----\nnot armor".to_vec()] {
        assert_eq!(
            decrypt(
                &custodian,
                &cell,
                &creator,
                &pgp_policy,
                "openpgp-decrypt",
                &bad,
                &env
            )
            .await,
            failed
        );
    }

    // A public-key sender can authenticate a compressed bomb; ciphertext bounds
    // alone do not bound the plaintext. The generated field permits 1,200,000
    // encoded bytes, so two million plaintext bytes must fail without release.
    let mut builder = MessageBuilder::from_bytes("", vec![b'x'; 2_000_000])
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES128);
    builder.compression(pgp::types::CompressionAlgorithm::ZLIB);
    builder
        .encrypt_to_key(&mut rng, &public_key.public_subkeys[0])
        .unwrap();
    let compressed = builder.to_vec(&mut rng).unwrap();
    assert!(compressed.len() < 900_000);
    assert_eq!(
        decrypt(
            &custodian,
            &cell,
            &creator,
            &pgp_policy,
            "openpgp-decrypt",
            &compressed,
            &env
        )
        .await,
        failed
    );

    // The handle says what a decryption key's use is: a read right over everything to it.
    let explanation = custodian.explain(pgp_policy.handle).await.unwrap();
    assert_eq!(explanation.custody, CustodianClass::Sc1);
    let labels = explanation.handle.labels();
    assert!(
        labels
            .iter()
            .any(|line| line == "read right over everything encrypted to that key")
    );
    assert!(
        !labels
            .iter()
            .any(|line| line.contains("cause the gate to sign"))
    );
}

/// SEC-7.11-ADAPTER-DECRYPT: refuse any secret key block containing a non-Curve25519 key.
#[tokio::test]
async fn openpgp_decryption_uses_only_curve25519_secrets() {
    let mut rng = rtk_crypto::SeededRng::from_u64(121);
    use pgp::composed::{
        ArmorOptions, EncryptionCaps, KeyType, MessageBuilder, SecretKeyParamsBuilder,
        SubkeyParamsBuilder,
    };
    use pgp::crypto::ecc_curve::ECCCurve;
    use pgp::crypto::sym::SymmetricKeyAlgorithm;
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let custodian_key = custodian.identity().custodian_key;
    let cell = Cell::register(&custodian, env.now()).await;
    let message = b"the deploy credentials rotate on Friday";
    for (primary, encryption, accepted) in [
        (KeyType::Ed25519, KeyType::X25519, true),
        (KeyType::Ed25519Legacy, KeyType::X25519, true),
        (KeyType::Ed25519, KeyType::ECDH(ECCCurve::P256), false),
        (KeyType::Ed25519, KeyType::ECDH(ECCCurve::P384), false),
        (KeyType::Ed25519, KeyType::ECDH(ECCCurve::P521), false),
        (KeyType::Ed25519, KeyType::X448, false),
        (KeyType::Ed25519, KeyType::Rsa(2048), false),
        (KeyType::ECDSA(ECCCurve::P256), KeyType::X25519, false),
        (KeyType::Ed448, KeyType::X25519, false),
        (KeyType::Rsa(2048), KeyType::X25519, false),
    ] {
        let case = format!("{primary:?} with {encryption:?}");
        let secret = SecretKeyParamsBuilder::default()
            .key_type(primary)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("Agent <agent@example.test>".into())
            .subkeys(vec![
                SubkeyParamsBuilder::default()
                    .key_type(encryption)
                    .can_encrypt(EncryptionCaps::All)
                    .build()
                    .unwrap(),
            ])
            .build()
            .unwrap()
            .generate(&mut rng)
            .unwrap();
        let mut builder = MessageBuilder::from_bytes("", message.to_vec())
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES128);
        builder
            .encrypt_to_key(&mut rng, &secret.to_public_key().public_subkeys[0])
            .unwrap();
        let ciphertext = builder.to_vec(&mut rng).unwrap();
        let policy = policy(
            &creator,
            custodian_key,
            SecretKind::DecryptionKey,
            vec![decrypt_clause("openpgp-decrypt")],
            None,
            env.now(),
        );
        let armored = secret.to_armored_string(ArmorOptions::default()).unwrap();
        import(&custodian, &creator, &policy, armored.as_bytes(), env.now()).await;
        let result = decrypt(
            &custodian,
            &cell,
            &creator,
            &policy,
            "openpgp-decrypt",
            &ciphertext,
            &env,
        )
        .await;
        if accepted {
            assert_eq!(plaintext(&result), message, "{case}");
        } else {
            assert_eq!(result, UseResult::Refused(Outcome::DecryptFailed), "{case}");
        }
    }
}

/// SEC-7.11-PASSPORT: a use passport is single-use across a custodian restart.
#[tokio::test]
async fn a_passport_stays_single_use_across_a_restart() {
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let (policy, _) = generated_key(&env, &custodian, &creator, vec![jwt_clause()], None).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let call = jwt_call(&cell, &creator, &policy, 60, &env);
    done(&custodian.use_secret(call.clone()).await);
    drop(custodian);
    let custodian = open(&env).await;
    let replay = custodian.use_secret(call).await;
    assert!(matches!(replay.result, UseResult::Refused(_)));
    assert!(
        replay.ledger.is_some(),
        "authenticated replay refusal is recorded"
    );
    // A fresh passport for the same use is performed.
    done(
        &custodian
            .use_secret(jwt_call(&cell, &creator, &policy, 60, &env))
            .await,
    );
}

/// SEC-7.11-BUDGET-RESTORE: a custodian whose database was restored from an earlier copy
/// detects it against its key store's monotonic counter and discards every slice it holds
/// before any use; the handle says so.
#[tokio::test]
async fn a_restored_custodian_discards_its_slices_before_any_use() {
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let (policy, _) = generated_key(&env, &custodian, &creator, vec![jwt_clause()], Some(5)).await;
    let cell = Cell::register(&custodian, env.now()).await;
    done(
        &custodian
            .use_secret(jwt_call(&cell, &creator, &policy, 60, &env))
            .await,
    );
    drop(custodian);
    let backup = env.dir.path().join("backup.db");
    std::fs::copy(env.db(), &backup).unwrap();
    assert!(
        !env.dir.path().join("custodian.db-wal").exists() || {
            // The WAL was checkpointed when the last connection closed.
            std::fs::metadata(env.dir.path().join("custodian.db-wal"))
                .unwrap()
                .len()
                == 0
        }
    );

    let custodian = open(&env).await;
    done(
        &custodian
            .use_secret(jwt_call(&cell, &creator, &policy, 60, &env))
            .await,
    );
    assert_eq!(
        custodian
            .explain(policy.handle)
            .await
            .unwrap()
            .handle
            .budget_remaining(),
        Some(3)
    );
    drop(custodian);
    // The operator restores the earlier database; the key store was not rolled back.
    std::fs::copy(&backup, env.db()).unwrap();
    for stale in ["custodian.db-wal", "custodian.db-shm"] {
        let _ = std::fs::remove_file(env.dir.path().join(stale));
    }
    let custodian = open(&env).await;
    let explanation = custodian.explain(policy.handle).await.unwrap();
    assert!(
        explanation
            .handle
            .labels()
            .iter()
            .any(|l| l.contains("restored from an earlier state; its slices were discarded")),
        "{:?}",
        explanation.handle.labels()
    );
    // A cell the restored state knows may have used passports the state no longer shows: it
    // ended with the restoration.
    assert!(matches!(
        refusal(
            &custodian
                .use_secret(jwt_call(&cell, &creator, &policy, 60, &env))
                .await
        ),
        Outcome::SecretUseDenied { .. }
    ));
    let cell = Cell::register(&custodian, env.now()).await;
    assert_eq!(
        refusal(
            &custodian
                .use_secret(jwt_call(&cell, &creator, &policy, 60, &env))
                .await
        ),
        Outcome::SecretBudgetExhausted
    );
}

/// §4.6 step 2 where the snapshot brought the custodian's counter back too: it sees nothing itself
/// and discards its slices on the endpoint's word, once for each restoration.
#[tokio::test]
async fn an_endpoint_restored_from_a_snapshot_ends_its_custodians_slices() {
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let (policy, _) = generated_key(&env, &custodian, &creator, vec![jwt_clause()], Some(5)).await;
    let cell = Cell::register(&custodian, env.now()).await;
    done(
        &custodian
            .use_secret(jwt_call(&cell, &creator, &policy, 60, &env))
            .await,
    );

    let found = env.now();
    custodian.endpoint_restored(found).await.unwrap();
    assert_eq!(
        refusal(
            &custodian
                .use_secret(jwt_call(&cell, &creator, &policy, 60, &env))
                .await
        ),
        Outcome::SecretBudgetExhausted
    );

    // What it is given afterwards counts, also when it hears of the same restoration again after
    // a restart.
    let (given, _) = generated_key(&env, &custodian, &creator, vec![jwt_clause()], Some(5)).await;
    drop(custodian);
    let custodian = open(&env).await;
    custodian.endpoint_restored(found).await.unwrap();
    let cell = Cell::register(&custodian, env.now()).await;
    done(
        &custodian
            .use_secret(jwt_call(&cell, &creator, &given, 60, &env))
            .await,
    );
}

/// SEC-7.11-BUDGET-RESTORE with a sequenced budget: the register, not the custodian's state, is
/// the authority. A winner proven before a snapshot and used after it looks unused in the
/// restored state; once the custodian detects the restoration, neither that passport nor its
/// reservation proof authorizes anything, and a new execution needs a new reservation.
#[tokio::test]
async fn a_restored_custodian_never_reuses_a_sequenced_winner() {
    let env = Env::new();
    let mut custodian = open(&env).await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let mut policy = policy(
        &creator,
        key,
        SecretKind::SigningKey,
        vec![jwt_clause()],
        None,
        env.now(),
    );
    policy.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(1),
        slices: vec![],
    };
    let sequencer = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Broker);
    let request = creator.request(&policy, IngestOrigin::Generate, key, 0, env.now());
    let IngestAnswer::Sealed { payload, .. } = custodian
        .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
        .await
    else {
        panic!("generated");
    };
    let mut facts = creator.facts(IngestOrigin::Generate);
    facts.sequencer = Some(sequencer.verifying_key());
    custodian.accept(payload, facts).await.unwrap();
    let cell = Cell::register(&custodian, env.now()).await;
    let call = jwt_call(&cell, &creator, &policy, 60, &env);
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
    custodian = open(&env).await;
    done(&custodian.use_secret(call.clone()).await);
    drop(custodian);
    env.restore(&backup).await;
    custodian = open(&env).await;
    assert!(matches!(
        refusal(&custodian.use_secret(call.clone()).await),
        Outcome::SecretUseDenied { .. }
    ));
    assert!(
        custodian
            .replay_reserve(&call.passport, rtk_types::Seq(1), &page)
            .await
            .is_err()
    );
    let cell = Cell::register(&custodian, env.now()).await;
    let fresh = jwt_call(&cell, &creator, &policy, 60, &env);
    let answer = custodian.use_secret(fresh.clone()).await;
    assert_eq!(refusal(&answer), Outcome::SecretBudgetUnreachable);
    assert!(answer.reserve.is_some());
    assert_eq!(
        custodian
            .prepare_reserve(&fresh.passport)
            .await
            .unwrap_err()
            .outcome,
        Outcome::SecretBudgetExhausted
    );
}

/// SEC-7.11 relay (`secret.relay`): the relaying custodian durably moves uses and leakage bits
/// to the recipient's custodian, re-seals the value to it with the policy narrowed, and signs
/// the transfer; the child opens only there, carries exactly the transferred uses, and never
/// widens the parent.
#[tokio::test]
async fn relay_moves_uses_to_the_recipient_custodian_and_never_widens() {
    let (env_a, env_b) = (Env::new(), Env::new());
    let a = open(&env_a).await;
    let trace = Arc::new(rtk_env::MemorySink::new());
    assert!(a.trace_decisions(trace.clone()));
    let b = open(&env_b).await;
    let creator = Creator::new(1);
    let key = a.identity().custodian_key;
    let mut parent = policy(
        &creator,
        key,
        SecretKind::SigningKey,
        vec![jwt_clause()],
        Some(10),
        env_a.now(),
    );
    parent.relay = Some(RelayPolicy {
        targets: vec![RelayTarget::Principal(principal(3))],
        maximum_depth: 1,
        approvers: Default::default(),
    });
    let request = creator.request(&parent, IngestOrigin::Generate, key, 0, env_a.now());
    let IngestAnswer::Sealed { payload, .. } = a
        .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
        .await
    else {
        panic!("generated");
    };
    a.accept(payload, creator.facts(IngestOrigin::Generate))
        .await
        .unwrap();

    let b_id = CustodianId::from(b.identity().custodian_key);
    let mut child = parent.clone();
    child.depth = 1;
    child.relay = None;
    child.recipients = vec![Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: b_id,
    }];
    child.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Partitioned,
        count: Some(4),
        slices: vec![SliceGrant {
            id: SliceId(random16()),
            custodian: b_id,
            size: 4,
        }],
    };
    let b_cell_key = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Session);
    let relayer = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Session);
    let relay = |child: &UsePolicy| RelayCall {
        approved_by: None,
        intent: [0; 32],
        after: rtk_types::Seq(1),
        evidence: None,
        request: RelayRequest {
            handle: parent.handle,
            to: RelayTarget::Principal(principal(3)),
            recipient: CustodianRecipient {
                principal: principal(3),
                device: DeviceId::from_bytes([3; 16]),
                custodian_key: b.identity().custodian_key,
            },
            uses: Some(4),
            narrowing: rtk_codec::to_vec(&RelayNarrowing {
                child: child.clone(),
            })
            .unwrap(),
            request_id: RequestId::from_bytes(random16()),
        },
        caller: principal(AGENT),
        token: creator.token(&parent, &relayer.verifying_key(), env_a.now()),
        holder: relayer.verifying_key().to_bytes(),
        facts: gate_facts(env_a.now()),
        consent: true,
        role_membership_verified: false,
        recipient_custody: CustodianClass::Sc1,
        recipient_attested: false,
        recipient_enforcement: EnforcementClass::X1,
        recipient_is_agent: true,
    };

    // A child that widens the parent is refused and moves nothing.
    let mut wider = child.clone();
    wider.uses[0].rate = None;
    assert!(a.relay(relay(&wider)).await.is_err());
    // Without the recipient's consent nothing moves either.
    let mut declined = relay(&child);
    declined.consent = false;
    assert_eq!(
        a.relay(declined).await.unwrap_err().outcome,
        Outcome::DeclinedByRecipientPolicy
    );
    assert_eq!(
        a.explain(parent.handle)
            .await
            .unwrap()
            .handle
            .budget_remaining(),
        Some(10)
    );

    let (payload, transferred, ledger) = a.relay(relay(&child)).await.unwrap();
    assert_eq!(transferred, 4);
    assert_eq!(
        decided_again(&trace),
        (1, 2),
        "one relay, after a wider one and one that was declined"
    );
    let entry = ledger.verify(&a.identity().statement_key).unwrap();
    assert!(matches!(
        entry.event,
        rtk_custodian::LedgerEvent::Relay { transferred: 4, .. }
    ));
    assert_eq!(
        a.explain(parent.handle)
            .await
            .unwrap()
            .handle
            .budget_remaining(),
        Some(6),
        "the uses moved; they were not copied"
    );
    let mut facts = creator.facts(IngestOrigin::Generate);
    facts.relay_signers = vec![(a.identity().custodian_key, a.identity().statement_key)];
    // The relaying custodian cannot open the child it sealed; the recipient's custodian can.
    assert_eq!(
        a.accept(payload.clone(), facts.clone())
            .await
            .unwrap_err()
            .outcome,
        Outcome::DecryptFailed
    );
    // Without the relaying custodian's key from KT the chain is not accepted.
    assert!(
        b.accept(payload.clone(), creator.facts(IngestOrigin::Generate))
            .await
            .is_err()
    );
    let handle = b.accept(payload, facts).await.unwrap();
    assert_eq!(handle.budget_remaining(), Some(4));

    // Principal 3's agent uses it through B, exactly four times.
    let (id, attestation) = b
        .register_cell(
            rtk_custodian::CellKind::Execution,
            principal(3),
            b_cell_key.verifying_key(),
            env_b
                .now()
                .checked_add(rtk_types::DurationMs::from_mins(60))
                .unwrap(),
            0,
        )
        .await
        .unwrap();
    let cell = Cell {
        key: b_cell_key,
        id,
        attestation,
        rest: Vec::new(),
        calls: Default::default(),
    };
    let token = creator.token(&parent, &cell.key.verifying_key(), env_b.now());
    let call = || UseCall {
        passport: cell.passport(
            child.handle,
            "bound:jwt:sign_jwt",
            &jwt_params(60),
            UseEffect::Internal,
        ),
        token: token.clone(),
        facts: gate_facts(env_b.now()),
        content: None,
        register: None,
        attempt: None,
        taken_in: None,
    };
    for _ in 0..4 {
        done(&b.use_secret(call()).await);
    }
    assert_eq!(
        refusal(&b.use_secret(call()).await),
        Outcome::SecretBudgetExhausted
    );
}

/// PRD §18.4. The earlier call stays charged. Identify only the
/// excluded call and make no second delivery during review.
#[tokio::test]
async fn an_excluded_spend_names_its_own_outside_attempt() {
    let env = Env::new();
    let ca = rtk_testkit::TestCa::new();
    let sink = Fake::start(&ca, |_| Reply::Json(200, json!({}))).await;
    let mut config = env.config();
    config.reviewed_adapters = REVIEWED.iter().map(|a| reviewed(a)).collect();
    config.network = Some(network(&ca, &[sink.origin.as_str()], env.clock.clone()));
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let raw = random32();
    // The Standard Webhooks secret format, assembled at run time.
    let value = [
        ["whs", "ec_"].concat().into_bytes(),
        data_encoding::BASE64.encode(&raw).into_bytes(),
    ]
    .concat();
    let deliver = webhook_delivery(&sink);
    let mut policy = policy(
        &creator,
        key,
        SecretKind::MacKey,
        vec![deliver],
        None,
        env.now(),
    );
    policy.budget = BudgetPolicy {
        grown: None,
        carry: None,
        mode: BudgetMode::Sequenced,
        count: Some(2),
        slices: vec![],
    };
    let sequencer = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Broker);
    let payload = import_payload(&custodian, &creator, &policy, &value, env.now()).await;
    let mut facts = creator.facts(IngestOrigin::Import);
    facts.sequencer = Some(sequencer.verifying_key());
    custodian.accept(payload, facts).await.unwrap();
    let cell = Cell::register(&custodian, env.now()).await;
    let mut pages = Vec::new();
    let attempts = [
        AttemptId::from_bytes(random16()),
        AttemptId::from_bytes(random16()),
    ];
    for (index, attempt_id) in attempts.into_iter().enumerate() {
        let n = index as u64 + 1;
        let call = cell.call(
            &creator,
            &policy,
            "bound:webhook-v1:deliver",
            &params(&[
                ("path", text("/hooks")),
                ("msg_id", text(&format!("msg_{n}"))),
                ("timestamp", Parameter::Integer(1_791_000_000)),
                ("event", text("order.created")),
                ("subject", text("order-1")),
            ]),
            UseEffect::Journaled {
                class: ExternalClass::E3,
                attempt_id,
                ext_key: ExtKey(random32()),
                claim_generation: None,
            },
            None,
            env.now(),
        );
        assert!(custodian.use_secret(call.clone()).await.reserve.is_some());
        let proposal = custodian.prepare_reserve(&call.passport).await.unwrap();
        let page = reserve_message(&proposal, &sequencer, n, env.now());
        custodian
            .replay_reserve(
                &call.passport,
                rtk_types::Seq(n),
                std::slice::from_ref(&page),
            )
            .await
            .unwrap();
        pages.push(page);
        done(&custodian.use_secret(call).await);
    }
    let cut = rtk_custodian::protocol::SpendCut {
        principal: policy.recipients[0].principal,
        handle: policy.handle,
        source: space(),
        destination: rtk_types::SpaceId::from_bytes([75; 16]),
        anchor: rtk_types::Seq(1),
        commitment: [63; 32],
    };
    let review = custodian.recover_spend(&cut, &pages[..1]).await.unwrap();
    assert_eq!(review.unknown, [rtk_types::Seq(2)]);
    assert_eq!(review.attempts, [(rtk_types::Seq(2), attempts[1])]);
    assert_eq!(sink.seen().len(), 2);
}

/// Spend registers (§7.11 `sequenced`, §6.13): a sequenced budget's use is performed only after
/// the space's spend register sequenced a conditional write and it won its slot; the custodian
/// asks for the reservation, verifies the sequencer's signature on the winner, and never
/// performs a use the register did not grant.
#[tokio::test]
async fn sequenced_uses_wait_for_a_winning_spend_register_slot() {
    let env = Env::new();
    let mut custodian = open(&env).await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let mut policy = policy(
        &creator,
        key,
        SecretKind::SigningKey,
        vec![jwt_clause()],
        None,
        env.now(),
    );
    policy.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(2),
        slices: vec![],
    };
    let sequencer = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Broker);
    let request = creator.request(&policy, IngestOrigin::Generate, key, 0, env.now());
    let IngestAnswer::Sealed { payload, .. } = custodian
        .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
        .await
    else {
        panic!("generated");
    };
    // A sequenced budget is accepted only with its space's sequencer key.
    assert_eq!(
        custodian
            .accept(payload.clone(), creator.facts(IngestOrigin::Generate))
            .await
            .unwrap_err()
            .outcome,
        Outcome::PolicyDenied
    );
    let mut facts = creator.facts(IngestOrigin::Generate);
    facts.sequencer = Some(sequencer.verifying_key());
    custodian.accept(payload, facts).await.unwrap();
    let mut pages = Vec::new();
    let cell = Cell::register(&custodian, env.now()).await;
    for seq in 1..=2 {
        let call = jwt_call(&cell, &creator, &policy, 60, &env);
        // Nothing is signed for a passport that has not passed the use's every check.
        assert!(custodian.prepare_reserve(&call.passport).await.is_err());
        // First call: every check passes, then the custodian asks for the reservation.
        let answer = custodian.use_secret(call.clone()).await;
        assert_eq!(
            answer.result,
            UseResult::Refused(Outcome::SecretBudgetUnreachable)
        );
        let reserve = answer.reserve.expect("a reservation request");
        assert_eq!((reserve.handle, reserve.uses), (policy.handle, 1));
        let proposal = custodian.prepare_reserve(&call.passport).await.unwrap();
        proposal
            .verify(&custodian.identity().statement_key)
            .unwrap();
        let item = reserve_message(&proposal, &sequencer, seq, env.now());
        pages.push(item.clone());
        let trace = std::sync::Arc::new(rtk_env::MemorySink::new());
        assert!(custodian.trace_decisions(trace.clone()));
        // A withheld state opening proves nothing and leaves the verified prefix unchanged.
        let mut withheld = item.clone();
        if let rtk_custodian::protocol::ReserveProofBody::Message { opening, .. } =
            &mut withheld.body
        {
            *opening = None;
        }
        assert_eq!(
            custodian
                .replay_reserve(&call.passport, rtk_types::Seq(seq), &[withheld])
                .await
                .unwrap_err()
                .outcome,
            Outcome::SecretBudgetUnreachable
        );
        // So does a message the sequencer did not sign.
        let impostor = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Broker);
        assert_eq!(
            custodian
                .replay_reserve(
                    &call.passport,
                    rtk_types::Seq(seq),
                    &[reserve_message(&proposal, &impostor, seq, env.now())]
                )
                .await
                .unwrap_err()
                .outcome,
            Outcome::SignatureInvalid
        );
        // And a page reaching past the exact terminal, atomically.
        let later = reserve_message(&proposal, &sequencer, seq + 1, env.now());
        assert!(
            custodian
                .replay_reserve(&call.passport, rtk_types::Seq(seq), &[item.clone(), later])
                .await
                .is_err()
        );
        assert_eq!(
            custodian
                .reserve_status(&call.passport)
                .await
                .unwrap()
                .through,
            rtk_types::Seq(seq - 1)
        );
        let progress = custodian
            .replay_reserve(&call.passport, rtk_types::Seq(seq), &[item])
            .await
            .unwrap();
        assert_eq!(progress.through, rtk_types::Seq(seq));
        // Three refusals and the page that counted, each decided again from its record alone.
        let steps = trace.take();
        assert_eq!(steps.len(), 4);
        for step in steps {
            use rtk_custodian::spend_register::{MACHINE, replay};
            assert_eq!(step.machine, MACHINE);
            let again = replay(&step.input, rtk_codec::Limits::DEFAULT).unwrap();
            assert_eq!(again, step.decision);
        }
        assert!(matches!(
            progress.winner,
            Some(rtk_secrets::budget::SpendStamp::Sequenced { seq: won, uses: 1, .. })
                if won == rtk_types::Seq(seq)
        ));
        if seq == 1 {
            // The proof is anchored custody state: it survives a restart before the use.
            drop(custodian);
            custodian = open(&env).await;
            assert_eq!(
                custodian.reserve_status(&call.passport).await.unwrap(),
                progress
            );
        }
        // A reserve-only preflight now finds the winner and performs nothing.
        assert!(
            custodian
                .preflight_reserve(call.clone())
                .await
                .unwrap()
                .is_none()
        );
        // No winner from anyone else is accepted, even one the sequencer signed.
        let mut supplied = call.clone();
        supplied.register = Some(
            rtk_proto::Signed::sign(
                rtk_custodian::protocol::RegisterWin {
                    handle: policy.handle,
                    seq: rtk_types::Seq(seq),
                    reservation: Vec::new(),
                },
                &sequencer,
            )
            .unwrap(),
        );
        assert!(matches!(
            custodian.use_secret(supplied).await.result,
            UseResult::Refused(Outcome::SecretUseDenied { .. })
        ));
        // The same passport uses its proven winner, once.
        done(&custodian.use_secret(call.clone()).await);
        assert!(matches!(
            custodian.use_secret(call).await.result,
            UseResult::Refused(_)
        ));
    }
    let cut = rtk_custodian::protocol::SpendCut {
        principal: policy.recipients[0].principal,
        handle: policy.handle,
        source: pages[0].annotation.statement.space,
        destination: rtk_types::SpaceId::from_bytes([75; 16]),
        anchor: rtk_types::Seq(1),
        commitment: [63; 32],
    };
    assert!(custodian.recover_spend(&cut, &pages).await.is_err());
    let review = custodian.recover_spend(&cut, &pages[..1]).await.unwrap();
    assert_eq!(review.remaining, Some(1));
    assert_eq!(review.unknown, [rtk_types::Seq(2)]);
    assert!(
        review.attempts.is_empty(),
        "an internal use has no outside attempt"
    );
    drop(custodian);
    custodian = open(&env).await;
    assert_eq!(custodian.recover_spend(&cut, &[]).await.unwrap(), review);
    // The register is the authority: with no slot left nothing more is signed.
    let call = jwt_call(&cell, &creator, &policy, 60, &env);
    assert!(custodian.use_secret(call.clone()).await.reserve.is_some());
    assert_eq!(
        custodian
            .prepare_reserve(&call.passport)
            .await
            .unwrap_err()
            .outcome,
        Outcome::SecretBudgetExhausted
    );
}

/// SEC-7.11-BUDGET-SEQUENCED, §7.6: the server replaces its key before the custodian has read the
/// spend register up to there. What the old key ordered before the change still counts, for a
/// use and for a later review alike, and what somebody signs with that key afterwards does not.
#[tokio::test]
async fn a_spend_register_goes_on_after_its_server_changed_its_key() {
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let mut policy = policy(
        &creator,
        key,
        SecretKind::SigningKey,
        vec![jwt_clause()],
        None,
        env.now(),
    );
    policy.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(2),
        slices: vec![],
    };
    let dir = tempfile::tempdir().unwrap();
    let keys = rtk_broker::BrokerKeys::load_or_create(dir.path(), rtk_broker::KT_KEY_NAME).unwrap();
    // The server's own signing key, derived from its seed as the server does.
    let signer = || {
        let file = std::fs::read(dir.path().join("broker.seed")).unwrap();
        let seed = file.strip_prefix(b"RTK-BROKER-2").unwrap_or(&file);
        let mut derived = [0u8; 32];
        rtk_crypto::hkdf_sha256(
            b"ratatoskr.broker.keys/1",
            &seed[..32],
            b"ratatoskr.broker.signing",
            &mut derived,
        )
        .unwrap();
        rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_seed(derived),
            rtk_crypto::KeyClass::Broker,
        )
    };
    let sequencer = signer();
    assert_eq!(sequencer.verifying_key(), keys.verifying_key());
    let request = creator.request(&policy, IngestOrigin::Generate, key, 0, env.now());
    let IngestAnswer::Sealed { payload, .. } = custodian
        .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
        .await
    else {
        panic!("generated");
    };
    let mut facts = creator.facts(IngestOrigin::Generate);
    facts.sequencer = Some(sequencer.verifying_key());
    custodian.accept(payload, facts).await.unwrap();
    let cell = Cell::register(&custodian, env.now()).await;
    let call = jwt_call(&cell, &creator, &policy, 60, &env);
    assert!(custodian.use_secret(call.clone()).await.reserve.is_some());
    let proposal = custodian.prepare_reserve(&call.passport).await.unwrap();
    // Ordered under the old key, and not read here before the change.
    let mut item = reserve_message(&proposal, &sequencer, 1, env.now());
    let at = &item.annotation.statement;
    let cut = rtk_broker::cut::Cut::new(
        keys.verifying_key(),
        vec![rtk_broker::cut::Vouched::Item(
            rtk_broker::cut::CutItem::of(at),
        )],
    );
    let change = keys
        .rotate(dir.path(), None, None, &cut, env.now())
        .unwrap();
    let verified = change.verify().unwrap().clone();
    let present = verified.broker;
    let proofs = rtk_broker::cut::Cut::prove(
        [(verified, cut)],
        item.annotation.statement.space,
        &[rtk_types::Seq(1)],
    )
    .unwrap();
    custodian
        .follow_history(present, std::slice::from_ref(&change))
        .await
        .unwrap();
    // Without the proof nothing tells the order from one that is signed with the old key today.
    let mut forged = reserve_message(&proposal, &sequencer, 1, env.now());
    forged.vouched.clone_from(&proofs);
    for refused in [item.clone(), forged] {
        let refused = custodian
            .replay_reserve(&call.passport, rtk_types::Seq(1), &[refused])
            .await;
        assert_eq!(refused.unwrap_err().outcome, Outcome::SignatureInvalid);
    }
    item.vouched = proofs;
    let progress = custodian
        .replay_reserve(&call.passport, rtk_types::Seq(1), &[item.clone()])
        .await
        .unwrap();
    assert!(progress.winner.is_some());
    done(&custodian.use_secret(call).await);

    // The register goes on under the new key, and the old one can't order the next position.
    let call = jwt_call(&cell, &creator, &policy, 60, &env);
    assert!(custodian.use_secret(call.clone()).await.reserve.is_some());
    let proposal = custodian.prepare_reserve(&call.passport).await.unwrap();
    let late = reserve_message(&proposal, &sequencer, 2, env.now());
    let next = reserve_message(&proposal, &signer(), 2, env.now());
    let end = rtk_types::Seq(2);
    let refused = custodian.replay_reserve(&call.passport, end, &[late]).await;
    assert_eq!(refused.unwrap_err().outcome, Outcome::SignatureInvalid);
    let progress = custodian
        .replay_reserve(&call.passport, end, std::slice::from_ref(&next))
        .await
        .unwrap();
    assert!(progress.winner.is_some());
    done(&custodian.use_secret(call).await);

    let cut = rtk_custodian::protocol::SpendCut {
        principal: policy.recipients[0].principal,
        handle: policy.handle,
        source: item.annotation.statement.space,
        destination: rtk_types::SpaceId::from_bytes([75; 16]),
        anchor: end,
        commitment: [63; 32],
    };
    let review = custodian.recover_spend(&cut, &[item, next]).await.unwrap();
    assert_eq!(review.remaining, Some(0));
}

/// SEC-7.11-BUDGET-SEQUENCED: two uses race for the last slot; the space's order decides, the
/// loser's custodian learns it only from its own replay, and it is refused, never re-spent.
#[tokio::test]
async fn the_last_sequenced_slot_goes_to_the_first_sequenced_reservation() {
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let key = custodian.identity().custodian_key;
    let mut policy = policy(
        &creator,
        key,
        SecretKind::SigningKey,
        vec![jwt_clause()],
        None,
        env.now(),
    );
    policy.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(1),
        slices: vec![],
    };
    let sequencer = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Broker);
    let request = creator.request(&policy, IngestOrigin::Generate, key, 0, env.now());
    let IngestAnswer::Sealed { payload, .. } = custodian
        .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
        .await
    else {
        panic!("generated");
    };
    let mut facts = creator.facts(IngestOrigin::Generate);
    facts.sequencer = Some(sequencer.verifying_key());
    custodian.accept(payload, facts).await.unwrap();
    let (first_cell, second_cell) = (
        Cell::register(&custodian, env.now()).await,
        Cell::register(&custodian, env.now()).await,
    );
    let first = jwt_call(&first_cell, &creator, &policy, 60, &env);
    let second = jwt_call(&second_cell, &creator, &policy, 60, &env);
    for call in [&first, &second] {
        let answer = custodian.preflight_reserve(call.clone()).await.unwrap();
        assert!(answer.and_then(|answer| answer.reserve).is_some());
    }
    // Both sign the same free slot against the same verified prefix.
    let proposals = (
        custodian.prepare_reserve(&first.passport).await.unwrap(),
        custodian.prepare_reserve(&second.passport).await.unwrap(),
    );
    assert_eq!(
        (proposals.0.statement.slot, proposals.0.statement.if_seq),
        (proposals.1.statement.slot, proposals.1.statement.if_seq)
    );
    // The sequencer orders the second use's write first.
    let page = [
        reserve_message(&proposals.1, &sequencer, 1, env.now()),
        reserve_message(&proposals.0, &sequencer, 2, env.now()),
    ];
    let lost = custodian
        .replay_reserve(&first.passport, rtk_types::Seq(2), &page)
        .await
        .unwrap();
    assert_eq!((lost.through, lost.winner), (rtk_types::Seq(2), None));
    // The other use's replay of the same prefix is already verified: it reads its winner.
    let won = custodian
        .replay_reserve(&second.passport, rtk_types::Seq(1), &page[..1])
        .await
        .unwrap();
    assert_eq!(won.through, rtk_types::Seq(2));
    assert!(won.winner.is_some());
    assert_eq!(
        custodian
            .prepare_reserve(&first.passport)
            .await
            .unwrap_err()
            .outcome,
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(
        refusal(&custodian.use_secret(first).await),
        Outcome::SecretBudgetUnreachable
    );
    done(&custodian.use_secret(second).await);
}

#[tokio::test]
async fn cryptographic_domains_and_low_entropy_outputs_are_enforced_at_use() {
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let cell = Cell::register(&custodian, env.now()).await;
    // The policy's single domain must also match the selected adapter's domain.
    let mut cross_domain = jwt_clause();
    if let rtk_secrets::policy::UseForm::Bound { domain, .. } = &mut cross_domain.form {
        *domain = "git-commit".into();
    }
    let (domain_policy, _) =
        generated_key(&env, &custodian, &creator, vec![cross_domain], None).await;
    assert_eq!(
        refusal(
            &custodian
                .use_secret(jwt_call(&cell, &creator, &domain_policy, 60, &env))
                .await
        ),
        rtk_custodian::adapter::schema::outside().outcome
    );
    let weak_policy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::SigningKey,
        vec![jwt_clause()],
        None,
        env.now(),
    );
    import(&custodian, &creator, &weak_policy, &[b'A'; 32], env.now()).await;
    let answer = custodian
        .use_secret(jwt_call(&cell, &creator, &weak_policy, 60, &env))
        .await;
    assert!(matches!(refusal(&answer), Outcome::SecretUseDenied { .. }));
}

/// The custodian's device, and its word for replacing `old` with `new` (§4.5).
fn rotation(
    device: &rtk_crypto::SigningKey,
    old: rtk_crypto::X25519Public,
    new: rtk_crypto::X25519Public,
    at: rtk_types::Timestamp,
) -> rtk_custodian::KeyRotation {
    let certify = |custodian_key| {
        rtk_proto::Signed::sign(
            rtk_proto::CustodianKeyCertificate {
                device: DeviceId::from_bytes([AGENT; 16]),
                custodian_key,
                custodian_class: CustodianClass::Sc1,
                issued_at: at,
            },
            device,
        )
        .unwrap()
    };
    rtk_custodian::KeyRotation {
        unopened: Vec::new(),
        old: certify(old),
        new: certify(new),
        device_key: device.verifying_key(),
    }
}

async fn rotate(custodian: &Custodian, device: &rtk_crypto::SigningKey, env: &Env) {
    let old = custodian.identity();
    let next = custodian.next_key().await.unwrap();
    let word = rotation(device, old.custodian_key, next, env.now());
    let new = custodian.rotate_key(&word).await.unwrap();
    assert_eq!(new, custodian.identity());
    assert_eq!(new.custodian_key, next);
    assert_eq!(new.statement_key, old.statement_key);
    assert_eq!(new.earlier.first(), Some(&old.custodian_key));
}

/// A failpoint is the process's: the tests that rotate take turns.
static ROTATING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn cut(point: &str) {
    rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
}

fn remaining(explanation: &rtk_custodian::Explanation) -> (Option<u64>, f64) {
    (
        explanation.handle.budget_remaining(),
        explanation.remaining_bits,
    )
}

/// §4.5: a rotation seals what the custodian holds to its new key and destroys the old one. The
/// slice moves with its spent counter, the lineage with its bits, the message delivered before
/// the rotation still names the secret, a pending import still activates, and what others sealed
/// to the old key afterwards is not opened. It holds over restarts and over a second rotation.
#[tokio::test]
async fn a_rotated_custodian_key_keeps_every_secret_and_every_spent_use() {
    let _turn = ROTATING.lock().await;
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let device = device_key();
    custodian
        .provision_device(
            principal(AGENT),
            DeviceId::from_bytes([AGENT; 16]),
            device.verifying_key(),
            &[],
        )
        .await
        .unwrap();
    let first = custodian.identity().custodian_key;
    let counted = policy(
        &creator,
        first,
        SecretKind::SigningKey,
        vec![jwt_clause()],
        Some(4),
        env.now(),
    );
    let request = creator.request(&counted, IngestOrigin::Generate, first, 0, env.now());
    let IngestAnswer::Sealed { payload, .. } = custodian
        .generate(&creator.context(), request, GenerateSpec::Ed25519SigningKey)
        .await
    else {
        panic!("generated");
    };
    let facts = creator.facts(IngestOrigin::Generate);
    custodian
        .accept(payload.clone(), facts.clone())
        .await
        .unwrap();
    let cell = Cell::each_use(&custodian, env.now()).await;
    let used = jwt_call(&cell, &creator, &counted, 60, &env);
    done(&custodian.use_secret(used.clone()).await);
    let before = remaining(&custodian.explain(counted.handle).await.unwrap());
    assert_eq!(before.0, Some(3));

    // An import that waits for its activation, and one its creator prepares for the old key.
    let order = bound(
        "acme-http",
        "create_order",
        "acme",
        rtk_secrets::policy::Destination::Origin {
            origin: "https://api.acme.test".into(),
            identity_pin: [3; 32],
        },
        MraClass::Mra3,
        EffectClass::E3,
    );
    let token = || {
        let uses = vec![order.clone()];
        policy(&creator, first, SecretKind::Token, uses, None, env.now())
    };
    let waiting = token();
    let value = format!("tok_{}", data_encoding::HEXLOWER.encode(&random32()));
    let late = token();
    let request = creator.request(
        &waiting,
        IngestOrigin::Import,
        first,
        value.len(),
        env.now(),
    );
    assert!(matches!(
        custodian
            .put(
                &creator.context(),
                request,
                value.clone().into_bytes().into()
            )
            .await,
        IngestAnswer::PendingActivation { .. }
    ));

    let drop_box = custodian.drop_box_recipient(&[5; 32]).unwrap();
    rotate(&custodian, &device, &env).await;
    let second = custodian.identity().custodian_key;
    // An open secret drop box keeps the recipient depositors were given (§13.5).
    assert_eq!(custodian.drop_box_recipient(&[5; 32]).unwrap(), drop_box);

    // The use spent before the rotation stays spent, its passport stays used, and the same
    // policy goes on where it was.
    assert_eq!(
        remaining(&custodian.explain(counted.handle).await.unwrap()),
        before
    );
    refusal(&custodian.use_secret(used.clone()).await);
    done(
        &custodian
            .use_secret(jwt_call(&cell, &creator, &counted, 60, &env))
            .await,
    );
    // The endpoint delivers the message it stored before the rotation again: nothing changes.
    let again = custodian
        .accept(payload.clone(), facts.clone())
        .await
        .unwrap();
    assert_eq!(again.budget_remaining(), Some(2));

    // The waiting import activates for the policy its creator signed.
    let approver = device_key();
    let confirmation = creator.confirm(&approver, waiting.handle, waiting.generation, env.now());
    let activated = sealed(
        custodian
            .activate(
                &creator.context(),
                waiting.handle,
                &confirmation,
                &approver.verifying_key(),
                &[],
            )
            .await,
    );
    assert_eq!(activated.envelopes[0].custodian_key, second);
    custodian
        .accept(activated, creator.facts(IngestOrigin::Import))
        .await
        .unwrap();

    // Another custodian seals to the key it read before the rotation: nobody opens that.
    let elsewhere = Env::new();
    let sender = open(&elsewhere).await;
    let mut stale = creator.request(
        &late,
        IngestOrigin::ImportFromDevice,
        first,
        value.len(),
        env.now(),
    );
    stale.recipients[0].custodian_key = first;
    let waits = sender
        .put(&creator.context(), stale, value.clone().into_bytes().into())
        .await;
    assert!(
        matches!(waits, IngestAnswer::PendingActivation { .. }),
        "{waits:?}"
    );
    let confirmation = creator.confirm(&approver, late.handle, late.generation, env.now());
    let stale = sealed(
        sender
            .activate(
                &creator.context(),
                late.handle,
                &confirmation,
                &approver.verifying_key(),
                &[],
            )
            .await,
    );
    let mut confirmed = creator.facts(IngestOrigin::ImportFromDevice);
    confirmed.activation = Some(rtk_custodian::protocol::DeviceActivation {
        confirmation,
        device_key: approver.verifying_key(),
    });
    assert_eq!(
        custodian
            .accept(stale, confirmed)
            .await
            .unwrap_err()
            .outcome,
        Outcome::DecryptFailed
    );

    // Over a restart and a second rotation the count still runs out where it was signed to.
    drop(custodian);
    env.closed().await;
    let custodian = open(&env).await;
    assert_eq!(custodian.identity().custodian_key, second);
    rotate(&custodian, &device, &env).await;
    assert_eq!(custodian.drop_box_recipient(&[5; 32]).unwrap(), drop_box);
    assert_eq!(custodian.identity().earlier, vec![second, first]);
    for _ in 0..2 {
        done(
            &custodian
                .use_secret(jwt_call(&cell, &creator, &counted, 60, &env))
                .await,
        );
    }
    assert_eq!(
        refusal(
            &custodian
                .use_secret(jwt_call(&cell, &creator, &counted, 60, &env))
                .await
        ),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(
        remaining(&custodian.explain(counted.handle).await.unwrap()).1,
        before.1,
        "no rotation mints leakage budget"
    );

    // A policy names the key it was signed for, and the custodian remembers 32 of those. The
    // rotation that would forget this secret's is refused, and the secret stays what it was.
    while custodian.identity().earlier.last() != Some(&first)
        || custodian.identity().earlier.len() < 32
    {
        rotate(&custodian, &device, &env).await;
    }
    let present = custodian.identity().custodian_key;
    let next = custodian.next_key().await.unwrap();
    let refused = custodian
        .rotate_key(&rotation(&device, present, next, env.now()))
        .await
        .unwrap_err();
    assert_eq!(refused.outcome, Outcome::PolicyDenied);
    assert_eq!(custodian.identity().custodian_key, present);
    custodian.explain(counted.handle).await.unwrap();
}

/// §4.5: only the certifying device's word for exactly this custodian's keys rotates it, and a
/// rotation cut off on either side of its commit leaves one whole custodian: the old one with the
/// old key, or the new one with the new. The store from before the rotation is then no way back
/// to the old key.
#[tokio::test]
async fn an_interrupted_key_rotation_leaves_one_whole_custodian() {
    let _turn = ROTATING.lock().await;
    let env = Env::new();
    let custodian = open(&env).await;
    let creator = Creator::new(1);
    let device = device_key();
    custodian
        .provision_device(
            principal(AGENT),
            DeviceId::from_bytes([AGENT; 16]),
            device.verifying_key(),
            &[],
        )
        .await
        .unwrap();
    let (counted, _) = generated_key(&env, &custodian, &creator, vec![jwt_clause()], Some(9)).await;
    let first = custodian.identity().custodian_key;
    let cell = Cell::register(&custodian, env.now()).await;
    let usable = async |custodian: &Custodian| {
        done(
            &custodian
                .use_secret(jwt_call(&cell, &creator, &counted, 60, &env))
                .await,
        );
    };

    // Nobody certified the next key; another key was certified; two devices signed.
    assert_eq!(
        custodian
            .rotate_key(&rotation(&device, first, first, env.now()))
            .await
            .unwrap_err()
            .outcome,
        Outcome::NotFound
    );
    let next = custodian.next_key().await.unwrap();
    let other = open(&Env::new()).await.identity().custodian_key;
    let unrelated = device_key();
    custodian
        .provision_device(
            principal(AGENT),
            DeviceId::from_bytes([AGENT; 16]),
            unrelated.verifying_key(),
            &[],
        )
        .await
        .unwrap_err();
    let mut mixed = rotation(&device, first, next, env.now());
    mixed.old = rotation(&device_key(), first, next, env.now()).old;
    for word in [
        rotation(&unrelated, first, next, env.now()),
        rotation(&device, first, other, env.now()),
        rotation(&device, other, next, env.now()),
        mixed,
    ] {
        custodian.rotate_key(&word).await.unwrap_err();
        assert_eq!(custodian.identity().custodian_key, first);
    }

    let word = rotation(&device, first, next, env.now());
    cut("custodian.rotation.before_commit");
    custodian.rotate_key(&word).await.unwrap_err();
    rtk_env::failpoints::remove("custodian.rotation.before_commit");
    drop(custodian);
    env.closed().await;
    let before = env.snapshot().await;
    let custodian = open(&env).await;
    assert_eq!(custodian.identity().custodian_key, first);
    usable(&custodian).await;

    let next = custodian.next_key().await.unwrap();
    let word = rotation(&device, first, next, env.now());
    cut("custodian.rotation.after_commit");
    custodian.rotate_key(&word).await.unwrap_err();
    rtk_env::failpoints::remove("custodian.rotation.after_commit");
    drop(custodian);
    env.closed().await;
    let custodian = open(&env).await;
    assert_eq!(custodian.identity().custodian_key, next);
    usable(&custodian).await;
    drop(custodian);

    // A copy of the store from before the rotation, with the present key store.
    env.restore(&before).await;
    let mut config = env.config();
    config.reviewed_adapters = REVIEWED.iter().map(|a| reviewed(a)).collect();
    assert_eq!(
        Custodian::open(config).await.err().unwrap().outcome,
        Outcome::DecryptFailed,
        "the old key is destroyed with its wrapping key"
    );
}

/// §7.11 and §13.5. A box and a local import spend the same allowance. A retry of
/// an import already staged by the custodian does not spend it again.
#[tokio::test]
async fn deposited_imports_survive_restart_and_share_each_verifier_epoch() {
    let env = Env::new();
    let creator = Creator::new(1);
    let other = Creator::new(7);
    let service = open(&env).await;
    let key = service.identity().custodian_key;
    let box_id = random32();
    let target: rtk_crypto::ClassicAgeRecipient = service
        .drop_box_recipient(&box_id)
        .unwrap()
        .parse()
        .unwrap();
    let request = |who: &Creator| {
        let clause = bound(
            "acme-http",
            "create_order",
            "acme",
            executable(),
            MraClass::Mra3,
            EffectClass::E3,
        );
        let p = policy(who, key, SecretKind::Token, vec![clause], None, env.now());
        who.request(&p, IngestOrigin::Import, key, 64, env.now())
    };
    let value = || data_encoding::HEXLOWER.encode(&random32()).into_bytes();
    let first = request(&creator);
    let first_policy = rtk_custodian::PolicyBundle::decode(&first.policy)
        .unwrap()
        .policy;
    let ciphertext = age::encrypt(&target, &value()).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            service
                .import_deposit(
                    &creator.context(),
                    first.clone(),
                    &box_id,
                    principal(3),
                    &ciphertext
                )
                .await
                .unwrap(),
            IngestAnswer::PendingActivation { .. }
        ));
    }
    for _ in 1..rtk_types::defaults::N_IMPORT {
        assert!(matches!(
            service
                .put(
                    &other.context(),
                    request(&other),
                    zeroize::Zeroizing::new(value())
                )
                .await,
            IngestAnswer::PendingActivation { .. }
        ));
    }
    drop(service);
    let service = open(&env).await;
    let waiting = request(&creator);
    let next = age::encrypt(&target, &value()).unwrap();
    let blocked = service
        .import_deposit(
            &creator.context(),
            waiting.clone(),
            &box_id,
            principal(3),
            &next,
        )
        .await
        .unwrap_err();
    assert_eq!(
        blocked.outcome,
        Outcome::BoundViolated {
            parameter: rtk_types::Param::NImport
        }
    );
    env.clock.advance(rtk_types::DurationMs::from_hours(1));
    for (request, bytes) in [(waiting, next), (first, ciphertext)] {
        assert!(matches!(
            service
                .import_deposit(&creator.context(), request, &box_id, principal(3), &bytes)
                .await
                .unwrap(),
            IngestAnswer::PendingActivation { .. }
        ));
    }
    assert!(matches!(
        service
            .put(
                &other.context(),
                request(&other),
                zeroize::Zeroizing::new(value())
            )
            .await,
        IngestAnswer::PendingActivation { .. }
    ));
    let device = device_key();
    let confirmation = creator.confirm(
        &device,
        first_policy.handle,
        first_policy.generation,
        env.now(),
    );
    let activated = sealed(
        service
            .activate(
                &creator.context(),
                first_policy.handle,
                &confirmation,
                &device.verifying_key(),
                &[],
            )
            .await,
    );
    assert_eq!(activated.handle.id(), first_policy.handle);
}
