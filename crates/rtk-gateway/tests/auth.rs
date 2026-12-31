#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
use proptest::prelude::*;
use rtk_gateway::{AuthStore, DelegateRegistration, classification::Assistant};
use rtk_policy::{CapabilityToken, Right, SpaceTemplate};
use rtk_proto::PrincipalKind;
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_longer_registration_cannot_extend_the_credential() {
    use rtk_env::{Clock, ManualClock};
    use std::sync::Arc;
    let clock = Arc::new(ManualClock::new(rtk_types::Timestamp::from_millis(
        1_800_000_000_000,
    )));
    let pki = common::Pki::new(clock.clone());
    let member = common::Member::enroll(&pki, 920, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), rtk_sdk::SpaceKind::Group)
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let directory = tempfile::tempdir().unwrap();
    let auth = AuthStore::new(
        rtk_store::EndpointStore::open(directory.path().join("auth.db")).unwrap(),
        pki.pool.clone(),
        member.endpoint.clone(),
    );
    let principal = PrincipalId::from_bytes([103; 16]);
    let token = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [Right::new("read").unwrap()].into(),
            DurationMs::from_secs(1),
        )
        .await
        .unwrap();
    auth.register(
        DelegateRegistration {
            gifts: Vec::new(),
            principal,
            holder: member.endpoint.device_key(),
            signature_key: None,
            space,
            threads: [thread].into(),
            rights: Default::default(),
            assistant: None,
            services: Vec::new(),
            expires: Some(clock.now().saturating_add(DurationMs::from_mins(5))),
        },
        CapabilityToken::from_bytes(token.0.clone()).unwrap(),
    )
    .await
    .unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {}", data_encoding::BASE64URL_NOPAD.encode(&token.0))
            .parse()
            .unwrap(),
    );
    let enter = || {
        auth.authenticate(
            http::Method::POST,
            "https://gateway.invalid/mcp".parse().unwrap(),
            headers.clone(),
            Zeroizing::new(Vec::new()),
        )
    };
    enter().await.unwrap();
    clock.advance(DurationMs::from_secs(1));
    assert_eq!(
        enter().await.err().unwrap().outcome(),
        Outcome::PolicyDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_operator_revocations_are_forgotten_without_restoring_authority() {
    use rtk_env::{Clock, ManualClock};
    use std::sync::Arc;
    let clock = Arc::new(ManualClock::new(rtk_types::Timestamp::from_millis(
        1_800_000_000_000,
    )));
    let pki = common::Pki::new(clock.clone());
    let member = common::Member::enroll(&pki, 920, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), rtk_sdk::SpaceKind::Group)
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let directory = tempfile::tempdir().unwrap();
    let auth = AuthStore::new(
        rtk_store::EndpointStore::open(directory.path().join("auth.db")).unwrap(),
        pki.pool.clone(),
        member.endpoint.clone(),
    );
    let principal = PrincipalId::from_bytes([103; 16]);
    let token = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [Right::new("read").unwrap()].into(),
            DurationMs::from_secs(1),
        )
        .await
        .unwrap();
    auth.register(
        DelegateRegistration {
            gifts: Vec::new(),
            principal,
            holder: member.endpoint.device_key(),
            signature_key: None,
            space,
            threads: [thread].into(),
            rights: Default::default(),
            assistant: None,
            services: Vec::new(),
            expires: Some(clock.now().saturating_add(DurationMs::from_secs(1))),
        },
        CapabilityToken::from_bytes(token.0.clone()).unwrap(),
    )
    .await
    .unwrap();
    auth.revoke(principal).await.unwrap();
    let credential_url = format!(
        "/l/value?credential={}",
        data_encoding::BASE64URL_NOPAD.encode(&token.0)
    )
    .parse()
    .unwrap();
    assert!(auth.reject_url_credentials(&credential_url).await.unwrap());
    clock.advance(DurationMs::from_secs(1));
    assert!(auth.registrations().await.unwrap().is_empty());
    assert!(!auth.reject_url_credentials(&credential_url).await.unwrap());
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {}", data_encoding::BASE64URL_NOPAD.encode(&token.0))
            .parse()
            .unwrap(),
    );
    assert_eq!(
        auth.authenticate(
            http::Method::POST,
            "https://gateway.invalid/mcp".parse().unwrap(),
            headers,
            Zeroizing::new(Vec::new()),
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::PolicyDenied
    );
    let replacement = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [Right::new("read").unwrap()].into(),
            DurationMs::from_mins(1),
        )
        .await
        .unwrap();
    assert_eq!(
        auth.register(
            DelegateRegistration {
                gifts: Vec::new(),
                principal,
                holder: member.endpoint.device_key(),
                signature_key: None,
                space,
                threads: [thread].into(),
                rights: Default::default(),
                assistant: None,
                services: Vec::new(),
                expires: Some(clock.now().saturating_add(DurationMs::from_mins(1))),
            },
            CapabilityToken::from_bytes(replacement.0).unwrap(),
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied,
        "expiry cleanup must preserve the endpoint's permanent operator hold"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_credentials_can_rotate_past_the_live_registration_bound() {
    use rtk_env::{Clock, ManualClock};
    use std::sync::Arc;
    let clock = Arc::new(ManualClock::new(rtk_types::Timestamp::from_millis(
        1_800_000_000_000,
    )));
    let pki = common::Pki::new(clock.clone());
    let member = common::Member::enroll(&pki, 919, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), rtk_sdk::SpaceKind::Group)
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let directory = tempfile::tempdir().unwrap();
    let auth = AuthStore::new(
        rtk_store::EndpointStore::open(directory.path().join("auth.db")).unwrap(),
        pki.pool.clone(),
        member.endpoint.clone(),
    );
    for index in 0..4097u128 {
        member
            .endpoint
            .apply_feeds(pki.feeds(index as u64 + 2))
            .await
            .unwrap();
        let lifetime = DurationMs::from_secs(1);
        let token = member
            .endpoint
            .grant_capability(
                space,
                member.endpoint.device_key(),
                [Right::new("read").unwrap()].into(),
                lifetime,
            )
            .await
            .unwrap();
        auth.register(
            DelegateRegistration {
                gifts: Vec::new(),
                principal: PrincipalId::from_bytes(index.to_be_bytes()),
                holder: member.endpoint.device_key(),
                signature_key: None,
                space,
                threads: [thread].into(),
                rights: Default::default(),
                assistant: None,
                services: Vec::new(),
                expires: Some(clock.now().saturating_add(lifetime)),
            },
            CapabilityToken::from_bytes(token.0).unwrap(),
        )
        .await
        .unwrap();
        clock.advance(lifetime);
    }
    assert!(auth.registrations().await.unwrap().is_empty());
    let token = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [Right::new("read").unwrap()].into(),
            DurationMs::from_mins(1),
        )
        .await
        .unwrap();
    auth.register(
        DelegateRegistration {
            gifts: Vec::new(),
            principal: PrincipalId::from_bytes([100; 16]),
            holder: member.endpoint.device_key(),
            signature_key: None,
            space,
            threads: [thread].into(),
            rights: Default::default(),
            assistant: None,
            services: Vec::new(),
            expires: Some(clock.now().saturating_add(DurationMs::from_mins(1))),
        },
        CapabilityToken::from_bytes(token.0).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(auth.registrations().await.unwrap().len(), 1);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bearer_ceiling_unexamined_floor_and_observed_url_breach_are_durable() {
    let pki = common::system_pki();
    let member = common::Member::enroll(&pki, 916, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), rtk_sdk::SpaceKind::Group)
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.db");
    let auth = AuthStore::new(
        rtk_store::EndpointStore::open(&path).unwrap(),
        pki.pool.clone(),
        member.endpoint.clone(),
    );
    let registration = DelegateRegistration {
        gifts: Vec::new(),
        principal: PrincipalId::from_bytes([91; 16]),
        holder: member.endpoint.device_key(),
        signature_key: None,
        space,
        threads: [thread].into(),
        rights: Default::default(),
        assistant: None,
        services: Vec::new(),
        expires: None,
    };
    let token = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            BTreeSet::from([Right::new("read").unwrap(), Right::new("send").unwrap()]),
            DurationMs::from_mins(20),
        )
        .await
        .unwrap();
    auth.register(
        registration.clone(),
        CapabilityToken::from_bytes(token.0.clone()).unwrap(),
    )
    .await
    .unwrap();
    let header = format!("Bearer {}", data_encoding::BASE64URL_NOPAD.encode(&token.0));
    let mut headers = http::HeaderMap::new();
    headers.insert("authorization", header.parse().unwrap());
    assert_eq!(
        auth.authenticate(
            http::Method::POST,
            "https://gateway.invalid/mcp".parse().unwrap(),
            headers.clone(),
            Zeroizing::new(Vec::new())
        )
        .await
        .unwrap()
        .registration,
        registration
    );
    headers.insert(
        "authorization",
        format!("bearer {}", data_encoding::BASE64URL_NOPAD.encode(&token.0))
            .parse()
            .unwrap(),
    );
    assert_eq!(
        auth.authenticate(
            http::Method::POST,
            "https://gateway.invalid/mcp".parse().unwrap(),
            headers.clone(),
            Zeroizing::new(Vec::new())
        )
        .await
        .unwrap()
        .registration,
        registration
    );
    headers.insert("authorization", header.parse().unwrap());
    let elevated = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            ["read", "send", "spend"]
                .into_iter()
                .map(|v| Right::new(v).unwrap())
                .collect(),
            DurationMs::from_mins(20),
        )
        .await
        .unwrap();
    assert_eq!(
        auth.register(
            registration.clone(),
            CapabilityToken::from_bytes(elevated.0).unwrap()
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
    let mut unexamined = registration.clone();
    unexamined.principal = PrincipalId::from_bytes([92; 16]);
    unexamined.assistant = Some(Assistant::Muse);
    let token2 = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [Right::new("read").unwrap()].into(),
            DurationMs::from_mins(20),
        )
        .await
        .unwrap();
    assert_eq!(
        auth.register(unexamined, CapabilityToken::from_bytes(token2.0).unwrap())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::UnsupportedForReachClass
    );
    assert_eq!(
        auth.classification(Assistant::Muse)
            .await
            .unwrap()
            .reach
            .display(member.endpoint.now()),
        "not yet examined"
    );
    auth.record_failed_examination(Assistant::Muse)
        .await
        .unwrap();
    assert!(
        auth.classification(Assistant::Muse)
            .await
            .unwrap()
            .reach
            .display(member.endpoint.now())
            .starts_with("not shown (")
    );
    auth.reject_url_credentials(
        &format!(
            "/l/value?credential={}",
            data_encoding::BASE64URL_NOPAD.encode(&token.0)
        )
        .parse()
        .unwrap(),
    )
    .await
    .unwrap();
    drop(auth);
    let auth = AuthStore::new(
        rtk_store::EndpointStore::open(&path).unwrap(),
        pki.pool.clone(),
        member.endpoint.clone(),
    );
    assert_eq!(
        auth.authenticate(
            http::Method::POST,
            "https://gateway.invalid/mcp".parse().unwrap(),
            headers,
            Zeroizing::new(Vec::new())
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::PolicyDenied
    );
}
proptest! {
    #[test]
    fn arbitrary_authorization_is_bounded_and_never_panics(text in any::<String>()) {
        let mut headers=http::HeaderMap::new();
        if let Ok(value)=http::HeaderValue::from_str(&text) {headers.insert("authorization",value);let _=rtk_gateway::parse_authorization(&headers);}
        let _=rtk_gateway::parse_rpc(text.as_bytes());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signature_expiring_in_the_worker_queue_never_authenticates() {
    use rtk_env::{Clock, ManualClock};
    use rtk_sdk::services::http_signatures;
    use std::sync::Arc;
    let clock = Arc::new(ManualClock::new(rtk_types::Timestamp::from_millis(
        1_800_000_000_000,
    )));
    let pki = common::Pki::new(clock.clone());
    let member = common::Member::enroll(&pki, 918, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), rtk_sdk::SpaceKind::Group)
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let pool = Arc::new(
        rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap()).unwrap(),
    );
    let dir = tempfile::tempdir().unwrap();
    let auth = AuthStore::new(
        rtk_store::EndpointStore::open(dir.path().join("auth.db")).unwrap(),
        pool.clone(),
        member.endpoint.clone(),
    );
    let key = http_signatures::HolderKey::generate(&mut rtk_crypto::OsRng);
    let holder = rtk_crypto::VerifyingKey::from_bytes(&key.public_key().to_bytes()).unwrap();
    let principal = PrincipalId::from_bytes([94; 16]);
    let token = member
        .endpoint
        .grant_capability(
            space,
            holder,
            [Right::new("read").unwrap()].into(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    auth.register(
        DelegateRegistration {
            gifts: Vec::new(),
            principal,
            holder,
            signature_key: Some(holder.to_bytes()),
            space,
            threads: [thread].into(),
            rights: Default::default(),
            assistant: None,
            services: Vec::new(),
            expires: None,
        },
        CapabilityToken::from_bytes(token.0.clone()).unwrap(),
    )
    .await
    .unwrap();
    let method = http::Method::POST;
    let uri = "https://gateway.invalid/mcp".parse().unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {}", data_encoding::BASE64URL_NOPAD.encode(&token.0))
            .parse()
            .unwrap(),
    );
    http_signatures::sign(
        &http_signatures::Request {
            method: &method,
            uri: &uri,
            headers: &headers,
            body: b"{}",
        },
        &key,
        &principal.to_string(),
        "expires-while-queued",
        clock.now(),
        clock.now().saturating_add(DurationMs::from_secs(5)),
    )
    .unwrap()
    .insert_into(&mut headers)
    .unwrap();
    let (release, waiting) = std::sync::mpsc::sync_channel(1);
    let (started, ready) = std::sync::mpsc::sync_channel(1);
    let blocked = pool
        .submit(move || {
            started.send(()).unwrap();
            waiting
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
        })
        .unwrap();
    ready
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap();
    let authentication = auth.authenticate(method, uri, headers, Zeroizing::new(b"{}".to_vec()));
    tokio::pin!(authentication);
    assert!(futures::poll!(authentication.as_mut()).is_pending());
    clock.advance(DurationMs::from_secs(6));
    release.send(()).unwrap();
    assert_eq!(
        authentication.await.err().unwrap().outcome(),
        Outcome::SignatureInvalid
    );
    blocked.await.unwrap();
}
