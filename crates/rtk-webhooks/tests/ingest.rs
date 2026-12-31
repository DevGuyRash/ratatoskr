mod common;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_proto::Signed;
use rtk_store::{PrimaryStore, SequencedTxn, StateTable};
use rtk_types::{DurationMs, Outcome, SecretHandleId, WakeLevel};
use rtk_webhooks::{
    ingest::*,
    signing::{MacInput, NoMac, TrustedKey},
    *,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

// Reuse the storage crate's real TLS PostgreSQL fixture; exercise only its public store API.
#[path = "../../rtk-store-pg/tests/support/mod.rs"]
mod pg_support;

fn profile() -> VerifiedProfile {
    let signer = SigningKey::generate(&mut SeededRng::from_u64(1), KeyClass::Device);
    VerifiedProfile::from_signed(
        Signed::sign(
            SenderProfile::ratatoskr("https://source.example/".into(), SigningMode::Ed25519),
            &signer,
        )
        .unwrap(),
        &signer.verifying_key(),
    )
    .unwrap()
}

#[tokio::test]
async fn svix_profile_verifies_its_headers_and_never_accepts_an_invalid_signature() {
    let signer = SigningKey::generate(&mut SeededRng::from_u64(1), KeyClass::Device);
    let mut declaration =
        SenderProfile::ratatoskr("https://source.example/".into(), SigningMode::Ed25519);
    declaration.scheme = Scheme::Standard {
        mode: SigningMode::Ed25519,
        headers: HeaderSet::Svix,
    };
    let profile = VerifiedProfile::from_signed(
        Signed::sign(declaration, &signer).unwrap(),
        &signer.verifying_key(),
    )
    .unwrap();
    let reg = registration(
        profile,
        member(),
        TrustedKey::Ed25519(common::key().verifying_key()),
    );
    let bytes = body();
    let standard = signed(&bytes).await;
    let mut headers = http::HeaderMap::new();
    for (to, from) in [
        ("svix-id", "webhook-id"),
        ("svix-timestamp", "webhook-timestamp"),
        ("svix-signature", "webhook-signature"),
    ] {
        headers.insert(to, standard[from].clone());
    }
    let compute = common::compute();
    reg.verify(
        &headers,
        Zeroizing::new(bytes.clone()),
        common::now(),
        &NoMac,
        &compute,
    )
    .await
    .unwrap();
    headers.insert("svix-signature", "v1a,invalid".parse().unwrap());
    assert_eq!(
        reg.verify(
            &headers,
            Zeroizing::new(bytes),
            common::now(),
            &NoMac,
            &compute
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::SignatureInvalid
    );
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn authenticated_ingest_parsers_reject_hostile_bodies_without_panicking(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..10_000)) {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let compute = common::compute();
            let reg = registration(profile(), member(), TrustedKey::Ed25519(common::key().verifying_key()));
            let headers = signed(&bytes).await;
            let _ = reg.verify(&headers, Zeroizing::new(bytes), common::now(), &NoMac, &compute).await;
        });
    }
}
fn ingest_config() -> IngestConfig {
    IngestConfig {
        id: rtk_types::RegistrationId::from_bytes([1; 16]),
        registrant: common::driver::principal(),
        device: common::driver::device(),
        space: common::driver::space(),
        capability: rtk_proto::CapabilityRef(vec![1]),
        origin: "https://member.example".into(),
    }
}
fn member() -> Placement {
    Placement::Member {
        member_controlled_domain: true,
        tls_passthrough: true,
        host_holds_secret: false,
    }
}
fn registration(
    profile: VerifiedProfile,
    placement: Placement,
    key: TrustedKey,
) -> IngestRegistration {
    IngestRegistration::new(
        ingest_config(),
        profile,
        placement,
        false,
        Ok(()),
        DurationMs::from_hours(1),
        vec![key],
    )
    .unwrap()
}
async fn signed(body: &[u8]) -> http::HeaderMap {
    let key = WebhookSigner::Ed25519(common::key());
    let mut headers = http::HeaderMap::new();
    SignedWebhookHeaders::sign(
        &[&key],
        "event_1",
        common::now(),
        body,
        &NoMac,
        &common::driver::compute(),
    )
    .await
    .unwrap()
    .insert_into(&mut headers)
    .unwrap();
    headers
}
fn body() -> Vec<u8> {
    br#"{"id":"source-event","time":"2021-02-25T15:02:10Z","message":"untrusted"}"#.to_vec()
}

struct Inbox<P: PrimaryStore> {
    primary: P,
    lease: rtk_store::SequencerLease,
}
impl<P: PrimaryStore> DurableAccept for Inbox<P> {
    async fn accept(&self, event: VerifiedIngest) -> Result<Acceptance> {
        let key = event.dedup_key();
        let mut tx = self
            .primary
            .sequenced(common::driver::space(), self.lease)
            .await
            .unwrap();
        if tx.get_dedup(key).await.unwrap().is_some() {
            tx.commit().await.unwrap();
            return Ok(Acceptance {
                key,
                duplicate: true,
            });
        }
        let payload = event.into_payload()?;
        assert_eq!(payload.kind(), rtk_types::Kind::External);
        tx.put(
            StateTable::Registers,
            key,
            rtk_codec::to_vec(&payload).unwrap(),
        )
        .await
        .unwrap();
        tx.put_dedup(key, vec![1]).await.unwrap();
        tx.commit().await.unwrap();
        Ok(Acceptance {
            key,
            duplicate: false,
        })
    }
}

#[tokio::test]
async fn signed_ingest_is_durable_before_ack_and_replays_deduplicate() {
    let compute = common::driver::compute();
    let store = Arc::new(common::driver::TestHost::new(compute.clone()).await);
    let inbox = Inbox {
        primary: store.primary.clone(),
        lease: store.lease,
    };
    let reg = registration(
        profile(),
        member(),
        TrustedKey::Ed25519(common::key().verifying_key()),
    );
    let payload = body();
    let headers = signed(&payload).await;
    let first = receive(
        &reg,
        &headers,
        Zeroizing::new(payload.clone()),
        common::now(),
        &NoMac,
        &inbox,
        &compute,
    )
    .await
    .unwrap();
    let second = receive(
        &reg,
        &headers,
        Zeroizing::new(payload),
        common::now(),
        &NoMac,
        &inbox,
        &compute,
    )
    .await
    .unwrap();
    assert!(!first.duplicate);
    assert!(second.duplicate);
    assert_eq!(first.key, second.key);
    let mut tx = store
        .primary
        .sequenced(common::driver::space(), store.lease)
        .await
        .unwrap();
    assert!(
        tx.get(StateTable::Registers, first.key)
            .await
            .unwrap()
            .is_some()
    );
    tx.commit().await.unwrap();
    // The deployment's hour is less than a source that sends again for 8 days needs (§3.9).
    assert_eq!(
        reg.retention(),
        DurationMs::from_days(8).saturating_add(DurationMs::from_mins(5))
    );
    assert_eq!(reg.provenance(), Provenance::MemberVerified);
    assert_eq!(reg.forgeability(), Forgeability::SourceKeyHolder);
}

#[tokio::test]
async fn forged_stale_old_events_are_refused_and_external_content_stays_inert() {
    let compute = common::driver::compute();
    let reg = registration(
        profile(),
        member(),
        TrustedKey::Ed25519(common::key().verifying_key()),
    );
    let b = body();
    let headers = signed(&b).await;
    assert!(
        reg.verify(
            &headers,
            Zeroizing::new(b"forged".to_vec()),
            common::now(),
            &NoMac,
            &compute
        )
        .await
        .is_err()
    );
    assert!(
        reg.verify(
            &headers,
            Zeroizing::new(b.clone()),
            common::now().saturating_add(DurationMs::from_secs(301)),
            &NoMac,
            &compute
        )
        .await
        .is_err()
    );
    let old = br#"{"time":"2021-01-01T00:00:00Z"}"#.to_vec();
    let headers = signed(&old).await;
    assert_eq!(
        reg.verify(
            &headers,
            Zeroizing::new(old),
            common::now(),
            &NoMac,
            &compute
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::PolicyInputStale
    );
    for external in [
        br#"{"time":"2021-02-25T15:02:10Z","op":"deploy","args":{}}"#.as_slice(),
        br#"{"time":"2021-02-25T15:02:10Z","kind":"state","nested":{"op":"spend"}}"#.as_slice(),
    ] {
        let verified = reg
            .verify(
                &signed(external).await,
                Zeroizing::new(external.to_vec()),
                common::now(),
                &NoMac,
                &compute,
            )
            .await
            .unwrap();
        let payload = verified.into_payload().unwrap();
        assert_eq!(payload.kind(), rtk_types::Kind::External);
        assert!(matches!(payload, rtk_proto::Payload::External(_)));
    }
    let missing = br#"{"message":"no signed creation time"}"#.to_vec();
    assert!(
        reg.verify(
            &signed(&missing).await,
            Zeroizing::new(missing),
            common::now(),
            &NoMac,
            &compute
        )
        .await
        .is_err()
    );
    let huge = vec![0; rtk_types::defaults::INGEST_BODY_MAX_SIZE as usize + 1];
    assert_eq!(
        reg.verify(
            &http::HeaderMap::new(),
            Zeroizing::new(huge),
            common::now(),
            &NoMac,
            &compute
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::IngestBodyMaxSize
        }
    );
}

#[tokio::test]
async fn github_unsigned_delivery_id_never_controls_dedup() {
    let compute = common::driver::compute();
    let mac = common::Custodian::vector("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw");
    let reg = registration(
        VerifiedProfile::github("github:repo-1".into()).unwrap(),
        member(),
        TrustedKey::CompatHmac(SecretHandleId::from_bytes([1; 16])),
    );
    assert_eq!(reg.horizon_label(), Some("retry horizon unknown"));
    assert_eq!(reg.forgeability(), Forgeability::SourceAndMember);
    let make = |body: &[u8], id: &str| {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-github-delivery", id.parse().unwrap());
        headers.insert(
            "x-hub-signature-256",
            format!(
                "sha256={}",
                data_encoding::HEXLOWER.encode(&mac.tag(MacInput::Body { body }))
            )
            .parse()
            .unwrap(),
        );
        headers
    };
    let body = br#"{"action":"opened","issue":{"number":1}}"#;
    let a = reg
        .verify(
            &make(body, "unsigned-a"),
            Zeroizing::new(body.to_vec()),
            common::now(),
            &mac,
            &compute,
        )
        .await
        .unwrap();
    let b = reg
        .verify(
            &make(body, "unsigned-b"),
            Zeroizing::new(body.to_vec()),
            common::now(),
            &mac,
            &compute,
        )
        .await
        .unwrap();
    assert_eq!(a.dedup_key(), b.dedup_key());
    assert_eq!(a.dedup_expires(), None);
    let changed = br#"{"action":"closed","issue":{"number":1}}"#;
    let c = reg
        .verify(
            &make(changed, "unsigned-a"),
            Zeroizing::new(changed.to_vec()),
            common::now(),
            &mac,
            &compute,
        )
        .await
        .unwrap();
    assert_ne!(a.dedup_key(), c.dedup_key());
    let store = Arc::new(common::driver::TestHost::new(compute.clone()).await);
    let inbox = Inbox {
        primary: store.primary.clone(),
        lease: store.lease,
    };
    inbox.accept(a).await.unwrap();
    let later = reg
        .verify(
            &make(body, "unsigned-later"),
            Zeroizing::new(body.to_vec()),
            common::now().saturating_add(DurationMs::from_days(31)),
            &mac,
            &compute,
        )
        .await
        .unwrap();
    assert!(
        inbox.accept(later).await.unwrap().duplicate,
        "missing signed event time cannot expire the tombstone"
    );
}

#[tokio::test]
async fn postgres_ingest_ack_is_durable_and_replay_survives_a_new_connection_pool() {
    let mut cluster = match rtk_testkit::PgCluster::start_replicated().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let tls = pg_support::TlsPools::configure(&mut cluster).await;
    let database = cluster.create_database().await;
    let open = || async {
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&database), 2))
            .await
            .unwrap()
    };
    let store = open().await;
    store.ensure_e1_available().await.unwrap();
    let lease =
        rtk_store::SequencerLease::new(rtk_types::Generation(1), rtk_proto::BrokerId([1; 32]));
    store
        .advance_generation(common::driver::space(), lease.generation, lease.holder)
        .await
        .unwrap();
    let compute = common::driver::compute();
    let reg = registration(
        profile(),
        member(),
        TrustedKey::Ed25519(common::key().verifying_key()),
    );
    let bytes = body();
    let headers = signed(&bytes).await;
    let first = receive(
        &reg,
        &headers,
        Zeroizing::new(bytes.clone()),
        common::now(),
        &NoMac,
        &Inbox {
            primary: store,
            lease,
        },
        &compute,
    )
    .await
    .unwrap();
    assert!(!first.duplicate);
    let second = receive(
        &reg,
        &headers,
        Zeroizing::new(bytes),
        common::now(),
        &NoMac,
        &Inbox {
            primary: open().await,
            lease,
        },
        &compute,
    )
    .await
    .unwrap();
    assert!(second.duplicate);
    assert_eq!(first.key, second.key);
}

#[tokio::test]
async fn telnyx_signature_timestamp_body_id_and_placement() {
    use ed25519_dalek::Signer;
    let compute = common::driver::compute();
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let public = Ed25519VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap();
    let reg = registration(
        VerifiedProfile::telnyx("telnyx:account-1".into()).unwrap(),
        Placement::Host,
        TrustedKey::Ed25519(public),
    );
    let body = br#"{"data":{"id":"call-event-1","occurred_at":"2021-02-25T15:02:10Z"}}"#;
    let mut content = b"1614265330|".to_vec();
    content.extend_from_slice(body);
    let mut headers = http::HeaderMap::new();
    headers.insert("telnyx-timestamp", "1614265330".parse().unwrap());
    headers.insert(
        "telnyx-signature-ed25519",
        data_encoding::BASE64
            .encode(&key.sign(&content).to_bytes())
            .parse()
            .unwrap(),
    );
    let accepted = reg
        .verify(
            &headers,
            Zeroizing::new(body.to_vec()),
            common::now(),
            &NoMac,
            &compute,
        )
        .await
        .unwrap();
    assert_eq!(accepted.payload().event_id, "call-event-1");
    assert_eq!(accepted.provenance(), Provenance::HostAsserted);
    assert_eq!(accepted.forgeability(), Forgeability::Host);
    assert_eq!(
        accepted.granted_wake(WakeLevel::Urgent, WakeLevel::None),
        WakeLevel::None
    );
    assert!(
        reg.disclosure()
            .contains("verified by the host, not by a member")
    );
    assert!(
        reg.verify(
            &headers,
            Zeroizing::new(body.to_vec()),
            common::now().saturating_add(DurationMs::from_secs(301)),
            &NoMac,
            &compute
        )
        .await
        .is_err()
    );
}

#[test]
fn profile_provenance_placement_and_retention_cannot_be_downgraded() {
    let key = TrustedKey::Ed25519(common::key().verifying_key());
    assert!(
        IngestRegistration::new(
            ingest_config(),
            profile(),
            Placement::Host,
            true,
            Ok(()),
            DurationMs::from_days(30),
            vec![key.clone()]
        )
        .is_err()
    );
    assert!(
        IngestRegistration::new(
            ingest_config(),
            profile(),
            Placement::Member {
                member_controlled_domain: false,
                tls_passthrough: true,
                host_holds_secret: false
            },
            false,
            Ok(()),
            DurationMs::from_days(30),
            vec![key.clone()]
        )
        .is_err()
    );
    assert!(
        IngestRegistration::new(
            ingest_config(),
            profile(),
            member(),
            false,
            Err(Outcome::PolicyDenied),
            DurationMs::from_days(30),
            vec![key.clone()]
        )
        .is_err()
    );
    let signer = SigningKey::generate(&mut SeededRng::from_u64(1), KeyClass::Device);
    let other = SigningKey::generate(&mut SeededRng::from_u64(2), KeyClass::Device);
    let mut p = SenderProfile::ratatoskr("source".into(), SigningMode::Ed25519);
    p.retry_and_redrive_horizon = None;
    assert!(
        VerifiedProfile::from_signed(
            Signed::sign(p.clone(), &signer).unwrap(),
            &other.verifying_key()
        )
        .is_err()
    );
    let p =
        VerifiedProfile::from_signed(Signed::sign(p, &signer).unwrap(), &signer.verifying_key())
            .unwrap();
    let reg = registration(p, member(), key);
    assert_eq!(reg.horizon_label(), Some("retry horizon unknown"));
    assert_eq!(reg.retention(), DurationMs::from_days(30));
}

#[tokio::test]
async fn ack_deadline_never_claims_an_unfinished_durable_accept() {
    for (custom, expected_millis) in [(false, 3_000), (true, 750)] {
        rtk_testkit::with_paused_time(async {
            struct Slow {
                entered: tokio::sync::Notify,
                finished: AtomicBool,
            }
            impl DurableAccept for Slow {
                async fn accept(&self, event: VerifiedIngest) -> Result<Acceptance> {
                    self.entered.notify_one();
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    self.finished.store(true, Ordering::SeqCst);
                    Ok(Acceptance {
                        key: event.dedup_key(),
                        duplicate: false,
                    })
                }
            }
            let store = Slow {
                entered: tokio::sync::Notify::new(),
                finished: AtomicBool::new(false),
            };
            let compute = common::driver::compute();
            let reg = if custom {
                IngestRegistration::new_with_defaults(
                    ingest_config(),
                    profile(),
                    member(),
                    false,
                    Ok(()),
                    DurationMs::from_hours(1),
                    vec![TrustedKey::Ed25519(common::key().verifying_key())],
                    rtk_types::OperationalDefaults {
                        ingest_ack_deadline: DurationMs::from_millis(750),
                        ..Default::default()
                    },
                )
                .unwrap()
            } else {
                registration(
                    profile(),
                    member(),
                    TrustedKey::Ed25519(common::key().verifying_key()),
                )
            };
            let b = body();
            let headers = signed(&b).await;
            let started = tokio::time::Instant::now();
            let receiving = receive(
                &reg,
                &headers,
                Zeroizing::new(b),
                common::now(),
                &NoMac,
                &store,
                &compute,
            );
            tokio::pin!(receiving);
            tokio::select! {
                _ = &mut receiving => panic!("receive ended before durable acceptance began"),
                _ = store.entered.notified() => {}
            }
            tokio::time::advance(std::time::Duration::from_millis(expected_millis - 1)).await;
            rtk_testkit::assert_pending(&mut receiving).await;
            tokio::time::advance(std::time::Duration::from_millis(2)).await;
            let error = receiving.await.unwrap_err();
            assert_eq!(error.outcome(), Outcome::TimedOut);
            assert!(!store.finished.load(Ordering::SeqCst));
            assert_eq!(
                started.elapsed(),
                std::time::Duration::from_millis(expected_millis + 1)
            );
        })
        .await;
    }
}

#[tokio::test]
async fn ingest_registration_removal_revocation_and_declaration_are_concrete() {
    let f = common::driver::Fixture::new().await;
    let mut reg = registration(
        profile(),
        member(),
        TrustedKey::Ed25519(common::key().verifying_key()),
    );
    let display = reg.declaration_text();
    for required in [
        "signature:",
        "secret holder:",
        "event ID:",
        "freshness:",
        "retry/redrive horizon:",
    ] {
        assert!(display.contains(required));
    }
    assert!(reg.url().ends_with(&reg.config().id.to_string()));
    let bytes = body();
    let headers = signed(&bytes).await;
    f.host.unavailable.store(true, Ordering::SeqCst);
    assert!(reg.remove(&f.host).await.is_err());
    reg.verify(
        &headers,
        Zeroizing::new(bytes.clone()),
        common::now(),
        &NoMac,
        &common::compute(),
    )
    .await
    .unwrap();
    f.host.unavailable.store(false, Ordering::SeqCst);
    reg.remove(&f.host).await.unwrap();
    assert!(
        reg.verify(
            &headers,
            Zeroizing::new(bytes.clone()),
            common::now(),
            &NoMac,
            &common::compute()
        )
        .await
        .is_err()
    );
    let mut reg = registration(
        profile(),
        member(),
        TrustedKey::Ed25519(common::key().verifying_key()),
    );
    reg.apply_authority(&rtk_proto::AuthorityEvent::DeviceRemoval {
        principal: reg.config().registrant,
        device: reg.config().device,
    });
    assert!(
        reg.verify(
            &headers,
            Zeroizing::new(bytes),
            common::now(),
            &NoMac,
            &common::compute()
        )
        .await
        .is_err()
    );
    for origin in [
        "https://member.example?secret=value",
        "https://member.example/secret-value",
        "https://user:pass@member.example",
        "https://member.example/#credential",
    ] {
        let mut cfg = ingest_config();
        cfg.origin = origin.into();
        assert!(
            IngestRegistration::new(
                cfg,
                profile(),
                member(),
                false,
                Ok(()),
                DurationMs::from_days(30),
                vec![TrustedKey::Ed25519(common::key().verifying_key())]
            )
            .is_err()
        );
    }
}

#[tokio::test]
async fn standard_v1_discloses_member_forgeability_and_accepts_declared_large_body() {
    let key = SigningKey::generate(&mut SeededRng::from_u64(10), KeyClass::Device);
    let mut profile =
        SenderProfile::ratatoskr("https://source.example/".into(), SigningMode::CompatHmac);
    profile.max_body = rtk_types::defaults::INGEST_BODY_DECLARED_MAX;
    let profile =
        VerifiedProfile::from_signed(Signed::sign(profile, &key).unwrap(), &key.verifying_key())
            .unwrap();
    let reg = registration(
        profile,
        member(),
        TrustedKey::CompatHmac(SecretHandleId::from_bytes([1; 16])),
    );
    assert!(
        reg.declaration_text()
            .contains("forgeable by the source and the member")
    );
    let mac = common::Custodian::vector("C2FVsBQIhrscChlQIMV+b5sSYspob7oD");
    let bytes = serde_json::to_vec(
        &serde_json::json!({"time":"2021-02-25T15:02:10Z", "body":"x".repeat(2 * 1024 * 1024)}),
    )
    .unwrap();
    let tag = mac.tag(MacInput::Standard {
        id: "event_1",
        timestamp: "1614265330",
        body: &bytes,
    });
    let mut headers = http::HeaderMap::new();
    headers.insert("webhook-id", "event_1".parse().unwrap());
    headers.insert("webhook-timestamp", "1614265330".parse().unwrap());
    headers.insert(
        "webhook-signature",
        format!("v1,{}", data_encoding::BASE64.encode(&tag))
            .parse()
            .unwrap(),
    );
    let accepted = reg
        .verify(
            &headers,
            Zeroizing::new(bytes.clone()),
            common::now(),
            &mac,
            &common::compute(),
        )
        .await
        .unwrap();
    assert_eq!(accepted.payload().content, bytes);
    assert_eq!(accepted.forgeability(), Forgeability::SourceAndMember);
    assert_eq!(accepted.provenance(), Provenance::MemberVerified);
    let compute = common::compute();
    let store = common::driver::TestHost::new(compute.clone()).await;
    let inbox = Inbox {
        primary: store.primary.clone(),
        lease: store.lease,
    };
    let receipt = receive(
        &reg,
        &headers,
        Zeroizing::new(bytes.clone()),
        common::now(),
        &mac,
        &inbox,
        &compute,
    )
    .await
    .unwrap();
    assert!(!receipt.duplicate);
    let mut tx = store
        .primary
        .sequenced(common::driver::space(), store.lease)
        .await
        .unwrap();
    assert!(
        tx.get(StateTable::Registers, receipt.key)
            .await
            .unwrap()
            .is_some()
    );
    tx.commit().await.unwrap();
    assert_eq!(
        reg.verify(
            &headers,
            Zeroizing::new(vec![
                0;
                rtk_types::defaults::INGEST_BODY_DECLARED_MAX as usize
                    + 1
            ]),
            common::now(),
            &mac,
            &compute,
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::IngestBodyMaxSize
        }
    );
    let rtk_proto::Payload::External(payload) = accepted.into_payload().unwrap() else {
        panic!("external only")
    };
    #[derive(serde::Deserialize, serde::Serialize)]
    struct Marked {
        provenance: Provenance,
        forgeability: Forgeability,
        trust: String,
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    }
    let sealed: Marked = rtk_codec::from_slice(&payload.content).unwrap();
    assert_eq!(sealed.provenance, Provenance::MemberVerified);
    assert_eq!(sealed.forgeability, Forgeability::SourceAndMember);
    assert_eq!(sealed.trust, "untrusted");
    assert_eq!(sealed.body, bytes);
}

#[tokio::test]
async fn configured_ingest_body_and_signed_attempt_windows_are_enforced_before_acceptance() {
    let bytes = body();
    let headers = signed(&bytes).await;
    let compute = common::compute();
    for (settings, at, expected) in [
        (
            rtk_types::OperationalDefaults {
                ingest_body_max_size: bytes.len() as u64 - 1,
                ..Default::default()
            },
            common::now(),
            Outcome::BoundViolated {
                parameter: rtk_types::Param::IngestBodyMaxSize,
            },
        ),
        (
            rtk_types::OperationalDefaults {
                signature_freshness: DurationMs::from_secs(1),
                ..Default::default()
            },
            common::now().saturating_add(DurationMs::from_secs(2)),
            Outcome::SignatureInvalid,
        ),
    ] {
        let reg = IngestRegistration::new_with_defaults(
            ingest_config(),
            profile(),
            member(),
            false,
            Ok(()),
            DurationMs::from_hours(1),
            vec![TrustedKey::Ed25519(common::key().verifying_key())],
            settings,
        )
        .unwrap();
        assert_eq!(
            reg.verify(
                &headers,
                Zeroizing::new(bytes.clone()),
                at,
                &NoMac,
                &compute
            )
            .await
            .err()
            .unwrap()
            .outcome(),
            expected
        );
    }
}

/// §25 E4: a sender with a symmetric `v1` secret is the reviewed generic sender too, and the member
/// who holds the secret is named as someone who could forge with it (§17.3).
#[tokio::test]
async fn a_symmetric_sender_verifies_and_is_labeled_forgeable_by_the_member() {
    let compute = common::driver::compute();
    let custodian = common::Custodian(b"a shared secret".to_vec().into());
    let handle = rtk_types::SecretHandleId::from_bytes([4; 16]);
    let sender = Sender::from_capability("rtk.cap.webhook.ingest.standard-webhooks-v1/1").unwrap();
    assert!(sender.shares_secret());
    let source = sender.source(ingest_config().id);
    let reg = registration(
        sender.profile(source.clone()).unwrap(),
        member(),
        TrustedKey::CompatHmac(handle),
    );
    assert!(
        reg.declaration_text()
            .contains("forgeable by the source and the member")
    );
    let mut headers = http::HeaderMap::new();
    SignedWebhookHeaders::sign(
        &[&WebhookSigner::CompatHmac(handle)],
        "event_1",
        common::now(),
        &body(),
        &custodian,
        &compute,
    )
    .await
    .unwrap()
    .insert_into(&mut headers)
    .unwrap();
    let verify = |bytes: Vec<u8>| {
        reg.verify(
            &headers,
            Zeroizing::new(bytes),
            common::now(),
            &custodian,
            &compute,
        )
    };
    let event = verify(body()).await.unwrap();
    assert_eq!(event.provenance(), Provenance::MemberVerified);
    assert_eq!(event.forgeability(), Forgeability::SourceAndMember);
    assert!(verify(b"{}".to_vec()).await.is_err());
    // What is sealed says so, and only an ingest registration's content is read that way.
    assert!(
        Sender::registration(&source).is_some()
            && Sender::registration("github/owner/repository").is_none()
    );
    let rtk_proto::Payload::External(sealed) = event.into_payload().unwrap() else {
        panic!("an external message");
    };
    let sealed = Sealed::open(&sealed.content).unwrap();
    assert_eq!(sealed.body, body());
    assert_eq!(sealed.provenance, Provenance::MemberVerified);
    // An asymmetric key is no key of this sender's.
    assert!(
        IngestRegistration::new(
            ingest_config(),
            sender.profile(source).unwrap(),
            member(),
            false,
            Ok(()),
            DurationMs::from_days(30),
            vec![TrustedKey::Ed25519(common::key().verifying_key())],
        )
        .is_err()
    );
}

/// §25 E4: the senders with a convention of their own. Each header lists hexadecimal tags of the
/// body, Stripe's of `time.body`, and an event is known by what is signed alone.
#[tokio::test]
async fn senders_that_share_a_secret_are_known_by_what_they_sign() {
    let compute = common::driver::compute();
    let custodian = common::Custodian(b"what the sender showed".to_vec().into());
    let handle = SecretHandleId::from_bytes([4; 16]);
    let seconds = common::now().as_millis() / 1000;
    let hex = |signed: &str| {
        let body = signed.as_bytes();
        data_encoding::HEXLOWER.encode(&custodian.tag(MacInput::Body { body }))
    };
    let other = "0".repeat(64);
    let sentry = r#"{"action":"created"}"#;
    let pagerduty = r#"{"event":{"id":"01ABC","occurred_at":"2021-02-25T15:02:09.169Z"}}"#;
    let snapshot = format!(r#"{{"id":"evt_1","created":{seconds}}}"#);
    let thin = r#"{"id":"evt_2","created":"2021-02-25T15:02:09.169Z"}"#;
    let linear = format!(r#"{{"type":"Issue","webhookTimestamp":{seconds}000}}"#);
    let stripe = |body: &str, at: u64| {
        let tag = hex(&format!("{at}.{body}"));
        format!("t={at},v0={other},v1={other},v1={tag},payload=a25aefc6")
    };
    for (sender, header, value, body, id) in [
        ("sentry", "sentry-hook-signature", hex(sentry), sentry, None),
        (
            "pagerduty",
            "x-pagerduty-signature",
            format!("v1={other},v1={}", hex(pagerduty)),
            pagerduty,
            Some("01ABC"),
        ),
        (
            "stripe",
            "stripe-signature",
            stripe(&snapshot, seconds),
            &snapshot,
            Some("evt_1"),
        ),
        (
            "stripe",
            "stripe-signature",
            stripe(thin, seconds),
            thin,
            Some("evt_2"),
        ),
        ("linear", "linear-signature", hex(&linear), &linear, None),
    ] {
        let known = Sender::from_capability(&format!("rtk.cap.webhook.ingest.{sender}/1")).unwrap();
        assert!(known.shares_secret() && known.makes_secret());
        let source = known.source(ingest_config().id);
        assert!(Sender::registration(&source).is_some());
        let reg = registration(
            known.profile(source.clone()).unwrap(),
            member(),
            TrustedKey::CompatHmac(handle),
        );
        assert_eq!(reg.horizon_label().is_some(), sender == "sentry");
        let verify = |value: &str, body: &str, now| {
            let mut headers = http::HeaderMap::new();
            headers.insert(header, value.parse().unwrap());
            let body = Zeroizing::new(body.as_bytes().to_vec());
            let (reg, custodian, compute) = (&reg, &custodian, &compute);
            async move { reg.verify(&headers, body, now, custodian, compute).await }
        };
        let event = verify(&value, body, common::now()).await.unwrap();
        assert_eq!(event.forgeability(), Forgeability::SourceAndMember);
        let id = id.map_or_else(
            || data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(body.as_bytes())),
            str::to_owned,
        );
        assert_eq!(event.payload().event_id, id, "{sender}");
        // Other words, no true tag, and a tag of another convention.
        let changed = body.replacen('{', "{ ", 1);
        assert!(verify(&value, &changed, common::now()).await.is_err());
        let wrong = value.replace(value.rsplit(['=', ',']).next().unwrap(), &other);
        if sender != "stripe" {
            assert!(verify(&wrong, body, common::now()).await.is_err());
        }
        // Replayed when what is remembered of it is gone.
        let later = common::now().saturating_add(DurationMs::from_days(40));
        assert_eq!(
            verify(&value, body, later).await.is_err(),
            sender != "sentry",
            "{sender}"
        );
    }
    // Stripe signs when it sent the event: an old request is no new one.
    let reg = registration(
        VerifiedProfile::stripe("stripe:account-1".into()).unwrap(),
        member(),
        TrustedKey::CompatHmac(handle),
    );
    for (at, taken) in [(seconds, true), (seconds - 3600, false)] {
        let mut headers = http::HeaderMap::new();
        headers.insert("stripe-signature", stripe(thin, at).parse().unwrap());
        let body = Zeroizing::new(thin.as_bytes().to_vec());
        let judged = reg
            .verify(&headers, body, common::now(), &custodian, &compute)
            .await;
        assert_eq!(judged.is_ok(), taken);
    }
    let gitlab = Sender::from_capability("rtk.cap.webhook.ingest.gitlab/1").unwrap();
    assert!(gitlab.makes_secret());
    assert!(matches!(
        gitlab
            .profile("gitlab:1".into())
            .unwrap()
            .declaration()
            .scheme,
        Scheme::Standard { .. }
    ));
}

/// §17.3 I-2: at the member, a host's event is the host's word. It ranks below a verified one, says
/// so where it is read, and an I-1 registration takes none.
#[test]
fn a_host_asserted_event_never_reads_as_verified() {
    let key = TrustedKey::Ed25519(common::key().verifying_key());
    let hosted = registration(profile(), Placement::Host, key.clone());
    let event = hosted
        .host_asserted("event_1".into(), Zeroizing::new(body()), common::now())
        .unwrap();
    assert!(event.provenance() < Provenance::MemberVerified);
    let rtk_proto::Payload::External(sealed) = event.into_payload().unwrap() else {
        panic!("an external message");
    };
    let sealed = Sealed::open(&sealed.content).unwrap();
    assert_eq!(sealed.provenance, Provenance::HostAsserted);
    assert_eq!(sealed.forgeability.statement(), "forgeable by the host");
    assert!(
        registration(profile(), member(), key)
            .host_asserted("event_1".into(), Zeroizing::new(body()), common::now())
            .is_err()
    );
}
