#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
// Reuse the existing PKI/real-store fixture; its callers use only public service APIs.
#[path = "support/enrollment.rs"]
mod enrollment;
#[cfg(feature = "openpgp")]
#[path = "support/mail.rs"]
mod mail;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
use rtk_bridges::{
    Platform, notice::*, outbound::*, platform::*, registration::*, store::BridgeStore,
};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, EffectOutcome, EffectRunner};
use rtk_store::JournalStore;
use rtk_types::*;
use rtk_webhooks::workers::{WorkerLimits, Workers};
use std::{
    collections::BTreeSet,
    sync::{Arc, atomic::Ordering},
};

#[path = "support/registrations.rs"]
mod registrations;
use registrations::*;
use rtk_webhooks::registration::RegistrationJournal;
use std::sync::atomic::AtomicBool;
struct Journal {
    store: rtk_store::SqliteJournalStore,
    space: SpaceId,
    fail: AtomicBool,
}
impl Journal {
    async fn new(dir: &std::path::Path, space: SpaceId) -> Self {
        let store = rtk_store::SqliteJournalStore::open(dir.join("authority.db")).unwrap();
        store
            .advance_generation(
                rtk_proto::Scope::Space(space),
                Generation(1),
                rtk_proto::BrokerId([3; 32]),
            )
            .await
            .unwrap();
        Self {
            store,
            space,
            fail: AtomicBool::new(false),
        }
    }
    async fn append(&self, bytes: Vec<u8>) -> rtk_webhooks::Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(rtk_webhooks::Error::new(
                Outcome::JournalUnavailable,
                "test journal unavailable",
            ));
        }
        let scope = rtk_proto::Scope::Space(self.space);
        let head = self.store.head(scope).await.unwrap();
        self.store
            .append_cas(
                scope,
                head.position + 1,
                rtk_store::SequencerLease {
                    generation: Generation(1),
                    holder: rtk_proto::BrokerId([3; 32]),
                },
                head.hash,
                rtk_proto::DedupKey(rtk_crypto::sha256(&bytes)),
                bytes,
            )
            .await
            .unwrap();
        Ok(())
    }
}
impl RegistrationJournal for Journal {
    async fn declare(&self, payload: &rtk_proto::ControlPayload) -> rtk_webhooks::Result<()> {
        self.append(rtk_codec::to_vec(payload).unwrap()).await
    }
    async fn remove(&self, event: &rtk_proto::AuthorityEvent) -> rtk_webhooks::Result<()> {
        self.append(rtk_codec::to_vec(event).unwrap()).await
    }
}
fn notify_auth() -> rtk_delivery::NotifyAuthorization {
    rtk_delivery::NotifyAuthorization {
        registration: Ok(()),
        space_policy: Ok(()),
        event_opted_in: true,
        burn: Ok(()),
    }
}

fn workers() -> Workers {
    Workers::new(WorkerLimits {
        total: 8,
        per_sink: 1,
        per_registrant: 2,
        max_sinks: 8,
        requests_per_minute: 100,
        breaker_failures: 2,
        breaker_cooldown: DurationMs::from_secs(10),
    })
    .unwrap()
}
struct StaleConsent;
static EFFECT_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
struct ProviderMac;
impl rtk_webhooks::signing::MacAdapter for ProviderMac {
    async fn sign_webhook(
        &self,
        _: SecretHandleId,
        _: &str,
        _: &str,
        _: &[u8],
    ) -> rtk_webhooks::Result<[u8; 32]> {
        Err(rtk_webhooks::Error::new(
            Outcome::CapabilityAbsent,
            "verification only",
        ))
    }
    async fn verify(
        &self,
        _: SecretHandleId,
        input: rtk_webhooks::signing::MacInput<'_>,
        tag: &[u8],
    ) -> rtk_webhooks::Result<bool> {
        Ok(rtk_crypto::verify_hmac_sha256(&[9; 32], &input.signed_bytes()?, tag).is_ok())
    }
}
fn slack_headers(body: &[u8], now: Timestamp) -> http::HeaderMap {
    let ts = (now.as_millis() / 1000).to_string();
    let bytes = [format!("v0:{ts}:").as_bytes(), body].concat();
    let mut headers = http::HeaderMap::new();
    headers.insert("x-slack-request-timestamp", ts.parse().unwrap());
    headers.insert(
        "x-slack-signature",
        format!(
            "v0={}",
            data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&[9; 32], &bytes))
        )
        .parse()
        .unwrap(),
    );
    headers
}
async fn slack_fake(
    ca: &rtk_testkit::TestCa,
    path: &'static str,
) -> (
    tokio::task::JoinHandle<()>,
    u16,
    tokio::sync::oneshot::Receiver<Vec<u8>>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = Arc::new(ca.issue_localhost().server_config());
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(tls)
            .accept(tcp)
            .await
            .unwrap();
        let mut stream = tokio::io::BufReader::new(tls);
        let mut first = String::new();
        stream.read_line(&mut first).await.unwrap();
        assert!(first.starts_with(&format!("POST {path} ")));
        let mut length = 0;
        for _ in 0..64 {
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        assert!((1..=4096).contains(&length));
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["channel"], "channel");
        tx.send(body).unwrap();
        let response = br#"{"ok":true,"ts":"post-1"}"#;
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response.len()
        );
        stream
            .get_mut()
            .write_all(headers.as_bytes())
            .await
            .unwrap();
        stream.get_mut().write_all(response).await.unwrap();
        stream.get_mut().shutdown().await.unwrap();
    });
    (server, port, rx)
}
impl BoundaryChecks for StaleConsent {
    async fn check(
        &self,
        registration: &Registration,
        message: MessageRef,
        kind: rtk_delivery::OutboundKind,
    ) -> rtk_bridges::Result<()> {
        if matches!(
            kind,
            rtk_delivery::OutboundKind::NotifyNotice | rtk_delivery::OutboundKind::BurnDeletion
        ) {
            return Ok(());
        }
        let mut projections = rtk_policy::ProjectionStore::default();
        projections
            .accept(rtk_policy::ConsentProjection {
                principal: registration.config().registrant,
                space: message.space,
                cg: 1,
                value: rtk_proto::DerivativeValue::Allow,
                bridge_attachments: [registration.config().id].into(),
                published_at: Timestamp::from_millis(0),
                bridge_threads: Default::default(),
            })
            .unwrap();
        let decision = rtk_policy::evaluate_derivative_export_kind(
            Timestamp::from_millis(7_200_000),
            registration.config().registrant,
            message.space,
            &rtk_proto::DerivativePolicy {
                cross_post: rtk_proto::DerivativeValue::Allow,
                bridge_platforms: [registration.config().platform.name().into()].into(),
                ..Default::default()
            },
            &projections,
            rtk_policy::DerivativeKind::Bridge {
                platform: registration.config().platform.name().into(),
                thread: None,
            },
            Some(registration.config().id),
            rtk_types::defaults::CONSENT_FRESHNESS,
        );
        match decision {
            Ok(rtk_policy::DerivativeExportDecision::Allowed) => Ok(()),
            Ok(_) => Err(Outcome::PolicyDenied.into()),
            Err(e) => Err(e.outcome().into()),
        }
    }
}

#[tokio::test]
async fn registrations_digests_withholding_and_removal_survive_reopen() {
    let pki = sdk::system_pki();
    let dir = tempfile::tempdir().unwrap();
    let space = SpaceId::from_bytes([1; 16]);
    let principal = PrincipalId::from_bytes([2; 16]);
    let device = DeviceId::from_bytes([3; 16]);
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("bridge.db")).unwrap(),
        pki.pool.clone(),
    );
    let journal = Journal::new(dir.path(), space).await;
    let now = pki.now();
    let c = config(1, space, principal, device, Mode::Mirror, now);
    assert_eq!(
        c.approval_text(),
        "Slack: this platform keeps what it receives."
    );
    assert_eq!(
        config(2, space, principal, device, notify_mode(), now).approval_text(),
        "Activity of this space is reported to Slack for 1 member (notify)."
    );
    // What a person reads after a burn never says more than the platform can do (PRD §17.6).
    use rtk_bridges::outbound::{CopyFiles, CopyState};
    for (platform, state, files, told) in [
        (
            Platform::Slack,
            CopyState::Requested,
            Some(0),
            "copied to Slack at 14:02; deletion requested, not guaranteed.",
        ),
        (
            Platform::Slack,
            CopyState::Requested,
            Some(2),
            "copied to Slack at 14:02; deletion requested, not guaranteed. The request covers its files.",
        ),
        (
            Platform::Slack,
            CopyState::Trying,
            Some(2),
            "copied to Slack at 14:02; not deleted yet; the bridge keeps asking for it. The request covers its files.",
        ),
        (
            Platform::Slack,
            CopyState::Requested,
            None,
            "copied to Slack at 14:02; deletion requested, not guaranteed. It was posted before the bridge kept the names of files: any file it had stays there.",
        ),
        (
            Platform::Github,
            CopyState::Requested,
            Some(1),
            "copied to GitHub at 14:02; deletion requested, not guaranteed. A burn removes a file from the current state of the repository, and the file stays in the repository's history.",
        ),
        (
            Platform::Teams,
            CopyState::Requested,
            Some(1),
            "copied to Microsoft Teams at 14:02; deletion requested, not guaranteed. A burn does not remove files: Microsoft Teams gives a bridge no request for that, so they stay there.",
        ),
        (
            Platform::Discord,
            CopyState::Refused,
            None,
            "copied to Discord at 14:02; the platform refused to delete it, or a file of it. The request covers its files.",
        ),
    ] {
        assert_eq!(
            Delivery::deletion_notice(
                platform,
                Timestamp::from_millis((14 * 60 + 2) * 60_000),
                state,
                CopyFiles::of(platform, files),
            ),
            told
        );
    }

    let mut public_repository = c.clone();
    public_repository.id = RegistrationId::from_bytes([99; 16]);
    public_repository.platform = Platform::Github;
    public_repository.namespace = "owner/repo".into();
    let mut public_checks = checks(principal, false);
    public_checks.approved_text = Some(public_repository.approval_text());
    public_checks.private_repository = false;
    assert_eq!(
        Registration::create(
            public_repository,
            public_checks,
            &milestones(),
            store.clone(),
            &journal,
            now
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        Registration::create(
            c.clone(),
            checks(principal, true),
            &milestones(),
            store.clone(),
            &journal,
            now
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::PolicyDenied
    );
    let mirror = Registration::create(
        c,
        checks(principal, false),
        &milestones(),
        store.clone(),
        &journal,
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        mirror.declaration().unwrap().destination.name,
        "Team workspace"
    );
    assert_eq!(mirror.config().namespace, "team");
    let message = MessageRef {
        space,
        seq: Seq(1),
        header_digest: HeaderDigest::from_bytes([0; 32]),
    };
    let mut policy = rtk_proto::DerivativePolicy {
        cross_post: rtk_proto::DerivativeValue::Allow,
        ..Default::default()
    };
    policy.bridge_platforms.insert("slack".into());
    let mut projections = rtk_policy::ProjectionStore::default();
    let input = |content| MirrorInput {
        message,
        author: principal,
        policy: policy.clone(),
        per_principal_burn: false,
        origin: MessageOrigin::Native,
        content,
        locator: locator(),
        thread: rtk_types::ThreadId::from_bytes([7; 16]),
    };
    let canary = "only an opted-in author can disclose this text";
    let hidden = Delivery::mirror(
        &mirror,
        input(Content::Text {
            text: canary.into(),
            files: vec![],
        }),
        bridge_auth(),
        &projections,
        now,
        rtk_types::defaults::CONSENT_FRESHNESS,
    )
    .unwrap();
    let rendered = String::from_utf8(slack_request(&hidden, &mirror).unwrap().body).unwrap();
    assert!(!rendered.contains(canary));
    assert!(rendered.contains(WITHHELD_PLACEHOLDER));
    projections
        .accept(rtk_policy::ConsentProjection {
            principal,
            space,
            cg: 1,
            value: rtk_proto::DerivativeValue::Allow,
            bridge_attachments: BTreeSet::from([mirror.config().id]),
            published_at: now,
            bridge_threads: Default::default(),
        })
        .unwrap();
    let visible = Delivery::mirror(
        &mirror,
        input(Content::Text {
            text: canary.into(),
            files: vec![],
        }),
        bridge_auth(),
        &projections,
        now,
        rtk_types::defaults::CONSENT_FRESHNESS,
    )
    .unwrap();
    store
        .remember_post(
            Platform::Slack,
            "team".into(),
            "original-post".into(),
            0,
            mirror.config().id,
            message,
            now,
        )
        .await
        .unwrap();
    let deletion = Delivery::burn_delete(&mirror, message, now).await.unwrap();
    let delete_request = slack_request(&deletion, &mirror).unwrap();
    assert_eq!(delete_request.path, "/api/chat.delete");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&delete_request.body).unwrap()["ts"],
        "original-post"
    );
    assert!(
        String::from_utf8(slack_request(&visible, &mirror).unwrap().body)
            .unwrap()
            .contains(canary)
    );
    let bounded = Delivery::mirror(
        &mirror,
        input(Content::Text {
            text: "x".repeat(3_000),
            files: vec![File {
                name: "too-large.bin".into(),
                media_type: "application/octet-stream".into(),
                bytes: vec![0; 512 * 1024 + 1],
            }],
        }),
        bridge_auth(),
        &projections,
        now,
        rtk_types::defaults::CONSENT_FRESHNESS,
    )
    .unwrap();
    let bounded_body = String::from_utf8(slack_request(&bounded, &mirror).unwrap().body).unwrap();
    assert!(bounded_body.contains(WITHHELD_PLACEHOLDER));
    assert!(!bounded_body.contains("too-large.bin"));
    for origin in [mirror.config().id, RegistrationId::from_bytes([88; 16])] {
        let mut incoming = input(Content::Text {
            text: canary.into(),
            files: vec![],
        });
        incoming.origin = MessageOrigin::BridgeAsserted {
            registration: origin,
        };
        let delivery = Delivery::mirror(
            &mirror,
            incoming,
            bridge_auth(),
            &projections,
            now,
            rtk_types::defaults::CONSENT_FRESHNESS,
        )
        .unwrap();
        let request = slack_request(&delivery, &mirror).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&request.body).contains(canary),
            origin == mirror.config().id,
            "a second Slack registration is not the originating bridge"
        );
    }
    let secret = Delivery::mirror(
        &mirror,
        input(Content::Secret),
        bridge_auth(),
        &projections,
        now,
        rtk_types::defaults::CONSENT_FRESHNESS,
    )
    .unwrap();
    assert!(
        String::from_utf8(slack_request(&secret, &mirror).unwrap().body)
            .unwrap()
            .contains(SECRET_PLACEHOLDER)
    );
    for secret_flag in [true, false] {
        let mut authorization = bridge_auth();
        authorization.secret = secret_flag;
        authorization.per_principal_burn = !secret_flag;
        let protected = Delivery::mirror(
            &mirror,
            input(Content::from_payload(&rtk_proto::Payload::Text(
                rtk_proto::TextPayload {
                    text: canary.into(),
                    supersedes: None,
                },
            ))),
            authorization,
            &projections,
            now,
            rtk_types::defaults::CONSENT_FRESHNESS,
        )
        .unwrap();
        for request in [
            slack_request(&protected, &mirror).unwrap(),
            protected.bound_request(&mirror, "team").unwrap(),
        ] {
            let body = String::from_utf8_lossy(&request.body);
            assert!(
                !body.contains(canary),
                "caller protection must survive content disagreement"
            );
            assert!(body.contains(if secret_flag {
                SECRET_PLACEHOLDER
            } else {
                WITHHELD_PLACEHOLDER
            }));
        }
    }
    let stale = Delivery::mirror(
        &mirror,
        input(Content::Text {
            text: canary.into(),
            files: vec![],
        }),
        bridge_auth(),
        &projections,
        now.saturating_add(DurationMs::from_hours(2)),
        rtk_types::defaults::CONSENT_FRESHNESS,
    )
    .unwrap();
    assert!(
        !String::from_utf8(slack_request(&stale, &mirror).unwrap().body)
            .unwrap()
            .contains(canary)
    );
    let mut wrong = checks(principal, true);
    wrong.caller = PrincipalId::from_bytes([99; 16]);
    assert!(
        Registration::create(
            config(2, space, principal, device, notify_mode(), now),
            wrong,
            &milestones(),
            store.clone(),
            &journal,
            now
        )
        .await
        .is_err()
    );
    let notify = Registration::create(
        config(2, space, principal, device, notify_mode(), now),
        checks(principal, true),
        &milestones(),
        store.clone(),
        &journal,
        now,
    )
    .await
    .unwrap();
    let mut aliases = LocalAliases::default();
    aliases.set_space(space, "my space".into()).unwrap();
    aliases.set_contact(principal, "Mom".into()).unwrap();
    let notice = Notice::build(
        &aliases,
        space,
        Event::NewMessage,
        1,
        locator(),
        Some(principal),
        OptIns {
            sender_alias: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(notice.has_sender_alias());
    assert_eq!(
        Delivery::notice(&notify, notice, message, &notify_auth(), now)
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );

    let mut eligible = BTreeSet::new();
    for seq in 1..=3 {
        let message = MessageRef {
            space,
            seq: Seq(seq),
            header_digest: HeaderDigest::from_bytes([0; 32]),
        };
        eligible.insert(message);
        notify
            .accumulate(
                rtk_bridges::digest::Activity {
                    message,
                    event: Event::NewMessage,
                    locator: locator(),
                    sender: None,
                    per_principal_burn: false,
                },
                &notify_auth(),
                now,
            )
            .await
            .unwrap();
    }
    assert!(
        notify
            .digest(&aliases, &eligible, now)
            .await
            .unwrap()
            .is_none()
    );
    let reopened = Registration::open(store.clone(), notify.config().id)
        .await
        .unwrap();
    let later = now.saturating_add(DurationMs::from_mins(59));
    assert!(
        reopened
            .digest(&aliases, &eligible, later)
            .await
            .unwrap()
            .is_none()
    );
    let due = now.saturating_add(DurationMs::from_hours(1));
    let batch = reopened
        .digest(&aliases, &eligible, due)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&batch.notice.bytes().unwrap()).unwrap()["count"],
        "2–5"
    );
    reopened.acknowledge_digest(batch, due).await.unwrap();
    assert!(
        reopened
            .digest(&aliases, &eligible, due)
            .await
            .unwrap()
            .is_none()
    );
    for seq in 10..1034 {
        notify
            .accumulate(
                rtk_bridges::digest::Activity {
                    message: MessageRef {
                        seq: Seq(seq),
                        ..message
                    },
                    event: Event::NewMessage,
                    locator: locator(),
                    sender: None,
                    per_principal_burn: false,
                },
                &notify_auth(),
                now,
            )
            .await
            .unwrap();
    }
    assert!(
        notify
            .digest(&aliases, &BTreeSet::new(), now)
            .await
            .unwrap()
            .is_none()
    );
    let reopened_digest = Registration::open(store.clone(), notify.config().id)
        .await
        .unwrap();
    reopened_digest
        .accumulate(
            rtk_bridges::digest::Activity {
                message,
                event: Event::NewMessage,
                locator: locator(),
                sender: None,
                per_principal_burn: false,
            },
            &notify_auth(),
            now,
        )
        .await
        .unwrap();
    let surviving = reopened_digest
        .digest(&aliases, &[message].into(), due)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(surviving.source, message);
    journal.fail.store(true, Ordering::SeqCst);
    assert_eq!(
        mirror.remove(&journal).await.unwrap_err().outcome(),
        Outcome::JournalUnavailable
    );
    journal.fail.store(false, Ordering::SeqCst);
    mirror.remove(&journal).await.unwrap();
    notify.remove(&journal).await.unwrap();
    let reopened = Registration::open(store, notify.config().id).await.unwrap();
    assert!(
        reopened
            .accumulate(
                rtk_bridges::digest::Activity {
                    message,
                    event: Event::NewMessage,
                    locator: locator(),
                    sender: None,
                    per_principal_burn: false
                },
                &notify_auth(),
                now
            )
            .await
            .is_err()
    );
}

/// Provider-facing HTTP uses real TLS and records the ledger before it sees each request.
struct FakeTransport {
    network: rtk_net::Network,
    origin: String,
    endpoint: rtk_sdk::Endpoint,
    seen: Arc<tokio::sync::Mutex<Vec<rtk_types::AttemptId>>>,
}
impl PlatformTransport for FakeTransport {
    fn origin(&self) -> &str {
        &self.origin
    }
    fn request(
        &self,
        delivery: &Delivery,
        registration: &Registration,
    ) -> rtk_bridges::Result<PlatformRequest> {
        slack_request(delivery, registration)
    }
    async fn send(
        &self,
        _: SecretHandleId,
        request: PlatformRequest,
        permit: &rtk_sdk::EffectPermit,
    ) -> rtk_sdk::CallResult {
        if permit.disclosure.is_some() {
            assert!(
                self.endpoint
                    .disclosures(permit.space, None, 128)
                    .await
                    .unwrap()
                    .iter()
                    .any(|d| Some(d.intent.statement.ledger_id) == permit.disclosure)
            );
        } else {
            assert_eq!(request.path, "/api/chat.delete");
        }
        self.seen.lock().await.push(permit.attempt);
        let request = rtk_net::HttpRequest::new(
            request.method.parse().unwrap(),
            rtk_net::Destination::parse(&format!("{}{}", self.origin, request.path)).unwrap(),
            zeroize::Zeroizing::new(request.body),
        );
        let response = self
            .network
            .send(
                request,
                rtk_net::Limits::default(),
                rtk_net::SendProgress::default(),
            )
            .await
            .unwrap();
        let observed = rtk_sdk::ExternalResponse {
            status: Some(response.status.as_u16()),
            body: response.body.to_vec(),
        };
        if response.status.is_success() {
            rtk_sdk::CallResult::Done(observed)
        } else {
            rtk_sdk::CallResult::Ambiguous(observed)
        }
    }
}
async fn pipeline<P, J>(pki: &sdk::Pki, broker: &sdk::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let _serial = EFFECT_TESTS.lock().await;
    let alice = enrollment::enroll(pki, 7801, PrincipalKind::Human).await;
    let bob = enrollment::enroll(pki, 7802, PrincipalKind::Human).await;
    let dummy_dir = tempfile::tempdir().unwrap();
    let now = pki.now();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dummy_dir.path().join("bridge.db")).unwrap(),
        pki.pool.clone(),
    );
    sdk::introduce(&alice, &bob).await;
    let ca = rtk_testkit::TestCa::new();
    let port = broker.listen_wss(&ca).await;
    let connector = || {
        rtk_sdk::WssConnector::new(
            sdk::loopback_network(&ca, pki.clock.clone(), &[port]),
            rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap(),
            rtk_net::Limits::default(),
        )
    };
    let a = BrokerClient::start(alice.endpoint.clone(), connector());
    let b = BrokerClient::start(bob.endpoint.clone(), connector());
    a.connected(sdk::WAIT).await.unwrap();
    b.connected(sdk::WAIT).await.unwrap();
    let space = sdk::direct_space(pki, &alice, &a, &bob).await;
    let dir = tempfile::tempdir().unwrap();
    let j = Journal::new(dir.path(), space).await;
    let registration = Registration::create(
        config(11, space, bob.principal, bob.device, notify_mode(), now),
        checks(bob.principal, true),
        &milestones(),
        store.clone(),
        &j,
        now,
    )
    .await
    .unwrap();
    let credential = rtk_codec::to_vec(&registration.config().credential.unwrap()).unwrap();
    let declaration = rtk_codec::to_vec(&registration.declaration().unwrap()).unwrap();
    assert!(
        !declaration
            .windows(credential.len())
            .any(|w| w == credential),
        "platform handles stay out of the sequenced declaration"
    );
    let (source, _) = alice
        .endpoint
        .send_text(
            space,
            alice.endpoint.space_info(space).await.unwrap().main_thread,
            "peer-supplied name must stay sealed".into(),
        )
        .await
        .map(|id| (id, ()))
        .unwrap();
    a.wait_accepted(source, sdk::WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(source).await.unwrap();
    let mut aliases = LocalAliases::default();
    aliases.set_space(space, "local alias".into()).unwrap();
    let plan = Delivery::notice(
        &registration,
        Notice::build(
            &aliases,
            space,
            Event::NewMessage,
            1,
            locator(),
            None,
            OptIns::default(),
        )
        .unwrap(),
        message,
        &notify_auth(),
        now,
    )
    .unwrap();
    let op = plan.operation(Platform::Slack);
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([rtk_policy::Right::new(&op).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (outbox, request) = alice
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space,
            thread: alice.endpoint.space_info(space).await.unwrap().main_thread,
            op,
            args: plan.arguments().unwrap(),
            capability,
            deadline: now.saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([bob.principal]),
        })
        .await
        .unwrap();
    let seq = a.wait_accepted(outbox, sdk::WAIT).await.unwrap();
    sdk::eventually(&bob.endpoint, || async {
        bob.endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|e| e.message.seq == seq)
    })
    .await;
    let runner = EffectRunner::new(bob.endpoint.clone());
    assert!(
        matches!(
            Delivery::restore(&registration, &runner, request).await,
            Err(rtk_bridges::Error(Outcome::PolicyDenied))
        ),
        "a peer cannot supply local aliases"
    );
    let op = plan.operation(Platform::Slack);
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            bob.endpoint.device_key(),
            BTreeSet::from([rtk_policy::Right::new(&op).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (outbox, request) = bob
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space,
            thread: bob.endpoint.space_info(space).await.unwrap().main_thread,
            op,
            args: plan.arguments().unwrap(),
            capability,
            deadline: now.saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([bob.principal]),
        })
        .await
        .unwrap();
    b.wait_accepted(outbox, sdk::WAIT).await.unwrap();
    runner
        .claim(&b, space, request, Generation(1))
        .await
        .unwrap();
    let (server, port, received) = slack_fake(&ca, "/api/chat.postMessage").await;
    let url = url::Url::parse(&format!("https://127.0.0.1:{port}/hook")).unwrap();
    let origin = url.origin().ascii_serialization();
    let seen = Arc::new(tokio::sync::Mutex::new(vec![]));
    let transport = FakeTransport {
        network: sdk::loopback_network(&ca, pki.clock.clone(), &[url.port().unwrap()]),
        origin,
        endpoint: bob.endpoint.clone(),
        seen: seen.clone(),
    };
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let interrupted = plan
        .run(
            &registration,
            &runner,
            &b,
            request,
            &transport,
            &StaleConsent,
            &workers(),
            pki.clock.clone(),
        )
        .await;
    rtk_env::failpoints::remove("executor.pb2");
    assert!(interrupted.is_err());
    assert!(seen.lock().await.is_empty());
    let disclosures = bob.endpoint.disclosures(space, None, 128).await.unwrap();
    let intent = disclosures
        .iter()
        .map(|entry| &entry.intent.statement)
        .find(|intent| intent.object == rtk_proto::DisclosedObject::Message(message))
        .expect("notice journaled before the transport ran");
    assert_eq!(
        intent.path,
        rtk_proto::DisclosurePath::Notify("new-message".into())
    );
    rtk_labels::catalog::path_for(&intent.path).unwrap();
    let original = plan.arguments().unwrap();
    let plan = Delivery::restore(&registration, &runner, request)
        .await
        .unwrap();
    assert_eq!(plan.arguments().unwrap(), original);
    let outcome = plan
        .run(
            &registration,
            &runner,
            &b,
            request,
            &transport,
            &StaleConsent,
            &workers(),
            pki.clock.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(outcome, EffectOutcome::Done { .. }));
    // PB2 stopped before the provider saw the first attempt. Only the retry was sent.
    let calls = seen.lock().await;
    let [sent] = calls.as_slice() else {
        panic!("expected one provider call");
    };
    let sent = *sent;
    drop(calls);
    assert_ne!(sent, intent.attempt_id);
    assert!(
        bob.endpoint
            .effect_receipts(space, intent.attempt_id)
            .await
            .unwrap()
            .is_empty()
    );
    let claims = bob.endpoint.effect_receipts(space, sent).await.unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(
        claims[0].statement.kind(),
        rtk_proto::ReceiptKind::NoticeSent
    );
    let traffic = received.await.unwrap();
    server.await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&traffic).unwrap();
    let notice: serde_json::Value = serde_json::from_str(body["text"].as_str().unwrap()).unwrap();
    assert_eq!(notice["space_alias"], "local alias");
    assert!(!String::from_utf8_lossy(&traffic).contains("peer-supplied"));
    assert!(
        broker
            .evidence_entries(space)
            .await
            .iter()
            .any(|entry| rtk_codec::from_slice::<rtk_proto::EvidenceEvent>(entry.body()).is_ok())
    );
    assert!(
        StaleConsent
            .check(
                &registration,
                message,
                rtk_delivery::OutboundKind::BridgeChat
            )
            .await
            .is_err(),
        "the boundary rejects content with stale consent"
    );
    let deletion = Delivery::burn_delete(&registration, message, pki.now())
        .await
        .unwrap();
    let op = deletion.operation(Platform::Slack);
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            [rtk_policy::Right::new(&op).unwrap()].into(),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (outbox, delete_request) = alice
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space,
            thread: alice.endpoint.space_info(space).await.unwrap().main_thread,
            op,
            args: deletion.arguments().unwrap(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: [bob.principal].into(),
        })
        .await
        .unwrap();
    let seq = a.wait_accepted(outbox, sdk::WAIT).await.unwrap();
    sdk::eventually(&bob.endpoint, || async {
        bob.endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|m| m.message.seq == seq)
    })
    .await;
    runner
        .claim(&b, space, delete_request, Generation(1))
        .await
        .unwrap();
    let (delete_server, port, deleted) = slack_fake(&ca, "/api/chat.delete").await;
    let deletion_transport = FakeTransport {
        network: sdk::loopback_network(&ca, pki.clock.clone(), &[port]),
        origin: format!("https://127.0.0.1:{port}"),
        endpoint: bob.endpoint.clone(),
        seen: Default::default(),
    };
    assert!(matches!(
        deletion
            .run(
                &registration,
                &runner,
                &b,
                delete_request,
                &deletion_transport,
                &StaleConsent,
                &workers(),
                pki.clock.clone()
            )
            .await
            .unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&deleted.await.unwrap()).unwrap()["ts"],
        "post-1"
    );
    delete_server.await.unwrap();
    registration.remove(&j).await.unwrap();
    let replay = plan
        .run(
            &registration,
            &runner,
            &b,
            request,
            &transport,
            &StaleConsent,
            &workers(),
            pki.clock.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        replay,
        EffectOutcome::Done { .. }
            | EffectOutcome::DoneWithoutAnswer { .. }
            | EffectOutcome::Recovered { .. }
    ));
    assert_eq!(seen.lock().await.len(), 1);
    let group = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    sdk::join(pki, &alice, &a, &bob, group).await;
    let signer = Arc::new(rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(8901),
        rtk_crypto::KeyClass::Device,
    ));
    let route = RegistrationId::from_bytes([20; 16]);
    let inbound_registration = Registration::create(
        config(
            20,
            group,
            alice.principal,
            alice.device,
            Mode::Mirror,
            pki.now(),
        ),
        checks(alice.principal, false),
        &milestones(),
        store.clone(),
        &j,
        pki.now(),
    )
    .await
    .unwrap();

    alice
        .endpoint
        .register_ingest_route(rtk_sdk::IngestRoute {
            registration: route,
            space: group,
            thread: alice.endpoint.space_info(group).await.unwrap().main_thread,
            verifier: signer.verifying_key(),
            source: "slack/team".into(),
            host_operated: false,
        })
        .await
        .unwrap();
    let identities = rtk_bridges::identity::Identities::new(store.clone());
    let ingest = rtk_bridges::ingest::Ingest {
        store: store.clone(),
        identities,
        registration: route,
        signer,
    };
    let verifier = rtk_bridges::ingest::Verifier::Slack {
        signing_secret: SecretHandleId::from_bytes([21; 16]),
    };
    let body=br#"{"event_id":"incoming","team_id":"team","event":{"user":"human","channel":"channel","ts":"human-post","text":"hello from platform <@U123>"}}"#;
    let headers = slack_headers(body, pki.now());
    let event = verifier
        .verify(
            "slack/team",
            &headers,
            zeroize::Zeroizing::new(body.to_vec()),
            pki.now(),
            &ProviderMac,
            &pki.pool,
        )
        .await
        .unwrap();
    let parsed = event.message().unwrap();
    assert!(matches!(
        parsed.trust,
        rtk_bridges::ingest::Trust::BridgeAsserted
    ));
    let first = ingest
        .accept(&alice.endpoint, event, "team", pki.now())
        .await
        .unwrap();
    a.wait_accepted(first, sdk::WAIT).await.unwrap();
    let other_channel = br#"{"event_id":"other-channel","team_id":"team","event":{"user":"human","channel":"other-channel","ts":"other-post","text":"must stay out"}}"#;
    let event = verifier
        .verify(
            "slack/team",
            &slack_headers(other_channel, pki.now()),
            zeroize::Zeroizing::new(other_channel.to_vec()),
            pki.now(),
            &ProviderMac,
            &pki.pool,
        )
        .await
        .unwrap();
    assert_eq!(
        ingest
            .accept(&alice.endpoint, event, "team", pki.now())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    assert!(
        alice
            .endpoint
            .ingest_receipt(route, "other-channel".into())
            .await
            .unwrap()
            .is_none()
    );
    let mut link_rng = rtk_crypto::SeededRng::from_u64(99);
    let link_key = rtk_crypto::SigningKey::generate(&mut link_rng, rtk_crypto::KeyClass::Device);
    let linked_account = rtk_bridges::identity::Account {
        platform: Platform::Slack,
        workspace: "team".into(),
        user: "U123".into(),
    };
    let (proposal, code) = ingest
        .identities
        .challenge(
            linked_account,
            Default::default(),
            bob.principal,
            pki.now(),
            &mut link_rng,
        )
        .await
        .unwrap();
    let confirmation = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rtk_proto::rendered_digest(
                &proposal,
                &rtk_bridges::identity::render(&proposal).unwrap(),
            )
            .unwrap(),
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: bob.device,
            confirmed_at: pki.now(),
        },
        &link_key,
    )
    .unwrap();
    ingest
        .identities
        .confirm_link(
            proposal.id,
            code.as_str(),
            Some(&confirmation),
            &rtk_bridges::identity::EnrolledDevice {
                principal: bob.principal,
                device: bob.device,
                key: link_key.verifying_key(),
                valid_until: pki.now().saturating_add(DurationMs::from_hours(1)),
            },
            pki.now(),
        )
        .await
        .unwrap();
    let linked_body = br#"{"event_id":"linked-message","team_id":"team","event":{"user":"U123","channel":"channel","ts":"linked-post","text":"linked sender"}}"#;
    let linked_event = verifier
        .verify(
            "slack/team",
            &slack_headers(linked_body, pki.now()),
            zeroize::Zeroizing::new(linked_body.to_vec()),
            pki.now(),
            &ProviderMac,
            &pki.pool,
        )
        .await
        .unwrap();
    assert!(matches!(
        linked_event.message().unwrap().trust,
        rtk_bridges::ingest::Trust::BridgeAsserted
    ));
    let linked_receipt = ingest
        .accept(&alice.endpoint, linked_event, "team", pki.now())
        .await
        .unwrap();
    a.wait_accepted(linked_receipt, sdk::WAIT).await.unwrap();
    let linked_message = alice.endpoint.sent_ref(linked_receipt).await.unwrap();
    let rtk_proto::Payload::External(external) =
        alice.endpoint.body(linked_message).await.unwrap().payload
    else {
        panic!("linked inbound message is not external data");
    };
    let linked: rtk_bridges::ingest::InboundMessage =
        serde_json::from_slice(&external.content).unwrap();
    assert_eq!(
        linked.trust,
        rtk_bridges::ingest::Trust::Linked {
            principal: bob.principal,
            via: "bridge".into(),
            on_behalf_of: bob.principal,
        }
    );
    // §17.6: what a linked account says wakes nobody until the space's policy names that ceiling,
    // and what an unlinked one says never does.
    let mention = async |event: &str, user: &str| {
        let body = serde_json::to_vec(&serde_json::json!({
            "event_id": event, "team_id": "team",
            "event": {"user": user, "channel": "channel", "ts": event, "text": "look <@U123>"},
        }))
        .unwrap();
        let event = verifier
            .verify(
                "slack/team",
                &slack_headers(&body, pki.now()),
                zeroize::Zeroizing::new(body.clone()),
                pki.now(),
                &ProviderMac,
                &pki.pool,
            )
            .await
            .unwrap();
        let id = ingest
            .accept(&alice.endpoint, event, "team", pki.now())
            .await
            .unwrap();
        a.wait_accepted(id, sdk::WAIT).await.unwrap();
        alice.endpoint.wake_granted(id).await.unwrap()
    };
    assert_eq!(mention("guest-ceiling", "U123").await, WakeLevel::None);
    let before = alice.endpoint.space_info(group).await.unwrap();
    let ceiling = |right: &str| rtk_sdk::space_management::PolicyChange {
        linked_ceiling: Some([rtk_policy::Right::new(right).unwrap()].into()),
        ..Default::default()
    };
    let refused = alice
        .endpoint
        .change_space_policy(group, before.policy_generation, ceiling("space:admin"))
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    let (changed, _) = alice
        .endpoint
        .change_space_policy(group, before.policy_generation, ceiling("wake:normal"))
        .await
        .unwrap();
    let changed = a.wait_accepted(changed, sdk::WAIT).await.unwrap();
    sdk::eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(group).await.unwrap().cursor >= changed
    })
    .await;
    let described = alice.endpoint.space_info(group).await.unwrap().label_text;
    assert!(described.contains("linked platform account"), "{described}");
    assert_eq!(mention("named-ceiling", "U123").await, WakeLevel::Normal);
    assert_eq!(mention("unlinked", "U999").await, WakeLevel::None);
    let presence = bob
        .endpoint
        .send_text(
            group,
            bob.endpoint.space_info(group).await.unwrap().main_thread,
            "present in this thread".into(),
        )
        .await
        .unwrap();
    let presence_seq = b.wait_accepted(presence, sdk::WAIT).await.unwrap();
    sdk::eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|m| m.message.space == group && m.message.seq == presence_seq)
    })
    .await;

    let event = verifier
        .verify(
            "slack/team",
            &headers,
            zeroize::Zeroizing::new(body.to_vec()),
            pki.now(),
            &ProviderMac,
            &pki.pool,
        )
        .await
        .unwrap();
    assert_eq!(
        ingest
            .accept(&alice.endpoint, event, "team", pki.now())
            .await
            .unwrap(),
        first
    );
    let blobs = sdk::blobs::Blobs::start(pki).await;
    let reply = br#"{"event_id":"linked-reply","team_id":"team","event":{"user":"U123","channel":"channel","thread_ts":"parent-post","ts":"reply-post","text":"reply stays in its channel"}}"#;
    let reply = verifier
        .verify(
            "slack/team",
            &slack_headers(reply, pki.now()),
            zeroize::Zeroizing::new(reply.to_vec()),
            pki.now(),
            &ProviderMac,
            &pki.pool,
        )
        .await
        .unwrap();
    let reply_id = ingest
        .accept_with_attachments(
            &alice.endpoint,
            reply,
            "team",
            pki.now(),
            group,
            &PlainSource,
            &blobs,
        )
        .await
        .unwrap();
    a.wait_accepted(reply_id, sdk::WAIT).await.unwrap();
    let reply_ref = alice.endpoint.sent_ref(reply_id).await.unwrap();
    let rtk_proto::Payload::External(reply) = alice.endpoint.body(reply_ref).await.unwrap().payload
    else {
        panic!("reply is not external data")
    };
    let reply: rtk_bridges::ingest::InboundMessage =
        serde_json::from_slice(&reply.content).unwrap();
    assert_eq!(reply.channel, "channel");
    assert_eq!(reply.thread, "parent-post");
    assert_eq!(
        reply.trust,
        rtk_bridges::ingest::Trust::Linked {
            principal: bob.principal,
            via: "bridge".into(),
            on_behalf_of: bob.principal
        }
    );
    let ca = rtk_testkit::TestCa::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = Arc::new(ca.issue_localhost().server_config());
    let source = FileSource {
        network: sdk::loopback_network(&ca, pki.clock.clone(), &[port]),
        calls: std::sync::atomic::AtomicUsize::new(0),
    };
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        use tokio::io::{AsyncReadExt,AsyncWriteExt};
        let (tcp,_)=listener.accept().await.unwrap();
        let mut socket=tokio_rustls::TlsAcceptor::from(tls).accept(tcp).await.unwrap();
        let mut headers=vec![];
        while !headers.ends_with(b"\r\n\r\n") {headers.push(socket.read_u8().await.unwrap());assert!(headers.len()<8192);}
        assert!(headers.starts_with(b"GET /file "));
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nattachment plaintext").await.unwrap();
    });
    let bytes=serde_json::to_vec(&serde_json::json!({"event_id":"incoming-file","team_id":"team","event":{"user":"human","channel":"channel","ts":"file-post","text":"quoted <@U123> <@U999> <!channel>","files":[{"file_access":"check_file_info"},{"name":"plan.txt","mimetype":"text/plain","url_private_download":format!("https://127.0.0.1:{port}/file")},{"name":"oversized.bin","url_private_download":"https://files.example.test/oversized"}]}})).unwrap();
    let mut receipt = None;
    for _ in 0..2 {
        let event = verifier
            .verify(
                "slack/team",
                &slack_headers(&bytes, pki.now()),
                zeroize::Zeroizing::new(bytes.clone()),
                pki.now(),
                &ProviderMac,
                &pki.pool,
            )
            .await
            .unwrap();
        let id = ingest
            .accept_with_attachments(
                &alice.endpoint,
                event,
                "team",
                pki.now(),
                group,
                &source,
                &blobs,
            )
            .await
            .unwrap();
        if let Some(previous) = receipt {
            assert_eq!(id, previous);
        }
        receipt = Some(id);
    }
    let id = receipt.unwrap();
    a.wait_accepted(id, sdk::WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    sdk::eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    assert_eq!(
        bob.endpoint
            .read_attachment(message, 0, 1024, &blobs)
            .await
            .unwrap()
            .as_slice(),
        b"attachment plaintext"
    );
    let rtk_proto::Payload::External(external) = bob.endpoint.body(message).await.unwrap().payload
    else {
        panic!("external");
    };
    let content: rtk_bridges::ingest::InboundMessage =
        serde_json::from_slice(&external.content).unwrap();
    assert_eq!(content.trust, rtk_bridges::ingest::Trust::BridgeAsserted);
    assert_eq!(content.mentions.len(), 1);
    assert_eq!(
        content.mentions[0].target,
        rtk_proto::MentionTarget::Principal(bob.principal)
    );
    let sealed = bob.endpoint.body(message).await.unwrap();
    assert_eq!(sealed.mentions.len(), 1);
    assert_eq!(
        sealed.mentions[0].target,
        rtk_proto::MentionTarget::Principal(bob.principal)
    );
    assert_eq!(
        &external.content[sealed.mentions[0].start as usize..sealed.mentions[0].end as usize],
        b"<@U123>"
    );
    assert_eq!(content.attachment_refusals.len(), 2);
    assert_eq!(content.attachment_refusals[0].index, 0);
    assert_eq!(
        content.attachment_refusals[0].reason,
        Outcome::CapabilityAbsent
    );
    assert!(!blobs.has_plaintext(b"attachment plaintext"));
    assert_eq!(source.calls.load(Ordering::SeqCst), 2);
    tasks.join_next().await.unwrap().unwrap();
    let failed_attachment = serde_json::to_vec(&serde_json::json!({
        "event_id":"attachment-failure",
        "team_id":"team",
        "event":{
            "user":"human",
            "channel":"channel",
            "ts":"failed-post",
            "text":"text survives attachment failures",
            "files":[
                {"name":"malformed","mimetype":"text/plain","url":"https://[bad"},
                {"name":"gone","mimetype":"text/plain","url":"https://files.example.test/gone"}
            ]
        }
    }))
    .unwrap();
    let event = verifier
        .verify(
            "slack/team",
            &slack_headers(&failed_attachment, pki.now()),
            zeroize::Zeroizing::new(failed_attachment),
            pki.now(),
            &ProviderMac,
            &pki.pool,
        )
        .await
        .unwrap();
    let failed_id = ingest
        .accept_with_attachments(
            &alice.endpoint,
            event,
            "team",
            pki.now(),
            group,
            &RefusalSource,
            &blobs,
        )
        .await
        .unwrap();
    a.wait_accepted(failed_id, sdk::WAIT).await.unwrap();
    let failed_message = alice.endpoint.sent_ref(failed_id).await.unwrap();
    let rtk_proto::Payload::External(external) =
        alice.endpoint.body(failed_message).await.unwrap().payload
    else {
        panic!("attachment failure message is not external data");
    };
    let failed: rtk_bridges::ingest::InboundMessage =
        serde_json::from_slice(&external.content).unwrap();
    assert_eq!(failed.text, "text survives attachment failures");
    assert_eq!(failed.attachment_refusals.len(), 2);
    assert_eq!(failed.attachment_refusals[0].index, 0);
    assert_eq!(failed.attachment_refusals[0].reason, Outcome::PolicyDenied);
    assert_eq!(failed.attachment_refusals[1].index, 1);
    assert_eq!(failed.attachment_refusals[1].reason, Outcome::NotFound);
    let blob_failure = br#"{"event_id":"attachment-blob-failure","team_id":"team","event":{"user":"human","channel":"channel","ts":"blob-failure-post","text":"text survives blob failures","files":[{"name":"plan.txt","mimetype":"text/plain","url":"https://files.example.test/plan"}]}}"#;
    let event = verifier
        .verify(
            "slack/team",
            &slack_headers(blob_failure, pki.now()),
            zeroize::Zeroizing::new(blob_failure.to_vec()),
            pki.now(),
            &ProviderMac,
            &pki.pool,
        )
        .await
        .unwrap();
    let blob_failure_id = ingest
        .accept_with_attachments(
            &alice.endpoint,
            event,
            "team",
            pki.now(),
            group,
            &PlainSource,
            &FailingBlobs,
        )
        .await
        .unwrap();
    a.wait_accepted(blob_failure_id, sdk::WAIT).await.unwrap();
    let blob_failure_message = alice.endpoint.sent_ref(blob_failure_id).await.unwrap();
    let rtk_proto::Payload::External(external) = alice
        .endpoint
        .body(blob_failure_message)
        .await
        .unwrap()
        .payload
    else {
        panic!("blob failure message is not external data");
    };
    let blob_failure: rtk_bridges::ingest::InboundMessage =
        serde_json::from_slice(&external.content).unwrap();
    assert_eq!(blob_failure.text, "text survives blob failures");
    assert_eq!(blob_failure.attachment_refusals.len(), 1);
    assert_eq!(
        blob_failure.attachment_refusals[0].reason,
        Outcome::TargetUnavailable
    );
    let transient_attachment = br#"{"event_id":"attachment-transient-failure","team_id":"team","event":{"user":"human","channel":"channel","ts":"transient-failure-post","text":"text survives unavailable attachment hosts","files":[{"name":"unreachable","mimetype":"text/plain","url":"https://files.example.test/unreachable"},{"name":"slow","mimetype":"text/plain","url":"https://files.example.test/slow"}]}}"#;
    let event = verifier
        .verify(
            "slack/team",
            &slack_headers(transient_attachment, pki.now()),
            zeroize::Zeroizing::new(transient_attachment.to_vec()),
            pki.now(),
            &ProviderMac,
            &pki.pool,
        )
        .await
        .unwrap();
    let transient_id = ingest
        .accept_with_attachments(
            &alice.endpoint,
            event,
            "team",
            pki.now(),
            group,
            &TransientSource,
            &blobs,
        )
        .await
        .unwrap();
    a.wait_accepted(transient_id, sdk::WAIT).await.unwrap();
    let transient_message = alice.endpoint.sent_ref(transient_id).await.unwrap();
    let rtk_proto::Payload::External(external) = alice
        .endpoint
        .body(transient_message)
        .await
        .unwrap()
        .payload
    else {
        panic!("transient attachment failure message is not external data");
    };
    let transient: rtk_bridges::ingest::InboundMessage =
        serde_json::from_slice(&external.content).unwrap();
    assert_eq!(transient.text, "text survives unavailable attachment hosts");
    assert_eq!(transient.attachment_refusals.len(), 2);
    assert_eq!(
        transient.attachment_refusals[0].reason,
        Outcome::TargetUnavailable
    );
    assert_eq!(
        transient.attachment_refusals[1].reason,
        Outcome::OutcomeUnknown { reason: None }
    );
    let own=br#"{"event_id":"echo","team_id":"team","event":{"user":"human","channel":"channel","ts":"post-1","text":"own notice echo"}}"#;
    let event = verifier
        .verify(
            "slack/team",
            &slack_headers(own, pki.now()),
            zeroize::Zeroizing::new(own.to_vec()),
            pki.now(),
            &ProviderMac,
            &pki.pool,
        )
        .await
        .unwrap();
    assert_eq!(
        ingest
            .accept(&alice.endpoint, event, "team", pki.now())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let command = b"team_id=team&user_id=human&channel_id=channel&command=%2Fburn&text=message-42";
    let event = verifier
        .verify(
            "slack/team",
            &slack_headers(command, pki.now()),
            zeroize::Zeroizing::new(command.to_vec()),
            pki.now(),
            &ProviderMac,
            &pki.pool,
        )
        .await
        .unwrap();
    let parsed = event.message().unwrap();
    assert_eq!(parsed.operation.unwrap().name, "burn");
    let account = rtk_bridges::identity::Account {
        platform: Platform::Slack,
        workspace: "team".into(),
        user: "human".into(),
    };
    assert!(matches!(
        rtk_bridges::identity::start_offer(None, false),
        rtk_bridges::identity::StartOffer::BridgedOnly
    ));
    assert_eq!(
        rtk_bridges::identity::start_bridged(
            &alice.endpoint,
            &account,
            None,
            bob.principal,
            pki.template(rtk_policy::SpaceTemplate::Team)
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
    let bridge = enrollment::enroll_bridge(pki, 7803).await;
    sdk::introduce(&bridge, &bob).await;
    let bridge_client = BrokerClient::start(bridge.endpoint.clone(), broker.connector());
    bridge_client.connected(sdk::WAIT).await.unwrap();
    let (bridged, invitation) = rtk_bridges::identity::start_bridged(
        &bridge.endpoint,
        &account,
        None,
        bob.principal,
        pki.template(rtk_policy::SpaceTemplate::Team),
    )
    .await
    .unwrap();
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(o) => *o,
        rtk_sdk::JoinDecision::Held { .. } => sdk::accept_from_airlock(&bob, bridged).await,
        rtk_sdk::JoinDecision::Declined => panic!("fixture permits via-bridge contact"),
    };
    let admission = bridge.endpoint.admit(offer).await.unwrap();
    bridge_client
        .wait_accepted(admission.commit, sdk::WAIT)
        .await
        .unwrap();
    let welcome = bridge.endpoint.welcome(admission).await.unwrap();
    bob.endpoint.accept_welcome(welcome).await.unwrap();
    let info = bridge.endpoint.space_info(bridged).await.unwrap();
    assert!(matches!(info.kind, rtk_sdk::SpaceKind::BridgedPair { .. }));
    assert_eq!(info.label, ConfidentialityLabel::Sealed);
    assert!(
        info.label_text
            .contains("bridge operator and Slack read everything here")
    );
    assert!(!info.label_text.contains("direct"));
    assert_eq!(
        bridge
            .endpoint
            .invite(bridged, PrincipalId::from_bytes([99; 16]))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    for removed in [false, true] {
        if removed {
            inbound_registration.remove(&j).await.unwrap();
        }
        let now = if removed {
            pki.now()
        } else {
            inbound_registration.config().expires
        };
        for with_files in [false, true] {
            let event = verifier
                .verify(
                    "slack/team",
                    &slack_headers(body, pki.now()),
                    zeroize::Zeroizing::new(body.to_vec()),
                    pki.now(),
                    &ProviderMac,
                    &pki.pool,
                )
                .await
                .unwrap();
            let result = if with_files {
                ingest
                    .accept_with_attachments(
                        &alice.endpoint,
                        event,
                        "team",
                        now,
                        group,
                        &source,
                        &blobs,
                    )
                    .await
            } else {
                ingest.accept(&alice.endpoint, event, "team", now).await
            };
            assert_eq!(result.unwrap_err().outcome(), Outcome::PolicyDenied);
        }
    }
    Box::pin(authority_removals(pki, &alice, &a, &ingest, &blobs)).await;
    Box::pin(slow_ingest_removal(pki, &alice, &a, &ingest, &blobs)).await;
    #[cfg(feature = "teams")]
    Box::pin(teams_files(pki, &alice, &a, &bob, &ingest, &blobs)).await;
    bridge_client.close().await;
    a.close().await;
    b.close().await;
}

async fn authority_removals(
    pki: &sdk::Pki,
    member: &sdk::Member,
    client: &BrokerClient,
    parent: &rtk_bridges::ingest::Ingest,
    blobs: &sdk::blobs::Blobs,
) {
    let space = Registration::open(parent.store.clone(), parent.registration)
        .await
        .unwrap()
        .config()
        .space;
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::new(dir.path(), space).await;
    let revoke = |target| rtk_proto::AuthorityEvent::Revocation {
        id: rtk_proto::RevocationId([90; 16]),
        target,
        compromised_since: None,
        at: pki.now(),
    };
    for (index, event) in [
        revoke(rtk_proto::RevocationTarget::Principal(member.principal)),
        revoke(rtk_proto::RevocationTarget::Device {
            principal: member.principal,
            device: member.device,
        }),
        rtk_proto::AuthorityEvent::DeviceRemoval {
            principal: member.principal,
            device: member.device,
        },
    ]
    .into_iter()
    .enumerate()
    {
        let registration = Registration::create(
            config(
                90 + index as u8,
                space,
                member.principal,
                member.device,
                Mode::Mirror,
                pki.now(),
            ),
            checks(member.principal, false),
            &milestones(),
            parent.store.clone(),
            &journal,
            pki.now(),
        )
        .await
        .unwrap();
        member
            .endpoint
            .register_ingest_route(rtk_sdk::IngestRoute {
                registration: registration.config().id,
                space,
                thread: member.endpoint.space_info(space).await.unwrap().main_thread,
                verifier: parent.signer.verifying_key(),
                source: "slack/team".into(),
                host_operated: false,
            })
            .await
            .unwrap();
        let ingest = rtk_bridges::ingest::Ingest {
            store: parent.store.clone(),
            identities: rtk_bridges::identity::Identities::new(parent.store.clone()),
            registration: registration.config().id,
            signer: parent.signer.clone(),
        };
        registration
            .apply_authority(&revoke(rtk_proto::RevocationTarget::Principal(
                PrincipalId::from_bytes([99; 16]),
            )))
            .await
            .unwrap();
        registration
            .apply_authority(&rtk_proto::AuthorityEvent::DeviceRemoval {
                principal: member.principal,
                device: DeviceId::from_bytes([99; 16]),
            })
            .await
            .unwrap();
        let body = br#"{"event_id":"authority-probe","team_id":"team","event":{"user":"human","channel":"channel","ts":"authority-post","text":"active before revocation"}}"#;
        let verifier = rtk_bridges::ingest::Verifier::Slack {
            signing_secret: SecretHandleId::from_bytes([21; 16]),
        };
        let verified = verifier
            .verify(
                "slack/team",
                &slack_headers(body, pki.now()),
                zeroize::Zeroizing::new(body.to_vec()),
                pki.now(),
                &ProviderMac,
                &pki.pool,
            )
            .await
            .unwrap();
        let id = ingest
            .accept(&member.endpoint, verified, "team", pki.now())
            .await
            .unwrap();
        client.wait_accepted(id, sdk::WAIT).await.unwrap();
        registration.apply_authority(&event).await.unwrap();
        for attachments in [false, true] {
            let verified = verifier
                .verify(
                    "slack/team",
                    &slack_headers(body, pki.now()),
                    zeroize::Zeroizing::new(body.to_vec()),
                    pki.now(),
                    &ProviderMac,
                    &pki.pool,
                )
                .await
                .unwrap();
            let result = if attachments {
                ingest
                    .accept_with_attachments(
                        &member.endpoint,
                        verified,
                        "team",
                        pki.now(),
                        space,
                        &PlainSource,
                        blobs,
                    )
                    .await
            } else {
                ingest
                    .accept(&member.endpoint, verified, "team", pki.now())
                    .await
            };
            assert_eq!(result.unwrap_err().outcome(), Outcome::PolicyDenied);
        }
    }
}

async fn slow_ingest_removal(
    pki: &sdk::Pki,
    member: &sdk::Member,
    client: &BrokerClient,
    parent: &rtk_bridges::ingest::Ingest,
    blobs: &sdk::blobs::Blobs,
) {
    let space = Registration::open(parent.store.clone(), parent.registration)
        .await
        .unwrap()
        .config()
        .space;
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::new(dir.path(), space).await;
    let trace = Arc::new(rtk_env::MemorySink::new());
    assert!(member.endpoint.trace_decisions(trace.clone()));
    for removed in [false, true] {
        let registration = Registration::create(
            config(
                if removed { 96 } else { 95 },
                space,
                member.principal,
                member.device,
                Mode::Mirror,
                pki.now(),
            ),
            checks(member.principal, false),
            &milestones(),
            parent.store.clone(),
            &journal,
            pki.now(),
        )
        .await
        .unwrap();
        member
            .endpoint
            .register_ingest_route(rtk_sdk::IngestRoute {
                registration: registration.config().id,
                space,
                thread: member.endpoint.space_info(space).await.unwrap().main_thread,
                verifier: parent.signer.verifying_key(),
                source: "slack/team".into(),
                host_operated: false,
            })
            .await
            .unwrap();
        let ingest = rtk_bridges::ingest::Ingest {
            store: parent.store.clone(),
            identities: rtk_bridges::identity::Identities::new(parent.store.clone()),
            registration: registration.config().id,
            signer: parent.signer.clone(),
        };
        let (release, released) = tokio::sync::watch::channel(false);
        let source = DelayedFiles {
            started: tokio::sync::Notify::new(),
            released,
            calls: Default::default(),
        };
        let body = serde_json::to_vec(&serde_json::json!({"event_id":if removed {"removed-fetch"} else {"duplicate-fetch"},"team_id":"team","event":{"user":"human","channel":"channel","ts":"slow-file-post","text":"slow file","files":[{"name":"plan.txt","url":"https://files.example.test/plan"}]}})).unwrap();
        let verifier = rtk_bridges::ingest::Verifier::Slack {
            signing_secret: SecretHandleId::from_bytes([21; 16]),
        };
        let first = verifier
            .verify(
                "slack/team",
                &slack_headers(&body, pki.now()),
                zeroize::Zeroizing::new(body.clone()),
                pki.now(),
                &ProviderMac,
                &pki.pool,
            )
            .await
            .unwrap();
        let retry = verifier
            .verify(
                "slack/team",
                &slack_headers(&body, pki.now()),
                zeroize::Zeroizing::new(body),
                pki.now(),
                &ProviderMac,
                &pki.pool,
            )
            .await
            .unwrap();
        let control = async {
            source.started.notified().await;
            if removed {
                let result = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    registration.remove(&journal),
                )
                .await;
                release.send_replace(true);
                result
                    .expect("removal must not wait for a file download")
                    .unwrap();
            } else {
                tokio::task::yield_now().await;
                release.send_replace(true);
            }
        };
        let (first, retry, ()) = tokio::join!(
            ingest.accept_with_attachments(
                &member.endpoint,
                first,
                "team",
                pki.now(),
                space,
                &source,
                blobs
            ),
            ingest.accept_with_attachments(
                &member.endpoint,
                retry,
                "team",
                pki.now(),
                space,
                &source,
                blobs
            ),
            control
        );
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
        let records = trace.take();
        let addressed: Vec<_> = records
            .iter()
            .filter(|row| row.machine == rtk_bridges::trace::GATE)
            .collect();
        // Removal stops a serialized retry before it can consider addressing.
        assert_eq!(addressed.len(), if removed { 1 } else { 2 });
        for row in addressed {
            assert_eq!(
                row.decision,
                rtk_bridges::trace::replay(row, Default::default()).unwrap()
            );
        }
        let decisions: Vec<bool> = records
            .into_iter()
            .filter(|row| row.machine == "runtime.bridge.live")
            .map(|row| rtk_codec::from_slice(&row.decision).unwrap())
            .collect();
        if removed {
            // The fetch started live. Both the handoff and the serialized retry saw removal.
            assert_eq!(decisions, [true, false, false]);
            assert_eq!(first.unwrap_err().outcome(), Outcome::PolicyDenied);
            assert_eq!(retry.unwrap_err().outcome(), Outcome::PolicyDenied);
            assert!(
                member
                    .endpoint
                    .ingest_receipt(ingest.registration, "removed-fetch".into())
                    .await
                    .unwrap()
                    .is_none()
            );
        } else {
            let id = first.unwrap();
            assert_eq!(retry.unwrap(), id);
            client.wait_accepted(id, sdk::WAIT).await.unwrap();
        }
    }
}

#[cfg(feature = "teams")]
async fn teams_files(
    pki: &sdk::Pki,
    member: &sdk::Member,
    client: &BrokerClient,
    receiver: &sdk::Member,
    parent: &rtk_bridges::ingest::Ingest,
    blobs: &sdk::blobs::Blobs,
) {
    use rsa::{
        signature::{SignatureEncoding, Signer},
        traits::PublicKeyParts,
    };
    let space = Registration::open(parent.store.clone(), parent.registration)
        .await
        .unwrap()
        .config()
        .space;
    let dir = tempfile::tempdir().unwrap();
    let journal = Journal::new(dir.path(), space).await;
    let mut cfg = config(
        52,
        space,
        member.principal,
        member.device,
        Mode::Mirror,
        pki.now(),
    );
    cfg.platform = Platform::Teams;
    let mut guards = checks(member.principal, false);
    guards.approved_text = Some(cfg.approval_text());
    let registration = Registration::create(
        cfg,
        guards,
        &milestones(),
        parent.store.clone(),
        &journal,
        pki.now(),
    )
    .await
    .unwrap();
    member
        .endpoint
        .register_ingest_route(rtk_sdk::IngestRoute {
            registration: registration.config().id,
            space,
            thread: member.endpoint.space_info(space).await.unwrap().main_thread,
            verifier: parent.signer.verifying_key(),
            source: "teams/team".into(),
            host_operated: false,
        })
        .await
        .unwrap();
    let ingest = rtk_bridges::ingest::Ingest {
        store: parent.store.clone(),
        identities: rtk_bridges::identity::Identities::new(parent.store.clone()),
        registration: registration.config().id,
        signer: parent.signer.clone(),
    };
    let key = rsa::PrivateKey::new(&mut rtk_crypto::SeededRng::from_u64(52), 2048).unwrap();
    let b64 = |bytes: &[u8]| data_encoding::BASE64URL_NOPAD.encode(bytes);
    let keys = serde_json::to_vec(&serde_json::json!({"keys":[{"kty":"RSA","kid":"provider","endorsements":["msteams","skype"],"n":b64(&key.n_bytes()),"e":b64(&key.e_bytes())}]})).unwrap();
    let verifier = rtk_bridges::ingest::Verifier::Teams(
        rtk_bridges::ingest::TeamsKeys::from_published_keys(
            "https://api.botframework.com".into(),
            "bot-id".into(),
            &keys,
        )
        .unwrap(),
    );
    let sec = pki.now().as_millis() / 1000;
    let claims = serde_json::to_vec(&serde_json::json!({"iss":"https://api.botframework.com","aud":"bot-id","serviceurl":"https://teams.example.test/region/","nbf":sec,"exp":sec+3600})).unwrap();
    let jwt = format!(
        "{}.{}",
        b64(br#"{"alg":"RS256","kid":"provider"}"#),
        b64(&claims)
    );
    let signer = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(key);
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "authorization",
        format!(
            "Bearer {jwt}.{}",
            b64(&signer.sign(jwt.as_bytes()).to_bytes())
        )
        .parse()
        .unwrap(),
    );
    for rejected in [false, true] {
        let body = serde_json::to_vec(&serde_json::json!({"id":if rejected {"teams-sharepoint"} else {"teams-file"},"type":"message","channelId":"msteams","serviceUrl":"https://teams.example.test/region/","channelData":{"tenant":{"id":"team"}},"from":{"id":"human"},"conversation":{"id":"channel;messageid=parent"},"text":"Teams human text","attachments":[{"name":"plan.txt","contentType":"application/vnd.microsoft.teams.file.download.info","contentUrl":if rejected {"https://sharepoint.example.test/sites/team/plan.txt"} else {"https://files.example.test/plan.txt"}}]})).unwrap();
        let event = verifier
            .verify(
                "teams/team",
                &headers,
                zeroize::Zeroizing::new(body),
                pki.now(),
                &ProviderMac,
                &pki.pool,
            )
            .await
            .unwrap();
        let id = ingest
            .accept_with_attachments(
                &member.endpoint,
                event,
                "team",
                pki.now(),
                space,
                &TeamsFiles,
                blobs,
            )
            .await
            .unwrap();
        client.wait_accepted(id, sdk::WAIT).await.unwrap();
        let message = member.endpoint.sent_ref(id).await.unwrap();
        sdk::eventually(&receiver.endpoint, || async {
            receiver
                .endpoint
                .inbox_entry(message)
                .await
                .unwrap()
                .is_some()
        })
        .await;
        let body = receiver.endpoint.body(message).await.unwrap();
        let rtk_proto::Payload::External(external) = body.payload else {
            panic!("Teams file is not external data")
        };
        let parsed: rtk_bridges::ingest::InboundMessage =
            serde_json::from_slice(&external.content).unwrap();
        assert_eq!(parsed.text, "Teams human text");
        assert_eq!(parsed.channel, "channel");
        assert_eq!(parsed.thread, "channel;messageid=parent");
        if rejected {
            assert!(body.attachments.is_empty());
            assert_eq!(parsed.attachment_refusals.len(), 1);
            assert_eq!(
                parsed.attachment_refusals[0].reason,
                Outcome::SecretUseDenied {
                    reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter)
                }
            );
        } else {
            assert!(parsed.attachment_refusals.is_empty());
            assert_eq!(
                receiver
                    .endpoint
                    .read_attachment(message, 0, 1024, blobs)
                    .await
                    .unwrap()
                    .as_slice(),
                b"attachment"
            );
        }
    }
}

struct DelayedFiles {
    started: tokio::sync::Notify,
    released: tokio::sync::watch::Receiver<bool>,
    calls: std::sync::atomic::AtomicUsize,
}
impl rtk_bridges::ingest::AttachmentSource for DelayedFiles {
    async fn fetch(
        &self,
        _: &rtk_bridges::ingest::IncomingFile,
    ) -> rtk_bridges::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        self.released
            .clone()
            .wait_for(|ready| *ready)
            .await
            .map_err(|_| rtk_bridges::Error(Outcome::TargetUnavailable))?;
        Ok(zeroize::Zeroizing::new(b"attachment".to_vec()))
    }
}
#[cfg(feature = "teams")]
struct TeamsFiles;
#[cfg(feature = "teams")]
impl rtk_bridges::ingest::AttachmentSource for TeamsFiles {
    async fn fetch(
        &self,
        file: &rtk_bridges::ingest::IncomingFile,
    ) -> rtk_bridges::Result<zeroize::Zeroizing<Vec<u8>>> {
        if file.url.starts_with("https://sharepoint.example.test/") {
            Err(Outcome::SecretUseDenied {
                reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
            }
            .into())
        } else {
            Ok(zeroize::Zeroizing::new(b"attachment".to_vec()))
        }
    }
}
#[tokio::test]
async fn registration_creation_rejects_each_policy_and_evidence_guard() {
    let pki = sdk::system_pki();
    let dir = tempfile::tempdir().unwrap();
    let space = SpaceId::from_bytes([31; 16]);
    let principal = PrincipalId::from_bytes([32; 16]);
    let device = DeviceId::from_bytes([33; 16]);
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("bridge.db")).unwrap(),
        pki.pool.clone(),
    );
    let journal = Journal::new(dir.path(), space).await;
    let now = pki.now();
    let assert_refused = |result: Result<Registration, rtk_bridges::Error>, expected| {
        assert_eq!(result.err().unwrap().outcome(), expected);
    };

    let mut caller = checks(principal, false);
    caller.caller = PrincipalId::from_bytes([34; 16]);
    assert_refused(
        Registration::create(
            config(31, space, principal, device, Mode::Mirror, now),
            caller,
            &milestones(),
            store.clone(),
            &journal,
            now,
        )
        .await,
        Outcome::PolicyDenied,
    );

    let mut authority = checks(principal, false);
    authority.authority = Err(Outcome::PolicyInputStale);
    assert_refused(
        Registration::create(
            config(32, space, principal, device, Mode::Mirror, now),
            authority,
            &milestones(),
            store.clone(),
            &journal,
            now,
        )
        .await,
        Outcome::PolicyInputStale,
    );

    let mut policy = checks(principal, false);
    policy.space_policy = Err(Outcome::PolicyDenied);
    assert_refused(
        Registration::create(
            config(33, space, principal, device, Mode::Mirror, now),
            policy,
            &milestones(),
            store.clone(),
            &journal,
            now,
        )
        .await,
        Outcome::PolicyDenied,
    );

    let mut approval = checks(principal, false);
    approval.approval = Err(Outcome::CeremonyRequired);
    assert_refused(
        Registration::create(
            config(34, space, principal, device, Mode::Mirror, now),
            approval,
            &milestones(),
            store.clone(),
            &journal,
            now,
        )
        .await,
        Outcome::CeremonyRequired,
    );

    let mut wrong_text = checks(principal, false);
    wrong_text.approved_text = Some("wrong approval".into());
    assert_refused(
        Registration::create(
            config(35, space, principal, device, Mode::Mirror, now),
            wrong_text,
            &milestones(),
            store.clone(),
            &journal,
            now,
        )
        .await,
        Outcome::CeremonyRequired,
    );

    let mut expired = config(36, space, principal, device, Mode::Mirror, now);
    expired.expires = now;
    assert_refused(
        Registration::create(
            expired,
            checks(principal, false),
            &milestones(),
            store.clone(),
            &journal,
            now,
        )
        .await,
        Outcome::PolicyInputStale,
    );

    assert_refused(
        Registration::create(
            config(37, space, principal, device, Mode::Mirror, now),
            checks(principal, false),
            &Milestones::default(),
            store.clone(),
            &journal,
            now,
        )
        .await,
        Outcome::CapabilityAbsent,
    );
    for (index, expected) in [
        Outcome::PolicyDenied,
        Outcome::PolicyDenied,
        Outcome::PolicyInputStale,
        Outcome::PolicyInputStale,
        Outcome::CapabilityAbsent,
    ]
    .into_iter()
    .enumerate()
    {
        let mut cfg = config(
            60 + index as u8,
            space,
            principal,
            device,
            notify_mode(),
            now,
        );
        let id = cfg.id;
        let mut guards = checks(principal, false);
        let mut evidence = milestones();
        match index {
            0 => guards.caller = PrincipalId::from_bytes([99; 16]),
            1 => guards.space_policy = Err(Outcome::PolicyDenied),
            2 => guards.authority = Err(Outcome::PolicyInputStale),
            3 => cfg.expires = now,
            _ => evidence = Milestones::default(),
        }
        assert_refused(
            Registration::create(cfg, guards, &evidence, store.clone(), &journal, now).await,
            expected,
        );
        assert_eq!(
            Registration::open(store.clone(), id)
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::NotFound
        );
    }
    assert_eq!(
        journal
            .store
            .head(rtk_proto::Scope::Space(space))
            .await
            .unwrap()
            .position,
        0,
        "refused registrations publish no declaration"
    );
}

#[tokio::test]
async fn platform_bounds_and_mms_urls_preserve_filtered_content() {
    let pki = sdk::system_pki();
    let dir = tempfile::tempdir().unwrap();
    let space = SpaceId::from_bytes([71; 16]);
    let principal = PrincipalId::from_bytes([72; 16]);
    let device = DeviceId::from_bytes([73; 16]);
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("bridge.db")).unwrap(),
        pki.pool.clone(),
    );
    let journal = Journal::new(dir.path(), space).await;
    let now = pki.now();
    let message = MessageRef {
        space,
        seq: Seq(1),
        header_digest: HeaderDigest::from_bytes([0; 32]),
    };
    for (index, platform) in [
        Platform::Discord,
        Platform::Telegram,
        Platform::Sms,
        Platform::Email,
        Platform::Email,
    ]
    .into_iter()
    .enumerate()
    {
        if !platform.compiled() {
            continue;
        }
        let mut cfg = config(
            71 + index as u8,
            space,
            principal,
            device,
            Mode::Mirror,
            now,
        );
        if platform == Platform::Email {
            cfg.target = "recipient@example.test".into();
            if index == 4 {
                if !cfg!(feature = "openpgp") {
                    continue;
                }
                cfg.mode = Mode::RelaySealed;
            }
        }
        cfg.platform = platform;
        let mut guards = checks(principal, false);
        guards.approved_text = Some(cfg.approval_text());
        let registration =
            Registration::create(cfg, guards, &milestones(), store.clone(), &journal, now)
                .await
                .unwrap();
        let mut consent = rtk_policy::ProjectionStore::default();
        consent
            .accept(rtk_policy::ConsentProjection {
                principal,
                space,
                cg: 1,
                value: rtk_proto::DerivativeValue::Allow,
                bridge_attachments: [registration.config().id].into(),
                published_at: now,
                bridge_threads: Default::default(),
            })
            .unwrap();
        let policy = rtk_proto::DerivativePolicy {
            cross_post: rtk_proto::DerivativeValue::Allow,
            bridge_platforms: [platform.name().into()].into(),
            ..Default::default()
        };
        let delivery = |text: String, sizes: Vec<usize>, secret: bool| {
            Delivery::mirror(
                &registration,
                MirrorInput {
                    message,
                    author: principal,
                    policy: policy.clone(),
                    per_principal_burn: false,
                    origin: MessageOrigin::Native,
                    content: if secret {
                        Content::Secret
                    } else {
                        Content::Text {
                            text,
                            files: sizes
                                .into_iter()
                                .map(|size| File {
                                    name: "file.bin".into(),
                                    media_type: "application/octet-stream".into(),
                                    bytes: vec![0; size],
                                })
                                .collect(),
                        }
                    },
                    locator: locator(),
                    thread: rtk_types::ThreadId::from_bytes([7; 16]),
                },
                bridge_auth(),
                &consent,
                now,
                rtk_types::defaults::CONSENT_FRESHNESS,
            )
            .unwrap()
        };
        if platform == Platform::Email {
            for size in [5, 380 * 1024] {
                let post = delivery("ordinary text".into(), vec![size], false);
                #[cfg(feature = "openpgp")]
                let mut rng = rtk_crypto::SeededRng::from_u64(42);
                #[cfg(feature = "openpgp")]
                let recipient = mail::recipient(&mut rng);
                #[cfg(feature = "openpgp")]
                let post = if matches!(registration.config().mode, Mode::RelaySealed) {
                    use pgp::types::KeyDetails;
                    let public = recipient.to_public_key();
                    let key = rtk_bridges::email::BoundEncryptionKey::parse(
                        &public.to_armored_string(Default::default()).unwrap(),
                        public.public_subkeys[0].key.fingerprint().as_bytes(),
                        principal,
                        now.saturating_add(DurationMs::from_hours(1)),
                    )
                    .unwrap();
                    post.protect_email(
                        &registration,
                        "sender@example.test",
                        "Thu, 9 Oct 2026 00:00:00 +0000",
                        &"s".repeat(240),
                        &key,
                        now,
                        &mut rng,
                        None,
                    )
                    .unwrap()
                    .0
                } else {
                    post
                };
                let request = post
                    .bound_request(&registration, "sender@example.test")
                    .unwrap();
                let rtk_custodian::adapter::platform::Request::Mail { mime, .. } =
                    rtk_custodian::adapter::platform::Request::decode(&request.body).unwrap()
                else {
                    panic!("email was not delivered as mail")
                };
                #[cfg(feature = "openpgp")]
                let mime = if matches!(registration.config().mode, Mode::RelaySealed) {
                    let outer = mailparse::parse_mail(&mime).unwrap();
                    let armor = outer.subparts[1].get_body_raw().unwrap();
                    let (message, _) =
                        pgp::composed::Message::from_armor(std::io::BufReader::new(&armor[..]))
                            .unwrap();
                    let clear = message
                        .decrypt(&pgp::types::Password::empty(), &recipient)
                        .unwrap()
                        .as_data_vec()
                        .unwrap();
                    for line in std::str::from_utf8(&clear)
                        .unwrap()
                        .lines()
                        .filter(|l| l.contains("=?UTF-8?B?"))
                    {
                        assert!(line.len() <= 76);
                    }
                    clear
                } else {
                    mime
                };
                let payload = mailparse::parse_mail(&mime).unwrap();
                let text = payload.subparts[0].get_body().unwrap();
                assert!(text.contains("ordinary text"));
                if size == 5 {
                    assert_eq!(payload.subparts[1].get_body_raw().unwrap(), vec![0; 5]);
                    assert!(!text.contains(WITHHELD_PLACEHOLDER));
                } else {
                    assert_eq!(payload.subparts.len(), 1);
                    assert!(text.contains(WITHHELD_PLACEHOLDER));
                    assert!(text.contains(locator().as_str()));
                }
            }
            continue;
        }
        let capped = delivery(
            "ordinary text".into(),
            vec![256 * 1024, 256 * 1024 + 1],
            false,
        )
        .bound_request(&registration, "sender")
        .unwrap();
        let rtk_custodian::adapter::platform::Request::Post { text, files, .. } =
            rtk_custodian::adapter::platform::Request::decode(&capped.body).unwrap()
        else {
            panic!("bounded mirror is not a post")
        };
        assert!(text.contains("ordinary text"));
        assert!(text.contains(WITHHELD_PLACEHOLDER));
        assert_eq!(files.len(), 1);
        let many = delivery("ordinary text".into(), vec![1; 17], false)
            .bound_request(&registration, "sender")
            .unwrap();
        let rtk_custodian::adapter::platform::Request::Post { text, files, .. } =
            rtk_custodian::adapter::platform::Request::decode(&many.body).unwrap()
        else {
            panic!("bounded mirror is not a post")
        };
        assert!(text.contains(WITHHELD_PLACEHOLDER));
        assert_eq!(files.len(), 16);
        let invalid = Delivery::mirror(
            &registration,
            MirrorInput {
                message,
                author: principal,
                policy: policy.clone(),
                per_principal_burn: false,
                origin: MessageOrigin::Native,
                content: Content::Text {
                    text: "text survives invalid attachment metadata".into(),
                    files: vec![File {
                        name: String::new(),
                        media_type: "text/plain".into(),
                        bytes: b"invalid name".to_vec(),
                    }],
                },
                locator: locator(),
                thread: rtk_types::ThreadId::from_bytes([7; 16]),
            },
            bridge_auth(),
            &consent,
            now,
            rtk_types::defaults::CONSENT_FRESHNESS,
        )
        .unwrap()
        .bound_request(&registration, "sender")
        .unwrap();
        let rtk_custodian::adapter::platform::Request::Post { text, files, .. } =
            rtk_custodian::adapter::platform::Request::decode(&invalid.body).unwrap()
        else {
            panic!("invalid metadata mirror is not a post")
        };
        assert!(text.contains("text survives invalid attachment metadata"));
        assert!(text.contains(WITHHELD_PLACEHOLDER));
        assert!(files.is_empty());
        if platform == Platform::Telegram {
            // Each name gains one character on the way, and Telegram takes 4,096.
            let whole = |text: String| delivery(text, vec![], false).carries_content();
            assert!(whole("@ann ".repeat(682)));
            assert!(!whole("@ann ".repeat(683)));
            assert!(whole("anna ".repeat(819)));
        }
        if platform == Platform::Sms {
            let files_only = delivery("x".repeat(1531), vec![3], false);
            assert!(files_only.carries_content());
            assert!(
                !files_only
                    .with_mms_media(&registration, vec![None])
                    .unwrap()
                    .carries_content()
            );
            let base = delivery("MMS text".into(), vec![3], false);
            let mms = base
                .clone()
                .with_mms_media(
                    &registration,
                    vec![Some("https://media.example.test/file".into())],
                )
                .unwrap()
                .bound_request(&registration, "sender")
                .unwrap();
            assert!(
                matches!(rtk_custodian::adapter::platform::Request::decode(&mms.body).unwrap(), rtk_custodian::adapter::platform::Request::PostMedia { text, urls, .. } if text == "MMS text" && urls == ["https://media.example.test/file"])
            );
            assert_eq!(
                base.clone()
                    .with_mms_media(&registration, vec![])
                    .err()
                    .unwrap()
                    .outcome(),
                Outcome::Malformed
            );
            assert_eq!(
                base.with_mms_media(
                    &registration,
                    vec![Some("http://media.example.test/file".into())]
                )
                .err()
                .unwrap()
                .outcome(),
                Outcome::PolicyDenied
            );
            assert_eq!(
                delivery(String::new(), vec![], true)
                    .with_mms_media(
                        &registration,
                        vec![Some("https://media.example.test/file".into())]
                    )
                    .err()
                    .unwrap()
                    .outcome(),
                Outcome::PolicyDenied
            );
        } else {
            let limit = if platform == Platform::Discord {
                2000
            } else {
                4096
            };
            assert!(delivery("x".repeat(limit), vec![], false).carries_content());
            assert!(delivery("x".repeat(limit + 1), vec![3], false).carries_content());
            let long = delivery("x".repeat(limit + 1), vec![], false);
            assert!(!long.carries_content());
            let long = long.bound_request(&registration, "sender").unwrap();
            let rtk_custodian::adapter::platform::Request::Post { text, .. } =
                rtk_custodian::adapter::platform::Request::decode(&long.body).unwrap()
            else {
                panic!("bounded mirror is not a post")
            };
            assert_eq!(
                text,
                format!("{WITHHELD_PLACEHOLDER} {}", locator().as_str())
            );
        }
    }
}

#[tokio::test]
async fn other_issues_and_sms_senders_never_receive_an_ingest_receipt() {
    use rtk_bridges::ingest::{Ingest, Verifier};
    use rtk_webhooks::{
        ingest::{IngestConfig, IngestRegistration, Placement, VerifiedProfile},
        signing::TrustedKey,
    };
    let pki = sdk::system_pki();
    let member = enrollment::enroll(&pki, 8850, PrincipalKind::Human).await;
    let dir = tempfile::tempdir().unwrap();
    let space = SpaceId::from_bytes([50; 16]);
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("bridge.db")).unwrap(),
        pki.pool.clone(),
    );
    let journal = Journal::new(dir.path(), space).await;
    let now = pki.now();
    let provider_config = IngestConfig {
        id: RegistrationId::from_bytes([50; 16]),
        registrant: member.principal,
        device: member.device,
        space,
        capability: rtk_proto::CapabilityRef(vec![5; 32]),
        origin: "https://member.example.test".into(),
    };
    let github = IngestRegistration::new(
        provider_config.clone(),
        VerifiedProfile::github("github/owner/repo".into()).unwrap(),
        Placement::Host,
        false,
        Ok(()),
        DurationMs::from_days(30),
        vec![TrustedKey::CompatHmac(SecretHandleId::from_bytes([6; 16]))],
    )
    .unwrap();
    let body = br#"{"action":"created","repository":{"full_name":"owner/repo"},"comment":{"id":12,"user":{"id":7},"body":"other issue"},"issue":{"number":4}}"#.to_vec();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "x-hub-signature-256",
        format!(
            "sha256={}",
            data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&[9; 32], &body))
        )
        .parse()
        .unwrap(),
    );
    let mut cases = vec![(
        Platform::Github,
        "owner/repo",
        "3",
        "github/owner/repo",
        Verifier::Github {
            registration: Box::new(github),
        },
        headers,
        body,
    )];
    #[cfg(feature = "sms")]
    {
        use ed25519_dalek::Signer;
        let key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let telnyx = IngestRegistration::new(
            provider_config,
            VerifiedProfile::telnyx("telnyx/profile".into()).unwrap(),
            Placement::Host,
            false,
            Ok(()),
            DurationMs::from_days(30),
            vec![TrustedKey::Ed25519(
                rtk_webhooks::signing::Ed25519VerifyingKey::from_bytes(
                    &key.verifying_key().to_bytes(),
                )
                .unwrap(),
            )],
        )
        .unwrap();
        let occurred = time::OffsetDateTime::from_unix_timestamp((now.as_millis() / 1000) as i64)
            .unwrap()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let body = serde_json::to_vec(&serde_json::json!({"data":{"id":"other-sender","event_type":"message.received","occurred_at":occurred,"payload":{"direction":"inbound","id":"sms-1","messaging_profile_id":"profile","from":{"phone_number":"+12025550101"},"text":"other sender"}}})).unwrap();
        let timestamp = (now.as_millis() / 1000).to_string();
        let signed = [format!("{timestamp}|").as_bytes(), &body].concat();
        let mut headers = http::HeaderMap::new();
        headers.insert("telnyx-timestamp", timestamp.parse().unwrap());
        headers.insert(
            "telnyx-signature-ed25519",
            data_encoding::BASE64
                .encode(&key.sign(&signed).to_bytes())
                .parse()
                .unwrap(),
        );
        cases.push((
            Platform::Sms,
            "profile",
            "+12025550100",
            "telnyx/profile",
            Verifier::Telnyx {
                registration: Box::new(telnyx),
            },
            headers,
            body,
        ));
    }
    for (index, (platform, namespace, target, source, verifier, headers, body)) in
        cases.into_iter().enumerate()
    {
        let mut cfg = config(
            50 + index as u8,
            space,
            member.principal,
            member.device,
            Mode::Mirror,
            now,
        );
        cfg.platform = platform;
        cfg.namespace = namespace.into();
        cfg.target = target.into();
        let mut guards = checks(member.principal, false);
        guards.approved_text = Some(cfg.approval_text());
        let registration =
            Registration::create(cfg, guards, &milestones(), store.clone(), &journal, now)
                .await
                .unwrap();
        let ingest = Ingest {
            store: store.clone(),
            identities: rtk_bridges::identity::Identities::new(store.clone()),
            registration: registration.config().id,
            signer: Arc::new(rtk_crypto::SigningKey::generate(
                &mut rtk_crypto::SeededRng::from_u64(50),
                rtk_crypto::KeyClass::Device,
            )),
        };
        for attachments in [false, true] {
            let event = verifier
                .verify(
                    source,
                    &headers,
                    zeroize::Zeroizing::new(body.clone()),
                    now,
                    &ProviderMac,
                    &pki.pool,
                )
                .await
                .unwrap();
            let event_id = event.event_id().to_owned();
            let result = if attachments {
                ingest
                    .accept_with_attachments(
                        &member.endpoint,
                        event,
                        namespace,
                        now,
                        space,
                        &PlainSource,
                        &FailingBlobs,
                    )
                    .await
            } else {
                ingest.accept(&member.endpoint, event, namespace, now).await
            };
            assert_eq!(result.unwrap_err().outcome(), Outcome::TargetMismatch);
            assert!(
                member
                    .endpoint
                    .ingest_receipt(ingest.registration, event_id)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    let scope_cases = [
        (Platform::Github, "team", "team"),
        (Platform::Slack, "team", "wrong-namespace"),
        (Platform::Slack, "other-team", "other-team"),
    ];
    for (index, (platform, namespace, caller_namespace)) in scope_cases.into_iter().enumerate() {
        let mut cfg = config(
            70 + index as u8,
            space,
            member.principal,
            member.device,
            Mode::Mirror,
            now,
        );
        cfg.platform = platform;
        cfg.namespace = namespace.into();
        cfg.target = "channel".into();
        let mut guards = checks(member.principal, false);
        guards.approved_text = Some(cfg.approval_text());
        let registration =
            Registration::create(cfg, guards, &milestones(), store.clone(), &journal, now)
                .await
                .unwrap();
        let ingest = Ingest {
            store: store.clone(),
            identities: rtk_bridges::identity::Identities::new(store.clone()),
            registration: registration.config().id,
            signer: Arc::new(rtk_crypto::SigningKey::generate(
                &mut rtk_crypto::SeededRng::from_u64(150 + index as u64),
                rtk_crypto::KeyClass::Device,
            )),
        };
        for attachments in [false, true] {
            let event_id = format!("scope-{index}-{attachments}");
            let body = serde_json::to_vec(&serde_json::json!({
                "event_id": event_id,
                "team_id": "team",
                "event": {
                    "user": "human",
                    "channel": "channel",
                    "ts": format!("post-{index}-{attachments}"),
                    "text": "scope mismatch"
                }
            }))
            .unwrap();
            let event = Verifier::Slack {
                signing_secret: SecretHandleId::from_bytes([21; 16]),
            }
            .verify(
                "slack/team",
                &slack_headers(&body, now),
                zeroize::Zeroizing::new(body),
                now,
                &ProviderMac,
                &pki.pool,
            )
            .await
            .unwrap();
            let event_id = event.event_id().to_owned();
            let result = if attachments {
                ingest
                    .accept_with_attachments(
                        &member.endpoint,
                        event,
                        caller_namespace,
                        now,
                        space,
                        &PlainSource,
                        &FailingBlobs,
                    )
                    .await
            } else {
                ingest
                    .accept(&member.endpoint, event, caller_namespace, now)
                    .await
            };
            assert_eq!(result.unwrap_err().outcome(), Outcome::TargetMismatch);
            assert!(
                member
                    .endpoint
                    .ingest_receipt(ingest.registration, event_id)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notify_through_effect_runner_tls_and_sqlite() {
    let pki = sdk::system_pki();
    pipeline(&pki, &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notify_through_effect_runner_tls_and_postgres() {
    let pki = sdk::system_pki();
    let Some((broker, _cluster)) = sdk::pg::broker(&pki).await else {
        return;
    };
    pipeline(&pki, &broker).await;
}

struct FileSource {
    network: rtk_net::Network,
    calls: std::sync::atomic::AtomicUsize,
}
struct RefusalSource;
impl rtk_bridges::ingest::AttachmentSource for RefusalSource {
    async fn fetch(
        &self,
        _: &rtk_bridges::ingest::IncomingFile,
    ) -> rtk_bridges::Result<zeroize::Zeroizing<Vec<u8>>> {
        Err(Outcome::NotFound.into())
    }
}
struct TransientSource;
impl rtk_bridges::ingest::AttachmentSource for TransientSource {
    async fn fetch(
        &self,
        file: &rtk_bridges::ingest::IncomingFile,
    ) -> rtk_bridges::Result<zeroize::Zeroizing<Vec<u8>>> {
        if file.name == "slow" {
            Err(Outcome::OutcomeUnknown { reason: None }.into())
        } else {
            Err(Outcome::TargetUnavailable.into())
        }
    }
}
struct PlainSource;
impl rtk_bridges::ingest::AttachmentSource for PlainSource {
    async fn fetch(
        &self,
        _: &rtk_bridges::ingest::IncomingFile,
    ) -> rtk_bridges::Result<zeroize::Zeroizing<Vec<u8>>> {
        Ok(zeroize::Zeroizing::new(b"attachment".to_vec()))
    }
}
struct FailingBlobs;
impl rtk_sdk::BlobTransport for FailingBlobs {
    async fn put(&self, _: SpaceId, _: [u8; 32], _: u32, _: Vec<u8>) -> rtk_sdk::Result<()> {
        Err(Outcome::TargetUnavailable.into())
    }
    async fn seal(&self, _: SpaceId, _: [u8; 32], _: u32) -> rtk_sdk::Result<()> {
        Err(Outcome::TargetUnavailable.into())
    }
    async fn get(&self, _: SpaceId, _: [u8; 32], _: u32) -> rtk_sdk::Result<Vec<u8>> {
        Err(Outcome::TargetUnavailable.into())
    }
}
impl rtk_bridges::ingest::AttachmentSource for FileSource {
    async fn fetch(
        &self,
        file: &rtk_bridges::ingest::IncomingFile,
    ) -> rtk_bridges::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if file.name == "oversized.bin" {
            return Ok(zeroize::Zeroizing::new(vec![b'x'; 512 * 1024 + 1]));
        }
        assert_eq!(file.name, "plan.txt");
        let request = rtk_net::HttpRequest::new(
            http::Method::GET,
            rtk_net::Destination::parse(&file.url).unwrap(),
            zeroize::Zeroizing::new(vec![]),
        );
        Ok(self
            .network
            .send(
                request,
                rtk_net::Limits::default(),
                rtk_net::SendProgress::default(),
            )
            .await
            .unwrap()
            .body)
    }
}
