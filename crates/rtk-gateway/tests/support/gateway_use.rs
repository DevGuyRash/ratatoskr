//! R1 end to end (§7.11, §17.4). The member and operator use their public interfaces.
//! The only program that speaks for a delegate is curl.
use super::{GatewayConfig, remote::Remote, sdk};
use rtk_crypto::{KeyClass, OsRng, SigningKey, rand_core::RngCore};
use rtk_proto::{CustodianRecipient, IngestOrigin, IngestRequest};
use rtk_sdk::{
    BrokerClient,
    services::{
        api::{Request, dto},
        custodian::{
            self,
            protocol::{CreatorContext, GenerateSpec, IngestAnswer, ValueSource},
        },
        secrets::{
            self,
            budget::{BudgetMode, BudgetPolicy, Rate, SliceGrant},
            policy::{
                Acknowledgments, ParameterRule, PolicyCredential, Recipient, Reveal, UseClause,
                UseForm, UsePolicy,
            },
        },
    },
};
use rtk_testkit::canary::{Canary, CanaryScanner};
use rtk_types::{
    DurationMs, EffectClass, Generation, LineageId, MraClass, PrincipalId, RequestId,
    SecretHandleId, SecretKind, SpaceId, UseClass,
};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Notify,
};
use zeroize::Zeroizing;

#[path = "../../../rtk-sdk/tests/common/gifts.rs"]
mod gifts;
use sdk::{Member, WAIT, eventually};

struct Local;
impl rtk_net::Dns for Local {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<Vec<std::net::IpAddr>, rtk_net::Error>> + Send + 'a>,
    > {
        Box::pin(async { Ok(vec![std::net::Ipv4Addr::LOCALHOST.into()]) })
    }
}

pub struct Destination {
    address: secrets::policy::Destination,
    seen: Arc<Mutex<Vec<Canary>>>,
    arrived: Arc<Notify>,
    release: Arc<Notify>,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}
impl Destination {
    pub async fn start(pki: &sdk::Pki) -> (Self, custodian::NetworkConfig) {
        let ca = rtk_testkit::TestCa::new();
        let cert = ca.issue_localhost();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("https://{addr}");
        let mut policy = rtk_net::NetworkPolicy::default();
        policy
            .allowed_ports
            .insert((rtk_net::Protocol::Https, addr.port()));
        policy
            .internal_destinations
            .push(rtk_net::InternalDestination {
                origin: rtk_net::Origin::parse(&origin).unwrap(),
                addresses: [addr.ip()].into(),
            });
        let network = custodian::NetworkConfig {
            policy,
            dns: Arc::new(Local),
            roots: rtk_net::tls::TrustRoots::Private(vec![ca.cert_der()]),
            clock: pki.clock.clone(),
        };
        let address = secrets::policy::Destination::Origin {
            origin,
            identity_pin: rtk_net::tls::SpkiPin::from_certificate(&cert.chain()[0])
                .unwrap()
                .0,
        };
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cert.server_config()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn({
            let seen = seen.clone();
            let arrived = arrived.clone();
            let release = release.clone();
            async move {
                loop {
                    let (tcp, _) = tokio::select! {
                        _=&mut stopped=>break,
                        result=listener.accept()=>result.unwrap()
                    };
                    let mut conn = tls.accept(tcp).await.unwrap();
                    let mut bytes = Zeroizing::new(Vec::new());
                    while !bytes.ends_with(b"\r\n\r\n") {
                        assert!(bytes.len() < 16384);
                        bytes.push(conn.read_u8().await.unwrap());
                    }
                    let request = std::str::from_utf8(&bytes).unwrap();
                    assert!(
                        request.starts_with("POST /repos/acme/widgets/actions/runs/42/cancel ")
                    );
                    // Only this test destination sees the freshly generated canary.
                    let value = request
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                        .unwrap()
                        .1
                        .trim()
                        .strip_prefix("Bearer ")
                        .unwrap();
                    assert_eq!(value.len(), 64);
                    let n = {
                        let mut seen = seen.lock().unwrap();
                        seen.push(Canary::new(value.as_bytes().to_vec()).unwrap());
                        seen.len()
                    };
                    if n == 2 {
                        arrived.notify_one();
                        tokio::time::timeout(WAIT, release.notified())
                            .await
                            .unwrap();
                    }
                    conn.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
                    conn.shutdown().await.unwrap();
                }
            }
        });
        (
            Self {
                address,
                seen,
                arrived,
                release,
                stop,
                task,
            },
            network,
        )
    }
    pub async fn close(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap();
        assert!(
            self.seen.lock().unwrap().is_empty(),
            "unexpected later call"
        );
    }
}

const USE: &str = "bound:github-actions:cancel_run";

async fn give(
    remote: &Remote,
    destination: &Destination,
    recipient: &Member,
    from: (&Member, &BrokerClient),
    space: SpaceId,
    id: u8,
) -> SecretHandleId {
    let now = from.0.endpoint.now();
    let creator = from.0.principal;
    let key = remote.peer.identity().custodian_key;
    let nonce = [id; 32];
    let handle = rtk_proto::secret_handle_id(creator, &nonce).unwrap();
    let fixed = |value: &str| ParameterRule::Enumeration([value.to_owned()].into());
    let clause = UseClause {
        name: USE.into(),
        form: UseForm::Bound {
            adapter: "github-actions".into(),
            operation: "cancel_run".into(),
            domain: "ci".into(),
        },
        destination: destination.address.clone(),
        class: UseClass::Mediated(MraClass::Mra3),
        parameters: [
            ("owner".into(), fixed("acme")),
            ("repo".into(), fixed("widgets")),
            ("run_id".into(), ParameterRule::Integer { min: 1, max: 100 }),
        ]
        .into(),
        effect: EffectClass::E3,
        charged: false,
        response_alphabet: secrets::ledger::Charge::bits(1).unwrap(),
        rate: Some(Rate {
            count: 10,
            per: DurationMs::from_mins(1),
        }),
        twin: None,
    };
    let policy = UsePolicy {
        handle,
        lineage: LineageId::from_bytes([id; 16]),
        creator,
        generation: Generation(1),
        evidence: secrets::custody::CapabilityEvidence {
            kind: SecretKind::Token,
            recognized_kind: None,
            policy_decrypts: false,
            policy_mints: false,
            destination_mints: false,
            issuer_scope_mints: false,
            creator_declares_minting: false,
            production: false,
        },
        recipients: vec![Recipient {
            device: Some(recipient.device),
            principal: recipient.principal,
            agent: false,
            custodian: key.into(),
        }],
        uses: vec![clause],
        relay: None,
        depth: 0,
        budget: BudgetPolicy {
            carry: None,
            mode: BudgetMode::Partitioned,
            count: Some(2),
            slices: vec![SliceGrant {
                id: secrets::SliceId([id; 16]),
                custodian: key.into(),
                size: 2,
            }],
        },
        expires: now.saturating_add(DurationMs::from_hours(2)),
        reveal: Reveal::Never,
        acknowledgments: Acknowledgments {
            reviewed_not_tested: true,
            ..Default::default()
        },
        high_value: false,
        require_charged: false,
        require_attested: false,
        q_l: None,
        revocation_freshness: rtk_types::defaults::REVOCATION_FEED_FRESHNESS,
    };
    let mut seed = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *seed);
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(&seed);
    let context = CreatorContext {
        principal: creator,
        root: issuer.root().unwrap(),
        source: ValueSource::Stdin,
        unconfined_same_user_agent: false,
    };
    let holder = SigningKey::generate(&mut OsRng, KeyClass::Session);
    let token = PolicyCredential::mint(
        policy.clone(),
        &issuer,
        holder.verifying_key().to_bytes(),
        now,
        now.saturating_add(DurationMs::from_mins(30)),
        &mut OsRng,
    )
    .unwrap()
    .token()
    .to_bytes();
    let deciding = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let approval = custodian::ingest::CreationApproval {
        confirmation: rtk_proto::Signed::sign(
            rtk_proto::CeremonyConfirmation {
                proposal: rtk_types::ProposalId::from_bytes([id; 16]),
                class: rtk_proto::CeremonyClass::SecretActivation,
                decision: rtk_proto::CeremonyDecision::Confirm,
                rendered: custodian::ingest::activation_grant_digest(&policy, &[]),
                channel: rtk_proto::CeremonyChannel::SeparateDevice,
                device: rtk_types::DeviceId::from_bytes([id; 16]),
                confirmed_at: now,
            },
            &deciding,
        )
        .unwrap(),
        device_key: deciding.verifying_key(),
        grants: vec![],
        delivery: Default::default(),
    };
    let request = IngestRequest {
        space,
        display_name: "CI runner".into(),
        kind: SecretKind::Token,
        origin: IngestOrigin::Generate,
        declared_entropy_bits: Some(256),
        policy: custodian::PolicyBundle {
            pair: None,
            policy,
            root: None,
            relays: vec![],
            token,
            grant: None,
            activation: None,
            grants: vec![],
        }
        .encode()
        .unwrap(),
        recipients: vec![CustodianRecipient {
            principal: recipient.principal,
            device: recipient.device,
            custodian_key: key,
        }],
        value_len: 0,
    };
    let IngestAnswer::Sealed { mut payload, .. } = remote
        .creator
        .generate_confirmed(
            &context,
            request,
            GenerateSpec::Token { bytes: 32 },
            Some(&approval),
        )
        .await
    else {
        panic!("member could not seal gift")
    };
    payload.authority = Some(
        from.0
            .endpoint
            .sign_secret_authority(
                nonce,
                Generation(1),
                space,
                IngestOrigin::Generate,
                *context.root.as_bytes(),
            )
            .await
            .unwrap(),
    );
    gifts::post(from, space, payload).await;
    handle
}

async fn curl(
    config: &GatewayConfig,
    header: &str,
    space: SpaceId,
    handle: SecretHandleId,
    key: u8,
) -> Value {
    let body = json!({"space":space,"handle":handle,"request":RequestId::from_bytes([key;16]),"use_name":USE,"args":{"parameters":{"owner":"acme","repo":"widgets","run_id":42}},"deadline":rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_mins(3))});
    post(config, header, "secret.use", body).await
}

async fn post(config: &GatewayConfig, header: &str, operation: &str, body: Value) -> Value {
    let mut child = tokio::process::Command::new("curl")
        .args([
            "-q",
            "--noproxy",
            "*",
            "--include",
            "--silent",
            "--show-error",
            "--max-time",
            "75",
            "--cacert",
        ])
        .arg(config.state.join("curl-ca.pem"))
        .args([
            "--header",
            "@-",
            "--header",
            "Content-Type: application/json",
            "--data-binary",
        ])
        .arg(body.to_string())
        .arg(format!("{}/v1/operations/{operation}", config.origin))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("Authorization: {header}\n").as_bytes())
        .await
        .unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(output.status.success());
    // Preserve every byte, including the headers, for the canary check below.
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(config.state.join("curl-answers"))
        .unwrap()
        .write_all(&output.stdout)
        .unwrap();
    let split = output
        .stdout
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap();
    let answer: Value = serde_json::from_slice(&output.stdout[split + 4..]).unwrap();
    if operation == "secret.use" && answer.get("reply").is_some() {
        let headers = std::str::from_utf8(&output.stdout[..split])
            .unwrap()
            .to_ascii_lowercase();
        assert!(headers.contains("x-ratatoskr-agent-enforcement: x0"));
    }
    answer
}

pub async fn floor(config: &GatewayConfig, header: &str, space: SpaceId) {
    let answer = curl(
        config,
        header,
        space,
        SecretHandleId::from_bytes([8; 16]),
        8,
    )
    .await;
    assert_eq!(answer["reply"]["outcome"], "unsupported-for-recipient");
    assert!(answer["reply"]["reason"].as_str().unwrap().contains("X0"));
}

async fn delegate(
    config: &GatewayConfig,
    space: SpaceId,
    principal: PrincipalId,
    handle: SecretHandleId,
    answers: &mut Vec<Value>,
) -> Zeroizing<String> {
    let request = Request::DelegateCreate(dto::DelegateCreateRequest {
        principal: Some(principal),
        class: Some(rtk_types::DelegateClass::Gd),
        space,
        threads: vec![],
        secrets: vec![handle],
        program: None,
        services: vec![],
        assistant: None,
        rights: vec![rtk_policy::Right::new("read").unwrap()],
        expiry: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(DurationMs::from_mins(10)),
    });
    let end = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let reply = rtk_gateway::control::call(&config.state, &request)
            .await
            .unwrap();
        answers.push(reply.clone());
        if reply["reply"]["status"] == "completed" {
            let result = &reply["reply"]["result"];
            assert_eq!(result["secrets"], json!([handle]));
            let path = config
                .state
                .join("delegate-handoffs")
                .join(result["credential_proposal"].as_str().unwrap());
            let bearer = Zeroizing::new(std::fs::read_to_string(&path).unwrap());
            std::fs::remove_file(path).unwrap();
            return Zeroizing::new(format!("Bearer {}", bearer.as_str()));
        }
        assert!(
            tokio::time::Instant::now() < end,
            "grant failed: {}",
            reply["reply"]["outcome"]
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn withdraw(config: &GatewayConfig, principal: PrincipalId) -> Value {
    let request = Request::DelegateRevoke(dto::DelegateRevokeRequest {
        principal,
        exited: false,
    });
    let result = rtk_gateway::control::call(&config.state, &request)
        .await
        .unwrap();
    assert_eq!(result["reply"]["result"]["state"], "revoked");
    result
}

pub async fn journey(
    config: &GatewayConfig,
    remote: &Remote,
    destination: &Destination,
    member: &Member,
    sender: &Member,
    client: &BrokerClient,
    space: SpaceId,
) -> CanaryScanner {
    let mut answers = Vec::new();
    let first = give(remote, destination, member, (sender, client), space, 21).await;
    let second = give(remote, destination, member, (sender, client), space, 22).await;
    let a = PrincipalId::from_bytes([151; 16]);
    let b = PrincipalId::from_bytes([152; 16]);
    let one = delegate(config, space, a, first, &mut answers).await;
    let two = delegate(config, space, b, second, &mut answers).await;
    for (header, other) in [(&one, second), (&two, first)] {
        let answer = curl(config, header, space, other, 1).await;
        let absent = curl(
            config,
            header,
            space,
            SecretHandleId::from_bytes([3; 16]),
            1,
        )
        .await;
        assert_eq!(answer["reply"]["outcome"], "not-found");
        assert!(answer == absent);
        answers.extend([answer, absent]);
    }
    let success = curl(config, &one, space, first, 1).await;
    assert_eq!(
        success["reply"]["status"], "completed",
        "{}",
        success["reply"]["outcome"]
    );
    assert!(success["reply"]["result"]["output"] == json!({"outcome":"cancel-requested"}));
    let again = curl(config, &one, space, first, 1).await;
    assert!(success == again);
    assert_eq!(destination.seen.lock().unwrap().len(), 1);
    let ledger = remote.peer.ledger(first, 0).await.unwrap();
    let uses: Vec<_> = ledger
        .iter()
        .filter(|entry| entry.statement.event == custodian::LedgerEvent::Use)
        .collect();
    assert_eq!(uses.len(), 1);
    assert_eq!(
        uses[0].statement.readers,
        [sender.principal, member.principal].into_iter().collect()
    );
    assert_eq!(uses[0].statement.on_behalf_of, Some(a));
    assert!(uses[0].statement.attempt.is_some());
    assert_eq!(
        json!(uses[0].statement.attempt),
        success["reply"]["result"]["attempt"]
    );
    answers.extend([success, again]);
    let denied = post(config, &one, "secret.use", json!({
        "space":space,"handle":first,"request":RequestId::from_bytes([7;16]),"use_name":USE,
        "args":{"parameters":{"owner":"acme","repo":"widgets","run_id":101}},
        "deadline":rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_mins(3))
    })).await;
    assert!(
        denied["reply"]["outcome"]
            .as_str()
            .is_some_and(|o| o.starts_with("secret-use-denied"))
    );
    assert_eq!(destination.seen.lock().unwrap().len(), 1);
    assert!(
        remote
            .peer
            .ledger(first, 0)
            .await
            .unwrap()
            .iter()
            .any(|entry| {
                let record = &entry.statement;
                record.on_behalf_of == Some(a)
                    && record.use_name == USE
                    && record.stamp.is_none()
                    && record.attempt.is_none()
                    && matches!(
                        record.outcome,
                        Some(rtk_types::Outcome::SecretUseDenied { .. })
                    )
            })
    );
    answers.push(denied);
    let inbox=post(config,&two,"inbox",json!({"page":{"space":space,"cursor":null,"limit":128},"wait":0,"mentioned":false,"replied_to":false})).await;
    assert_eq!(inbox["reply"]["status"], "completed");
    assert!(!inbox.to_string().contains(&first.to_string()));
    answers.push(inbox);
    // An effect already at the destination must be recorded, even though its result is withheld.
    let (ended, withdrawn) = tokio::join!(curl(config, &two, space, second, 1), async {
        tokio::time::timeout(WAIT, destination.arrived.notified())
            .await
            .unwrap();
        let withdrawn = withdraw(config, b).await;
        destination.release.notify_one();
        withdrawn
    });
    assert_eq!(ended["reply"]["outcome"], "policy-denied");
    let denied = curl(config, &two, space, second, 2).await;
    assert_eq!(denied["outcome"], "policy-denied");
    answers.extend([withdrawn, ended, denied]);
    let ledger = remote.peer.ledger(second, 0).await.unwrap();
    assert!(
        ledger
            .iter()
            .any(|entry| entry.statement.event == custodian::LedgerEvent::Use
                && entry.statement.on_behalf_of == Some(b))
    );
    client.revoke_secret(space, first, None).await.unwrap();
    let revoked = curl(config, &one, space, first, 3).await;
    assert_eq!(revoked["reply"]["outcome"], "secret-use-denied");
    answers.push(revoked);
    answers.push(withdraw(config, a).await);
    let canaries = std::mem::take(&mut *destination.seen.lock().unwrap());
    assert_eq!(canaries.len(), 2);
    assert!(canaries[0].value() != canaries[1].value());
    let scanner = CanaryScanner::new(canaries).unwrap();
    assert!(
        scanner
            .scan(&serde_json::to_vec(&answers).unwrap())
            .is_empty()
    );
    check_files(&scanner, &config.state);
    scanner
}

/// A running gateway also has local IPC sockets. These are not readable files.
pub fn check_files(scanner: &CanaryScanner, path: &std::path::Path) {
    for entry in std::fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if kind.is_socket() {
                continue;
            }
        }
        if kind.is_dir() {
            check_files(scanner, &entry.path());
        } else {
            assert!(kind.is_file());
            assert!(
                scanner.scan_file(entry.path()).unwrap().is_empty(),
                "canary in {:?}",
                entry.path()
            );
        }
    }
}
