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
    handshake_failures: Arc<std::sync::atomic::AtomicUsize>,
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
        let handshake_failures = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task = tokio::spawn({
            let handshake_failures = handshake_failures.clone();
            let seen = seen.clone();
            let arrived = arrived.clone();
            let release = release.clone();
            async move {
                loop {
                    let (tcp, _) = tokio::select! {
                        _=&mut stopped=>break,
                        result=listener.accept()=>result.unwrap()
                    };
                    use std::sync::atomic::Ordering;
                    if handshake_failures
                        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                        .is_ok()
                    {
                        drop(tcp);
                        continue;
                    }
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
                    if n >= 2 {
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
                handshake_failures,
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

/// How long the custodian lets a carried gift rest on one word of its maker's. The gateway itself
/// lets the same word count for longer.
const WORD: DurationMs = DurationMs::from_secs(60);

async fn give(
    remote: &Remote,
    destination: &Destination,
    recipient: &Member,
    from: (&Member, &BrokerClient),
    space: SpaceId,
    id: u8,
    uses: u64,
) -> SecretHandleId {
    let made = seal(
        remote,
        destination,
        recipient,
        from,
        (space, false),
        id,
        uses,
    )
    .await;
    let handle = made.handle.id();
    gifts::post(from, space, made).await;
    handle
}

/// A gift made in `space`. The recipient is not there where it goes `onward`.
async fn seal(
    remote: &Remote,
    destination: &Destination,
    recipient: &Member,
    from: (&Member, &BrokerClient),
    (space, onward): (SpaceId, bool),
    id: u8,
    uses: u64,
) -> rtk_proto::SecretPayload {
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
        relay: onward.then(|| secrets::policy::RelayPolicy {
            targets: vec![rtk_proto::RelayTarget::Principal(recipient.principal)],
            maximum_depth: 1,
            approvers: Default::default(),
        }),
        depth: 0,
        budget: BudgetPolicy {
            carry: None,
            grown: None,
            mode: BudgetMode::Partitioned,
            count: Some(uses),
            slices: vec![SliceGrant {
                id: secrets::SliceId([id; 16]),
                custodian: key.into(),
                size: uses,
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
        carry_key: onward.then(|| Box::new(from.0.endpoint.device_key())),
        leak_holders: None,
        revocation_freshness: if onward {
            WORD
        } else {
            rtk_types::defaults::REVOCATION_FEED_FRESHNESS
        },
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
            .sign_onward_authority(
                nonce,
                Generation(1),
                space,
                IngestOrigin::Generate,
                *context.root.as_bytes(),
                onward.then(|| vec![recipient.device]),
            )
            .await
            .unwrap(),
    );
    payload
}

async fn curl(
    config: &GatewayConfig,
    header: &str,
    space: SpaceId,
    handle: SecretHandleId,
    key: u8,
) -> Value {
    post(config, header, "secret.use", cancel(space, handle, key, 42)).await
}

fn cancel(space: SpaceId, handle: SecretHandleId, key: u8, run: u8) -> Value {
    json!({"space":space,"handle":handle,"request":RequestId::from_bytes([key;16]),"use_name":USE,"args":{"parameters":{"owner":"acme","repo":"widgets","run_id":run}},"deadline":rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_mins(3))})
}

async fn send(
    config: &GatewayConfig,
    header: &str,
    operation: &str,
    body: Value,
) -> std::process::Output {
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
        .arg(if operation == "mcp" {
            format!("{}/mcp", config.origin)
        } else {
            format!("{}/v1/operations/{operation}", config.origin)
        })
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
    child.wait_with_output().await.unwrap()
}

async fn post(config: &GatewayConfig, header: &str, operation: &str, body: Value) -> Value {
    let output = send(config, header, operation, body).await;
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
    lifetime: DurationMs,
    answers: &mut Vec<Value>,
) -> Zeroizing<String> {
    registered(
        config,
        asked(space, principal, vec![handle], lifetime),
        answers,
    )
    .await
}

fn asked(
    space: SpaceId,
    principal: PrincipalId,
    secrets: Vec<SecretHandleId>,
    lifetime: DurationMs,
) -> dto::DelegateCreateRequest {
    dto::DelegateCreateRequest {
        principal: Some(principal),
        class: Some(rtk_types::DelegateClass::Gd),
        space,
        threads: vec![],
        secrets,
        program: None,
        services: vec![],
        assistant: None,
        rights: vec![rtk_policy::Right::new("read").unwrap()],
        expiry: rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(lifetime),
    }
}

async fn registered(
    config: &GatewayConfig,
    request: dto::DelegateCreateRequest,
    answers: &mut Vec<Value>,
) -> Zeroizing<String> {
    let secrets = request.secrets.clone();
    let request = Request::DelegateCreate(request);
    let end = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let reply = rtk_gateway::control::call(&config.state, &request)
            .await
            .unwrap();
        answers.push(reply.clone());
        if reply["reply"]["status"] == "completed" {
            let result = &reply["reply"]["result"];
            assert_eq!(result["secrets"], json!(secrets));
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

/// A space of the maker's own, where it may make gifts and send them on.
pub async fn source(pki: &sdk::Pki, maker: (&Member, &BrokerClient)) -> SpaceId {
    let template = pki.template(rtk_policy::SpaceTemplate::Team);
    let endpoint = &maker.0.endpoint;
    let space = endpoint.create_space(template, rtk_sdk::SpaceKind::Group);
    let space = space.await.unwrap();
    endpoint.publish_space(maker.1, space).await.unwrap();
    for right in ["secret:create", "secret:share"] {
        super::group::allow(maker, space, maker.0.principal, right).await;
    }
    space
}

/// The author reviews the newly announced recipient before sending again (§4.3).
pub(super) async fn review(
    (author, client): (&Member, &BrokerClient),
    space: SpaceId,
    recipient: &str,
) {
    let endpoint = &author.endpoint;
    let proposal = endpoint.propose_egress_acknowledgment(space).await.unwrap();
    let shown = endpoint.proposal(proposal).await.unwrap();
    assert!(
        shown.text.contains(recipient),
        "expected {recipient} in the destination review"
    );
    let decision = sdk::confirmed(author, proposal).await;
    let ack = endpoint
        .approve_with_ceremony(proposal, decision)
        .await
        .unwrap();
    client.wait_accepted(ack, WAIT).await.unwrap();
}

/// PRD §7.11 S1 carry. The gateway is not in the space where the gift was made. Its delegate uses
/// it in the space that somebody carried it into, and goes on after the word it came with ran out.
pub async fn carried(
    config: &GatewayConfig,
    (remote, destination): (&Remote, &Destination),
    member: &Member,
    sender: (&Member, &BrokerClient),
    (source, space, elsewhere): (SpaceId, SpaceId, SpaceId),
    gateway: &mut tokio::process::Child,
) -> (Vec<Canary>, Vec<Value>) {
    let mut answers = Vec::new();
    let (maker, client) = sender;
    let thread = maker.endpoint.space_info(space).await.unwrap().main_thread;
    let carry = async |id| {
        let made = seal(remote, destination, member, sender, (source, true), id, 2).await;
        let handle = made.handle.id();
        let root = gifts::post(sender, source, made).await;
        client.refresh_use_authority().await.unwrap();
        let forwarded = maker.endpoint.forward_sealed_secret(root, space, thread);
        let (sent, _) = forwarded.await.unwrap();
        client.wait_accepted(sent, WAIT).await.unwrap();
        // Whatever it carries is confirmed anew when that grows.
        gifts::vouched(sender).await;
        handle
    };
    // The gateway has switched from its local custodian to the newly
    // certified remote one. Wait for the signed inventory to catch up.
    eventually(&maker.endpoint, || async {
        maker
            .endpoint
            .gateway_inventories(space)
            .await
            .unwrap()
            .iter()
            .any(|inventory| {
                inventory
                    .declaration
                    .statement
                    .destinations
                    .iter()
                    .any(|d| {
                        matches!(
                            d.kind,
                            rtk_labels::inventory::DestinationKind::SecretCustodian {
                                class: rtk_types::CustodianClass::Sc1
                            }
                        )
                    })
            })
    })
    .await;
    review(sender, space, "custodian gateway test operator").await;
    let handle = carry(41).await;
    let lifetime = DurationMs::from_mins(10);
    let agent = PrincipalId::from_bytes([161; 16]);
    let own = delegate(config, space, agent, handle, lifetime, &mut answers).await;
    let used = curl(config, &own, space, handle, 1).await;
    let first = tokio::time::Instant::now();
    assert_eq!(used["reply"]["status"], "completed", "{used}");
    let mut canaries = std::mem::take(&mut *destination.seen.lock().unwrap());
    assert_eq!(canaries.len(), 1);
    gateway.kill().await.unwrap();
    *gateway = Box::pin(super::start_with_class(
        &config.state.join("config.json"),
        rtk_types::CustodianClass::Sc1,
    ))
    .await;
    let repeated = curl(config, &own, space, handle, 1).await;
    assert_eq!(used, repeated);
    assert!(destination.seen.lock().unwrap().is_empty());
    answers.extend([used, repeated]);

    // Nobody finds it anywhere else: not in the space it was made in, not under the name that stands
    // for that space, and not in another space that the gateway serves.
    let alias = rtk_proto::secret_scope(handle, Generation(1)).unwrap();
    let other = PrincipalId::from_bytes([162; 16]);
    let request = Request::DelegateCreate(asked(elsewhere, other, vec![handle], lifetime));
    let refused = rtk_gateway::control::call(&config.state, &request).await;
    let refused = refused.unwrap();
    assert_eq!(refused["reply"]["outcome"], "not-found", "{refused}");
    let stranger = asked(elsewhere, other, vec![], lifetime);
    let stranger = registered(config, stranger, &mut answers).await;
    for (header, asked) in [
        (&own, elsewhere),
        (&own, source),
        (&own, alias),
        (&stranger, space),
        (&stranger, elsewhere),
        (&stranger, alias),
    ] {
        let refused = curl(config, header, asked, handle, 2).await;
        assert_eq!(refused["reply"]["outcome"], "not-found", "{refused}");
        answers.push(refused);
    }
    assert!(destination.seen.lock().unwrap().is_empty());

    // The custodian took the gift with a word of its maker's that no longer counts there.
    tokio::time::sleep_until(first + Duration::from_millis(WORD.as_millis())).await;
    client.read_through(space, WAIT).await.unwrap();
    review(sender, space, &agent.to_string()).await;
    carry(42).await;
    let end = tokio::time::Instant::now() + WAIT;
    loop {
        let again = curl(config, &own, space, handle, 3).await;
        let done = again["reply"]["status"] == "completed";
        assert!(
            done || tokio::time::Instant::now() < end,
            "a later word did not reach the custodian: {again}"
        );
        answers.push(again);
        if done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    canaries.append(&mut destination.seen.lock().unwrap());
    assert_eq!(canaries.len(), 2);
    let spent = curl(config, &own, space, handle, 4).await;
    assert_eq!(
        spent["reply"]["outcome"], "secret-budget-exhausted",
        "{spent}"
    );
    answers.push(spent);
    assert!(destination.seen.lock().unwrap().is_empty());
    for principal in [agent, other] {
        answers.push(withdraw(config, principal).await);
    }
    (canaries, answers)
}

pub async fn journey(
    config: &GatewayConfig,
    (remote, destination): (&Remote, &Destination),
    member: &Member,
    sender: (&Member, &BrokerClient),
    space: SpaceId,
    gateway: &mut tokio::process::Child,
    (carried, mut answers): (Vec<Canary>, Vec<Value>),
) -> CanaryScanner {
    let first = give(remote, destination, member, sender, space, 21, 3).await;
    let second = give(remote, destination, member, sender, space, 22, 2).await;
    let a = PrincipalId::from_bytes([151; 16]);
    let b = PrincipalId::from_bytes([152; 16]);
    let one = delegate(
        config,
        space,
        a,
        first,
        DurationMs::from_mins(10),
        &mut answers,
    )
    .await;
    let two = delegate(
        config,
        space,
        b,
        second,
        DurationMs::from_mins(10),
        &mut answers,
    )
    .await;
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
    // Two failed TLS handshakes exhaust the automatic retry. Neither
    // reached HTTP. The same credential and request can still finish.
    use std::sync::atomic::Ordering;
    destination.handshake_failures.store(2, Ordering::SeqCst);
    let unsent = curl(config, &one, space, first, 1).await;
    assert_eq!(unsent["reply"]["outcome"], "target-unavailable");
    assert_eq!(destination.handshake_failures.load(Ordering::SeqCst), 0);
    assert!(destination.seen.lock().unwrap().is_empty());
    answers.push(unsent);
    let listed = post(
        config,
        &one,
        "mcp",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    assert!(
        listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "secret_use")
    );
    let called = post(
        config,
        &one,
        "mcp",
        json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"secret_use","arguments":cancel(space, first, 1, 42)}
        }),
    )
    .await;
    let success = called["result"]["structuredContent"].clone();
    answers.extend([listed, called]);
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
    assert_eq!(uses.len(), 3);
    assert_eq!(uses[0].statement.attempt, uses[1].statement.attempt);
    assert_ne!(uses[1].statement.attempt, uses[2].statement.attempt);
    assert!(uses[0].statement.outcome.is_some() && uses[1].statement.outcome.is_some());
    assert!(uses[2].statement.outcome.is_none());
    assert_eq!(
        uses.iter()
            .filter(|entry| entry.statement.stamp.is_some())
            .count(),
        1
    );
    assert_eq!(
        uses[0].statement.readers,
        [sender.0.principal, member.principal].into_iter().collect()
    );
    assert_eq!(uses[0].statement.on_behalf_of, Some(a));
    assert!(uses[0].statement.attempt.is_some());
    assert_eq!(
        json!(uses[2].statement.attempt),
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
    assert_eq!(ended["reply"]["outcome"], "outcome-unknown");
    let denied = curl(config, &two, space, second, 1).await;
    assert_eq!(denied["outcome"], "policy-denied");
    answers.extend([withdrawn, ended, denied]);
    let ledger = remote.peer.ledger(second, 0).await.unwrap();
    assert!(
        ledger
            .iter()
            .any(|entry| entry.statement.event == custodian::LedgerEvent::Use
                && entry.statement.on_behalf_of == Some(b))
    );
    let short = delegate(
        config,
        space,
        PrincipalId::from_bytes([153; 16]),
        second,
        DurationMs::from_secs(8),
        &mut answers,
    )
    .await;
    let (expired, ()) = tokio::join!(curl(config, &short, space, second, 1), async {
        tokio::time::timeout(WAIT, destination.arrived.notified())
            .await
            .unwrap();
        // Wait for this credential's actual cutoff, including the signed
        // token's second precision. Never assume a fixed setup time.
        let cutoff = async {
            loop {
                let ping = post(
                    config,
                    &short,
                    "mcp",
                    json!({"jsonrpc":"2.0","id":3,"method":"ping"}),
                )
                .await;
                if ping["outcome"] == "policy-denied" {
                    break;
                }
                assert_eq!(ping["result"], json!({}));
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(9), cutoff)
            .await
            .unwrap();
        destination.release.notify_one();
    });
    assert_eq!(expired["reply"]["outcome"], "outcome-unknown");
    assert!(expired["reply"]["result"].is_null());
    assert_eq!(
        expired["reply"]["reason"],
        "the use was performed, and its output can no longer be released"
    );
    let refused = curl(config, &short, space, second, 1).await;
    assert_eq!(refused["outcome"], "policy-denied");
    answers.extend([expired, refused]);

    // The custodian's own no, before anything was sent, stays what it was.
    let late = delegate(
        config,
        space,
        PrincipalId::from_bytes([154; 16]),
        second,
        DurationMs::from_mins(10),
        &mut answers,
    )
    .await;
    for _ in 0..2 {
        let spent = curl(config, &late, space, second, 1).await;
        assert_eq!(spent["reply"]["outcome"], "secret-budget-exhausted");
        answers.push(spent);
    }
    // Another call under an ID that is taken is not answered by the first one's record.
    let other = cancel(space, first, 1, 43);
    let other = post(config, &one, "secret.use", other).await;
    assert_eq!(other["reply"]["outcome"], "cas-conflict");
    answers.push(other);

    // The gateway is killed while the destination holds the call.
    let calls = destination.seen.lock().unwrap().len();
    let (cut, ()) = tokio::join!(
        send(config, &one, "secret.use", cancel(space, first, 5, 42)),
        async {
            tokio::time::timeout(WAIT, destination.arrived.notified())
                .await
                .unwrap();
            // A repeat refused by the current class cannot settle the call
            // still at the destination. It must not issue another request.
            remote.unmarked.store(true, Ordering::Release);
            let pending = curl(config, &one, space, first, 5).await;
            assert_eq!(pending["reply"]["outcome"], "outcome-unknown");
            assert!(pending["reply"]["result"].is_null());
            assert_eq!(destination.seen.lock().unwrap().len(), calls + 1);
            answers.push(pending);
            remote.unmarked.store(false, Ordering::Release);
            gateway.kill().await.unwrap();
            destination.release.notify_one();
        }
    );
    assert!(!cut.status.success());
    *gateway = Box::pin(super::start_with_class(
        &config.state.join("config.json"),
        rtk_types::CustodianClass::Sc1,
    ))
    .await;
    let again = curl(config, &one, space, first, 5).await;
    assert_eq!(again["reply"]["outcome"], "outcome-unknown");
    assert_eq!(
        again["reply"]["reason"],
        "the use began, and how it ended is not on record"
    );
    assert!(again["reply"]["result"].is_null());
    answers.push(again);
    assert_eq!(destination.seen.lock().unwrap().len(), calls + 1);

    let (during, ()) = tokio::join!(curl(config, &one, space, first, 2), async {
        tokio::time::timeout(WAIT, destination.arrived.notified())
            .await
            .unwrap();
        sender.1.revoke_secret(space, first, None).await.unwrap();
        destination.release.notify_one();
    });
    assert_eq!(during["reply"]["outcome"], "outcome-unknown");
    let replay = curl(config, &one, space, first, 1).await;
    assert_eq!(replay["reply"]["outcome"], "outcome-unknown");
    answers.extend([during, replay]);
    let revoked = curl(config, &one, space, first, 3).await;
    assert_eq!(revoked["reply"]["outcome"], "secret-use-denied");
    answers.push(revoked);
    remote
        .unmarked
        .store(true, std::sync::atomic::Ordering::Release);
    let lost = curl(config, &one, space, first, 1).await;
    assert_eq!(lost["reply"]["outcome"], "outcome-unknown");
    let spent = curl(config, &late, space, second, 1).await;
    assert_eq!(spent["reply"]["outcome"], "secret-budget-exhausted");
    assert_eq!(
        spent["reply"]["reason"],
        "the use ended in this definite failure"
    );
    answers.push(spent);
    assert_eq!(
        lost["reply"]["reason"],
        "the use was performed, and its output can no longer be released"
    );
    assert!(lost["reply"]["result"].is_null());
    let mismatch = post(config, &late, "secret.use", cancel(space, second, 1, 43)).await;
    assert_eq!(mismatch["reply"]["outcome"], "cas-conflict");
    answers.push(mismatch);
    let fresh = curl(config, &one, space, first, 4).await;
    assert_eq!(fresh["reply"]["outcome"], "unsupported-for-recipient");
    answers.extend([lost, fresh]);
    answers.push(withdraw(config, a).await);
    let mut canaries = std::mem::take(&mut *destination.seen.lock().unwrap());
    assert_eq!(canaries.len(), 5);
    assert!(canaries[0].value() != canaries[1].value());
    canaries.extend(carried);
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

// Refuse the first retirement on every pass. All other calls reach the pinned custodian.
struct Refusing {
    client: custodian::remote::RemoteClient,
    digest: [u8; 32],
    attempts: Mutex<Vec<SecretHandleId>>,
    registration_error: Mutex<Option<rtk_types::Outcome>>,
}
impl rtk_sdk::secret_driver::Gate for Refusing {
    async fn ask(
        &self,
        call: custodian::protocol::GateCall,
    ) -> rtk_sdk::Result<custodian::protocol::GateAnswer> {
        use custodian::protocol::{GateAnswer, GateCall};
        if matches!(&call, GateCall::RegisterCell { .. })
            && let Some(error) = self.registration_error.lock().unwrap().take()
        {
            return Ok(GateAnswer::Refused(error));
        }
        if let GateCall::Retire { handle, .. } = &call {
            let mut seen = self.attempts.lock().unwrap();
            seen.push(*handle);
            if seen.first() == Some(handle) {
                return Ok(GateAnswer::Refused(rtk_types::Outcome::PolicyDenied));
            }
        }
        Ok(self.client.call(call, Some(self.digest)).await.unwrap().0)
    }
}

/// The class holds while it is checked again, goes with what it rested on, and comes back once that is
/// repaired and published.
pub async fn refresh(mut env: super::Env) {
    use super::group;
    use custodian::protocol::{GateAnswer, GateCall};
    use rtk_types::CustodianClass::{Sc1, Sc3};
    let group::Group {
        broker,
        pki,
        member,
        client,
        ..
    } = Box::pin(group::start(&mut env)).await;
    let endpoint = &member.endpoint;
    let (destination, network) = Destination::start(&pki).await;
    let remote = Box::pin(Remote::start(&pki, endpoint, network)).await;
    let publish = async |entry| {
        let principal = rtk_kt::LookupIdentifier::Principal(member.principal);
        broker.running.kt_append(principal, entry).await;
    };
    publish(remote.entry.clone()).await;
    let open = || rtk_gateway::CustodianClient::remote(&remote.config).unwrap();

    let custody = open();
    custody.refresh(endpoint, &client).await.unwrap();
    assert_eq!(custody.class(), Sc1);
    let (arrived, release) = remote.hold_next();
    let (refreshed, ()) = tokio::join!(custody.refresh(endpoint, &client), async {
        arrived.await.unwrap();
        assert_eq!(custody.class(), Sc1, "while it is checked again");
        let cell = GateCall::RegisterCell {
            kind: custodian::CellKind::Execution,
            principal: member.principal,
            key: SigningKey::generate(&mut OsRng, KeyClass::Session).verifying_key(),
            valid_until: pki.now().saturating_add(DurationMs::from_mins(1)),
            need_bits: 0,
        };
        let answer = custody.call(&cell).await.unwrap();
        assert!(matches!(answer, GateAnswer::Cell { .. }), "{answer:?}");
        release.send(()).unwrap();
    });
    refreshed.unwrap();
    assert_eq!(custody.class(), Sc1);

    // A digestless call that starts and finishes inside the first refresh
    // has no evidence to withdraw.
    let polling = open();
    let (arrived, release) = remote.hold_next();
    let (refreshed, ()) = tokio::join!(polling.refresh(endpoint, &client), async {
        arrived.await.unwrap();
        assert_eq!(polling.class(), Sc3);
        polling.conformance().await.unwrap();
        release.send(()).unwrap();
    });
    refreshed.unwrap();
    assert_eq!(polling.class(), Sc1, "polling blocked the refresh");

    // A call that went out before the class was known does not take it away.
    let starting = open();
    let (arrived, release) = remote.hold_next();
    let (statement, ()) = tokio::join!(starting.conformance(), async {
        arrived.await.unwrap();
        starting.refresh(endpoint, &client).await.unwrap();
        assert_eq!(starting.class(), Sc1);
        release.send(()).unwrap();
    });
    statement.unwrap();
    assert_eq!(starting.class(), Sc1);

    let unmark = |on| {
        let unmarked = &remote.unmarked;
        unmarked.store(on, std::sync::atomic::Ordering::Release);
    };
    unmark(true);
    let _ = custody.refresh(endpoint, &client).await;
    assert_eq!(custody.class(), Sc3);
    unmark(false);
    let _ = custody.refresh(endpoint, &client).await;
    // The repair has a certificate of its own, which the authority publishes.
    let entry = endpoint.kt_entry(Some(remote.entry.clone()), 2).await;
    if let Some(entry) = entry.unwrap() {
        publish(entry).await;
    }
    custody.refresh(endpoint, &client).await.unwrap();
    assert_eq!(custody.class(), Sc1);

    // A remote observation made before a change can arrive after a new one.
    let (arrived, release) = remote.hold_next();
    let (late, ()) = tokio::join!(custody.refresh(endpoint, &client), async {
        arrived.await.unwrap();
        unmark(true);
        custody.conformance().await.unwrap();
        assert_eq!(custody.class(), Sc3);
        // The peer also checks placement after the pause. Let both checks
        // of the older request succeed without starting a new refresh.
        unmark(false);
        release.send(()).unwrap();
    });
    late.unwrap();
    assert_eq!(
        custody.class(),
        Sc3,
        "older evidence undid a newer withdrawal"
    );
    custody.refresh(endpoint, &client).await.unwrap();
    assert_eq!(custody.class(), Sc1);
    unmark(true);
    let (arrived, release) = remote.hold_next();
    let (old, ()) = tokio::join!(custody.conformance(), async {
        arrived.await.unwrap();
        unmark(false);
        custody.refresh(endpoint, &client).await.unwrap();
        assert_eq!(custody.class(), Sc1);
        release.send(()).unwrap();
    });
    old.unwrap();
    assert_eq!(custody.class(), Sc1, "a late withdrawal undid the repair");
    client.close().await;
    broker.stop().await;
    remote.close().await;
    destination.close().await;
}

pub async fn retirement(mut env: super::Env) {
    use super::group;
    let group::Group {
        broker,
        pki,
        member,
        client,
        space,
    } = Box::pin(group::start(&mut env)).await;
    let connection = group::broker_enrollment::connection(&env, &broker, &pki);
    let sender = Box::pin(group::broker_enrollment::enroll(
        &broker,
        &pki,
        &connection,
        816,
        rtk_types::KeyCustody::PrincipalHeld,
    ))
    .await;
    let sending = Box::pin(group::enroll(
        &env, &broker, &pki, &member, &client, space, &sender,
    ))
    .await;
    group::allow_gifts(&member, &client, space, &sender).await;
    let endpoint = &member.endpoint;
    let (destination, network) = Destination::start(&pki).await;
    let remote = Box::pin(Remote::start(&pki, endpoint, network)).await;
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(member.principal),
            remote.entry.clone(),
        )
        .await;
    let source = connection.kt_source(pki.clock.clone()).unwrap();
    endpoint
        .refresh_principal_kt(&source, member.principal)
        .await
        .unwrap();
    let gate = Refusing {
        client: remote.config.open().unwrap().0,
        digest: remote.peer.statement().unwrap().statement.digest().unwrap(),
        attempts: Mutex::default(),
        registration_error: Mutex::default(),
    };
    let send = async |id| {
        Box::pin(give(
            &remote,
            &destination,
            &member,
            (&sender, &sending),
            space,
            id,
            2,
        ))
        .await
    };
    let receive = async || {
        client.refresh_authority().await.unwrap();
        Box::pin(endpoint.receive_gateway_secrets(&gate, remote.peer.identity(), &source)).await
    };
    let first = send(31).await;
    let second = send(32).await;
    eventually(endpoint, || async {
        receive().await.unwrap();
        endpoint.gateway_secret(space, first).await.is_ok()
            && endpoint.gateway_secret(space, second).await.is_ok()
    })
    .await;
    // A refusal before the use stays final, but a temporary failure at
    // the very same step leaves the same request available for retry.
    use rtk_types::{HasOutcome, Outcome};
    let gift = endpoint.gateway_secret(space, first).await.unwrap().gift;
    let scope = rtk_sdk::DelegateScope {
        space,
        threads: [endpoint.space_position(space).await.unwrap().main_thread].into(),
        rights: [rtk_policy::Right::new("read").unwrap()].into(),
        expires: endpoint.now().saturating_add(DurationMs::from_mins(10)),
        secrets: [first].into(),
    };
    let run = async |key| {
        let input = serde_json::from_value(cancel(space, first, key, 42)).unwrap();
        Box::pin(endpoint.use_gateway_secret(
            &client,
            &source,
            &gate,
            PrincipalId::from_bytes([151; 16]),
            [11; 32],
            scope.clone(),
            gift,
            input,
        ))
        .await
        .map_err(|error| error.outcome())
    };
    *gate.registration_error.lock().unwrap() = Some(Outcome::PolicyDenied);
    for _ in 0..2 {
        assert_eq!(run(1).await.err(), Some(Outcome::PolicyDenied));
    }
    *gate.registration_error.lock().unwrap() = Some(Outcome::TargetUnavailable);
    assert_eq!(run(2).await.err(), Some(Outcome::TargetUnavailable));
    assert!(gate.registration_error.lock().unwrap().is_none());
    assert!(destination.seen.lock().unwrap().is_empty());
    run(2).await.unwrap();
    assert!(destination.seen.lock().unwrap().pop().is_some());

    // Two failed TLS handshakes leave a journaled attempt but no HTTP call.
    // The next attempt is definitely refused. The gateway reads that same
    // refusal from the journal when it cannot release a result.
    use rtk_sdk::secret_driver::bound;
    use std::sync::atomic::Ordering;
    destination.handshake_failures.store(2, Ordering::SeqCst);
    assert_eq!(run(3).await.err(), Some(Outcome::TargetUnavailable));
    assert_eq!(destination.handshake_failures.load(Ordering::SeqCst), 0);
    *gate.registration_error.lock().unwrap() = Some(Outcome::PolicyDenied);
    assert_eq!(run(3).await.err(), Some(Outcome::PolicyDenied));
    let request = bound::gateway_request(
        [11; 32],
        PrincipalId::from_bytes([151; 16]),
        space,
        RequestId::from_bytes([3; 16]),
    )
    .unwrap();
    let runner = rtk_sdk::EffectRunner::new(endpoint.clone());
    assert_eq!(
        runner.known_attempts(space, request).await.unwrap().len(),
        2
    );
    assert!(destination.seen.lock().unwrap().is_empty());
    assert_eq!(
        bound::recorded(&runner, space, request).await.0,
        Outcome::PolicyDenied
    );

    for handle in [first, second] {
        let gift = endpoint.gateway_secret(space, handle).await.unwrap().gift;
        sending.revoke_secret(space, handle, None).await.unwrap();
        eventually(endpoint, || async {
            client.refresh_authority().await.unwrap();
            matches!(
                endpoint.secret_standing(gift).await.unwrap(),
                rtk_sdk::SecretStanding::Ended(_)
            )
        })
        .await;
    }
    let third = send(33).await;
    eventually(endpoint, || async {
        let _ = receive().await;
        endpoint.gateway_secret(space, third).await.is_ok() && {
            let seen = gate.attempts.lock().unwrap();
            seen.contains(&first) && seen.contains(&second)
        }
    })
    .await;
    let refused = gate.attempts.lock().unwrap()[0];
    gate.attempts.lock().unwrap().clear();
    assert!(receive().await.is_err());
    assert_eq!(*gate.attempts.lock().unwrap(), [refused]);
    for handle in [first, second] {
        assert!(endpoint.gateway_secret(space, handle).await.is_err());
    }
    sending.close().await;
    client.close().await;
    broker.stop().await;
    remote.close().await;
    destination.close().await;
}
