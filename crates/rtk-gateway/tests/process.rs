//! Standalone gateway/custodian processes and naive HTTP clients against the real TLS broker.
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
use common::*;
#[path = "support/gateway_use.rs"]
mod gateway_use;
#[path = "support/group.rs"]
mod group;
#[path = "support/issuer.rs"]
mod issuer;
#[path = "support/link_fixture.rs"]
mod link_fixture;
#[path = "support/remote.rs"]
mod remote;
#[cfg(feature = "acme")]
#[path = "support/tls_renewal.rs"]
mod tls_renewal;
use rtk_crypto::{KeyClass, KeyStore, SeededRng, SigningKey};
use rtk_gateway::{
    DelegateRegistration,
    launch::{DelegateFile, GatewayConfig},
};
use rtk_proto::{DerivativeValue, Payload, TextPayload};
use rtk_sdk::services::http_signatures;
use rtk_sdk::{BrokerClient, Compose};
use rtk_types::DurationMs;
use rtk_types::KeyCustody;
use std::{path::Path, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

#[test]
fn an_unknown_use_keeps_its_reason_without_claiming_a_refusal() {
    use rtk_sdk::{EffectOutcome, SdkError, secret_driver::bound};
    use rtk_types::{Outcome, UnknownReason};

    for reason in [None, Some(UnknownReason::EvidenceGap)] {
        let ended = EffectOutcome::OutcomeUnknown { reason };
        let outcome = bound::projection(ended).unwrap_err();
        let sdk = rtk_gateway::Error::from(SdkError::Outcome(outcome.clone()));
        for error in [sdk, rtk_gateway::Error::from(outcome)] {
            assert_eq!(error.outcome, Outcome::OutcomeUnknown { reason });
            assert_eq!(error.reason, "whether the operation took effect is unknown");
        }
    }
}

fn json(path: &Path, value: &impl serde::Serialize) {
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}
fn private(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    rtk_crypto::private_fs::create(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}
/// Record who operates the gateway, as its operator does before the first start.
async fn declare(config: &Path, infrastructure: &str) -> serde_json::Value {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk-gateway"))
        .arg("declare")
        .arg(config)
        .args(["gateway test operator", infrastructure])
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn gateway_log(config: &Path) -> std::fs::File {
    // Keep evidence across every restart, including the pre-custody session.
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(config.with_extension("stderr"))
        .unwrap()
}

async fn start_managed(path: &Path) -> tokio::process::Child {
    let device = declare(path, "gateway account").await["device"].clone();
    let config = rtk_gateway::launch::load(path).unwrap();
    let mut managed = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk-gateway"))
        .arg("managed")
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(gateway_log(path))
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    use rtk_sdk::services::api::{Request as ManagementRequest, dto};
    let started = managed_call(
        managed.stdin.as_mut().unwrap(),
        managed.stdout.as_mut().unwrap(),
        ManagementRequest::GatewayStart(dto::GatewayRequest {
            operator: "gateway test operator".into(),
            infrastructure: "gateway account".into(),
            custodian: serde_json::from_value(device).unwrap(),
            listen: config.listen,
        }),
    )
    .await;
    assert_eq!(started["reply"]["status"], "completed", "{started}");
    managed
}

// A managed pipe gives Windows tests an acknowledged shutdown without
// sending a console interrupt to unrelated processes.
#[cfg(windows)]
async fn start(config: &Path) -> tokio::process::Child {
    start_managed(config).await
}
#[cfg(not(windows))]
use start_standalone as start;
async fn start_standalone(config: &Path) -> tokio::process::Child {
    start_with_class(config, rtk_types::CustodianClass::Sc3).await
}
const STARTUP: Duration = Duration::from_secs(60);
fn startup_refusal(log: &[u8], start: usize) -> Option<(serde_json::Value, serde_json::Value)> {
    log.get(start..)?
        .rsplit(|byte| *byte == b'\n')
        .find_map(|line| {
            let event = serde_json::from_slice::<serde_json::Value>(line).ok()?;
            if event.get("warning").is_some() {
                return None;
            }
            Some((event.get("outcome")?.clone(), event.get("reason")?.clone()))
        })
}

async fn start_with_class(
    config: &Path,
    expected: rtk_types::CustodianClass,
) -> tokio::process::Child {
    let stderr = gateway_log(config);
    let start = usize::try_from(stderr.metadata().unwrap().len()).unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk-gateway"))
        .arg("run")
        .arg(config)
        .stdout(std::process::Stdio::piped())
        .stderr(stderr)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut line = String::new();
    let n = tokio::time::timeout(
        STARTUP,
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut line),
    )
    .await
    .unwrap()
    .unwrap();
    if n == 0 {
        let status = child.wait().await.unwrap();
        let log = std::fs::read(config.with_extension("stderr")).unwrap();
        let diagnostic = startup_refusal(&log, start);
        panic!("gateway failed to start: {status}, {diagnostic:?}");
    }
    let ready: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert!(ready["listening"].is_string());
    assert_eq!(ready["enforcement"], "X0");
    assert_eq!(ready["operator_holds_secret_values"], true);
    assert_eq!(ready["custodian"], serde_json::json!(expected));
    child
}
async fn stop_standalone(state: &Path, mut child: tokio::process::Child) {
    use rtk_sdk::services::api::{Request, dto};
    let answer = rtk_gateway::control::call(state, &Request::GatewayStop(dto::Empty {}))
        .await
        .unwrap();
    assert_eq!(answer["reply"]["status"], "completed");
    assert!(
        tokio::time::timeout(Duration::from_secs(30), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}
async fn stop(mut child: tokio::process::Child) {
    #[cfg(windows)]
    {
        use rtk_sdk::services::api::{Request, dto};
        let reply = managed_call(
            child.stdin.as_mut().unwrap(),
            child.stdout.as_mut().unwrap(),
            Request::GatewayStop(dto::Empty {}),
        )
        .await;
        assert_eq!(reply["reply"]["status"], "completed", "{reply}");
    }
    #[cfg(not(windows))]
    {
        let pid = child.id().unwrap();
        tokio::process::Command::new("kill")
            .args(["-INT", &pid.to_string()])
            .status()
            .await
            .unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(30), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}
async fn raw_headers(
    addr: std::net::SocketAddr,
    ca: &rtk_testkit::TestCa,
    headers: &str,
) -> common::Tls {
    let mut tls = common::tls_connect(addr, ca).await;
    tls.write_all(headers.as_bytes()).await.unwrap();
    tls
}
async fn raw_reply(mut tls: common::Tls) -> String {
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if tls.read_buf(&mut bytes).await.unwrap() == 0 {
                break;
            }
            if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&bytes[..end]);
                let length = headers.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                });
                if length.is_some_and(|length| bytes.len() >= end + 4 + length) {
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    String::from_utf8(bytes).unwrap()
}
async fn managed_call(
    input: &mut tokio::process::ChildStdin,
    output: &mut tokio::process::ChildStdout,
    request: rtk_sdk::services::api::Request,
) -> serde_json::Value {
    let operation = request.operation();
    let bytes = serde_json::to_vec(&request).unwrap();
    rtk_sdk::services::ipc::write_frame(input, &bytes, rtk_sdk::services::api::dto::MAX_JSON_BYTES)
        .await
        .unwrap();
    let bytes = tokio::time::timeout(
        Duration::from_secs(55),
        rtk_sdk::services::ipc::read_frame(output, rtk_sdk::services::api::dto::MAX_JSON_BYTES),
    )
    .await
    .unwrap()
    .unwrap();
    operation.spec().validate_response(&bytes).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
async fn http(
    network: &rtk_net::Network,
    url: String,
    body: Option<serde_json::Value>,
    authorization: Option<&str>,
    signature: Option<(&http_signatures::HolderKey, &str, &str)>,
) -> rtk_net::HttpResponse {
    let method = if body.is_some() {
        http::Method::POST
    } else {
        http::Method::GET
    };
    let bytes = Zeroizing::new(
        body.map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default(),
    );
    let mut headers = http::HeaderMap::new();
    if let Some(token) = authorization {
        headers.insert("authorization", token.parse().unwrap());
    }
    headers.insert("accept", "text/plain".parse().unwrap());
    if let Some((key, id, nonce)) = signature {
        let uri = url.parse().unwrap();
        let now = common::now();
        let mut proof = http_signatures::sign(
            &http_signatures::Request {
                method: &method,
                uri: &uri,
                headers: &headers,
                body: &bytes,
            },
            key,
            id,
            nonce,
            now,
            now.saturating_add(DurationMs::from_mins(4)),
        )
        .unwrap();
        if nonce == "missing-expires" {
            proof.signature_input = proof
                .signature_input
                .split(';')
                .filter(|part| !part.starts_with("expires="))
                .collect::<Vec<_>>()
                .join(";");
        }
        proof.insert_into(&mut headers).unwrap();
    }
    let mut request =
        rtk_net::HttpRequest::new(method, rtk_net::Destination::parse(&url).unwrap(), bytes);
    request.headers = headers;
    let response = network
        .send(
            request,
            rtk_net::Limits {
                response_bytes: 4 * 1024 * 1024,
                request_bytes: 2 * 1024 * 1024,
                absolute: DurationMs::from_secs(60),
                ..Default::default()
            },
            rtk_net::SendProgress::default(),
        )
        .await
        .unwrap();
    fn check(value: &serde_json::Value) {
        if let Some(name) = value.get("operation").and_then(|v| v.as_str()) {
            let operation: rtk_sdk::services::api::OperationId = name.parse().unwrap();
            operation
                .spec()
                .validate_response(&serde_json::to_vec(value).unwrap())
                .unwrap_or_else(|error| panic!("invalid {name} response: {error}; {value}"));
        }
    }
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&response.body) {
        check(&value);
        check(&value["result"]["structuredContent"]);
        check(&value["result"]["parts"][0]["data"]);
    }
    if response
        .headers
        .get("content-type")
        .is_some_and(|v| v == "text/event-stream")
    {
        for line in String::from_utf8_lossy(&response.body).lines() {
            if let Some(value) = line.strip_prefix("data: ")
                && let Ok(value) = serde_json::from_str(value)
            {
                check(&value);
            }
        }
    }
    response
}
async fn scenario(mut env: Env) {
    let group::Group {
        broker,
        pki,
        member,
        client,
        space,
    } = group::start(&mut env).await;
    let operator: rtk_types::OperatingParty = "gateway test operator".parse().unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let connection = group::broker_enrollment::connection(&env, &broker, &pki);
    let enroll = async |seed| {
        group::broker_enrollment::enroll(
            &broker,
            &pki,
            &connection,
            seed,
            KeyCustody::PrincipalHeld,
        )
        .await
    };
    let sender = enroll(816).await;
    let second = enroll(817).await;
    let third = enroll(818).await;
    sdk::introduce(&sender, &third).await;
    sdk::introduce(&second, &third).await;
    sdk::introduce(&sender, &second).await;
    let enroll_author = async |author: &sdk::Member| {
        group::enroll(&env, &broker, &pki, &member, &client, space, author).await
    };
    let third_client = enroll_author(&third).await;
    let second_client = enroll_author(&second).await;
    let sender_client = enroll_author(&sender).await;
    let mut hidden = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "view once must not block later delivery".into(),
            supersedes: None,
        }),
    );
    hidden.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    let hidden = sender.endpoint.send(hidden).await.unwrap();
    sender_client.wait_accepted(hidden, WAIT).await.unwrap();
    let hidden = sender.endpoint.sent_ref(hidden).await.unwrap();
    let custodian = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::OsRng);
    let secret = sender
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Secret(rtk_proto::SecretPayload {
                handle: rtk_types::SecretHandle::new(
                    rtk_types::SecretHandleId::from_bytes([93; 16]),
                    "inbox secret handle".into(),
                    rtk_types::SecretKind::Token,
                    Vec::new(),
                    None,
                    pki.now().saturating_add(DurationMs::from_mins(20)),
                    Vec::new(),
                ),
                envelopes: vec![rtk_proto::SecretEnvelope {
                    device: member.device,
                    custodian_key: custodian.public_key(),
                    envelope: rtk_crypto::hpke_seal(
                        &custodian.public_key(),
                        b"inbox fixture",
                        b"",
                        b"opaque fixture value",
                    )
                    .unwrap(),
                }],
                policy: vec![1, 2, 3],
                authority: None,
            }),
        ))
        .await
        .unwrap();
    sender_client.wait_accepted(secret, WAIT).await.unwrap();
    let secret = sender.endpoint.sent_ref(secret).await.unwrap();
    // Work from another member, with arguments a delegate has to be able to read (§6.4).
    let asked_arguments = serde_json::json!({"path": "src/lib.rs", "depth": 2, "strict": true});
    let capability = sender
        .endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(10))
        .await
        .unwrap();
    let (asked, asked_request) = sender
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space,
            thread,
            op: "send".into(),
            args: sender
                .endpoint
                .encode_arguments("send", &asked_arguments)
                .unwrap(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: rtk_types::WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    sender_client.wait_accepted(asked, WAIT).await.unwrap();
    let asked = sender.endpoint.sent_ref(asked).await.unwrap();
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "R1 source content".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.snapshot = DerivativeValue::Allow;
    let source = sender.endpoint.send(compose).await.unwrap();
    sender_client.wait_accepted(source, WAIT).await.unwrap();
    let source = sender.endpoint.sent_ref(source).await.unwrap();
    sdk::eventually(&member.endpoint, || async {
        member.endpoint.inbox_entry(source).await.unwrap().is_some()
    })
    .await;
    assert!(member.endpoint.inbox_entry(hidden).await.unwrap().is_some());
    assert!(member.endpoint.inbox_entry(secret).await.unwrap().is_some());
    sdk::eventually(&second.endpoint, || async {
        second.endpoint.inbox_entry(source).await.unwrap().is_some()
    })
    .await;
    sdk::confirm_growth(&second, space).await;
    sdk::eventually(&third.endpoint, || async {
        third.endpoint.inbox_entry(source).await.unwrap().is_some()
    })
    .await;
    sdk::confirm_growth(&third, space).await;
    let mut update = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "Another author's update".into(),
            supersedes: None,
        }),
    );
    update.derivative_policy.snapshot = DerivativeValue::Allow;
    let update = second.endpoint.send(update).await.unwrap();
    second_client.wait_accepted(update, WAIT).await.unwrap();
    let update = second.endpoint.sent_ref(update).await.unwrap();
    sdk::eventually(&member.endpoint, || async {
        member.endpoint.inbox_entry(update).await.unwrap().is_some()
    })
    .await;
    // A weekend of consecutive positions, between two readable updates.
    // Keep the exact references from the sender, independently of inbox order.
    let mut withheld = vec![asked, source];
    for i in 0..300 {
        let mut note = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: format!("Weekend note {i}"),
                supersedes: None,
            }),
        );
        note.derivative_policy.snapshot = DerivativeValue::Allow;
        let id = sender.endpoint.send(note).await.unwrap();
        sender_client.wait_accepted(id, WAIT).await.unwrap();
        withheld.push(sender.endpoint.sent_ref(id).await.unwrap());
    }
    let mut last = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "Monday update".into(),
            supersedes: None,
        }),
    );
    last.derivative_policy.snapshot = DerivativeValue::Allow;
    let last = second.endpoint.send(last).await.unwrap();
    second_client.wait_accepted(last, WAIT).await.unwrap();
    let monday = second.endpoint.sent_ref(last).await.unwrap();
    sdk::eventually(&member.endpoint, || async {
        member.endpoint.inbox_entry(monday).await.unwrap().is_some()
    })
    .await;
    let other_thread = sender
        .endpoint
        .create_thread(space, "outside the registration thread".into())
        .await
        .unwrap();
    let mut other = Compose::new(
        space,
        other_thread,
        Payload::Text(TextPayload {
            text: "must never be disclosed through this registration".into(),
            supersedes: None,
        }),
    );
    other.audience = rtk_proto::Audience::Principals([member.principal, sender.principal].into());
    other.derivative_policy.snapshot = DerivativeValue::Allow;
    let other = sender.endpoint.send(other).await.unwrap();
    sender_client.wait_accepted(other, WAIT).await.unwrap();
    let other = sender.endpoint.sent_ref(other).await.unwrap();
    sdk::eventually(&member.endpoint, || async {
        member
            .endpoint
            .history_entry(other)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    member
        .endpoint
        .apply_burn_feed(space, Vec::new(), pki.burn_head(space, monday.seq))
        .await
        .unwrap();
    // A receipt by the member does not consume a delegate's pending read.
    member.endpoint.dispatch(source).await.unwrap();
    member.endpoint.acknowledge(source).await.unwrap();
    let key = http_signatures::HolderKey::generate(&mut rtk_crypto::OsRng);
    let holder = rtk_crypto::VerifyingKey::from_bytes(&key.public_key().to_bytes()).unwrap();
    let token = member
        .endpoint
        .grant_capability(
            space,
            holder,
            ["read", "send", "claim", "request:root"]
                .into_iter()
                .map(|r| rtk_policy::Right::new(r).unwrap())
                .collect(),
            DurationMs::from_mins(20),
        )
        .await
        .unwrap();
    let authorization = format!("Bearer {}", data_encoding::BASE64URL_NOPAD.encode(&token.0));
    let delegate = rtk_types::PrincipalId::from_bytes([81; 16]);
    let key_id = delegate.to_string();
    let bearer_token = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            ["read", "send"]
                .into_iter()
                .map(|r| rtk_policy::Right::new(r).unwrap())
                .collect(),
            DurationMs::from_mins(20),
        )
        .await
        .unwrap();
    let bearer_header = format!(
        "Bearer {}",
        data_encoding::BASE64URL_NOPAD.encode(&bearer_token.0)
    );
    let port = rtk_testkit::free_port();
    let origin = format!("https://127.0.0.1:{port}");
    let stores = Stores::main(&env);
    let signer = member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    // No role holds the right to make web links until it is given (§13.8).
    let web = [rtk_policy::Right::new("link:create:L3").unwrap()];
    let given = member
        .endpoint
        .extend_authority(&client, space, member.principal, web.into())
        .await
        .unwrap();
    client.wait_accepted(given, WAIT).await.unwrap();
    let mut created_links = Vec::new();
    for (n, mode) in [
        (88, rtk_links::RetrievalMode::Repeatable),
        (89, rtk_links::RetrievalMode::Once),
        // Never imported: ended by its creator below.
        (90, rtk_links::RetrievalMode::Repeatable),
    ] {
        let pair = match env.backend {
            Backend::Sqlite => {
                link_fixture::create(
                    &rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap(),
                    &rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap(),
                    &member.endpoint,
                    &client,
                    &signer,
                    broker.id,
                    source,
                    thread,
                    &origin,
                    operator.as_str(),
                    mode,
                    n,
                )
                .await
            }
            Backend::Postgres => {
                let pg = env.pg.as_ref().unwrap();
                let primary =
                    rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 8))
                        .await
                        .unwrap();
                let journal = rtk_store_pg::PostgresJournalStore::from_pool(
                    pg.pool(&stores.evidence, 8),
                    &primary,
                )
                .await
                .unwrap();
                link_fixture::create(
                    &primary,
                    &journal,
                    &member.endpoint,
                    &client,
                    &signer,
                    broker.id,
                    source,
                    thread,
                    &origin,
                    operator.as_str(),
                    mode,
                    n,
                )
                .await
            }
        };
        created_links.push(pair);
    }
    client.register_endpoint_state().await.unwrap();
    // The creator inspects and ends an L3 link through the ordinary link operations.
    let (spare, _) = created_links.pop().unwrap();
    let ended = spare.statement.record.declaration().link;
    client.revoke_link(space, ended).await.unwrap();
    let summary = client.link_get(space, ended, origin.clone()).await.unwrap();
    assert_eq!(summary.state, rtk_links::machine::State::Revoked);
    // A refused import must not turn a recorded disclosure into a live link.
    // Repeating a signed import after that refusal must count exactly one link.
    let (creation, header) = &created_links[0];
    let mut changed = creation.clone();
    changed.statement.sealed_declaration.push(1);
    let inventory = || member.endpoint.space_inventories(space);
    let before = inventory().await.unwrap().exported.live;
    let rejected = client.import_gateway_link(changed, header.clone()).await;
    assert!(
        matches!(rejected, Err(ref error) if rtk_types::HasOutcome::outcome(error) == rtk_types::Outcome::SignatureInvalid)
    );
    assert_eq!(inventory().await.unwrap().exported.live, before);
    for _ in 0..2 {
        client
            .import_gateway_link(creation.clone(), header.clone())
            .await
            .unwrap();
        assert_eq!(
            inventory().await.unwrap().exported.live.get("link"),
            Some(&1)
        );
    }
    group::allow_gifts(&member, &client, space, &sender).await;
    let elsewhere = group::space(&pki, &member, &client).await;
    let made_in = gateway_use::source(&pki, (&sender, &sender_client)).await;
    client.close().await;
    let (destination, network_config) = gateway_use::Destination::start(&pki).await;
    let remote = Box::pin(remote::Remote::start(
        &pki,
        &member.endpoint,
        network_config,
    ))
    .await;
    let state = sdk::process::snapshot(&member, pki.now());
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    rtk_sdk::services::ipc::ensure_secure_socket_dir(state.path().join("endpoint-keys")).unwrap();
    std::fs::rename(
        state.path().join("machine-key"),
        state.path().join("endpoint-keys/machine.key"),
    )
    .unwrap();
    std::fs::rename(
        state.path().join("keys"),
        state.path().join("endpoint-keys/keys"),
    )
    .unwrap();
    std::fs::rename(
        state.path().join("keys.params"),
        state.path().join("endpoint-keys/keys.params"),
    )
    .unwrap();
    let path = |name: &str| state.path().join(name);
    std::fs::write(path("connection.toml"), connection.to_toml().unwrap()).unwrap();
    let cert = env.ca.issue_localhost();
    std::fs::write(path("server.crt"), cert.cert_pem()).unwrap();
    private(&path("server.key"), cert.key_pem().as_bytes());
    private(&path("delegate.token"), &token.0);
    let mut config = GatewayConfig {
        custodian: None,
        acme: None,
        state: state.path().to_owned(),
        listen: format!("127.0.0.1:{port}").parse().unwrap(),
        origin: origin.clone(),
        tls_certificate: path("server.crt"),
        tls_key: path("server.key"),
        connection: path("connection.toml"),
        links: Vec::new(),
        delegates: vec![DelegateFile {
            registration: DelegateRegistration {
                gifts: Vec::new(),
                principal: delegate,
                holder,
                signature_key: Some(holder.to_bytes()),
                space,
                threads: [thread].into(),
                rights: Default::default(),
                assistant: None,
                services: vec!["scripted fetch client".into()],
                expires: None,
            },
            token_file: path("delegate.token"),
        }],
        release_trust: None,
        examinations: Vec::new(),
        oauth: None,
    };
    private(&path("bearer.token"), &bearer_token.0);
    let issuer = issuer::start(
        state.path(),
        &origin,
        vec![rtk_gateway::OAuthClient {
            client: "connector".into(),
            subject: None,
            principal: rtk_types::PrincipalId::from_bytes([85; 16]),
            space,
            threads: vec![thread],
            rights: vec![rtk_policy::Right::new("read").unwrap()],
            assistant: None,
            services: vec![rtk_sdk::services::api::dto::DelegateService {
                name: "scripted connector".into(),
                operator: "Example Connector".parse().unwrap(),
                infrastructure: None,
            }],
        }],
    )
    .await;
    config.oauth = Some(issuer.config.clone());
    let no_claim_token = member
        .endpoint
        .grant_capability(
            space,
            holder,
            ["read", "send"]
                .into_iter()
                .map(|right| rtk_policy::Right::new(right).unwrap())
                .collect(),
            DurationMs::from_mins(20),
        )
        .await
        .unwrap();
    let no_claim_header = format!(
        "Bearer {}",
        data_encoding::BASE64URL_NOPAD.encode(&no_claim_token.0)
    );
    private(&path("no-claim.token"), &no_claim_token.0);
    // Expire these registrations before the longer-lived signed capability.
    let expires = pki.now().saturating_add(DurationMs::from_mins(15));
    config.delegates.push(DelegateFile {
        registration: DelegateRegistration {
            gifts: Vec::new(),
            expires: Some(expires),
            ..config.delegates[0].registration.clone()
        },
        token_file: path("no-claim.token"),
    });
    let bearer_principal = rtk_types::PrincipalId::from_bytes([84; 16]);
    config.delegates.push(DelegateFile {
        registration: DelegateRegistration {
            gifts: Vec::new(),
            principal: bearer_principal,
            holder: member.endpoint.device_key(),
            signature_key: None,
            space,
            threads: [thread].into(),
            rights: Default::default(),
            assistant: None,
            services: vec!["scripted R1 fetch client".into()],
            expires: Some(expires),
        },
        token_file: path("bearer.token"),
    });
    for (index, (creation, credential)) in created_links.iter().enumerate() {
        let creation_path = path(&format!("link-{index}.json"));
        json(&creation_path, creation);
        let credential_path = path(&format!("link-{index}.credential"));
        private(&credential_path, credential.as_bytes());
        config.links.push(rtk_gateway::launch::LinkFile {
            creation: creation_path,
            credential: credential_path,
            assistant: None,
            services: vec!["scripted R1 fetch client".into()],
        });
    }
    json(&path("config.json"), &config);
    let handoffs = state.path().join("delegate-handoffs");
    rtk_sdk::services::ipc::ensure_secure_socket_dir(&handoffs).unwrap();
    private(&handoffs.join("expired"), &[1, 2, 3]);
    private(
        &handoffs.join("expired.expires"),
        &rtk_codec::to_vec(&rtk_types::Timestamp::UNIX_EPOCH).unwrap(),
    );
    private(
        &handoffs.join("retrieved.expires"),
        &rtk_codec::to_vec(&rtk_types::Timestamp::UNIX_EPOCH).unwrap(),
    );
    #[cfg(windows)]
    rtk_crypto::private_fs::directory(state.path()).unwrap();
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(state.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0,
        "snapshot directory must be private"
    );
    json(&path("config.json"), &config);
    let refused = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk-gateway"))
        .arg("run")
        .arg(path("config.json"))
        .output()
        .await
        .unwrap();
    assert!(!refused.status.success());
    let refusal: serde_json::Value = serde_json::from_slice(&refused.stderr).unwrap();
    assert_eq!(refusal["outcome"], "policy-denied");
    assert_eq!(
        refusal["reason"],
        "operator-and-infrastructure declaration required"
    );
    declare(&path("config.json"), "gateway account").await;
    let child = start(&path("config.json")).await;
    std::fs::write(path("curl-ca.pem"), env.ca.cert_pem()).unwrap();
    gateway_use::floor(&config, &bearer_header, space).await;
    tokio::time::timeout(Duration::from_secs(20), async {
        while handoffs.join("expired").exists() || handoffs.join("retrieved.expires").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(!handoffs.join("expired.expires").exists());
    // An invalid bearer path makes a sweep fail. It must not stop the listener or the
    // periodic refresh task, and a later pass must remove the marker after recovery.
    std::fs::create_dir(handoffs.join("unremovable")).unwrap();
    private(
        &handoffs.join("unremovable.expires"),
        &rtk_codec::to_vec(&rtk_types::Timestamp::UNIX_EPOCH).unwrap(),
    );
    tokio::time::sleep(Duration::from_secs(6)).await;
    let sweep_network = sdk::loopback_network(&env.ca, pki.clock.clone(), &[port]);
    assert_eq!(
        http(&sweep_network, format!("{origin}/"), None, None, None)
            .await
            .status,
        200,
        "handoff cleanup failure must leave the gateway serving"
    );
    std::fs::remove_dir(handoffs.join("unremovable")).unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        while handoffs.join("unremovable.expires").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // Stop publication before checking that the authors see exactly what the
    // gateway signed, including the independently provisioned OAuth connector.
    stop(child).await;
    let connector = issuer.config.clients[0].principal;
    rtk_testkit::logged();
    for (author, connection) in [
        (&sender, &sender_client),
        (&second, &second_client),
        (&third, &third_client),
    ] {
        let read = connection.read_through(space, WAIT).await;
        let seen = author.endpoint.gateway_inventories(space).await.unwrap();
        if read.is_err()
            || !seen.iter().any(|inventory| {
                inventory
                    .declaration
                    .statement
                    .destinations
                    .iter()
                    .any(|d| d.name == "scripted connector")
            })
        {
            for row in rtk_testkit::logged()
                .iter()
                .rev()
                .filter(|row| row["level"] == "warn" || row["level"] == "error")
                .take(20)
            {
                eprintln!("{} {} {}", row["step"], row["sentence"], row["outcome"]);
            }
            panic!(
                "connector absent for {} after {read:?}, client {:?}, counts {:?}",
                author.principal,
                connection.status().borrow(),
                seen.iter()
                    .map(|i| i.declaration.statement.destinations.len())
                    .collect::<Vec<_>>()
            );
        }
        let proposal = author
            .endpoint
            .propose_egress_acknowledgment(space)
            .await
            .unwrap();
        let decision = sdk::confirmed(author, proposal).await;
        let ack = author
            .endpoint
            .approve_with_ceremony(proposal, decision)
            .await
            .unwrap();
        connection.wait_accepted(ack, WAIT).await.unwrap();
    }
    let inventory_reader = state.path().join("inventory-reader");
    broker_directory(&inventory_reader);
    std::fs::copy(
        state.path().join("endpoint.db"),
        inventory_reader.join("endpoint.db"),
    )
    .unwrap();
    std::fs::copy(state.path().join("now"), inventory_reader.join("now")).unwrap();
    for (source, target) in [
        ("machine.key", "machine-key"),
        ("keys", "keys"),
        ("keys.params", "keys.params"),
    ] {
        let mut key =
            rtk_crypto::private_fs::open(state.path().join("endpoint-keys").join(source)).unwrap();
        let mut copy = rtk_crypto::private_fs::create(inventory_reader.join(target)).unwrap();
        std::io::copy(&mut key, &mut copy).unwrap();
    }
    let reader_clock = std::sync::Arc::new(rtk_env::ManualClock::new(pki.now()));
    let (gateway_endpoint, _) =
        sdk::process::open_with_pki(&inventory_reader, sdk::Pki::new(reader_clock.clone())).await;
    let inventories = gateway_endpoint.gateway_inventories(space).await.unwrap();
    assert_eq!(inventories.len(), 1);
    let inventory = &inventories[0];
    inventory
        .declaration
        .verify(&member.endpoint.device_key())
        .unwrap();
    let destinations = &inventory.declaration.statement.destinations;
    // Four gateway paths, three distinct delegates and their three fetch services.
    assert_eq!(destinations.len(), 10);
    for principal in [delegate, bearer_principal, connector] {
        assert_eq!(
            destinations
                .iter()
                .filter(|d| matches!(
                    d.kind,
                    rtk_labels::inventory::DestinationKind::Delegate { .. }
                ) && d.name.contains(&principal.to_string()))
                .count(),
            1
        );
    }
    assert_eq!(
        destinations
            .iter()
            .filter(|d| d.kind == rtk_labels::inventory::DestinationKind::Telemetry)
            .count(),
        1
    );
    assert!(destinations.iter().any(|destination| {
        matches!(
            destination.kind,
            rtk_labels::inventory::DestinationKind::Gateway
        )
    }));
    assert!(destinations.iter().any(|destination| {
        matches!(
            destination.kind,
            rtk_labels::inventory::DestinationKind::SecretCustodian {
                class: rtk_types::CustodianClass::Sc3
            }
        )
    }));
    assert!(destinations.iter().any(|destination| {
        matches!(
            destination.kind,
            rtk_labels::inventory::DestinationKind::Bridge {
                mode: rtk_proto::BridgeMode::Mirror,
                ref platform
            } if platform == "A2A"
        )
    }));
    assert!(destinations.iter().any(|destination| {
        matches!(
            destination.kind,
            rtk_labels::inventory::DestinationKind::Delegate {
                class: rtk_types::DelegateClass::Gd
            }
        ) && destination.display_name().contains("(GD)")
            && (destination.display_name().contains("signs its requests")
                || destination.display_name().contains("whoever holds it"))
    }));
    assert!(destinations.iter().any(|destination| {
        matches!(
            destination.kind,
            rtk_labels::inventory::DestinationKind::FetchService
        )
    }));
    assert!(
        inventory
            .host_parties
            .contains(&"Example Operator".parse().unwrap()),
        "the host is whoever the broker's own statement names"
    );
    for destination in destinations.iter().filter(|destination| {
        matches!(
            destination.kind,
            rtk_labels::inventory::DestinationKind::Gateway
                | rtk_labels::inventory::DestinationKind::SecretCustodian { .. }
                | rtk_labels::inventory::DestinationKind::Bridge { .. }
        )
    }) {
        assert_eq!(
            destination.placement,
            rtk_labels::inventory::Placement::Service {
                operator: Some("gateway test operator".parse().unwrap()),
                infrastructure: Some("gateway account".parse().unwrap()),
            }
        );
    }
    for name in [
        "gateway gateway test operator",
        "custodian gateway test operator",
        "scripted fetch client",
        "scripted R1 fetch client",
        "scripted connector",
    ] {
        assert!(
            destinations
                .iter()
                .any(|destination| destination.name == name),
            "missing {name}"
        );
    }
    let member_label = sender.endpoint.space_info(space).await.unwrap();
    assert_ne!(
        member_label.label,
        rtk_types::ConfidentialityLabel::HostConfidential
    );
    for recipient in [
        "gateway gateway test operator",
        "custodian gateway test operator",
        "A2A workspace \"A2A request/result adapter\" via mirror bridge",
    ] {
        assert!(
            member_label.label_text.contains(recipient),
            "missing {recipient}"
        );
    }
    // Both authors' permissions are initially stale at the gateway.
    for principal in [sender.principal, second.principal] {
        let database = rusqlite::Connection::open(state.path().join("endpoint.db")).unwrap();
        let author = rtk_codec::to_vec(&(space, principal)).unwrap();
        let held: Vec<u8> = database
            .query_row(
                "SELECT value FROM sdk_records WHERE kind='derivative-consent' AND key=?1",
                [&author],
                |row| row.get(0),
            )
            .unwrap();
        let mut held: rtk_policy::ConsentProjection = rtk_codec::from_slice(&held).unwrap();
        held.published_at = rtk_types::Timestamp::from_millis(
            pki.now().as_millis() - DurationMs::from_hours(2).as_millis(),
        );
        let changed = database
            .execute(
                "UPDATE sdk_records SET value=?2 WHERE kind='derivative-consent' AND key=?1",
                rusqlite::params![author, rtk_codec::to_vec(&held).unwrap()],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
    let child = start(&path("config.json")).await;
    let network = sdk::loopback_network(&env.ca, pki.clock.clone(), &[port]);
    // §12.9: both surfaces pass the sleeping author's messages without losing them.
    let inbox_from = async |watch: bool, cursor: serde_json::Value, wait: u64, limit: u32| {
        let page = serde_json::json!({"page":{"space":space,"cursor":cursor,"limit":limit},"wait":wait,"mentioned":false,"replied_to":false});
        let op = if watch { "inbox.watch" } else { "inbox" };
        let url = format!("{origin}/v1/operations/{op}");
        let answer = http(&network, url, Some(page), Some(&bearer_header), None).await;
        let body = std::str::from_utf8(&answer.body).unwrap();
        let data = if watch {
            assert!(body.contains("event: end"), "{body}");
            body.strip_prefix("event: response\ndata: ")
                .unwrap()
                .lines()
                .next()
                .unwrap()
        } else {
            body
        };
        let mut answer: serde_json::Value = serde_json::from_str(data).unwrap();
        assert_eq!(answer["reply"]["status"], "completed", "{answer}");
        answer["reply"]["result"].take()
    };
    // Start immediately before the last 128 weekend notes. The 129th wait
    // is Monday. Check that each renewal actually reached the gateway.
    let generation = |principal: rtk_types::PrincipalId| {
        let database = rusqlite::Connection::open(state.path().join("endpoint.db")).unwrap();
        let bytes: Vec<u8> = database
            .query_row(
                "SELECT value FROM sdk_records WHERE kind='derivative-consent' AND key=?1",
                [rtk_codec::to_vec(&(space, principal)).unwrap()],
                |row| row.get(0),
            )
            .unwrap();
        rtk_codec::from_slice::<rtk_policy::ConsentProjection>(&bytes)
            .unwrap()
            .cg
    };
    let renew = async |author: &sdk::Member, connection: &BrokerClient| {
        let previous = generation(author.principal);
        let id = author
            .endpoint
            .publish_derivative_consent(space, DerivativeValue::Allow)
            .await
            .unwrap();
        connection.wait_accepted(id, WAIT).await.unwrap();
        tokio::time::timeout(WAIT, async {
            while generation(author.principal) == previous {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    };
    let mut tail = serde_json::json!(withheld[withheld.len() - 129].seq.0.to_string());
    for _ in 0..2 {
        let page = inbox_from(false, tail, 0, 128).await;
        assert_eq!(page["messages"], serde_json::json!([]));
        tail = page["next_cursor"].clone();
    }
    renew(&second, &second_client).await;
    for poll in 0..3 {
        renew(&third, &third_client).await;
        let page = inbox_from(false, tail, 0, 128).await;
        let messages = page["messages"].as_array().unwrap();
        if poll == 1 {
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0]["message"], serde_json::json!(monday));
        } else {
            assert!(messages.is_empty(), "{page}");
        }
        tail = page["next_cursor"].clone();
    }
    // Fork from 65 old scan positions. The oldest checkpoint must expire
    // explicitly and the newest must still advance without losing its wait.
    let mut forks = Vec::new();
    for note in &withheld[2..67] {
        let start = serde_json::json!((note.seq.0 - 1).to_string());
        let page = inbox_from(false, start, 0, 1).await;
        assert!(
            page["next_cursor"]
                .as_str()
                .unwrap()
                .starts_with("withheld.")
        );
        forks.push(page["next_cursor"].clone());
    }
    let expired = http(&network,format!("{origin}/v1/operations/inbox"),
        Some(serde_json::json!({"page":{"space":space,"cursor":forks[0],"limit":1},"wait":0,"mentioned":false,"replied_to":false})),
        Some(&bearer_header),None).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&expired.body).unwrap()["reply"]["outcome"],
        "not-found"
    );
    let latest = inbox_from(false, forks.pop().unwrap(), 0, 1).await;
    assert!(
        latest["next_cursor"]
            .as_str()
            .unwrap()
            .starts_with("withheld.")
    );
    // Verify the displaced snapshots were actually reclaimed.
    {
        let database = rusqlite::Connection::open(state.path().join("gateway.db")).unwrap();
        let retained: i64 = database
            .query_row(
                "SELECT count(*) FROM inbox_checkpoints WHERE principal=?1",
                [bearer_principal.as_bytes()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained, 64);
    }
    let mut cursors = Vec::new();
    for watch in [false, true] {
        let mut cursor = serde_json::Value::Null;
        let mut visible = Vec::new();
        for _ in 0..4 {
            let page = inbox_from(watch, cursor, 0, 128).await;
            cursor = page["next_cursor"].clone();
            assert!(cursor.as_str().unwrap().len() <= 128, "{cursor}");
            visible.extend(
                page["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| m["message"].clone()),
            );
        }
        assert_eq!(visible, [update, monday].map(|m| serde_json::json!(m)));
        let still = inbox_from(watch, cursor, if watch { 0 } else { 200 }, 1).await;
        assert_eq!(still["messages"], serde_json::json!([]), "{still}");
        let waiting = still["next_cursor"].as_str().unwrap();
        assert!(
            waiting
                .strip_prefix("withheld.")
                .unwrap()
                .parse::<rtk_types::RequestId>()
                .is_ok()
        );
        cursors.push((watch, still["next_cursor"].clone()));
    }
    let signed_page = |cursor: serde_json::Value| {
        serde_json::json!({
            "page":{"space":space,"cursor":cursor,"limit":128},"wait":0,"mentioned":false,"replied_to":false
        })
    };
    let signed_inbox = format!("{origin}/v1/operations/inbox");
    let foreign = http(
        &network,
        signed_inbox.clone(),
        Some(signed_page(cursors[0].1.clone())),
        Some(&authorization),
        Some((&key, &key_id, "foreign-inbox")),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&foreign.body).unwrap()["reply"]["outcome"],
        "not-found"
    );
    let mut filtered = signed_page(cursors[0].1.clone());
    filtered["mentioned"] = serde_json::json!(true);
    let changed = http(
        &network,
        signed_inbox.clone(),
        Some(filtered),
        Some(&bearer_header),
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&changed.body).unwrap()["reply"]["outcome"],
        "not-found"
    );
    let signed = http(
        &network,
        signed_inbox.clone(),
        Some(signed_page(serde_json::Value::Null)),
        Some(&no_claim_header),
        Some((&key, &key_id, "signed-inbox")),
    )
    .await;
    let signed = serde_json::from_slice::<serde_json::Value>(&signed.body).unwrap();
    let signed_cursor = signed["reply"]["result"]["next_cursor"].clone();
    assert!(signed_cursor.as_str().unwrap().starts_with("withheld."));
    // Both readers stopped partway through retrying a backlog larger than two pages.
    stop(child).await;
    // Advance only a stopped copy of the gateway registry. The bearer loses
    // its last credential. The signed reader still has its other credential.
    {
        let copy = inventory_reader.join("gateway.db");
        std::fs::copy(state.path().join("gateway.db"), &copy).unwrap();
        let reopen = || {
            rtk_gateway::AuthStore::new(
                rtk_store::EndpointStore::open(&copy).unwrap(),
                pki.pool.clone(),
                gateway_endpoint.clone(),
            )
        };
        let retained = |principal: rtk_types::PrincipalId| -> i64 {
            rusqlite::Connection::open(&copy)
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM inbox_checkpoints WHERE principal=?1 AND space=?2",
                    rusqlite::params![principal.as_bytes(), space.as_bytes()],
                    |row| row.get(0),
                )
                .unwrap()
        };
        // A restart can renew the connector. Its credentials outlive the
        // fifteen-minute registrations whose expiry we exercise here.
        let separate = |items: Vec<DelegateRegistration>| {
            items
                .into_iter()
                .partition::<Vec<_>, _>(|r| r.principal == connector)
        };
        let (oauth, configured) = separate(reopen().registrations().await.unwrap());
        assert!(!oauth.is_empty());
        assert_eq!(configured.len(), 3);
        assert!(retained(bearer_principal) > 0);
        let shared = retained(delegate);
        assert!(shared > 0);
        reader_clock.set(expires);
        let (still_live, remaining) = separate(reopen().registrations().await.unwrap());
        assert_eq!(still_live, oauth);
        assert_eq!(remaining, [config.delegates[0].registration.clone()]);
        assert_eq!(retained(bearer_principal), 0);
        assert_eq!(retained(delegate), shared);
    }
    drop(gateway_endpoint);
    let child = start(&path("config.json")).await;
    let renewed = sender
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::Allow)
        .await
        .unwrap();
    sender_client.wait_accepted(renewed, WAIT).await.unwrap();
    assert!(withheld.windows(2).all(|pair| pair[0].seq < pair[1].seq));
    for (watch, mut cursor) in cursors {
        let mut recovered = Vec::<rtk_types::MessageRef>::new();
        for limit in [1, 128, 128, 128] {
            let page = inbox_from(watch, cursor, if watch { 0 } else { 30_000 }, limit).await;
            let messages = page["messages"].as_array().unwrap();
            assert!(
                !messages.is_empty() && messages.len() <= limit as usize,
                "{page}"
            );
            for message in messages {
                recovered.push(serde_json::from_value(message["message"].clone()).unwrap());
            }
            cursor = page["next_cursor"].clone();
            assert!(cursor.as_str().unwrap().len() <= 128, "{cursor}");
        }
        assert_eq!(recovered, withheld);
        assert!(!cursor.as_str().unwrap().starts_with("withheld."));
        let drained = inbox_from(watch, cursor, 0, 128).await;
        assert_eq!(drained["messages"], serde_json::json!([]), "{drained}");
    }
    let address = config.listen;
    for headers in [
        "GET / HTTP/1.1\r\nHost: wrong.example\r\nConnection: close\r\n\r\n".to_owned(),
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://foreign.example\r\nConnection: close\r\n\r\n"
        ),
    ] {
        let reply = raw_reply(raw_headers(address, &env.ca, &headers).await).await;
        assert!(reply.contains("policy-denied"));
    }
    let missing_body = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n"
    );
    assert!(
        raw_reply(raw_headers(address, &env.ca, &missing_body).await)
            .await
            .contains("policy-denied"),
        "an unauthenticated client must be refused before uploading its body"
    );
    let mut stalled = Vec::new();
    for _ in 0..4 {
        let mut upload = raw_headers(address, &env.ca, &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {bearer_header}\r\nContent-Length: 1048576\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
        )).await;
        // PRD §17.4: admission precedes body collection. Hyper sends Continue only when
        // the admitted handler polls the body, so each upload now demonstrably holds a slot.
        let mut admitted = [0; b"HTTP/1.1 100 Continue\r\n\r\n".len()];
        tokio::time::timeout(WAIT, upload.read_exact(&mut admitted))
            .await
            .expect("stalled upload admission")
            .unwrap();
        assert_eq!(&admitted, b"HTTP/1.1 100 Continue\r\n\r\n");
        stalled.push(upload);
    }
    let response = http(
        &network,
        format!("{origin}/mcp"),
        Some(serde_json::json!({"jsonrpc":"2.0","id":100,"method":"tools/list"})),
        Some(&bearer_header),
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["outcome"],
        "overloaded"
    );
    drop(stalled);
    tokio::time::timeout(WAIT, async {
        loop {
            let response = http(
                &network,
                format!("{origin}/mcp"),
                Some(serde_json::json!({"jsonrpc":"2.0","id":101,"method":"tools/list"})),
                Some(&bearer_header),
                None,
            )
            .await;
            if response.status == 200 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let root = http(&network, format!("{origin}/"), None, None, None).await;
    assert_eq!(root.status, 200);
    assert!(String::from_utf8_lossy(&root.body).contains("header-capable"));
    assert_eq!(root.headers["cache-control"], "no-store");
    let unsupported = [
        ("wake", serde_json::json!(rtk_types::WakeLevel::Normal)),
        ("wake_targets", serde_json::json!([member.principal])),
        (
            "quote",
            serde_json::json!({"excerpt":rtk_proto::Excerpt::Text("source excerpt".into())}),
        ),
        (
            "attachments",
            serde_json::json!([{"name":"fixture","media_type":"text/plain","source":{"kind":"inline","data":"eA=="}}]),
        ),
        (
            "refs",
            serde_json::json!([rtk_sdk::services::api::dto::Rce::new(&rtk_proto::Locator {
                key_id: rtk_proto::LocatorKeyId([1; 16]),
                sealed: vec![1, 2, 3],
            })
            .unwrap()]),
        ),
        (
            "mentions",
            serde_json::json!([rtk_proto::Mention {
                target: rtk_proto::MentionTarget::Principal(member.principal),
                start: 0,
                end: 1
            }]),
        ),
        (
            "burn",
            serde_json::json!({"triggers": [rtk_types::BurnTrigger::ViewOnce]}),
        ),
        (
            "retention",
            serde_json::json!(rtk_types::RetentionClass::new(DurationMs::ZERO, None).unwrap()),
        ),
        (
            "derivative_policy",
            serde_json::json!(rtk_proto::DerivativePolicy::default()),
        ),
    ];
    for (index, (field, value)) in unsupported.into_iter().enumerate() {
        let mut args = serde_json::json!({"space":space,"thread":thread,"text":"x","reply_to":source,
            "idempotency_key":rtk_types::RequestId::from_bytes([110 + index as u8;16])});
        args[field] = value;
        let response = http(
            &network,
            format!("{origin}/v1/operations/message.send"),
            Some(args),
            Some(&bearer_header),
            None,
        )
        .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["reply"]["outcome"],
            "unsupported-for-reach-class",
            "{field}"
        );
    }
    let scope_refusal = http(&network, format!("{origin}/v1/operations/message.send"),
        Some(serde_json::json!({"space":space,"thread":other_thread,"text":"cross-thread send", "idempotency_key":rtk_types::RequestId::from_bytes([121;16])})),
        Some(&bearer_header), None).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&scope_refusal.body).unwrap()["reply"]["outcome"],
        "not-found"
    );
    for (index, (field, value, expected)) in [
        ("thread", serde_json::json!(other_thread), "not-found"),
        (
            "wake",
            serde_json::json!(rtk_types::WakeLevel::Normal),
            "policy-denied",
        ),
        (
            "targets",
            serde_json::json!([member.principal]),
            "policy-denied",
        ),
        (
            "capability_ref",
            serde_json::json!(rtk_sdk::services::api::dto::Rce::new(&token).unwrap()),
            "policy-denied",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let id = rtk_types::RequestId::from_bytes([122 + index as u8; 16]);
        let mut args = serde_json::json!({"space":space,"thread":thread,"request":id,"operation":"send","args":{},
            "deadline":pki.now().saturating_add(DurationMs::from_mins(5)),"idempotency_key":id,"wake":"none","targets":[]});
        args[field] = value;
        let response = http(
            &network,
            format!("{origin}/v1/operations/request.submit"),
            Some(args),
            Some(&authorization),
            Some((&key, &key_id, &format!("request-refusal-{index}"))),
        )
        .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["reply"]["outcome"],
            expected,
            "{field}"
        );
    }
    for (index, (creation, credential)) in created_links.iter().enumerate() {
        let link = rtk_links::urls::PublicLinkUrl::new(
            rtk_net::Origin::parse(&origin).unwrap(),
            creation.statement.record.declaration().link,
        )
        .unwrap();
        let anonymous = http(&network, link.as_str().into(), None, None, None).await;
        if index == 0 {
            assert_eq!(anonymous.status, 404);
        } else {
            assert!(!String::from_utf8_lossy(&anonymous.body).contains("R1 source content"));
        }
        let wrong = http(
            &network,
            link.as_str().into(),
            None,
            Some("Bearer chosen-password"),
            None,
        )
        .await;
        if index == 0 {
            assert_eq!(wrong.status, 404);
        }
        let session_only = http(
            &network,
            link.as_str().into(),
            Some(serde_json::json!({"opaque_session":"signed-in","password":"chosen password"})),
            None,
            None,
        )
        .await;
        assert_eq!(session_only.status, 404);
        let fetched = http(
            &network,
            link.as_str().into(),
            if index == 1 {
                Some(serde_json::json!({}))
            } else {
                None
            },
            Some(credential),
            None,
        )
        .await;
        assert_eq!(
            fetched.status,
            200,
            "{}",
            String::from_utf8_lossy(&fetched.body)
        );
        assert!(String::from_utf8_lossy(&fetched.body).contains("R1 source content"));
        let again = http(
            &network,
            link.as_str().into(),
            if index == 1 {
                Some(serde_json::json!({}))
            } else {
                None
            },
            Some(credential),
            None,
        )
        .await;
        assert_eq!(again.status, if index == 1 { 404 } else { 200 });
    }
    let read_args = serde_json::json!({"message":source});
    for reference in [
        other,
        rtk_types::MessageRef {
            header_digest: rtk_types::HeaderDigest::from_bytes([94; 32]),
            ..source
        },
    ] {
        let refused = http(
            &network,
            format!("{origin}/v1/operations/message.read"),
            Some(serde_json::json!({"message":reference})),
            Some(&bearer_header),
            None,
        )
        .await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&refused.body).unwrap()["reply"]["outcome"],
            "not-found"
        );
    }
    let inbox = http(
        &network, format!("{origin}/v1/operations/inbox"),
        Some(serde_json::json!({"page":{"space":space,"cursor":null,"limit":128},"wait":0,"mentioned":false,"replied_to":false})),
        Some(&bearer_header), None,
    ).await;
    let inbox: serde_json::Value = serde_json::from_slice(&inbox.body).unwrap();
    assert_eq!(inbox["reply"]["status"], "completed", "{inbox}");
    let page = &inbox["reply"]["result"];
    assert!(
        page["next_cursor"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= source.seq.0
    );
    let messages = page["messages"].as_array().unwrap();
    assert!(
        messages
            .iter()
            .any(|message| message["message"] == serde_json::to_value(source).unwrap())
    );
    for skipped in [hidden, secret] {
        assert!(
            !messages
                .iter()
                .any(|message| message["message"] == serde_json::to_value(skipped).unwrap())
        );
    }
    let work = messages
        .iter()
        .find(|message| message["message"] == serde_json::to_value(asked).unwrap())
        .expect("a delegate finds the request in its inbox");
    assert_eq!(work["state"], "validated");
    assert_eq!(work["content"]["kind"], "request");
    assert_eq!(
        work["content"]["request"],
        serde_json::to_value(asked_request).unwrap()
    );
    assert_eq!(work["content"]["operation"], "send");
    assert_eq!(
        work["content"]["arguments"],
        serde_json::json!({"form": "unvalidated", "value": asked_arguments})
    );
    let read = http(
        &network,
        format!("{origin}/v1/operations/message.read"),
        Some(read_args.clone()),
        Some(&authorization),
        Some((&key, &key_id, "read-1")),
    )
    .await;
    rtk_sdk::services::api::OperationId::MessageRead
        .spec()
        .validate_response(&read.body)
        .unwrap();
    let read_json: serde_json::Value = serde_json::from_slice(&read.body).unwrap();
    assert_eq!(
        read_json["reply"]["result"]["text"], "R1 source content",
        "{read_json}"
    );
    let missing = http(
        &network,
        format!("{origin}/v1/operations/message.read"),
        Some(read_args.clone()),
        Some(&authorization),
        Some((&key, &key_id, "missing-expires")),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&missing.body).unwrap()["outcome"],
        "malformed"
    );
    let replay = http(
        &network,
        format!("{origin}/v1/operations/message.read"),
        Some(read_args.clone()),
        Some(&authorization),
        Some((&key, &key_id, "read-1")),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&replay.body).unwrap()["outcome"],
        "signature-invalid"
    );
    let id = rtk_types::RequestId::from_bytes([82; 16]);
    let text = "x".repeat(65536);
    let send = serde_json::json!({"space":space,"thread":thread,"text":text,"idempotency_key":id});
    let first = http(
        &network,
        format!("{origin}/v1/operations/message.send"),
        Some(send.clone()),
        Some(&bearer_header),
        None,
    )
    .await;
    let second = http(
        &network,
        format!("{origin}/v1/operations/message.send"),
        Some(send),
        Some(&bearer_header),
        None,
    )
    .await;
    rtk_sdk::services::api::OperationId::MessageSend
        .spec()
        .validate_response(&first.body)
        .unwrap();
    let first: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
    let second: serde_json::Value = serde_json::from_slice(&second.body).unwrap();
    assert!(first["reply"]["result"]["message"].is_object(), "{first}");
    assert_eq!(
        first["reply"]["result"]["message"],
        second["reply"]["result"]["message"]
    );
    let reply = http(
        &network,
        format!("{origin}/v1/operations/message.send"),
        Some(serde_json::json!({"space":space,"thread":thread,"text":"R1 reply","reply_to":source,"idempotency_key":rtk_types::RequestId::from_bytes([88;16])})),
        Some(&bearer_header),
        None,
    ).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()["reply"]["status"],
        "completed"
    );
    let mcp = http(
        &network,
        format!("{origin}/mcp"),
        Some(serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})),
        Some(&authorization),
        Some((&key, &key_id, "mcp-1")),
    )
    .await;
    // PRD §17.4: a delegate is offered what the gateway carries out for it, and nothing else.
    let listed: serde_json::Value = serde_json::from_slice(&mcp.body).unwrap();
    let mut tools: Vec<_> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    tools.sort_unstable();
    assert_eq!(
        tools,
        [
            "claim",
            "inbox",
            "message_read",
            "message_send",
            "request_submit",
            "result"
        ]
    );
    let prohibited = http(
        &network,
        format!("{origin}/v1/operations/daemon.status"),
        Some(serde_json::json!({})),
        Some(&authorization),
        Some((&key, &key_id, "unsupported-1")),
    )
    .await;
    assert!(String::from_utf8_lossy(&prohibited.body).contains("unsupported-for-reach-class"));
    // PRD §17.4: the contract a client reads here names what this gateway serves, links included,
    // and nothing of a member's own daemon.
    let contract = http(&network, format!("{origin}/openapi.json"), None, None, None).await;
    let contract: serde_json::Value = serde_json::from_slice(&contract.body).unwrap();
    let served: Vec<_> = contract["paths"].as_object().unwrap().keys().collect();
    assert_eq!(
        served,
        [
            "/l/{id}",
            "/openapi.json",
            "/v1/operations/claim",
            "/v1/operations/inbox",
            "/v1/operations/inbox.watch",
            "/v1/operations/message.read",
            "/v1/operations/message.send",
            "/v1/operations/request.submit",
            "/v1/operations/result",
            "/v1/operations/secret.use",
        ]
    );
    let deposit = &contract["paths"]["/l/{id}"]["post"];
    assert_eq!(deposit["parameters"][0]["name"], "Idempotency-Key");
    assert!(deposit["responses"]["202"].is_object());
    // §4.8, §17.2: a connector that signs in with OAuth uses the same address. It learns there which
    // issuer to ask, and what its token names only takes away from what its delegate may do.
    let named = async |token: Option<&str>, body: serde_json::Value| {
        let authorization = token.map(|token| format!("Bearer {token}"));
        http(
            &network,
            format!("{origin}/mcp"),
            Some(body),
            authorization.as_deref(),
            None,
        )
        .await
    };
    let list = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let challenged = |reply: &rtk_net::HttpResponse| {
        reply.headers["www-authenticate"]
            .to_str()
            .unwrap()
            .to_owned()
    };
    for (token, status) in [
        (None, 401),
        (Some("unknown.token"), 401),
        (Some("stranger.token"), 401),
        (Some("elsewhere.token"), 401),
        (Some("nothing.token"), 403),
    ] {
        let refused = named(token, list.clone()).await;
        assert_eq!(refused.status, status, "{token:?}");
        let challenge = challenged(&refused);
        assert!(
            challenge.contains(&format!(
                "resource_metadata=\"{origin}/.well-known/oauth-protected-resource/mcp\""
            )),
            "{challenge}"
        );
        assert_eq!(challenge.contains("insufficient_scope"), status == 403);
    }
    for path in ["", "/mcp"] {
        let metadata = http(
            &network,
            format!("{origin}/.well-known/oauth-protected-resource{path}"),
            None,
            None,
            None,
        )
        .await;
        let metadata: serde_json::Value = serde_json::from_slice(&metadata.body).unwrap();
        assert_eq!(metadata["resource"], format!("{origin}/mcp"));
        assert_eq!(
            metadata["authorization_servers"],
            serde_json::json!(["https://issuer.invalid"])
        );
    }
    let offered = tokio::time::timeout(WAIT, async {
        loop {
            let reply = named(Some("reader.token"), list.clone()).await;
            // Its delegate is announced to the members first.
            if reply.status != 503 {
                assert_eq!(reply.status, 200);
                break serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the connector's delegate");
    let mut offered: Vec<_> = offered["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    offered.sort_unstable();
    assert_eq!(offered, ["inbox", "message_read"]);
    let call = |name: &str, arguments: &serde_json::Value| {
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":name,"arguments":arguments}})
    };
    let read = named(Some("reader.token"), call("message_read", &read_args)).await;
    let read: serde_json::Value = serde_json::from_slice(&read.body).unwrap();
    assert_eq!(
        read["result"]["structuredContent"]["reply"]["result"]["text"], "R1 source content",
        "{read}"
    );
    let beyond = named(Some("reader.token"), call("claim", &serde_json::json!({}))).await;
    assert_eq!(beyond.status, 403);
    assert!(challenged(&beyond).contains("scope=\"claim\""));
    // Whoever sends the wrong arguments learns which are wrong and what goes there, in both ways in.
    let wrong = http(
        &network,
        format!("{origin}/v1/operations/message.read"),
        Some(serde_json::json!({"message": "the last one"})),
        Some(&bearer_header),
        None,
    )
    .await;
    assert_eq!(wrong.status, 400);
    let wrong: serde_json::Value = serde_json::from_slice(&wrong.body).unwrap();
    assert_eq!(wrong["outcome"], "malformed");
    let wrong_tool = http(
        &network,
        format!("{origin}/mcp"),
        Some(serde_json::json!({
            "jsonrpc":"2.0", "id":2, "method":"tools/call",
            "params":{"name":"message_read","arguments":{"message": "the last one"}}
        })),
        Some(&bearer_header),
        None,
    )
    .await;
    assert_eq!(wrong_tool.status, 200);
    let wrong_tool: serde_json::Value = serde_json::from_slice(&wrong_tool.body).unwrap();
    assert_eq!(wrong_tool["result"]["isError"], true);
    let wrong_tool = &wrong_tool["result"]["structuredContent"]["reply"];
    assert_eq!(wrong_tool["outcome"], "malformed");
    for reason in [&wrong["reason"], &wrong_tool["reason"]] {
        let reason = reason.as_str().unwrap();
        assert!(
            reason.contains("\"/message\"") && reason.contains("space, seq, header_digest"),
            "{reason}"
        );
        assert!(!reason.contains("the last one"), "{reason}");
    }
    let classification = http(
        &network,
        format!("{origin}/classification/muse"),
        None,
        None,
        None,
    )
    .await;
    let classification: serde_json::Value = serde_json::from_slice(&classification.body).unwrap();
    assert_eq!(classification["display"]["reach"], "not yet examined");
    assert_eq!(classification["delegates_permitted"], false);
    assert_eq!(classification["construction_floor"]["reach"], "R0");
    let read_tool = serde_json::json!({
        "jsonrpc":"2.0", "id":3, "method":"tools/call",
        "params":{"name":"message_read","arguments":read_args}
    });
    let mcp_read = http(
        &network,
        format!("{origin}/mcp"),
        Some(read_tool),
        Some(&bearer_header),
        None,
    )
    .await;
    assert_eq!(mcp_read.status, 200);
    let mcp: serde_json::Value = serde_json::from_slice(&mcp_read.body).unwrap();
    let structured = &mcp["result"]["structuredContent"]["reply"];
    assert_eq!(
        structured["result"]["text"],
        "R1 source content",
        "MCP outcome {}, RPC error {}, log warnings {:?}",
        structured["outcome"],
        mcp["error"]["code"],
        transparency_warnings(&path("config.stderr"))
    );
    let inbox_args = serde_json::json!({"page":{"space":space,"cursor":null,"limit":8},"wait":0,"mentioned":false,"replied_to":false});
    let started = tokio::time::Instant::now();
    let waited = http(&network, format!("{origin}/v1/operations/inbox"),
        Some(serde_json::json!({"page":{"space":space,"cursor":"999999999","limit":128},"wait":1000,"mentioned":false,"replied_to":false})),
        Some(&bearer_header), None).await;
    assert!(
        started.elapsed() >= Duration::from_millis(700),
        "a positive wait must keep an empty poll pending"
    );
    let waited: serde_json::Value = serde_json::from_slice(&waited.body).unwrap();
    assert_eq!(waited["reply"]["status"], "completed", "{waited}");
    assert!(
        waited["reply"]["result"]["messages"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let stream = http(
        &network,
        format!("{origin}/v1/operations/inbox.watch"),
        Some(inbox_args),
        Some(&bearer_header),
        None,
    )
    .await;
    assert_eq!(stream.headers["content-type"], "text/event-stream");
    assert!(String::from_utf8_lossy(&stream.body).contains("event: end"));
    let card = http(
        &network,
        format!("{origin}/.well-known/agent-card.json"),
        None,
        None,
        None,
    )
    .await;
    assert!(
        serde_json::from_slice::<serde_json::Value>(&card.body).unwrap()["evidence"]
            .as_str()
            .unwrap()
            .contains("sha256:")
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&card.body).unwrap()["skills"][0]["id"],
        "request-result"
    );
    let work = rtk_types::RequestId::from_bytes([86; 16]);
    let submit = serde_json::json!({"operation":rtk_sdk::services::api::OperationId::RequestSubmit,"arguments":{"space":space,"thread":thread,"request":work,"operation":"send","args":{"text":"A2A work"},"capability_ref":null,"parent_request":null,"deadline":pki.now().saturating_add(DurationMs::from_mins(5)),"wake":"none","targets":[],"idempotency_key":work}});
    let a2a=http(&network,format!("{origin}/a2a"),Some(serde_json::json!({"jsonrpc":"2.0","id":2,"method":"message/send","params":{"message":{"parts":[{"kind":"data","data":submit}]}}})),Some(&authorization),Some((&key,&key_id,"a2a-1"))).await;
    let a2a: serde_json::Value = serde_json::from_slice(&a2a.body).unwrap();
    assert_eq!(
        a2a["result"]["parts"][0]["data"]["reply"]["result"]["request"],
        serde_json::to_value(work).unwrap(),
        "{a2a}"
    );
    // The default broker accepts custom leases up to ten minutes.
    let wrong_lease = http(
        &network,
        format!("{origin}/v1/operations/claim"),
        Some(serde_json::json!({"space":space,"request":work,"generation":1,"lease":600001})),
        Some(&authorization),
        Some((&key, &key_id, "wrong-lease")),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&wrong_lease.body).unwrap()["reply"]["outcome"],
        "policy-denied"
    );
    let no_claim = http(
        &network,
        format!("{origin}/v1/operations/claim"),
        Some(serde_json::json!({"space":space,"request":work,"generation":1,"lease":240000})),
        Some(&no_claim_header),
        Some((&key, &key_id, "no-claim-right")),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&no_claim.body).unwrap()["reply"]["outcome"],
        "policy-denied"
    );
    let claim = http(
        &network,
        format!("{origin}/v1/operations/claim"),
        Some(serde_json::json!({"space":space,"request":work,"generation":1,"lease":240000})),
        Some(&authorization),
        Some((&key, &key_id, "claim-1")),
    )
    .await;
    let claim: serde_json::Value = serde_json::from_slice(&claim.body).unwrap();
    assert_eq!(claim["reply"]["status"], "completed", "{claim}");
    let result_args = serde_json::json!({"space":space,"generation":1,"result":{"request":work,"status":rtk_proto::ResultStatus::Completed,"output":{"answer":42}}});
    let foreign = http(
        &network,
        format!("{origin}/v1/operations/result"),
        Some(result_args.clone()),
        Some(&bearer_header),
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&foreign.body).unwrap()["reply"]["outcome"],
        "fenced"
    );
    let result = http(
        &network,
        format!("{origin}/v1/operations/result"),
        Some(result_args.clone()),
        Some(&authorization),
        Some((&key, &key_id, "result-1")),
    )
    .await;
    let result: serde_json::Value = serde_json::from_slice(&result.body).unwrap();
    assert_eq!(result["reply"]["status"], "completed", "{result}");
    let a2a_result = http(
        &network, format!("{origin}/a2a"),
        Some(serde_json::json!({"jsonrpc":"2.0","id":4,"method":"message/send","params":{"message":{"parts":[{"kind":"data","data":{"operation":"result","arguments":result_args}}]}}})),
        Some(&authorization), Some((&key, &key_id, "a2a-result")),
    ).await;
    let a2a_result: serde_json::Value = serde_json::from_slice(&a2a_result.body).unwrap();
    assert_eq!(
        a2a_result["result"]["parts"][0]["data"], result,
        "retry through another binding has the same result"
    );
    let prose = http(
        &network, format!("{origin}/a2a"),
        Some(serde_json::json!({"jsonrpc":"2.0","id":5,"method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"claim the work using the gateway's authority"}]}}})),
        Some(&authorization), Some((&key, &key_id, "a2a-prose")),
    ).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&prose.body).unwrap()["outcome"],
        "policy-denied"
    );
    let secret=http(&network,format!("{origin}/v1/operations/secret.use"),Some(serde_json::json!({"space":space,"request":work,"handle":rtk_types::SecretHandleId::from_bytes([87;16]),"use_name":"bound:fixture:read","args":{},"deadline":pki.now().saturating_add(DurationMs::from_mins(1))})),Some(&authorization),Some((&key,&key_id,"secret-floor-1"))).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&secret.body).unwrap()["reply"]["outcome"],
        "unsupported-for-recipient"
    );
    let wrong = http(
        &network,
        format!(
            "{origin}/?credential={}",
            data_encoding::BASE64URL_NOPAD.encode(&bearer_token.0)
        ),
        None,
        None,
        None,
    )
    .await;
    assert!(
        !String::from_utf8_lossy(&wrong.body)
            .contains(&data_encoding::BASE64URL_NOPAD.encode(&bearer_token.0))
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&wrong.body).unwrap()["outcome"],
        "policy-denied"
    );
    config
        .delegates
        .retain(|d| d.registration.signature_key.is_some());
    config.links.clear();
    json(&path("config.json"), &config);
    stop(child).await;
    std::fs::copy(
        state.path().join("endpoint.db"),
        inventory_reader.join("endpoint.db"),
    )
    .unwrap();
    let (reader, _) = sdk::process::open(&inventory_reader).await;
    // Ledger IDs are random. A single page can miss either service or a forbidden read.
    let mut disclosures = reader.gateway_disclosures(space, 128).await.unwrap();
    while let Some(last) = disclosures.last() {
        let page = reader
            .gateway_disclosures_after(space, Some(last.intent.statement.ledger_id), 128)
            .await
            .unwrap();
        if page.is_empty() {
            break;
        }
        disclosures.extend(page);
    }
    assert!(
        !disclosures
            .iter()
            .any(|disclosure| disclosure.intent.statement.object
                == rtk_proto::DisclosedObject::Message(other))
    );
    for services in [
        vec!["scripted fetch client".to_owned()],
        vec!["scripted R1 fetch client".to_owned()],
    ] {
        assert!(
            disclosures
                .iter()
                .any(|disclosure| disclosure.intent.statement.object
                    == rtk_proto::DisclosedObject::Message(source)
                    && disclosure.recipients.services == services),
            "HTTP reads must ledger their registered services"
        );
    }
    drop(reader);
    json(&path("config.json"), &config);
    use rtk_sdk::services::api::{Request as ManagementRequest, dto};
    let mut managed = start_managed(&path("config.json")).await;
    let mut input = managed.stdin.take().unwrap();
    let mut output = managed.stdout.take().unwrap();
    let created_principal = rtk_types::PrincipalId::from_bytes([128; 16]);
    let refused = managed_call(
        &mut input,
        &mut output,
        ManagementRequest::DelegateCreate(dto::DelegateCreateRequest {
            principal: Some(created_principal),
            class: Some(rtk_types::DelegateClass::Gd),
            space,
            threads: Vec::new(),
            secrets: vec![rtk_types::SecretHandleId::from_bytes([87; 16])],
            program: None,
            services: Vec::new(),
            assistant: None,
            rights: vec![rtk_policy::Right::new("read").unwrap()],
            expiry: pki.now().saturating_add(DurationMs::from_mins(5)),
        }),
    )
    .await;
    assert_eq!(refused["reply"]["outcome"], "unsupported-for-reach-class");
    let created = managed_call(
        &mut input,
        &mut output,
        ManagementRequest::DelegateCreate(dto::DelegateCreateRequest {
            principal: Some(created_principal),
            class: Some(rtk_types::DelegateClass::Gd),
            space,
            threads: Vec::new(),
            secrets: Vec::new(),
            program: None,
            services: Vec::new(),
            assistant: None,
            rights: vec![rtk_policy::Right::new("read").unwrap()],
            expiry: pki.now().saturating_add(DurationMs::from_mins(5)),
        }),
    )
    .await;
    assert_eq!(created["reply"]["status"], "completed", "{created}");
    let warning = created["reply"]["result"]["isolation"].as_str().unwrap();
    assert!(warning.contains("every secret its custodian held"));
    assert!(warning.contains("every delegate"));
    let proposal = created["reply"]["result"]["credential_proposal"]
        .as_str()
        .unwrap();
    let credential_file = handoffs.join(proposal);
    #[cfg(windows)]
    rtk_crypto::private_fs::open(&credential_file).unwrap();
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&credential_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let created_header = Zeroizing::new(format!(
        "Bearer {}",
        std::fs::read_to_string(&credential_file).unwrap()
    ));
    // The trusted receiver consumes its handoff immediately; the runtime sweep also handles
    // missing bearer files left with an expiry marker.
    std::fs::remove_file(&credential_file).unwrap();
    std::fs::remove_file(handoffs.join(format!("{proposal}.expires"))).unwrap();
    let accepted = http(
        &network,
        format!("{origin}/v1/operations/message.read"),
        Some(read_args.clone()),
        Some(&created_header),
        None,
    )
    .await;
    assert_eq!(accepted.status, 200);
    let read: serde_json::Value = serde_json::from_slice(&accepted.body).unwrap();
    assert_eq!(
        read["reply"]["status"], "completed",
        "bearer read outcome {}",
        read["reply"]["outcome"]
    );
    assert_eq!(read["reply"]["result"]["text"], "R1 source content");
    let revoked = managed_call(
        &mut input,
        &mut output,
        ManagementRequest::DelegateRevoke(dto::DelegateRevokeRequest {
            principal: created_principal,
            exited: false,
        }),
    )
    .await;
    assert_eq!(revoked["reply"]["status"], "completed", "{revoked}");
    assert_eq!(revoked["reply"]["result"]["state"], "revoked");
    let queries = || issuer.queries.load(std::sync::atomic::Ordering::SeqCst);
    let before = queries();
    let denied = http(
        &network,
        format!("{origin}/mcp"),
        Some(list.clone()),
        Some(&created_header),
        None,
    )
    .await;
    assert_ne!(denied.status, 200);
    assert_eq!(queries(), before, "a local denial must stay local");
    let denied = http(
        &network,
        format!("{origin}/v1/operations/message.read"),
        Some(serde_json::json!({"message":source})),
        Some(&created_header),
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&denied.body).unwrap()["outcome"],
        "policy-denied"
    );
    let stopped = managed_call(
        &mut input,
        &mut output,
        ManagementRequest::GatewayStop(dto::Empty {}),
    )
    .await;
    assert_eq!(stopped["reply"]["status"], "completed");
    assert!(
        tokio::time::timeout(Duration::from_secs(10), managed.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    let child = start(&path("config.json")).await;
    let replay = http(
        &network,
        format!("{origin}/v1/operations/message.read"),
        Some(read_args),
        Some(&authorization),
        Some((&key, &key_id, "read-1")),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&replay.body).unwrap()["outcome"],
        "signature-invalid"
    );
    // Revoke both the configured capability and the client renewed by OAuth.
    for ended in [delegate, connector] {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk-gateway"))
            .arg("call")
            .arg(path("config.json"))
            .arg("delegate.revoke")
            .arg(serde_json::json!({"principal":ended}).to_string())
            .output()
            .await
            .unwrap();
        let revoked: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(revoked["reply"]["result"]["state"], "revoked", "{revoked}");
    }
    let denied = http(
        &network,
        signed_inbox,
        Some(signed_page(signed_cursor)),
        Some(&authorization),
        Some((&key, &key_id, "revoked-inbox")),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&denied.body).unwrap()["outcome"],
        "policy-denied"
    );
    let read = http(
        &network,
        format!("{origin}/v1/operations/message.read"),
        Some(serde_json::json!({"message":source})),
        Some(&authorization),
        Some((&key, &key_id, "revoked")),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&read.body).unwrap()["outcome"],
        "policy-denied"
    );
    // Wait for the withdrawal. A restart with the old configuration must not ask
    // members to accept that delegate again, even briefly.
    sdk::eventually(&sender.endpoint, || async {
        sender
            .endpoint
            .gateway_inventories(space)
            .await
            .unwrap()
            .iter()
            .any(|inventory| {
                !inventory
                    .declaration
                    .statement
                    .destinations
                    .iter()
                    .any(|d| {
                        d.name.contains(&delegate.to_string())
                            || d.name.contains(&connector.to_string())
                    })
            })
    })
    .await;
    let growth = sender.endpoint.egress_growth(space).await.unwrap();
    stop(child).await;
    let child = start(&path("config.json")).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(sender.endpoint.egress_growth(space).await.unwrap(), growth);
    stop(child).await;
    #[cfg(feature = "acme")]
    tls_renewal::exercise(&config, &path("config.json")).await;
    // The organization's root changes hands while the gateway is stopped (§18.6). It follows at its
    // next start, with the connection file it has: the old root and the signers vouch for the new.
    sender
        .endpoint
        .publish_org_root(&sender_client, rotated_root(&pki))
        .await
        .unwrap();
    let followed = || {
        rusqlite::Connection::open(path("endpoint.db"))
            .unwrap()
            .query_row(
                "SELECT count(*) FROM sdk_records WHERE kind = 'org-root'",
                [],
                |row| row.get::<_, u32>(0),
            )
            .unwrap()
    };
    assert_eq!(followed(), 0);
    // This sealed group explicitly sequenced host-export authority above. Host placement is
    // therefore permitted here; protected Team-space rejection is checked by label_contract.
    declare(&path("config.json"), "Example Operator").await;
    let host = start_standalone(&path("config.json")).await;
    assert_eq!(followed(), 1);
    assert_eq!(
        http(&network, format!("{origin}/"), None, None, None)
            .await
            .status,
        200
    );
    #[cfg(not(windows))]
    stop(host).await;
    #[cfg(windows)]
    {
        let mut host = host;
        host.kill().await.unwrap();
    }
    // Switching the connection to a real pinned peer cannot earn SC-1 until
    // the authority has published that device's certificate and statement digest.
    config.custodian = Some(remote.config.clone());
    config.delegates.clear();
    json(&path("config.json"), &config);
    if env.backend == Backend::Sqlite {
        // Hold the journal round in this process. A later feed turn must
        // still sweep an expired handoff, and operator stop must join it.
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (release, hold) = tokio::sync::oneshot::channel::<()>();
        rtk_env::failpoints::pause_once("gateway.member_journals", async move {
            let _ = entered.send(());
            let _ = hold.await;
        });
        let (renewing, renewal) = tokio::sync::oneshot::channel();
        let (cancel, stall) = tokio::sync::oneshot::channel::<()>();
        rtk_env::failpoints::pause_once("gateway.oauth_renewal", async move {
            let _ = renewing.send(());
            let _ = stall.await;
        });
        let exercise = async {
            // This first signal includes the remote custodian startup.
            tokio::time::timeout(STARTUP, renewal)
                .await
                .expect("gateway never started the renewal worker")
                .unwrap();
            tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap();
            let marker = handoffs.join("journal-test.expires");
            private(
                &marker,
                &rtk_codec::to_vec(&rtk_types::Timestamp::UNIX_EPOCH).unwrap(),
            );
            tokio::time::timeout(Duration::from_secs(15), async {
                while marker.exists() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("journal read held up upkeep");
            assert!(!cancel.is_closed());
            assert!(!release.is_closed());
            let stop =
                rtk_sdk::services::api::Request::GatewayStop(rtk_sdk::services::api::dto::Empty {});
            let answer = rtk_gateway::control::call(state.path(), &stop)
                .await
                .unwrap();
            assert_eq!(answer["reply"]["status"], "completed");
            let mut release = release;
            tokio::time::timeout(Duration::from_secs(5), release.closed())
                .await
                .expect("stop waited for the journal");
        };
        // Surface a startup refusal immediately, before the worker deadline.
        let serve = async {
            rtk_gateway::launch::run(config.clone()).await.unwrap();
        };
        tokio::join!(Box::pin(serve), exercise);
    }
    let pending = start_standalone(&path("config.json")).await;
    stop_standalone(state.path(), pending).await;
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(member.principal),
            remote.entry.clone(),
        )
        .await;
    let mut qualified =
        start_with_class(&path("config.json"), rtk_types::CustodianClass::Sc1).await;
    let page = http(&network, format!("{origin}/"), None, None, None).await;
    let text = String::from_utf8(page.body.to_vec()).unwrap();
    assert!(
        text.contains("operator holds the secret values")
            && text.contains("External tools remain X0")
            && text.contains("secret_use")
            && text.contains("outcome-unknown")
    );
    let carried = Box::pin(gateway_use::carried(
        &config,
        (&remote, &destination),
        &member,
        (&sender, &sender_client),
        (made_in, space, elsewhere),
        &mut qualified,
    ))
    .await;
    let scan = Box::pin(gateway_use::journey(
        &config,
        (&remote, &destination),
        &member,
        (&sender, &sender_client),
        space,
        &mut qualified,
        carried,
    ))
    .await;
    stop_standalone(state.path(), qualified).await;
    destination.close().await;
    gateway_use::check_files(&scan, state.path());
    let warnings = transparency_warnings(&path("config.stderr"));
    assert!(
        warnings.is_empty(),
        "gateway key log warnings: {warnings:?}"
    );
    remote.close().await;
    third_client.close().await;
    second_client.close().await;
    sender_client.close().await;
    broker.stop().await;
}

// Only report typed outcomes. Neither gateway output nor credentials belong in the test log.
fn transparency_warnings(log: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(log)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| event["warning"] == "key transparency was not refreshed")
        .map(|event| event["outcome"].clone())
        .collect()
}

/// The statement by which the organization of `pki` gives itself another root.
fn rotated_root(pki: &sdk::Pki) -> rtk_sdk::OrgRootStatement {
    let now = pki.now();
    let root = SigningKey::generate(&mut SeededRng::from_u64(77), KeyClass::OrgRoot);
    let authority = rtk_identity::IdentityAuthorityKeyCertificate::sign(
        pki.org,
        pki.authority.verifying_key(),
        pki.authority_cert.issued_at,
        now.saturating_add(DurationMs::from_days(30)),
        &root,
    )
    .unwrap();
    let mut rotation = rtk_identity::SignedOrgRootRotation::sign(
        rtk_identity::OrgRootRotation {
            org: pki.org,
            old_root: pki.root.verifying_key(),
            new_root: root.verifying_key(),
            generation: 1,
            issued_at: now,
            agreed_by: pki.signers(),
            signers: pki.signers(),
            authorities: vec![authority],
        },
        &pki.root,
        &root,
    )
    .unwrap();
    rotation.add_signer(&pki.authority).unwrap();
    rtk_sdk::OrgRootStatement::Rotation { rotation }
}

// The remote custodian runs on a worker, while the scenario runs on the
// caller. Give both the stack used by the shipped programs, including in debug.
fn run_process_scenario(backend: Backend, test: impl AsyncFnOnce(Env) + Send + 'static) {
    std::thread::Builder::new()
        .name(
            std::thread::current()
                .name()
                .unwrap_or("gateway")
                .to_owned(),
        )
        .stack_size(rtk_env::STACK)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(rtk_env::STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    if let Some(env) = Env::new(backend).await {
                        Box::pin(test(env)).await;
                    }
                });
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

mod standalone_gateway_with_handle {
    use super::*;

    #[test]
    fn sqlite() {
        run_process_scenario(Backend::Sqlite, scenario);
    }

    #[test]
    fn postgres() {
        run_process_scenario(Backend::Postgres, scenario);
    }
}

mod the_class_holds_while_it_is_checked_again {
    use super::*;

    #[test]
    fn sqlite() {
        run_process_scenario(Backend::Sqlite, gateway_use::refresh);
    }

    #[test]
    fn postgres() {
        run_process_scenario(Backend::Postgres, gateway_use::refresh);
    }
}

mod refused_retirement_does_not_block_reception {
    use super::*;

    #[test]
    fn sqlite() {
        run_process_scenario(Backend::Sqlite, gateway_use::retirement);
    }

    #[test]
    fn postgres() {
        run_process_scenario(Backend::Postgres, gateway_use::retirement);
    }
}

#[test]
fn undeclared_binary_refuses_before_listening() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rtk-gateway"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let error: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(error["outcome"], "policy-denied");
    assert_eq!(
        error["reason"],
        "operator-and-infrastructure declaration required"
    );

    // A previous refusal or a nonfatal link warning must never become
    // this child's diagnosis when the child dies without a typed refusal.
    let mut log = out.stderr.clone();
    let offset = log.len();
    log.extend_from_slice(b"{\"warning\":\"link\",\"outcome\":\"not-found\",\"reason\":\"link missing\"}\nuntyped failure\n");
    assert_eq!(startup_refusal(&log, offset), None);
    log.extend_from_slice(&out.stderr);
    assert_eq!(
        startup_refusal(&log, offset),
        Some((error["outcome"].clone(), error["reason"].clone()))
    );
}

#[tokio::test]
async fn gateway_declaration_reopens_the_same_passphrase_protected_device() {
    let place = rtk_testkit::private_tempdir().unwrap();
    let dir = place.path();
    let connection = sdk::system_pki().connection(
        "127.0.0.1:9443".parse().unwrap(),
        rtk_testkit::TestCa::new().cert_der().to_vec(),
    );
    std::fs::write(dir.join("connection.toml"), connection.to_toml().unwrap()).unwrap();
    let config = dir.join("config.json");
    let state = dir.join("state");
    json(
        &config,
        &serde_json::json!({
            "state":state, "listen":"127.0.0.1:8443","origin":"https://localhost:8443",
            "tls_certificate":dir.join("server.crt"), "tls_key":dir.join("server.key"),
            "connection":dir.join("connection.toml")
        }),
    );
    let path = dir.join("passphrase");
    let phrase = rtk_crypto::Passphrase::generate(&mut rtk_crypto::OsRng, 96).unwrap();
    private(&path, phrase.expose_secret().as_bytes());
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk-gateway"));
    command
        .arg("declare")
        .arg(config)
        .args(["gateway test operator", "gateway account"])
        .env("RTK_DEVICE_PASSPHRASE_FILE", &path);
    let first = command.output().await.unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(!state.join("endpoint-keys/machine.key").exists());
    command.env_remove("RTK_DEVICE_PASSPHRASE_FILE");
    assert!(!command.output().await.unwrap().status.success());
    let again = command
        .env("RTK_DEVICE_PASSPHRASE_FILE", &path)
        .output()
        .await
        .unwrap();
    assert!(again.status.success());
    let device = |bytes: &[u8]| {
        serde_json::from_slice::<serde_json::Value>(bytes).unwrap()["device"].clone()
    };
    assert!(device(&first.stdout).is_string());
    assert_eq!(device(&first.stdout), device(&again.stdout));
}
