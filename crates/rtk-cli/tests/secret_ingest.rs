#![cfg(any(unix, windows))]
//! The CLI must honor the custodian's answer, rather than treating an issued plan as ingestion.
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rtk_api::{OperationId, Request, dto::*};
use rtk_types::{Outcome, RequestId};
use rtkd_core::api::{ApiCaller, ApiExecutor, LocalApi};
use std::{io::Write, sync::Arc, time::Duration};
use tokio::sync::watch;

struct PlanExecutor {
    value_len: u64,
    plan: SecretIngestPlan,
    changes: watch::Sender<u64>,
}
impl ApiExecutor for PlanExecutor {
    async fn execute(
        &self,
        _caller: ApiCaller,
        request: Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        let input = match request {
            Request::SecretPut(input) => input,
            // Asked before every command, for what the person has to be warned of.
            Request::DaemonStatus(_) => {
                return rtkd_core::api::reported(
                    OperationId::DaemonStatus,
                    Outcome::TargetUnavailable,
                    None,
                    None,
                );
            }
            _ => panic!("metadata-only secret put"),
        };
        assert_eq!(input.metadata.value_len, self.value_len);
        rtkd_core::api::completed(OperationId::SecretPut, self.plan.clone())
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}

async fn reply_is_preserved(answer: rtkd_core::ingest_http::IngestAnswer, expected: Outcome) {
    let mut value = zeroize::Zeroizing::new([0; 32]);
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *value);
    let (output, uploaded) = put(answer, Some(&value[..]), |metadata| {
        metadata["value_len"] = 32.into();
        32
    })
    .await;
    assert_eq!(
        uploaded.as_deref(),
        Some(&value[..]),
        "only the direct custodian receives the value"
    );
    refused_as(&output, &expected);
    for bytes in [&output.stdout, &output.stderr] {
        assert!(!bytes.windows(value.len()).any(|part| part == *value));
    }
}
fn refused_as(output: &std::process::Output, expected: &Outcome) -> serde_json::Value {
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(i32::from(rtk_api::outcomes::exit_code(expected))),
        "{response}"
    );
    assert_eq!(response["reply"]["outcome"], expected.to_string());
    response
}

/// `rtk secret put` with `value` on its input, or with one the CLI makes, against a custodian that
/// answers `answer`. Returns what the CLI said and what was uploaded. `adjust` returns the length
/// the daemon must be told.
async fn put(
    answer: rtkd_core::ingest_http::IngestAnswer,
    value: Option<&[u8]>,
    adjust: impl FnOnce(&mut serde_json::Value) -> u64,
) -> (std::process::Output, Option<Vec<u8>>) {
    let fixture: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut metadata = fixture["secret.put"]["metadata"].clone();
    let value_len = adjust(&mut metadata);
    let uploaded = Arc::new(std::sync::Mutex::new(None));
    let captured = uploaded.clone();
    let directory = rtk_testkit::private_tempdir().unwrap();
    let socket = directory.path().join("ingest.sock");
    let upload = rtk_ipc::PeerListener::bind(&socket, rtk_ipc::current_user_id())
        .await
        .unwrap();
    let tokens = rtk_ipc::TokenRegistry::new();
    let creator_token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let mut file = rtk_crypto::private_fs::create(socket.with_extension("token")).unwrap();
    file.write_all(creator_token.authorization_header().as_str().as_bytes())
        .unwrap();
    file.sync_all().unwrap();
    drop(file);
    let upload_task = tokio::spawn(async move {
        let (stream, _) = upload.accept().await.unwrap();
        let answer = serde_json::to_vec(&answer).unwrap();
        let service =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let answer = answer.clone();
                let tokens = tokens.clone();
                let captured = captured.clone();
                async move {
                    assert!(
                        tokens
                            .verify_authorization(
                                request.headers()["authorization"].to_str().unwrap()
                            )
                            .is_ok()
                    );
                    assert_eq!(request.method(), http::Method::PUT);
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    *captured.lock().unwrap() = Some(body.to_vec());
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(Bytes::from(
                        answer,
                    ))))
                }
            });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await
            .unwrap();
    });
    let (changes, _) = watch::channel(0);
    let executor = Arc::new(PlanExecutor {
        value_len,
        plan: SecretIngestPlan {
            custodian_socket: socket.to_string_lossy().into_owned(),
            request: RequestId::from_bytes([1; 16]),
            proposal: None,
        },
        changes,
    });
    let api_tokens = rtk_ipc::TokenRegistry::new();
    let api_token = api_tokens.mint(&mut rand_core::OsRng).unwrap();
    let api_socket = directory.path().join("api.sock");
    let api = LocalApi::bind(
        &api_socket,
        rtk_ipc::current_user_id(),
        api_tokens,
        executor,
        &Default::default(),
    )
    .await
    .unwrap();
    let (stop, cancel) = tokio::sync::oneshot::channel::<()>();
    let api_task = tokio::spawn(async move {
        api.run(async {
            let _ = cancel.await;
        })
        .await
        .unwrap()
    });
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
        .args([
            "--json",
            "secret",
            "put",
            "--metadata",
            &metadata.to_string(),
        ])
        .args(value.is_none().then_some("--webhook-secret"))
        .env_clear()
        .env("RTK_API_SOCKET", &api_socket)
        .env("RTK_API_TOKEN", api_token.authorization_header().as_str())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    use tokio::io::AsyncWriteExt;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(value.unwrap_or_default())
        .await
        .unwrap();
    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !socket.with_extension("token").exists(),
        "the one-use handoff is consumed"
    );
    stop.send(()).unwrap();
    api_task.await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), upload_task)
        .await
        .unwrap()
        .unwrap();
    let uploaded = uploaded.lock().unwrap().take();
    (output, uploaded)
}

/// PRD §17.3 `compat-hmac`: the CLI makes a Standard Webhooks secret, hands it to the custodian as
/// any import, and shows it once the custodian has it. A refused one is never shown.
#[tokio::test]
async fn a_webhook_secret_is_shown_only_once_it_is_in_custody() {
    use rtkd_core::ingest_http::IngestAnswer;
    let mac_key = |metadata: &mut serde_json::Value| {
        metadata["kind"] = "mac-key".into();
        metadata["origin"] = "import".into();
        metadata["value_len"] = 0.into();
        50
    };
    let (output, uploaded) = put(
        IngestAnswer::PendingActivation { exposure: vec![] },
        None,
        mac_key,
    )
    .await;
    let response = refused_as(&output, &Outcome::ImportedPendingActivation);
    let shown = response["reply"]["result"]["webhook_secret"]
        .as_str()
        .unwrap();
    assert_eq!(uploaded.unwrap(), shown.as_bytes());
    let encoded = shown
        .strip_prefix(["whs", "ec_"].concat().as_str())
        .unwrap();
    let key = data_encoding::BASE64.decode(encoded.as_bytes()).unwrap();
    assert_eq!(key.len(), 32);
    assert!(!String::from_utf8_lossy(&output.stderr).contains(encoded));

    let (output, uploaded) = put(IngestAnswer::Refused(Outcome::PolicyDenied), None, mac_key).await;
    refused_as(&output, &Outcome::PolicyDenied);
    let refused = String::from_utf8(uploaded.unwrap()).unwrap();
    assert_ne!(refused, shown);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&refused));
}

#[tokio::test]
async fn custodian_refusal_is_not_a_successful_import() {
    reply_is_preserved(
        rtkd_core::ingest_http::IngestAnswer::Refused(Outcome::PolicyDenied),
        Outcome::PolicyDenied,
    )
    .await;
}

#[tokio::test]
async fn a_pending_import_is_not_an_activated_secret() {
    reply_is_preserved(
        rtkd_core::ingest_http::IngestAnswer::PendingActivation { exposure: vec![] },
        Outcome::ImportedPendingActivation,
    )
    .await;
}

/// The terminal needs the bound even when a successful revoke has only
/// a journal position, or a handle is encoded for an agent (§7.11).
#[test]
fn secret_state_and_revoke_show_the_limit_of_the_servers_word() {
    for op in ["secret.get", "secret.list", "secret.revoke"] {
        let value = serde_json::json!({"operation":op,"reply":{"status":"completed","result":{"generation":1,"seq":2}}});
        let shown = rtk_cli::render(&value, false);
        assert!(shown.contains("72 hours") && shown.contains("until expiry"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&rtk_cli::render(&value, true)).unwrap(),
            value
        );
    }
}
