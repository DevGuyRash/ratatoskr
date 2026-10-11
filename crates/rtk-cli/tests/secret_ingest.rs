#![cfg(unix)]
//! The CLI must honor the custodian's answer, rather than treating an issued plan as ingestion.
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rtk_api::{OperationId, Request, dto::*};
use rtk_types::{Outcome, RequestId};
use rtkd_core::api::{ApiCaller, ApiExecutor, LocalApi};
use std::{io::Write, os::unix::fs::OpenOptionsExt, sync::Arc, time::Duration};
use tokio::sync::watch;

struct PlanExecutor {
    plan: SecretIngestPlan,
    changes: watch::Sender<u64>,
}
impl ApiExecutor for PlanExecutor {
    async fn execute(
        &self,
        _caller: ApiCaller,
        request: Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        let Request::SecretPut(input) = request else {
            panic!("metadata-only secret put")
        };
        assert_eq!(input.metadata.value_len, 32);
        rtkd_core::api::completed(OperationId::SecretPut, self.plan.clone())
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}

async fn reply_is_preserved(answer: rtkd_core::ingest_http::IngestAnswer, expected: Outcome) {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("ingest.sock");
    let upload = rtk_ipc::UnixPeerListener::bind(&socket, nix::unistd::geteuid().as_raw())
        .await
        .unwrap();
    let tokens = rtk_ipc::TokenRegistry::new();
    let creator_token = tokens.mint(&mut rand_core::OsRng).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(socket.with_extension("token"))
        .unwrap();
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
                    assert_eq!(
                        body.len(),
                        32,
                        "only the direct custodian receives the value"
                    );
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
        nix::unistd::geteuid().as_raw(),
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
    let fixture: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut metadata = fixture["secret.put"]["metadata"].clone();
    metadata["value_len"] = 32.into();
    let mut value = zeroize::Zeroizing::new([0; 32]);
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *value);
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
        .args([
            "--json",
            "secret",
            "put",
            "--metadata",
            &metadata.to_string(),
        ])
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
        .write_all(&*value)
        .await
        .unwrap();
    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(i32::from(rtk_api::outcomes::exit_code(&expected)))
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["reply"]["outcome"], expected.to_string());
    for bytes in [&output.stdout, &output.stderr] {
        assert!(!bytes.windows(value.len()).any(|part| part == *value));
    }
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
