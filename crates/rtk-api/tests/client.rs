#![cfg(any(unix, windows))]
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rtk_api::{LocalClient, Operation, Request, SSE_END, dto::*, encode_sse_response, ops};
use rtk_ipc::{PeerListener, TokenRegistry, current_user_id};
use rtk_types::{DurationMs, HasOutcome, Outcome, ProposalId, SpaceId};
use serde_json::json;
use std::{
    convert::Infallible,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
};

const DEADLINE: Duration = Duration::from_secs(3);

// A real socket is bound before the client starts. JoinSet owns every server task,
// including unwinding test failures, so no test leaves a detached task or socket.
struct Server {
    _dir: tempfile::TempDir,
    path: PathBuf,
    tasks: JoinSet<()>,
}
impl Server {
    async fn new() -> (Self, PeerListener) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let listener = PeerListener::bind(&path, current_user_id()).await.unwrap();
        (
            Self {
                _dir: dir,
                path,
                tasks: JoinSet::new(),
            },
            listener,
        )
    }
    fn client(&self) -> LocalClient {
        LocalClient::new(&self.path, current_user_id())
    }
    async fn finish(mut self) {
        tokio::time::timeout(DEADLINE, async {
            while let Some(result) = self.tasks.join_next().await {
                result.unwrap();
            }
        })
        .await
        .unwrap();
    }
    async fn raw(wire: Vec<u8>) -> Self {
        let (mut server, listener) = Self::new().await;
        server.tasks.spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            // A client rejecting an oversized response may close while we write it.
            let _ = socket.write_all(&wire).await;
        });
        server
    }
}

async fn read_request(socket: &mut rtk_ipc::LocalStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut buf = [0; 1024];
    loop {
        let count = socket.read(&mut buf).await.unwrap();
        assert_ne!(count, 0);
        request.extend_from_slice(&buf[..count]);
        if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&request[..end]).unwrap();
            let length = head
                .lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if request.len() >= end + 4 + length {
                return request;
            }
        }
    }
}

fn wire(status: u16, mime: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!("HTTP/1.1 {status} Test\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn inbox() -> InboxRequest {
    InboxRequest {
        page: PageRequest::default(),
        wait: DurationMs::ZERO,
        mentioned: false,
        replied_to: false,
    }
}

fn page_reply() -> Response<InboxPage> {
    ops::Inbox::response(Reply::Completed {
        result: InboxPage {
            admission_notice: None,
            messages: vec![],
            next_cursor: Some("cursor-2".into()),
        },
    })
    .unwrap()
}

#[tokio::test]
async fn decode_time_bounds_are_reported_in_http_200_envelopes() {
    let (mut server, listener) = Server::new().await;
    server.tasks.spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let service = service_fn(|request: hyper::Request<Incoming>| async move {
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let error = ops::BundleImport::spec().decode_request(&body).unwrap_err();
            let response =
                ops::BundleImport::response(Reply::refused(error.outcome()).unwrap()).unwrap();
            Ok::<_, Infallible>(
                hyper::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(
                        serde_json::to_vec(&response).unwrap(),
                    )))
                    .unwrap(),
            )
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(socket), service)
            .await
            .unwrap();
    });
    // Send raw invalid arguments: the typed client correctly refuses them locally.
    let mut socket = rtk_ipc::connect_stream(&server.path).await.unwrap();
    let body = br#"{"uploads":[]}"#;
    let head = format!(
        "POST /v1/operations/bundle.import HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(head.as_bytes()).await.unwrap();
    socket.write_all(body).await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(DEADLINE, socket.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(bytes.starts_with(b"HTTP/1.1 200"));
    let offset = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let response: Response<BundleResult> = serde_json::from_slice(&bytes[offset..]).unwrap();
    assert_eq!(
        response.reply.outcome(),
        Some(&Outcome::BoundViolated {
            parameter: rtk_types::Param::BundleMaxQrParts
        })
    );
    assert_eq!(response.reply.exit_code(), 2);
    assert_eq!(
        json!(response)["reply"]["outcome"],
        "bound-violated:bundle-max-qr-parts"
    );
    server.finish().await;
}

#[tokio::test]
async fn hyper_server_round_trips_typed_requests() {
    let (mut server, listener) = Server::new().await;
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let tokens = TokenRegistry::new();
    let token = tokens.mint(&mut rand_core::OsRng).unwrap();
    server.tasks.spawn(async move {
        for _ in 0..2 {
            let (socket, _) = listener.accept().await.unwrap();
            let seen = seen.clone();
            let tokens = tokens.clone();
            let service = service_fn(move |req: hyper::Request<Incoming>| {
                let seen = seen.clone();
                let tokens = tokens.clone();
                async move {
                    assert_eq!(req.method(), "POST");
                    assert_eq!(req.uri().path(), "/v1/operations/inbox");
                    assert_eq!(req.headers()["host"], "localhost");
                    tokens
                        .verify_authorization(req.headers()["authorization"].to_str().unwrap())
                        .unwrap();
                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                    let decoded = ops::Inbox::spec().decode_request(&bytes).unwrap();
                    seen.lock().unwrap().push(decoded);
                    Ok::<_, Infallible>(
                        hyper::Response::builder()
                            .header("content-type", "application/json; charset=utf-8")
                            .body(Full::new(Bytes::from(
                                serde_json::to_vec(&page_reply()).unwrap(),
                            )))
                            .unwrap(),
                    )
                }
            });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await
                .unwrap();
        }
    });
    let mut client = server.client();
    client.set_token(token.authorization_header());
    let typed = client.call::<ops::Inbox>(&inbox(), DEADLINE).await.unwrap();
    let repeated = client.call::<ops::Inbox>(&inbox(), DEADLINE).await.unwrap();
    assert_eq!(typed, page_reply());
    assert_eq!(typed, repeated);
    server.finish().await;
    assert_eq!(
        *requests.lock().unwrap(),
        vec![Request::Inbox(inbox()), Request::Inbox(inbox())]
    );
}

#[tokio::test]
async fn exact_ceremony_and_build_refusals() {
    let proposal = ProposalId::from_bytes([3; 16]);
    let response = ops::Confirm::response(Reply::ceremony(proposal)).unwrap();
    let server = Server::raw(wire(
        200,
        "application/json",
        &serde_json::to_vec(&response).unwrap(),
    ))
    .await;
    let result = server
        .client()
        .call::<ops::Confirm>(
            &ConfirmRequest {
                secret_grants: Vec::new(),
                confirmation: None,
                proposal,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    assert_eq!(result, response);
    assert_eq!(result.reply.exit_code(), 7);
    server.finish().await;
    let client = LocalClient::new("/nonexistent/ratatoskr/api.sock", 0);
    assert_eq!(
        client
            .call::<ops::Pair>(&PairRequest {}, DEADLINE)
            .await
            .unwrap()
            .reply
            .outcome(),
        Some(&Outcome::CapabilityAbsent)
    );
}

#[tokio::test]
async fn malformed_and_partial_responses_never_claim_definite_failure() {
    let valid = json!(page_reply());
    let mut wrong_operation = valid.clone();
    wrong_operation["operation"] = json!("space.get");
    let mut wrong_schema = valid.clone();
    wrong_schema["schema"] = json!("cli.json.space.get");
    let mut wrong_result = valid.clone();
    wrong_result["reply"]["result"] = json!({"garbage":true});
    let mut unknown_outcome = valid.clone();
    unknown_outcome["reply"] = json!({"status":"reported","outcome":"made-up-outcome"});
    let mut cases = vec![
        wire(200, "application/json", b"{"),
        wire(200, "text/html", &serde_json::to_vec(&valid).unwrap()),
        wire(302, "application/json", b"{}"),
        wire(500, "application/json", b"private server internals"),
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{}"
            .to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{".to_vec(),
        Vec::new(),
        wire(200, "application/json", &vec![b' '; MAX_JSON_BYTES + 1]),
    ];
    for value in [wrong_operation, wrong_schema, wrong_result, unknown_outcome] {
        cases.push(wire(
            200,
            "application/json",
            &serde_json::to_vec(&value).unwrap(),
        ));
    }
    for bytes in cases {
        let server = Server::raw(bytes).await;
        let error = server
            .client()
            .call::<ops::Inbox>(&inbox(), DEADLINE)
            .await
            .unwrap_err();
        assert_eq!(error.outcome(), Outcome::OutcomeUnknown { reason: None });
        assert!(!error.to_string().contains("private"));
        server.finish().await;
    }
}

#[tokio::test]
async fn credentials_and_peer_identity_fail_closed() {
    let server = Server::raw(wire(401, "application/json", b"{}")).await;
    let error = server
        .client()
        .call::<ops::Inbox>(&inbox(), DEADLINE)
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::PolicyDenied);
    server.finish().await;
    let (mut server, listener) = Server::new().await;
    server.tasks.spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut byte = [0; 1];
        assert_eq!(
            socket.read(&mut byte).await.unwrap(),
            0,
            "no credentials or request may reach the wrong UID"
        );
    });
    let uid = current_user_id().wrapping_add(1);
    let mut client = LocalClient::new(&server.path, uid);
    let token = TokenRegistry::new().mint(&mut rand_core::OsRng).unwrap();
    client.set_token(token.authorization_header());
    assert_eq!(
        client
            .call::<ops::Inbox>(&inbox(), DEADLINE)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    server.finish().await;
}

#[tokio::test]
async fn input_errors_are_caught_before_connecting() {
    let client = LocalClient::new("/nonexistent/ratatoskr/api.sock", 0);
    assert_eq!(
        client
            .call::<ops::SpaceList>(
                &PageRequest {
                    limit: 0,
                    ..PageRequest::default()
                },
                DEADLINE
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    assert_eq!(
        client
            .call::<ops::SpaceGet>(
                &SpaceRequest {
                    space: SpaceId::from_bytes([0; 16])
                },
                DEADLINE
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetUnavailable
    );
}

#[tokio::test]
async fn typed_sse_preserves_outcomes_and_requires_explicit_completion() {
    let response =
        ops::InboxWatch::response(Reply::refused(Outcome::PolicyStaleSyncRequired).unwrap())
            .unwrap();
    let event = encode_sse_response(&response).unwrap();
    let server = Server::raw(wire(
        200,
        "text/event-stream",
        format!(": heartbeat\n\n{event}{SSE_END}").as_bytes(),
    ))
    .await;
    let mut stream = server
        .client()
        .subscribe::<ops::InboxWatch>(&inbox(), DEADLINE)
        .await
        .unwrap();
    assert_eq!(stream.next(DEADLINE).await.unwrap(), Some(response));
    assert_eq!(stream.next(DEADLINE).await.unwrap(), None);
    assert_eq!(stream.next(DEADLINE).await.unwrap(), None);
    server.finish().await;
    let server = Server::raw(wire(200, "text/event-stream", event.as_bytes())).await;
    let mut stream = server
        .client()
        .subscribe::<ops::InboxWatch>(&inbox(), DEADLINE)
        .await
        .unwrap();
    assert!(stream.next(DEADLINE).await.unwrap().is_some());
    assert_eq!(
        stream.next(DEADLINE).await.unwrap_err().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    server.finish().await;
}

#[tokio::test]
async fn timeout_closes_the_owned_connection_and_does_not_retry() {
    let (mut server, listener) = Server::new().await;
    server.tasks.spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        let mut byte = [0; 1];
        assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    });
    let error = server
        .client()
        .call::<ops::Inbox>(&inbox(), Duration::from_millis(100))
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::TimedOut);
    server.finish().await;
}

#[tokio::test]
async fn cancelled_unary_call_drops_socket_without_detached_driver() {
    let (mut server, listener) = Server::new().await;
    let (submitted, received) = tokio::sync::oneshot::channel();
    server.tasks.spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        submitted.send(()).unwrap();
        let mut byte = [0; 1];
        assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
    });
    let client = server.client();
    let request = inbox();
    tokio::select! {
        result = client.call::<ops::Inbox>(&request, DEADLINE) => panic!("unexpected result: {result:?}"),
        _ = received => {}
    }
    server.finish().await;
}

#[tokio::test]
async fn cancelled_sse_wait_resumes_partial_event_and_drop_closes_socket() {
    let (mut server, listener) = Server::new().await;
    let response = ops::InboxWatch::response(Reply::Completed {
        result: InboxPage {
            admission_notice: None,
            messages: vec![],
            next_cursor: Some("next".into()),
        },
    })
    .unwrap();
    let event = encode_sse_response(&response).unwrap();
    let (partial_tx, partial_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    server.tasks.spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_request(&mut socket).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await
            .unwrap();
        socket.write_all(&event.as_bytes()[..25]).await.unwrap();
        partial_tx.send(()).unwrap();
        resume_rx.await.unwrap();
        socket.write_all(&event.as_bytes()[25..]).await.unwrap();
        let mut byte = [0; 1];
        assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
    });
    let mut stream = server
        .client()
        .subscribe::<ops::InboxWatch>(&inbox(), DEADLINE)
        .await
        .unwrap();
    tokio::select! {
        biased;
        result = stream.next(DEADLINE) => panic!("partial event became a response: {result:?}"),
        _ = partial_rx => {}
    }
    resume_tx.send(()).unwrap();
    assert_eq!(stream.next(DEADLINE).await.unwrap(), Some(response));
    drop(stream);
    server.finish().await;
}

#[tokio::test]
async fn stream_errors_close_and_do_not_hide_as_success() {
    for event in [
        "event: response\ndata: {}\n\n",
        "event: end\ndata: false\n\n",
        "event: unexpected\ndata: {}\n\n",
        "data: \u{0}\n\n",
    ] {
        let server = Server::raw(wire(200, "text/event-stream", event.as_bytes())).await;
        let mut stream = server
            .client()
            .subscribe::<ops::InboxWatch>(&inbox(), DEADLINE)
            .await
            .unwrap();
        assert_eq!(
            stream.next(DEADLINE).await.unwrap_err().outcome(),
            Outcome::OutcomeUnknown { reason: None }
        );
        assert!(stream.next(DEADLINE).await.unwrap().is_none());
        server.finish().await;
    }
}

#[tokio::test]
async fn send_then_read_preserves_the_same_json_and_typed_surface_contract() {
    use rtk_types::{
        HeaderDigest, MessageRef, PrincipalId, RequestId, Seq, ThreadId, Timestamp, WakeLevel,
    };
    let (mut server, listener) = Server::new().await;
    let message = MessageRef {
        space: SpaceId::from_bytes([1; 16]),
        seq: Seq(1),
        header_digest: HeaderDigest::from_bytes([2; 32]),
    };
    let thread = ThreadId::from_bytes([3; 16]);
    let stored = Arc::new(Mutex::new(None));
    server.tasks.spawn(async move {
        for _ in 0..2 {
            let (socket, _) = listener.accept().await.unwrap();
            let stored = stored.clone();
            let service = service_fn(move |request: hyper::Request<Incoming>| {
                let stored = stored.clone();
                async move {
                    let spec = rtk_api::operation(
                        request.uri().path().trim_start_matches("/v1/operations/"),
                    )
                    .unwrap();
                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                    let output = match spec.decode_request(&bytes).unwrap() {
                        Request::MessageSend(args) => {
                            *stored.lock().unwrap() = Some(MessageView {
                                disclosures: None,
                                provenance: None,
                                message,
                                author: PrincipalId::from_bytes([4; 16]),
                                on_behalf_of: None,
                                copy_attribution: None,
                                thread,
                                kind: rtk_types::Kind::Text,
                                state: MessageStateView::Own,
                                trust: TrustFloorView::MemberVerified,
                                text: Some(args.text),
                                content: None,
                                secret: None,
                                reply_to: args.reply_to,
                                reply: None,
                                mentions: vec![],
                                refs: args.refs,
                                links: vec![],
                                attachments: vec![],
                                supersedes: None,
                                superseded_by: None,
                                at: Timestamp::from_millis(100),
                                shared: None,
                                burn_label: None,
                                host_readable: Some(false),
                                conversation: None,
                            });
                            json!(
                                ops::MessageSend::response(Reply::Reported {
                                    outcome: Outcome::WakeDowngraded {
                                        reason: Some(rtk_types::WakeReason::RateLimit)
                                    },
                                    result: Some(MessageSendResult::Accepted(SendResult {
                                        idempotency_key: None,
                                        message,
                                        requested: args.wake,
                                        granted: WakeLevel::None,
                                        wake_outcome: Some(Outcome::WakeDowngraded {
                                            reason: Some(rtk_types::WakeReason::RateLimit)
                                        })
                                    })),
                                    proposal_id: None,
                                    retry_after: None,
                                    reason: None
                                })
                                .unwrap()
                            )
                        }
                        Request::MessageRead(args) => {
                            assert_eq!(args.message, message);
                            json!(
                                ops::MessageRead::response(Reply::Completed {
                                    result: stored.lock().unwrap().clone().unwrap()
                                })
                                .unwrap()
                            )
                        }
                        _ => panic!("unexpected request"),
                    };
                    spec.validate_response(&serde_json::to_vec(&output).unwrap())
                        .unwrap();
                    Ok::<_, Infallible>(
                        hyper::Response::builder()
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(serde_json::to_vec(&output).unwrap())))
                            .unwrap(),
                    )
                }
            });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await
                .unwrap();
        }
    });
    let client = server.client();
    let send = MessageSendRequest {
        space: message.space,
        thread: Some(thread),
        text: "surface parity".into(),
        idempotency_key: RequestId::from_bytes([5; 16]),
        reply_to: None,
        automatic: None,
        quote: None,
        mentions: vec![],
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: vec![],
        attachments: vec![],
        wake: WakeLevel::Normal,
        wake_targets: vec![],
        retention: None,
        burn: None,
        derivative_policy: None,
    };
    let sent = client
        .call::<ops::MessageSend>(&send, DEADLINE)
        .await
        .unwrap();
    assert_eq!(sent.reply.exit_code(), 9);
    assert_eq!(
        sent.reply.outcome(),
        Some(&Outcome::WakeDowngraded {
            reason: Some(rtk_types::WakeReason::RateLimit)
        })
    );
    let read = client
        .call::<ops::MessageRead>(&MessageRequest { message }, DEADLINE)
        .await
        .unwrap();
    let typed = read.clone();
    let Reply::Completed { result } = typed.reply else {
        panic!("read refused")
    };
    assert_eq!(result.text.as_deref(), Some("surface parity"));
    assert!(
        jsonschema::validator_for(&ops::MessageRead::spec().response_schema())
            .unwrap()
            .is_valid(&json!(read))
    );
    server.finish().await;
}

#[tokio::test]
async fn rejected_http_arguments_are_definitely_not_submitted() {
    for status in [400, 413] {
        let server = Server::raw(wire(status, "application/json", b"{}")).await;
        let error = server
            .client()
            .call::<ops::Inbox>(&inbox(), DEADLINE)
            .await
            .unwrap_err();
        assert_eq!(error.outcome(), Outcome::Malformed);
        server.finish().await;
    }
}

#[tokio::test]
async fn call_success_comes_from_the_executor_and_pair_refusal_names_the_record() {
    let announcement = rtk_types::MessageRef {
        space: SpaceId::from_bytes([1; 16]),
        seq: rtk_types::Seq(1),
        header_digest: rtk_types::HeaderDigest::from_bytes([2; 32]),
    };
    let response = ops::CallJoin::response(Reply::Completed {
        result: CallView {
            phones: vec![],
            assurance: rtk_types::EvidenceStatus::Unreviewed,
            announcement,
            thread: rtk_types::ThreadId::from_bytes([4; 16]),
            starter: rtk_types::DeviceId::from_bytes([3; 16]),
            forwarded_by: None,
            forwarder_logging: None,
            participants: vec![rtk_types::DeviceId::from_bytes([3; 16])],
            own: None,
            muted: vec![],
            recorders: vec![],
            active: true,
            hidden_speaking: true,
            awaiting: None,
        },
    })
    .unwrap();
    let server = Server::raw(wire(
        200,
        "application/json",
        &serde_json::to_vec(&response).unwrap(),
    ))
    .await;
    assert_eq!(
        server
            .client()
            .call::<ops::CallJoin>(&CallRequest { announcement }, DEADLINE)
            .await
            .unwrap(),
        response
    );
    server.finish().await;
    let args: PairRequest = serde_json::from_value(json!({"code":"123-456"})).unwrap();
    let reply = LocalClient::new("/nonexistent/api.sock", 0)
        .call::<ops::Pair>(&args, DEADLINE)
        .await
        .unwrap();
    assert_eq!(json!(reply)["reply"]["reason"], "no-vetting-record:cpace");
}

#[tokio::test]
async fn additive_response_fields_preserve_a_completed_mutation() {
    let reply = ops::ThreadFollow::response(Reply::Completed { result: Empty {} }).unwrap();
    let mut wire_reply = json!(reply);
    wire_reply["future_metadata"] = json!(true);
    wire_reply["reply"]["future_metadata"] = json!(true);
    wire_reply["reply"]["result"]["future_metadata"] = json!(true);
    let server = Server::raw(wire(
        200,
        "application/json",
        &serde_json::to_vec(&wire_reply).unwrap(),
    ))
    .await;
    let result = server
        .client()
        .call::<ops::ThreadFollow>(
            &ThreadRequest {
                space: SpaceId::from_bytes([1; 16]),
                thread: rtk_types::ThreadId::from_bytes([2; 16]),
            },
            DEADLINE,
        )
        .await
        .unwrap();
    assert_eq!(result.reply.exit_code(), 0);
    server.finish().await;
}

#[path = "support/corpus.rs"]
mod corpus;
#[path = "support/exchange.rs"]
mod exchange;

#[tokio::test]
async fn every_operation_round_trips_over_its_real_local_http_or_sse_binding() {
    let fixtures = corpus::requests();
    let responses = Arc::new(corpus::responses());
    let server_responses = Arc::clone(&responses);
    assert_eq!(fixtures.len(), rtk_api::operations().len());
    let (mut server, listener) = Server::new().await;
    let count = fixtures.len() - 1; // D1 is the only local refusal.
    server.tasks.spawn(async move {
        for _ in 0..count {
            let (socket, _) = listener.accept().await.unwrap();
            let responses = Arc::clone(&server_responses);
            let service = service_fn(move |request: hyper::Request<Incoming>| {
                let responses = Arc::clone(&responses);
                async move {
                    let spec = rtk_api::operation(
                        request.uri().path().trim_start_matches("/v1/operations/"),
                    )
                    .unwrap();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let parsed = spec.decode_request(&body).unwrap();
                    assert_eq!(parsed.operation(), spec.id);
                    let reply = &responses[spec.id.as_str()];
                    spec.validate_response(&serde_json::to_vec(&reply).unwrap())
                        .unwrap_or_else(|error| {
                            panic!("{} response failed validation: {error}", spec.id.as_str())
                        });
                    let (mime, body) = if spec.streaming {
                        (
                            "text/event-stream",
                            format!("event: response\ndata: {reply}\n\n{SSE_END}"),
                        )
                    } else {
                        ("application/json", reply.to_string())
                    };
                    Ok::<_, Infallible>(
                        hyper::Response::builder()
                            .header("content-type", mime)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                }
            });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await
                .unwrap();
        }
    });
    let client = server.client();
    for (id, args) in fixtures {
        let spec = rtk_api::operation(&id).unwrap();
        let request = spec
            .decode_request(&serde_json::to_vec(&args).unwrap())
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        let reply = exchange::exchange(&client, request).await;
        assert_eq!(reply["operation"], id);
        assert_eq!(reply["schema"], json!(spec.schema_id()));
        assert_eq!(reply, responses[&id], "{id}");
    }
    server.finish().await;
}
