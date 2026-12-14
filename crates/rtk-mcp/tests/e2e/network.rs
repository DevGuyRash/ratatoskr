//! PRD §§4.8 and 17.2. Real MCP clients against a separate daemon and adapter.
use super::Daemon;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rtk_testkit::TestCa;
use serde_json::{Value, json};
use std::{
    io::Write,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    process::{Child, Command},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

const AUTH: &str = "Bearer network-fixture";

struct Edge {
    address: SocketAddr,
    tls: Option<TlsConnector>,
    child: Child,
    drivers: JoinSet<()>,
}

impl Edge {
    async fn start(daemon: &Daemon, secure: bool, issuer: Option<(SocketAddr, &TestCa)>) -> Self {
        let address = SocketAddr::from(([127, 0, 0, 1], rtk_testkit::free_port()));
        let mut command = Command::new(env!("CARGO_BIN_EXE_rtk-mcp"));
        let tls = if secure {
            let ca = TestCa::new();
            let identity = ca.issue_localhost();
            let path = daemon._state.path();
            let key = path.join("test-key.pem");
            let cert = path.join("test-cert.pem");
            std::fs::write(&cert, identity.cert_pem()).unwrap();
            rtk_crypto::private_fs::create(&key)
                .unwrap()
                .write_all(identity.key_pem().as_bytes())
                .unwrap();
            command
                .args(["--https", "--tls-cert"])
                .arg(cert)
                .arg("--tls-key")
                .arg(key);
            Some(TlsConnector::from(Arc::new(ca.client_config())))
        } else {
            command.arg("--http");
            None
        };
        command
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTK_API_SOCKET", &daemon.socket)
            .env("RTK_API_TOKEN", &daemon.authorization)
            .args([
                "--listen",
                &address.to_string(),
                "--allow-tool",
                "daemon_status",
            ]);
        if let Some((endpoint, ca)) = issuer {
            let root = daemon._state.path().join("ca.der");
            std::fs::write(&root, ca.cert_der()).unwrap();
            command
                .env("RTK_MCP_INTROSPECTION_AUTHORIZATION", "Basic fixture")
                .args([
                    "--oauth-issuer",
                    "https://issuer.invalid",
                    "--oauth-resource",
                    &format!("https://{address}/mcp"),
                    "--oauth-introspection",
                    &format!("https://{endpoint}/introspect"),
                    "--oauth-ca",
                ])
                .arg(root);
        } else {
            let expiry = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 300;
            command
                .env("RTK_MCP_OAUTH_TOKEN", AUTH)
                .args(["--oauth-expires-at", &expiry.to_string()]);
        }
        let mut child = command.kill_on_drop(true).spawn().unwrap();
        timeout(Duration::from_secs(15), async {
            while TcpStream::connect(address).await.is_err() {
                assert!(child.try_wait().unwrap().is_none());
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        Self {
            address,
            tls,
            child,
            drivers: JoinSet::new(),
        }
    }

    async fn stream(&self) -> Box<dyn Io> {
        let socket = TcpStream::connect(self.address).await.unwrap();
        if let Some(tls) = &self.tls {
            Box::new(
                tls.connect("localhost".try_into().unwrap(), socket)
                    .await
                    .unwrap(),
            )
        } else {
            Box::new(socket)
        }
    }

    async fn send(&mut self, request: Request<Full<Bytes>>) -> Response<Incoming> {
        let (mut sender, driver) =
            hyper::client::conn::http1::handshake(TokioIo::new(self.stream().await))
                .await
                .unwrap();
        self.drivers.spawn(async move {
            let _ = driver.await;
        });
        sender.send_request(request).await.unwrap()
    }

    fn request(&self, path: &str) -> http::request::Builder {
        Request::builder()
            .uri(path)
            .header(header::HOST, self.address.to_string())
    }

    async fn post(&mut self, path: &str, msg: &Value, accept: &str) -> Response<Incoming> {
        let req = self
            .request(path)
            .method("POST")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, accept)
            .header(header::AUTHORIZATION, AUTH)
            .body(Full::new(Bytes::from(msg.to_string())))
            .unwrap();
        self.send(req).await
    }

    async fn websocket(&self, call: &Value) {
        let stream = self.stream().await;
        let scheme = if self.tls.is_some() { "wss" } else { "ws" };
        let mut request = format!("{scheme}://{}/ws", self.address)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, AUTH.parse().unwrap());
        request
            .headers_mut()
            .insert(header::SEC_WEBSOCKET_PROTOCOL, "mcp".parse().unwrap());
        let (mut socket, response) = tokio_tungstenite::client_async(request, stream)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(response.headers()[header::SEC_WEBSOCKET_PROTOCOL], "mcp");
        for command in [
            json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
            call.clone(),
        ] {
            socket
                .send(Message::Text(command.to_string().into()))
                .await
                .unwrap();
            let message = socket.next().await.unwrap().unwrap().into_text().unwrap();
            let result: Value = serde_json::from_str(&message).unwrap();
            assert_eq!(result["id"], command["id"]);
            if result["id"] == 2 {
                check_status(&result);
            }
        }
        socket.close(None).await.unwrap();
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

fn check_status(value: &Value) {
    assert_eq!(value["id"], 2);
    assert_eq!(
        value["result"]["structuredContent"]["operation"],
        "daemon.status"
    );
    assert_eq!(
        value["result"]["structuredContent"]["reply"]["status"], "completed",
        "{value}"
    );
}

async fn json_body(response: Response<Incoming>) -> Value {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

async fn event(body: &mut Incoming) -> rtk_api::SseEvent {
    let mut decoder = rtk_api::SseDecoder::new();
    while let Some(frame) = body.frame().await {
        let data = frame.unwrap().into_data().unwrap();
        let mut events = decoder.push(&data).unwrap();
        if !events.is_empty() {
            assert_eq!(events.len(), 1);
            return events.remove(0);
        }
    }
    panic!("stream ended before event")
}

#[tokio::test]
async fn loopback_transports_use_the_same_scoped_daemon_and_deny_ungranted_tools() {
    let mut daemon = Daemon::start().await;
    let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"daemon_status","arguments":{}}});
    for secure in [false, true] {
        let mut edge = Edge::start(&daemon, secure, None).await;
        timeout(Duration::from_secs(35), async {
            for path in ["/sse", "/ws"] {
                let req = edge.request(path).body(Full::new(Bytes::new())).unwrap();
                let denial = edge.send(req).await;
                assert_eq!(denial.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(denial.headers()[header::WWW_AUTHENTICATE],"Bearer");
            }
            let discover = json!({"jsonrpc":"2.0","id":22,"method":"server/discover","params":{"_meta":{
                "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                "io.modelcontextprotocol/clientInfo":{"name":"fixture","version":"1"},
                "io.modelcontextprotocol/clientCapabilities":{}
            }}});
            let request = |edge: &Edge, method| edge.request("/mcp").method("POST")
                .header(header::AUTHORIZATION,AUTH)
                .header("Mcp-Method",method)
                .header("Mcp-Protocol-Version","2026-07-28")
                .body(Full::new(Bytes::from(discover.to_string()))).unwrap();
            let discovery = json_body(edge.send(request(&edge,"server/discover")).await).await;
            assert_eq!(discovery["result"]["supportedVersions"][0],"2026-07-28");
            assert_eq!(discovery["result"]["resultType"],"complete");
            let mismatch = edge.send(request(&edge,"tools/call")).await;
            assert_eq!(mismatch.status(),StatusCode::BAD_REQUEST);
            let error:Value = serde_json::from_slice(&mismatch.into_body().collect().await.unwrap().to_bytes()).unwrap();
            assert_eq!(error["error"]["code"],-32020);
            let mut modern_call=call.clone();
            modern_call["params"]["_meta"]=discover["params"]["_meta"].clone();
            for (complete,expected) in [(true,200),(false,400)] {
                if !complete { modern_call["params"]["_meta"].as_object_mut().unwrap().remove("io.modelcontextprotocol/clientCapabilities"); }
                let req=edge.request("/mcp").method("POST").header(header::AUTHORIZATION,AUTH)
                    .header("Mcp-Protocol-Version","2026-07-28").header("Mcp-Method","tools/call")
                    .header("Mcp-Name","=?base64?ZGFlbW9uX3N0YXR1cw==?=")
                    .body(Full::new(Bytes::from(modern_call.to_string()))).unwrap();
                let reply=edge.send(req).await;
                assert_eq!(reply.status(),expected);
                let payload:Value=serde_json::from_slice(&reply.into_body().collect().await.unwrap().to_bytes()).unwrap();
                if complete { check_status(&payload); } else {assert_eq!(payload["error"]["code"],-32602);}
            }
            assert_eq!(edge.post("/messages?session_id=missing",&call,"application/json").await.status(),StatusCode::NOT_FOUND);
            let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
            let available = json_body(edge.post("/mcp",&list,"application/json").await).await;
            assert_eq!(available["result"]["tools"].as_array().unwrap().len(),1);
            assert_eq!(available["result"]["tools"][0]["name"],"daemon_status");
            let result = edge.post("/mcp", &call, "application/json").await;
            assert_eq!(
                result
                    .headers()
                    .contains_key(header::STRICT_TRANSPORT_SECURITY),
                secure
            );
            check_status(&json_body(result).await);
            let mut denied = call.clone();
            denied["params"]["name"] = "pair".into();
            let denied = edge.post("/mcp", &denied, "application/json").await;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            assert!(denied.headers()[header::WWW_AUTHENTICATE].to_str().unwrap().contains("insufficient_scope"));
            let initialized = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
            assert_eq!(
                edge.post("/mcp", &initialized, "text/event-stream")
                    .await
                    .status(),
                StatusCode::ACCEPTED
            );
            let response = edge
                .post("/mcp", &call, "application/json, text/event-stream")
                .await;
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "text/event-stream"
            );
            let mut body = response.into_body();
            let message = event(&mut body).await;
            assert_eq!(message.event, "message");
            check_status(&serde_json::from_str(&message.data).unwrap());
            assert!(body.frame().await.is_none());
            let req = edge
                .request("/sse")
                .header(header::AUTHORIZATION, AUTH)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let mut legacy = edge.send(req).await.into_body();
            let endpoint = event(&mut legacy).await;
            assert_eq!(endpoint.event, "endpoint");
            assert!(endpoint.data.starts_with("/messages?session_id="));
            assert_eq!(
                edge.post(&endpoint.data, &call, "application/json")
                    .await
                    .status(),
                StatusCode::ACCEPTED
            );
            check_status(&serde_json::from_str(&event(&mut legacy).await.data).unwrap());
            edge.websocket(&call).await;
        })
        .await
        .unwrap();
        edge.child.kill().await.unwrap();
        edge.drivers.shutdown().await;
    }
    daemon.child.kill().await.unwrap();
}

#[tokio::test]
async fn discovers_issuer_and_rechecks_scopes_and_expiry_for_new_access_tokens() {
    use hyper::service::service_fn;
    use tokio_rustls::TlsAcceptor;
    let mut daemon = Daemon::start().await;
    let issuer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca = TestCa::new();
    let accept = TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
    let mut edge = Edge::start(&daemon, true, Some((issuer.local_addr().unwrap(), &ca))).await;
    let resource = format!("https://{}/mcp", edge.address);
    let metadata = edge
        .request("/.well-known/oauth-protected-resource/mcp")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let value = json_body(edge.send(metadata).await).await;
    assert_eq!(value["resource"], resource);
    assert_eq!(
        value["authorization_servers"],
        json!(["https://issuer.invalid"])
    );
    let provider = tokio::spawn(async move {
        for (token, principal) in [
            ("first", "first"),
            ("revoked", "revoked"),
            ("expired", "expired"),
            ("different", "different"),
            ("ungranted", "ungranted"),
            ("wrong-issuer", "wrong-issuer"),
            ("missing-scope", "missing-scope"),
            ("renewed", "renewed"),
            ("live", "open"),
            ("live", "granted"),
            ("live", "revoked"),
            ("stream", "open"),
            ("other", "granted"),
            ("stream", "granted"),
            ("stream", "ungranted"),
        ] {
            let (socket, _) = issuer.accept().await.unwrap();
            let socket = accept.accept(socket).await.unwrap();
            let resource = resource.clone();
            let handler = service_fn(move |request: Request<Incoming>| {
                let resource = resource.clone();
                async move {
                    assert_eq!(request.uri().path(), "/introspect");
                    assert_eq!(request.headers()[header::AUTHORIZATION], "Basic fixture");
                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(bytes, format!("token={token}&token_type_hint=access_token"));
                    let exp = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs()
                        + 300;
                    let mut result = json!({"active":principal!="revoked","iss":if principal=="wrong-issuer" {"https://other.invalid"} else {"https://issuer.invalid"},
                        "scope": if principal=="ungranted" {"pair"} else {"daemon_status pair"},
                        "aud":if principal=="different" {"https://other.invalid/mcp"}else{&resource},
                        "exp": if principal=="expired" {1}else{exp}});
                    if principal == "missing-scope" {
                        result.as_object_mut().unwrap().remove("scope");
                    }
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                        result.to_string(),
                    ))))
                }
            });
            hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(socket), handler)
                .await
                .unwrap();
        }
    });
    let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"daemon_status","arguments":{}}});
    timeout(Duration::from_secs(30), async {
        for (principal, expected) in [
            ("first", 200),
            ("revoked", 401),
            ("expired", 401),
            ("different", 401),
            ("ungranted", 403),
            ("wrong-issuer", 401),
            ("missing-scope", 403),
            ("renewed", 200),
        ] {
            let req = edge
                .request("/mcp")
                .method("POST")
                .header(header::AUTHORIZATION, format!("Bearer {principal}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(call.to_string())))
                .unwrap();
            let reply = edge.send(req).await;
            assert_eq!(reply.status().as_u16(), expected, "{principal}");
            if expected == 200 {
                check_status(&json_body(reply).await);
            } else if expected == 403 {
                let challenge = reply.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
                assert!(challenge.contains(r#"error="insufficient_scope""#));
                assert!(challenge.contains(r#"scope="daemon_status""#));
            } else if expected == 401 {
                assert!(
                    reply.headers()[header::WWW_AUTHENTICATE]
                        .to_str()
                        .unwrap()
                        .contains("resource_metadata")
                );
            }
        }
        let mut request = format!("wss://{}/ws", edge.address)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, "Bearer live".parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::client_async(request, edge.stream().await)
            .await
            .unwrap();
        for allowed in [true, false] {
            ws.send(Message::Text(call.to_string().into()))
                .await
                .unwrap();
            let response: Value =
                serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap())
                    .unwrap();
            if allowed {
                check_status(&response);
            } else {
                assert_eq!(response["error"]["code"], -32003);
                assert!(response.get("result").is_none());
            }
        }
        ws.close(None).await.unwrap();
        let req = edge
            .request("/sse")
            .header(header::AUTHORIZATION, "Bearer stream")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let mut body = edge.send(req).await.into_body();
        let endpoint = event(&mut body).await.data;
        for (token, status) in [("other", 404), ("stream", 202), ("stream", 403)] {
            let req = edge
                .request(&endpoint)
                .method("POST")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Full::new(Bytes::from(call.to_string())))
                .unwrap();
            assert_eq!(edge.send(req).await.status().as_u16(), status);
            if status == 202 {
                check_status(&serde_json::from_str(&event(&mut body).await.data).unwrap());
            }
        }
        provider.await.unwrap();
    })
    .await
    .unwrap();
    edge.child.kill().await.unwrap();
    edge.drivers.shutdown().await;
    daemon.child.kill().await.unwrap();
}

#[tokio::test]
async fn local_tool_grant_is_single_use_and_specific_to_the_operation_and_arguments() {
    use rtkd_core::api::mcp::{Holder, PREFIX};
    let mut daemon = Daemon::start().await;
    for (operation, arguments, authorized, seconds, status) in [
        ("daemon.status", "{}", true, 60, 200),
        ("daemon.status", "{}", false, 60, 403),
        ("daemon.status", "{}", true, 0, 403),
        ("pair", "{}", true, 60, 403),
        ("daemon.status", "{\"other\":true}", true, 60, 403),
    ] {
        let socket = rtk_ipc::connect_stream(&daemon.socket).await.unwrap();
        assert_eq!(
            rtk_ipc::peer_credentials(&socket).unwrap().uid,
            rtk_ipc::current_user_id()
        );
        let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
            .await
            .unwrap();
        let driver = tokio::spawn(driver);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let expires = rtk_types::Timestamp::from_millis((now.as_secs() + seconds) * 1000);
        let (holder, payload) = Holder::prepare(b"{}", expires);
        let grant = sender
            .send_request(
                Request::post(format!("{PREFIX}/daemon.status"))
                    .header("Host", "localhost")
                    .header(header::AUTHORIZATION, &daemon.authorization)
                    .body(Full::new(Bytes::from(payload)))
                    .unwrap(),
            )
            .await
            .unwrap();
        if seconds == 0 {
            assert_eq!(grant.status(), 403);
            drop(grant);
            drop(sender);
            driver.await.unwrap().unwrap();
            continue;
        }
        assert_eq!(grant.status(), 200);
        let bytes = grant.into_body().collect().await.unwrap().to_bytes();
        let holder = if authorized {
            holder
        } else {
            Holder::prepare(b"{}", expires).0
        };
        let auth = holder
            .present(zeroize::Zeroizing::new(bytes.to_vec()))
            .unwrap();
        for expected in [status, 401] {
            let request = Request::post(format!("/v1/operations/{operation}"))
                .header("Host", "localhost")
                .header(header::AUTHORIZATION, &auth)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(arguments.as_bytes())))
                .unwrap();
            sender.ready().await.unwrap();
            let result = sender.send_request(request).await.unwrap();
            assert_eq!(result.status().as_u16(), expected);
            result.into_body().collect().await.unwrap();
        }
        drop(sender);
        driver.await.unwrap().unwrap();
    }
    daemon.child.kill().await.unwrap();
}
