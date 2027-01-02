//! An OAuth issuer that knows a few tokens by name, for as long as the test lasts.
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

pub struct Issuer {
    pub config: rtk_gateway::launch::OAuthConfig,
    pub queries: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    _task: tokio::task::JoinSet<()>,
}

/// Start it for the gateway at `origin`. `clients` are the ones its tokens speak for.
pub async fn start(
    directory: &Path,
    origin: &str,
    clients: Vec<rtk_gateway::OAuthClient>,
) -> Issuer {
    let ca = rtk_testkit::TestCa::new();
    let certificate = ca.issue_localhost();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let kept = |name: &str, bytes: &[u8]| -> PathBuf {
        let path = directory.join(name);
        std::io::Write::write_all(&mut rtk_crypto::private_fs::create(&path).unwrap(), bytes)
            .unwrap();
        path
    };
    let config = rtk_gateway::launch::OAuthConfig {
        issuer: "https://issuer.invalid".into(),
        introspection: format!("https://{address}/introspect"),
        credential: kept("issuer.credential", b"Basic fixture"),
        ca: vec![kept("issuer.der", &ca.cert_der())],
        clients,
    };
    let tls = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(certificate.server_config()));
    let audience = format!("{origin}/mcp");
    let mut task = tokio::task::JoinSet::new();
    let queries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = queries.clone();
    task.spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let Ok(mut socket) = tls.accept(socket).await else {
                continue;
            };
            let mut asked = Vec::new();
            // The form is short and its last field is known.
            while !asked.ends_with(b"token_type_hint=access_token") {
                assert!(asked.len() < 16_384);
                asked.push(socket.read_u8().await.unwrap());
            }
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let asked = String::from_utf8(asked).unwrap();
            assert!(asked.starts_with("POST /introspect "));
            assert!(asked.contains("Basic fixture"));
            let expires = rtk_env::Clock::now(&rtk_env::SystemClock).as_millis() / 1000 + 300;
            let known = |client: &str, scope: &str| {
                serde_json::json!({"active": true, "iss": "https://issuer.invalid",
                    "aud": &audience, "exp": expires, "client_id": client, "scope": scope})
            };
            let token = asked.rsplit("token=").next().unwrap();
            let answer = match token.split('&').next().unwrap() {
                "reader.token" => known("connector", "message_read inbox message_delete"),
                "nothing.token" => known("connector", "message_delete"),
                "stranger.token" => known("another-app", "message_read"),
                "elsewhere.token" => {
                    let mut claims = known("connector", "message_read");
                    claims["aud"] = "https://elsewhere.invalid/mcp".into();
                    claims
                }
                _ => serde_json::json!({"active": false}),
            }
            .to_string();
            let _ = socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                        answer.len()
                    )
                    .as_bytes(),
                )
                .await;
            let _ = socket.shutdown().await;
        }
    });
    Issuer {
        config,
        queries,
        _task: task,
    }
}
