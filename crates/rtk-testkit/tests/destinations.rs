mod common;

use rtk_testkit::{
    TestCa,
    destinations::{EchoingDestination, Redirector, ReflectingDestination, Reflection},
};
use std::io::Read;
use zeroize::Zeroizing;

#[tokio::test]
async fn generated_canaries_can_be_planted_in_http_headers() {
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    use rtk_testkit::canary::{Canary, CanaryScanner, Encoding};

    let canary = Canary::generate(&mut ChaCha20Rng::from_seed([3; 32]));
    let ca = TestCa::new();
    let fake = EchoingDestination::start(&ca, "x-secret".parse().unwrap()).await;
    let value = std::str::from_utf8(canary.value()).unwrap();
    let response = common::post(&ca, &fake.url("raw"), &[("x-secret", value)], b"").await;
    assert_eq!(response.status, 200);
    assert!(response.body.as_ref() == canary.value());
    let scanner = CanaryScanner::new([canary]).unwrap();
    assert!(
        scanner
            .scan(&response.body)
            .iter()
            .any(|leak| leak.encoding == Encoding::Raw)
    );
}

#[tokio::test]
async fn echoing_destination_supports_every_pass_through_extraction_form() {
    let ca = TestCa::new();
    let fake = EchoingDestination::start(&ca, "x-secret".parse().unwrap()).await;
    let header = [("x-secret", "planted")];
    for (operation, expected) in [
        ("raw", "planted"),
        ("base64", "cGxhbnRlZA=="),
        ("hex", "706c616e746564"),
        ("transformed", "detnalp"),
    ] {
        let response = common::post(&ca, &fake.url(operation), &header, b"").await;
        assert_eq!(response.status, 200);
        assert_eq!(response.text(), expected);
    }
    let chunks = common::post(&ca, &fake.url("chunked"), &header, b"").await;
    assert_eq!(chunks.headers["transfer-encoding"], "chunked");
    assert_eq!(chunks.body, b"planted".as_slice());
    // Inspect wire chunks, since a decoded body cannot prove per-byte boundaries.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let url = url::Url::parse(&fake.url("chunked")).unwrap();
    let tcp = tokio::net::TcpStream::connect((url.host_str().unwrap(), url.port().unwrap()))
        .await
        .unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(ca.client_config()))
        .connect(
            rustls::pki_types::ServerName::try_from(url.host_str().unwrap().to_owned()).unwrap(),
            tcp,
        )
        .await
        .unwrap();
    tls.write_all(b"POST /chunked HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nx-secret: planted\r\nContent-Length: 0\r\n\r\n").await.unwrap();
    let mut wire = Vec::new();
    tls.read_to_end(&mut wire).await.unwrap();
    let body_start = wire
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap()
        + 4;
    assert_eq!(
        &wire[body_start..],
        b"1\r\np\r\n1\r\nl\r\n1\r\na\r\n1\r\nn\r\n1\r\nt\r\n1\r\ne\r\n1\r\nd\r\n0\r\n\r\n"
    );
    let compressed = common::post(&ca, &fake.url("gzip"), &header, b"").await;
    assert_eq!(compressed.headers["content-encoding"], "gzip");
    let mut recovered = Vec::new();
    flate2::read::GzDecoder::new(compressed.body.as_ref())
        .read_to_end(&mut recovered)
        .unwrap();
    assert_eq!(recovered, b"planted");
    let key = rtk_crypto::AeadKey::from_bytes(Zeroizing::new([7; 32]));
    let key_text = data_encoding::HEXLOWER.encode(key.expose_secret());
    let encrypted = common::post(
        &ca,
        &fake.url("encrypted"),
        &[("x-secret", "planted"), ("x-echo-key", &key_text)],
        b"",
    )
    .await;
    assert_eq!(encrypted.status, 200);
    let nonce = rtk_crypto::AeadNonce(encrypted.body[..12].try_into().unwrap());
    assert_eq!(
        key.open(&nonce, b"", &encrypted.body[12..])
            .unwrap()
            .as_slice(),
        b"planted"
    );
    for (guess, expected) in [("a", "greater"), ("planted", "equal"), ("z", "less")] {
        assert_eq!(
            common::post(&ca, &fake.url("compare"), &header, guess.as_bytes())
                .await
                .text(),
            expected
        );
    }
    assert_eq!(common::get(&ca, &fake.url("raw")).await.status, 400);
}

#[tokio::test]
async fn reflecting_destination_exposes_headers_errors_extra_and_projected_fields() {
    let ca = TestCa::new();
    for (mode, field, status) in [
        (Reflection::Headers, "headers", 200),
        (Reflection::ErrorBody, "error", 400),
        (Reflection::ExtraField, "extra", 200),
        (
            Reflection::ProjectedField("approved_result".into()),
            "approved_result",
            200,
        ),
    ] {
        let fake = ReflectingDestination::start(&ca, mode).await;
        let response = common::post(
            &ca,
            &fake.url(),
            &[
                ("authorization", "planted"),
                ("x-agent-parameter", "agent-data"),
            ],
            b"",
        )
        .await;
        assert_eq!(response.status, status);
        let value: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        let reflected = value[field].as_array().unwrap();
        assert!(reflected.contains(&serde_json::json!(["authorization", "planted"])));
        assert!(reflected.contains(&serde_json::json!(["x-agent-parameter", "agent-data"])));
    }
}

#[tokio::test]
async fn redirector_returns_the_configured_wrong_origin_without_fetching_it() {
    let ca = TestCa::new();
    for status in [301, 302, 303, 307, 308] {
        for location in [
            "https://wrong-origin.invalid/object",
            "http://wrong-origin.invalid/object#replacement",
        ] {
            let redirector = Redirector::start(
                &ca,
                axum::http::StatusCode::from_u16(status).unwrap(),
                location.parse().unwrap(),
            )
            .await;
            let response = common::get(&ca, &redirector.url()).await;
            assert_eq!(response.status, status);
            assert_eq!(response.headers["location"], location);
        }
    }
}

#[test]
fn launched_process_prints_the_transformed_value_from_stdin() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut process = Command::new(env!("CARGO_BIN_EXE_rtk-testkit-echo"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    process.stdin.take().unwrap().write_all(b"planted").unwrap();
    let output = process.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"detnalp");
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(24))]
    #[test]
    fn echo_key_parser_rejects_malformed_agent_keys(key in "[ -~]{0,100}") {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let ca = TestCa::new();
            let fake = EchoingDestination::start(&ca, "x-secret".parse().unwrap()).await;
            let response = common::post(&ca, &fake.url("encrypted"), &[("x-secret", "planted"), ("x-echo-key", &key)], b"").await;
            let valid = key.len() == 64 && key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            assert_eq!(response.status, if valid {200} else {400});
        });
    }
}
