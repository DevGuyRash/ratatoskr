//! Organization sign-in (PRD §4.2, T-ENR-7) through the real broker and both devices.
use super::*;
use data_encoding::{BASE64, BASE64URL_NOPAD as URL};
use rcgen::SigningKey;
use std::{collections::HashMap, io::Read, net::TcpListener, sync::Arc};
use url::Url;

fn signed(key: &rcgen::KeyPair, claims: Value) -> String {
    let encode = |v: Value| URL.encode(v.to_string().as_bytes());
    let input = format!(
        "{}.{}",
        encode(json!({"alg":"RS256","typ":"JWT","kid":"active"})),
        encode(claims)
    );
    let signature = key.sign(input.as_bytes()).unwrap();
    format!("{input}.{}", URL.encode(&signature))
}

fn command(machine: &Machine) -> Command {
    let mut cmd = machine.command(rtkd());
    cmd.args(["device", "enroll", "--state-dir"])
        .arg(&machine.state)
        .arg("--oidc")
        .stderr(Stdio::piped());
    cmd
}

// The browser and the provider agree on one code, and only its original client
// can trade it for the answer over TLS.
fn redirect(client: &mut Enrolling, issuer: &str) -> HashMap<String, String> {
    let (_, link) = client.line_with("Sign in here: ");
    let url = Url::parse(&link).unwrap();
    assert_eq!(url.origin().ascii_serialization(), issuer);
    assert_eq!(url.path(), "/authorize");
    let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(params["client_id"], "members");
    assert_eq!(params["scope"], "openid");
    assert_eq!(params["response_type"], "code");
    assert_eq!(params["code_challenge_method"], "S256");
    let mut callback = Url::parse(&params["redirect_uri"]).unwrap();
    assert_eq!(callback.host_str(), Some("127.0.0.1"));
    assert_eq!(callback.path(), "/oidc");
    callback
        .query_pairs_mut()
        .append_pair("state", "wrong")
        .append_pair("code", "invalid");
    assert!(
        !reqwest::blocking::get(callback.clone())
            .unwrap()
            .status()
            .is_success()
    );
    callback.set_query(None);
    callback
        .query_pairs_mut()
        .append_pair("state", &params["state"])
        .append_pair("code", "one + code");
    assert!(
        reqwest::blocking::get(callback)
            .unwrap()
            .status()
            .is_success()
    );
    params
}

fn accept(listener: &TcpListener) -> std::net::TcpStream {
    listener.set_nonblocking(true).unwrap();
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok((stream, _)) = listener.accept() {
            stream.set_nonblocking(false).unwrap();
            return stream;
        }
        assert!(
            Instant::now() < until,
            "the provider never received a token request"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn exchange(
    listener: &TcpListener,
    tls: &Arc<rustls::ServerConfig>,
    params: &HashMap<String, String>,
    token: &str,
) {
    let stream = accept(listener);
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let tls = rustls::ServerConnection::new(tls.clone()).unwrap();
    let mut provider = rustls::StreamOwned::new(tls, stream);
    let mut reader = BufReader::new(&mut provider);
    let mut headers = reader.by_ref().lines().map_while(Result::ok);
    assert_eq!(headers.next().unwrap(), "POST /token HTTP/1.1");
    let headers: Vec<_> = headers.take_while(|line| !line.is_empty()).collect();
    let length = headers
        .into_iter()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")?
                .parse::<usize>()
                .ok()
        })
        .unwrap();
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    let form: HashMap<_, _> = url::form_urlencoded::parse(&body).into_owned().collect();
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["client_id"], "members");
    assert_eq!(form["code"], "one + code");
    assert_eq!(form["redirect_uri"], params["redirect_uri"]);
    assert_eq!(
        URL.encode(&rtk_crypto::sha256(form["code_verifier"].as_bytes())),
        params["code_challenge"]
    );
    let answer =
        json!({"id_token":token,"access_token":"unused-by-enrollment","token_type":"Bearer"})
            .to_string();
    write!(provider,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",answer.len()).unwrap();
    provider.flush().unwrap();
}

fn publish_keys(
    listener: &TcpListener,
    tls: &Arc<rustls::ServerConfig>,
    active: &rcgen::KeyPair,
    other: &rcgen::KeyPair,
) {
    let stream = accept(listener);
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut provider =
        rustls::StreamOwned::new(rustls::ServerConnection::new(tls.clone()).unwrap(), stream);
    let mut lines = BufReader::new(&mut provider).lines().map_while(Result::ok);
    assert_eq!(lines.next().unwrap(), "GET /keys HTTP/1.1");
    assert!(lines.any(|line| line.is_empty()));
    let jwk = |id: &str, key: &rcgen::KeyPair| {
        let (n, e) = rtk_crypto::oidc_key_parts(key.public_key_raw()).unwrap();
        json!({"kty":"RSA","kid":id,"use":"sig","alg":"RS256","n":URL.encode(n),"e":URL.encode(e)})
    };
    let body = json!({"keys":[jwk("other",other), jwk("active",active)]}).to_string();
    write!(provider,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
    provider.flush().unwrap();
}

#[test]
fn org_sign_in_vouches_once_and_still_needs_the_person_and_passkey() {
    let server = Server::set_up(rtk_testkit::free_port());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("https://{}", listener.local_addr().unwrap());
    let ca = rtk_testkit::TestCa::new();
    let tls = Arc::new(ca.issue_localhost().server_config());
    let key = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
        .unwrap();
    let other_key =
        rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
            .unwrap();
    let config = json!({"issuer":issuer,"authorization_endpoint":format!("{issuer}/authorize"),
        "token_endpoint":format!("{issuer}/token"),"client_id":"members","jwks_uri":format!("{issuer}/keys")});
    std::fs::write(server.machine.state.join("oidc.json"), config.to_string()).unwrap();
    std::fs::write(server.machine.state.join("oidc-route.json"), json!({"origin":issuer,"ca":BASE64.encode(ca.cert_der().as_ref()),"addresses":["127.0.0.1"]}).to_string()).unwrap();
    let running = server.run();
    let new_device = || {
        let device = server.join();
        let route = json!({"origin":issuer,"ca":BASE64.encode(ca.cert_der().as_ref()),"addresses":["127.0.0.1"]});
        std::fs::write(device.state.join("oidc-route.json"), route.to_string()).unwrap();
        device
    };
    let agent = new_device();
    let request =
        json!({"new_device":false,"display_name":"","link":{"step":"org-sign-in"}}).to_string();
    server.machine.done(&["--agent", "assistant", "up"]);
    let start = server
        .machine
        .done(&["--agent", "assistant", "enroll", "--args", &request]);
    assert!(start["credential"].is_null());
    let person = new_device().for_partners();
    std::fs::write(
        person.disk.path().join("start"),
        start["handover"].as_str().unwrap(),
    )
    .unwrap();
    let mut cmd = command(&person);
    cmd.env("RTK_FAILPOINTS", "first-device.before-install=error");
    cmd.arg("--handover").arg("start");
    let page = std::fs::File::create(
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("first-device-page.lock"),
    )
    .unwrap();
    page.lock().unwrap();
    let mut client = Enrolling::start(cmd);
    let params = redirect(&mut client, &issuer);
    let claims = |nonce: &str| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        json!({"iss":issuer,"sub":"opaque-member","aud":["members"],"nonce":nonce,"iat":now,"auth_time":now,"exp":now+300})
    };
    let good = signed(&key, claims(&params["nonce"]));
    exchange(&listener, &tls, &params, &good);
    publish_keys(&listener, &tls, &key, &other_key);
    client.confirm();
    let output = client.client.wait_with_output().unwrap();
    assert!(
        !output.status.success(),
        "the admission answer should have been dropped"
    );
    let saved = person.state.join("oidc-grant");
    assert!(saved.exists());
    std::fs::remove_file(person.disk.path().join("start")).unwrap();
    let mut retry = command(&person);
    retry
        .env("RTK_E2E_LATE_ENROLLMENT", "1")
        .args(["--handover", "start"])
        .stderr(Stdio::inherit());
    let mut resumed = Enrolling::start(retry);
    resumed.line_with("Going on with what you confirmed earlier.");
    let (_, principal_line) = resumed.line_with("You are enrolled as ");
    let (_, first_code) = resumed.line_with("Recovery code");
    drop(resumed.client.stdin.take());
    assert!(!resumed.client.wait().unwrap().success());
    assert!(saved.exists());
    let recovery = Enrolling::start(command(&person)).finish();
    assert_eq!(first_code, recovery);
    assert!(!saved.exists());
    drop(page);
    assert_eq!(recovery.split('-').count(), 7);
    let (daemon, principal) = person.up();
    assert_eq!(principal_line, format!("{principal}."));
    daemon.stop();

    let other = new_device();
    // Even a fresh, correctly signed answer cannot spend the same challenge twice.
    std::fs::write(
        other.disk.path().join("start"),
        start["handover"].as_str().unwrap(),
    )
    .unwrap();
    for case in [
        "issuer",
        "audience",
        "nonce",
        "expired",
        "signature",
        "retired",
        "missing-auth-time",
        "old-auth-time",
        "consumed",
        "slow",
        "gone",
    ] {
        let mut cmd = command(&other);
        if case == "consumed" {
            cmd.args(["--handover", "start"]);
        }
        let mut attempt = Enrolling::start(cmd);
        let query = redirect(&mut attempt, &issuer);
        let mut value = claims(&query["nonce"]);
        let expected = match case {
            "slow" | "gone" => {
                let stream = accept(&listener);
                if case == "slow" {
                    std::thread::sleep(Duration::from_secs(12));
                }
                drop(stream);
                "target-unavailable"
            }
            _ => {
                match case {
                    "issuer" => value["iss"] = json!("https://other.invalid"),
                    "audience" => value["aud"] = json!("another-client"),
                    "nonce" => value["nonce"] = json!("different"),
                    "expired" => {
                        let now = value["iat"].as_u64().unwrap();
                        value["iat"] = json!(now - 10);
                        value["auth_time"] = json!(now - 10);
                        value["exp"] = json!(now - 1);
                    }
                    "missing-auth-time" => {
                        value.as_object_mut().unwrap().remove("auth_time");
                    }
                    "old-auth-time" => value["auth_time"] = json!(1),
                    _ => {}
                }
                let token = signed(&key, value);
                let token = if case == "signature" {
                    format!("{token}A")
                } else {
                    token
                };
                exchange(&listener, &tls, &query, &token);
                if case == "retired" {
                    publish_keys(&listener, &tls, &other_key, &key);
                } else if case != "consumed" {
                    publish_keys(&listener, &tls, &key, &other_key);
                }
                "not-admitted"
            }
        };
        drop(attempt.client.stdin.take());
        let output = attempt.client.wait_with_output().unwrap();
        let reason = String::from_utf8(output.stderr).unwrap();
        assert!(
            !output.status.success() && reason.contains(expected),
            "{case}: {reason}"
        );
        assert!(!reason.contains("opaque-member") && !reason.contains("unused-by-enrollment"));
    }
    std::fs::write(server.machine.state.join("oidc.json"), "{").unwrap();
    let broken = agent.rtk(&["--start-daemon", "enroll", "--args", &request]);
    assert_eq!(broken["reply"]["outcome"], "malformed", "{broken}");
    assert!(broken.to_string().contains("oidc.json"));
    std::fs::remove_file(server.machine.state.join("oidc.json")).unwrap();
    let disabled = agent.rtk(&["--start-daemon", "enroll", "--args", &request]);
    assert_eq!(
        disabled["reply"]["outcome"], "capability-absent",
        "{disabled}"
    );
    running.stop();
}

#[test]
fn org_sign_in_explains_disclosure_before_login_and_stops_on_decline() {
    let server = Server::set_up(rtk_testkit::free_port());
    let key = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
        .unwrap();
    let config = json!({"issuer":"https://issuer.invalid","authorization_endpoint":"https://issuer.invalid/authorize",
        "token_endpoint":"https://issuer.invalid/token","client_id":"members","rs256":BASE64.encode(key.public_key_raw())});
    std::fs::write(server.machine.state.join("oidc.json"), config.to_string()).unwrap();
    let running = server.run();
    let agent = server.join();
    let request =
        json!({"new_device":false,"display_name":"","link":{"step":"org-sign-in"}}).to_string();
    let start = agent.done(&["--start-daemon", "enroll", "--args", &request]);
    let person = server.join();
    std::fs::write(person.state.join("oidc-grant"), "invalid saved grant").unwrap();
    let mut client = Enrolling::start(command(&person));
    let (text, link) = client.line_with("Sign in here: ");
    let url = Url::parse(&link).unwrap();
    let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
    let mut callback = Url::parse(&params["redirect_uri"]).unwrap();
    callback
        .query_pairs_mut()
        .append_pair("state", &params["state"])
        .append_pair("error", "access_denied");
    reqwest::blocking::get(callback).unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while client.client.try_wait().unwrap().is_none() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let stopped = client.client.try_wait().unwrap().is_some();
    if !stopped {
        client.client.kill().unwrap();
    }
    let output = client.client.wait_with_output().unwrap();
    running.stop();
    let notice = "Your organization can read all sign-in details the provider sends, which may include your name and email address. The provider learns when you enroll, and the server sees that an enrollment happens and when.";
    assert!(
        text.split_once("Sign in here: ")
            .unwrap()
            .0
            .contains(notice)
    );
    assert!(start["note"].as_str().unwrap().contains(notice));
    assert_eq!(params["prompt"], "login");
    assert_eq!(params["max_age"], "0");
    assert!(stopped && !output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("declined")
    );
}
