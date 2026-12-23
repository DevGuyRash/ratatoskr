//! A person loses every device and comes back with a recovery code (PRD §4.6, §4.2, §20.1), with
//! the shipped programs alone: `rtkd recovery` is the only place the code is shown or typed.
#![cfg(target_os = "linux")]
#[path = "support/second_device.rs"]
mod second_device;
mod support;

use rtk_api::{dto::UpRequest, ops};
use second_device::SecondDevice;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::time::Duration;
use support::{Daemon, completed};

/// `rtkd recovery` as a person drives it: one line in, one line out.
struct Client {
    child: std::process::Child,
    input: ChildStdin,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
}
impl Client {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            lines: BufReader::new(child.stdout.take().unwrap()).lines(),
            child,
        }
    }
    /// The recovery client on a machine that holds nothing of the principal.
    fn bare(rtkd: &Path) -> Self {
        let mut command = Command::new(rtkd);
        command.args(["recovery", "use"]).env_clear();
        Self::start(command)
    }
    fn say(&mut self, line: &str) {
        writeln!(self.input, "{line}").unwrap();
    }
    fn next(&mut self) -> Value {
        match self.lines.next() {
            Some(line) => serde_json::from_str(&line.unwrap()).unwrap(),
            None => panic!("the client ended: {}", self.refusal()),
        }
    }
    /// What it said when it ended without an answer.
    fn refusal(&mut self) -> String {
        use std::io::Read;
        let mut said = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut said)
            .unwrap();
        assert!(!self.child.wait().unwrap().success());
        said
    }
}

async fn reply(daemon: &Daemon, args: &[&str]) -> Value {
    let (_, value) = daemon.cli(args, None).await;
    value["reply"].clone()
}
async fn done(daemon: &Daemon, args: &[&str]) -> Value {
    let reply = reply(daemon, args).await;
    assert_eq!(reply["status"], "completed", "{args:?}: {reply}");
    reply["result"].clone()
}
fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("text: {value}"))
}

/// A daemon that pins the issuing org and has no identity yet.
async fn blank(issuer: &Daemon) -> (Daemon, String) {
    let broker = issuer.state.path().join("broker");
    let config: toml::Table =
        toml::from_str(&std::fs::read_to_string(broker.join("broker.toml")).unwrap()).unwrap();
    let endpoint = format!(
        "wss://{}/v1/ws",
        config["server"]["listen"].as_str().unwrap()
    );
    let state = tempfile::tempdir().unwrap();
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&rtkd_core::endpoint::RemoteBrokerProvision {
            endpoint: endpoint.clone(),
            ca: std::fs::read(broker.join("tls.der")).unwrap(),
            broker: rtk_sdk::local_broker::key(&broker).unwrap(),
            anchor: issuer.public_bootstrap().anchor,
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        })
        .unwrap(),
    )
    .unwrap();
    (Daemon::resume(state).await, endpoint)
}

/// Take on the identity `approval` returns and attach to the org's broker.
async fn take_on(daemon: &mut Daemon, approval: &Value, endpoint: &str) {
    done(daemon, &["enroll", "--recovered", text(approval)]).await;
    daemon.restart().await;
    attach(daemon, endpoint).await;
}
async fn attach(daemon: &Daemon, endpoint: &str) {
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(endpoint.to_owned()),
                display_name: None,
            })
            .await,
    );
}

/// Attach an org's own daemon to the broker it runs, which also publishes what its members
/// journaled.
async fn attach_own(daemon: &Daemon) {
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
}

/// What a person keeps for `rtkd recovery use`, and how they answer it.
enum Kept<'a> {
    Code(&'a str),
    /// The arguments that name the key, and its holder's program.
    Key(&'a [&'a str], &'a dyn Fn(&[u8]) -> Vec<u8>),
    /// The sealed code, and the authenticator that opens it.
    Fido2(&'a str, &'a dyn Fn(&[u8]) -> Vec<u8>),
}

fn base64(bytes: &[u8]) -> String {
    data_encoding::BASE64.encode(bytes)
}
fn decoded(value: &Value) -> Vec<u8> {
    data_encoding::BASE64
        .decode(text(value).as_bytes())
        .unwrap()
}

/// The admission of `daemon`'s device with what was `kept`, and the code that comes next. Nothing
/// signed is out before the next code was shown.
async fn authorize(
    rtkd: &Path,
    daemon: &Daemon,
    principal: &str,
    kept: &Kept<'_>,
) -> (Value, String) {
    let request = done(daemon, &["enroll", "--recover", principal]).await;
    let mut command = Command::new(rtkd);
    command.args(["recovery", "use"]).env_clear();
    match kept {
        Kept::Code(_) => {}
        Kept::Key(key, _) => {
            command.args(*key);
        }
        Kept::Fido2(..) => {
            command.arg("--fido2");
        }
    }
    let mut client = Client::start(command);
    client.say(text(&request["handover"]));
    let shown = client.next();
    assert!(text(&shown["rendered"]).contains(text(&request["device"])));
    match kept {
        Kept::Code(code) => client.say(code),
        Kept::Key(_, holder) => client.say(&base64(&holder(&decoded(&shown["sign"])))),
        Kept::Fido2(sealed, authenticator) => {
            client.say(sealed);
            let asked = client.next();
            client.say(&base64(&authenticator(&decoded(&asked["salt"]))));
        }
    }
    let sheet = client.next();
    assert_eq!(sheet["principal"], principal);
    let confirm = client.next();
    client.say(&format!("CONFIRM {}", text(&confirm["digest"])));
    let proof = client.next();
    assert!(client.child.wait().unwrap().success());
    let admission = done(
        daemon,
        &["enroll", "--recovery-proof", text(&proof["handover"])],
    )
    .await;
    (admission["admission"].clone(), text(&sheet["code"]).into())
}

/// Somebody enrolled with a ticket, with a second device and the recovery code written down.
struct Person {
    issuer: Daemon,
    first: Daemon,
    phone: SecondDevice,
    /// Where the second device keeps its state.
    place: tempfile::TempDir,
    rtkd: PathBuf,
    endpoint: String,
    principal: String,
    code: String,
}
impl Person {
    async fn enrolled() -> Self {
        let issuer = Daemon::start().await;
        let rtkd: PathBuf = issuer.executable().to_owned();
        completed(
            issuer
                .call::<ops::Up>(&UpRequest {
                    broker: None,
                    display_name: None,
                })
                .await,
        );
        // Somebody new is enrolled with a ticket.
        let ticket = done(&issuer, &["enroll", "--issue-ticket"]).await;
        let (mut first, endpoint) = blank(&issuer).await;
        let presented = done(&first, &["enroll", "--ticket", text(&ticket["handoff"])]).await;
        let redeem = json!({
            "new_device": false,
            "display_name": "",
            "link": {"step": "redeem-ticket", "claim": presented["claim"]},
        });
        let approval = done(&issuer, &["enroll", "--args", &redeem.to_string()]).await;
        take_on(&mut first, &approval["approval"], &endpoint).await;
        let up = completed(
            first
                .call::<ops::Up>(&UpRequest {
                    broker: Some(endpoint.clone()),
                    display_name: None,
                })
                .await,
        );
        let principal = up.principal.to_string();

        // Their second device takes the controllers over, and then the recovery code.
        let place = tempfile::tempdir().unwrap();
        let phone = SecondDevice::new(&place.path().join("device"), None);
        let invitation = done(&first, &["enroll", "--add-device"]).await;
        let admit = phone.join(&rtkd, &invitation);
        let admitted = done(&first, &admit.each_ref().map(String::as_str)).await;
        phone.finish(&rtkd, &admitted);
        // The org declares where the devices are once it has read of the second one.
        completed(
            issuer
                .call::<ops::Up>(&UpRequest {
                    broker: None,
                    display_name: None,
                })
                .await,
        );
        attach(&first, &endpoint).await;

        let state = phone.state.to_str().unwrap().to_owned();
        let mut keeper =
            Client::start(phone.command(&rtkd, &["recovery", "save", "--state-dir", &state]));
        let recipient = keeper.next();
        let asked = reply(
            &first,
            &["enroll", "--recovery-setup", text(&recipient["recipient"])],
        )
        .await;
        assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
        let proposal = json!({ "proposal": asked["proposal_id"] }).to_string();
        let (_, shown) = first
            .cli(&["proposal", "get", "--args", &proposal], None)
            .await;
        keeper.say(&shown.to_string());
        let rendered = keeper.next();
        assert!(text(&rendered["rendered"]).contains("recovery code"));
        keeper.say(&format!("CONFIRM {}", text(&rendered["digest"])));
        let confirmation = keeper.next();
        // The org's declaration of the second device may still be on its way.
        let released = tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                let (_, value) = first
                    .cli(
                        &[
                            "enroll",
                            "--recovery-code",
                            text(&confirmation["confirmation"]),
                        ],
                        None,
                    )
                    .await;
                if value["reply"]["status"] == "completed" {
                    break value;
                }
                attach(&first, &endpoint).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
        .await
        .expect("the confirmed code is released");
        keeper.say(&released.to_string());
        let sheet = keeper.next();
        assert_eq!(sheet["principal"], principal.as_str());
        let code = text(&sheet["code"]).to_owned();
        assert!(keeper.child.wait().unwrap().success());
        assert!(!released.to_string().contains(&code));
        Self {
            issuer,
            first,
            phone,
            place,
            rtkd,
            endpoint,
            principal,
            code,
        }
    }

    /// One step on the second device about a recovery key: the code, then the key's signature
    /// where it is asked for. The daemon takes in what it printed.
    async fn change_key(&self, step: &str, key: &[&str], holder: &dyn Fn(&[u8]) -> Vec<u8>) {
        let state = self.phone.state.to_str().unwrap();
        let mut args = vec!["recovery", step, "--state-dir", state];
        args.extend(key);
        let mut client = Client::start(self.phone.command(&self.rtkd, &args));
        assert!(text(&client.next()["rendered"]).contains(&self.principal));
        client.say(&self.code);
        let mut answer = client.next();
        if !answer["sign"].is_null() {
            client.say(&base64(&holder(&decoded(&answer["sign"]))));
            answer = client.next();
        }
        assert!(client.child.wait().unwrap().success());
        done(
            &self.first,
            &["enroll", "--recovery-key", text(&answer["handover"])],
        )
        .await;
        attach(&self.first, &self.endpoint).await;
        attach_own(&self.issuer).await;
    }

    async fn admit(&self, admission: &Value) -> Value {
        reply(
            &self.issuer,
            &["enroll", "--admit-recovery", text(admission)],
        )
        .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_who_lost_every_device_recovers_with_the_code_they_wrote_down() {
    let person = Person::enrolled().await;
    // Every device is gone.
    let Person {
        issuer,
        first,
        place,
        rtkd,
        endpoint,
        principal,
        code: written,
        ..
    } = person;
    drop(first);
    drop(place);

    // A slip in the code is found before anything is signed.
    let (mut new, _) = blank(&issuer).await;
    let request = done(&new, &["enroll", "--recover", &principal]).await;
    let mut slip = Client::bare(&rtkd);
    slip.say(text(&request["handover"]));
    slip.next();
    let wrong = if written.starts_with('A') { "B" } else { "A" };
    slip.say(&format!("{wrong}{}", &written[1..]));
    assert!(slip.refusal().contains("recovery code"));

    let (admission, next_code) = authorize(&rtkd, &new, &principal, &Kept::Code(&written)).await;
    assert_ne!(written, next_code);
    // The new device dies before the org answers, and the org's answer is lost once: the same
    // admission is carried again and gives the same approval.
    new.restart().await;
    let admit = ["enroll", "--admit-recovery", text(&admission)];
    let lost = done(&issuer, &admit).await;
    let approval = done(&issuer, &admit).await;
    assert_eq!(lost["approval"], approval["approval"]);
    take_on(&mut new, &approval["approval"], &endpoint).await;
    let devices = done(
        &new,
        &[
            "device",
            "list",
            "--args",
            &json!({ "principal": principal }).to_string(),
        ],
    )
    .await;
    assert_eq!(devices["items"].as_array().unwrap().len(), 3, "{devices}");

    // The code that was used admits nobody any more; the one that replaced it does.
    let (another, _) = blank(&issuer).await;
    let (stale, _) = authorize(&rtkd, &another, &principal, &Kept::Code(&written)).await;
    let refused = reply(&issuer, &["enroll", "--admit-recovery", text(&stale)]).await;
    assert_eq!(refused["outcome"], "not-admitted", "{refused}");
    let (fresh, _) = authorize(&rtkd, &another, &principal, &Kept::Code(&next_code)).await;
    done(&issuer, &["enroll", "--admit-recovery", text(&fresh)]).await;
}

/// §4.11: an OpenPGP key and an HSM's Ed25519 key are bound beside the code, a FIDO2 key seals a
/// code, and each recovers the person except the one they revoked. The holders' programs are
/// stand-ins for hardware: `gpg` with a key of its own keyring, an Ed25519 key in this process and
/// an HMAC for the authenticator's `hmac-secret`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_beside_the_code_recovers_until_it_is_revoked() {
    let person = Person::enrolled().await;
    let keyring = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        keyring.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let gpg = |args: &[&str], input: &[u8]| {
        let mut child = Command::new("/usr/bin/gpg")
            .args(["--batch", "--quiet", "--pinentry-mode", "loopback"])
            .args(["--passphrase", ""])
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin")
            .env("GNUPGHOME", keyring.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "gpg {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    gpg(
        &[
            "--quick-generate-key",
            "person@example.org",
            "ed25519",
            "sign",
            "2y",
        ],
        b"",
    );
    let certificate = keyring.path().join("person.asc");
    std::fs::write(&certificate, gpg(&["--armor", "--export"], b"")).unwrap();
    let card: &[&str] = &["--openpgp", certificate.to_str().unwrap()];
    let card_signs = |bytes: &[u8]| gpg(&["--armor", "--detach-sign"], bytes);

    let mut seed = [0; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
    let module = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = data_encoding::HEXLOWER.encode(module.verifying_key().as_bytes());
    let hsm: &[&str] = &["--ed25519", &public];
    let hsm_signs = |bytes: &[u8]| {
        ed25519_dalek::Signer::sign(&module, bytes)
            .to_bytes()
            .to_vec()
    };

    person.change_key("add-key", card, &card_signs).await;
    person.change_key("add-key", hsm, &hsm_signs).await;
    // The organization's daemon learned of the keys before the devices were lost.
    person.change_key("remove-key", hsm, &hsm_signs).await;
    let Person {
        ref issuer,
        ref principal,
        ref rtkd,
        ref endpoint,
        ..
    } = person;

    // Every device is gone. The revoked key recovers nobody, nor does a key signing for another.
    let (mut new, _) = blank(issuer).await;
    let (revoked, _) = authorize(rtkd, &new, principal, &Kept::Key(hsm, &hsm_signs)).await;
    assert_eq!(person.admit(&revoked).await["outcome"], "not-admitted");
    let (forged, _) = authorize(
        rtkd,
        &new,
        principal,
        &Kept::Key(card, &|bytes| {
            gpg(&["--armor", "--detach-sign"], &[bytes, b"."].concat())
        }),
    )
    .await;
    assert_ne!(person.admit(&forged).await["status"], "completed");
    let (admission, code) = authorize(rtkd, &new, principal, &Kept::Key(card, &card_signs)).await;
    let approved = person.admit(&admission).await;
    assert_eq!(approved["status"], "completed", "{approved}");
    take_on(&mut new, &approved["result"]["approval"], endpoint).await;
    attach_own(issuer).await;

    // The code that followed, sealed under a FIDO2 key, recovers once more; another key does not
    // open it. The code from before the first recovery is spent.
    let authenticator =
        |secret: &'static [u8]| move |salt: &[u8]| rtk_crypto::hmac_sha256(secret, salt).to_vec();
    let mut wrap = Command::new(rtkd);
    wrap.args(["recovery", "wrap"]).env_clear();
    let mut wrap = Client::start(wrap);
    wrap.next();
    wrap.say(&code);
    let asked = wrap.next();
    wrap.say(&base64(&authenticator(b"mine")(&decoded(&asked["salt"]))));
    let sealed = text(&wrap.next()["sealed_code"]).to_owned();
    let (another, _) = blank(issuer).await;
    let (stale, _) = authorize(rtkd, &another, principal, &Kept::Code(&person.code)).await;
    assert_eq!(person.admit(&stale).await["outcome"], "not-admitted");
    let (last, _) = authorize(
        rtkd,
        &another,
        principal,
        &Kept::Fido2(&sealed, &authenticator(b"mine")),
    )
    .await;
    let approved = person.admit(&last).await;
    assert_eq!(approved["status"], "completed", "{approved}");
}
