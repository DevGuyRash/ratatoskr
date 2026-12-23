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
use std::path::PathBuf;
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
    fn bare(rtkd: &std::path::Path) -> Self {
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
    std::fs::write(
        state.path().join("kt-trust.rce"),
        rtk_codec::to_vec(&rtk_sdk::local_broker::kt_trust(&broker).unwrap()).unwrap(),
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

/// The admission of `daemon`'s device with `code`, and the code that replaces it. Nothing signed
/// with the old code is out before the new one was shown.
async fn authorize(
    rtkd: &std::path::Path,
    daemon: &Daemon,
    principal: &str,
    code: &str,
) -> (Value, String) {
    let request = done(daemon, &["enroll", "--recover", principal]).await;
    let mut client = Client::bare(rtkd);
    client.say(text(&request["handover"]));
    assert!(text(&client.next()["rendered"]).contains(text(&request["device"])));
    client.say(code);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_who_lost_every_device_recovers_with_the_code_they_wrote_down() {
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
    let written = text(&sheet["code"]).to_owned();
    assert!(keeper.child.wait().unwrap().success());
    assert!(!released.to_string().contains(&written));

    // Every device is gone.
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

    let (admission, next_code) = authorize(&rtkd, &new, &principal, &written).await;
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
    let (stale, _) = authorize(&rtkd, &another, &principal, &written).await;
    let refused = reply(&issuer, &["enroll", "--admit-recovery", text(&stale)]).await;
    assert_eq!(refused["outcome"], "not-admitted", "{refused}");
    let (fresh, _) = authorize(&rtkd, &another, &principal, &next_code).await;
    done(&issuer, &["enroll", "--admit-recovery", text(&fresh)]).await;
}
