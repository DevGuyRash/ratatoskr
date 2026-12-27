//! Common steps for moving a space through the operator and membership commands (§18.4).
use crate::{
    common::Env,
    provisioned,
    support::{Daemon, completed},
};
use rtk_api::{
    dto::{ConfirmRequest, CryptoProfile, HistoryPolicy, SpaceCreateRequest, UpRequest, UpResult},
    ops,
};
use rtk_types::{Confidentiality, Discoverability};
use serde_json::{Value, json};
#[path = "../../../rtkd-core/tests/support/ops_l_api.rs"]
mod timed_api;
use std::{fs, time::Duration};

pub async fn up(person: &Daemon, remote: &str) -> UpResult {
    completed(
        person
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote.into()),
                display_name: None,
            })
            .await,
    )
}

pub async fn done(person: &Daemon, args: &[&str]) -> Value {
    let (_, response) = person.cli(args, None).await;
    assert_eq!(response["reply"]["status"], "completed", "{response}");
    response["reply"]["result"].clone()
}

pub async fn approve(
    person: &Daemon,
    key: &rtk_crypto::SigningKey,
    device: rtk_types::DeviceId,
    space: &str,
    file: &str,
    offer: &Value,
) -> Value {
    let checked = done(person, &["space", "successors", space, "--offer", file]).await;
    let candidate = &checked["successors"][0];
    assert_eq!(candidate["ready_for_approval"], true, "{checked}");
    assert_eq!(candidate["can_take_over"], false);
    let (_, asked) = person
        .cli(
            &["space", "approve-successor", space, "--offer", file],
            None,
        )
        .await;
    assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
    let proposal = asked["reply"]["proposal_id"].as_str().unwrap();
    let (_, shown) = person.cli(&["confirm", proposal], None).await;
    let words = shown["reply"]["reason"].as_str().unwrap();
    for id in [&checked["current"], &offer["broker"]] {
        assert!(words.contains(id.as_str().unwrap()), "{words}");
    }
    assert!(words.contains(&format!("through {}", offer["through"])));
    assert!(
        words.contains("No positions are being discarded."),
        "{words}"
    );
    assert!(words.contains("both journals"));
    assert!(words.contains("expires after five minutes"));
    assert!(words.contains("can never take this space back"));
    let (_, code) = words.rsplit_once("Code: ").unwrap();
    let (_, shared) = person
        .cli(&["confirm", proposal, "--code", code], None)
        .await;
    assert_eq!(
        shared["reply"]["outcome"], "separation-required",
        "{shared}"
    );
    assert!(done(person, &["space", "successors", space]).await["vote"].is_null());
    let proposal = proposal.parse().unwrap();
    let (_, rendered, yes) = provisioned::confirmed(person, key, device, proposal).await;
    assert!(words.contains(rendered.trim()));
    let args = serde_json::to_string(&ConfirmRequest {
        proposal,
        confirmation: Some(yes),
        secret_grants: vec![],
    })
    .unwrap();
    done(person, &["confirm", "--args", &args]).await;
    let ballot = done(person, &["space", "successors", space]).await;
    assert!(ballot["vote"].is_string());
    ballot
}

pub fn replacement_config<'a>(
    env: &Env,
    remote: &'a str,
) -> (std::path::PathBuf, std::path::PathBuf, &'a str) {
    let state = env.path("provisioned-broker");
    let replacement = state.join("replacement.toml");
    let address = remote
        .strip_prefix("wss://")
        .unwrap()
        .strip_suffix("/v1/ws")
        .unwrap();
    let text = returning_config(&state, address)
        .replace("Example Operator", "Replacement Operator")
        .replace("[state]\n", "[state]\nsuccessor = 2\n");
    fs::write(&replacement, text).unwrap();
    (state, replacement, address)
}

/// Bootstrap entries are for an empty hosted log. On a restart the
/// broker loads the current entries that changed during introductions.
pub fn returning_config(state: &std::path::Path, address: &str) -> String {
    fs::read_to_string(state.join("broker.toml"))
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("bootstrap_kt"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("127.0.0.1:0", address)
}

pub async fn group(a: &Daemon) -> rtk_types::SpaceId {
    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.discoverability = Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    policy.min_label = rtk_types::ConfidentialityLabel::Sealed;
    completed(
        a.call::<ops::SpaceCreate>(&SpaceCreateRequest {
            name: "team".into(),
            template: "template.community".parse().unwrap(),
            confidentiality: Confidentiality::Sealed,
            discoverability: Discoverability::Unlisted,
            required_capabilities: vec![],
            required_proven: vec![],
            retention: None,
            policy: Some(policy),
            profile: CryptoProfile::Standard,
            history_policy: HistoryPolicy::None,
            archive_custodians: vec![],
            witnesses: None,
            kt_max_staleness: None,
            verified_within: None,
        })
        .await,
    )
    .space
}

pub async fn until(what: &str, mut check: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(120), async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

pub async fn join_group(owner: &Daemon, who: &Daemon, space: rtk_types::SpaceId) {
    use rtk_api::dto::{JoinDecisionRequest, JoinRequest, Reply, RequestRef};
    let ask = JoinRequest {
        space: Some(space),
        link: None,
        note: "joining the team".into(),
        introduction: None,
    };
    let requested = std::cell::Cell::new(None);
    until("the group accepts requests", async || {
        if let Reply::Completed { result } = who.call::<ops::Join>(&ask).await.reply {
            requested.set(Some(result.request));
            return true;
        }
        false
    })
    .await;
    let request = requested.get().unwrap();
    let approval = JoinDecisionRequest {
        space: None,
        request,
        approve: true,
        proposal: None,
    };
    until("the owner receives the request", async || {
        matches!(
            owner.call::<ops::JoinApprove>(&approval).await.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
        )
    })
    .await;
    until("the new member holds the group", async || {
        completed(
            who.call::<ops::RequestGet>(&RequestRef { space, request })
                .await,
        )
        .status
        .accepted
    })
    .await;
}

pub async fn recovery_step(person: &Daemon, args: Value) -> Value {
    person
        .cli(&["space", "recover", "--args", &args.to_string()], None)
        .await
        .1["reply"]
        .clone()
}

pub async fn separated(
    person: &Daemon,
    key: &rtk_crypto::SigningKey,
    device: rtk_types::DeviceId,
    proposal: &Value,
) -> String {
    let (_, rendered, yes) = provisioned::confirmed(
        person,
        key,
        device,
        proposal.as_str().unwrap().parse().unwrap(),
    )
    .await;
    let args = serde_json::to_string(&rtk_api::dto::ConfirmRequest {
        proposal: proposal.as_str().unwrap().parse().unwrap(),
        confirmation: Some(yes),
        secret_grants: vec![],
    })
    .unwrap();
    done(person, &["confirm", "--args", &args]).await;
    rendered
}

// A reconnecting daemon may accept a plain send durably before the
// broker replies. Never resubmit it. The caller checks actual delivery.
fn accepted_send(reply: &Value) {
    assert!(
        reply["status"] == "completed" || reply["outcome"] == "durably-queued",
        "{reply}"
    );
}

pub async fn send_once(person: &Daemon, space: &str, text: &str) {
    let (_, answer) = person
        .cli(&["send", "--space", space, "--text", text], None)
        .await;
    accepted_send(&answer["reply"]);
}

/// The first message after another member joined may require a
/// separate approval of the larger audience before it can be queued.
pub async fn send_after_growth(
    person: &Daemon,
    key: &rtk_crypto::SigningKey,
    device: rtk_types::DeviceId,
    space: &str,
    text: &str,
) {
    let args = ["send", "--space", space, "--text", text];
    let (_, reply) = person.cli(&args, None).await;
    if reply["reply"]["outcome"] == "ceremony-required" {
        let proposal = &reply["reply"]["proposal_id"];
        separated(person, key, device, proposal).await;
        send_once(person, space, text).await;
    } else {
        accepted_send(&reply["reply"]);
    }
}

pub async fn receives(person: &Daemon, text: &str) {
    until(text, async || {
        let (_, reply) = person.cli(&["inbox"], None).await;
        reply["reply"]["result"]["messages"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item["text"] == text))
    })
    .await;
}

/// Lose the reply after each boundary of one transfer. Each new
/// invocation has only the original operator file and the surviving stores.
pub async fn open_after_stops(
    organizer: &mut Daemon,
    name: &str,
    next: &Value,
    file: &std::path::Path,
    config: &str,
) -> Value {
    let opening = json!({"step":"opening","space":next});
    let signed = recovery_step(organizer, opening.clone()).await;
    assert_eq!(signed["result"]["space"], *next, "{signed}");
    organizer.restart().await;
    assert_eq!(signed, recovery_step(organizer, opening).await);
    fs::write(file, json!({"reply":signed}).to_string()).unwrap();
    let open = [
        "operator",
        "succession",
        "--config",
        config,
        "--open",
        file.to_str().unwrap(),
    ];
    // Each invocation starts a new process. Carry on from the last durable
    // write even when the previous process died before answering at all.
    let binary = crate::support::binary("rtk-cli", "rtk").await;
    for point in [
        "succession.after_primary",
        "succession.after_authority_fence",
        "succession.after_evidence_fence",
        "succession.after_apply",
        "succession.fresh_fence",
        "succession.fresh_policy",
        "succession.fresh_roster",
    ] {
        let cut = tokio::process::Command::from(rtk_testkit::crash_command(&binary))
            .arg("--json")
            .args(open)
            .env("RTK_FAILPOINTS", format!("{point}=crash"))
            .output()
            .await
            .unwrap();
        assert!(!cut.status.success(), "{point} unexpectedly completed");
        assert!(
            String::from_utf8_lossy(&cut.stderr).contains(&format!("rtk failpoint {point}: crash")),
            "{point}: {} {}",
            String::from_utf8_lossy(&cut.stderr),
            String::from_utf8_lossy(&cut.stdout)
        );
    }
    let (status, ready) = organizer.cli(&open, None).await;
    assert!(status.success(), "{ready}");
    assert_eq!(ready["source"], name);
    assert_eq!(ready["space"], *next);
    assert!(ready["receipt"].is_string());
    assert_eq!(ready, organizer.cli(&open, None).await.1);
    let launch = json!({"step":"activate","receipt":ready["receipt"]});
    for point in [
        "succession.endpoint_closed",
        "succession.endpoint_opened",
        "succession.endpoint_saved",
    ] {
        organizer
            .restart_with_failpoints(&format!("{point}=crash"))
            .await;
        let _ = organizer
            .run_cli(
                true,
                &["space", "recover", "--args", &launch.to_string()],
                None,
            )
            .await;
        let stopped = organizer.process.as_mut().unwrap();
        assert!(!stopped.wait().await.success());
        assert!(
            String::from_utf8_lossy(&stopped.stderr())
                .contains(&format!("rtk failpoint {point}: crash"))
        );
    }
    organizer.restart().await;
    let started = recovery_step(organizer, launch.clone()).await;
    assert_eq!(started["result"]["space"], *next, "{started}");
    organizer.restart().await;
    assert_eq!(started, recovery_step(organizer, launch).await);
    let history = done(organizer, &["space", "recovery", next.as_str().unwrap()]).await;
    assert_eq!(history["recovered_from"]["source"], name);
    assert!(history["prepared"].is_null());

    ready
}

pub async fn admit_after_stop(
    organizer: &mut Daemon,
    principal: rtk_types::PrincipalId,
    answer: Value,
    point: Option<&str>,
) -> Value {
    let args = json!({"step":"admit","offer":answer});
    if let Some(point) = point {
        organizer
            .restart_with_failpoints(&format!("{point}=crash"))
            .await;
        let mut refusal = Value::Null;
        until(point, async || {
            let (_, bytes) = organizer
                .run_cli(
                    true,
                    &["space", "recover", "--args", &args.to_string()],
                    None,
                )
                .await;
            if let Ok(reply) = serde_json::from_slice::<Value>(&bytes)
                && reply["reply"]["status"] == "reported"
                && refusal != reply["reply"]["outcome"]
            {
                refusal = reply["reply"]["outcome"].clone();
                eprintln!(
                    "Waiting for {point}: {refusal} {}",
                    reply["reply"]["reason"]
                );
            }
            organizer
                .process
                .as_mut()
                .unwrap()
                .child
                .try_wait()
                .unwrap()
                .is_some()
        })
        .await;
        assert!(
            String::from_utf8_lossy(&organizer.process.as_ref().unwrap().stderr())
                .contains(&format!("rtk failpoint {point}: crash"))
        );
        organizer.restart().await;
    }
    let mut admitted = Value::Null;
    until(
        "the elected organizer commits the consenting member",
        async || {
            let reply = recovery_step(organizer, args.clone()).await;
            if reply["status"] == "reported" && admitted["outcome"] != reply["outcome"] {
                eprintln!(
                    "Waiting for admission: {} {}",
                    reply["outcome"], reply["reason"]
                );
            }
            admitted = reply;
            admitted["status"] == "completed"
        },
    )
    .await;
    organizer.restart().await;
    until("lost Welcome reply", async || {
        recovery_step(organizer, args.clone()).await == admitted
    })
    .await;
    let welcome = &admitted["result"]["handovers"][0];
    assert_eq!(welcome["to"], json!(principal));

    welcome["text"].clone()
}

/// Drive the real command and daemon API against the stopped agent's
/// durable store. Only its endpoint clock advances. No server or operator
/// option can select a different time for a membership decision.
pub async fn enter_three_days_later(who: &Daemon, enter: &Value) -> Value {
    use rtk_env::{Clock, ManualClock, SystemClock};
    use rtkd_core::endpoint::{EndpointRuntime, EnrollAs};
    use std::sync::Arc;
    assert!(who.process.is_none());
    let state = who.state.path();
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    clock.advance(rtk_types::DurationMs::from_days(3));
    let runtime = Arc::new(
        EndpointRuntime::open_at(state, &EnrollAs::Agent, clock)
            .await
            .unwrap(),
    );
    let api = timed_api::Api::start(state, runtime.clone()).await;
    let token = api.context().tokens.mint(&mut rand_core::OsRng).unwrap();
    let output = tokio::process::Command::new(crate::support::binary("rtk-cli", "rtk").await)
        .env_clear()
        .current_dir(state)
        .env("RTK_API_SOCKET", state.join("api.sock"))
        .env("RTK_API_TOKEN", token.authorization_header().as_str())
        .args(["--json", "space", "recover", "--args", &enter.to_string()])
        .output()
        .await
        .unwrap();
    let reply: Value = serde_json::from_slice(&output.stdout).expect("late entry reply");
    let dest = reply["reply"]["result"]["space"]
        .as_str()
        .unwrap_or_else(|| panic!("delayed admission: {reply}"))
        .parse()
        .unwrap();
    let authority = completed(
        api.call::<ops::AuthorityGet>(&rtk_api::dto::AuthorityRequest {
            space: dest,
            principal: runtime.principal(),
            operation: None,
            thread: None,
        })
        .await,
    );
    assert!(!authority.rights.iter().any(|r| r.as_str() == "space:admin"));
    api.close().await;
    runtime.shutdown().await;
    reply["reply"].clone()
}
