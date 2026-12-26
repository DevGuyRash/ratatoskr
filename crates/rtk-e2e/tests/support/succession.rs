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
use serde_json::Value;
use std::fs;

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
    let text = fs::read_to_string(state.join("broker.toml"))
        .unwrap()
        .replace("127.0.0.1:0", address)
        .replace("Example Operator", "Replacement Operator")
        .replace("[state]\n", "[state]\nsuccessor = 2\n");
    fs::write(
        &replacement,
        text.lines()
            .filter(|line| !line.starts_with("bootstrap_kt"))
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    (state, replacement, address)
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
