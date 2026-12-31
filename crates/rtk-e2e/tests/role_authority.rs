//! PRD §12.1–§12.2 through the shipped `rtkd`, its local API and the `rtk` CLI alone: a named
//! role confers `call:start` and `call:join` on the member that holds it, a tightening removes
//! them at the next check, and replacement authority advances the space's authority generation.
//! The deployment (broker, KT bootstrap, the org's controller-placement declaration) is
//! provisioned before the daemon runs; no right is conferred outside the API.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::{Backend, Env};
use provisioned::provisioned;
use rtk_api::{dto::*, ops};
use rtk_types::{Confidentiality, Discoverability, Generation, Outcome};
use serde_json::json;
use support::{WAIT, completed};

async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    tokio::time::timeout(WAIT, async {
        while !check().await {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("condition reached");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_confers_call_rights_through_the_shipped_daemon_alone() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (daemon, _broker, remote) = provisioned(&env, "").await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote),
                display_name: None,
            })
            .await,
    );
    let me = up.principal;
    let space = completed(
        daemon
            .call::<ops::SpaceCreate>(&SpaceCreateRequest {
                external_rejoin: false,
                name: "calls".into(),
                template: "template.team".parse().unwrap(),
                confidentiality: Confidentiality::Sealed,
                discoverability: Discoverability::Private,
                required_capabilities: vec![],
                required_proven: Vec::new(),
                keep_little: false,
                default_burn: None,
                retention: None,
                policy: None,
                profile: CryptoProfile::Standard,
                history_policy: HistoryPolicy::None,
                archive_custodians: vec![],
                witnesses: None,
                kt_max_staleness: None,
                verified_within: None,
            })
            .await,
    )
    .space;
    let ask = |operation: &str| AuthorityRequest {
        space,
        principal: me,
        operation: Some(operation.into()),
        thread: None,
    };
    let allowed = async |operation: &str| {
        completed(daemon.call::<ops::AuthorityGet>(&ask(operation)).await)
            .decision
            .unwrap()
            .allowed
    };
    // Not even the space's creator holds a call right by default.
    let refused = completed(daemon.call::<ops::AuthorityGet>(&ask("call:start")).await)
        .decision
        .unwrap();
    assert_eq!(refused.outcome, Some(Outcome::PolicyDenied));

    // `rtk role create` names the rights, the holder and the reason.
    let role = |version: u64, rights: &[&str]| {
        json!({
            "space": space,
            "role": "caller",
            "if_generation": version,
            "rights": rights,
            "constraints": [],
            "holders": [me],
            "parents": [],
            "expires": null,
            "reason": "calls for the team",
        })
        .to_string()
    };
    let (status, created) = daemon
        .cli(
            &[
                "role",
                "create",
                "--args",
                &role(0, &["call:start", "call:join"]),
            ],
            None,
        )
        .await;
    // Queued for its sequenced position: the catalogue's exit code for `durably-queued`.
    assert_eq!(status.code(), Some(8), "{created}");
    assert_eq!(created["reply"]["outcome"], "durably-queued");
    until(async || allowed("call:start").await).await;
    assert!(allowed("call:join").await);
    let (status, shown) = daemon
        .cli(
            &[
                "authority",
                "get",
                "--args",
                &serde_json::to_string(&ask("call:join")).unwrap(),
            ],
            None,
        )
        .await;
    assert!(status.success());
    assert_eq!(shown["reply"]["result"]["decision"]["allowed"], true);
    assert_eq!(shown["reply"]["result"]["roles"][0]["role"], "caller");

    // A tightening through the API takes `call:start` away at the next check.
    let edit: RoleWriteRequest = serde_json::from_str(&role(1, &["call:join"])).unwrap();
    assert!(matches!(
        daemon.call::<ops::RoleEdit>(&edit).await.reply,
        Reply::Reported {
            outcome: Outcome::DurablyQueued,
            ..
        }
    ));
    until(async || !allowed("call:start").await).await;
    assert!(allowed("call:join").await);

    // Replacement authority issues the next authority generation.
    let replace: RoleWriteRequest =
        serde_json::from_str(&role(2, &["call:start", "call:join"])).unwrap();
    assert!(matches!(
        daemon
            .call::<ops::RoleReplaceAuthority>(&replace)
            .await
            .reply,
        Reply::Reported {
            outcome: Outcome::DurablyQueued,
            ..
        }
    ));
    until(async || {
        completed(daemon.call::<ops::AuthorityGet>(&ask("call:start")).await).authority_generation
            == Generation(2)
    })
    .await;
    assert!(allowed("call:start").await);
    let shown = completed(
        daemon
            .call::<ops::RoleGet>(&RoleRequest {
                space,
                role: "caller".into(),
            })
            .await,
    );
    assert_eq!(shown.version, Generation(3));
    assert_eq!(shown.authority_generation, Generation(2));
    assert_eq!(shown.edit.unwrap().decode().unwrap().editor, me);
}
