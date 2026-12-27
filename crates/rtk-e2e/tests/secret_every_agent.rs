//! One installation, two agents, the shipped `rtkd` and `rtk` (PRD §4.9, §7.11, CI-3′): each agent
//! has its own secrets with the custodian they share. The second one stores the token the first one
//! has already, a tool uses it for either, and neither sees or uses the other's.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[allow(dead_code)]
#[path = "support/secret.rs"]
mod secret;
mod support;
use rtk_testkit::canary::{Canary, CanaryScanner};
use rtk_types::SecretHandleId;
use secret::second_device::SecondDevice;
use serde_json::{Value, json};
use support::Daemon;

/// One agent as its commands name it: `None` is the installation's first.
#[derive(Clone, Copy)]
struct Agent<'a> {
    daemon: &'a Daemon,
    name: Option<&'a str>,
}
impl Agent<'_> {
    /// One `rtk` command and its reply.
    async fn rtk(self, arguments: &[&str], input: Option<&[u8]>) -> Value {
        let mut line: Vec<&str> = Vec::new();
        if let Some(name) = self.name {
            line.extend(["--agent", name]);
        }
        line.extend(arguments);
        self.daemon.cli(&line, input).await.1["reply"].take()
    }
    async fn done(self, arguments: &[&str]) -> Value {
        let mut reply = self.rtk(arguments, None).await;
        assert_eq!(reply["status"], "completed", "{arguments:?}: {reply}");
        reply["result"].take()
    }
    /// A tool's one request with the credential.
    async fn uses(self, handle: SecretHandleId, origin: &str) -> Value {
        let mount = format!("CREDENTIAL={handle}@{origin}");
        let script = "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"";
        let tool = ["/usr/bin/sh", "-c", script, "tool", origin];
        let mut line = vec!["run", "--secret", &mount, "--"];
        line.extend(tool);
        self.rtk(&line, None).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_agent_uses_its_own_secrets_and_one_value_stays_one() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let mut desk = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let origin = desk.api.origin();

    // ---- The first agent has the token ----
    let (ada_has, proposal) = desk.import(&canary).await;
    let confirmed = serde_json::to_string(&desk.confirm(&proposal).await).unwrap();
    let ada = Agent {
        daemon: &desk.daemon,
        name: None,
    };
    ada.done(&["confirm", "--args", &confirmed]).await;
    let ran = ada.uses(ada_has, &origin).await;
    assert_eq!(ran["result"]["exit"], 0, "{ran}");
    assert_eq!(desk.api.authorized(), 1);

    // ---- The second one is made, and its person links a phone to it ----
    let bob = Agent {
        name: Some("bob"),
        ..ada
    };
    let up = bob.done(&["up"]).await;
    let me = up["principal"].clone();
    assert_ne!(me, json!(desk.up.principal));
    let phone = SecondDevice::new(&desk.second.path().join("bobs-phone"), None);
    let invitation = bob.done(&["enroll", "--add-device"]).await;
    let admit = phone.join(&desk.binary, &invitation);
    let admitted = bob.done(&admit.each_ref().map(String::as_str)).await;
    phone.finish(&desk.binary, &admitted);

    // ---- It stores the same token, under a policy of its own ----
    let metadata = desk.metadata(canary.value().len(), |metadata| {
        metadata["space"] = up["solo"]["space"].clone();
        metadata["recipients"] = json!([me]);
        metadata["policy"]["budget"]["slices"][0]["recipient"] = me.clone();
    });
    let metadata = metadata.to_string();
    let put = ["secret", "put", "--metadata", &metadata];
    let stored = bob.rtk(&put, Some(canary.value())).await;
    assert_eq!(
        stored["outcome"], "imported, pending-activation",
        "{stored}"
    );
    let ask = json!({ "proposal": stored["proposal_id"] }).to_string();
    let shown = bob.done(&["proposal", "get", "--args", &ask]).await;
    let shown: rtk_api::dto::ProposalView = serde_json::from_value(shown).unwrap();
    let proposal = shown.proposal.decode().unwrap();
    let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    let bob_has = policy.handle;
    let confirmed = desk.confirm_on(&phone, &proposal).await;
    let confirmed = serde_json::to_string(&confirmed).unwrap();
    // The first agent's daemon says in a round of each minute what bob's phone is. Until then
    // nobody counts it as a device apart.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(150);
    loop {
        let reply = bob.rtk(&["confirm", "--args", &confirmed], None).await;
        if reply["status"] == "completed" {
            break;
        }
        assert_eq!(reply["outcome"], "separation-required", "{reply}");
        assert!(std::time::Instant::now() < until, "{reply}");
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    let ran = bob.uses(bob_has, &origin).await;
    assert_eq!(ran["result"]["exit"], 0, "{ran}");
    assert_eq!(desk.api.authorized(), 2);

    // ---- Neither reaches the other's ----
    for (agent, own, other) in [(ada, ada_has, bob_has), (bob, bob_has, ada_has)] {
        let ask = json!({ "handle": other }).to_string();
        let refused = agent.rtk(&["secret", "get", "--args", &ask], None).await;
        assert_eq!(refused["outcome"], "not-found", "{refused}");
        let refused = agent.uses(other, &origin).await;
        assert_eq!(refused["outcome"], "not-found", "{refused}");
        let refused = agent.rtk(&["secret", "revoke", "--args", &ask], None).await;
        assert_eq!(refused["status"], "reported", "{refused}");
        let page = json!({"space": null, "cursor": null, "limit": 10}).to_string();
        let listed = agent.done(&["secret", "list", "--args", &page]).await;
        let listed: Vec<rtk_api::dto::SecretView> =
            serde_json::from_value(listed["items"].clone()).unwrap();
        let listed: Vec<_> = listed
            .iter()
            .map(|view| view.handle.decode().unwrap().id())
            .collect();
        assert_eq!(listed, [own]);
    }
    assert_eq!(desk.api.authorized(), 2);

    // ---- The second one's outlives a restart, and its end leaves the first one's ----
    desk.restart(None).await;
    let ada = Agent {
        daemon: &desk.daemon,
        name: None,
    };
    let bob = Agent {
        name: Some("bob"),
        ..ada
    };
    bob.done(&["up"]).await;
    let ran = bob.uses(bob_has, &origin).await;
    assert_eq!(ran["result"]["exit"], 0, "{ran}");
    let ask = json!({ "handle": bob_has }).to_string();
    bob.done(&["secret", "revoke", "--args", &ask]).await;
    let ended = bob.uses(bob_has, &origin).await;
    assert_eq!(ended["outcome"], "secret-use-denied", "{ended}");
    let ran = ada.uses(ada_has, &origin).await;
    assert_eq!(ran["result"]["exit"], 0, "{ran}");
    assert_eq!(desk.api.authorized(), 4);

    desk.stop().await;
    for root in [
        desk.daemon.state.path(),
        desk.second.path(),
        desk.env.dir.path(),
    ] {
        let leaks = scanner.scan_dir(root).unwrap();
        assert!(leaks.is_empty(), "the token is in {root:?}: {leaks:?}");
    }
}
