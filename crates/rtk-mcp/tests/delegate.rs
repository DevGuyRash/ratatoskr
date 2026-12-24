//! PRD §12.5 over MCP: the parent agent hands a thread to a subagent with one tool call, and the
//! subagent's own `rtk-mcp` works within that scope.
#![cfg(unix)]

#[path = "../../rtkd-core/tests/support/ops_daemon.rs"]
mod support;

use rtk_api::ops;
use serde_json::{Value, json};
use std::process::Stdio;
use support::{Daemon, completed};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

struct Tools {
    process: tokio::process::Child,
    input: tokio::process::ChildStdin,
    output: BufReader<tokio::process::ChildStdout>,
}
impl Tools {
    async fn start(variable: &str, value: &str, daemon: &Daemon) -> Self {
        let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-mcp", "rtk-mcp"))
            .await
            .unwrap();
        let mut process = tokio::process::Command::new(binary)
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTK_API_SOCKET", daemon.state.path().join("api/rtkd.sock"))
            .env(variable, value)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut tools = Self {
            input: process.stdin.take().unwrap(),
            output: BufReader::new(process.stdout.take().unwrap()),
            process,
        };
        tools
            .ask(
                json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":
                {"protocolVersion":"2025-06-18","capabilities":{},
                 "clientInfo":{"name":"test","version":"1"}}}),
            )
            .await;
        tools
    }
    async fn ask(&mut self, message: Value) -> Value {
        self.input
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }
    async fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let answer = self
            .ask(json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":tool,"arguments":arguments}}))
            .await;
        let text = answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{answer}"));
        serde_json::from_str::<Value>(text).unwrap()["reply"].clone()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subagents_own_tools_keep_to_the_scope_its_parent_gave() {
    let daemon = Daemon::start().await;
    daemon.up().await;
    let space = completed(daemon.call::<ops::SpaceCreate>(&support::solo()).await).space;
    let mut parent = Tools::start("RTK_API_TOKEN", daemon.authorization.as_str(), &daemon).await;
    let mut messages = Vec::new();
    for title in ["shared", "private"] {
        let thread = parent
            .call(
                "thread_create",
                json!({"space": space, "title": title, "retention": null}),
            )
            .await["result"]["thread"]
            .clone();
        let mut key = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut key);
        let sent = parent
            .call(
                "message_send",
                json!({"space": space, "thread": thread, "text": title,
                    "idempotency_key": rtk_types::RequestId::from_bytes(key),
                    "reply_to": null, "quote": null, "retention": null, "burn": null,
                    "derivative_policy": null}),
            )
            .await;
        // A broker that takes longer than the daemon waits is no failure.
        assert!(
            sent["status"] == "completed" || sent["outcome"] == "durably-queued",
            "{sent}"
        );
        messages.push((thread, json!(daemon.sequenced(space, title).await)));
    }
    let expiry = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_mins(10));
    let created = parent
        .call(
            "delegate_create",
            json!({"space": space, "threads": [messages[0].0], "rights": ["read"],
                "expiry": expiry}),
        )
        .await;
    assert_eq!(created["status"], "completed", "{created}");
    assert_eq!(created["result"]["class"], "D2");
    // The answer goes into a model's context, so it names the credential and never holds it.
    let file = created["result"]["credential_file"].as_str().unwrap();
    let credential: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    for secret in ["authorization", "key"] {
        assert!(
            !created
                .to_string()
                .contains(credential[secret].as_str().unwrap())
        );
    }

    let mut subagent = Tools::start("RTK_CREDENTIAL_FILE", file, &daemon).await;
    let read = subagent
        .call("message_read", json!({"message": messages[0].1}))
        .await;
    assert_eq!(read["result"]["text"], "shared", "{read}");
    let hidden = subagent
        .call("message_read", json!({"message": messages[1].1}))
        .await;
    assert_eq!(hidden["outcome"], "not-found");
    let ended = parent
        .call(
            "delegate_revoke",
            json!({"principal": created["result"]["principal"]}),
        )
        .await;
    assert_eq!(ended["result"]["state"], "revoked", "{ended}");
    let refused = subagent
        .call("message_read", json!({"message": messages[0].1}))
        .await;
    assert_eq!(refused["outcome"], "policy-denied", "{refused}");
    let _ = subagent.process.kill().await;
    let _ = parent.process.kill().await;
}
