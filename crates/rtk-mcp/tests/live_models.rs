//! PRD §17.2, docs/ARCHITECTURE.md §7: real agents use Ratatoskr through the CLI and through MCP.
//! `RTK_LIVE_MODELS=1` turns this on. It then runs the installed `claude` and `codex` with the
//! account each is signed in to, which costs money, so nothing turns it on by itself. One of them
//! alone: `RTK_LIVE_MODELS=claude` or `RTK_LIVE_MODELS=codex`.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use serde_json::{Value, json};
use std::path::Path;
use std::{process::Stdio, time::Duration};
use tokio::{process::Command, time::timeout};

/// The longest one agent may take, and what one `claude` run may cost by its own estimate.
const LONGEST: Duration = Duration::from_secs(600);
const CLAUDE_BUDGET_USD: &str = "2";

#[derive(Clone, Copy, Debug)]
enum Surface {
    Cli,
    Mcp,
}

/// The agent's command line, without the user's own settings, servers and rules.
fn agent(program: &str, surface: Surface, server: &Path, env: &Value) -> Command {
    let mut command = Command::new(program);
    if program == "claude" {
        command.args([
            "--print",
            "--no-session-persistence",
            "--setting-sources",
            "local",
            "--strict-mcp-config",
            "--max-budget-usd",
            CLAUDE_BUDGET_USD,
        ]);
        match surface {
            Surface::Cli => {
                command.args(["--tools", "Bash", "--allowedTools", "Bash(rtk *)"]);
            }
            Surface::Mcp => {
                let servers = json!({"mcpServers": {"ratatoskr": {
                    "type": "stdio", "command": server, "args": ["--start-daemon"], "env": env,
                }}});
                command
                    .args(["--tools", "", "--allowedTools", "mcp__ratatoskr"])
                    .arg("--mcp-config")
                    .arg(servers.to_string());
            }
        }
        // Ends the list of the option before it.
        command.arg("--");
    } else {
        command.args([
            "exec",
            "--ephemeral",
            "--skip-git-repo-check",
            "--ignore-user-config",
            "--ignore-rules",
            "--sandbox",
        ]);
        match surface {
            // `rtk` reaches the daemon over its socket and writes to the state folder.
            Surface::Cli => {
                command
                    .args(["workspace-write", "--config"])
                    .arg("sandbox_workspace_write.network_access=true");
            }
            Surface::Mcp => {
                command.arg("read-only");
                let mut set = |key: &str, value: Value| {
                    // A JSON string or list of strings is TOML as well.
                    command
                        .arg("--config")
                        .arg(format!("mcp_servers.ratatoskr.{key}={value}"));
                };
                set("command", json!(server));
                set("args", json!(["--start-daemon"]));
                set("default_tools_approval_mode", json!("approve"));
                for (name, value) in env.as_object().unwrap() {
                    set(&format!("env.{name}"), value.clone());
                }
            }
        }
    }
    command
}

#[tokio::test]
async fn live_agents_read_a_message_and_answer_it_through_the_cli_and_mcp() {
    let Some(chosen) = std::env::var_os("RTK_LIVE_MODELS") else {
        eprintln!("skipped: RTK_LIVE_MODELS is not set, no live agent ran");
        return;
    };
    let programs: &[&str] = match chosen.to_str() {
        Some("1") => &["claude", "codex"],
        Some("claude") => &["claude"],
        Some("codex") => &["codex"],
        _ => panic!("RTK_LIVE_MODELS is 1, claude or codex"),
    };
    let state = rtk_testkit::private_tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    for (package, name) in [
        ("rtk-cli", "rtk"),
        ("rtkd", "rtkd"),
        ("rtk-mcp", "rtk-mcp"),
    ] {
        let built = tokio::task::spawn_blocking(move || rtk_testkit::bin_path(package, name))
            .await
            .unwrap();
        std::fs::copy(built, bin.path().join(name)).unwrap();
    }
    let env = json!({"RTK_STATE_DIR": state.path(), "RTKD_BIN": bin.path().join("rtkd")});
    let set_env = |command: &mut Command| {
        for (name, value) in env.as_object().unwrap() {
            command.env(name, value.as_str().unwrap());
        }
        command.kill_on_drop(true);
    };
    let rtk = async |args: &[&str]| -> Value {
        let mut command = Command::new(bin.path().join("rtk"));
        set_env(&mut command);
        let out = command
            .args(["--json", "--start-daemon"])
            .args(args)
            .output()
            .await
            .unwrap();
        let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(out.status.success(), "{args:?}: {reply}");
        reply["reply"]["result"].clone()
    };
    let up = rtk(&["up"]).await;
    let space = up["solo"]["space"].as_str().unwrap();
    // How often a message with exactly this text is in the space.
    let count = async |text: &str| {
        let query = json!({"query": text, "page": {"limit": 20}}).to_string();
        let page = rtk(&["message", "search", "--args", &query]).await;
        let items = page["items"].as_array().unwrap();
        items.iter().filter(|item| item["text"] == text).count()
    };
    let path = {
        let own = std::env::var_os("PATH").unwrap_or_default();
        let folders = std::iter::once(bin.path().to_owned()).chain(std::env::split_paths(&own));
        std::env::join_paths(folders).unwrap()
    };
    let mut number = 417;
    for program in programs {
        for surface in [Surface::Cli, Surface::Mcp] {
            // The answer is in no prompt and no other run, so it shows that the message was read.
            number += 101;
            let question = format!("Reckoning {number}: how much is {number} plus 388?");
            let answer = format!("Reckoning {number} gives {}", number + 388);
            rtk(&["send", "--space", space, "--text", &question]).await;
            timeout(Duration::from_secs(60), async {
                while count(&question).await == 0 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .expect("the question is in the space");
            let means = match surface {
                Surface::Cli => {
                    "the command line program `rtk` (start with `rtk --help`; --json prints JSON)"
                }
                Surface::Mcp => "the tools of the MCP server `ratatoskr`",
            };
            let task = format!(
                "Use only {means}. In the Ratatoskr space {space}, find the message that starts \
                 with \"Reckoning {number}\". Work out its answer and send one message to the \
                 same space with exactly this text, with the result in place of R: Reckoning \
                 {number} gives R"
            );
            let mut command = agent(program, surface, &bin.path().join("rtk-mcp"), &env);
            set_env(&mut command);
            let run = command
                .arg(task)
                .env("PATH", &path)
                .current_dir(state.path())
                .stdin(Stdio::null())
                .output();
            let out = timeout(LONGEST, run)
                .await
                .unwrap_or_else(|_| panic!("{program} over {surface:?} took too long"))
                .unwrap_or_else(|error| panic!("{program} did not start: {error}"));
            assert!(
                out.status.success(),
                "{program} over {surface:?}: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            timeout(Duration::from_secs(60), async {
                while count(&answer).await == 0 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{program} over {surface:?} sent no answer: {}",
                    String::from_utf8_lossy(&out.stdout)
                )
            });
            assert_eq!(count(&answer).await, 1, "{program} over {surface:?}");
        }
    }
    rtk(&["daemon", "stop"]).await;
}
