use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

fn workflow(name: &str) -> Value {
    let path = xtask::workspace::root()
        .join(".github/workflows")
        .join(name);
    let text = std::fs::read_to_string(path).unwrap();
    let json = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    serde_json::from_str(&json).unwrap()
}

fn restricted_events(workflow: &Value) -> bool {
    workflow["on"].as_object().is_some_and(|events| {
        events.keys().map(String::as_str).collect::<BTreeSet<_>>()
            == BTreeSet::from(["workflow_dispatch"])
    })
}

#[test]
fn ci_runs_only_when_requested_and_uses_real_postgres_without_skips() {
    let workflow = workflow("ci.yml");
    assert!(restricted_events(&workflow));
    assert_eq!(workflow["permissions"]["contents"], "read");
    let job = &workflow["jobs"]["ci"];
    assert!(
        job["runs-on"]
            .as_array()
            .unwrap()
            .iter()
            .any(|label| label == "ratatoskr-ci-postgres18")
    );
    assert_eq!(job["env"]["RTK_ALLOW_SKIP_PG"], "0");
    assert!(job["env"].get("CARGO_NET_OFFLINE").is_none());
    assert_eq!(
        job["if"],
        "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository"
    );
    let steps = job["steps"].as_array().unwrap();
    let fetch = steps
        .iter()
        .position(|s| {
            s["run"]
                .as_str()
                .is_some_and(|s| s.contains("cargo fetch --locked"))
        })
        .unwrap();
    let gate = steps
        .iter()
        .position(|s| s["run"] == "cargo xtask ci")
        .unwrap();
    assert!(fetch < gate);
    assert!(
        steps[fetch]["run"]
            .as_str()
            .unwrap()
            .contains("cargo deny fetch db")
    );
    assert!(
        steps.last().unwrap()["with"]["path"]
            .as_str()
            .unwrap()
            .contains("${{ env.CARGO_TARGET_DIR }}")
    );
    assert!(steps.iter().any(|s| s["run"] == "cargo xtask ci"));
    assert_eq!(steps[0]["with"]["fetch-depth"], 0);
    assert!(
        steps[0]["with"]["ref"]
            .as_str()
            .unwrap()
            .contains("pull_request.head.sha")
    );
    scripts_parse(steps);
    for event in ["push", "pull_request", "schedule"] {
        let mut automatic = workflow.clone();
        automatic["on"][event] = serde_json::json!({});
        assert!(
            !restricted_events(&automatic),
            "an automatic {event} trigger violates the manual-only cost constraint"
        );
    }
}

fn scripts_parse(steps: &[Value]) {
    for script in steps.iter().filter_map(|s| s["run"].as_str()) {
        let mut child = Command::new("bash")
            .arg("-n")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
}

/// §7.8: the workflow prepares what is signed and can sign or publish nothing itself.
#[test]
fn release_packages_are_built_only_when_requested_and_without_any_key() {
    let workflow = workflow("release.yml");
    assert!(restricted_events(&workflow));
    assert_eq!(
        workflow["permissions"],
        serde_json::json!({ "contents": "read" })
    );
    let text = workflow.to_string();
    assert!(!text.contains("secrets.") && !text.contains("release sign"));
    let job = &workflow["jobs"]["packages"];
    assert_eq!(job["env"]["RTK_ALLOW_SKIP_PG"], "0");
    let steps = job["steps"].as_array().unwrap();
    scripts_parse(steps);
    let position = |command: &str| {
        steps
            .iter()
            .position(|step| {
                step["run"]
                    .as_str()
                    .is_some_and(|run| run.starts_with(command))
            })
            .unwrap_or_else(|| panic!("no step runs {command}"))
    };
    let gates = position("cargo xtask ci");
    let compared = position("cargo xtask reproduce target/xtask-auditable/release");
    let packaged = position("cargo xtask package target/xtask-auditable/release");
    let kept = steps.last().unwrap()["with"]["path"].as_str().unwrap();
    for file in ["packages/*", "-evidence.json", "inventory.json"] {
        assert!(kept.contains(file), "{file}");
    }
    assert!(gates < compared && compared < packaged && packaged < steps.len() - 1);
}
