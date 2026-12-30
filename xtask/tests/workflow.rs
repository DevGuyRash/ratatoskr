use serde_json::Value;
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

/// Starts by hand, or by a push to a branch the workflow names. Nobody else's change starts it, and
/// no wildcard lets a new branch in.
fn restricted_events(workflow: &Value) -> bool {
    workflow["on"].as_object().is_some_and(|events| {
        events.iter().all(|(event, filter)| match event.as_str() {
            "workflow_dispatch" => true,
            "push" => {
                filter["branches"].as_array().is_some_and(|branches| {
                    !branches.is_empty()
                        && branches.iter().all(|b| {
                            b.as_str()
                                .is_some_and(|b| !b.contains(['*', '?', '!', '[']))
                        })
                }) && filter.as_object().is_some_and(|filter| filter.len() == 1)
            }
            _ => false,
        })
    })
}

#[test]
fn the_check_runs_in_parts_on_github_machines_without_rights_or_skips() {
    let workflow = workflow("ci.yml");
    assert!(restricted_events(&workflow));
    for (event, filter) in [
        ("pull_request", serde_json::json!({})),
        ("pull_request_target", serde_json::json!({})),
        ("schedule", serde_json::json!([])),
        ("workflow_run", serde_json::json!({})),
        ("push", serde_json::json!({})),
        ("push", serde_json::json!({ "branches": ["**"] })),
        (
            "push",
            serde_json::json!({ "branches": ["main"], "tags": ["v*"] }),
        ),
    ] {
        let mut opened = workflow.clone();
        opened["on"][event] = filter;
        assert!(
            !restricted_events(&opened),
            "{event} lets others start a run"
        );
    }

    // The repository is public: no right to write, no secret, and no machine of ours.
    assert_eq!(
        workflow["permissions"],
        serde_json::json!({ "contents": "read" })
    );
    assert!(!workflow.to_string().contains("secrets."));
    assert_eq!(workflow["env"]["RTK_ALLOW_SKIP_PG"], "0");
    assert!(!workflow.to_string().contains("RTK_ALLOW_SKIP_KVM"));
    assert!(!workflow.to_string().contains("RTK_ALLOW_SKIP_GUEST"));
    for (name, job) in workflow["jobs"].as_object().unwrap() {
        assert!(job.get("permissions").is_none(), "{name}");
        assert!(
            ["ubuntu-24.04", "windows-2025", "macos-15"]
                .contains(&job["runs-on"].as_str().unwrap()),
            "{name} must name a standard GitHub machine"
        );
        let steps = job["steps"].as_array().unwrap();
        // Package index refreshes run both inline and through the machine setup scripts.
        for step in steps {
            let run = step["run"].as_str().unwrap_or_default();
            if [
                "apt-get",
                "setup.sh",
                "setup.ps1",
                "rustup toolchain install",
            ]
            .iter()
            .any(|command| run.contains(command))
            {
                assert_eq!(step["timeout-minutes"], 10, "{name}: {run}");
            }
        }
        for action in steps.iter().filter_map(|step| step["uses"].as_str()) {
            let (_, revision) = action.split_once('@').unwrap();
            assert!(
                revision.len() == 40 && revision.bytes().all(|b| b.is_ascii_hexdigit()),
                "{name}: {action} is not pinned by its hash"
            );
        }
        for step in steps.iter().filter(|step| step["uses"].is_string()) {
            if step["uses"]
                .as_str()
                .unwrap()
                .starts_with("actions/checkout@")
            {
                assert_eq!(step["with"]["persist-credentials"], false, "{name}");
            }
        }
        scripts_parse(steps.iter().filter(|step| step["shell"] != "pwsh"));
    }

    // Chosen tests run the same way on all three systems.
    let script = xtask::workspace::root().join(".github/run-tests.sh");
    let script = serde_json::json!({ "run": std::fs::read_to_string(script).unwrap() });
    scripts_parse([&script]);
    for job in ["chosen", "windows-tests", "macos-tests"] {
        let steps = workflow["jobs"][job]["steps"].as_array().unwrap();
        assert!(
            steps
                .iter()
                .any(|step| step["run"] == "\"$RUNNER_TEMP/ci-setup/.github/run-tests.sh\""),
            "{job}"
        );
    }
    let jobs = &workflow["jobs"];
    assert_eq!(jobs["macos-tests"]["runs-on"], "macos-15");
    assert_eq!(
        jobs["macos-tests"]["if"],
        "${{ inputs.macos && (inputs.tests || '[]') != '[]' }}"
    );
    assert_eq!(
        jobs["chosen"]["if"],
        "${{ (inputs.tests || '[]') != '[]' && !inputs.windows && !inputs.macos }}"
    );

    let part = &workflow["jobs"]["part"];
    // GitHub's machines are too slow for `installed` (xtask/README.md). The verdict misses it there.
    let parts: Vec<String> = xtask::ci::shared()
        .iter()
        .filter(|part| **part != xtask::ci::Part::Installed)
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        part["strategy"]["matrix"]["part"],
        serde_json::json!(parts),
        "the machines must run every other part that `cargo xtask ci parts` lists"
    );
    assert_eq!(part["strategy"]["fail-fast"], false);
    let steps = part["steps"].as_array().unwrap();
    let position = |text: &str| {
        steps
            .iter()
            .position(|step| step["run"].as_str().is_some_and(|run| run.contains(text)))
            .unwrap_or_else(|| panic!("no step runs {text}"))
    };
    let run = position("cargo xtask ci ${{ matrix.part }}");
    assert!(position("cargo fetch --locked") < run && position("cargo deny fetch db") < run);
    assert_eq!(
        steps[0]["with"]["fetch-depth"], 0,
        "the DCO gate reads history"
    );
    let kept = steps.last().unwrap();
    assert_eq!(kept["if"], "always()");
    assert_eq!(kept["with"]["name"], "results-${{ matrix.part }}");
    // With a second path the artifact would hold the directories, and the verdict finds nothing.
    assert_eq!(kept["with"]["path"], "target/xtask-results/**");

    let verdict = &workflow["jobs"]["verdict"];
    assert_eq!(
        verdict["needs"],
        serde_json::json!(["part", "macos", "windows"])
    );
    assert!(
        verdict["if"].as_str().unwrap().contains("!cancelled()"),
        "also after a failed part"
    );
    assert!(
        verdict["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| step["run"] == "cargo xtask ci verdict target/parts")
    );
}

#[test]
fn every_full_check_lints_the_native_workspace_including_tests() {
    let workflow = workflow("ci.yml");
    let jobs = &workflow["jobs"];
    let full = &jobs["part"]["if"];
    assert!(full.is_string());
    for (system, runner) in [("macos", "macos-15"), ("windows", "windows-2025")] {
        let job = &jobs[system];
        assert_eq!(job["runs-on"], runner);
        assert_eq!(job["if"], *full);
        assert!(job.get("needs").is_none());
        assert!(job.get("continue-on-error").is_none());
        let steps = job["steps"].as_array().unwrap();
        assert!(
            steps.iter().any(|step| step["env"]["TESTS"]
                == "-p rtk-e2e --test first_use native_user_restart_and_retry -- --exact"
                && step["run"] == "bash .github/run-tests.sh"
                && step.get("if").is_none()
                && step.get("continue-on-error").is_none()),
            "{system} must run the portable user journey and reject zero selected tests"
        );
        let lint = steps.last().unwrap();
        assert!(lint.get("if").is_none());
        assert!(lint.get("continue-on-error").is_none());
        assert_eq!(
            lint["run"],
            "cargo clippy --locked --workspace --all-targets --keep-going -- -D warnings"
        );
    }
    let gate = jobs["verdict"]["steps"].as_array().unwrap().last().unwrap();
    assert_eq!(
        gate["if"],
        "${{ !cancelled() && (needs.macos.result != 'success' || needs.windows.result != 'success') }}"
    );
    assert_eq!(gate["run"], "exit 1");
}

/// The proof of the system install on macOS or Windows makes accounts and services on the machine it
/// runs on. Only one that GitHub throws away afterwards lets it, and nothing there may skip it.
#[test]
fn a_system_install_is_proved_only_on_a_machine_of_github() {
    let workflow = workflow("ci.yml");
    for (system, allows, machine, asked) in [
        (
            "macos",
            "RTK_PROVE_ON_THIS_MAC",
            "macos-15",
            "macos && (inputs.tests || '[]') == '[]'",
        ),
        (
            "windows",
            "RTK_PROVE_ON_THIS_COMPUTER",
            "windows-2025",
            "windows_install",
        ),
    ] {
        let mut proofs = 0;
        for (name, job) in workflow["jobs"].as_object().unwrap() {
            for step in job["steps"].as_array().unwrap() {
                if !step.to_string().contains(allows) {
                    continue;
                }
                proofs += 1;
                assert_eq!(job["runs-on"], machine, "{name}");
                assert_eq!(job["if"], format!("${{{{ inputs.{asked} }}}}"), "{name}");
                assert_eq!(step["env"][allows], "1", "{name}");
                assert_eq!(
                    step["run"],
                    format!("cargo test --locked -p rtk-e2e --test system_install_{system}")
                );
                let kept = job["steps"].as_array().unwrap().last().unwrap();
                assert_eq!(
                    kept["with"]["path"],
                    format!("target/system-install-proof-{system}.json")
                );
                assert_eq!(kept["with"]["if-no-files-found"], "error");
            }
        }
        assert_eq!(proofs, 1, "{system}");
    }
}

fn scripts_parse<'a>(steps: impl IntoIterator<Item = &'a Value>) {
    for script in steps.into_iter().filter_map(|s| s["run"].as_str()) {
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
    let gates = position("cargo xtask ci release");
    let compared = position("cargo xtask reproduce target/xtask-auditable/release");
    let packaged = position("cargo xtask package target/xtask-auditable/release");
    let kept = steps.last().unwrap()["with"]["path"].as_str().unwrap();
    for file in ["packages/*", "-evidence.json", "inventory.json"] {
        assert!(kept.contains(file), "{file}");
    }
    assert!(gates < compared && compared < packaged && packaged < steps.len() - 1);
}

#[test]
fn packages_wait_for_each_supported_postgres_major() {
    let workflow = workflow("release.yml");
    let jobs = &workflow["jobs"];
    assert_eq!(jobs["packages"]["needs"], "postgres");
    let pg = &jobs["postgres"];
    assert_eq!(
        pg["strategy"]["matrix"]["major"],
        serde_json::json!([17, 18, 19])
    );
    assert_eq!(pg["env"]["RTK_ALLOW_SKIP_PG"], "0");
    for key in ["RTK_PG_BIN", "RTK_EVIDENCE_PG_MAJOR"] {
        assert!(pg["env"][key].as_str().unwrap().contains("matrix.major"));
    }
    let steps = pg["steps"].as_array().unwrap();
    scripts_parse(steps);
    assert!(steps.iter().any(|s| s["run"] == "cargo xtask ci"));
    assert!(
        steps.last().unwrap()["with"]["name"]
            .as_str()
            .unwrap()
            .contains("matrix.major")
    );
}
