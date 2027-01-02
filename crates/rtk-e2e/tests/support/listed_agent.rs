//! The administrator names what an installed service starts for its own agent, where that is a
//! virtual machine (PRD §17.5). No machine starts here, and none of it needs the operator's session.
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(120);

/// `endpoint` is `rtk --json --service endpoint` under the operator's account, `list` the file, and
/// `restart` starts the service again and waits until it answers.
pub fn check(endpoint: &dyn Fn(&[&str]) -> Value, list: &Path, restart: &dyn Fn()) {
    let done = |arguments: &[&str]| {
        let reply = endpoint(arguments);
        assert_eq!(reply["reply"]["status"], "completed", "{reply}");
        reply["reply"]["result"].clone()
    };
    let configure = |toml: &str| {
        let args = json!({ "toml": toml }).to_string();
        done(&["config", "set", "--args", &args]);
    };
    let shows = |expected: &dyn Fn(&Value) -> bool| {
        let started = Instant::now();
        loop {
            let status = endpoint(&["adapter", "status"]);
            if expected(&status["reply"]["result"]["agents"][0]) {
                return;
            }
            assert!(started.elapsed() < WAIT, "{status}");
            std::thread::sleep(Duration::from_millis(500));
        }
    };
    let refuses = |reason: &str| {
        shows(&|view| {
            view["wake_tier"] == "E"
                && view["unavailable"]["reason"]
                    .as_str()
                    .is_some_and(|said| said.contains(reason))
        });
    };
    let configured = done(&["config", "get"]);
    let configured = configured["toml"].as_str().unwrap();
    configure(&format!(
        "{configured}\n[agent]\nwake_tier = \"D\"\nwake = \"normal\"\n"
    ));
    let entry = "[agent]\ncommand = [\"/usr/local/bin/worker\"]\n";
    fs::write(list, format!("{entry}workspace = \"/srv/agent\"\n")).unwrap();
    restart();
    refuses("leave its workspace out");
    fs::write(list, format!("{entry}confined = false\n")).unwrap();
    restart();
    refuses("needs an absolute command, confinement");
    fs::write(list, entry).unwrap();
    restart();
    shows(&|view| view["wake_tier"] == "D" && view["unavailable"].is_null());
    fs::remove_file(list).unwrap();
    refuses("agents-endpoint.toml changed");
    configure(configured);
    restart();
}
