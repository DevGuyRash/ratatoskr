//! The concurrency doctrine (SEC-22.8, §15.2), as a lint over the broker's own sources that
//! runs with its tests in CI: every channel is bounded, and every task is spawned on the
//! broker's task tracker, so shutdown cancels and awaits it. (Each scenario's shutdown also
//! checks that no broker task outlives it, and the backpressure scenarios that overload is
//! answered `overloaded`.)

use std::path::{Path, PathBuf};

/// Constructs the doctrine forbids in the broker's sources, with the reason.
const CHANNELS: &[(&str, &str)] = &[
    ("unbounded_channel", "an unbounded channel"),
    ("UnboundedSender", "an unbounded channel"),
    ("UnboundedReceiver", "an unbounded channel"),
    ("mpsc::unbounded", "an unbounded channel"),
];

const TASKS: &[(&str, &str)] = &[
    ("tokio::spawn(", "a task outside the broker's tracker"),
    ("tokio::task::spawn(", "a task outside the broker's tracker"),
    (
        "spawn_blocking",
        "a blocking task outside the bounded compute pool",
    ),
    (
        "std::thread::spawn",
        "a thread outside the bounded compute pool",
    ),
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_channel_is_bounded_and_every_task_is_tracked() {
    check("src", TASKS);
    check("../rtkd-core/src", &[]);
}

fn check(directory: &str, tasks: &[(&str, &str)]) {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join(directory),
        &mut files,
    );
    assert!(files.len() > 10, "the service sources were found");
    let mut violations = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        for (number, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for (construct, reason) in CHANNELS.iter().chain(tasks) {
                if code.contains(construct) {
                    violations.push(format!(
                        "{}:{}: {reason} ({construct})",
                        file.display(),
                        number + 1
                    ));
                }
            }
        }
    }
    assert!(violations.is_empty(), "{}", violations.join("\n"));
}
