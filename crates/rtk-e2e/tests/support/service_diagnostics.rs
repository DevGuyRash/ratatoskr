//! What the services of a failed proof wrote to their own diagnostics. The machine is gone with the
//! run, so what it knows of the reason has to be in the run's log (PRD §17.5).
use serde_json::Value;
use std::{fs, path::Path};

/// The last warnings and errors in the diagnostics below `state`, a service's directory or a copy.
pub fn print(state: &Path) {
    let directory = state.join(".ratatoskr-logs");
    let mut segments: Vec<_> = match fs::read_dir(&directory) {
        Ok(entries) => entries
            .filter_map(|entry| Some(entry.ok()?.path()))
            .collect(),
        Err(error) => {
            println!("{}: {error}", directory.display());
            return;
        }
    };
    segments.sort();
    let mut entries = Vec::new();
    for segment in segments {
        let text = fs::read(segment).unwrap_or_default();
        let told = |line: &&str| {
            serde_json::from_str::<Value>(line).is_ok_and(|entry| {
                ["warn", "error"]
                    .iter()
                    .any(|level| entry["level"] == *level)
            })
        };
        let text = String::from_utf8_lossy(&text);
        entries.extend(text.lines().filter(told).map(str::to_owned));
    }
    println!(
        "{}: {} warnings and errors",
        directory.display(),
        entries.len()
    );
    for entry in &entries[entries.len().saturating_sub(80)..] {
        println!("{entry}");
    }
}
