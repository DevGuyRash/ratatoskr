//! PRD §17.5. Each part starts in its own guest from the installed base.
const PARTS: [&str; 9] = [
    "storage",
    "custody",
    "veiled",
    "upgrades",
    "organization",
    "removal",
    "journey",
    "partner-bridge",
    "waking",
];

pub fn select(named: &[&str]) -> Result<Vec<&'static str>, String> {
    for name in named {
        if !PARTS.contains(name) {
            return Err(format!(
                "unknown system_install part {name:?}, expected one of {PARTS:?}"
            ));
        }
    }
    Ok(PARTS
        .into_iter()
        .filter(|part| (named.is_empty() && *part != "partner-bridge") || named.contains(part))
        .collect())
}
