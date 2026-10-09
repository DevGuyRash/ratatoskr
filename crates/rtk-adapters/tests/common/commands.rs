use std::path::PathBuf;

/// Resolve a test tool once, before starting any fixture that depends on it.
pub fn require_program(name: &str, test: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::var_os("PATH").unwrap_or_default();
    let program = std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| {
            std::fs::metadata(candidate).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        });
    if program.is_none() {
        eprintln!("skipping {test}: `{name}` was not found on PATH");
    }
    program
}
