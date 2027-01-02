//! PRD §16.2 (d): logs are size-limited. The log itself is in segments that end by size and age
//! (`rtk_env::log`). What is limited here is the file that receives a service's standard error where
//! the service manager neither limits nor reopens it: launchd holds it open for as long as the
//! service runs, and Windows has no such file but the one a service writes itself.
use std::{io::Write, path::Path, time::Duration};

/// Names that file to the program whose standard error it receives.
pub const LOG_FILE: &str = "RTKD_LOG_FILE";
const LIMIT: u64 = 1024 * 1024;
const LOOK: Duration = Duration::from_secs(60);

/// Empty the file [`LOG_FILE`] names whenever it has grown past its limit, for as long as this
/// process runs. It is open for appending, so what comes next is at its beginning.
pub fn watch() {
    let Some(path) = std::env::var_os(LOG_FILE) else {
        return;
    };
    let _ = std::thread::Builder::new()
        .name("log-file".into())
        .spawn(move || {
            loop {
                let _ = shorten(path.as_ref());
                std::thread::sleep(LOOK);
            }
        });
}

fn shorten(path: &Path) -> std::io::Result<()> {
    if path.symlink_metadata()?.len() > LIMIT {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .set_len(0)?;
    }
    Ok(())
}

/// Add `line` and the time to the file at `path`, which starts anew once it is past its limit.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn add(path: &Path, line: &dyn std::fmt::Display) -> std::io::Result<()> {
    let _ = shorten(path);
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)?;
    file.write_all(format!("{} {line}\n", now.rfc3339()).as_bytes())
}
