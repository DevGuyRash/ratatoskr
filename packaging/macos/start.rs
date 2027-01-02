//! PRD §17.5. launchd starts this program under the account of one service or custodian. The
//! entitlements in its signature put it in the App Sandbox. It then replaces itself with the
//! installed `rtkd` beside it: a sandbox stays with the process and with all it starts.
#![forbid(unsafe_code)]

use std::{env, io, os::unix::process::CommandExt, process::Command};

fn main() -> io::Result<()> {
    let program = env::current_exe()?.with_file_name("rtkd");
    Err(Command::new(program).args(env::args_os().skip(1)).exec())
}
