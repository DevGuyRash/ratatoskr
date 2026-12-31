//! PRD §17.5. launchd starts this signed program under the role account.
//! Replace it in place so launchd still supervises the worker's PID.
#![forbid(unsafe_code)]

use std::{env, io, os::unix::process::CommandExt, process::Command};

fn main() -> io::Result<()> {
    let worker = env::current_exe()?.with_file_name("rtkd-service");
    Err(Command::new(worker).args(env::args_os().skip(1)).exec())
}
