//! PRD §17.5. launchd starts this program as root, one for the account of each service and
//! custodian, and the entitlements in its signature put it in the App Sandbox. It gives root up for
//! good and becomes the installed `rtkd` beside it: a sandbox stays with the process and with all it
//! starts.
//!
//! launchd must not change the account itself (`UserName`): macOS then ends the program before
//! `main` (docs/notes/service-confinement.md#macos). So these few lines run as root. What they act
//! on is the name of this file and the accounts of this Mac, which root alone can change, and
//! nothing from the environment or from a directory of the service.
#![deny(unsafe_op_in_unsafe_fn)]

use std::{
    env,
    ffi::{CStr, CString, c_char, c_int, c_long},
    io,
    os::unix::process::CommandExt,
    process::{Command, ExitCode},
};

/// `struct passwd` of macOS.
#[repr(C)]
struct Account {
    name: *const c_char,
    password: *const c_char,
    user: u32,
    group: u32,
    change: c_long,
    class: *const c_char,
    information: *const c_char,
    home: *const c_char,
    shell: *const c_char,
    expires: c_long,
}
unsafe extern "C" {
    fn getpwnam(name: *const c_char) -> *const Account;
    safe fn getuid() -> u32;
    safe fn geteuid() -> u32;
    safe fn getgid() -> u32;
    safe fn getegid() -> u32;
    fn setgroups(count: c_int, groups: *const u32) -> c_int;
    safe fn setgid(group: u32) -> c_int;
    safe fn setegid(group: u32) -> c_int;
    safe fn setuid(user: u32) -> c_int;
    safe fn seteuid(user: u32) -> c_int;
}

fn done(step: &str, result: c_int) -> Result<(), String> {
    match result {
        0 => Ok(()),
        _ => Err(format!("{step}: {}", io::Error::last_os_error())),
    }
}

/// The user and the group of the account `name`, neither of them root's.
fn account(name: &str) -> Result<(u32, u32), String> {
    let text = CString::new(name).map_err(|_| "the name of this program".to_owned())?;
    // SAFETY: `text` ends in a zero byte. Nothing else here asks for accounts, so what the answer
    // points to stays as it is while it is read.
    let found = unsafe {
        getpwnam(text.as_ptr())
            .as_ref()
            .filter(|found| CStr::from_ptr(found.name) == text.as_c_str())
            .map(|found| (found.user, found.group))
    };
    match found {
        Some((user, group)) if user != 0 && group != 0 => Ok((user, group)),
        Some(_) => Err(format!("the account {name} is root's")),
        None => Err(format!("this Mac has no account {name}")),
    }
}

/// Root's own call of each of these sets the saved identity too.
fn give_up_root(user: u32, group: u32) -> Result<(), String> {
    // SAFETY: one group is read, from a place that holds one.
    done("give up the other groups", unsafe { setgroups(1, &group) })?;
    done("take the account's group", setgid(group))?;
    done("take the account's user", setuid(user))?;
    if (getuid(), geteuid(), getgid(), getegid()) != (user, user, group, group) {
        return Err("the process does not have the account's identity".into());
    }
    if [setuid(0), seteuid(0), setgid(0), setegid(0)].contains(&0) {
        return Err("the process could become root again".into());
    }
    Ok(())
}

fn start() -> Result<(), String> {
    let own = env::current_exe().map_err(|error| format!("find this program: {error}"))?;
    let name = own
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| name.starts_with("rtk-"))
        .ok_or("this program is not named like a service's account")?;
    let (user, group) = account(name)?;
    give_up_root(user, group)?;
    // macOS named root's container in both, where this account may not go.
    let error = Command::new(own.with_file_name("rtkd"))
        .args(env::args_os().skip(1))
        .env("HOME", format!("/private/var/lib/{name}"))
        .env("TMPDIR", format!("/private/var/lib/rtk-run/{name}"))
        .exec();
    Err(format!("start the installed rtkd: {error}"))
}

fn main() -> ExitCode {
    if let Err(reason) = start() {
        eprintln!("the starter of a Ratatoskr service stopped: {reason}");
    }
    ExitCode::FAILURE
}
