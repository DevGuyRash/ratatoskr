//! The T-CELL guest (PRD §7.11 T-CELL, veiled uses; spec 06 §2.5): PID 1 of the
//! hardware-virtualized L cell. Its one channel to the custodian is the cell's serial line. It
//! announces itself, receives exactly one delivery (the veiled program's arguments, where the
//! value goes, the declared alphabet and the value), runs the program once, in a root directory
//! of its own that holds only what was provisioned with it, with the value in its environment, a
//! file or its standard input, and answers one symbol: the program's declassification request
//! read from its standard output, or the fixed error symbol for anything else. Then it exits, which ends the virtual machine, as does its own watchdog at the
//! run budget. It has no network device, no shared filesystem and nothing persistent to write
//! to. `rtk-cell-init` is this module's binary.
use crate::cells::Placement;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use zeroize::Zeroizing;

/// The guest's announcement that its channel is raw and it is ready for the delivery.
pub(crate) const READY: &[u8; 4] = b"RTKR";
/// Precedes the delivery.
pub(crate) const DELIVERY: &[u8; 4] = b"RTKC";
/// Precedes the symbol the guest answers, as a big-endian u64.
pub(crate) const SYMBOL: &[u8; 4] = b"RTKS";
/// The fixed error symbol (CI-5): every failure inside the cell is this one symbol.
pub(crate) const ERROR_SYMBOL: u64 = 1;
/// The largest delivery header and the largest value.
pub(crate) const MAX_HEADER_BYTES: u32 = 64 * 1024;
pub(crate) const MAX_VALUE_BYTES: u32 = 64 * 1024;
/// The most standard output of the program the guest reads: a decimal symbol and a newline.
const MAX_OUTPUT_BYTES: u64 = 32;
/// The serial line the custodian's channel is.
const CHANNEL: &str = "/dev/ttyS0";
/// The veiled program's root directory, in the cell's initramfs and in the cell. The program and
/// every file provisioned with it lie below it, apart from this init and its libraries.
pub(crate) const ROOT: &str = "cell/root";
/// Where the veiled program is, below its root.
pub(crate) const PROGRAM: &str = "/cell/program";

/// Everything of a delivery but the value, which follows it on the channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Delivery {
    pub placement: Placement,
    pub args: Vec<String>,
    /// The declared alphabet's size: symbols 0 (`sealed`) and 1 (error) are the custodian's.
    pub symbols: u64,
}

/// `rtk-cell-init`: run the cell once and end it.
pub fn main() -> ! {
    // The cell ends at its run budget even when the custodian that started it is gone and
    // nothing destroys it from outside (CI-2).
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(
            crate::hypervisor::RUN_BUDGET_MS,
        ));
        std::process::exit(0)
    });
    let channel = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(CHANNEL);
    if let Ok(mut channel) = channel {
        let symbol = serve(&mut channel).unwrap_or(ERROR_SYMBOL);
        let mut answer = SYMBOL.to_vec();
        answer.extend_from_slice(&symbol.to_be_bytes());
        let _ = channel.write_all(&answer);
        let _ = channel.flush();
        let _ = nix::sys::termios::tcdrain(&channel);
    }
    // PID 1 exiting ends the virtual machine.
    std::process::exit(0)
}

fn serve(channel: &mut std::fs::File) -> Option<u64> {
    use nix::sys::termios::{SetArg, cfmakeraw, tcgetattr, tcsetattr};
    let mut termios = tcgetattr(&*channel).ok()?;
    cfmakeraw(&mut termios);
    tcsetattr(&*channel, SetArg::TCSANOW, &termios).ok()?;
    channel.write_all(READY).ok()?;
    channel.flush().ok()?;
    let mut magic = [0u8; 4];
    channel.read_exact(&mut magic).ok()?;
    if &magic != DELIVERY {
        return None;
    }
    let header = read_frame(channel, MAX_HEADER_BYTES)?;
    let delivery: Delivery = rtk_codec::from_slice(&header).ok()?;
    let value = read_frame(channel, MAX_VALUE_BYTES)?;
    let symbol = run(&delivery, &value)?;
    (2..delivery.symbols).contains(&symbol).then_some(symbol)
}

fn read_frame(channel: &mut std::fs::File, limit: u32) -> Option<Zeroizing<Vec<u8>>> {
    let mut length = [0u8; 4];
    channel.read_exact(&mut length).ok()?;
    let length = u32::from_be_bytes(length);
    if length > limit {
        return None;
    }
    let mut bytes = Zeroizing::new(vec![0u8; length as usize]);
    channel.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

/// Run the program once, in its own root, and read its declassification request: one decimal
/// symbol.
fn run(delivery: &Delivery, value: &[u8]) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    use std::process::{Command, Stdio};
    // The channel is open and the init loads nothing more, so this process moves with it.
    nix::unistd::chroot(&*format!("/{ROOT}")).ok()?;
    std::env::set_current_dir("/").ok()?;
    let mut command = Command::new(PROGRAM);
    command
        .args(&delivery.args)
        .env_clear()
        .env("PATH", "/cell:/usr/bin:/bin")
        .current_dir("/")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .stdin(match delivery.placement {
            Placement::Stdin => Stdio::piped(),
            _ => Stdio::null(),
        });
    match &delivery.placement {
        Placement::Env(name) => {
            if value.contains(&0) {
                return None;
            }
            command.env(name, std::ffi::OsStr::from_bytes(value));
        }
        Placement::File(path) => {
            let path = std::path::Path::new(path);
            std::fs::create_dir_all(path.parent()?).ok()?;
            std::fs::write(path, value).ok()?;
        }
        Placement::Stdin => {}
    }
    let mut child = command.spawn().ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A program that does not read its input still gets its symbol read.
        let _ = stdin.write_all(value);
    }
    let mut output = Vec::new();
    child
        .stdout
        .take()?
        .take(MAX_OUTPUT_BYTES)
        .read_to_end(&mut output)
        .ok()?;
    child.wait().ok()?;
    std::str::from_utf8(&output).ok()?.trim().parse().ok()
}
