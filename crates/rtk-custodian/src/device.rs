//! A PKCS#11 device on the custodian's machine (§7.11 "Local-device adapters", §17.5), driven
//! through OpenSC's `pkcs11-tool`: the device's own code runs in that program and never beside the
//! custodian's keys.
use crate::{Error, Result};
use rtk_types::Outcome;
use std::{
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::process::Command;
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(30);
const FAILED: &str = "PKCS#11 device: check the module, the token, the key and the PIN";
/// The device compared the PIN with its own and counted the failure.
pub(crate) const PIN_REFUSED: &str = "the PKCS#11 device refused the PIN";

/// What the device's program loads and which key it uses.
pub struct Key<'a> {
    pub module: &'a Path,
    pub token: &'a str,
    /// In hexadecimal.
    pub id: &'a str,
}

fn unavailable(reason: &'static str) -> Error {
    Error::new(Outcome::TargetUnavailable, reason)
}

/// Walk from the root so an untrusted directory cannot redirect a later lookup. A module installed
/// behind a symlink is named by its direct path.
pub fn check_module(module: &Path) -> Result<()> {
    let own = nix::unistd::geteuid().as_raw();
    let denied = || {
        Error::denied(
            "PKCS#11 module and parent directories must be owned by root or the custodian, without symlinks or group or other write access",
        )
    };
    if !module.is_absolute() {
        return Err(denied());
    }
    let mut path = PathBuf::new();
    for part in module.components() {
        if part == Component::ParentDir {
            return Err(denied());
        }
        path.push(part);
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|_| unavailable("check the PKCS#11 module path"))?;
        if (metadata.uid() != 0 && metadata.uid() != own)
            || metadata.mode() & 0o022 != 0
            || if path == module {
                !metadata.is_file()
            } else {
                !metadata.is_dir()
            }
        {
            return Err(denied());
        }
    }
    Ok(())
}

/// Log in and let the key apply `mechanism` to `input`. `output` has to be as long as the answer,
/// which arrives through a private pipe in `work`. The program reads the PIN from `pin`.
pub async fn sign(
    work: &Path,
    key: Key<'_>,
    mechanism: &str,
    input: &[u8],
    pin: Stdio,
    output: &mut [u8],
) -> Result<()> {
    check_module(key.module)?;
    // OpenSC reads the PIN directly from stdin but requires a terminal for the prompt on stdout.
    // Discard that terminal's output.
    let terminal = nix::pty::openpty(None, None)
        .map_err(|_| Error::new(Outcome::CapabilityAbsent, "PKCS#11 login terminal"))?;
    let work = tempfile::tempdir_in(work).map_err(|_| Error::failed("PKCS#11 work folder"))?;
    let challenge = work.path().join("challenge");
    let reply = work.path().join("reply");
    std::fs::write(&challenge, input).map_err(|_| Error::failed("PKCS#11 input"))?;
    nix::unistd::mkfifo(
        &reply,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .map_err(|_| Error::new(Outcome::CapabilityAbsent, "PKCS#11 private response pipe"))?;
    let mut reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(&reply)
        .map_err(|_| Error::failed("PKCS#11 private response pipe"))?;
    let run = Command::new("/usr/bin/pkcs11-tool")
        .arg("--module")
        .arg(key.module)
        .args(["--token-label", key.token, "--id", key.id])
        .args(["--login", "--sign", "--mechanism", mechanism])
        .arg("--input-file")
        .arg(&challenge)
        .arg("--output-file")
        .arg(&reply)
        .env("LC_ALL", "C")
        .stdin(pin)
        .stdout(std::fs::File::from(terminal.slave))
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| {
            Error::new(
                Outcome::CapabilityAbsent,
                "install OpenSC's pkcs11-tool on the custodian's machine",
            )
        })?
        .wait_with_output();
    let run = tokio::time::timeout(WAIT, run)
        .await
        .map_err(|_| unavailable(FAILED))?
        .map_err(|_| unavailable(FAILED))?;
    if !run.status.success() {
        let said = String::from_utf8_lossy(&run.stderr);
        return Err(
            if said.contains("CKR_PIN_INCORRECT") || said.contains("CKR_PIN_LOCKED") {
                Error::denied(PIN_REFUSED)
            } else {
                unavailable(FAILED)
            },
        );
    }
    let mut answer = Zeroizing::new(vec![0; output.len() + 1]);
    if reader.read(&mut answer).ok() != Some(output.len()) {
        return Err(unavailable(FAILED));
    }
    output.copy_from_slice(&answer[..output.len()]);
    Ok(())
}

/// A pipe that holds `pin` and its line end, for [`sign`] to read.
#[cfg(feature = "adapter-pkcs11")]
pub(crate) fn pin(pin: &[u8]) -> Result<Stdio> {
    use std::io::Write;
    // A pipe takes this much without a reader.
    if !(4..=64).contains(&pin.len()) || !pin.iter().all(u8::is_ascii_graphic) {
        return Err(Error::malformed(
            "a device PIN has 4 to 64 printable characters",
        ));
    }
    let failed = |_| Error::failed("PKCS#11 PIN pipe");
    let (reader, mut writer) = std::io::pipe().map_err(failed)?;
    writer.write_all(pin).map_err(failed)?;
    writer.write_all(b"\n").map_err(failed)?;
    Ok(std::os::fd::OwnedFd::from(reader).into())
}
