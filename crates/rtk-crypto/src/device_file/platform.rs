//! Platform-held device file wrapping keys (§4.4, §4.11, §22.8) and the independent
//! TPM generation (§4.6). Only the encrypted credential and public selectors live on disk.
use super::{Error, Result};
use crate::Passphrase;
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

fn unavailable() -> Error {
    Error::ProviderUnavailable(
        "device key provider unavailable: check the account, keystore and platform tools",
    )
}

fn run(command: &mut Command, input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(crate::private_fs::nowhere())
        .spawn()
        .map_err(|_| unavailable())?;
    let mut output = Zeroizing::new(Vec::with_capacity(16385));
    let result = (|| {
        child
            .stdin
            .take()
            .ok_or_else(unavailable)?
            .write_all(input)?;
        child
            .stdout
            .take()
            .ok_or_else(unavailable)?
            .take(16385)
            .read_to_end(&mut output)?;
        if output.len() > 16384 {
            return Err(unavailable());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    if !status.success() {
        return Err(unavailable());
    }
    Ok(output)
}

pub(super) fn keyring(name: &str) -> Result<Passphrase> {
    if name.is_empty() || name.len() > 128 || name.starts_with('-') {
        return Err(Error::DeviceSource("device keyring item name"));
    }
    #[cfg(target_os = "linux")]
    let bytes = run(
        Command::new("/usr/bin/secret-tool").args(["lookup", "ratatoskr-device", name]),
        &[],
    )?;
    #[cfg(target_os = "macos")]
    let bytes = run(
        Command::new("/usr/bin/security").args([
            "find-generic-password",
            "-s",
            "ratatoskr-device",
            "-a",
            name,
            "-w",
        ]),
        &[],
    )?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| unavailable())?
        .trim_end_matches('\n');
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(unavailable());
    }
    Ok(Passphrase::new(text.to_owned()))
}

#[cfg(target_os = "linux")]
pub(super) mod tpm {
    use super::*;
    use crate::{OsRng, StateCounter};
    use std::{io, path::Path};

    pub(crate) struct Nv(String);

    impl Nv {
        pub(crate) fn load(dir: &Path) -> Result<Option<Self>> {
            let path = dir.join("tpm-counter");
            if !path.try_exists()? {
                return Ok(None);
            }
            let mut value = String::new();
            crate::private_fs::open(path)?
                .take(16)
                .read_to_string(&mut value)?;
            let index = value.trim_end();
            if index.len() != 10
                || !index.starts_with("0x01")
                || !index[4..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(Error::DeviceSource(
                    "expected a TPM NV handle such as 0x01500001",
                ));
            }
            Ok(Some(Self(index.to_owned())))
        }
        fn command(&self, tool: &str) -> Command {
            let mut command = Command::new(tool);
            command.args(["-T", "device:/dev/tpmrm0", "-C", &self.0, &self.0]);
            command
        }
    }

    impl StateCounter for Nv {
        fn read(&self) -> io::Result<u64> {
            let output = self
                .command("/usr/bin/tpm2_nvread")
                .stdin(Stdio::null())
                .output()?;
            if !output.status.success() {
                return Err(io::Error::other("TPM NV read failed"));
            }
            Ok(u64::from_be_bytes(output.stdout.try_into().map_err(
                |_| io::Error::other("expected a TPM NV counter"),
            )?))
        }
        fn advance(&self, next: u64) -> io::Result<()> {
            let current = self.read()?;
            if current == next {
                return Ok(());
            }
            if current.checked_add(1) != Some(next)
                || !self
                    .command("/usr/bin/tpm2_nvincrement")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()?
                    .success()
                || self.read()? != next
            {
                return Err(io::Error::other("TPM NV advance failed"));
            }
            Ok(())
        }
    }

    pub(crate) fn unlock(
        dir: &Path,
        existing: bool,
        nv: Option<&Nv>,
    ) -> Result<Option<Passphrase>> {
        let path = dir.join("device.cred");
        let sealed = path.try_exists()?;
        if !sealed && nv.is_none() && (existing || !Path::new("/dev/tpmrm0").try_exists()?) {
            return Ok(None);
        }
        let name = format!(
            "--name=ratatoskr-device-{}",
            nv.map_or("file", |index| index.0.as_str())
        );
        let mut command = Command::new("/usr/bin/systemd-creds");
        command.arg(name);
        if sealed {
            let mut blob = Vec::new();
            crate::private_fs::open(&path)?
                .take(16385)
                .read_to_end(&mut blob)?;
            if blob.len() > 16384 {
                return Err(unavailable());
            }
            let bytes = run(command.args(["decrypt", "-", "-"]), &blob)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| unavailable())?;
            if text.is_empty() {
                return Err(unavailable());
            }
            return Ok(Some(Passphrase::new(text.to_owned())));
        }
        if existing {
            return Err(unavailable());
        }
        let phrase = Passphrase::generate(&mut OsRng, 256).map_err(|_| unavailable())?;
        let blob = run(
            command.args(["encrypt", "--with-key=tpm2", "-", "-"]),
            phrase.expose_secret().as_bytes(),
        )?;
        if blob.is_empty() {
            return Err(unavailable());
        }
        let mut file = crate::private_fs::create(&path)?;
        file.write_all(&blob)?;
        file.sync_all()?;
        crate::private_fs::sync_directory(dir)?;
        Ok(Some(phrase))
    }
}
