//! Remote custody (§7.11, §17.5). Only the custodian's operator selects the source that
//! unlocks its file store. No gate message selects a key, supplies input to a token or
//! performs a lookup. The running custodian holds the unwrapped keys in memory.
use crate::{Error, Result};
use rtk_crypto::Passphrase;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Public selectors only. Both the service and the token belong on the custodian side.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum KeySource {
    Machine,
    Pkcs11 {
        module: PathBuf,
        token: String,
        id: String,
    },
    SecretService {
        name: String,
    },
}

impl KeySource {
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Pkcs11 { .. } => "pkcs11",
            Self::SecretService { .. } => "secret-service",
        }
    }

    pub(super) async fn unlock(&self, files: &Path) -> Result<Option<Passphrase>> {
        match self {
            Self::Machine => Ok(None),
            #[cfg(target_os = "linux")]
            Self::Pkcs11 { module, token, id } => {
                if !module.is_absolute()
                    || token.trim().is_empty()
                    || token.len() > 32
                    || id.is_empty()
                    || id.len() > 64
                    || !id.len().is_multiple_of(2)
                    || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err(Error::malformed(
                        "PKCS#11 needs an absolute module path, a token label and a hexadecimal key ID",
                    ));
                }
                linux::token(files, module, token, id).await.map(Some)
            }
            #[cfg(target_os = "linux")]
            Self::SecretService { name } => {
                if name.trim().is_empty() || name.len() > 128 || name.starts_with('-') {
                    return Err(Error::malformed(
                        "Secret Service needs a custodian name of 1 to 128 bytes without a leading dash",
                    ));
                }
                linux::lookup(name).await.map(Some)
            }
            #[cfg(not(target_os = "linux"))]
            _ => {
                let _ = files;
                Err(Error::absent(
                    "PKCS#11 and Secret Service custody need Linux on the custodian's machine",
                ))
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rtk_types::Outcome;
    use std::{
        io::{IsTerminal, Read},
        os::unix::fs::OpenOptionsExt,
        process::Stdio,
        time::Duration,
    };
    use tokio::{io::AsyncReadExt, process::Command};
    use zeroize::Zeroizing;

    const WAIT: Duration = Duration::from_secs(30);

    fn unavailable(source: &'static str) -> Error {
        Error::refused(Outcome::TargetUnavailable, source)
    }

    pub(super) async fn lookup(name: &str) -> Result<Passphrase> {
        const FAILURE: &str = "Secret Service did not supply the key. Check the custodian's session bus and unlock its collection";
        let mut child = Command::new("/usr/bin/secret-tool")
            .args(["lookup", "ratatoskr-custodian", name])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| {
                Error::absent("install libsecret's secret-tool on the custodian's machine")
            })?;
        let mut output = child.stdout.take().ok_or_else(|| unavailable(FAILURE))?;
        // secret-tool returns the bytes without a newline when its output is a pipe.
        let mut bytes = Zeroizing::new([0u8; 65]);
        tokio::time::timeout(WAIT, async {
            let mut used = 0;
            while used < bytes.len() {
                let count = output
                    .read(&mut bytes[used..])
                    .await
                    .map_err(|_| unavailable(FAILURE))?;
                if count == 0 {
                    break;
                }
                used += count;
            }
            if used == bytes.len() {
                return Err(Error::malformed("Secret Service key exceeds 64 bytes"));
            }
            if !child.wait().await.is_ok_and(|status| status.success()) {
                return Err(unavailable(FAILURE));
            }
            if used != 64
                || !bytes[..used]
                    .iter()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(Error::malformed(
                    "Secret Service key must be 32 random bytes in lowercase hex",
                ));
            }
            Ok(Passphrase::new(
                String::from_utf8_lossy(&bytes[..used]).into_owned(),
            ))
        })
        .await
        .map_err(|_| unavailable(FAILURE))?
    }

    // Walk from the root so an untrusted directory cannot redirect a later lookup.
    // Require a direct path, including for modules installed behind symlinks.
    fn check_module(module: &Path) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let own = nix::unistd::geteuid().as_raw();
        let denied = || {
            Error::denied(
                "PKCS#11 module and parent directories must be owned by root or the custodian, without symlinks or group or other write access",
            )
        };
        let mut path = PathBuf::new();
        for part in module.components() {
            if part == std::path::Component::ParentDir {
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

    pub(super) async fn token(
        files: &Path,
        module: &Path,
        token: &str,
        id: &str,
    ) -> Result<Passphrase> {
        const FAILURE: &str =
            "PKCS#11 unlock unavailable. Check the module, token, key and PIN before retrying";
        check_module(module)?;
        if std::io::stdin().is_terminal() {
            return Err(Error::denied(
                "supply the PKCS#11 PIN through a private pipe on standard input",
            ));
        }
        // OpenSC reads the PIN directly from stdin but requires a terminal for the prompt
        // on stdout. Discard that terminal's output. Only the MAC enters the private FIFO.
        let terminal =
            nix::pty::openpty(None, None).map_err(|_| Error::absent("PKCS#11 login terminal"))?;
        let work = tempfile::tempdir_in(files)?;
        let challenge = work.path().join("challenge");
        let reply = work.path().join("mac");
        let mut input = b"ratatoskr.remote-custodian.unlock/1".to_vec();
        input.extend_from_slice(&rtk_crypto::sha256(&std::fs::read(
            files.join(super::super::AUTHORITY),
        )?));
        std::fs::write(&challenge, input)?;
        nix::unistd::mkfifo(
            &reply,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .map_err(|_| Error::absent("PKCS#11 private response pipe"))?;
        let mut reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(&reply)?;
        let mut child = Command::new("/usr/bin/pkcs11-tool")
            .arg("--module")
            .arg(module)
            .args([
                "--token-label",
                token,
                "--id",
                id,
                "--login",
                "--sign",
                "--mechanism",
                "SHA256-HMAC",
            ])
            .arg("--input-file")
            .arg(challenge)
            .arg("--output-file")
            .arg(reply)
            .stdin(Stdio::inherit())
            .stdout(std::fs::File::from(terminal.slave))
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| {
                Error::absent("install OpenSC's pkcs11-tool on the custodian's machine")
            })?;
        let status = tokio::time::timeout(WAIT, child.wait())
            .await
            .map_err(|_| unavailable(FAILURE))?;
        let mut mac = Zeroizing::new([0u8; 33]);
        if !status.is_ok_and(|status| status.success())
            || reader.read(mac.as_mut()).ok() != Some(32)
        {
            return Err(unavailable(FAILURE));
        }
        Ok(Passphrase::new(data_encoding::HEXLOWER.encode(&mac[..32])))
    }
}
