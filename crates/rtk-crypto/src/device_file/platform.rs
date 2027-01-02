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
        .stderr(Stdio::null())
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

    /// The first words of a credential that systemd sealed for one account, whose number follows on
    /// that line. systemd's own text is base64, so no other credential starts like this. One that
    /// does not is sealed for the system.
    const FOR_ACCOUNT: &str = "account ";
    /// How systemd's text starts where it sealed for an account without the chip.
    const WITHOUT_CHIP: &[u8] = b"VbntHThZTUOoMZ0uuzMq";

    const NOT_OPENED: Error = Error::ProviderUnavailable(
        "systemd did not open the key of this device, which is sealed to this machine and to the account that set the device up. Nothing was changed",
    );
    const OTHER_ACCOUNT: Error = Error::ProviderUnavailable(
        "the key of this device is sealed to another account of this machine. Run this as the account that set the device up, or as root. Nothing was changed",
    );
    const FOR_SYSTEM: Error = Error::ProviderUnavailable(
        "the key of this device is sealed for the system, and systemd opens it only for root or where a polkit rule allows io.systemd.credentials.decrypt. Nothing was changed",
    );

    pub(crate) fn unlock(
        dir: &Path,
        existing: bool,
        nv: Option<&Nv>,
    ) -> Result<Option<Passphrase>> {
        use std::os::unix::fs::MetadataExt;
        let sealed = dir.join("device.cred").try_exists()?;
        if !sealed && nv.is_none() && (existing || !Path::new("/dev/tpmrm0").try_exists()?) {
            return Ok(None);
        }
        Systemd {
            program: Path::new("/usr/bin/systemd-creds"),
            account: std::fs::metadata("/proc/self")?.uid(),
        }
        .unlock(dir, existing, nv)
    }

    struct Systemd<'a> {
        program: &'a Path,
        account: u32,
    }

    impl Systemd<'_> {
        fn version(&self) -> Option<u32> {
            let said = run(Command::new(self.program).arg("--version"), &[]).ok()?;
            let said = std::str::from_utf8(&said).ok()?;
            let digits = said.strip_prefix("systemd ")?;
            digits
                .split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()
        }

        /// Open the credential in `dir`, or make one for the account that runs this, which systemd
        /// does without asking anybody. `None` where a new device goes without the chip.
        fn unlock(
            &self,
            dir: &Path,
            existing: bool,
            nv: Option<&Nv>,
        ) -> Result<Option<Passphrase>> {
            let path = dir.join("device.cred");
            let mut command = Command::new(self.program);
            command.arg(format!(
                "--name=ratatoskr-device-{}",
                nv.map_or("file", |index| index.0.as_str())
            ));
            if path.try_exists()? {
                return self.open(command, &path).map(Some);
            }
            if existing {
                return Err(unavailable());
            }
            let phrase = Passphrase::generate(&mut OsRng, 256).map_err(|_| unavailable())?;
            let version = self.version();
            // Before 256 systemd seals for the system alone, and does it in this process: an account
            // that may use the chip needs nobody's permission. From then on that takes a password.
            let for_account = version.is_some_and(|version| version >= 256);
            let sealed = version.and_then(|_| {
                command.arg(match for_account {
                    true => "--user",
                    false => "--with-key=tpm2",
                });
                command.args(["encrypt", "-", "-"]);
                run(&mut command, phrase.expose_secret().as_bytes())
                    .ok()
                    .filter(|blob| !blob.is_empty())
            });
            let why = match (&sealed, version) {
                (Some(blob), _) if !blob.starts_with(WITHOUT_CHIP) => None,
                (Some(_), _) => Some(
                    "systemd found no chip that it can use, and sealed them with a key of this computer. Check `systemd-creds has-tpm2`",
                ),
                (None, None) => Some("/usr/bin/systemd-creds is missing. Install it"),
                (None, Some(_)) if for_account => Some(
                    "systemd could not seal them for this account. Check `systemd-creds --user encrypt`",
                ),
                (None, Some(_)) => Some(
                    "this systemd is older than 256, and this account may not use the chip itself. Update systemd, or have an administrator give this account access to /dev/tpmrm0",
                ),
            };
            // The counter is in the chip: a device set up with one does not go without it.
            if nv.is_some() && why.is_some() {
                return Err(unavailable());
            }
            super::super::chip_unused(dir, why)?;
            let Some(blob) = sealed else {
                return Ok(None);
            };
            let mut file = crate::private_fs::create(&path)?;
            if for_account {
                file.write_all(format!("{FOR_ACCOUNT}{}\n", self.account).as_bytes())?;
            }
            file.write_all(&blob)?;
            file.sync_all()?;
            crate::private_fs::sync_directory(dir)?;
            Ok(Some(phrase))
        }

        fn open(&self, mut command: Command, path: &Path) -> Result<Passphrase> {
            let mut text = String::new();
            crate::private_fs::open(path)?
                .take(16385)
                .read_to_string(&mut text)?;
            if text.len() > 16384 {
                return Err(unavailable());
            }
            let (blob, refused) = match text.strip_prefix(FOR_ACCOUNT) {
                Some(rest) => {
                    let (account, blob) = rest.split_once('\n').ok_or_else(unavailable)?;
                    let account: u32 = account.parse().map_err(|_| unavailable())?;
                    if self.account != account && self.account != 0 {
                        return Err(OTHER_ACCOUNT);
                    }
                    command.arg(format!("--uid={account}"));
                    (blob, NOT_OPENED)
                }
                None => {
                    // 256 and 257 never ask. What is later asks unless it is told not to.
                    if self.version().ok_or(NOT_OPENED)? >= 258 {
                        command.arg("--no-ask-password");
                    }
                    (text.as_str(), FOR_SYSTEM)
                }
            };
            let bytes =
                run(command.args(["decrypt", "-", "-"]), blob.as_bytes()).map_err(|_| refused)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| unavailable())?;
            if text.is_empty() {
                return Err(unavailable());
            }
            Ok(Passphrase::new(text.to_owned()))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        /// What stands in for `systemd-creds`: it is of `version`, writes down how it was called,
        /// and `does` what it is told with its input.
        struct StandIn {
            directory: tempfile::TempDir,
            keys: tempfile::TempDir,
        }
        impl StandIn {
            fn new(version: u32, does: &str) -> Self {
                let private = || {
                    let directory = tempfile::tempdir().unwrap();
                    let mode = std::fs::Permissions::from_mode(0o700);
                    std::fs::set_permissions(directory.path(), mode).unwrap();
                    directory
                };
                let this = Self {
                    directory: private(),
                    keys: private(),
                };
                this.becomes(version, does);
                this
            }
            fn becomes(&self, version: u32, does: &str) {
                let program = self.directory.path().join("creds");
                let script = format!(
                    "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo 'systemd {version} ({version}-1)'; exit; }}\necho \"$*\" >> '{}'\n{does}\n",
                    self.directory.path().join("calls").display()
                );
                std::fs::write(&program, script).unwrap();
                std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            fn unlock(&self, account: u32, existing: bool) -> Result<Option<Passphrase>> {
                Systemd {
                    program: &self.directory.path().join("creds"),
                    account,
                }
                .unlock(self.keys.path(), existing, None)
            }
            fn called(&self) -> String {
                let calls = self.directory.path().join("calls");
                let said = std::fs::read_to_string(&calls).unwrap_or_default();
                let _ = std::fs::remove_file(&calls);
                said
            }
            fn said(&self) -> Option<String> {
                crate::FileKeyStore::chip_unused(&self.keys.path().join("keys.rce")).unwrap()
            }
        }
        const NAME: &str = "--name=ratatoskr-device-file";

        /// §4.4: a device is sealed for the account that sets it up, and opens for that account and
        /// for root. Nothing that asks for a password is called.
        #[test]
        fn a_new_device_is_sealed_for_its_account() {
            let systemd = StandIn::new(263, "cat");
            let made = systemd.unlock(1000, false).unwrap().unwrap();
            assert_eq!(systemd.called(), format!("{NAME} --user encrypt - -\n"));
            assert_eq!(systemd.said(), None);
            for account in [1000, 0] {
                let opened = systemd.unlock(account, true).unwrap().unwrap();
                assert_eq!(opened.expose_secret(), made.expose_secret());
                assert_eq!(systemd.called(), format!("{NAME} --uid=1000 decrypt - -\n"));
            }
            let other = systemd.unlock(1001, true).err().unwrap().to_string();
            assert!(other.contains("another account"), "{other}");
            assert_eq!(systemd.called(), "");

            // It is sealed, so it never goes on without that.
            systemd.becomes(263, "exit 1");
            let refused = systemd.unlock(1000, true).err().unwrap().to_string();
            assert!(refused.contains("did not open"), "{refused}");
            assert!(!systemd.keys.path().join("machine.key").exists());
        }

        /// One from before accounts were written down is the system's. It opens where that takes no
        /// password.
        #[test]
        fn a_credential_of_the_system_opens_without_asking() {
            let systemd = StandIn::new(255, "cat");
            let made = systemd.unlock(1000, false).unwrap().unwrap();
            let sealed = format!("{NAME} --with-key=tpm2 encrypt - -\n");
            assert_eq!(systemd.called(), sealed);
            for (version, flag) in [(255, ""), (257, ""), (258, "--no-ask-password ")] {
                systemd.becomes(version, "cat");
                let opened = systemd.unlock(1000, true).unwrap().unwrap();
                assert_eq!(opened.expose_secret(), made.expose_secret());
                assert_eq!(systemd.called(), format!("{NAME} {flag}decrypt - -\n"));
            }
            systemd.becomes(263, "exit 1");
            let refused = systemd.unlock(1000, true).err().unwrap().to_string();
            assert!(refused.contains("polkit rule"), "{refused}");
        }

        /// §4.4: a new device that cannot use the chip starts all the same, and its person reads why.
        #[test]
        fn a_new_device_without_the_chip_says_why() {
            for (version, does, why, sealed) in [
                (255, "exit 1", "older than 256", false),
                (263, "exit 1", "could not seal", false),
                (263, "printf VbntHThZTUOoMZ0uuzMqxgAA", "no chip", true),
            ] {
                let systemd = StandIn::new(version, does);
                let phrase = systemd.unlock(1000, false).unwrap();
                assert_eq!(phrase.is_some(), sealed);
                let said = systemd.said().unwrap();
                assert!(said.contains(why), "{said}");
                assert!(said.contains("RTK_DEVICE_PASSPHRASE_FILE"), "{said}");
            }
            let keys = tempfile::tempdir().unwrap();
            let missing = Systemd {
                program: &keys.path().join("missing"),
                account: 1000,
            };
            assert!(missing.unlock(keys.path(), false, None).unwrap().is_none());
            let index = Nv("0x01500001".into());
            let counted = tempfile::tempdir().unwrap();
            let refused = missing.unlock(counted.path(), false, Some(&index));
            assert!(refused.is_err());
        }
    }
}
