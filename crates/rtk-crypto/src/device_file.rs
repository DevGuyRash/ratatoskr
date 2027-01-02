//! Endpoint key-file selection for daemons and gateways (§4.4, §4.6, §4.11).
use crate::{FileKeyStore, KeyStoreError as Error, MachineId, MachineKey, Unlock};
use std::path::Path;
type Result<T> = std::result::Result<T, Error>;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod platform;

fn device_passphrase() -> Result<Option<crate::Passphrase>> {
    use std::io::Read;
    let Some(path) = std::env::var_os("RTK_DEVICE_PASSPHRASE_FILE") else {
        return Ok(None);
    };
    let invalid =
        || Error::DeviceSource("expected one nonempty device passphrase in a private file");
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(4097));
    crate::private_fs::open(path)?
        .take(4097)
        .read_to_end(&mut bytes)?;
    let line = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let line = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    if bytes.len() > 4096 || line.trim().is_empty() || line.contains(['\n', '\r', '\0']) {
        return Err(invalid());
    }
    Ok(Some(crate::Passphrase::new(line.to_owned())))
}

/// Beside the key file: why a device that was set up on a machine with a security chip goes without.
const CHIP_UNUSED: &str = "chip-unused";

/// Say and write down `why` a new device goes without the chip, or that it does not.
#[cfg(target_os = "linux")]
fn chip_unused(key_dir: &Path, why: Option<&str>) -> Result<()> {
    use std::io::Write;
    let path = key_dir.join(CHIP_UNUSED);
    match std::fs::remove_file(&path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let Some(why) = why else {
        return Ok(());
    };
    let line = format!(
        "The security chip (TPM) does not protect this device's keys, which are in a file of this account: when the device was set up, {why}. Or set RTK_DEVICE_PASSPHRASE_FILE. Either counts for a device that you set up after it."
    );
    eprintln!("{line}");
    let mut file = crate::private_fs::create(&path)?;
    file.write_all(line.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn with_device_unlock<T>(
    key_dir: &Path,
    exists: bool,
    #[cfg(target_os = "linux")] counter: Option<&platform::tpm::Nv>,
    apply: impl FnOnce(Unlock<'_>) -> Result<T>,
) -> Result<T> {
    let passphrase = device_passphrase()?;
    let ring = std::env::var_os("RTK_DEVICE_KEYRING");
    #[cfg(target_os = "linux")]
    if (counter.is_some() || key_dir.join("device.cred").try_exists()?)
        && (passphrase.is_some() || ring.is_some())
    {
        return Err(Error::DeviceSource(
            "TPM device keys require the original TPM",
        ));
    }
    if let Some(name) = ring {
        if passphrase.is_some() {
            return Err(Error::DeviceSource("select one device unlock source"));
        }
        let name = name
            .to_str()
            .ok_or(Error::DeviceSource("device keyring item name"))?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        return apply(Unlock::Passphrase(&platform::keyring(name)?));
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = name;
            return Err(Error::ProviderUnavailable(
                "device keyring lookup requires Linux or macOS",
            ));
        }
    }
    if let Some(phrase) = &passphrase {
        if !exists {
            eprintln!("{}", crate::WEAK_PASSPHRASE_WARNING);
        }
        return apply(Unlock::Passphrase(phrase));
    }
    #[cfg(target_os = "linux")]
    if let Some(phrase) = platform::tpm::unlock(key_dir, exists, counter)? {
        return apply(Unlock::Passphrase(&phrase));
    }
    let path = key_dir.join("machine.key");
    if exists && !path.try_exists()? {
        return Err(Error::MissingUnlock);
    }
    #[cfg(windows)]
    let load = MachineKey::load_or_create_protected;
    #[cfg(not(windows))]
    let load = MachineKey::load_or_create;
    let key = load(&path)?;
    apply(Unlock::MachineKey(&key))
}

impl FileKeyStore {
    /// Why the device whose key file is `path` goes without the security chip of the machine it was
    /// set up on (§4.4). `None` where it uses the chip, or there was none.
    pub fn chip_unused(path: &Path) -> Result<Option<String>> {
        let dir = path.parent().ok_or(Error::Malformed)?;
        match std::fs::read_to_string(dir.join(CHIP_UNUSED)) {
            Ok(why) => Ok(Some(why)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Rebind a device file on deliberate restore, using the original provider.
    pub fn rebind_device(path: &Path, machine: &MachineId) -> Result<()> {
        let dir = path.parent().ok_or(Error::Malformed)?;
        with_device_unlock(
            dir,
            true,
            #[cfg(target_os = "linux")]
            platform::tpm::Nv::load(dir)?.as_ref(),
            |unlock| Self::rebind(path, unlock, machine),
        )
    }

    /// Open or create the device file in an already secured directory. Provider
    /// selection is made by the host process, never by a remote request.
    pub fn open_device(path: &Path) -> Result<Self> {
        let dir = path.parent().ok_or(Error::Malformed)?;
        let machine = MachineId::detect()?;
        let exists = path.try_exists()?;
        #[cfg(target_os = "linux")]
        let counter = platform::tpm::Nv::load(dir)?;
        let store = with_device_unlock(
            dir,
            exists,
            #[cfg(target_os = "linux")]
            counter.as_ref(),
            |unlock| {
                if exists {
                    Self::open(path, unlock, &machine)
                } else {
                    Self::create(path, unlock, Default::default(), &machine)
                }
            },
        )?;
        #[cfg(target_os = "linux")]
        if let Some(counter) = counter {
            return store.with_counter(counter);
        }
        Ok(store)
    }
}
