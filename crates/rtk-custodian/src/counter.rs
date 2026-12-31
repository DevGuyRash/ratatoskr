//! A hardware counter that the custodian's operator cannot turn back (PRD §7.11, §25 A3).
//!
//! The custodian's own state counter lies in a file, so whoever restores the whole machine from a
//! snapshot restores it too. With a counter in hardware the restored state is behind it, and the
//! custodian discards its slices as after any restore (§7.11 "Restoration cannot re-spend").
//!
//! A counter qualifies only if all of this holds, and each part is checked here:
//!
//! - the device's statement about its identity and its count, over a challenge made for this one
//!   reading, leads to a vendor root that the installation pinned ([`VendorPin`]);
//! - the vendor was reviewed as one whose devices nobody can roll back or give another's identity
//!   ([`VendorPin::irreversible`]);
//! - the identity is in the witnessed key-transparency log: the custodian's conformance statement
//!   names the binding ([`CounterRecord`]), its principal's entry has the statement's digest, and the
//!   witnesses root pinned cosigned a head with that entry
//!   ([`Custodian::provision_named_device`]).
//!
//! A device's vendor decides how it signs, so a [`CounterDriver`] brings that part. No driver for a
//! device is in this build.
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use rtk_crypto::{KeyStore, KeyStoreError, SigningKey, X25519Secret};
use rtk_secrets::CounterId;
use rtk_secrets::epoch::{CounterBinding, HardwareCounterEvidence};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

/// A device of one vendor, and how to check what that vendor's devices say.
pub trait CounterDriver: Send + Sync {
    /// The vendor, as [`VendorPin::vendor`] names it.
    fn vendor(&self) -> &str;
    /// The device's signed statement of its identity and count, over `challenge`.
    fn attest(&self, challenge: &[u8; 32]) -> Result<Vec<u8>>;
    /// What `attestation` says, once its signatures lead to `root` and cover `challenge`. This asks
    /// the device nothing.
    fn verify(&self, root: &[u8], challenge: &[u8; 32], attestation: &[u8]) -> Result<Reading>;
    /// Let the device count one further, durably.
    fn advance(&self) -> Result<()>;
}

/// What a device attested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    /// The identity its vendor gave this one device.
    pub identity: CounterId,
    pub value: u64,
}

/// A vendor whose devices count for an installation, as root pinned it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorPin {
    pub vendor: String,
    /// The vendor's root, in the form its driver reads.
    #[serde(with = "serde_bytes")]
    pub root: Vec<u8>,
    /// No snapshot, restore, reset or support action turns one of its devices back or issues an
    /// identity again. A review of the vendor says so, and never the device.
    pub irreversible: bool,
}

/// How a counter was bound to a custodian. It is kept beside the custodian's keys, and the published
/// conformance statement contains it, so that another binding is another entry in the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterRecord {
    pub vendor: String,
    /// SHA-256 of the pinned root.
    pub root: [u8; 32],
    pub identity: CounterId,
    /// The device's count when it was bound.
    pub value: u64,
    /// The custodian's own state counter then.
    pub state: u64,
    /// The counter this one replaced, with its last count if it still attested one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<(CounterId, Option<u64>)>,
    /// Whether a qualified counter covers the custodian's whole history. Otherwise what was spent
    /// before the binding is unverified (§25 A3).
    pub whole_history: bool,
}

/// A device in use.
pub struct HardwareCounter {
    driver: Arc<dyn CounterDriver>,
    pin: VendorPin,
    record: CounterRecord,
    seen: Mutex<Seen>,
}
struct Seen {
    value: u64,
    /// From when the log's witnesses vouch for the identity.
    binding: Option<CounterBinding>,
}

const RECORD: &str = "counter";

fn unwritten() -> Error {
    Error::failed("the hardware counter's binding could not be kept")
}

fn recorded(directory: &Path) -> Result<Option<CounterRecord>> {
    let mut bytes = Vec::new();
    match rtk_crypto::private_fs::open(directory.join(RECORD))
        .and_then(|mut file| file.read_to_end(&mut bytes))
    {
        Ok(_) => rtk_codec::from_slice(&bytes)
            .map(Some)
            .map_err(Error::unreadable),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::failed("the hardware counter's binding is unreadable")),
    }
}

fn read(driver: &dyn CounterDriver, pin: &VendorPin) -> Result<Reading> {
    if driver.vendor() != pin.vendor || !pin.irreversible {
        return Err(Error::policy(
            "no vendor whose counters qualify is pinned for this device",
        ));
    }
    let mut challenge = [0; 32];
    rtk_crypto::rand_core::RngCore::try_fill_bytes(&mut rtk_crypto::OsRng, &mut challenge)
        .map_err(|_| Error::failed("randomness for the counter's challenge"))?;
    let attestation = driver.attest(&challenge)?;
    driver.verify(&pin.root, &challenge, &attestation)
}

impl HardwareCounter {
    /// Use the device of `driver` for the custodian in `directory`, whose key store is `keys`. The
    /// first time binds it. The binding counts once the log has it.
    pub fn attach(
        driver: Arc<dyn CounterDriver>,
        pin: VendorPin,
        directory: &Path,
        keys: &dyn KeyStore,
    ) -> Result<Self> {
        let Some(record) = recorded(directory)? else {
            return Self::bind(driver, pin, directory, keys.state_counter(), None);
        };
        let now = read(driver.as_ref(), &pin)?;
        if record.vendor != pin.vendor
            || record.root != rtk_crypto::sha256(&pin.root)
            || record.identity != now.identity
            || now.value < record.value
        {
            return Err(Error::policy(
                "this is not the counter the custodian was bound to; bind it as a replacement",
            ));
        }
        Ok(Self::with(driver, pin, record, now.value))
    }

    /// Bind another device in the place of the one bound before. `retiring` is that one, if it
    /// still answers: its last count keeps the history verified.
    pub fn replace(
        driver: Arc<dyn CounterDriver>,
        pin: VendorPin,
        directory: &Path,
        keys: &dyn KeyStore,
        retiring: Option<&Self>,
    ) -> Result<Self> {
        let old = recorded(directory)?
            .ok_or_else(|| Error::new(Outcome::NotFound, "no counter was bound before"))?;
        let last = retiring
            .filter(|retiring| retiring.record == old)
            .and_then(|retiring| retiring.read().ok());
        let state = keys.state_counter().max(last.unwrap_or(0));
        Self::bind(driver, pin, directory, state, Some((old, last)))
    }

    fn bind(
        driver: Arc<dyn CounterDriver>,
        pin: VendorPin,
        directory: &Path,
        state: u64,
        replaced: Option<(CounterRecord, Option<u64>)>,
    ) -> Result<Self> {
        let now = read(driver.as_ref(), &pin)?;
        if replaced
            .as_ref()
            .is_some_and(|(old, _)| old.identity == now.identity)
        {
            return Err(Error::policy("this counter is the one bound already"));
        }
        let record = CounterRecord {
            vendor: pin.vendor.clone(),
            root: rtk_crypto::sha256(&pin.root),
            identity: now.identity,
            value: now.value,
            state,
            whole_history: match &replaced {
                Some((old, last)) => old.whole_history && last.is_some(),
                None => state == 0,
            },
            replaced: replaced.map(|(old, last)| (old.identity, last)),
        };
        let next = directory.join("counter.next");
        match std::fs::remove_file(&next) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(unwritten()),
            _ => {}
        }
        let write = || {
            let mut file = rtk_crypto::private_fs::create(&next)?;
            file.write_all(&rtk_codec::to_vec(&record).map_err(std::io::Error::other)?)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&next, directory.join(RECORD))?;
            rtk_crypto::private_fs::sync_directory(directory)
        };
        write().map_err(|_| unwritten())?;
        Ok(Self::with(driver, pin, record, now.value))
    }

    fn with(
        driver: Arc<dyn CounterDriver>,
        pin: VendorPin,
        record: CounterRecord,
        value: u64,
    ) -> Self {
        Self {
            driver,
            pin,
            record,
            seen: Mutex::new(Seen {
                value,
                binding: None,
            }),
        }
    }

    pub fn record(&self) -> &CounterRecord {
        &self.record
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The custodian's state counter as the device's count has it.
    fn state_at(&self, value: u64) -> u64 {
        self.record
            .state
            .saturating_add(value.saturating_sub(self.record.value))
    }

    /// Ask the device where it stands. It never goes back.
    fn read(&self) -> Result<u64> {
        let now = read(self.driver.as_ref(), &self.pin)?;
        let mut seen = self.seen();
        if now.identity != self.record.identity || now.value < seen.value {
            seen.binding = None;
            return Err(Error::policy("the hardware counter was replaced or reset"));
        }
        if let Some(binding) = &mut seen.binding {
            binding
                .observe(self.evidence_of(now.value))
                .map_err(Error::from)?;
        }
        seen.value = now.value;
        Ok(self.state_at(now.value))
    }

    fn advance(&self) -> Result<u64> {
        let before = self.state_at(self.seen().value);
        self.driver.advance()?;
        let now = self.read()?;
        if now <= before {
            return Err(Error::policy("the hardware counter did not count"));
        }
        Ok(now)
    }

    fn evidence_of(&self, value: u64) -> HardwareCounterEvidence {
        HardwareCounterEvidence {
            identity: self.record.identity,
            value,
            pinned_vendor_attestation: true,
            identity_witnessed: true,
            operator_cannot_reset_or_reissue: self.pin.irreversible,
        }
    }

    fn witnessed(&self) -> Result<()> {
        self.read()?;
        let mut seen = self.seen();
        if seen.binding.is_none() {
            seen.binding = Some(CounterBinding::bind(self.evidence_of(seen.value))?);
        }
        Ok(())
    }

    /// What it proves against the custodian's operator, once its identity is witnessed.
    pub(crate) fn evidence(&self) -> Option<HardwareCounterEvidence> {
        let seen = self.seen();
        seen.binding
            .as_ref()
            .map(|_| self.evidence_of(seen.value))
    }
}

/// The custodian's key store with the device's count in the place of its own. The rest of the
/// custodian asks one state counter and needs to know nothing of this.
pub(crate) struct Counted {
    pub keys: Arc<dyn KeyStore>,
    pub counter: Arc<HardwareCounter>,
}
impl KeyStore for Counted {
    fn signing_key(&self, name: &str) -> std::result::Result<Option<SigningKey>, KeyStoreError> {
        self.keys.signing_key(name)
    }
    fn agreement_key(
        &self,
        name: &str,
    ) -> std::result::Result<Option<X25519Secret>, KeyStoreError> {
        self.keys.agreement_key(name)
    }
    fn put_signing_key(
        &self,
        name: &str,
        key: &SigningKey,
    ) -> std::result::Result<(), KeyStoreError> {
        self.keys.put_signing_key(name, key)
    }
    fn put_agreement_key(
        &self,
        name: &str,
        key: &X25519Secret,
    ) -> std::result::Result<(), KeyStoreError> {
        self.keys.put_agreement_key(name, key)
    }
    fn remove(&self, name: &str) -> std::result::Result<bool, KeyStoreError> {
        self.keys.remove(name)
    }
    fn state_counter(&self) -> u64 {
        self.counter.state_at(self.counter.seen().value)
    }
    fn advance_state_counter(&self) -> std::result::Result<u64, KeyStoreError> {
        let now = self.counter.advance().map_err(|error| {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Custodian,
                outcome = %error.outcome,
                reason = error.reason,
                "the hardware counter did not count"
            );
            KeyStoreError::DeviceSource("the hardware counter did not confirm its next count")
        })?;
        // Kept in step for a device that will replace this one.
        self.keys.advance_state_counter()?;
        Ok(now)
    }
}

impl Custodian {
    /// Take the counter's identity as witnessed once `entry`, this custodian's own at a head that the
    /// pinned witnesses cosigned, has the digest of the statement that names the binding. Until then
    /// the counter detects restores and proves nothing to others.
    pub(crate) fn counter_in_log(&self, entry: &rtk_kt::KtEntry) -> Result<()> {
        let Some(counter) = self.inner.counter.as_ref() else {
            return Ok(());
        };
        let identity = self.identity();
        let digest = self.statement()?.statement.digest()?;
        let published = entry.attributes.iter().any(|attribute| {
            matches!(attribute, rtk_kt::KtAttribute::CustodianConformance {
                custodian_key, statement_key, digest: listed, ..
            } if *custodian_key == identity.custodian_key
                && *statement_key == identity.statement_key
                && *listed == digest)
        });
        if published && counter.evidence().is_none() {
            counter.witnessed()?;
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Custodian,
                vendor = counter.record.vendor.as_str(),
                whole_history = counter.record.whole_history,
                "the log's witnesses vouch for the identity of the hardware counter"
            );
        }
        Ok(())
    }
}
