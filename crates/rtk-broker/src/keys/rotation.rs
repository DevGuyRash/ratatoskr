//! Stopped, standalone broker and checkpoint signer replacement (§7.6, §23.4).
//! A one-record tree in a dedicated origin lets both C2SP keys endorse
//! exactly the same transition without giving them a second signing format.
use super::*;
use rtk_crypto::{Signature, StatementClass};
use rtk_kt::{CheckpointNote, MemoryStore, RecordLog, TransparencyPublicKey, VrfPublicKey};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};

const CLASS: StatementClass =
    StatementClass::new("ratatoskr.broker.key-change/1", KeyClass::Broker);
const ORIGIN: &str = "rtk.broker/key-change/1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyChange {
    pub previous: VerifyingKey,
    pub broker: VerifyingKey,
    pub previous_log: TransparencyPublicKey,
    pub log: TransparencyPublicKey,
    pub vrf: VrfPublicKey,
}

impl KeyChange {
    fn record(&self) -> BrokerResult<RecordLog<MemoryStore>> {
        let leaf = rtk_codec::to_vec(self)?;
        let id = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&leaf));
        let mut record = RecordLog::open(format!("{ORIGIN}/{id}"), MemoryStore::default())?;
        record.append(leaf)?;
        Ok(record)
    }
}

/// Public, portable evidence. Callers compare the returned predecessor
/// with their local pins before changing any of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerKeyRotation {
    change: KeyChange,
    outgoing: Signature,
    incoming: Signature,
    old_note: CheckpointNote,
    new_note: CheckpointNote,
}

impl ServerKeyRotation {
    fn issue(old: &BrokerKeys, new: &BrokerKeys) -> BrokerResult<Self> {
        let change = KeyChange {
            previous: old.verifying_key(),
            broker: new.verifying_key(),
            previous_log: old.transparency_key(),
            log: new.transparency_key(),
            vrf: old.transparency_vrf(),
        };
        let record = change.record()?;
        Ok(Self {
            outgoing: old.signing.sign(CLASS, &change)?,
            incoming: new.signing.sign(CLASS, &change)?,
            old_note: record.checkpoint(old.kt_log())?,
            new_note: record.checkpoint(new.kt_log())?,
            change,
        })
    }

    /// Check every link back from the installed pins. A predecessor identifies
    /// state to migrate, never a second signer for new records.
    pub fn predecessors<'a>(
        mut broker: VerifyingKey,
        mut log: Option<(&'a TransparencyPublicKey, VrfPublicKey)>,
        history: impl DoubleEndedIterator<Item = &'a Self>,
    ) -> BrokerResult<Vec<VerifyingKey>> {
        let current = broker;
        let mut previous = Vec::new();
        for step in history.rev() {
            let change = step.verify()?;
            if change.broker != broker
                || log.is_some_and(|(key, vrf)| *key != change.log || vrf != change.vrf)
                || change.previous == current
                || previous.contains(&change.previous)
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            previous.push(change.previous);
            broker = change.previous;
            log = Some((&change.previous_log, change.vrf));
        }
        Ok(previous)
    }

    pub fn verify(&self) -> BrokerResult<&KeyChange> {
        let c = &self.change;
        let head = c.record()?.head();
        if c.previous == c.broker
            || c.previous_log.name() != c.log.name()
            || c.previous_log == c.log
            || self.old_note.head() != &head
            || self.new_note.head() != &head
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        c.previous.verify(CLASS, c, &self.outgoing)?;
        c.broker.verify(CLASS, c, &self.incoming)?;
        self.old_note.verify_log_signature(&c.previous_log)?;
        self.new_note.verify_log_signature(&c.log)?;
        Ok(c)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Retirement {
    rotation: ServerKeyRotation,
    audit: Vec<rtk_proto::JournalHead>,
    retained: Option<[u8; 32]>,
    audit_file: Option<[u8; 32]>,
}

// The original seed can reconstruct both outgoing signers. Keep only
// the independent HKDF outputs. Their order is part of this file format.
const STABLE: &[&[u8]] = &[
    b"franking",
    b"file-state/1",
    b"member-journal-anchor",
    b"kt-vrf",
    b"kt-journal",
    OBJECT_JOURNAL,
    b"enrollment-relay/1",
    b"sealed-journal-mirror/1",
    b"webhook",
    b"kt-host",
    b"kt-host-declaration",
    b"personal-instance-lock",
];
const MAGIC: &[u8] = b"RTK-BROKER-2";
const LIMIT: usize = 16 * 1024 * 1024;

fn invalid() -> BrokerError {
    BrokerError::Config("invalid private broker key file".into())
}
fn io(error: std::io::Error) -> BrokerError {
    BrokerError::Config(format!("broker key storage: {error}"))
}

struct Material {
    seed: Zeroizing<[u8; 32]>,
    stable: Zeroizing<Vec<u8>>,
    history: Vec<Retirement>,
}

impl Material {
    fn read(dir: &Path) -> BrokerResult<Self> {
        let mut file = rtk_crypto::private_fs::open(dir.join(SEED_FILE)).map_err(io)?;
        let length = usize::try_from(file.metadata().map_err(io)?.len()).map_err(|_| invalid())?;
        if length > LIMIT {
            return Err(invalid());
        }
        let mut bytes = Zeroizing::new(vec![0u8; length]);
        file.read_exact(&mut bytes).map_err(io)?;
        if bytes.len() == 32 && !bytes.starts_with(MAGIC) {
            let mut seed = Zeroizing::new([0; 32]);
            seed.copy_from_slice(&bytes);
            let mut stable = Zeroizing::new(Vec::with_capacity(STABLE.len() * 32));
            for label in STABLE {
                stable.extend_from_slice(derive(&seed, label)?.as_slice());
            }
            return Ok(Self {
                seed,
                stable,
                history: Vec::new(),
            });
        }
        let end = MAGIC.len() + 32;
        let start = end + STABLE.len() * 32;
        if bytes.len() <= start + 32 || !bytes.starts_with(MAGIC) {
            return Err(invalid());
        }
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(&bytes[MAGIC.len()..end]);
        let (payload, tag) = bytes.split_at(bytes.len() - 32);
        let mac = derive(&seed, b"rotation-file/1")?;
        rtk_crypto::verify_hmac_sha256(mac.as_slice(), payload, tag).map_err(|_| invalid())?;
        let history: Vec<Retirement> = rtk_codec::from_slice(&payload[start..])?;
        if history.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            seed,
            stable: Zeroizing::new(bytes[end..start].to_vec()),
            history,
        })
    }

    fn keys(&self, name: &str) -> BrokerResult<BrokerKeys> {
        let mut keys = BrokerKeys::build(&self.seed, None, name, Some(&self.stable))?;
        ServerKeyRotation::predecessors(
            keys.verifying_key(),
            Some((&keys.transparency_key(), keys.transparency_vrf())),
            self.history.iter().map(|old| &old.rotation),
        )
        .map_err(|_| invalid())?;
        keys.history = self.history.clone();
        Ok(keys)
    }

    fn persist(&self, dir: &Path) -> BrokerResult<()> {
        let history = rtk_codec::to_vec(&self.history)?;
        let mut file = tempfile::Builder::new()
            .make_in(dir, |path| rtk_crypto::private_fs::create(path))
            .map_err(io)?;
        let length = MAGIC.len() + self.seed.len() + self.stable.len() + history.len();
        if length > LIMIT - 32 {
            return Err(invalid());
        }
        let mut payload = Zeroizing::new(Vec::with_capacity(length));
        payload.extend_from_slice(MAGIC);
        payload.extend_from_slice(self.seed.as_slice());
        payload.extend_from_slice(&self.stable);
        payload.extend_from_slice(&history);
        let mac = derive(&self.seed, b"rotation-file/1")?;
        file.write_all(&payload).map_err(io)?;
        file.write_all(&hmac_sha256(mac.as_slice(), &payload))
            .map_err(io)?;
        file.as_file().sync_all().map_err(io)?;
        file.persist(dir.join(SEED_FILE)).map_err(|e| io(e.error))?;
        rtk_crypto::private_fs::sync_directory(dir).map_err(io)
    }
}

pub(super) fn retained(bytes: &[u8], label: &[u8]) -> BrokerResult<Zeroizing<[u8; 32]>> {
    let index = STABLE
        .iter()
        .position(|l| *l == label)
        .ok_or_else(invalid)?
        * 32;
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(bytes.get(index..index + 32).ok_or_else(invalid)?);
    Ok(key)
}

fn digest(path: &Path) -> BrokerResult<Option<[u8; 32]>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(rtk_crypto::sha256(&bytes))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(e)),
    }
}

impl BrokerKeys {
    pub fn load(dir: &Path, log_name: &str) -> BrokerResult<Self> {
        Material::read(dir)?.keys(log_name)
    }

    pub(crate) fn original_id(&self) -> BrokerId {
        self.history.first().map_or_else(
            || self.broker_id(),
            |r| BrokerId::from_key(&r.rotation.change.previous),
        )
    }

    pub(crate) fn original_log(&self) -> TransparencyPublicKey {
        self.history.first().map_or_else(
            || self.transparency_key(),
            |r| r.rotation.change.previous_log.clone(),
        )
    }

    pub(crate) fn audit_history(&self, audit: &mut crate::audit::AuditStore) {
        audit.past = Arc::new(
            self.history
                .iter()
                .map(|r| crate::audit::Tenure {
                    key: r.rotation.change.previous,
                    heads: r.audit.clone(),
                    through: rtk_types::Seq(0),
                    authority: None,
                })
                .collect(),
        );
    }

    // A retired log can authenticate only the exact bytes already held at
    // the cut. All subsequent publications require the live signer.
    pub(crate) fn retained_log(&self, bytes: &[u8], audit: bool) -> TransparencyPublicKey {
        let hash = Some(rtk_crypto::sha256(bytes));
        self.history
            .iter()
            .find(|r| (if audit { r.audit_file } else { r.retained }) == hash)
            .map_or_else(
                || self.transparency_key(),
                |r| r.rotation.change.previous_log.clone(),
            )
    }

    pub fn latest_rotation(&self) -> BrokerResult<ServerKeyRotation> {
        self.history
            .last()
            .map(|r| r.rotation.clone())
            .ok_or_else(|| BrokerError::refused(Outcome::NotFound))
    }

    /// Caller holds the whole stopped server, including the operator.
    pub fn rotate(
        &self,
        dir: &Path,
        witnessing: Option<&crate::witnessing::JournalWitnessing>,
        now: rtk_types::Timestamp,
    ) -> BrokerResult<ServerKeyRotation> {
        let mut material = Material::read(dir)?;
        if self.cluster
            || dir.join("cluster.seed").try_exists().map_err(io)?
            || material.keys(self.kt_log.name())?.verifying_key() != self.verifying_key()
        {
            return Err(BrokerError::refused(Outcome::Fenced));
        }
        let mut audit =
            crate::audit::AuditStore::open(crate::witnessing::audit_database(witnessing, dir)?)?;
        self.audit_history(&mut audit);
        crate::witnessing::verify_audit(&audit, witnessing, self, now)?;
        let mut retained = None;
        let mut audit_file = None;
        if let Some(config) = witnessing {
            retained = digest(&config.retained_heads)?;
            audit_file = digest(&config.retained_heads.with_extension("audit.rce"))?;
        }
        rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, material.seed.as_mut());
        let new = Self::build(
            &material.seed,
            None,
            self.kt_log.name(),
            Some(&material.stable),
        )?;
        let rotation = ServerKeyRotation::issue(self, &new)?;
        material.history.push(Retirement {
            rotation: rotation.clone(),
            audit: audit.heads()?,
            retained,
            audit_file,
        });
        material.keys(self.kt_log.name())?;
        material.persist(dir)?;
        Ok(rotation)
    }
}
