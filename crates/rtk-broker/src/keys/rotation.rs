//! Replacing the signing and log keys of a stopped server or cluster (§7.6, §23.4).
//! A one-record tree in a dedicated origin lets both C2SP keys endorse
//! exactly the same transition without giving them a second signing format.
//!
//! What a retired key signed counts only as far as the change says so: the change commits to
//! everything the key had vouched for when it was retired (its cut, [`super::cut`]). A date in a
//! signature proves nothing, because whoever holds the key writes the date.
use super::cut::Cut;
use super::*;
use rtk_crypto::{Signature, StatementClass};
use rtk_kt::{CheckpointNote, MemoryStore, RecordLog, TransparencyPublicKey, VrfPublicKey};
use rtk_proto::{Signed, endpoint_feeds::FeedSnapshot};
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
    /// Everything the outgoing key had vouched for.
    pub cut: rtk_kt::LogHead,
}

impl KeyChange {
    /// What the server's log holds of the change ([`rtk_kt::LogUpdate::KeyChange`]).
    pub fn digest(&self) -> BrokerResult<[u8; 32]> {
        Ok(rtk_crypto::sha256(&rtk_codec::to_vec(self)?))
    }

    fn record(&self) -> BrokerResult<RecordLog<MemoryStore>> {
        let leaf = rtk_codec::to_vec(self)?;
        let id = data_encoding::HEXLOWER.encode(&self.digest()?);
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
    fn issue(old: &BrokerKeys, new: &BrokerKeys, cut: &Cut) -> BrokerResult<Self> {
        let change = KeyChange {
            previous: old.verifying_key(),
            broker: new.verifying_key(),
            previous_log: old.transparency_key(),
            log: new.transparency_key(),
            vrf: old.transparency_vrf(),
            cut: cut.head()?,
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
            || c.cut.origin != super::cut::origin(&c.previous)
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

    /// The change, without a check. Only for one that was verified when it was taken in.
    pub fn verified(&self) -> &KeyChange {
        &self.change
    }
}

/// The changes of one server, oldest first, as it hands them to whoever still pins an older key.
/// They prove themselves, so it doesn't matter who brings them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyLine(Vec<ServerKeyRotation>);

/// More than anybody makes in the life of a server, and still a small message.
const STEPS: usize = 64;
const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 1024 * 1024,
    max_depth: 16,
    max_seq_len: 4096,
};

impl KeyLine {
    pub fn new(steps: Vec<ServerKeyRotation>) -> Self {
        Self(steps)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The key that the oldest change retired.
    pub fn first(&self) -> Option<VerifyingKey> {
        self.0.first().map(|step| step.change.previous)
    }

    /// The key that the newest change brought in.
    pub fn last(&self) -> Option<VerifyingKey> {
        self.0.last().map(|step| step.change.broker)
    }

    /// Whether `id` names this server, by any key of the line. The caller has checked the line
    /// ([`Self::since`]).
    pub fn names(&self, id: &BrokerId) -> bool {
        self.first()
            .into_iter()
            .chain(self.0.iter().map(|step| step.change.broker))
            .any(|key| BrokerId::from_key(&key) == *id)
    }

    /// The changes up to `key` and the ones after it.
    pub(crate) fn parted(&self, key: &VerifyingKey) -> BrokerResult<(Self, Self)> {
        if self.0.is_empty() {
            return Ok(Default::default());
        }
        let since = self.since(key)?;
        let before = self.0[..self.0.len() - since.len()].to_vec();
        Ok((Self(before), Self(since.to_vec())))
    }

    /// How many changes led to `log`, a key of this server's log. None for another log's key.
    fn led_to_log(&self, log: &TransparencyPublicKey) -> Option<usize> {
        self.0
            .iter()
            .map(|step| &step.change.previous_log)
            .chain(self.0.last().map(|step| &step.change.log))
            .position(|key| key == log)
    }

    /// Whether `log` is a key of this server's log, by the same condition.
    pub(crate) fn names_log(&self, log: &TransparencyPublicKey) -> bool {
        self.led_to_log(log).is_some()
    }

    pub fn decode(bytes: &[u8]) -> BrokerResult<Self> {
        Ok(rtk_codec::from_slice_with_limits(bytes, LIMITS)?)
    }

    /// The steps that lead away from `pinned`, each signed by the key before it and by its own.
    /// Empty where `pinned` is the newest. A line that doesn't name `pinned` proves nothing to
    /// whoever pins it.
    pub fn since(&self, pinned: &VerifyingKey) -> BrokerResult<&[ServerKeyRotation]> {
        if self.0.len() > STEPS {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let mut from = None;
        let mut last: Option<&KeyChange> = None;
        for (index, step) in self.0.iter().enumerate() {
            let change = step.verify()?;
            if last.is_some_and(|last| {
                last.broker != change.previous
                    || last.log != change.previous_log
                    || last.vrf != change.vrf
            }) {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            if change.previous == *pinned {
                from = Some(index);
            }
            last = Some(change);
        }
        match (from, last) {
            (Some(index), _) => Ok(&self.0[index..]),
            (None, Some(last)) if last.broker == *pinned => Ok(&[]),
            _ => Err(BrokerError::refused(Outcome::SignatureInvalid)),
        }
    }
}

/// What a server tells whoever connects with an older key: its changes, its log's present head with
/// the witnesses' signatures, and where each change stands in that log. A witness signs a log's
/// origin, size and root, and not the key it was shown under. So whoever holds an old key could put
/// a signature of their own beside a genuine head: only the change's place in the log shows that
/// the witnesses saw it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyNews {
    pub line: KeyLine,
    pub head: CheckpointNote,
    /// One for each change of the line, in its order. Empty until the server entered them all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logged: Vec<rtk_kt::LoggedKeyChange>,
}

/// The log in which a server enters the changes of its keys, by its name and the key that signs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerLog {
    pub origin: String,
    pub key: TransparencyPublicKey,
}

/// A server's log as somebody pins it who follows the server.
#[derive(Clone, Copy, Debug)]
pub struct PinnedLog<'a> {
    pub origin: &'a str,
    /// The newest key of the log that the reader knows. None where it knows no log of the server.
    pub key: Option<&'a TransparencyPublicKey>,
    pub witnesses: &'a rtk_kt::WitnessPolicy,
}

impl KeyNews {
    /// Empty where the keys never changed.
    pub(crate) fn of<P, J>(shared: &crate::context::Shared<P, J>) -> BrokerResult<Vec<u8>> {
        let line = shared.keys.line();
        if line.is_empty() {
            return Ok(Vec::new());
        }
        let changes = line
            .0
            .iter()
            .map(|step| step.change.digest())
            .collect::<BrokerResult<Vec<_>>>()?;
        let (head, logged) = shared.kt.key_changes(&changes, shared.keys.kt_log())?;
        Ok(rtk_codec::to_vec(&Self { line, head, logged })?)
    }

    /// The same from a stopped server that has lost its stores and asks a partner for its journals.
    /// It cannot show its log, only that it holds the log's key. That is enough for a partner that
    /// heard of the change before, or that pins no independent witnesses.
    pub(crate) fn offline(keys: &BrokerKeys) -> BrokerResult<Vec<u8>> {
        let line = keys.line();
        if line.is_empty() {
            return Ok(Vec::new());
        }
        let head = CheckpointNote::sign(rtk_kt::LogHead::empty(&keys.log_origin)?, keys.kt_log())?;
        let logged = Vec::new();
        Ok(rtk_codec::to_vec(&Self { line, head, logged })?)
    }

    pub fn decode(bytes: &[u8]) -> BrokerResult<Self> {
        Ok(rtk_codec::from_slice_with_limits(bytes, LIMITS)?)
    }

    /// The steps from `pinned` to the key that is in use now. This is the one rule by which
    /// endpoints, partner servers and custodians follow a server (§7.6, §18.1).
    ///
    /// Each step is signed by the key before it and by its own, and the line goes on from the log
    /// key that the reader knows. Where the pinned witnesses are independent of the server, enough
    /// of them have to have signed the log's present head, and every step has to be in the log
    /// under that head. Whoever else holds a replaced key can add nothing to that log.
    pub fn follow(
        &self,
        pinned: &VerifyingKey,
        log: &PinnedLog<'_>,
        now: rtk_types::Timestamp,
        max_staleness: rtk_types::DurationMs,
    ) -> BrokerResult<&[ServerKeyRotation]> {
        let steps = self.line.since(pinned)?;
        if !steps.is_empty() {
            self.prove(self.line.0.len() - steps.len(), log, now, max_staleness)?;
        }
        Ok(steps)
    }

    /// [`Self::follow`], for whoever pins the server's log and not the server itself.
    pub fn follow_log(
        &self,
        log: &PinnedLog<'_>,
        now: rtk_types::Timestamp,
        max_staleness: rtk_types::DurationMs,
    ) -> BrokerResult<&[ServerKeyRotation]> {
        let first = self.line.first().ok_or_else(unproven)?;
        self.line.since(&first)?;
        let from = log
            .key
            .and_then(|key| self.line.led_to_log(key))
            .ok_or_else(unproven)?;
        let steps = &self.line.0[from..];
        if !steps.is_empty() {
            self.prove(from, log, now, max_staleness)?;
        }
        Ok(steps)
    }

    /// Check the steps after the first `from`, whose signatures the caller checked.
    fn prove(
        &self,
        from: usize,
        log: &PinnedLog<'_>,
        now: rtk_types::Timestamp,
        max_staleness: rtk_types::DurationMs,
    ) -> BrokerResult<()> {
        let signer = &self.line.0.last().ok_or_else(unproven)?.change.log;
        self.head.verify_log_signature(signer)?;
        let watched = !log.witnesses.is_member_operated();
        let Some(key) = log.key else {
            return if watched { Err(unproven()) } else { Ok(()) };
        };
        let known = self.line.led_to_log(key).ok_or_else(unproven)?;
        if self.head.head().origin != log.origin {
            return Err(unproven());
        }
        if !watched {
            return Ok(());
        }
        rtk_kt::evaluate_freshness(
            &self.head,
            None,
            &[],
            log.witnesses,
            now,
            max_staleness,
            log.origin,
            signer,
        )?
        .require_fresh(now)?;
        if self.logged.len() != self.line.0.len() {
            return Err(unproven());
        }
        for (step, place) in self.line.0.iter().zip(&self.logged).skip(from.min(known)) {
            place.verify(self.head.head(), &step.change.digest()?)?;
        }
        Ok(())
    }
}

fn unproven() -> BrokerError {
    BrokerError::refused(Outcome::SignatureInvalid)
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
    fn read(path: &Path) -> BrokerResult<Self> {
        let mut file = rtk_crypto::private_fs::open(path).map_err(io)?;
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

    /// The keys of a server whose own material this is. The nodes of a cluster share `cluster`.
    fn keys(&self, cluster: Option<&Self>, name: &str) -> BrokerResult<BrokerKeys> {
        let mut keys = BrokerKeys::build(
            &self.seed,
            cluster.map(|shared| (&*shared.seed, Some(shared.stable.as_slice()))),
            name,
            Some(&self.stable),
        )?;
        ServerKeyRotation::predecessors(
            keys.verifying_key(),
            Some((&keys.transparency_key(), keys.transparency_vrf())),
            self.history.iter().map(|old| &old.rotation),
        )
        .map_err(|_| invalid())?;
        keys.history = self.history.clone();
        Ok(keys)
    }

    fn persist(&self, dir: &Path, name: &str) -> BrokerResult<()> {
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
        file.persist(dir.join(name)).map_err(|e| io(e.error))?;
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

/// The material the nodes of a cluster share, where `dir` belongs to one.
fn shared(path: &Path) -> BrokerResult<Option<Material>> {
    match path.try_exists().map_err(io)? {
        true => Material::read(path)
            .map(Some)
            .map_err(|_| BrokerError::Config("expected a private cluster.seed".into())),
        false => Ok(None),
    }
}

impl BrokerKeys {
    pub fn load(dir: &Path, log_name: &str) -> BrokerResult<Self> {
        let cluster = shared(&dir.join(CLUSTER_FILE))?;
        Material::read(&dir.join(SEED_FILE))?.keys(cluster.as_ref(), log_name)
    }

    /// Every change of this server's keys, oldest first.
    pub fn line(&self) -> KeyLine {
        KeyLine(self.history.iter().map(|r| r.rotation.clone()).collect())
    }

    /// The keys this server signed with before, oldest first.
    pub fn retired(&self) -> impl Iterator<Item = &KeyChange> {
        self.history.iter().map(|r| r.rotation.verified())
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

    /// Whether `key` is this server's: the present one or one it replaced. For names that this
    /// server had recorded itself. Never for who signs something now.
    pub(crate) fn is_own(&self, key: &VerifyingKey) -> bool {
        *key == self.verifying_key() || self.retired().any(|change| change.previous == *key)
    }

    /// Every key of this server, the present one first.
    pub(crate) fn own_line(&self) -> Vec<VerifyingKey> {
        std::iter::once(self.verifying_key())
            .chain(self.retired().map(|change| change.previous))
            .collect()
    }

    /// [`Self::is_own`], by the name that a lease or an appointment has.
    pub(crate) fn is_own_id(&self, id: &BrokerId) -> bool {
        *id == self.broker_id() || self.line().names(id)
    }

    /// The key that this server signed one of its own kept records with. The caller has the record
    /// from its own journal, or bound to a head of it: the signature alone proves nothing about
    /// when it was made.
    pub(crate) fn own_signer<T: rtk_proto::Statement>(
        &self,
        signed: &rtk_proto::Signed<T>,
    ) -> BrokerResult<VerifyingKey> {
        std::iter::once(self.verifying_key())
            .chain(self.retired().map(|change| change.previous))
            .find(|key| signed.verify(key).is_ok())
            .ok_or_else(|| BrokerError::refused(Outcome::SignatureInvalid))
    }

    /// Where `log` stands among the keys of this server's log, the first one at 0.
    fn log_at(&self, log: &TransparencyPublicKey) -> Option<usize> {
        self.retired()
            .map(|change| change.previous_log.clone())
            .chain(std::iter::once(self.transparency_key()))
            .position(|own| own == *log)
    }

    /// Check that `heads` of this server's own journals go on from `old`, also where the server
    /// replaced its log key in between. Both keep their witnesses' signatures.
    pub(crate) fn check_own_heads(
        &self,
        heads: &crate::WitnessedHeads,
        old: &crate::WitnessedHeads,
        now: rtk_types::Timestamp,
    ) -> BrokerResult<()> {
        let (Some(before), Some(after)) = (self.log_at(&old.log_key), self.log_at(&heads.log_key))
        else {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        };
        if after < before || old.origin != heads.origin || old.policy != heads.policy {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        heads.check_positions(Some(old), now)
    }

    /// Whether `log` is or was the key of this server's log.
    pub(crate) fn is_own_log(&self, log: &TransparencyPublicKey) -> bool {
        self.log_at(log).is_some()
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

    /// Caller holds the whole stopped server, including the operator, or this node of a stopped
    /// cluster. The first node of a cluster makes the new shared keys. Each other one is given
    /// the first one's new `cluster.seed` in `cluster`.
    pub fn rotate(
        &self,
        dir: &Path,
        cluster: Option<&Path>,
        witnessing: Option<&crate::witnessing::JournalWitnessing>,
        cut: &Cut,
        now: rtk_types::Timestamp,
    ) -> BrokerResult<ServerKeyRotation> {
        let mut audit = crate::audit::AuditStore::open(crate::witnessing::audit_database(
            witnessing, dir, None,
        )?)?;
        self.audit_history(&mut audit);
        self.rotate_beside(
            dir,
            cluster,
            witnessing,
            audit,
            cut,
            Words::default(),
            now,
            |_| Ok(()),
        )
    }

    /// Take the change over that the first node of an appointed cluster made (§18.4). `given` is its
    /// new `broker.seed`. What this node signed itself, its audit log, ends here with its own heads.
    pub(crate) fn adopt(
        &self,
        dir: &Path,
        given: &Path,
        witnessing: Option<&crate::witnessing::JournalWitnessing>,
        audit: &crate::audit::AuditStore,
        now: rtk_types::Timestamp,
    ) -> BrokerResult<ServerKeyRotation> {
        let own = Material::read(&dir.join(SEED_FILE))?;
        let mut next = Material::read(given)?;
        next.keys(None, self.kt_log.name())?;
        let rotation = next
            .history
            .last()
            .filter(|step| {
                step.rotation.change.previous == self.verifying_key()
                    && next.history.len() == own.history.len() + 1
            })
            .map(|step| step.rotation.clone())
            .ok_or_else(|| {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Broker,
                    "the given broker.seed is not the next one after this node's, give each change of the first node in turn",
                    changes = next.history.len(),
                    known_here = own.history.len()
                );
                BrokerError::refused(Outcome::PolicyDenied)
            })?;
        crate::witnessing::verify_audit(audit, witnessing, self, now)?;
        let (retained, audit_file) = match witnessing {
            Some(config) => (
                digest(&config.retained_heads)?,
                digest(&config.retained_heads.with_extension("audit.rce"))?,
            ),
            None => (None, None),
        };
        // What the old key vouched for, and its words for the new one, lie beside the new key.
        let first = given.parent().ok_or_else(invalid)?;
        crate::cluster_node::share(first, dir, Some(LINE_FILE))?;
        Cut::read(dir, rotation.verify()?).inspect_err(|_| {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Broker,
                "the list of what the old key vouched for is not beside the given broker.seed, name the one in the first node's own directory or copy the .rce files with it"
            );
        })?;
        next.history = own.history;
        next.history.push(Retirement {
            rotation: rotation.clone(),
            audit: audit.heads()?,
            retained,
            audit_file,
        });
        next.persist(dir, SEED_FILE)?;
        publish_line(dir, &next.history)?;
        Ok(rotation)
    }

    /// [`Self::rotate`], where the audit log is another directory's, as for an appointed server.
    /// `words` is what one key says about spaces, so that it outlasts the server.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rotate_beside(
        &self,
        dir: &Path,
        cluster: Option<&Path>,
        witnessing: Option<&crate::witnessing::JournalWitnessing>,
        audit: crate::audit::AuditStore,
        cut: &Cut,
        words: Words,
        now: rtk_types::Timestamp,
        check: impl FnOnce(&ServerKeyRotation) -> BrokerResult<()>,
    ) -> BrokerResult<ServerKeyRotation> {
        let mut material = Material::read(&dir.join(SEED_FILE))?;
        let held = shared(&dir.join(CLUSTER_FILE))?;
        // The nodes of an appointed cluster share no second seed ([`Self::adopt`]).
        if held.is_some() != self.cluster
            || (cluster.is_some() && !self.cluster)
            || self.history.len() >= STEPS
            || material
                .keys(held.as_ref(), self.kt_log.name())?
                .verifying_key()
                != self.verifying_key()
        {
            return Err(BrokerError::refused(Outcome::Fenced));
        }
        crate::witnessing::verify_audit(&audit, witnessing, self, now)?;
        let mut retained = None;
        let mut audit_file = None;
        if let Some(config) = witnessing {
            retained = digest(&config.retained_heads)?;
            audit_file = digest(&config.retained_heads.with_extension("audit.rce"))?;
        }
        rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, material.seed.as_mut());
        let next = match (held, cluster) {
            (None, _) => None,
            (Some(_), Some(path)) => Some(
                shared(path)?
                    // The other node's step has to leave from the keys that this one still holds.
                    .filter(|given| {
                        given.history.last().is_some_and(|r| {
                            r.rotation.change.previous_log == self.transparency_key()
                                && r.rotation.change.vrf == self.transparency_vrf()
                        })
                    })
                    .ok_or_else(|| BrokerError::refused(Outcome::PolicyDenied))?,
            ),
            (Some(mut own), None) => {
                rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, own.seed.as_mut());
                Some(own)
            }
        };
        let new = Self::build(
            &material.seed,
            next.as_ref()
                .map(|shared| (&*shared.seed, Some(shared.stable.as_slice()))),
            self.kt_log.name(),
            Some(&material.stable),
        )?;
        let rotation = ServerKeyRotation::issue(self, &new, cut)?;
        // The log key a cluster was given has to be the one its first step names.
        rotation.verify()?;
        check(&rotation)?;
        let step = Retirement {
            rotation: rotation.clone(),
            audit: audit.heads()?,
            retained,
            audit_file,
        };
        material.history.push(step.clone());
        // Before the keys: a cut without its change is a file nobody asks for.
        cut.write(dir)?;
        // Afterwards nobody can sign with the old key any more.
        crate::projection::vouch(dir, self, new.verifying_key(), &words.appointed)?;
        keep_pages(dir, &new, words.pages)?;
        if let Some(mut next) = next {
            if cluster.is_none() {
                next.history.push(step);
            }
            // The shared keys wait beside the node's own until these are written.
            next.persist(dir, CLUSTER_NEXT)?;
            material.keys(Some(&next), self.kt_log.name())?;
            material.persist(dir, SEED_FILE)?;
            finish_cluster(dir)?;
        } else {
            material.keys(None, self.kt_log.name())?;
            material.persist(dir, SEED_FILE)?;
        }
        publish_line(dir, &material.history)?;
        Ok(rotation)
    }
}

/// What a server says about its spaces when it changes its keys.
#[derive(Default)]
pub(crate) struct Words {
    /// The spaces it holds by an appointment. The old key names the new one to readers of copies.
    pub appointed: Vec<(rtk_types::SpaceId, rtk_types::Generation)>,
    /// Who is in each space that may move, and what its members may do. The new key signs them.
    pub pages: Vec<FeedSnapshot>,
}

/// A custodian follows a space to another server by a page that the lost one signed with its last
/// key. One that is lost right after a change has signed none for anybody, so the change does.
const PAGES_FILE: &str = "custody-pages.rce";

fn keep_pages(dir: &Path, new: &BrokerKeys, pages: Vec<FeedSnapshot>) -> BrokerResult<()> {
    let signed = pages
        .into_iter()
        .map(|page| Ok(Signed::sign(page, new.signing())?))
        .collect::<BrokerResult<Vec<_>>>()?;
    crate::witnessing::persist(&dir.join(PAGES_FILE), &rtk_codec::to_vec(&signed)?)
}

fn kept_pages(dir: &Path) -> BrokerResult<Vec<Signed<FeedSnapshot>>> {
    match std::fs::read(dir.join(PAGES_FILE)) {
        Ok(bytes) => crate::wire::decode(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(BrokerError::Failed("cannot read the pages of a key change")),
    }
}

/// What a server that changed its keys leaves for whoever takes its stores over (§18.4). Its
/// private key file says the same, and may be lost with the server. Nothing in it is secret.
const LINE_FILE: &str = "key-line.rce";

#[derive(Clone, Serialize, Deserialize)]
struct PublicStep {
    rotation: ServerKeyRotation,
    /// Where the audit log stood when the old key signed for the last time.
    audit: Vec<rtk_proto::JournalHead>,
}

/// The key changes of the servers that wrote these stores, as their own directory shows them.
/// The operator who hands the stores over vouches for the directory, as for the stores.
#[derive(Clone, Default)]
pub(crate) struct Former {
    lines: Vec<Vec<PublicStep>>,
    dirs: Vec<PathBuf>,
    /// What replaced keys of these servers said for the ones after them ([`crate::projection`]).
    pub(crate) handovers: Vec<rtk_proto::Signed<rtk_proto::SequencerHandover>>,
    pages: Vec<Signed<FeedSnapshot>>,
}

impl Former {
    pub(crate) fn read(dirs: &[PathBuf]) -> BrokerResult<Self> {
        let mut lines: Vec<Vec<PublicStep>> = Vec::new();
        let mut handovers = Vec::new();
        let mut pages = Vec::new();
        for dir in dirs {
            handovers.extend(crate::projection::vouched(dir)?);
            pages.extend(kept_pages(dir)?);
            let steps = if has_seed(dir) {
                public(&Material::read(&dir.join(SEED_FILE))?.history)
            } else {
                read_line(dir)?.unwrap_or_default()
            };
            let Some(first) = steps.first() else { continue };
            let first = first.rotation.change.previous;
            KeyLine(steps.iter().map(|step| step.rotation.clone()).collect()).since(&first)?;
            // The same server's directory can be named twice.
            if !lines
                .iter()
                .any(|line| line[0].rotation.change.previous == first)
            {
                lines.push(steps);
            }
        }
        Ok(Self {
            lines,
            dirs: dirs.to_vec(),
            handovers,
            pages,
        })
    }

    fn of(&self, id: &BrokerId) -> &[PublicStep] {
        self.lines
            .iter()
            .find(|line| {
                line.iter().any(|step| {
                    let change = &step.rotation.change;
                    [change.previous, change.broker]
                        .iter()
                        .any(|key| BrokerId::from_key(key) == *id)
                })
            })
            .map_or(&[], Vec::as_slice)
    }

    /// The changes of the server that signed with `key`, oldest first.
    pub(crate) fn line(&self, key: &VerifyingKey) -> KeyLine {
        self.line_of(BrokerId::from_key(key))
    }

    pub(crate) fn line_of(&self, id: BrokerId) -> KeyLine {
        let steps = self.of(&id);
        KeyLine(steps.iter().map(|step| step.rotation.clone()).collect())
    }

    /// Every key of the log that `log` belongs to.
    pub(crate) fn logs_of(
        &self,
        log: &TransparencyPublicKey,
    ) -> impl Iterator<Item = TransparencyPublicKey> + '_ {
        let log = log.clone();
        self.lines
            .iter()
            .filter(move |line| {
                line.iter().any(|step| {
                    let change = &step.rotation.change;
                    change.previous_log == log || change.log == log
                })
            })
            .flatten()
            .flat_map(|step| {
                let change = &step.rotation.change;
                [change.previous_log.clone(), change.log.clone()]
            })
    }

    /// The page that the server `id` signed about `space` with its present key when it took it.
    pub(crate) fn page_of(&self, id: BrokerId, space: rtk_types::SpaceId) -> BrokerResult<Vec<u8>> {
        let Some(key) = self.line_of(id).last() else {
            return Ok(Vec::new());
        };
        self.pages
            .iter()
            .find(|page| page.verify(&key).is_ok_and(|page| page.spaces == [space]))
            .map_or_else(|| Ok(Vec::new()), |page| Ok(rtk_codec::to_vec(page)?))
    }

    /// The last key of the server that once signed with `key`.
    pub(crate) fn newest(&self, key: VerifyingKey) -> VerifyingKey {
        self.line(&key).last().unwrap_or(key)
    }

    pub(crate) fn newest_id(&self, id: BrokerId) -> BrokerId {
        self.of(&id)
            .last()
            .map_or(id, |step| BrokerId::from_key(&step.rotation.change.broker))
    }

    /// Every name of the server that `id` names, the newest first.
    pub(crate) fn names(&self, id: BrokerId) -> Vec<BrokerId> {
        let steps = self.of(&id);
        let Some(last) = steps.last() else {
            return vec![id];
        };
        std::iter::once(last.rotation.change.broker)
            .chain(steps.iter().rev().map(|s| s.rotation.change.previous))
            .map(|key| BrokerId::from_key(&key))
            .collect()
    }

    /// The key of the same server as `key` that `signed` counts under. Only for what stands in the
    /// stores themselves: the signature alone says nothing about when it was made.
    pub(crate) fn signer<T: rtk_proto::Statement>(
        &self,
        key: VerifyingKey,
        signed: &rtk_proto::Signed<T>,
    ) -> VerifyingKey {
        self.of(&BrokerId::from_key(&key))
            .iter()
            .map(|step| step.rotation.change.previous)
            .find(|former| signed.verify(former).is_ok())
            .unwrap_or(key)
    }

    /// Who signed the audit log until which entry, before `key`'s server signed with `key`.
    pub(crate) fn tenures(&self, key: &VerifyingKey) -> Vec<crate::audit::Tenure> {
        self.of(&BrokerId::from_key(key))
            .iter()
            .take_while(|step| step.rotation.change.previous != *key)
            .map(|step| crate::audit::Tenure {
                key: step.rotation.change.previous,
                heads: step.audit.clone(),
                through: rtk_types::Seq(0),
                authority: None,
            })
            .collect()
    }

    /// Every change of these servers whose list of what the old key vouched for is still there.
    pub(super) fn cuts(&self) -> impl Iterator<Item = (KeyChange, Cut)> + '_ {
        self.lines.iter().flatten().filter_map(|step| {
            let change = step.rotation.verified();
            self.dirs
                .iter()
                .find_map(|dir| Cut::read(dir, change).ok())
                .map(|cut| (change.clone(), cut))
        })
    }

    /// The change that retired `key` at one of these servers.
    pub(crate) fn change_from(&self, key: &VerifyingKey) -> Option<KeyChange> {
        let mut steps = self.lines.iter().flatten();
        steps
            .find(|step| step.rotation.verified().previous == *key)
            .map(|step| step.rotation.verified().clone())
    }

    /// The paths of what replaced keys had vouched for at `positions` of `space`.
    pub(crate) fn proofs(
        &self,
        space: rtk_types::SpaceId,
        positions: &[rtk_types::Seq],
    ) -> BrokerResult<Vec<super::cut::CutProof>> {
        Cut::prove(self.cuts(), space, positions)
    }

    /// What the replaced keys of `key`'s server had vouched for in `space`.
    pub(crate) fn replaced(
        &self,
        key: &VerifyingKey,
        space: rtk_types::SpaceId,
    ) -> BrokerResult<super::cut::Replaced> {
        let mut replaced = super::cut::Replaced::default();
        for step in self.of(&BrokerId::from_key(key)) {
            let change = step.rotation.verified();
            let cut = self
                .dirs
                .iter()
                .find_map(|dir| Cut::read(dir, change).ok())
                .ok_or_else(|| BrokerError::refused(Outcome::DependencyMissing))?;
            for vouched in cut.vouched() {
                if let super::cut::Vouched::Item(item) = vouched
                    && item.space == space
                {
                    replaced
                        .vouched
                        .insert((change.previous.to_bytes(), item.seq), *item);
                }
            }
            replaced.changes.push(change.clone());
        }
        Ok(replaced)
    }
}

fn public(history: &[Retirement]) -> Vec<PublicStep> {
    history
        .iter()
        .map(|step| PublicStep {
            rotation: step.rotation.clone(),
            audit: step.audit.clone(),
        })
        .collect()
}

fn read_line(dir: &Path) -> BrokerResult<Option<Vec<PublicStep>>> {
    let path = dir.join(LINE_FILE);
    match std::fs::metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
        Ok(found) if found.len() > LIMIT as u64 => return Err(invalid()),
        Ok(_) => {}
    }
    let limits = rtk_codec::Limits {
        max_size: LIMIT,
        ..LIMITS
    };
    let bytes = std::fs::read(path).map_err(io)?;
    Ok(Some(rtk_codec::from_slice_with_limits(&bytes, limits)?))
}

/// Keep the public line beside the private keys. Every start does it again, so a change that was
/// interrupted after the keys, or made by an earlier build, gets its file too.
fn publish_line(dir: &Path, history: &[Retirement]) -> BrokerResult<()> {
    let steps = public(history);
    let held = read_line(dir)?.unwrap_or_default();
    if held.len() > steps.len()
        || held
            .iter()
            .zip(&steps)
            .any(|(a, b)| a.rotation != b.rotation)
    {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Broker,
            "the private keys are older than the last change of this server's keys, put the present broker.seed back",
            changes = held.len(),
            known_here = steps.len()
        );
        return Err(BrokerError::refused(Outcome::Fenced));
    }
    if held.len() < steps.len() {
        crate::witnessing::persist(&dir.join(LINE_FILE), &rtk_codec::to_vec(&steps)?)?;
    }
    Ok(())
}

const CLUSTER_NEXT: &str = "cluster.seed.next";

/// Put the shared keys in place that a change left waiting. Where the node's own keys were never
/// written, the change didn't happen and the waiting file goes.
fn finish_cluster(dir: &Path) -> BrokerResult<()> {
    let waiting = dir.join(CLUSTER_NEXT);
    let Some(next) = shared(&waiting)? else {
        return Ok(());
    };
    let own = Material::read(&dir.join(SEED_FILE))?;
    if !own.history.is_empty() && own.keys(Some(&next), crate::KT_KEY_NAME).is_ok() {
        std::fs::rename(&waiting, dir.join(CLUSTER_FILE)).map_err(io)?;
    } else {
        std::fs::remove_file(&waiting).map_err(io)?;
    }
    rtk_crypto::private_fs::sync_directory(dir).map_err(io)
}

/// The keys in `dir`, after whatever an interrupted change left undone.
pub(super) fn open(dir: &Path, log_name: &str) -> BrokerResult<BrokerKeys> {
    finish_cluster(dir)?;
    let keys = BrokerKeys::load(dir, log_name)?;
    publish_line(dir, &keys.history)?;
    Ok(keys)
}
