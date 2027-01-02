//! Sealed file state for sequencer succession (§§7.9, 18.4, 19).
//! The appointment driver validates the decision and prefix first. Both
//! tenures use the same fenced primary and immutable chunk volume. The
//! successor has separate broker keys. No old private key moves.
//!
//! The cut and the sealed state commit with the transfer of the space. The
//! successor installs them once its appointment is applied, before it serves.
//! Until then every file operation answers `fenced`, on both servers. A stop
//! at any step resumes there. Without the keys of the predecessor its files
//! are withheld and reported, and the takeover goes on.
use super::{Binding, BlobStore, Burned, FileRecovery, inventory, inventory_key};
use crate::{
    BrokerError, BrokerKeys, BrokerResult, sequencer_key,
    wire::{LogRecord, decode, encode, state_key},
};
use rtk_crypto::{HpkeEnvelope, KeyClass, StatementClass, VerifyingKey};
use rtk_env::log::{Step, note};
use rtk_proto::{BrokerId, Signed, Statement, files::SequencerKey};
use rtk_retention::policy::AttachmentFloors;
use rtk_store::{
    ApplyTxn, JournalApplier, JournalStore, PrimaryStore, SequencedTxn, SequencerLease, StateTable,
};
use rtk_types::{Outcome, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const DOMAIN: &[u8] = b"ratatoskr.file-succession/1";
const TABLE: StateTable = StateTable::Registers;

fn fenced() -> BrokerError {
    BrokerError::refused(Outcome::Fenced)
}
pub(super) fn fence_key() -> rtk_proto::DedupKey {
    state_key("file-holder", b"")
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
enum Fence {
    Active(SequencerLease),
    Frozen(Appointment),
}

/// The files of the space stay with this server when it replaced its keys. Whether they were held
/// under an older one.
pub(crate) async fn follow_keys(tx: &mut impl ApplyTxn, keys: &BrokerKeys) -> BrokerResult<bool> {
    let Some(bytes) = tx.get_sequenced(TABLE, fence_key()).await? else {
        return Ok(false);
    };
    match decode(&bytes)? {
        Fence::Active(lease)
            if lease.holder != keys.broker_id() && keys.is_own_id(&lease.holder) =>
        {
            let lease = SequencerLease::new(lease.generation, keys.broker_id());
            tx.put_sequenced(TABLE, fence_key(), encode(&Fence::Active(lease))?)
                .await?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub(super) fn check(value: Option<Vec<u8>>, broker: BrokerId) -> BrokerResult<()> {
    if let Some(bytes) = value
        && !matches!(decode::<Fence>(&bytes)?,Fence::Active(lease) if lease.holder==broker)
    {
        return Err(fenced());
    }
    Ok(())
}

/// The old and new holders and the exact prefix agreed by the quorum.
/// This is an operator interface, never a client-supplied wire request.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Appointment {
    pub former: SequencerLease,
    pub successor: SequencerLease,
    pub space: SpaceId,
    pub through: Seq,
    /// Digest of the verified history, including any burned positions.
    pub anchor: [u8; 32],
}

/// Called under the predecessor lease in the same primary transaction
/// that transfers the space. Required even if nobody can seal a transfer.
/// The appointment driver has verified the prefix and the electorate.
pub async fn freeze(tx: &mut impl SequencedTxn, appointment: Appointment) -> BrokerResult<()> {
    if appointment.former.generation >= appointment.successor.generation {
        return Err(fenced());
    }
    let frozen = Fence::Frozen(appointment);
    if let Some(bytes) = tx.get(TABLE, fence_key()).await? {
        match decode::<Fence>(&bytes)? {
            prior if prior == frozen => return Ok(()),
            // A replacement that never finished its own installation can be
            // replaced as well. What it did not install counts as lost.
            Fence::Active(lease)
            | Fence::Frozen(Appointment {
                successor: lease, ..
            }) if lease.holder == appointment.former.holder
                && lease.generation <= appointment.former.generation => {}
            _ => return Err(fenced()),
        }
    }
    tx.put(TABLE, fence_key(), encode(&frozen)?).await?;
    Ok(())
}

/// Single-use carrier. Discard on installation, outside the journals.
#[derive(Clone, Serialize, Deserialize)]
pub struct Transfer {
    appointment: Appointment,
    recipient: SequencerKey,
    envelope: HpkeEnvelope,
    /// Number and running digest of the remaining ciphertext pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pages: Option<(u64, [u8; 32])>,
}

fn transfer_page(n: u64) -> rtk_proto::DedupKey {
    state_key("file-transfer-page", &n.to_be_bytes())
}

fn extend(root: [u8; 32], page: &[u8]) -> BrokerResult<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.file-transfer-page/1",
        &(root, rtk_crypto::sha256(page)),
    )?)
}

impl Statement for Transfer {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.file-succession/1", KeyClass::Broker)
    }
}

/// Local inputs for a transfer after the appointment driver has finished
/// replaying both journals and excluded normal startup during the switch.
pub struct FileServer<'a, P, J> {
    pub primary: &'a P,
    pub authority: &'a J,
    pub state_dir: &'a Path,
    pub keys: &'a BrokerKeys,
}

impl<P: PrimaryStore + JournalApplier, J: JournalStore> FileServer<'_, P, J> {
    fn store(&self) -> BlobStore {
        BlobStore::new(self.state_dir.join("blobs"), self.keys)
    }

    /// Publish for the appointed generation before advancing the primary.
    pub fn publication(
        &self,
        appointment: Appointment,
        now: Timestamp,
    ) -> BrokerResult<Signed<SequencerKey>> {
        if appointment.successor.holder != self.keys.broker_id()
            || appointment.successor.generation <= appointment.former.generation
        {
            return Err(fenced());
        }
        sequencer_key::publish(
            &self.store().dir,
            self.keys,
            appointment.space,
            appointment.successor.generation,
            now,
        )
    }

    async fn begin(&self, appointment: Appointment, lease: SequencerLease) -> BrokerResult<P::Txn> {
        if self.keys.broker_id() != lease.holder
            || appointment.successor.generation <= appointment.former.generation
        {
            return Err(fenced());
        }
        let scope = rtk_proto::Scope::Space(appointment.space);
        let applied = self
            .primary
            .applied_head(rtk_store::JournalKind::Authority, scope)
            .await?;
        let tx = self.primary.sequenced(appointment.space, lease).await?;
        let head = self.authority.head(scope).await?;
        if head.position != applied.position || head.hash != applied.hash {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        Ok(tx)
    }

    /// Fence the predecessor in the same transaction that takes the cut.
    /// Retrying with this exact appointment is safe until the lease advances.
    pub async fn seal(
        &self,
        appointment: Appointment,
        successor: &VerifyingKey,
        publication: &Signed<SequencerKey>,
        now: Timestamp,
    ) -> BrokerResult<Signed<Transfer>> {
        let space = appointment.space;
        if BrokerId::from_key(successor) != appointment.successor.holder {
            return Err(fenced());
        }
        let recipient = SequencerKey::verify_for_sealing(
            publication,
            successor,
            space,
            appointment.successor.generation,
            None,
            now,
        )?;
        let mut tx = self.begin(appointment, appointment.former).await?;
        freeze(&mut tx, appointment).await?;
        let transfer = seal_state(
            &mut tx,
            &self.store(),
            self.keys,
            appointment,
            recipient,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(transfer)
    }

    /// After advancing the primary and replaying later duties, install once.
    /// A missing predecessor means no access even for a completed upload.
    pub async fn install(
        &self,
        appointment: Appointment,
        former: &VerifyingKey,
        transfer: Option<&Signed<Transfer>>,
        now: Timestamp,
    ) -> BrokerResult<FileRecovery> {
        if BrokerId::from_key(former) != appointment.former.holder {
            return Err(fenced());
        }
        let mut tx = self.begin(appointment, appointment.successor).await?;
        let report = install_state(
            &mut tx,
            &self.store(),
            appointment,
            transfer.map(|signed| (former, signed)),
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(report)
    }
}

async fn floors(tx: &mut impl SequencedTxn) -> BrokerResult<AttachmentFloors> {
    Ok(tx
        .get(TABLE, super::floors_key())
        .await?
        .as_deref()
        .map(decode)
        .transpose()?
        .unwrap_or_default())
}

/// The minimum live state for the successor. A draft or card package has no
/// accepted use and is uploaded again, so it does not travel.
async fn seal_state(
    tx: &mut impl SequencedTxn,
    store: &BlobStore,
    keys: &BrokerKeys,
    appointment: Appointment,
    recipient: SequencerKey,
    now: Timestamp,
) -> BrokerResult<Signed<Transfer>> {
    let files: Vec<_> = accepted(tx, store, appointment, now)
        .await?
        .into_iter()
        .collect();
    // The first envelope retains the original format. Further envelopes
    // live under the same fence and are committed by the signed root.
    let mut chunks = files.chunks(32);
    let plain = zeroize::Zeroizing::new(encode(&chunks.next().unwrap_or_default())?);
    let envelope = rtk_crypto::hpke_seal(
        &recipient.public,
        DOMAIN,
        &encode(&(appointment, recipient))?,
        &plain,
    )?;
    let mut pages = None;
    let mut root = [0; 32];
    for (i, chunk) in chunks.enumerate() {
        let n = i as u64 + 1;
        let plain = zeroize::Zeroizing::new(encode(&chunk)?);
        let page = encode(&rtk_crypto::hpke_seal(
            &recipient.public,
            DOMAIN,
            &encode(&(appointment, recipient, n))?,
            &plain,
        )?)?;
        root = extend(root, &page)?;
        tx.put(TABLE, transfer_page(n), page).await?;
        pages = Some((n, root));
    }
    Ok(Signed::sign(
        Transfer {
            appointment,
            recipient,
            envelope,
            pages,
        },
        keys.signing(),
    )?)
}

type Sealed = std::collections::BTreeMap<[u8; 32], Binding>;

fn add_binding(
    files: &mut Sealed,
    uses: &mut usize,
    id: [u8; 32],
    binding: Binding,
) -> BrokerResult<()> {
    *uses = uses.saturating_add(binding.uses.len());
    crate::succession::check_capacity("file uses", *uses, 262_144)?;
    inventory::check_size(files.len() + 1)?;
    if files.insert(id, binding).is_some() {
        return Err(fenced());
    }
    Ok(())
}

/// What the predecessor can still say about every accepted file up to the anchor.
async fn accepted(
    tx: &mut impl SequencedTxn,
    store: &BlobStore,
    appointment: Appointment,
    now: Timestamp,
) -> BrokerResult<Sealed> {
    let space = appointment.space;
    let changes = floors(tx).await?;
    let mut files = Sealed::new();
    let mut uses = 0;
    let expected = inventory::read(tx, None).await?;
    for (id, _) in store.surviving(space, &expected.files).await? {
        let key = rtk_proto::DedupKey(id);
        if let Some(bytes) = tx.get(TABLE, key).await? {
            let mut binding = store.binding(space, key, &bytes)?;
            restrict(tx, &mut binding, appointment, &changes, now).await?;
            add_binding(&mut files, &mut uses, id, binding)?;
        }
    }
    Ok(files)
}

/// `former` is the key that the caller found the former server to have. It is a later one than the
/// lease names where that server was lost right after it replaced its key.
/// `None` once the submission key it was sealed to has retired. Nobody can
/// read it any more, so its files are lost. Anything altered stays refused.
async fn open_state(
    tx: &mut impl SequencedTxn,
    store: &BlobStore,
    appointment: Appointment,
    former: &VerifyingKey,
    signed: &Signed<Transfer>,
    now: Timestamp,
) -> BrokerResult<Option<Sealed>> {
    let transfer = signed.verify(former)?;
    let key = transfer.recipient;
    if transfer.appointment != appointment
        || key.space != appointment.space
        || key.generation != appointment.successor.generation
        || key.broker != appointment.successor.holder
        || key.starts > now
    {
        return Err(fenced());
    }
    if now >= key.retirement() {
        return Ok(None);
    }
    let root = sequencer_key::root(&store.dir, key.broker);
    let secret = sequencer_key::secret(&root, sequencer_key::slot(key.starts), false)?;
    if secret.public_key() != key.public {
        return Err(fenced());
    }
    let plain = zeroize::Zeroizing::new(rtk_crypto::hpke_open(
        &secret,
        DOMAIN,
        &encode(&(appointment, key))?,
        &transfer.envelope,
    )?);
    let mut files = Sealed::new();
    let mut uses = 0;
    for (blob, binding) in decode::<Vec<([u8; 32], Binding)>>(&plain)? {
        add_binding(&mut files, &mut uses, blob, binding)?;
    }
    if let Some((count, expected)) = transfer.pages {
        if count > 8192 {
            return Err(fenced());
        }
        let mut root = [0; 32];
        for n in 1..=count {
            let page = tx.get(TABLE, transfer_page(n)).await?.ok_or_else(fenced)?;
            root = extend(root, &page)?;
            let plain = zeroize::Zeroizing::new(rtk_crypto::hpke_open(
                &secret,
                DOMAIN,
                &encode(&(appointment, key, n))?,
                &decode(&page)?,
            )?);
            for (blob, binding) in decode::<Vec<([u8; 32], Binding)>>(&plain)? {
                add_binding(&mut files, &mut uses, blob, binding)?;
            }
        }
        if expected != root {
            return Err(fenced());
        }
    }
    Ok(Some(files))
}

async fn install_state(
    tx: &mut impl SequencedTxn,
    store: &BlobStore,
    appointment: Appointment,
    transfer: Option<(&VerifyingKey, &Signed<Transfer>)>,
    now: Timestamp,
) -> BrokerResult<FileRecovery> {
    let files = match transfer {
        Some((former, signed)) => open_state(tx, store, appointment, former, signed, now)
            .await?
            .unwrap_or_default(),
        None => Sealed::new(),
    };
    take_over(tx, store, appointment, files, now).await
}

async fn take_over(
    tx: &mut impl SequencedTxn,
    store: &BlobStore,
    appointment: Appointment,
    mut files: Sealed,
    now: Timestamp,
) -> BrokerResult<FileRecovery> {
    let space = appointment.space;
    let previous = tx
        .get(TABLE, fence_key())
        .await?
        .as_deref()
        .map(decode::<Fence>)
        .transpose()?;
    if previous != Some(Fence::Frozen(appointment)) {
        return Err(fenced());
    }
    let changes = floors(tx).await?;
    let until = now.saturating_add(changes.peak_since(0));
    let mut report = FileRecovery::default();
    let expected = inventory::read(tx, None).await?;
    let mut surviving = store.surviving(space, &expected.files).await?;
    for id in files.keys() {
        surviving.entry(*id).or_default();
    }
    inventory::check_size(surviving.len())?;
    let mut updated: super::Inventory = surviving.keys().copied().collect();
    tx.put(TABLE, super::recovery_key(), encode(&(now, until))?)
        .await?;
    for (id, blob) in surviving {
        let key = rtk_proto::DedupKey(id);
        let accepted = tx.get(TABLE, key).await?.is_some();
        let known = files.remove(&id);
        if blob.is_none() && !accepted {
            // An upload that nobody used and that left nothing behind.
            updated.remove(&id);
            continue;
        }
        let unknown = accepted && known.is_none();
        let mut binding = known.unwrap_or_default();
        let deleting = match &blob {
            Some(blob) => super::deleting(&store.path(space, blob)).await?,
            None => false,
        };
        if deleting || (binding.retired.is_some() && binding.uses.is_empty()) {
            // It ended before the move. Only its folder can be left, and the
            // sweep removes that.
            updated.remove(&id);
            binding = Binding {
                retired: Some(binding.retired.unwrap_or(now).min(now)),
                ..Binding::default()
            };
        } else {
            restrict(tx, &mut binding, appointment, &changes, now).await?;
            let complete = match blob {
                Some(blob) if accepted => store.complete(space, &blob).await?,
                Some(_) => true,
                None => false,
            };
            if !complete && (unknown || !binding.uses.is_empty()) {
                report.missing += 1;
            }
            let live = binding.uses.iter().any(|usage| usage.message.is_some());
            if unknown || (live && !complete) {
                report.withheld += 1;
            }
            if !complete {
                binding.withhold(now);
            }
            // Nobody may open these again. An end already known keeps its own duties.
            if unknown || !accepted || (live && !complete) {
                let prior = binding
                    .recovery
                    .map_or_else(Timestamp::default, |(start, end)| {
                        changes.recovery_end(start, end)
                    });
                binding.recovery = Some((now, prior.max(until)));
                let due = binding.lifetime(&changes).1;
                report.deferred_until = report.deferred_until.max(Some(due));
            }
        }
        tx.put(TABLE, key, store.protect(space, key, &binding)?)
            .await?;
    }
    for page in expected.pages {
        tx.delete(TABLE, page).await?;
    }
    for (key, bytes) in inventory::rebuild(updated)? {
        tx.put(TABLE, key, bytes).await?;
    }
    let key = crate::read_claim::restore_key();
    let epoch: u64 = tx
        .get(TABLE, key)
        .await?
        .as_deref()
        .map(decode)
        .transpose()?
        .unwrap_or_default();
    tx.put(
        TABLE,
        key,
        encode(&epoch.checked_add(1).ok_or_else(fenced)?)?,
    )
    .await?;
    let lost = tx.get(TABLE, loss_key()).await?;
    tx.put(TABLE, loss_key(), encode(&report.after(stored(lost)?))?)
        .await?;
    let mut n = 1;
    while tx.get(TABLE, transfer_page(n)).await?.is_some() {
        tx.delete(TABLE, transfer_page(n)).await?;
        n = n.checked_add(1).ok_or_else(fenced)?;
    }
    tx.delete(TABLE, transfer_key()).await?;
    tx.put(
        TABLE,
        fence_key(),
        encode(&Fence::Active(appointment.successor))?,
    )
    .await?;
    Ok(report)
}

/// End what the anchor does not carry. A burn or timer from before the move
/// keeps its own time, so no later hold can protect that use again (§8.3).
async fn restrict(
    tx: &mut impl SequencedTxn,
    binding: &mut Binding,
    anchor: Appointment,
    changes: &AttachmentFloors,
    now: Timestamp,
) -> BrokerResult<()> {
    let mut burned = Burned::new();
    for seq in binding.positions() {
        if let Some(bytes) = tx.get(TABLE, super::burned_at(seq)).await? {
            burned.insert(seq, decode(&bytes)?);
        }
    }
    binding.end(&burned, changes, now);
    for usage in &mut binding.uses {
        let Some(message) = usage.message else {
            continue;
        };
        let anchored = message.space == anchor.space
            && message.seq <= anchor.through
            && match tx.ciphertext(message.seq).await? {
                Some(bytes) => LogRecord::decode(&bytes)?.digest()? == message.header_digest,
                None => false,
            };
        if !anchored {
            usage.message = None;
            usage.end = Some(usage.end.map_or(now, |at| at.min(now)));
        }
    }
    Ok(())
}

/// What the members lost with their files since the first move. Counts only:
/// a server that can no longer read a use must not guess at its message.
pub(crate) fn loss_key() -> rtk_proto::DedupKey {
    state_key("file-loss", b"")
}

/// The sealed state between the transfer and its installation, with the
/// predecessor's key. The appointment pins that key by its broker ID.
fn transfer_key() -> rtk_proto::DedupKey {
    state_key("file-transfer", b"")
}

fn stored(bytes: Option<Vec<u8>>) -> BrokerResult<FileRecovery> {
    Ok(bytes
        .as_deref()
        .map(decode)
        .transpose()?
        .unwrap_or_default())
}

impl FileRecovery {
    pub(crate) fn after(self, prior: Self) -> Self {
        Self {
            withheld: prior.withheld.saturating_add(self.withheld),
            missing: prior.missing.saturating_add(self.missing),
            deferred_until: prior.deferred_until.max(self.deferred_until),
        }
    }

    fn note(&self) {
        if *self != Self::default() {
            note!(
                Warn,
                Step::Broker,
                "attachments lost to a change of server",
                withheld = self.withheld,
                missing = self.missing
            );
        }
    }
}

/// The files of the space in the hands of the appointment driver.
pub(crate) struct Files<'a> {
    pub store: BlobStore,
    pub keys: &'a BrokerKeys,
    /// Where the seed of a former server can be.
    former: Vec<PathBuf>,
}

impl<'a> Files<'a> {
    /// The surviving state directory holds the chunks, the seed of the first
    /// server and one directory for each replacement. `elsewhere` is another
    /// place that the operator keeps the former seed in.
    pub(crate) fn new(
        state: &Path,
        elsewhere: Option<&Path>,
        keys: &'a BrokerKeys,
    ) -> BrokerResult<Self> {
        let mut former = Vec::new();
        for root in [Some(state), elsewhere].into_iter().flatten() {
            former.push(root.to_owned());
            let listing = match std::fs::read_dir(root) {
                Ok(listing) => listing,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(super::io(error)),
            };
            for entry in listing {
                let path = entry.map_err(super::io)?.path();
                if path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_prefix("sequencer-"))
                    .is_some_and(|n| n.parse::<u64>().is_ok())
                {
                    former.push(path);
                }
            }
        }
        Ok(Self {
            store: BlobStore::new(state.join("blobs"), keys),
            keys,
            former,
        })
    }

    /// The key changes of whoever served from these directories before.
    pub(crate) fn former_keys(&self) -> BrokerResult<crate::keys::Former> {
        crate::keys::Former::read(&self.former)
    }

    /// An unreadable seed stops the move while it can still be repaired. An
    /// absent one means that the predecessor is gone.
    pub(crate) fn predecessor(&self, broker: BrokerId) -> BrokerResult<Option<BrokerKeys>> {
        for dir in &self.former {
            if !crate::keys::has_seed(dir) {
                continue;
            }
            let keys = BrokerKeys::load(dir, crate::KT_KEY_NAME)?;
            if keys.is_own_id(&broker) {
                return Ok(Some(keys));
            }
        }
        Ok(None)
    }

    /// Freeze the files and seal their state inside the transaction that is
    /// about to transfer the space.
    pub(crate) async fn hand_over(
        &self,
        tx: &mut impl SequencedTxn,
        appointment: Appointment,
        now: Timestamp,
    ) -> BrokerResult<()> {
        let Some(keys) = self.predecessor(appointment.former.holder)? else {
            note!(
                Refused,
                Step::Broker,
                "no keys of the former server to pass its attachments on",
                space = appointment.space
            );
            freeze(tx, appointment).await?;
            tx.delete(TABLE, transfer_key()).await?;
            return Ok(());
        };
        let store = BlobStore::new(self.store.dir.clone(), &keys);
        finish(tx, &store, appointment, now).await?;
        freeze(tx, appointment).await?;
        // No request carries this key. Both ends of the envelope are here.
        let recipient = sequencer_key::publish(
            &self.store.dir,
            self.keys,
            appointment.space,
            appointment.successor.generation,
            now,
        )?
        .statement;
        let transfer = seal_state(tx, &store, &keys, appointment, recipient, now).await?;
        tx.put(
            TABLE,
            transfer_key(),
            encode(&(keys.verifying_key(), transfer))?,
        )
        .await?;
        Ok(())
    }

    /// What the replacement would withhold if the space moved now. It takes the steps of
    /// [`Self::hand_over`] and of the installation in a transaction that is never committed.
    pub(crate) async fn forecast<T: SequencedTxn>(
        &self,
        mut tx: T,
        appointment: Appointment,
        now: Timestamp,
    ) -> BrokerResult<FileRecovery> {
        let mut report = FileRecovery::default();
        let files = match self.predecessor(appointment.former.holder)? {
            Some(keys) => {
                let store = BlobStore::new(self.store.dir.clone(), &keys);
                report = finish(&mut tx, &store, appointment, now).await?;
                accepted(&mut tx, &store, appointment, now).await?
            }
            None => Sealed::new(),
        };
        freeze(&mut tx, appointment).await?;
        let own = take_over(&mut tx, &self.store, appointment, files, now).await?;
        drop(tx);
        Ok(own.after(report))
    }

    /// Before the listener: finish an installation that is due, or look for
    /// files that went missing since. Neither holds back the other files.
    pub(crate) async fn settle<P, J>(
        &self,
        journals: &crate::journal::Journals<P, J>,
        space: SpaceId,
        now: Timestamp,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let holder = journals
            .primary
            .read_register(space, fence_key())
            .await?
            .as_deref()
            .map(decode::<Fence>)
            .transpose()?;
        let report = match holder {
            Some(Fence::Frozen(appointment)) => {
                if appointment.successor.holder != self.keys.broker_id() {
                    return Err(fenced());
                }
                let mut tx = journals
                    .primary
                    .sequenced(space, appointment.successor)
                    .await?;
                let sealed = held(&mut tx).await?;
                let report = install_state(
                    &mut tx,
                    &self.store,
                    appointment,
                    sealed.as_ref().map(|(key, transfer)| (key, transfer)),
                    now,
                )
                .await?;
                tx.commit().await?;
                rtk_env::failpoint!("succession.after_files").map_err(|_| fenced())?;
                report
            }
            _ => self.check(journals, space, now).await?,
        };
        report.note();
        Ok(())
    }

    /// The inventory answers for itself. A listed file without its bytes is
    /// withheld alone (§18.4).
    async fn check<P, J>(
        &self,
        journals: &crate::journal::Journals<P, J>,
        space: SpaceId,
        now: Timestamp,
    ) -> BrokerResult<FileRecovery>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let store = &self.store;
        let mut tx = super::file_tx(journals, self.keys.broker_id(), space).await?;
        let changes: AttachmentFloors = tx
            .get_sequenced(TABLE, super::floors_key())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        tx.get_sequenced(TABLE, inventory_key())
            .await?
            .ok_or(BrokerError::Failed("missing attachment inventory"))?;
        let listed = inventory::applied(&mut tx, None).await?.files;
        let mut report = FileRecovery::default();
        for (id, blob) in store.surviving(space, &listed).await? {
            let key = rtk_proto::DedupKey(id);
            if !listed.contains(&id) {
                continue;
            }
            let Some(bytes) = tx.get_sequenced(TABLE, key).await? else {
                continue;
            };
            let mut binding = store.binding(space, key, &bytes)?;
            binding.settle(&mut tx, &changes, now).await?;
            if binding.uses.iter().all(|usage| usage.message.is_none())
                || match blob {
                    Some(blob) => store.complete(space, &blob).await?,
                    None => false,
                }
            {
                continue;
            }
            binding.withhold(now);
            report.withheld += 1;
            report.missing += 1;
            tx.put_sequenced(TABLE, key, store.protect(space, key, &binding)?)
                .await?;
        }
        if report != FileRecovery::default() {
            let lost = tx.get_sequenced(TABLE, loss_key()).await?;
            tx.put_sequenced(TABLE, loss_key(), encode(&report.after(stored(lost)?))?)
                .await?;
            tx.commit().await?;
        }
        Ok(report)
    }
}

/// A predecessor that was itself appointed may not have installed its own files yet.
async fn finish(
    tx: &mut impl SequencedTxn,
    store: &BlobStore,
    appointment: Appointment,
    now: Timestamp,
) -> BrokerResult<FileRecovery> {
    let Some(bytes) = tx.get(TABLE, fence_key()).await? else {
        return Ok(FileRecovery::default());
    };
    match decode(&bytes)? {
        Fence::Frozen(unfinished) if unfinished.successor.holder == appointment.former.holder => {
            let sealed = held(tx).await?;
            install_state(
                tx,
                store,
                unfinished,
                sealed.as_ref().map(|(key, transfer)| (key, transfer)),
                now,
            )
            .await
        }
        _ => Ok(FileRecovery::default()),
    }
}

async fn held(
    tx: &mut impl SequencedTxn,
) -> BrokerResult<Option<(VerifyingKey, Signed<Transfer>)>> {
    tx.get(TABLE, transfer_key())
        .await?
        .as_deref()
        .map(decode)
        .transpose()
}

/// What the members of `space` lost, for them to read (§18.4).
pub(crate) async fn loss<P: PrimaryStore>(
    primary: &P,
    space: SpaceId,
) -> BrokerResult<FileRecovery> {
    stored(primary.read_register(space, loss_key()).await?)
}
