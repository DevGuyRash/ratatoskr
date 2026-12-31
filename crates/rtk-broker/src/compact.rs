//! What is left of a deleted message once every device of its space can do without the rest: its
//! sequence number and its link in the sender's chain (PRD §8.6). The journal's entry of a burn
//! never held more of the header than that. The proof lies beside it, for the members that still have
//! to check it and for a restore, and goes when they agreed.
use crate::journal::{ReplaySlots, store_encode, store_invalid};
use crate::wire::{LogRecord, Notice, NoticeRecord, decode, encode, state_key};
use crate::{BrokerError, BrokerResult};
use rtk_proto::{
    AuthorityEvent, BurnNotice, ChainLink, CompactSigner, Compaction, DedupKey, Receipt, Scope,
    Signed, SignedAnnotation, Tombstone,
};
use rtk_store::{
    ApplyTxn, Beside, JournalApplier, JournalStore, PrimaryStore, StateTable, StoreResult,
};
use rtk_types::{Generation, Outcome, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What the journal's entry keeps of a burn's proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Burned {
    /// The link of the sender's chain after the message.
    pub(crate) link: ChainLink,
    /// When it burned.
    pub(crate) time: Timestamp,
    /// The digest of the proof beside the entry.
    pub(crate) proof: [u8; 32],
    /// What a change of server commits to of the message, which is a digest (§18.4).
    pub(crate) item: [u8; 32],
    /// The place in the log of the receipts that the message had got. It is emptied with the proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) receipts: Option<Published>,
}

/// Where the log published the receipts of a message, and what accounts for that place once it is
/// empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Published {
    pub(crate) seq: Seq,
    /// The generation that sequenced it. It can be older than that of the burn.
    pub(crate) generation: Generation,
    /// What a change of server commits to of it, as [`Burned::item`].
    pub(crate) item: [u8; 32],
}

/// What the server holds beside a burn until it is reduced.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Held {
    proof: Beside,
    receipts: Option<Seq>,
}

/// What lies beside the entry of a burn: all that shows whether it was authorized.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proof {
    pub(crate) tombstone: Signed<Tombstone>,
    pub(crate) annotation: SignedAnnotation,
    /// The receipts of every recipient, if it had got them. An `after-ack` burn follows from them.
    pub(crate) acknowledgments: Option<Vec<Signed<Receipt>>>,
}

impl Proof {
    /// The bytes to keep beside the entry, and what the entry keeps of them.
    pub(crate) fn split(
        &self,
        link: ChainLink,
        receipts: Option<Published>,
    ) -> BrokerResult<(Vec<u8>, Burned)> {
        let bytes = encode(self)?;
        let burned = Burned {
            link,
            time: self.tombstone.statement.time,
            proof: rtk_crypto::sha256(&bytes),
            item: crate::succession::commitment(&self.annotation.statement)?,
            receipts,
        };
        Ok((bytes, burned))
    }

    /// `bytes` as they lay beside `burned`.
    fn open(burned: &Burned, bytes: &[u8]) -> BrokerResult<Self> {
        if rtk_crypto::sha256(bytes) != burned.proof {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        decode(bytes)
    }
}

fn proof_key(seq: Seq) -> DedupKey {
    state_key("burn-proof", &seq.0.to_be_bytes())
}
/// The link of a message whose tombstone was reduced.
fn reduced_key(seq: Seq) -> DedupKey {
    state_key("reduced-tombstone", &seq.0.to_be_bytes())
}
/// Where the log of the space tells of the burn of a message.
pub(crate) fn notice_key(seq: Seq) -> DedupKey {
    state_key("burn-notice-at", &seq.0.to_be_bytes())
}
/// Where the log of the space publishes the receipts of a message.
pub(crate) fn receipts_key(seq: Seq) -> DedupKey {
    state_key("receipts-notice-at", &seq.0.to_be_bytes())
}
/// Proofs that nobody needs any more and that may still lie beside the journal.
pub(crate) fn leftover_key() -> DedupKey {
    state_key("proofs-to-forget", &[])
}
fn covered_key() -> DedupKey {
    state_key("chains-covered-through", &[])
}

/// A burn is applied: remember what of its proof lies where.
pub(crate) async fn burned(
    tx: &mut impl ApplyTxn,
    seq: Seq,
    entry: DedupKey,
    burned: &Burned,
) -> StoreResult<()> {
    let held = Held {
        proof: Beside {
            entry,
            digest: burned.proof,
        },
        receipts: burned.receipts.map(|published| published.seq),
    };
    tx.put(proof_key(seq), store_encode(&held)?).await
}

/// Take the proofs out of the log, and leave those beside the journal to be forgotten.
pub(crate) async fn apply(tx: &mut impl ApplyTxn, compaction: &Compaction) -> StoreResult<()> {
    let registers = StateTable::Registers;
    let mut leftover: Vec<Beside> = tx
        .get_sequenced(registers, leftover_key())
        .await?
        .map(|bytes| decode(&bytes).map_err(store_invalid))
        .transpose()?
        .unwrap_or_default();
    for record in &compaction.records {
        if let Some(held) = tx.get(proof_key(record.seq)).await? {
            let held: Held = decode(&held).map_err(store_invalid)?;
            leftover.push(held.proof);
            if let Some(place) = held.receipts {
                tx.burn_ciphertext(place).await?;
            }
            tx.delete(proof_key(record.seq)).await?;
        }
        tx.put(reduced_key(record.seq), store_encode(&record.link)?)
            .await?;
        let at = notice_key(record.seq);
        let Some(position) = tx.get_sequenced(registers, at).await? else {
            continue;
        };
        let position: Seq = decode(&position).map_err(store_invalid)?;
        if let Some(bytes) = tx.ciphertext(position).await? {
            let mut item = LogRecord::decode(&bytes).map_err(store_invalid)?;
            if let LogRecord::Notice(notice) = &mut item
                && notice.burn_proof.take().is_some()
            {
                tx.replace_ciphertext(position, item.encode().map_err(store_invalid)?)
                    .await?;
            }
        }
        tx.delete_sequenced(registers, at).await?;
    }
    tx.put_sequenced(registers, leftover_key(), store_encode(&leftover)?)
        .await
}

/// Whether `seq` lies in a range whose tombstones were reduced after the backup that is restored. Its
/// sender chains then go on from the heads that every device signed there (§8.6, §19).
pub(crate) async fn rest_on_heads(
    tx: &mut impl ApplyTxn,
    seq: Seq,
    slots: Option<&ReplaySlots>,
) -> StoreResult<bool> {
    let Some(covered) = slots
        .and_then(ReplaySlots::covered)
        .filter(|covered| seq <= covered.through)
    else {
        return Ok(false);
    };
    let registers = StateTable::Registers;
    let done = store_encode(&covered.through)?;
    if tx.get_sequenced(registers, covered_key()).await?.as_ref() != Some(&done) {
        for head in &covered.chain_heads {
            tx.put_sequenced(
                registers,
                state_key("sender-head", head.sender.as_bytes()),
                store_encode(&(head.position, head.link))?,
            )
            .await?;
        }
        let ready = state_key("sender-heads-ready", &[]);
        tx.put_sequenced(registers, ready, store_encode(&true)?)
            .await?;
        tx.put_sequenced(registers, covered_key(), done).await?;
    }
    Ok(true)
}

/// The positions of the burns that `entry` reduced, if that is what it did.
pub(crate) fn reduced_by(entry: &rtk_proto::JournalEntry) -> Vec<u64> {
    crate::journal::recorded_event(entry.body())
        .ok()
        .flatten()
        .and_then(|(_, data)| data.reduced)
        .unwrap_or_default()
}

/// What lies beside `entry`, if it is a burn whose proof was kept there.
pub(crate) fn name_of(entry: &rtk_proto::JournalEntry) -> Option<Beside> {
    crate::journal::recorded_event(entry.body())
        .ok()
        .flatten()
        .and_then(|(_, data)| data.burned)
        .map(|burned| Beside {
            entry: entry.dedup_key(),
            digest: burned.proof,
        })
}

type Names = (Vec<(Seq, Burned)>, Vec<Beside>);

fn names<'a>(
    burns: impl Iterator<Item = (&'a BurnNotice, &'a Burned)>,
) -> Result<Names, rtk_proto::ProtoError> {
    let mut found = Names::default();
    for (notice, burned) in burns {
        found.0.push((notice.seq, *burned));
        found.1.push(Beside {
            entry: AuthorityEvent::Burn(notice.clone()).dedup_key()?,
            digest: burned.proof,
        });
    }
    Ok(found)
}

/// Read what still lies beside the burns among `entries`. One that is not there was reduced.
pub(crate) async fn collect(
    journal: &impl JournalStore,
    scope: Scope,
    entries: &[rtk_proto::JournalEntry],
    proofs: &mut BTreeMap<Seq, Proof>,
) -> StoreResult<()> {
    let mut burns = Vec::new();
    for entry in entries {
        if let Ok((AuthorityEvent::Burn(notice), data)) =
            crate::journal::authority_record(entry.body())
            && let Some(burned) = data.burned
        {
            burns.push((notice, burned));
        }
    }
    let (burns, names) =
        names(burns.iter().map(|(notice, burned)| (notice, burned))).map_err(store_invalid)?;
    if names.is_empty() {
        return Ok(());
    }
    let found = journal.beside(scope, names).await?;
    for ((seq, burned), bytes) in burns.into_iter().zip(found) {
        if let Some(bytes) = bytes {
            proofs.insert(seq, Proof::open(&burned, &bytes).map_err(store_invalid)?);
        }
    }
    Ok(())
}

impl<P, J> crate::journal::Journals<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    /// Put the proofs of the burns among `records` back where a reader expects them. One whose
    /// tombstone was reduced stays without; one that is missing for no such reason is refused.
    pub(crate) async fn prove(
        &self,
        scope: Scope,
        records: &mut [(AuthorityEvent, crate::journal::AuthorityData)],
    ) -> BrokerResult<()> {
        let (burns, names) = names(records.iter().filter_map(|(event, data)| match event {
            AuthorityEvent::Burn(notice) => Some((notice, data.burned.as_ref()?)),
            _ => None,
        }))?;
        if names.is_empty() {
            return Ok(());
        }
        let mut found = self.authority.beside(scope, names).await?.into_iter();
        let mut burns = burns.into_iter();
        for (_, data) in records.iter_mut().filter(|(event, data)| {
            matches!(event, AuthorityEvent::Burn(_)) && data.burned.is_some()
        }) {
            let (Some((seq, burned)), Some(bytes)) = (burns.next(), found.next()) else {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            };
            // Said first, so that a proof that is being removed at this moment is not given out.
            if self.reduced(scope, seq).await? {
                continue;
            }
            let bytes = bytes.ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?;
            let proof = Proof::open(&burned, &bytes)?;
            data.burn_proof = Some(Box::new((proof.tombstone, proof.annotation)));
            data.acknowledgments = proof.acknowledgments;
        }
        Ok(())
    }

    /// Where the log published the receipts of the message at `seq`, and what they say.
    pub(crate) async fn published_receipts(
        &self,
        space: SpaceId,
        seq: Seq,
    ) -> BrokerResult<Option<(Published, Timestamp, Vec<Signed<Receipt>>)>> {
        let at = self.primary.read_register(space, receipts_key(seq)).await?;
        let Some(at) = at.map(|bytes| decode::<Seq>(&bytes)).transpose()? else {
            return Ok(None);
        };
        let row = self.primary.read_space_from(space, at, 1).await?.pop();
        let Some(row) = row.filter(|row| row.seq == at) else {
            return Ok(None);
        };
        let record = LogRecord::decode(&row.ciphertext)?;
        let item = crate::succession::item_of(space, at, row.generation, &record)?;
        let LogRecord::Notice(NoticeRecord {
            accepted_at,
            notice:
                Notice::Acknowledged {
                    target,
                    acknowledgments,
                },
            ..
        }) = record
        else {
            return Ok(None);
        };
        let published = Published {
            seq: at,
            generation: row.generation,
            item,
        };
        Ok((target.seq == seq).then_some((published, accepted_at, acknowledgments)))
    }

    /// Whether the tombstone of `seq` was reduced.
    pub(crate) async fn reduced(&self, scope: Scope, seq: Seq) -> BrokerResult<bool> {
        Ok(self
            .authority_state(scope, reduced_key(seq))
            .await?
            .is_some())
    }
}

/// Asks for the open proposal of a space, and answers it.
pub const COMPACT: &str = "burn.compact";

/// The caller's device takes part in reducing the tombstones of a space.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Submit {
    pub space: SpaceId,
    /// Its agreement to the proposal it read before.
    pub signed: Option<CompactSigner>,
}

impl rtk_proto::Statement for Submit {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.compaction-request",
            rtk_crypto::KeyClass::Device,
        )
    }
}

/// What is proposed now, if anything can be reduced.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Open {
    pub proposal: Option<Compaction>,
    /// Whether the caller's device answered for it already, or joined after it.
    pub answered: bool,
    /// How many devices have not.
    pub missing: u64,
}

impl rtk_proto::FrameBody for Open {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = COMPACT;
}

pub(crate) fn proposal_key() -> DedupKey {
    state_key("compaction-proposal", &[])
}
pub(crate) fn answer_key(device: rtk_types::DeviceId) -> DedupKey {
    state_key("compaction-answer", device.as_bytes())
}
/// How far the journal was reduced: the position, and when.
pub(crate) fn progress_key() -> DedupKey {
    state_key("compaction-progress", &[])
}

/// A proposal, and who has yet to answer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Proposal {
    pub(crate) compaction: Compaction,
    /// When it was made.
    pub(crate) since: Timestamp,
    /// The journal positions of the burns in it.
    pub(crate) burns_at: Vec<u64>,
    /// The journal position up to which nothing is left over.
    pub(crate) journal: u64,
    pub(crate) awaiting: std::collections::BTreeSet<rtk_types::DeviceId>,
}

/// Check that `signer` signed for `compaction` with a stay that began no later than `joined_at`.
pub(crate) fn check(
    compaction: &Compaction,
    signer: &CompactSigner,
    key: &rtk_crypto::VerifyingKey,
    joined_at: Seq,
) -> BrokerResult<()> {
    let device = signer.certificate.statement.device;
    let said = signer.statement.verify(key)?;
    if said.from > joined_at || *said != compaction.statement(said.from, device)? {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    Ok(())
}
