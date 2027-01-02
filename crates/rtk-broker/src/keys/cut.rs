//! What a key had vouched for when it was retired (§7.6, §7.7, §18.4).
//!
//! Whoever checks an old signature has to know that it was made while its key was valid. No date
//! in the signed text can say so, because a thief of the key writes the date. So the change itself
//! says it: old and new key sign the root of a tree over every position the old key had sequenced
//! and every journal head it had signed. An old signature counts for exactly those, and for a thing
//! the checker had already taken in before it learned of the change. For everything else the server
//! has to answer again, under its present key.
//!
//! The server keeps the leaves and shows a member the path of a position in one of its spaces.

use super::*;
use rtk_crypto::StatementClass;
use rtk_kt::{LogHead, MemoryStore, RecordLog};
use rtk_proto::{DeliveryAnnotation, Frame, JournalHead, Signed, SignedAnnotation, Statement};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{Generation, HeaderDigest, MessageRef, Outcome, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

const ORIGIN: &str = "rtk.broker/key-cut/1";
/// Asks for the paths of positions that a retired key had vouched for.
pub const VOUCHED: &str = "key.vouched";
/// The most paths one answer carries.
pub const PATHS: usize = 256;

pub(super) fn origin(retired: &VerifyingKey) -> String {
    let id = BrokerId::from_key(retired);
    format!("{ORIGIN}/{}", data_encoding::HEXLOWER.encode(id.as_bytes()))
}

/// One sequenced position, as every recipient's annotation states it. Wake grants and franking tags
/// can differ between recipients and are left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutItem {
    pub space: SpaceId,
    pub seq: Seq,
    pub generation: Generation,
    pub digest: HeaderDigest,
    pub at: Timestamp,
    pub epoch: u64,
}

impl CutItem {
    pub fn of(annotation: &DeliveryAnnotation) -> Self {
        Self {
            space: annotation.space,
            seq: annotation.seq,
            generation: annotation.generation,
            digest: annotation.header_digest,
            at: annotation.delivered_at,
            epoch: annotation.epoch,
        }
    }

    /// Whether a receipt for `message`, dated `at`, is about this position.
    pub fn accepted(&self, message: &MessageRef, at: Timestamp) -> bool {
        (message.space, message.seq, message.header_digest, at)
            == (self.space, self.seq, self.digest, self.at)
    }
}

/// One thing a retired key had vouched for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Vouched {
    Item(CutItem),
    Authority(JournalHead),
    Evidence(JournalHead),
    Audit(JournalHead),
}

/// The path of one of them to the root that the change signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutProof {
    /// The key that was retired.
    pub retired: VerifyingKey,
    pub vouched: Vouched,
    pub index: u64,
    #[serde(with = "serde_bytes")]
    pub path: Vec<u8>,
}

impl CutProof {
    /// What `change` says its old key had vouched for.
    pub fn verify(&self, change: &KeyChange) -> BrokerResult<&Vouched> {
        if self.retired != change.previous {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        rtk_kt::verify_inclusion(
            &change.cut,
            self.index,
            &rtk_codec::to_vec(&self.vouched)?,
            &self.path,
        )?;
        Ok(&self.vouched)
    }
}

/// The key that signed `annotation`, if `changes` finds it retired and one of `proofs` shows that it
/// had vouched for exactly that before.
pub fn voucher(
    proofs: &[CutProof],
    annotation: &SignedAnnotation,
    changes: impl Fn(&VerifyingKey) -> Option<KeyChange>,
) -> Option<VerifyingKey> {
    let mut proofs = proofs.iter().take(PATHS);
    let found = proofs.find(|proof| {
        annotation.verify(&proof.retired).is_ok()
            && changes(&proof.retired).is_some_and(|change| {
                matches!(proof.verify(&change), Ok(Vouched::Item(item))
                    if *item == CutItem::of(&annotation.statement))
            })
    });
    found.map(|proof| proof.retired)
}

/// Which positions of a space a member wants shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutQuery {
    pub space: SpaceId,
    pub positions: Vec<Seq>,
}

impl Statement for CutQuery {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.broker.key-vouched/1", KeyClass::Device)
    }
}

/// The replaced keys of a server and what they had vouched for in one space, for whoever compares
/// signed histories of it (§18.4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Replaced {
    /// Oldest first.
    pub changes: Vec<KeyChange>,
    /// By the retired key and the position.
    pub vouched: std::collections::BTreeMap<([u8; 32], Seq), CutItem>,
}

impl Replaced {
    /// Take in what somebody else shows of these keys. Each path leads to a root that both keys of a
    /// change signed, so it doesn't matter who brings it. What belongs to no change here is left out.
    pub fn learn(&mut self, proofs: &[CutProof]) -> BrokerResult<()> {
        for proof in proofs {
            let Some(change) = self
                .changes
                .iter()
                .find(|change| change.previous == proof.retired)
            else {
                continue;
            };
            if let Vouched::Item(item) = proof.verify(change)? {
                self.vouched
                    .insert((proof.retired.to_bytes(), item.seq), *item);
            }
        }
        Ok(())
    }

    /// `annotation`, signed with `key` or with a key that `key` replaced and that had vouched for
    /// exactly this position.
    pub fn verify<'a>(
        &self,
        key: &VerifyingKey,
        annotation: &'a SignedAnnotation,
    ) -> BrokerResult<&'a DeliveryAnnotation> {
        let refusal = match annotation.verify(key) {
            Ok(at) => return Ok(at),
            Err(error) => error,
        };
        let mut newer = *key;
        for change in self.changes.iter().rev() {
            if change.broker != newer {
                continue;
            }
            newer = change.previous;
            if let Ok(at) = annotation.verify(&change.previous) {
                let known = self.vouched.get(&(change.previous.to_bytes(), at.seq));
                if known != Some(&CutItem::of(at)) {
                    return Err(
                        crate::succession::HistoryGap::Unverified { position: at.seq.0 }.into(),
                    );
                }
                return Ok(at);
            }
        }
        Err(refusal.into())
    }
}

/// Everything one key had vouched for, in the order of its tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cut {
    retired: VerifyingKey,
    vouched: Vec<Vouched>,
}

impl Cut {
    pub fn new(retired: VerifyingKey, vouched: Vec<Vouched>) -> Self {
        Self { retired, vouched }
    }

    fn tree(&self) -> BrokerResult<RecordLog<MemoryStore>> {
        let mut tree = RecordLog::open(origin(&self.retired), MemoryStore::default())?;
        for vouched in &self.vouched {
            tree.append(rtk_codec::to_vec(vouched)?)?;
        }
        Ok(tree)
    }

    pub fn head(&self) -> BrokerResult<LogHead> {
        Ok(self.tree()?.head())
    }

    pub fn vouched(&self) -> &[Vouched] {
        &self.vouched
    }

    fn file(retired: &VerifyingKey) -> String {
        let id = BrokerId::from_key(retired);
        format!(
            "key-cut-{}.rce",
            data_encoding::HEXLOWER.encode(id.as_bytes())
        )
    }

    pub(super) fn write(&self, dir: &Path) -> BrokerResult<()> {
        crate::witnessing::persist(
            &dir.join(Self::file(&self.retired)),
            &rtk_codec::to_vec(self)?,
        )
    }

    /// The cut that `change` signs, as this server kept it.
    pub(super) fn read(dir: &Path, change: &KeyChange) -> BrokerResult<Self> {
        let missing = |_| BrokerError::refused(Outcome::DependencyMissing);
        let bytes = std::fs::read(dir.join(Self::file(&change.previous))).map_err(missing)?;
        // The size is this server's own, and the root decides whether it is the right one.
        let cut: Self = rtk_codec::from_slice_with_limits(
            &bytes,
            rtk_codec::Limits {
                max_size: bytes.len(),
                max_depth: 16,
                max_seq_len: bytes.len(),
            },
        )?;
        if cut.retired != change.previous || cut.head()? != change.cut {
            return Err(BrokerError::refused(Outcome::DependencyMissing));
        }
        Ok(cut)
    }

    /// The paths of `query`'s positions, from every retired key that had vouched for one.
    /// The caller has checked that whoever asks may read the space.
    pub(crate) fn paths(
        dir: &Path,
        keys: &BrokerKeys,
        former: &super::Former,
        query: &CutQuery,
    ) -> BrokerResult<Vec<CutProof>> {
        if query.positions.len() > PATHS {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let mut cuts = Vec::new();
        for change in keys.retired() {
            cuts.push((change.clone(), Self::read(dir, change)?));
        }
        // An appointed server answers for the ones before it, which may be gone (§18.4).
        for (change, cut) in former.cuts() {
            if !keys.is_own(&change.previous) {
                cuts.push((change, cut));
            }
        }
        Self::prove(cuts, query.space, &query.positions)
    }

    /// The paths of `positions` in `space` to the root that each change signs.
    pub fn prove(
        cuts: impl IntoIterator<Item = (KeyChange, Self)>,
        space: SpaceId,
        positions: &[Seq],
    ) -> BrokerResult<Vec<CutProof>> {
        let mut paths = Vec::new();
        for (change, cut) in cuts {
            let wanted: Vec<_> = cut
                .vouched
                .iter()
                .enumerate()
                .filter(|(_, vouched)| {
                    matches!(vouched, Vouched::Item(item)
                        if item.space == space && positions.contains(&item.seq))
                })
                .collect();
            if wanted.is_empty() {
                continue;
            }
            let tree = cut.tree()?;
            for (index, vouched) in wanted {
                let index = index as u64;
                paths.push(CutProof {
                    retired: change.previous,
                    vouched: vouched.clone(),
                    index,
                    path: tree.inclusion(index)?,
                });
            }
        }
        Ok(paths)
    }

    /// The key that `annotation`, one of this server's own, was signed with: the present one, or a
    /// retired one that had vouched for exactly this position.
    pub(crate) fn signer(
        dir: &Path,
        keys: &BrokerKeys,
        annotation: &SignedAnnotation,
    ) -> BrokerResult<VerifyingKey> {
        let present = keys.verifying_key();
        if annotation.verify(&present).is_ok() {
            return Ok(present);
        }
        for change in keys.retired() {
            if annotation.verify(&change.previous).is_ok()
                && Self::read(dir, change)?
                    .vouched
                    .contains(&Vouched::Item(CutItem::of(&annotation.statement)))
            {
                return Ok(change.previous);
            }
        }
        Err(BrokerError::refused(Outcome::SignatureInvalid))
    }
}

pub(crate) async fn handle<P, J>(
    shared: &crate::context::Shared<P, J>,
    caller: &crate::Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let signed: Signed<CutQuery> = crate::wire::decode(&frame.body)?;
    let query = signed.verify(&caller.key)?.clone();
    if shared.caller_revoked(caller).await?
        || !crate::endpoint_feeds::is_member(shared, query.space, caller).await?
    {
        return Err(BrokerError::not_found());
    }
    let (state, keys) = (shared.state_directory.clone(), shared.keys.clone());
    let former = shared.journals.former.clone();
    let paths =
        crate::space::run_compute(shared, move || Cut::paths(&state, &keys, &former, &query))
            .await?;
    Ok(Frame {
        body: rtk_codec::to_vec(&paths)?,
        ..frame.clone()
    })
}
