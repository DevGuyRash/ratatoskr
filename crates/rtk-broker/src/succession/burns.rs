//! Proof of erased positions across appointments (PRD §§8.5–8.6, 18.4, 19).
//! A burn commits in the authority journal. Its ordered notice can lag
//! behind even a change of server. Never derive the signer from that notice.
use super::*;
use crate::audit::Tenure;
use rtk_proto::{BurnNotice, SignedAnnotation, Tombstone};

fn prior(past: &[Tenure], entry: JournalHead) -> Option<VerifyingKey> {
    past.iter().find_map(|term| {
        let head = term.authority?;
        (entry.scope == head.scope && entry.position <= head.position).then_some(term.key)
    })
}

fn checked(
    signer: &VerifyingKey,
    entry: JournalHead,
    notice: &BurnNotice,
    proof: &(Signed<Tombstone>, SignedAnnotation),
) -> BrokerResult<[u8; 32]> {
    let burn = proof.0.verify(signer)?;
    let original = proof.1.verify(signer)?;
    if Scope::Space(notice.space) != entry.scope
        || notice.seq.0 == 0
        || burn.notice()? != *notice
        || original.message_ref() != burn.message_ref()?
        || original.generation > entry.generation
        || burn.signed_header.statement.op_class == rtk_types::OpClass::Membership
    {
        return Err(fenced());
    }
    commitment(original)
}

/// What stood at the places that a burn emptied.
#[derive(Default)]
pub(super) struct Erased {
    /// Each message that burned. All of them have to be missing from the log.
    messages: BTreeMap<Seq, [u8; 32]>,
    /// The receipts of such a message. They stay until its tombstone is reduced (§8.6).
    receipts: BTreeMap<Seq, [u8; 32]>,
}

impl Erased {
    pub(super) fn remove(&mut self, seq: Seq) -> Option<[u8; 32]> {
        self.messages
            .remove(&seq)
            .or_else(|| self.receipts.remove(&seq))
    }
    pub(super) fn is_accounted(&self) -> bool {
        self.messages.is_empty()
    }
}

/// Inspect only on encountering a gap. Recover no message, just its
/// original commitment, from the exact applied journal prefix.
pub(super) async fn load(
    primary: &impl JournalApplier,
    authority: &impl JournalStore,
    compute: &ComputePool,
    head: JournalHead,
    source: &Source,
    former: &crate::keys::Former,
) -> BrokerResult<Erased> {
    let Scope::Space(space) = head.scope else {
        return Err(fenced());
    };
    let keys: History = primary
        .read_register(space, history_key())
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or_default();
    let current = keys
        .current
        .unwrap_or(source.policy.succession.as_ref().ok_or_else(denied)?.origin);
    let mut erased = Erased::default();
    let mut at = JournalHead::genesis(head.scope);
    while at.position < head.position {
        let count = (head.position - at.position).min(128);
        let entries = authority
            .read_from(head.scope, at.position + 1, count as _)
            .await?;
        if entries.is_empty() {
            return Err(fenced());
        }
        at = rtk_proto::verify_chain(&at, &entries)?;
        for entry in entries {
            let (AuthorityEvent::Burn(notice), data) =
                crate::journal::authority_record(entry.body())?
            else {
                continue;
            };
            let seq = notice.seq;
            if seq >= source.state.next_seq
                || primary
                    .state(
                        JournalKind::Authority,
                        head.scope,
                        crate::journal::burn_key(seq),
                    )
                    .await?
                    != Some(encode(&notice)?)
            {
                return Err(fenced());
            }
            if let Some(published) = data.burned.and_then(|burned| burned.receipts)
                && erased
                    .receipts
                    .insert(published.seq, published.item)
                    .is_some()
            {
                return Err(fenced());
            }
            // The entry was made under the same signature and holds the commitment itself, also once
            // its proof is gone (§8.6).
            let digest = match (data.burned, data.burn_proof) {
                (Some(burned), _) => burned.item,
                (None, Some(proof)) => {
                    let event = entry.head();
                    let signer = prior(&keys.past, event).unwrap_or(current);
                    // The proof stands in the server's own journal, so any key it had will do.
                    let signer = former.signer(former.newest(signer), &proof.0);
                    compute
                        .submit(move || checked(&signer, event, &notice, &proof))?
                        .await??
                }
                (None, None) => {
                    return Err(HistoryGap::Unverified { position: seq.0 }.into());
                }
            };
            check_capacity("burn records", erased.messages.len() + 1, 1_048_576)?;
            if erased.messages.insert(seq, digest).is_some() {
                return Err(fenced());
            }
        }
    }
    if !agrees(at, head) {
        return Err(fenced());
    }
    Ok(erased)
}

/// The current server attests the same deletion in its member feed and
/// pending notice. Keep the original journal and delivery signature intact.
/// Recipients still check the authority to burn against their own records.
pub(crate) fn project(
    past: &[Tenure],
    former: &crate::keys::Former,
    keys: &crate::BrokerKeys,
    entry: JournalHead,
    notice: &BurnNotice,
    data: &mut AuthorityData,
) -> BrokerResult<()> {
    if let Some(signer) = prior(past, entry)
        && let Some(proof) = &mut data.burn_proof
    {
        checked(&former.signer(signer, &proof.0), entry, notice, proof)?;
        proof.0 = Signed::sign(proof.0.statement.clone(), keys.signing())?;
    } else if let Some(proof) = &mut data.burn_proof
        && proof.0.verify(&keys.verifying_key()).is_err()
    {
        // From before this server replaced its key (§7.6). The entry stands in its own journal, so
        // the server says the same again under the key it uses now.
        checked(&keys.own_signer(&proof.0)?, entry, notice, proof)?;
        proof.0 = Signed::sign(proof.0.statement.clone(), keys.signing())?;
        proof.1 = Signed::sign(proof.1.statement.clone(), keys.signing())?;
    }
    Ok(())
}
