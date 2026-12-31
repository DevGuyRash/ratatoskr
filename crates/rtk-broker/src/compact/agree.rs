//! The sequencer's side of reducing tombstones: propose a range, take every device's agreement, and
//! journal the decision (PRD §8.6).
use super::*;
use crate::compact::{self, Open, Proposal, Submit};
use rtk_env::log::{Step, note};
use rtk_proto::{ChainHead, ChainLink, CompactTombstone, Compaction};

/// At most this many messages are reduced by one decision.
const RECORDS: usize = 2048;
/// How long a space that has reduced everything waits before it asks all its devices again.
const PAUSE: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(24);
/// How long a proposal waits for its last answers.
const STALE: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(7 * 24);

impl<P, J> Actor<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    pub(super) async fn compact(&mut self, caller: &Caller, submit: Submit) -> BrokerResult<Open> {
        self.member_write(caller).await?;
        let lease = self.writable().await?;
        self.forget_proofs(lease).await?;
        let mut proposal: Option<Proposal> = self.register(compact::proposal_key()).await?;
        // A device that was away can check only what it remembers of the chains (§7.7), so an old
        // range is replaced by one that ends today. The answers to it are void.
        let now = self.now();
        if proposal
            .as_ref()
            .is_none_or(|open| now >= open.since.saturating_add(STALE))
        {
            proposal = self.propose(lease).await?;
        }
        let Some(mut proposal) = proposal else {
            return Ok(Open {
                proposal: None,
                answered: true,
                missing: 0,
            });
        };
        if let Some(signed) = submit.signed
            && proposal.awaiting.contains(&caller.device)
        {
            let member = self.member(caller)?;
            compact::check(&proposal.compaction, &signed, &caller.key, member.joined_at)?;
            if signed.certificate != member.certificate {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            proposal.awaiting.remove(&caller.device);
            let mut txn = self.begin(lease).await?;
            self.sync(&mut txn).await?;
            let registers = StateTable::Registers;
            txn.put(
                registers,
                compact::answer_key(caller.device),
                encode(&signed)?,
            )
            .await?;
            txn.put(registers, compact::proposal_key(), encode(&proposal)?)
                .await?;
            txn.commit().await?;
        }
        // Whoever left meanwhile needs nothing any more.
        let missing = proposal
            .awaiting
            .iter()
            .filter(|device| self.roster.members.contains_key(device))
            .count() as u64;
        if missing == 0 {
            self.reduce(lease, &proposal).await?;
        }
        Ok(Open {
            answered: !proposal.awaiting.contains(&caller.device),
            proposal: (missing > 0).then_some(proposal.compaction),
            missing,
        })
    }

    async fn register<T: serde::de::DeserializeOwned + Serialize>(
        &self,
        key: rtk_proto::DedupKey,
    ) -> BrokerResult<Option<T>> {
        let primary = &self.shared.journals.primary;
        let bytes = primary.read_register(self.space, key).await?;
        bytes.map(|bytes| decode(&bytes)).transpose()
    }

    /// Collect the next deletions of the journal, in its order. Every device that is here now has to
    /// answer: what it still lacks of the log up to here, it may need a proof for.
    async fn propose(&mut self, lease: SequencerLease) -> BrokerResult<Option<Proposal>> {
        let now = self.now();
        let scope = Scope::Space(self.space);
        let (done, paused): (u64, Option<Timestamp>) = self
            .register(compact::progress_key())
            .await?
            .unwrap_or_default();
        if self.state.gap.is_some() || paused.is_some_and(|since| now < since.saturating_add(PAUSE))
        {
            return Ok(None);
        }
        let through = Seq(self.state.next_seq.0.saturating_sub(1));
        let applied = self
            .shared
            .journals
            .primary
            .applied_head(JournalKind::Authority, scope)
            .await?
            .position;
        let mut records: BTreeMap<Seq, ChainLink> = BTreeMap::new();
        let mut burns_at = Vec::new();
        let mut journal = done;
        'read: while journal < applied && records.len() < RECORDS {
            let entries = self
                .shared
                .journals
                .authority
                .read_from(scope, journal + 1, 128)
                .await?;
            if entries.is_empty() {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            }
            for entry in entries.iter().take_while(|e| e.position() <= applied) {
                if records.len() == RECORDS {
                    break 'read;
                }
                let (event, data) = crate::journal::authority_record(entry.body())?;
                if let rtk_proto::AuthorityEvent::Burn(notice) = event {
                    // An entry from before proofs lay beside them holds its proof for good.
                    let journals = &self.shared.journals;
                    if let Some(burned) = data.burned
                        && !journals.reduced(scope, notice.seq).await?
                    {
                        // Members learn of a deletion from its notice. One that is not told yet
                        // waits, and so does everything after it.
                        let told: Option<Seq> =
                            self.register(compact::notice_key(notice.seq)).await?;
                        if told.is_none() {
                            break 'read;
                        }
                        records.insert(notice.seq, burned.link);
                        burns_at.push(entry.position());
                    }
                }
                journal = entry.position();
            }
        }
        if records.is_empty() {
            return Ok(None);
        }
        let mut chain_heads = Vec::new();
        for sender in self.roster.members.keys() {
            let key = state_key("sender-head", sender.as_bytes());
            if let Some((position, link)) = self.register(key).await? {
                chain_heads.push(ChainHead {
                    sender: *sender,
                    position,
                    link,
                });
            }
        }
        let proposal = Proposal {
            compaction: Compaction {
                space: self.space,
                through,
                chain_heads,
                records: records
                    .into_iter()
                    .map(|(seq, link)| CompactTombstone { seq, link })
                    .collect(),
            },
            since: now,
            burns_at,
            journal,
            awaiting: self.roster.members.keys().copied().collect(),
        };
        let mut txn = self.begin(lease).await?;
        let state = self.sync(&mut txn).await?;
        if state.next_seq != Seq(through.0 + 1) {
            // The heads are those of `through` only if nothing came in between.
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        txn.put(
            StateTable::Registers,
            compact::proposal_key(),
            encode(&proposal)?,
        )
        .await?;
        txn.commit().await?;
        note!(
            Info,
            Step::Broker,
            "asked every device of a space whether the tombstones of a range can be reduced",
            space = self.space,
            seq = through,
            count = proposal.compaction.records.len(),
            devices = proposal.awaiting.len()
        );
        Ok(Some(proposal))
    }

    /// Everybody agreed: journal it, and forget the proofs.
    async fn reduce(&mut self, lease: SequencerLease, proposal: &Proposal) -> BrokerResult<()> {
        let compaction = &proposal.compaction;
        let mut signers = Vec::new();
        for (device, member) in &self.roster.members {
            let Some(signed) = self
                .register::<rtk_proto::CompactSigner>(compact::answer_key(*device))
                .await?
            else {
                continue;
            };
            // An answer to an earlier proposal, or from an earlier stay, says nothing here.
            let key = signed.certificate.statement.device_key;
            if compact::check(compaction, &signed, &key, member.joined_at).is_ok() {
                signers.push(signed);
            }
        }
        let event = rtk_proto::AuthorityEvent::TombstonesCompacted {
            compaction: Box::new(compaction.clone()),
            signers,
        };
        let data = crate::journal::AuthorityData {
            reduced: Some(proposal.burns_at.clone()),
            sequenced_at: Some(self.now()),
            ..Default::default()
        };
        self.shared
            .journals
            .commit_authority_data(lease, &event, event.dedup_key()?, data, |_| {
                Box::pin(async { Ok(()) })
            })
            .await?;
        let applied = self
            .shared
            .journals
            .primary
            .applied_head(JournalKind::Authority, Scope::Space(self.space))
            .await?
            .position;
        // More may be waiting already where this decision was full.
        let paused = (compaction.records.len() < RECORDS).then(|| self.now());
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        let registers = StateTable::Registers;
        for signed in proposal.awaiting.iter().chain(self.roster.members.keys()) {
            txn.delete(registers, compact::answer_key(*signed)).await?;
        }
        txn.delete(registers, compact::proposal_key()).await?;
        txn.put(
            registers,
            compact::progress_key(),
            encode(&(proposal.journal, paused))?,
        )
        .await?;
        txn.commit().await?;
        note!(
            Info,
            Step::Broker,
            "tombstones were reduced to their numbers and links",
            space = self.space,
            seq = compaction.through,
            count = compaction.records.len(),
            position = applied
        );
        self.forget_proofs(lease).await
    }

    /// Remove what a decision left beside the journal. Where that fails, for instance because the
    /// store still locks it, the next round tries again: nothing gives it out meanwhile.
    async fn forget_proofs(&mut self, lease: SequencerLease) -> BrokerResult<()> {
        let names: Vec<rtk_store::Beside> = self
            .register(compact::leftover_key())
            .await?
            .unwrap_or_default();
        if names.is_empty() {
            return Ok(());
        }
        let scope = Scope::Space(self.space);
        let authority = &self.shared.journals.authority;
        if let Err(error) = authority.forget_beside(scope, names.clone()).await {
            note!(
                Warn,
                Step::Broker,
                "proofs of reduced tombstones still lie beside the journal",
                space = self.space,
                count = names.len(),
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
            return Ok(());
        }
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        txn.delete(StateTable::Registers, compact::leftover_key())
            .await?;
        Ok(txn.commit().await.map(drop)?)
    }
}
