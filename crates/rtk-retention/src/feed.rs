//! Ordered burn authority replay, before catch-up delivery or rendering (§8.5).
use crate::{Error, error::require, integrity::VerifiedTombstone, policy::BurnScope};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{AuthorityEvent, FeedHead, JournalEntry, JournalHead, Scope, Signed, Statement};
use rtk_types::{DurationMs, MessageRef, Outcome, Param, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Broker attestation of the complete authority projection through a space sequence.
/// `journal` reuses the tier-0 feed head; its positions are authority positions, not message
/// sequence numbers. Non-burn authority entries explain gaps between burn notices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnFeedHead {
    pub space: SpaceId,
    pub journal: FeedHead,
    pub through: Seq,
    pub at: Timestamp,
}
impl Statement for BurnFeedHead {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.burn-feed-head", KeyClass::Broker)
    }
}

/// What a broker attests of the authority projection of a space whose message log it lost a part of
/// (§19). Every deletion the journal holds is there, and the messages are not: so this says up to
/// where the journal was read, names no message sequence, and opens no gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosedFeedHead {
    pub space: SpaceId,
    pub journal: FeedHead,
    pub at: Timestamp,
}
impl Statement for ClosedFeedHead {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.burn-feed-closed-head", KeyClass::Broker)
    }
}

/// Broker-signed member projection of an authority entry (PRD §8.5–§8.6).
/// Anchors blind the private journal hashes under the broker's MAC key, so small delivery
/// sets cannot be guessed from a body digest. The independent journal is never rewritten.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnFeedRecord {
    pub head: JournalHead,
    pub prev_hash: rtk_proto::EntryHash,
    pub notice: Option<rtk_proto::BurnNotice>,
    /// What shows that the burn was authorized. None once its tombstone was reduced.
    pub proof: Option<(Signed<rtk_proto::Tombstone>, rtk_proto::SignedAnnotation)>,
    /// The tombstones of a range were reduced here, on the word of every device of the space (§8.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compacted: Option<Box<(rtk_proto::Compaction, Vec<rtk_proto::CompactSigner>)>>,
}
impl Statement for BurnFeedRecord {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.burn-feed-record/2", KeyClass::Broker)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatedAction {
    Quote { reply: Seq },
    Egress,
    BridgePost,
    Notify,
    GatewayDerivative,
}

/// Exact deletion obligations to execute in the same transaction as the feed cursor.
/// Every burn removes plaintext/message keys, recipient queues, attachment keys, local search
/// and notification data, archive wrappings (rotating the archive epoch), managed excerpts,
/// snapshot serving and outbound retries. These are unconditional obligations, not flags.
/// Content outside these controlled stores is not recallable (see `limits`).
#[derive(Clone, Debug)]
pub struct BurnEffects {
    pub target: MessageRef,
    pub scope: BurnScope,
    pub recipient: Option<rtk_types::PrincipalId>,
    pub remove_shared_ciphertext: bool,
    pub remove_attachment_chunks: bool,
    pub force_mls_update: bool,
}
impl BurnEffects {
    pub fn for_tombstone(t: &VerifiedTombstone, force_mls_update: bool) -> Result<Self, Error> {
        Ok(Self {
            target: t.target()?,
            scope: t.scope(),
            recipient: t.principal(),
            remove_shared_ciphertext: t.scope() == BurnScope::Global,
            remove_attachment_chunks: t.scope() == BurnScope::Global,
            force_mls_update,
        })
    }
}

/// Pure endpoint projection. Its state, returned effects and redaction markers must be saved
/// together in trusted local storage. Resume from that snapshot, then apply only entries after
/// its cursor. A snapshot is local state, never remote evidence or an authorization token.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BurnFeed {
    space: SpaceId,
    head: JournalHead,
    confirmed: Option<BurnFeedHead>,
    needs_sync: bool,
    burned: BTreeMap<MessageRef, rtk_proto::BurnNotice>,
    latest_burn: Option<Timestamp>,
    /// One prefix per deletion, regardless of the number of other authority events.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    prefixes: BTreeMap<u64, [u8; 32]>,
}
impl BurnFeed {
    pub fn new(space: SpaceId) -> Self {
        Self {
            space,
            head: JournalHead::genesis(Scope::Space(space)),
            confirmed: None,
            needs_sync: true,
            burned: BTreeMap::new(),
            latest_burn: None,
            prefixes: BTreeMap::new(),
        }
    }
    pub fn space(&self) -> SpaceId {
        self.space
    }
    pub fn journal_head(&self) -> JournalHead {
        self.head
    }
    /// Last confirmed coverage, retained as a rollback floor when a driver changes the
    /// member projection's private hash namespace (PRD §8.5).
    pub fn confirmed_head(&self) -> Option<&BurnFeedHead> {
        self.confirmed.as_ref()
    }
    /// Resume an atomic snapshot loaded from the endpoint's trusted store. The driver decodes
    /// it using storage limits: a complete history is not limited to one network frame.
    /// Catch-up still requires a newly verified complete signed head.
    pub fn resume(mut feed: Self) -> Result<Self, Error> {
        if feed.head.scope != Scope::Space(feed.space) {
            return Err(Error::Invalid("saved feed scope mismatch"));
        }
        feed.needs_sync = true;
        Ok(feed)
    }
    /// Restore the saved coverage floor when a replay under new private
    /// journal anchors reaches its end. The new head still needs verification.
    pub fn restore_coverage(&mut self, old: BurnFeedHead) -> Result<(), Error> {
        if old.space != self.space || self.confirmed.is_some() {
            return Err(Error::Invalid("unexpected burn coverage floor"));
        }
        self.confirmed = Some(old);
        self.needs_sync = true;
        Ok(())
    }
    /// Compare the same prefix even if this member has advanced further. An
    /// old local snapshot without the positions cannot attest a historical prefix.
    pub fn burn_checkpoint(&self, position: u64) -> Option<FeedHead> {
        if position > self.head.position || self.prefixes.len() != self.burned.len() {
            return None;
        }
        let hash = self
            .prefixes
            .range(..=position)
            .next_back()
            .map_or([0; 32], |(_, h)| *h);
        Some(FeedHead { position, hash })
    }

    fn remember(
        &mut self,
        position: u64,
        target: MessageRef,
        notice: rtk_proto::BurnNotice,
    ) -> Result<(), Error> {
        let previous = self.prefixes.last_key_value().map_or([0; 32], |(_, h)| *h);
        let next =
            rtk_proto::tagged_digest("ratatoskr.burn-prefix/1", &(previous, position, &notice))?;
        self.prefixes.insert(position, next);
        self.burned.insert(target, notice);
        Ok(())
    }

    pub fn notice(&self, target: &MessageRef) -> Option<&rtk_proto::BurnNotice> {
        self.burned.get(target)
    }

    /// Feed every authority entry, in order, including non-burn entries. Publication belongs
    /// after the independent journal's durable acknowledgment; this pure function does no I/O.
    /// Proof-less legacy entries advance as notices without deletion effects (PRD §8.5–§8.6).
    pub fn apply(
        &mut self,
        entry: &JournalEntry,
        tombstone: Option<&VerifiedTombstone>,
        force_mls_update: bool,
    ) -> Result<Option<BurnEffects>, Error> {
        self.apply_with_decoder(entry, tombstone, force_mls_update, |bytes| {
            Ok(rtk_codec::from_slice_with_limits(
                bytes,
                crate::DECODE_LIMITS,
            )?)
        })
    }

    /// Infrastructure domains decode their journal envelope through its owning crate.
    /// The decoder sees the exact chained body, and must validate its domain bindings.
    pub fn apply_with_decoder(
        &mut self,
        entry: &JournalEntry,
        tombstone: Option<&VerifiedTombstone>,
        force_mls_update: bool,
        decode: impl FnOnce(&[u8]) -> Result<AuthorityEvent, Error>,
    ) -> Result<Option<BurnEffects>, Error> {
        let next = rtk_proto::verify_chain(&self.head, std::slice::from_ref(entry))
            .map_err(|_| Error::Contradicted("authority feed gap or fork"))?;
        let event = decode(entry.body())?;
        if event.scope() != self.head.scope {
            return Err(Error::Invalid("authority event belongs to another scope"));
        }
        let effects = if let AuthorityEvent::Burn(notice) = event {
            let target = MessageRef {
                space: notice.space,
                seq: notice.seq,
                header_digest: notice.header_digest,
            };
            require(
                !self.burned.contains_key(&target),
                "duplicate global burn event",
            )?;
            let effects = if let Some(t) = tombstone {
                require(t.notice()? == notice, "burn notice/tombstone mismatch")?;
                self.latest_burn =
                    Some(self.latest_burn.map_or(t.record().statement.time, |old| {
                        old.max(t.record().statement.time)
                    }));
                Some(BurnEffects::for_tombstone(t, force_mls_update)?)
            } else {
                None
            };
            self.remember(next.position, target, notice)?;
            effects
        } else {
            require(tombstone.is_none(), "tombstone without burn entry")?;
            None
        };
        self.head = next;
        Ok(effects)
    }

    /// Apply an authenticated metadata projection. A legacy notice or a target never held
    /// here may advance the cursor without an authorization token; it never deletes content.
    pub fn apply_record(
        &mut self,
        signed: &Signed<BurnFeedRecord>,
        key: &VerifyingKey,
        tombstone: Option<&VerifiedTombstone>,
        force_mls_update: bool,
    ) -> Result<Option<BurnEffects>, Error> {
        let record = signed.verify(key)?;
        require(
            record.head.scope == self.head.scope
                && Some(record.head.position) == self.head.position.checked_add(1)
                && record.prev_hash == self.head.hash
                && record.head.generation >= self.head.generation,
            "authority feed gap or fork",
        )?;
        let effects = match &record.notice {
            Some(notice) => {
                require(notice.space == self.space, "burn notice scope mismatch")?;
                let target = MessageRef {
                    space: notice.space,
                    seq: notice.seq,
                    header_digest: notice.header_digest,
                };
                require(
                    !self.burned.contains_key(&target),
                    "duplicate global burn event",
                )?;
                if let Some((proof, _)) = &record.proof {
                    proof.verify(key)?;
                    require(
                        proof.statement.notice()? == *notice,
                        "burn proof/notice mismatch",
                    )?;
                }
                let effects = match tombstone {
                    Some(t) => {
                        require(t.notice()? == *notice, "burn notice/tombstone mismatch")?;
                        self.latest_burn =
                            Some(self.latest_burn.map_or(t.record().statement.time, |old| {
                                old.max(t.record().statement.time)
                            }));
                        Some(BurnEffects::for_tombstone(t, force_mls_update)?)
                    }
                    None => None,
                };
                self.remember(record.head.position, target, notice.clone())?;
                effects
            }
            None => {
                require(
                    record.proof.is_none() && tombstone.is_none(),
                    "proof without burn notice",
                )?;
                None
            }
        };
        self.head = record.head;
        Ok(effects)
    }

    /// Only a fully applied, broker-signed head enables catch-up delivery. A regressing sequence,
    /// missing entries, another space, or a date ahead of `now` by more than clocks may differ
    /// never refreshes the gate. The date says how fresh the head is; position and hash say which
    /// one it is.
    pub fn finish_sync(
        &mut self,
        signed: &Signed<BurnFeedHead>,
        key: &VerifyingKey,
        now: Timestamp,
    ) -> Result<(), Error> {
        let head = signed.verify(key)?;
        self.check_head(head.space, &head.journal, head.at, now)?;
        require(
            self.burned.keys().all(|target| target.seq <= head.through),
            "head behind known burn",
        )?;
        if let Some(old) = &self.confirmed {
            // A restore can shorten the message log even with the authority journal
            // intact (§19). Keep the signed high-water mark and close the gate.
            if head.through < old.through {
                self.needs_sync = true;
                return Err(Error::Refused(Outcome::BrokerRecordRegressed));
            }
        }
        self.confirmed = Some(head.clone());
        self.needs_sync = false;
        Ok(())
    }

    /// Whether every authority entry of a space that its broker closed is applied. The last signed
    /// length stays the floor, and the gate stays shut: nothing says how long the log was.
    pub fn finish_closed(
        &mut self,
        signed: &Signed<ClosedFeedHead>,
        key: &VerifyingKey,
        now: Timestamp,
    ) -> Result<(), Error> {
        let head = signed.verify(key)?;
        self.check_head(head.space, &head.journal, head.at, now)?;
        self.needs_sync = true;
        Ok(())
    }

    /// What holds of every signed head, whatever it says of the message log.
    fn check_head(
        &self,
        space: SpaceId,
        journal: &FeedHead,
        at: Timestamp,
        now: Timestamp,
    ) -> Result<(), Error> {
        if space != self.space {
            return Err(Error::Invalid("burn head space mismatch"));
        }
        if journal.position != self.head.position || at.is_ahead_of(now) {
            return Err(Error::Unverifiable("incomplete burn sync or clock skew"));
        }
        require(journal.hash == self.head.hash.0, "burn head fork")?;
        require(
            self.latest_burn.is_none_or(|burned| burned <= at),
            "head behind known burn",
        )?;
        require(
            self.confirmed.as_ref().is_none_or(|old| at >= old.at),
            "burn head regression",
        )
    }

    /// All catch-up burns must be applied and their effects committed before the caller
    /// releases any queued message, including messages whose own target was never held.
    pub fn catch_up_ready(&self) -> bool {
        !self.needs_sync
            && self.confirmed.as_ref().is_some_and(|h| {
                h.journal.position == self.head.position && h.journal.hash == self.head.hash.0
            })
    }

    pub fn check_gate(
        &self,
        action: GatedAction,
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> Result<(), Error> {
        Param::BurnSyncMaxStaleness
            .check(rtk_types::defaults::Value::Duration(max_staleness))
            .map_err(Error::Refused)?;
        let fresh = self.confirmed.as_ref().is_some_and(|head| {
            self.catch_up_ready()
                && head.at.is_fresh(now, max_staleness)
                && match action {
                    GatedAction::Quote { reply } => head.through >= reply,
                    _ => true,
                }
        });
        if fresh {
            Ok(())
        } else {
            Err(Error::Refused(match action {
                GatedAction::Quote { .. } => Outcome::QuoteHiddenSyncRequired,
                _ => Outcome::PolicyInputStale,
            }))
        }
    }
}

/// Bounded, canonical parsing; signatures/authorization are still required by `apply`.
pub fn decode_entry(bytes: &[u8]) -> Result<JournalEntry, Error> {
    Ok(rtk_codec::from_slice_with_limits(
        bytes,
        crate::DECODE_LIMITS,
    )?)
}
