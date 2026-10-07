//! Ordered burn authority replay, before catch-up delivery or rendering (§8.5).
use crate::{Error, error::require, integrity::VerifiedTombstone, policy::BurnScope};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{AuthorityEvent, FeedHead, JournalEntry, JournalHead, Scope, Signed, Statement};
use rtk_types::{DurationMs, MessageRef, Outcome, Param, Seq, SpaceId, Timestamp, defaults};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatedAction {
    Quote { reply: Seq },
    Egress,
    BridgePost,
    Notify,
    GatewayDerivative,
}

/// Exact deletion obligations to execute in the same transaction as the feed cursor.
/// Content outside these controlled stores is not recallable (see `limits`).
#[derive(Clone, Debug)]
pub struct BurnEffects {
    pub target: MessageRef,
    pub scope: BurnScope,
    pub recipient: Option<rtk_types::PrincipalId>,
    pub remove_plaintext_and_message_keys: bool,
    pub remove_shared_ciphertext: bool,
    pub remove_recipient_queue_entries: bool,
    pub remove_attachment_chunks: bool,
    pub remove_attachment_keys: bool,
    pub remove_search_entries_and_notification_flags: bool,
    pub remove_archive_wrappings: bool,
    pub rotate_archive_epoch: bool,
    pub redact_managed_quotes: bool,
    pub revoke_snapshot_serving: bool,
    pub stop_egress_bridge_notify_retries: bool,
    pub force_mls_update: bool,
}
impl BurnEffects {
    pub fn for_tombstone(t: &VerifiedTombstone, force_mls_update: bool) -> Result<Self, Error> {
        Ok(Self {
            target: t.target()?,
            scope: t.scope(),
            recipient: t.principal(),
            remove_plaintext_and_message_keys: true,
            remove_shared_ciphertext: t.scope() == BurnScope::Global,
            remove_recipient_queue_entries: true,
            remove_attachment_chunks: t.scope() == BurnScope::Global,
            remove_attachment_keys: true,
            remove_search_entries_and_notification_flags: true,
            remove_archive_wrappings: true,
            rotate_archive_epoch: true,
            redact_managed_quotes: true,
            revoke_snapshot_serving: true,
            stop_egress_bridge_notify_retries: true,
            force_mls_update,
        })
    }
}

/// Pure endpoint projection. Its state, returned effects and redaction markers must be saved
/// together. Reconstruct by replaying the durable authority stream before serving a restore.
#[derive(Clone, Debug)]
pub struct BurnFeed {
    space: SpaceId,
    head: JournalHead,
    confirmed: Option<BurnFeedHead>,
    burned: BTreeMap<MessageRef, VerifiedTombstone>,
}
impl BurnFeed {
    pub fn new(space: SpaceId) -> Self {
        Self {
            space,
            head: JournalHead::genesis(Scope::Space(space)),
            confirmed: None,
            burned: BTreeMap::new(),
        }
    }
    pub fn space(&self) -> SpaceId {
        self.space
    }
    pub fn journal_head(&self) -> JournalHead {
        self.head
    }
    pub fn tombstone(&self, target: &MessageRef) -> Option<&VerifiedTombstone> {
        self.burned.get(target)
    }

    /// Feed every authority entry, in order, including non-burn entries. Publication belongs
    /// after the independent journal's durable acknowledgment; this pure function does no I/O.
    pub fn apply(
        &mut self,
        entry: &JournalEntry,
        tombstone: Option<&VerifiedTombstone>,
        force_mls_update: bool,
    ) -> Result<Option<BurnEffects>, Error> {
        let next = rtk_proto::verify_chain(&self.head, std::slice::from_ref(entry))
            .map_err(|_| Error::Contradicted("authority feed gap or fork"))?;
        let event: AuthorityEvent = rtk_codec::from_slice_with_limits(entry.body(), feed_limits())?;
        let effects = if let AuthorityEvent::Burn(notice) = event {
            let t = tombstone.ok_or(Error::Unverifiable("burn authorization missing"))?;
            require(
                notice.space == self.space && t.notice()? == notice,
                "burn notice/tombstone mismatch",
            )?;
            let target = t.target()?;
            require(
                !self.burned.contains_key(&target),
                "duplicate global burn event",
            )?;
            let effects = BurnEffects::for_tombstone(t, force_mls_update)?;
            self.burned.insert(target, t.clone());
            Some(effects)
        } else {
            require(tombstone.is_none(), "tombstone without burn entry")?;
            None
        };
        self.head = next;
        Ok(effects)
    }

    /// Only a fully applied, broker-signed head enables catch-up delivery. A future time,
    /// regressing sequence, missing entries or another space never refreshes the gate.
    pub fn finish_sync(
        &mut self,
        signed: &Signed<BurnFeedHead>,
        key: &VerifyingKey,
        now: Timestamp,
    ) -> Result<(), Error> {
        let head = signed.verify(key)?;
        if head.space != self.space {
            return Err(Error::Invalid("burn head space mismatch"));
        }
        if head.journal.position != self.head.position || head.at > now {
            return Err(Error::Unverifiable("incomplete burn sync or clock skew"));
        }
        require(head.journal.hash == self.head.hash.0, "burn head fork")?;
        if let Some(old) = &self.confirmed {
            require(
                head.through >= old.through && head.at >= old.at,
                "burn head regression",
            )?;
        }
        require(
            self.burned.iter().all(|(target, t)| {
                target.seq <= head.through && t.record().statement.time <= head.at
            }),
            "head behind known burn",
        )?;
        self.confirmed = Some(head.clone());
        Ok(())
    }

    /// All catch-up burns must be applied and their effects committed before the caller
    /// releases any queued message, including messages whose own target was never held.
    pub fn catch_up_ready(&self) -> bool {
        self.confirmed.as_ref().is_some_and(|h| {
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
                && now
                    .checked_since(head.at)
                    .is_some_and(|age| age <= max_staleness)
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
    pub fn check_default_gate(&self, action: GatedAction, now: Timestamp) -> Result<(), Error> {
        self.check_gate(action, now, defaults::BURN_SYNC_MAX_STALENESS)
    }
}

/// Bounded, canonical parsing; signatures/authorization are still required by `apply`.
pub fn decode_entry(bytes: &[u8]) -> Result<JournalEntry, Error> {
    Ok(rtk_codec::from_slice_with_limits(bytes, feed_limits())?)
}
fn feed_limits() -> rtk_codec::Limits {
    rtk_codec::Limits {
        max_size: rtk_proto::MAX_FRAME_LEN,
        max_depth: 32,
        max_seq_len: 65_536,
    }
}
