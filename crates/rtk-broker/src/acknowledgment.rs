//! Acknowledgments of `after-ack` messages (PRD §8.4, §8.6).
//!
//! The trigger fires when every recipient endpoint has acknowledged: each device that was a
//! member when the message was sequenced, still is one, is in its audience and does not belong to
//! its sender. A device that left cannot hold the burn up, and one that joined later never got the
//! message. The sequencer keeps the signed receipts beside the message and publishes them in the
//! log when they are complete, so that every member can check the burn that follows.
use std::collections::{BTreeMap, BTreeSet};

use rtk_proto::{Receipt, Signed};
use rtk_types::{BurnTrigger, DeviceId, MessageRef, Seq};

use crate::error::BrokerResult;
use crate::wire::{LogRecord, Recipient, Roster, ViewClass, classify, state_key};

/// The acknowledgments of one message, by the device that signed each.
pub(crate) type Acknowledgments = BTreeMap<DeviceId, Signed<Receipt>>;

pub(crate) fn key(seq: Seq) -> rtk_proto::DedupKey {
    state_key("acknowledgments", &seq.0.to_be_bytes())
}

/// The log entry that publishes a message's complete acknowledgments: one per message.
pub(crate) fn notice_key(target: MessageRef) -> BrokerResult<rtk_proto::DedupKey> {
    Ok(rtk_proto::DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.broker.acknowledged",
        &target,
    )?))
}

/// Register history is sealed. Collect acknowledgments for state writes too, since
/// members may need them to retire the previous write (§6.13).
pub(crate) fn recipients(record: &LogRecord, seq: Seq, roster: &Roster) -> BTreeSet<DeviceId> {
    let LogRecord::Message(message) = record else {
        return BTreeSet::new();
    };
    let header = &message.header.statement;
    if header.kind != rtk_types::Kind::State
        && !header
            .burn_class
            .triggers
            .triggers()
            .contains(&BurnTrigger::AfterAck)
    {
        return BTreeSet::new();
    }
    audience(record, seq, roster)
}

/// The same audience applies to ceiling reports, including messages without AfterAck.
pub(crate) fn audience(record: &LogRecord, seq: Seq, roster: &Roster) -> BTreeSet<DeviceId> {
    let LogRecord::Message(message) = record else {
        return BTreeSet::new();
    };
    let header = &message.header.statement;
    let sender_slot = message.sender_slot.unwrap_or(header.sender_device);
    let sender = roster
        .members
        .get(&sender_slot)
        .map(|entry| entry.principal);
    roster
        .members
        .iter()
        .filter(|(device, entry)| {
            **device != sender_slot
                && Some(entry.principal) != sender
                && matches!(
                    classify(
                        record,
                        seq,
                        Recipient {
                            slot: **device,
                            device: entry.certificate.statement.device,
                            principal: entry.principal,
                            joined_at: entry.joined_at,
                            until: None,
                        }
                    ),
                    ViewClass::Message(_) | ViewClass::Joined(_)
                )
        })
        .map(|(device, _)| *device)
        .collect()
}

/// A sender's other devices do not owe a delivery or acknowledgment.
pub(crate) fn principals<'a>(
    roster: &Roster,
    recipients: impl IntoIterator<Item = &'a DeviceId>,
    sender: DeviceId,
) -> BTreeSet<rtk_types::PrincipalId> {
    let author = roster.members.get(&sender).map(|member| member.principal);
    recipients
        .into_iter()
        .filter_map(|id| roster.members.get(id).map(|member| member.principal))
        .filter(|principal| Some(*principal) != author)
        .collect()
}
