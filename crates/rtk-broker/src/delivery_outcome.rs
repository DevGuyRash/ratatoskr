//! The broker's transport handoff, serialized with global burns (§8.5). A handoff commits
//! before bytes leave the sequencer; later burns cannot authorize a retry. This is per device,
//! unlike the endpoint's principal-wide read/dispatch claims in `RecipientCopy`.

use std::collections::BTreeSet;

use rtk_retention::copy::CopyState;
use rtk_types::{DeviceId, MessageRef, Seq};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeliveryHistory {
    pub(crate) target: MessageRef,
    pub(crate) delivered: BTreeSet<DeviceId>,
    pub(crate) burned: bool,
}

impl DeliveryHistory {
    pub(crate) fn new(target: MessageRef) -> Self {
        Self {
            target,
            delivered: BTreeSet::new(),
            burned: false,
        }
    }

    pub(crate) fn state(&self, device: DeviceId) -> CopyState {
        match (self.delivered.contains(&device), self.burned) {
            (false, false) => CopyState::Sequenced,
            (true, false) => CopyState::Delivered,
            (false, true) => CopyState::BurnedBeforeDelivery,
            (true, true) => CopyState::Burned,
        }
    }
}

pub(crate) fn key(seq: Seq) -> rtk_proto::DedupKey {
    crate::wire::state_key("delivery-history", &seq.0.to_be_bytes())
}

/// Each recipient decision is immutable; a burn snapshots the set once into its journal.
pub(crate) fn recipient_key(seq: Seq, device: DeviceId) -> rtk_proto::DedupKey {
    let mut bytes = seq.0.to_be_bytes().to_vec();
    bytes.extend_from_slice(device.as_bytes());
    crate::wire::state_key("delivered-recipient", &bytes)
}

pub(crate) fn candidates_key(seq: Seq) -> rtk_proto::DedupKey {
    crate::wire::state_key("delivery-candidates", &seq.0.to_be_bytes())
}
