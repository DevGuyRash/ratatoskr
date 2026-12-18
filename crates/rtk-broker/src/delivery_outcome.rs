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

/// Handoffs written before aggregate delivery tracking still contribute to the burn snapshot.
pub(crate) fn recipient_key(seq: Seq, device: DeviceId) -> rtk_proto::DedupKey {
    let mut bytes = seq.0.to_be_bytes().to_vec();
    bytes.extend_from_slice(device.as_bytes());
    crate::wire::state_key("delivered-recipient", &bytes)
}

pub(crate) fn candidates_key(seq: Seq) -> rtk_proto::DedupKey {
    crate::wire::state_key("delivery-candidates", &seq.0.to_be_bytes())
}

/// The journal write uses a separate primary transaction. The lease can
/// have another holder, so compare every input before committing the burn.
pub(crate) struct BurnInputs(Vec<(rtk_proto::DedupKey, Option<Vec<u8>>)>);

impl BurnInputs {
    pub(crate) fn validate<T: rtk_store::ApplyTxn>(self, tx: &mut T) -> rtk_store::ApplyFuture<'_> {
        Box::pin(async move {
            for (key, prior) in self.0 {
                if tx
                    .get_sequenced(rtk_store::StateTable::Registers, key)
                    .await?
                    != prior
                {
                    return Err(rtk_store::StoreError::Refused(
                        rtk_types::Outcome::CasConflict,
                    ));
                }
            }
            Ok(())
        })
    }
}

/// Snapshot all committed handoffs under the space fence before a global burn erases queues.
/// Explicit and automatic triggers use this same snapshot; journal replay retains the result.
pub(crate) async fn for_burn<T: rtk_store::SequencedTxn>(
    tx: &mut T,
    target: MessageRef,
) -> crate::BrokerResult<(BurnInputs, DeliveryHistory)> {
    use rtk_store::StateTable;
    let prior = tx.get(StateTable::Registers, key(target.seq)).await?;
    let mut history = prior
        .as_ref()
        .map(|bytes| crate::wire::decode::<DeliveryHistory>(bytes))
        .transpose()?
        .unwrap_or_else(|| DeliveryHistory::new(target));
    let candidates = tx
        .get(StateTable::Registers, candidates_key(target.seq))
        .await?;
    let devices: Vec<DeviceId> = candidates
        .as_deref()
        .map(crate::wire::decode)
        .transpose()?
        .unwrap_or_default();
    let mut inputs = BurnInputs(vec![
        (key(target.seq), prior),
        (candidates_key(target.seq), candidates),
    ]);
    for device in devices {
        let key = recipient_key(target.seq, device);
        let prior = tx.get(StateTable::Registers, key).await?;
        let decision = prior
            .as_deref()
            .map(crate::wire::decode::<MessageRef>)
            .transpose()?;
        if decision == Some(target) {
            history.delivered.insert(device);
        }
        inputs.0.push((key, prior));
    }
    history.burned = true;
    Ok((inputs, history))
}
