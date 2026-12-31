//! The broker's transport handoff, serialized with global burns (§8.5). A handoff commits
//! before bytes leave the sequencer; later burns cannot authorize a retry. This is per device,
//! unlike the endpoint's principal-wide read/dispatch claims in `RecipientCopy`.

use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Signed};
use std::collections::{BTreeMap, BTreeSet};

use rtk_retention::copy::CopyState;
use rtk_types::{DeviceId, MessageRef, PrincipalId, Seq, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeliveryHistory {
    pub(crate) target: MessageRef,
    pub(crate) delivered: BTreeSet<DeviceId>,
    pub(crate) burned: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) wake_denied: bool,
    // Keep transport handoff separate from signed observations (§9.2).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    received: BTreeMap<PrincipalId, Timestamp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    acknowledged: BTreeMap<PrincipalId, Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) claim: Option<(DeviceId, Signed<Receipt>)>,
}

impl DeliveryHistory {
    pub(crate) fn new(target: MessageRef) -> Self {
        Self {
            target,
            delivered: BTreeSet::new(),
            burned: false,
            wake_denied: false,
            received: BTreeMap::new(),
            acknowledged: BTreeMap::new(),
            claim: None,
        }
    }

    pub(crate) fn sign_burn(
        &mut self,
        sender: DeviceId,
        header: &rtk_proto::PublicHeader,
        at: Timestamp,
        key: &rtk_crypto::SigningKey,
        ceiling: Option<(Timestamp, BTreeSet<PrincipalId>)>,
    ) -> crate::BrokerResult<()> {
        let mut receipt = Receipt::new(
            ReceiptKind::Burned,
            ReceiptSubject::Message(self.target),
            Issuer::Broker(rtk_proto::BrokerId::from_key(&key.verifying_key())),
            at,
        )?;
        if header.file_commitment.is_some() {
            receipt = receipt.with_files_remaining()?;
        }
        if let Some((deadline, audience)) = ceiling {
            let outcomes = audience
                .into_iter()
                .filter_map(|principal| {
                    let delivered = self
                        .received
                        .get(&principal)
                        .is_some_and(|at| *at < deadline);
                    let acknowledged = self
                        .acknowledged
                        .get(&principal)
                        .is_some_and(|at| *at < deadline);
                    rtk_retention::copy::expiry_outcome(delivered, acknowledged)
                        .map(|outcome| (principal, outcome))
                })
                .collect();
            receipt = receipt.with_expiry(outcomes)?;
        }
        self.received.clear();
        self.acknowledged.clear();
        self.claim = Some((sender, Signed::sign(receipt, key)?));
        Ok(())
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

pub(crate) fn audience_key(seq: Seq) -> rtk_proto::DedupKey {
    crate::wire::state_key("expiry-audience", &seq.0.to_be_bytes())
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
    expected: crate::journal::SpaceState,
) -> crate::BrokerResult<(BurnInputs, DeliveryHistory)> {
    use rtk_store::StateTable;
    // A second holder may have sequenced a hold or a new role projection since
    // authorization. Check here and again under the journal append fence.
    let state_key = crate::journal::space_state_key();
    let state = tx.get(StateTable::Registers, state_key).await?;
    if state.as_deref().map(crate::wire::decode).transpose()? != Some(expected) {
        return Err(crate::BrokerError::refused(rtk_types::Outcome::CasConflict));
    }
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
        (state_key, state),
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

/// Only signed reports for the exact live message reach here. Use broker arrival time,
/// so retries and a backdated device clock cannot rewrite the ceiling snapshot.
pub(crate) async fn observe<T: rtk_store::SequencedTxn>(
    tx: &mut T,
    target: MessageRef,
    principal: PrincipalId,
    kind: ReceiptKind,
    now: Timestamp,
) -> crate::BrokerResult<()> {
    use rtk_store::StateTable;
    let key = key(target.seq);
    let mut history = tx
        .get(StateTable::Registers, key)
        .await?
        .map(|bytes| crate::wire::decode::<DeliveryHistory>(&bytes))
        .transpose()?
        .unwrap_or_else(|| DeliveryHistory::new(target));
    if history.burned || history.target != target {
        return Ok(());
    }
    let times = match kind {
        ReceiptKind::DeliveredToEndpoint => &mut history.received,
        ReceiptKind::AcknowledgedByAgent | ReceiptKind::AcknowledgedByEndpoint => {
            &mut history.acknowledged
        }
        _ => return Ok(()),
    };
    if times.insert(principal, now).is_none() {
        tx.put(StateTable::Registers, key, crate::wire::encode(&history)?)
            .await?;
    }
    Ok(())
}
