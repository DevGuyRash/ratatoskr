//! Durable metadata sources for §9.3. Register zero holds the last position.
//! Both transaction types serialize updates under the same space fence.
use crate::{ApplyTxn, DedupKey, SequencedTxn, StateTable, StoreError, StoreResult};
use rtk_types::{
    AttemptId, DeviceId, Generation, LinkId, MessageRef, PrincipalId, RequestId, Timestamp,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub enum Action {
    Delivered(MessageRef),
    Reported(MessageRef, rtk_proto::SendAudit),
    JoinDecision(RequestId, PrincipalId),
    LinkCreated { link: LinkId, exports_content: bool },
    ExternalDelivery(AttemptId),
}

#[derive(Serialize, Deserialize)]
pub struct Observation {
    pub action: Action,
    pub actor: DeviceId,
    pub at: Timestamp,
    pub generation: Generation,
}

pub fn key(position: u64) -> DedupKey {
    let mut bytes = b"ratatoskr.audit.observation/1".to_vec();
    bytes.extend_from_slice(&position.to_be_bytes());
    DedupKey(rtk_crypto::sha256(&bytes))
}

impl Observation {
    fn writes(self, last: Option<Vec<u8>>) -> StoreResult<[(DedupKey, Vec<u8>); 2]> {
        let last = match last {
            None => 0,
            Some(bytes) => u64::from_be_bytes(
                bytes
                    .try_into()
                    .map_err(|_| StoreError::Invalid("audit position".into()))?,
            ),
        };
        let next = last
            .checked_add(1)
            .ok_or(StoreError::Refused(rtk_types::Outcome::Overloaded))?;
        let row = rtk_codec::to_vec(&self).map_err(|e| StoreError::Invalid(e.to_string()))?;
        Ok([(key(next), row), (key(0), next.to_be_bytes().to_vec())])
    }

    pub async fn record(self, tx: &mut impl SequencedTxn) -> StoreResult<()> {
        let last = tx.get(StateTable::Registers, key(0)).await?;
        for (key, value) in self.writes(last)? {
            tx.put(StateTable::Registers, key, value).await?;
        }
        Ok(())
    }

    pub async fn apply(self, tx: &mut impl ApplyTxn) -> StoreResult<()> {
        let last = tx.get_sequenced(StateTable::Registers, key(0)).await?;
        for (key, value) in self.writes(last)? {
            tx.put_sequenced(StateTable::Registers, key, value).await?;
        }
        Ok(())
    }
}
