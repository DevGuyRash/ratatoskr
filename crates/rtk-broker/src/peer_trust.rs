//! Witnessed KT inputs for explicit peering (§18.1). The operator pins the log and witness
//! policy independently of the peer. A peer supplies only checkpoints and consistency proofs.

use rtk_types::{Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{BrokerError, BrokerResult};

/// An org's witnessed KT checkpoint and the operator-pinned trust used to verify it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerKt {
    /// Pinned transparency-log origin.
    pub origin: String,
    /// Pinned log signing key.
    pub log_key: rtk_kt::TransparencyPublicKey,
    /// Independently configured witnesses and quorum.
    pub witnesses: rtk_kt::WitnessPolicy,
    /// The most recently obtained checkpoint, including actual witness cosignatures.
    pub checkpoint: rtk_kt::CheckpointNote,
}

impl PeerKt {
    pub(crate) fn verify(
        &self,
        previous: Option<&rtk_kt::CheckpointNote>,
        consistency: &[u8],
        now: Timestamp,
    ) -> BrokerResult<rtk_kt::FreshHead> {
        self.witnesses
            .validate()
            .map_err(|error| BrokerError::from_outcome(&error))?;
        match rtk_kt::evaluate_freshness(
            &self.checkpoint,
            previous,
            consistency,
            &self.witnesses,
            now,
            rtk_types::defaults::KT_MAX_STALENESS,
            &self.origin,
            &self.log_key,
        )
        .map_err(|error| BrokerError::from_outcome(&error))?
        {
            rtk_kt::KtFreshness::Fresh(head) => Ok(head),
            rtk_kt::KtFreshness::Contradicted { .. } => {
                Err(BrokerError::from_outcome(&rtk_kt::KtError::Contradicted))
            }
            _ => Err(BrokerError::refused(Outcome::PolicyInputStale)),
        }
    }
}
