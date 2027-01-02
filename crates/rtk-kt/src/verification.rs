//! Authenticated comparisons and sticky verification state (§7.7).
//!
//! MLS commit/admission/lock validation is rtk-mls/rtk-identity's; burn authorization is
//! rtk-retention's; reservations and custodian ordinals are rtk-secrets/rtk-custodian's. Raw
//! digests from those domains are not accepted here as proof of attribution.

use crate::{CheckpointNote, KtError, TransparencyPublicKey, WitnessPolicy, evaluate_freshness};
use rtk_crypto::VerifyingKey;
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, Checkpoint,
    DeliveryAnnotation, DeviceCertificate, Proposal, Signed,
};
use rtk_types::{DeviceId, DurationMs, Generation, PrincipalId, Seq, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonArtifacts {
    pub checkpoint: Signed<Checkpoint>,
    pub kt_checkpoint: CheckpointNote,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationState {
    Verified {
        at: Timestamp,
    },
    Unchecked,
    Stale {
        last_verified: Option<Timestamp>,
    },
    Contradicted {
        evidence: Box<ContradictionEvidence>,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContradictionKind {
    BrokerSequence,
    EpochAuthenticator,
    SenderCheckpoint,
    BurnFeed,
    KtInconsistency,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Attribution {
    Device {
        principal: PrincipalId,
        device: DeviceId,
    },
    Broker {
        key: VerifyingKey,
    },
    TransparencyLog {
        origin: String,
        key: TransparencyPublicKey,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
enum ConflictingArtifacts {
    Broker {
        left: Signed<DeliveryAnnotation>,
        right: Signed<DeliveryAnnotation>,
        key: VerifyingKey,
    },
    Members {
        left: ComparisonArtifacts,
        right: ComparisonArtifacts,
        left_device: Box<DeviceCertificate>,
        right_device: Box<DeviceCertificate>,
        same_admission: bool,
    },
    Log {
        left: CheckpointNote,
        right: CheckpointNote,
        key: TransparencyPublicKey,
    },
}
/// Constructed only after checking both signatures. Serialization preserves the actual artifacts,
/// not just hashes or a guessed culprit; an epoch divergence alone has no broker attribution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContradictionEvidence {
    kind: ContradictionKind,
    artifacts: ConflictingArtifacts,
}
impl ContradictionEvidence {
    pub fn kind(&self) -> ContradictionKind {
        self.kind
    }
    pub fn attributed_party(&self) -> Option<Attribution> {
        match &self.artifacts {
            ConflictingArtifacts::Broker { key, .. } => Some(Attribution::Broker { key: *key }),
            ConflictingArtifacts::Log { left, key, .. } => Some(Attribution::TransparencyLog {
                origin: left.head().origin.clone(),
                key: key.clone(),
            }),
            ConflictingArtifacts::Members {
                left_device,
                right_device,
                same_admission: true,
                ..
            } if left_device.device == right_device.device => Some(Attribution::Device {
                principal: left_device.principal,
                device: left_device.device,
            }),
            ConflictingArtifacts::Members { .. } => None,
        }
    }
    pub fn fork_point(&self) -> Option<Seq> {
        match &self.artifacts {
            ConflictingArtifacts::Broker { left, .. } => Some(left.statement.seq),
            ConflictingArtifacts::Members { left, right, .. }
                if matches!(self.attributed_party(), Some(Attribution::Device { .. })) =>
            {
                Some(
                    left.checkpoint
                        .statement
                        .position
                        .min(right.checkpoint.statement.position),
                )
            }
            _ => None,
        }
    }
    pub fn digest(&self) -> Result<[u8; 32], KtError> {
        Ok(rtk_crypto::sha256(&rtk_codec::to_vec(self)?))
    }
    pub fn broker_sequences(
        left: &Signed<DeliveryAnnotation>,
        right: &Signed<DeliveryAnnotation>,
        key: &VerifyingKey,
    ) -> Result<Self, KtError> {
        let a = left.verify(key)?;
        let b = right.verify(key)?;
        // A broker that lost its record and gives a position out again signs under a later
        // generation. Its members hold two histories all the same, also where only the time differs.
        if a.space != b.space || a.seq != b.seq || a.seq.0 == 0 || a.same_item(b) {
            return Err(KtError::Malformed("not conflicting broker sequences"));
        }
        Ok(Self {
            kind: ContradictionKind::BrokerSequence,
            artifacts: ConflictingArtifacts::Broker {
                left: left.clone(),
                right: right.clone(),
                key: *key,
            },
        })
    }
}

pub(crate) fn verify_checkpoint<'a>(
    checkpoint: &'a Signed<Checkpoint>,
    device: &DeviceCertificate,
) -> Result<&'a Checkpoint, KtError> {
    let value = checkpoint.verify(&device.device_key)?;
    if value.signer != device.device {
        return Err(KtError::SignatureInvalid);
    }
    if value
        .chain_heads
        .iter()
        .map(|head| head.sender)
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != value.chain_heads.len()
    {
        return Err(KtError::Malformed("duplicate sender chain"));
    }
    Ok(value)
}

/// Compare authenticated artifacts using device certificates that the caller has already
/// chain-verified and admitted through KT. Certificate authorization belongs to rtk-identity.
#[allow(clippy::too_many_arguments)]
pub fn compare_views(
    previous: &VerificationState,
    left: &ComparisonArtifacts,
    left_device: &DeviceCertificate,
    right: &ComparisonArtifacts,
    right_device: &DeviceCertificate,
    // That of the server that signed the readmission of each side, if it names one.
    sequencers: (&VerifyingKey, &VerifyingKey),
    policy: &WitnessPolicy,
    log_key: &TransparencyPublicKey,
    origin: &str,
    now: Timestamp,
    max_staleness: DurationMs,
) -> Result<VerificationState, KtError> {
    if matches!(previous, VerificationState::Contradicted { .. }) {
        return Ok(previous.clone());
    }
    let a = verify_checkpoint(&left.checkpoint, left_device)?;
    let b = verify_checkpoint(&right.checkpoint, right_device)?;
    if a.space != b.space {
        return Err(KtError::Malformed("comparison space"));
    }
    // A restored device may have lost its own signed history as well as the
    // sequencer's. Different admissions still contradict, but do not by
    // themselves prove that the member equivocated (§4.6, §7.7).
    let same_admission =
        a.verify_readmission(sequencers.0)? == b.verify_readmission(sequencers.1)?;
    for note in [&left.kt_checkpoint, &right.kt_checkpoint] {
        if note.head().origin != origin {
            return Err(KtError::SignatureInvalid);
        }
        note.verify_log_signature(log_key)?;
    }
    let ah = left.kt_checkpoint.head();
    let bh = right.kt_checkpoint.head();
    if ah.size == bh.size && ah.root != bh.root {
        return Ok(VerificationState::Contradicted {
            evidence: Box::new(ContradictionEvidence {
                kind: ContradictionKind::KtInconsistency,
                artifacts: ConflictingArtifacts::Log {
                    left: left.kt_checkpoint.clone(),
                    right: right.kt_checkpoint.clone(),
                    key: log_key.clone(),
                },
            }),
        });
    }
    let chains = |checkpoint: &Checkpoint| {
        checkpoint
            .chain_heads
            .iter()
            .map(|head| (head.sender, (head.position, head.link)))
            .collect::<BTreeMap<_, _>>()
    };
    let kind = if a.epoch == b.epoch && a.epoch_authenticator != b.epoch_authenticator {
        Some(ContradictionKind::EpochAuthenticator)
    } else if a
        .burns
        .zip(b.burns)
        .is_some_and(|(left, right)| left.position == right.position && left.hash != right.hash)
    {
        Some(ContradictionKind::BurnFeed)
    } else if a.position == b.position && chains(a) != chains(b) {
        Some(ContradictionKind::SenderCheckpoint)
    } else {
        None
    };
    if let Some(kind) = kind {
        return Ok(VerificationState::Contradicted {
            evidence: Box::new(ContradictionEvidence {
                kind,
                artifacts: ConflictingArtifacts::Members {
                    left: left.clone(),
                    right: right.clone(),
                    left_device: Box::new(left_device.clone()),
                    right_device: Box::new(right_device.clone()),
                    same_admission,
                },
            }),
        });
    }
    let last_verified = match previous {
        VerificationState::Verified { at } => Some(*at),
        VerificationState::Stale { last_verified } => *last_verified,
        _ => None,
    };
    if a.epoch != b.epoch || a.position != b.position || ah != bh {
        return Ok(VerificationState::Stale { last_verified });
    }
    for note in [&left.kt_checkpoint, &right.kt_checkpoint] {
        if evaluate_freshness(note, None, &[], policy, now, max_staleness, origin, log_key)?
            .require_fresh(now)
            .is_err()
        {
            return Ok(VerificationState::Stale { last_verified });
        }
    }
    Ok(VerificationState::Verified { at: now })
}

/// A later successful comparison never clears authenticated contradiction evidence.
pub fn record_contradiction(state: &mut VerificationState, evidence: ContradictionEvidence) {
    if !matches!(state, VerificationState::Contradicted { .. }) {
        *state = VerificationState::Contradicted {
            evidence: Box::new(evidence),
        };
    }
}
pub fn refresh_state(
    state: &VerificationState,
    now: Timestamp,
    max_age: DurationMs,
) -> VerificationState {
    match state {
        VerificationState::Verified { at } if now < *at || now.saturating_since(*at) > max_age => {
            VerificationState::Stale {
                last_verified: Some(*at),
            }
        }
        _ => state.clone(),
    }
}
pub fn gate_send(
    state: &VerificationState,
    now: Timestamp,
    verified_within: Option<DurationMs>,
) -> Result<(), KtError> {
    match state {
        VerificationState::Contradicted { .. } => Err(KtError::Contradicted),
        VerificationState::Unchecked | VerificationState::Stale { .. }
            if verified_within.is_some() =>
        {
            Err(KtError::VerificationStale)
        }
        VerificationState::Verified { at }
            if verified_within
                .is_some_and(|within| now < *at || now.saturating_since(*at) > within) =>
        {
            Err(KtError::VerificationStale)
        }
        _ => Ok(()),
    }
}

/// Execution (including agreement on the carry-forward checkpoint) is the rtk-sdk/rtk-delivery
/// succession driver. This plan never attributes an MLS or KT divergence to a broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForkResponse {
    /// A single custodian signed two debits for one ordinal (§7.7).
    CustodianRevoked {
        creator: PrincipalId,
        handle: rtk_types::SecretHandleId,
        custodian: rtk_crypto::X25519Public,
    },
    /// Winning reservations overlap without a broker-signed fork proof.
    ConflictingReservations {
        creator: PrincipalId,
        handle: rtk_types::SecretHandleId,
    },
    /// Reinitialize without this principal; the driver must agree on a checkpoint no later
    /// than this pre-fork limit before carrying state forward (E-7.7-9/11).
    MemberReinitialize {
        member: PrincipalId,
        checkpoint: Seq,
    },
    BrokerSuccession {
        broker: VerifyingKey,
        generation: Generation,
        checkpoint: Seq,
    },
}
impl ContradictionEvidence {
    pub fn response(&self) -> Result<ForkResponse, KtError> {
        match (&self.artifacts, self.attributed_party()) {
            (ConflictingArtifacts::Broker { left, key, .. }, _) => {
                Ok(ForkResponse::BrokerSuccession {
                    broker: *key,
                    generation: left.statement.generation,
                    checkpoint: Seq(left
                        .statement
                        .seq
                        .0
                        .checked_sub(1)
                        .ok_or(KtError::Contradicted)?),
                })
            }
            (ConflictingArtifacts::Members { .. }, Some(Attribution::Device { principal, .. })) => {
                Ok(ForkResponse::MemberReinitialize {
                    member: principal,
                    checkpoint: Seq(self
                        .fork_point()
                        .and_then(|point| point.0.checked_sub(1))
                        .ok_or(KtError::Contradicted)?),
                })
            }
            _ => Err(KtError::Contradicted),
        }
    }
}
/// Confirm the exact evidence and response through an authenticated, unexpired ceremony. The
/// conforming-client/channel classification and normative rendering are rtk-sdk/rtkd-core's.
/// The caller must supply a chain-verified, KT-admitted owner device certificate.
pub fn respond_to_fork(
    evidence: &ContradictionEvidence,
    proposal: &Proposal,
    confirmation: Option<&Signed<CeremonyConfirmation>>,
    owner: &DeviceCertificate,
    rendered: &str,
    now: Timestamp,
) -> Result<ForkResponse, KtError> {
    let confirmation = confirmation
        .ok_or(KtError::CeremonyRequired)?
        .verify(&owner.device_key)?;
    let response = evidence.response()?;
    if proposal.class != CeremonyClass::AcknowledgeContradiction
        || proposal.principal != owner.principal
        || proposal.created_at > now
        || proposal.expiry <= now
        || proposal.decision != rtk_codec::to_vec(&(evidence.digest()?, &response))?
        || confirmation.proposal != proposal.id
        || confirmation.class != proposal.class
        || confirmation.decision != CeremonyDecision::Confirm
        || confirmation.device != owner.device
        || confirmation.channel != CeremonyChannel::SeparateDevice
        || confirmation.confirmed_at < proposal.created_at
        || confirmation.confirmed_at >= proposal.expiry
        || confirmation.confirmed_at > now
        || confirmation.rendered != rtk_proto::rendered_digest(proposal, rendered)?
    {
        return Err(KtError::CeremonyRequired);
    }
    Ok(response)
}
