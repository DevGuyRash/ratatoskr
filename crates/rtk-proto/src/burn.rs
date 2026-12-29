//! Burn records (§8.5, §8.6) and checkpoints (§9.1).
//!
//! A global burn is published as a [`BurnNotice`] in the space's burn feed (an authority stream,
//! journal-first). The full [`Tombstone`] keeps the signed header (with its hiding
//! `content_commitment` and `prev_link`), the burn authorization for the trigger that fired, the
//! broker's signature and the time, and never the body or a plaintext hash, so chain
//! verification survives the burn. Deciding whether an authorization is valid is
//! `rtk-retention`'s; this module fixes what each record carries.

use rtk_crypto::StatementClass;
use rtk_types::{DeviceId, Generation, HeaderDigest, MessageRef, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::header::{ChainLink, SignedHeader};
use crate::sign::{Signed, Statement, classes, tagged_digest};

/// Which trigger or event burned a message; selects the authorization form (§8.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BurnTriggerClass {
    /// `at-time`, `after-duration`, or a secret's expiry.
    TimeBased,
    /// `after-ack`.
    AcknowledgmentBased,
    /// `view-once`, `after-n-reads` (recipient-local).
    PerPrincipal,
    /// An explicit burn by a holder of `burn`.
    Explicit,
    /// The ceiling *C*.
    Ceiling,
    /// `on-operational-close`, `on-dispute-close`.
    RequestClose,
    /// `on-space-close`.
    SpaceClose,
}

/// The burn authorization a tombstone carries, one form per trigger class (§8.6, exact table).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BurnAuthorization {
    /// Time-based: the header (in the tombstone) plus the sequencer timestamps.
    TimeBased {
        /// When the message was sequenced.
        sequenced_at: Timestamp,
        /// When the trigger fired by the sequencer's clock.
        fired_at: Timestamp,
    },
    /// Acknowledgment-based: references to the recipients' signed acknowledgments.
    AcknowledgmentBased {
        /// Digests of the signed `acknowledged-by-agent` receipts.
        acknowledgments: Vec<[u8; 32]>,
    },
    /// `view-once`, `after-n-reads`: the recipients' signed view claims (recipient-local).
    PerPrincipal {
        /// Digests of the signed `dispatch-attempted` receipts.
        view_claims: Vec<[u8; 32]>,
    },
    /// Explicit: a signed request from a principal holding `burn`.
    Explicit(Signed<BurnRequest>),
    /// Ceiling: the policy generation in force.
    Ceiling {
        /// The policy generation whose ceiling applied.
        policy_generation: Generation,
    },
    /// Request close: the signed transitions that closed the request and, for dispute close,
    /// the acceptance or lapse record and the end of the window.
    RequestClose {
        /// Digests of the signed state-transition messages' headers.
        transitions: Vec<HeaderDigest>,
        /// The acceptance or lapse record, for `on-dispute-close`.
        acceptance_or_lapse: Option<HeaderDigest>,
        /// The end of the dispute window, for `on-dispute-close`.
        window_end: Option<Timestamp>,
    },
    /// Space close: the signed close statement.
    SpaceClose {
        /// Digest of the signed space-close statement.
        close_statement: [u8; 32],
    },
}

impl BurnAuthorization {
    /// The trigger class this authorization form belongs to.
    pub fn trigger_class(&self) -> BurnTriggerClass {
        match self {
            BurnAuthorization::TimeBased { .. } => BurnTriggerClass::TimeBased,
            BurnAuthorization::AcknowledgmentBased { .. } => BurnTriggerClass::AcknowledgmentBased,
            BurnAuthorization::PerPrincipal { .. } => BurnTriggerClass::PerPrincipal,
            BurnAuthorization::Explicit(_) => BurnTriggerClass::Explicit,
            BurnAuthorization::Ceiling { .. } => BurnTriggerClass::Ceiling,
            BurnAuthorization::RequestClose { .. } => BurnTriggerClass::RequestClose,
            BurnAuthorization::SpaceClose { .. } => BurnTriggerClass::SpaceClose,
        }
    }

    /// The `authorization_ref` a burn notice carries.
    pub fn digest(&self) -> Result<[u8; 32], ProtoError> {
        tagged_digest("ratatoskr.burn-authorization", self)
    }
}

/// An explicit burn request by a holder of `burn` (§8.4), signed by the requester's device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnRequest {
    /// The message to burn.
    pub target: MessageRef,
    /// The requesting device.
    pub requester: DeviceId,
    /// When it was requested.
    pub requested_at: Timestamp,
}

impl Statement for BurnRequest {
    fn statement_class(&self) -> StatementClass {
        classes::BURN_REQUEST
    }
}

/// One entry of the burn feed (§8.5); the full tombstone is retrievable from it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnNotice {
    /// The space.
    pub space: SpaceId,
    /// The burned message's sequence number.
    pub seq: Seq,
    /// The burned message's header digest.
    pub header_digest: HeaderDigest,
    /// Which trigger or event class burned it.
    pub trigger_class: BurnTriggerClass,
    /// Digest of the burn authorization ([`BurnAuthorization::digest`]).
    pub authorization_ref: [u8; 32],
}

/// What survives a burn (§8.6). Broker-signed; never the body, never a plaintext hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// The burned message's sequence number.
    pub seq: Seq,
    /// The sender-signed header, with `prev_link` and `content_commitment`.
    pub signed_header: SignedHeader,
    /// The authorization for the trigger that fired.
    pub burn_authorization: BurnAuthorization,
    /// The burn time.
    pub time: Timestamp,
}

impl Tombstone {
    /// The burned message.
    pub fn message_ref(&self) -> Result<MessageRef, ProtoError> {
        Ok(MessageRef {
            space: self.signed_header.statement.space,
            seq: self.seq,
            header_digest: self.signed_header.digest()?,
        })
    }

    /// The burn-feed entry for this tombstone.
    pub fn notice(&self) -> Result<BurnNotice, ProtoError> {
        Ok(BurnNotice {
            space: self.signed_header.statement.space,
            seq: self.seq,
            header_digest: self.signed_header.digest()?,
            trigger_class: self.burn_authorization.trigger_class(),
            authorization_ref: self.burn_authorization.digest()?,
        })
    }
}

impl Statement for Tombstone {
    fn statement_class(&self) -> StatementClass {
        classes::TOMBSTONE
    }
}

/// A tombstone reduced under `compact-tombstones` once a checkpoint covers its range (§8.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactTombstone {
    /// The sequence number.
    pub seq: Seq,
    /// The sender-chain link the message had.
    pub link: ChainLink,
}

/// A signed sender-chain head inside a checkpoint (§9.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainHead {
    /// The sending device.
    pub sender: DeviceId,
    /// The number of messages in its chain.
    pub position: u64,
    /// The chain's current link.
    pub link: ChainLink,
}

/// A checkpoint (§9.1): signed sender-chain heads and the MLS epoch authenticator, for one space
/// position, signed by the checkpointing device. Two different signed checkpoints for the same
/// position are a fork (§7.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// The space.
    pub space: SpaceId,
    /// The sequence position the checkpoint covers up to.
    pub position: Seq,
    /// The sender chain heads at that position.
    pub chain_heads: Vec<ChainHead>,
    /// The MLS epoch.
    pub epoch: u64,
    /// The MLS epoch authenticator.
    pub epoch_authenticator: [u8; 32],
    /// The signing device.
    pub signer: DeviceId,
    /// The sequencer's evidence of the fresh leaf this signer returned on (§4.6, §7.7).
    /// Covered by the device signature so a relay cannot strip or substitute it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readmission: Option<Box<crate::SignedAnnotation>>,
}

impl Checkpoint {
    /// Identify the replacement commit, when present, using the space's pinned
    /// sequencer key. Redelivery of the same commit is still the same admission.
    pub fn verify_readmission(
        &self,
        sequencer: &rtk_crypto::VerifyingKey,
    ) -> Result<Option<MessageRef>, ProtoError> {
        let Some(proof) = &self.readmission else {
            return Ok(None);
        };
        let item = proof.verify(sequencer)?;
        if item.space != self.space
            || item.readmitted != Some(self.signer)
            || item.seq.0 == 0
            || item.seq > self.position
            || item.epoch >= self.epoch
        {
            return Err(ProtoError::EvidenceMismatch);
        }
        Ok(Some(item.message_ref()))
    }
}

impl Statement for Checkpoint {
    fn statement_class(&self) -> StatementClass {
        classes::CHECKPOINT
    }
}
