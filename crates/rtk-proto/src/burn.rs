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
    /// The author preauthorized this burn in the signed projection header (§8.8).
    Projection(Box<ProjectionProof>),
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
            BurnAuthorization::Explicit(_) | BurnAuthorization::Projection(_) => {
                BurnTriggerClass::Explicit
            }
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

/// The source sequencer reports whether a global burn has occurred in the selection
/// committed by a projector. The destination needs no source header or roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionEnd {
    pub checked_at: Timestamp,
    pub burned: bool,
    pub selection: [u8; 32],
    pub sequencer: rtk_crypto::VerifyingKey,
}

impl Statement for ProjectionEnd {
    fn statement_class(&self) -> StatementClass {
        classes::PROJECTION_END
    }
}

impl ProjectionEnd {
    pub fn selection(salt: [u8; 16], sources: &[MessageRef]) -> Result<[u8; 32], ProtoError> {
        if sources.is_empty()
            || sources.len() > 64
            || sources.iter().any(|s| s.space != sources[0].space)
        {
            return Err(ProtoError::Invalid("projection selection"));
        }
        tagged_digest("ratatoskr.projection-selection", &(salt, sources))
    }

    pub fn grant(
        sequencer: rtk_crypto::VerifyingKey,
        selection: [u8; 32],
        opening: [u8; 16],
    ) -> Result<[u8; 32], ProtoError> {
        tagged_digest(
            "ratatoskr.projection-grant",
            &(sequencer, selection, opening),
        )
    }

    /// Bind the condition to the identity assigned to this draft before signing.
    pub fn for_copy(
        grant: [u8; 32],
        space: SpaceId,
        sender: DeviceId,
        request: rtk_types::RequestId,
        key: crate::IdempotencyKey,
    ) -> Result<[u8; 32], ProtoError> {
        tagged_digest(
            "ratatoskr.projection-copy",
            &(grant, space, sender, request, key),
        )
    }
}

impl ProjectionBinding {
    pub fn grant(&self, sources: &[MessageRef]) -> Result<[u8; 32], ProtoError> {
        ProjectionEnd::grant(
            self.sequencer,
            ProjectionEnd::selection(self.salt, sources)?,
            self.opening,
        )
    }
}

impl ProjectionEnd {
    pub fn check_grant(
        header: &crate::PublicHeader,
        condition: [u8; 32],
    ) -> Result<(), ProtoError> {
        let Some(crate::StateChange::FollowBurn { grant, .. }) = header.claimed_state_change else {
            return Err(ProtoError::Invalid("no projection grant"));
        };
        if header.kind != rtk_types::Kind::External
            || Self::for_copy(
                condition,
                header.space,
                header.sender_device,
                header.request_id,
                header.idempotency_key,
            )? != grant
        {
            return Err(ProtoError::Invalid("unbound projection burn"));
        }
        Ok(())
    }
}

/// The two independent values in a sealed manifest. The source only sees
/// the selection salt. The destination only learns the opening on deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionBinding {
    pub salt: [u8; 16],
    pub opening: [u8; 16],
    pub sequencer: rtk_crypto::VerifyingKey,
}

/// A former sequencer's word for the key that goes on from it in one space (§18.4), so that who
/// holds only a copy can follow a deletion there. It names no space, member or message: `source`
/// is a digest that whoever knows the space can compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencerHandover {
    pub source: [u8; 32],
    pub former: rtk_crypto::VerifyingKey,
    pub successor: rtk_crypto::VerifyingKey,
    pub generation: rtk_types::Generation,
}

impl Statement for SequencerHandover {
    fn statement_class(&self) -> StatementClass {
        classes::SEQUENCER_HANDOVER
    }
}

impl SequencerHandover {
    /// The most changes of server one proof can span.
    pub const MAX: usize = 32;

    pub fn source(space: SpaceId) -> Result<[u8; 32], ProtoError> {
        tagged_digest("ratatoskr.projection-source", &space)
    }
}

/// The source's answer and the opening retained by the destination members.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionProof {
    pub answer: Signed<ProjectionEnd>,
    pub opening: [u8; 16],
    /// From the sequencer named by the copy to the one that answers, oldest first. Empty where
    /// they are the same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handovers: Vec<Signed<SequencerHandover>>,
}

impl ProjectionProof {
    /// Check the original author's condition, never a right held by the relay.
    pub fn authorizes(&self, header: &SignedHeader) -> Result<(), ProtoError> {
        self.check_binding(header)?;
        if !self.answer.statement.burned {
            return Err(ProtoError::Invalid("no global burn"));
        }
        Ok(())
    }

    /// Both positive and negative replies bind the key and selection to one copy.
    pub fn check_binding(&self, header: &SignedHeader) -> Result<(), ProtoError> {
        let selection = self.answer.statement.selection;
        ProjectionEnd::check_grant(
            &header.statement,
            ProjectionEnd::grant(self.origin()?, selection, self.opening)?,
        )
    }

    /// The answer of the sequencer of `space`, which goes on from the key `first`. `handovers` are
    /// all it has, also those from before that key.
    pub fn following(
        answer: Signed<ProjectionEnd>,
        handovers: Vec<Signed<SequencerHandover>>,
        opening: [u8; 16],
        first: &rtk_crypto::VerifyingKey,
        space: SpaceId,
    ) -> Result<Self, ProtoError> {
        let proof = Self {
            answer,
            opening,
            handovers: handovers
                .into_iter()
                .skip_while(|step| step.statement.former != *first)
                .collect(),
        };
        let source = SequencerHandover::source(space)?;
        if proof.origin()? != *first
            || proof
                .handovers
                .iter()
                .any(|step| step.statement.source != source)
        {
            return Err(ProtoError::Invalid("another sequencer"));
        }
        Ok(proof)
    }

    /// The first key of the chain that ends with the signer of the answer. Whoever cannot know the
    /// space can still see that every step is about the same one.
    fn origin(&self) -> Result<rtk_crypto::VerifyingKey, ProtoError> {
        let broken = || ProtoError::Invalid("sequencer handover");
        let signer = self.answer.statement.sequencer;
        self.answer.verify(&signer)?;
        let Some(first) = self.handovers.first() else {
            return Ok(signer);
        };
        if self.handovers.len() > SequencerHandover::MAX {
            return Err(broken());
        }
        let source = first.statement.source;
        let mut key = first.statement.former;
        for step in &self.handovers {
            let next = step.verify(&key)?;
            if next.former != key || next.source != source {
                return Err(broken());
            }
            key = next.successor;
        }
        if key != signer {
            return Err(broken());
        }
        Ok(first.statement.former)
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

/// What the tombstones of a range are to be reduced to: the sequencer proposes it to every device of
/// the space, and it takes effect once each of them has signed for it (§8.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compaction {
    /// The space.
    pub space: SpaceId,
    /// The position up to which the signers applied the log.
    pub through: Seq,
    /// The sender-chain heads there, of the senders that are still in the space. The chain of the
    /// range relies on them once its headers are gone.
    pub chain_heads: Vec<ChainHead>,
    /// What stays of each message, in order.
    pub records: Vec<CompactTombstone>,
}

impl Compaction {
    /// What a device signs that joined at `from`: it answers for what was sequenced after that, and
    /// never needs what was before.
    pub fn statement(&self, from: Seq, signer: DeviceId) -> Result<CompactStatement, ProtoError> {
        let records: Vec<_> = self.records.iter().filter(|r| r.seq > from).collect();
        Ok(CompactStatement {
            space: self.space,
            through: self.through,
            chain_heads: tagged_digest("ratatoskr.compact-heads/1", &self.chain_heads)?,
            from,
            records: tagged_digest("ratatoskr.compact-records/1", &records)?,
            signer,
        })
    }

    /// Whether every record stands once, in order, within the range.
    pub fn is_ordered(&self) -> bool {
        self.records.is_sorted_by(|a, b| a.seq < b.seq)
            && self.records.iter().all(|r| r.seq <= self.through)
    }
}

/// A device's word that it has the log up to `through`, has checked the proof of every deletion after
/// `from` in the list itself, and needs none of them any more (§8.6). It is no [`Checkpoint`]: two
/// devices at one position may have different deletions, and two checkpoints there are a fork.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactStatement {
    /// The space.
    pub space: SpaceId,
    /// The position up to which the signer applied the log.
    pub through: Seq,
    /// Digest of the sender-chain heads there.
    pub chain_heads: [u8; 32],
    /// Where the signer's stay in the space began.
    pub from: Seq,
    /// Digest of the ordered records after `from`.
    pub records: [u8; 32],
    /// The signing device.
    pub signer: DeviceId,
}

impl Statement for CompactStatement {
    fn statement_class(&self) -> StatementClass {
        classes::COMPACTION
    }
}

/// A [`CompactStatement`] with the certificate of the key that signed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactSigner {
    /// The device's certificate then.
    pub certificate: Signed<crate::DeviceCertificate>,
    /// Its statement.
    pub statement: Signed<CompactStatement>,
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

/// Where whoever comes in under a device number that another principal had first is filed in a space.
/// It confers no authority. Every use checks the certificate's full identity.
pub fn qualified_device(principal: rtk_types::PrincipalId, device: DeviceId) -> DeviceId {
    let mut pair = [0; 32];
    pair[..16].copy_from_slice(principal.as_bytes());
    pair[16..].copy_from_slice(device.as_bytes());
    let mut input = Vec::new();
    rtk_codec::write_bytes(&mut input, b"member-slot");
    rtk_codec::write_bytes(&mut input, &pair);
    let mut id = [0; 16];
    id.copy_from_slice(&rtk_crypto::sha256(&input)[..16]);
    DeviceId::from_bytes(id)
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
    /// Digest of applied burn notices through this authority position (§7.7).
    /// Unlike a journal anchor this commits to what the server actually disclosed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burns: Option<crate::FeedHead>,
    /// The chains of members who came in under a device number that somebody else had held before
    /// ([`qualified_device`]). Somebody who joins after the first holder left can't see that there
    /// was one, and would file the chain under the number alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub later_holders: Vec<DeviceId>,
}

impl Checkpoint {
    /// Human comparison of the shared MLS state (§7.6). The signer and message cursor
    /// can differ even for two members who agree on the group and its current epoch.
    pub fn safety_number(&self) -> Result<String, ProtoError> {
        let digest = tagged_digest(
            "ratatoskr.space.epoch-safety-number/1",
            &(self.space, self.epoch, self.epoch_authenticator),
        )?;
        Ok(digest
            .as_chunks::<2>()
            .0
            .iter()
            .take(8)
            .map(|bytes| format!("{:05}", u16::from_be_bytes(*bytes)))
            .collect::<Vec<_>>()
            .join(" "))
    }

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
