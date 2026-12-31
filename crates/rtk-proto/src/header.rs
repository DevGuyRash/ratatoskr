//! The sender-signed public header (§6.3): the fields the broker enforces or needs
//! to route, and nothing else. There is no reply, mention, locator, register-name, or secret
//! field, so none can be filled in by mistake; those live in the sealed body.
//!
//! The header travels as MLS authenticated data: the sender signs it with its device key
//! ([`SignedHeader`]), and the RCE encoding of the signed header is the AAD of the MLS message,
//! so the broker can check and route on it without keys, and any change to it fails decryption.

use std::collections::BTreeSet;

use rtk_crypto::ContentCommitment;
use rtk_types::{
    BurnClass, ClosingWindows, DeviceId, DurationMs, EffectClass, Generation, HeaderDigest, Kind,
    OpClass, PrincipalId, RequestId, RetentionClass, SpaceId, ThreadId, WakeLevel,
};
use serde::{Deserialize, Serialize};

use crate::ProtoError;
use crate::sign::{Signed, Statement, classes, tagged_digest};

/// §9.4 disclosure format, and the commitment domain of a message with files.
pub const FRANKING_VERSION: &str = "rtk.franking/2";

/// A header with its sender device's signature.
pub type SignedHeader = Signed<PublicHeader>;

/// The public header. Field order and names are the PRD's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawHeader")]
pub struct PublicHeader {
    /// The space the message belongs to.
    pub space: SpaceId,
    /// The opaque random thread ID; the broker applies per-thread retention, burn, and
    /// subscription with it. The thread's title is sealed.
    pub thread: ThreadId,
    /// The device that sent it.
    pub sender_device: DeviceId,
    /// The message kind (§6.1).
    pub kind: Kind,
    /// The coarse operation class.
    pub op_class: OpClass,
    /// Request identity.
    pub request_id: RequestId,
    /// The parent request; none for a root request.
    pub parent_request: Option<RequestId>,
    /// The request's lineage digest ([`AncestryDigest::root`], [`AncestryDigest::child`]).
    pub ancestry_digest: AncestryDigest,
    /// Hop count: zero for a root request, the parent's plus one otherwise.
    pub hop_count: u32,
    /// The claim or request-state transition the message claims, if any.
    pub claimed_state_change: Option<StateChange>,
    /// The claim's fencing generation.
    pub claim_generation: Generation,
    /// The padded size of the sealed body plaintext.
    pub size_bucket: SizeBucket,
    /// Who receives it.
    pub audience: Audience,
    /// The wake level the sender asks for (§11.1).
    pub wake_requested: WakeLevel,
    /// Principals to wake: a subset of `audience`, empty when `wake_requested` is `none`.
    pub wake_targets: BTreeSet<PrincipalId>,
    /// The budget the message claims.
    pub budget_claim: Option<BudgetClaim>,
    /// The burn triggers, fixed at send time (§8.4).
    pub burn_class: HeaderBurnClass,
    /// The retention floor and ceiling in force (§8.3).
    pub retention_class: RetentionClass,
    /// The effect class of the operation a request carries (§10.2); none for other kinds.
    pub effect_class: Option<EffectClass>,
    /// The send idempotency key, scoped per sender device, space, and request (§10.1).
    pub idempotency_key: IdempotencyKey,
    /// The franking commitment to the body (§9.4).
    pub content_commitment: ContentCommitment,
    /// Hides and binds the complete ordered file list (§§6.3, 7.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_commitment: Option<[u8; 32]>,
    /// The space policy generation in force.
    pub policy_generation: Generation,
    /// The capability token authorizing the message (§4.10).
    pub capability_ref: Option<CapabilityRef>,
    /// The previous link in the sender's chain (§8.6).
    pub prev_link: ChainLink,
}
impl PublicHeader {
    /// The moderators a report is made to (§9.4); nothing when this is no report made to anybody.
    pub fn reports_to(&self) -> Option<&BTreeSet<PrincipalId>> {
        match (&self.kind, &self.audience) {
            (Kind::Report, Audience::Principals(moderators)) => Some(moderators),
            _ => None,
        }
    }
}

impl PublicHeader {
    /// Check the header's own invariants (§6.3, §6.4): `wake_targets` is empty when
    /// `wake_requested` is `none` and lies within an explicit audience; a root request has hop
    /// count zero and a child at least one; a request names its effect class.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if matches!(
            self.claimed_state_change,
            Some(StateChange::Subscription(_))
        ) && (self.kind != Kind::Control
            || self.op_class != OpClass::Inform
            || self.audience != Audience::ThreadSubscribers
            || self.wake_requested != WakeLevel::None
            || self.file_commitment.is_some()
            || self.budget_claim.is_some()
            || self.parent_request.is_some())
        {
            return Err(ProtoError::HeaderMismatch("thread subscription"));
        }
        if self.wake_requested == WakeLevel::None && !self.wake_targets.is_empty() {
            return Err(ProtoError::Invalid("header: wake targets without a wake"));
        }
        if let Audience::Principals(audience) = &self.audience
            && !self.wake_targets.is_subset(audience)
        {
            return Err(ProtoError::Invalid(
                "header: wake targets outside the audience",
            ));
        }
        match (self.parent_request, self.hop_count) {
            (None, 0) => {}
            (None, _) => return Err(ProtoError::Invalid("header: root request with hops")),
            (Some(_), 0) => return Err(ProtoError::Invalid("header: child request at hop 0")),
            (Some(_), _) => {}
        }
        if let Some(StateChange::Submit(windows)) = self.claimed_state_change
            && (self.kind != Kind::Request || windows.check().is_err())
        {
            return Err(ProtoError::Invalid("header: closing windows"));
        }
        if self.kind == Kind::Request && self.effect_class.is_none() {
            return Err(ProtoError::Invalid(
                "header: request without an effect class",
            ));
        }
        Ok(())
    }

    /// The request this message belongs to: a request itself, or the one that a result, a progress
    /// report or a lifecycle statement is about. A result has a lineage of its own and names the
    /// request it closes as its parent (§6.5).
    pub fn subject_request(&self) -> RequestId {
        match (&self.kind, self.parent_request) {
            (Kind::Request, _) | (_, None) => self.request_id,
            (_, Some(parent)) => parent,
        }
    }

    /// How long the request this header submits can be accepted and disputed (§6.5).
    pub fn closing_windows(&self) -> ClosingWindows {
        match self.claimed_state_change {
            Some(StateChange::Submit(windows)) => windows,
            _ => ClosingWindows::default(),
        }
    }

    /// The canonical header bytes the franking commitment covers: every field except
    /// `content_commitment` itself (§9.4), so the commitment is not circular.
    pub fn commitment_input(&self) -> Result<Vec<u8>, ProtoError> {
        let header = HeaderForCommitment::of(self);
        // A report discloses the file keys, so the signed commitment names the format it is
        // disclosed in. The input for messages without files is unchanged.
        if self.file_commitment.is_some() {
            Ok(rtk_codec::to_vec(&(FRANKING_VERSION, header))?)
        } else {
            Ok(rtk_codec::to_vec(&header)?)
        }
    }
}

impl Statement for PublicHeader {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        classes::HEADER
    }
}

/// Detached from the header, which is already MLS authenticated data (§6.3).
/// The ciphertext changes on re-encryption, while references to the header do not.
const CONTROL_FRAME: rtk_crypto::StatementClass =
    rtk_crypto::StatementClass::new("ratatoskr.control-frame/1", rtk_crypto::KeyClass::Device);

impl Signed<PublicHeader> {
    /// Commit controls are authenticated separately by MLS.
    pub fn binds_ciphertext(&self) -> bool {
        self.statement.kind == Kind::Control && self.statement.op_class != OpClass::Membership
    }

    /// Sign the exact control frame after encryption (§7.7). A device that
    /// cannot open it can still tell whether the sender supplied these bytes.
    pub fn bind_frame(
        &self,
        key: &rtk_crypto::SigningKey,
        frame: &mut Vec<u8>,
    ) -> Result<(), ProtoError> {
        if self.binds_ciphertext() {
            let binding = (self.digest()?, rtk_crypto::sha256(frame));
            frame.extend_from_slice(&key.sign(CONTROL_FRAME, &binding)?.to_bytes());
        }
        Ok(())
    }

    /// The MLS bytes for framing inspection. This does not authenticate them.
    pub fn frame_content<'a>(&self, frame: &'a [u8]) -> Result<&'a [u8], ProtoError> {
        if self.binds_ciphertext() {
            return frame
                .split_last_chunk::<64>()
                .map(|(bytes, _)| bytes)
                .ok_or(ProtoError::HeaderMismatch("missing control binding"));
        }
        Ok(frame)
    }

    /// Check a nonempty delivery or submission and return its MLS bytes.
    pub fn verify_frame<'a>(
        &self,
        key: &rtk_crypto::VerifyingKey,
        frame: &'a [u8],
    ) -> Result<&'a [u8], ProtoError> {
        if !self.binds_ciphertext() {
            return Ok(frame);
        }
        let (bytes, signature) = frame
            .split_last_chunk::<64>()
            .ok_or(ProtoError::HeaderMismatch("missing control binding"))?;
        let binding = (self.digest()?, rtk_crypto::sha256(bytes));
        key.verify(
            CONTROL_FRAME,
            &binding,
            &rtk_crypto::Signature::from_bytes(signature),
        )?;
        Ok(bytes)
    }

    /// The digest that message references, receipts, annotations, and tombstones name.
    pub fn digest(&self) -> Result<HeaderDigest, ProtoError> {
        Ok(HeaderDigest::from_bytes(tagged_digest(
            "ratatoskr.header-digest",
            self,
        )?))
    }

    /// The bytes the MLS message authenticates as its AAD.
    pub fn aad(&self) -> Result<Vec<u8>, ProtoError> {
        Ok(rtk_codec::to_vec(self)?)
    }
}

/// The `burn_class` field: the triggers, and whether the sender chose `hide-until-floor`
/// (§8.3), which the broker must see to delete at the floor.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderBurnClass {
    /// The triggers, sorted.
    pub triggers: BurnClass,
    /// The sender's explicit `hide-until-floor` choice.
    pub hide_until_floor: bool,
}

impl HeaderBurnClass {
    /// Whether any trigger is per-principal (`view-once`, `after-n-reads`): dispatch must be
    /// claimed and recorded durably before injection (§8.4).
    pub fn is_per_principal(&self) -> bool {
        self.triggers
            .triggers()
            .iter()
            .any(|trigger| trigger.is_per_principal())
    }
}

/// The `audience` field.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Audience {
    /// The default: the thread's subscribers.
    #[default]
    ThreadSubscribers,
    /// An explicit subset of principals.
    Principals(BTreeSet<PrincipalId>),
}

impl Audience {
    /// Only a single explicitly addressed principal establishes a unique request target (§6.4).
    pub fn sole_target(&self) -> Option<PrincipalId> {
        match self {
            Self::Principals(ids) if ids.len() == 1 => ids.first().copied(),
            _ => None,
        }
    }
}
/// A claim or request-state transition a message claims (§6.5, §6.6, §14.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StateChange {
    /// Claim a role-addressed request under a lease.
    Claim,
    /// Renew the claim's lease (progress).
    Renew,
    /// Decline a claimed request, returning it to the pool.
    Decline,
    /// Operationally close: completed.
    Complete,
    /// Requester saw a holder when queuing cancellation. The sequenced lease decides (§14.4).
    CancelDescendants,
    /// Holder stopped, or requester saw no holder when queuing cancellation (§14.4).
    Cancel,
    /// Operationally close: dead-lettered.
    DeadLetter,
    /// Conditional burn of this copy only (§8.8). A fresh salt keeps two
    /// public headers from linking copies of the same source selection.
    FollowBurn {
        grant: [u8; 32],
    },
    /// Requester's salted commitment to its sealed acceptance appointment (§6.5).
    Appoint([u8; 32]),
    /// Appointment opening by the sequenced signer for an acceptance or resolution.
    AppointedAccept([u8; 16]),
    AppointedResolve([u8; 16]),
    /// Accept a closed request with evidence.
    Accept,
    /// Dispute a closed, accepted, or lapsed request.
    Dispute,
    /// Resolve a dispute.
    ResolveDispute,
    /// Claim under a caller-selected lease, subject to the broker's ceiling (§14.2).
    ClaimFor(DurationMs),
    /// Renew for at least this long from sequencing time.
    RenewFor(DurationMs),
    /// Close the space (§8.4 `on-space-close`). The signed header that carries it is the signed
    /// close statement: the sequencer acts on it without reading the sealed body.
    CloseSpace,
    /// A sealed role revision, authority snapshot or grant withdrawal. Its sequence and
    /// ciphertext commit together in the authority journal (§12.2, §19).
    AuthorityChange,
    /// Protect existing messages from the policy control onward, before the
    /// new retention envelope reaches the authority journal (§8.3).
    RaiseRetentionFloor(DurationMs),
    /// A sealed role creation, edit or authority replacement (§9.3, §12.2).
    RoleChange,
    /// A request states how long it can be accepted and disputed (§6.5). One without it has the
    /// shipped windows.
    Submit(ClosingWindows),
    /// The sender follows or stops following the header's thread (§6.3, §6.8).
    Subscription(bool),
    /// A sealed approval withdrawal. The approver and audience know which one (§6.9).
    RevokeApproval,
}

/// The duration agreed by the broker and endpoints for an unqualified claim or renewal.
pub const CLAIM_LEASE: DurationMs = DurationMs::from_mins(10);

impl StateChange {
    /// Requested lease on a claim or renewal, including the original unit variants.
    pub fn lease(self) -> Option<DurationMs> {
        match self {
            Self::Claim | Self::Renew => Some(CLAIM_LEASE),
            Self::ClaimFor(lease) | Self::RenewFor(lease) => Some(lease),
            _ => None,
        }
    }

    /// True only when acquiring a new generation.
    pub fn is_claim(self) -> bool {
        matches!(self, Self::Claim | Self::ClaimFor(_))
    }

    /// True only when extending a held generation.
    pub fn is_renewal(self) -> bool {
        matches!(self, Self::Renew | Self::RenewFor(_))
    }

    /// The transitions carried by a progress report (§6.9, §14.2).
    pub fn is_progress(self) -> bool {
        self.is_claim() || self.is_renewal() || self == Self::Decline
    }
}

/// The `size_bucket` field: the padded length, in bytes, of the sealed body plaintext.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct SizeBucket(pub u32);

/// The buckets of a space that chose none (§5).
pub const DEFAULT_SIZE_BUCKETS: [u32; 5] = [256, 1024, 4096, 16_384, 65_536];

impl SizeBucket {
    /// Whether a space can pad to these buckets: ascending powers of two from 256 bytes to 64 KiB.
    /// Nothing smaller hides anything, and an attachment padded to one of these stays within the
    /// chunks it needs anyway.
    pub fn valid(buckets: &[u32]) -> bool {
        !buckets.is_empty()
            && buckets
                .iter()
                .all(|bucket| bucket.is_power_of_two() && (256..=65_536).contains(bucket))
            && buckets.windows(2).all(|pair| pair[0] < pair[1])
    }

    /// The size a plaintext of `len` bytes is padded to: the smallest bucket that holds it, or
    /// the next multiple of the largest one. No buckets leaves the length as it is, for bytes
    /// that stay on this endpoint. `None` when the size does not fit the field.
    pub fn choose(len: usize, buckets: &[u32]) -> Option<SizeBucket> {
        let len = u32::try_from(len).ok()?;
        let Some(largest) = buckets.iter().copied().max() else {
            return Some(SizeBucket(len));
        };
        buckets
            .iter()
            .copied()
            .filter(|bucket| *bucket >= len)
            .min()
            .or_else(|| len.checked_next_multiple_of(largest))
            .map(SizeBucket)
    }
}

/// The `budget_claim` field: the ledger a message spends against and the amount (§14.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetClaim {
    /// The ledger, as the `spend:<ledger>` right names it.
    pub ledger: String,
    /// The claimed amount in the ledger's unit.
    pub amount: u64,
}

/// The `capability_ref` field: the serialized capability token (Biscuit, §4.10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRef(#[serde(with = "serde_bytes")] pub Vec<u8>);

/// A live request's Biscuit names the presenting session key (§4.9–4.10). The
/// device signs its public header and the session signs this presentation, so
/// the executor can verify possession even after the connection has ended.
#[derive(Serialize, Deserialize)]
struct Presentation {
    device: DeviceId,
    key: rtk_crypto::VerifyingKey,
    token: CapabilityRef,
}

impl Statement for Presentation {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.request.presentation/1",
            rtk_crypto::KeyClass::Session,
        )
    }
}

impl CapabilityRef {
    // Zero cannot start a Biscuit protobuf field. Keep raw grants and offline
    // device credentials distinct from an explicitly session-bound presentation.
    const PRESENTATION: &[u8] = b"\0session/1";

    pub fn present(
        self,
        device: DeviceId,
        key: &rtk_crypto::SigningKey,
    ) -> Result<Self, ProtoError> {
        let proof = Signed::sign(
            Presentation {
                device,
                key: key.verifying_key(),
                token: self,
            },
            key,
        )?;
        let mut bytes = Self::PRESENTATION.to_vec();
        bytes.extend(rtk_codec::to_vec(&proof)?);
        Ok(Self(bytes))
    }

    /// The authenticated holder and token. A malformed proof never falls back to
    /// the device key. The broker also compares the key with its actual session.
    pub fn presentation(
        &self,
        device: DeviceId,
    ) -> Result<Option<(rtk_crypto::VerifyingKey, Self)>, ProtoError> {
        let Some(bytes) = self.0.strip_prefix(Self::PRESENTATION) else {
            return Ok(None);
        };
        let proof: Signed<Presentation> = rtk_codec::from_slice(bytes)?;
        proof.verify(&proof.statement.key)?;
        if proof.statement.device != device {
            return Err(ProtoError::EvidenceMismatch);
        }
        Ok(Some((proof.statement.key, proof.statement.token)))
    }

    pub fn has_presentation(&self) -> bool {
        self.0.starts_with(Self::PRESENTATION)
    }
}

/// The send idempotency key (§10.1). Deduplicates the send only, never the effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IdempotencyKey(pub [u8; 16]);

/// The `ancestry_digest` field: the lineage of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AncestryDigest(pub [u8; 32]);

impl AncestryDigest {
    /// The lineage of a root request.
    pub fn root(space: &SpaceId, request: &RequestId) -> Self {
        let mut input = Vec::with_capacity(64);
        rtk_codec::write_bytes(&mut input, b"ratatoskr.ancestry.root");
        rtk_codec::write_bytes(&mut input, space.as_bytes());
        rtk_codec::write_bytes(&mut input, request.as_bytes());
        AncestryDigest(rtk_crypto::sha256(&input))
    }

    /// The lineage of a child of the request whose lineage is `parent`.
    pub fn child(parent: &AncestryDigest, request: &RequestId) -> Self {
        let mut input = Vec::with_capacity(80);
        rtk_codec::write_bytes(&mut input, b"ratatoskr.ancestry.child");
        rtk_codec::write_bytes(&mut input, &parent.0);
        rtk_codec::write_bytes(&mut input, request.as_bytes());
        AncestryDigest(rtk_crypto::sha256(&input))
    }
}

/// A link of a sender's hash chain (§8.6): `L_n = H(L_{n−1} ‖ n ‖ signed_header_n)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChainLink(pub [u8; 32]);

impl ChainLink {
    /// `L_0`, before the sender's first message in the space.
    pub const GENESIS: ChainLink = ChainLink([0; 32]);

    /// `L_n` from `L_{n−1}` (`self`), the message's position `n` in the chain, and its signed
    /// header. The chain commits to signed headers only, never to plaintext.
    pub fn next(&self, n: u64, header: &SignedHeader) -> Result<ChainLink, ProtoError> {
        let mut input = Vec::new();
        rtk_codec::write_bytes(&mut input, b"ratatoskr.chain");
        rtk_codec::write_bytes(&mut input, &self.0);
        rtk_codec::write_uvarint(&mut input, n);
        input.extend_from_slice(&rtk_codec::to_vec(header)?);
        Ok(ChainLink(rtk_crypto::sha256(&input)))
    }
}

/// The header without `content_commitment`, borrowed for encoding.
#[derive(Serialize)]
struct HeaderForCommitment<'a> {
    space: &'a SpaceId,
    thread: &'a ThreadId,
    sender_device: &'a DeviceId,
    kind: &'a Kind,
    op_class: &'a OpClass,
    request_id: &'a RequestId,
    parent_request: &'a Option<RequestId>,
    ancestry_digest: &'a AncestryDigest,
    hop_count: u32,
    claimed_state_change: &'a Option<StateChange>,
    claim_generation: &'a Generation,
    size_bucket: &'a SizeBucket,
    audience: &'a Audience,
    wake_requested: &'a WakeLevel,
    wake_targets: &'a BTreeSet<PrincipalId>,
    budget_claim: &'a Option<BudgetClaim>,
    burn_class: &'a HeaderBurnClass,
    retention_class: &'a RetentionClass,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_commitment: Option<[u8; 32]>,
    effect_class: &'a Option<EffectClass>,
    idempotency_key: &'a IdempotencyKey,
    policy_generation: &'a Generation,
    capability_ref: &'a Option<CapabilityRef>,
    prev_link: &'a ChainLink,
}

impl<'a> HeaderForCommitment<'a> {
    fn of(h: &'a PublicHeader) -> Self {
        HeaderForCommitment {
            space: &h.space,
            thread: &h.thread,
            sender_device: &h.sender_device,
            kind: &h.kind,
            op_class: &h.op_class,
            request_id: &h.request_id,
            parent_request: &h.parent_request,
            ancestry_digest: &h.ancestry_digest,
            hop_count: h.hop_count,
            claimed_state_change: &h.claimed_state_change,
            claim_generation: &h.claim_generation,
            size_bucket: &h.size_bucket,
            audience: &h.audience,
            wake_requested: &h.wake_requested,
            wake_targets: &h.wake_targets,
            budget_claim: &h.budget_claim,
            burn_class: &h.burn_class,
            retention_class: &h.retention_class,
            file_commitment: h.file_commitment,
            effect_class: &h.effect_class,
            idempotency_key: &h.idempotency_key,
            policy_generation: &h.policy_generation,
            capability_ref: &h.capability_ref,
            prev_link: &h.prev_link,
        }
    }
}

/// The decoded form before [`PublicHeader::validate`] runs.
#[derive(Deserialize)]
struct RawHeader {
    space: SpaceId,
    thread: ThreadId,
    sender_device: DeviceId,
    kind: Kind,
    op_class: OpClass,
    request_id: RequestId,
    parent_request: Option<RequestId>,
    ancestry_digest: AncestryDigest,
    hop_count: u32,
    claimed_state_change: Option<StateChange>,
    claim_generation: Generation,
    size_bucket: SizeBucket,
    audience: Audience,
    wake_requested: WakeLevel,
    wake_targets: BTreeSet<PrincipalId>,
    budget_claim: Option<BudgetClaim>,
    burn_class: HeaderBurnClass,
    retention_class: RetentionClass,
    effect_class: Option<EffectClass>,
    idempotency_key: IdempotencyKey,
    content_commitment: ContentCommitment,
    #[serde(default)]
    file_commitment: Option<[u8; 32]>,
    policy_generation: Generation,
    capability_ref: Option<CapabilityRef>,
    prev_link: ChainLink,
}

impl TryFrom<RawHeader> for PublicHeader {
    type Error = ProtoError;

    fn try_from(raw: RawHeader) -> Result<Self, Self::Error> {
        let header = PublicHeader {
            space: raw.space,
            thread: raw.thread,
            sender_device: raw.sender_device,
            kind: raw.kind,
            op_class: raw.op_class,
            request_id: raw.request_id,
            parent_request: raw.parent_request,
            ancestry_digest: raw.ancestry_digest,
            hop_count: raw.hop_count,
            claimed_state_change: raw.claimed_state_change,
            claim_generation: raw.claim_generation,
            size_bucket: raw.size_bucket,
            audience: raw.audience,
            wake_requested: raw.wake_requested,
            wake_targets: raw.wake_targets,
            budget_claim: raw.budget_claim,
            burn_class: raw.burn_class,
            retention_class: raw.retention_class,
            effect_class: raw.effect_class,
            idempotency_key: raw.idempotency_key,
            content_commitment: raw.content_commitment,
            file_commitment: raw.file_commitment,
            policy_generation: raw.policy_generation,
            capability_ref: raw.capability_ref,
            prev_link: raw.prev_link,
        };
        header.validate()?;
        Ok(header)
    }
}
