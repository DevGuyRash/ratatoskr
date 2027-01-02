//! The custodian's two local APIs (§7.11, §17.5): the **ingest API**, served only to a local
//! creator, and the **use API**, served only to the gate. Each frame on either socket is the
//! RCE encoding of one call or answer; the core messages are `rtk-proto`'s custodian protocol,
//! wrapped here with the authenticated context the custodian needs. No call or answer carries a
//! secret value, except the raw value frames that follow a `Put` on the ingest socket and go
//! nowhere but the custodian.
use crate::state::{CellKind, UseLedgerEntry};
use rtk_crypto::{VerifyingKey, X25519Public};
use rtk_policy::CapabilityRoot;
use rtk_proto::{
    CeremonyConfirmation, IngestRequest, RelayRequest, ReserveRequest, SecretPayload, Signed,
    UseRequest, UseResult,
};
use rtk_secrets::CellId;
use rtk_secrets::policy::UsePolicy;
use rtk_types::{
    ControllerSeparation, EnforcementClass, Generation, Outcome, PrincipalId, SecretHandle,
    SecretHandleId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

/// Largest call frame either socket accepts (the value itself streams separately).
pub const MAX_CALL_BYTES: usize = rtk_ipc::MAX_FRAME_SIZE;

/// Largest stdout and stderr of one confined tool run that its pass-through session collects,
/// scrubs and returns (§7.11 advisory scrubbing). Scrubbed, it stays within twice this, so the
/// run's reply fits one frame.
pub const MAX_TOOL_OUTPUT: usize = 64 * 1024;

/// The constant `sealed` output a use returns when its result is withheld (a twin-gated read
/// whose primary and twin persistently disagree, §7.11 MRA-2). It carries nothing about the
/// value.
pub const SEALED: &[u8] = b"sealed";

/// How the value reached `rtk secret put` (§7.11: never an argument).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueSource {
    /// The controlling terminal with echo off.
    Terminal,
    /// Standard input.
    Stdin,
    /// A file.
    File,
}

/// The exact policy and byte count shown before local entry (§7.11).
#[derive(PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPreview {
    pub space: rtk_types::SpaceId,
    pub display_name: String,
    pub expires: Timestamp,
    pub policy: UsePolicy,
    pub value_len: u64,
    /// The one bridge this custodian's operator set it up for, if they did (§17.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<crate::ServedBridge>,
}

/// The local creator's authenticated context on the ingest socket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatorContext {
    /// The creating principal (bound to the connection's client token by the supervisor).
    pub principal: PrincipalId,
    /// Its capability root from KT; the policy token must verify under it.
    pub root: CapabilityRoot,
    /// Where the value came from, for the exposure list.
    pub source: ValueSource,
    /// The platform classifier reports an agent running unconfined as the same OS user.
    pub unconfined_same_user_agent: bool,
}

/// What `generate` creates inside the custodian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GenerateSpec {
    /// An Ed25519 signing key; only its public key leaves the custodian.
    Ed25519SigningKey,
    /// A random token of this many bytes, hex-encoded, to register with a service; it is used
    /// only through the policy's uses.
    Token {
        /// Random bytes (16 to 64).
        bytes: u8,
    },
    /// A random MAC key of 32 bytes.
    MacKey,
}

impl GenerateSpec {
    /// Whether this creates a value of `kind`: a signing key for a signing or SSH key, a token
    /// for a token, password or opaque value, a MAC key for a MAC key.
    pub fn creates(&self, kind: rtk_types::SecretKind) -> bool {
        use rtk_types::SecretKind;
        match self {
            Self::Ed25519SigningKey => matches!(kind, SecretKind::SigningKey | SecretKind::SshKey),
            Self::MacKey => kind == SecretKind::MacKey,
            Self::Token { .. } => matches!(
                kind,
                SecretKind::Token | SecretKind::Password | SecretKind::Opaque
            ),
        }
    }
}

/// Credential text that crosses the creator channel to the custodian, such as an authorization
/// code or a PKCE verifier: zeroized when dropped, never shown by `Debug`, and serialized only
/// as a field of an ingest call (see `secret_text`).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(zeroize::Zeroizing<String>);
impl SecretText {
    /// The text, for the one call that sends it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl From<String> for SecretText {
    fn from(text: String) -> Self {
        Self(zeroize::Zeroizing::new(text))
    }
}
impl From<&str> for SecretText {
    fn from(text: &str) -> Self {
        Self::from(text.to_owned())
    }
}
impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretText(..)")
    }
}
/// The one serialized form of a [`SecretText`]: a field of an ingest call, which crosses only
/// the creator channel to the custodian, whose receiver holds each frame in zeroizing memory.
/// The type itself is not `Serialize`, so nothing else can embed it in a serialized value.
mod secret_text {
    use super::SecretText;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(text: &SecretText, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(text.expose())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SecretText, D::Error> {
        String::deserialize(deserializer).map(SecretText::from)
    }
    pub mod option {
        use super::SecretText;
        use serde::{Deserialize, Deserializer, Serializer};

        pub fn serialize<S: Serializer>(
            text: &Option<SecretText>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match text {
                Some(text) => serializer.serialize_some(text.expose()),
                None => serializer.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<SecretText>, D::Error> {
            Option::<String>::deserialize(deserializer).map(|text| text.map(SecretText::from))
        }
    }
}

/// What `exchange` asks an issuer for (§7.11 "exchange": the custodian performs the issuance
/// itself through the network policy; the value is seen by the issuer and the custodian only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeSpec {
    /// The issuer's token endpoint (HTTPS, through rtk-net's network policy).
    pub token_url: String,
    /// The OAuth client identifier.
    pub client_id: String,
    /// An authorization code obtained by the creator's browser (single-use).
    #[serde(with = "secret_text")]
    pub code: SecretText,
    /// The redirect URI the code was issued for.
    pub redirect_uri: String,
    /// The PKCE code verifier, if the code was issued with a challenge.
    #[serde(with = "secret_text::option")]
    pub code_verifier: Option<SecretText>,
    /// For a twin (MRA-2): the twin's own request and a second code from the same account and
    /// scope; the custodian mints both and arms twin gating.
    pub twin: Option<Box<TwinExchange>>,
    /// The endpoint's journaled attempt for this E3 creation (§10.6 row 9).
    pub attempt_id: rtk_types::AttemptId,
    /// Its external idempotency key.
    pub ext_key: rtk_proto::ExtKey,
    /// The issuer's endpoint that closes this key, where it offers one ([`crate::settle`]). The
    /// exchange then carries the key in its `Idempotency-Key` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_url: Option<String>,
}

/// How a journaled call ended, by the custodian's own record ([`crate::settle`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum AttemptReport {
    /// It was answered.
    Done {
        /// For an `exchange`, what it created. Of a use, nothing that it returned.
        created: Option<Box<IngestAnswer>>,
    },
    /// An issued credential has since been revoked at its issuer.
    ExchangeRevoked,
    /// The webhook adapter returned the sink's HTTP status. An answer alone is not delivery.
    Webhook {
        /// Only the status, never the sink's response body.
        status: u16,
    },
    /// The destination refused a use or exchange and nothing took effect.
    Refused(Outcome),
    /// A charged answer is stored here. Whoever asked for it gets the same bytes by making the
    /// call again under its key, and nothing more is charged (§7.11 CI-4′).
    Kept {
        /// When the secret's policy ends, and with it every release.
        until: rtk_types::Timestamp,
    },
    /// This custodian has not admitted a call of this principal under the key.
    Absent,
    /// This custodian does not know.
    Unknown,
}

/// What an issuer said about a closed key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExchangeEnd {
    /// It had issued a credential, and revoked it.
    Revoked,
    /// It issued nothing under the key and will not.
    NeverIssued,
    /// It said nothing that settles the exchange.
    Unknown,
}

/// The twin half of an exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwinExchange {
    /// The twin secret's metadata and policy.
    pub request: IngestRequest,
    /// The second authorization code.
    #[serde(with = "secret_text")]
    pub code: SecretText,
    /// Its PKCE verifier.
    #[serde(with = "secret_text::option")]
    pub code_verifier: Option<SecretText>,
}

/// Calls on the ingest socket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IngestCall {
    /// `rtk secret put`: exactly `request.value_len` bytes of value follow in raw frames.
    Put {
        /// The creator.
        creator: CreatorContext,
        /// The secret's metadata and policy.
        request: IngestRequest,
    },
    /// Create the value inside the custodian.
    Generate {
        /// The creator.
        creator: CreatorContext,
        /// The secret's metadata and policy.
        request: IngestRequest,
        /// What to generate.
        spec: GenerateSpec,
    },
    /// Obtain the value from an issuer.
    Exchange {
        /// The creator.
        creator: CreatorContext,
        /// The secret's metadata and policy.
        request: IngestRequest,
        /// The issuance.
        spec: ExchangeSpec,
    },
    /// The separate authorization ceremony that makes an import usable (CI-3′).
    Activate {
        /// The creator.
        creator: CreatorContext,
        /// The pending secret.
        handle: SecretHandleId,
        /// The confirmation from the creator's confirming device.
        confirmation: Signed<CeremonyConfirmation>,
        /// That device's key, from KT.
        device_key: VerifyingKey,
        /// The controller grants the confirming device rendered with the activation.
        grants: Vec<rtk_secrets::policy::SignedGrant>,
    },
}

/// Answers on the ingest socket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)] // one answer per frame; boxing would buy nothing
pub enum IngestAnswer {
    /// Sealed: the payload of the `secret` message, and who saw the value before sealing.
    Sealed {
        /// The secret message payload.
        payload: SecretPayload,
        /// The exposure set for the path used, in words.
        exposure: Vec<String>,
        /// For `generate`: the public part (a public key), never the value.
        public: Option<Vec<u8>>,
        /// A twin sealed by the same exchange.
        twin: Option<SecretPayload>,
    },
    /// The uniform acknowledgment of a cross-register import: usable only after `Activate`.
    PendingActivation {
        /// The exposure set for the path used.
        exposure: Vec<String>,
    },
    /// A custody backup was opened with the recovery key (§7.9): the custodian adopts its
    /// identity and holds its secrets again when it next starts.
    Restored {
        /// The custodian identity restored.
        custodian: X25519Public,
    },
    /// Refused with a typed outcome.
    Refused(Outcome),
}

/// Authenticated facts the endpoint supplies when it hands the custodian a received secret
/// message: the creator's capability root from KT, and for a sequenced budget the key of the
/// space's sequencer that signs spend-register winners.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptFacts {
    /// Original maker signature over a repaired S1 envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<Box<rtk_proto::SecretRepair>>,
    /// Required with a creator-sealed S1 policy for another space.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standing: Option<Box<Signed<rtk_proto::SecretProof>>>,
    /// The creator's capability root.
    pub creator_root: CapabilityRoot,
    /// The secret's space.
    pub space: rtk_types::SpaceId,
    /// The space sequencer's key, for sequenced budgets.
    pub sequencer: Option<VerifyingKey>,
    /// How the value was created (the handle's creation-path label).
    pub origin: rtk_proto::IngestOrigin,
    /// KT-authenticated statement keys of the custodians that relayed it, by custodian key.
    pub relay_signers: Vec<(X25519Public, VerifyingKey)>,
    /// For an import from another device: the creator's separate activation ceremony (CI-3′),
    /// confirmed on its confirming device over [`crate::ingest::activation_digest`].
    pub activation: Option<DeviceActivation>,
    /// For a secret received from someone else: the root of the tokens this recipient mints for
    /// its own uses. `None` when the creator's own endpoint hands over its secret.
    #[serde(default)]
    pub recipient_root: Option<CapabilityRoot>,
    /// This device's custodian had this generation before. One that does not hold it now lost what
    /// it recorded of its uses, and gives none of them back (§7.11 "Restoration cannot re-spend").
    #[serde(default)]
    pub held_before: bool,
}

/// The activation ceremony that makes an import from another device usable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceActivation {
    /// The confirmation from the creator's confirming device.
    pub confirmation: Signed<CeremonyConfirmation>,
    /// That device's key, from KT.
    pub device_key: VerifyingKey,
}

/// Effective authority and other domain decisions the gate supplies with each use. For a use the
/// gate can only lose availability by lying here: policy, budgets, ledgers and passports are the
/// custodian's own checks (§7.11 zero-trust table, "breached gate"). For a relay the recipient also supplies independent evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateFacts {
    /// §14.3: the durable rtk-delivery reservation for this provider call. The gate owns its
    /// budget store; the custodian enforces its cap and returns provider usage for settlement.
    pub model_reservation: Option<crate::model::ModelReservation>,
    /// The caller's principal kind from identity evaluation.
    pub caller_is_agent: bool,
    /// The enforcement class on this path of use (§12.6).
    pub enforcement: EnforcementClass,
    /// Effective authority for the operation (§12.1).
    pub authority_allowed: bool,
    /// Required approvals are present.
    pub approvals_satisfied: bool,
    /// No andon is engaged in scope (§14.5).
    pub andon_clear: bool,
    /// What the authority feed and the identity journals revoked: token identifiers, and the
    /// identifiers of the revoked principals and devices among those a secret descends from.
    pub revoked: Vec<Vec<u8>>,
    /// When that feed was current.
    pub revocation_as_of: Timestamp,
    /// A controller grant for pass-through or a high-value write, with its evidence.
    pub grant: Option<GrantFacts>,
    /// A person's yes to the [`AuthorityChange`] this one request makes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<Box<crate::change::ChangeApproval>>,
}

/// A request that changes who may do what at its destination (§7.11 ORP b): everything in it that
/// decides what it does. A person confirms exactly this, once for each request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityChange {
    /// The operation's name in the service's published model.
    pub operation: String,
    pub method: String,
    pub path: String,
    pub headers: std::collections::BTreeMap<String, String>,
    pub body: String,
}
impl AuthorityChange {
    /// More than a person can read is not put before one.
    pub const MAX: usize = 32 * 1024;
    pub fn digest(&self) -> Result<[u8; 32], rtk_proto::ProtoError> {
        rtk_proto::tagged_digest("ratatoskr.secret.authority-change/1", self)
    }
}

/// A controller grant and the identity facts that authenticate its signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantFacts {
    /// The signed grant.
    pub grant: rtk_secrets::policy::SignedGrant,
    /// The creator's native controller key, in its original wire form.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "rtk_codec::present"
    )]
    pub key: Option<VerifyingKey>,
    /// The controller from the verified directory for a WebAuthn grant, instead of a native key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<Box<rtk_proto::KeyMaterial>>,
    /// The signer is a human controller.
    pub human: bool,
    /// The controller set's separation class.
    pub separation: ControllerSeparation,
    /// Signed on a user-verified device.
    pub user_verified: bool,
    /// Inside a completed ceremony.
    pub ceremony_completed: bool,
}

/// The space sequencer's signed statement that a conditional spend-register write won its slot
/// (§6.13, §7.11 `sequenced`). The custodian verifies it with the sequencer key it accepted the
/// secret with before deserializing the reservation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterWin {
    /// The handle.
    pub handle: SecretHandleId,
    /// The winning write's sequence.
    pub seq: Seq,
    /// The RCE-encoded `rtk_secrets::budget::WonReservation` the register authority produced.
    #[serde(with = "serde_bytes")]
    pub reservation: Vec<u8>,
}

impl rtk_proto::Statement for RegisterWin {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.secret.register-win",
            rtk_crypto::KeyClass::Broker,
        )
    }
}

/// One `secret.use`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseCall {
    /// The use passport: the request signed by the attested cell key.
    pub passport: Signed<UseRequest>,
    /// The current capability token for the policy, holder-bound to the cell key.
    #[serde(with = "serde_bytes")]
    pub token: Vec<u8>,
    /// The gate's domain decisions.
    pub facts: GateFacts,
    /// The document a crypto adapter operation consumes (bound by `content_sha256`).
    pub content: Option<serde_bytes::ByteBuf>,
    /// The journal's receipt for the attempt an E2 or E3 use names, with what opens it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<Box<rtk_proto::custody::AttemptProof>>,
    /// Which of a confined tool's requests this is for. The custodian's own session sets it from
    /// what it took in; no gate can.
    #[serde(skip)]
    pub taken_in: Option<[u8; 32]>,
    /// Always `None` for a use: a sequenced use's winner is the one this custodian proved by
    /// replaying the creating space itself (`ReplayReserve`); any supplied winner is refused.
    pub register: Option<Signed<RegisterWin>>,
}

/// The answer to a use: `rtk-proto`'s result, the signed use-ledger entry the endpoint posts to
/// the space, and for a sequenced budget the reservation to make before calling again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseAnswer {
    /// Done or refused.
    pub result: UseResult,
    /// The use-ledger record of this use or refusal.
    pub ledger: Option<Signed<UseLedgerEntry>>,
    /// The use waits for its spend-register winner: reserve (`PrepareReserve`, publish,
    /// `ReplayReserve`), then repeat the call with the same passport.
    pub reserve: Option<ReserveRequest>,
    /// The custodian refused this use at admission, or deferred it for a reservation, with no
    /// earlier attempt bound to its key: nothing was sent to the destination for it. Only then
    /// may a provider reservation be released (spec 12 §4.3); any other refusal, including a
    /// failure after a call, says nothing about the destination.
    #[serde(default)]
    pub before_call: bool,
    /// The journaled attempt is retryable under its original key after a
    /// proved transport failure before the first request byte (§10.2).
    #[serde(default)]
    pub retry_ready: bool,
}
impl UseAnswer {
    /// Whether this answer leaves open whether the use's external effect happened (§10.2). The
    /// custodian says `outcome-unknown` once a request may have taken effect; any other refusal
    /// says that none did, which it has on its own record too.
    pub fn in_doubt(&self) -> bool {
        matches!(
            self.result,
            UseResult::Refused(Outcome::OutcomeUnknown { .. })
        )
    }
}

/// `secret.relay`. The recipient's custodian key, class, role and consent are what the gate read
/// from KT and the recipient; the custodian cannot check them, and one that stands apart from its
/// gate relays nothing (`capability-absent`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCall {
    /// Canonical surface intent for durable submission on the endpoint.
    pub intent: [u8; 32],
    pub after: rtk_types::Seq,
    /// The target device, KT entry and signed acceptance for a separate custodian.
    pub evidence: Option<Box<crate::KeyEvidence>>,
    /// The relay request (`narrowing` is the RCE [`RelayNarrowing`]).
    pub request: RelayRequest,
    /// The relaying principal.
    pub caller: PrincipalId,
    /// The relayer's capability token (rights `secret:share`), holder-bound to `holder`.
    #[serde(with = "serde_bytes")]
    pub token: Vec<u8>,
    /// The token holder key the relayer proved.
    pub holder: [u8; 32],
    /// The gate's facts.
    pub facts: GateFacts,
    /// The recipient's consent to receive it (§12.9).
    pub consent: bool,
    /// Who approved exactly this relay, where the policy names who may (§6.9).
    pub approved_by: Option<PrincipalId>,
    /// Verified current role membership when the target is a role.
    pub role_membership_verified: bool,
    /// The recipient custodian's class and basis, from its KT conformance (§25 F2).
    pub recipient_custody: rtk_types::CustodianClass,
    /// The recipient custodian's attested basis.
    pub recipient_attested: bool,
    /// The recipient's enforcement class.
    pub recipient_enforcement: EnforcementClass,
    /// The recipient is an agent principal.
    pub recipient_is_agent: bool,
}

/// A reveal (§7.11 `reveal`, §20.1): the creator's policy must permit it, and the recipient's
/// separate device must have confirmed exactly this reveal to its ephemeral key. The custodian
/// verifies that confirmation itself; the gate supplies the device key from KT and, for a
/// `controller` reveal, the creator controller's grant with its evidence. A custodian that stands
/// apart from its gate takes no key on that word: it checks `evidence` against what root pinned,
/// and without pins reveals nothing (`capability-absent`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealCall {
    /// The secret.
    pub handle: SecretHandleId,
    /// Its `secret` message, held here for the reveal if it is not held already.
    pub payload: SecretPayload,
    /// The authenticated facts for holding it.
    pub accept: AcceptFacts,
    /// Whom it is revealed to.
    pub recipient: PrincipalId,
    /// The confirming device of that principal.
    pub device: rtk_types::DeviceId,
    /// The key that device generated for this reveal; the value is sealed to it.
    pub reveal_key: X25519Public,
    /// The current capability token for the policy, holder-bound to `holder`.
    #[serde(with = "serde_bytes")]
    pub token: Vec<u8>,
    /// The token holder key.
    pub holder: [u8; 32],
    /// The gate's facts. Their `grant` is unused here: a reveal carries `grants`.
    pub facts: GateFacts,
    /// The creator controller's reveal grants the confirming device rendered and signed over:
    /// one statement, each signed by a distinct key of the current controller set, as many as
    /// the set's use threshold needs (the gate counts them against the set; §12.9).
    pub grants: Vec<GrantFacts>,
    /// The confirming device's signed confirmation of the reveal digest.
    pub confirmation: Signed<CeremonyConfirmation>,
    /// That device's key, from KT.
    pub device_key: VerifyingKey,
    /// Whose key that is, for a custodian that does not take it from its gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Box<crate::KeyEvidence>>,
}

/// The child policy a relay asks for. The custodian checks that it is the parent intersected with
/// the narrowing, and carries the creator's own signature of the root policy on to the recipient.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayNarrowing {
    /// The child's policy metadata.
    pub child: UsePolicy,
}

/// One sequenced position of the space for the private spend-register proof: its sequencing
/// annotation, and the member message or broker notice it names. Debug shows presence only;
/// dropping it clears a `state` message's opening.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReserveProofItem {
    pub annotation: rtk_proto::SignedAnnotation,
    pub body: ReserveProofBody,
    /// Where the sequencer replaced the key that signed the annotation: what shows that this key
    /// had vouched for the position before (§7.6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vouched: Vec<rtk_broker::cut::CutProof>,
}
/// A member message, with the exact padded plaintext opening of a `state` message, or a broker
/// notice's canonical encoding.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReserveProofBody {
    Message {
        header: Box<rtk_proto::SignedHeader>,
        opening: Option<serde_bytes::ByteBuf>,
    },
    Notice(serde_bytes::ByteBuf),
}
impl ReserveProofItem {
    /// The borrowed form the spend-register verifier reads.
    pub fn borrowed(&self) -> rtk_secrets::sealed_register::SealedRegisterItem<'_> {
        use rtk_secrets::sealed_register::{SealedRegisterBody, SealedRegisterItem};
        SealedRegisterItem {
            annotation: &self.annotation,
            body: match &self.body {
                ReserveProofBody::Message { header, opening } => SealedRegisterBody::Message {
                    header: header.as_ref(),
                    opening: opening.as_ref().map(|bytes| bytes.as_slice()),
                },
                ReserveProofBody::Notice(encoded) => SealedRegisterBody::Notice(encoded),
            },
        }
    }
}
impl std::fmt::Debug for ReserveProofItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("ReserveProofItem");
        debug.field("seq", &self.annotation.statement.seq);
        match &self.body {
            ReserveProofBody::Message { opening, .. } => debug.field("opened", &opening.is_some()),
            ReserveProofBody::Notice(_) => debug.field("notice", &true),
        };
        debug.finish_non_exhaustive()
    }
}
impl Drop for ReserveProofItem {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let ReserveProofBody::Message {
            opening: Some(bytes),
            ..
        } = &mut self.body
        {
            bytes.as_mut_slice().zeroize();
        }
    }
}

/// How far this custodian has verified the space, and the slot this passport's use won.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReserveProgress {
    pub through: Seq,
    pub winner: Option<rtk_secrets::budget::SpendStamp>,
}

/// Sealed transfer and retry binding committed with the debit (§7.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCopy {
    pub request: rtk_types::RequestId,
    pub intent: [u8; 32],
    pub binding: [u8; 32],
    pub seq: u64,
    pub handle: SecretHandle,
    pub generation: rtk_types::Generation,
    pub payload: Option<SecretPayload>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayLookup {
    Request(rtk_types::RequestId),
    Entry(u64),
}

/// The endpoint's verified recovery cut. A projection never grants a use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendCut {
    pub principal: PrincipalId,
    pub handle: SecretHandleId,
    pub source: rtk_types::SpaceId,
    pub destination: rtk_types::SpaceId,
    pub anchor: Seq,
    pub commitment: [u8; 32],
}

/// Private result for the local recipient. No secret or command is returned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendReview {
    pub through: Seq,
    pub remaining: Option<u64>,
    pub unknown: Vec<Seq>,
    /// Local use records only. A binding identifies work for reconciliation,
    /// never whether that work completed.
    pub attempts: Vec<(Seq, rtk_types::AttemptId)>,
}

/// Calls on the use socket (the gate only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)] // one call per frame; boxing would buy nothing
pub enum GateCall {
    /// Independent partner list judgment at this custodian (§18.1).
    PartnerStatus,
    RetireReplaced {
        handle: rtk_types::SecretHandleId,
        generation: rtk_types::Generation,
        creator: rtk_types::PrincipalId,
        client_id: Option<String>,
        /// Try the old value at every destination it had until all of them have refused it for
        /// this long, the time the issuer says a revocation takes to spread.
        propagation: Option<rtk_types::DurationMs>,
        /// The space the secret lives in and its policy now: whoever reads its ledger is told what
        /// the issuer confirmed.
        tell: Option<Box<(SpaceId, UsePolicy)>>,
    },
    /// What the creator's custodian, whose statement key this is, signed of the issuer's word about
    /// a generation that was held here ([`crate::LedgerEvent::IssuerConfirmed`]).
    IssuerConfirmed {
        entry: Box<Signed<UseLedgerEntry>>,
        key: VerifyingKey,
    },
    Recovery {
        handle: rtk_types::SecretHandleId,
        generation: rtk_types::Generation,
        creator: rtk_types::PrincipalId,
    },
    /// The authenticated daemon reserves local entry at its remote custodian (§7.11).
    /// Only the custodian's own ingest listener accepts the value.
    PlanEntry {
        creator: CreatorContext,
        request: IngestRequest,
        expires: Timestamp,
    },
    /// The separate confirmation of that import, after local entry.
    ActivateEntry {
        creator: CreatorContext,
        handle: SecretHandleId,
        confirmation: Signed<CeremonyConfirmation>,
        device_key: VerifyingKey,
        grants: Vec<rtk_secrets::policy::SignedGrant>,
        evidence: crate::ingest::Delivery,
    },
    /// §17.3. Begin the bound use, pausing after TLS until the endpoint checks the source.
    ConnectWebhook {
        call: Box<UseCall>,
        internal: bool,
        source: Option<std::net::IpAddr>,
    },
    /// Release only the connected attempt that asked, once.
    ReleaseWebhook { nonce: [u8; 32], allowed: bool },
    /// §7.11 Only a locally approved recovery key, and never a partitioned slice.
    BackupCustody {
        recovery: X25519Public,
        declaration: String,
        standing: crate::backup::Standing,
    },
    /// §4.5 Remote only. Obtain a public proposal or commit the certifier's signed change.
    RotateCustodian {
        evidence: Box<crate::KeyEvidence>,
        rotations: Vec<rtk_identity::DeviceKeyRotation>,
        rotation: Option<Box<crate::KeyRotation>>,
    },
    /// Interrupt the HTTP exchange of this journaled generation (§14.3). Done means
    /// the transport was signalled, never that the provider stopped or refunded it.
    CancelGeneration {
        attempt: rtk_types::AttemptId,
        ext_key: rtk_proto::ExtKey,
    },
    /// Obtain or repeat this delivery's challenge. Only a signed reply advances it.
    Feed { handle: SecretHandleId },
    /// A scheduled refresh, as distinct from a foreground request for a challenge.
    RefreshFeed { handle: SecretHandleId },
    /// Show the signed changes of a server's keys ([`rtk_broker::KeyNews`]). They prove themselves:
    /// the custodian takes them by its own pins, never on the caller's word.
    FollowKeys(#[serde(with = "serde_bytes")] Vec<u8>),
    /// Show the votes that moved a space from this organization's server to a successor (§18.4).
    Follow {
        space: rtk_types::SpaceId,
        moves: Vec<crate::follow::Moved>,
    },
    /// The endpoint was restored from an earlier state, found at this time (§4.6 step 2): the
    /// slices held until now are discarded.
    EndpointRestored { at: Timestamp },
    /// Refresh a carried gift without granting access to its source journal.
    Standing(Box<Signed<rtk_proto::SecretProof>>),
    ApplyFeed {
        /// Required for a partner page, absent for home.
        admission: Option<Box<Signed<rtk_proto::admission::AdmissionReceipt>>>,
        handle: SecretHandleId,
        #[serde(with = "serde_bytes")]
        snapshot: Vec<u8>,
        /// What the page commits to and does not show. Without it no use is admitted.
        openings: Option<Box<rtk_proto::custody::Openings>>,
    },
    RelayCopy {
        principal: PrincipalId,
        lookup: RelayLookup,
    },
    Redeliver {
        id: [u8; 32],
        next: rtk_crypto::X25519Public,
        proof: Option<Box<crate::KeyEvidence>>,
    },
    Delivered {
        receipt: Signed<rtk_proto::SecretReceipt>,
        proof: Option<Box<crate::KeyEvidence>>,
    },
    /// A sequenced use's checks without its use: every preceding check passes, then the passport
    /// waits for its spend-register winner (§7.11 `sequenced`). `Done` means a winner or an
    /// existing attempt is already held here; the use itself rechecks all of it.
    PreflightReserve(Box<UseCall>),
    /// This custodian's private spend-register progress for an exact preflighted passport.
    ReserveStatus { passport: Signed<UseRequest> },
    /// Sign the reservation of the next slot for an exact preflighted passport; the endpoint
    /// publishes it as an ordinary sealed `state` write (§6.13).
    PrepareReserve { passport: Signed<UseRequest> },
    /// Apply the next gap-free page of the space, with the opening of every `state` message.
    ReplayReserve {
        passport: Signed<UseRequest>,
        terminal: Seq,
        items: Vec<ReserveProofItem>,
    },
    /// Recompute a private register through an appointed checkpoint (§18.4).
    RecoverSpend {
        cut: SpendCut,
        items: Vec<ReserveProofItem>,
    },
    /// Principal-scoped current handle inventory.
    Inventory {
        principal: PrincipalId,
        space: Option<rtk_types::SpaceId>,
    },
    /// Hand over a received `secret` message sealed to this custodian (S1 carry, S2 delivery,
    /// import from another device, a relayed child, or a rotation to a newer generation).
    Accept {
        /// The message payload.
        payload: SecretPayload,
        /// Authenticated facts for it.
        facts: AcceptFacts,
    },
    /// Register an execution cell the sandbox launcher started, or create a veiled cell.
    RegisterCell {
        /// The cell kind.
        kind: CellKind,
        /// The principal it runs for.
        principal: PrincipalId,
        /// Its passport key.
        key: VerifyingKey,
        /// When its attestation lapses.
        valid_until: Timestamp,
        /// Its declared release need in bits (`cell-would-seal`).
        need_bits: u32,
    },
    /// One part of a body that a platform signed and no single call holds, before the use that asks
    /// for the signature's verdict names it by its digest. The parts come in order.
    StageBody {
        digest: [u8; 32],
        size: u32,
        offset: u32,
        #[serde(with = "serde_bytes")]
        part: Vec<u8>,
    },
    /// Destroy a cell at the end of its run budget (CI-2).
    DestroyCell {
        /// The cell.
        cell: CellId,
    },
    /// `secret.use`.
    Use(Box<UseCall>),
    /// Record D3/D4 controller evidence at grant time, without performing or spending a use.
    RecordGrant(Box<UseCall>),
    /// The creator's gate checked the activation and controller threshold.
    /// Record the grants even when no recipient ever uses the secret.
    ActivatedGrants {
        space: rtk_types::SpaceId,
        policy: Box<UsePolicy>,
        grants: Vec<GrantFacts>,
    },
    /// `secret.relay`.
    Relay(Box<RelayCall>),
    /// A sequenced secret's relay before its transfer (§7.11: "first reserves the transferred
    /// number of uses in the register"): every check of the relay, then the signed reservation of
    /// the transferred uses, to publish in the creating space. `Done` when it already won.
    ReserveRelay(Box<RelayCall>),
    /// Apply the next gap-free page of the space for a relay's reservation, named by its child
    /// policy's digest; an empty page reports the progress.
    ReplayRelay {
        /// The relayed secret.
        handle: SecretHandleId,
        /// The child policy's digest.
        child: [u8; 32],
        /// The sequence being proved.
        terminal: Seq,
        /// The space's next positions.
        items: Vec<ReserveProofItem>,
    },
    /// A ceremony-confirmed reveal to the confirming device's key.
    Reveal(Box<RevealCall>),
    /// Revoke a secret: no further uses here.
    Revoke {
        /// The secret.
        handle: SecretHandleId,
    },
    /// Burn a secret: delete its envelope here.
    Burn {
        /// The secret.
        handle: SecretHandleId,
    },
    /// A generation of a secret is over here while the secret itself may go on: delete the
    /// envelope of that generation, or of an older one, and let only a later one in.
    Retire {
        /// The secret.
        handle: SecretHandleId,
        /// The generation that is over.
        generation: Generation,
    },
    /// Discard staging for exactly one installed or abandoned import. Never retire a held value.
    FinishImport {
        /// The secret.
        handle: SecretHandleId,
        /// Only this version of the staged import.
        generation: Generation,
    },
    /// `rtk explain secret`.
    Explain {
        /// The secret.
        handle: SecretHandleId,
    },
    /// Read the installed, reviewed adapter classes without planning or invoking a use.
    AdapterClasses { operations: Vec<(String, String)> },
    /// The class each proposed use may be granted at under the reviews recorded here.
    AdmissibleClasses {
        uses: Vec<rtk_secrets::policy::UseClause>,
    },
    /// Metadata with a page starting at this inclusive sequence.
    ExplainPage { handle: SecretHandleId, after: u64 },
    /// Signed uses still awaiting durable enqueue by this principal.
    Unposted { principal: PrincipalId, after: u64 },
    /// Compare this principal's own use history with its declaration (§2 P2).
    UsedDestinations {
        principal: PrincipalId,
        space: SpaceId,
    },
    /// The endpoint has durably queued these ledger sequence numbers.
    Queued {
        principal: PrincipalId,
        sequences: Vec<u64>,
    },
    /// The use ledger of a secret from a sequence number on.
    Ledger {
        /// The secret.
        handle: SecretHandleId,
        /// First sequence number to return.
        after: u64,
    },
    /// The custodian's signed conformance statement (§25 F2).
    Conformance,
    /// The endpoint has installed the credential or ended the handle. Drop the recovery
    /// envelopes, retaining the attempt and its binding (§10.6).
    RetireExchange {
        /// The principal that requested the exchange.
        principal: PrincipalId,
        /// The original secret.
        handle: SecretHandleId,
        /// The key of the exchange.
        ext_key: rtk_proto::ExtKey,
    },
    /// How the call a principal made under this external key ended (§10.2). It calls nobody.
    Attempted {
        /// Who made the call.
        principal: PrincipalId,
        /// The key it was journaled under.
        ext_key: rtk_proto::ExtKey,
    },
    /// The current §3.9 rollback anchor verdict, independent of any handle.
    VQuorum,
    /// What this custodian finds of the conditions its guarantees depend on (§3.9), for the
    /// secrets a principal holds here.
    Assurance {
        principal: PrincipalId,
        space: Option<rtk_types::SpaceId>,
    },
    /// Classify every proposed use before the creator signs the policy (§25 F2).
    Classify {
        uses: Vec<rtk_secrets::policy::UseClause>,
        evidence: rtk_secrets::custody::CapabilityEvidence,
    },
    /// A gate refused the request before journaling. No token, parameters or effect.
    RecordDenial(Box<Signed<UseRequest>>),
}
impl GateCall {
    /// Whether this call puts a value into the custodian's care or uses one there, for which a
    /// custodian on another machine has to be SC-1 (§7.11). Reading what it holds, and ending it,
    /// need no class.
    pub fn needs_class(&self) -> bool {
        !matches!(
            self,
            Self::Feed { .. }
                | Self::RefreshFeed { .. }
                | Self::ApplyFeed { .. }
                | Self::Follow { .. }
                | Self::EndpointRestored { .. }
                | Self::FollowKeys(_)
                | Self::Inventory { .. }
                | Self::UsedDestinations { .. }
                | Self::Explain { .. }
                | Self::ExplainPage { .. }
                | Self::Ledger { .. }
                | Self::Unposted { .. }
                | Self::Queued { .. }
                | Self::Classify { .. }
                | Self::AdapterClasses { .. }
                | Self::AdmissibleClasses { .. }
                | Self::CancelGeneration { .. }
                | Self::PartnerStatus
                | Self::Conformance
                | Self::VQuorum
                | Self::Assurance { .. }
                | Self::Attempted { .. }
                | Self::RetireExchange { .. }
                | Self::ReserveStatus { .. }
                | Self::RecoverSpend { .. }
                | Self::Revoke { .. }
                | Self::Burn { .. }
                | Self::Retire { .. }
                | Self::FinishImport { .. }
                | Self::DestroyCell { .. }
                | Self::StageBody { .. }
        )
    }
}

/// Answers on the use socket.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum GateAnswer {
    PartnerStatus {
        listed: bool,
        refused: Option<Outcome>,
    },
    Recovery(rtk_secrets::registry::RecoveryDisclosure, Vec<String>),
    /// A single-use reference to the policy awaiting local entry.
    Entry(rtk_types::RequestId),
    /// Only the sealed payload and public metadata can return from activation.
    Activated(Box<IngestAnswer>),
    CustodyBackup(Box<(rtk_proto::CustodyBackup, crate::backup::BackupCoverage)>),
    NextCustodianKey(X25519Public),
    /// The next authority page to carry, including for an empty feed.
    Feed(rtk_proto::endpoint_feeds::FeedQuery),
    RelayCopy(Option<Box<RelayCopy>>),
    Redelivered(rtk_proto::SecretEnvelope),
    /// Private spend-register progress, and this passport's won slot once proven.
    ReserveProgress(ReserveProgress),
    SpendReview(SpendReview),
    /// A reservation signed by this custodian, to publish in the creating space.
    ReserveProposal(Signed<rtk_secrets::sealed_register::SpendProposal>),
    /// Current metadata only.
    Inventory(Vec<(SecretHandle, Generation)>),
    UsedDestinations(Vec<String>),
    AdapterClasses(Vec<Option<(rtk_types::UseClass, rtk_types::EffectClass)>>),
    AdmissibleClasses(Vec<rtk_types::UseClass>),
    /// The handle a delivered secret shows.
    Accepted(SecretHandle),
    /// A cell's attestation bytes for its passports.
    Cell {
        /// The cell.
        cell: CellId,
        /// The attestation its passports carry.
        #[serde(with = "serde_bytes")]
        attestation: Vec<u8>,
    },
    /// Done.
    Done,
    /// A use's answer.
    Use(UseAnswer),
    /// The durable, signed grant ledger entry.
    Grant(Signed<UseLedgerEntry>),
    /// A relay's child secret.
    Relayed {
        /// The child `secret` message payload.
        child: Box<SecretPayload>,
        /// Uses transferred.
        transferred: u64,
        /// The ledger record of the relay.
        ledger: Signed<UseLedgerEntry>,
    },
    /// A revealed value sealed to the confirming device's key, and the ledger record of it.
    Revealed {
        /// The value, sealed to the reveal key; only the confirming device can open it.
        envelope: rtk_proto::SecretEnvelope,
        /// The use-ledger record of the reveal.
        ledger: Signed<UseLedgerEntry>,
    },
    /// What `rtk explain secret` shows.
    Explained(Box<crate::lifecycle::Explanation>),
    /// Use-ledger entries.
    Ledger(Vec<Signed<UseLedgerEntry>>),
    /// The conformance statement.
    Conformance(Signed<crate::conformance::ConformanceStatement>),
    /// Refused with a typed outcome.
    Refused(Outcome),
    /// How a journaled call ended.
    Attempted(AttemptReport),
    /// Whether the operator-independent rollback bound holds (§3.9).
    VQuorum(bool),
    /// The conditions as they stand.
    Assurance(Vec<crate::assurance::CustodyFact>),
    Classified(rtk_secrets::custody::CapabilityEvidence),
}

/// The custodian's public identity for KT and the endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodianIdentity {
    /// The HPKE key envelopes are sealed to.
    pub custodian_key: X25519Public,
    /// The key that signs the custodian's statements.
    pub statement_key: VerifyingKey,
    /// The keys it rotated away from, newest first (§4.5): policies may still name one, and
    /// nothing is sealed to it.
    #[serde(default)]
    pub earlier: Vec<X25519Public>,
}

/// The independently released gateway's private channel to its service supervisor (§17.5, B2).
/// Only the supervisor can open the installation link. Publication is per request.
#[derive(Serialize, Deserialize)]
pub struct InstalledUse {
    pub published: Option<[u8; 32]>,
    pub call: GateCall,
}

#[derive(Serialize, Deserialize)]
pub struct InstalledReply {
    pub identity: CustodianIdentity,
    /// Digest accepted by both service checks, before key transparency publication.
    pub verified: Option<[u8; 32]>,
    pub answer: GateAnswer,
}
