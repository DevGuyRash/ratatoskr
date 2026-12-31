//! Custodian protocol messages (§7.11, architecture §3.4): use, ingest, relay, and reserve.
//!
//! None of these carries a secret value. A use request names the handle, the use and its
//! parameters; an E2 or E3 use carries the journaled `attempt_id` and the `ext_key`, which the
//! type makes impossible to omit; the custodian refuses such uses without them. Ingest sends the
//! value's metadata here and streams the value itself on the separate ingest socket straight to
//! the custodian, so the endpoint process never receives it.

use rtk_crypto::{HpkeEnvelope, StatementClass, VerifyingKey, X25519Public};
use rtk_types::{
    AttemptId, DeviceId, Generation, Outcome, PrincipalId, RequestId, SecretHandleId, SecretKind,
    Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Deserializer, Serialize};

use crate::ProtoError;
use crate::body::SecretPayload;
use crate::effect::ExtKey;
use crate::sign::{Statement, classes, tagged_digest};

/// The device took custody of this exact seal (§4.5). Only this
/// statement lets an installed giver discard the pending delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretReceipt {
    pub delivery: [u8; 32],
    pub device: DeviceId,
    pub principal: PrincipalId,
}
impl Statement for SecretReceipt {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.secret.receipt", rtk_crypto::KeyClass::Device)
    }
}

/// The recipient device consents to this generation and these uses in this
/// space (§7.11, §12.9). Only an affirmative answer makes this statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAcceptance {
    pub sender: PrincipalId,
    /// The key offered, even if this device certified its successor before answering.
    pub custodian_key: Option<X25519Public>,
    pub creator: PrincipalId,
    pub recipient: PrincipalId,
    pub device: DeviceId,
    pub space: SpaceId,
    pub handle: SecretHandleId,
    pub generation: Generation,
    pub uses: Vec<(String, rtk_types::UseClass)>,
    pub at: rtk_types::Timestamp,
}

impl Statement for SecretAcceptance {
    fn statement_class(&self) -> StatementClass {
        classes::SECRET_ACCEPTANCE
    }
}

/// The effect class a secret use serves, with the journal evidence an external one needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UseEffect {
    /// An E1 operation: nothing is journaled for the use.
    Internal,
    /// An E2 or E3 operation, already journaled by the endpoint.
    Journaled {
        /// E2 or E3.
        class: ExternalClass,
        /// The acknowledged attempt.
        attempt_id: AttemptId,
        /// The external idempotency key for this attempt epoch.
        ext_key: ExtKey,
        /// The generation of the claim it is made under, for outside systems that check fences.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        claim_generation: Option<rtk_types::Generation>,
    },
}

/// The external effect classes (§10.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExternalClass {
    /// External with durable idempotency and lookup.
    E2,
    /// External with reconciliation.
    E3,
}

/// `secret.use{handle, use, parameters}` from the gate to the custodian's use API (§7.11). Signed
/// by the attested cell's ephemeral key, which makes it the use passport: caller-bound proof over
/// the request, a nonce, the policy clause, and the attestation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UseRequest {
    /// The secret.
    pub handle: SecretHandleId,
    /// The use, as the policy names it (`bound:github:get_repo`, `http-header`, …).
    pub use_name: String,
    /// The use's parameters, RCE-encoded per the adapter's schema; never the value.
    #[serde(with = "serde_bytes")]
    pub parameters: Vec<u8>,
    /// The space of the request the use serves.
    pub space: SpaceId,
    /// The request being executed.
    pub request_id: RequestId,
    /// The effect class and, for E2/E3, the journal evidence.
    pub effect: UseEffect,
    /// The policy clause the caller relies on.
    pub clause: String,
    /// A single-use nonce.
    pub nonce: [u8; 32],
    /// The cell key the passport is signed with.
    pub cell_key: VerifyingKey,
    /// The attestation binding the cell key to its cell.
    #[serde(with = "serde_bytes")]
    pub attestation: Vec<u8>,
    /// The caller's own delegate that asked for the use (§12.5), as the caller's gate says. The
    /// use ledger names it. Omitted where the caller asks for itself, which keeps the encoding
    /// passports had before they could name one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<PrincipalId>,
}

impl<'de> Deserialize<'de> for UseRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            handle: SecretHandleId,
            use_name: String,
            #[serde(with = "serde_bytes")]
            parameters: Vec<u8>,
            space: SpaceId,
            request_id: RequestId,
            effect: UseEffect,
            clause: String,
            nonce: [u8; 32],
            cell_key: VerifyingKey,
            #[serde(with = "serde_bytes")]
            attestation: Vec<u8>,
            #[serde(default)]
            on_behalf_of: crate::compat::Newer<Option<PrincipalId>>,
        }
        let fields: Fields = crate::compat::fields(deserializer)?;
        Ok(Self {
            handle: fields.handle,
            use_name: fields.use_name,
            parameters: fields.parameters,
            space: fields.space,
            request_id: fields.request_id,
            effect: fields.effect,
            clause: fields.clause,
            nonce: fields.nonce,
            cell_key: fields.cell_key,
            attestation: fields.attestation,
            on_behalf_of: fields.on_behalf_of.0,
        })
    }
}

impl Statement for UseRequest {
    fn statement_class(&self) -> StatementClass {
        classes::SECRET_USE
    }
}

/// The custodian's answer to a use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UseResult {
    /// The use was performed. `output` is the adapter's typed projection, or the scrubbed
    /// response with the handle in place of every match of the value.
    Done {
        /// The returned output.
        #[serde(with = "serde_bytes")]
        output: Vec<u8>,
        /// Whether scrubbing found the value echoed (`secret-echo-detected`).
        echo_detected: bool,
        /// The use-ledger position: the slice ordinal or the register slot spent.
        ledger_ordinal: u64,
    },
    /// Refused with a typed outcome (`secret-use-denied`, `secret-budget-exhausted`, …).
    Refused(Outcome),
}

/// How the value arrives at the custodian (§7.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IngestOrigin {
    /// Generated by the custodian.
    Generate,
    /// Obtained from an issuer by exchange.
    Exchange,
    /// Imported by its creator.
    Import,
    /// Imported from another device of the principal.
    ImportFromDevice,
}

/// A creator's statement of a secret's policy issuer (§7.11: "a use policy signed by the
/// creator"), signed by the device that creates the secret. The issuer's key is made for one
/// secret, so nothing else says whose it is to a recipient, or to the recipient of a relay, which
/// receives the secret from someone other than its creator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAuthority {
    /// A second maker signature, over the authority with only a per-gift
    /// delivery alias. Only the source group sees both signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_signature: Option<rtk_crypto::Signature>,
    /// Absent unless the creator permits onward delivery. Only the listed
    /// devices may receive an unchanged S1 copy. S2 needs a transfer certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onward: Option<Vec<DeviceId>>,
    /// The creator.
    pub creator: PrincipalId,
    /// Its device that made the secret and sends every generation of it.
    pub device: DeviceId,
    /// What the secret's handle is made of, with the creator ([`secret_handle_id`]).
    pub nonce: [u8; 32],
    /// The generation this statement goes out with.
    pub generation: Generation,
    /// How far that device had read the space's log when it signed. Each device that comes into
    /// the space later, itself included, is new to this gift.
    pub after: Seq,
    /// The space it was created in, whose sequencer orders a sequenced budget.
    pub space: SpaceId,
    /// How the value reached its first custodian.
    pub origin: IngestOrigin,
    /// The capability root every generation's policy is signed under.
    pub root: [u8; 32],
}

/// A routing alias for the one gift. It contains no source identifier
/// or digest of one. The maker signs the ciphertext containing that ID.
pub fn secret_scope(handle: SecretHandleId, generation: Generation) -> Result<SpaceId, ProtoError> {
    let hash = tagged_digest("ratatoskr.secret.delivery-scope", &(handle, generation))?;
    let mut id = [0; 16];
    id.copy_from_slice(&hash[..16]);
    Ok(SpaceId::from_bytes(id))
}

impl SecretAuthority {
    /// What may leave the original space. Never export its log position.
    pub fn for_delivery(&self) -> Result<Self, ProtoError> {
        Ok(Self {
            space: secret_scope(self.handle()?, self.generation)?,
            after: Seq(0),
            forward_signature: None,
            ..self.clone()
        })
    }

    /// The secret this states the issuer of.
    pub fn handle(&self) -> Result<SecretHandleId, ProtoError> {
        secret_handle_id(self.creator, &self.nonce)
    }
}

/// The handle of the secret `creator` makes from `nonce`. It holds its creator, so nobody else can
/// claim one, take it over or keep its creator from using it.
pub fn secret_handle_id(
    creator: PrincipalId,
    nonce: &[u8; 32],
) -> Result<SecretHandleId, ProtoError> {
    let digest = tagged_digest("ratatoskr.secret.handle", &(creator, nonce))?;
    let mut handle = [0; 16];
    handle.copy_from_slice(&digest[..16]);
    Ok(SecretHandleId::from_bytes(handle))
}

impl Statement for SecretAuthority {
    fn statement_class(&self) -> StatementClass {
        classes::SECRET_AUTHORITY
    }
}

/// A recipient custodian a new secret is sealed to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodianRecipient {
    /// The recipient principal.
    pub principal: PrincipalId,
    /// Its device.
    pub device: DeviceId,
    /// The device's custodian key, certified and found in KT.
    pub custodian_key: X25519Public,
}

/// A secret's metadata, sent to the custodian's ingest API ahead of the value. Exactly
/// `value_len` bytes of value follow on the same ingest connection and nowhere else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestRequest {
    /// The space the secret message goes to.
    pub space: SpaceId,
    /// Display name.
    pub display_name: String,
    /// Declared kind.
    pub kind: SecretKind,
    /// How the value arrives.
    pub origin: IngestOrigin,
    /// The creator's declared min-entropy in bits, for `import`.
    pub declared_entropy_bits: Option<u32>,
    /// The creator-signed use policy (a capability token).
    #[serde(with = "serde_bytes")]
    pub policy: Vec<u8>,
    /// The custodians to seal it to.
    pub recipients: Vec<CustodianRecipient>,
    /// The length of the value that follows.
    pub value_len: u64,
}

/// The custodian's answer to an ingest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[allow(
    clippy::large_enum_variant,
    reason = "an answer is made once for each request and matched at once"
)]
pub enum IngestResult {
    /// The secret is sealed: the payload for the `secret` message, and who saw the value before
    /// sealing on the path used.
    Sealed {
        /// The secret message's payload.
        payload: SecretPayload,
        /// The exposure set for the path used, in words.
        exposure: Vec<String>,
    },
    /// Refused with a typed outcome.
    Refused(Outcome),
}

/// Where a relay sends a secret (§7.11): exact principals or roles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelayTarget {
    /// A principal.
    Principal(PrincipalId),
    /// A role in a space.
    Role {
        /// The space.
        space: SpaceId,
        /// The role.
        role: String,
    },
}

/// `secret.relay{handle, to, uses?, narrowing?}` (§7.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRequest {
    /// The secret.
    pub handle: SecretHandleId,
    /// Where it goes.
    pub to: RelayTarget,
    /// The recipient custodian.
    pub recipient: CustodianRecipient,
    /// Uses to transfer from the relayer's budget.
    pub uses: Option<u32>,
    /// An attenuation block narrowing the child's policy.
    #[serde(with = "serde_bytes")]
    pub narrowing: Vec<u8>,
    /// The request executing the relay.
    pub request_id: RequestId,
}

/// The custodian's answer to a relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[allow(
    clippy::large_enum_variant,
    reason = "an answer is made once for each request and matched at once"
)]
pub enum RelayResult {
    /// The child secret, re-sealed to the recipient custodian with policy original ∩ narrowing,
    /// carrying the transferred budget.
    Relayed {
        /// The child secret message's payload.
        child: SecretPayload,
        /// Uses transferred.
        transferred: u32,
    },
    /// Refused with a typed outcome; no budget moved.
    Refused(Outcome),
}

/// The custodian asks the endpoint to reserve slots in a sequenced secret budget's spend
/// register (§7.11): a conditional `state` write the custodian may act on only once it is
/// sequenced and wins its slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReserveRequest {
    /// The space holding the spend register.
    pub space: SpaceId,
    /// The spend register.
    pub register: String,
    /// The secret whose budget it is.
    pub handle: SecretHandleId,
    /// The slot to reserve.
    pub slot: u64,
    /// Uses reserved (one per use; more for a relay's transfer).
    pub uses: u32,
    /// The register write the reservation is conditional on.
    pub if_seq: Option<Seq>,
}

/// The endpoint's answer to a reservation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReserveResult {
    /// Sequenced and won its slot at this sequence number.
    Won {
        /// The winning write.
        seq: Seq,
    },
    /// Lost the slot (`cas-conflict`); retry the next slot.
    Lost,
    /// The sequencer could not be reached (`secret-budget-unreachable`).
    Unreachable,
}

/// An opt-in custody backup (§7.9 "Endpoint backups", §7.11 "Backups"): a custodian's keys and
/// the `secret` messages it holds, each part sealed (HPKE) to this backup's own key, which is
/// sealed to the key of the user's recovery code, with the declaration the user opted in with. It is only ciphertext; whoever holds the recovery key can
/// open every secret sealed to the custodian. No secret with a partitioned budget slice is in
/// it, so a restore cannot re-spend uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyBackup {
    /// The custodian whose keys these are.
    pub custodian: X25519Public,
    /// The key of the recovery code this backup's own key is sealed to.
    pub recovery_key: X25519Public,
    /// The 32-byte seed of this backup's own key, to which both parts are sealed. It opens this
    /// backup and no other.
    pub backup_key: HpkeEnvelope,
    /// The declaration the user opted in with, word for word.
    pub declaration: String,
    /// The custodian's key seeds.
    pub keys: HpkeEnvelope,
    /// The held secrets.
    pub secrets: HpkeEnvelope,
}

/// One generation of a secret as its creator gave it: what its signed statement and its policy
/// say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretGift {
    pub space: SpaceId,
    pub handle: SecretHandleId,
    pub creator: PrincipalId,
    /// The device that made the secret.
    pub device: DeviceId,
    pub generation: Generation,
    /// How far that device had read the space's log.
    pub after: Seq,
    pub expires: Timestamp,
}
impl SecretGift {
    pub fn for_delivery(self) -> Result<Self, ProtoError> {
        Ok(Self {
            space: secret_scope(self.handle, self.generation)?,
            after: Seq(0),
            ..self
        })
    }

    /// The gift `authority` states, under a policy that expires at `expires`.
    pub fn new(authority: &SecretAuthority, expires: Timestamp) -> Result<Self, ProtoError> {
        Ok(Self {
            space: authority.space,
            handle: authority.handle()?,
            creator: authority.creator,
            device: authority.device,
            generation: authority.generation,
            after: authority.after,
            expires,
        })
    }
}

/// Why a secret is over here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretEnd {
    /// Its creator revoked it, for good. The message that gave it may be burned as well.
    Revoked {
        burned: bool,
    },
    /// Its creator gave a newer generation.
    Replaced,
    /// The message that gave it is burned.
    Burned,
    Expired,
    /// The device that made it is not in the space, or came into it again since.
    CreatorAway,
    /// This device is not in the space.
    Outside,
}

/// The maker's word on exactly one S1 gift (§7.11). The delivery digest
/// covers the original ciphertext. The policy binding survives a certified
/// transport key replacement and is checked again inside custody.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretProof {
    /// The only forwarder this observation authorizes.
    pub via: DeviceId,
    pub gift: SecretGift,
    pub subject: [u8; 32],
    pub binding: [u8; 32],
    pub as_of: Timestamp,
    pub end: Option<SecretEnd>,
}
impl SecretProof {
    pub fn subject(payload: &SecretPayload) -> Result<[u8; 32], ProtoError> {
        tagged_digest("ratatoskr.secret.carried", payload)
    }

    pub fn binding(policy: &[u8]) -> Result<[u8; 32], ProtoError> {
        tagged_digest(
            "ratatoskr.secret.carried-policy",
            &serde_bytes::Bytes::new(policy),
        )
    }
}
impl Statement for SecretProof {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.secret.standing", rtk_crypto::KeyClass::Device)
    }
}

/// Signed request to repair a delivery or acknowledge it (§4.5, §7.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDeliveryRequest {
    pub id: [u8; 32],
    pub recipient: PrincipalId,
    pub device: DeviceId,
    pub previous: X25519Public,
    /// None acknowledges durable acceptance.
    pub next: Option<X25519Public>,
    pub receipt: Option<crate::Signed<SecretReceipt>>,
    pub gift: SecretGift,
}
impl Statement for SecretDeliveryRequest {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.secret.delivery-request",
            rtk_crypto::KeyClass::Device,
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct SecretDeliveryReply {
    pub request: SecretDeliveryRequest,
    pub envelope: Option<crate::SecretEnvelope>,
}
impl Statement for SecretDeliveryReply {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.secret.delivery-reply",
            rtk_crypto::KeyClass::Device,
        )
    }
}

/// Evidence for a repaired envelope. The ciphertext is already in the
/// payload and must be erased with it. Reconstruct the signed reply there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRepair {
    pub request: SecretDeliveryRequest,
    pub signature: rtk_crypto::Signature,
}
