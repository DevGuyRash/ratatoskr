//! The custodian's durable state: every projection of the rtk-secrets machines plus the
//! custodian's own records, persisted as sealed records under one anchored head (see
//! `store` and `commit`). Nothing here holds a secret value in clear: values exist only in
//! HPKE envelopes sealed to this custodian.
use crate::envelope::PolicyBundle;
use rtk_crypto::{VerifyingKey, X25519Public};
use rtk_policy::CapabilityRoot;
use rtk_proto::{CustodianRecipient, ExternalClass, IngestOrigin, SecretEnvelope, Signed};
use rtk_secrets::budget::SpendStamp;
use rtk_secrets::machine::UseState;
use rtk_secrets::passport::PassportBook;
use rtk_secrets::registry::LineageRegistry;
use rtk_secrets::release::ReleaseBook;
use rtk_secrets::twin::{ReflectionBook, TwinGate};
use rtk_secrets::{CellId, SliceId, VersionId};
use rtk_types::{
    AttemptId, LineageId, Outcome, PrincipalId, SecretHandleId, SecretKind, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

type RotatedRoots = BTreeMap<rtk_types::OrgId, (VerifyingKey, rtk_identity::OrgRoot)>;
type PartnerHeads = BTreeMap<rtk_types::OrgId, (u64, [u8; 32])>;

/// The custodian's own facts.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Meta {
    pub custodian: X25519Public,
    /// The device provisioned to certify rotations (§4.5), retained across restarts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certifier: Option<(rtk_types::DeviceId, VerifyingKey)>,
    /// Set when this custodian detected its own restoration (§4.6): every slice it held was
    /// discarded, and its leakage ledgers can no longer be shown complete.
    pub restored_at: Option<Timestamp>,
    /// The key store's counter when this custodian last detected its restoration, 0 if never.
    /// Every sequenced count command since is salted with it: a winner proved before the
    /// restoration may already have been used, and authorizes nothing more.
    pub count_epoch: u64,
    /// When the endpoint this custodian serves last found itself restored (§4.6 step 2), by that
    /// endpoint's word. The slices held then were discarded, and later ones count again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_restored_at: Option<Timestamp>,
    /// Next use-ledger sequence number.
    pub ledger_seq: u64,
    /// Size and root of the newest log head a named key was accepted at ([`crate::KeyEvidence`]).
    /// Omitted until there is one, which keeps the encoding stores had before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_head: Option<(u64, [u8; 32])>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub partner_heads: PartnerHeads,
    /// Installation pin and the latest root independently verified from it (§18.6).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rotated_roots: RotatedRoots,
    /// The spaces that left this organization's server for a successor.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub followed: crate::follow::Spaces,
    /// The signed changes of the servers' keys that this custodian followed (§7.6).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub server_keys: Vec<rtk_broker::ServerKeyRotation>,
}
impl<'de> Deserialize<'de> for Meta {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use rtk_proto::compat;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            custodian: X25519Public,
            #[serde(default)]
            certifier: compat::Newer<Option<(rtk_types::DeviceId, VerifyingKey)>>,
            restored_at: Option<Timestamp>,
            #[serde(default)]
            count_epoch: u64,
            #[serde(default)]
            endpoint_restored_at: compat::Newer<Option<Timestamp>>,
            ledger_seq: u64,
            #[serde(default)]
            partner_heads: compat::Newer<PartnerHeads>,
            #[serde(default)]
            rotated_roots: compat::Newer<RotatedRoots>,
            #[serde(default)]
            followed: compat::Newer<crate::follow::Spaces>,
            #[serde(default)]
            server_keys: compat::Newer<Vec<rtk_broker::ServerKeyRotation>>,
            #[serde(default)]
            log_head: compat::Newer<Option<(u64, [u8; 32])>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(Self {
            custodian: fields.custodian,
            certifier: fields.certifier.0,
            restored_at: fields.restored_at,
            count_epoch: fields.count_epoch,
            endpoint_restored_at: fields.endpoint_restored_at.0,
            ledger_seq: fields.ledger_seq,
            log_head: fields.log_head.0,
            partner_heads: fields.partner_heads.0,
            rotated_roots: fields.rotated_roots.0,
            followed: fields.followed.0,
            server_keys: fields.server_keys.0,
        })
    }
}

/// An endpoint envelope carried over a key rotation before first use.
/// It confers no acceptance, budget or authority.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Deferred {
    pub policy: rtk_secrets::policy::UsePolicy,
    pub original: [u8; 32],
    pub envelope: SecretEnvelope,
}

/// One secret this custodian can open.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct HandleRecord {
    pub display_name: String,
    /// This custodian recognized the format of this generation at acceptance (§25 F2).
    pub recognized: bool,
    pub space: SpaceId,
    /// The creator's capability root, pinned when the secret was accepted.
    pub creator_root: CapabilityRoot,
    /// For a secret received from its creator or a relayer: the root of the tokens this
    /// recipient mints itself, pinned when it was accepted. `None` for the creator's own.
    #[serde(default)]
    pub recipient_root: Option<CapabilityRoot>,
    /// The policy in force and its token.
    pub bundle: PolicyBundle,
    /// The creator's statement it came with: the device it names stops it when that device is
    /// revoked (§4.7).
    #[serde(default)]
    pub authority: Option<rtk_proto::Signed<rtk_proto::SecretAuthority>>,
    /// The envelope sealed to this custodian; `None` once burned.
    pub envelope: Option<SecretEnvelope>,
    pub version: VersionId,
    pub lineage: LineageId,
    /// This custodian's slice of the lineage's leakage budget.
    pub leak_slice: SliceId,
    pub origin: IngestOrigin,
    pub importer: PrincipalId,
    pub state: UseState,
    /// The sequencer key of the space whose spend register holds a sequenced budget.
    pub sequencer: Option<VerifyingKey>,
    /// Independent source standing. A restored copy starts without a date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carried: Option<crate::feed::Carried>,
    /// Verified journal prefix for precisely this delivery (§7.11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed: Option<crate::feed::Progress>,
    /// A sequenced budget's authenticated private spend-register prefix (§6.13, §7.11),
    /// persisted under the same anchored head as the use state.
    #[serde(default)]
    pub spend: Option<rtk_secrets::sealed_register::SealedSpendLog>,
    /// An archive never replaces active spend authority or refunds a reservation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection: Option<(
        crate::protocol::SpendCut,
        rtk_secrets::sealed_register::SealedSpendLog,
    )>,
    /// The twin's handle, when a twin is armed for this secret's MRA-2 reads.
    pub twin: Option<SecretHandleId>,
    /// Destinations that echoed the value (scrubbing matches); rotate at source.
    pub echoes: u64,
    /// KT-authenticated statement keys of the custodians in a relay chain.
    pub relay_signers: Vec<(X25519Public, VerifyingKey)>,
    /// Revoked here.
    pub revoked: bool,
    /// The generation whose PIN its device refused. A device counts refusals and locks after a few,
    /// so the PIN is not presented again, also after a restart. Nothing of the PIN is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_pin: Option<rtk_types::Generation>,
    /// The last ordinary read under each use of this generation.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reads: crate::probe::Reads,
    /// Earlier values that independent ones replaced, until their death is evidenced.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub replaced: BTreeMap<VersionId, crate::probe::Replaced>,
}

/// A cell the custodian knows: an E cell running a tool or an agent under the sandbox
/// launcher, or an L cell the custodian created for a veiled use (§7.11 T-CELL, CI-2).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CellRecord {
    pub kind: CellKind,
    pub principal: PrincipalId,
    pub key: VerifyingKey,
    /// The attestation bytes passports carry; their digest binds a passport to this cell.
    #[serde(with = "serde_bytes")]
    pub attestation: Vec<u8>,
    pub valid_until: Timestamp,
    pub fence: u64,
    pub destroyed: bool,
    /// The authenticated launcher registered this execution only after the Linux user-install
    /// construction completed. It qualifies this cell, never other same-user callers.
    #[serde(default)]
    pub isolated: bool,
}

/// The two cell kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellKind {
    /// An execution cell: an unchanged tool or the agent, holding only placeholders; its only
    /// route out is the custodian's gate.
    Execution,
    /// A veiled cell: no network device, no persistent writes, one channel to the custodian.
    Veiled,
}

/// The attestation the custodian issues for a cell it launched or registered. A passport
/// carries these exact bytes; their digest is what the passport binds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellAttestationRecord {
    /// The cell.
    pub cell: CellId,
    /// Its kind.
    pub kind: CellKind,
    /// The principal it runs for.
    pub principal: PrincipalId,
    /// The cell's passport key.
    pub key: VerifyingKey,
    /// When the attestation lapses.
    pub valid_until: Timestamp,
    /// The custodian that attests it.
    pub custodian: X25519Public,
}

/// An E2/E3 secret use bound to the endpoint's journaled effect (architecture §3.4), keyed by
/// its external idempotency key: every attempt of one effect epoch carries the same `ext_key`,
/// so a retry under that key resumes this binding and never spends again.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct AttemptBinding {
    /// A charged response has one immutable logical release across every retry.
    pub release: Option<rtk_secrets::ReleaseId>,
    pub handle: SecretHandleId,
    pub use_name: String,
    /// The principal whose cell made the use; only it resumes the binding.
    pub caller: PrincipalId,
    pub class: ExternalClass,
    /// The latest journaled attempt that presented this key.
    pub attempt: AttemptId,
    /// Digest of the use's parameters and content: a resumed request must be the same use.
    pub request: [u8; 32],
    pub stamp: SpendStamp,
    pub stage: AttemptStage,
    /// Where the issuer of an `exchange` closes this key ([`crate::settle`]), if it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_url: Option<String>,
    /// Only successfully sealed versions, in issuer request order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issued_versions: Vec<rtk_secrets::VersionId>,
    /// Bind closure to the original OAuth client without retaining the identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_client: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair: Option<PairSettlement>,
    /// The request whose change of authority a person said yes to. No other call makes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<(SpaceId, rtk_types::RequestId)>,
    /// The sealed answer of a use that issued a new secret, until its endpoint has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<serde_bytes::ByteBuf>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct PairSettlement {
    /// The first issue is certain before the second is attempted.
    pub first_issued: bool,
    pub second_issued: bool,
    pub first_closed: Option<crate::protocol::ExchangeEnd>,
    pub second_closed: Option<crate::protocol::ExchangeEnd>,
}

/// Where a bound effect stands on the custodian's side, in `rtk_delivery::AttemptState`'s
/// terms. The endpoint's effect machine decides recovery (lookup, reconcile, retry with the same
/// key); the custodian only refuses to call twice where that could duplicate an E3 effect.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum AttemptStage {
    /// Admitted and spent; no byte of the call has been sent.
    Journaled,
    /// The call may have started. E2 calls again with the same key; E3 never calls again.
    Calling,
    /// The call failed before any byte was sent: a retry under the same key calls again.
    RetryReady,
    /// Finished; the stored output answers every retry.
    Done {
        #[serde(with = "serde_bytes")]
        output: Vec<u8>,
        echo_detected: bool,
    },
    /// A sealed answer no longer needed for recovery. Its key remains spent.
    ExchangeRetired,
    /// A sealed exchange whose issuer confirmed revocation after its handle ended.
    ExchangeRevoked,
    /// A refusal that proves no effect, distinguished from legacy failures.
    UseRefused { outcome: Outcome },
    /// A failure without separate proof of non-delivery.
    FailedDefinite { outcome: Outcome },
    /// The call's outcome cannot be known (`outcome-unknown`); the endpoint reconciles.
    OutcomeUnknown,
}

impl AttemptStage {
    /// The stage after a call ended with `result` (`rtk_delivery::ExternalResult`).
    pub(crate) fn after(result: rtk_delivery::ExternalResult, outcome: Outcome) -> Self {
        match result {
            rtk_delivery::ExternalResult::PreCallFailure => Self::RetryReady,
            rtk_delivery::ExternalResult::Ambiguous => Self::OutcomeUnknown,
            _ => Self::FailedDefinite { outcome },
        }
    }
}

/// A sequenced preflight awaiting its winner or an internal reservation awaiting its claim. The passport's
/// nonce is already consumed; this record lets the same passport complete admission once, and
/// lets the gate reserve only for the exact passport and cell that passed every check.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Preflight {
    /// A counted internal use awaiting its first execution permit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal: Option<[u8; 32]>,
    #[serde(default)]
    pub cell: Option<CellId>,
    /// The tagged digest of the exact signed passport.
    #[serde(default)]
    pub passport: [u8; 32],
    pub handle: SecretHandleId,
    pub command: [u8; 32],
    pub at: Timestamp,
}

/// An imported value awaiting its activation ceremony (CI-3′ "imported, pending-activation").
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct PendingImport {
    pub version: VersionId,
    pub principal: PrincipalId,
    pub creator_root: CapabilityRoot,
    pub display_name: String,
    pub space: SpaceId,
    pub kind: SecretKind,
    pub origin: IngestOrigin,
    pub bundle: PolicyBundle,
    pub recipients: Vec<CustodianRecipient>,
    /// The value, sealed to this custodian under the staging binding.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "staging_envelope"
    )]
    pub staged: Option<SecretEnvelope>,
    /// Digest of the exact signed ceremony that consumed the registry activation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation: Option<[u8; 32]>,
    /// Replaces staging until the endpoint acknowledges durable installation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<rtk_proto::SecretPayload>,
    pub exposure: Vec<String>,
}

/// §7.11 import recovery. Old records encode a required envelope without an Option tag.
mod staging_envelope {
    use super::*;
    pub(super) fn serialize<S: serde::Serializer>(
        value: &Option<SecretEnvelope>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let Some(envelope) = value else {
            return Err(serde::ser::Error::custom("missing staging envelope"));
        };
        envelope.serialize(serializer)
    }
    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<SecretEnvelope>, D::Error> {
        SecretEnvelope::deserialize(deserializer).map(Some)
    }
}

/// Signed provenance of a use (§7.11) or a controller grant (§25 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerScope {
    pub space: SpaceId,
    pub principal: PrincipalId,
    pub generation: rtk_types::Generation,
    /// Only for grants. One controller statement may have several signatures.
    pub grantee: Option<PrincipalId>,
    pub grant_digest: Option<[u8; 32]>,
}

impl HandleRecord {
    pub(crate) fn scope(&self, principal: PrincipalId) -> LedgerScope {
        LedgerScope {
            space: self.space,
            principal,
            generation: self.bundle.policy.generation,
            grantee: None,
            grant_digest: None,
        }
    }
}

/// Snapshot the audience while this generation is authoritative. Rotation and
/// deletion cannot change who should see a use still awaiting publication.
pub(crate) fn ledger_readers(policy: &rtk_secrets::policy::UsePolicy) -> BTreeSet<PrincipalId> {
    std::iter::once(policy.creator)
        .chain(
            policy
                .recipients
                .iter()
                .map(|recipient| recipient.principal),
        )
        .collect()
}

/// One entry of the sealed use ledger (§7.11 "Use ledger"): handle, use, destination, slice
/// ordinal or register slot, time, outcome, and the `reveal-equivalent` mark. Signed by the
/// custodian; the endpoint sends it as a sealed control message visible to the secret's
/// creator and recipients. It never holds the value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UseLedgerEntry {
    /// The custodian's §9.2 claim, only for a completed use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Box<Signed<rtk_proto::Receipt>>>,
    /// The creator and recipients at the time of use. Empty only for local or
    /// historical records without publication evidence, never a broadcast.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub readers: BTreeSet<PrincipalId>,
    /// Absent on historical entries and events without a caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<LedgerScope>,
    /// The custodian's ledger sequence.
    pub seq: u64,
    /// The secret.
    pub handle: SecretHandleId,
    /// The class admitted for this use; absent for non-use events or an unknown use name.
    pub use_class: Option<rtk_types::UseClass>,
    /// What happened.
    pub event: LedgerEvent,
    /// The use or relay as the policy names it.
    pub use_name: String,
    /// Where it went: the pinned origin, executable digest or adapter domain.
    pub destination: String,
    /// The slice ordinal or register slot spent, if any.
    pub stamp: Option<SpendStamp>,
    /// When.
    pub at: Timestamp,
    /// `None` for a performed use; the typed outcome otherwise.
    pub outcome: Option<Outcome>,
    /// Pass-through and Tier-L self-verifying uses are reveal-equivalent.
    pub reveal_equivalent: bool,
    /// A scrubbing match was recorded (`secret-echo-detected`).
    pub echo_detected: bool,
    /// The journaled attempt an E2/E3 use was bound to.
    pub attempt: Option<AttemptId>,
    /// The delegate the caller used the secret for (§12.5), as the caller's gate said. Omitted
    /// where it named none, which keeps the encoding entries had before they could name one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<rtk_types::PrincipalId>,
}

impl UseLedgerEntry {
    /// Custodians have a device-class statement key, independent of the caller's device.
    /// Name it by its first 128 SHA-256 bits, as for the verifier principal.
    pub(crate) fn observation(
        &self,
        key: &VerifyingKey,
    ) -> crate::Result<Option<rtk_proto::Receipt>> {
        if self.event != LedgerEvent::Use || self.outcome.is_some() {
            return Ok(None);
        }
        let mut id = [0; 16];
        id.copy_from_slice(&rtk_crypto::sha256(&key.to_bytes())[..16]);
        Ok(Some(rtk_proto::Receipt::new(
            rtk_proto::ReceiptKind::SecretUsed,
            rtk_proto::ReceiptSubject::SecretUse {
                handle: self.handle,
                use_name: self.use_name.clone(),
                destination: self.destination.clone(),
            },
            rtk_proto::Issuer::Device(rtk_types::DeviceId::from_bytes(id)),
            self.at,
        )?))
    }

    /// Check the ledger and its independent claim against the expected custodian's
    /// statement key. A refusal or unrelated event must have no success claim.
    pub fn verify_receipt<'a>(
        entry: &'a Signed<Self>,
        key: &VerifyingKey,
    ) -> crate::Result<Option<&'a rtk_proto::Receipt>> {
        let verified = entry.verify(key)?;
        let receipt = verified
            .receipt
            .as_ref()
            .map(|signed| signed.verify(key))
            .transpose()?;
        if receipt != verified.observation(key)?.as_ref() {
            return Err(crate::Error::policy(
                "use receipt does not match the ledger",
            ));
        }
        Ok(receipt)
    }
}

impl<'de> Deserialize<'de> for UseLedgerEntry {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(default)]
            receipt: rtk_proto::compat::Newer<Option<Box<Signed<rtk_proto::Receipt>>>>,
            seq: u64,
            handle: SecretHandleId,
            #[serde(default)]
            scope: rtk_proto::compat::Newer<Option<LedgerScope>>,
            #[serde(default)]
            readers: rtk_proto::compat::Newer<BTreeSet<PrincipalId>>,
            use_class: Option<rtk_types::UseClass>,
            event: LedgerEvent,
            use_name: String,
            destination: String,
            stamp: Option<SpendStamp>,
            at: Timestamp,
            outcome: Option<Outcome>,
            reveal_equivalent: bool,
            echo_detected: bool,
            attempt: Option<AttemptId>,
            #[serde(default)]
            on_behalf_of: rtk_proto::compat::Newer<Option<rtk_types::PrincipalId>>,
        }
        let fields: Fields = rtk_proto::compat::fields(deserializer)?;
        Ok(Self {
            receipt: fields.receipt.0,
            seq: fields.seq,
            handle: fields.handle,
            scope: fields.scope.0,
            readers: fields.readers.0,
            use_class: fields.use_class,
            event: fields.event,
            use_name: fields.use_name,
            destination: fields.destination,
            stamp: fields.stamp,
            at: fields.at,
            outcome: fields.outcome,
            reveal_equivalent: fields.reveal_equivalent,
            echo_detected: fields.echo_detected,
            attempt: fields.attempt,
            on_behalf_of: fields.on_behalf_of.0,
        })
    }
}

impl rtk_proto::Statement for UseLedgerEntry {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new("ratatoskr.secret.use-ledger", rtk_crypto::KeyClass::Device)
    }
}

/// The kinds of use-ledger record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerEvent {
    /// A creator-controller grant, recorded even when it is never exercised.
    Grant,
    /// A use, performed or refused.
    Use,
    /// A relay and its budget transfer.
    Relay {
        /// The recipient custodian.
        to: X25519Public,
        /// Uses transferred.
        transferred: u64,
    },
    /// A rotation to a newer generation (or its refusal).
    Rotation,
    /// Revocation.
    Revocation,
    /// The issuer itself confirmed that the value of this generation is revoked there. The creator's
    /// custodian says so, and so does every custodian that held a copy, once it was told.
    IssuerConfirmed,
    /// Burn: the envelope was deleted.
    Burn,
    /// The value or one of its common encodings was in a confined tool's output and was
    /// replaced by the handle there (`secret-echo-detected`).
    Echo,
    /// A ceremony-confirmed reveal: the value was sealed to this device of the recipient.
    Reveal {
        /// The recipient.
        recipient: PrincipalId,
        /// Its confirming device.
        device: rtk_types::DeviceId,
    },
    /// AF5 (§7.11): the issuer listed authority of an enumerable type that the gate did not
    /// create. It is held possibly live until the issuer no longer lists it.
    AuthorityDetected {
        /// How many such items appeared since the last listing.
        count: u64,
    },
}

/// A charged release reserved but not yet emitted; settled after a restart.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct OpenRelease {
    pub cell: CellId,
    pub fence: u64,
    pub handle: SecretHandleId,
    pub channel: rtk_secrets::release::Channel,
}

/// Issuer authority and recovery artifacts stay sealed across crashes. The pure book owns
/// closure/quarantine decisions; the service owns only the already-sealed pending payloads.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct IssuanceState {
    pub book: rtk_secrets::issuance::IssuanceBook,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deliveries: BTreeMap<[u8; 32], crate::delivery::Delivery>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retired_relays: BTreeSet<(rtk_types::PrincipalId, rtk_types::RequestId)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub relays:
        BTreeMap<(rtk_types::PrincipalId, rtk_types::RequestId), crate::protocol::RelayCopy>,
    /// What an aborted issuance left: sealed, given to nobody, until its authority is dead.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub quarantined: BTreeMap<SecretHandleId, IssuedSecret>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct IssuedSecret {
    pub parent: SecretHandleId,
    pub payload: rtk_proto::SecretPayload,
}

/// AF5 (§7.11): each issuer-side authority target of a credential (an adapter that lists its
/// issuer's enumerable authority, at an origin the policy pins), with what the gate created there
/// and when it was last listed. The gate's record of a target is the inventory it listed at
/// acceptance, before any use of the credential; a target without one records nothing. Detected
/// authority lives in the issuance book, never here.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct AuthorityWatch {
    /// The cadence and the authority known to the gate, by adapter and origin.
    pub targets: BTreeMap<(String, String), rtk_secrets::issuance::AuthorityMonitor>,
}

/// Principal and scope returned by the authenticated issuer for this exact version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IssuerScope {
    /// Canonical origin of the authenticated token endpoint.
    pub issuer: String,
    pub subject: Option<String>,
    pub scopes: std::collections::BTreeSet<String>,
}

impl IssuerScope {
    pub(crate) fn new(origin: &rtk_net::Origin, scope: &str, subject: Option<&str>) -> Self {
        Self {
            issuer: origin.as_str().to_owned(),
            // Twin independence still needs a usable subject and a bounded scope.
            subject: subject
                .filter(|s| !s.trim().is_empty() && s.len() <= 512 && scope.len() <= 8192)
                .map(str::to_owned),
            scopes: scope.split_ascii_whitespace().map(str::to_owned).collect(),
        }
    }
}

/// Everything persisted, keyed by record.
#[derive(Clone)]
pub(crate) struct State {
    pub meta: Meta,
    pub registry: LineageRegistry,
    pub passports: PassportBook,
    pub releases: ReleaseBook,
    pub reflection: ReflectionBook,
    pub issuance: IssuanceState,
    pub deferred: BTreeMap<SecretHandleId, Deferred>,
    pub handles: BTreeMap<SecretHandleId, HandleRecord>,
    pub cells: BTreeMap<CellId, CellRecord>,
    /// Bound E2/E3 effects by external idempotency key.
    pub attempts: BTreeMap<[u8; 32], AttemptBinding>,
    pub twins: BTreeMap<SecretHandleId, TwinGate>,
    pub issuer_scopes: BTreeMap<VersionId, IssuerScope>,
    pub unposted: BTreeMap<u64, rtk_types::PrincipalId>,
    pub open_uses: BTreeMap<[u8; 32], UseLedgerEntry>,
    pub preflights: BTreeMap<[u8; 32], Preflight>,
    pub pending: BTreeMap<SecretHandleId, PendingImport>,
    pub ledger: BTreeMap<u64, Signed<UseLedgerEntry>>,
    pub open_releases: BTreeMap<rtk_secrets::ReleaseId, OpenRelease>,
    pub authority: BTreeMap<SecretHandleId, AuthorityWatch>,
}

impl State {
    /// Hold what is decided from this state to the deployment's security bounds (§3.9).
    pub(crate) fn hold_to(&mut self, bounds: &rtk_types::SecurityBounds) -> crate::Result<()> {
        self.registry.hold_to(bounds)?;
        for watch in self.authority.values_mut() {
            for monitor in watch.targets.values_mut() {
                monitor.hold_to(bounds.orp_monitor_cadence())?;
            }
        }
        Ok(())
    }
    pub(crate) fn new(custodian: X25519Public) -> Self {
        Self {
            meta: Meta {
                custodian,
                restored_at: None,
                count_epoch: 0,
                endpoint_restored_at: None,
                ledger_seq: 0,
                log_head: None,
                partner_heads: Default::default(),
                rotated_roots: Default::default(),
                followed: Default::default(),
                server_keys: Default::default(),
                certifier: None,
            },
            registry: LineageRegistry::default(),
            passports: PassportBook::default(),
            releases: ReleaseBook::default(),
            reflection: ReflectionBook::default(),
            issuance: IssuanceState::default(),
            deferred: BTreeMap::new(),
            handles: BTreeMap::new(),
            cells: BTreeMap::new(),
            attempts: BTreeMap::new(),
            twins: BTreeMap::new(),
            issuer_scopes: BTreeMap::new(),
            unposted: BTreeMap::new(),
            open_uses: BTreeMap::new(),
            preflights: BTreeMap::new(),
            pending: BTreeMap::new(),
            ledger: BTreeMap::new(),
            open_releases: BTreeMap::new(),
            authority: BTreeMap::new(),
        }
    }
}
