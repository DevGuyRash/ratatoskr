//! The secret message shape (§7.11): HPKE envelopes of the value to each recipient's custodian
//! key, the creator-signed use policy, and the handle with its display fields.
//!
//! Each envelope's associated data binds it to the handle, the policy generation and digest,
//! the declared kind and the exact recipient key and device. A carrier or broker can therefore
//! neither move an envelope to another handle nor pair it with a wider policy: the envelope
//! opens only together with the policy it was sealed for.
use crate::error::{Error, Result};
use crate::keys::CustodianKeys;
use crate::value::SecretValue;
use rtk_crypto::X25519Public;
use rtk_proto::{CustodianRecipient, SecretEnvelope, Signed};
use rtk_secrets::policy::{RelayCertificate, UsePolicy};
use rtk_types::{DeviceId, Generation, Outcome, SecretHandleId, SecretKind, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

/// As V3, with what an issuer said of the value before the value itself: when it ends (eight
/// bytes, 0 if the issuer names no end), and the key it is bound to (its length in two bytes, 0 for
/// none, then PKCS#8). A custodian that does not know this form cannot open it, so it never sends
/// the token without its proof.
const ENVELOPE_INFO_V4: &[u8] = b"ratatoskr.secret.envelope/v4";
const ENVELOPE_INFO_V3: &[u8] = b"ratatoskr.secret.envelope/v3";
const ENVELOPE_INFO: &[u8] = b"ratatoskr.secret.envelope/v1";
const ENVELOPE_INFO_V2: &[u8] = b"ratatoskr.secret.envelope/v2";

/// The bytes a `secret` message carries as its creator-signed use policy: the policy metadata
/// the capability token's audience commits to, the holder-bound token itself, and for a relayed
/// child the owner's root policy and the custodian-signed relay chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundle {
    /// A signed, inseparable twin delivery (§7.11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair: Option<Box<crate::pair::Delivery>>,
    /// The policy in force for this envelope (the relay chain's tip for a child).
    pub policy: UsePolicy,
    /// The owner's original policy, for a relayed child.
    pub root: Option<UsePolicy>,
    /// The custodian-signed transfer certificates from the root to `policy`.
    pub relays: Vec<Signed<RelayCertificate>>,
    /// The Biscuit capability token (rtk-policy), holder-bound, at most one hour.
    #[serde(with = "serde_bytes")]
    pub token: Vec<u8>,
    /// For a relayed child: the relaying custodian's grant of leakage bits from its slice.
    pub grant: Option<Signed<LeakGrant>>,
    /// The creator's activation of an imported value or of pass-through uses, confirmed on its
    /// confirming device over the root policy and exactly `grants` (CI-3′, §25 D4).
    #[serde(default)]
    pub activation: Option<Signed<rtk_proto::CeremonyConfirmation>>,
    /// The creator controllers' pass-through grants, each to one named recipient.
    #[serde(default)]
    pub grants: Vec<Signed<rtk_secrets::policy::ControllerGrant>>,
}

/// The relaying custodian's signed statement of the leakage bits it transferred to a child
/// (§7.11 relay: budgets transfer, never copy). The child's custodian allocates exactly these.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakGrant {
    /// The child policy's digest.
    pub child: [u8; 32],
    /// The bits transferred.
    pub bits: u32,
}

impl rtk_proto::Statement for LeakGrant {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new("ratatoskr.secret.leak-grant", rtk_crypto::KeyClass::Device)
    }
}

impl PolicyBundle {
    /// Decode the policy bytes of a `secret` message, bounded.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        rtk_codec::from_slice_with_limits(
            bytes,
            rtk_codec::Limits {
                max_size: 256 * 1024,
                max_depth: 32,
                max_seq_len: 4096,
            },
        )
        .map_err(|_| Error::malformed("policy bundle"))
    }
    /// §25 D4: the grant itself is the exposure, including before first use.
    pub fn with_grant_labels(&self, handle: rtk_types::SecretHandle) -> rtk_types::SecretHandle {
        let mut labels = handle.labels().to_vec();
        for recipient in self.policy.recipients.iter().filter(|r| r.agent) {
            if self.grants.iter().any(|g| {
                g.statement.kind == rtk_secrets::policy::ControllerGrantKind::PassThrough
                    && g.statement.handle == self.policy.handle
                    && g.statement.generation == self.policy.generation
                    && g.statement.recipient == recipient.principal
            }) {
                let label = format!("revealed by equivalence to {}", recipient.principal);
                if !labels.contains(&label) {
                    labels.push(label);
                }
            }
        }
        if labels == handle.labels() {
            return handle;
        }
        rtk_types::SecretHandle::new(
            handle.id(),
            handle.display_name().to_owned(),
            handle.kind(),
            handle.uses().to_vec(),
            handle.budget_remaining(),
            handle.expiry(),
            labels,
        )
    }
    /// Encode for a `secret` message.
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(rtk_codec::to_vec(self)?)
    }
}

#[derive(Serialize)]
struct EnvelopeBinding {
    handle: SecretHandleId,
    generation: Generation,
    policy: [u8; 32],
    kind: SecretKind,
    recipient: X25519Public,
    device: DeviceId,
}

fn binding(policy: &UsePolicy, recipient: X25519Public, device: DeviceId) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&EnvelopeBinding {
        handle: policy.handle,
        generation: policy.generation,
        policy: policy.digest()?,
        kind: policy.evidence.kind,
        recipient,
        device,
    })?)
}

/// Seal `value` to one recipient custodian for `policy`.
pub(crate) fn seal(
    value: &SecretValue,
    policy: &UsePolicy,
    recipient: &CustodianRecipient,
    space: SpaceId,
) -> Result<SecretEnvelope> {
    seal_scoped(value, policy, recipient, Some(space))
}

fn seal_scoped(
    value: &SecretValue,
    policy: &UsePolicy,
    recipient: &CustodianRecipient,
    space: Option<SpaceId>,
) -> Result<SecretEnvelope> {
    let aad = binding(policy, recipient.custodian_key, recipient.device)?;
    // Carry the source's conservative H inside the authenticated envelope. Receipt
    // or relay can lower it, never replace a creator's lower declaration with a
    // higher estimate. This buffer, including its value bytes, is always zeroizing.
    let proof_key = value.proof_key().map(crate::dpop::ProofKey::expose);
    let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(
        30 + proof_key.map_or(0, <[u8]>::len) + value.expose().len(),
    ));
    let issued = proof_key.is_some() || value.issuer_expires().is_some();
    // The space selects the revocation journal. Authenticate it before
    // accepting any assertion by the carrier about which feed to follow.
    let info = if let Some(space) = space {
        plain.extend_from_slice(space.as_bytes());
        if issued {
            ENVELOPE_INFO_V4
        } else {
            ENVELOPE_INFO_V3
        }
    } else if issued {
        return Err(Error::failed("an issued token is sealed for its space"));
    } else {
        ENVELOPE_INFO_V2
    };
    plain.extend_from_slice(&value.entropy().unwrap_or(0).to_be_bytes());
    if issued {
        let ends = value.issuer_expires().map_or(0, Timestamp::as_millis);
        plain.extend_from_slice(&ends.to_be_bytes());
        let key = proof_key.unwrap_or_default();
        let length = u16::try_from(key.len()).map_err(|_| Error::failed("proof key length"))?;
        plain.extend_from_slice(&length.to_be_bytes());
        plain.extend_from_slice(key);
    }
    plain.extend_from_slice(value.expose());
    Ok(SecretEnvelope {
        device: recipient.device,
        custodian_key: recipient.custodian_key,
        envelope: rtk_crypto::hpke_seal(&recipient.custodian_key, info, &aad, &plain)?,
    })
}

/// `envelope`, opened with the recipient key in force and sealed again to `next`, for the same
/// policy and device (§4.5).
pub(crate) fn reseal(
    keys: &CustodianKeys,
    envelope: &SecretEnvelope,
    policy: &UsePolicy,
    next: X25519Public,
) -> Result<SecretEnvelope> {
    let (space, value) = open_scoped(keys, envelope, policy)?;
    seal_scoped(
        &value,
        policy,
        &CustodianRecipient {
            principal: policy.creator,
            device: envelope.device,
            custodian_key: next,
        },
        space,
    )
}

/// Open the envelope sealed to this custodian for `policy`. Every failure, including a policy
/// that is not the one the envelope was sealed for, is the same `decrypt-failed`.
pub(crate) fn open(
    keys: &CustodianKeys,
    envelope: &SecretEnvelope,
    policy: &UsePolicy,
) -> Result<SecretValue> {
    Ok(open_scoped(keys, envelope, policy)?.1)
}

pub(crate) fn open_scoped(
    keys: &CustodianKeys,
    envelope: &SecretEnvelope,
    policy: &UsePolicy,
) -> Result<(Option<SpaceId>, SecretValue)> {
    let recipient = keys.recipient();
    if envelope.custodian_key != recipient.public() {
        return Err(Error::new(
            Outcome::DecryptFailed,
            "envelope sealed to another custodian",
        ));
    }
    let aad = binding(policy, envelope.custodian_key, envelope.device)?;
    for info in [ENVELOPE_INFO_V3, ENVELOPE_INFO_V4, ENVELOPE_INFO_V2] {
        let Ok(plain) = rtk_crypto::hpke_open(recipient.hpke(), info, &aad, &envelope.envelope)
        else {
            continue;
        };
        let (space, plain) = if info != ENVELOPE_INFO_V2 {
            let (id, rest) = plain
                .split_first_chunk::<16>()
                .ok_or_else(|| Error::from(Outcome::DecryptFailed))?;
            (Some(SpaceId::from_bytes(*id)), rest)
        } else {
            (None, plain.as_slice())
        };
        let (entropy, value) = plain
            .split_first_chunk::<4>()
            .ok_or_else(|| Error::new(Outcome::DecryptFailed, "invalid envelope metadata"))?;
        let (ends, proof_key, value) = if info == ENVELOPE_INFO_V4 {
            let (ends, (key, value)) = value
                .split_first_chunk::<8>()
                .and_then(|(ends, rest)| {
                    let (length, rest) = rest.split_first_chunk::<2>()?;
                    let length = usize::from(u16::from_be_bytes(*length));
                    Some((u64::from_be_bytes(*ends), rest.split_at_checked(length)?))
                })
                .ok_or_else(|| Error::new(Outcome::DecryptFailed, "invalid envelope metadata"))?;
            let key = (!key.is_empty())
                .then(|| crate::dpop::ProofKey::from_pkcs8(zeroize::Zeroizing::new(key.to_vec())));
            let ends = (ends != 0).then(|| Timestamp::from_millis(ends));
            (ends, key, value)
        } else {
            (None, None, value)
        };
        return Ok((
            space,
            SecretValue::new(zeroize::Zeroizing::new(value.to_vec()))
                .with_entropy(u32::from_be_bytes(*entropy))
                .with_proof_key(proof_key)
                .with_issuer_expires(ends),
        ));
    }
    // Historical envelopes remain readable; without source evidence a new
    // deployment cannot grant them a high-entropy budget.
    let plain = rtk_crypto::hpke_open(recipient.hpke(), ENVELOPE_INFO, &aad, &envelope.envelope)
        .map_err(|_| {
            Error::new(
                Outcome::DecryptFailed,
                "envelope does not open for this policy",
            )
        })?;
    Ok((None, SecretValue::new(plain)))
}
