//! `reveal` (§7.11, §12.9, §17.5): the one case where the custodian lets a value out, and only
//! after a ceremony on a separate device of the recipient (§20.1). The creator's policy must
//! permit it (`controller` with the recipient controller's signed reveal grant, or
//! `human-recipient` for a human); rtk-secrets decides. The value is HPKE-sealed to the
//! ephemeral key the confirming device generated for this reveal, so the endpoint that relays it
//! holds only ciphertext. A custodian that stands apart from that endpoint checks itself whose key
//! the confirming device's is ([`crate::KeyEvidence`]) and then reveals to the named recipient, on the
//! device that person decides with. The reveal makes the secret S3 (rotate at source) and is recorded in
//! the use ledger.
use crate::custodian::Custodian;
use crate::envelope::{self, PolicyBundle};
use crate::error::{Error, Result};
use crate::protocol::RevealCall;
use crate::state::{LedgerEvent, UseLedgerEntry};
use rtk_crypto::X25519Public;
use rtk_proto::{CeremonyChannel, CeremonyDecision, RenderedDigest, SecretEnvelope, Signed};
use rtk_secrets::custody::{CarryMode, RecipientPath};
use rtk_secrets::policy::{
    ControllerEvidence, ControllerGrant, PolicyVerification, UsePolicy, VerifiedControllerGrant,
};
use rtk_types::{DeviceId, EnforcementClass, Outcome, PrincipalId};

/// HPKE `info` for a revealed value; the AAD binds the handle, recipient and device.
pub const REVEAL_INFO: &[u8] = b"ratatoskr.secret.reveal";

/// The most controller grants one reveal carries: one per key of a controller set.
pub const MAX_REVEAL_GRANTS: usize = 16;

/// What the confirming device renders and signs for a reveal: the creator's exact policy, the
/// recipient, the confirming device and its reveal key, and the controller grants it signed.
pub fn reveal_digest(
    policy: &UsePolicy,
    recipient: PrincipalId,
    device: DeviceId,
    reveal_key: &X25519Public,
    grants: &[Signed<ControllerGrant>],
) -> RenderedDigest {
    RenderedDigest(
        rtk_proto::tagged_digest(
            "ratatoskr.secret.reveal",
            &(policy, recipient, device, reveal_key, grants),
        )
        .unwrap_or([0; 32]),
    )
}

/// The HPKE associated data of a revealed value.
pub fn reveal_aad(policy: &UsePolicy, recipient: PrincipalId, device: DeviceId) -> Vec<u8> {
    [
        policy.handle.as_bytes().as_slice(),
        recipient.as_bytes().as_slice(),
        device.as_bytes().as_slice(),
    ]
    .concat()
}

impl Custodian {
    /// Seal the value to the confirming device's reveal key after verifying, here, that device's
    /// confirmation of exactly this reveal, and after rtk-secrets admits it under the creator's
    /// policy. Returns the sealed value and the signed use-ledger record of the reveal.
    pub async fn reveal(
        &self,
        call: RevealCall,
    ) -> Result<(SecretEnvelope, Signed<UseLedgerEntry>)> {
        if self.serves_bridge() {
            return Err(Outcome::UnsupportedForRecipient.into());
        }
        let now = self.now();
        let policy = PolicyBundle::decode(&call.payload.policy)?.policy;
        let grants: Vec<_> = call
            .grants
            .iter()
            .map(|facts| facts.grant.clone())
            .collect();
        let digest = reveal_digest(
            &policy,
            call.recipient,
            call.device,
            &call.reveal_key,
            &grants,
        );
        if !self.takes_named_keys() {
            // The authority and the current log must agree on the controller set.
            let named = self
                .deciding_device(
                    call.recipient,
                    call.device,
                    &call.device_key,
                    call.evidence.as_deref(),
                    None,
                )
                .await?;
            let held = |facts: &crate::protocol::GrantFacts| {
                named
                    .controllers
                    .contains(&rtk_proto::KeyMaterial::Ed25519(facts.key))
            };
            if !policy.recipients.iter().any(|r| {
                r.principal == call.recipient && r.custodian == self.inner.keys.named_in(&policy)
            }) || !call.grants.iter().all(held)
                || policy.reveal == rtk_secrets::policy::Reveal::HumanRecipient
                    && named.kind != Some(rtk_proto::PrincipalKind::Human)
            {
                return Err(Error::policy(
                    "a reveal to somebody else, or on a grant of a key the deciding device does not hold",
                ));
            }
            if policy.reveal == rtk_secrets::policy::Reveal::Controller
                && !named.controller_set.as_ref().is_some_and(|set| {
                    rtk_identity::effective_without_window(
                        set,
                        &rtk_proto::ControllerStatementBody::Reveal {
                            secret: policy.handle,
                        },
                        call.grants.len(),
                    )
                })
                // Fewer keys count once the authority, which read the person's journal itself, says
                // that nobody objected to exactly this reveal (§12.9). The endpoint's word is none.
                && (call.grants.is_empty()
                    || !named
                        .settled
                        .iter()
                        .any(|settled| settled.decision == digest.0 && settled.at <= now))
            {
                return Err(Error::new(
                    Outcome::CeremonyRequired,
                    "controller grant threshold",
                ));
            }
        }
        if policy.handle != call.handle || call.payload.handle.id() != call.handle {
            return Err(Error::malformed("reveal names another secret"));
        }
        if call.grants.len() > MAX_REVEAL_GRANTS
            || call.grants.iter().any(|facts| {
                facts.grant.statement != call.grants[0].grant.statement
                    || call
                        .grants
                        .iter()
                        .filter(|other| other.key == facts.key)
                        .count()
                        > 1
            })
        {
            return Err(Error::malformed("reveal grants"));
        }
        let statement = call
            .confirmation
            .verify(&call.device_key)
            .map_err(|_| Error::new(Outcome::CeremonyRequired, "reveal confirmation signature"))?;
        if statement.class != rtk_proto::CeremonyClass::SecretReveal
            || statement.decision != CeremonyDecision::Confirm
            || statement.channel != CeremonyChannel::SeparateDevice
            || statement.device != call.device
            || statement.rendered != digest
        {
            return Err(Error::new(
                Outcome::CeremonyRequired,
                "reveal confirmation binding",
            ));
        }
        let held = self
            .read(|state, _| {
                Ok(state
                    .handles
                    .get(&call.handle)
                    .is_some_and(|held| held.bundle.policy.generation >= policy.generation))
            })
            .await?;
        if !held {
            self.accept_for_reveal(call.payload.clone(), call.accept.clone())
                .await?;
        }
        let record = self
            .read(|state, _| {
                state
                    .handles
                    .get(&call.handle)
                    .cloned()
                    .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))
            })
            .await?;
        // The confirmed digest names this generation's policy; the held one must be it.
        if record.bundle.policy != policy {
            return Err(Error::new(
                Outcome::EpochStale,
                "reveal of another generation",
            ));
        }
        let sealed = record
            .envelope
            .clone()
            .ok_or_else(|| Error::denied("secret burned here"))?;
        let custody = self.custody();
        let keys = &self.inner.keys;
        let ledger = self
            .transact(|txn, durable| {
                let mut record = txn
                    .handle(&call.handle)
                    .cloned()
                    .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))?;
                // A concurrent acceptance or retirement can change custody since the read.
                if record.bundle.policy != policy || record.envelope.is_none() {
                    return Err(Error::new(Outcome::EpochStale, "reveal generation changed"));
                }
                if keys.local_recipient(&record.bundle.policy)?.principal != call.recipient {
                    return Err(Error::denied(
                        "the revealed secret belongs to another recipient",
                    ));
                }
                self.check_feed(&record, self.now())?;
                self.admit_caller(
                    &record,
                    crate::evidence::Needed::Use,
                    call.recipient,
                    &call.facts,
                    now,
                )?;
                let signers = record.signers();
                let (credential, root) =
                    record.credential(call.token.clone(), call.recipient, &call.facts.revoked)?;
                let verified = credential.verify(
                    root,
                    &PolicyVerification {
                        caller_is_agent: call.facts.caller_is_agent,
                        relay_signers: &signers,
                        now,
                        caller: call.recipient,
                        holder: call.holder,
                        space: record.space,
                        relay: false,
                        revoked: &call.facts.revoked,
                        revocation_as_of: call.facts.revocation_as_of,
                    },
                )?;
                // Every grant must verify; they are one statement, so the first decides.
                let mut verified_grants = Vec::with_capacity(call.grants.len());
                for facts in &call.grants {
                    verified_grants.push(VerifiedControllerGrant::verify(
                        &facts.grant,
                        &ControllerEvidence {
                            creator: record.bundle.policy.creator,
                            key: facts.key,
                            human: facts.human,
                            separation: facts.separation,
                            user_verified: facts.user_verified,
                            ceremony_completed: facts.ceremony_completed,
                        },
                        now,
                    )?);
                }
                let grant = verified_grants.into_iter().next();
                let mut state = record.state.clone();
                let path = RecipientPath {
                    mode: CarryMode::S3,
                    agent: call.facts.caller_is_agent,
                    enforcement: EnforcementClass::X1,
                    custody,
                    veiled: false,
                    signed_same_host_ack: false,
                    require_attested: false,
                };
                let observed = self.held_capabilities(&durable.state, &record);
                let (to, grant) = (call.recipient, grant.as_ref());
                #[cfg(feature = "test-support")]
                let asked = self.asked(|| {
                    rtk_secrets::trace::Input::of_reveal(
                        &state, &verified, to, path, &observed, grant,
                    )
                });
                let revealed = state.reveal(&verified, to, path, &observed, grant, now);
                #[cfg(feature = "test-support")]
                self.answered(asked, &revealed, &state, None, now)?;
                revealed?;
                record.state = state;
                let scope = record.scope(call.recipient);
                txn.put_handle(call.handle, record);
                let signed = txn.record(
                    keys,
                    UseLedgerEntry {
                        receipt: None,
                        readers: crate::state::ledger_readers(&policy),
                        scope: Some(scope),
                        seq: 0,
                        use_class: None,
                        handle: call.handle,
                        event: LedgerEvent::Reveal {
                            recipient: call.recipient,
                            device: call.device,
                        },
                        use_name: "reveal".to_owned(),
                        destination: call.device.to_string(),
                        stamp: None,
                        at: now,
                        outcome: None,
                        reveal_equivalent: true,
                        echo_detected: false,
                        attempt: None,
                        on_behalf_of: None,
                    },
                )?;
                // The reply can be lost before the endpoint records its own
                // duty. Both paths enqueue by the same signed record.
                txn.put_unposted(signed.statement.seq, scope.principal);
                Ok(signed)
            })
            .await?;
        let policy = record.bundle.policy.clone();
        let aad = reveal_aad(&policy, call.recipient, call.device);
        let reveal_key = call.reveal_key;
        let keys = self.inner.keys.clone();
        // The value is opened and resealed inside one compute job; only ciphertext leaves it.
        let envelope = self
            .compute(move || {
                let value = envelope::open(&keys, &sealed, &policy)?;
                rtk_crypto::hpke_seal(&reveal_key, REVEAL_INFO, &aad, value.expose())
                    .map_err(Error::from)
            })
            .await??;
        Ok((
            SecretEnvelope {
                device: call.device,
                custodian_key: call.reveal_key,
                envelope,
            },
            ledger,
        ))
    }
}
