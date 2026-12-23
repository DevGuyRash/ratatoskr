//! `secret.relay{handle, to, uses?, narrowing?}` (§7.11): the relaying custodian checks
//! relayable, depth, the recipient's custodian class (the F2 floor is rechecked at every hop),
//! consent, revocation and expiry, then **durably** transfers the budget — a partitioned slice
//! is reduced, or a sequenced reservation won — and the leakage bits before it re-seals the
//! value to the recipient's custodian key with policy = original ∩ narrowing. Only then does it
//! sign the transfer certificate. A crash after the transfer never makes the uses re-spendable.
use crate::custodian::Custodian;
use crate::envelope::{self, PolicyBundle};
use crate::error::{Error, Result};
use crate::protocol::{RelayCall, RelayNarrowing};
use crate::state::{LedgerEvent, UseLedgerEntry};
use rtk_proto::{CustodianRecipient, SecretPayload, Signed};
use rtk_secrets::budget::{SliceGrant, WonReservation};
use rtk_secrets::custody::{CarryMode, ClassBasis, Custody, RecipientPath};
use rtk_secrets::machine::{LeakTransfer, RelayContext};
use rtk_secrets::policy::{PolicyCredential, PolicyVerification, RelayCertificate};
use rtk_secrets::{CustodianId, SliceId};
use rtk_types::Outcome;
use std::collections::BTreeMap;

impl Custodian {
    /// Relay a secret to another principal's custodian. Returns the child `secret` message,
    /// the uses transferred, and the signed ledger record of the relay.
    pub async fn relay(
        &self,
        call: RelayCall,
    ) -> Result<(SecretPayload, u64, Signed<UseLedgerEntry>)> {
        let now = self.now();
        let narrowing: RelayNarrowing = rtk_codec::from_slice_with_limits(
            &call.request.narrowing,
            rtk_codec::Limits {
                max_size: 256 * 1024,
                max_depth: 32,
                max_seq_len: 4096,
            },
        )
        .map_err(|_| Error::malformed("relay narrowing"))?;
        let record = self
            .read(|state, _| {
                state
                    .handles
                    .get(&call.request.handle)
                    .cloned()
                    .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))
            })
            .await?;
        let envelope_in = record
            .envelope
            .clone()
            .ok_or_else(|| Error::denied("secret burned here"))?;
        let register = match &call.register {
            Some(win) => {
                let key = record
                    .sequencer
                    .as_ref()
                    .ok_or_else(|| Error::denied("no sequencer key for this secret"))?;
                let statement = win.verify(key).map_err(|_| {
                    Error::new(Outcome::SignatureInvalid, "register winner signature")
                })?;
                Some(
                    rtk_codec::from_slice::<WonReservation>(&statement.reservation)
                        .map_err(|_| Error::malformed("register winner"))?,
                )
            }
            None => None,
        };
        // What the policy, and so every reader of the relay certificate, calls this custodian.
        let me = self.inner.keys.named_in(&record.bundle.policy);
        let recipient_id = CustodianId::from(call.request.recipient.custodian_key);
        let uses = u64::from(call.request.uses.unwrap_or(0));
        // The child's partition is the one slice its policy names: the relayer's endpoint chose
        // its identifier when it built the narrowing.
        let child_slice = narrowing
            .child
            .budget
            .slices
            .first()
            .map_or(SliceId([0; 16]), |s| s.id);
        let child_leak = SliceId(self.random());
        let keys = &self.inner.keys;
        let signers: BTreeMap<CustodianId, rtk_crypto::VerifyingKey> = record
            .relay_signers
            .iter()
            .map(|(k, v)| (CustodianId::from(*k), *v))
            .collect();
        let (child, transferred, ledger, granted_bits) = self
            .transact(|txn, _| {
                let record = txn
                    .handle(&call.request.handle)
                    .cloned()
                    .ok_or_else(|| Error::new(Outcome::NotFound, "unknown handle"))?;
                let token = rtk_policy::CapabilityToken::from_bytes(call.token.clone())?;
                let credential = match &record.bundle.root {
                    Some(root) => PolicyCredential::from_relay(
                        root.clone(),
                        record.bundle.relays.clone(),
                        token,
                    )?,
                    None => PolicyCredential::from_parts(record.bundle.policy.clone(), token),
                };
                let verified = credential.verify(
                    record.creator_root,
                    &PolicyVerification {
                        caller_is_agent: call.facts.caller_is_agent,
                        relay_signers: &signers,
                        now,
                        caller: call.caller,
                        holder: call.holder,
                        space: record.space,
                        relay: true,
                        revoked: &call.facts.revoked,
                        revocation_as_of: call.facts.revocation_as_of,
                    },
                )?;
                let source_slice = verified
                    .policy()
                    .budget
                    .slices
                    .iter()
                    .find(|s| s.custodian == me)
                    .map_or(SliceId([0; 16]), |s| s.id);
                let source_cap = txn
                    .registry()
                    .ledgers()
                    .get(&record.lineage)
                    .and_then(|l| l.slice_cap(record.leak_slice))
                    .unwrap_or(0);
                let observed = self.observed_capabilities(verified.policy());
                let input = RelayContext {
                    observed_capabilities: &observed,
                    leakage: LeakTransfer {
                        source: record.leak_slice,
                        owner: keys.ledger_owner(),
                        child: child_leak,
                        // The child receives half of this custodian's leakage slice: bits move
                        // with the budget, never copied.
                        bits: source_cap / 2,
                    },
                    role_membership_verified: call.role_membership_verified,
                    target: &call.request.to,
                    share_authorized: call.facts.authority_allowed && call.facts.andon_clear,
                    consent: call.consent,
                    source_custodian: me,
                    source_slice,
                    grant: SliceGrant {
                        id: child_slice,
                        custodian: recipient_id,
                        size: uses,
                    },
                    register: register.as_ref(),
                    revocation_as_of: call.facts.revocation_as_of,
                    path: RecipientPath {
                        mode: CarryMode::S2Bound,
                        agent: call.recipient_is_agent,
                        enforcement: call.recipient_enforcement,
                        custody: Custody {
                            class: call.recipient_custody,
                            basis: if call.recipient_attested {
                                ClassBasis::Attested
                            } else {
                                ClassBasis::Declared
                            },
                        },
                        veiled: false,
                        signed_same_host_ack: false,
                        require_attested: false,
                    },
                };
                let mut ledger = txn
                    .registry()
                    .ledgers()
                    .get(&record.lineage)
                    .cloned()
                    .ok_or_else(|| Error::denied("lineage ledger missing"))?;
                let mut state = record.state.clone();
                let decision =
                    state.relay(&verified, &narrowing.child, &input, &mut ledger, now)?;
                if let Some(r) = txn.handle_mut(&call.request.handle) {
                    r.state = state;
                }
                txn.registry_mut()
                    .ledgers_mut()
                    .insert(record.lineage, ledger);
                let entry = txn.record(
                    keys,
                    UseLedgerEntry {
                        seq: 0,
                        use_class: None,
                        handle: call.request.handle,
                        event: LedgerEvent::Relay {
                            to: call.request.recipient.custodian_key,
                            transferred: decision.transferred,
                        },
                        use_name: "secret.relay".to_owned(),
                        destination: String::new(),
                        stamp: None,
                        at: now,
                        outcome: None,
                        reveal_equivalent: false,
                        echo_detected: false,
                        attempt: None,
                    },
                )?;
                Ok((
                    decision.policy,
                    decision.transferred,
                    entry,
                    input.leakage.bits,
                ))
            })
            .await?;
        rtk_env::failpoint!("custodian.relay.after_transfer")?;
        let certificate = Signed::sign(
            RelayCertificate {
                source: me,
                parent_digest: record.bundle.policy.digest()?,
                child: child.clone(),
                target: call.request.to.clone(),
                at: now,
            },
            keys.device(),
        )?;
        let value = self
            .open_envelope(envelope_in, record.bundle.policy.clone())
            .await?;
        let mut relays = record.bundle.relays.clone();
        relays.push(certificate);
        let bundle = PolicyBundle {
            policy: child.clone(),
            root: Some(
                record
                    .bundle
                    .root
                    .clone()
                    .unwrap_or_else(|| record.bundle.policy.clone()),
            ),
            relays,
            token: narrowing.token,
            grant: Some(Signed::sign(
                crate::envelope::LeakGrant {
                    child: child.digest()?,
                    bits: granted_bits,
                },
                keys.device(),
            )?),
        };
        let recipient: &CustodianRecipient = &call.request.recipient;
        let envelope = envelope::seal(&value, &child, recipient)?;
        let payload = SecretPayload {
            handle: rtk_types::SecretHandle::new(
                child.handle,
                record.display_name.clone(),
                child.evidence.kind,
                child
                    .uses
                    .iter()
                    .map(|u| rtk_types::HandleUse {
                        name: u.name.clone(),
                        class: u.class,
                        enforcement: call.recipient_enforcement,
                    })
                    .collect(),
                Some(transferred),
                child.expires,
                vec![rtk_secrets::labels::count_claim(child.budget.mode).to_owned()],
            ),
            envelopes: vec![envelope],
            policy: bundle.encode()?,
        };
        Ok((payload, transferred, ledger))
    }
}
