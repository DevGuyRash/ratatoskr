//! `secret.relay{handle, to, uses?, narrowing?}` (§7.11): the relaying custodian checks
//! relayable, depth, the recipient's custodian class (the F2 floor is rechecked at every hop),
//! consent, revocation and expiry, then **durably** transfers the budget — a partitioned slice
//! is reduced, or a sequenced reservation won — and the leakage bits before it re-seals the
//! value to the recipient's custodian key with policy = original ∩ narrowing. Only then does it
//! sign the transfer certificate. A crash after the transfer never makes the uses re-spendable.
//!
//! A sequenced secret's reservation is a write in its creating space like a use's: this custodian
//! signs it for exactly one child policy, and only its own verified replay of the space decides
//! that it won.
use crate::custodian::Custodian;
use crate::envelope::{self, LeakGrant, PolicyBundle};
use crate::error::{Error, Result};
use crate::protocol::{RelayCall, RelayNarrowing, ReserveProgress, ReserveProofItem};
use crate::state::{HandleRecord, LedgerEvent, UseLedgerEntry};
use rtk_proto::{SecretPayload, Signed};
use rtk_secrets::SliceId;
use rtk_secrets::budget::{BudgetMode, SliceGrant};
use rtk_secrets::custody::{CarryMode, ClassBasis, Custody, RecipientPath};
use rtk_secrets::ledger::LeakageLedger;
use rtk_secrets::machine::{LeakTransfer, RelayContext, UseState};
use rtk_secrets::policy::{PolicyVerification, RelayCertificate, UsePolicy};
use rtk_secrets::sealed_register::SpendProposal;
use rtk_types::{Outcome, SecretHandleId, Seq, Timestamp};

/// What a permitted relay leaves behind and hands on.
struct Decided {
    state: UseState,
    ledger: LeakageLedger,
    child: UsePolicy,
    transferred: u64,
    /// The leakage bits that move to the child.
    bits: u32,
}

fn narrowed(call: &RelayCall) -> Result<UsePolicy> {
    let narrowing: RelayNarrowing = rtk_codec::from_slice_with_limits(
        &call.request.narrowing,
        rtk_codec::Limits {
            max_size: 256 * 1024,
            max_depth: 32,
            max_seq_len: 4096,
        },
    )
    .map_err(|_| Error::malformed("relay narrowing"))?;
    Ok(narrowing.child)
}

fn unknown() -> Error {
    Error::new(Outcome::NotFound, "unknown handle")
}

impl Custodian {
    /// A reservation and its transfer have the same recipient checks. The
    /// transport key is the one the signed child policy actually names.
    async fn relay_target(&self, call: &RelayCall, child: &UsePolicy) -> Result<()> {
        self.can_check_named_keys()?;
        let target = &call.request.recipient;
        let [recipient] = child.recipients.as_slice() else {
            return Err(Error::policy("one relay target"));
        };
        if recipient.principal != target.principal
            || recipient.custodian != target.custodian_key.into()
            || recipient.device.is_some_and(|id| id != target.device)
            || target.principal == call.caller
            || target.principal == child.creator
        {
            return Err(Error::policy("relay destination"));
        }
        if self.takes_named_keys() {
            return Ok(());
        }
        let proof = call
            .evidence
            .as_deref()
            .ok_or_else(|| Error::from(Outcome::PolicyInputStale))?;
        let space = self
            .read(|state, _| {
                Ok(state
                    .handles
                    .get(&call.request.handle)
                    .ok_or_else(unknown)?
                    .space)
            })
            .await?;
        let key = self
            .named_recipient(
                target,
                child,
                space,
                call.caller,
                std::slice::from_ref(proof),
            )
            .await?;
        let named = &proof.named.statement;
        if key != target.custodian_key
            || recipient.device != Some(target.device)
            || named
                .custodian
                .as_ref()
                .is_none_or(|c| c.statement.custodian_class != call.recipient_custody)
            || (named.kind == Some(rtk_proto::PrincipalKind::Agent)) != recipient.agent
            || call.recipient_attested
        {
            return Err(Error::policy("relay target evidence"));
        }
        // Role membership is not part of the signed device evidence.
        if matches!(call.request.to, rtk_proto::RelayTarget::Role { .. }) {
            return Err(Outcome::CapabilityAbsent.into());
        }
        Ok(())
    }

    /// Every check of a relay of `record` to the child `child`, and what it would change.
    fn decide_relay(
        &self,
        record: &HandleRecord,
        state: &crate::state::State,
        call: &RelayCall,
        child: &UsePolicy,
        child_leak: SliceId,
        now: Timestamp,
    ) -> Result<Decided> {
        if record.carried.is_some() {
            return Err(Outcome::UnsupportedForRecipient.into());
        }
        self.check_feed(record, self.now())?;
        // What the policy, and so every reader of the relay certificate, calls this custodian.
        let me = self.inner.keys.named_in(&record.bundle.policy);
        self.admit_caller(
            record,
            crate::evidence::Needed::Share,
            call.caller,
            &call.facts,
            self.now(),
        )?;
        if record.revoked || record.envelope.is_none() {
            return Err(Error::denied("expired, revoked or burned handle"));
        }
        let (credential, root) =
            record.credential(call.token.clone(), call.caller, &call.facts.revoked)?;
        let signers = record.signers();
        let verified = credential.verify(
            root,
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
        let parent = verified.policy();
        let source_slice = parent
            .budget
            .slices
            .iter()
            .find(|s| s.custodian == me)
            .map_or(SliceId([0; 16]), |s| s.id);
        let mut ledger = state
            .registry
            .ledgers()
            .get(&record.lineage)
            .cloned()
            .ok_or_else(|| Error::denied("lineage ledger missing"))?;
        self.inner
            .designations
            .require_signed_version(state, child)?;
        if !record
            .bundle
            .policy
            .relay
            .as_ref()
            .is_some_and(|relay| relay.approved(call.approved_by))
        {
            return Err(Error::denied("nobody the policy names approved this relay"));
        }
        let observed = self.held_capabilities(state, record);
        let winner = match &record.spend {
            Some(log) => log.winner(&child.digest()?),
            None => None,
        };
        // The child's partition is the one slice its policy names: the relayer's endpoint chose
        // its identifier when it built the narrowing.
        let child_slice = child
            .budget
            .slices
            .first()
            .map_or(SliceId([0; 16]), |s| s.id);
        // The child receives half of this custodian's leakage slice: bits move with the
        // budget, never copied.
        let bits = ledger.slice_cap(record.leak_slice).unwrap_or(0) / 2;
        let mut state = record.state.clone();
        let decision = state.relay(
            &verified,
            child,
            &RelayContext {
                observed_capabilities: &observed,
                leakage: LeakTransfer {
                    lineage: record.lineage,
                    source: record.leak_slice,
                    owner: self.inner.keys.ledger_owner(),
                    child: child_leak,
                    bits,
                },
                role_membership_verified: call.role_membership_verified,
                target: &call.request.to,
                share_authorized: true,
                consent: call.consent,
                source_custodian: me,
                source_slice,
                grant: SliceGrant {
                    id: child_slice,
                    custodian: call.request.recipient.custodian_key.into(),
                    size: u64::from(call.request.uses.unwrap_or(0)),
                },
                register: winner,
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
            },
            &mut ledger,
            now,
        )?;
        Ok(Decided {
            state,
            ledger,
            child: decision.policy,
            transferred: decision.transferred,
            bits,
        })
    }

    /// The reservation of a sequenced secret's transferred uses, once every other check of the
    /// relay passes; `None` when it already won. Nothing is transferred.
    pub async fn reserve_relay(&self, call: &RelayCall) -> Result<Option<Signed<SpendProposal>>> {
        if self.serves_bridge() {
            return Err(Outcome::UnsupportedForRecipient.into());
        }
        let now = self.now();
        let child = narrowed(call)?;
        self.relay_target(call, &child).await?;
        let leak = SliceId(self.random());
        let proposal = self
            .read(|state, _| {
                let record = state
                    .handles
                    .get(&call.request.handle)
                    .ok_or_else(unknown)?;
                let policy = &record.bundle.policy;
                if policy.budget.mode != BudgetMode::Sequenced {
                    return Err(Error::policy("a relay reserves only a sequenced budget"));
                }
                match self.decide_relay(record, state, call, &child, leak, now) {
                    Ok(_) => Ok(None),
                    Err(error) if error.outcome == Outcome::SecretBudgetUnreachable => {
                        let uses = u64::from(call.request.uses.unwrap_or(0));
                        Ok(Some(record.register()?.proposal(
                            self.inner.keys.named_in(policy),
                            child.digest()?,
                            uses,
                        )?))
                    }
                    Err(error) => Err(error),
                }
            })
            .await?;
        proposal
            .map(|proposal| Ok(Signed::sign(proposal, self.inner.keys.device())?))
            .transpose()
    }

    /// Verify and apply the next page of the creating space for the reservation of `child`'s
    /// uses, as [`Custodian::replay_reserve`] does for a use's.
    pub async fn replay_relay(
        &self,
        handle: SecretHandleId,
        child: [u8; 32],
        terminal: Seq,
        items: &[ReserveProofItem],
    ) -> Result<ReserveProgress> {
        let now = self.now();
        let own = self.inner.keys.statement_key();
        self.transact(|txn, _| {
            let mut record = txn.handle(&handle).cloned().ok_or_else(unknown)?;
            self.check_feed(&record, self.now())?;
            let policy = &record.bundle.policy;
            if policy.budget.mode != BudgetMode::Sequenced
                || record.revoked
                || record.envelope.is_none()
                || now >= policy.expires
            {
                return Err(Error::denied("expired, revoked or burned handle"));
            }
            let me = self.inner.keys.named_in(policy);
            let former = self.followed(&record.space).map_or(vec![], |at| at.former);
            if record.advance_register(me, own, &former, terminal, items)? {
                txn.put_handle(handle, record.clone());
            }
            Ok(crate::usepath::reserve_progress(&record, &child))
        })
        .await
    }

    /// Relay a secret to another principal's custodian. Returns the child `secret` message,
    /// the uses transferred, and the signed ledger record of the relay.
    pub async fn relay(
        &self,
        call: RelayCall,
    ) -> Result<(SecretPayload, u64, Signed<UseLedgerEntry>)> {
        if self.serves_bridge() {
            return Err(Outcome::UnsupportedForRecipient.into());
        }
        let now = self.now();
        let narrowing = narrowed(&call)?;
        self.relay_target(&call, &narrowing).await?;
        let handle = call.request.handle;
        let leak = SliceId(self.random());
        let keys = &self.inner.keys;
        let id = (call.caller, call.request.request_id);
        let binding = rtk_proto::tagged_digest("ratatoskr.secret.relay-retry", &call.request)?;
        let result = self
            .transact(|txn, durable| {
                if durable.state.issuance.retired_relays.contains(&id) {
                    return Err(unknown());
                }
                if let Some(saved) = durable.state.issuance.relays.get(&id) {
                    if saved.binding != binding || saved.intent != call.intent {
                        return Err(Error::policy("relay request changed"));
                    }
                    self.inner
                        .designations
                        .require_signed_version(&durable.state, &narrowing)?;
                    let payload = saved
                        .payload
                        .clone()
                        .filter(|p| p.handle.expiry() > now)
                        .ok_or_else(unknown)?;
                    let entry = durable
                        .state
                        .ledger
                        .get(&saved.seq)
                        .cloned()
                        .ok_or_else(unknown)?;
                    let LedgerEvent::Relay { transferred, .. } = &entry.statement.event else {
                        return Err(unknown());
                    };
                    return Ok((payload, *transferred, entry));
                }
                let record = txn.handle(&handle).cloned().ok_or_else(unknown)?;
                let decided =
                    self.decide_relay(&record, &durable.state, &call, &narrowing, leak, now)?;
                let child = decided.child;
                let parent = &record.bundle;
                let certificate = Signed::sign(
                    RelayCertificate {
                        after: call.after,
                        source: keys.named_in(&parent.policy),
                        parent_digest: parent.policy.digest()?,
                        child: child.clone(),
                        target: call.request.to.clone(),
                        at: now,
                    },
                    keys.device(),
                )?;
                let sealed = record
                    .envelope
                    .clone()
                    .ok_or_else(|| Error::denied("secret burned here"))?;
                let value = envelope::open(keys, &sealed, &parent.policy)?;
                let mut relays = parent.relays.clone();
                relays.push(certificate);
                // The creator's own statements go on unchanged: its signature of the root policy, whose
                // issuer that is, its activation, and the pass-through grants it made to each recipient.
                let bundle = PolicyBundle {
                    pair: None,
                    policy: child.clone(),
                    root: Some(parent.root.clone().unwrap_or_else(|| parent.policy.clone())),
                    relays,
                    token: parent.token.clone(),
                    grant: Some(Signed::sign(
                        LeakGrant {
                            child: child.digest()?,
                            bits: decided.bits,
                        },
                        keys.device(),
                    )?),
                    activation: parent.activation.clone(),
                    grants: parent.grants.clone(),
                };
                let envelope =
                    envelope::seal(&value, &child, &call.request.recipient, record.space)?;
                let staged = envelope::seal(
                    &value,
                    &crate::ingest::staging(&child),
                    &rtk_proto::CustodianRecipient {
                        principal: child.creator,
                        device: rtk_types::DeviceId::from_bytes([0; 16]),
                        custodian_key: keys.custodian_key(),
                    },
                    record.space,
                )?;
                self.keep_delivery(
                    txn,
                    &child,
                    call.caller,
                    &staged,
                    std::slice::from_ref(&envelope),
                )?;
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
                        (child.budget.mode != BudgetMode::None).then_some(decided.transferred),
                        child.expires,
                        self.published_labels(
                            &durable.state,
                            &bundle,
                            record.version,
                            record.origin,
                            record.importer,
                            rtk_secrets::custody::KindBasis::observed(record.recognized),
                        ),
                    ),
                    envelopes: vec![envelope],
                    policy: bundle.encode()?,
                    authority: record.authority.clone(),
                };
                let stamp = match &record.spend {
                    Some(log) => log.winner(&narrowing.digest()?).map(|won| won.stamp()),
                    None => None,
                };
                if let Some(held) = txn.handle_mut(&handle) {
                    held.state = decided.state.clone();
                }
                txn.registry_mut()
                    .ledgers_mut()
                    .insert(record.lineage, decided.ledger.clone());
                let entry = txn.record(
                    keys,
                    UseLedgerEntry {
                        receipt: None,
                        readers: {
                            let mut readers = crate::state::ledger_readers(&record.bundle.policy);
                            readers.insert(call.request.recipient.principal);
                            readers
                        },
                        scope: Some(record.scope(call.caller)),
                        seq: 0,
                        use_class: None,
                        handle,
                        event: LedgerEvent::Relay {
                            to: call.request.recipient.custodian_key,
                            transferred: decided.transferred,
                        },
                        use_name: "secret.relay".to_owned(),
                        destination: call.request.recipient.principal.to_string(),
                        stamp,
                        at: now,
                        outcome: None,
                        reveal_equivalent: false,
                        echo_detected: false,
                        attempt: None,
                        on_behalf_of: None,
                    },
                )?;
                txn.put_unposted(entry.statement.seq, call.caller);
                txn.issuance_mut().relays.insert(
                    id,
                    crate::protocol::RelayCopy {
                        request: id.1,
                        intent: call.intent,
                        binding,
                        seq: entry.statement.seq,
                        handle: payload.handle.clone(),
                        generation: child.generation,
                        payload: Some(payload.clone()),
                    },
                );
                Ok((payload, decided.transferred, entry))
            })
            .await?;
        rtk_env::failpoint!("custodian.relay.after_transfer")?;
        Ok(result)
    }
}
