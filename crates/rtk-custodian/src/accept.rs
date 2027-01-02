//! Accepting a delivered `secret` message (§7.11): S1 carry forward (the final custodian
//! verifies the creator's policy and opens only what was sealed to it), S2 delivery, import from
//! another device, a relayed child, and rotation to a newer generation (R-CONT for a
//! non-independent rotation, R-IND′ for an independent replacement, which freezes the old
//! lineage). A carrier that is not the final recipient holds no key that opens the envelope.
use crate::cells::leak_slice;
use crate::custodian::Custodian;
use crate::envelope::PolicyBundle;
use crate::error::{Error, Result};
use crate::ingest::{activates, version_id};
use crate::protocol::AcceptFacts;
use crate::state::{HandleRecord, LedgerEvent, UseLedgerEntry};
use rtk_env::log::{Step, note};
use rtk_proto::{IngestOrigin, SecretPayload};
use rtk_secrets::ledger::LeakageLedger;
use rtk_secrets::machine::UseState;
use rtk_secrets::policy::{PolicyCredential, UseForm, UsePolicy};
use rtk_secrets::registry::{Fingerprint, Registration};
use rtk_types::{Generation, Outcome, SecretHandle};
use std::collections::BTreeSet;

/// Apply the creator's signed ceiling to the anchored lineage. The lowest of all handles of a value
/// holds (Q_L never rises); a pause it causes ends with the last open reservation.
pub(crate) fn apply_policy_cap(ledger: &mut LeakageLedger, policy: &UsePolicy) -> Result<()> {
    match policy.q_l {
        Some(cap) if cap < ledger.cap() => Ok(ledger.lower_cap(cap)?),
        _ => Ok(()),
    }
}

/// Whether `policy` comes with a value this custodian has not taken in yet: a new handle's, or the
/// next generation's of the one `held`.
fn brings_a_value(held: Option<&HandleRecord>, policy: &UsePolicy) -> bool {
    held.is_none_or(|held| policy.generation > held.bundle.policy.generation)
}

impl Custodian {
    /// Accept a `secret` message sealed to this custodian, or a rotation of one it holds.
    pub async fn accept(&self, payload: SecretPayload, facts: AcceptFacts) -> Result<SecretHandle> {
        self.accept_with_custody(
            payload,
            facts,
            self.custody(),
            rtk_secrets::custody::CarryMode::S2Bound,
            false,
        )
        .await
    }

    /// Hold a backed-up secret again in a restored custodian (§7.11 "Backups"): this identity
    /// held it before, so the custody floor applies at its uses, not here; its lineage gets no
    /// charged-channel budget here, and AF5 has no record of what existed before its uses.
    pub(crate) async fn accept_restored(
        &self,
        payload: SecretPayload,
        facts: AcceptFacts,
    ) -> Result<SecretHandle> {
        self.accept_with_custody(
            payload,
            facts,
            self.custody(),
            rtk_secrets::custody::CarryMode::S2Bound,
            true,
        )
        .await
    }

    /// Hold a secret sealed to this custodian only so it can be revealed (S3, §7.11): the
    /// readable path's custody floor applies, not S2's. Holding it permits no S2 use here; every
    /// use still checks this custodian's class on its path of use.
    pub(crate) async fn accept_for_reveal(
        &self,
        payload: SecretPayload,
        facts: AcceptFacts,
    ) -> Result<SecretHandle> {
        self.accept_with_custody(
            payload,
            facts,
            self.custody(),
            rtk_secrets::custody::CarryMode::S3,
            false,
        )
        .await
    }

    /// Delivery qualified only toward an execution cell the trusted launcher confined.
    pub async fn accept_in_cell(
        &self,
        payload: SecretPayload,
        facts: AcceptFacts,
        cell: rtk_secrets::CellId,
    ) -> Result<SecretHandle> {
        if self.conformance_withheld() {
            return Err(Outcome::UnsupportedForRecipient.into());
        }
        let now = self.now();
        let custody = self
            .read(|state, _| {
                let record = state
                    .cells
                    .get(&cell)
                    .ok_or_else(|| Error::from(Outcome::NotFound))?;
                if !record.isolated
                    || record.destroyed
                    || now >= record.valid_until
                    || record.kind != crate::state::CellKind::Execution
                {
                    return Err(Outcome::UnsupportedForRecipient.into());
                }
                let bundle = PolicyBundle::decode(&payload.policy)?;
                // Its principal and this custodian's key, in one row.
                let me = self.inner.keys.named_in(&bundle.policy);
                if !bundle
                    .policy
                    .recipients
                    .iter()
                    .any(|r| r.principal == record.principal && r.custodian == me)
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                Ok(rtk_secrets::custody::Custody {
                    class: rtk_types::CustodianClass::Sc2,
                    basis: rtk_secrets::custody::ClassBasis::Declared,
                })
            })
            .await?;
        self.accept_with_custody(
            payload,
            facts,
            custody,
            rtk_secrets::custody::CarryMode::S2Bound,
            false,
        )
        .await
    }

    async fn accept_with_custody(
        &self,
        payload: SecretPayload,
        facts: AcceptFacts,
        custody: rtk_secrets::custody::Custody,
        mode: rtk_secrets::custody::CarryMode,
        restored: bool,
    ) -> Result<SecretHandle> {
        let mut bundle = PolicyBundle::decode(&payload.policy)?;
        let _receiving = if bundle.pair.is_some() {
            Some(
                crate::settle::InFlight::hold(&self.inner, self.random())
                    .map_err(|_| Error::from(Outcome::Overloaded))?,
            )
        } else {
            None
        };
        if let Some(read) = crate::pair::clause(&bundle.policy)? {
            let issuer = bundle
                .pair
                .as_ref()
                .map(|p| p.proof.statement.issuer.as_str());
            if !self.twin_reviewed(read, issuer) {
                return Err(Outcome::CapabilityAbsent.into());
            }
            if !restored {
                self.verify_pair(&payload, &bundle, &facts)?;
                let token = rtk_policy::CapabilityToken::from_bytes(bundle.token.clone())?;
                PolicyCredential::from_parts(bundle.policy.clone(), token).verify_signed(
                    facts.creator_root,
                    &Default::default(),
                    self.now(),
                )?;
                let pair = bundle.pair.as_mut().ok_or(Outcome::TwinNotIndependent)?;
                let mut companion = pair.companion.take().ok_or(Outcome::TwinNotIndependent)?;
                let mut second = PolicyBundle::decode(&companion.policy)?;
                second.pair = Some(pair.clone());
                companion.authority = payload.authority.clone();
                // This internal handle can never authorize a direct use. A cut
                // before primary installation leaves an inert, repeatable receipt.
                self.accept_one(companion, facts.clone(), custody, mode, false, second)
                    .await?;
            }
        } else if bundle.pair.is_some() {
            return Err(Outcome::TwinNotIndependent.into());
        }
        self.accept_one(payload, facts, custody, mode, restored, bundle)
            .await
    }

    async fn accept_one(
        &self,
        payload: SecretPayload,
        mut facts: AcceptFacts,
        custody: rtk_secrets::custody::Custody,
        mode: rtk_secrets::custody::CarryMode,
        restored: bool,
        bundle: PolicyBundle,
    ) -> Result<SecretHandle> {
        let now = self.now();
        // It may have been given before its space's server changed its key, or before the space moved.
        facts.sequencer = facts.sequencer.map(|key| self.newest_key(key));
        if let Some(at) = self.followed(&facts.space)
            && facts.sequencer.is_none_or(|key| {
                let mut former = at.former.iter();
                former.any(|(_, former)| self.newest_key(*former) == key)
            })
        {
            facts.sequencer = Some(at.key);
        }
        let policy = bundle.policy.clone();
        self.check_bridge_policy(&policy, facts.origin)?;
        policy.validate(now)?;
        crate::adapter::slack_sockets::check(&policy.uses)?;
        if payload.handle.id() != policy.handle {
            return Err(Error::malformed("handle and policy disagree"));
        }
        // The creator's signature over exactly this policy, or over the root policy every relay
        // narrowed (§7.11 S1: verified before accepting). Later uses rest on it.
        let token = rtk_policy::CapabilityToken::from_bytes(bundle.token.clone())?;
        let signers = facts
            .relay_signers
            .iter()
            .map(|(key, signer)| (rtk_secrets::CustodianId::from(*key), *signer))
            .collect();
        let credential = match &bundle.root {
            Some(root) => PolicyCredential::from_relay(root.clone(), bundle.relays.clone(), token)?,
            None => PolicyCredential::from_parts(policy.clone(), token),
        };
        if credential.policy() != &policy || bundle.root.is_none() && !bundle.relays.is_empty() {
            return Err(Error::denied("the relay chain ends at another policy"));
        }
        credential.verify_signed(facts.creator_root, &signers, now)?;
        // A relayed child carries its relayer's signed grant of leakage bits.
        let granted = match (bundle.relays.last(), &bundle.grant) {
            (None, _) => None,
            (Some(last), Some(grant)) => {
                let key = facts
                    .relay_signers
                    .iter()
                    .find(|(c, _)| rtk_secrets::CustodianId::from(*c) == last.statement.source)
                    .map(|(_, k)| k)
                    .ok_or_else(|| Error::denied("relay custodian key missing from KT evidence"))?;
                let statement = grant
                    .verify(key)
                    .map_err(|_| Error::new(Outcome::SignatureInvalid, "leakage grant"))?;
                if statement.child != policy.digest()? {
                    return Err(Error::denied("leakage grant names another child"));
                }
                Some(statement.bits)
            }
            (Some(_), None) => {
                return Err(Error::denied("relayed child without its leakage grant"));
            }
        };
        let me = self.inner.keys.custodian_key();
        let earlier = self.inner.keys.earlier_keys();
        let envelope = payload
            .envelopes
            .iter()
            .find(|e| e.custodian_key == me)
            .or_else(|| {
                payload
                    .envelopes
                    .iter()
                    .find(|e| earlier.contains(&e.custodian_key))
            })
            .cloned()
            .ok_or_else(|| {
                Error::new(
                    Outcome::DecryptFailed,
                    "no envelope sealed to this custodian",
                )
            })?;
        // One delivered before this custodian rotated its key is held under the new one.
        let envelope = self.current_envelope(envelope, &policy).await?;
        let recipient = self.inner.keys.local_recipient(&policy)?;
        let my_id = recipient.custodian;
        if recipient
            .device
            .is_some_and(|device| device != envelope.device)
        {
            return Err(Error::denied("the envelope names another device"));
        }
        // The receiver's custody floor applies before opening the envelope, not just at
        // its first use. The caller's actual execution class is checked again at use.
        if !restored && mode == rtk_secrets::custody::CarryMode::S2Bound {
            rtk_secrets::custody::check_s2(
                &policy,
                &self.observed_capabilities(&policy),
                recipient.agent,
                rtk_types::EnforcementClass::X1,
                custody,
            )?;
        } else if !restored {
            rtk_secrets::custody::check_recipient(
                &self.observed_capabilities(&policy),
                rtk_secrets::custody::RecipientPath {
                    mode,
                    agent: recipient.agent,
                    enforcement: rtk_types::EnforcementClass::X1,
                    custody,
                    veiled: false,
                    signed_same_host_ack: policy.acknowledgments.same_host_custody,
                    require_attested: policy.require_attested,
                },
            )?;
        }
        let keys = self.inner.keys.clone();
        let sealed = envelope.clone();
        let bound = policy.clone();
        let (space, value) = self
            .compute(move || crate::envelope::open_scoped(&keys, &sealed, &bound))
            .await??;
        let carried = if let Some(key) = policy.carry_key.as_deref() {
            self.feed_key()?.ok_or(Outcome::PolicyInputStale)?;
            let signed = payload
                .authority
                .as_ref()
                .ok_or(Outcome::SignatureInvalid)?;
            let authority = signed.verify(key).map_err(|_| Outcome::SignatureInvalid)?;
            let gift = rtk_proto::SecretGift::new(authority, policy.expires)?;
            let origin = space.ok_or(Outcome::DecryptFailed)?;
            if gift.space != rtk_proto::secret_scope(policy.handle, policy.generation)?
                || gift.after != rtk_types::Seq(0)
                || authority.forward_signature.is_some()
                || facts.space == origin
                || gift.handle != policy.handle
                || gift.creator != policy.creator
                || gift.generation != policy.generation
                || authority.root != *facts.creator_root.as_bytes()
                || authority.origin != facts.origin
                || recipient.device != Some(envelope.device)
                || !authority
                    .onward
                    .as_ref()
                    .is_some_and(|ids| ids.contains(&envelope.device))
                || !policy.relayable_to(&rtk_proto::RelayTarget::Principal(recipient.principal))
                || !bundle.relays.is_empty()
                || bundle.pair.is_some()
                || policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced
            {
                return Err(Outcome::SignatureInvalid.into());
            }
            let mut carried = crate::feed::Carried {
                gift,
                binding: rtk_proto::SecretProof::binding(&payload.policy)?,
                read: None,
                ended: false,
            };
            if !restored {
                let proof = facts.standing.as_deref().ok_or(Outcome::PolicyInputStale)?;
                carried.observe(&policy, proof, (self.now(), self.uptime()))?;
                // The signed original binds the source inside the HPKE seal.
                // A transport key change requires the maker's signature on
                // the new ciphertext for this exact delivery as well.
                if proof.statement.subject != rtk_proto::SecretProof::subject(&payload)? {
                    let repair = facts.repair.as_deref().ok_or(Outcome::SignatureInvalid)?;
                    let [replacement] = payload.envelopes.as_slice() else {
                        return Err(Outcome::SignatureInvalid.into());
                    };
                    let r = &repair.request;
                    if r.gift != gift
                        || r.recipient != recipient.principal
                        || r.device != envelope.device
                        || r.next != Some(replacement.custodian_key)
                        || r.receipt.is_some()
                    {
                        return Err(Outcome::SignatureInvalid.into());
                    }
                    rtk_proto::Signed {
                        statement: rtk_proto::SecretDeliveryReply {
                            request: r.clone(),
                            envelope: Some(replacement.clone()),
                        },
                        signature: repair.signature,
                    }
                    .verify(key)
                    .map_err(|_| Outcome::SignatureInvalid)?;
                }
                if carried.ended {
                    return Err(Outcome::SecretUseDenied { reason: None }.into());
                }
            }
            Some(carried)
        } else {
            if space.is_some_and(|s| s != facts.space)
                || (space.is_none() && self.feed_key()?.is_some() && !restored)
                || facts.standing.is_some()
            {
                return Err(Outcome::DecryptFailed.into());
            }
            None
        };
        let recognized = crate::entropy::corroborates(value.expose(), policy.evidence.kind)?;
        if policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced
            && facts.sequencer.is_none()
        {
            return Err(Error::policy(
                "a sequenced budget needs its space's sequencer key",
            ));
        }
        let entropy = crate::entropy::estimate_kind(value.expose(), policy.evidence.kind);
        let lost = facts.held_before
            && self
                .read(|state, _| {
                    Ok(state
                        .handles
                        .get(&policy.handle)
                        .is_none_or(|held| policy.generation > held.bundle.policy.generation))
                })
                .await?;
        if lost && !policy.budget.mode.backed_up() {
            return Err(Error::new(
                Outcome::SecretBudgetExhausted,
                "this custodian held the secret before and lost what was spent of it",
            ));
        }
        // AF5 (§7.11): before a new credential, or a newer generation of one, can be used here,
        // the custodian lists the issuer authority each of its destinations can reach. That
        // inventory is the gate's own record of what existed before its first use.
        let targets = self.authority_targets(&policy);
        let inventory = if targets.is_empty() || restored {
            std::collections::BTreeMap::new()
        } else {
            let (fresh, watched) = self
                .read(|state, _| {
                    Ok((
                        state
                            .handles
                            .get(&policy.handle)
                            .is_none_or(|held| policy.generation > held.bundle.policy.generation),
                        state
                            .authority
                            .get(&policy.handle)
                            .map(|watch| watch.targets.keys().cloned().collect::<BTreeSet<_>>())
                            .unwrap_or_default(),
                    ))
                })
                .await?;
            let unlisted: Vec<_> = targets
                .iter()
                .filter(|target| !watched.contains(&target.key()))
                .cloned()
                .collect();
            if fresh && !unlisted.is_empty() {
                self.accepted_inventory(policy.handle, unlisted, std::sync::Arc::new(value.copy()))
                    .await
            } else {
                std::collections::BTreeMap::new()
            }
        };
        let custodians: BTreeSet<_> = policy.recipients.iter().map(|r| r.custodian).collect();
        if !custodians.contains(&my_id) {
            return Err(Error::denied(
                "this custodian is not a recipient of the policy",
            ));
        }
        let keys = &self.inner.keys;
        let display_name = payload.handle.display_name().to_owned();
        // An import from another device: this custodian is the first in the deployment to hold
        // the value, so it registers the keyed fingerprint (CI-3′) and the import is usable only
        // after the creator's separate activation ceremony.
        // A relayed child of one was registered and activated by the custodian that relayed it.
        let device_import = (facts.origin == IngestOrigin::ImportFromDevice
            && bundle.relays.is_empty()
            && !restored)
            .then(|| {
                (
                    keys.fingerprint(value.expose()),
                    facts.activation.as_ref().is_some_and(|activation| {
                        activation
                            .confirmation
                            .verify(&activation.device_key)
                            .is_ok_and(|confirmed| activates(confirmed, &policy, &bundle.grants))
                    }),
                )
            });
        let fingerprint = keys.fingerprint(value.expose());
        // A rotation to a value its creator's custodian generated, or an issuer minted, starts a
        // lineage of its own here as it did there (R-IND′).
        let minted = matches!(
            facts.origin,
            IngestOrigin::Generate | IngestOrigin::Exchange
        );
        let independent = minted
            && self
                .read(|state, _| {
                    Ok(state.handles.get(&policy.handle).is_some_and(|held| {
                        policy.generation > held.bundle.policy.generation
                            && policy.lineage != held.lineage
                    }))
                })
                .await?;
        let registration = Registration {
            version: version_id(policy.handle, policy.generation),
            slot: policy.handle,
            principal: policy.creator,
            proposed_lineage: policy.lineage,
            origin: facts.origin,
            declared_entropy: value.entropy(),
            estimated_entropy: Some(entropy),
            independent,
            replaces: None,
            issuer_expires: value.issuer_expires(),
            creator_authenticated: true,
            accept_unevidenced_recovery: policy.acknowledgments.accept_unevidenced_recovery,
        };
        let record = self
            .transact_v(
                |state, verifier| {
                    Self::register_current(state)?;
                    let mut commands = Vec::new();
                    if brings_a_value(state.handles.get(&policy.handle), &policy)
                        && let Some((fingerprint, _)) = device_import
                    {
                        if state.registry.version(registration.version).is_none() {
                            commands.push((
                                state.registry.registration_command(
                                    &registration,
                                    &Fingerprint::from_hmac(fingerprint),
                                    verifier.epoch(),
                                )?,
                                None,
                            ));
                        }
                        commands.push((
                            state
                                .registry
                                .activation_command(registration.version, policy.creator)?,
                            None,
                        ));
                    }
                    if device_import.is_none() {
                        commands.push((
                            state.registry.receipt_command(
                                &registration,
                                &Fingerprint::from_hmac(fingerprint),
                                verifier.epoch(),
                            )?,
                            None,
                        ));
                    }
                    Ok(commands)
                },
                |txn, durable, grants| {
                    if envelope.custodian_key != keys.custodian_key() {
                        return Err(Outcome::EpochStale.into());
                    }
                    if txn.registry().slot_terminated(policy.handle) {
                        return Err(Error::denied("expired, revoked or burned handle"));
                    }
                    // AF5 admission comes first: a credential the custodian cannot watch within
                    // the cadence changes nothing.
                    let others = txn.watched_targets(&policy.handle, now);
                    let watch = Self::accepted_watch(
                        txn.authority_watch(&policy.handle),
                        others,
                        &targets,
                        inventory.clone(),
                        self.inner.bounds.orp_monitor_cadence(),
                        now,
                    )?;
                    let existing = txn.handle(&policy.handle).cloned();
                    // The register says which lineage a value is of, and the policy only proposes
                    // one (CI-3′): a value held here before stays one secret, with one budget.
                    let mut lineage = match &existing {
                        Some(held) if held.bundle.policy.lineage == policy.lineage => held.lineage,
                        _ => policy.lineage,
                    };
                    if let Some(old) = &existing {
                        // One generation stays in the space it was taken in. The next can come
                        // through any other: the creator's signature decides below.
                        if (old.carried.is_some() || carried.is_some())
                            && old.space != facts.space
                            && policy.generation == old.bundle.policy.generation
                        {
                            return Err(Outcome::PolicyDenied.into());
                        }
                        if policy.generation == old.bundle.policy.generation
                            && bundle.pair != old.bundle.pair
                        {
                            return Err(Outcome::TwinNotIndependent.into());
                        }
                        let parent = |b: &PolicyBundle| {
                            b.pair
                                .as_ref()
                                .map(|p| &p.proof.statement)
                                .filter(|p| p.second == policy.handle)
                                .map(|p| p.primary)
                        };
                        if parent(&old.bundle) != parent(&bundle) {
                            return Err(Outcome::TwinNotIndependent.into());
                        }
                        if policy.generation > old.bundle.policy.generation {
                            let primary = parent(&old.bundle).unwrap_or(policy.handle);
                            if txn.twin(&primary).is_some_and(|g| g.pending()) {
                                return Err(Outcome::Overloaded.into());
                            }
                        }
                    }
                    let held_generation = existing
                        .as_ref()
                        .is_some_and(|old| old.bundle.policy.generation == policy.generation);
                    // A lineage's leakage budget is divided once. A second division would let the
                    // custodians together spend more than Q_L.
                    if existing.as_ref().is_some_and(|old| {
                        let held = &old.bundle.policy;
                        policy.generation > held.generation
                            && policy.lineage == held.lineage
                            && policy.leak_holders() != held.leak_holders()
                            && bundle.relays.is_empty()
                    }) {
                        return Err(Error::new(
                            Outcome::PolicyDenied,
                            "a rotation divides its lineage's leakage budget anew",
                        ));
                    }
                    // A rotation is the creator's own (§7.11 "rotate"): the same creator, signed
                    // under the root the held generation verified under. Anyone else naming this
                    // handle replaces nothing, and registers nothing.
                    if existing.as_ref().is_some_and(|old| {
                        policy.generation > old.bundle.policy.generation
                            && (policy.creator != old.bundle.policy.creator
                                || facts.creator_root != old.creator_root)
                    }) {
                        return Err(Error::new(
                            Outcome::PolicyDenied,
                            "a rotation must come from the handle's creator",
                        ));
                    }
                    let version = version_id(policy.handle, policy.generation);
                    if brings_a_value(existing.as_ref(), &policy)
                        && let Some((fingerprint, ceremony)) = &device_import
                    {
                        let mut verifier = txn
                            .verifier
                            .take()
                            .unwrap_or_else(|| durable.verifier.clone());
                        if txn.registry().version(version).is_none() {
                            let fp = Fingerprint::from_hmac(*fingerprint);
                            let (authorization, proof) = crate::verifier::next_grant(grants)?;
                            txn.registry_mut().register(
                                registration.clone(),
                                &fp,
                                &mut verifier,
                                &authorization,
                                Some(&proof),
                                now,
                            )?;
                        }
                        let (authorization, proof) = crate::verifier::next_grant(grants)?;
                        // The registration persists when the ceremony is missing: a later delivery
                        // with the ceremony activates it.
                        let registered = txn.registry_mut().activate(
                            version,
                            policy.creator,
                            *ceremony,
                            &mut verifier,
                            &authorization,
                            Some(&proof),
                        );
                        txn.verifier = Some(verifier);
                        lineage = registered?;
                    }
                    if device_import.is_none() {
                        let mut verifier = txn
                            .verifier
                            .take()
                            .unwrap_or_else(|| durable.verifier.clone());
                        let (authorization, proof) = crate::verifier::next_grant(grants)?;
                        let registered = txn.registry_mut().receive(
                            registration.clone(),
                            &Fingerprint::from_hmac(fingerprint),
                            &mut verifier,
                            &authorization,
                            Some(&proof),
                            now,
                        );
                        txn.verifier = Some(verifier);
                        lineage = registered?;
                    }
                    let slice = leak_slice(lineage, keys.ledger_owner());
                    // The holders' slices partition the lineage cap (§7.11 slices), and a relayed
                    // child holds exactly the bits its relayer transferred. One that this lineage
                    // began without gets nothing, and so does one that isn't told who began it.
                    let holds = existing.is_some()
                        || match &policy.leak_holders {
                            Some(holders) => holders.contains(&my_id),
                            None => minted || policy.generation <= Generation(1),
                        };
                    let share = |cap: u32| match granted {
                        Some(bits) => bits.min(cap),
                        None if holds => policy.leak_share(cap),
                        None => 0,
                    };
                    // The lineage's ledger: joined if this custodian already holds it.
                    let new = txn.registry_mut().ledger(lineage, entropy, policy.q_l);
                    let ledgers = txn.registry_mut().ledgers_mut();
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        ledgers.entry(lineage)
                    {
                        entry.insert(new?);
                    }
                    let ledger = ledgers
                        .get_mut(&lineage)
                        .ok_or_else(|| Error::failed("lineage ledger"))?;
                    // The generation already held here had its signed ceiling applied when it was
                    // first accepted: delivering it again changes nothing.
                    let before = ledger.cap();
                    if !held_generation {
                        apply_policy_cap(ledger, &policy)?;
                    }
                    let lowered = ledger.cap() < before;
                    if (restored || lost) && ledger.cap() > ledger.floor() {
                        // A restore never re-mints leakage budget: the old custodian may
                        // already have spent this lineage's bits.
                        ledger.lower_cap(ledger.floor())?;
                    }
                    if ledger.slice_cap(slice).is_none() {
                        let bits = share(ledger.cap()).min(ledger.unallocated_bits());
                        ledger.allocate(slice, keys.ledger_owner(), bits)?;
                    } else if lowered {
                        // The other recipients spend their shares from ledgers of their own.
                        ledger.limit_slice(slice, share(ledger.cap()));
                    }
                    let record = match existing {
                        Some(mut old) if policy.generation > old.bundle.policy.generation => {
                            let mut state = old.state.clone();
                            // One that skips a generation cannot be told from this side: its
                            // creator's endpoint had each addition signed.
                            let follows =
                                if old.bundle.policy.generation.next() == Some(policy.generation) {
                                    policy.budget.follows(&old.bundle.policy.budget)
                                } else {
                                    Ok(())
                                };
                            let rotated = match follows {
                                Ok(()) => state.rotate_policy(&policy, now),
                                Err(e) => Err(state.refuse_rotation(&policy, e)),
                            };
                            if let Err(e) = rotated {
                                // A refused rotation still records the newer generation as held: the
                                // older one is never admitted again (rtk-secrets N5).
                                let mut held = old.clone();
                                held.state = state;
                                txn.put_handle(policy.handle, held);
                                txn.close_ended_debits(self, &durable.state)?;
                                return Err(e.into());
                            }
                            if lineage == old.lineage {
                                // R-CONT: a non-independent rotation keeps the lineage and its spend.
                                if let Some(l) = txn.registry_mut().ledgers_mut().get_mut(&lineage)
                                {
                                    let before = l.cap();
                                    l.register_non_independent(entropy)?;
                                    if l.cap() < before {
                                        l.limit_slice(slice, share(l.cap()));
                                    }
                                }
                            } else if let Some(l) =
                                txn.registry_mut().ledgers_mut().get_mut(&old.lineage)
                            {
                                // R-IND′: the old lineage is frozen; none of its versions is used again.
                                l.freeze()?;
                                crate::probe::keep(
                                    &mut old.replaced,
                                    old.version,
                                    old.bundle.policy.clone(),
                                    old.envelope.take(),
                                    std::mem::take(&mut old.reads),
                                );
                            }
                            old.reads.clear();
                            old.display_name.clone_from(&display_name);
                            old.origin = facts.origin;
                            old.importer = policy.creator;
                            old.state = state;
                            if let Some(previous) = old.twin
                                && txn
                                    .handle(&previous)
                                    .is_some_and(|r| r.bundle.pair == old.bundle.pair)
                            {
                                self.end_held(
                                    txn,
                                    &durable.state,
                                    previous,
                                    LedgerEvent::Rotation,
                                    now,
                                )?;
                            }
                            old.twin = None;
                            if txn.twin(&policy.handle).is_some() {
                                txn.remove_twin(policy.handle);
                            }
                            old.recognized = recognized;
                            old.bundle = bundle.clone();
                            old.authority = payload.authority.clone();
                            old.envelope = Some(envelope.clone());
                            old.version = version;
                            old.lineage = lineage;
                            old.leak_slice = slice;
                            let moves = old.space != facts.space
                                && (old.carried.is_some() || carried.is_some());
                            if moves {
                                old.space = facts.space;
                                old.sequencer = None;
                            }
                            if old
                                .sequencer
                                .zip(facts.sequencer)
                                .is_some_and(|(a, b)| a != b)
                            {
                                return Err(Error::policy(
                                    "a rotation changed the space sequencer",
                                ));
                            }
                            old.sequencer = facts.sequencer.or(old.sequencer);
                            old.recipient_root = facts.recipient_root;
                            old.relay_signers = facts.relay_signers.clone();
                            // The new generation's count is its own: its private replay
                            // starts again under the new policy digest.
                            old.spend = None;
                            old.projection = None;
                            old.carried.clone_from(&carried);
                            old.feed = None;
                            txn.record(
                                keys,
                                UseLedgerEntry {
                                    receipt: None,
                                    readers: Default::default(),
                                    scope: None,
                                    seq: 0,
                                    use_class: None,
                                    handle: policy.handle,
                                    event: LedgerEvent::Rotation,
                                    use_name: String::new(),
                                    destination: String::new(),
                                    stamp: None,
                                    at: now,
                                    outcome: None,
                                    reveal_equivalent: false,
                                    echo_detected: false,
                                    attempt: None,
                                    on_behalf_of: None,
                                },
                            )?;
                            old
                        }
                        Some(mut old) if policy == old.bundle.policy => {
                            // Its creator gave it again in the space that took the old one's place,
                            // which this custodian followed there ([`Self::follow`]).
                            if old.space == facts.space && self.followed(&facts.space).is_some() {
                                old.authority = payload.authority.clone().or(old.authority);
                            }
                            old
                        }
                        // One custodian holds one share of a secret. Taking this for the one it
                        // holds would lose the uses this one carries.
                        Some(old) if policy.generation == old.bundle.policy.generation => {
                            return Err(Error::policy("another share of this secret is held here"));
                        }
                        Some(_) => return Err(Error::new(Outcome::EpochStale, "older generation")),
                        None => HandleRecord {
                            recognized,
                            display_name: display_name.clone(),
                            space: facts.space,
                            creator_root: facts.creator_root,
                            recipient_root: facts.recipient_root,
                            bundle: bundle.clone(),
                            authority: payload.authority.clone(),
                            envelope: Some(envelope.clone()),
                            version,
                            lineage,
                            leak_slice: slice,
                            origin: facts.origin,
                            importer: policy.creator,
                            state: UseState::new(&policy, now)?,
                            sequencer: facts.sequencer,
                            carried: carried.clone(),
                            feed: None,
                            spend: None,
                            projection: None,
                            twin: None,
                            echoes: 0,
                            relay_signers: facts.relay_signers.clone(),
                            revoked: false,
                            refused_pin: None,
                            reads: Default::default(),
                            replaced: Default::default(),
                        },
                    };
                    if txn
                        .deferred(&policy.handle)
                        .is_some_and(|d| d.policy.generation <= policy.generation)
                    {
                        txn.remove_deferred(policy.handle);
                    }
                    txn.put_handle(policy.handle, record.clone());
                    txn.close_ended_debits(self, &durable.state)?;
                    match watch {
                        Some(watch) => txn.put_authority_watch(policy.handle, watch),
                        None if txn.authority_watch(&policy.handle).is_some() => {
                            txn.remove_authority_watch(policy.handle)
                        }
                        None => {}
                    }
                    if let Some(pair) = &bundle.pair
                        && pair.proof.statement.primary == policy.handle
                    {
                        let id = pair.proof.statement.second;
                        let other = txn.handle(&id).ok_or(Outcome::TwinNotIndependent)?;
                        if other.bundle.pair != bundle.pair
                            || other.space != record.space
                            || other.creator_root != record.creator_root
                            || other.revoked
                            || other.envelope.is_none()
                        {
                            return Err(Outcome::TwinNotIndependent.into());
                        }
                        crate::pair::validate(&policy, &other.bundle.policy)?;
                        let clause =
                            crate::pair::clause(&policy)?.ok_or(Outcome::TwinNotIndependent)?;
                        let UseForm::Bound {
                            adapter, operation, ..
                        } = &clause.form
                        else {
                            return Err(Outcome::CapabilityAbsent.into());
                        };
                        let op = self
                            .inner
                            .adapters
                            .get(adapter)
                            .ok_or(Outcome::CapabilityAbsent)?
                            .manifest()
                            .operation(operation)?;
                        if !held_generation {
                            let gate = crate::twin::arm(
                                &record,
                                other,
                                policy.creator,
                                pair.proof.statement.same_scope,
                                adapter,
                                op,
                            )?;
                            txn.put_twin(policy.handle, gate);
                            txn.handle_mut(&policy.handle)
                                .ok_or(Outcome::TwinNotIndependent)?
                                .twin = Some(id);
                        }
                    }
                    Ok(record)
                },
            )
            .await?;
        if record.origin == IngestOrigin::ImportFromDevice {
            note!(
                Info,
                Step::Custodian,
                "accepted a secret imported from another device",
                handle = record.bundle.policy.handle
            );
        }
        self.render(&record).await
    }
}
