//! The ordered `secret.use` and relay decisions. No action can occur until the driver
//! durably records the returned admission, its nonce, its count debit and response reserve.
use crate::budget::{
    BudgetMode, CountBudget, RateWindow, SliceGrant, SpendStamp, WonReservation, check_freshness,
    epoch_count_command,
};
use crate::custody::{CarryMode, Custody, RecipientPath, check_recipient};
use crate::ledger::LeakageLedger;
use crate::passport::VerifiedPassport;
use crate::policy::{
    ContainedForm, ControllerGrantKind, Destination, Parameter, UseForm, UsePolicy,
    VerifiedControllerGrant, VerifiedPolicy,
};
use crate::{CustodianId, Error, ReleaseId, Result, SliceId};
use rtk_proto::{ExternalClass, RelayTarget, UseEffect};
use rtk_types::{
    DurationMs, EffectClass, Generation, MraClass, Outcome, Param, PrincipalId, SecretHandleId,
    Timestamp, UseClass, defaults,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Immutable adapter-admission metadata plus the driver's per-request grammar result. An
/// agent cannot supply this record; it comes from the installed, reviewed adapter registry.
#[derive(Clone, Debug)]
pub struct AdapterAdmission<'a> {
    pub reviewed: bool,
    /// Current anchored adapter-wide reflection quarantine.
    pub reflection: &'a crate::twin::ReflectionBook,
    pub grammar_valid: bool,
    pub parameters_safe: bool,
    pub safe_idempotent_read: bool,
    pub key_bound: bool,
    /// Reviewed crypto-adapter disposition; missing metadata never admits a key oracle.
    pub crypto_output: Option<crate::custody::CryptoOutput>,
    /// Adapter-defined object set and issuer principal named in the authority statement.
    pub signing_authority: Option<(String, String)>,
    pub reads_own_verifier: bool,
    pub entire_object_gate_built: bool,
    pub twin: Option<&'a crate::twin::TwinGate>,
    pub issuer_can_mint_twin: bool,
    pub compares_every_call: bool,
    pub issuer_expiring_credentials: bool,
    pub whole_value_candidate: bool,
    /// Every field the operation releases is a boolean or one of its enumerated values: its
    /// release comes from a public alphabet whatever the destination answers, so it can carry no
    /// candidate and is compared with nothing (§7.11 Tier L).
    pub closed_release: bool,
}
impl AdapterAdmission<'_> {
    pub fn crypto_metadata_complete(&self) -> bool {
        if !self.key_bound {
            return true;
        }
        match self.crypto_output {
            None => false,
            Some(
                crate::custody::CryptoOutput::PublicSignature
                | crate::custody::CryptoOutput::AttachedSignature
                | crate::custody::CryptoOutput::Mac
                | crate::custody::CryptoOutput::Otp,
            ) => self
                .signing_authority
                .as_ref()
                .is_some_and(|(objects, principal)| !objects.is_empty() && !principal.is_empty()),
            _ => true,
        }
    }
    /// The current class after twin availability, coverage and persistent-mismatch checks.
    /// The handle and admission path use the same rule; this never upgrades an admission.
    pub fn quarantined(&self, clause: &crate::policy::UseClause) -> bool {
        matches!(&clause.form, UseForm::Bound { adapter, .. } if self.reflection.is_quarantined(adapter))
    }
    pub fn effective_class(
        &self,
        clause: &crate::policy::UseClause,
        primary: rtk_types::LineageId,
        owner: PrincipalId,
    ) -> UseClass {
        let paired = self
            .twin
            .is_some_and(|g| g.matches(clause, primary, owner) && !g.fallback());
        if clause.class == UseClass::Mediated(MraClass::Mra2)
            && (!self.safe_idempotent_read || !paired || !self.compares_every_call)
        {
            UseClass::Mediated(MraClass::Mra3)
        } else {
            clause.class
        }
    }
}
/// Actual credential placement and request selected by the sidecar for a contained use.
/// The method and path are taken from the normalized outgoing request, never copied from
/// the policy. Process forms name the actual environment variable, file or stdin position.
#[derive(Clone, Copy, Debug)]
pub struct ContainedRequest<'a> {
    pub form: ContainedForm,
    pub position: &'a str,
    pub method: Option<&'a str>,
    pub path: Option<&'a str>,
}
impl ContainedRequest<'_> {
    /// The same placement and route check before journaling and at admission (§7.11).
    pub fn check(&self, allowed: &UseForm) -> Result<()> {
        if let UseForm::Contained {
            form,
            position,
            method,
            path_prefix,
        } = allowed
            && self.form == *form
            && self.position == position
            && method.as_deref().is_none_or(|m| self.method == Some(m))
            && path_prefix.as_deref().is_none_or(|prefix| {
                self.path
                    .is_some_and(|path| crate::policy::path_within(prefix, path))
            })
        {
            return Ok(());
        }
        Err(Error::denied(
            "contained form, position, method or path denied",
        ))
    }
}
pub struct UseContext<'a> {
    /// Current independent capability observations and the operation registry's effect class.
    pub observed_capabilities: &'a crate::custody::CapabilityEvidence,
    pub operation_effect: EffectClass,
    pub custody: Custody,
    pub enforcement: rtk_types::EnforcementClass,
    /// The custodian as the policy names it.
    pub custodian: CustodianId,
    /// The custodian as its leakage slices name it: the two differ once it rotated its key.
    pub ledger_owner: CustodianId,
    pub destination: &'a Destination,
    pub network_policy_allowed: bool,
    pub adapter: Option<&'a AdapterAdmission<'a>>,
    pub contained: Option<ContainedRequest<'a>>,
    /// An independent review found that nothing of the credential comes back from the paths this
    /// contained use may reach (§7.11, the upgrade of MRA-4 to MRA-3).
    pub surface_reviewed: bool,
    /// Custodian decryption result: format, authenticated integrity, accepted provenance.
    pub decryption: Option<(crate::custody::DecryptionFormat, bool, bool)>,
    /// Effective authority, approval and andon decisions from the domain evaluators.
    pub authority_allowed: bool,
    pub approvals_satisfied: bool,
    pub andon_clear: bool,
    pub journal_acknowledged: bool,
    pub revocation_as_of: Timestamp,
    pub grant: Option<&'a VerifiedControllerGrant>,
    pub veiled_cell_available: bool,
    pub count_slice: SliceId,
    pub register: Option<&'a WonReservation>,
    /// The custodian's restoration epoch: a sequenced winner counts only for this epoch's
    /// command ([`epoch_count_command`]).
    pub count_epoch: u64,
    pub leak_slice: SliceId,
    pub release: ReleaseId,
    pub gate_minted_lifetime: DurationMs,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum CredentialAction {
    UseAtGate,
    MintExpiring {
        lifetime: DurationMs,
        high_value: bool,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AdmittedUse {
    pub(crate) handle: SecretHandleId,
    pub(crate) lineage: rtk_types::LineageId,
    pub(crate) policy_digest: [u8; 32],
    pub(crate) class: UseClass,
    pub(crate) charged: bool,
    pub(crate) count: SpendStamp,
    pub(crate) credential: CredentialAction,
    pub(crate) reveal_equivalent: bool,
    pub(crate) write_residual: bool,
    pub(crate) release: ReleaseId,
    pub(crate) response_alphabet: crate::ledger::Charge,
    pub(crate) charge_source: crate::release::ChargeSource,
    output: Option<crate::custody::OutputDisposition>,
    candidates: u64,
}

impl AdmittedUse {
    pub fn handle(&self) -> SecretHandleId {
        self.handle
    }
    pub fn lineage(&self) -> rtk_types::LineageId {
        self.lineage
    }
    pub fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }
    pub fn class(&self) -> UseClass {
        self.class
    }
    pub fn charged(&self) -> bool {
        self.charged
    }
    pub fn count(&self) -> SpendStamp {
        self.count
    }
    pub fn credential(&self) -> &CredentialAction {
        &self.credential
    }
    pub fn reveal_equivalent(&self) -> bool {
        self.reveal_equivalent
    }
    pub fn write_residual(&self) -> bool {
        self.write_residual
    }
    pub fn release(&self) -> ReleaseId {
        self.release
    }
    pub fn response_alphabet(&self) -> crate::ledger::Charge {
        self.response_alphabet
    }
    pub fn output(&self) -> Option<crate::custody::OutputDisposition> {
        self.output
    }
    /// Whole-value comparisons of agent-supplied candidates this use makes, each one attempt
    /// against N_try (§7.11 Tier L).
    pub fn candidate_comparisons(&self) -> u64 {
        self.candidates
    }
}

struct AdmissionPlan {
    class: UseClass,
    charged: bool,
    credential: CredentialAction,
    write_residual: bool,
    /// Whole-value comparisons of agent-supplied candidates this use makes (§7.11 Tier L).
    candidates: u64,
    output: Option<crate::custody::OutputDisposition>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UseState {
    handle: SecretHandleId,
    generation: Generation,
    /// The newest generation this custodian has been handed, applied or not. A newer
    /// generation that could not be applied leaves the handle unusable: custodians use the
    /// newest generation they hold, so the older one is never admitted again.
    held: Generation,
    revoked: bool,
    burned: bool,
    counts: CountBudget,
    /// Display evidence only; only the external spend register can grant allowance.
    sequenced_remaining: Option<u64>,
    rates: BTreeMap<(CustodianId, String), RateWindow>,
    revealed_agents: BTreeSet<PrincipalId>,
    rotate_at_source: bool,
    write_residual: bool,
    /// An internal debit awaiting its one execution permit, keyed by the
    /// complete request, policy and release. The nonce is already consumed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    unclaimed: BTreeMap<[u8; 32], SpendStamp>,
    used: BTreeSet<([u8; 32], [u8; 32])>,
    /// Persist with the entire custodian snapshot and admitted use. IDs are never reusable
    /// across rotations, restarts or sessions; this is not an in-memory cache.
    releases: BTreeSet<ReleaseId>,
    /// Child-policy digests already emitted with sequenced reservations. Persist with
    /// the transfer so a winner cannot authorize another child after a restart.
    relayed: BTreeSet<[u8; 32]>,
}
impl UseState {
    pub fn new(policy: &UsePolicy, now: Timestamp) -> Result<Self> {
        policy.validate(now)?;
        Ok(Self {
            handle: policy.handle,
            generation: policy.generation,
            held: policy.generation,
            revoked: false,
            write_residual: false,
            burned: false,
            counts: CountBudget::new(
                &policy.budget,
                policy.recipients.iter().map(|r| r.custodian).collect(),
            )?,
            sequenced_remaining: (policy.budget.mode == BudgetMode::Sequenced)
                .then_some(policy.budget.count)
                .flatten(),
            rates: BTreeMap::new(),
            unclaimed: BTreeMap::new(),
            used: BTreeSet::new(),
            releases: BTreeSet::new(),
            relayed: BTreeSet::new(),
            revealed_agents: BTreeSet::new(),
            rotate_at_source: policy
                .uses
                .iter()
                .any(|u| matches!(u.form, UseForm::Contained { .. }))
                && policy.recipients.iter().any(|r| r.agent),
        })
    }
    pub fn counts(&self) -> &CountBudget {
        &self.counts
    }
    /// The count as this custodian last knew it, for handle display. A sequenced
    /// balance is observational and cannot authorize spending, including after restore.
    pub fn remaining_count(&self, custodian: Option<CustodianId>) -> Option<u64> {
        if self.counts.mode() == BudgetMode::Sequenced {
            self.sequenced_remaining
        } else {
            custodian.map_or_else(
                || self.counts.total_remaining(),
                |owner| self.counts.remaining(owner),
            )
        }
    }
    fn observe_sequenced_count(&mut self, policy: &UsePolicy, stamp: SpendStamp) {
        if let (Some(count), Some(remaining), SpendStamp::Sequenced { slot, uses, .. }) =
            (policy.budget.count, &mut self.sequenced_remaining, stamp)
        {
            // Winners may arrive out of order; an older one cannot raise the balance.
            *remaining = (*remaining).min(count.saturating_sub(slot).saturating_sub(uses));
        }
    }
    /// A detected restoration invalidates this custodian's partitioned use allowance.
    /// Persist the discard before serving requests. Sequenced count state is restored
    /// from its authoritative register and is not altered by a custodian restoration.
    pub fn discard_restored_slices(&mut self, custodian: CustodianId) {
        self.counts.discard_restored_slices(custodian);
    }
    pub fn revealed_agents(&self) -> &BTreeSet<PrincipalId> {
        &self.revealed_agents
    }
    pub fn write_residual(&self) -> bool {
        self.write_residual
    }
    pub fn rotate_at_source(&self) -> bool {
        self.rotate_at_source
    }
    // Compute the new window on a copy. Only successful admission installs it.
    fn next_window(
        &self,
        custodian: CustodianId,
        clause: &crate::policy::UseClause,
        now: Timestamp,
    ) -> Result<RateWindow> {
        let mut window = self
            .rates
            .get(&(custodian, clause.name.clone()))
            .cloned()
            .unwrap_or_default();
        if let Some(rate) = clause.rate {
            window.admit(rate, now)?;
        }
        Ok(window)
    }

    /// Local rate refusals for new calls at this instant (§21.5). No admission or ledger entry.
    pub fn rate_refusals(
        &self,
        policy: &UsePolicy,
        custodian: CustodianId,
        now: Timestamp,
    ) -> Vec<(String, Outcome)> {
        policy
            .uses
            .iter()
            .filter_map(|clause| {
                self.next_window(custodian, clause, now)
                    .err()
                    .map(|error| (clause.name.clone(), error.outcome))
            })
            .collect()
    }

    /// Admit one comparison of agent-supplied bytes with the value under a live
    /// reveal-equivalent (MRA-4) clause: the scrubbing of a confined tool's output, or the check
    /// that a typed use or a request it sends does not carry the value (§7.11 scrubbing). Only
    /// an admitted comparison's result may become visible. A Tier H or M value is charged
    /// nothing (a use's own admission charges its rate). Against a Tier L value the comparison
    /// counts one attempt against N_try and one against the rate (§7.11 Tier L), however many
    /// candidates the bytes hold: its result shows only as a whole, whether anything matched,
    /// the first match ends the lineage's comparisons
    /// ([`LeakageLedger::end_candidate_comparisons`]), and at most N_try − 1 are admitted. A
    /// refusal changes nothing. It is never available for a revoked, burned or expired handle, or
    /// for a use with any opacity.
    pub fn admit_comparison(
        &mut self,
        policy: &UsePolicy,
        custodian: CustodianId,
        use_name: &str,
        now: Timestamp,
        ledger: &mut LeakageLedger,
    ) -> Result<()> {
        self.live(policy, now, now)?;
        let clause = policy.clause(use_name)?;
        // A contained tool holds what it is answered whatever its class: it stays compared.
        if clause.form.is_veiled()
            || clause.class != UseClass::Mediated(MraClass::Mra4)
                && !matches!(clause.form, UseForm::Contained { .. })
        {
            return Err(Error::denied(
                "value comparison outside a reveal-equivalent use",
            ));
        }
        if ledger.tier() != crate::ledger::Tier::L {
            return Ok(());
        }
        let rate = clause
            .rate
            .ok_or_else(|| Error::bound(Param::SecretUseRate))?;
        let mut window = self
            .rates
            .get(&(custodian, clause.name.clone()))
            .cloned()
            .unwrap_or_default();
        let mut next = ledger.clone();
        next.candidate_comparison()?;
        window.admit(rate, now)?;
        *ledger = next;
        self.rates.insert((custodian, clause.name.clone()), window);
        Ok(())
    }
    pub fn record_echo(&mut self) {
        self.rotate_at_source = true;
    }
    pub fn record_s3(&mut self) {
        self.rotate_at_source = true;
    }
    pub fn revoke(&mut self) {
        self.revoked = true;
    }
    pub fn burned(&self) -> bool {
        self.burned
    }
    pub fn burn(&mut self) {
        self.burned = true;
    }
    /// The newest generation handed to this custodian. When it is newer than
    /// [`UseState::generation`], a rotation was refused and every use is refused with
    /// `epoch-stale` until the creator signs a newer generation that applies.
    pub fn held_generation(&self) -> Generation {
        self.held
    }
    /// The generation whose policy admits uses.
    pub fn generation(&self) -> Generation {
        self.generation
    }
    /// Rotate to a newer creator-signed generation. Pass only a policy whose creator
    /// signature and envelope binding the driver has verified: a refused rotation of an
    /// authentic newer generation still records it as held, which makes the handle unusable
    /// (`epoch-stale`) until a newer generation applies; the counts stay unchanged.
    ///
    /// Whether counts carry is the signed `budget.carry` field, never a caller flag. A carry
    /// applies the new signed budget minus the recorded spending (see `BudgetPolicy::carry`).
    /// Budget-mode changes, reassigned slices and spending beyond the signed basis are
    /// refused with `policy-denied`; sequenced carry never validates because this custodian
    /// cannot rebind the authoritative spend register to a new policy digest.
    pub fn rotate_policy(&mut self, policy: &UsePolicy, now: Timestamp) -> Result<()> {
        if policy.handle != self.handle || policy.generation <= self.held {
            return Err(Outcome::EpochStale.into());
        }
        self.apply_rotation(policy, now)
            .map_err(|error| self.refuse_rotation(policy, error))
    }
    /// Refuse an authentic newer generation for what only the driver sees, and record it as held
    /// like one that [`Self::rotate_policy`] refuses.
    pub fn refuse_rotation(&mut self, policy: &UsePolicy, error: Error) -> Error {
        if policy.handle == self.handle {
            self.held = self.held.max(policy.generation);
        }
        error
    }
    fn apply_rotation(&mut self, policy: &UsePolicy, now: Timestamp) -> Result<()> {
        policy.validate(now)?;
        if self.revoked || self.burned {
            return Err(Error::denied("revoked or burned handle cannot rotate"));
        }
        let recipients = policy.recipients.iter().map(|r| r.custodian).collect();
        let replacement = if policy.budget.carry.is_some() {
            self.counts.carry_into(&policy.budget, recipients)?
        } else {
            CountBudget::new(&policy.budget, recipients)?
        };
        self.counts = replacement;
        self.sequenced_remaining = (policy.budget.mode == BudgetMode::Sequenced)
            .then_some(policy.budget.count)
            .flatten();
        self.generation = policy.generation;
        self.held = policy.generation;
        self.write_residual = false;
        self.rotate_at_source |= policy
            .uses
            .iter()
            .any(|u| matches!(u.form, UseForm::Contained { .. }))
            && policy.recipients.iter().any(|r| r.agent);
        self.revealed_agents.clear();
        Ok(())
    }
    /// Check current generation, revocation, expiry, burn and feed freshness without spending.
    /// Used for a secondary twin credential before its envelope is opened.
    pub fn live(&self, policy: &UsePolicy, now: Timestamp, as_of: Timestamp) -> Result<()> {
        if policy.handle != self.handle
            || policy.generation != self.generation
            || self.held != self.generation
        {
            return Err(Outcome::EpochStale.into());
        }
        if self.revoked || self.burned || now >= policy.expires {
            return Err(Error::denied("expired, revoked or burned handle"));
        }
        check_freshness(as_of, now, policy.revocation_freshness)
    }
    /// Revalidate an already-spent effect before replay or resumption. The driver proves
    /// the durable binding (caller, policy digest, parameters, and external key) first.
    /// Every admission check before rates/count/leakage spending is shared with `admit`.
    /// This does not authorize a new use or consume a second allowance.
    pub fn check_retry(
        &self,
        policy: &VerifiedPolicy<'_>,
        passport: &VerifiedPassport<'_>,
        context: &UseContext<'_>,
        ledger: &LeakageLedger,
        now: Timestamp,
    ) -> Result<()> {
        self.preflight(policy, passport, context, ledger, now, false)
            .map(|_| ())
    }

    fn preflight(
        &self,
        policy: &VerifiedPolicy<'_>,
        passport: &VerifiedPassport<'_>,
        context: &UseContext<'_>,
        ledger: &LeakageLedger,
        now: Timestamp,
        spends: bool,
    ) -> Result<AdmissionPlan> {
        let p = policy.policy();
        let request = passport.request();
        let nonce = (request.cell_key.to_bytes(), request.nonce);
        if policy.relay
            || policy.at != now
            || policy.caller != passport.caller()
            || policy.holder != request.cell_key.to_bytes()
            || policy.space != request.space
            || ((self.used.contains(&nonce) || self.releases.contains(&context.release))
                && (self.unclaimed.is_empty()
                    || !self
                        .unclaimed
                        .contains_key(&Self::claim_key(policy, passport, context)?)))
        {
            return Err(Error::denied(
                "passport and policy verification binding or replay",
            ));
        }
        if request.handle != self.handle {
            return Err(Error::denied("passport names another handle"));
        }
        let recipient = p
            .recipients
            .iter()
            .find(|r| r.principal == passport.caller() && r.custodian == context.custodian)
            .ok_or_else(|| Error::denied("wrong recipient custodian"))?;
        let clause = p.clause(&request.use_name)?;
        let mode = if clause.class == UseClass::Mediated(MraClass::Mra4) {
            CarryMode::S2Contained
        } else {
            CarryMode::S2Bound
        };
        let mut observed = p.evidence.with_observed(context.observed_capabilities)?;
        observed.policy_decrypts |= context.adapter.is_some_and(|a| {
            matches!(
                a.crypto_output,
                Some(
                    crate::custody::CryptoOutput::Decryption
                        | crate::custody::CryptoOutput::PublicDecryption
                )
            )
        });
        check_recipient(
            &observed,
            RecipientPath {
                mode,
                agent: recipient.agent,
                enforcement: context.enforcement,
                custody: context.custody,
                veiled: clause.class == UseClass::Veiled,
                signed_same_host_ack: p.acknowledgments.same_host_custody,
                require_attested: p.require_attested,
            },
        )?;
        self.live(p, now, context.revocation_as_of)?;
        if ledger.status() == crate::ledger::LedgerStatus::Frozen {
            return Err(Error::denied("lineage frozen"));
        }
        if &clause.destination != context.destination || !context.network_policy_allowed {
            return Err(Error::denied("destination or network policy"));
        }
        let params: BTreeMap<String, Parameter> = rtk_codec::from_slice_with_limits(
            &request.parameters,
            rtk_codec::Limits {
                max_size: 64 * 1024,
                max_depth: 12,
                max_seq_len: 1024,
            },
        )
        .map_err(|_| Error::outside())?;
        clause.validate_parameters(&params)?;
        let mut class = clause.class;
        let mut charged = clause.charged || p.require_charged;
        let mut credential = CredentialAction::UseAtGate;
        let mut write_residual = false;
        let mut candidates = 0;
        let mut closed_release = false;
        let mut output = None;
        match &clause.form {
            UseForm::Bound { .. } => {
                let a = context
                    .adapter
                    .ok_or_else(|| Error::denied("adapter absent"))?;
                if a.quarantined(clause) {
                    return Err(Error::denied("orp-reflection-detected"));
                }
                if (!a.reviewed && class != UseClass::Mediated(MraClass::Mra4))
                    || !a.grammar_valid
                    || !a.parameters_safe
                {
                    return Err(Error::outside());
                }
                candidates = u64::from(a.whole_value_candidate);
                closed_release = a.closed_release;
                if !a.crypto_metadata_complete() {
                    return Err(Error::denied("crypto authority or output metadata missing"));
                }
                if let Some(kind) = a.crypto_output {
                    if matches!(
                        kind,
                        crate::custody::CryptoOutput::Decryption
                            | crate::custody::CryptoOutput::PublicDecryption
                    ) {
                        let (format, authenticated, provenance) = context
                            .decryption
                            .ok_or_else(|| Error::from(Outcome::DecryptFailed))?;
                        crate::custody::check_decryption(format, authenticated, provenance)?;
                    }
                    output = Some(crate::custody::crypto_output(ledger.tier(), kind));
                }

                let key_kind = matches!(
                    observed.kind,
                    rtk_types::SecretKind::SigningKey
                        | rtk_types::SecretKind::MacKey
                        | rtk_types::SecretKind::DecryptionKey
                        | rtk_types::SecretKind::SshKey
                );
                if (class == UseClass::Mediated(MraClass::Mra1) || key_kind) && !a.key_bound
                    || a.key_bound && !a.entire_object_gate_built
                {
                    return Err(Error::denied(
                        "cryptographic keys require gate-built bound objects",
                    ));
                }
                class = a.effective_class(clause, ledger.id(), p.creator);
                if p.high_value && class != UseClass::Mediated(MraClass::Mra1) {
                    if a.safe_idempotent_read
                        && a.issuer_can_mint_twin
                        && !a.twin.is_some_and(|g| g.fallback())
                        && class != UseClass::Mediated(MraClass::Mra2)
                    {
                        return Err(Error::denied("high-value read requires twin on every call"));
                    }
                    charged |= class != UseClass::Mediated(MraClass::Mra2);
                    if !a.safe_idempotent_read {
                        if a.issuer_expiring_credentials {
                            Param::GateMintedAuthorityLifetime
                                .check(defaults::Value::Duration(context.gate_minted_lifetime))?;
                            if context.gate_minted_lifetime == DurationMs::ZERO {
                                return Err(Error::denied("zero minted lifetime"));
                            }
                            credential = CredentialAction::MintExpiring {
                                lifetime: context
                                    .gate_minted_lifetime
                                    .min(p.expires.saturating_since(now)),
                                high_value: true,
                            };
                        } else {
                            if recipient.agent
                                && !context.grant.is_some_and(|g| {
                                    g.permits(
                                        ControllerGrantKind::HighValueWrite,
                                        p,
                                        recipient.principal,
                                        clause,
                                        now,
                                    )
                                })
                            {
                                return Err(Outcome::CeremonyRequired.into());
                            }
                            write_residual = true;
                        }
                    }
                }
                if class == UseClass::Mediated(MraClass::Mra3)
                    && recipient.agent
                    && !p.acknowledgments.reviewed_not_tested
                {
                    return Err(Error::denied(
                        "fallback requires reviewed-not-tested acknowledgment",
                    ));
                }
                if a.key_bound
                    && class == UseClass::Mediated(MraClass::Mra1)
                    && !p.require_charged
                    && !clause.charged
                {
                    charged = false;
                }
            }
            UseForm::Contained { .. } => {
                let actual = context
                    .contained
                    .as_ref()
                    .ok_or_else(|| Error::denied("contained request evidence missing"))?;
                actual.check(&clause.form)?;
                if p.high_value {
                    return Err(Error::denied("high-value pass-through refused"));
                }
                let reviewed = class == UseClass::Mediated(MraClass::Mra3);
                if reviewed && !context.surface_reviewed {
                    return Err(Error::outside());
                }
                if reviewed && recipient.agent && !p.acknowledgments.reviewed_not_tested {
                    return Err(Error::denied(
                        "a reviewed surface requires reviewed-not-tested acknowledgment",
                    ));
                }
                if !reviewed
                    && recipient.agent
                    && !context.grant.is_some_and(|g| {
                        g.permits(
                            ControllerGrantKind::PassThrough,
                            p,
                            recipient.principal,
                            clause,
                            now,
                        )
                    })
                {
                    return Err(Outcome::CeremonyRequired.into());
                }
            }
            UseForm::Veiled { .. } | UseForm::VeiledAt { .. } => {
                if !context.veiled_cell_available {
                    return Err(Outcome::CapabilityAbsent.into());
                }
                // A retry returns the bytes its use already paid for, the last ones included.
                if spends {
                    ledger.require_veiled()?;
                }
                charged = true;
            }
        }
        // §25 E1: an unreviewed adapter may enforce grammar only under the explicitly
        // signed MRA-4 class and D4 ceremony; it never silently downgrades an opaque grant.
        if class == UseClass::Mediated(MraClass::Mra4)
            && recipient.agent
            && !context.grant.is_some_and(|g| {
                g.permits(
                    ControllerGrantKind::PassThrough,
                    p,
                    recipient.principal,
                    clause,
                    now,
                )
            })
        {
            return Err(Outcome::CeremonyRequired.into());
        }
        if !context.authority_allowed || !context.approvals_satisfied || !context.andon_clear {
            return Err(Outcome::PolicyDenied.into());
        }
        if clause.effect != context.operation_effect {
            return Err(Error::policy(
                "effect class differs from registered operation",
            ));
        }
        match (context.operation_effect, request.effect) {
            // A caller may journal a use without an external effect: its key then names the
            // release, whose stored bytes a retry gets.
            (EffectClass::E1, UseEffect::Internal | UseEffect::Journaled { .. }) => {}
            (
                EffectClass::E2,
                UseEffect::Journaled {
                    class: ExternalClass::E2,
                    ..
                },
            )
            | (
                EffectClass::E3,
                UseEffect::Journaled {
                    class: ExternalClass::E3,
                    ..
                },
            ) if context.journal_acknowledged => {}
            _ => return Err(Outcome::JournalUnavailable.into()),
        }
        // A use's release is scrubbed in custody (§7.11 scrubbing), which checks whatever it
        // carries against the value: a reply holding what others posted, a request echoed back,
        // a plaintext the agent chose, whatever the clause's class. Against a Tier L value that
        // check is one attempt against N_try and the rate, admitted with the use and before
        // anything is sent (§7.11 Tier L); the release then shows only whether anything matched.
        // A charged release (veiled ones included) is a fixed alphabet and is never scrubbed,
        // and neither is a release drawn from a public alphabet: neither carries a candidate.
        if !charged && !closed_release && ledger.tier() == crate::ledger::Tier::L {
            candidates += 1;
        }
        Ok(AdmissionPlan {
            class,
            charged,
            credential,
            write_residual,
            candidates,
            output,
        })
    }

    fn claim_key(
        policy: &VerifiedPolicy<'_>,
        passport: &VerifiedPassport<'_>,
        context: &UseContext<'_>,
    ) -> Result<[u8; 32]> {
        rtk_proto::tagged_digest(
            "ratatoskr.secret.internal-claim/1",
            &(
                policy.policy().digest()?,
                passport.request(),
                context.release,
                context.custodian,
            ),
        )
        .map_err(|_| Error::malformed("claim encoding"))
    }

    /// Stage a counted internal use without permission to execute. Persist
    /// this state first. Only a subsequent successful admit may run the use.
    pub fn reserve_internal(
        &mut self,
        policy: &VerifiedPolicy<'_>,
        passport: &VerifiedPassport<'_>,
        context: &UseContext<'_>,
        ledger: &mut LeakageLedger,
        now: Timestamp,
    ) -> Result<AdmittedUse> {
        let key = Self::claim_key(policy, passport, context)?;
        if !matches!(passport.request().effect, UseEffect::Internal)
            || self.unclaimed.contains_key(&key)
        {
            return Err(Error::denied("invalid internal reservation"));
        }
        let admission = self.admit(policy, passport, context, ledger, now)?;
        self.unclaimed.insert(key, admission.count());
        Ok(admission)
    }

    /// All validation precedes local mutation. Refusal leaves this state and ledger unchanged.
    /// For sequenced budgets, first call with `register: None`; only
    /// `secret-budget-unreachable` permits the driver to reserve at the spend register.
    /// Then call again with the same verified passport and the durable winner. A winner
    /// already spent at the external register is never refunded by a local refusal.
    /// Exact failure outcomes should also be recorded in the sealed use ledger by the driver.
    pub fn admit(
        &mut self,
        policy: &VerifiedPolicy<'_>,
        passport: &VerifiedPassport<'_>,
        context: &UseContext<'_>,
        ledger: &mut LeakageLedger,
        now: Timestamp,
    ) -> Result<AdmittedUse> {
        let AdmissionPlan {
            class,
            charged,
            credential,
            write_residual,
            candidates,
            output,
        } = self.preflight(policy, passport, context, ledger, now, true)?;
        let p = policy.policy();
        let request = passport.request();
        let nonce = (request.cell_key.to_bytes(), request.nonce);
        let clause = p.clause(&request.use_name)?;
        let recipient = p
            .recipients
            .iter()
            .find(|r| r.principal == passport.caller() && r.custodian == context.custodian)
            .ok_or_else(|| Error::denied("wrong recipient custodian"))?;
        let claim = if self.unclaimed.is_empty() {
            None
        } else {
            Some(Self::claim_key(policy, passport, context)?)
        };
        let stamp = if let Some(stamp) = claim.and_then(|key| self.unclaimed.remove(&key)) {
            stamp
        } else {
            let mut counts = self.counts.clone();
            let mut new_ledger = ledger.clone();
            let window = self.next_window(context.custodian, clause, now)?;
            if clause.rate.is_none() && candidates > 0 {
                return Err(Error::bound(Param::SecretUseRate));
            }
            for _ in 0..candidates {
                new_ledger.candidate_comparison()?;
            }
            if charged {
                new_ledger.ensure_active()?;
                let created = new_ledger.reserve(
                    context.release,
                    context.leak_slice,
                    context.ledger_owner,
                    clause.response_alphabet,
                )?;
                if !created {
                    return Err(Error::denied(
                        "charged use release identity already reserved or consumed",
                    ));
                }
            }
            let stamp = match counts.mode() {
                BudgetMode::None | BudgetMode::Partitioned => {
                    counts.spend_partitioned(context.custodian, context.count_slice)?
                }
                BudgetMode::Sequenced => context
                    .register
                    .ok_or_else(|| Error::from(Outcome::SecretBudgetUnreachable))?
                    .validate(
                        p,
                        context.custodian,
                        epoch_count_command(request, context.count_epoch)?,
                        1,
                    )?,
            };
            self.observe_sequenced_count(p, stamp);
            self.counts = counts;
            self.used.insert(nonce);
            self.releases.insert(context.release);
            *ledger = new_ledger;
            self.rates
                .insert((context.custodian, clause.name.clone()), window);
            stamp
        };
        let reveal_equivalent = class == UseClass::Mediated(MraClass::Mra4)
            || ledger.tier() == crate::ledger::Tier::L
                && context.adapter.is_some_and(|a| a.reads_own_verifier);
        if reveal_equivalent && recipient.agent {
            self.revealed_agents.insert(recipient.principal);
            self.rotate_at_source = true;
        }
        self.write_residual |= write_residual;
        Ok(AdmittedUse {
            handle: self.handle,
            lineage: ledger.id(),
            policy_digest: p.digest()?,
            class,
            charged,
            count: stamp,
            credential,
            reveal_equivalent,
            write_residual,
            release: context.release,
            response_alphabet: clause.response_alphabet,
            charge_source: crate::release::ChargeSource {
                slice: context.leak_slice,
                custodian: context.ledger_owner,
            },
            output,
            candidates,
        })
    }
    /// D3 records the residual as soon as a controller grants a write without an
    /// expiring issuer credential, including when that grant is never exercised.
    pub fn record_high_value_write_grant(
        &mut self,
        verified: &VerifiedPolicy<'_>,
        grant: &VerifiedControllerGrant,
        now: Timestamp,
    ) -> Result<()> {
        let p = verified.policy();
        self.live(p, now, now)?;
        let g = grant.grant();
        let clause = p.clause(&g.use_name)?;
        if verified.at != now
            || !p.high_value
            || !p.recipients.iter().any(|r| r.principal == g.recipient)
            || !grant.permits(
                ControllerGrantKind::HighValueWrite,
                p,
                g.recipient,
                clause,
                now,
            )
        {
            return Err(Outcome::CeremonyRequired.into());
        }
        self.write_residual = true;
        Ok(())
    }
    /// D4 records reveal at grant time, even if no use is ever performed. The record
    /// remains until rotation; the pin restricts gate delivery, not this exposure label. A person
    /// keeps pass-through, and no reveal to an agent is recorded for it.
    pub fn record_pass_through_grant(
        &mut self,
        verified: &VerifiedPolicy<'_>,
        grant: &VerifiedControllerGrant,
        now: Timestamp,
    ) -> Result<()> {
        let p = verified.policy();
        self.live(p, now, now)?;
        if verified.at != now || p.high_value || p.evidence.hard_floor() {
            return Err(Error::denied("pass-through grant forbidden"));
        }
        let g = grant.grant();
        let clause = p.clause(&g.use_name)?;
        if clause.class != UseClass::Mediated(MraClass::Mra4)
            || !p.acknowledgments.reveal_equivalent
            || !p.recipients.iter().any(|r| r.principal == g.recipient)
            || !grant.permits(
                ControllerGrantKind::PassThrough,
                p,
                g.recipient,
                clause,
                now,
            )
        {
            return Err(Outcome::CeremonyRequired.into());
        }
        if p.recipients
            .iter()
            .any(|r| r.principal == g.recipient && r.agent)
        {
            self.revealed_agents.insert(g.recipient);
            self.rotate_at_source = true;
        }
        Ok(())
    }
    /// Reveal is separate from a use right. It requires a human recipient under S3 or
    /// a creator-controller ceremony on a user-verified device; SC-1 hard floors still apply.
    pub fn reveal(
        &mut self,
        verified: &VerifiedPolicy<'_>,
        recipient: PrincipalId,
        path: RecipientPath,
        observed: &crate::custody::CapabilityEvidence,
        grant: Option<&VerifiedControllerGrant>,
        now: Timestamp,
    ) -> Result<()> {
        let p = verified.policy();
        self.live(p, now, now)?;
        if verified.at != now || verified.caller != recipient {
            return Err(Error::denied("reveal policy binding"));
        }
        let r = p
            .recipients
            .iter()
            .find(|r| r.principal == recipient)
            .ok_or_else(|| Error::denied("reveal recipient"))?;
        let mut path = path;
        path.mode = CarryMode::S3;
        path.agent = r.agent;
        path.require_attested = p.require_attested;
        path.signed_same_host_ack = p.acknowledgments.same_host_custody;
        check_recipient(&p.evidence.with_observed(observed)?, path)?;
        match p.reveal {
            crate::policy::Reveal::Never => return Err(Error::denied("reveal never")),
            crate::policy::Reveal::HumanRecipient if r.agent => {
                return Err(Outcome::CeremonyRequired.into());
            }
            crate::policy::Reveal::Controller => {
                let g = grant
                    .ok_or_else(|| Error::from(Outcome::CeremonyRequired))?
                    .grant();
                if g.kind != ControllerGrantKind::Reveal
                    || g.creator != p.creator
                    || g.handle != p.handle
                    || g.generation != p.generation
                    || g.recipient != recipient
                    || g.use_name != "reveal"
                {
                    return Err(Outcome::SignatureInvalid.into());
                }
                if g.expires <= now {
                    return Err(Error::denied("controller grant expired"));
                }
            }
            _ => {}
        }
        self.record_s3();
        Ok(())
    }
    /// For a sequenced parent, preflight with `register: None` before reserving the
    /// transferred count. Only `secret-budget-unreachable` permits the register write;
    /// retry this decision with its durable winner and persist before emitting the child.
    pub fn relay(
        &mut self,
        parent: &VerifiedPolicy<'_>,
        child: &UsePolicy,
        input: &RelayContext<'_>,
        ledger: &mut LeakageLedger,
        now: Timestamp,
    ) -> Result<RelayDecision> {
        let p = parent.policy();
        if !parent.relay
            || parent.at != now
            || !p
                .recipients
                .iter()
                .any(|r| r.principal == parent.caller && r.custodian == input.source_custodian)
        {
            return Err(Error::denied("relay authorization binding"));
        }
        self.live(p, now, input.revocation_as_of)?;
        if !input.share_authorized {
            return Err(Outcome::PolicyDenied.into());
        }
        if p.relay.is_none() {
            return Err(Error::denied("not relayable"));
        }
        if !p.relayable_to(input.target)
            || child.depth
                != p.depth
                    .checked_add(1)
                    .ok_or_else(|| Error::denied("relay depth overflow"))?
        {
            return Err(Error::denied("relay target or depth"));
        }
        if matches!(input.target, RelayTarget::Role { .. }) && !input.role_membership_verified {
            return Err(Error::denied("relay role membership not established"));
        }
        if !input.consent {
            return Err(Outcome::DeclinedByRecipientPolicy.into());
        }
        let policy = p.intersect(child, now)?;
        if policy.recipients.len() != 1
            || policy.recipients[0].agent != input.path.agent
            || policy.recipients[0].custodian != input.grant.custodian
        {
            return Err(Error::denied("relay recipient mismatch"));
        }
        if let RelayTarget::Principal(principal) = input.target
            && policy.recipients[0].principal != *principal
        {
            return Err(Error::denied("relay principal mismatch"));
        }
        for clause in &policy.uses {
            let mut path = input.path;
            path.mode = if clause.class == UseClass::Mediated(MraClass::Mra4) {
                CarryMode::S2Contained
            } else {
                CarryMode::S2Bound
            };
            path.agent = policy.recipients[0].agent;
            path.veiled = clause.class == UseClass::Veiled;
            path.signed_same_host_ack = policy.acknowledgments.same_host_custody;
            path.require_attested = policy.require_attested;
            check_recipient(
                &policy.evidence.with_observed(input.observed_capabilities)?,
                path,
            )?;
        }
        let uncounted = p.budget.mode == BudgetMode::None
            && child.budget.mode == BudgetMode::None
            && input.grant.size == 0;
        if !uncounted
            && (child.budget.mode != BudgetMode::Partitioned
                || child.budget.count != Some(input.grant.size)
                || child.budget.slices != vec![input.grant.clone()])
        {
            return Err(Error::denied("child requires its transferred partition"));
        }
        if ledger.id() != input.leakage.lineage {
            return Err(Error::denied("wrong relay lineage"));
        }
        let child_digest = child.digest()?;
        if self.relayed.contains(&child_digest) {
            return Err(Error::denied("sequenced relay already consumed"));
        }
        let mut next_ledger = ledger.clone();
        next_ledger.transfer(
            input.leakage.source,
            input.leakage.owner,
            input.leakage.child,
            input.grant.custodian,
            input.leakage.bits,
        )?;
        let mut counts = self.counts.clone();
        match counts.mode() {
            BudgetMode::Partitioned => {
                counts.transfer(
                    input.source_custodian,
                    input.source_slice,
                    input.grant.clone(),
                )?;
                counts.export_slice(input.grant.id)?;
            }
            BudgetMode::Sequenced => {
                let stamp = input
                    .register
                    .ok_or_else(|| Error::from(Outcome::SecretBudgetUnreachable))?
                    .validate(p, input.source_custodian, child_digest, input.grant.size)?;
                self.observe_sequenced_count(p, stamp);
                self.relayed.insert(child_digest);
            }
            BudgetMode::None => {}
        }
        self.counts = counts;
        *ledger = next_ledger;
        Ok(RelayDecision {
            policy,
            transferred: input.grant.size,
        })
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct LeakTransfer {
    /// The lineage the relaying custodian registered the value under. The policy only proposes one:
    /// a value it held before stays in the lineage it has (CI-3′).
    pub lineage: rtk_types::LineageId,
    pub source: SliceId,
    /// The relaying custodian as its leakage slices name it.
    pub owner: CustodianId,
    pub child: SliceId,
    pub bits: u32,
}
pub struct RelayContext<'a> {
    pub observed_capabilities: &'a crate::custody::CapabilityEvidence,
    pub leakage: LeakTransfer,
    /// Verified current role membership when target is a role; ignored for exact principals.
    pub role_membership_verified: bool,
    pub target: &'a RelayTarget,
    pub share_authorized: bool,
    pub consent: bool,
    pub source_custodian: CustodianId,
    pub source_slice: SliceId,
    pub grant: SliceGrant,
    pub register: Option<&'a WonReservation>,
    pub revocation_as_of: Timestamp,
    pub path: RecipientPath,
}
#[derive(Serialize)]
pub struct RelayDecision {
    pub policy: UsePolicy,
    pub transferred: u64,
}
