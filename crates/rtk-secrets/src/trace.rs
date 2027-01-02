//! The inputs of a decision about a secret's use, relay or reveal, so that it can be decided again
//! (PRD §15.4). None of them holds a value.
//!
//! The verified types cannot be read from bytes: whoever could would skip the verification. They are
//! put together here only to decide again, and only the encoded decision leaves this module.
use crate::custody::{CapabilityEvidence, CryptoOutput, Custody, DecryptionFormat, RecipientPath};
use crate::ledger::LeakageLedger;
use crate::machine::{
    AdapterAdmission, ContainedRequest, LeakTransfer, RelayContext, UseContext, UseState,
};
use crate::passport::VerifiedPassport;
use crate::policy::{
    ContainedForm, ControllerGrant, Destination, UsePolicy, VerifiedControllerGrant, VerifiedPolicy,
};
use crate::{CustodianId, ReleaseId, Result, SliceId, budget, twin};
use rtk_proto::{RelayTarget, UseRequest};
use rtk_types::{
    DurationMs, EffectClass, EnforcementClass, HasOutcome, PrincipalId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

pub const MACHINE: &str = "runtime.secret-use";

/// Which decision about a use is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Step {
    Admit,
    /// [`UseState::reserve_internal`]: the use is counted and may not run yet.
    Reserve,
    /// [`UseState::check_retry`]: it was counted before.
    Retry,
}

#[derive(Serialize, Deserialize)]
struct Policy {
    policy: UsePolicy,
    caller: PrincipalId,
    holder: [u8; 32],
    space: SpaceId,
    at: Timestamp,
    relay: bool,
}

#[derive(Serialize, Deserialize)]
struct Adapter {
    reviewed: bool,
    reflection: twin::ReflectionBook,
    grammar_valid: bool,
    parameters_safe: bool,
    safe_idempotent_read: bool,
    key_bound: bool,
    crypto_output: Option<CryptoOutput>,
    signing_authority: Option<(String, String)>,
    reads_own_verifier: bool,
    entire_object_gate_built: bool,
    twin: Option<twin::TwinGate>,
    issuer_can_mint_twin: bool,
    compares_every_call: bool,
    issuer_expiring_credentials: bool,
    whole_value_candidate: bool,
    closed_release: bool,
}

#[derive(Serialize, Deserialize)]
struct Contained {
    form: ContainedForm,
    position: String,
    method: Option<String>,
    path: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Context {
    observed_capabilities: CapabilityEvidence,
    operation_effect: EffectClass,
    custody: Custody,
    enforcement: EnforcementClass,
    custodian: CustodianId,
    ledger_owner: CustodianId,
    destination: Destination,
    network_policy_allowed: bool,
    adapter: Option<Adapter>,
    contained: Option<Contained>,
    surface_reviewed: bool,
    decryption: Option<(DecryptionFormat, bool, bool)>,
    authority_allowed: bool,
    approvals_satisfied: bool,
    andon_clear: bool,
    journal_acknowledged: bool,
    revocation_as_of: Timestamp,
    grant: Option<ControllerGrant>,
    veiled_cell_available: bool,
    count_slice: SliceId,
    register: Option<budget::WonReservation>,
    count_epoch: u64,
    leak_slice: SliceId,
    release: ReleaseId,
    gate_minted_lifetime: DurationMs,
}

#[derive(Serialize, Deserialize)]
struct Relay {
    observed_capabilities: CapabilityEvidence,
    leakage: LeakTransfer,
    role_membership_verified: bool,
    target: RelayTarget,
    share_authorized: bool,
    consent: bool,
    source_custodian: CustodianId,
    source_slice: SliceId,
    grant: budget::SliceGrant,
    register: Option<budget::WonReservation>,
    revocation_as_of: Timestamp,
    path: RecipientPath,
}

#[derive(Serialize, Deserialize)]
enum Question {
    Use {
        step: Step,
        request: Box<UseRequest>,
        caller: PrincipalId,
        context: Box<Context>,
        ledger: LeakageLedger,
    },
    Relay {
        child: Box<UsePolicy>,
        context: Box<Relay>,
        ledger: LeakageLedger,
    },
    Reveal {
        recipient: PrincipalId,
        path: RecipientPath,
        observed: CapabilityEvidence,
        grant: Option<ControllerGrant>,
    },
}

/// Everything one decision is made from, as it stood before.
#[derive(Serialize, Deserialize)]
pub struct Input {
    state: UseState,
    policy: Policy,
    question: Question,
}

impl Input {
    pub fn of_use(
        step: Step,
        state: &UseState,
        policy: &VerifiedPolicy<'_>,
        passport: &VerifiedPassport<'_>,
        context: &UseContext<'_>,
        ledger: &LeakageLedger,
    ) -> Self {
        let question = Question::Use {
            step,
            request: Box::new(passport.request().clone()),
            caller: passport.caller(),
            context: Box::new(context.into()),
            ledger: ledger.clone(),
        };
        Self::new(state, policy, question)
    }

    pub fn of_relay(
        state: &UseState,
        parent: &VerifiedPolicy<'_>,
        child: &UsePolicy,
        context: &RelayContext<'_>,
        ledger: &LeakageLedger,
    ) -> Self {
        let question = Question::Relay {
            child: Box::new(child.clone()),
            context: Box::new(context.into()),
            ledger: ledger.clone(),
        };
        Self::new(state, parent, question)
    }

    pub fn of_reveal(
        state: &UseState,
        policy: &VerifiedPolicy<'_>,
        recipient: PrincipalId,
        path: RecipientPath,
        observed: &CapabilityEvidence,
        grant: Option<&VerifiedControllerGrant>,
    ) -> Self {
        let question = Question::Reveal {
            recipient,
            path,
            observed: observed.clone(),
            grant: grant.map(|grant| grant.grant().clone()),
        };
        Self::new(state, policy, question)
    }

    fn new(state: &UseState, policy: &VerifiedPolicy<'_>, question: Question) -> Self {
        Self {
            state: state.clone(),
            policy: Policy {
                policy: policy.policy.clone(),
                caller: policy.caller,
                holder: policy.holder,
                space: policy.space,
                at: policy.at,
                relay: policy.relay,
            },
            question,
        }
    }

    /// Decide it again, encoded as [`encode`] encodes what was decided first.
    pub fn decide(self, now: Timestamp) -> std::result::Result<Vec<u8>, rtk_codec::Error> {
        let mut state = self.state;
        let policy = VerifiedPolicy {
            policy: &self.policy.policy,
            caller: self.policy.caller,
            holder: self.policy.holder,
            space: self.policy.space,
            at: self.policy.at,
            relay: self.policy.relay,
        };
        match self.question {
            Question::Use {
                step,
                request,
                caller,
                context,
                mut ledger,
            } => {
                let passport = VerifiedPassport {
                    request: &request,
                    caller,
                };
                let grant = context.grant.clone().map(VerifiedControllerGrant::recorded);
                let adapter = context.adapter.as_ref().map(Adapter::admission);
                let context = context.lend(adapter.as_ref(), grant.as_ref());
                let ledger = &mut ledger;
                match step {
                    Step::Admit => {
                        let decided = state.admit(&policy, &passport, &context, ledger, now);
                        encode(&decided, &state, Some(ledger))
                    }
                    Step::Reserve => {
                        let decided =
                            state.reserve_internal(&policy, &passport, &context, ledger, now);
                        encode(&decided, &state, Some(ledger))
                    }
                    Step::Retry => {
                        let decided = state.check_retry(&policy, &passport, &context, ledger, now);
                        encode(&decided, &state, Some(ledger))
                    }
                }
            }
            Question::Relay {
                child,
                context,
                mut ledger,
            } => {
                let decided = state.relay(&policy, &child, &context.lend(), &mut ledger, now);
                encode(&decided, &state, Some(&ledger))
            }
            Question::Reveal {
                recipient,
                path,
                observed,
                grant,
            } => {
                let grant = grant.map(VerifiedControllerGrant::recorded);
                let decided =
                    state.reveal(&policy, recipient, path, &observed, grant.as_ref(), now);
                encode(&decided, &state, None)
            }
        }
    }
}

/// Decide a recorded input again.
pub fn replay(
    bytes: &[u8],
    limits: rtk_codec::Limits,
    now: Timestamp,
) -> std::result::Result<Vec<u8>, rtk_codec::Error> {
    rtk_codec::from_slice_with_limits::<Input>(bytes, limits)?.decide(now)
}

/// What was decided, and what is left of the counts, the rates and the leakage budget after it.
pub fn encode<T: Serialize>(
    decided: &Result<T>,
    state: &UseState,
    ledger: Option<&LeakageLedger>,
) -> std::result::Result<Vec<u8>, rtk_codec::Error> {
    rtk_codec::to_vec(&(decided.as_ref().map_err(HasOutcome::outcome), state, ledger))
}

impl From<&AdapterAdmission<'_>> for Adapter {
    fn from(admission: &AdapterAdmission<'_>) -> Self {
        let AdapterAdmission {
            reviewed,
            reflection,
            grammar_valid,
            parameters_safe,
            safe_idempotent_read,
            key_bound,
            crypto_output,
            signing_authority,
            reads_own_verifier,
            entire_object_gate_built,
            twin,
            issuer_can_mint_twin,
            compares_every_call,
            issuer_expiring_credentials,
            whole_value_candidate,
            closed_release,
        } = admission.clone();
        Self {
            reviewed,
            reflection: reflection.clone(),
            grammar_valid,
            parameters_safe,
            safe_idempotent_read,
            key_bound,
            crypto_output,
            signing_authority,
            reads_own_verifier,
            entire_object_gate_built,
            twin: twin.cloned(),
            issuer_can_mint_twin,
            compares_every_call,
            issuer_expiring_credentials,
            whole_value_candidate,
            closed_release,
        }
    }
}

impl Adapter {
    fn admission(&self) -> AdapterAdmission<'_> {
        AdapterAdmission {
            reviewed: self.reviewed,
            reflection: &self.reflection,
            grammar_valid: self.grammar_valid,
            parameters_safe: self.parameters_safe,
            safe_idempotent_read: self.safe_idempotent_read,
            key_bound: self.key_bound,
            crypto_output: self.crypto_output,
            signing_authority: self.signing_authority.clone(),
            reads_own_verifier: self.reads_own_verifier,
            entire_object_gate_built: self.entire_object_gate_built,
            twin: self.twin.as_ref(),
            issuer_can_mint_twin: self.issuer_can_mint_twin,
            compares_every_call: self.compares_every_call,
            issuer_expiring_credentials: self.issuer_expiring_credentials,
            whole_value_candidate: self.whole_value_candidate,
            closed_release: self.closed_release,
        }
    }
}

impl From<&UseContext<'_>> for Context {
    fn from(context: &UseContext<'_>) -> Self {
        // Every field by name: one that is added here and forgotten there does not compile.
        let UseContext {
            observed_capabilities,
            operation_effect,
            custody,
            enforcement,
            custodian,
            ledger_owner,
            destination,
            network_policy_allowed,
            adapter,
            contained,
            surface_reviewed,
            decryption,
            authority_allowed,
            approvals_satisfied,
            andon_clear,
            journal_acknowledged,
            revocation_as_of,
            grant,
            veiled_cell_available,
            count_slice,
            register,
            count_epoch,
            leak_slice,
            release,
            gate_minted_lifetime,
        } = context;
        Self {
            observed_capabilities: (*observed_capabilities).clone(),
            operation_effect: *operation_effect,
            custody: *custody,
            enforcement: *enforcement,
            custodian: *custodian,
            ledger_owner: *ledger_owner,
            destination: (*destination).clone(),
            network_policy_allowed: *network_policy_allowed,
            adapter: adapter.map(Adapter::from),
            contained: contained.map(|contained| Contained {
                form: contained.form,
                position: contained.position.into(),
                method: contained.method.map(Into::into),
                path: contained.path.map(Into::into),
            }),
            surface_reviewed: *surface_reviewed,
            decryption: *decryption,
            authority_allowed: *authority_allowed,
            approvals_satisfied: *approvals_satisfied,
            andon_clear: *andon_clear,
            journal_acknowledged: *journal_acknowledged,
            revocation_as_of: *revocation_as_of,
            grant: grant.map(|grant| grant.grant().clone()),
            veiled_cell_available: *veiled_cell_available,
            count_slice: *count_slice,
            register: register.cloned(),
            count_epoch: *count_epoch,
            leak_slice: *leak_slice,
            release: *release,
            gate_minted_lifetime: *gate_minted_lifetime,
        }
    }
}

impl Context {
    fn lend<'a>(
        &'a self,
        adapter: Option<&'a AdapterAdmission<'a>>,
        grant: Option<&'a VerifiedControllerGrant>,
    ) -> UseContext<'a> {
        UseContext {
            observed_capabilities: &self.observed_capabilities,
            operation_effect: self.operation_effect,
            custody: self.custody,
            enforcement: self.enforcement,
            custodian: self.custodian,
            ledger_owner: self.ledger_owner,
            destination: &self.destination,
            network_policy_allowed: self.network_policy_allowed,
            adapter,
            contained: self.contained.as_ref().map(|contained| ContainedRequest {
                form: contained.form,
                position: &contained.position,
                method: contained.method.as_deref(),
                path: contained.path.as_deref(),
            }),
            surface_reviewed: self.surface_reviewed,
            decryption: self.decryption,
            authority_allowed: self.authority_allowed,
            approvals_satisfied: self.approvals_satisfied,
            andon_clear: self.andon_clear,
            journal_acknowledged: self.journal_acknowledged,
            revocation_as_of: self.revocation_as_of,
            grant,
            veiled_cell_available: self.veiled_cell_available,
            count_slice: self.count_slice,
            register: self.register.as_ref(),
            count_epoch: self.count_epoch,
            leak_slice: self.leak_slice,
            release: self.release,
            gate_minted_lifetime: self.gate_minted_lifetime,
        }
    }
}

impl From<&RelayContext<'_>> for Relay {
    fn from(context: &RelayContext<'_>) -> Self {
        let RelayContext {
            observed_capabilities,
            leakage,
            role_membership_verified,
            target,
            share_authorized,
            consent,
            source_custodian,
            source_slice,
            grant,
            register,
            revocation_as_of,
            path,
        } = context;
        Self {
            observed_capabilities: (*observed_capabilities).clone(),
            leakage: *leakage,
            role_membership_verified: *role_membership_verified,
            target: (*target).clone(),
            share_authorized: *share_authorized,
            consent: *consent,
            source_custodian: *source_custodian,
            source_slice: *source_slice,
            grant: grant.clone(),
            register: register.cloned(),
            revocation_as_of: *revocation_as_of,
            path: *path,
        }
    }
}

impl Relay {
    fn lend(&self) -> RelayContext<'_> {
        RelayContext {
            observed_capabilities: &self.observed_capabilities,
            leakage: self.leakage,
            role_membership_verified: self.role_membership_verified,
            target: &self.target,
            share_authorized: self.share_authorized,
            consent: self.consent,
            source_custodian: self.source_custodian,
            source_slice: self.source_slice,
            grant: self.grant.clone(),
            register: self.register.as_ref(),
            revocation_as_of: self.revocation_as_of,
            path: self.path,
        }
    }
}
