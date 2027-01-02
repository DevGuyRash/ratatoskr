//! What a device decides a principal's controllers by (§4.6, §4.11, §12.9), as a trace of its
//! decisions holds it (§15.4).
//!
//! The record holds what others signed and what this device read, and nothing derived from it: the
//! device set and the bindings are built from it again, by the code that built them the first time.
use crate::{PrincipalFacts, Result, SdkError, identity_bindings::StoredBinding};
use rtk_identity::{
    IdentityError, IdentityState, JournalPoint, JournaledIdentity, RecoveryState, RevocationState,
    StatementState, WebAuthnVerifier,
};
use rtk_proto::ControllerSet;
use rtk_types::{DeviceId, DurationMs, HasOutcome, Outcome, Timestamp};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;

pub const MACHINE: &str = "runtime.controllers";

/// A question to the passkey verifier, by digest, and whether the assertion held.
type Assertion = ([u8; 32], bool);

#[derive(Serialize, Deserialize)]
pub(crate) struct Input {
    pub facts: PrincipalFacts,
    /// The facts with a recovery that nobody let in yet, where one is waiting.
    pub waiting: Option<PrincipalFacts>,
    /// The organization's root in force.
    pub root: Option<rtk_identity::OrgRoot>,
    /// The root behind the key that signed the credential.
    pub behind: Option<rtk_identity::OrgRoot>,
    pub entries: Vec<rtk_identity::RecordedIdentity>,
    pub bindings: Vec<StoredBinding>,
    pub recorded: Vec<u64>,
    pub kt_head_at: Timestamp,
    pub kt_max_staleness: DurationMs,
    /// The time of the decision, which a signed end of the journal can put after the clock's.
    pub now: Timestamp,
    pub read: JournalPoint,
    /// The passkey assertions that were checked. None for a device without a verifier.
    pub assertions: Option<Vec<Assertion>>,
}

/// How a statement, a recovery or a revocation stands.
#[derive(Serialize)]
enum Standing<'a> {
    Applied(Timestamp),
    /// Until when somebody may still object.
    Waiting(Timestamp),
    Vetoed,
    Deadlocked,
    Suspect,
    Authorized,
    Unbound,
    Refused(Outcome),
    /// A recovery that brings controllers too.
    With(&'a ControllerSet, Box<Standing<'a>>),
}

#[derive(Serialize)]
struct Decision<'a> {
    controllers: Option<&'a ControllerSet>,
    history: Vec<(&'a ControllerSet, JournalPoint)>,
    statements: Vec<(u64, [u8; 32], Standing<'a>)>,
    recoveries: Vec<(u64, Standing<'a>)>,
    revocations: Vec<(u64, Standing<'a>)>,
    contests: Vec<(DeviceId, JournalPoint, Option<JournalPoint>)>,
    void_codes: &'a [rtk_crypto::VerifyingKey],
}

pub(crate) fn encode(
    state: &Result<IdentityState>,
) -> std::result::Result<Vec<u8>, rtk_codec::Error> {
    let refused = |error: &IdentityError| Standing::Refused(error.outcome());
    let decision = state
        .as_ref()
        .map_err(HasOutcome::outcome)
        .map(|state| Decision {
            controllers: state.controller_set.as_ref(),
            history: state.history.iter().map(|h| (&h.set, h.point)).collect(),
            statements: state
                .statements
                .iter()
                .map(|record| {
                    let standing = match &record.state {
                        StatementState::Applied { at } => Standing::Applied(*at),
                        StatementState::Pending(change) => Standing::Waiting(change.window_ends),
                        StatementState::Vetoed => Standing::Vetoed,
                        StatementState::Deadlocked => Standing::Deadlocked,
                        StatementState::Suspect => Standing::Suspect,
                        StatementState::Refused(error) => refused(error),
                    };
                    (record.position, record.digest, standing)
                })
                .collect(),
            recoveries: state
                .recoveries
                .iter()
                .map(|record| {
                    let standing = match &record.state {
                        RecoveryState::WindowOpen { until } => Standing::Waiting(*until),
                        RecoveryState::Vetoed => Standing::Vetoed,
                        RecoveryState::Applied { at } => Standing::Applied(*at),
                        RecoveryState::Refused(error) => refused(error),
                    };
                    let standing = match &record.controllers {
                        Some(set) => Standing::With(set, Box::new(standing)),
                        None => standing,
                    };
                    (record.position, standing)
                })
                .collect(),
            revocations: state
                .revocations
                .iter()
                .map(|record| {
                    let standing = match &record.state {
                        RevocationState::Authorized => Standing::Authorized,
                        RevocationState::Unbound => Standing::Unbound,
                        RevocationState::Refused(error) => refused(error),
                    };
                    (record.position, standing)
                })
                .collect(),
            contests: state
                .contests
                .iter()
                .map(|contest| (contest.device, contest.since, contest.settled))
                .collect(),
            void_codes: &state.void_codes,
        });
    rtk_codec::to_vec(&decision)
}

/// Decide a recorded input again.
pub fn replay(bytes: &[u8], limits: rtk_codec::Limits, at: Timestamp) -> Result<Vec<u8>> {
    let input: Input = rtk_codec::from_slice_with_limits(bytes, limits)?;
    let entries = input
        .entries
        .iter()
        .map(JournaledIdentity::of_recorded)
        .collect::<core::result::Result<Vec<_>, IdentityError>>()?;
    let set = |facts: &PrincipalFacts| {
        let root = input.behind.clone();
        facts.device_set_behind(at, root.ok_or(SdkError::Outcome(Outcome::NotAdmitted)))
    };
    let device_set = set(&input.facts)?;
    let waiting = input.waiting.as_ref().map(set).transpose()?;
    let asked = input.assertions.map(Asked);
    let verifier = asked.as_ref().map(|asked| asked as &dyn WebAuthnVerifier);
    let bindings =
        crate::identity_bindings::of_stored(&input.facts, input.bindings, &entries, verifier)?;
    encode(&crate::identity_journal::decide(
        &crate::identity_journal::Evidence {
            facts: &input.facts,
            device_set: &device_set,
            waiting: waiting.as_ref(),
            root: input.root.as_ref(),
            entries: &entries,
            bindings: &bindings,
            recorded: &input.recorded,
            kt_head_at: input.kt_head_at,
            kt_max_staleness: input.kt_max_staleness,
            now: input.now,
            read: input.read,
            verifier,
        },
    ))
    .map_err(Into::into)
}

/// The device's verifier, which remembers what it was asked.
pub(crate) struct Listening<'a> {
    verifier: &'a dyn WebAuthnVerifier,
    asked: RefCell<Vec<Assertion>>,
}

impl<'a> Listening<'a> {
    pub fn new(verifier: &'a dyn WebAuthnVerifier) -> Self {
        Self {
            verifier,
            asked: RefCell::default(),
        }
    }

    pub fn heard(self) -> Vec<Assertion> {
        self.asked.into_inner()
    }
}

fn question(parts: [&[u8]; 6]) -> std::result::Result<[u8; 32], IdentityError> {
    rtk_proto::tagged_digest("ratatoskr.trace.assertion/1", &parts)
        .map_err(|_| IdentityError::SignatureInvalid)
}

impl WebAuthnVerifier for Listening<'_> {
    fn verify(
        &self,
        credential: &[u8],
        key: &[u8],
        challenge: [u8; 32],
        authenticator: &[u8],
        client: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), IdentityError> {
        let answer =
            self.verifier
                .verify(credential, key, challenge, authenticator, client, signature);
        let asked = question([
            credential,
            key,
            &challenge,
            authenticator,
            client,
            signature,
        ])?;
        self.asked.borrow_mut().push((asked, answer.is_ok()));
        answer
    }
}

/// Answers what the device's verifier was asked. Another assertion does not hold.
struct Asked(Vec<Assertion>);

impl WebAuthnVerifier for Asked {
    fn verify(
        &self,
        credential: &[u8],
        key: &[u8],
        challenge: [u8; 32],
        authenticator: &[u8],
        client: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), IdentityError> {
        let asked = question([
            credential,
            key,
            &challenge,
            authenticator,
            client,
            signature,
        ])?;
        match self.0.contains(&(asked, true)) {
            true => Ok(()),
            false => Err(IdentityError::SignatureInvalid),
        }
    }
}
