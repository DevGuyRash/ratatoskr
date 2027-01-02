//! Controller decision records for endpoint and authority replay (PRD §§12.9, 15.4).
use crate::{
    IdentityError, IdentityState, JournalPoint, RecoveryState, RevocationState, StatementState,
    WebAuthnVerifier,
};
use rtk_proto::ControllerSet;
use rtk_types::{DeviceId, HasOutcome, Outcome, Timestamp};
use serde::Serialize;
use std::cell::RefCell;

pub type Assertion = ([u8; 32], bool);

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

pub fn encode<E: HasOutcome>(
    state: &Result<IdentityState, E>,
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

/// The device's verifier, which remembers what it was asked.
pub struct Listening<'a> {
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
pub struct Asked(pub Vec<Assertion>);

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
