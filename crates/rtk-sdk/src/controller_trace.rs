//! What a device decides a principal's controllers by (§4.6, §4.11, §12.9), as a trace of its
//! decisions holds it (§15.4).
//!
//! The record holds what others signed and what this device read, and nothing derived from it: the
//! device set and the bindings are built from it again, by the code that built them the first time.
use crate::{PrincipalFacts, Result, SdkError, identity_bindings::StoredBinding};
pub(crate) use rtk_identity::controller_trace::{Listening, encode};
use rtk_identity::{
    IdentityError, JournalPoint, JournaledIdentity, WebAuthnVerifier,
    controller_trace::{Asked, Assertion},
};
use rtk_types::{DurationMs, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

pub const MACHINE: &str = "runtime.controllers";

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
