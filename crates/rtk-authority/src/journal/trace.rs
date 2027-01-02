//! Separate authority controller replay (§§4.6, 12.9, 15.4). Rebuild the
//! device history from the enrollment and the journal, including conflicts
//! with registrations held by other principals at the time of the decision.
use super::{PrincipalRecord, Result, replay_grants, walk};
use rtk_crypto::VerifyingKey;
use rtk_identity::{
    IdentityContext, IdentityState, JournaledIdentity, OrgRoot, RecordedIdentity, WebAuthnVerifier,
    controller_trace::{Asked, Assertion, encode},
};
use rtk_proto::{Signed, SponsoredAdmission};
use rtk_types::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MACHINE: &str = "runtime.authority.controllers";

#[derive(Serialize, Deserialize)]
pub(super) struct Input {
    pub record: PrincipalRecord,
    pub root: OrgRoot,
    pub code: Option<VerifyingKey>,
    pub sponsor: Option<Signed<SponsoredAdmission>>,
    pub others: BTreeSet<u64>,
    pub entries: Vec<RecordedIdentity>,
    pub deployment: bool,
    pub assertions: Option<Vec<Assertion>>,
}

pub(super) fn context<'a>(
    record: &'a PrincipalRecord,
    root: &'a OrgRoot,
    set: &'a rtk_identity::DeviceSet,
    initial_set: &'a rtk_proto::ControllerSet,
    now: Timestamp,
    verifier: Option<&'a dyn WebAuthnVerifier>,
) -> IdentityContext<'a> {
    let credential = &record.enrollment.credential.statement;
    IdentityContext {
        owner: credential.principal_id,
        initial_set,
        device_set: set,
        root: Some(root),
        bindings: &[],
        kt_head_at: now,
        kt_max_staleness: rtk_types::defaults::KT_MAX_STALENESS,
        windows: &credential.objection_windows,
        suspect: &[],
        recorded: &[],
        verifier,
    }
}

/// The deployment supplies the same external binding checks as the live
/// service. An authority without that adapter checks detached grants itself.
pub fn replay(
    bytes: &[u8],
    limits: rtk_codec::Limits,
    at: Timestamp,
    deployment: impl FnOnce(
        &[JournaledIdentity],
        &IdentityContext<'_>,
        Timestamp,
    ) -> Result<IdentityState>,
) -> Result<Vec<u8>> {
    let input: Input = rtk_codec::from_slice_with_limits(bytes, limits)?;
    let entries = input
        .entries
        .iter()
        .map(JournaledIdentity::of_recorded)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let credential = &input.record.enrollment.credential.statement;
    let initial = crate::authority::initial_devices(
        &input.record,
        input.code,
        &input.root,
        input.sponsor.as_ref(),
    )?
    .ok_or_else(crate::error::missing)?
    .with_enrolled_controllers(credential)?;
    let walked = walk(
        initial,
        &input.record,
        &entries,
        &input.others,
        &input.root,
        at,
    )?;
    let asked = input.assertions.map(Asked);
    let context = context(
        &input.record,
        &input.root,
        &walked.set,
        credential
            .controller_set
            .as_ref()
            .ok_or_else(crate::error::missing)?,
        at,
        asked.as_ref().map(|a| a as &dyn WebAuthnVerifier),
    );
    let result = if input.deployment {
        deployment(&entries, &context, at)
    } else {
        replay_grants(&entries, &context, at)
    };
    Ok(encode(&result)?)
}
