//! Private space authority for a secret use (§7.11, §12.1, §14.5).
//! Only a commitment goes into the sequencer policy. Its opening and
//! subsequent control openings travel locally, never through the broker.
use crate::{Signed, Statement};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_types::{DeviceId, Generation, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Authority as of the last published policy. An absent key grants nothing.
/// An end, where present, is the first instant at which the right is absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseGrants {
    pub generation: Generation,
    pub users: BTreeMap<PrincipalId, Option<Timestamp>>,
    pub approvers: BTreeMap<PrincipalId, Option<Timestamp>>,
    pub operators: BTreeMap<PrincipalId, Option<Timestamp>>,
    pub approvals_on_e3: bool,
    pub threshold: usize,
    /// Hides the rights from a broker enumerating possible assignments.
    pub policy_signature: rtk_crypto::Signature,
}

impl UseGrants {
    pub fn digest(&self) -> Result<[u8; 32], crate::ProtoError> {
        crate::tagged_digest("ratatoskr.custody.grants", self)
    }
}

/// An administrator signs the grant at a clear prefix. A later control
/// cannot be omitted between this position and the signed feed head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantAnchor {
    pub space: SpaceId,
    pub through: Seq,
    pub grants: [u8; 32],
    pub issuer: DeviceId,
}
impl Statement for GrantAnchor {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.custody.anchor", KeyClass::Device)
    }
}

/// Taken together with the space head under the sequencer fence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyHead {
    pub anchor: Signed<GrantAnchor>,
    pub members: BTreeMap<DeviceId, (PrincipalId, VerifyingKey)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AndonScope {
    Space,
    Principal(PrincipalId),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Andon {
    pub pause_dispatch: bool,
    pub stop_execution: bool,
}

impl Andon {
    pub fn engaged(self) -> bool {
        self.pause_dispatch || self.stop_execution
    }
}

/// A single sequenced change. Earlier senders replaced both bits.
pub const ANDON_CONTROL: &str = "rtk-sdk.andon/2";
pub const LEGACY_ANDON_CONTROL: &str = "rtk-sdk.andon";
pub fn change(
    name: &str,
    body: &[u8],
) -> Result<(AndonScope, Option<crate::AndonControl>, Andon), rtk_codec::Error> {
    if name == LEGACY_ANDON_CONTROL {
        let (scope, state) = rtk_codec::from_slice(body)?;
        return Ok((scope, None, state));
    }
    let (scope, control, raised) = rtk_codec::from_slice(body)?;
    Ok((
        scope,
        Some(control),
        Andon {
            pause_dispatch: raised,
            stop_execution: raised,
        },
    ))
}

impl Andon {
    pub fn update(&mut self, control: Option<crate::AndonControl>, state: Self) {
        if control != Some(crate::AndonControl::StopExecution) {
            self.pause_dispatch = state.pause_dispatch;
        }
        if control != Some(crate::AndonControl::PauseDispatch) {
            self.stop_execution = state.stop_execution;
        }
    }
}
