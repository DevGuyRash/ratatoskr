//! Where a principal's controller keys are held (PRD §12.9, §17.5, §25 F1).
//!
//! A controller set's class is decided from what was signed about each key, never from a setting:
//!
//! - every device states, under its device key, which controller keys it holds (each key signs for
//!   that), whether it serves agents, and marks of the machine it runs on;
//! - the org's identity authority states which keys of an org-managed set its services hold.
//!
//! The statements are in the principal's identity journal, so a key an agent's machine ever held
//! stays marked as reachable there: a copy cannot be ruled out. [`controller_custody`] turns them
//! into a class per key, and says on whose word each class rests where nothing more could be
//! compared. It cannot detect a person who runs a second machine for the agent and calls it
//! their own; the basis it returns names the device whose statement that would be.

use std::collections::{BTreeMap, BTreeSet};

use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{ControllerKeyId, ControllerSet, KeyMaterial, Signed, Statement};
use rtk_types::{
    ControllerSeparation, DeviceId, EnforcementClass, PrincipalId, Timestamp, WakeTier,
};
use serde::{Deserialize, Serialize};

use crate::controller::ControllerKeyInfo;
use crate::error::IdentityError;
use crate::org::IdentityAuthorityKeyCertificate;

/// A device's statement about the keys it holds and the machine it runs on.
pub const DEVICE_STANDING: StatementClass =
    StatementClass::new("ratatoskr.identity.device-standing", KeyClass::Device);
/// A controller key's own word that a device holds it.
pub const CONTROLLER_HOLDING: StatementClass = StatementClass::new(
    "ratatoskr.identity.controller-holding",
    KeyClass::Controller,
);
/// A device's word on what Ratatoskr can stop its agents from doing, and how it is woken.
pub const DEVICE_CLASSES: StatementClass =
    StatementClass::new("ratatoskr.identity.device-classes", KeyClass::Device);
/// The identity authority's statement of the controller keys its services hold.
pub const ORG_CONTROLLER_CUSTODY: StatementClass = StatementClass::new(
    "ratatoskr.identity.org-controller-custody",
    KeyClass::IdentityAuthority,
);

/// The identity authority's word on whose key a device's key is.
pub const NAMED_DEVICE: StatementClass = StatementClass::new(
    "ratatoskr.identity.named-device",
    KeyClass::IdentityAuthority,
);

/// A custodian's statement that no agent reaches the session of the person it works for.
pub const AGENTS_APART: StatementClass =
    StatementClass::new("ratatoskr.custodian.agents-apart", KeyClass::Device);
/// A device's statement of its custodian and the conformance that earns its class.
pub const DEVICE_CUSTODIAN: StatementClass =
    StatementClass::new("ratatoskr.identity.device-custodian", KeyClass::Device);

/// The most controller keys one device or org states.
const MAX_KEYS: usize = 16;

/// Marks of the machine a device runs on: digests under the principal, so they compare within it
/// and link nothing across principals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMark {
    /// Of the installed system's machine identity.
    pub machine: Option<[u8; 32]>,
    /// Of the running kernel, which containers on one machine share.
    pub boot: Option<[u8; 32]>,
}

impl HostMark {
    /// The marks of a machine for `principal`, from what the platform names it by.
    pub fn new(principal: PrincipalId, machine: Option<&[u8]>, boot: Option<&[u8]>) -> Self {
        let mark = |kind: &str, value: Option<&[u8]>| {
            value.and_then(|value| {
                rtk_proto::tagged_digest(
                    "ratatoskr.identity.host-mark",
                    &(kind, principal, serde_bytes::Bytes::new(value)),
                )
                .ok()
            })
        };
        Self {
            machine: mark("machine", machine),
            boot: mark("boot", boot),
        }
    }

    /// Whether both marks are of one machine; `None` when neither can be compared. Equal marks
    /// decide: two systems on one kernel, or one system seen twice.
    pub fn same_machine(&self, other: &Self) -> Option<bool> {
        let same = |a: Option<[u8; 32]>, b: Option<[u8; 32]>| Some(a? == b?);
        let (machine, boot) = (
            same(self.machine, other.machine),
            same(self.boot, other.boot),
        );
        if machine == Some(true) || boot == Some(true) {
            return Some(true);
        }
        // A machine that restarted has another boot mark: only its own identity tells two apart.
        machine
    }
}

/// A controller key's signature that `device` holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerHolding {
    /// The principal whose controller it is.
    pub principal: PrincipalId,
    /// The device that holds it.
    pub device: DeviceId,
    /// The key.
    pub key: rtk_crypto::VerifyingKey,
}

impl Statement for ControllerHolding {
    fn statement_class(&self) -> StatementClass {
        CONTROLLER_HOLDING
    }
}

/// The classes a member publishes of its own device (§12.6). Only the device can know them, so
/// they carry its signature wherever they are shown, and no authority repeats them as its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceClasses {
    /// The device.
    pub device: DeviceId,
    /// What stands between its agents and their effects.
    pub enforcement: EnforcementClass,
    /// The effect paths of its agents that pass no gate.
    pub unmediated_paths: BTreeSet<String>,
    /// How promptly it can be reached.
    pub wake_tier: WakeTier,
}

impl Statement for DeviceClasses {
    fn statement_class(&self) -> StatementClass {
        DEVICE_CLASSES
    }
}

/// What a device states about itself, signed by its device key. The latest one a device's
/// principal journaled is what holds; the earlier ones say which keys were once there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStanding {
    /// The principal.
    pub principal: PrincipalId,
    /// The device.
    pub device: DeviceId,
    /// The machine it runs on.
    pub host: HostMark,
    /// Whether an agent can use this device: it serves the local API. A device that only confirms
    /// a person's decisions serves none.
    pub serves_agents: bool,
    /// The controller keys it holds, each signing for it.
    pub controllers: Vec<Signed<ControllerHolding>>,
    /// Its classes, for whoever reads them apart from this statement; none where it serves no
    /// agent.
    pub classes: Option<Signed<DeviceClasses>>,
    /// When it was stated.
    pub at: Timestamp,
}

impl Statement for DeviceStanding {
    fn statement_class(&self) -> StatementClass {
        DEVICE_STANDING
    }
}

impl DeviceStanding {
    /// Check a standing `device` signed with `key` for `principal`, and every key it lists.
    pub fn verify<'a>(
        signed: &'a Signed<Self>,
        principal: PrincipalId,
        key: &rtk_crypto::VerifyingKey,
    ) -> Result<&'a Self, IdentityError> {
        let standing = signed
            .verify(key)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        if standing.principal != principal || standing.controllers.len() > MAX_KEYS {
            return Err(IdentityError::PolicyDenied);
        }
        if let Some(classes) = &standing.classes {
            let stated = classes
                .verify(key)
                .map_err(|_| IdentityError::SignatureInvalid)?;
            if stated.device != standing.device || stated.unmediated_paths.len() > MAX_KEYS {
                return Err(IdentityError::PolicyDenied);
            }
        }
        for holding in &standing.controllers {
            let held = holding
                .verify(&holding.statement.key)
                .map_err(|_| IdentityError::SignatureInvalid)?;
            if held.principal != principal || held.device != standing.device {
                return Err(IdentityError::PolicyDenied);
            }
        }
        Ok(standing)
    }

    /// Whether it says the same as `other`, whenever each was stated.
    pub fn same_as(&self, other: &Self) -> bool {
        Self {
            at: other.at,
            ..self.clone()
        } == *other
    }

    /// Whether it lists `key` among the controller keys it holds.
    pub fn holds(&self, key: &KeyMaterial) -> bool {
        matches!(key, KeyMaterial::Ed25519(key)
            if self.controllers.iter().any(|holding| holding.statement.key == *key))
    }
}

/// Which service of the org holds a key of an org-managed set (§25 F1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OrgHolder {
    /// The org's approval service, which made the key in its own store.
    ApprovalService,
    /// The accountable human operator, by the org's signed deployment statement.
    Operator(PrincipalId),
    /// The org's offline recovery controller, named in its root-signed configuration.
    Recovery,
}

/// The identity authority's statement of who holds the keys of `principal`'s org-managed set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgControllerCustody {
    /// The managed principal.
    pub principal: PrincipalId,
    /// Each key's holder.
    pub keys: Vec<(ControllerKeyId, OrgHolder)>,
    /// When it was stated.
    pub at: Timestamp,
}

impl Statement for OrgControllerCustody {
    fn statement_class(&self) -> StatementClass {
        ORG_CONTROLLER_CUSTODY
    }
}

/// An [`OrgControllerCustody`] with the authority key that signed it, certified by the org root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOrgCustody {
    /// The statement.
    pub custody: Signed<OrgControllerCustody>,
    /// The authority.
    pub authority: IdentityAuthorityKeyCertificate,
}

impl SignedOrgCustody {
    /// Check it against the pinned root of `principal`'s org.
    pub fn verify(
        &self,
        principal: PrincipalId,
        root: &crate::org::OrgRoot,
    ) -> Result<&OrgControllerCustody, IdentityError> {
        let custody = &self.custody.statement;
        if self.authority.org != root.org() || custody.principal != principal {
            return Err(IdentityError::PolicyDenied);
        }
        // It stays the org's word after the root was rotated.
        root.certified(&self.authority).verify(root, custody.at)?;
        self.custody
            .verify(&self.authority.key)
            .map_err(|_| IdentityError::SignatureInvalid)
    }
}

/// A device's custodian, as the device states it: the certificate KT publishes and the digest of
/// the conformance statement the custodian earns its class with (§25 F2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCustodian {
    /// The principal.
    pub principal: PrincipalId,
    /// The certified custodian key and its class.
    pub certificate: Signed<rtk_proto::CustodianKeyCertificate>,
    /// The key the custodian signs its statements with.
    pub statement_key: rtk_crypto::VerifyingKey,
    /// Keys this custodian rotated away from, newest first. Policies and relay certificates may
    /// still name them; nothing is sealed to one.
    pub earlier: Vec<rtk_crypto::X25519Public>,
    /// The conformance statement's digest.
    pub conformance: [u8; 32],
    /// The custodian's word that no agent reaches the person's session there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apart: Option<Signed<AgentsApart>>,
}

/// What an installed custodian states of the installation it belongs to, from the receipt only an
/// administrator can write: the service takes no agent's call from the account of the person who
/// decides, so what that person is shown there is theirs (§12.9 CC-2, §25 B3). The custodian runs
/// under an account of its own, which no agent can drive; the device, which agents may use, cannot
/// say this of itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsApart {
    /// The custodian that states it, whose certificate names the device.
    pub custodian: rtk_crypto::X25519Public,
}

impl Statement for AgentsApart {
    fn statement_class(&self) -> StatementClass {
        AGENTS_APART
    }
}

impl DeviceCustodian {
    /// Whether the custodian itself states that no agent reaches the person's session.
    fn agents_apart(&self) -> bool {
        let certificate = &self.certificate.statement;
        self.apart.as_ref().is_some_and(|apart| {
            certificate.custodian_class != rtk_types::CustodianClass::Sc3
                && apart
                    .verify(&self.statement_key)
                    .is_ok_and(|said| said.custodian == certificate.custodian_key)
        })
    }
}

impl Statement for DeviceCustodian {
    fn statement_class(&self) -> StatementClass {
        DEVICE_CUSTODIAN
    }
}

/// A reveal that fewer controller keys signed than reveal at once, and to which nobody objected within
/// the window (§12.9), as the identity authority says it for a custodian that reads no journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledReveal {
    /// The digest the confirming device signed for it, which names the policy, the device and the key
    /// the value is sealed to.
    pub decision: [u8; 32],
    /// When its window ended.
    pub at: Timestamp,
}

impl SettledReveal {
    /// The most that are named at once.
    pub const MAX: usize = 16;
    /// How long after the window's end it is named. The broker dates an objection before it hands it
    /// over, so one that came at the last moment is here by then.
    const MARGIN: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(1);

    /// Those that `statements`, a journal read to its end at `now`, leave to be carried out.
    pub fn among(statements: &[crate::StatementRecord], now: Timestamp) -> Vec<Self> {
        let mut settled: Vec<_> = statements
            .iter()
            .filter_map(|record| {
                let rtk_proto::ControllerStatementBody::RevealAllow { decision, .. } =
                    record.statement.statement.body
                else {
                    return None;
                };
                let crate::StatementState::Applied { at } = record.state else {
                    return None;
                };
                let lapses = at.saturating_add(rtk_types::defaults::SETTLED_REVEAL_LIFETIME);
                (at.saturating_add(Self::MARGIN) <= now && now < lapses)
                    .then_some(Self { decision, at })
            })
            .collect();
        // The newest are kept.
        settled.drain(..settled.len().saturating_sub(Self::MAX));
        settled
    }
}

/// Whose key a device's key is, as the org's identity authority says it from the principal's own
/// journal (§7.6, §7.11, §17.5). A person's first device certifies itself, so no signature in the
/// device-set chain or the log ties its key to the person; this one does, for whoever pins the org's
/// root and reads no journal: a custodian that must not take the word of its endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedDevice {
    /// Authority-certified role (§17.5). Older names cannot receive a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<rtk_proto::PrincipalKind>,
    /// The whole set, including thresholds, as the authority saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_set: Option<ControllerSet>,
    /// The principal.
    pub principal: PrincipalId,
    /// Its device.
    pub device: DeviceId,
    /// The device's key.
    pub key: rtk_crypto::VerifyingKey,
    /// The controller keys in force that this device holds where no agent of the principal reaches
    /// them ([`CustodyRecords::decides`]). With one, what it signs is its person's decision.
    pub controllers: Vec<KeyMaterial>,
    /// The device's own certificate of its custodian.
    pub custodian: Option<Signed<rtk_proto::CustodianKeyCertificate>>,
    /// The reveals nobody objected to in time. Only a device that decides is told them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub settled: Vec<SettledReveal>,
    /// When it was said.
    pub at: Timestamp,
    /// Until when it counts.
    pub expires: Timestamp,
}

impl Statement for NamedDevice {
    fn statement_class(&self) -> StatementClass {
        NAMED_DEVICE
    }
}

impl NamedDevice {
    /// The longest one counts.
    pub const LIFETIME: rtk_types::DurationMs = rtk_types::DurationMs::from_days(7);

    /// Check who said it against the pinned root of the org, and that it counts at `now`. The
    /// custodian certificate, where there is one, is the named device's own.
    pub fn verify<'a>(
        signed: &'a Signed<Self>,
        authority: &IdentityAuthorityKeyCertificate,
        root: &crate::org::OrgRoot,
        now: Timestamp,
    ) -> Result<&'a Self, IdentityError> {
        let named = &signed.statement;
        // The signer chose the date: a key that lapsed since could date itself back.
        for at in [named.at, now] {
            root.certified(authority).verify(root, at)?;
        }
        signed
            .verify(&authority.key)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        if now < named.at || now >= named.expires {
            return Err(IdentityError::PolicyInputStale);
        }
        if named.controllers.len() > MAX_KEYS
            || named.settled.len() > SettledReveal::MAX
            || named.expires > named.at.saturating_add(Self::LIFETIME)
        {
            return Err(IdentityError::PolicyDenied);
        }
        if let Some(custodian) = &named.custodian {
            let certificate = custodian
                .verify(&named.key)
                .map_err(|_| IdentityError::SignatureInvalid)?;
            if certificate.device != named.device {
                return Err(IdentityError::PolicyDenied);
            }
        }
        Ok(named)
    }
}

/// §4.5–4.6. A portable statement of the settled set and, only where
/// applicable, the device whose removal requires a separate decision.
/// No machine marks, agent paths, custodian or reveal history travel with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerStatus {
    pub principal: PrincipalId,
    pub set: ControllerSet,
    pub deciding: Option<DeviceId>,
    pub authority: IdentityAuthorityKeyCertificate,
    pub at: Timestamp,
}

impl Statement for ControllerStatus {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.identity.controller-status",
            KeyClass::IdentityAuthority,
        )
    }
}

impl ControllerStatus {
    pub fn verify<'a>(
        signed: &'a Signed<Self>,
        owner: PrincipalId,
        root: &crate::OrgRoot,
        at: Timestamp,
    ) -> Result<&'a Self, IdentityError> {
        let status = &signed.statement;
        if status.principal != owner
            || status.authority.org != root.org()
            || status.at.is_ahead_of(at)
        {
            return Err(IdentityError::PolicyDenied);
        }
        root.vouched(&status.authority, at)?;
        signed
            .verify(&status.authority.key)
            .map_err(|_| IdentityError::SignatureInvalid)
    }
}

/// Everything a principal's journal says about where its controller keys are, verified.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodyRecords {
    /// The standings of each device, oldest first.
    pub standings: BTreeMap<DeviceId, Vec<DeviceStanding>>,
    /// The devices that served no agent when they said so, on a machine where none was known.
    apart: BTreeMap<DeviceId, HostMark>,
    /// The devices whose custodian has stated that no agent reaches the person's session there.
    were_apart: std::collections::BTreeSet<DeviceId>,
    /// The org's latest statement.
    pub org: Option<OrgControllerCustody>,
    /// The custodian each device stated last.
    pub custodians: BTreeMap<DeviceId, DeviceCustodian>,
}

impl CustodyRecords {
    /// Take on what a device states of itself, in the order of the journal.
    pub fn state(&mut self, standing: DeviceStanding) {
        // Decided when it is said: no later statement, whoever makes it, takes it back.
        let apart = !standing.serves_agents
            && self
                .standings
                .values()
                .flatten()
                .filter(|earlier| earlier.serves_agents)
                .all(|agents| standing.host.same_machine(&agents.host) != Some(true));
        if apart {
            self.apart.insert(standing.device, standing.host);
        }
        self.standings
            .entry(standing.device)
            .or_default()
            .push(standing);
    }

    /// Whether some device that serves no agent was ever stated on a machine no agent-serving
    /// device was then known to run on. A device removed since still counts.
    pub fn had_separate_device(&self) -> bool {
        !self.apart.is_empty()
    }

    /// Whether what `device` signs is its person's decision (§20.1 condition 1), by the principal's
    /// journal alone. How a device was let in proves only that somebody let it in, and what it says
    /// of itself is the word of whoever can use its key:
    ///
    /// | How it came in | What that proves of it |
    /// |---|---|
    /// | it founded the principal | nothing: agents run there |
    /// | a person compared the code it showed (`rtkd device join`) | its keys were made controllers in the same step |
    /// | another device of the principal confirmed the link | the person let it in |
    /// | the recovery code | somebody had the code |
    ///
    /// So a device decides only if it holds a key of `set`, the controllers in force, itself: that
    /// is what the person gave to it and to no agent. One that ever served agents decides nothing,
    /// whatever it states later.
    pub fn decides(
        &self,
        device: DeviceId,
        set: &ControllerSet,
        active: &BTreeSet<DeviceId>,
    ) -> bool {
        self.holds_controllers(device, set)
            && controller_custody(set, device, active, self)
                .iter()
                .any(|key| key.basis == CustodyBasis::OwnDevice)
    }

    /// Whether `device` is the one its person was given the controllers on: apart from the agents
    /// when it said so, never one that served them, and holding a key of `set`.
    /// Removal still needs confirmation even when the key is no longer separate.
    pub fn holds_controllers(&self, device: DeviceId, set: &ControllerSet) -> bool {
        self.apart.contains_key(&device)
            && self
                .standings
                .get(&device)
                .is_some_and(|said| said.iter().all(|standing| !standing.serves_agents))
            && self
                .latest(device)
                .is_some_and(|said| set.keys().iter().any(|key| said.holds(key)))
    }

    /// Whether the custodian of `device` states that no agent there reaches the person's session.
    pub fn agents_apart(&self, device: DeviceId) -> bool {
        self.custodians
            .get(&device)
            .is_some_and(DeviceCustodian::agents_apart)
    }

    /// Take on the custodian that `device` states, in the order of the journal.
    pub(crate) fn state_custodian(&mut self, device: DeviceId, stated: DeviceCustodian) {
        if stated.agents_apart() {
            self.were_apart.insert(device);
        }
        self.custodians.insert(device, stated);
    }

    /// Whether the custodian of `device` has ever stated that no agent there reaches the person's
    /// session. For what was sequenced already: whoever reads it later, after the custodian took
    /// that back, has to judge it as the others did.
    pub fn were_agents_apart(&self, device: DeviceId) -> bool {
        self.were_apart.contains(&device)
    }

    /// What a decision on `device` is worth that a person confirmed by touching a security key
    /// ([`crate::verify_presence`]). The touch shows that somebody was there, not what they read
    /// (§25 B3), so it is a separate confirmation only where no agent could have changed that.
    pub fn touch_separation(&self, device: DeviceId) -> ControllerSeparation {
        if self.agents_apart(device) {
            ControllerSeparation::Cc2
        } else {
            ControllerSeparation::Cc3
        }
    }

    /// Whether a person whose controllers are `set` can confirm a decision on `device` with a
    /// security key that is one of them ([`Self::touch_separation`]).
    pub fn touch_decides(&self, set: &rtk_proto::ControllerSet, device: DeviceId) -> bool {
        self.touch_separation(device) != ControllerSeparation::Cc3
            && set.keys().iter().any(needs_a_person)
    }

    /// The standing in force for `device`.
    pub fn latest(&self, device: DeviceId) -> Option<&DeviceStanding> {
        self.standings.get(&device)?.last()
    }
}

/// What limits a class that rests on a device of the principal: who linked it.
const LINKED_BY: &str = "This is that installation's own word: a daemon that runs under the account of its agents cannot tell a device they linked from the person's";

/// What a person reads before they remove `device` of their principal `owner` (§4.6). The broker
/// that records the removal knows by these words that exactly this was confirmed.
pub fn render_device_removal(owner: PrincipalId, device: DeviceId, expiry: Timestamp) -> String {
    format!(
        "Remove device {device} of principal {owner}. It leaves every space the principal belongs to and cannot come back; only a new link admits it again. If it is the device you decide on, nothing can be decided for this principal afterwards except through its recovery code. This confirmation expires at {}.\n",
        expiry.rfc3339()
    )
}

/// On what the class of one controller key rests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CustodyBasis {
    /// `device`, on another machine, holds it and serves no agent.
    OtherMachine { device: DeviceId },
    /// `device` states that it holds the key and serves no agent; the machines could not be
    /// compared.
    StatedByDevice { device: DeviceId },
    /// The key's own kind needs a person at its authenticator for every signature, and no agent
    /// reaches the session in which that person reads what they sign.
    Authenticator,
    /// The key's own kind needs a person at its authenticator, but nothing shows that an agent could
    /// not choose what that person is shown.
    AuthenticatorInReach,
    /// The org's identity authority states who holds it.
    StatedByOrg(OrgHolder),
    /// It is this person's own device, which serves no agent.
    OwnDevice,
    /// `device`, which serves agents, holds it or once held it.
    AgentMachine { device: DeviceId },
    /// `device` holds it on the same machine the agent's device runs on.
    SameMachine { device: DeviceId },
    /// Nothing signed says where it is.
    Unstated,
}

impl CustodyBasis {
    /// The class it earns (§12.9).
    pub fn separation(&self) -> ControllerSeparation {
        match self {
            Self::OtherMachine { .. }
            | Self::StatedByDevice { .. }
            | Self::StatedByOrg(_)
            | Self::OwnDevice => ControllerSeparation::Cc1,
            Self::Authenticator => ControllerSeparation::Cc2,
            Self::AgentMachine { .. }
            | Self::SameMachine { .. }
            | Self::AuthenticatorInReach
            | Self::Unstated => ControllerSeparation::Cc3,
        }
    }

    /// Whether the agent's machine holds, or once held, the key.
    pub fn on_agent_host(&self) -> bool {
        matches!(self, Self::AgentMachine { .. } | Self::SameMachine { .. })
    }

    /// What a person is shown about it, naming whose word it is.
    pub fn label(&self) -> String {
        match self {
            Self::OtherMachine { device } => format!(
                "on another machine: held by device {device}, which states that it serves no agent. {LINKED_BY}"
            ),
            Self::StatedByDevice { device } => format!(
                "stated by device {device}, which says it holds the key and serves no agent; this machine could not be compared with it. {LINKED_BY}"
            ),
            Self::Authenticator => {
                "a hardware authenticator, by the kind of the key: each signature needs a person at it, and the installation's custodian states that no agent reaches their session"
                    .into()
            }
            Self::AuthenticatorInReach => {
                "a hardware authenticator, by the kind of the key: each signature needs a person at it, but an agent that reaches their session could change what they are shown"
                    .into()
            }
            Self::StatedByOrg(OrgHolder::ApprovalService) => {
                "stated by the organization's identity authority: its approval service holds the key"
                    .into()
            }
            Self::StatedByOrg(OrgHolder::Operator(operator)) => format!(
                "stated by the organization's identity authority: operator {operator} holds the key off the agent's machine"
            ),
            Self::StatedByOrg(OrgHolder::Recovery) => {
                "stated by the organization's identity authority: its offline recovery controller"
                    .into()
            }
            Self::OwnDevice => format!("on this device, which serves no agent. {LINKED_BY}"),
            Self::AgentMachine { device } => {
                format!("reachable: device {device}, which serves agents, holds or once held it")
            }
            Self::SameMachine { device } => {
                format!("reachable: device {device} holds it on the agent's own machine")
            }
            Self::Unstated => "nowhere any signed statement names".into(),
        }
    }
}

/// Where one controller key of a set is, as seen from one device of the principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyCustodyClass {
    /// The key.
    pub key: KeyMaterial,
    /// On what its class rests.
    pub basis: CustodyBasis,
}

impl KeyCustodyClass {
    /// The provenance [`crate::check_template_floor`] takes.
    pub fn info(&self) -> ControllerKeyInfo {
        ControllerKeyInfo {
            key: self.key.clone(),
            separation: self.basis.separation(),
            on_agent_host: self.basis.on_agent_host(),
        }
    }
}

/// Where each key of `set` is, for the class of `device` (§12.9). `active` are the principal's
/// devices now: a removed device that once served agents still taints the keys it held, and one
/// that is removed vouches for none.
pub fn controller_custody(
    set: &ControllerSet,
    device: DeviceId,
    active: &BTreeSet<DeviceId>,
    records: &CustodyRecords,
) -> Vec<KeyCustodyClass> {
    set.keys()
        .iter()
        .map(|key| KeyCustodyClass {
            key: key.clone(),
            basis: basis(key, device, active, records),
        })
        .collect()
}

fn basis(
    key: &KeyMaterial,
    device: DeviceId,
    active: &BTreeSet<DeviceId>,
    records: &CustodyRecords,
) -> CustodyBasis {
    // A device that states nothing about itself earns nothing.
    let Some(own) = records.latest(device).filter(|_| active.contains(&device)) else {
        return CustodyBasis::Unstated;
    };
    // An agent's machine that ever held the key may have kept it.
    for (holder, standings) in &records.standings {
        if standings
            .iter()
            .any(|standing| standing.serves_agents && standing.holds(key))
        {
            return CustodyBasis::AgentMachine { device: *holder };
        }
    }
    // A published host mark can be copied. A later daemon repeating it
    // cannot withdraw this device's own standing. Its own move to a known
    // agent machine, or proof that an agent held the key, still counts.
    if own.holds(key)
        && records.apart.get(&device).is_some_and(|host| {
            *host == own.host || host.machine.is_some() && host.machine == own.host.machine
        })
    {
        return CustodyBasis::OwnDevice;
    }
    let holders: Vec<&DeviceStanding> = active
        .iter()
        .filter_map(|holder| records.latest(*holder))
        .filter(|standing| standing.holds(key))
        .collect();
    let mut compared = true;
    let history = |device: DeviceId| records.standings.get(&device).into_iter().flatten();
    for holder in &holders {
        for agent in active
            .iter()
            .filter(|device| records.latest(**device).is_some_and(|s| s.serves_agents))
        {
            // Two systems on one kernel share its mark only until it restarts, so every mark
            // either ever stated counts.
            if history(holder.device).any(|own| {
                history(*agent).any(|other| own.host.same_machine(&other.host) == Some(true))
            }) {
                return CustodyBasis::SameMachine {
                    device: holder.device,
                };
            }
            compared &= records
                .latest(*agent)
                .is_some_and(|agent| holder.host.same_machine(&agent.host) == Some(false));
        }
    }
    if own.holds(key) {
        return CustodyBasis::OwnDevice;
    }
    if let Some(holder) = holders.first() {
        let device = holder.device;
        return if compared {
            CustodyBasis::OtherMachine { device }
        } else {
            CustodyBasis::StatedByDevice { device }
        };
    }
    if let Some(org) = &records.org
        && let Ok(id) = key.id()
        && let Some((_, holder)) = org.keys.iter().find(|(stated, _)| *stated == id)
    {
        return CustodyBasis::StatedByOrg(*holder);
    }
    if needs_a_person(key) {
        return if records.agents_apart(device) {
            CustodyBasis::Authenticator
        } else {
            CustodyBasis::AuthenticatorInReach
        };
    }
    CustodyBasis::Unstated
}

/// Whether the key's own kind needs a person's presence for every signature: a passkey, or an SSH
/// key a FIDO authenticator holds. The kind is what the public key says of itself.
pub(crate) fn needs_a_person(key: &KeyMaterial) -> bool {
    match key {
        KeyMaterial::Passkey { .. } => true,
        KeyMaterial::Ssh(line) => {
            rtk_crypto::SshPublicKey::from_openssh(line).is_ok_and(|key| key.needs_presence())
        }
        KeyMaterial::Ed25519(_)
        | KeyMaterial::ExternalEd25519(_)
        | KeyMaterial::CloudKms { .. }
        | KeyMaterial::OpenPgp { .. }
        | KeyMaterial::X509 { .. } => false,
    }
}
