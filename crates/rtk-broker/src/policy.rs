//! The broker-enforced space policy and the header-level rights checks built on `rtk-policy`.
//!
//! A space's broker-enforced policy is the document carried by its `PolicyGeneration` authority
//! events (§19 category 6): roles with their rights, which roles each principal holds, the
//! membership lock, the visibility (with the directory card when Listed, §13.1, so a listing is
//! a sequenced policy-generation change visible to every member, T-AX-2), the join mode and the
//! hop limit. The broker decides only what the header lets it decide (§6.4, SEC-24-T5): who may
//! send, react, root a request, claim, wake (and how high), spend against a ledger, invite,
//! remove, burn, list and administer. Endpoints re-check everything from their own role proofs;
//! for a right enforced at both places the stricter result governs.

use std::collections::{BTreeMap, BTreeSet};

use rtk_identity::MembershipLock;
use rtk_policy::{
    AuthorityInput, Boundary, InheritedConstraints, MandatoryRestrictions, OperationRegistry,
    OperationRequest, Right, effective_authority,
};
use rtk_proto::{Card, CardSubject, JoinMode, Signed};
use rtk_types::{
    Confidentiality, Discoverability, Generation, Outcome, PrincipalId, SpaceId, Timestamp,
    WakeLevel,
};
use rtk_wake::{WakeRights, WakeTargetScope};
use serde::{Deserialize, Serialize};

use crate::error::{BrokerError, BrokerResult};

/// The rights the broker enforces from the header.
pub mod rights {
    /// Send ordinary messages.
    pub const SEND: &str = "send";
    /// Read and react (`reaction.send` in the operation registry needs only this, so
    /// announcement readers react without `send`).
    pub const READ: &str = "read";
    /// Spend against a ledger named by the header's budget claim (`spend:<ledger>`).
    pub const SPEND: &str = "spend";
    /// Start a root request (§6.4).
    pub const REQUEST_ROOT: &str = "request:root";
    /// Claim a request (§14.2).
    pub const CLAIM: &str = "claim";
    /// Wake at `normal`.
    pub const WAKE_NORMAL: &str = "wake:normal";
    /// Wake at `urgent`.
    pub const WAKE_URGENT: &str = "wake:urgent";
    /// Start a two-phase interrupt (§14.6).
    pub const WAKE_INTERRUPT: &str = "wake:interrupt";
    /// Wake every member of a role (§11.5).
    pub const WAKE_MULTICAST: &str = "wake:multicast";
    /// Add devices to the space (§4.3).
    pub const INVITE: &str = "invite";
    /// Approve admissions (§13.9).
    pub const ADMIT: &str = "admit";
    /// Remove another principal's devices.
    pub const REMOVE: &str = "remove";
    /// Burn a message explicitly (§8.4).
    pub const BURN: &str = "burn";
    /// List the space in the directory (§13.1, §13.9).
    pub const LIST: &str = "list";
    /// Administer the space policy, and step visibility between Private and Unlisted.
    pub const ADMIN: &str = "space:admin";
    /// Attach a mirror or relay-sealed bridge (§17.6). A floor right no template hands out; it
    /// is delegated on its own, without administering the space.
    pub const BRIDGE_ATTACH: &str = "bridge:attach";
    /// Register a webhook of each kind (§17.3). Floor rights too, each delegated on its own.
    pub const WEBHOOK_PING: &str = "webhook:register:ping";
    pub const WEBHOOK_EGRESS: &str = "webhook:register:egress";
    pub const WEBHOOK_INGEST: &str = "webhook:register:ingest";
    /// Record reconciler resolutions (§10.2).
    pub const RECONCILE: &str = "reconcile";
    /// Edit named roles (§12.2): here, bring the rights below in line with what they confer.
    pub const ROLE_EDIT: &str = "role:edit";
    /// Create named roles and issue or revoke grants (§12.2, §12.3). What they confer is sealed; the
    /// broker orders commits after the controls of those who hold them ([`SpacePolicy::may_change_authority`]).
    pub const ROLE_CREATE: &str = "role:create";
    pub const GRANT_ISSUE: &str = "grant:issue";
    /// Submit abuse reports (§9.4).
    pub const REPORT: &str = "report";

    /// Every right the broker enforces.
    pub const ALL: [&str; 22] = [
        SEND,
        READ,
        SPEND,
        REQUEST_ROOT,
        CLAIM,
        WAKE_NORMAL,
        WAKE_URGENT,
        WAKE_INTERRUPT,
        WAKE_MULTICAST,
        INVITE,
        ADMIT,
        REMOVE,
        BURN,
        LIST,
        ADMIN,
        BRIDGE_ATTACH,
        WEBHOOK_PING,
        WEBHOOK_EGRESS,
        WEBHOOK_INGEST,
        RECONCILE,
        ROLE_EDIT,
        REPORT,
    ];
    /// Create a link of a level, and revoke one that somebody else made (§13.8). The broker checks
    /// it when a link is made or revoked. Whether a request to make one is answered at all is the
    /// endpoint's to judge from the sealed grants, so [`enforces`](super::enforces) leaves it out.
    pub const LINKS: [&str; 4] = [
        "link:create:L0",
        "link:create:L1",
        "link:create:L2",
        "link:create:L3",
    ];
    /// Rights the broker is told of and does not enforce.
    pub const TOLD: [&str; 2] = [ROLE_CREATE, GRANT_ISSUE];
}

/// Whether the broker enforces `right`, or a part of it, from the header. Every other right is the
/// endpoints' alone to judge.
pub fn enforces(right: &Right) -> bool {
    rights::ALL.iter().any(|name| {
        Right::new(*name).is_ok_and(|enforced| enforced.covers(right) || right.covers(&enforced))
    })
}

/// How a space's sealed policy departs from its broker roles for one member (§11.3, §12.2): what
/// named roles, grants and authority revisions add, and what they take away.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Departure {
    pub conferred: BTreeSet<Right>,
    pub withheld: BTreeSet<Right>,
}

// A member whose rights depart from its assigned roles holds one role of its own with the result.
// The roles it was assigned stay named, without conferring anything, so that a later change to
// them, or the end of the departure, still finds them.
const OWN: &str = "rights-of:";
const ASSIGNED: &str = "assigned:";
const DEFAULTS: &str = "assigned-defaults";
/// The role of whoever created the space.
const OWNER: &str = "owner";

/// The broker-enforced policy of one space.
///
/// Optional fields are left out while they say what a policy without them meant, so
/// a policy stored before them is read, and written again as it was (§19).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct SpacePolicy {
    /// §4.6. Members of this group permit self-replacement by external commit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub external_rejoin: bool,
    /// Confirmed time limits for already sequenced messages (§8.3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tightenings: Vec<rtk_retention::policy::Tightening>,
    /// The policy generation; each change is the previous generation plus one.
    pub generation: Generation,
    /// Roles by name, with the rights each grants.
    pub roles: BTreeMap<String, BTreeSet<Right>>,
    /// The roles each named principal holds.
    pub assignments: BTreeMap<PrincipalId, BTreeSet<String>>,
    /// The roles every other member holds.
    pub default_roles: BTreeSet<String>,
    /// The membership lock of a direct, solo or bridged-pair space (§6.11).
    pub lock: MembershipLock,
    /// Axis A (§6.2).
    pub visibility: Discoverability,
    /// Axis B (§6.2).
    pub confidentiality: Confidentiality,
    /// How a Listed space admits (§13.2); request-to-join is the default for a Listed space.
    pub join_mode: JoinMode,
    /// Listed spaces require a directory card. Unlisted spaces may publish an
    /// admission key to callers who already know the space identifier (§13.9).
    pub card: Option<Signed<Card>>,
    /// The largest request hop count (§6.4); bounded by the broker's own limit too.
    pub max_hops: u32,
    /// Monetary slices. A signed header budget claim reserves its maximum before acceptance.
    pub budgets: BTreeMap<String, crate::budget::BudgetSlice>,
    /// Position through which the publisher applied sealed spending restrictions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_through: Option<rtk_types::Seq>,
    /// Whether the space allows webhooks (§17.3). Where it does not, no role grants one.
    #[serde(default = "allowed", skip_serializing_if = "is_allowed")]
    pub webhooks: bool,
    /// Fixed at creation when the members choose one public thread ID (§24 T30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only_thread: Option<rtk_types::ThreadId>,
    /// The space's own policy says Listed, and the space is Unlisted here only until its card can
    /// carry an admission key (§13.9). What is said in a transparent space from then on is meant
    /// for everyone, and becomes readable with the card.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub awaiting_card: bool,
    /// Effective restrictions, without the sealed role names (§11.3).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub wake_limits: BTreeMap<PrincipalId, BTreeMap<Timestamp, WakeLimits>>,
    /// Opaque commitment to the private grants for custody (§7.11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody: Option<Signed<rtk_proto::custody::GrantAnchor>>,
    /// Eligible replacements and the electorate (§18.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub succession: Option<crate::succession::Plan>,
    /// First instant at which a published right no longer counts (§8.4, §12.2).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub expires: BTreeMap<PrincipalId, BTreeMap<Right, Timestamp>>,
}
fn allowed() -> bool {
    true
}
fn is_allowed(value: &bool) -> bool {
    *value
}
impl Serialize for SpacePolicy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, serializer)
    }
}
impl<'de> Deserialize<'de> for SpacePolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct Fields(#[serde(with = "SpacePolicy")] SpacePolicy);
        rtk_proto::compat::fields(deserializer).map(|Fields(policy)| policy)
    }
}

impl SpacePolicy {
    /// The default policy of a new space: Sealed and Private (§6.2), with `creator` holding an
    /// `owner` role that administers the space and every other member holding `member`.
    pub fn new_private(creator: PrincipalId) -> Self {
        let owner: BTreeSet<Right> = [
            rights::SEND,
            rights::READ,
            rights::REQUEST_ROOT,
            rights::CLAIM,
            rights::SPEND,
            rights::WAKE_NORMAL,
            rights::WAKE_URGENT,
            rights::WAKE_INTERRUPT,
            rights::INVITE,
            rights::ADMIT,
            rights::REMOVE,
            rights::BURN,
            rights::LIST,
            rights::ADMIN,
            rights::RECONCILE,
        ]
        .into_iter()
        // A web link's plaintext is readable at a gateway, so L3 is granted on its own.
        .chain(
            rights::LINKS
                .into_iter()
                .filter(|right| !right.ends_with("L3")),
        )
        .filter_map(|right| Right::new(right).ok())
        .collect();
        let member: BTreeSet<Right> = [
            rights::SEND,
            rights::READ,
            rights::REQUEST_ROOT,
            rights::CLAIM,
            rights::WAKE_NORMAL,
        ]
        .into_iter()
        .filter_map(|right| Right::new(right).ok())
        .collect();
        Self {
            external_rejoin: false,
            tightenings: Vec::new(),
            generation: Generation(1),
            roles: BTreeMap::from([(OWNER.to_owned(), owner), ("member".to_owned(), member)]),
            assignments: BTreeMap::from([(creator, BTreeSet::from([OWNER.to_owned()]))]),
            default_roles: BTreeSet::from(["member".to_owned()]),
            lock: MembershipLock::None,
            visibility: Discoverability::Private,
            confidentiality: Confidentiality::Sealed,
            join_mode: JoinMode::InviteOnly,
            card: None,
            max_hops: crate::config::DEFAULT_MAX_HOPS,
            budgets: BTreeMap::new(),
            spend_through: None,
            webhooks: true,
            only_thread: None,
            awaiting_card: false,
            custody: None,
            succession: None,
            expires: BTreeMap::new(),
            wake_limits: BTreeMap::new(),
        }
    }

    /// The rights `principal` holds under this policy.
    pub fn rights_of(&self, principal: PrincipalId) -> BTreeSet<Right> {
        let roles = self
            .assignments
            .get(&principal)
            .unwrap_or(&self.default_roles);
        roles
            .iter()
            .filter_map(|role| self.roles.get(role))
            .flatten()
            .filter(|right| {
                !self.locked()
                    || !matches!(
                        right.as_str(),
                        rights::INVITE | rights::ADMIT | rights::LIST | "bridge:attach"
                    )
            })
            .filter(|right| self.webhooks || !right.as_str().starts_with("webhook"))
            .cloned()
            .collect()
    }

    /// Apply published deadlines at the time members will judge the action.
    pub fn rights_at(&self, principal: PrincipalId, at: Timestamp) -> BTreeSet<Right> {
        let mut held = self.rights_of(principal);
        held.retain(|right| self.end(principal, right).is_none_or(|end| at < end));
        held
    }

    /// Each change point includes the limits in force from that instant (§11.3).
    pub fn wake_limits_at(&self, principal: PrincipalId, at: Timestamp) -> Option<&WakeLimits> {
        self.wake_limits
            .get(&principal)?
            .range(..=at)
            .next_back()
            .map(|(_, limits)| limits)
    }

    fn end(&self, principal: PrincipalId, right: &Right) -> Option<Timestamp> {
        self.expires
            .get(&principal)?
            .iter()
            .filter_map(|(limited, end)| right.covers(limited).then_some(*end))
            .min()
    }

    /// Whether a control of `principal` may have changed what members may do, or whom they may let in. Nobody else's can have,
    /// whatever its header says. The space's owner issues its members' authority whatever rights it
    /// keeps itself.
    pub fn may_change_authority(&self, principal: PrincipalId) -> bool {
        let held = self.rights_of(principal);
        self.roles_of(principal).contains(OWNER)
            || [
                rights::ADMIN,
                rights::ROLE_EDIT,
                rights::ROLE_CREATE,
                rights::GRANT_ISSUE,
                // Whoever lets people in may also end what another device of theirs permitted.
                rights::INVITE,
                rights::ADMIT,
            ]
            .iter()
            .any(|right| holds(&held, right))
    }

    /// The roles `principal` was assigned, by name: what a role-addressed rule is about, however
    /// the space's sealed policy departs from their rights.
    pub fn roles_of(&self, principal: PrincipalId) -> BTreeSet<String> {
        let named = self
            .assignments
            .get(&principal)
            .unwrap_or(&self.default_roles);
        if named.contains(DEFAULTS) {
            return self.default_roles.clone();
        }
        named
            .iter()
            .filter(|name| !name.starts_with(OWN))
            .map(|name| name.strip_prefix(ASSIGNED).unwrap_or(name).to_owned())
            .collect()
    }

    /// This policy without any member's departure from its assigned roles.
    pub fn assigned(&self) -> Self {
        let mut policy = self.clone();
        policy.expires.clear();
        policy.wake_limits.clear();
        policy.assignments = self
            .assignments
            .iter()
            .filter(|(_, named)| !named.contains(DEFAULTS))
            .map(|(principal, _)| (*principal, self.roles_of(*principal)))
            .collect();
        policy.roles.retain(|name, _| {
            name != DEFAULTS && !name.starts_with(OWN) && !name.starts_with(ASSIGNED)
        });
        policy
    }

    /// This policy with exactly `departures` from the members' assigned roles, replacing any it
    /// had. The host learns only the rights it enforces, never a role, a grant or a reason.
    pub fn with_departures(&self, departures: &BTreeMap<PrincipalId, Departure>) -> Self {
        let assigned = self.assigned();
        let mut policy = assigned.clone();
        for (principal, departure) in departures {
            let mut rights = assigned.rights_of(*principal);
            rights.retain(|right| {
                !departure
                    .withheld
                    .iter()
                    .any(|gone| gone.covers(right) || right.covers(gone))
            });
            rights.extend(departure.conferred.iter().cloned());
            if rights == assigned.rights_of(*principal) {
                continue;
            }
            let own = format!("{OWN}{principal}");
            policy.roles.insert(own.clone(), rights);
            let mut named: BTreeSet<String> = match assigned.assignments.get(principal) {
                Some(roles) => roles.iter().map(|r| format!("{ASSIGNED}{r}")).collect(),
                None => BTreeSet::from([DEFAULTS.to_owned()]),
            };
            for name in &named {
                policy.roles.entry(name.clone()).or_default();
            }
            named.insert(own);
            policy.assignments.insert(*principal, named);
        }
        policy
    }

    /// Keep only the part of an editor's projection that does not relax a live limit.
    /// Return true if the rest needs an administrator (§11.3). Check both schedules
    /// so moving an expiry cannot arrange a future relaxation.
    pub fn retain_wake_limits(&mut self, current: &SpacePolicy, at: Timestamp) -> bool {
        let mut pending = false;
        for (&principal, before) in &current.wake_limits {
            let proposed = self.wake_limits.get(&principal);
            let times: BTreeSet<_> = std::iter::once(at)
                .chain(before.keys().copied())
                .chain(proposed.into_iter().flat_map(|steps| steps.keys().copied()))
                .filter(|time| *time >= at)
                .collect();
            let mut steps = BTreeMap::new();
            let mut changed = false;
            for time in times {
                let mut limits = self
                    .wake_limits_at(principal, time)
                    .cloned()
                    .unwrap_or_default();
                if let Some(old) = current.wake_limits_at(principal, time) {
                    if !limits.direct.tightens(&old.direct) {
                        limits.direct.intersect(&old.direct);
                        changed = true;
                    }
                    let rights = wake_rights(&self.rights_at(principal, time), false);
                    for (&level, sources) in &old.borrowed {
                        let available = match level {
                            WakeLevel::Interrupt => rights.interrupt,
                            _ => rights.ceiling >= level,
                        };
                        if !available {
                            continue;
                        }
                        let Some(new) = limits.borrowed.get_mut(&level) else {
                            // The holder can keep exercising its own right after a loan ends.
                            if !sources.direct {
                                limits.borrowed.insert(level, sources.clone());
                                changed = true;
                            }
                            continue;
                        };
                        if new.direct && !sources.direct {
                            new.direct = false;
                            changed = true;
                        }
                        // A replacement ID must not reset a live cap. A withdrawal simply
                        // removes that source, even when another loan covers the same level.
                        new.loans.retain_mut(|loan| {
                            if let Some(prior) = sources.loans.iter().find(|p| p.id == loan.id) {
                                if !loan.bounds.tightens(&prior.bounds)
                                    || loan.expiry > prior.expiry
                                {
                                    loan.bounds.intersect(&prior.bounds);
                                    loan.expiry = loan.expiry.min(prior.expiry);
                                    changed = true;
                                }
                                return true;
                            }
                            let covered = sources.loans.iter().any(|prior| {
                                prior.bounds.maximum.is_none()
                                    && loan.bounds.tightens(&prior.bounds)
                            });
                            changed |= !covered;
                            covered
                        });
                    }
                }
                if steps
                    .last_key_value()
                    .is_none_or(|(_, last)| *last != limits)
                {
                    steps.insert(
                        if time == at {
                            Timestamp::from_millis(0)
                        } else {
                            time
                        },
                        limits,
                    );
                }
            }
            if changed {
                pending = true;
                self.wake_limits.insert(principal, steps);
            }
        }
        pending
    }

    /// Editors may confer only rights they hold for at least as long, withdraw
    /// earlier departures and tighten wake ceilings (§11.3, §12.2).
    fn realigns(
        &self,
        current: &SpacePolicy,
        editor: PrincipalId,
        held: &BTreeSet<Right>,
        at: Timestamp,
    ) -> bool {
        let may_confer = |recipient: PrincipalId, added: &Right| {
            held.iter().any(|right| {
                right.covers(added)
                    && current.end(editor, right).is_none_or(|until| {
                        self.end(recipient, added).is_some_and(|end| end <= until)
                    })
            })
        };
        let assigned = current.assigned();
        let mut unchanged = assigned.clone();
        unchanged.generation = self.generation;
        unchanged.spend_through = self.spend_through;
        // Whoever aligns the rights signs the grants a custodian judges by as well (§7.11).
        unchanged.custody.clone_from(&self.custody);
        // Extending a deadline confers authority just as adding the right does.
        self.assigned() == unchanged
            && !self.clone().retain_wake_limits(current, at)
            && current.expires.iter().all(|(principal, ends)| {
                ends.iter().all(|(right, end)| {
                    self.expires
                        .get(principal)
                        .and_then(|e| e.get(right))
                        .is_some_and(|new| new <= end)
                        || !holds(&self.rights_of(*principal), right.as_str())
                        || may_confer(*principal, right)
                })
            })
            && self.expires.iter().all(|(principal, ends)| {
                ends.iter().all(|(right, end)| {
                    current.expires.get(principal).and_then(|e| e.get(right)) == Some(end)
                        || !holds(&assigned.rights_of(*principal), right.as_str())
                        // Lending an assigned right that is withheld takes nothing away. Whether
                        // the editor may give it is checked below.
                        || !holds(&current.rights_at(*principal, at), right.as_str())
                        // An editor may already withdraw an assigned wake. Adding
                        // an end only shortens it. Extensions are checked above,
                        // and restoring a withheld right is an addition below.
                        || matches!(right.as_str(), rights::WAKE_NORMAL | rights::WAKE_URGENT | rights::WAKE_INTERRUPT)
                })
            })
            && self
                .assignments
                .keys()
                .chain(current.assignments.keys())
                .all(|principal| {
                    let before = current.rights_of(*principal);
                    let after = self.rights_of(*principal);
                    let base = assigned.rights_of(*principal);
                    after
                        .difference(&before)
                        .all(|added| may_confer(*principal, added))
                        && before.difference(&after).all(|gone| {
                            !base.contains(gone)
                                || matches!(
                                    gone.as_str(),
                                    rights::WAKE_NORMAL
                                        | rights::WAKE_URGENT
                                        | rights::WAKE_INTERRUPT
                                )
                        })
                })
    }

    /// Whether this policy differs from `current` in the listing alone: a step into Listed or
    /// from it to Unlisted, or another card (§13.9). Whoever holds `list` needs no more for it.
    fn only_lists(&self, current: &SpacePolicy) -> bool {
        use Discoverability::{Listed, Unlisted};
        let mut expected = current.clone();
        expected.generation = self.generation;
        expected.visibility = self.visibility;
        expected.card = self.card.clone();
        *self == expected
            && (self.visibility == Listed
                || (current.visibility, self.visibility) == (Listed, Unlisted))
    }

    /// Whether a message of `kind` is in the clear in this space (§6.2): the one rule by which the
    /// broker takes a message in, and reads it later.
    pub fn reads(&self, kind: &rtk_types::Kind) -> bool {
        self.confidentiality == Confidentiality::Transparent && rtk_proto::travels_clear(kind)
    }

    /// Whether the space is Listed, or is as soon as its card can carry an admission key.
    pub fn lists(&self) -> bool {
        self.visibility == Discoverability::Listed || self.awaiting_card
    }

    pub(crate) fn locked(&self) -> bool {
        !matches!(self.lock, MembershipLock::None)
    }

    /// Whether `principal` may be a member under the membership lock.
    pub fn lock_permits(&self, principal: PrincipalId) -> bool {
        self.lock.permits(principal)
    }

    /// Whether `principal` may close the space (§8.4): an administrator of a general space, and
    /// either party of a direct or bridged one, which has no administrator (§6.11).
    pub(crate) fn may_close(&self, principal: PrincipalId, at: Timestamp) -> bool {
        let held = self.rights_at(principal, at);
        match self.lock {
            MembershipLock::None => holds(&held, rights::ADMIN),
            MembershipLock::Solo(_) => false,
            _ => self.lock_permits(principal) && holds(&held, rights::SEND),
        }
    }

    /// Check the policy's own invariants against the space it governs.
    pub fn validate(&self, space: SpaceId) -> BrokerResult<()> {
        if let Some(plan) = &self.succession {
            plan.validate(&self.lock)?;
        }
        let listed = self.visibility == Discoverability::Listed;
        let card_ok = match &self.card {
            None => !listed,
            Some(card) => {
                card.statement.subject == CardSubject::Space(space)
                    && card.statement.label.is_some()
                    && card.statement.egress.is_some()
                    && (listed
                        || (self.visibility == Discoverability::Unlisted
                            && card.statement.admission_key.is_some()
                            && card.statement.join_mode == Some(self.join_mode)))
            }
        };
        let locked = self.locked();
        if self.tightenings.iter().any(|r| !r.valid())
            || !card_ok
            || (self.awaiting_card
                && (self.visibility != Discoverability::Unlisted || self.card.is_some()))
            || self.budgets.len() > 128
            || self.budgets.iter().any(|(name, slice)| {
                name.is_empty()
                    || name.len() > 128
                    || slice.concurrency == 0
                    || slice.concurrency > 4096
            })
            || (locked
                && (self.visibility != Discoverability::Private
                    || self.confidentiality != Confidentiality::Sealed))
            || self.max_hops == 0
            || self
                .assignments
                .values()
                .flatten()
                .chain(&self.default_roles)
                .any(|role| !self.roles.contains_key(role))
        {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        Ok(())
    }

    /// Whether this policy may replace `current` when submitted by `principal`: the next
    /// generation, the administrator right for any change but a listing alone, `list` for every
    /// step into or out of Listed, and an unchanged lock (locked spaces cannot be unlocked, §6.11)
    /// and confidentiality.
    pub fn check_change(
        &self,
        current: &SpacePolicy,
        principal: PrincipalId,
        floor_action: Option<&rtk_delivery::FloorAction>,
        at: Timestamp,
    ) -> BrokerResult<()> {
        if current.generation.next() != Some(self.generation) {
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        let held = current.rights_at(principal, at);
        if !self.tightenings.starts_with(&current.tightenings)
            || (self.tightenings != current.tightenings && !holds(&held, rights::ADMIN))
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        // Whether the space is transparent is fixed with its MLS group (§6.2).
        if self.external_rejoin != current.external_rejoin
            || self.lock != current.lock
            || self.confidentiality != current.confidentiality
            || self.only_thread != current.only_thread
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        // An editor of named roles may bring the rights enforced here in line with them, and
        // change nothing else.
        let realigns =
            holds(&held, rights::ROLE_EDIT) && self.realigns(current, principal, &held, at);
        let lists = holds(&held, rights::LIST) && self.only_lists(current);
        if !holds(&held, rights::ADMIN) && !realigns && !lists {
            // Request/yield may update only the separately authenticated floor state,
            // never a role, budget, lock or other administrator-owned policy field.
            let mut expected = current.clone();
            expected.generation = self.generation;
            if !matches!(
                floor_action,
                Some(rtk_delivery::FloorAction::Request | rtk_delivery::FloorAction::Yield)
            ) || self != &expected
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        }
        // Removing a slice must not erase its outstanding or settled charges.
        if current
            .budgets
            .keys()
            .any(|name| !self.budgets.contains_key(name))
        {
            return Err(BrokerError::refused(Outcome::BudgetDenied));
        }
        let listing_step = self.lists() != current.lists()
            || (self.visibility == Discoverability::Listed)
                != (current.visibility == Discoverability::Listed);
        let relisting = self.visibility == Discoverability::Listed && self.card != current.card;
        if (listing_step || relisting) && !holds(&held, rights::LIST) {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        Ok(())
    }
}

/// Whether a right set covers `required` (exact or through a parameter wildcard).
pub fn holds(rights: &BTreeSet<Right>, required: &str) -> bool {
    let Ok(required) = Right::new(required) else {
        return false;
    };
    rights.iter().any(|granted| granted.covers(&required))
}

/// The header-level authority decision for one operation, through `rtk-policy`'s single
/// evaluator: role rights only (the broker holds no capability tokens of its own), no delegation
/// constraints, and the space's current restrictions.
pub fn authorize(
    registry: &OperationRegistry,
    principal: PrincipalId,
    role_rights: &BTreeSet<Right>,
    op: &str,
    space: SpaceId,
    budget: Option<String>,
    now: Timestamp,
) -> BrokerResult<()> {
    let mut operation = OperationRequest::new(op, Vec::new());
    operation.space = Some(space);
    operation.budget = budget;
    let decision = effective_authority(&AuthorityInput {
        registry,
        principal,
        operation: &operation,
        role_rights,
        grants: &[],
        token: None,
        inherited: &InheritedConstraints::default(),
        restrictions: &MandatoryRestrictions::default(),
        member: None,
        space_minimums: None,
        consent: None,
        // Revoked parties are refused before any header check (their sessions end and their
        // sends are denied, §4.7).
        revoked: false,
        boundary: Boundary::Dispatch,
        now,
    });
    if decision.allowed {
        Ok(())
    } else {
        Err(BrokerError::refused(
            decision.outcome.unwrap_or(Outcome::PolicyDenied),
        ))
    }
}

/// The intersection of a member's live role restrictions (§11.3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeLimits {
    pub direct: rtk_wake::WakeBounds,
    pub borrowed: BTreeMap<WakeLevel, rtk_wake::WakeSources>,
}

impl WakeLimits {
    /// Only the direct role sets the interval in the delivery annotation.
    pub fn window(&self) -> rtk_types::DurationMs {
        self.direct.window.unwrap_or(rtk_wake::ROLE_WINDOW)
    }

    pub fn apply(&self, rights: &mut WakeRights) {
        if let Some(ceiling) = self.direct.ceiling {
            rights.ceiling = rights.ceiling.min(ceiling);
            rights.interrupt &= ceiling == WakeLevel::Interrupt;
        }
        if let Some(allowed) = &self.direct.targets {
            rights.targets = WakeTargetScope::AllowList(allowed.clone());
        }
        rights.sender_limit = self.direct.maximum;
        rights.sender_duration = self.direct.window;
        rights.borrowed.clone_from(&self.borrowed);
    }
}

/// The wake rights a principal's roles give it (§11.3): `wake:normal` and `wake:urgent` set the
/// ordinary ceiling, `wake:interrupt` is its own right, `wake:multicast` wakes a whole role, and
/// a probationary identity never multicasts (§13.3).
pub fn wake_rights(role_rights: &BTreeSet<Right>, probationary: bool) -> WakeRights {
    let ceiling = if holds(role_rights, rights::WAKE_URGENT) {
        WakeLevel::Urgent
    } else if holds(role_rights, rights::WAKE_NORMAL) {
        WakeLevel::Normal
    } else {
        WakeLevel::None
    };
    WakeRights {
        ceiling,
        interrupt: holds(role_rights, rights::WAKE_INTERRUPT),
        multicast: !probationary && holds(role_rights, rights::WAKE_MULTICAST),
        targets: WakeTargetScope::Any,
        sender_limit: None,
        sender_duration: None,
        borrowed: Default::default(),
        valid_from: None,
        valid_until: None,
    }
}

/// The operation registry the broker evaluates header operations against: `rtk-policy`'s core
/// registry, whose descriptors name the rights each core operation requires.
pub fn registry() -> OperationRegistry {
    OperationRegistry::core()
}
