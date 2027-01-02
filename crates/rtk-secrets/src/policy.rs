//! Owner-signed use policies. Biscuit construction and verification are exclusively through
//! `rtk-policy`; the audience commits to the canonical policy, including acknowledgments.
use crate::budget::{BudgetPolicy, Rate};
use crate::custody::CapabilityEvidence;
use crate::ledger::Charge;
use crate::{CustodianId, Error, Result, VersionId};
use rtk_crypto::{KeyClass, Rng, StatementClass, VerifyingKey};
use rtk_policy::{
    Attenuation, CapabilityClaims, CapabilityIssuer, CapabilityRoot, CapabilityToken,
    OperationRegistry, OperationRequest, Right,
};
use rtk_proto::{KeyMaterial, RelayTarget, Signed, Statement};
use rtk_types::{
    ControllerSeparation, DurationMs, EffectClass, Generation, HasOutcome, MraClass, Outcome,
    Param, PrincipalId, SecretHandleId, Timestamp, UseClass, defaults,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Whether `path`, a request's normalized path with its query, stays under `prefix`. Whole segments
/// count: `/v1` covers `/v1/orders` and not `/v1-admin`. An encoded slash or backslash beyond the
/// prefix is refused, because a server that decodes it first reads another path.
pub fn path_within(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|rest| {
        let segments = rest.split('?').next().unwrap_or_default();
        let encoded = segments.to_ascii_lowercase();
        (rest.is_empty() || prefix.ends_with('/') || rest.starts_with(['/', '?']))
            && !encoded.contains("%2f")
            && !encoded.contains("%5c")
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Parameter {
    Integer(i64),
    Text(String),
    Boolean(bool),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParameterRule {
    Integer { min: i64, max: i64 },
    Text { max_bytes: u32 },
    Enumeration(BTreeSet<String>),
    Boolean,
}
impl ParameterRule {
    fn validate(&self) -> bool {
        match self {
            Self::Integer { min, max } => min <= max,
            Self::Text { max_bytes } => *max_bytes > 0,
            Self::Enumeration(v) => !v.is_empty(),
            Self::Boolean => true,
        }
    }
    fn allows(&self, value: &Parameter) -> bool {
        match (self, value) {
            (Self::Integer { min, max }, Parameter::Integer(n)) => (*min..=*max).contains(n),
            (Self::Text { max_bytes }, Parameter::Text(s)) => {
                s.len() <= *max_bytes as usize && !s.chars().any(char::is_control)
            }
            (Self::Enumeration(v), Parameter::Text(s)) => v.contains(s),
            (Self::Boolean, Parameter::Boolean(_)) => true,
            _ => false,
        }
    }
    /// How many values it allows, if a leakage budget could ever cover that many.
    fn cardinality(&self) -> Option<u64> {
        match self {
            Self::Integer { min, max } => {
                u64::try_from(i128::from(*max) - i128::from(*min) + 1).ok()
            }
            Self::Text { max_bytes } => (0..=*max_bytes)
                .try_fold(0u64, |sum, len| sum.checked_add(256u64.checked_pow(len)?)),
            Self::Enumeration(values) => u64::try_from(values.len()).ok(),
            Self::Boolean => Some(2),
        }
    }
    /// The values both rules allow, or nothing where they share none.
    pub fn intersection(&self, other: &Self) -> Option<Self> {
        if self.narrows(other) {
            return Some(self.clone());
        }
        if other.narrows(self) {
            return Some(other.clone());
        }
        match (self, other) {
            (Self::Integer { min: a, max: b }, Self::Integer { min: c, max: d }) => {
                let both = Self::Integer {
                    min: *a.max(c),
                    max: *b.min(d),
                };
                both.validate().then_some(both)
            }
            (Self::Enumeration(a), Self::Enumeration(b)) => {
                let both = Self::Enumeration(a.intersection(b).cloned().collect());
                both.validate().then_some(both)
            }
            _ => None,
        }
    }
    fn narrows(&self, parent: &Self) -> bool {
        match (self, parent) {
            (Self::Integer { min: a, max: b }, Self::Integer { min: c, max: d }) => {
                a >= c && b <= d
            }
            (Self::Text { max_bytes: a }, Self::Text { max_bytes: b }) => a <= b,
            (Self::Enumeration(a), Self::Enumeration(b)) => a.is_subset(b),
            (Self::Enumeration(a), Self::Text { max_bytes }) => {
                a.iter().all(|s| s.len() <= *max_bytes as usize)
            }
            (Self::Boolean, Self::Boolean) => true,
            _ => false,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Destination {
    /// Exact normalized origin and TLS/issuer identity pin. Normalization and network policy
    /// belong to `rtk-net`; the driver supplies its validated result, never the cell's claim.
    Origin {
        origin: String,
        identity_pin: [u8; 32],
    },
    Executable {
        digest: [u8; 32],
        arguments: Vec<String>,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainedForm {
    HttpHeader,
    HttpBasic,
    FormFill,
    Env,
    File,
    Stdin,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UseForm {
    Bound {
        adapter: String,
        operation: String,
        domain: String,
    },
    Contained {
        form: ContainedForm,
        position: String,
        method: Option<String>,
        path_prefix: Option<String>,
    },
    Veiled {
        form: ContainedForm,
    },
    /// A veiled use that names where the cell's program finds the value (§7.11 "veiled
    /// uses"): the environment variable for `env`, the file path for `file`, and nothing for
    /// `stdin`. `Veiled` policies signed before this variant keep their meaning.
    VeiledAt {
        form: ContainedForm,
        position: String,
    },
}
impl UseForm {
    /// Whether the use runs veiled, in a no-egress, no-persistent-write cell.
    pub fn is_veiled(&self) -> bool {
        matches!(self, Self::Veiled { .. } | Self::VeiledAt { .. })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseClause {
    pub name: String,
    pub form: UseForm,
    pub destination: Destination,
    pub class: UseClass,
    pub parameters: BTreeMap<String, ParameterRule>,
    pub effect: EffectClass,
    pub charged: bool,
    /// Full adapter-declared projected alphabet, including error symbols and timing buckets.
    /// Bound at policy creation; a request or relay cannot lower the charge.
    pub response_alphabet: crate::ledger::Charge,
    pub rate: Option<Rate>,
    pub twin: Option<VersionId>,
}
impl UseClause {
    /// Check caller input before a provider reservation exists. Full admission
    /// checks the reservation digest the gate adds after the journal step.
    pub fn validate_before_reservation(
        &self,
        parameters: &BTreeMap<String, Parameter>,
    ) -> Result<()> {
        if !self.parameters.contains_key("reservation_sha256") {
            return self.validate_parameters(parameters);
        }
        let mut clause = self.clone();
        clause.parameters.remove("reservation_sha256");
        clause.validate_parameters(parameters)
    }

    pub fn validate_parameters(&self, parameters: &BTreeMap<String, Parameter>) -> Result<()> {
        if self.parameters.len() != parameters.len()
            || self
                .parameters
                .iter()
                .any(|(k, r)| parameters.get(k).is_none_or(|v| !r.allows(v)))
        {
            return Err(Error::outside());
        }
        Ok(())
    }
    /// What the caller supplies toward the destination in one use: the number of requests its
    /// parameters leave open (CI-1′). `None` is more than any leakage budget covers.
    pub fn supplied(&self) -> Option<Charge> {
        if matches!(self.form, UseForm::Contained { .. }) {
            return None;
        }
        self.parameters
            .values()
            .try_fold(1u64, |all, rule| all.checked_mul(rule.cardinality()?))
            .and_then(|all| Charge::alphabet(all, 1).ok())
    }
    fn narrows(&self, parent: &Self) -> bool {
        let mut allowed = self.clone();
        allowed.parameters = parent.parameters.clone();
        allowed.rate = parent.rate;
        allowed.charged = parent.charged;
        if self.charged
            && !parent.charged
            && self.response_alphabet.factor() >= parent.response_alphabet.factor()
        {
            allowed.response_alphabet = parent.response_alphabet;
        }
        allowed == *parent
            && (!parent.charged || self.charged)
            && match (self.rate, parent.rate) {
                (Some(a), Some(b)) => a.narrows(b),
                (None, Some(_)) => false,
                _ => true,
            }
            && self.parameters.len() == parent.parameters.len()
            && self
                .parameters
                .iter()
                .all(|(k, v)| parent.parameters.get(k).is_some_and(|p| v.narrows(p)))
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reveal {
    #[default]
    Never,
    Controller,
    HumanRecipient,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acknowledgments {
    pub reveal_equivalent: bool,
    pub reviewed_not_tested: bool,
    pub same_host_custody: bool,
    pub accept_unevidenced_recovery: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<crate::registry::RecoveryDisclosure>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipient {
    /// The device shown in the signed activation (§20.1). An older policy
    /// without it can still name a held key, but cannot authorize a new share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<rtk_types::DeviceId>,
    pub principal: PrincipalId,
    pub agent: bool,
    pub custodian: CustodianId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPolicy {
    pub targets: Vec<RelayTarget>,
    pub maximum_depth: u32,
    /// Whom the creator lets approve a relay (§6.9): one of them has to, for each. Nobody where it
    /// is empty. It goes with the secret unchanged.
    pub approvers: BTreeSet<PrincipalId>,
}
impl RelayPolicy {
    /// Whether an approval by `by` lets a relay go on.
    pub fn approved(&self, by: Option<PrincipalId>) -> bool {
        self.approvers.is_empty() || by.is_some_and(|by| self.approvers.contains(&by))
    }
}

impl UsePolicy {
    /// Whether this policy is relayable to `target` from its current relay depth (§7.11: the
    /// relaying custodian checks `relayable` and the relay depth before anything else).
    pub fn relayable_to(&self, target: &RelayTarget) -> bool {
        self.relay
            .as_ref()
            .is_some_and(|relay| relay.targets.contains(target) && self.depth < relay.maximum_depth)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsePolicy {
    /// S1 outside the creation space. The seal authenticates this verifier
    /// through the policy digest, even when the carrier supplies the facts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carry_key: Option<Box<VerifyingKey>>,
    pub handle: SecretHandleId,
    pub lineage: rtk_types::LineageId,
    pub creator: PrincipalId,
    pub generation: Generation,
    pub evidence: CapabilityEvidence,
    pub recipients: Vec<Recipient>,
    pub uses: Vec<UseClause>,
    pub relay: Option<RelayPolicy>,
    pub depth: u32,
    pub budget: BudgetPolicy,
    /// Owner-selected lifetime leakage ceiling. None selects the entropy-derived cap;
    /// a ceiling is part of the signed policy and can only narrow on relay.
    pub q_l: Option<u32>,
    /// The custodians among which the lineage's leakage budget was divided when it began, where an
    /// earlier generation began it. `None` where this one does: then it is divided among its
    /// recipients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leak_holders: Option<BTreeSet<CustodianId>>,
    pub expires: Timestamp,
    pub reveal: Reveal,
    pub acknowledgments: Acknowledgments,
    pub high_value: bool,
    pub require_charged: bool,
    pub require_attested: bool,
    pub revocation_freshness: DurationMs,
}
impl UsePolicy {
    /// The custodians that share the lineage's leakage budget (§7.11 "one budget per lineage, held
    /// in slices").
    pub fn leak_holders(&self) -> BTreeSet<CustodianId> {
        self.leak_holders
            .clone()
            .unwrap_or_else(|| self.recipients.iter().map(|r| r.custodian).collect())
    }
    /// What each of them may spend of the lineage's `cap`, in whole bits. Whoever a later generation
    /// adds is none of them and gets nothing: the others may have spent all of theirs already. Such
    /// a one receives bits only through a relay, which moves them.
    pub fn leak_share(&self, cap: u32) -> u32 {
        u32::try_from(self.leak_holders().len()).map_or(0, |holders| cap / holders.max(1))
    }
    pub fn validate(&self, now: Timestamp) -> Result<()> {
        if self.acknowledgments.accept_unevidenced_recovery
            != self.acknowledgments.recovery.is_some()
        {
            return Err(Error::policy(
                "replacement requires a signed recovery disclosure",
            ));
        }
        self.evidence
            .validate_kind()
            .map_err(|e| Error::policy(e.reason))?;
        if self.expires <= now || self.uses.is_empty() || self.recipients.is_empty() {
            return Err(Error::policy("expiry, uses and recipients required"));
        }
        if self.q_l.is_some_and(|bits| bits > defaults::Q_L_CAP_BITS) {
            return Err(Error::bound(Param::QL));
        }
        if self.leak_holders.as_ref().is_some_and(BTreeSet::is_empty) {
            return Err(Error::policy("a lineage's leakage budget has no holder"));
        }
        Param::RevocationFeedFreshness
            .check(defaults::Value::Duration(self.revocation_freshness))
            .map_err(|_| Error::policy("revocation-feed-freshness"))?;
        let principals: BTreeSet<_> = self.recipients.iter().map(|r| r.principal).collect();
        if principals.len() != self.recipients.len() {
            return Err(Error::policy("duplicate recipient"));
        }
        self.budget
            .validate(&self.recipients.iter().map(|r| r.custodian).collect())?;
        if let Some(relay) = &self.relay
            && (relay.targets.is_empty() || self.depth > relay.maximum_depth)
        {
            return Err(Error::policy("invalid relay permission"));
        }
        let agent = self.recipients.iter().any(|r| r.agent);
        let mut names = BTreeSet::new();
        let mut domains = BTreeSet::new();
        for u in &self.uses {
            if u.response_alphabet.factor() < 2 {
                return Err(Error::policy(
                    "response alphabet must include sealed and error",
                ));
            }
            if u.name.is_empty()
                || !names.insert(&u.name)
                || matches!(u.name.as_str(), "sign" | "mac" | "decrypt")
                || u.parameters.values().any(|r| !r.validate())
            {
                return Err(Error::policy("invalid use or raw crypto operation"));
            }
            if let Some(rate) = u.rate {
                rate.validate()
                    .map_err(|_| Error::policy("invalid-secret-use-rate"))?;
            }
            match &u.destination {
                Destination::Origin { origin, .. } if origin.is_empty() => {
                    return Err(Error::policy("empty destination"));
                }
                _ => {}
            }
            match (&u.form, u.class) {
                (
                    UseForm::Bound {
                        adapter,
                        operation,
                        domain,
                    },
                    UseClass::Mediated(
                        MraClass::Mra1 | MraClass::Mra2 | MraClass::Mra3 | MraClass::Mra4,
                    ),
                ) => {
                    if adapter.is_empty()
                        || operation.is_empty()
                        || domain.is_empty()
                        || u.name != format!("bound:{adapter}:{operation}")
                    {
                        return Err(Error::policy("invalid bound-use name"));
                    }
                    domains.insert(domain);
                }
                (
                    UseForm::Contained { form, position, .. },
                    UseClass::Mediated(class @ (MraClass::Mra3 | MraClass::Mra4)),
                ) => {
                    // These forms select a fixed input, with no caller-supplied field name.
                    let fixed = matches!(form, ContainedForm::Stdin | ContainedForm::HttpBasic);
                    if (!fixed && position.is_empty()) || u.rate.is_none() {
                        return Err(Error::policy("contained-use-without-rate-or-position"));
                    }
                    if self.high_value || self.evidence.hard_floor() {
                        return Err(Error::policy("pass-through forbidden for this capability"));
                    }
                    if class == MraClass::Mra4 && agent && !self.acknowledgments.reveal_equivalent {
                        return Err(Error::policy("reveal-equivalent acknowledgment required"));
                    }
                    if matches!(
                        form,
                        ContainedForm::HttpHeader
                            | ContainedForm::HttpBasic
                            | ContainedForm::FormFill
                    ) && !matches!(u.destination, Destination::Origin { .. })
                    {
                        return Err(Error::policy("network form needs exact origin"));
                    }
                }
                (
                    UseForm::Veiled {
                        form: ContainedForm::Env | ContainedForm::File | ContainedForm::Stdin,
                    },
                    UseClass::Veiled,
                ) => {
                    if self.evidence.hard_floor()
                        || !matches!(u.destination, Destination::Executable { .. })
                    {
                        return Err(Error::policy("invalid veiled capability or destination"));
                    }
                }
                (UseForm::VeiledAt { form, position }, UseClass::Veiled) => {
                    let placed = match form {
                        ContainedForm::Env => {
                            !position.is_empty()
                                && position.len() <= 128
                                && !position.as_bytes()[0].is_ascii_digit()
                                && position
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        }
                        ContainedForm::File => {
                            position.starts_with('/')
                                && position.len() <= 255
                                && !position.ends_with('/')
                                && position.split('/').skip(1).all(|part| {
                                    !part.is_empty()
                                        && part != "."
                                        && part != ".."
                                        && !part.bytes().any(|b| b.is_ascii_control())
                                })
                        }
                        ContainedForm::Stdin => position.is_empty(),
                        _ => false,
                    };
                    if !placed
                        || self.evidence.hard_floor()
                        || !matches!(u.destination, Destination::Executable { .. })
                    {
                        return Err(Error::policy("invalid veiled capability or destination"));
                    }
                }
                _ => return Err(Error::policy("use form and admission class disagree")),
            }
            if u.class == UseClass::Mediated(MraClass::Mra4) {
                if self.high_value || self.evidence.hard_floor() {
                    return Err(Error::policy("pass-through forbidden for this capability"));
                }
                if u.rate.is_none() {
                    return Err(Error::policy("contained-use-without-rate-or-position"));
                }
                if agent && !self.acknowledgments.reveal_equivalent {
                    return Err(Error::policy("reveal-equivalent acknowledgment required"));
                }
            }
            if u.class == UseClass::Mediated(MraClass::Mra3)
                && agent
                && !self.acknowledgments.reviewed_not_tested
            {
                return Err(Error::policy("reviewed-not-tested acknowledgment required"));
            }
            if u.class == UseClass::Mediated(MraClass::Mra2) && u.twin.is_none() {
                return Err(Error::policy("MRA-2 requires an independent twin"));
            }
        }
        if matches!(
            self.evidence.kind,
            rtk_types::SecretKind::SigningKey
                | rtk_types::SecretKind::MacKey
                | rtk_types::SecretKind::DecryptionKey
                | rtk_types::SecretKind::SshKey
        ) && (domains.len() != 1
            || self
                .uses
                .iter()
                .any(|u| !matches!(u.form, UseForm::Bound { .. })))
        {
            return Err(Error::policy("key requires exactly one adapter domain"));
        }
        Ok(())
    }
    pub fn digest(&self) -> Result<[u8; 32]> {
        rtk_proto::tagged_digest("ratatoskr.secret.policy", self)
            .map_err(|_| Error::malformed("policy encoding"))
    }
    pub fn audience(&self) -> Result<String> {
        Ok(format!("secret-policy:{}", hex(&self.digest()?)))
    }
    /// The grant a controller of the creator's signs before an agent has this use: of a
    /// pass-through (§25 D4), and of a write with a high-value value that goes out itself (§25 D3).
    pub fn needed_grant(&self, clause: &UseClause) -> Option<ControllerGrantKind> {
        match clause.class {
            UseClass::Mediated(MraClass::Mra4) => Some(ControllerGrantKind::PassThrough),
            UseClass::Mediated(MraClass::Mra2 | MraClass::Mra3)
                if self.high_value && clause.effect != EffectClass::E1 =>
            {
                Some(ControllerGrantKind::HighValueWrite)
            }
            _ => None,
        }
    }
    pub fn clause(&self, name: &str) -> Result<&UseClause> {
        self.uses
            .iter()
            .find(|u| u.name == name)
            .ok_or_else(Error::outside)
    }
    /// Explicit subset checking makes an attempted widening a refusal. It also checks all
    /// tail fields; an attenuation cannot turn on acknowledgments, reveal or remove floors.
    pub fn intersect(&self, child: &Self, now: Timestamp) -> Result<Self> {
        child.validate(now)?;
        let immutable = child.handle == self.handle
            && child.lineage == self.lineage
            && child.creator == self.creator
            && child.carry_key == self.carry_key
            && child.leak_holders == self.leak_holders
            && child.generation == self.generation
            && child.evidence == self.evidence
            && child.high_value == self.high_value
            && child.acknowledgments == self.acknowledgments;
        let reveal = child.reveal == self.reveal || child.reveal == Reveal::Never;
        let relay = match (&child.relay, &self.relay) {
            (None, _) => true,
            (Some(c), Some(p)) => {
                c.maximum_depth <= p.maximum_depth
                    && c.approvers == p.approvers
                    && c.targets.iter().all(|t| p.targets.contains(t))
            }
            _ => false,
        };
        let counts = match (child.budget.count, self.budget.count) {
            (_, None) => true,
            (Some(c), Some(p)) => c <= p,
            _ => false,
        };
        let leakage = match (child.q_l, self.q_l) {
            (_, None) => true,
            (Some(child), Some(parent)) => child <= parent,
            (None, Some(_)) => false,
        };
        if !immutable
            || !reveal
            || !relay
            || !counts
            || !leakage
            || child.expires > self.expires
            || child.depth < self.depth
            || child.revocation_freshness > self.revocation_freshness
            || self.require_attested && !child.require_attested
            || self.require_charged && !child.require_charged
            || child
                .uses
                .iter()
                .any(|u| !self.clause(&u.name).is_ok_and(|p| u.narrows(p)))
        {
            return Err(Error::denied("relay policy widens parent"));
        }
        Ok(child.clone())
    }
    /// Metadata intersection is checked above; Biscuit's child must also retain all parent
    /// checks and rights. Drivers append this with rtk-policy's holder-proven attenuation API.
    pub fn attenuation(&self) -> Result<Attenuation> {
        let mut rights =
            BTreeSet::from([Right::new("secret:use").map_err(|_| Error::policy("secret right"))?]);
        if self.relay.is_some() {
            rights.insert(
                Right::new("secret:share").map_err(|_| Error::policy("secret share right"))?,
            );
        }
        Ok(Attenuation {
            rights: Some(rights),
            expires: Some(self.expires),
            ..Attenuation::default()
        })
    }
}

/// Policy metadata plus its existing capability wrapper. Token bytes never implement Debug.
pub struct PolicyCredential {
    policy: UsePolicy,
    token: CapabilityToken,
    root_policy: Option<UsePolicy>,
    relays: Vec<Signed<RelayCertificate>>,
}
impl PolicyCredential {
    pub fn mint(
        policy: UsePolicy,
        issuer: &CapabilityIssuer,
        holder: [u8; 32],
        now: Timestamp,
        token_expires: Timestamp,
        rng: &mut dyn Rng,
    ) -> Result<Self> {
        let creator = policy.creator;
        Self::mint_as(creator, policy, issuer, holder, now, token_expires, rng)
    }
    /// The token a recipient mints for a policy its creator signed to it, under the recipient's
    /// own issuer (§4.10, §7.11): the creator need not be reachable for a use. It names exactly
    /// this policy, so it can add nothing to it, and never outlives it.
    pub fn mint_received(
        policy: UsePolicy,
        recipient: PrincipalId,
        issuer: &CapabilityIssuer,
        holder: [u8; 32],
        now: Timestamp,
        token_expires: Timestamp,
        rng: &mut dyn Rng,
    ) -> Result<Self> {
        if !policy.recipients.iter().any(|r| r.principal == recipient) {
            return Err(Error::denied("the policy names another recipient"));
        }
        Self::mint_as(recipient, policy, issuer, holder, now, token_expires, rng)
    }
    fn mint_as(
        minter: PrincipalId,
        policy: UsePolicy,
        issuer: &CapabilityIssuer,
        holder: [u8; 32],
        now: Timestamp,
        token_expires: Timestamp,
        rng: &mut dyn Rng,
    ) -> Result<Self> {
        policy.validate(now)?;
        if token_expires > policy.expires || token_expires <= now {
            return Err(Error::policy("token lifetime exceeds policy"));
        }
        let claims = CapabilityClaims::new(
            minter.to_string(),
            policy.audience()?,
            holder,
            policy.attenuation()?.rights.unwrap_or_default(),
            now,
            token_expires,
        );
        let token = issuer
            .mint(&OperationRegistry::core(), now, &claims, rng)
            .map_err(|e| Error::from(e.outcome()))?;
        Ok(Self {
            policy,
            token,
            root_policy: None,
            relays: vec![],
        })
    }
    pub fn from_parts(policy: UsePolicy, token: CapabilityToken) -> Self {
        Self {
            policy,
            token,
            root_policy: None,
            relays: vec![],
        }
    }
    /// Restore a relay's root policy, custodian-signed transfer chain, and the child token
    /// attenuated by `rtk-policy`. Verification authenticates every transfer and intersection.
    pub fn from_relay(
        root_policy: UsePolicy,
        relays: Vec<Signed<RelayCertificate>>,
        token: CapabilityToken,
    ) -> Result<Self> {
        let policy = relays
            .last()
            .ok_or_else(|| Error::denied("relay chain empty"))?
            .statement
            .child
            .clone();
        Ok(Self {
            policy,
            token,
            root_policy: Some(root_policy),
            relays,
        })
    }
    pub fn policy(&self) -> &UsePolicy {
        &self.policy
    }
    /// Original owner metadata for persisting or extending a relay chain.
    pub fn root_policy(&self) -> &UsePolicy {
        self.root_policy.as_ref().unwrap_or(&self.policy)
    }
    pub fn relay_certificates(&self) -> &[Signed<RelayCertificate>] {
        &self.relays
    }
    pub fn token(&self) -> &CapabilityToken {
        &self.token
    }
    /// Check that the creator signed the root policy, whatever the age of the token that says so,
    /// and that every relay from it to this policy was a permitted transfer (§7.11 S1: "verify the
    /// creator's policy signature"). A custodian does this once, before it holds a secret.
    pub fn verify_signed(
        &self,
        creator_root: CapabilityRoot,
        relay_signers: &BTreeMap<CustodianId, VerifyingKey>,
        now: Timestamp,
    ) -> Result<()> {
        let (issuer, audience) = self
            .token
            .signed_for(creator_root)
            .map_err(|e| Error::from(e.outcome()))?;
        if issuer != self.policy.creator.to_string() || audience != self.root_policy().audience()? {
            return Err(Error::denied("the creator signed another policy"));
        }
        self.check_relays(relay_signers, now)
    }
    /// The transfers from the root policy to this one: each signed by a custodian its parent
    /// names, to a target its parent allows, one deeper, and never wider.
    fn check_relays(
        &self,
        relay_signers: &BTreeMap<CustodianId, VerifyingKey>,
        now: Timestamp,
    ) -> Result<()> {
        let mut parent = self.root_policy();
        for signed in &self.relays {
            let cert = &signed.statement;
            let key = relay_signers.get(&cert.source).ok_or_else(|| {
                Error::denied("relay custodian signing key missing from KT evidence")
            })?;
            signed
                .verify(key)
                .map_err(|_| Error::from(Outcome::SignatureInvalid))?;
            if cert.parent_digest != parent.digest()?
                || !parent.recipients.iter().any(|r| r.custodian == cert.source)
                || cert.at.is_ahead_of(now)
                || cert.child.depth
                    != parent
                        .depth
                        .checked_add(1)
                        .ok_or_else(|| Error::denied("relay depth overflow"))?
            {
                return Err(Error::denied("relay certificate binding"));
            }
            let permission = parent
                .relay
                .as_ref()
                .ok_or_else(|| Error::denied("parent not relayable"))?;
            if parent.depth >= permission.maximum_depth
                || !permission.targets.contains(&cert.target)
            {
                return Err(Error::denied("relay certificate target"));
            }
            if let RelayTarget::Principal(p) = cert.target
                && !cert.child.recipients.iter().all(|r| r.principal == p)
            {
                return Err(Error::denied("relay recipient binding"));
            }
            parent.intersect(&cert.child, now)?;
            parent = &cert.child;
        }
        if parent != &self.policy {
            return Err(Error::denied("relay chain tip differs from policy"));
        }
        Ok(())
    }
    /// Verify the token this credential presents for one use or relay. `root` says who may have
    /// minted it: a policy's creator, for the policy it signed, or the recipient whose custodian
    /// holds the secret, for exactly the policy it received.
    pub fn verify(
        &self,
        root: impl Into<TokenRoot>,
        input: &PolicyVerification<'_>,
    ) -> Result<VerifiedPolicy<'_>> {
        self.policy.validate(input.now)?;
        self.check_relays(input.relay_signers, input.now)?;
        let (root, minter, audience) = match root.into() {
            TokenRoot::Creator(root) => (root, self.policy.creator, self.root_policy().audience()?),
            TokenRoot::Recipient(root) => (root, input.caller, self.policy.audience()?),
        };

        crate::budget::check_freshness(
            input.revocation_as_of,
            input.now,
            self.policy.revocation_freshness,
        )?;
        let mut operation = OperationRequest::new(
            if input.relay {
                "secret.relay"
            } else {
                "secret.use"
            },
            Vec::new(),
        );
        operation.space = Some(input.space);
        operation.target = Some(input.caller);
        let verification = rtk_policy::verify_capability_within(
            &OperationRegistry::core(),
            &self.token,
            root,
            input.now,
            &operation,
            &audience,
            input.holder,
            input.revoked,
            input.revocation_as_of,
            self.policy.revocation_freshness,
        )
        .map_err(|e| Error::from(e.outcome()))?;
        if verification.issuer != minter.to_string()
            || verification.expires > self.policy.expires
            || !self
                .policy
                .recipients
                .iter()
                .any(|r| r.principal == input.caller && r.agent == input.caller_is_agent)
        {
            return Err(Error::denied("policy issuer or caller mismatch"));
        }
        Ok(VerifiedPolicy {
            policy: &self.policy,
            caller: input.caller,
            holder: input.holder,
            space: input.space,
            at: input.now,
            relay: input.relay,
        })
    }
}
/// Whose issuer signs the tokens a custodian accepts for a secret it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenRoot {
    /// The creator's, for a secret the creator's own endpoint uses.
    Creator(CapabilityRoot),
    /// The recipient's own, fixed when its custodian accepted the secret.
    Recipient(CapabilityRoot),
}
impl From<CapabilityRoot> for TokenRoot {
    /// A secret's policy issuer is its creator's.
    fn from(root: CapabilityRoot) -> Self {
        Self::Creator(root)
    }
}
/// Key bindings must come from authenticated KT, not from the relay certificate itself.
pub struct PolicyVerification<'a> {
    /// Current principal kind from identity evaluation, never the creator's self-declaration.
    pub caller_is_agent: bool,
    pub relay_signers: &'a BTreeMap<CustodianId, VerifyingKey>,
    pub now: Timestamp,
    pub caller: PrincipalId,
    pub holder: [u8; 32],
    pub space: rtk_types::SpaceId,
    pub relay: bool,
    pub revoked: &'a [Vec<u8>],
    pub revocation_as_of: Timestamp,
}
pub struct VerifiedPolicy<'a> {
    pub(crate) policy: &'a UsePolicy,
    pub(crate) caller: PrincipalId,
    pub(crate) holder: [u8; 32],
    pub(crate) space: rtk_types::SpaceId,
    pub(crate) at: Timestamp,
    pub(crate) relay: bool,
}
impl VerifiedPolicy<'_> {
    pub fn policy(&self) -> &UsePolicy {
        self.policy
    }
}

/// What a controller acknowledges with each [`ControllerGrantKind::Issue`].
pub const ISSUE_ACKNOWLEDGMENT: &str =
    "issues authority that nobody can list or revoke before it expires";

/// What a controller acknowledges with a [`ControllerGrantKind::TopUp`].
pub const TOP_UP_ACKNOWLEDGMENT: &str = "adds uses to a secret already in use";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControllerGrantKind {
    PassThrough,
    HighValueWrite,
    /// One issuance with a key whose issuer can neither list nor revoke what it issues (§7.11 AF5:
    /// "only with a human ceremony per use"). It counts only inside the confirmation of the new
    /// secret it is for.
    Issue,
    /// The uses a carried count gets with this generation. Two controllers' together are the two
    /// signatures a large top-up needs.
    TopUp,
    Reveal,
}
impl ControllerGrantKind {
    /// What a controller acknowledges with a grant of this kind.
    pub const fn acknowledgment(&self) -> &'static str {
        match self {
            Self::PassThrough => "acknowledged: reveal-equivalent",
            Self::HighValueWrite => crate::labels::WRITE_RESIDUAL,
            Self::Issue => ISSUE_ACKNOWLEDGMENT,
            Self::TopUp => TOP_UP_ACKNOWLEDGMENT,
            Self::Reveal => "reveal",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerGrant {
    pub kind: ControllerGrantKind,
    pub creator: PrincipalId,
    pub handle: SecretHandleId,
    pub generation: Generation,
    pub recipient: PrincipalId,
    pub destination: Destination,
    pub use_name: String,
    pub expires: Timestamp,
    pub acknowledgment: String,
}
impl ControllerGrant {
    /// The one grant a controller signs for the uses `policy` adds on two signatures.
    pub fn top_up(policy: &UsePolicy) -> Option<Self> {
        let clause = policy.uses.first()?;
        policy.budget.grown.filter(|grown| grown.seconded != 0)?;
        Some(Self {
            kind: ControllerGrantKind::TopUp,
            creator: policy.creator,
            handle: policy.handle,
            generation: policy.generation,
            recipient: policy.creator,
            destination: clause.destination.clone(),
            use_name: clause.name.clone(),
            expires: policy.expires,
            acknowledgment: TOP_UP_ACKNOWLEDGMENT.into(),
        })
    }
}
impl Statement for ControllerGrant {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.secret.controller-grant", KeyClass::Controller)
    }
}
/// §4.11, §25 D3/D4. Existing grants retain the exact Signed<ControllerGrant> encoding.
/// A passkey signs the individual grant and the whole policy (including rates and budgets).
/// No Ed25519 signature field is emitted for this form, so an old reader must refuse it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGrant {
    pub statement: ControllerGrant,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "rtk_codec::present"
    )]
    signature: Option<rtk_crypto::Signature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    touch: Option<Box<GrantTouch>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct GrantTouch {
    policy: [u8; 32],
    signature: rtk_proto::ControllerSignature,
}

impl SignedGrant {
    pub fn sign(
        statement: ControllerGrant,
        key: &rtk_crypto::SigningKey,
    ) -> std::result::Result<Self, rtk_proto::ProtoError> {
        let signed = Signed::sign(statement, key)?;
        Ok(Self {
            statement: signed.statement,
            signature: Some(signed.signature),
            touch: None,
        })
    }

    pub fn for_touch(
        statement: &ControllerGrant,
        policy: [u8; 32],
        id: rtk_proto::ControllerKeyId,
    ) -> Result<Vec<u8>> {
        rtk_crypto::signed_bytes(statement.statement_class(), &(statement, policy, id))
            .map_err(|_| Error::malformed("controller grant"))
    }

    pub fn touched(
        statement: ControllerGrant,
        policy: [u8; 32],
        signature: rtk_proto::ControllerSignature,
    ) -> Self {
        Self {
            statement,
            signature: None,
            touch: Some(Box::new(GrantTouch { policy, signature })),
        }
    }

    /// Compare with the original activation, before any subsequent relay restrictions.
    pub fn covers(&self, policy: &UsePolicy) -> bool {
        self.touch
            .as_ref()
            .is_none_or(|touch| policy.digest().is_ok_and(|digest| digest == touch.policy))
    }

    pub fn verify(&self, key: &KeyMaterial) -> Result<&ControllerGrant> {
        let invalid = || Error::from(Outcome::SignatureInvalid);
        let grant = &self.statement;
        match (key, &self.signature, self.touch.as_deref()) {
            (KeyMaterial::Ed25519(key), Some(signature), None) => {
                key.verify(grant.statement_class(), grant, signature)
                    .map_err(|_| invalid())?;
            }
            (
                KeyMaterial::Passkey {
                    credential_id,
                    cose_key,
                },
                None,
                Some(GrantTouch {
                    policy,
                    signature:
                        rtk_proto::ControllerSignature::WebAuthn {
                            authenticator_data,
                            client_data_json,
                            signature,
                        },
                }),
            ) if grant.kind != ControllerGrantKind::Reveal => {
                let bytes = Self::for_touch(grant, *policy, key.id().map_err(|_| invalid())?)?;
                rtk_crypto::WebAuthnRelyingParty::new(
                    rtk_crypto::SECURITY_KEY_PARTY,
                    rtk_crypto::SECURITY_KEY_ORIGIN,
                )
                .and_then(|party| {
                    party.verify_assertion(
                        credential_id,
                        cose_key,
                        &rtk_crypto::sha256(&bytes),
                        authenticator_data,
                        client_data_json,
                        signature,
                    )
                })
                .map_err(|_| invalid())?;
            }
            _ => return Err(invalid()),
        }
        Ok(grant)
    }
}

/// Trust facts supplied by identity/ceremony evaluation, bound to the verifying key below.
pub struct ControllerEvidence {
    pub creator: PrincipalId,
    pub key: KeyMaterial,
    pub human: bool,
    pub separation: ControllerSeparation,
    pub user_verified: bool,
    pub ceremony_completed: bool,
}
#[derive(Clone, Debug)]
pub struct VerifiedControllerGrant {
    grant: ControllerGrant,
}
impl VerifiedControllerGrant {
    pub fn verify(
        signed: &SignedGrant,
        evidence: &ControllerEvidence,
        now: Timestamp,
    ) -> Result<Self> {
        if !evidence.human
            || !evidence.user_verified
            || !evidence.ceremony_completed
            || evidence.separation == ControllerSeparation::Cc3
        {
            return Err(Outcome::CeremonyRequired.into());
        }
        let grant = signed
            .verify(&evidence.key)
            .map_err(|_| Error::from(Outcome::SignatureInvalid))?;
        if grant.creator != evidence.creator {
            return Err(Outcome::SignatureInvalid.into());
        }
        if grant.expires <= now {
            return Err(Error::denied("controller grant expired"));
        }
        if grant.acknowledgment != grant.kind.acknowledgment() {
            return Err(Outcome::CeremonyRequired.into());
        }
        Ok(Self {
            grant: grant.clone(),
        })
    }
    pub fn permits(
        &self,
        kind: ControllerGrantKind,
        policy: &UsePolicy,
        recipient: PrincipalId,
        clause: &UseClause,
        now: Timestamp,
    ) -> bool {
        let g = &self.grant;
        g.kind == kind
            && g.creator == policy.creator
            && g.handle == policy.handle
            && g.generation == policy.generation
            && g.recipient == recipient
            && g.destination == clause.destination
            && g.use_name == clause.name
            && now < g.expires
    }
    /// One that was verified when the decision it is part of was recorded ([`crate::trace`]).
    pub(crate) fn recorded(grant: ControllerGrant) -> Self {
        Self { grant }
    }

    pub fn grant(&self) -> &ControllerGrant {
        &self.grant
    }
}
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A custodian's signed assertion that transfer-before-emission completed under the
/// anchored parent budget. It is not signed by an agent or a relay carrier. The driver
/// signs this only after persisting `UseState::relay` and the lineage slice transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCertificate {
    /// The relaying principal's view of the creating space when it transferred the slice.
    pub after: rtk_types::Seq,
    pub source: CustodianId,
    pub parent_digest: [u8; 32],
    pub child: UsePolicy,
    pub target: RelayTarget,
    pub at: Timestamp,
}
impl Statement for RelayCertificate {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.secret.relay-certificate", KeyClass::Device)
    }
}

#[cfg(test)]
#[test]
fn a_path_limit_covers_whole_segments_only() {
    for path in [
        "/v1",
        "/v1/",
        "/v1/orders",
        "/v1?page=a%2Fb",
        "/v1/orders?x=/",
    ] {
        assert!(path_within("/v1", path), "{path}");
    }
    for path in [
        "/v1-admin",
        "/v10",
        "/admin",
        "/v1/..%2fadmin",
        "/v1/..%5Cadmin",
    ] {
        assert!(!path_within("/v1", path), "{path}");
    }
    assert!(path_within("/v1/", "/v1/orders"));
    assert!(path_within("/projects/a%2Fb", "/projects/a%2Fb/issues"));
}
