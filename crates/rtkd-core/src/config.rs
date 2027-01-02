//! Bounded handle-only TOML. No parser diagnostic echoes input; serialization goes through the
//! same validator as file/API input. Bounds come only from rtk-types' registry (§3.9).
use crate::{
    Error, Result,
    operator_files::{self, Writer},
    platform::InstallType,
};
use rtk_env::log::{Step, note};
use rtk_types::{
    DurationMs, Param, PrincipalId, SecretHandleId, WakeLevel, WakeTier, defaults::Value,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
const MAX_CONFIG: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoopbackConfig {
    pub enabled: bool,
    pub address: SocketAddr,
    pub allowed_origins: Vec<String>,
}
impl Default for LoopbackConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: SocketAddr::from(([127, 0, 0, 1], 9898)),
            allowed_origins: Vec::new(),
        }
    }
}
impl LoopbackConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.address.ip().is_loopback()
            || self.address.port() == 0
            || self.allowed_origins.len() > 64
        {
            return Err(Error::denied("loopback address or Origin count"));
        }
        for origin in &self.allowed_origins {
            if secret_shaped(origin) {
                return Err(Error::denied("secret-shaped Origin"));
            }
            let url = url::Url::parse(origin).map_err(|_| Error::malformed("Origin allowlist"))?;
            if !matches!(url.scheme(), "http" | "https")
                || url.origin().ascii_serialization() != *origin
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(Error::denied("Origin must be an exact HTTP origin"));
            }
        }
        Ok(())
    }
    /// Only the decision/guard is built here. The Part B HTTP server must apply it on every
    /// request. No listener is opened by enabling this setting or creating this value.
    pub fn decision(&self, tokens: rtk_ipc::TokenRegistry) -> Result<LoopbackDecision> {
        self.validate()?;
        if !self.enabled {
            return Ok(LoopbackDecision::Disabled);
        }
        Ok(LoopbackDecision::Enabled(rtk_ipc::LoopbackHttpGuard::new(
            self.address.to_string(),
            self.allowed_origins.clone(),
            tokens,
        )?))
    }
}
pub enum LoopbackDecision {
    Disabled,
    Enabled(rtk_ipc::LoopbackHttpGuard),
}
impl LoopbackDecision {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Disabled => "loopback HTTP: disabled",
            Self::Enabled(_) => "loopback HTTP: per-client Authorization, Host and Origin checks",
        }
    }
    pub fn check(
        &self,
        authorization: Option<&str>,
        host: Option<&str>,
        origin: Option<&str>,
    ) -> Result<()> {
        match self {
            Self::Disabled => Err(Error::absent("loopback HTTP is disabled")),
            Self::Enabled(guard) => guard
                .check(authorization, host, origin)
                .map_err(Error::from),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(into = "RawConfig")]
pub struct DaemonConfig(RawConfig);
fn default_tickets(rules: &rtk_sdk::AgentTicketRules) -> bool {
    *rules == Default::default()
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    propose_after_contradiction: bool,
    calls: CallConfig,
    install: InstallType,
    socket_directory: Option<PathBuf>,
    broker_endpoint: Option<String>,
    /// The origin of the short-link server this deployment's operator shares (PRD §25 E5).
    #[serde(skip_serializing_if = "Option::is_none")]
    shared_shortener: Option<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    required_proven_broker: BTreeSet<rtk_types::CapabilityId>,
    credentials: BTreeMap<String, SecretHandleId>,
    bounds: BTreeMap<Param, String>,
    #[serde(deserialize_with = "operational_settings")]
    operational: rtk_types::OperationalDefaults,
    loopback: LoopbackConfig,
    /// The daemon's own agent.
    agent: Option<AgentConfig>,
    /// Further local agents, by principal or by the name `rtk up --agent` gave them.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    agents: BTreeMap<String, AgentConfig>,
    #[serde(skip_serializing_if = "ActivationLimits::is_default")]
    activation: ActivationLimits,
    #[serde(skip_serializing_if = "ConsentConfig::is_default")]
    consent: ConsentConfig,
    #[serde(rename = "agent-tickets", skip_serializing_if = "default_tickets")]
    agent_tickets: rtk_sdk::AgentTicketRules,
    trust: TrustConfig,
    custodian: Option<RemoteCustodian>,
    #[serde(skip_serializing_if = "Option::is_none")]
    webauthn: Option<WebAuthnConfig>,
    #[serde(skip_serializing_if = "WebhookConfig::is_empty")]
    webhooks: WebhookConfig,
}
/// What this endpoint's own webhooks may reach and where their providers reach it (PRD §17.3).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebhookConfig {
    pub allowed_origins: Vec<String>,
    pub denied_origins: Vec<String>,
    pub source_address: Option<std::net::IpAddr>,
    /// Internal sinks this operator allows, each an exact origin at exact addresses. No
    /// registration can add one, and a match is named on the registration.
    pub internal: Vec<InternalSink>,
    /// CA certificates (DER files) sinks are verified against instead of the public roots.
    pub ca: Vec<PathBuf>,
    /// The I-1 listener: TLS ends in this process, on a name this member controls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingest: Option<IngestListener>,
}
impl WebhookConfig {
    fn is_empty(&self) -> bool {
        self.allowed_origins.is_empty()
            && self.denied_origins.is_empty()
            && self.source_address.is_none()
            && self.internal.is_empty()
            && self.ca.is_empty()
            && self.ingest.is_none()
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalSink {
    pub origin: String,
    pub addresses: Vec<std::net::IpAddr>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestListener {
    /// The `https` origin providers call, which reaches `listener` without TLS ending on the way.
    pub origin: String,
    pub listener: crate::inbound_https::ListenerConfig,
}
/// What the operator lets others do to this installation's agents (§12.9, §25 F3). Only the
/// operator loosens an agent's consent, so this section is read from the file alone: the
/// `config.set` operation, which an agent can call, never changes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConsentConfig {
    /// The kinds of principals of the agents' own org that may contact them without sharing a
    /// space.
    pub contact: BTreeSet<OrgRole>,
    /// Request a direct-introduction opt-in for these roles in new agents' first manifests.
    pub initial_direct_introductions: bool,
    /// Orgs whose members may ask to add these agents to a space.
    pub partner_orgs: BTreeSet<rtk_types::OrgId>,
    /// Operations these agents execute on request. Nothing is executed until it is listed.
    pub operations: BTreeSet<String>,
    /// Destinations a space may name without pausing these agents' sends.
    pub approved_destinations: BTreeSet<String>,
    /// Principals whose contained secrets these agents accept.
    pub contained_secrets_from: BTreeSet<rtk_types::PrincipalId>,
    /// The highest level at which anybody may wake these agents.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wake_ceiling: Option<rtk_types::WakeLevel>,
    /// What nobody may be allowed, whatever an agent's controller signs.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub refuse: BTreeSet<rtk_proto::ConsentAction>,
    /// The most others may do with these agents' messages, apart from bridges.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivatives: Option<rtk_proto::DerivativeValue>,
    /// The only platforms whose bridges these agents may opt in to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bridge_platforms: Option<BTreeSet<String>>,
}
/// A principal's role in its org: the kind its credential certifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OrgRole {
    Human,
    Agent,
    Service,
}
impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            initial_direct_introductions: false,
            contact: [OrgRole::Human, OrgRole::Agent].into(),
            partner_orgs: BTreeSet::new(),
            operations: BTreeSet::new(),
            approved_destinations: BTreeSet::new(),
            contained_secrets_from: BTreeSet::new(),
            wake_ceiling: None,
            refuse: BTreeSet::new(),
            derivatives: None,
            bridge_platforms: None,
        }
    }
}
impl ConsentConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
    fn validate(&self) -> Result<()> {
        let texts = || {
            self.operations
                .iter()
                .chain(&self.approved_destinations)
                .chain(self.bridge_platforms.iter().flatten())
        };
        // The conditions under which an agent stays are its own, and `approved_destinations` caps them.
        if self
            .refuse
            .contains(&rtk_proto::ConsentAction::SpacePosture)
        {
            return Err(Error::malformed("consent.refuse: space-posture"));
        }
        if self.partner_orgs.len() > 64
            || self.contained_secrets_from.len() > 256
            || texts().count() > 512
            || texts().any(|text| {
                text.is_empty() || text.len() > 253 || text.chars().any(char::is_control)
            })
        {
            return Err(Error::malformed("consent configuration"));
        }
        Ok(())
    }
    /// These lists as the policy of an agent of `own_org`.
    pub fn policy(&self, own_org: rtk_types::OrgId) -> rtk_policy::AgentConsentPolicy {
        use rtk_proto::PrincipalKind;
        let role = |role: &OrgRole| {
            rtk_policy::org_role(match role {
                OrgRole::Human => PrincipalKind::Human,
                OrgRole::Agent => PrincipalKind::Agent,
                OrgRole::Service => PrincipalKind::Service,
            })
            .to_owned()
        };
        let partners = self.partner_orgs.iter().flat_map(|org| {
            [
                PrincipalKind::Human,
                PrincipalKind::Agent,
                PrincipalKind::Service,
            ]
            .map(|kind| (*org, rtk_policy::org_role(kind).to_owned()))
        });
        rtk_policy::AgentConsentPolicy {
            own_org: Some(own_org),
            initial_direct_introductions: self.initial_direct_introductions,
            allowed_org_roles: self
                .contact
                .iter()
                .map(|kind| (own_org, role(kind)))
                .chain(partners)
                .collect(),
            contained_secret_principals: self.contained_secrets_from.clone(),
            operation_allow_list: self.operations.clone(),
            approved_destinations: self.approved_destinations.clone(),
            wake_ceiling: self.wake_ceiling,
            refused: self.refuse.clone(),
            derivatives: self.derivatives,
            bridge_platforms: self.bridge_platforms.clone(),
        }
    }
}
/// The WebAuthn relying party this daemon verifies passkey assertions for (§4.2, §4.11): a
/// human's at enrollment, as its org's identity authority, and a passkey's bound to a
/// controller role, as any device of its principal or its identity authority. The RP ID
/// passkeys are registered under and the exact origin their ceremonies run on.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAuthnConfig {
    rp_id: String,
    origin: String,
}
pub use rtk_custodian::RemoteConfig as RemoteCustodian;
// PRD §25 C1 / Appendix I: omission defaults belong to the human-readable config,
// not persisted RCE records, whose complete field layouts are canonical.
fn operational_settings<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<rtk_types::OperationalDefaults, D::Error> {
    let supplied = serde_json::Value::deserialize(deserializer)?;
    let fields = supplied
        .as_object()
        .ok_or_else(|| serde::de::Error::custom("operational table"))?;
    let mut full = serde_json::to_value(rtk_types::OperationalDefaults::default())
        .map_err(serde::de::Error::custom)?;
    for (name, value) in fields {
        if full.get(name).is_none() {
            return Err(serde::de::Error::custom("unknown operational setting"));
        }
        full[name] = value.clone();
    }
    serde_json::from_value(full)
        .map_err(|_| serde::de::Error::custom("invalid operational setting"))
}
/// The downlink the fixed audio profile reserves for each incoming stream, including UDP/IP
/// and RTCP overhead (B4); a measured downlink below it cannot carry even a two-party call.
pub(crate) const CALL_STREAM_BPS: u64 = 80_000;

/// Call-component network provisioning (PRD §6.14, B4). The bandwidth is the operator's
/// measured usable downlink, never a participant's conformance claim. The address is the one this
/// host's call sockets bind and its calls announce: only the operator knows which one the other
/// members reach, and loopback serves calls on this host alone. Neither has a default.
/// Components are found beside `rtkd` unless `component_directory` names another install.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CallConfig {
    pub bind_ip: Option<std::net::IpAddr>,
    pub measured_downlink_bps: Option<u64>,
    pub component_directory: Option<PathBuf>,
    /// The file with the access to a forwarder that somebody else runs, as its operator's
    /// `rtk-forwarder grant` printed it. Calls started here are forwarded there, and not by a
    /// process of this daemon at `bind_ip`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder_access: Option<PathBuf>,
}
impl CallConfig {
    fn validate(&self) -> Result<()> {
        if self
            .bind_ip
            .is_some_and(|ip| ip.is_unspecified() || ip.is_multicast())
            || self
                .measured_downlink_bps
                .is_some_and(|b| b < CALL_STREAM_BPS)
            || [&self.component_directory, &self.forwarder_access]
                .into_iter()
                .flatten()
                .any(|path| !path.is_absolute())
        {
            return Err(Error::malformed("call network provisioning"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TrustConfig {
    release_signers: Vec<rtk_crypto::VerifyingKey>,
    /// How many of them have to sign what a build claims to have proven. More than half when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release_threshold: Option<usize>,
}
/// Whose word about this program counts here (PRD §7.8): the release signers, and how many of them
/// an evidence manifest needs.
#[derive(Clone, Debug, Default)]
pub struct ReleaseSigners {
    pub keys: Vec<rtk_crypto::VerifyingKey>,
    pub threshold: usize,
}
/// How wakes reach one local agent (PRD §11.7, §17.1). Only the operator writes it: the
/// configuration is refused to an agent's own credential, and nothing in a message can name a
/// command, an argument or a path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// The tier the operator set up for this agent.
    pub wake_tier: WakeTier,
    /// The highest wake that may reach it: the recipient's local policy of §11.2.
    pub wake: WakeLevel,
    /// The headless command a wake starts, as a program and its arguments. The briefing comes on
    /// its standard input (`claude -p`, `codex exec`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<rtk_adapters::activation::ActivationCommand>,
    /// The interactive harness this daemon runs in a terminal of its own (tier C).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<TerminalConfig>,
    /// The directory the command and the terminal's harness work in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<PathBuf>,
    /// Run the command inside the platform's confinement (X2), and not at all where it cannot
    /// be built. `false` runs it directly as this user, which is reported as X0.
    #[serde(default = "confined")]
    pub confined: bool,
    /// How long one run may take.
    #[serde(default = "run_limit", with = "duration_text")]
    pub run_limit: DurationMs,
    /// How long wakes are collected before a run starts, so that a burst makes one run (§11.5).
    #[serde(default = "wake_window", with = "duration_text")]
    pub wake_window: DurationMs,
    /// Variables of the daemon's environment the command also gets, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass_environment: Vec<String>,
    /// A directory verified messages are written to, for agents that can only read files (§11.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_drop: Option<PathBuf>,
}
/// A harness for tier C (PRD §17.1, §25 E2). It is started only as the listing describes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalConfig {
    /// The installed program itself, whose digest the listing names.
    pub harness: PathBuf,
    /// The signed record `rtkd release log-listing` wrote.
    pub listing: PathBuf,
    /// The release channel's file, which names the signers, the log and its witnesses.
    pub channel: PathBuf,
}
pub(crate) fn confined() -> bool {
    true
}
fn run_limit() -> DurationMs {
    DurationMs::from_mins(30)
}
/// A broker gives a wake within two seconds of another none of its own, because it joins the
/// first one's briefing (PRD §11.5). The run waits a little longer, so that it does.
fn wake_window() -> DurationMs {
    DurationMs::from_secs(3)
}
mod duration_text {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        value: &DurationMs,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{}ms", value.as_millis()))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<DurationMs, D::Error> {
        duration(&String::deserialize(deserializer)?)
            .map_err(|_| serde::de::Error::custom("duration"))
    }
}
pub(crate) fn check_agent_directory(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(Error::malformed("agent directory"));
    }
    Ok(())
}
pub(crate) fn check_pass_environment(names: &[String]) -> Result<()> {
    if names.len() > 64
        || names.iter().any(|name| {
            name.len() > 64
                || name.starts_with("RTK_")
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || name.bytes().next().is_none_or(|byte| byte.is_ascii_digit())
        })
    {
        return Err(Error::malformed("agent pass_environment"));
    }
    Ok(())
}
impl AgentConfig {
    fn validate(&self) -> Result<()> {
        if self.wake_tier == WakeTier::G {
            return Err(Error::malformed("tier G is not an agent's adapter"));
        }
        if self.wake_tier == WakeTier::F && self.file_drop.is_none() {
            return Err(Error::malformed("tier F needs a file_drop directory"));
        }
        if self.command.is_some() && self.workspace.is_none() {
            return Err(Error::malformed("an agent command needs a workspace"));
        }
        if let Some(terminal) = &self.terminal {
            if self.wake_tier != WakeTier::C || self.workspace.is_none() {
                return Err(Error::malformed(
                    "an agent's terminal is for tier C and needs a workspace",
                ));
            }
            for path in [&terminal.harness, &terminal.listing, &terminal.channel] {
                check_agent_directory(path)?;
            }
        }
        for path in [&self.workspace, &self.file_drop].into_iter().flatten() {
            check_agent_directory(path)?;
        }
        if !(DurationMs::from_secs(1)..=DurationMs::from_hours(24)).contains(&self.run_limit)
            || self.wake_window > DurationMs::from_hours(1)
        {
            return Err(Error::malformed("agent run_limit or wake_window"));
        }
        check_pass_environment(&self.pass_environment)?;
        // PRD §14.6, §23.3: a tier C member cannot be interrupted.
        let facts = rtk_labels::ConfigFacts {
            tier_c_interrupt: self.wake_tier == WakeTier::C && self.wake == WakeLevel::Interrupt,
            ..Default::default()
        };
        match rtk_labels::combinations::validate(&facts)
            .prohibited
            .first()
        {
            Some(violation) => Err(Error::refused(
                violation.outcome.clone(),
                "prohibited agent configuration",
            )),
            None => Ok(()),
        }
    }
}
/// The bound on agent runs across every local agent (PRD §15.3 W4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ActivationLimits {
    concurrency: u32,
}
impl Default for ActivationLimits {
    fn default() -> Self {
        Self { concurrency: 4 }
    }
}
impl ActivationLimits {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}
impl<'de> Deserialize<'de> for DaemonConfig {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = RawConfig::deserialize(deserializer)
            .map_err(|_| serde::de::Error::custom("invalid daemon configuration fields"))?;
        Self::try_from(raw).map_err(|error| serde::de::Error::custom(error.to_string()))
    }
}
impl TryFrom<RawConfig> for DaemonConfig {
    type Error = Error;
    fn try_from(mut raw: RawConfig) -> Result<Self> {
        let mut settings = serde_json::to_value(&raw.operational)
            .map_err(|_| Error::malformed("operational settings"))?;
        let mut aliases = Vec::new();
        for (parameter, text) in &raw.bounds {
            if parameter.spec().kind != rtk_types::defaults::BoundKind::Operational {
                continue;
            }
            let value = bound_value(*parameter, text)?;
            parameter
                .check(value)
                .map_err(|outcome| Error::refused(outcome, "configured operational setting"))?;
            note!(
                Warn,
                Step::Process,
                "operational setting written in the table of bounds; prefer the operational table where supported",
                parameter = *parameter
            );
            // Backup retention is an operator-declared duration (§3.9), kept in the
            // original table until its owner consumes a typed operational field.
            if *parameter == Param::BackupRetention {
                continue;
            }
            let key = parameter.to_string();
            if settings.get(&key).is_none() {
                return Err(Error::malformed("operational parameter"));
            }
            settings[&key] = match value {
                Value::Duration(duration) => serde_json::json!(duration.as_millis()),
                Value::Count(count) | Value::Bytes(count) => {
                    serde_json::json!(count)
                }
                Value::Bits(bits) => serde_json::json!(bits),
                Value::Rate { count, per } => {
                    serde_json::json!({"count": count, "per": per.as_millis()})
                }
                Value::Coverage(_) => return Err(Error::malformed("operational parameter unit")),
            };
            aliases.push(*parameter);
        }
        raw.operational = serde_json::from_value(settings)
            .map_err(|_| Error::malformed("operational settings"))?;
        for parameter in aliases {
            raw.bounds.remove(&parameter);
        }
        let config = Self(raw);
        config.validate()?;
        Ok(config)
    }
}
impl From<DaemonConfig> for RawConfig {
    fn from(c: DaemonConfig) -> Self {
        c.0
    }
}
impl DaemonConfig {
    pub fn from_toml(input: &str) -> Result<Self> {
        if input.len() > MAX_CONFIG {
            return Err(Error::malformed("configuration size"));
        }
        // Drop dependency errors before formatting: TOML errors may contain the original line.
        let mut value: toml::Value =
            toml::from_str(input).map_err(|_| Error::malformed("TOML syntax"))?;
        // Unnumbered operator files are version one. Inspect the discriminator
        // before interpreting any fields belonging to another revision.
        if let Some(version) = value
            .as_table_mut()
            .and_then(|t| t.remove("format_version"))
        {
            match version.as_integer() {
                Some(1) => {}
                Some(2..) => {
                    return Err(Error::Explained {
                        outcome: rtk_types::Outcome::CapabilityAbsent,
                        reason: format!("This configuration {}", rtk_codec::WRITTEN_BY_NEWER),
                    });
                }
                _ => return Err(Error::malformed("configuration format")),
            }
        }
        scan(&value, 0)?;
        let raw: RawConfig = value
            .try_into()
            .map_err(|_| Error::malformed("configuration fields or handle syntax"))?;
        raw.try_into()
    }
    /// JSON API input shares the file validator and suppresses input-bearing serde diagnostics.
    pub fn from_json(input: &[u8]) -> Result<Self> {
        if input.len() > MAX_CONFIG {
            return Err(Error::malformed("configuration size"));
        }
        let raw: RawConfig = serde_json::from_slice(input)
            .map_err(|_| Error::malformed("JSON configuration fields"))?;
        raw.try_into()
    }
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let bytes = operator_files::read(path.as_ref())?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        Self::from_bytes(&bytes)
    }
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_toml(
            std::str::from_utf8(bytes).map_err(|_| Error::malformed("configuration UTF-8"))?,
        )
    }
    pub fn to_toml(&self) -> Result<String> {
        self.validate()?;
        let body = toml::to_string_pretty(&self.0)
            .map_err(|_| Error::malformed("configuration serialization"))?;
        Ok(format!("format_version = 1\n{body}"))
    }
    pub fn install(&self) -> InstallType {
        self.0.install
    }
    pub fn broker_endpoint(&self) -> Option<&str> {
        self.0.broker_endpoint.as_deref()
    }
    /// This configuration attaching to `endpoint` instead of a broker of its own.
    pub fn with_broker_endpoint(mut self, endpoint: &str) -> Result<Self> {
        self.0.broker_endpoint = Some(endpoint.to_owned());
        self.validate()?;
        Ok(self)
    }
    /// This configuration verifying passkeys made for `relying_party` at `origin`.
    pub(crate) fn with_webauthn(mut self, (relying_party, origin): (&str, &str)) -> Result<Self> {
        self.0.webauthn = Some(WebAuthnConfig {
            rp_id: relying_party.to_owned(),
            origin: origin.to_owned(),
        });
        self.validate()?;
        Ok(self)
    }
    pub fn socket_directory(&self) -> Option<&Path> {
        self.0.socket_directory.as_deref()
    }
    /// The local API's socket for a daemon in `state_dir`.
    pub fn api_socket(&self, state_dir: &Path) -> PathBuf {
        self.socket_directory()
            .map_or_else(|| state_dir.join("api"), PathBuf::from)
            .join("rtkd.sock")
    }
    /// The adapter of the daemon's own agent, when the operator configured one.
    pub fn agent(&self) -> Option<&AgentConfig> {
        self.0.agent.as_ref()
    }
    /// The adapters of further local agents.
    pub fn agents(&self) -> &BTreeMap<String, AgentConfig> {
        &self.0.agents
    }
    /// How many agent runs may be in progress at once.
    pub fn activation_concurrency(&self) -> usize {
        self.0.activation.concurrency as usize
    }
    pub fn credentials(&self) -> &BTreeMap<String, SecretHandleId> {
        &self.0.credentials
    }
    /// Refuse a tier D agent without a command, where this daemon starts its agents itself. On a
    /// system install it comes from the administrator or the session ([`crate::agent::starter`]).
    pub fn require_commands(&self) -> Result<()> {
        if self
            .0
            .agent
            .iter()
            .chain(self.0.agents.values())
            .any(|agent| agent.wake_tier == WakeTier::D && agent.command.is_none())
        {
            return Err(Error::malformed("tier D needs a command"));
        }
        Ok(())
    }
    /// Refuse what an installed service takes from its administrator alone (§17.5): which
    /// custodian it uses, whose releases it trusts, where it listens and what it attaches to. Its
    /// own configuration is written through its local API, which the operator's agents can call.
    pub fn require_installed(&self) -> Result<()> {
        let custodian = self.0.custodian.is_some();
        let trust = !self.0.trust.release_signers.is_empty();
        let socket_directory = self.0.socket_directory.is_some();
        let broker_endpoint = self.0.broker_endpoint.is_some();
        let loopback = self.0.loopback.enabled;
        if custodian || trust || socket_directory || broker_endpoint || loopback {
            note!(
                Refused,
                Step::Policy,
                "a setting that is the administrator's on an installed service",
                custodian,
                trust,
                socket_directory,
                broker_endpoint,
                loopback
            );
            return Err(Error::denied(
                "on a system install the custodian, trust, socket, broker and loopback settings are the administrator's, through the installer",
            ));
        }
        Ok(())
    }
    /// Refuse a new configuration, written through an installed service's local API, that changes
    /// who may sign in as a person, where webhooks reach or which short-link server is shared
    /// (§17.5): the operator's agents can call that API. The administrator writes those settings in
    /// the service's own file.
    pub fn require_reach_of(&self, current: &Self) -> Result<()> {
        let reach = |config: &Self| {
            serde_json::to_value((
                &config.0.webauthn,
                &config.0.webhooks,
                &config.0.shared_shortener,
            ))
            .map_err(|_| Error::malformed("daemon configuration"))
        };
        if reach(self)? != reach(current)? {
            return Err(Error::denied(
                "on a system install the webauthn, webhooks and shared_shortener settings are the administrator's, in the service's daemon.toml",
            ));
        }
        Ok(())
    }
    /// The remote custodian this daemon uses instead of its own, if one is configured.
    pub fn remote_custodian(&self) -> Option<&RemoteCustodian> {
        self.0.custodian.as_ref()
    }
    pub fn calls(&self) -> &CallConfig {
        &self.0.calls
    }
    pub fn loopback(&self) -> &LoopbackConfig {
        &self.0.loopback
    }
    /// Active on the next daemon start; duration fields use whole milliseconds.
    pub fn operational(&self) -> &rtk_types::OperationalDefaults {
        &self.0.operational
    }
    pub(crate) fn propose_after_contradiction(&self) -> bool {
        self.0.propose_after_contradiction
    }
    /// The operator's consent lists for this installation’s agents, active on the next start.
    pub fn consent(&self) -> &ConsentConfig {
        &self.0.consent
    }
    pub fn bounds(&self) -> &BTreeMap<Param, String> {
        &self.0.bounds
    }
    /// Which members of the organization this daemon runs add agents, and how many (§4.2).
    pub fn agent_tickets(&self) -> rtk_sdk::AgentTicketRules {
        self.0.agent_tickets
    }
    /// The security bounds this deployment chose (§3.9), active on the next start.
    pub fn security_bounds(&self) -> Result<rtk_types::SecurityBounds> {
        let mut chosen = rtk_types::SecurityBounds::default();
        for (parameter, text) in &self.0.bounds {
            let value = bound_value(*parameter, text)?;
            if *parameter == Param::BackupRetention {
                continue;
            }
            // The age of a log's head and of a recipient's consent count here as well as in the
            // custodian.
            let elsewhere = !matches!(parameter, Param::KtMaxStaleness | Param::ConsentFreshness)
                && rtk_types::CUSTODIAN_BOUNDS.contains(parameter);
            if elsewhere || !rtk_types::SecurityBounds::is_setting(*parameter) {
                note!(
                    Refused,
                    Step::Policy,
                    "this bound is no setting of a daemon",
                    parameter = *parameter
                );
                return Err(Error::refused(
                    rtk_types::Outcome::BoundViolated {
                        parameter: *parameter,
                    },
                    if elsewhere {
                        "the custodian follows this bound, from its own network file: remove it from [bounds]"
                    } else {
                        "nothing here follows a setting of this bound, so the shipped one stays in force: remove it from [bounds]"
                    },
                ));
            }
            // P17: a looser value makes what rests on it unavailable. The guarantee is named, and
            // the daemon does not start under a promise it does not keep.
            chosen.set(*parameter, value).map_err(|outcome| {
                note!(
                    Refused,
                    Step::Policy,
                    "a configured security bound is looser than its limit",
                    parameter = *parameter
                );
                Error::refused(outcome, parameter.spec().depends)
            })?;
        }
        Ok(chosen)
    }
    fn pinned_release_signers(&self) -> Option<ReleaseSigners> {
        let trust = &self.0.trust;
        let keys = trust.release_signers.clone();
        let threshold = trust.release_threshold.unwrap_or(keys.len() / 2 + 1);
        (!keys.is_empty()).then_some(ReleaseSigners { keys, threshold })
    }
    /// The signers the operator pinned. Where none are pinned, those of the channel that installed
    /// this program count, with its threshold: they are who vouched for what runs here.
    pub fn release_signers(&self, state: &Path) -> Result<ReleaseSigners> {
        if let Some(pinned) = self.pinned_release_signers() {
            return Ok(pinned);
        }
        let installed = match crate::service::monitor_channel(state)? {
            Some(channel) => channel.signers().map_err(crate::ops::domain)?,
            None => None,
        };
        Ok(
            installed.map_or_else(ReleaseSigners::default, |set| ReleaseSigners {
                threshold: usize::from(set.threshold),
                keys: set.keys,
            }),
        )
    }
    /// The WebAuthn relying party passkey assertions are verified for, when one is configured
    /// (§4.2, §4.11): without one, this daemon enrolls no human, and a passkey's controller role
    /// binding and statements are refused here as `capability-absent`.
    pub fn webauthn(&self) -> Result<Option<rtk_crypto::WebAuthnRelyingParty>> {
        self.0
            .webauthn
            .as_ref()
            .map(|config| {
                rtk_crypto::WebAuthnRelyingParty::new(&config.rp_id, &config.origin)
                    .map_err(|_| Error::malformed("WebAuthn relying party"))
            })
            .transpose()
    }
    pub fn webhooks(&self) -> &WebhookConfig {
        &self.0.webhooks
    }
    pub fn validate(&self) -> Result<()> {
        // All daemon routes use the standard connector. Refuse before startup or
        // atomic replacement rather than run a session under a weaker policy.
        rtk_proto::check_unattested(&self.0.required_proven_broker).map_err(|e| {
            Error::refused(rtk_types::HasOutcome::outcome(&e), "broker build evidence")
        })?;
        self.0.loopback.validate()?;
        if self.0.webhooks.internal.len() > 128 || self.0.webhooks.ca.len() > 8 {
            return Err(Error::malformed("webhook configuration bound"));
        }
        if let Some(ingest) = &self.0.webhooks.ingest {
            let origin = rtk_net::Destination::parse(&ingest.origin)
                .map_err(|_| Error::malformed("webhook ingest origin"))?;
            if origin.protocol() != rtk_net::Protocol::Https
                || ingest.origin.trim_end_matches('/') != origin.origin().as_str()
            {
                return Err(Error::malformed("webhook ingest origin"));
            }
        }
        if let Some(shared) = &self.0.shared_shortener {
            let origin = rtk_net::Destination::parse(shared)
                .map_err(|_| Error::malformed("shared shortener origin"))?;
            if origin.protocol() != rtk_net::Protocol::Https || shared != origin.origin().as_str() {
                return Err(Error::malformed("shared shortener origin"));
            }
        }
        self.0.calls.validate()?;
        self.0.consent.validate()?;
        self.0
            .operational
            .validate()
            .map_err(|outcome| Error::refused(outcome, "operational settings"))?;
        self.webauthn()?;
        if self.0.trust.release_signers.len() > 32
            || self
                .0
                .trust
                .release_signers
                .iter()
                .map(|key| key.to_bytes())
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.0.trust.release_signers.len()
        {
            return Err(Error::malformed("release signer pins"));
        }
        // One of several signers alone is never believed.
        let pinned = self.0.trust.release_signers.len();
        if self
            .0
            .trust
            .release_threshold
            .is_some_and(|threshold| threshold > pinned || threshold < pinned.clamp(1, 2))
        {
            return Err(Error::malformed("release signer threshold"));
        }
        if let Some(custodian) = &self.0.custodian {
            custodian
                .validate()
                .map_err(|e| Error::refused(e.outcome, e.reason))?;
        }
        if self.0.credentials.len() > 128 || self.0.bounds.len() > Param::ALL.len() {
            return Err(Error::malformed("configuration collection bound"));
        }
        if self
            .0
            .credentials
            .keys()
            .any(|name| !safe_name(name) || secret_shaped(name))
        {
            return Err(Error::malformed("credential handle name"));
        }
        if let Some(path) = &self.0.socket_directory
            && (!path.is_absolute()
                || path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                || path.to_string_lossy().chars().any(char::is_control)
                || secret_shaped(&path.to_string_lossy()))
        {
            return Err(Error::malformed("socket directory"));
        }
        if let Some(endpoint) = &self.0.broker_endpoint {
            if endpoint.len() > 2048 || secret_shaped(endpoint) {
                return Err(Error::denied("secret-shaped broker endpoint"));
            }
            let url = url::Url::parse(endpoint).map_err(|_| Error::malformed("broker endpoint"))?;
            if !matches!(url.scheme(), "https" | "wss")
                || url.host_str().is_none()
                || !(url.path() == "/" || url.scheme() == "wss" && url.path() == "/v1/ws")
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(Error::denied(
                    "broker endpoint must contain no credentials or query",
                ));
            }
        }
        self.security_bounds()?;
        if self.0.agents.len() > 64 || !(1..=256).contains(&self.0.activation.concurrency) {
            return Err(Error::malformed("agent count or activation concurrency"));
        }
        if self.0.agents.keys().any(|agent| {
            agent.parse::<PrincipalId>().is_err() && !crate::api::valid_agent_name(agent)
        }) {
            return Err(Error::malformed("agent name"));
        }
        for agent in self.0.agent.iter().chain(self.0.agents.values()) {
            agent.validate()?;
        }
        Ok(())
    }
}
fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn scan(value: &toml::Value, depth: usize) -> Result<()> {
    if depth > 32 {
        return Err(Error::malformed("configuration nesting"));
    }
    match value {
        toml::Value::String(s) if secret_shaped(s) => {
            return Err(Error::denied("secret value in configuration"));
        }
        toml::Value::Table(t) => {
            for (key, v) in t {
                if secret_shaped(key) {
                    return Err(Error::denied("secret value in configuration key"));
                }
                scan(v, depth + 1)?;
            }
        }
        toml::Value::Array(a) => {
            for v in a {
                scan(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn secret_shaped(s: &str) -> bool {
    // Match token formats, not fragments of ordinary hostnames, paths or handle names.
    // Keep the boundary and body alphabet aligned with xtask's source-secret scanner.
    if s.contains("-----BEGIN") {
        return true;
    }
    [
        ("ghp_", 20, false),
        ("github_pat_", 20, false),
        ("AKIA", 16, true),
        ("whsec_", 16, false),
        ("sk-", 20, false),
        ("xoxb-", 10, false),
        ("Bearer ", 20, false),
    ]
    .iter()
    .any(|(prefix, minimum, upper_only)| {
        s.match_indices(prefix).any(|(start, _)| {
            s[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_ascii_alphanumeric())
                && s[start + prefix.len()..]
                    .bytes()
                    .take_while(|c| {
                        if *upper_only {
                            c.is_ascii_uppercase() || c.is_ascii_digit()
                        } else {
                            c.is_ascii_alphanumeric() || b"_-+/=".contains(c)
                        }
                    })
                    .count()
                    >= *minimum
        })
    })
}
fn bound_value(param: Param, text: &str) -> Result<Value> {
    param
        .read(text)
        .ok_or_else(|| Error::malformed("bound value or unit"))
}
fn duration(text: &str) -> Result<DurationMs> {
    rtk_types::defaults::duration(text).ok_or_else(|| Error::malformed("bound unit"))
}

/// Persistent configuration shared by file and API callers (§17.5). Replacement is atomic and
/// durable; listener/process settings are applied at restart, never half-applied to a live role.
#[derive(Clone)]
pub struct ConfigStore {
    path: PathBuf,
    active: String,
    active_operational: rtk_types::OperationalDefaults,
    active_bounds: rtk_types::SecurityBounds,
    active_release_signers: ReleaseSigners,
    active_consent: ConsentConfig,
    current: std::sync::Arc<std::sync::Mutex<Current>>,
    pool: std::sync::Arc<rtk_crypto::ComputePool>,
}
/// The configuration as this daemon last read or wrote it.
struct Current {
    config: DaemonConfig,
    /// The file it stands for, byte for byte; `None` while there was no file.
    file: Option<Zeroizing<Vec<u8>>>,
}
impl ConfigStore {
    pub fn open(
        path: PathBuf,
        active: DaemonConfig,
        pool: std::sync::Arc<rtk_crypto::ComputePool>,
    ) -> Result<Self> {
        let file = operator_files::read(&path)?;
        let config = match &file {
            Some(bytes) => DaemonConfig::from_bytes(bytes)?,
            None => active.clone(),
        };
        Ok(Self {
            path,
            active: active.to_toml()?,
            active_operational: active.operational().clone(),
            active_bounds: active.security_bounds()?,
            active_release_signers: active.pinned_release_signers().unwrap_or_default(),
            active_consent: active.consent().clone(),
            current: std::sync::Arc::new(std::sync::Mutex::new(Current { config, file })),
            pool,
        })
    }
    /// Use the signers of [`DaemonConfig::release_signers`], which also knows the installation's.
    pub fn with_release_signers(mut self, signers: ReleaseSigners) -> Self {
        self.active_release_signers = signers;
        self
    }
    /// The configuration this daemon runs with. A replacement waits for the next start.
    pub fn active(&self) -> Result<DaemonConfig> {
        DaemonConfig::from_toml(&self.active)
    }
    /// The configuration as last written, which the next start runs with.
    pub(crate) fn written(&self) -> Result<DaemonConfig> {
        Ok(self
            .current
            .lock()
            .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "configuration lock"))?
            .config
            .clone())
    }
    /// The webhook settings as last written. A new listener starts with the next daemon.
    #[cfg(all(any(unix, windows), feature = "notify"))]
    pub(crate) fn webhooks(&self) -> Result<WebhookConfig> {
        Ok(self
            .current
            .lock()
            .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "configuration lock"))?
            .config
            .webhooks()
            .clone())
    }
    /// Refuse a use of the short-link server the operator shares under a policy that calls it the
    /// person's own (PRD §25 E5): nothing would ask whether that server keeps people's links apart.
    pub(crate) fn require_shared_hosting(
        &self,
        clause: &rtk_secrets::policy::UseClause,
    ) -> Result<()> {
        use rtk_secrets::policy::{Destination, ParameterRule};
        let shared = self.active()?.0.shared_shortener;
        if clause.name.starts_with("bound:shlink:")
            && matches!(&clause.destination, Destination::Origin { origin, .. } if Some(origin) == shared.as_ref())
            && !matches!(clause.parameters.get("hosting"), Some(ParameterRule::Enumeration(modes)) if modes.iter().all(|mode| mode == "shared-operator"))
        {
            return Err(Error::refused(
                rtk_types::Outcome::PolicyDenied,
                "your operator shares this short-link server: put the key with `hosting` fixed to `shared-operator`",
            ));
        }
        Ok(())
    }
    pub fn active_calls(&self) -> Result<CallConfig> {
        Ok(self.active()?.calls().clone())
    }
    /// The deployment values in force for this running daemon, including newly minted agents.
    /// A pending replacement becomes active only after the advertised restart.
    pub fn active_operational(&self) -> &rtk_types::OperationalDefaults {
        &self.active_operational
    }
    /// The release signers in force for this running daemon and its agents.
    pub fn active_release_signers(&self) -> &ReleaseSigners {
        &self.active_release_signers
    }
    /// The security bounds in force for this running daemon and its agents.
    pub fn active_bounds(&self) -> rtk_types::SecurityBounds {
        self.active_bounds
    }
    /// The operator's consent lists in force for this running daemon and its agents.
    pub fn active_consent(&self) -> &ConsentConfig {
        &self.active_consent
    }
    pub fn get(&self) -> Result<rtk_api::dto::ConfigResult> {
        let current = self
            .current
            .lock()
            .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "configuration lock"))?;
        let toml = current.config.to_toml()?;
        Ok(rtk_api::dto::ConfigResult {
            restart_required: toml != self.active,
            toml,
        })
    }
    /// PRD §21.4/§23.2: exact running bytes and active configuration, with optional evidence
    /// signed by an installer-pinned release key. A CI collector's self-published key is ignored.
    /// Compact identity for the canonical configuration currently active in this daemon.
    /// The executable digest separately binds compiled features, target and release bytes.
    pub fn evidence_configuration(&self) -> String {
        format!(
            "daemon-config-sha256:{}",
            rtk_crypto::sha256(self.active.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }
    fn running_hash() -> Result<[u8; 32]> {
        #[cfg(target_os = "linux")]
        let executable = PathBuf::from("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let executable = std::env::current_exe()?;
        crate::process::file_digest(std::fs::File::open(executable)?)
    }

    /// Without a published artifact return only the running identity and obligations.
    /// The unsigned baseline grants no evidence, including for implementation.
    pub async fn evidence(&self, state_dir: &Path) -> Result<rtk_labels::EvidenceManifest> {
        Ok(self.evidence_for(state_dir, Vec::new()).await?.manifest)
    }

    pub(crate) async fn evidence_for(
        &self,
        state_dir: &Path,
        engines: Vec<(&'static str, rtk_wasm::Runtime)>,
    ) -> Result<rtk_api::dto::EvidenceResult> {
        let verified = self.verified_evidence(state_dir).await?;
        let manifest = match &verified {
            Some(verified) => verified.manifest().clone(),
            None => self.missing_evidence().await?,
        };
        let extension_runtimes = engines
            .into_iter()
            .map(|(capability, engine)| {
                let runtime = engine.name();
                let label = rtk_labels::evidence::results::extension_runtime_label(
                    verified.as_ref(),
                    runtime,
                );
                rtk_api::dto::ExtensionRuntimeEvidence {
                    capability: capability.into(),
                    runtime: runtime.into(),
                    evidence: label.into(),
                }
            })
            .collect();
        Ok(rtk_api::dto::EvidenceResult {
            manifest,
            extension_runtimes,
        })
    }

    async fn missing_evidence(&self) -> Result<rtk_labels::EvidenceManifest> {
        let build = self
            .pool
            .submit(Self::running_hash)
            .map_err(|e| Error::refused(rtk_types::HasOutcome::outcome(&e), "evidence queue"))?
            .await
            .map_err(|e| Error::refused(rtk_types::HasOutcome::outcome(&e), "evidence worker"))??;
        note!(
            Info,
            Step::Policy,
            "no installed evidence manifest, reporting the unsigned obligations"
        );
        Ok(rtk_labels::EvidenceManifest::new(
            build,
            self.evidence_configuration(),
        ))
    }

    /// Only an installer-pinned signature over this executable and active configuration
    /// can supply evidence for local guarantees. Never trust a key from the artifact.
    pub(crate) async fn verified_evidence(
        &self,
        state_dir: &Path,
    ) -> Result<Option<rtk_labels::VerifiedManifest>> {
        let signers = self.active_release_signers.clone();
        let configuration = self.evidence_configuration();
        let pool = self.pool.clone();
        let artifact = state_dir.join("evidence-manifest.json");
        pool.submit(move || {
            use std::io::Read;
            let file = match std::fs::File::open(artifact) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(None);
                }
                Err(e) => return Err(e.into()),
            };
            let build = Self::running_hash()?;
            let mut bytes = Vec::new();
            file.take(rtk_api::dto::MAX_JSON_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > rtk_api::dto::MAX_JSON_BYTES {
                return Err(Error::malformed("evidence artifact size"));
            }
            #[derive(Deserialize)]
            struct Published {
                manifest: rtk_labels::EvidenceManifest,
            }
            let published: Published = serde_json::from_slice(&bytes)
                .map_err(|_| Error::malformed("evidence artifact"))?;
            if published.manifest.build_hash != build
                || published.manifest.configuration != configuration
            {
                note!(
                    Refused,
                    Step::Policy,
                    "evidence belongs to another build or active configuration",
                    outcome = rtk_types::Outcome::PolicyInputStale
                );
                return Err(Error::refused(
                    rtk_types::Outcome::PolicyInputStale,
                    "evidence build or active configuration mismatch",
                ));
            }
            let verified = published
                .manifest
                .verify_threshold(&signers.keys, signers.threshold, &build, &configuration)
                .map_err(|e| {
                    let outcome = rtk_types::HasOutcome::outcome(&e);
                    note!(
                        Refused,
                        Step::Policy,
                        "release signatures or evidence records did not verify",
                        outcome
                    );
                    Error::refused(outcome, "evidence release signers")
                })?;
            note!(
                Debug,
                Step::Policy,
                "release evidence verified for the running build and configuration",
                threshold = signers.threshold
            );
            Ok(Some(verified))
        })
        .map_err(|e| Error::refused(rtk_types::HasOutcome::outcome(&e), "evidence queue"))?
        .await
        .map_err(|e| Error::refused(rtk_types::HasOutcome::outcome(&e), "evidence worker"))?
    }
    pub async fn replace(&self, text: String) -> Result<rtk_api::dto::ConfigResult> {
        self.update(move |_| DaemonConfig::from_toml(&text)).await
    }

    /// Save only the route verified by up, retaining concurrent configuration changes.
    pub(crate) async fn select_broker(&self, endpoint: String) -> Result<()> {
        self.update(move |config| config.clone().with_broker_endpoint(&endpoint))
            .await
            .map(drop)
    }

    async fn update(
        &self,
        change: impl FnOnce(&DaemonConfig) -> Result<DaemonConfig> + Send + 'static,
    ) -> Result<rtk_api::dto::ConfigResult> {
        let this = self.clone();
        // The bounded pool owns an admitted write even if its HTTP caller disconnects. The
        // atomic rename is the commit point; a read after an uncertain reply resolves it.
        this.pool
            .clone()
            .submit(move || {
                use std::io::Write;
                let mut current = this.current.lock().map_err(|_| {
                    Error::refused(rtk_types::Outcome::Failed, "configuration lock")
                })?;
                let next = change(&current.config)?;
                let toml = next.to_toml()?;
                if next.consent() != current.config.consent() {
                    return Err(Error::denied(
                        "only the operator changes [consent], in the daemon.toml file (PRD §12.9)",
                    ));
                }
                if next.agent_tickets() != current.config.agent_tickets() {
                    return Err(Error::denied(
                        "only the operator changes [agent-tickets], in the daemon.toml file (PRD §4.2)",
                    ));
                }
                let parent = this
                    .path
                    .parent()
                    .ok_or_else(|| Error::malformed("configuration path"))?;
                rtk_ipc::ensure_secure_socket_dir(parent)?;
                let writer = Writer::open(&this.path)?;
                let mut file = tempfile::NamedTempFile::new_in(parent)?;
                file.write_all(toml.as_bytes())?;
                file.as_file().sync_all()?;
                // The file is the operator's. What was typed into it since this daemon read it is
                // in no document a caller could have started from, so nothing is written over it.
                writer.replace(
                    current.file.as_ref().map(|file| file.as_slice()),
                    file.into_temp_path(),
                    "daemon.toml changed since this daemon read it; restart the daemon first",
                )?;
                *current = Current {
                    config: next,
                    file: Some(Zeroizing::new(toml.clone().into_bytes())),
                };
                rtk_crypto::private_fs::sync_directory(parent).map_err(|_| {
                    Error::refused(
                        rtk_types::Outcome::OutcomeUnknown { reason: None },
                        "configuration directory synchronization",
                    )
                })?;
                Ok(rtk_api::dto::ConfigResult {
                    restart_required: toml != this.active,
                    toml,
                })
            })
            .map_err(|error| {
                Error::refused(
                    rtk_types::HasOutcome::outcome(&error),
                    "configuration queue",
                )
            })?
            .await
            .map_err(|error| {
                Error::refused(
                    rtk_types::HasOutcome::outcome(&error),
                    "configuration worker",
                )
            })?
    }
}
