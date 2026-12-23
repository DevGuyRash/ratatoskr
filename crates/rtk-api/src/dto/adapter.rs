//! Agent adapters (PRD §11.6, §11.7, §12.6, §17.1): what each local agent's adapter does, the
//! briefing a lifecycle hook takes, and the hooks in a harness's own settings.
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The adapters of the local agents the caller may see: every one for the daemon's owner, its
/// own for an agent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AdapterStatusResult {
    pub agents: Vec<AdapterView>,
}

/// One local agent's adapter. The four properties are independent: a wake tier implies no
/// class (PRD §12.6, §17.1).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AdapterView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    /// The tier wakes reach this agent through now.
    #[schemars(with = "Via<WakeTier>")]
    pub wake_tier: WakeTier,
    /// What Ratatoskr can stop the agent from doing: of its latest run, where it has one.
    #[schemars(with = "Via<EnforcementClass>")]
    pub enforcement: EnforcementClass,
    #[schemars(with = "Via<CustodianClass>")]
    pub custodian: CustodianClass,
    #[schemars(with = "Via<ReachClass>")]
    pub reach: ReachClass,
    /// The highest wake the operator lets through.
    #[schemars(with = "Via<WakeLevel>")]
    pub wake: WakeLevel,
    /// Why the configured tier is not the one in use, or why nothing wakes the agent.
    pub unavailable: Option<AdapterRefusal>,
    pub activation: Option<ActivationView>,
    pub file_drop: Option<FileDropView>,
}

/// A typed refusal of an adapter.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AdapterRefusal {
    /// The configured tier it concerns.
    #[schemars(with = "Via<WakeTier>")]
    pub wake_tier: WakeTier,
    #[schemars(with = "Via<Outcome>")]
    pub outcome: Outcome,
    pub reason: String,
}

/// Tier D. This state is shown to the agent's own operator and published to no one (PRD §11.7).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ActivationView {
    pub state: ActivationState,
    /// The latest run that ended since the daemon started.
    pub last: Option<ActivationRunView>,
    /// Why the agent needs its controller now, if its last run left something only they decide.
    pub needs_controller: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ActivationState {
    /// No run; a wake starts one.
    Dormant,
    /// Wakes wait for one of the daemon's activation slots.
    Overloaded,
    /// A run is in progress.
    Running,
}

/// How one run ended.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ActivationRunView {
    #[schemars(with = "Via<ActivationId>")]
    pub run: ActivationId,
    /// How many wakes it carried.
    pub wakes: u32,
    #[schemars(with = "Via<Timestamp>")]
    pub ended_at: Timestamp,
    /// None for a run that completed.
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
    pub detail: String,
}

/// Tier F: verified messages in a directory only the sidecar's account can write to.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FileDropView {
    pub directory: String,
    /// Messages in the directory now.
    pub messages: u32,
    /// Unread messages that are not there: held, burned, or readable only a limited number of
    /// times.
    pub withheld: u32,
    /// Why nothing is written, for example `policy-denied` where another account could write
    /// to the directory or one above it.
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
    /// What the directory's permissions do and do not exclude.
    pub protection: String,
}

/// A lifecycle hook asks for a briefing.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InboxHookRequest {
    pub event: HookEvent,
    /// The harness is already continuing because of a stop hook. No further briefing is given
    /// then, so a hook cannot keep an agent running.
    pub stop_hook_active: bool,
}

/// The lifecycle events both supported harnesses have, by the name they use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum HookEvent {
    SessionStart,
    UserPromptSubmit,
    Stop,
}

/// The briefing for the agent, absent when there is nothing new for it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct InboxHookResult {
    pub briefing: Option<String>,
    /// The messages it shows. Once the harness has the briefing, report them with
    /// `inbox.presented`.
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub shown: Vec<MessageRef>,
    /// The wakes it names without their content, for `inbox.presented` too.
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub named: Vec<MessageRef>,
}

/// The harness took a briefing that shows these messages: the `injected-into-context` claim.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InboxPresentedRequest {
    #[schemars(with = "Vec<Via<MessageRef>>", length(max = 256))]
    pub messages: Vec<MessageRef>,
    /// Wakes it named without their content. They stay unread, and no receipt says more of them.
    #[serde(default)]
    #[schemars(with = "Vec<Via<MessageRef>>", length(max = 256))]
    pub named: Vec<MessageRef>,
}

/// Install, inspect or remove the lifecycle hooks of a harness in the user's own settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdapterHooksRequest {
    pub harness: HarnessName,
    pub action: HooksAction,
    /// The harness's settings directory, where it is not the one the harness itself would use.
    pub directory: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessName {
    ClaudeCode,
    Codex,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HooksAction {
    Install,
    Inspect,
    Remove,
}

/// The hooks as the settings file has them after the action.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AdapterHooksResult {
    pub path: String,
    /// Whether this call wrote the file.
    pub changed: bool,
    pub installed: Vec<HookEvent>,
    /// Events with a handler for the same command that Ratatoskr did not write.
    pub conflicting: Vec<HookEvent>,
    /// The user's setting that turns every hook off.
    pub disabled_by: Option<String>,
    /// What the user still has to do before the harness runs the hooks.
    pub next_step: Option<String>,
}
