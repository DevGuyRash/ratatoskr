//! Tier E skill and MCP tool descriptions. These are data, not an implicit wake mechanism.

use rtk_types::{EnforcementClass, ReachClass, WakeTier};

use crate::AdapterProfile;

/// A static skill definition that can be rendered into an agent card or local configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkillDefinition {
    /// Stable skill name.
    pub name: &'static str,
    /// Human-readable, untrusted instructions for the agent.
    pub description: &'static str,
    /// Commands the skill teaches the agent to run.
    pub commands: &'static [&'static str],
    /// The tier and enforcement facts the skill claims.
    pub wake_tier: WakeTier,
    /// Tier E never claims a wake.
    pub enforcement_class: EnforcementClass,
}

/// An MCP tool definition. The daemon or MCP surface turns this data into its wire schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McpToolDefinition {
    /// Stable tool name.
    pub name: &'static str,
    /// Tool description.
    pub description: &'static str,
    /// JSON Schema for the arguments.
    pub input_schema: &'static str,
    /// Whether invoking it can itself request a wake. Tier E is always false.
    pub can_wake: bool,
}

const COMMANDS: &[&str] = &["rtk inbox --json", "rtk send --json", "rtk ack --json"];

/// The universal Tier E skill definition.
pub const TIER_E_SKILL: SkillDefinition = SkillDefinition {
    name: "ratatoskr-inbox",
    description: "Poll the Ratatoskr local API with rtk inbox, send and acknowledge messages.",
    commands: COMMANDS,
    wake_tier: WakeTier::E,
    enforcement_class: EnforcementClass::X0,
};

/// The Tier E tool list. Polling is explicit; no tool causes unattended delivery progress.
pub const TIER_E_MCP_TOOLS: &[McpToolDefinition] = &[
    McpToolDefinition {
        name: "rtk_inbox",
        description: "Fetch pending messages. Delivery advances only when this tool is called.",
        input_schema: r#"{"type":"object","properties":{"json":{"type":"boolean"}},"additionalProperties":false}"#,
        can_wake: false,
    },
    McpToolDefinition {
        name: "rtk_send",
        description: "Send a message through the local Ratatoskr API.",
        input_schema: r#"{"type":"object","required":["text"],"properties":{"text":{"type":"string"}},"additionalProperties":false}"#,
        can_wake: false,
    },
    McpToolDefinition {
        name: "rtk_ack",
        description: "Acknowledge a message already fetched by this agent.",
        input_schema: r#"{"type":"object","required":["message"],"properties":{"message":{"type":"string"}},"additionalProperties":false}"#,
        can_wake: false,
    },
];

/// Returns a copy of the static Tier E skill descriptor.
pub const fn tier_e_skill() -> SkillDefinition {
    TIER_E_SKILL
}

/// Returns the static Tier E MCP descriptors.
pub const fn tier_e_mcp_tools() -> &'static [McpToolDefinition] {
    TIER_E_MCP_TOOLS
}

/// The profile advertised alongside the Tier E data.
pub const fn tier_e_profile(reach: ReachClass) -> AdapterProfile {
    AdapterProfile::new(
        WakeTier::E,
        EnforcementClass::X0,
        reach,
        rtk_types::CustodianClass::Sc3,
    )
}
