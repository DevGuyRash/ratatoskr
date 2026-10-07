use std::fmt;
use std::str::FromStr;

use rtk_types::{CustodianClass, EnforcementClass, ParseError, ReachClass, Timestamp, WakeTier};
use serde::{Deserialize, Serialize};

/// The four independently reported properties of a member adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterProfile {
    /// How promptly the member can be reached.
    pub wake_tier: WakeTier,
    /// What Ratatoskr can stop this member from doing.
    pub enforcement_class: EnforcementClass,
    /// Where the member endpoint lives.
    pub reach_class: ReachClass,
    /// Where the member's secret custody lives.
    pub custodian_class: CustodianClass,
}

impl AdapterProfile {
    /// Constructs a profile without inferring one class from another.
    pub const fn new(
        wake_tier: WakeTier,
        enforcement_class: EnforcementClass,
        reach_class: ReachClass,
        custodian_class: CustodianClass,
    ) -> Self {
        Self {
            wake_tier,
            enforcement_class,
            reach_class,
            custodian_class,
        }
    }

    /// The Tier B profile used by lifecycle-hook adapters.
    pub const fn tier_b(reach_class: ReachClass) -> Self {
        Self::new(
            WakeTier::B,
            EnforcementClass::X0,
            reach_class,
            CustodianClass::Sc3,
        )
    }

    /// The Tier C profile used by a listed PTY wrapper.
    pub const fn tier_c(reach_class: ReachClass) -> Self {
        Self::new(
            WakeTier::C,
            EnforcementClass::X0,
            reach_class,
            CustodianClass::Sc3,
        )
    }

    /// The Tier D profile used by a sidecar activation adapter.
    pub const fn tier_d(reach_class: ReachClass, enforcement: EnforcementClass) -> Self {
        Self::new(WakeTier::D, enforcement, reach_class, CustodianClass::Sc3)
    }

    /// The Tier E profile. It has no wake guarantee.
    pub const fn tier_e(reach_class: ReachClass) -> Self {
        Self::new(
            WakeTier::E,
            EnforcementClass::X0,
            reach_class,
            CustodianClass::Sc3,
        )
    }

    /// The Tier F profile. It has no wake guarantee unless paired with C or D.
    pub const fn tier_f(reach_class: ReachClass) -> Self {
        Self::new(
            WakeTier::F,
            EnforcementClass::X0,
            reach_class,
            CustodianClass::Sc3,
        )
    }
}

/// The assistants whose black-box classification is called out by decision A1.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AssistantKind {
    /// xAI's hosted assistant.
    Grokbot,
    /// The assistant examined first when the standing suite exists.
    Muse,
    /// The hosted Dots assistant.
    Dots,
    /// A known local harness.
    ClaudeCode,
    /// The Codex CLI harness.
    CodexCli,
    /// Any harness not in the examined list.
    Unlisted(String),
}

impl AssistantKind {
    /// A bounded parser for user-facing assistant names.
    pub fn parse_name(name: &str) -> Result<Self, ParseError> {
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(invalid_parse_error());
        }
        Ok(match name.to_ascii_lowercase().as_str() {
            "grokbot" => Self::Grokbot,
            "muse" => Self::Muse,
            "dots" => Self::Dots,
            "claude" | "claude-code" => Self::ClaudeCode,
            "codex" | "codex-cli" => Self::CodexCli,
            _ => Self::Unlisted(name.to_owned()),
        })
    }

    /// Whether A1 requires the unexamined floor for this assistant by name.
    pub const fn is_a1_assistant(&self) -> bool {
        matches!(
            self,
            Self::Grokbot | Self::Muse | Self::Dots | Self::Unlisted(_)
        )
    }
}

fn invalid_parse_error() -> ParseError {
    match "not-a-wake-tier".parse::<WakeTier>() {
        Ok(_) => unreachable!("the fixed invalid parser probe cannot succeed"),
        Err(error) => error,
    }
}

impl fmt::Display for AssistantKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Grokbot => f.write_str("Grokbot"),
            Self::Muse => f.write_str("Muse"),
            Self::Dots => f.write_str("Dots"),
            Self::ClaudeCode => f.write_str("Claude Code"),
            Self::CodexCli => f.write_str("Codex CLI"),
            Self::Unlisted(name) => f.write_str(name),
        }
    }
}

/// A dated classification result for one adapter dimension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClassificationStatus<T> {
    /// No black-box examination has produced a dated result.
    Unexamined,
    /// A standing suite and wake probe passed.
    Passed { class: T, at: Timestamp },
    /// A check failed; the floor remains in force.
    NotShown { at: Timestamp },
}

impl<T> ClassificationStatus<T> {
    /// The exact A1 display text for an unexamined dimension.
    pub fn display_text(&self) -> &'static str {
        match self {
            Self::Unexamined => "not yet examined",
            Self::Passed { .. } => "passed",
            Self::NotShown { .. } => "not shown",
        }
    }

    /// Whether the status has a dated pass.
    pub const fn is_passed(&self) -> bool {
        matches!(self, Self::Passed { .. })
    }
}

/// A1's construction floor for an unexamined assistant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstructionFloor {
    /// No wake trigger is registered or relied upon.
    pub wake_registered: bool,
    /// No sidecar mediates the assistant's tools.
    pub enforcement_class: EnforcementClass,
    /// Only discovery and instruction material is served.
    pub reach_class: ReachClass,
}

impl Default for ConstructionFloor {
    fn default() -> Self {
        Self {
            wake_registered: false,
            enforcement_class: EnforcementClass::X0,
            reach_class: ReachClass::R0,
        }
    }
}

/// A1 classification state for one assistant across wake, enforcement and reach.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantClassification {
    /// The assistant name.
    pub assistant: AssistantKind,
    /// Wake classification; an unexamined value is not a wake tier claim.
    pub wake: ClassificationStatus<WakeTier>,
    /// Enforcement classification.
    pub enforcement: ClassificationStatus<EnforcementClass>,
    /// Reach classification.
    pub reach: ClassificationStatus<ReachClass>,
}

impl AssistantClassification {
    /// Creates the A1-safe initial state.
    pub fn unexamined(assistant: AssistantKind) -> Self {
        Self {
            assistant,
            wake: ClassificationStatus::Unexamined,
            enforcement: ClassificationStatus::Unexamined,
            reach: ClassificationStatus::Unexamined,
        }
    }

    /// The floor applied until each dimension has a dated pass.
    pub const fn floor() -> ConstructionFloor {
        ConstructionFloor {
            wake_registered: false,
            enforcement_class: EnforcementClass::X0,
            reach_class: ReachClass::R0,
        }
    }

    /// Returns the floor and the exact display text required by A1.
    pub fn floor_report(&self) -> FloorReport {
        FloorReport {
            floor: Self::floor(),
            wake_status: self.wake.display_text(),
            enforcement_status: self.enforcement.display_text(),
            reach_status: self.reach.display_text(),
        }
    }

    /// Records a failed standing-suite check for all dimensions.
    pub fn record_failure(&mut self, at: Timestamp) {
        self.wake = ClassificationStatus::NotShown { at };
        self.enforcement = ClassificationStatus::NotShown { at };
        self.reach = ClassificationStatus::NotShown { at };
    }

    /// Records a successful dated classification.
    pub fn record_pass(
        &mut self,
        wake: WakeTier,
        enforcement: EnforcementClass,
        reach: ReachClass,
        at: Timestamp,
    ) {
        self.wake = ClassificationStatus::Passed { class: wake, at };
        self.enforcement = ClassificationStatus::Passed {
            class: enforcement,
            at,
        };
        self.reach = ClassificationStatus::Passed { class: reach, at };
    }

    /// Demotes an assistant after a gateway-observed contract violation.
    pub fn demote(&mut self, at: Timestamp) {
        self.record_failure(at);
    }
}

/// A stable view used by status surfaces so unexamined assistants cannot be mislabeled as a
/// weaker tier they have not actually been tested to support.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloorReport {
    /// The construction-only floor.
    pub floor: ConstructionFloor,
    /// Status text for the wake dimension.
    pub wake_status: &'static str,
    /// Status text for the enforcement dimension.
    pub enforcement_status: &'static str,
    /// Status text for the reach dimension.
    pub reach_status: &'static str,
}

impl FromStr for AssistantKind {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_name(s)
    }
}
