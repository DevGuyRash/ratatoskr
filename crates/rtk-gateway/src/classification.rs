//! A1/Appendix I: evidence status is separate from the construction floor.
use crate::{Error, Result};
use rtk_sdk::services::types::{DurationMs, EnforcementClass, Outcome, ReachClass, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Assistant {
    Grokbot,
    Muse,
    Dots,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Examination<T> {
    Unexamined,
    NotShown {
        at: Timestamp,
    },
    Passed {
        class: T,
        at: Timestamp,
        evidence: String,
    },
}
impl<T: std::fmt::Display> Examination<T> {
    pub fn display(&self) -> String {
        match self {
            Self::Unexamined => "not yet examined".into(),
            Self::NotShown { at } => format!("not shown ({})", date(*at)),
            Self::Passed { class, at, .. } => format!("{class} ({})", date(*at)),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Classification {
    pub assistant: Assistant,
    pub reach: Examination<ReachClass>,
    pub enforcement: Examination<EnforcementClass>,
    pub wake: Examination<String>,
    pub build_digest: [u8; 32],
    pub envelope: String,
    pub demoted_at: Option<Timestamp>,
}
impl Classification {
    pub fn unexamined(assistant: Assistant) -> Self {
        Self {
            assistant,
            reach: Examination::Unexamined,
            enforcement: Examination::Unexamined,
            wake: Examination::Unexamined,
            build_digest: [0; 32],
            envelope: String::new(),
            demoted_at: None,
        }
    }
    /// Signed tested-list records are verified by the control-plane caller before recording.
    /// A scripted HTTP suite is never evidence about a hosted assistant's own tools.
    #[allow(clippy::too_many_arguments)] // the independent suite and wake evidence are explicit inputs
    pub fn record(
        &mut self,
        reach: ReachClass,
        at: Timestamp,
        build: [u8; 32],
        envelope: String,
        suite: String,
        wake_probe: String,
        passed: bool,
    ) -> Result<()> {
        if envelope.is_empty()
            || envelope.len() > 2048
            || suite.is_empty()
            || suite.len() > 2048
            || wake_probe.is_empty()
            || wake_probe.len() > 2048
        {
            return Err(Error::new(
                Outcome::Malformed,
                "incomplete classification evidence",
            ));
        }
        self.build_digest = build;
        self.envelope = envelope;
        if passed {
            self.reach = Examination::Passed {
                class: reach,
                at,
                evidence: suite.clone(),
            };
            self.enforcement = Examination::Passed {
                class: EnforcementClass::X0,
                at,
                evidence: suite,
            };
            self.wake = Examination::Passed {
                class: "no wake relied on".into(),
                at,
                evidence: wake_probe,
            };
            self.demoted_at = None;
        } else {
            self.reach = Examination::NotShown { at };
            self.enforcement = Examination::NotShown { at };
            self.wake = Examination::NotShown { at };
        }
        Ok(())
    }
    pub fn permits_delegate(&self, now: Timestamp) -> bool {
        self.demoted_at.is_none()
            && matches!(self.reach, Examination::Passed { class, at, .. } if class>=ReachClass::R1 && at<=now && now.saturating_since(at)<DurationMs::from_days(30))
    }
    pub fn demote(&mut self, at: Timestamp) {
        self.demoted_at = Some(at);
    }
    pub fn floor(&self) -> ConstructionFloor {
        ConstructionFloor {
            reach: ReachClass::R0,
            enforcement: EnforcementClass::X0,
            wake_registered: false,
        }
    }
}
/// One assistant's examined result as the release authority publishes it: the record, and its
/// threshold signatures and release-log evidence over the record's digest (§7.8, §22.4).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExaminationRecord {
    pub classification: Classification,
    pub release: rtk_sdk::services::kt::ReleaseUpdate,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstructionFloor {
    pub reach: ReachClass,
    pub enforcement: EnforcementClass,
    pub wake_registered: bool,
}

fn date(at: Timestamp) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(at.as_millis()) * 1_000_000)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| at.as_millis().to_string())
}
