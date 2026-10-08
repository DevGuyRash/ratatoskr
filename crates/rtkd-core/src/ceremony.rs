//! §20.1 unavailability decisions. The Part B conforming client renders/signs proposals; no
//! method here accepts a boolean, TTY presence, or API request as completed human consent.
use crate::platform::PlatformReport;
use rtk_types::{ControllerSeparation, Outcome, ProposalId};
use serde::Serialize;
#[derive(Clone, Debug, Serialize)]
pub struct CeremonyStatus {
    pub proposal: ProposalId,
    pub outcome: Outcome,
    pub label: &'static str,
    pub reason: &'static str,
}
pub fn unavailable(
    proposal: ProposalId,
    report: &PlatformReport,
    human_approval: bool,
) -> CeremonyStatus {
    if report.cc.class == ControllerSeparation::Cc3 {
        CeremonyStatus {
            proposal,
            outcome: if human_approval {
                Outcome::SeparationRequired
            } else {
                Outcome::CeremonyRequired
            },
            label: "without a separated confirmation",
            reason: "no channel the agent cannot drive; dependent ceremony capabilities unavailable",
        }
    } else {
        CeremonyStatus {
            proposal,
            outcome: Outcome::CeremonyRequired,
            label: "ceremony required",
            reason: "a conforming client must render and sign this proposal; API and TTY are not confirmation",
        }
    }
}
