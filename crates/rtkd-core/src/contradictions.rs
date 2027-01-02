//! Telling those responsible that a space stopped because evidence conflicts (PRD §7.7).
//!
//! `rtk daemon status`, and every command of `rtk` on its error stream, names the stopped spaces of
//! this installation. Beyond it, every maintenance round tells the space's owners in a direct
//! conversation, and the organization's identity authority, which its operator runs, by a notice
//! this device signs. That one takes the way an enrollment takes: the broker relays it, and the
//! authority's daemon keeps it and names it in its own status.
use crate::endpoint::EndpointRuntime;
use crate::ops::domain;
use crate::{Error, Result};
use rtk_api::dto::Rce;
use rtk_env::log::{Step, note};
use rtk_proto::Signed;
use rtk_sdk::ContradictionNotice;
use rtk_types::{DurationMs, HasOutcome, Outcome};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How long a round waits for the authority, which asks its broker every two seconds.
const ANSWER: DurationMs = DurationMs::from_secs(10);

/// What a member's device sends its authority by the relay besides an enrollment.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
enum Relayed {
    Contradiction(Rce<Signed<ContradictionNotice>>),
}

/// Tell everybody who has to know and did not hear yet. `founder` is the endpoint of the installation
/// `runtime` belongs to: where that is the authority itself, its own status says it.
pub(crate) async fn tell(runtime: &EndpointRuntime, founder: &EndpointRuntime) -> Result<()> {
    let owners = runtime
        .endpoint()
        .tell_owners_of_contradictions(rtk_policy::TemplateDocument::builtin(
            rtk_policy::SpaceTemplate::Direct,
        ))
        .await
        .map_err(domain);
    owners.and(tell_operator(runtime, founder).await)
}

async fn tell_operator(runtime: &EndpointRuntime, founder: &EndpointRuntime) -> Result<()> {
    let endpoint = runtime.endpoint();
    let owed = endpoint
        .owed_contradiction_notices()
        .await
        .map_err(domain)?;
    if owed.is_empty()
        || runtime.enrollment().is_err()
        || crate::identity::org_authority(founder).await.is_ok()
    {
        return Ok(());
    }
    for notice in owed {
        let relayed = Relayed::Contradiction(
            Rce::new(&notice).map_err(|_| Error::malformed("contradiction notice"))?,
        );
        // One that does not answer now does not answer the next one either: the next round asks.
        if !crate::roles::enrollment::report_contradiction(runtime, &notice).await?
            && crate::identity::relay(runtime, &relayed, ANSWER).await? != Value::Bool(true)
        {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "the organization's identity authority did not take the notice of a stopped space",
            ));
        }
        endpoint
            .contradiction_notice_taken(&notice.statement)
            .await
            .map_err(domain)?;
    }
    Ok(())
}

/// At the authority: take `body` if it is such a notice, and answer it.
pub(crate) async fn take(runtime: &EndpointRuntime, body: &[u8]) -> Option<Value> {
    let Relayed::Contradiction(notice) = serde_json::from_slice(body).ok()?;
    let taken = async {
        let notice = notice
            .decode()
            .map_err(|_| Error::malformed("contradiction notice"))?;
        runtime
            .endpoint()
            .take_contradiction_notice(notice)
            .await
            .map_err(domain)
    };
    let taken = taken.await.inspect_err(|error| {
        note!(
            Warn,
            Step::Message,
            "a notice of a stopped space was not taken",
            outcome = error.outcome()
        );
    });
    Some(Value::Bool(taken.is_ok()))
}

/// The stopped spaces of `runtime`'s principal, and what other installations reported to it.
pub(crate) async fn stopped(runtime: &EndpointRuntime) -> Result<Vec<rtk_api::dto::StoppedSpace>> {
    let endpoint = runtime.endpoint();
    let own = endpoint.stopped_spaces().await.map_err(domain)?;
    let reported = endpoint.contradiction_notices().await.map_err(domain)?;
    let own = own.into_iter().map(|of| rtk_api::dto::StoppedSpace {
        space: of.space,
        name: Some(of.name),
        principal: runtime.principal(),
        evidence: of.kind,
        found_at: of.found_at,
        remedy: format!(
            "nothing is sent in it and no agent works there. `rtk space recovery {}` says whose evidence conflicts and what to do",
            of.space
        ),
    });
    let reported = reported
        .into_iter()
        .map(|notice| rtk_api::dto::StoppedSpace {
            space: notice.space,
            name: None,
            principal: notice.principal,
            evidence: notice.kind,
            found_at: notice.found_at,
            remedy: "a device of this member reported it. Ask them what `rtk space recovery` shows there, and check the server if its own signatures conflict".into(),
        });
    Ok(own.chain(reported).collect())
}
