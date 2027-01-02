//! A server that goes on from a backup after its disk was lost (PRD §19, §4.6).
//!
//! A backup misses what happened after it was made. The broker finds that in journals that were kept
//! elsewhere, and heads that independent witnesses signed show that nothing is missing there. The
//! operator's daemon has no journal of its own. It reads what it decided for a member in that
//! member's journal, forgets every open invitation, and learns from the log whom it enrolled.
use super::{Layout, Standing, copies, journals, scratch_configuration};
use crate::{Error, Result, connection::replace, endpoint::EndpointRuntime, ops::domain};
use rtk_broker::{RestoreReport, ServingMode, place};
use rtk_types::Outcome;

/// What a server that goes on knows about itself.
pub struct Resumed {
    /// Aggregate losses and preservation duties, with no file references.
    pub files: rtk_broker::blob::FileRecovery,
    /// Members the log lists that the operator's daemon does not know yet: they were enrolled after
    /// the backup. It learns of each once that member's own daemon is connected again.
    pub unknown_members: usize,
    /// Scopes that are newer than the last heads the witnesses signed: only the journal vouches for
    /// them.
    pub unwitnessed: usize,
    /// Verified authority and evidence entries returned by a partner, if requested.
    pub recovered: Option<[u64; 2]>,
    /// Spaces that stay closed, each with the first position the backup lacks.
    pub closed_spaces: Vec<(rtk_types::SpaceId, rtk_types::Seq)>,
}

/// Make the copy that `layout` describes the server itself. The caller has a person's word that the
/// original is gone for good: two of them would act for one organization.
pub async fn resume(layout: &Layout) -> Result<Resumed> {
    resume_with(layout, None, None).await
}

/// As in [`resume`], optionally filling the configured journal stores from a sealed
/// partner copy before taking the same restore path. Never run a federating broker here.
/// `accept` is the code of a loss that journals on the server's own disk cannot rule out
/// ([`rtk_broker::accept_loss`]). Without it the refusal says what there is to accept.
pub async fn resume_with(
    layout: &Layout,
    source: Option<rtk_broker::mirror::Source<'_>>,
    accept: Option<&str>,
) -> Result<Resumed> {
    layout.require()?;
    let refused = |context| Err(Error::refused(Outcome::PolicyDenied, context));
    match layout.standing()? {
        Standing::Copy(_) => {}
        Standing::Whole => return refused("this is the server itself already: just run it"),
        Standing::Moved(_) => {
            return refused(
                "this server was moved by a final backup; run it where that was restored",
            );
        }
    }
    let _lock = layout.lock()?;
    layout.require_own_broker()?;
    let operator = layout.operator();
    EndpointRuntime::check_layout(&operator)?;
    let _held = place::hold(&operator)?
        .ok_or_else(|| Error::refused(Outcome::PolicyDenied, copies::RUNNING))?;

    // A broker that claimed its place here has shown its journals complete before.
    let copied = place::standing(&layout.broker())? != place::Standing::Here;
    let recovered = if let Some(source) = source {
        if !copied {
            return refused(
                "the broker has already proved its journals complete; resume without a partner copy",
            );
        }
        let original =
            rtk_broker::BrokerConfig::load(&layout.broker_configuration()).map_err(domain)?;
        Some(rtk_broker::mirror::recover(&original, source).await.map_err(|error| {
            journals::explained("the partner copy cannot establish both journals through your independent heads. This stays a copy. Treat unresolved E2 and E3 requests as outcome-unknown (evidence-gap) and do not retry them", &error)
        })?)
    } else {
        None
    };
    let (config, _scratch) = scratch_configuration(layout)?;
    // The same start as an ordinary restored one. It only also says what a person could accept.
    let report = rtk_broker::accept_loss(&config, copied, accept)
        .await
        .map_err(|error| journals::explained("the broker does not start", &error))?;
    if let Some(code) = &report.acceptance {
        return Err(Error::Explained {
            outcome: Outcome::JournalUnavailable,
            reason: format!(
                "{}Nothing has changed yet. To accept this, repeat the command with --accept-loss {code}",
                report.loss()
            ),
        });
    }
    if report.mode != ServingMode::Serving || !report.kt_complete {
        return Err(incomplete(&report));
    }
    rtk_env::failpoint!("server.resume.proven").map_err(domain)?;
    let members = rtk_broker::logged_principals(&config).map_err(domain)?;

    let machine = rtk_crypto::MachineId::detect().map_err(domain)?;
    copies::bind_keys(&operator, &machine)?;
    let unknown_members = {
        let runtime = EndpointRuntime::open_copy(&operator).await?;
        runtime
            .endpoint()
            .resume_from_copy(members)
            .await
            .map_err(domain)?
    };
    if let Some(mut witnessing) = layout.witnessing()? {
        let (origin, heads) = journals::next_log(&witnessing)?;
        rtk_broker::mirror::record_succession(&layout.broker(), &witnessing.origin, &origin)
            .map_err(domain)?;
        let from = Some(std::mem::replace(&mut witnessing.origin, origin));
        witnessing.retained_heads = heads;
        rtk_broker::mirror::record_change(
            &layout.broker(),
            &layout.root.join(super::upkeep::WITNESSED),
            rtk_broker::mirror::WitnessChange {
                from,
                to: witnessing.clone(),
                connection: std::fs::read_to_string(layout.connection())?,
            },
        )
        .map_err(domain)?;
        replace(
            &layout.broker(),
            journals::WITNESSING,
            &rtk_codec::to_vec(&witnessing).map_err(domain)?,
        )?;
    }
    rtk_env::failpoint!("server.resume.prepared").map_err(domain)?;
    // Last: from here on the operator's daemon starts.
    let canonical = operator.canonicalize()?;
    copies::take_along(&operator, &canonical)?;
    place::claim(&operator, &canonical)?;
    Ok(Resumed {
        files: report.files,
        recovered,
        unknown_members,
        unwitnessed: report.unwitnessed.len(),
        closed_spaces: report.closed_spaces,
    })
}

fn incomplete(report: &RestoreReport) -> Error {
    let mut reason = String::from(
        "the journals do not show that nothing is missing, so this stays a copy. Its broker alone lets members read: `rtkd broker --config broker/broker.toml` in this directory.",
    );
    for (journal, scope, failure) in report.failures.iter().take(8) {
        reason.push_str(&format!("\n  {journal:?} journal, {scope:?}: {failure:?}"));
    }
    for (space, gap) in &report.evidence_gaps {
        reason.push_str(&format!(
            "\n  evidence-gap space={space} request={} outcome={}",
            gap.request_id, gap.outcome
        ));
    }
    if !report.kt_complete {
        reason.push_str("\n  The transparency log could not be completed.");
    }
    reason.push_str("\nKeep this copy and the independent witnessed heads. Once the journals and transparency log are available, retry `rtkd server resume --dir DIR --original-is-gone` without --from-peer or --from-mirror.");
    Error::Explained {
        outcome: Outcome::JournalUnavailable,
        reason,
    }
}
