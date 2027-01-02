//! Whether a state is still the server it belongs to (PRD §19).
//!
//! A server that goes on from a copy has the key of the original, and with it the original's name
//! as a holder. So the leases alone cannot tell the two apart: the original, should it come back,
//! would take the next generation of every scope and fence out the server that replaced it. Each
//! node has its own tenure scope (the log scope on a standalone server) and notes the
//! last one it took, in its state directory. A journal that is further shows that another one took
//! over since, or that this state was put back from an older copy, which nothing else in it tells.
//!
//! What this cannot do: a broker that cannot read its journals does not learn of it, and one that
//! runs learns of it within [`LOOK`].
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rtk_store::{JournalApplier, JournalStore, PrimaryStore, Qualification};
use rtk_types::{Generation, Outcome};

use crate::context::Shared;
use crate::error::{BrokerError, BrokerResult};
use crate::journal::ServingMode;

/// The shared log can change writers without replacing any node.
pub(crate) fn scope(keys: &crate::BrokerKeys) -> BrokerResult<rtk_proto::Scope> {
    if !keys.cluster {
        return crate::kt::scope(keys);
    }
    let digest = rtk_proto::tagged_digest("ratatoskr.broker.tenure", &keys.node_id())?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(rtk_proto::Scope::Org(rtk_types::OrgId::from_bytes(id)))
}

/// The last generation this state took, in its directory.
const TAKEN: &str = "generation";
/// How often a running broker looks whether another one took over.
const LOOK: Duration = Duration::from_secs(10);

/// The last generation the state in `directory` took, if it ever noted one.
fn taken(directory: &Path) -> BrokerResult<Option<Generation>> {
    let unusable =
        |error: String| BrokerError::Config(format!("the state's last generation: {error}"));
    match std::fs::read_to_string(directory.join(TAKEN)) {
        Ok(text) => text
            .trim()
            .parse()
            .map(|generation| Some(Generation(generation)))
            .map_err(|error: std::num::ParseIntError| unusable(error.to_string())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(unusable(error.to_string())),
    }
}

/// Note `generation` before the journal has it: a broker that was cut off in between is still the
/// one that took the journal's last.
pub(crate) fn note(directory: &Path, generation: Generation) -> BrokerResult<()> {
    crate::witnessing::persist(
        &directory.join(TAKEN),
        format!("{}\n", generation.0).as_bytes(),
    )
}

/// Refuse unless the state in `directory` took the journal's last generation, `journaled`.
pub(crate) fn require_last(directory: &Path, journaled: Generation) -> BrokerResult<()> {
    // Only a journal at genesis needs no local evidence of ownership.
    match taken(directory)?.unwrap_or(Generation(0)) {
        taken if taken < journaled => Err(BrokerError::Config(format!(
            "the journals of this server went on without it (generation {}, and this state took {}). \
             Either another server took its place, from a backup, or this state was itself put back \
             from an older copy. Two servers would act for one organization, so this one does not \
             start. If no other one runs, treat this state as a copy: start the broker once as \
             restored (`rtk-broker --restore`, `rtkd broker --restored`), or make a backup of the server, restore that, and use `rtkd server resume`",
            journaled.0, taken.0
        ))),
        _ => Ok(()),
    }
}

/// Become the one broker of this state's journals, before anything is served, and say whether that
/// is done. A cluster grants a generation only by its majority, which no broker can wait for before
/// it starts: [`watch`] then takes the generation once the majority is there. Nothing is journaled
/// before that either.
pub(crate) async fn begin<P, J>(
    shared: &Arc<Shared<P, J>>,
    restored: bool,
) -> BrokerResult<(bool, Option<rtk_proto::JournalHead>)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    match claim(shared, restored).await {
        Ok(head) => Ok((true, head)),
        Err(BrokerError::Refused(Outcome::Fenced)) if shared.leases.is_cluster() => {
            Ok((false, None))
        }
        Err(error) => Err(error),
    }
}

/// Take the next generation. A `restored` broker goes past what the original may have noted without
/// the journal knowing.
async fn claim<P, J>(
    shared: &Arc<Shared<P, J>>,
    restored: bool,
) -> BrokerResult<Option<rtk_proto::JournalHead>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // It serves nothing but reads, and takes nobody's place.
    if shared.journals.mode() == ServingMode::FailClosed {
        return Ok(None);
    }
    let scope = scope(&shared.keys)?;
    let journaled = shared.journals.authority.head(scope).await?.generation;
    let fenced = if restored {
        journaled
            .next()
            .ok_or_else(|| BrokerError::refused(Outcome::Fenced))?
    } else {
        require_last(&shared.state_directory, journaled)?;
        journaled
    };
    crate::authority::take(shared, scope, fenced)
        .await
        .map(|(_, head)| head)
}

/// Close this broker, except for reads, once another one took over while it ran. Every session
/// ends, so that members look for the server again. They hold what they send until they reach the
/// one that goes on. `begun` is what [`begin`] said.
pub(crate) fn watch<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Arc<crate::session::Sessions>,
    restored: bool,
    mut begun: bool,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Journals on this broker's own disk have no other reader.
    if shared.journals.authority.qualification() == Qualification::LocalOnly {
        return;
    }
    let (owner, sessions) = (shared.clone(), sessions.clone());
    shared.tracker.spawn(async move {
        loop {
            tokio::select! {
                () = tokio::time::sleep(LOOK) => {}
                () = owner.cancel.cancelled() => return,
            }
            if owner.journals.mode() == ServingMode::FailClosed {
                return;
            }
            let scope = match scope(&owner.keys) {
                Ok(scope) => scope,
                Err(error) => {
                    rtk_env::log::note!(Error, rtk_env::log::Step::Broker, "this broker no longer checks whether another one took over", outcome = rtk_types::HasOutcome::outcome(&error));
                    return;
                }
            };
            let head = tokio::select! {
                head = owner.journals.authority.head(scope) => head,
                () = owner.cancel.cancelled() => return,
            };
            // An outage says nothing about who goes on.
            let head = match head {
                Ok(head) => head,
                Err(error) => {
                    rtk_env::log::note!(Warn, rtk_env::log::Step::Broker, "whether another broker took over cannot be read now; asked again after the wait", wait = LOOK, outcome = rtk_types::HasOutcome::outcome(&error));
                    continue;
                }
            };
            // A restored copy may have no generation file, or an older one.
            // While it waits for its first quorum it still needs the same
            // explicit takeover that claim permits at startup.
            if (begun || !restored)
                && let Err(error) = require_last(&owner.state_directory, head.generation)
            {
                rtk_env::log::note!(Error, rtk_env::log::Step::Broker, "this broker accepts nothing any more", generation = head.generation, outcome = rtk_types::HasOutcome::outcome(&error), development_detail = rtk_env::log::causes(&error));
                owner.journals.close(Outcome::Fenced);
                sessions.end_all(&owner);
                return;
            }
            if !begun {
                begun = tokio::select! {
                    begun = begin(&owner, restored) => match begun {
                        Ok((begun,_)) => begun,
                        Err(error) => {
                            rtk_env::log::note!(Warn, rtk_env::log::Step::Broker, "this broker did not take its next generation yet", outcome = rtk_types::HasOutcome::outcome(&error), development_detail = rtk_env::log::causes(&error));
                            false
                        }
                    },
                    () = owner.cancel.cancelled() => return,
                };
            }
        }
    });
}
