//! Move the journals of an existing server into an independent store (PRD §19, §25 C3): an object
//! store, or for a server on PostgreSQL a second cluster.
//!
//! The entries keep their generations, order and hashes, so the heads that witnesses signed before
//! still name them. The proofs that lie beside the deletions go along (§8.6). The caller switches the configuration afterwards: until then the server's own
//! journals are the ones in use, and a move that was interrupted is repeated.
use crate::{
    BrokerConfig, BrokerError, BrokerResult,
    config::{JournalTarget, JournalTargets},
    place::{self, Standing},
};
use rtk_env::log::{Step, note};
use rtk_proto::{BrokerId, JournalEntry, Scope};
use rtk_store::{
    AppendOutcome, Beside, JournalHead, JournalStore, Recovery, SequencerLease, StoreError,
    inspect_journal,
};
use rtk_types::Outcome;
use std::{collections::BTreeMap, sync::Arc};

/// How much is read at once.
const PAGE: (usize, usize) = (256, 1024 * 1024);

/// Copy both journals of the stopped server that `from` describes into the stores that `to` names,
/// and compare every head. Returns how many entries each now holds. The stores have to be empty, or
/// to hold what an earlier attempt brought there. Of several brokers over one database, all have to
/// be stopped: this one sees only its own.
pub async fn move_journals(from: &BrokerConfig, to: &BrokerConfig) -> BrokerResult<[u64; 2]> {
    let held = crate::launch::hold(&from.state.dir).await?;
    move_journals_held(from, to, &held).await
}

/// As [`move_journals`] for a server that holds the broker directory
/// continuously from reading its configuration through replacing it.
pub async fn move_journals_held(
    from: &BrokerConfig,
    to: &BrokerConfig,
    _held: &place::Held,
) -> BrokerResult<[u64; 2]> {
    if from.state.dir != to.state.dir || from.store != to.store {
        return Err(BrokerError::Config(
            "the two configurations may differ in nothing but their journals".into(),
        ));
    }
    from.check_journals()?;
    from.check_primary_layout().await?;
    let standing = place::standing(&from.state.dir)
        .map_err(|error| BrokerError::Config(format!("the state's claim to its place: {error}")))?;
    if standing != Standing::Here {
        return Err(BrokerError::Config(
            "only the server itself can move its journals, not a copy of it".into(),
        ));
    }
    match from.journal.targets()? {
        JournalTargets::Separate {
            authority: JournalTarget::Sqlite { path: authority },
            evidence: JournalTarget::Sqlite { path: evidence },
        } => {
            let [authority, evidence] =
                crate::launch::sqlite_journals(from, authority, evidence, None, &mut None).await?;
            into(from, to, [authority?, evidence?]).await
        }
        #[cfg(feature = "postgres")]
        JournalTargets::Separate {
            authority: authority @ JournalTarget::Postgres { .. },
            evidence: evidence @ JournalTarget::Postgres { .. },
        } => {
            let old = clusters(from, [authority, evidence]).await?;
            into(from, to, old).await
        }
        _ => Err(BrokerError::refused(Outcome::CapabilityAbsent)),
    }
}

/// Open the stores that `to` names, which have to be independent of the primary.
async fn into(
    from: &BrokerConfig,
    to: &BrokerConfig,
    old: [impl JournalStore; 2],
) -> BrokerResult<[u64; 2]> {
    match to.journal.targets()? {
        JournalTargets::ObjectStore(store) => {
            let clock = Arc::new(rtk_env::SystemClock);
            let [authority, evidence] =
                crate::object_store::journals(to, store, true, clock).await?;
            copy_all(from, &old, &[authority?, evidence?]).await
        }
        #[cfg(feature = "postgres")]
        JournalTargets::Separate {
            authority: authority @ JournalTarget::Postgres { .. },
            evidence: evidence @ JournalTarget::Postgres { .. },
        } => {
            let new = clusters(to, [authority, evidence]).await?;
            if new
                .iter()
                .any(|journal| journal.qualification() == rtk_store::Qualification::LocalOnly)
            {
                return Err(BrokerError::Config(crate::launch::NOT_INDEPENDENT.into()));
            }
            copy_all(from, &old, &new).await
        }
        _ => Err(BrokerError::refused(Outcome::CapabilityAbsent)),
    }
}

/// Both journals of a server on PostgreSQL, whose own cluster their independence is judged against.
#[cfg(feature = "postgres")]
async fn clusters(
    config: &BrokerConfig,
    targets: [&JournalTarget; 2],
) -> BrokerResult<[rtk_store_pg::PostgresJournalStore; 2]> {
    let crate::config::StoreConfig::Postgres {
        conninfo,
        ca,
        client,
        ..
    } = &config.store
    else {
        return Err(BrokerError::Config(crate::launch::NEEDS_POSTGRES.into()));
    };
    let pool = crate::pg::open(&config.state.dir, conninfo, ca, client.as_ref(), 2).await?;
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool).await?;
    let [authority, evidence] = crate::launch::pg_journals(config, targets, &primary).await?;
    Ok([authority?, evidence?])
}

async fn copy_all(
    from: &BrokerConfig,
    old: &[impl JournalStore; 2],
    new: &[impl JournalStore; 2],
) -> BrokerResult<[u64; 2]> {
    let holder = crate::mirror::own_keys(&from.state.dir)?.broker_id();
    let recovery = old[1].recovery().await?;
    if recovery.as_ref().is_some_and(|record| !record.whole) {
        return Err(crate::partner_return::unfinished());
    }
    let mut counts = [0; 2];
    // Look at everything before anything is written.
    for (old, new) in old.iter().zip(new) {
        let known = old.scopes().await?;
        for scope in new.scopes().await? {
            if !known.contains(&scope) {
                return Err(foreign());
            }
            let there = new.head(scope).await?;
            if there.position > old.head(scope).await?.position
                || there.position > 0 && entry_head(old, there).await? != Some(there.hash)
            {
                return Err(foreign());
            }
        }
    }
    for ((old, new), count) in old.iter().zip(new).zip(&mut counts) {
        for scope in old.scopes().await? {
            let head = old.head(scope).await?;
            if !inspect_journal(old, scope, 0, Some(head)).await.complete() {
                return Err(damaged());
            }
            let reduced = reduced(old, head).await?;
            copy(old, new, head, holder).await?;
            if !reduced.is_empty() {
                new.forget_beside(scope, reduced).await?;
            }
            *count += head.position;
        }
    }
    if let Some(record) = recovery {
        carry(&new[1], record).await?;
    }
    note!(
        Info,
        Step::Broker,
        "copied the journals into another store",
        authority = counts[0],
        evidence = counts[1]
    );
    Ok(counts)
}

fn damaged() -> BrokerError {
    BrokerError::Config("this server's own journals are damaged. Nothing was moved".into())
}

/// The burns of one scope beside which nothing lies any more, because the members agreed to do
/// without (§8.6). An earlier attempt may have brought them. A proof that is missing for no such
/// reason is damage: whoever still needs it could not check that deletion.
async fn reduced(journal: &impl JournalStore, end: JournalHead) -> BrokerResult<Vec<Beside>> {
    let mut missing = BTreeMap::new();
    let mut reduced = Vec::new();
    let mut from = 1;
    while from <= end.position {
        let page = journal.read_page(end.scope, from, PAGE.0, PAGE.1).await?;
        for (at, name, bytes) in beside(journal, end.scope, &page).await? {
            match bytes {
                Some(bytes) if rtk_crypto::sha256(&bytes) != name.digest => return Err(damaged()),
                Some(_) => {}
                None => {
                    missing.insert(at, name);
                }
            }
        }
        for at in page.iter().flat_map(crate::compact::reduced_by) {
            reduced.extend(missing.remove(&at));
        }
        let Some(last) = page.last() else {
            return Err(damaged());
        };
        from = last.position() + 1;
    }
    match missing.is_empty() {
        true => Ok(reduced),
        false => Err(damaged()),
    }
}

/// What lies beside the burns among `entries`, each with the position of its entry.
async fn beside(
    journal: &impl JournalStore,
    scope: Scope,
    entries: &[JournalEntry],
) -> BrokerResult<Vec<(u64, Beside, Option<Vec<u8>>)>> {
    let names: Vec<_> = entries
        .iter()
        .filter_map(|entry| Some((entry.position(), crate::compact::name_of(entry)?)))
        .collect();
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let found = journal
        .beside(scope, names.iter().map(|(_, name)| *name).collect())
        .await?;
    Ok(names
        .into_iter()
        .zip(found)
        .map(|((at, name), bytes)| (at, name, bytes))
        .collect())
}

fn foreign() -> BrokerError {
    BrokerError::Config(
        "the store already holds journals that are not this server's. Name an empty one".into(),
    )
}

/// The hash of the entry at the position of `there`.
async fn entry_head(
    journal: &impl JournalStore,
    there: JournalHead,
) -> BrokerResult<Option<rtk_proto::EntryHash>> {
    let page = journal
        .read_page(there.scope, there.position, 1, PAGE.1)
        .await?;
    Ok(page.first().map(|entry| entry.head().hash))
}

/// Bring one scope up to `end`, from wherever an earlier attempt left it.
async fn copy(
    old: &impl JournalStore,
    new: &impl JournalStore,
    end: JournalHead,
    holder: BrokerId,
) -> BrokerResult<()> {
    let changed = || BrokerError::refused(Outcome::JournalUnavailable);
    let mut current = new.head(end.scope).await?;
    while current.position < end.position {
        let page = old
            .read_page(end.scope, current.position + 1, PAGE.0, PAGE.1)
            .await?;
        if page.is_empty() {
            return Err(changed());
        }
        // Before the entries, as they were written first.
        for (_, name, bytes) in beside(old, end.scope, &page).await? {
            if let Some(bytes) = bytes {
                new.put_beside(end.scope, name, bytes).await?;
            }
        }
        for entry in page {
            let lease = SequencerLease::new(entry.generation(), holder);
            if current.generation != lease.generation || current.position == 0 {
                new.advance_generation(end.scope, lease.generation, holder)
                    .await?;
            }
            let appended = new
                .append_cas(
                    end.scope,
                    entry.head().position,
                    lease,
                    current.hash,
                    entry.dedup_key(),
                    entry.body().to_vec(),
                )
                .await?;
            current = match appended {
                AppendOutcome::Committed(head) => head,
                AppendOutcome::Deduplicated(prior) => prior.head(),
            };
            if current != entry.head() {
                return Err(changed());
            }
        }
    }
    if current.generation < end.generation
        || end.position == 0 && new.holder(end.scope).await?.is_none()
    {
        new.advance_generation(end.scope, end.generation, holder)
            .await?;
    }
    // Read back from the store itself: this is what the server will stand on.
    if new.head(end.scope).await? != end
        || !inspect_journal(new, end.scope, 0, Some(end))
            .await
            .complete()
    {
        return Err(changed());
    }
    Ok(())
}

/// The record of an earlier return from a partner. The database names it, and a journal without it
/// would look like an older image.
async fn carry(evidence: &impl JournalStore, record: Recovery) -> BrokerResult<()> {
    let there = evidence.recovery().await?;
    if there.as_ref() == Some(&record) {
        return Ok(());
    }
    if there.is_none() {
        let begun = Recovery {
            whole: false,
            ..record.clone()
        };
        evidence.save_recovery(&begun).await?;
    }
    evidence
        .save_recovery(&record)
        .await
        .map_err(|error| match error {
            StoreError::Fenced => foreign(),
            error => error.into(),
        })
}
