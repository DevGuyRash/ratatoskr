//! Move the journals of an existing server into an object store (PRD §19, §25 C3).
//!
//! The entries keep their generations, order and hashes, so the heads that witnesses signed before
//! still name them. The caller switches the configuration afterwards: until then the server's own
//! journals are the ones in use, and a move that was interrupted is repeated.
use crate::{
    BrokerConfig, BrokerError, BrokerResult,
    config::{JournalTarget, JournalTargets},
    place::{self, Standing},
};
use rtk_env::log::{Step, note};
use rtk_proto::BrokerId;
use rtk_store::{
    AppendOutcome, JournalHead, JournalStore, Recovery, SequencerLease, StoreError, inspect_journal,
};
use rtk_types::Outcome;
use std::sync::Arc;

/// How much is read at once.
const PAGE: (usize, usize) = (256, 1024 * 1024);

/// Copy both journals of the stopped server that `from` describes into the store that `to` names,
/// and compare every head. Returns how many entries each now holds. The store has to be empty, or
/// to hold what an earlier attempt brought there.
pub async fn move_journals(from: &BrokerConfig, to: &BrokerConfig) -> BrokerResult<[u64; 2]> {
    let _held = crate::launch::hold(&from.state.dir).await?;
    from.check_primary_layout().await?;
    let standing = place::standing(&from.state.dir)
        .map_err(|error| BrokerError::Config(format!("the state's claim to its place: {error}")))?;
    if standing != Standing::Here {
        return Err(BrokerError::Config(
            "only the server itself can move its journals, not a copy of it".into(),
        ));
    }
    let (
        JournalTargets::Separate {
            authority: JournalTarget::Sqlite { path: authority },
            evidence: JournalTarget::Sqlite { path: evidence },
        },
        JournalTargets::ObjectStore(store),
    ) = (from.journal.targets()?, to.journal.targets()?)
    else {
        return Err(BrokerError::refused(Outcome::CapabilityAbsent));
    };
    let holder = crate::mirror::own_keys(&from.state.dir)?.broker_id();
    let [old_authority, old_evidence] =
        crate::launch::sqlite_journals(from, authority, evidence, None, &mut None).await?;
    let old = [old_authority?, old_evidence?];
    let clock = Arc::new(rtk_env::SystemClock);
    let [new_authority, new_evidence] =
        crate::object_store::journals(to, store, true, clock).await?;
    let new = [new_authority?, new_evidence?];
    let recovery = old[1].recovery().await?;
    if recovery.as_ref().is_some_and(|record| !record.whole) {
        return Err(crate::partner_return::unfinished());
    }
    let mut counts = [0; 2];
    // Look at everything before anything is written.
    for (old, new) in old.iter().zip(&new) {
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
    for ((old, new), count) in old.iter().zip(&new).zip(&mut counts) {
        for scope in old.scopes().await? {
            let head = old.head(scope).await?;
            if !inspect_journal(old, scope, 0, Some(head)).await.complete() {
                return Err(BrokerError::Config(
                    "this server's own journals are damaged. Nothing was moved".into(),
                ));
            }
            copy(old, new, head, holder).await?;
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

fn foreign() -> BrokerError {
    BrokerError::Config(
        "the store already holds journals that are not this server's. Name another bucket or prefix"
            .into(),
    )
}

/// The hash of the entry at the position of `there`.
async fn entry_head(
    journal: &impl JournalStore,
    there: JournalHead,
) -> BrokerResult<Option<rtk_crypto::Sha256Digest>> {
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
