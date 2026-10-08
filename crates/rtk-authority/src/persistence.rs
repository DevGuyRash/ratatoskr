//! Domain records use the shared commit/replay implementation on either primary backend.
use crate::{Error, Result};
use rtk_store::{
    ApplyFuture, ApplyTxn, DedupKey, JournalApplier, JournalEntry, JournalKind, JournalStore,
    Scope, SequencerLease, StoreError,
};
use rtk_types::{OrgId, Outcome};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::sync::Arc;

pub(crate) fn key<T: Serialize + ?Sized>(kind: &str, value: &T) -> Result<DedupKey> {
    Ok(DedupKey(rtk_proto::tagged_digest(
        &format!("ratatoskr.authority.{kind}"),
        value,
    )?))
}
pub(crate) fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(value)?)
}
pub(crate) fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    Ok(rtk_codec::from_slice(bytes)?)
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Change {
    pub key: DedupKey,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Transaction {
    pub changes: Vec<Change>,
    pub events: Vec<rtk_proto::AuthorityEvent>,
    pub notifications: Vec<crate::AuthorityNotification>,
}
fn apply<'a, T: ApplyTxn>(tx: &'a mut T, entry: &JournalEntry) -> ApplyFuture<'a> {
    // Decode before constructing the future to avoid tying its lifetime to `entry`.
    let record = rtk_codec::from_slice::<Transaction>(entry.body());
    let receipt = entry.dedup_key();
    Box::pin(async move {
        let record = record.map_err(|_| StoreError::Invalid("authority journal record".into()))?;
        for change in record.changes {
            match change.after {
                Some(value) => tx.put(change.key, value).await?,
                None => tx.delete(change.key).await?,
            }
        }
        tx.put(receipt, vec![1]).await?;
        Ok(())
    })
}

pub(crate) struct Database<P, J> {
    pub primary: Arc<P>,
    pub journal: Arc<J>,
    pub scope: Scope,
    pub lease: SequencerLease,
}
impl<P, J> Clone for Database<P, J> {
    fn clone(&self) -> Self {
        Self {
            primary: self.primary.clone(),
            journal: self.journal.clone(),
            scope: self.scope,
            lease: self.lease,
        }
    }
}
impl<P: JournalApplier, J: JournalStore> Database<P, J> {
    pub async fn open(
        primary: Arc<P>,
        journal: Arc<J>,
        org: OrgId,
        lease: SequencerLease,
    ) -> Result<Self> {
        let db = Self {
            primary,
            journal,
            scope: Scope::Org(org),
            lease,
        };
        // The assembler grants the lease. Reopening never silently advances another writer's fence.
        db.sync().await?;
        Ok(db)
    }
    pub async fn begin(&self) -> Result<Transaction> {
        self.sync().await?;
        let revision_key = key("revision", &())?;
        let before = self.raw(revision_key).await?;
        let revision = before
            .as_deref()
            .map(decode::<u64>)
            .transpose()?
            .unwrap_or(0);
        let next = revision
            .checked_add(1)
            .ok_or(Error::Refused(Outcome::Fenced))?;
        Ok(Transaction {
            changes: vec![Change {
                key: revision_key,
                before,
                after: Some(encode(&next)?),
            }],
            events: vec![],
            notifications: vec![],
        })
    }
    pub async fn sync(&self) -> Result<()> {
        rtk_store::replay_journal(
            self.primary.as_ref(),
            self.journal.as_ref(),
            JournalKind::Authority,
            self.scope,
            &apply::<P::ApplyTxn>,
        )
        .await?;
        Ok(())
    }
    pub async fn raw(&self, key: DedupKey) -> Result<Option<Vec<u8>>> {
        Ok(self
            .primary
            .state(JournalKind::Authority, self.scope, key)
            .await?)
    }
    pub async fn read<T: Serialize + DeserializeOwned>(&self, key: DedupKey) -> Result<Option<T>> {
        self.raw(key).await?.map(|b| decode(&b)).transpose()
    }
    pub async fn change<T: Serialize>(&self, key: DedupKey, value: &T) -> Result<Change> {
        Ok(Change {
            key,
            before: self.raw(key).await?,
            after: Some(encode(value)?),
        })
    }
    pub async fn commit(&self, transaction: Transaction) -> Result<()> {
        let body = encode(&transaction)?;
        let receipt = key("transaction", &body)?;
        let checks = transaction.changes;
        rtk_store::commit_journal_first(
            self.primary.as_ref(),
            self.journal.as_ref(),
            JournalKind::Authority,
            self.lease,
            (self.scope, receipt, body),
            move |tx| {
                Box::pin(async move {
                    if tx.get(receipt).await?.is_some() {
                        return Ok(());
                    }
                    for change in checks {
                        if tx.get(change.key).await? != change.before {
                            return Err(StoreError::Refused(Outcome::CasConflict));
                        }
                    }
                    Ok(())
                })
            },
            &apply::<P::ApplyTxn>,
        )
        .await?;
        Ok(())
    }
    pub async fn feed(
        &self,
        from: u64,
        max: usize,
    ) -> Result<Vec<(u64, rtk_proto::AuthorityEvent)>> {
        if max == 0 || max > 128 {
            return Err(Error::Refused(Outcome::Malformed));
        }
        let entries = self.journal.read_from(self.scope, from.max(1), max).await?;
        let mut result = Vec::new();
        for e in entries {
            let record: Transaction = decode(e.body())?;
            result.extend(record.events.into_iter().map(|v| (e.position(), v)));
        }
        Ok(result)
    }
    pub async fn notifications(&self, from: u64, max: usize) -> Result<crate::AuthorityFeed> {
        if max == 0 || max > 128 {
            return Err(Error::Refused(Outcome::Malformed));
        }
        let entries = self.journal.read_from(self.scope, from.max(1), max).await?;
        let mut page = crate::AuthorityFeed {
            next_cursor: from.max(1),
            events: vec![],
            notifications: vec![],
        };
        for entry in entries {
            let record: Transaction = decode(entry.body())?;
            page.next_cursor = entry
                .position()
                .checked_add(1)
                .ok_or(Error::Refused(Outcome::Fenced))?;
            page.events.extend(
                record
                    .events
                    .into_iter()
                    .map(|event| (entry.position(), event)),
            );
            page.notifications.extend(
                record
                    .notifications
                    .into_iter()
                    .map(|event| (entry.position(), event)),
            );
        }
        Ok(page)
    }
}
