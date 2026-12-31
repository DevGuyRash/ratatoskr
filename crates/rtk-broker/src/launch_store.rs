//! §19 step 3. An unreachable journal stays unavailable until restart. Keep
//! the other one usable for replay, and never substitute an empty history.
use crate::{BrokerError, BrokerResult};
use rtk_proto::{BrokerId, DedupKey, EntryHash, JournalEntry, JournalHead, Scope};
use rtk_store::{
    AppendOutcome, JournalStore, Qualification, SequencerLease, StoreError, StoreResult,
};
use rtk_types::{Generation, Outcome};

#[derive(Clone)]
pub(crate) struct Opened<J>(Option<J>);

impl<J> Opened<J> {
    pub(crate) fn journal(result: BrokerResult<J>) -> BrokerResult<Self> {
        match result {
            Ok(store) => Ok(Self(Some(store))),
            Err(BrokerError::Refused(
                Outcome::JournalUnavailable | Outcome::OutcomeUnknown { reason: None },
            )) => Ok(Self(None)),
            Err(error) => Err(error),
        }
    }

    fn store(&self) -> StoreResult<&J> {
        self.0.as_ref().ok_or(StoreError::Unavailable)
    }
}

// A new default must never silently replace the backend implementation.
#[deny(clippy::missing_trait_methods)]
impl<J: JournalStore> JournalStore for Opened<J> {
    async fn recovery(&self) -> StoreResult<Option<rtk_store::Recovery>> {
        self.store()?.recovery().await
    }
    async fn save_recovery(&self, record: &rtk_store::Recovery) -> StoreResult<()> {
        self.store()?.save_recovery(record).await
    }
    async fn holder(&self, scope: Scope) -> StoreResult<Option<BrokerId>> {
        self.store()?.holder(scope).await
    }
    async fn scopes(&self) -> StoreResult<Vec<Scope>> {
        self.store()?.scopes().await
    }
    async fn pending_applications(
        &self,
        after: Option<Scope>,
        limit: usize,
    ) -> StoreResult<Vec<(Scope, Option<u64>)>> {
        self.store()?.pending_applications(after, limit).await
    }
    async fn acknowledge_applications(&self, applied: &[(Scope, u64)]) -> StoreResult<()> {
        self.store()?.acknowledge_applications(applied).await
    }
    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        self.store()?.head(scope).await
    }
    async fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        self.store()?.read_from(scope, position, max).await
    }
    async fn read_page(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
        bytes: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        self.store()?.read_page(scope, position, max, bytes).await
    }
    async fn find_dedup(&self, scope: Scope, key: DedupKey) -> StoreResult<Option<JournalEntry>> {
        self.store()?.find_dedup(scope, key).await
    }
    async fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        self.store()?
            .advance_generation(scope, generation, holder)
            .await
    }
    async fn advance_with_head(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<Option<JournalHead>> {
        self.store()?
            .advance_with_head(scope, generation, holder)
            .await
    }
    async fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        lease: SequencerLease,
        prev_hash: EntryHash,
        dedup_key: DedupKey,
        body: Vec<u8>,
    ) -> StoreResult<AppendOutcome> {
        self.store()?
            .append_cas(scope, position, lease, prev_hash, dedup_key, body)
            .await
    }
    async fn put_beside(
        &self,
        scope: Scope,
        name: rtk_store::Beside,
        bytes: Vec<u8>,
    ) -> StoreResult<()> {
        self.store()?.put_beside(scope, name, bytes).await
    }
    async fn beside(
        &self,
        scope: Scope,
        names: Vec<rtk_store::Beside>,
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        self.store()?.beside(scope, names).await
    }
    async fn forget_beside(&self, scope: Scope, names: Vec<rtk_store::Beside>) -> StoreResult<()> {
        self.store()?.forget_beside(scope, names).await
    }
    fn qualification(&self) -> Qualification {
        self.0
            .as_ref()
            .map_or(Qualification::LocalOnly, JournalStore::qualification)
    }
}
