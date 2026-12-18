use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::Generation;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const LENGTHS: [u64; 2] = [4, 4_000];
const SCOPE: Scope = Scope::Deployment;
fn lease() -> SequencerLease {
    SequencerLease::new(Generation(1), BrokerId::from_bytes([64; 32]))
}
fn key(position: u64) -> DedupKey {
    let mut key = [0; 32];
    key[..8].copy_from_slice(&position.to_le_bytes());
    DedupKey(key)
}
fn apply<'a, T: ApplyTxn>(tx: &'a mut T, entry: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
}

pub async fn seed<P: JournalApplier, J: JournalStore>(primary: &P, journal: &J, entries: u64) {
    journal
        .advance_generation(SCOPE, lease().generation, lease().holder)
        .await
        .unwrap();
    let mut tx = primary
        .begin_apply(JournalKind::Authority, SCOPE, Some(lease()))
        .await
        .unwrap();
    let mut prev = EntryHash::GENESIS;
    for position in 1..=entries {
        let body = position.to_le_bytes().to_vec();
        let entry = JournalEntry::new(
            SCOPE,
            position,
            lease().generation,
            prev,
            key(position),
            body.clone(),
        )
        .unwrap();
        assert_eq!(
            journal
                .append_cas(SCOPE, position, lease(), prev, key(position), body)
                .await
                .unwrap(),
            AppendOutcome::Committed(entry.head())
        );
        apply(&mut tx, &entry).await.unwrap();
        tx.record_applied(&entry).await.unwrap();
        prev = entry.hash();
    }
    tx.commit().await.unwrap();
}

struct Counted<'a, J> {
    journal: &'a J,
    entries: u64,
    pages: AtomicUsize,
    lookups: AtomicUsize,
}
impl<J: JournalStore> JournalStore for Counted<'_, J> {
    async fn scopes(&self) -> StoreResult<Vec<Scope>> {
        self.journal.scopes().await
    }
    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        self.journal.head(scope).await
    }
    async fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        self.pages.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            position,
            self.entries + 1,
            "a fresh append must read only its new entry"
        );
        self.journal.read_from(scope, position, max).await
    }
    async fn find_dedup(&self, scope: Scope, key: DedupKey) -> StoreResult<Option<JournalEntry>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.journal.find_dedup(scope, key).await
    }
    async fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        self.journal
            .advance_generation(scope, generation, holder)
            .await
    }
    async fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        lease: SequencerLease,
        prev: EntryHash,
        key: DedupKey,
        body: Vec<u8>,
    ) -> StoreResult<AppendOutcome> {
        self.journal
            .append_cas(scope, position, lease, prev, key, body)
            .await
    }
    fn qualification(&self) -> Qualification {
        self.journal.qualification()
    }
}

pub async fn fresh_append<P: JournalApplier, J: JournalStore>(
    primary: &P,
    journal: &J,
    entries: u64,
) {
    let counted = Counted {
        entries,
        journal,
        pages: AtomicUsize::new(0),
        lookups: AtomicUsize::new(0),
    };
    let outcome = commit_journal_first(
        primary,
        &counted,
        JournalKind::Authority,
        lease(),
        (SCOPE, key(entries + 1), b"fresh".to_vec()),
        |_| Box::pin(async { Ok(()) }),
        &apply,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, AppendOutcome::Committed(head) if head.position == entries + 1));
    assert_eq!(counted.lookups.load(Ordering::SeqCst), 1);
    assert_eq!(
        counted.pages.load(Ordering::SeqCst),
        1,
        "only the newly committed entry needs applying"
    );
    assert_eq!(
        primary
            .state(JournalKind::Authority, SCOPE, key(entries + 1))
            .await
            .unwrap(),
        Some(b"fresh".to_vec())
    );
    assert_eq!(
        journal
            .find_dedup(SCOPE, key(entries))
            .await
            .unwrap()
            .unwrap()
            .body(),
        entries.to_le_bytes()
    );
    assert!(
        journal
            .find_dedup(
                Scope::Space(rtk_types::SpaceId::from_bytes([64; 16])),
                key(entries)
            )
            .await
            .unwrap()
            .is_none(),
        "dedup keys are scoped"
    );
}
