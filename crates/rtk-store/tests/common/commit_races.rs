use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{DeviceId, Generation, HasOutcome, Outcome, Seq, SpaceId, Timestamp};
use std::sync::Arc;

// A lost append reply can be retried by a journal adapter before returning to its caller.
struct LandedRetry<'a, J>(&'a J);
impl<J: JournalStore> JournalStore for LandedRetry<'_, J> {
    async fn scopes(&self) -> StoreResult<Vec<Scope>> {
        self.0.scopes().await
    }
    async fn head(&self, s: Scope) -> StoreResult<JournalHead> {
        self.0.head(s).await
    }
    async fn read_from(&self, s: Scope, p: u64, n: usize) -> StoreResult<Vec<JournalEntry>> {
        self.0.read_from(s, p, n).await
    }
    async fn find_dedup(&self, s: Scope, k: DedupKey) -> StoreResult<Option<JournalEntry>> {
        self.0.find_dedup(s, k).await
    }
    async fn advance_generation(&self, s: Scope, g: Generation, h: BrokerId) -> StoreResult<()> {
        self.0.advance_generation(s, g, h).await
    }
    async fn append_cas(
        &self,
        s: Scope,
        p: u64,
        l: SequencerLease,
        h: EntryHash,
        k: DedupKey,
        b: Vec<u8>,
    ) -> StoreResult<AppendOutcome> {
        self.0.append_cas(s, p, l, h, k, b.clone()).await?;
        self.0.append_cas(s, p, l, h, k, b).await
    }
    fn qualification(&self) -> Qualification {
        self.0.qualification()
    }
}
struct Watch<'a, P> {
    primary: &'a P,
    begin: Arc<tokio::sync::Notify>,
}
impl<P: JournalApplier> PrimaryStore for Watch<'_, P> {
    type Txn = P::Txn;
    async fn claims_since(&self, since: Timestamp) -> StoreResult<Vec<(SpaceId, SeqClaim)>> {
        self.primary.claims_since(since).await
    }
    async fn ensure_space(&self, s: SpaceId) -> StoreResult<()> {
        self.primary.ensure_space(s).await
    }
    async fn generation(&self, s: SpaceId) -> StoreResult<Generation> {
        self.primary.generation(s).await
    }
    async fn advance_generation(&self, s: SpaceId, g: Generation, h: BrokerId) -> StoreResult<()> {
        self.primary.advance_generation(s, g, h).await
    }
    async fn read_space_from(
        &self,
        s: SpaceId,
        p: Seq,
        n: usize,
    ) -> StoreResult<Vec<SequencedItem>> {
        self.primary.read_space_from(s, p, n).await
    }
    async fn read_cursor(&self, s: SpaceId, d: DeviceId) -> StoreResult<Option<Seq>> {
        self.primary.read_cursor(s, d).await
    }
    async fn sequenced(&self, s: SpaceId, l: SequencerLease) -> StoreResult<Self::Txn> {
        self.primary.sequenced(s, l).await
    }
}
impl<P: JournalApplier> JournalApplier for Watch<'_, P> {
    type ApplyTxn = P::ApplyTxn;
    async fn begin_apply(
        &self,
        k: JournalKind,
        s: Scope,
        l: Option<SequencerLease>,
    ) -> StoreResult<Self::ApplyTxn> {
        self.begin.notify_one();
        self.primary.begin_apply(k, s, l).await
    }
    async fn revocations(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> StoreResult<Vec<(u64, Scope, u64)>> {
        self.primary.revocations(after, limit).await
    }
    async fn applied_head(&self, k: JournalKind, s: Scope) -> StoreResult<JournalHead> {
        self.primary.applied_head(k, s).await
    }
    async fn state(&self, k: JournalKind, s: Scope, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        self.primary.state(k, s, key).await
    }
}
fn apply<'a, T: ApplyTxn>(tx: &'a mut T, e: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move { tx.put(e.dedup_key(), e.body().to_vec()).await })
}

pub async fn retry<P: JournalApplier, J: JournalStore>(primary: &P, journal: &J) {
    let s = SpaceId::from_bytes([121; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([121; 32]));
    primary
        .advance_generation(s, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(Scope::Space(s), lease.generation, lease.holder)
        .await
        .unwrap();
    let result = commit_journal_first(
        primary,
        &LandedRetry(journal),
        JournalKind::Authority,
        lease,
        (Scope::Space(s), DedupKey([121; 32]), vec![121]),
        |_| Box::pin(async { Ok(()) }),
        &apply,
    )
    .await
    .unwrap();
    assert!(matches!(result, AppendOutcome::Deduplicated(_)));
    assert_eq!(
        primary
            .applied_head(JournalKind::Authority, Scope::Space(s))
            .await
            .unwrap()
            .position,
        1,
        "a retry result must be applied before acknowledgment"
    );
    assert_eq!(
        primary
            .state(JournalKind::Authority, Scope::Space(s), DedupKey([121; 32]))
            .await
            .unwrap(),
        Some(vec![121])
    );
}

pub async fn retry_skips_stale_validator<P: JournalApplier, J: JournalStore>(
    primary: &P,
    journal: &J,
) {
    let s = SpaceId::from_bytes([124; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([124; 32]));
    let key = DedupKey([124; 32]);
    primary
        .advance_generation(s, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(Scope::Space(s), lease.generation, lease.holder)
        .await
        .unwrap();
    rtk_env::failpoints::set("journal.after_apply", rtk_env::failpoints::Action::Error);
    let first = commit_journal_first(
        primary,
        journal,
        JournalKind::Authority,
        lease,
        (Scope::Space(s), key, vec![124]),
        |_| Box::pin(async { Ok(()) }),
        &apply,
    )
    .await;
    rtk_env::failpoints::remove("journal.after_apply");
    assert_eq!(
        first.unwrap_err().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    let retry = commit_journal_first(
        primary,
        journal,
        JournalKind::Authority,
        lease,
        (Scope::Space(s), key, vec![124]),
        |_| Box::pin(async { Err(StoreError::Refused(Outcome::PolicyInputStale)) }),
        &apply,
    )
    .await
    .unwrap();
    assert!(matches!(retry, AppendOutcome::Deduplicated(_)));
}
pub async fn gap<P: JournalApplier, J: JournalStore>(primary: &P, journal: &J, claim: SeqClaim) {
    assert_eq!(journal.qualification(), Qualification::LocalOnly);
    let s = SpaceId::from_bytes([122; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([122; 32]));
    primary
        .advance_generation(s, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut writer = primary.sequenced(s, lease).await.unwrap();
    writer.put_claim(claim.clone()).await.unwrap();
    let begin = Arc::new(tokio::sync::Notify::new());
    let watching = Watch {
        primary,
        begin: begin.clone(),
    };
    let (gaps, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            mark_evidence_gaps(&watching, s, Timestamp::UNIX_EPOCH),
            async {
                begin.notified().await;
                writer.commit().await.unwrap();
            }
        )
    })
    .await
    .unwrap();
    assert_eq!(
        gaps.unwrap()
            .into_iter()
            .map(|g| g.request_id)
            .collect::<Vec<_>>(),
        vec![claim.request],
        "read claims after taking the scope lock"
    );
}

pub async fn rejected_after_replay<P: JournalApplier, J: JournalStore>(primary: &P, journal: &J) {
    let s = SpaceId::from_bytes([123; 16]);
    let scope = Scope::Space(s);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([123; 32]));
    primary
        .advance_generation(s, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .append_cas(
            scope,
            1,
            lease,
            EntryHash::GENESIS,
            DedupKey([123; 32]),
            vec![123],
        )
        .await
        .unwrap();
    let denied = commit_journal_first(
        primary,
        journal,
        JournalKind::Authority,
        lease,
        (scope, DedupKey([124; 32]), vec![124]),
        |tx| {
            Box::pin(async move {
                assert_eq!(tx.get(DedupKey([123; 32])).await?, Some(vec![123]));
                Err(StoreError::Refused(rtk_types::Outcome::PolicyDenied))
            })
        },
        &apply,
    )
    .await;
    assert!(matches!(
        denied,
        Err(StoreError::Refused(rtk_types::Outcome::PolicyDenied))
    ));
    assert_eq!(
        primary
            .applied_head(JournalKind::Authority, scope)
            .await
            .unwrap()
            .position,
        1,
        "rejecting the new event must not undo committed catch-up"
    );
    assert_eq!(
        primary
            .state(JournalKind::Authority, scope, DedupKey([123; 32]))
            .await
            .unwrap(),
        Some(vec![123])
    );
    assert_eq!(journal.head(scope).await.unwrap().position, 1);
}
