//! Count real store reads for retention scheduling and audit collection (PRD §8.1, §9.3).
use super::{Env, Start, TestBroker};
use rtk_proto::{BrokerId, DedupKey, EntryHash, JournalEntry, JournalHead, Scope};
use rtk_store::*;
use rtk_types::{DeviceId, Generation, Outcome, Seq, SpaceId, Timestamp};
use std::sync::{Arc, Mutex};

type PagePermit = tokio::sync::oneshot::Sender<()>;

struct ApplyFailure {
    /// Nothing fails before a transaction of this scope began.
    after: Option<Scope>,
    scope: Scope,
    outcome: Outcome,
    remaining: usize,
    observed: Option<tokio::sync::oneshot::Sender<()>>,
}

struct ApplyStall {
    space: SpaceId,
    observed: tokio::sync::oneshot::Sender<SequencerLease>,
    released: tokio::sync::oneshot::Receiver<()>,
}

struct ScopeStall {
    scope: Scope,
    observed: tokio::sync::oneshot::Sender<()>,
    released: tokio::sync::oneshot::Receiver<()>,
}

fn hold_scope(
    stall: &Mutex<Option<ScopeStall>>,
    scope: Scope,
) -> (
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
) {
    let (observed, entered) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    *stall.lock().unwrap() = Some(ScopeStall {
        scope,
        observed,
        released,
    });
    (entered, release)
}

/// A call that waits to begin a transaction, until it has it or is given up.
struct Waiter<'a>(&'a Mutex<Vec<Scope>>, Scope);
impl<'a> Waiter<'a> {
    fn new(waiters: &'a Mutex<Vec<Scope>>, scope: Scope) -> Self {
        waiters.lock().unwrap().push(scope);
        Self(waiters, scope)
    }
}
impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        let mut waiters = self.0.lock().unwrap();
        let own = waiters.iter().position(|scope| *scope == self.1);
        waiters.swap_remove(own.unwrap());
    }
}

struct PageStall {
    before: bool,
    space: SpaceId,
    from: Seq,
    observed: tokio::sync::oneshot::Sender<()>,
    released: tokio::sync::oneshot::Receiver<()>,
}

struct RegisterStall {
    space: SpaceId,
    observed: tokio::sync::oneshot::Sender<()>,
    released: tokio::sync::oneshot::Receiver<()>,
}

#[derive(Clone, Copy, Default)]
pub struct StandingReads {
    pub count: usize,
    pub task: Option<tokio::task::Id>,
}

#[derive(Clone)]
struct PageDelay {
    from: Seq,
    max: usize,
    delay: std::time::Duration,
    places: Arc<tokio::sync::Semaphore>,
}

#[derive(Clone)]
pub struct Counting<S> {
    inner: S,
    independent: bool,
    fence: Option<(SpaceId, Arc<tokio::sync::Barrier>)>,
    reads: Arc<Mutex<Vec<(Scope, u64)>>>,
    lookups: Arc<Mutex<Vec<Scope>>>,
    apply_failure: Arc<Mutex<Option<ApplyFailure>>>,
    apply_calls: Arc<Mutex<std::collections::BTreeMap<Scope, usize>>>,
    fail_after_fence: Arc<Mutex<Option<(Scope, bool)>>>,
    heads: Arc<Mutex<Vec<Scope>>>,
    interrupt_append: Arc<Mutex<Option<(Scope, bool)>>>,
    scopes_before_failure: Arc<Mutex<Option<usize>>>,
    unavailable: Arc<Mutex<Option<Scope>>>,
    index_reads: Arc<Mutex<usize>>,
    before_page: Arc<Mutex<Option<tokio::sync::mpsc::Sender<PagePermit>>>>,
    index_gate: Arc<tokio::sync::RwLock<()>>,
    standing_reads: Arc<Mutex<std::collections::BTreeMap<Scope, StandingReads>>>,
    standing_stall: Arc<Mutex<Option<ScopeStall>>>,
    head_stall: Arc<Mutex<Vec<ScopeStall>>>,
    appended_stall: Arc<Mutex<Option<ScopeStall>>>,
    read_stall: Arc<Mutex<Option<ScopeStall>>>,
    generation_task: Arc<Mutex<Option<tokio::task::Id>>>,
    generation_stall: Arc<Mutex<Option<ScopeStall>>>,
    page_stall: Arc<Mutex<Option<PageStall>>>,
    register_stall: Arc<Mutex<Vec<RegisterStall>>>,
    page_delays: Arc<Mutex<std::collections::BTreeMap<SpaceId, PageDelay>>>,
    apply_stall: Arc<Mutex<Option<ApplyStall>>>,
    begin_stall: Arc<Mutex<Option<ScopeStall>>>,
    slow_keys: Arc<Mutex<Vec<DedupKey>>>,
    state_stall: Arc<Mutex<Option<(DedupKey, ScopeStall)>>>,
    register_failure: Arc<Mutex<Option<SpaceId>>>,
    begin_waiters: Arc<Mutex<Vec<Scope>>>,
    begun_stall: Arc<Mutex<Option<(tokio::task::Id, ScopeStall)>>>,
    refused_fences: Arc<Mutex<Vec<SpaceId>>>,
    pub sequenced_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl<S> Counting<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            independent: false,
            fence: None,
            reads: Arc::default(),
            lookups: Arc::default(),
            apply_failure: Arc::default(),
            apply_calls: Arc::default(),
            fail_after_fence: Arc::default(),
            heads: Arc::default(),
            interrupt_append: Arc::default(),
            scopes_before_failure: Arc::default(),
            unavailable: Arc::default(),
            index_reads: Arc::default(),
            before_page: Arc::default(),
            index_gate: Arc::default(),
            standing_reads: Arc::default(),
            standing_stall: Arc::default(),
            head_stall: Arc::default(),
            appended_stall: Arc::default(),
            read_stall: Arc::default(),
            generation_task: Arc::default(),
            generation_stall: Arc::default(),
            page_stall: Arc::default(),
            page_delays: Arc::default(),
            register_stall: Arc::default(),
            apply_stall: Arc::default(),
            begin_stall: Arc::default(),
            slow_keys: Arc::default(),
            state_stall: Arc::default(),
            register_failure: Arc::default(),
            begin_waiters: Arc::default(),
            refused_fences: Arc::default(),
            sequenced_calls: Arc::default(),
            begun_stall: Arc::default(),
        }
    }

    /// Model independent placement over the test's local SQL databases.
    pub fn independent(inner: S) -> Self {
        Self {
            independent: true,
            ..Self::new(inner)
        }
    }

    pub fn refuse_fences(&self, spaces: &[SpaceId]) {
        *self.refused_fences.lock().unwrap() = spaces.to_vec();
    }

    /// Pause both contenders after they have observed the old journal generation
    /// and before either can advance it. Both acquire the same holder and term.
    pub fn rendezvous(inner: S, space: SpaceId, barrier: Arc<tokio::sync::Barrier>) -> Self {
        Self {
            fence: Some((space, barrier)),
            ..Self::new(inner)
        }
    }

    pub fn refuse_standing(&self, scope: Scope) {
        *self.unavailable.lock().unwrap() = Some(scope);
    }

    /// Hold every read of the index of revocations until the guard is dropped.
    pub async fn hold_revocations(&self) -> tokio::sync::OwnedRwLockWriteGuard<()> {
        self.index_gate.clone().write_owned().await
    }

    /// Let another writer commit before each successive index page is read.
    pub fn pace_revocations(&self) -> tokio::sync::mpsc::Receiver<PagePermit> {
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        *self.before_page.lock().unwrap() = Some(tx);
        rx
    }

    pub fn revocation_reads(&self) -> (usize, usize) {
        (
            *self.index_reads.lock().unwrap(),
            self.standing_reads
                .lock()
                .unwrap()
                .values()
                .map(|reads| reads.count)
                .sum(),
        )
    }

    pub fn allow_standing(&self) {
        *self.unavailable.lock().unwrap() = None;
    }

    pub fn standing_reads(&self, scope: Scope) -> usize {
        self.standing(scope).count
    }

    pub fn standing(&self, scope: Scope) -> StandingReads {
        self.standing_reads
            .lock()
            .unwrap()
            .get(&scope)
            .copied()
            .unwrap_or_default()
    }

    pub fn hold_standing(
        &self,
        scope: Scope,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        hold_scope(&self.standing_stall, scope)
    }

    /// Dropping the release handle simulates losing the commit response.
    pub fn hold_after_append(
        &self,
        scope: Scope,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        hold_scope(&self.appended_stall, scope)
    }

    pub fn hold_head(
        &self,
        scope: Scope,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let one = Mutex::new(None);
        let held = hold_scope(&one, scope);
        self.head_stall
            .lock()
            .unwrap()
            .extend(one.into_inner().unwrap());
        held
    }

    pub fn take_lookups(&self) -> Vec<Scope> {
        std::mem::take(&mut *self.lookups.lock().unwrap())
    }

    pub fn hold_journal_read(
        &self,
        scope: Scope,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        hold_scope(&self.read_stall, scope)
    }

    pub fn take_reads(&self) -> Vec<(Scope, u64)> {
        std::mem::take(&mut *self.reads.lock().unwrap())
    }

    pub fn withhold_after_fence(&self, scope: Scope) {
        *self.fail_after_fence.lock().unwrap() = Some((scope, false));
    }

    pub fn restore_reads(&self) {
        *self.fail_after_fence.lock().unwrap() = None;
    }

    pub fn take_heads(&self) -> Vec<Scope> {
        std::mem::take(&mut *self.heads.lock().unwrap())
    }

    pub fn interrupt_after_append(&self, scope: Scope) {
        *self.interrupt_append.lock().unwrap() = Some((scope, false));
    }

    pub fn fail_scopes_after(&self, successes: usize) {
        *self.scopes_before_failure.lock().unwrap() = Some(successes);
    }

    pub fn fail_next_register_read(&self, space: SpaceId) {
        *self.register_failure.lock().unwrap() = Some(space);
    }

    /// Pause after the lease generation has been chosen and before any
    /// store advances, so a second broker can acquire the same generation.
    pub fn hold_generation(
        &self,
        space: SpaceId,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        hold_scope(&self.generation_stall, Scope::Space(space))
    }

    pub fn delay_pages(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
        delay: std::time::Duration,
        places: Arc<tokio::sync::Semaphore>,
    ) {
        self.page_delays.lock().unwrap().insert(
            space,
            PageDelay {
                from,
                max,
                delay,
                places,
            },
        );
    }

    pub fn hold_page(
        &self,
        space: SpaceId,
        from: Seq,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (observed, seen) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        *self.page_stall.lock().unwrap() = Some(PageStall {
            before: false,
            from,
            space,
            observed,
            released,
        });
        (seen, release)
    }

    pub fn hold_before_page(
        &self,
        space: SpaceId,
        from: Seq,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let pair = self.hold_page(space, from);
        self.page_stall.lock().unwrap().as_mut().unwrap().before = true;
        pair
    }

    pub fn hold_next_register_read(
        &self,
        space: SpaceId,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (observed, seen) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        self.register_stall.lock().unwrap().push(RegisterStall {
            space,
            observed,
            released,
        });
        (seen, release)
    }

    pub fn hold_next_authority_append(
        &self,
        space: SpaceId,
    ) -> (
        tokio::sync::oneshot::Receiver<SequencerLease>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (observed, seen) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        *self.apply_stall.lock().unwrap() = Some(ApplyStall {
            space,
            observed,
            released,
        });
        (seen, release)
    }

    /// Pause before the next transaction of `scope` begins.
    pub fn hold_next_apply(
        &self,
        scope: Scope,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        hold_scope(&self.begin_stall, scope)
    }

    pub fn delay_single_read(&self, key: DedupKey) {
        self.slow_keys.lock().unwrap().push(key);
    }

    async fn pause_state(&self, scope: Scope, keys: &[DedupKey]) {
        let stall = self
            .state_stall
            .lock()
            .unwrap()
            .take_if(|(held, pending)| keys.contains(held) && pending.scope == scope);
        if let Some((_, stall)) = stall {
            let _ = stall.observed.send(());
            let _ = stall.released.await;
        }
    }

    /// Pause before the next read of what `scope` keeps under `key`.
    pub fn hold_next_state(
        &self,
        scope: Scope,
        key: DedupKey,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let next = Mutex::default();
        let pair = hold_scope(&next, scope);
        *self.state_stall.lock().unwrap() = next.into_inner().unwrap().map(|stall| (key, stall));
        pair
    }

    /// Hold the transaction of this task after it starts.
    pub fn hold_begun(
        &self,
        scope: Scope,
        task: tokio::task::Id,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let stall = Mutex::default();
        let held = hold_scope(&stall, scope);
        let stall = stall.into_inner().unwrap();
        *self.begun_stall.lock().unwrap() = stall.map(|stall| (task, stall));
        held
    }

    /// How many calls wait to begin a transaction about `scope`.
    pub fn begin_waiters(&self, scope: Scope) -> usize {
        let waiters = self.begin_waiters.lock().unwrap();
        waiters.iter().filter(|waiting| **waiting == scope).count()
    }

    pub fn fail_next_apply(&self, scope: Scope) -> tokio::sync::oneshot::Receiver<()> {
        self.fail_applies(scope, Outcome::JournalUnavailable, 1)
    }

    /// Fail the next transaction of `scope` that begins after one of `first` did.
    pub fn fail_apply_after(
        &self,
        first: Scope,
        scope: Scope,
    ) -> tokio::sync::oneshot::Receiver<()> {
        let observed = self.fail_next_apply(scope);
        self.apply_failure.lock().unwrap().as_mut().unwrap().after = Some(first);
        observed
    }

    pub fn apply_calls(&self, scope: Scope) -> usize {
        self.apply_calls
            .lock()
            .unwrap()
            .get(&scope)
            .copied()
            .unwrap_or_default()
    }

    pub fn fail_applies(
        &self,
        scope: Scope,
        outcome: Outcome,
        remaining: usize,
    ) -> tokio::sync::oneshot::Receiver<()> {
        assert!(remaining > 0);
        let (sent, observed) = tokio::sync::oneshot::channel();
        *self.apply_failure.lock().unwrap() = Some(ApplyFailure {
            after: None,
            scope,
            outcome,
            remaining,
            observed: Some(sent),
        });
        observed
    }
}

pub async fn start(
    env: &Env,
    options: Start,
) -> (
    TestBroker,
    Counting<SqlitePrimaryStore>,
    Counting<SqliteJournalStore>,
) {
    start_with(env, options, None).await
}

/// Use the real PostgreSQL stores with an explicitly sized primary pool.
pub async fn start_pg(
    env: &Env,
    options: Start,
    size: usize,
) -> (
    TestBroker,
    Counting<rtk_store_pg::PostgresPrimaryStore>,
    Counting<rtk_store_pg::PostgresJournalStore>,
) {
    use rtk_store_pg::{PostgresJournalStore, PostgresPrimaryStore};
    let pg = env.pg.as_ref().unwrap();
    let primary = PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, size))
        .await
        .unwrap();
    let authority = Counting::new(
        PostgresJournalStore::from_pool(pg.pool(&pg.authority, 8), &primary)
            .await
            .unwrap(),
    );
    let evidence = Counting::new(
        PostgresJournalStore::from_pool(pg.pool(&pg.evidence, 8), &primary)
            .await
            .unwrap(),
    );
    let primary = Counting::new(primary);
    let broker = env
        .run(
            primary.clone(),
            authority.clone(),
            evidence,
            options,
            true,
            env.seed,
            "state",
            None,
        )
        .await
        .unwrap();
    (broker, primary, authority)
}

/// [`start`], for a broker that has partners.
pub async fn start_with(
    env: &Env,
    options: Start,
    federation: Option<rtk_broker::federation::FederationSettings>,
) -> (
    TestBroker,
    Counting<SqlitePrimaryStore>,
    Counting<SqliteJournalStore>,
) {
    let primary = Counting::new(SqlitePrimaryStore::open(env.path("primary.db")).unwrap());
    let authority = Counting::new(SqliteJournalStore::open(env.path("authority.db")).unwrap());
    let evidence = Counting::new(SqliteJournalStore::open(env.path("evidence.db")).unwrap());
    let broker = env
        .run(
            primary.clone(),
            authority.clone(),
            evidence,
            options,
            false,
            env.seed,
            "state",
            federation,
        )
        .await
        .unwrap();
    (broker, primary, authority)
}

/// Start `site` over its PostgreSQL stores, with the primary and the authority journal counted.
pub async fn start_site(
    env: &Env,
    site: &super::peers::Site,
    peers: Vec<rtk_broker::federation::Peer>,
    options: Start,
) -> (
    TestBroker,
    Counting<rtk_store_pg::PostgresPrimaryStore>,
    Counting<rtk_store_pg::PostgresJournalStore>,
) {
    let (broker, primary, authority, _) = start_site_journals(env, site, peers, options).await;
    (broker, primary, authority)
}

pub async fn start_site_journals(
    env: &Env,
    site: &super::peers::Site,
    peers: Vec<rtk_broker::federation::Peer>,
    options: Start,
) -> (
    TestBroker,
    Counting<rtk_store_pg::PostgresPrimaryStore>,
    Counting<rtk_store_pg::PostgresJournalStore>,
    Counting<rtk_store_pg::PostgresJournalStore>,
) {
    let pg = env.pg.as_ref().unwrap();
    let pool = pg.pool(&site.stores.primary, 16);
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool)
        .await
        .unwrap();
    let journal =
        |db: &str| rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(db, 8), &primary);
    let authority = Counting::new(journal(&site.stores.authority).await.unwrap());
    let evidence = Counting::new(journal(&site.stores.evidence).await.unwrap());
    let counted = Counting::new(primary.clone());
    let settings = rtk_broker::federation::FederationSettings {
        listen: site.address(),
        identity: site.cert.identity(),
        peers,
    };
    let broker = env
        .run(
            counted.clone(),
            authority.clone(),
            evidence.clone(),
            options,
            true,
            site.seed,
            &site.stores.state,
            Some(settings),
        )
        .await
        .unwrap();
    (broker, counted, authority, evidence)
}

impl<S: PrimaryStore> PrimaryStore for Counting<S> {
    type Txn = S::Txn;

    async fn primary_durability(&self) -> StoreResult<rtk_store::Durability> {
        self.inner.primary_durability().await
    }

    fn claims_since(
        &self,
        since: Timestamp,
    ) -> impl Future<Output = StoreResult<Vec<(SpaceId, SeqClaim)>>> + Send {
        self.inner.claims_since(since)
    }

    fn ensure_space(&self, space: SpaceId) -> impl Future<Output = StoreResult<()>> + Send {
        self.inner.ensure_space(space)
    }

    fn generation(&self, space: SpaceId) -> impl Future<Output = StoreResult<Generation>> + Send {
        self.inner.generation(space)
    }

    async fn advance_generation(
        &self,
        space: SpaceId,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        let stall = self
            .generation_stall
            .lock()
            .unwrap()
            .take_if(|pending| pending.scope == Scope::Space(space));
        if let Some(stall) = stall {
            // The audit collector can read the same page as the actor.
            // Only the actor that acquired the lease should stop there.
            *self.generation_task.lock().unwrap() = Some(tokio::task::id());
            let _ = stall.observed.send(());
            let _ = stall.released.await;
        }
        if let Some((target, barrier)) = &self.fence
            && space == *target
        {
            tokio::time::timeout(super::WAIT, barrier.wait())
                .await
                .expect("both actors observed the generation");
        }
        self.inner
            .advance_generation(space, generation, holder)
            .await
    }

    async fn read_space_from(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
    ) -> StoreResult<Vec<SequencedItem>> {
        self.reads
            .lock()
            .unwrap()
            .push((Scope::Space(space), from.0));
        let delay = self.page_delays.lock().unwrap().get(&space).cloned();
        if let Some(delay) = delay
            && delay.from == from
            && delay.max == max
        {
            let _place = delay
                .places
                .try_acquire()
                .expect("too many concurrent reads");
            tokio::time::sleep(delay.delay).await;
        }
        let before = self
            .page_stall
            .lock()
            .unwrap()
            .take_if(|s| s.before && s.space == space && s.from == from);
        if let Some(stall) = before {
            let _ = stall.observed.send(());
            let _ = stall.released.await;
        }
        let page = self.inner.read_space_from(space, from, max).await?;
        let actor = *self.generation_task.lock().unwrap();
        let stall = self.page_stall.lock().unwrap().take_if(|s| {
            !s.before
                && s.space == space
                && s.from == from
                && actor.is_none_or(|id| Some(id) == tokio::task::try_id())
        });
        if let Some(stall) = stall {
            let _ = stall.observed.send(());
            let _ = stall.released.await;
        }
        Ok(page)
    }

    async fn read_register(&self, space: SpaceId, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        {
            let mut failure = self.register_failure.lock().unwrap();
            if *failure == Some(space) {
                failure.take();
                return Err(StoreError::Refused(Outcome::JournalUnavailable));
            }
        }
        let stall = {
            let mut stalls = self.register_stall.lock().unwrap();
            stalls
                .iter()
                .position(|s| s.space == space)
                .map(|i| stalls.remove(i))
        };
        let value = self.inner.read_register(space, key).await;
        if let Some(stall) = stall {
            let _ = stall.observed.send(());
            let _ = stall.released.await;
        }
        value
    }

    async fn read_cursor(&self, space: SpaceId, recipient: DeviceId) -> StoreResult<Option<Seq>> {
        self.inner.read_cursor(space, recipient).await
    }

    async fn sequenced(&self, space: SpaceId, lease: SequencerLease) -> StoreResult<Self::Txn> {
        if self.refused_fences.lock().unwrap().contains(&space) {
            rtk_env::failpoints::rendezvous("test.fence_unavailable").await;
            return Err(StoreError::Refused(Outcome::JournalUnavailable));
        }
        self.sequenced_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.sequenced(space, lease).await
    }
}

impl<S: JournalApplier> JournalApplier for Counting<S> {
    async fn begin_gap_mark(
        &self,
        space: SpaceId,
        key: DedupKey,
    ) -> StoreResult<(Self::ApplyTxn, Option<Vec<u8>>)> {
        self.inner.begin_gap_mark(space, key).await
    }
    type ApplyTxn = S::ApplyTxn;

    async fn begin_apply(
        &self,
        kind: JournalKind,
        scope: Scope,
        lease: Option<SequencerLease>,
    ) -> StoreResult<Self::ApplyTxn> {
        if let (JournalKind::Authority, Scope::Space(space), Some(lease)) = (kind, scope, lease) {
            let stall = {
                let mut next = self.apply_stall.lock().unwrap();
                next.take_if(|stall| stall.space == space)
            };
            if let Some(stall) = stall {
                let _ = stall.observed.send(lease);
                let _ = stall.released.await;
            }
        }
        let stall = self
            .begin_stall
            .lock()
            .unwrap()
            .take_if(|pending| pending.scope == scope);
        if let Some(stall) = stall {
            let _ = stall.observed.send(());
            let _ = stall.released.await;
        }
        *self.apply_calls.lock().unwrap().entry(scope).or_default() += 1;
        let failed = {
            let mut failure = self.apply_failure.lock().unwrap();
            if let Some(target) = failure.as_mut()
                && target.after == Some(scope)
            {
                target.after = None;
                None
            } else if let Some(target) = failure
                .as_mut()
                .filter(|target| target.after.is_none() && target.scope == scope)
            {
                let result = (target.outcome.clone(), target.observed.take());
                target.remaining -= 1;
                if target.remaining == 0 {
                    *failure = None;
                }
                Some(result)
            } else {
                None
            }
        };
        if let Some((outcome, observed)) = failed {
            if let Some(observed) = observed {
                let _ = observed.send(());
            }
            return Err(StoreError::Refused(outcome));
        }
        let waiter = Waiter::new(&self.begin_waiters, scope);
        let begun = self.inner.begin_apply(kind, scope, lease).await?;
        drop(waiter);
        let stall = self.begun_stall.lock().unwrap().take_if(|(task, pending)| {
            pending.scope == scope && tokio::task::try_id() == Some(*task)
        });
        if let Some((_, stall)) = stall {
            let _ = stall.observed.send(());
            let _ = stall.released.await;
        }
        Ok(begun)
    }

    async fn revocations(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> StoreResult<Vec<(u64, Scope, u64)>> {
        *self.index_reads.lock().unwrap() += 1;
        let _open = self.index_gate.read().await;
        let pace = self.before_page.lock().unwrap().clone();
        if let Some(tx) = pace
            && after.is_some_and(|cursor| cursor > 0)
        {
            let (release, released) = tokio::sync::oneshot::channel();
            if tx.send(release).await.is_ok() {
                let _ = released.await;
            }
        }
        self.inner.revocations(after, limit).await
    }
    fn applied_head(
        &self,
        kind: JournalKind,
        scope: Scope,
    ) -> impl Future<Output = StoreResult<JournalHead>> + Send {
        self.inner.applied_head(kind, scope)
    }

    async fn contains_either(
        &self,
        kind: JournalKind,
        scope: Scope,
        keys: [DedupKey; 2],
    ) -> StoreResult<bool> {
        {
            let mut reads = self.standing_reads.lock().unwrap();
            let last = reads.entry(scope).or_default();
            last.count += 1;
            last.task = tokio::task::try_id();
        }
        if *self.unavailable.lock().unwrap() == Some(scope) {
            return Err(StoreError::Refused(Outcome::JournalUnavailable));
        }
        let found = self.inner.contains_either(kind, scope, keys).await?;
        let stall = self
            .standing_stall
            .lock()
            .unwrap()
            .take_if(|pending| pending.scope == scope);
        if let Some(stall) = stall {
            let _ = stall.observed.send(());
            let _ = stall.released.await;
        }
        Ok(found)
    }

    async fn state(
        &self,
        kind: JournalKind,
        scope: Scope,
        key: DedupKey,
    ) -> StoreResult<Option<Vec<u8>>> {
        self.pause_state(scope, &[key]).await;
        if self.slow_keys.lock().unwrap().contains(&key) {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        self.inner.state(kind, scope, key).await
    }

    async fn states(
        &self,
        kind: JournalKind,
        scope: Scope,
        keys: &[DedupKey],
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        self.pause_state(scope, keys).await;
        self.inner.states(kind, scope, keys).await
    }
}

impl<S: JournalStore> JournalStore for Counting<S> {
    async fn recovery(&self) -> StoreResult<Option<rtk_store::Recovery>> {
        self.inner.recovery().await
    }

    async fn scopes(&self) -> StoreResult<Vec<Scope>> {
        {
            let mut remaining = self.scopes_before_failure.lock().unwrap();
            if let Some(remaining) = remaining.as_mut() {
                if *remaining == 0 {
                    return Err(StoreError::Refused(Outcome::JournalUnavailable));
                }
                *remaining -= 1;
            }
        }
        self.inner.scopes().await
    }

    async fn pending_applications(
        &self,
        after: Option<Scope>,
        limit: usize,
    ) -> StoreResult<Vec<(Scope, Option<u64>)>> {
        self.inner.pending_applications(after, limit).await
    }

    async fn acknowledge_applications(&self, applied: &[(Scope, u64)]) -> StoreResult<()> {
        self.inner.acknowledge_applications(applied).await
    }

    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        self.heads.lock().unwrap().push(scope);
        let stall = {
            let mut stalls = self.head_stall.lock().unwrap();
            let next = stalls.iter().position(|pending| pending.scope == scope);
            next.map(|index| stalls.remove(index))
        };
        if let Some(stall) = stall {
            let _ = stall.observed.send(());
            let _ = stall.released.await;
        }
        if self
            .interrupt_append
            .lock()
            .unwrap()
            .take_if(|v| *v == (scope, true))
            .is_some()
        {
            return Err(StoreError::Unavailable);
        }
        self.inner.head(scope).await
    }

    async fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        if *self.fail_after_fence.lock().unwrap() == Some((scope, true)) {
            return Err(StoreError::Unavailable);
        }
        self.reads.lock().unwrap().push((scope, position));
        let entries = self.inner.read_from(scope, position, max).await?;
        let stall = self
            .read_stall
            .lock()
            .unwrap()
            .take_if(|pending| pending.scope == scope);
        if let Some(stall) = stall {
            let _ = stall.observed.send(());
            let _ = stall.released.await;
        }
        Ok(entries)
    }

    fn find_dedup(
        &self,
        scope: Scope,
        key: DedupKey,
    ) -> impl Future<Output = StoreResult<Option<JournalEntry>>> + Send {
        self.lookups.lock().unwrap().push(scope);
        self.inner.find_dedup(scope, key)
    }

    async fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        self.inner
            .advance_generation(scope, generation, holder)
            .await?;
        let mut failure = self.fail_after_fence.lock().unwrap();
        if *failure == Some((scope, false)) {
            *failure = Some((scope, true));
        }
        Ok(())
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
        if *self.fail_after_fence.lock().unwrap() == Some((scope, true)) {
            return Err(StoreError::Unavailable);
        }
        if matches!(scope, Scope::Space(_)) {
            // The caller already owns the apply fence, including the PG row lock.
            rtk_env::failpoints::rendezvous("broker.space_journal_append").await;
        }
        let outcome = self
            .inner
            .append_cas(scope, position, lease, prev_hash, dedup_key, body)
            .await?;
        {
            let mut interrupt = self.interrupt_append.lock().unwrap();
            if *interrupt == Some((scope, false)) {
                *interrupt = Some((scope, true));
                return Err(StoreError::CommitUnknown);
            }
        }
        let stall = self
            .appended_stall
            .lock()
            .unwrap()
            .take_if(|pending| pending.scope == scope);
        if let Some(stall) = stall {
            let _ = stall.observed.send(());
            stall
                .released
                .await
                .map_err(|_| StoreError::CommitUnknown)?;
        }
        Ok(outcome)
    }

    async fn put_beside(
        &self,
        scope: Scope,
        name: rtk_store::Beside,
        bytes: Vec<u8>,
    ) -> StoreResult<()> {
        self.inner.put_beside(scope, name, bytes).await
    }
    async fn beside(
        &self,
        scope: Scope,
        names: Vec<rtk_store::Beside>,
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        self.inner.beside(scope, names).await
    }
    async fn forget_beside(&self, scope: Scope, names: Vec<rtk_store::Beside>) -> StoreResult<()> {
        self.inner.forget_beside(scope, names).await
    }
    fn qualification(&self) -> Qualification {
        if self.independent {
            Qualification::Independent {
                kind: IndependentKind::PostgresSynchronous,
            }
        } else {
            self.inner.qualification()
        }
    }
}

/// Simulate independent journal custody for a restore drill. Only the
/// primary is rolled back. Both journal implementations, the signed
/// witness proof, replay and all reads and writes are real.
pub async fn restore_files(
    env: &Env,
    stores: &super::Stores,
    space: SpaceId,
    mut options: Start,
) -> rtk_broker::BrokerResult<TestBroker> {
    options.restored = true;
    let head = env
        .journal_head(super::Db::Authority, Scope::Space(space))
        .await;
    options.witnessed = Some(super::witnessed(&[head], &super::log_key(7)));
    if let Some(pg) = &env.pg {
        use rtk_store_pg::{PostgresJournalStore, PostgresPrimaryStore};
        let primary = PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 16))
            .await
            .unwrap();
        let authority = PostgresJournalStore::from_pool(pg.pool(&stores.authority, 8), &primary)
            .await
            .unwrap();
        let evidence = PostgresJournalStore::from_pool(pg.pool(&stores.evidence, 8), &primary)
            .await
            .unwrap();
        env.run(
            Counting::new(primary),
            Counting::independent(authority),
            Counting::independent(evidence),
            options,
            true,
            env.seed,
            &stores.state,
            None,
        )
        .await
    } else {
        let primary = SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap();
        let authority = SqliteJournalStore::open(env.path(&stores.authority)).unwrap();
        let evidence = SqliteJournalStore::open(env.path(&stores.evidence)).unwrap();
        env.run(
            Counting::new(primary),
            Counting::independent(authority),
            Counting::independent(evidence),
            options,
            false,
            env.seed,
            &stores.state,
            None,
        )
        .await
    }
}
