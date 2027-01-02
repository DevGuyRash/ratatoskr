//! Who redeems a ticket, its creator, and a store with a clock of its own.
use super::{
    NOW, activate, certificate, creator, device, facts, id, pool, ready_facts, signer, space, spec,
};
use rtk_crypto::{ComputePool, KeyClass, SeededRng, SigningKey};
use rtk_env::{Clock as _, ManualClock};
use rtk_links::{
    LinkLevel, LinkVerb, linkbox, machine::*, serving::*, ticket, tickets, urls, wire,
};
use rtk_proto::{KeyPackageRef, Signed};
use rtk_store::{
    JournalApplier, JournalStore, PrimaryStore, SequencerLease, SqliteJournalStore,
    SqlitePrimaryStore,
};
use rtk_types::*;
use std::sync::{Arc, LazyLock};

pub type Store<'a, P = SqlitePrimaryStore, J = SqliteJournalStore> = LinkStore<'a, P, J>;

/// What a store of tickets stands on.
pub struct World<P = SqlitePrimaryStore, J = SqliteJournalStore> {
    pub primary: P,
    journal: J,
    lease: SequencerLease,
    pub clock: ManualClock,
}
impl World {
    pub async fn in_memory() -> Self {
        let primary = SqlitePrimaryStore::in_memory().unwrap();
        Self::open(primary, SqliteJournalStore::in_memory().unwrap(), 1).await
    }
}
impl<P: PrimaryStore + JournalApplier, J: JournalStore> World<P, J> {
    /// The broker's `start`-th start with these stores.
    pub async fn open(primary: P, journal: J, start: u64) -> Self {
        let holder = rtk_proto::BrokerId::from_bytes([1; 32]);
        let lease = SequencerLease::new(Generation(start), holder);
        let scope = rtk_proto::Scope::Space(space());
        let advanced = primary.advance_generation(space(), lease.generation, holder);
        advanced.await.unwrap();
        let advanced = journal.advance_generation(scope, lease.generation, holder);
        advanced.await.unwrap();
        let clock = ManualClock::new(NOW);
        Self {
            primary,
            journal,
            lease,
            clock,
        }
    }
    pub fn store(&self) -> Store<'_, P, J> {
        LinkStore {
            primary: &self.primary,
            authority: &self.journal,
            space: space(),
            lease: self.lease,
            restore: &rtk_store::RestoreDecision::Serve,
            clock: &self.clock,
            apply: apply_authority::<P::ApplyTxn>,
        }
    }
    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }
    /// Revoke `link` as the broker does for its creator, also when it is used up.
    pub async fn revoke(&self, link: LinkId) {
        let store = self.store();
        let event = rtk_proto::AuthorityEvent::LinkEnded {
            space: space(),
            link,
            end: rtk_proto::LinkEnd::Revoked,
        };
        rtk_store::commit_authority_event(
            store.primary,
            store.authority,
            store.lease,
            &event,
            |_| Box::pin(async { Ok(()) }),
            &store.apply,
        )
        .await
        .unwrap();
    }
    /// Run `body` in a bound of the test's own, as the broker sets one around a request.
    pub async fn within<T>(&self, body: impl std::future::Future<Output = T>) -> T {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        rtk_links::serving::lookup_until(deadline, body)
            .await
            .expect("nothing about a ticket waits inside the store")
    }
}

/// The threads that sign and verify, for every store of a test's process.
fn compute() -> &'static Arc<ComputePool> {
    static POOL: LazyLock<Arc<ComputePool>> = LazyLock::new(pool);
    &POOL
}

/// A redeemer of the test's link.
pub struct Guest(pub SigningKey, u8);
impl Guest {
    pub fn new(n: u8) -> Self {
        let mut rng = SeededRng::from_u64(n.into());
        Self(SigningKey::generate(&mut rng, KeyClass::Device), n)
    }
    /// Its redemption, for a join with the KeyPackage `package`.
    pub fn redemption(&self, link: LinkId, package: Option<u8>) -> Signed<ticket::Redemption> {
        self.nth(link, package, 0)
    }
    /// The one it makes as its `nth`, so many milliseconds later.
    pub fn nth(&self, link: LinkId, package: Option<u8>, nth: u8) -> Signed<ticket::Redemption> {
        let made_at = NOW.saturating_add(DurationMs::from_millis(nth.into()));
        let (principal, device) = (
            PrincipalId::from_bytes([self.1; 16]),
            DeviceId::from_bytes([self.1; 16]),
        );
        let package = package.map(|n| KeyPackageRef([n; 32]));
        ticket::Redemption::sign(
            link,
            principal,
            device,
            package,
            made_at,
            &self.0,
            &mut SeededRng::from_u64(u64::from(self.1) + 1000 + u64::from(nth)),
        )
        .unwrap()
    }
}
/// The link of a test and what its box holds.
pub struct Ticket(pub Declaration, pub ticket::TicketCredential);
pub async fn ticket<P: PrimaryStore + JournalApplier, J: JournalStore>(
    store: &Store<'_, P, J>,
    n: u8,
    verb: LinkVerb,
) -> Ticket {
    let mut spec = spec(n, LinkLevel::L1, verb);
    spec.expiry = Some(NOW.saturating_add(DurationMs::from_days(3)));
    issue(store, spec).await
}
pub async fn issue<P: PrimaryStore + JournalApplier, J: JournalStore>(
    store: &Store<'_, P, J>,
    spec: CreateSpec,
) -> Ticket {
    let n = spec.id.as_bytes()[0];
    let (link, _) = activate(spec);
    let declaration = link.declaration().clone();
    let sealed = ticket::seal_box(
        &declaration,
        &urls::Fragment::generate(rtk_net::Origin::parse("https://broker.example").unwrap()),
        None,
        linkbox::Provenance {
            link: id(n),
            creator: creator(),
            device: device(),
            created_at: NOW,
            source_label: ConfidentialityLabel::Sealed,
            level: LinkLevel::L1,
            view_kind: None,
            content_digest: [0; 32],
        },
        b"",
        &signer(),
        &mut SeededRng::from_u64(n.into()),
    );
    let row = NewLink::ticket(link, sealed.unwrap()).unwrap();
    store.create(row, vec![1]).await.unwrap();
    let credential =
        ticket::TicketCredential::issue(&declaration, &mut SeededRng::from_u64(n.into())).unwrap();
    Ticket(declaration, credential)
}
impl Ticket {
    pub async fn reserve<P: PrimaryStore + JournalApplier, J: JournalStore>(
        &self,
        store: &Store<'_, P, J>,
        redemption: &Signed<ticket::Redemption>,
    ) -> Result<tickets::Reservation, Outcome> {
        let submission = tickets::TicketSubmission::new(
            &self.1,
            redemption.clone(),
            b"claim".to_vec(),
            &mut SeededRng::from_u64(75),
        )
        .unwrap();
        let facts = ready_facts(&facts());
        let answer = store.reserve_ticket(submission, IpClass::Public, facts, compute());
        answer.await.map_err(|error| error.outcome())
    }
    /// The answer to `from`, which asks for the use `redemption` holds.
    pub async fn consume<P: PrimaryStore + JournalApplier, J: JournalStore>(
        &self,
        store: &Store<'_, P, J>,
        redemption: &Signed<ticket::Redemption>,
        from: (DeviceId, &SigningKey),
    ) -> Result<(), Outcome> {
        self.consume_while(store, (redemption, 0), from, facts())
            .await
    }
    /// The answer to the creator, whose request is about the reservation `turn` of `redemption`.
    pub async fn use_turn<P: PrimaryStore + JournalApplier, J: JournalStore>(
        &self,
        store: &Store<'_, P, J>,
        redemption: &Signed<ticket::Redemption>,
        turn: u64,
    ) -> Result<(), Outcome> {
        let from = (device(), &signer());
        self.consume_while(store, (redemption, turn), from, facts())
            .await
    }
    pub async fn consume_while<P: PrimaryStore + JournalApplier, J: JournalStore>(
        &self,
        store: &Store<'_, P, J>,
        (redemption, turn): (&Signed<ticket::Redemption>, u64),
        from: (DeviceId, &SigningKey),
        facts: ActionFacts,
    ) -> Result<(), Outcome> {
        let key = SigningKey::generate(&mut SeededRng::from_u64(4), KeyClass::Broker);
        let broker = BrokerSigner {
            id: store.lease.holder,
            key: &key,
            compute: compute().clone(),
        };
        let consume = wire::ConsumeTicket {
            device: from.0,
            space: space(),
            redemption: redemption.statement.clone(),
            expiry: self.0.expiry,
            declaration_digest: rtk_proto::tagged_digest("ratatoskr.link.grant/1", &self.0)
                .unwrap(),
            turn,
        };
        let consume = Signed::sign(consume, from.1).unwrap();
        let certificate = rtk_proto::DeviceCertificate {
            device: from.0,
            device_key: from.1.verifying_key(),
            ..certificate()
        };
        let consume = tickets::TicketConsume {
            check_only: false,
            consume,
            reply: None,
        };
        let facts = ready_facts(&facts);
        let answer = store.consume_ticket(consume, certificate, facts, &broker);
        answer.await.map_err(|error| error.outcome())
    }
}

/// The creator lets the device of `redemption` go, for good if `bar`.
pub fn refusal(redemption: &Signed<ticket::Redemption>, bar: bool) -> tickets::TicketRefuse {
    tickets::TicketRefuse {
        bar,
        space: space(),
        redemption: redemption.statement.clone(),
        turn: 0,
    }
}
