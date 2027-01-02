//! What a poster to a drop box is told (PRD §13.4, §13.5, §13.9), through a real broker over TLS:
//! "not found" is a verdict on the deposit or its link and nothing else, "busy" says that nothing
//! was queued, "pending" that it may have been, and whoever does not hold the box's credential is
//! answered the same for every link ID.
//!
//! The failpoints and the limits are the process's, so one scenario runs at a time.
#![cfg(all(feature = "gateway-links", feature = "postgres"))]
mod common;
#[path = "support/live_links.rs"]
mod live_links;

use common::*;
use live_links::{call, make_box, url};
use rtk_broker::wire::{PolicyChange, RevokeSubmit};
use rtk_env::failpoints::{self, Action};
use rtk_links::{
    LinkLevel,
    deposits::{
        self, DepositAccept, DepositFetch, DepositHead, DepositPoll, DepositResult, DepositTask,
        PENDING_CONTENT, SecretDepositSubmission,
    },
    dropbox::{Deposit, DepositAcceptance, DepositCredential, OpenedDropBox, open_box},
    endpoint::{self, LinkInfo, LinkQuery},
    machine::Declaration,
};
use rtk_proto::{BrokerId, RevocationId, RevocationTarget, Scope, Signed, Statement};
use rtk_store::JournalStore;
use rtk_types::{Generation, LinkId, Outcome, SpaceId};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

on_both! {
    a_stranger_wakes_no_space => stranger_wakes_nothing;
    a_space_that_cannot_load_is_busy_for_its_holder_only => space_cannot_load;
    faults_around_the_deposit => faults;
    an_upload_that_never_arrived_is_busy_for_every_link => uploads;
    a_log_that_cannot_be_read_says_nothing_about_a_depositor => unreadable_log;
    a_deposit_of_a_revoked_depositor_stands => revoked_depositor;
}

/// The receiver of a drop box, connected to its broker, and what a poster got out of the box.
struct DropBox {
    space: SpaceId,
    receiver: Identity,
    declaration: Declaration,
    opened: OpenedDropBox,
}

fn offers() -> Vec<rtk_types::CapabilityId> {
    vec!["link.l1".parse().unwrap()]
}

impl DropBox {
    async fn new(
        env: &Env,
        broker: (std::net::SocketAddr, BrokerId),
        receiver: &Identity,
        secret: bool,
    ) -> (Self, Client) {
        let mut client = Client::connect_offering(broker.0, &env.ca, receiver, &offers()).await;
        let space = create_space(&mut client).await;
        let stores = Stores::main(env);
        let (creation, declaration, fragment) = match env.backend {
            Backend::Sqlite => {
                let evidence =
                    rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap();
                attempt(&evidence, space, receiver, broker.1, secret).await
            }
            Backend::Postgres => {
                let pg = env.pg.as_ref().unwrap();
                let primary =
                    rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 2))
                        .await
                        .unwrap();
                let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                    pg.pool(&stores.evidence, 2),
                    &primary,
                )
                .await
                .unwrap();
                attempt(&evidence, space, receiver, broker.1, secret).await
            }
        };
        let created = call::<LinkId>(
            &mut client,
            LinkLevel::L1,
            endpoint::CREATE,
            rtk_codec::to_vec(&creation).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(created, declaration.link);
        let served = Https::new(broker.0, &env.ca)
            .request("GET", &url(created), Vec::new(), &[])
            .await;
        assert_eq!(served.status, 200);
        let certificate = &receiver.certificate.statement;
        let opened = open_box(&served.body, &fragment, None, certificate, created).unwrap();
        let made = Self {
            space,
            receiver: receiver.clone(),
            declaration,
            opened,
        };
        (made, client)
    }

    fn sealed(&self, content: &[u8]) -> Vec<u8> {
        self.opened.seal_external(content).unwrap().ciphertext
    }

    /// What `depositor` sends to put `value` into this secret box.
    fn secret(&self, depositor: &Identity, value: &[u8]) -> Vec<u8> {
        let receiver = self.declaration.receiver.as_ref().unwrap();
        let key: rtk_crypto::ClassicAgeRecipient = receiver.age_recipient.parse().unwrap();
        let ciphertext = age::encrypt(&key, value).unwrap();
        let deposit =
            Deposit::from_custodian(&self.declaration, depositor.principal, ciphertext).unwrap();
        let authorization = deposit
            .authorize(&depositor.certificate.statement, &depositor.key)
            .unwrap();
        rtk_codec::to_vec(&SecretDepositSubmission {
            home: None,
            deposit,
            authorization,
            introduction: Default::default(),
        })
        .unwrap()
    }

    /// The three posts of `body` that have to be told apart by the credential alone: the holder's,
    /// and a stranger's to the box and to a link that does not exist.
    async fn posts(&self, https: &Https, body: &[u8]) -> [Reply; 3] {
        let (link, nowhere) = (self.declaration.link, LinkId::from_bytes(random16()));
        let stranger = stranger();
        [
            post(https, link, &self.opened.credential, body).await,
            post(https, link, &stranger, body).await,
            post(https, nowhere, &stranger, body).await,
        ]
    }

    async fn op<S, T>(&self, client: &mut Client, op: &str, statement: S) -> T
    where
        S: Statement + serde::Serialize,
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        let signed = Signed::sign(statement, &self.receiver.key).unwrap();
        call(
            client,
            LinkLevel::L1,
            op,
            rtk_codec::to_vec(&signed).unwrap(),
        )
        .await
        .unwrap()
    }

    async fn waiting(&self, client: &mut Client) -> Vec<DepositHead> {
        let poll = DepositPoll { space: self.space };
        self.op(client, deposits::POLL, poll).await
    }

    /// The one deposit that waits, once there is one.
    async fn arrived(&self, client: &mut Client) -> DepositHead {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            if let [head] = self.waiting(client).await[..] {
                return head;
            }
            assert!(tokio::time::Instant::now() < deadline, "nothing arrived");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn accept(&self, client: &mut Client, head: DepositHead) {
        let fetch = DepositFetch {
            space: self.space,
            link: head.link,
            task: head.id,
        };
        let task: DepositTask = self.op(client, deposits::FETCH, fetch).await;
        let certificate = &self.receiver.certificate.statement;
        let acceptance = DepositAcceptance::of(&task.deposit, certificate).unwrap();
        let accept = DepositAccept {
            space: self.space,
            link: head.link,
            task: head.id,
            acceptance: Signed::sign(acceptance, &self.receiver.key).unwrap(),
        };
        let result: DepositResult = self.op(client, deposits::ACCEPT, accept).await;
        assert!(matches!(result, DepositResult::Redeemed { .. }));
    }

    async fn redemptions(&self, client: &mut Client) -> u32 {
        let query = LinkQuery {
            space: self.space,
            link: self.declaration.link,
        };
        let info: LinkInfo = self.op(client, endpoint::GET, query).await;
        info.redemptions
    }

    /// Post `body` to `https` with the box's credential, in a task of its own.
    fn posting(&self, https: Https, body: Vec<u8>) -> tokio::task::JoinHandle<Reply> {
        let link = self.declaration.link;
        let authorization = authorization(&self.opened.credential);
        tokio::spawn(async move {
            https
                .request("POST", &url(link), body, &[authorization])
                .await
        })
    }
}

async fn attempt<J: JournalStore>(
    evidence: &J,
    space: SpaceId,
    receiver: &Identity,
    broker: BrokerId,
    secret: bool,
) -> (
    Signed<rtk_links::wire::CreateRequest>,
    Declaration,
    rtk_links::urls::Fragment,
) {
    evidence
        .advance_generation(Scope::Space(space), Generation(1), broker)
        .await
        .unwrap();
    make_box(evidence, space, receiver, broker, secret).await
}

fn stranger() -> DepositCredential {
    DepositCredential::generate(&mut rtk_crypto::OsRng)
}

fn authorization(credential: &DepositCredential) -> (&'static str, String) {
    let bearer = credential.expose_for_redemption();
    ("authorization", format!("Bearer {}", bearer.as_str()))
}

async fn post(https: &Https, link: LinkId, credential: &DepositCredential, body: &[u8]) -> Reply {
    https
        .request(
            "POST",
            &url(link),
            body.to_vec(),
            &[authorization(credential)],
        )
        .await
}

/// A status, the headers that may differ and the body.
type Seen<'a> = (u16, Vec<(String, Vec<u8>)>, &'a [u8]);

/// Everything a poster can tell two answers apart by.
fn seen(reply: &Reply) -> Seen<'_> {
    let mut headers: Vec<_> = reply
        .headers
        .iter()
        .filter(|(name, _)| *name != http::header::DATE)
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect();
    headers.sort();
    (reply.status, headers, &reply.body)
}

#[track_caller]
fn assert_busy(reply: &Reply) {
    assert_eq!(reply.status, 503);
    assert!(reply.headers.contains_key("retry-after"));
}

#[track_caller]
fn assert_pending(reply: &Reply) {
    assert_eq!(reply.status, 200);
    assert_eq!(reply.headers["content-type"], PENDING_CONTENT);
}

/// The holder is told that the box is busy, and nobody else that there is one.
#[track_caller]
fn assert_busy_for_the_holder_only([holder, stranger, nowhere]: &[Reply; 3]) {
    assert_eq!(stranger.status, 404);
    assert_eq!(seen(stranger), seen(nowhere));
    assert_busy(holder);
}

/// Nobody's credential was judged, so everybody is told the same.
#[track_caller]
fn assert_same_busy([holder, stranger, nowhere]: &[Reply; 3]) {
    assert_eq!(holder.status, 503);
    assert_eq!(seen(holder), seen(stranger));
    assert_eq!(seen(holder), seen(nowhere));
}

async fn generation(env: &Env, space: SpaceId) -> i64 {
    env.query_count(
        Db::Primary,
        "SELECT generation FROM sequencer WHERE space_id = $1",
        &[SqlParam::Bytes(space.as_bytes().to_vec())],
    )
    .await
}

/// Two brokers on one deployment, of which the other one holds the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_box_another_broker_serves_is_busy_for_its_holder_only() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let pg = env.pg.as_ref().unwrap();
    let lease = format!(
        "[lease]\ncoordinator = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\nttl_ms = 5000\n",
        pg.conninfo(&pg.leases)
    );
    let a = Process::spawn(&write_config(&env, &env.path("a"), &lease), None, false).await;
    let b = Process::spawn(&write_config(&env, &env.path("b"), &lease), None, false).await;
    let seed: [u8; 32] = std::fs::read(env.path("a").join("broker.seed"))
        .unwrap()
        .try_into()
        .unwrap();
    let id = rtk_broker::BrokerKeys::from_seed(&seed, "rtk.broker.kt")
        .unwrap()
        .broker_id();
    let alice = env.org.identity();
    let (made, mut client) = DropBox::new(&env, (a.addr, id), &alice, false).await;
    let body = made.sealed(b"to whoever serves it");

    let replies = made.posts(&Https::new(b.addr, &env.ca), &body).await;
    assert_busy_for_the_holder_only(&replies);
    assert!(made.waiting(&mut client).await.is_empty());

    let taken = made.posting(Https::new(a.addr, &env.ca), body);
    let head = made.arrived(&mut client).await;
    made.accept(&mut client, head).await;
    assert_eq!(made.redemptions(&mut client).await, 1);
    taken.abort();
    client.close().await;
    a.stop().await;
    b.stop().await;
}

async fn stranger_wakes_nothing(env: Env) {
    let _turn = ONE_AT_A_TIME.lock().await;
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let (made, client) = DropBox::new(&env, (broker.addr, broker.id), &alice, false).await;
    client.close().await;
    broker.stop().await;

    let broker = env.start(Start::default()).await;
    let https = Https::new(broker.addr, &env.ca);
    let before = generation(&env, made.space).await;
    let link = made.declaration.link;
    let refused = post(&https, link, &stranger(), b"let me in").await;
    assert_eq!(refused.status, 404);
    assert_eq!(generation(&env, made.space).await, before);
    // The holder's does wake it: what is no age file is refused by a look at the box.
    let refused = post(&https, link, &made.opened.credential, b"no age file").await;
    assert_eq!(refused.status, 404);
    assert!(generation(&env, made.space).await > before);

    // A stale index points at a space that this deployment no longer has.
    // Unlike a failed load, a successful negative lookup is a verdict.
    let absent = SpaceId::from_bytes(random16());
    let encoded = |space| SqlParam::Bytes(rtk_codec::to_vec(&space).unwrap());
    let changed = env
        .execute(
            Db::Primary,
            "UPDATE journal_state SET value = $1 WHERE value = $2",
            &[encoded(absent), encoded(made.space)],
        )
        .await;
    assert!(changed >= 2);
    let [holder, wrong, missing] = made.posts(&https, &made.sealed(b"no receiver")).await;
    assert_eq!(holder.status, 404);
    assert_eq!(seen(&holder), seen(&wrong));
    assert_eq!(seen(&holder), seen(&missing));
    broker.stop().await;
}

async fn space_cannot_load(env: Env) {
    let _turn = ONE_AT_A_TIME.lock().await;
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let (made, mut client) = DropBox::new(&env, (broker.addr, broker.id), &alice, false).await;
    let body = made.sealed(b"while nothing can be applied");
    // An authority event is committed to the journal, and nothing can apply it.
    failpoints::set("journal.after_domain_write", Action::Error);
    let mut policy = rtk_broker::SpacePolicy::new_private(alice.principal);
    policy.generation = Generation(2);
    let change = PolicyChange {
        space: made.space,
        policy,
    };
    assert_eq!(
        refused(&client.call(&change).await),
        Outcome::JournalUnavailable
    );
    let https = Https::new(broker.addr, &env.ca);
    let loaded = made.posts(&https, &body).await;
    client.close().await;
    broker.stop().await;
    // A broker that cannot repair its journals at its start serves nobody.
    let broker = env.start(Start::default()).await;
    let closed = made.posts(&Https::new(broker.addr, &env.ca), &body).await;
    broker.stop().await;
    failpoints::remove("journal.after_domain_write");
    // One that serves, and cannot load this space, whose tables cannot be read.
    let broker = env.start(Start::default()).await;
    let https = Https::new(broker.addr, &env.ca);
    let rename = async |from: &str, to: &str| {
        let rename = format!("ALTER TABLE {from} RENAME TO {to}");
        env.execute(Db::Primary, &rename, &[]).await;
    };
    rename("registers", "registers_away").await;
    let unloaded = made.posts(&https, &body).await;
    rename("registers_away", "registers").await;
    assert_busy_for_the_holder_only(&loaded);
    assert_same_busy(&closed);
    assert_busy_for_the_holder_only(&unloaded);

    let mut client = Client::connect_offering(broker.addr, &env.ca, &alice, &offers()).await;
    assert!(made.waiting(&mut client).await.is_empty());
    let taken = made.posting(https, body);
    made.arrived(&mut client).await;
    taken.abort();
    client.close().await;
    broker.stop().await;
}

async fn faults(env: Env) {
    let _turn = ONE_AT_A_TIME.lock().await;
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let (made, mut client) = DropBox::new(&env, (broker.addr, broker.id), &alice, false).await;
    let https = Https::new(broker.addr, &env.ca);
    let body = made.sealed(b"once");

    // The look that proves the credential fails: nobody's credential is judged.
    failpoints::set("broker.deposit_credential", Action::Error);
    let unproven = made.posts(&https, &body).await;
    failpoints::remove("broker.deposit_credential");
    assert_same_busy(&unproven);
    assert!(made.waiting(&mut client).await.is_empty());

    // Keep the real credential index inaccessible past the lookup window.
    // All three replies must arrive before unlocking, with nothing left to commit.
    if let Some(pg) = &env.pg {
        let pool = pg.pool(&pg.primary, 1);
        let mut db = pool.get().await.unwrap();
        let lock = db.transaction().await.unwrap();
        lock.batch_execute("LOCK TABLE journal_state IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
        let blocked = tokio::time::timeout(Duration::from_secs(4), made.posts(&https, &body))
            .await
            .expect("the index lock cannot hold a reply");
        assert_same_busy(&blocked);
        lock.rollback().await.unwrap();
        assert!(made.waiting(&mut client).await.is_empty());
    }

    // Nobody knows whether the commit happened. The same post again is the same deposit.
    failpoints::set("links.after_deposit_commit", Action::Error);
    let doubtful = post(
        &https,
        made.declaration.link,
        &made.opened.credential,
        &body,
    )
    .await;
    failpoints::remove("links.after_deposit_commit");
    assert_pending(&doubtful);
    let again = made.posting(https, body);
    let head = made.arrived(&mut client).await;
    made.accept(&mut client, head).await;
    assert_eq!(made.redemptions(&mut client).await, 1);
    assert!(made.waiting(&mut client).await.is_empty());
    again.abort();
    client.close().await;
    broker.stop().await;
}

/// Send `sent` as the start of a post to `link`.
async fn start_post(
    env: &Env,
    address: std::net::SocketAddr,
    link: LinkId,
    credential: &DepositCredential,
    sent: &str,
) -> Tls {
    let mut stream = tls_connect(address, &env.ca).await;
    let (name, value) = authorization(credential);
    let head = format!(
        "POST {} HTTP/1.1\r\nhost: localhost\r\n{name}: {value}\r\n{sent}",
        url(link)
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream
}

/// The answer without its date, once the broker closed the connection after it.
async fn answered(mut stream: Tls) -> String {
    let mut response = Vec::new();
    tokio::time::timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .expect("the connection closes")
        .ok();
    let response = String::from_utf8(response).unwrap();
    let lines = response.split("\r\n");
    lines
        .filter(|line| !line.to_ascii_lowercase().starts_with("date:"))
        .collect::<Vec<_>>()
        .join("\n")
}

const MAX_BODY: usize = 256 * 1024;

async fn uploads(env: Env) {
    let _turn = ONE_AT_A_TIME.lock().await;
    let alice = env.org.identity();
    let start = |idle_timeout_ms| Start {
        limits: rtk_broker::config::Limits {
            compute_threads: 2,
            idle_timeout_ms,
            max_body_bytes: MAX_BODY,
            ..Default::default()
        },
        ..Start::default()
    };
    let half = "content-length: 1000\r\n\r\nhalf of it";
    let broker = env.start(start(1_000)).await;
    let (made, client) = DropBox::new(&env, (broker.addr, broker.id), &alice, false).await;
    client.close().await;
    let holder = &made.opened.credential;
    let targets = [
        (made.declaration.link, holder),
        (LinkId::from_bytes(random16()), holder),
    ];
    // It stalls.
    let mut answers = Vec::new();
    for (link, credential) in targets {
        answers.push(answered(start_post(&env, broker.addr, link, credential, half).await).await);
    }
    // It is no valid body, which nobody could read.
    let broken = "transfer-encoding: chunked\r\n\r\nno length\r\n";
    for (link, credential) in targets {
        answers.push(answered(start_post(&env, broker.addr, link, credential, broken).await).await);
    }
    // One that is too large is refused for what it is.
    let large = format!(
        "content-length: {}\r\n\r\n{}",
        MAX_BODY + 1,
        "x".repeat(MAX_BODY + 1)
    );
    for (link, credential) in targets {
        let stream = start_post(&env, broker.addr, link, credential, &large).await;
        assert!(answered(stream).await.starts_with("HTTP/1.1 404"));
    }
    broker.stop().await;
    // The broker stops under it.
    let broker = env.start(start(60_000)).await;
    let mut streams = Vec::new();
    for (link, credential) in targets {
        streams.push(start_post(&env, broker.addr, link, credential, half).await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_, stopped) = tokio::join!(
        broker.stop(),
        futures::future::join_all(streams.into_iter().map(answered))
    );
    answers.extend(stopped);
    for answer in &answers {
        assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
        assert!(answer.to_ascii_lowercase().contains("\nretry-after: "));
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[2], answers[3]);
    assert_eq!(answers[4], answers[5]);
}

/// The broker's transparency log shows the principal with these `devices`.
async fn show_in_log(broker: &TestBroker, devices: &[&Identity]) {
    let certificates: Vec<_> = devices.iter().map(|device| &device.certificate).collect();
    let principal = devices[0].principal;
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(principal),
            kt_entry_of(principal, &devices[0].credential, &certificates),
        )
        .await;
}

async fn unreadable_log(env: Env) {
    let _turn = ONE_AT_A_TIME.lock().await;
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let (made, mut client) = DropBox::new(&env, (broker.addr, broker.id), &alice, true).await;
    let depositor = env.org.identity();
    show_in_log(&broker, &[&depositor]).await;
    let body = made.secret(&depositor, b"signed by somebody");
    failpoints::set("kt.lookup", Action::Error);
    let https = Https::new(broker.addr, &env.ca);
    let unread = made.posting(https, body.clone()).await.unwrap();
    failpoints::remove("kt.lookup");
    assert_busy(&unread);
    assert!(made.waiting(&mut client).await.is_empty());
    let taken = made.posting(Https::new(broker.addr, &env.ca), body);
    made.arrived(&mut client).await;
    taken.abort();
    client.close().await;
    broker.stop().await;
}

async fn revoked_depositor(env: Env) {
    let _turn = ONE_AT_A_TIME.lock().await;
    let broker = env.start(Start::default()).await;
    let alice = env.org.identity();
    let (made, mut client) = DropBox::new(&env, (broker.addr, broker.id), &alice, true).await;
    let laptop = env.org.identity();
    let phone = env.org.device_of(laptop.principal);
    show_in_log(&broker, &[&laptop, &phone]).await;
    let secret = |value: &[u8]| made.secret(&phone, value);
    let https = || Https::new(broker.addr, &env.ca);
    let (redeemed, waiting) = (secret(b"redeemed"), secret(b"waiting"));
    let first = made.posting(https(), redeemed.clone());
    let head = made.arrived(&mut client).await;
    made.accept(&mut client, head).await;
    let second = made.posting(https(), waiting.clone());
    let head = made.arrived(&mut client).await;
    first.abort();
    second.abort();

    let mut owner = Client::connect(broker.addr, &env.ca, &laptop).await;
    let revoke = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: phone.principal,
            device: phone.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(&owner.call(&revoke).await).unwrap();
    owner.close().await;

    let (link, credential) = (made.declaration.link, &made.opened.credential);
    let new = post(&https(), link, credential, &secret(b"new")).await;
    assert_eq!(new.status, 404);
    // Neither has a receipt yet, so both posters wait, until the broker stops under them.
    let repeats = [redeemed, waiting].map(|body| made.posting(https(), body));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(made.waiting(&mut client).await, [head]);
    assert_eq!(made.redemptions(&mut client).await, 1);
    client.close().await;
    broker.stop().await;
    for repeat in repeats {
        assert_pending(&repeat.await.unwrap());
    }
}
