//! File declarations and transfers through an actual intermediary (§§3.3, 7.9, 18.7).
mod common;
use common::{
    peers::{PeerCa, Site, wait_peered},
    *,
};
use rtk_broker::{
    blob::{BlobChunk, BlobPut, BlobSeal},
    wire::{Accepted, AuthorityAck, BurnSubmit},
};
use rtk_env::Clock;
use rtk_proto::{BurnRequest, SendAccepted, Signed};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Everything the servers of this program log.
static LOGS: std::sync::LazyLock<Capture> = std::sync::LazyLock::new(|| {
    let logs = Capture::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    logs
});

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protected_file_route() {
    let logs = LOGS.clone();
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let env = Env::new(backend).await.unwrap();
        rtk_testkit::boxed(|| route(env, logs.clone())).await;
    }
}

/// §7.9, §8.3. The server alone ends a file with its message's ceiling: the sender is away from the
/// acceptance on, and what the server keeps never says which message used the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ceiling_ends_a_file_while_its_sender_is_offline() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let env = Env::new(backend).await.unwrap();
        rtk_testkit::boxed(|| ceiling_ends_file(env)).await;
    }
}

async fn ceiling_ends_file(env: Env) {
    use rtk_types::{DurationMs, Outcome, RetentionClass};
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let (sender, reader) = (env.org.identity(), env.org.identity());
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &sender).await;
    let mut b = Client::connect(broker.addr, &env.ca, &reader).await;
    let (space, _) = space_with(&mut a, &mut [&mut b]).await;
    let (chunks, file) = rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, b"brief").unwrap();
    let blob = file.ciphertext_hash;
    let put = BlobPut {
        space,
        blob,
        index: 0,
        chunk: chunks[0].clone(),
        cards: None,
    };
    open_or_refusal::<Accepted>(&a.call(&put).await).unwrap();
    let seal = BlobSeal {
        space,
        blob,
        chunks: 1,
    };
    open_or_refusal::<Accepted>(&a.call(&seal).await).unwrap();
    let stored = env
        .path("state/blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&blob));
    assert!(stored.join("0").exists());
    let ceiling = DurationMs::from_secs(5);
    let header = altered_header(&sender, space, &Spec::text(), b"short-lived", |h| {
        h.retention_class = RetentionClass::new(DurationMs::ZERO, Some(ceiling)).unwrap();
    });
    let mut send = message_with(header, space, 1, b"short-lived");
    attach(&mut a, &mut send, &[(blob, None)], now()).await;
    let accepted = open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
    a.close().await;
    let sent = accepted.annotation.statement;
    let read = read_for(&mut b, sent.message_ref(), blob).await;
    clock.set(
        sent.delivered_at
            .saturating_add(DurationMs::from_millis(4_999)),
    );
    open_or_refusal::<BlobChunk>(&b.call(&read).await).unwrap();
    clock.set(sent.delivered_at.saturating_add(ceiling));
    assert_eq!(refused(&b.call(&read).await), Outcome::NotFound);
    b.close().await;
    broker.stop().await;
    let broker = env.start(start()).await;
    tokio::time::timeout(WAIT, async {
        while stored.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    no_reference(&env, &Stores::main(&env), blob).await;
    broker.stop().await;
}

/// §19: the operator hears until when withheld files are kept, and again when a hold moves the date.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_after_a_restore_moves_the_reported_cleanup_date() {
    let logs = LOGS.clone();
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let env = Env::new(backend).await.unwrap();
        rtk_testkit::boxed(|| moved_date(env, logs.clone())).await;
    }
}

async fn moved_date(env: Env, logs: Capture) {
    use rtk_types::{DurationMs, Generation, RetentionClass};
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let owner = env.org.identity();
    let hold = |space, generation, days| {
        let mut policy = rtk_broker::SpacePolicy::new_private(owner.principal);
        policy.generation = Generation(generation);
        let class = RetentionClass::new(DurationMs::from_days(days), None).unwrap();
        envelope_frame(&owner, space, policy, class)
    };
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    open_or_refusal::<AuthorityAck>(&a.call_frame(hold(space, 2, 7)).await).unwrap();
    let (chunks, file) = rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, b"a draft").unwrap();
    let blob = file.ciphertext_hash;
    let chunk = chunks[0].clone();
    let put = BlobPut {
        space,
        blob,
        index: 0,
        chunk,
        cards: None,
    };
    open_or_refusal::<Accepted>(&a.call(&put).await).unwrap();
    a.close().await;
    broker.stop().await;
    let backup = older_primary(&env).await;
    let said = |days| {
        let until = clock.now().saturating_add(DurationMs::from_days(days));
        (space.to_string(), until.rfc3339())
    };
    let hears = |(space, until): (String, String)| {
        let logs = logs.clone();
        async move {
            tokio::time::timeout(WAIT, async {
                loop {
                    let output = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
                    if output.lines().any(|line| {
                        line.contains("cleanup of withheld files deferred")
                            && line.contains(&space)
                            && line.contains(&until)
                    }) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap()
        }
    };
    let broker = counting::restore_files(&env, &backup, space, start())
        .await
        .unwrap();
    assert_eq!(broker.report.files.withheld, 1);
    hears(said(7)).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    open_or_refusal::<AuthorityAck>(&a.call_frame(hold(space, 3, 9)).await).unwrap();
    a.close().await;
    broker.stop().await;
    let broker = env.start_with(&backup, env.seed, start(), None).await;
    hears(said(9)).await;
    broker.stop().await;
}

async fn no_reference(env: &Env, stores: &Stores, blob: [u8; 32]) {
    for (db, table, column) in [
        (Db::Primary, "space_log", "ciphertext"),
        (Db::Primary, "registers", "value"),
        (Db::Authority, "journal_entries", "body"),
        (Db::Evidence, "journal_entries", "body"),
    ] {
        let present = match env.backend {
            Backend::Sqlite => format!("instr({column},$1)>0"),
            Backend::Postgres => format!("position($1::bytea in {column})>0"),
        };
        let sql = format!("SELECT count(*) FROM {table} WHERE {present}");
        assert_eq!(
            env.query_count_in(stores, db, &sql, &[SqlParam::Bytes(blob.to_vec())])
                .await,
            0,
            "{table}"
        );
    }
}

async fn route(env: Env, logs: Capture) {
    let ca = PeerCa::new();
    let b_org = Org::new(false);
    let r_org = Org::new(false);
    let q_site = Site::main(&env, &ca, "q.peers.test", env.org.id, "q.example");
    let r_site = Site::other(&env, &ca, "r.peers.test", r_org.id, "r.example").await;
    let h_site = Site::other(&env, &ca, "h.peers.test", b_org.id, "h.example").await;
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let options = || Start {
        clock: Some(clock.clone()),
        trust: Some(vec![
            env.org.anchor.clone(),
            b_org.anchor.clone(),
            r_org.anchor.clone(),
        ]),
        ..Start::default()
    };
    let mut r_at_q = r_site.as_peer(&ca);
    r_at_q.orgs.insert(b_org.id);
    r_at_q.kt.extend(peer_kt([b_org.id]));
    let q = q_site.start(&env, vec![r_at_q.clone()], options()).await;
    let r = r_site
        .start(
            &env,
            vec![q_site.as_peer(&ca), h_site.as_peer(&ca)],
            options(),
        )
        .await;
    let h = h_site
        .start(&env, vec![r_site.as_peer(&ca)], options())
        .await;
    wait_peered(&q, r_site.id()).await;
    wait_peered(&r, q_site.id()).await;
    wait_peered(&r, h_site.id()).await;
    wait_peered(&h, r_site.id()).await;

    let alice_id = env.org.identity();
    let bob_id = b_org.identity();
    let mut alice = Client::connect(q.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(h.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;

    let (chunks, file) =
        rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, b"sealed copy").unwrap();
    let blob = file.ciphertext_hash;
    open_or_refusal::<Accepted>(
        &bob.call(&BlobPut {
            space,
            blob,
            index: 0,
            chunk: chunks[0].clone(),
            cards: None,
        })
        .await,
    )
    .unwrap();
    open_or_refusal::<Accepted>(
        &bob.call(&BlobSeal {
            space,
            blob,
            chunks: 1,
        })
        .await,
    )
    .unwrap();
    // The copy of a message from another space, kept for a minute even if it is deleted.
    let floor = rtk_types::DurationMs::from_mins(1);
    let header = altered_header(
        &bob_id,
        space,
        &Spec::text(),
        b"encrypted projection",
        |h| {
            h.retention_class = rtk_types::RetentionClass::new(floor, None).unwrap();
        },
    );
    let mut send = message_with(header, space, 1, b"encrypted projection");
    let key = attach(&mut bob, &mut send, &[(blob, None)], now()).await;
    assert_eq!(key.broker, q.id);
    let wire = rtk_codec::to_vec(&send).unwrap();
    assert!(!wire.windows(blob.len()).any(|part| part == blob));
    let mut stripped = send.clone();
    stripped.file_instruction = None;
    assert_eq!(
        refused(&bob.call(&stripped).await),
        rtk_types::Outcome::HeaderMismatch
    );
    // T-HDR-5. Substitution and adding a declaration to an ordinary send
    // must leave the sequence and the upload untouched too.
    let mut other = message(&bob_id, space, 1, &Spec::text(), b"other");
    let mut unsolicited = other.clone();
    unsolicited.file_instruction = send.file_instruction.clone();
    assert_eq!(
        refused(&bob.call(&unsolicited).await),
        rtk_types::Outcome::HeaderMismatch
    );
    attach(&mut bob, &mut other, &[(blob, None)], now()).await;
    stripped.file_instruction = other.file_instruction;
    assert_eq!(
        refused(&bob.call(&stripped).await),
        rtk_types::Outcome::HeaderMismatch
    );
    open_or_refusal::<BlobChunk>(
        &bob.call(&rtk_broker::blob::BlobGet {
            space,
            blob,
            index: 0,
        })
        .await,
    )
    .unwrap();
    let accepted = open_or_refusal::<SendAccepted>(&bob.call(&send).await).unwrap();
    accepted.annotation.verify(&q.key).unwrap();
    let target = accepted.annotation.statement.message_ref();
    let received = items_through(&mut alice, target.seq.0, WAIT).await;
    let Item::Message(delivered) = received.last().unwrap() else {
        panic!("expected delivery")
    };
    let delivery = rtk_codec::to_vec(delivered).unwrap();
    assert!(!delivery.windows(32).any(|part| part == blob));
    bob.close().await;
    let read = read_for(&mut alice, target, blob).await;
    let chunk = open_or_refusal::<BlobChunk>(&alice.call(&read).await).unwrap();
    assert_eq!(
        rtk_crypto::open_attachment(&file.key, blob, &[chunk.chunk]).unwrap(),
        b"sealed copy"
    );
    let burn = || {
        let request = BurnRequest {
            target,
            requester: alice_id.device,
            requested_at: clock.now(),
        };
        BurnSubmit {
            request: Signed::sign(request, &alice_id.key).unwrap(),
        }
    };
    let accepted_at = accepted.annotation.statement.delivered_at;
    clock.set(accepted_at.saturating_add(rtk_types::DurationMs::from_millis(59_999)));
    assert_eq!(
        refused(&alice.call(&burn()).await),
        rtk_types::Outcome::BurnConflictsRetentionFloor
    );
    open_or_refusal::<BlobChunk>(&alice.call(&read).await).unwrap();
    clock.set(accepted_at.saturating_add(floor));
    open_or_refusal::<AuthorityAck>(&alice.call(&burn()).await).unwrap();
    assert_eq!(
        refused(&alice.call(&read).await),
        rtk_types::Outcome::NotFound
    );
    alice.close().await;
    // The uploader is still away, and nobody tells the server which file it was.
    let stored = env
        .path(&q_site.stores.state)
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&blob));
    assert!(stored.join("0").exists());
    q.stop().await;
    let q = q_site.start(&env, vec![r_at_q.clone()], options()).await;
    tokio::time::timeout(WAIT, async {
        while stored.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    for site in [&q_site, &r_site, &h_site] {
        no_reference(&env, &site.stores, blob).await;
    }
    h.stop().await;
    r.stop().await;
    q.stop().await;
    let capture = logs.0.lock().unwrap();
    let output = String::from_utf8_lossy(&capture);
    assert!(output.contains(&space.to_string()));
    assert!(!output.contains(&data_encoding::HEXLOWER.encode(&blob)));
    assert!(!output.contains(&format!("{blob:?}")));
    assert!(!capture.windows(32).any(|part| part == blob));
}
