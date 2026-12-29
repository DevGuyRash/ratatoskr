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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protected_file_route() {
    let logs = Capture::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let env = Env::new(backend).await.unwrap();
        rtk_testkit::boxed(|| route(env, logs.clone())).await;
    }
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
    let options = || Start {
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
    let mut send = message(&bob_id, space, 1, &Spec::text(), b"encrypted projection");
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
    let request = Signed::sign(
        BurnRequest {
            target,
            requester: alice_id.device,
            requested_at: now(),
        },
        &alice_id.key,
    )
    .unwrap();
    open_or_refusal::<AuthorityAck>(&alice.call(&BurnSubmit { request }).await).unwrap();
    assert_eq!(
        refused(&alice.call(&read).await),
        rtk_types::Outcome::NotFound
    );
    alice.close().await;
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
