//! A hot space in its own database (PRD §15.2, §19): the shipped broker moves it when its
//! operator says so, finishes a move it was killed in, and keeps finding the space there
//! after the setting is gone.

mod common;

use std::path::Path;

use common::*;
use rtk_types::SpaceId;

/// The broker's configuration, with `entry` for `space` when given.
fn configure(env: &Env, state: &Path, space: Option<(SpaceId, &str)>) -> std::path::PathBuf {
    let config = write_config(env, state, "");
    if let Some((space, database)) = space {
        let text = std::fs::read_to_string(&config).unwrap();
        let entry = format!(
            "[[store.spaces]]\nspace = \"{space}\"\ndatabase = \"{database}\"\nweight = 4\n\
             [journal.authority]"
        );
        std::fs::write(&config, text.replacen("[journal.authority]", &entry, 1)).unwrap();
    }
    config
}

/// How many messages of `space` the database at `path` holds.
fn stored(path: &Path, space: SpaceId) -> i64 {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM space_log WHERE space_id=?1",
            [space.as_bytes()],
            |row| row.get(0),
        )
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_moves_a_hot_space_to_its_own_database_through_interruptions() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = env.path("broker");
    let shared = env.path(&Stores::main(&env).primary);
    let hot_database = state.join("hot.db");
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();

    let config = configure(&env, &state, None);
    let broker = Process::spawn(&config, None, false).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (hot, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let (quiet, _) = space_with(&mut alice, &mut [&mut bob]).await;
    send_text(&mut alice, hot, 1, b"before the move").await;
    alice.close().await;
    bob.close().await;
    broker.stop().await;
    let before = stored(&shared, hot);
    let undisturbed = stored(&shared, quiet);
    assert!(before > 0);

    // The broker dies with the copy made, then with the shared copy already retired.
    let config = configure(&env, &state, Some((hot, "hot.db")));
    for failpoint in ["sqlite.move_after_copy", "sqlite.move_after_retire"] {
        let mut broker = Process::spawn(&config, Some(&format!("{failpoint}=crash")), false).await;
        let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
        let sent = message(&alice_id, hot, 1, &Spec::text(), b"lost with the broker");
        assert!(alice.try_call(&sent).await.is_none(), "{failpoint}");
        assert!(!broker.exit().await.success());
    }
    assert_eq!(stored(&shared, hot), 0, "the shared copy is retired");

    // The next start needs no setting to finish the move and to find the space.
    let config = configure(&env, &state, None);
    let broker = Process::spawn(&config, None, false).await;
    assert_eq!(broker.mode, "Serving");
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    resume(&mut bob, hot, added).await;
    let caught_up = items(&mut bob, 1, WAIT).await;
    assert_eq!(caught_up[0].body(), Some(b"before the move".to_vec()));
    let after = send_text(&mut alice, hot, 1, b"after the move").await;
    assert_eq!(
        after.annotation.statement.seq.0,
        caught_up[0].seq() + 1,
        "the order continues"
    );
    let live = items(&mut bob, 1, WAIT).await;
    assert_eq!(live[0].body(), Some(b"after the move".to_vec()));
    alice.close().await;
    bob.close().await;
    broker.stop().await;
    assert_eq!(stored(&hot_database, hot), before + 1);
    assert_eq!(stored(&shared, hot), 0);
    assert_eq!(stored(&shared, quiet), undisturbed);
    assert_eq!(stored(&hot_database, quiet), 0);

    // One space cannot be stored in two ways, nor moved to where it already is.
    let config = configure(&env, &state, Some((hot, shared.to_str().unwrap())));
    let (status, reason) = Process::refused(&config).await;
    assert!(!status.success());
    assert!(reason.contains("a database of its own"), "{reason}");
}

#[tokio::test]
async fn postgres_accepts_writer_shares_but_no_sqlite_files() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let config = write_config(&env, &env.path("broker"), "");
    let text = std::fs::read_to_string(config).unwrap();
    let space = SpaceId::from_bytes(random16());
    let entry = format!("\n[[store.spaces]]\nspace = \"{space}\"\nweight = 4\n");
    let weighted = format!("{text}{entry}");
    rtk_broker::BrokerConfig::parse(&weighted).unwrap();
    assert!(rtk_broker::BrokerConfig::parse(&format!("{weighted}{entry}")).is_err());
    assert!(
        rtk_broker::BrokerConfig::parse(&format!("{weighted}database = \"space.db\"")).is_err()
    );
}
