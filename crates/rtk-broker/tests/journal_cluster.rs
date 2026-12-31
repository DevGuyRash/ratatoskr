//! PRD §19, §25 C3: a server on PostgreSQL keeps its journals in a second cluster. The shipped
//! program names it when nothing is configured, moves the journals of an existing server there and
//! goes on from them.
mod common;

use common::*;
use rtk_proto::{JournalHead, Scope};
use rtk_store::JournalStore;
use std::path::Path;

/// The configuration `text` with both journals in `to`.
fn with_journals(text: &str, env: &Env, to: [String; 2]) -> String {
    let own = env.pg.as_ref().unwrap();
    text.replace(&own.conninfo(&own.authority), &to[0])
        .replace(&own.conninfo(&own.evidence), &to[1])
}

async fn move_to(new: &Path, config: &Path) -> (bool, String) {
    let binary = option_env!("CARGO_BIN_EXE_rtk-broker")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| rtk_testkit::bin_path("rtk-broker", "rtk-broker"));
    let output = tokio::process::Command::new(binary)
        .arg("--move-journals")
        .args([new, config])
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(std::time::Duration::from_secs(120), output)
        .await
        .expect("the move ends")
        .unwrap();
    let said = [output.stdout, output.stderr].concat();
    (
        output.status.success(),
        String::from_utf8_lossy(&said).into_owned(),
    )
}

/// The head of `scope` in the authority journal that `there` holds.
async fn head(env: &Env, there: &PgEnv, scope: Scope) -> JournalHead {
    let own = env.pg.as_ref().unwrap();
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(own.pool(&own.primary, 2))
        .await
        .unwrap();
    rtk_store_pg::PostgresJournalStore::from_pool(there.pool(&there.authority, 2), &primary)
        .await
        .unwrap()
        .head(scope)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_moves_its_journals_into_a_second_cluster_and_goes_on() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let Some(second) = replicated_pg_with_tls(&env.ca).await else {
        return;
    };
    let own = env.pg.as_ref().unwrap();
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let id = env.org.identity();

    let broker = Process::spawn(&config, None, false).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let unwanted = send_text(&mut owner, space, 0, b"deleted before the move").await;
    delete_message(&mut owner, &unwanted).await;
    owner.close().await;
    broker.stop().await;
    let scope = Scope::Space(space);
    let before = head(&env, own, scope).await;
    assert!(before.position > 0, "the deletion is in the journal");

    // Databases beside the primary would be lost and put back together with it.
    let text = std::fs::read_to_string(&config).unwrap();
    let new = state.join("moved.toml");
    let beside = [
        own.cluster.create_database().await,
        own.cluster.create_database().await,
    ];
    let beside = beside.map(|database| own.conninfo(&database));
    std::fs::write(&new, with_journals(&text, &env, beside)).unwrap();
    let (moved, said) = move_to(&new, &config).await;
    assert!(
        !moved && said.contains("second PostgreSQL cluster"),
        "{said}"
    );

    let there = [&second.authority, &second.evidence].map(|database| second.conninfo(database));
    std::fs::write(&new, with_journals(&text, &env, there)).unwrap();
    for _ in 0..2 {
        let (moved, said) = move_to(&new, &config).await;
        assert!(moved, "a repeated move finds everything there: {said}");
        assert_eq!(head(&env, &second, scope).await, before);
    }

    let broker = Process::spawn(&new, None, false).await;
    assert_eq!(broker.mode, "Serving");
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let later = send_text(&mut owner, space, 0, b"deleted after the move").await;
    assert!(
        later.annotation.statement.seq > unwanted.annotation.statement.seq,
        "the order continues"
    );
    delete_message(&mut owner, &later).await;
    owner.close().await;
    broker.stop().await;
    assert_eq!(head(&env, own, scope).await, before, "left as it was");
    assert!(head(&env, &second, scope).await.position > before.position);

    // The old journals lack what was decided since, so they cannot be brought there again.
    let (moved, said) = move_to(&new, &config).await;
    assert!(!moved && said.contains("not this server's"), "{said}");
}

#[tokio::test]
async fn a_server_on_postgres_is_told_of_the_second_cluster() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let config = write_config(&env, &env.path("broker"), "");
    let text = std::fs::read_to_string(config).unwrap();
    let (before, rest) = text.split_once("[journal.authority]").unwrap();
    let (_, after) = rest.split_once("[trust]").unwrap();
    let refused = rtk_broker::BrokerConfig::parse(&format!("{before}[trust]{after}")).unwrap_err();
    let refused = refused.to_string();
    assert!(refused.contains("second PostgreSQL cluster"), "{refused}");
}
