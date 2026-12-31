//! PRD §5.1 and §19. Moving, replacing and trying copies of a personal server.
use super::*;
use rtk_store::{JournalStore as _, SqliteJournalStore};

/// A copy as `cp -a` makes it. The daemon rewrites broker.toml when it starts the copy.
fn copy_installation(from: &std::path::Path, to: &std::path::Path) -> std::path::PathBuf {
    std::fs::create_dir_all(to.parent().unwrap()).unwrap();
    assert!(
        std::process::Command::new("cp")
            .arg("-a")
            .args([from, to])
            .status()
            .unwrap()
            .success()
    );
    prepare(from, to)
}

fn prepare(from: &std::path::Path, to: &std::path::Path) -> std::path::PathBuf {
    let config = to.join("broker/broker.toml");
    let text = std::fs::read_to_string(&config)
        .unwrap()
        .replace(&*from.to_string_lossy(), &to.to_string_lossy());
    std::fs::write(&config, text).unwrap();
    config
}

/// Its mode, or why it does not start.
async fn start(config: &std::path::Path, restored: bool) -> String {
    let config = match rtk_broker::BrokerConfig::load(config) {
        Ok(config) => config,
        Err(error) => return error.to_string(),
    };
    match rtk_broker::launch(&config, restored).await {
        Ok(broker) => {
            let mode = format!("{:?}", broker.mode());
            broker.shutdown().await;
            mode
        }
        Err(error) => error.to_string(),
    }
}

/// The folder moved to a bigger disk and a link stands at the old path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_folder_with_a_link_at_its_old_path_starts() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let old = env.path("home/personal");
    let new = env.path("disk/personal");
    let config = personal(&env, &old);
    assert_eq!(start(&config, false).await, "Serving");
    std::fs::create_dir_all(new.parent().unwrap()).unwrap();
    std::fs::rename(&old, &new).unwrap();
    std::os::unix::fs::symlink(&new, &old).unwrap();
    assert_eq!(start(&config, false).await, "Serving");
}

/// The folder was set aside, a new installation was tried at its path, and the first one is wanted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_installation_at_the_old_path_is_not_the_original() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let path = env.path("personal");
    let aside = env.path("aside");
    let config = personal(&env, &path);
    assert_eq!(start(&config, false).await, "Serving");
    std::fs::rename(&path, &aside).unwrap();
    let other = personal(&env, &path);
    assert_eq!(start(&other, false).await, "Serving");
    let config = prepare(&path, &aside);
    assert_eq!(start(&config, false).await, "Serving");
}

/// A complete replacement needs no declaration of loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_named_way_does_not_close_a_complete_replacement() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let original = env.path("personal");
    let config = personal(&env, &original);
    assert_eq!(start(&config, false).await, "Serving");
    let copy = env.path("copy");
    let other = copy_installation(&original, &copy);
    let refusal = start(&other, false).await;
    assert!(
        refusal.contains("move the original")
            && refusal.contains("--restored")
            && refusal.contains("--accept-loss")
            && refusal.contains("authority")
            && refusal.contains("E2/E3"),
        "{refusal}"
    );
    std::fs::rename(&original, env.path("gone")).unwrap();
    assert_eq!(start(&other, false).await, "Serving");
    assert_eq!(start(&other, true).await, "EvidenceGap");
    assert_eq!(start(&other, false).await, "EvidenceGap");
}

/// PRD §19 step 3: a restored broker stays closed "until an operator reconciles". Its journals lay
/// beside its database, so what the operator accepts is that they end with the copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operator_accepts_what_a_restored_copy_may_miss() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let root = env.path("personal");
    let path = personal(&env, &root);
    let config = rtk_broker::BrokerConfig::load(&path).unwrap();
    let (alice_id, bob_id) = (env.org.identity(), env.org.identity());
    let broker = rtk_broker::launch(&config, false).await.unwrap();
    let mut alice = Client::connect(broker.local_addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.local_addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let open = request_and_claim(&mut bob, space, EffectClass::E3).await;
    alice.close().await;
    bob.close().await;
    broker.shutdown().await;

    assert_eq!(start(&path, true).await, "EvidenceGap");
    let shown = rtk_broker::accept_loss(&config, false, None).await.unwrap();
    assert_eq!(shown.mode, ServingMode::FailClosed);
    let old = shown.acceptance.clone().unwrap();
    assert!(shown.loss().contains(&open.to_string()), "{}", shown.loss());
    assert_eq!(
        start(&path, false).await,
        "EvidenceGap",
        "asking changes nothing"
    );
    // That start took a generation, so this is no longer the state that was shown.
    assert!(
        rtk_broker::accept_loss(&config, false, Some(&old))
            .await
            .is_err()
    );
    let shown = rtk_broker::accept_loss(&config, false, None).await.unwrap();
    let code = shown.acceptance.unwrap();
    assert_ne!(code, old);
    let accepted = rtk_broker::accept_loss(&config, false, Some(&code))
        .await
        .unwrap();
    assert_eq!(accepted.mode, ServingMode::Serving);
    assert_eq!(accepted.acceptance, None);

    // An ordinary start from now on. It takes authority events, and the uncertain request stays so.
    let broker = rtk_broker::launch(&config, false).await.unwrap();
    assert_eq!(broker.mode(), ServingMode::Serving);
    assert!(broker.copied.is_none());
    let mut alice = Client::connect(broker.local_addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.local_addr, &env.ca, &bob_id).await;
    create_space(&mut alice).await;
    let reply = bob
        .call(&attempt(
            &bob_id,
            space,
            open,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        }
    );
    alice.close().await;
    bob.close().await;
    broker.shutdown().await;
    // The mark is in the journal, so it outlives another restore of the database alone.
    let evidence = SqliteJournalStore::open(root.join("broker").join(&Stores::main(&env).evidence));
    let entries = evidence
        .unwrap()
        .read_from(Scope::Space(space), 1, 128)
        .await
        .unwrap();
    let named = open.as_bytes();
    assert!(
        entries.iter().any(
            |entry| entry.body().windows(named.len()).any(|part| part == named)
                && entry.position() == entries.last().unwrap().position()
        ),
        "the last entry names the request as an evidence gap"
    );
}

/// README: "run `rtkd broker --config DIR/broker/broker.toml --restored` once with the
/// replacement's configuration". A copied folder still has the original's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_documented_command_on_a_fresh_copy_spares_the_original() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let original = env.path("personal");
    let copy = env.path("copy");
    let config = personal(&env, &original);
    assert_eq!(start(&config, false).await, "Serving");
    copy_installation(&original, &copy);
    std::fs::copy(&config, copy.join("broker/broker.toml")).unwrap();
    let said = start(&copy.join("broker/broker.toml"), true).await;
    assert!(
        said.contains("[state]")
            && said.contains(&*copy.to_string_lossy())
            && said.contains("dir")
            && said.contains("move the original")
            && said.contains("--accept-loss"),
        "{said}"
    );
    assert_eq!(start(&config, false).await, "Serving", "the original");
}

/// Another account's folder, which the new account may not look into.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_over_an_unreadable_original_names_the_way() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let first = env.path("first");
    let config = personal(&env, &first.join("personal"));
    assert_eq!(start(&config, false).await, "Serving");
    let other = copy_installation(&first.join("personal"), &env.path("second/personal"));
    std::fs::set_permissions(&first, std::fs::Permissions::from_mode(0o000)).unwrap();
    let said = start(&other, false).await;
    std::fs::set_permissions(&first, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        said.contains("--restored")
            && said.contains(&*first.to_string_lossy())
            && said.contains("access"),
        "{said}"
    );
}

/// The folder above could not be written at the first start and can be ever since.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counters_leave_the_installation_when_its_parent_is_writable_again() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let above = env.path("above");
    let root = above.join("personal");
    let config = personal(&env, &root);
    std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o500)).unwrap();
    assert_eq!(start(&config, false).await, "Serving");
    std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(start(&config, false).await, "Serving");
    let backup = env.path("backup/personal");
    copy_installation(&root, &backup);
    std::fs::copy(&config, backup.join("broker/broker.toml")).unwrap();
    assert_eq!(start(&config, false).await, "Serving");
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::rename(&backup, &root).unwrap();
    assert_eq!(start(&config, false).await, "EvidenceGap");
}

/// Separate parents have no shared counter lock or owner record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn different_parents_still_share_identity_and_remember_the_original() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let original = env.path("one/personal");
    let config = personal(&env, &original);
    assert_eq!(start(&config, false).await, "Serving");
    let copy = env.path("two/personal");
    let other = copy_installation(&original, &copy);
    let why = start(&other, false).await;
    assert!(why.contains("original still present"), "{why}");
    // Older backups have no saved location. They still contend for one identity.
    std::fs::remove_file(copy.join("broker/progress-owner")).unwrap();
    let a = rtk_broker::BrokerConfig::load(&config).unwrap();
    let b = rtk_broker::BrokerConfig::load(&other).unwrap();
    let (one, two) = tokio::join!(rtk_broker::launch(&a, false), rtk_broker::launch(&b, false));
    let (running, error) = match (one, two) {
        (Ok(running), Err(error)) | (Err(error), Ok(running)) => (running, error),
        _ => panic!("expected one broker to acquire the shared identity"),
    };
    assert!(error.to_string().contains("already runs"), "{error}");
    running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_broker_id_cannot_reserve_the_identity_lock() {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    };
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let config = personal(&env, &env.path("personal"));
    assert_eq!(start(&config, false).await, "Serving");
    let public_name = progress(env.dir.path());
    let addr = SocketAddr::from_abstract_name(public_name.file_name().unwrap().as_encoded_bytes())
        .unwrap();
    let _reserved = UnixDatagram::bind_addr(&addr).unwrap();
    assert_eq!(start(&config, false).await, "Serving");
}

fn progress(root: &std::path::Path) -> std::path::PathBuf {
    std::fs::read_dir(root)
        .unwrap()
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".ratatoskr-progress-")
        })
        .unwrap()
        .path()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unwritable_restore_marker_cannot_transfer_ownership() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let original = env.path("personal");
    let config = personal(&env, &original);
    assert_eq!(start(&config, false).await, "Serving");
    let copy = env.path("copy");
    let other = copy_installation(&original, &copy);
    let marker = copy.join("broker/place");
    std::fs::create_dir(&marker).unwrap();
    assert_ne!(start(&other, true).await, "EvidenceGap");
    std::fs::remove_dir(&marker).unwrap();
    assert_eq!(start(&config, false).await, "Serving");
    assert!(
        start(&other, false)
            .await
            .contains("original still present")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn damaged_counters_name_the_record_and_the_recovery_action() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let config = personal(&env, &env.path("personal"));
    assert_eq!(start(&config, false).await, "Serving");
    let record = progress(env.dir.path()).join("primary");
    std::fs::write(&record, b"damaged").unwrap();
    let why = start(&config, false).await;
    assert!(
        why.contains(&*record.to_string_lossy())
            && why.contains("repair")
            && why.contains("--restored"),
        "{why}"
    );
}

/// The old parent's owner file still names the first location. A copy made
/// after the move carries a second, newer address in its own progress-owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn different_parents_distinguish_copying_back_from_moving_back() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let first = env.path("one/personal");
    let second = env.path("two/personal");
    let config = personal(&env, &first);
    assert_eq!(start(&config, false).await, "Serving");
    std::fs::create_dir_all(second.parent().unwrap()).unwrap();
    std::fs::rename(&first, &second).unwrap();
    let moved = prepare(&first, &second);
    assert_eq!(start(&moved, false).await, "Serving");
    let trial = copy_installation(&second, &first);
    let refusal = start(&trial, false).await;
    assert!(
        refusal.contains("original still present") && refusal.contains(&*second.to_string_lossy()),
        "{refusal}"
    );
    std::fs::remove_dir_all(&first).unwrap();
    std::fs::rename(&second, &first).unwrap();
    let returned = prepare(&second, &first);
    assert_eq!(start(&returned, false).await, "Serving");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_database_error_does_not_recommend_declaring_a_restore() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let root = env.path("personal");
    let config = personal(&env, &root);
    assert_eq!(start(&config, false).await, "Serving");
    let journal = root.join("broker/authority.db");
    let original = std::fs::read(&journal).unwrap();
    std::fs::write(&journal, b"damaged").unwrap();
    let why = start(&config, false).await;
    std::fs::write(&journal, original).unwrap();
    assert_eq!(start(&config, false).await, "Serving");
    assert!(
        why.contains("authority.db") && !why.contains("--restored") && !why.contains("original"),
        "{why}"
    );
}
