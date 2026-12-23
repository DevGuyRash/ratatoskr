//! A small deployment on SQLite with its journals in an object store (PRD §19, §25 C3): the
//! shipped `rtk-broker` is killed, its state is put back from an older backup, and it serves
//! again with every revocation and attempt made since. The store is the testkit's S3 fake
//! under AWS SigV4; the witnesses are shipped `rtkd` processes.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/witness.rs"]
mod support;
use common::*;
use rtk_broker::wire::{AuthorityAck, RevokeSubmit};
use rtk_proto::{AttemptAck, RevocationId, RevocationTarget};
use rtk_types::{EffectClass, Generation, Outcome};
use std::path::{Path, PathBuf};
use std::time::Duration;
use support::witness;

/// The broker's configuration over `store`, with `journal` as its journal section.
fn configure(env: &Env, state: &Path, journal: &str) -> PathBuf {
    let path = write_config(env, state, "");
    let text = std::fs::read_to_string(&path).unwrap();
    let (before, rest) = text.split_once("[journal.authority]").unwrap();
    let (_, after) = rest.split_once("[trust]").unwrap();
    std::fs::write(&path, format!("{before}{journal}\n[trust]{after}")).unwrap();
    path
}

fn object_store(endpoint: &str) -> String {
    format!(
        r#"
[journal.object_store]
endpoint = "{endpoint}/bucket/journals"
region = "eu-central-1"
credentials = "object-store.credentials"
ca = "ca.pem"
addresses = ["127.0.0.1"]
retention_days = 37
synchronous_ack_domains = ["zone-a", "zone-b"]
[journal.object_store.primary]
storage = ["broker-disk"]
credentials = ["broker-user"]
backup_repositories = ["backup-bucket"]
[journal.object_store.journal]
storage = ["journal-bucket"]
credentials = ["journal-role"]
"#
    )
}

fn copy_directory(from: &Path, to: &Path) {
    broker_directory(to);
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_directory(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn revoke(identity: &Identity) -> RevokeSubmit {
    RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: identity.principal,
            device: identity.device,
        },
        compromised_since: None,
        requested_at: now(),
    }
}

/// Wait until the periodic driver has published heads over whatever `path` held before.
async fn published(path: &Path, before: Option<&[u8]>) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            if let Ok(bytes) = std::fs::read(path)
                && before != Some(bytes.as_slice())
            {
                return bytes;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the witnesses co-sign the journals' heads")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sqlite_broker_restored_from_an_older_backup_keeps_what_its_object_store_recorded() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let access = ["AK", "IATESTJOURNALROLE"].concat();
    let secret = data_encoding::HEXLOWER.encode(&[random16(), random16()].concat());
    let (endpoint, store, _s3) = rtk_testkit::s3::serve_s3(
        &env.ca,
        rtk_testkit::s3::Authentication::SigV4(secret.clone()),
    )
    .await;
    let independent = tempfile::tempdir().unwrap();
    let heads = independent.path().join("heads.rce");
    // The broker keeps its stores in its state directory, so a backup of it is one directory.
    let state = env.dir.path().join("broker");
    broker_directory(&state);

    // A credentials file others can read, or a wrong key, stops the broker before it serves.
    let config = configure(&env, &state, &object_store(&endpoint));
    let text = std::fs::read_to_string(&config).unwrap();
    let primary = text
        .lines()
        .find(|line| line.starts_with("path = "))
        .unwrap()
        .to_owned();
    std::fs::write(&config, text.replace(&primary, "path = \"primary.db\"")).unwrap();
    let credentials = state.join("object-store.credentials");
    std::fs::write(&credentials, format!("{access}\n{secret}\n")).unwrap();
    std::fs::set_permissions(
        &credentials,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .unwrap();
    let (_, readable) = Process::refused(&config).await;
    assert!(readable.contains("private credentials file"), "{readable}");
    std::fs::remove_file(&credentials).unwrap();
    private_file(
        &credentials,
        format!(
            "{access}\n{}\n",
            secret.replace(|c: char| c.is_ascii_digit(), "x")
        )
        .as_bytes(),
    );
    let (_, wrong) = Process::refused(&config).await;
    assert!(!wrong.contains(&secret), "no diagnostic names the secret");
    assert!(store.objects.lock().unwrap().is_empty());
    std::fs::remove_file(&credentials).unwrap();
    private_file(&credentials, format!("{access}\n{secret}\n").as_bytes());

    // Its seed exists since the first refused start opened the state: the witnesses pin its key.
    let process = Process::spawn(&config, None, false).await;
    process.stop().await;
    let seed: [u8; 32] = std::fs::read(state.join("broker.seed"))
        .unwrap()
        .try_into()
        .unwrap();
    let registration = rtkd_core::roles::WitnessLogRegistration {
        origin: "small.example/journals".into(),
        key: rtk_broker::BrokerKeys::from_seed(&seed, "rtk.broker.kt")
            .unwrap()
            .transparency_key(),
    };
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let (_one, _s1, w1, a1) = witness(&binary, 81, registration.clone(), &env.ca).await;
    let (_two, _s2, w2, a2) = witness(&binary, 82, registration.clone(), &env.ca).await;
    let witnessing = rtk_broker::witnessing::JournalWitnessing {
        policy: rtk_kt::WitnessPolicy::new(
            2,
            vec![w1, w2],
            rtk_kt::IndependenceStatement {
                controlling_entity: "broker".into(),
                administrators: vec!["broker-admin".into()],
                hosting_account: "broker-account".into(),
                state_backend: "broker-state".into(),
                infrastructure: vec!["broker-infra".into()],
            },
        )
        .unwrap(),
        origin: registration.origin.clone(),
        retained_heads: heads.clone(),
        network: rtk_broker::witnessing::WitnessNetwork {
            ca: vec![env.ca.cert_der().as_ref().to_vec()],
            internal_destinations: vec![
                (format!("https://{a1}"), vec![a1.ip()]),
                (format!("https://{a2}"), vec![a2.ip()]),
            ],
        },
    };
    std::fs::write(
        independent.path().join("witnessing.json"),
        serde_json::to_vec(&witnessing).unwrap(),
    )
    .unwrap();
    let text = std::fs::read_to_string(&config).unwrap();
    let witnessed = text.replace(
        "[journal.object_store]\n",
        &format!(
            "[journal]\nwitnessing = \"{}\"\n[journal.object_store]\n",
            independent.path().join("witnessing.json").display()
        ),
    );
    std::fs::write(&config, &witnessed).unwrap();

    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let tablet_id = env.org.device_of(laptop_id.principal);
    let bob_id = env.org.identity();
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut laptop, &mut [&mut bob]).await;
    let request = request_and_claim(&mut bob, space, EffectClass::E3).await;
    let earlier = request_and_claim(&mut bob, space, EffectClass::E3).await;
    open_or_refusal::<AuthorityAck>(&laptop.call(&revoke(&tablet_id)).await).unwrap();
    open_or_refusal::<AttemptAck>(
        &bob.call(&attempt(
            &bob_id,
            space,
            earlier,
            Generation(1),
            EffectClass::E3,
        ))
        .await,
    )
    .unwrap();
    laptop.close().await;
    bob.close().await;
    process.stop().await;
    let backup = env.dir.path().join("backup");
    copy_directory(&state, &backup);

    // Everything below happens after the backup.
    let before = std::fs::read(&heads).ok();
    let process = Process::spawn(&config, None, false).await;
    published(&heads, before.as_deref()).await;
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let phone = Client::connect(process.addr, &env.ca, &phone_id).await;
    phone.close().await;
    let revocation = revoke(&phone_id);
    let first: AuthorityAck = open_or_refusal(&laptop.call(&revocation).await).unwrap();
    let attempted = attempt(&bob_id, space, request, Generation(1), EffectClass::E3);
    let recorded: AttemptAck = open_or_refusal(&bob.call(&attempted).await).unwrap();
    let mut process = process;
    process.kill();
    process.exit().await;

    // The disk is lost; the backup is loaded.
    std::fs::remove_dir_all(&state).unwrap();
    copy_directory(&backup, &state);

    // Without heads kept apart from the broker, nothing shows the journals complete (§19).
    let unproven = Process::spawn(&config, None, true).await;
    assert_eq!(unproven.mode, "FailClosed");
    unproven.stop().await;

    std::fs::remove_dir_all(&state).unwrap();
    copy_directory(&backup, &state);
    std::fs::write(
        &config,
        witnessed.replace(
            "[journal]\n",
            &format!("[journal]\nwitnessed_heads = \"{}\"\n", heads.display()),
        ),
    )
    .unwrap();
    let restored = Process::spawn(&config, None, true).await;
    assert_eq!(restored.mode, "Serving", "both journals are complete");
    assert_eq!(
        Client::establish(restored.addr, &env.ca, &phone_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied),
        "the revocation made after the backup is in force"
    );
    let mut laptop = Client::connect(restored.addr, &env.ca, &laptop_id).await;
    let mut bob = Client::connect(restored.addr, &env.ca, &bob_id).await;
    let again: AuthorityAck = open_or_refusal(&laptop.call(&revocation).await).unwrap();
    assert!(again.deduplicated);
    assert_eq!(again.position, first.position);
    let again: AttemptAck = open_or_refusal(&bob.call(&attempted).await).unwrap();
    assert_eq!(
        again.position, recorded.position,
        "the attempt made after the backup is known"
    );
    let second = bob
        .call(&attempt(
            &bob_id,
            space,
            request,
            Generation(1),
            EffectClass::E3,
        ))
        .await;
    assert_ne!(
        open_or_refusal::<AttemptAck>(&second)
            .ok()
            .map(|ack| ack.position),
        Some(recorded.position + 1),
        "the effect is never attempted twice"
    );
    // New effects and authority changes are open again.
    let fresh = request_and_claim(&mut bob, space, EffectClass::E3).await;
    open_or_refusal::<AttemptAck>(
        &bob.call(&attempt(
            &bob_id,
            space,
            fresh,
            Generation(1),
            EffectClass::E3,
        ))
        .await,
    )
    .unwrap();
    laptop.close().await;
    bob.close().await;
    restored.stop().await;
}
