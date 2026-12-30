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
use rtk_broker::wire::{AuthorityAck, KtPublication, KtPublish, KtPublished, RevokeSubmit};
use rtk_proto::{AttemptAck, RevocationId, RevocationTarget};
use rtk_types::{EffectClass, Generation, Outcome};
use std::path::{Path, PathBuf};
use std::time::Duration;
use support::witness;

#[path = "../../rtk-store/tests/common/object_server.rs"]
mod object_server;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_record_damaged_on_a_standalone_server() {
    recovery_record(Record::Damaged).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_record_rolled_back_on_a_standalone_server() {
    recovery_record(Record::Older).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_record_lost_with_the_journal_after_completion() {
    recovery_record(Record::Lost).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_record_after_completion_needs_one_walk_of_each_journal() {
    recovery_record(Record::Finished).await;
}

enum Record {
    Damaged,
    Older,
    Lost,
    Finished,
}

/// §19 steps 3–4. No partner, federation or recovery note. Only the stores
/// can say whether there was a return and whether this primary finished it.
async fn recovery_record(case: Record) {
    use counting::Counting;
    use rtk_proto::Scope;
    use rtk_store::{
        JournalKind, JournalStore, ObjectJournalStore, Recovery, RecoveryId, RecoveryTarget,
    };
    use std::sync::Arc;

    let env = Env::new(Backend::Sqlite).await.unwrap();
    let primary = rtk_store::SqlitePrimaryStore::open(env.path("primary.db")).unwrap();
    let (endpoint, store, task, transport) = object_server::fake_s3().await;
    let open = async |kind: JournalKind| {
        ObjectJournalStore::new_independent(
            &format!("{endpoint}/{}", kind.name()),
            transport.clone(),
            object_server::key(),
            object_server::deployment(),
            Arc::new(rtk_env::SystemClock),
        )
        .await
        .unwrap()
        .with_index(kind, Arc::new(primary.clone()))
    };
    let authority = open(JournalKind::Authority).await;
    let evidence = open(JournalKind::Evidence).await;
    let counted_authority = Counting::new(authority.clone());
    let counted_evidence = Counting::new(evidence.clone());
    let start = async || {
        Box::pin(env.run(
            primary.clone(),
            counted_authority.clone(),
            counted_evidence.clone(),
            Start::default(),
            false,
            env.seed,
            "state",
            None,
        ))
        .await
        .unwrap()
    };
    let broker = start().await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let sent = send_text(&mut owner, space, 1, b"survived").await;
    let claim = async |owner: &mut Client| {
        let request = request_and_claim(owner, space, EffectClass::E3).await;
        let event = attempt(&id, space, request, Generation(1), EffectClass::E3);
        open_or_refusal::<AttemptAck>(&owner.call(&event).await).unwrap();
        request
    };
    let request = claim(&mut owner).await;
    member.close().await;
    owner.close().await;
    broker.stop().await;

    let scope = Scope::Space(space);
    let mut record = Recovery {
        id: RecoveryId(random16()),
        target: RecoveryTarget {
            log: rtk_crypto::sha256(&random16()),
            authority: vec![authority.head(scope).await.unwrap()],
            evidence: vec![evidence.head(scope).await.unwrap()],
        },
        whole: false,
    };
    let path = "/evidence/recovery/head";
    evidence.save_recovery(&record).await.unwrap();
    let older = store.objects.lock().unwrap()[path].clone();
    record.whole = true;
    evidence.save_recovery(&record).await.unwrap();
    match case {
        Record::Damaged => store.objects.lock().unwrap().get_mut(path).unwrap().0[0] ^= 1,
        Record::Older => {
            store.objects.lock().unwrap().insert(path.into(), older);
        }
        Record::Lost | Record::Finished => {
            let returned = start().await;
            assert_eq!(returned.mode, rtk_broker::ServingMode::Serving);
            returned.stop().await;
            let first = start().await;
            assert_eq!(first.mode, rtk_broker::ServingMode::Serving);
            let mut owner = Client::connect(first.addr, &env.ca, &id).await;
            for _ in 0..3 {
                claim(&mut owner).await;
            }
            owner.close().await;
            first.stop().await;
            if matches!(case, Record::Lost) {
                store
                    .objects
                    .lock()
                    .unwrap()
                    .retain(|key, _| !key.starts_with("/evidence/"));
            }
        }
    }
    counted_authority.take_reads();
    counted_evidence.take_reads();
    let broker = start().await;
    if matches!(case, Record::Finished) {
        assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
        let walks = |reads: Vec<(Scope, u64)>| {
            reads
                .into_iter()
                .filter(|entry| *entry == (scope, 1))
                .count()
        };
        assert_eq!(
            [
                walks(counted_authority.take_reads()),
                walks(counted_evidence.take_reads())
            ],
            [1, 1]
        );
    } else {
        assert_eq!(broker.mode, rtk_broker::ServingMode::FailClosed);
        let failures = &broker.report.failures;
        assert!(
            failures.iter().any(|(kind, scope, reason)| {
                *kind == JournalKind::Evidence
                    && *scope == Scope::Deployment
                    && format!("{reason:?}").contains("recovery/head")
            }),
            "{failures:?}"
        );
        if matches!(case, Record::Lost) {
            assert_eq!(broker.report.evidence_gaps.len(), 4);
            assert!(format!("{failures:?}").contains("make a new verified copy into empty stores"));
        }
        assert!(
            broker
                .report
                .evidence_gaps
                .contains(&(space, rtk_store::EvidenceGap::new(request)))
        );
        let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
        let read = owner
            .call(&rtk_proto::CursorRead {
                space,
                after: rtk_types::Seq(sent.annotation.statement.seq.0 - 1),
                max: 1,
            })
            .await;
        assert_eq!(
            Item::from_frame(&read).unwrap().body(),
            Some(b"survived".to_vec())
        );
        owner.close().await;
    }
    broker.stop().await;
    task.abort();
    let _ = task.await;
}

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
async fn published_heads(path: &Path, before: Option<&[u8]>) -> Vec<u8> {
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
    let access = rtk_testkit::credential_api::S3_ACCESS_KEY;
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

    // The first start creates the seed; the witnesses pin the key derived from it.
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
    let tablet: AuthorityAck = open_or_refusal(&laptop.call(&revoke(&tablet_id)).await).unwrap();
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
    let (bobs_old, bobs_lost) = (
        env.org.device_of(bob_id.principal),
        env.org.device_of(bob_id.principal),
    );
    open_or_refusal::<AuthorityAck>(&bob.call(&revoke(&bobs_old)).await).unwrap();
    // The log as the backup will hold it.
    let enrolled = kt_entry_of(
        laptop_id.principal,
        &laptop_id.credential,
        &[&laptop_id.certificate, &phone_id.certificate],
    );
    open_or_refusal::<KtPublished>(
        &laptop
            .call(&KtPublish {
                publication: env.org.sign_kt(KtPublication {
                    org: env.org.id,
                    entry: enrolled.clone(),
                    previous: None,
                    journal: tablet.position,
                    issued_at: now(),
                }),
            })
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
    published_heads(&heads, before.as_deref()).await;
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let phone = Client::connect(process.addr, &env.ca, &phone_id).await;
    phone.close().await;
    let revocation = revoke(&phone_id);
    let first: AuthorityAck = open_or_refusal(&laptop.call(&revocation).await).unwrap();
    let attempted = attempt(&bob_id, space, request, Generation(1), EffectClass::E3);
    let recorded: AttemptAck = open_or_refusal(&bob.call(&attempted).await).unwrap();
    // The laptop's owner enrolls a watch: the org's identity authority publishes it.
    let watch_id = env.org.device_of(laptop_id.principal);
    let journal = first.position;
    let published = |entry: &rtk_kt::KtEntry, previous, journal| KtPublish {
        publication: env.org.sign_kt(KtPublication {
            org: env.org.id,
            entry: entry.clone(),
            previous,
            journal,
            issued_at: now(),
        }),
    };
    let grown = kt_entry_of(
        laptop_id.principal,
        &laptop_id.credential,
        &[
            &laptop_id.certificate,
            &phone_id.certificate,
            &watch_id.certificate,
        ],
    );
    let digest = Some(rtk_broker::wire::kt_entry_digest(&enrolled).unwrap());
    let grown_log: KtPublished =
        open_or_refusal(&laptop.call(&published(&grown, digest, journal)).await).unwrap();
    laptop.close().await;
    bob.close().await;
    process.stop().await;
    // The witnesses see that log at the next start.
    let before = std::fs::read(&heads).ok();
    let process = Process::spawn(&config, None, false).await;
    published_heads(&heads, before.as_deref()).await;
    let seen = cosigned(&env, process.addr, grown_log.size).await;
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    // Nobody has witnessed what follows: another removal, and a new space.
    let earlier = store.objects.lock().unwrap().clone();
    open_or_refusal::<AuthorityAck>(&bob.call(&revoke(&bobs_lost)).await).unwrap();
    let (late, _) = space_with(&mut laptop, &mut [&mut bob]).await;
    let mut process = process;
    process.kill();
    process.exit().await;

    // The disk is lost; the backup is loaded.
    std::fs::remove_dir_all(&state).unwrap();
    copy_directory(&backup, &state);

    // Without heads kept apart from the broker, nothing shows the journals complete (§19), whether
    // nobody witnessed them or what the witnesses signed was lost with the disk.
    let aside = independent.path().join("aside.rce");
    for (what, configuration) in [("no witnesses", &text), ("no heads", &witnessed)] {
        std::fs::remove_dir_all(&state).unwrap();
        copy_directory(&backup, &state);
        std::fs::write(&config, configuration).unwrap();
        std::fs::rename(&heads, &aside).unwrap();
        let unproven = Process::spawn(&config, None, true).await;
        assert_eq!(unproven.mode, "FailClosed", "{what}");
        assert_eq!(
            Https::new(unproven.addr, &env.ca)
                .request("GET", "/v1/kt/checkpoint", Vec::new(), &[])
                .await
                .status,
            503,
            "an older head is not served as the current one"
        );
        let said = unproven.lines.clone();
        unproven.stop().await;
        assert!(
            said.lock()
                .unwrap()
                .iter()
                .any(|line| line.starts_with("key-transparency incomplete")),
            "{what}: {said:?}"
        );
        std::fs::rename(&aside, &heads).unwrap();
    }

    std::fs::remove_dir_all(&state).unwrap();
    copy_directory(&backup, &state);
    // With `journal.witnessing` it finds the heads it retained by itself, too.
    let with_heads = witnessed.replace(
        "[journal]\n",
        &format!("[journal]\nwitnessed_heads = \"{}\"\n", heads.display()),
    );
    std::fs::write(&config, &with_heads).unwrap();

    // Whoever holds the bucket's write credential would conceal them: they put back the versions
    // from before, which the broker once wrote for that very place (§19).
    let whole = store.objects.lock().unwrap().clone();
    let bobs = format!(
        "{}/head",
        scope_path(
            "/bucket/journals",
            rtk_proto::Scope::Principal(bob_id.principal)
        )
    );
    for name in [bobs, "/bucket/journals/authority/scopes".to_owned()] {
        store
            .objects
            .lock()
            .unwrap()
            .insert(name.clone(), earlier[&name].clone());
        let concealed = Process::spawn(&config, None, true).await;
        assert_eq!(concealed.mode, "FailClosed", "{name}");
        let lines = concealed.lines.clone();
        concealed.stop().await;
        let object = name.strip_prefix("/bucket/journals/authority/").unwrap();
        assert!(
            lines
                .lock()
                .unwrap()
                .iter()
                .any(|line| line.starts_with("journal-failure authority") && line.contains(object)),
            "{name}: {lines:?}"
        );
        *store.objects.lock().unwrap() = whole.clone();
        std::fs::remove_dir_all(&state).unwrap();
        copy_directory(&backup, &state);
        std::fs::write(&config, &with_heads).unwrap();
    }
    let restored = Process::spawn(&config, None, true).await;
    assert_eq!(restored.mode, "Serving", "both journals are complete");
    assert_eq!(
        Client::establish(restored.addr, &env.ca, &bobs_lost, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied),
        "the removal that nobody had witnessed is in force"
    );
    // The log is the one the witnesses and members saw, not the backup's.
    let current = checkpoint(&env, restored.addr).await;
    assert_eq!(current.head(), seen.head());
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
        "the attempt made after the backup is known, so whoever takes the request up finds it"
    );
    // Both devices go on, the one enrolled after the backup included.
    let watch = Client::connect(restored.addr, &env.ca, &watch_id).await;
    watch.close().await;
    assert!(
        restored
            .lines
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.starts_with("unwitnessed") && line.contains(&late.to_string())),
        "the restore names the scope only the journal vouches for"
    );
    // The next publication extends the witnessed log, and the witnesses co-sign it.
    let last = kt_entry_of(
        laptop_id.principal,
        &laptop_id.credential,
        &[&laptop_id.certificate, &watch_id.certificate],
    );
    let digest = Some(rtk_broker::wire::kt_entry_digest(&grown).unwrap());
    let next: KtPublished =
        open_or_refusal(&laptop.call(&published(&last, digest, journal)).await).unwrap();
    assert_eq!(next.size, grown_log.size + 1);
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

    // The witnesses are asked again at the next start, not a minute later.
    let before = std::fs::read(&heads).unwrap();
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving", "it showed that nothing is missing");
    published_heads(&heads, Some(&before)).await;

    let last_seen = cosigned(&env, process.addr, next.size).await;
    process.stop().await;

    // Another server goes on from the backup, while this one runs although it was given up. Both
    // have the same key, so only the journals tell which of them is the server.
    let (elsewhere, seen_there) = (
        env.dir.path().join("elsewhere"),
        independent.path().join("elsewhere"),
    );
    copy_directory(&backup, &elsewhere);
    std::fs::create_dir(&seen_there).unwrap();
    for entry in std::fs::read_dir(independent.path()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), seen_there.join(entry.file_name())).unwrap();
        }
    }
    let mut witnessing = witnessing;
    witnessing.retained_heads = seen_there.join("heads.rce");
    std::fs::write(
        seen_there.join("witnessing.json"),
        serde_json::to_vec(&witnessing).unwrap(),
    )
    .unwrap();
    let there = elsewhere.join("broker.toml");
    let text_there = std::fs::read_to_string(&config)
        .unwrap()
        .replace(state.to_str().unwrap(), elsewhere.to_str().unwrap())
        .replace(
            independent.path().to_str().unwrap(),
            seen_there.to_str().unwrap(),
        );
    std::fs::write(&there, text_there).unwrap();
    let old = Process::spawn(&config, None, false).await;
    assert_eq!(old.mode, "Serving");
    let said = |id: &Identity, text: &[u8]| message(id, space, 1, &Spec::text(), text);
    let mut laptop = Client::connect(old.addr, &env.ca, &laptop_id).await;
    // The new server has not seen what the old one still accepts, so this follows the message before.
    let to_new = said(&laptop_id, b"to the new one");
    let before = laptop.call(&said(&laptop_id, b"to the old one")).await;
    let seq = open_or_refusal::<rtk_proto::SendAccepted>(&before)
        .unwrap()
        .annotation
        .statement
        .seq
        .0;
    let new = Process::spawn(&there, None, true).await;
    assert_eq!(new.mode, "Serving");
    // It ends the sessions it has, and whoever comes back can read there and send nothing.
    assert!(
        laptop.ended(Duration::from_secs(60)).await.is_some(),
        "the old server ends the original session"
    );
    let mut reader = Client::connect(old.addr, &env.ca, &laptop_id).await;
    resume(&mut reader, space, seq - 1).await;
    let read = items(&mut reader, 1, WAIT).await;
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].space(), space);
    assert_eq!(read[0].seq(), seq);
    assert_eq!(read[0].body().unwrap(), b"to the old one");
    let sent = reader.call(&said(&laptop_id, b"too late")).await;
    assert_eq!(
        open_or_refusal::<rtk_proto::SendAccepted>(&sent).unwrap_err(),
        Outcome::Fenced
    );
    reader.close().await;
    old.stop().await;
    let (status, refused) = Process::refused(&config).await;
    assert!(!status.success());
    assert!(refused.contains("went on without it"), "{refused}");
    // A state predating the marker (or one that lost it) cannot claim the journal either.
    std::fs::remove_file(state.join("generation")).unwrap();
    let (status, refused) = Process::refused(&config).await;
    assert!(!status.success());
    assert!(refused.contains("went on without it"), "{refused}");
    // The refused start took nothing from the server that goes on.
    let mut laptop = Client::connect(new.addr, &env.ca, &laptop_id).await;
    open_or_refusal::<rtk_proto::SendAccepted>(&laptop.call(&to_new).await).unwrap();
    open_or_refusal::<AuthorityAck>(
        &laptop
            .call(&revoke(&env.org.device_of(laptop_id.principal)))
            .await,
    )
    .unwrap();
    laptop.close().await;
    new.stop().await;
    let new = Process::spawn(&there, None, false).await;
    assert_eq!(new.mode, "Serving", "it is the server now");
    new.stop().await;

    // The whole state directory is lost, and no backup of it is left but the broker's seed.
    std::fs::remove_dir_all(&state).unwrap();
    configure(&env, &state, &object_store(&endpoint));
    std::fs::write(&config, &with_heads).unwrap();
    private_file(&state.join("broker.seed"), &seed);
    private_file(&credentials, format!("{access}\n{secret}\n").as_bytes());
    let process = Process::spawn(&config, None, true).await;
    assert_eq!(process.mode, "Serving");
    assert_eq!(
        checkpoint(&env, process.addr).await.head(),
        last_seen.head()
    );
    let laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    laptop.close().await;
    let watch = Client::connect(process.addr, &env.ca, &watch_id).await;
    watch.close().await;
    process.stop().await;
}

/// The broker's checkpoint of `size` entries, once both witnesses co-signed it.
async fn cosigned(env: &Env, broker: std::net::SocketAddr, size: u64) -> rtk_kt::CheckpointNote {
    tokio::time::timeout(WAIT, async {
        loop {
            let note = checkpoint(env, broker).await;
            assert_eq!(note.head().size, size);
            // The broker's own signature and both witnesses'.
            if note.signatures().len() >= 3 {
                return note;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the witnesses co-sign a head that extends the one they saw")
}

/// The broker's current KT checkpoint.
async fn checkpoint(env: &Env, broker: std::net::SocketAddr) -> rtk_kt::CheckpointNote {
    let reply = Https::new(broker, &env.ca)
        .request("GET", "/v1/kt/checkpoint", Vec::new(), &[])
        .await;
    assert_eq!(reply.status, 200);
    rtk_kt::CheckpointNote::from_note(reply.body).unwrap()
}

/// Write a private credentials file and return the store's transport secret.
fn credentials(state: &Path) -> String {
    let access = rtk_testkit::credential_api::S3_ACCESS_KEY;
    let secret = data_encoding::HEXLOWER.encode(&[random16(), random16()].concat());
    write_credentials(state, access, &secret);
    secret
}
fn write_credentials(state: &Path, access: &str, secret: &str) {
    private_file(
        &state.join("object-store.credentials"),
        format!("{access}\n{secret}\n").as_bytes(),
    );
}

/// The journal's head object, spelled out independently of the store's own type.
#[derive(serde::Serialize, serde::Deserialize)]
struct Head {
    head: rtk_proto::JournalHead,
    holder: rtk_proto::BrokerId,
    revision: u64,
}

type Objects = std::collections::HashMap<String, (Vec<u8>, String)>;

/// The objects of one scope of the authority journal under `prefix`.
fn scope_path(prefix: &str, scope: rtk_proto::Scope) -> String {
    let bytes = rtk_codec::to_vec(&scope).unwrap();
    format!(
        "{prefix}/authority/{}",
        data_encoding::HEXLOWER.encode(&bytes)
    )
}

/// What somebody with the bucket's write credential can do: continue the scope's hash chain with
/// `event`. The codes are left as they are on the objects the forgery is made from.
fn forge(objects: &mut Objects, scope: rtk_proto::Scope, event: rtk_proto::AuthorityEvent) {
    /// A journaled event without the broker's additions.
    #[derive(serde::Serialize)]
    struct Record {
        event: rtk_proto::AuthorityEvent,
        data: Data,
    }
    #[derive(serde::Serialize)]
    struct Data {
        card: Option<()>,
        credential: Option<()>,
        delivery: Option<()>,
    }
    const CODE: usize = 32;
    let path = scope_path("/bucket/journals", scope);
    let (sealed, tag) = objects[&format!("{path}/head")].clone();
    let (code, content) = sealed.split_at(CODE);
    let mut head: Head = rtk_codec::from_slice(content).unwrap();
    let entry = rtk_proto::JournalEntry::after(
        &head.head,
        head.head.generation,
        event.dedup_key().unwrap(),
        rtk_codec::to_vec(&Record {
            event,
            data: Data {
                card: None,
                credential: None,
                delivery: None,
            },
        })
        .unwrap(),
    )
    .unwrap();
    head.head = entry.head();
    head.revision += 1;
    let sealed = |content: Vec<u8>| [code, &content].concat();
    objects.insert(
        format!(
            "{path}/{}-{}",
            entry.position(),
            data_encoding::HEXLOWER.encode(&entry.hash().0)
        ),
        (sealed(rtk_codec::to_vec(&entry).unwrap()), tag.clone()),
    );
    objects.insert(
        format!("{path}/head"),
        (sealed(rtk_codec::to_vec(&head).unwrap()), tag),
    );
}

/// The store is somebody else's machine, and the journals are what a restart believes (§4.1,
/// §19). An object that this broker did not write for its place closes the broker like a gap in
/// the chain, names itself, and has no effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_object_the_broker_did_not_write_closes_it_at_the_next_start() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = env.dir.path().join("broker");
    broker_directory(&state);
    let secret = credentials(&state);
    let (endpoint, store, _s3) = rtk_testkit::s3::serve_s3(
        &env.ca,
        rtk_testkit::s3::Authentication::SigV4(secret.clone()),
    )
    .await;
    let config = configure(&env, &state, &object_store(&endpoint));

    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let tablet_id = env.org.device_of(laptop_id.principal);
    let bob_id = env.org.identity();
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut laptop, &mut [&mut bob]).await;
    let sent = send_text(&mut laptop, space, 1, b"not burned").await;
    let seq = sent.annotation.statement.seq;
    open_or_refusal::<AuthorityAck>(&laptop.call(&revoke(&tablet_id)).await).unwrap();
    laptop.close().await;
    bob.close().await;
    process.stop().await;

    // Another broker of the same org, with a seed of its own, revoked the phone in its journal.
    let other = env.dir.path().join("other");
    broker_directory(&other);
    write_credentials(&other, rtk_testkit::credential_api::S3_ACCESS_KEY, &secret);
    let other_config = configure(&env, &other, &object_store(&endpoint));
    let text = std::fs::read_to_string(&other_config).unwrap();
    let primary = text
        .lines()
        .find(|line| line.starts_with("path = "))
        .unwrap()
        .to_owned();
    std::fs::write(
        &other_config,
        text.replace(&primary, "path = \"other.db\"")
            .replace("/bucket/journals", "/bucket/other"),
    )
    .unwrap();
    let process = Process::spawn(&other_config, None, false).await;
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    open_or_refusal::<AuthorityAck>(&laptop.call(&revoke(&phone_id)).await).unwrap();
    laptop.close().await;
    process.stop().await;

    let whole = store.objects.lock().unwrap().clone();
    let person = rtk_proto::Scope::Principal(laptop_id.principal);
    let person_head = format!("{}/head", scope_path("/bucket/journals", person));
    let room = rtk_proto::Scope::Space(space);
    let room_head = format!("{}/head", scope_path("/bucket/journals", room));
    assert!(whole.contains_key(&person_head) && whole.contains_key(&room_head));

    let mut cases: Vec<(&str, Objects, &str)> = Vec::new();
    let mut objects = whole.clone();
    forge(
        &mut objects,
        person,
        rtk_proto::AuthorityEvent::Revocation {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Device {
                principal: laptop_id.principal,
                device: phone_id.device,
            },
            compromised_since: None,
            at: now(),
        },
    );
    cases.push(("a forged revocation", objects, &person_head));
    let mut objects = whole.clone();
    forge(
        &mut objects,
        room,
        rtk_proto::AuthorityEvent::Burn(rtk_proto::BurnNotice {
            space,
            seq,
            header_digest: sent.annotation.statement.header_digest,
            trigger_class: rtk_proto::BurnTriggerClass::TimeBased,
            authorization_ref: [0; 32],
        }),
    );
    cases.push(("a forged burn", objects, &room_head));
    let mut objects = whole.clone();
    let moved = objects[&room_head].clone();
    objects.insert(person_head.clone(), moved);
    cases.push(("an object from another place", objects, &person_head));
    let mut objects = whole.clone();
    let foreign = scope_path("/bucket/other", person);
    let own = scope_path("/bucket/journals", person);
    for (path, object) in &whole {
        if let Some(name) = path.strip_prefix(&foreign) {
            objects.insert(format!("{own}{name}"), object.clone());
        }
    }
    cases.push(("another broker's objects", objects, &person_head));

    for (what, objects, named) in cases {
        *store.objects.lock().unwrap() = objects;
        let process = Process::spawn(&config, None, false).await;
        assert_eq!(process.mode, "FailClosed", "{what}");
        // The revocation did not happen.
        let phone = Client::connect(process.addr, &env.ca, &phone_id).await;
        phone.close().await;
        let object = named
            .strip_prefix("/bucket/journals/authority/")
            .unwrap()
            .to_owned();
        let lines = process.lines.clone();
        process.stop().await;
        let lines = lines.lock().unwrap();
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("journal-failure authority")
                    && line.contains(&object)),
            "{what}: {lines:?}"
        );
    }

    *store.objects.lock().unwrap() = whole;
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving", "what the broker wrote is whole");
    let phone = Client::connect(process.addr, &env.ca, &phone_id).await;
    phone.close().await;
    // Nor did the burn. While the space's journal could not be read, nothing showed that, and
    // the message was withheld.
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let request = rtk_proto::CursorRead {
        space,
        after: rtk_types::Seq(seq.0 - 1),
        max: 1,
    };
    // A cold membership lookup can exceed the broker's short read
    // deadline. Retry only that refusal, never a missing or burned row.
    let deadline = tokio::time::Instant::now() + WAIT;
    let item = loop {
        let read = bob.call(&request).await;
        if let Some(item) = Item::from_frame(&read) {
            break item;
        }
        assert_eq!(refused(&read), Outcome::TargetUnavailable);
        assert!(
            tokio::time::Instant::now() < deadline,
            "membership lookup stayed unavailable"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(item.space(), space);
    assert_eq!(item.seq(), seq.0);
    assert_eq!(item.body(), Some(b"not burned".to_vec()));
    bob.close().await;
    process.stop().await;
}

/// PRD §19 step 4: an evidence journal that is whole as far as it goes, but behind what the broker
/// had applied, leaves the outcome of every open effect of its space unknown. The operator is told
/// each of them, and only them, and a broker that can't read what was open does not start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_is_told_every_effect_a_short_journal_leaves_open() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = env.dir.path().join("broker");
    broker_directory(&state);
    let secret = credentials(&state);
    let (endpoint, store, _s3) = rtk_testkit::s3::serve_s3(
        &env.ca,
        rtk_testkit::s3::Authentication::SigV4(secret.clone()),
    )
    .await;
    let config = configure(&env, &state, &object_store(&endpoint));
    let (alice_id, bob_id) = (env.org.identity(), env.org.identity());
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    let mut alice = Client::connect(process.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(process.addr, &env.ca, &bob_id).await;
    let (short, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let (whole, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let mut requests = Vec::new();
    for space in [short, short, whole] {
        requests.push(request_and_claim(&mut bob, space, EffectClass::E3).await);
    }
    let tries = async |bob: &mut Client, space, request| {
        let attempt = attempt(&bob_id, space, request, Generation(1), EffectClass::E3);
        open_or_refusal::<AttemptAck>(&bob.call(&attempt).await).unwrap();
    };
    tries(&mut bob, short, requests[0]).await;
    tries(&mut bob, whole, requests[2]).await;
    let earlier = store.objects.lock().unwrap().clone();
    tries(&mut bob, short, requests[1]).await;
    alice.close().await;
    bob.close().await;
    process.stop().await;

    // The evidence of one space is again what it was before the last attempt.
    let scope = rtk_codec::to_vec(&rtk_proto::Scope::Space(short)).unwrap();
    let path = format!(
        "/bucket/journals/evidence/{}/",
        data_encoding::HEXLOWER.encode(&scope)
    );
    {
        let mut objects = store.objects.lock().unwrap();
        assert!(objects.keys().any(|name| name.starts_with(&path)));
        objects.retain(|name, _| !name.starts_with(&path));
        let before = earlier.into_iter();
        objects.extend(before.filter(|(name, _)| name.starts_with(&path)));
    }
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "FailClosed");
    let lines = process.lines.clone();
    process.stop().await;
    let mut told: Vec<_> = lines
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.starts_with("evidence-gap "))
        .cloned()
        .collect();
    let mut open: Vec<_> = requests[..2]
        .iter()
        .map(|request| {
            format!(
                "evidence-gap space={short} request={request} outcome=outcome-unknown: evidence-gap"
            )
        })
        .collect();
    told.sort();
    open.sort();
    assert_eq!(told, open);

    env.execute(Db::Primary, "UPDATE claims SET value = x'00'", &[])
        .await;
    let (status, why) = Process::refused(&config).await;
    assert!(!status.success(), "{why}");
}

/// The brokers of a cluster share their journals but no seed, so they share a key file (§19).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cluster_over_an_object_store_shares_one_key() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let first = env.dir.path().join("first");
    broker_directory(&first);
    let secret = credentials(&first);
    let (endpoint, _store, _s3) = rtk_testkit::s3::serve_s3(
        &env.ca,
        rtk_testkit::s3::Authentication::SigV4(secret.clone()),
    )
    .await;
    let journal = object_store(&endpoint);
    let keyed = journal.replacen("ca = ", "key = \"journal.key\"\nca = ", 1);
    let key = data_encoding::HEXLOWER.encode(&[random16(), random16()].concat());
    let config = configure(&env, &first, &keyed);
    let (_, missing) = Process::refused(&config).await;
    assert!(missing.contains("openssl rand -hex 32"), "{missing}");
    private_file(&first.join("journal.key"), format!("{key}\n").as_bytes());
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    open_or_refusal::<AuthorityAck>(&laptop.call(&revoke(&phone_id)).await).unwrap();
    laptop.close().await;
    process.stop().await;

    // The second node: a disk and a seed of its own.
    let second = env.dir.path().join("second");
    broker_directory(&second);
    write_credentials(&second, rtk_testkit::credential_api::S3_ACCESS_KEY, &secret);
    let own_primary = |config: &Path| {
        let text = std::fs::read_to_string(config).unwrap();
        let primary = text
            .lines()
            .find(|line| line.starts_with("path = "))
            .unwrap()
            .to_owned();
        std::fs::write(config, text.replace(&primary, "path = \"second.db\"")).unwrap();
    };
    let member = data_encoding::HEXLOWER.encode(&[random16(), random16()].concat());
    let lease =
        format!("[lease]\ncoordinator = \"raft\"\npath = \"raft.db\"\nmembers = [\"{member}\"]\n");
    let config = configure(&env, &second, &format!("{journal}{lease}"));
    own_primary(&config);
    let (status, without) = Process::refused(&config).await;
    assert!(!status.success());
    assert!(
        without.contains("journal.object_store.key") && without.contains("openssl rand -hex 32"),
        "{without}"
    );

    let config = configure(&env, &second, &keyed);
    own_primary(&config);
    let wrong = data_encoding::HEXLOWER.encode(&[random16(), random16()].concat());
    private_file(&second.join("journal.key"), wrong.as_bytes());
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "FailClosed", "another key reads nothing");
    process.stop().await;
    std::fs::remove_file(second.join("journal.key")).unwrap();
    private_file(&second.join("journal.key"), key.as_bytes());
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    assert_eq!(
        Client::establish(process.addr, &env.ca, &phone_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied),
        "the second node enforces what the first journaled"
    );
    process.stop().await;
}

/// Run `rtk-broker` with `args` to its end: whether it succeeded, and its standard error.
async fn run(args: &[&std::ffi::OsStr]) -> (bool, String) {
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-broker", "rtk-broker"))
        .await
        .unwrap();
    let output = tokio::process::Command::new(binary)
        .args(args)
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(WAIT, output).await.unwrap().unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// One broker becomes a node of a cluster and keeps its journals: it exports the key they carry
/// (§18.3, §19). Without its seed it cannot be restored, and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_broker_grows_into_a_cluster_with_its_journals() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = env.dir.path().join("broker");
    broker_directory(&state);
    let secret = credentials(&state);
    let (endpoint, _store, _s3) = rtk_testkit::s3::serve_s3(
        &env.ca,
        rtk_testkit::s3::Authentication::SigV4(secret.clone()),
    )
    .await;
    let journal = object_store(&endpoint);
    let single = configure(&env, &state, &journal);
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let process = Process::spawn(&single, None, false).await;
    let mut laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    open_or_refusal::<AuthorityAck>(&laptop.call(&revoke(&phone_id)).await).unwrap();
    laptop.close().await;
    process.stop().await;

    // The node's own peer certificate, and two peers that are not running yet.
    let ca = common::peers::PeerCa::new();
    let certificate = ca.issue("node-0.peers.test");
    std::fs::write(state.join("peer-cert.pem"), &certificate.cert_pem).unwrap();
    private_file(
        &state.join("peer-key.pem"),
        certificate.key_pem().as_bytes(),
    );
    std::fs::write(state.join("peer-ca.pem"), ca.root_pem()).unwrap();
    let own = rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let mut members = vec![rtk_proto::BrokerId::from_key(&own)];
    let mut peers = String::new();
    for seed in [1, 2] {
        let key = rtk_broker::BrokerKeys::from_seed(&[seed; 32], "rtk.broker.kt")
            .unwrap()
            .verifying_key();
        members.push(rtk_proto::BrokerId::from_key(&key));
        peers.push_str(&format!(
            "[[federation.peers]]\nkey = \"{}\"\nname = \"node-{seed}.peers.test\"\n\
             address = \"127.0.0.1:{}\"\nca = \"peer-ca.pem\"\norgs = []\n",
            data_encoding::HEXLOWER.encode(&key.to_bytes()),
            rtk_testkit::free_port(),
        ));
    }
    let members = members
        .iter()
        .map(|member| format!("\"{}\"", data_encoding::HEXLOWER.encode(member.as_bytes())))
        .collect::<Vec<_>>()
        .join(",");
    let cluster = format!(
        "[lease]\ncoordinator = \"raft\"\npath = \"raft.db\"\nmembers = [{members}]\n\
         [federation]\nlisten = \"127.0.0.1:0\"\ntls_cert = \"peer-cert.pem\"\n\
         tls_key = \"peer-key.pem\"\n{peers}"
    );
    let config = configure(&env, &state, &format!("{journal}{cluster}"));
    let (_, refusal) = Process::refused(&config).await;
    assert!(
        refusal.contains("--export-journal-key") && refusal.contains("openssl rand"),
        "{refusal}"
    );
    let key = state.join("journal.key");
    let export: [&std::ffi::OsStr; 3] = [
        "--export-journal-key".as_ref(),
        state.as_ref(),
        key.as_ref(),
    ];
    let (exported, said) = run(&export).await;
    assert!(exported, "{said}");
    let (again, _) = run(&export).await;
    assert!(!again, "an existing file is not written over");
    let keyed = journal.replacen("ca = ", "key = \"journal.key\"\nca = ", 1);
    let config = configure(&env, &state, &format!("{keyed}{cluster}"));
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    let laptop = Client::connect(process.addr, &env.ca, &laptop_id).await;
    laptop.close().await;
    assert_eq!(
        Client::establish(process.addr, &env.ca, &phone_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied),
        "what the single broker journaled is in force"
    );
    process.stop().await;

    let single = configure(&env, &state, &journal);
    std::fs::remove_file(state.join("broker.seed")).unwrap();
    let (started, said) = run(&["--restore".as_ref(), single.as_ref()]).await;
    assert!(!started && said.contains("broker.seed"), "{said}");
    assert!(!state.join("broker.seed").exists(), "no new seed is made");
}

/// §19. The daemon regenerates broker.toml each time it starts a personal broker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_personal_broker_keeps_external_observations_through_sdk_preparation() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = env.path("home/broker");
    let external = env.path("external");
    broker_directory(&state);
    broker_directory(&external);
    let settings = format!(
        "progress_dir = {}\nencryption_layer = \"volume\"\nat_rest_encryption = \"LUKS2\"\nbackup_retention_days = 9\n",
        toml::Value::String(external.to_str().unwrap().into())
    );
    std::fs::write(state.join("storage.toml"), settings).unwrap();
    let mut last = 0;
    for _ in 0..2 {
        rtk_sdk::local_broker::prepare(&state, env.org.anchor.clone(), rtk_testkit::free_port())
            .unwrap();
        let path = state.join("broker.toml");
        let config = rtk_broker::BrokerConfig::load(&path).unwrap();
        assert!(
            rtk_broker::operator_statement(&config.operator)
                .storage()
                .qualified()
        );
        assert_eq!(config.state.progress_dir.as_ref(), Some(&external));
        let broker = rtk_broker::launch(&config, false).await.unwrap();
        broker.shutdown().await;
        std::fs::remove_file(path).unwrap();
        let dir = std::fs::read_dir(&external)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let current = ["primary", "authority", "evidence"]
            .into_iter()
            .map(|name| {
                rusqlite::Connection::open_with_flags(
                    dir.join(name),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )
                .unwrap()
                .query_row("SELECT version FROM rtk_local_progress", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap()
            })
            .sum::<i64>();
        assert!(current > last);
        last = current;
    }
}
