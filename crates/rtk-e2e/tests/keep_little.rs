//! PRD §6.15, §7.9, §8.1–§8.6. Two agent endpoints and a standalone SQLite broker.
//! Inspect the live log and the bytes left on all three machines, including their WALs.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::{Backend, Env};
use rtk_api::{dto::*, ops};
use rtk_broker::wire::{LogRecord, MessageRecord};
use rtk_store::{PrimaryStore, SqlitePrimaryStore};
use rtk_types::{BurnTrigger, DurationMs, MessageRef, Outcome, RequestId, SpaceId, WakeLevel};
use std::{fs, path::Path, time::Duration};
use support::{Daemon, completed};

const CREATE: &[&str] = &["space", "create", "--name", "temporary", "--keep-little"];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preview_create_and_refuse_conflicting_options() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (daemon, _broker, remote) = provisioned::provisioned(&env, "").await;
    up(&daemon, &remote).await;
    let (status, answer) = daemon.cli(&[CREATE, &["--preview"]].concat(), None).await;
    assert!(status.success(), "{answer}");
    let warning = "Anyone away for more than a day misses the message forever. Anyone away for more than a week must be let in again.";
    assert_eq!(answer["reply"]["result"]["absence_warning"], warning);
    let (status, help) = daemon.cli_human(&["space", "create", "--help"]).await;
    assert!(
        status.success()
            && help
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(warning),
        "{help}"
    );
    let plan = &answer["reply"]["result"]["space_creation"];
    assert_eq!(plan["history_policy"], "none");
    assert_eq!(plan["policy"]["history_none"], true);
    assert_eq!(
        plan["default_burn"]["triggers"],
        serde_json::json!([{"after-duration":{"after":86400000}}, "after-ack"])
    );
    assert_eq!(plan["retention"]["floor"], 0);
    assert_eq!(plan["retention"]["ceiling"], 604800000);
    assert!(plan["archive_custodians"].as_array().unwrap().is_empty());
    let mut edited = plan.clone();
    for (field, value) in [
        ("history_policy", serde_json::json!("archive")),
        (
            "default_burn",
            serde_json::json!({"triggers":["view-once"]}),
        ),
        ("retention", serde_json::json!({"floor":0,"ceiling":0})),
    ] {
        let mut bad = plan.clone();
        bad["keep_little"] = true.into();
        bad[field] = value;
        let (_, reply) = daemon
            .cli(&["space", "create", "--args", &bad.to_string()], None)
            .await;
        assert_eq!(reply["reply"]["outcome"], "policy-denied", "{reply}");
    }
    // The expanded preflight can be edited. A positive floor conflicts with after-ack.
    edited["keep_little"] = false.into();
    edited["retention"]["floor"] = 1.into();
    let (_, reply) = daemon
        .cli(&["space", "create", "--args", &edited.to_string()], None)
        .await;
    assert_eq!(
        reply["reply"]["outcome"], "burn-conflicts-retention-floor",
        "{reply}"
    );
    let (status, reply) = daemon.cli(CREATE, None).await;
    assert!(status.success(), "{reply}");
    let made: SpaceView = serde_json::from_value(reply["reply"]["result"].clone()).unwrap();
    for words in [
        "after one day",
        "every recipient endpoint acknowledges",
        "7 days",
    ] {
        assert!(made.label_text.contains(words), "{}", made.label_text);
    }
}

async fn up(daemon: &Daemon, remote: &str) -> UpResult {
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote.into()),
                display_name: None,
            })
            .await,
    )
}

async fn wait_for<T>(mut check: impl AsyncFnMut() -> Option<T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            if let Some(value) = check().await {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the expected change reached both devices and the broker")
}

async fn find(device: &Daemon, space: SpaceId, text: &str) -> Option<MessageRef> {
    let query = SearchRequest {
        space: Some(space),
        query: text.into(),
        page: PageRequest {
            space: Some(space),
            ..Default::default()
        },
    };
    completed(device.call::<ops::MessageSearch>(&query).await)
        .items
        .into_iter()
        .find(|item| item.text.as_deref() == Some(text))
        .map(|item| item.message)
}

async fn stored(store: &SqlitePrimaryStore, message: MessageRef) -> Option<MessageRecord> {
    let item = store
        .read_space_from(message.space, message.seq, 1)
        .await
        .unwrap()
        .into_iter()
        .find(|item| item.seq == message.seq)?;
    match LogRecord::decode(&item.ciphertext).unwrap() {
        LogRecord::Message(record) => Some(record),
        _ => None,
    }
}

async fn gone(device: &Daemon, message: MessageRef) -> bool {
    matches!(
        device
            .call::<ops::MessageRead>(&MessageRequest { message })
            .await
            .reply,
        Reply::Reported {
            outcome: Outcome::TargetBurned | Outcome::NotVisible,
            ..
        }
    )
}

fn visit(path: &Path, inspect: &mut impl FnMut(&Path)) {
    for entry in fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        if ty.is_dir() {
            visit(&entry.path(), inspect);
        } else if ty.is_file() {
            inspect(&entry.path());
        }
    }
}

// Distinguish an obsolete page in a SQLite file from bytes that are still in a live row.
fn live(device: &Daemon, probe: &[u8]) -> Vec<String> {
    let db = rusqlite::Connection::open_with_flags(
        device.state.path().join("endpoint.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.prepare("SELECT DISTINCT kind FROM sdk_records WHERE instr(value, ?1) OR instr(key, ?1) OR instr(secret, ?1)")
        .unwrap()
        .query_map([probe], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

const TEXT: &str = "transientquartzkingfisher";
const TITLE: &str = "transientvermillionfinch";
const NOTE: &str = "transientamethystpuffin";
const FILE: &[u8] = b"transientmalachitebluebird";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_ack_then_expiry_and_disk_inventory() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (agents, broker, remote) = provisioned::team(&env, &["", ""]).await;
    let [sender, reader] = &agents[..] else {
        unreachable!()
    };
    up(sender, &remote).await;
    let recipient = up(reader, &remote).await;
    let (status, preview) = sender.cli(&[CREATE, &["--preview"]].concat(), None).await;
    assert!(status.success(), "{preview}");
    let mut plan = preview["reply"]["result"]["space_creation"].clone();
    plan["retention"]["ceiling"] = 60000.into();
    plan["default_burn"]["triggers"][0]["after-duration"]["after"] = 40000.into();
    let (status, reply) = sender
        .cli(&["space", "create", "--args", &plan.to_string()], None)
        .await;
    assert!(status.success(), "{reply}");
    let view: SpaceView = serde_json::from_value(reply["reply"]["result"].clone()).unwrap();
    let space = view.space;
    assert!(
        view.label_text.contains("one minute"),
        "{}",
        view.label_text
    );
    completed(
        sender
            .call::<ops::SpaceInvite>(&InviteRequest {
                space,
                target: PrincipalTarget::Id {
                    principal: recipient.principal,
                },
                note: None,
            })
            .await,
    );
    wait_for(async || {
        match reader
            .call::<ops::SpaceGet>(&SpaceRequest { space })
            .await
            .reply
        {
            Reply::Completed { result } => {
                assert!(result.label_text.contains("after 40 seconds"));
                Some(())
            }
            _ => None,
        }
    })
    .await;
    let store = SqlitePrimaryStore::open(env.path("primary.db")).unwrap();
    let send = async |request: MessageSendRequest| {
        let text = &request.text;
        let reply = sender.call::<ops::MessageSend>(&request).await.reply;
        assert!(
            matches!(
                reply,
                Reply::Completed { .. }
                    | Reply::Reported {
                        outcome: Outcome::DurablyQueued,
                        ..
                    }
            ),
            "{reply:?}"
        );
        let message = wait_for(async || find(reader, space, text).await).await;
        let record = stored(&store, message).await.unwrap();
        let header = &record.header.statement;
        assert_eq!(
            header.burn_class.triggers.triggers(),
            &[
                BurnTrigger::AfterDuration {
                    after: DurationMs::from_secs(40)
                },
                BurnTrigger::AfterAck
            ]
        );
        assert_eq!(
            header.retention_class.ceiling(),
            Some(DurationMs::from_secs(60))
        );
        (message, record)
    };
    let mut request = MessageSendRequest {
        space,
        text: TEXT.into(),
        thread: None,
        idempotency_key: RequestId::from_bytes([41; 16]),
        automatic: None,
        reply_to: None,
        quote: None,
        mentions: vec![],
        role_mentions: vec![],
        audience: vec![],
        refs: vec![],
        attachments: vec![],
        wake: WakeLevel::None,
        wake_targets: vec![],
        retention: None,
        burn: None,
        derivative_policy: None,
    };
    let before = std::time::Instant::now();
    let (first, acknowledged) = send(request.clone()).await;
    assert!(!live(reader, TEXT.as_bytes()).is_empty());
    let ack = reader
        .call::<ops::Ack>(&AckRequest {
            message: first,
            acted_upon: false,
            preserve_for_report: None,
        })
        .await;
    assert!(
        matches!(
            ack.reply,
            Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
        ),
        "{ack:?}"
    );
    wait_for(async || {
        (gone(reader, first).await
            && gone(sender, first).await
            && stored(&store, first).await.is_none())
        .then_some(())
    })
    .await;
    assert!(before.elapsed() < Duration::from_secs(40));
    let proof = completed(
        sender
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Message(first),
                diagram: false,
            })
            .await,
    );
    assert!(proof.burns.iter().any(|t| matches!(t.decode().unwrap().statement.burn_authorization,
        rtk_proto::BurnAuthorization::AcknowledgmentBased { acknowledgments } if !acknowledgments.is_empty())));
    let thread = completed(
        sender
            .call::<ops::ThreadCreate>(&ThreadCreateRequest {
                space,
                title: TITLE.into(),
                retention: None,
                default_burn: None,
            })
            .await,
    )
    .thread;
    let title = async |device: &Daemon| {
        completed(
            device
                .call::<ops::ThreadList>(&PageRequest {
                    space: Some(space),
                    cursor: None,
                    limit: 64,
                })
                .await,
        )
        .items
        .into_iter()
        .any(|t| t.thread == thread && t.title == TITLE)
    };
    wait_for(async || title(reader).await.then_some(())).await;
    // Retain probes for sealed announcements too, including any other messages in the interval.
    let from = rtk_types::Seq(first.seq.0 + 1);
    let announcements: Vec<_> = store
        .read_space_from(space, from, 128)
        .await
        .unwrap()
        .into_iter()
        .filter_map(
            |entry| match LogRecord::decode(&entry.ciphertext).unwrap() {
                LogRecord::Message(m)
                    if m.header.statement.retention_class.ceiling()
                        == Some(DurationMs::from_secs(60)) =>
                {
                    Some(m.mls)
                }
                _ => None,
            },
        )
        .collect();
    assert!(!announcements.is_empty());
    request.thread = Some(thread);
    request.idempotency_key = RequestId::from_bytes([42; 16]);
    request.text = NOTE.into();
    request.attachments.push(AttachmentInput {
        name: "note.txt".into(),
        media_type: "text/plain".into(),
        expires_at: None,
        expires_after: None,
        source: AttachmentSource::Inline {
            data: FILE.to_vec(),
        },
    });
    let (last, unread) = send(request).await;
    let file = AttachmentReadRequest {
        message: last,
        index: 0,
        offset: 0,
        length: u32::try_from(FILE.len()).unwrap(),
    };
    assert_eq!(
        completed(reader.call::<ops::AttachmentRead>(&file).await).data,
        FILE
    );
    let mut chunks = Vec::new();
    visit(env.dir.path(), &mut |path| {
        if path.ends_with("0") && path.ancestors().any(|p| p.ends_with("blobs")) {
            chunks.push((path.to_owned(), fs::read(path).unwrap()));
        }
    });
    let [(path, chunk)] = &chunks[..] else {
        panic!("expected one sealed file")
    };
    let explain = ExplainRequest {
        target: ExplainTarget::Message(last),
        diagram: false,
    };
    wait_for(async || {
        let result = completed(sender.call::<ops::Explain>(&explain).await);
        (result.burns.iter().any(|t| {
            let stone = t.decode().unwrap().statement;
            matches!(
                stone.burn_authorization,
                rtk_proto::BurnAuthorization::TimeBased { .. }
            ) && stone.time >= unread.accepted_at.saturating_add(DurationMs::from_secs(40))
        }) && !title(reader).await
            && !title(sender).await
            && gone(sender, last).await
            && gone(reader, last).await
            && stored(&store, last).await.is_none()
            && !path.exists())
        .then_some(())
    })
    .await;
    for device in &agents {
        for text in [TEXT, NOTE] {
            assert!(find(device, space, text).await.is_none());
        }
        assert!(matches!(
            device.call::<ops::AttachmentRead>(&file).await.reply,
            Reply::Reported { .. }
        ));
    }
    drop(store);
    drop(broker);
    let mut agents = agents.into_iter();
    let mut a = agents.next().unwrap();
    let mut b = agents.next().unwrap();
    drop(a.process.take());
    drop(b.process.take());
    // SQLite can retain old pages. Search those too, but distinguish remnants from
    // a readable record, a loose file, a journal entry or a log line.
    let mut probes = vec![
        TEXT.as_bytes(),
        NOTE.as_bytes(),
        TITLE.as_bytes(),
        FILE,
        &acknowledged.mls[acknowledged.mls.len() / 2..][..32],
        &unread.mls[unread.mls.len() / 2..][..32],
        &chunk[chunk.len() / 2..][..32],
    ];
    for sealed in &announcements {
        probes.push(&sealed[sealed.len() / 2..][..32]);
    }
    for device in [&a, &b] {
        for (index, probe) in probes.iter().enumerate() {
            let copies = live(device, probe);
            assert!(copies.is_empty(), "probe {index} still live in {copies:?}");
        }
    }
    for (role, root) in [
        ("server", env.dir.path()),
        ("sender", a.state.path()),
        ("agent", b.state.path()),
    ] {
        visit(root, &mut |path| {
            let bytes = fs::read(path).unwrap();
            for (index, probe) in probes.iter().enumerate() {
                if bytes.windows(probe.len()).any(|w| w == *probe) {
                    let file = path.strip_prefix(root).unwrap();
                    println!("{role} {file:?} retains probe {index}");
                    let name = path.file_name().unwrap().to_string_lossy();
                    assert!(
                        name.starts_with("endpoint.db") || name.starts_with("primary.db"),
                        "unexpected copy in {file:?}"
                    );
                    assert!(
                        role != "server" || (index >= 4 && name.starts_with("primary.db")),
                        "unexpected server copy in {file:?}"
                    );
                }
            }
        });
    }
}
