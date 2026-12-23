//! The user's endpoint backup through the daemon (PRD §7.9, §4.6(c)): what it carries and what
//! it never does, what opens it, and what a restored endpoint may take from it.
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod governance;
#[path = "support/restore.rs"]
mod restore;

use rtk_api::{dto::*, ops};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject, HeaderBurnClass,
    Payload, TextPayload,
};
use rtk_sdk::Compose;
use rtk_types::{BurnClass, BurnTrigger, DurationMs, MessageRef, Outcome, SpaceId, Timestamp};
use rtkd_core::endpoint::EndpointRuntime;

const SEED: [u8; 32] = [61; 32];

fn recovery_key() -> String {
    let key = rtk_custodian::backup::recovery_key(&SEED).public_key();
    data_encoding::HEXLOWER.encode(&key.to_bytes())
}

async fn upload(api: &api::Api, id: u8, bytes: &[u8]) -> TransferId {
    let upload = TransferId([id; 16]);
    api::completed(
        api.call::<ops::BlobWrite>(&BlobWriteRequest {
            upload,
            offset: 0,
            data: bytes.to_vec(),
            complete: true,
        })
        .await,
    );
    upload
}
async fn download(api: &api::Api, transfer: &CompletedTransfer) -> Vec<u8> {
    let mut bytes = Vec::new();
    while (bytes.len() as u64) < transfer.size {
        let chunk = api::completed(
            api.call::<ops::BlobRead>(&BlobReadRequest {
                upload: transfer.upload,
                offset: bytes.len() as u64,
                length: (transfer.size - bytes.len() as u64).min(256 * 1024) as u32,
            })
            .await,
        );
        bytes.extend(chunk.data);
    }
    bytes
}
fn outcome<T: std::fmt::Debug>(reply: Reply<T>) -> Outcome {
    match reply {
        Reply::Reported { outcome, .. } => outcome,
        reply => panic!("expected a refusal: {reply:?}"),
    }
}

async fn say(from: &EndpointRuntime, space: SpaceId, text: &str, burns: bool) -> MessageRef {
    let thread = from.endpoint().space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    );
    if burns {
        compose.burn = Some(HeaderBurnClass {
            triggers: BurnClass::new([BurnTrigger::AfterDuration {
                after: DurationMs::from_days(1),
            }]),
            hide_until_floor: false,
        });
    }
    let id = from.endpoint().send(compose).await.unwrap();
    let client = from.sequencer().await.unwrap();
    client.wait_accepted(id, governance::WAIT).await.unwrap();
    from.endpoint().sent_ref(id).await.unwrap()
}

/// A manifest one version on that also denies contact.
async fn tighten(runtime: &EndpointRuntime) -> rtk_proto::ConsentManifest {
    let held = runtime
        .endpoint()
        .consent_manifest(runtime.principal())
        .await
        .unwrap()
        .unwrap()
        .statement;
    let mut next = held.clone();
    next.base_version = Some(held.version);
    next.version += 1;
    next.issued_at = runtime.endpoint().now();
    next.rules.push(
        ConsentRule::new(
            ConsentSubject::Anyone,
            ConsentAction::Contact,
            ConsentDecision::Deny,
            None,
            ConsentScope::Global,
            None,
            false,
            None,
            None,
        )
        .unwrap(),
    );
    runtime
        .endpoint()
        .narrow_consent(next.clone())
        .await
        .unwrap();
    next
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_restores_contacts_and_opted_in_history_and_never_loosens_consent() {
    let mut fixture = governance::Fixture::with_members(2).await;
    let space = fixture.space;
    let alice = fixture.members[0].clone();
    let bob = fixture.members.pop().unwrap();
    let dir = fixture.dirs[1].path().to_owned();
    let b = api::Api::start(&dir, bob.clone()).await;

    let kept = say(&bob, space, "worth keeping", false).await;
    let burns = say(&bob, space, "gone tomorrow", true).await;
    let expires = bob
        .endpoint()
        .now()
        .saturating_add(DurationMs::from_days(30));
    let create = |history, passphrase, expires: Timestamp| BackupCreateRequest {
        space: Some(space),
        history,
        recovery_key: Some(recovery_key()),
        passphrase,
        expires,
    };

    // Without the opt-in, no content leaves in it and the space's declaration is unchanged.
    let bare = api::completed(
        b.call::<ops::BackupCreate>(&create(BackupHistory::None, None, expires))
            .await,
    );
    let bare = download(&b, &bare.backup).await;
    let declared = async || {
        bob.endpoint()
            .space_inventories(space)
            .await
            .unwrap()
            .declarations
            .into_iter()
            .any(|(_, declaration)| declaration.statement.user_backup)
    };
    assert!(!declared().await);

    // With it, the history goes in, a person's passphrase opens it too, and the space reads that
    // Bob's device keeps a user backup.
    let phrase = upload(&b, 1, b"correct horse battery staple\n").await;
    let view = api::completed(
        b.call::<ops::BackupCreate>(&create(BackupHistory::Recent, Some(phrase), expires))
            .await,
    );
    assert!(
        view.notices
            .iter()
            .any(|notice| notice == rtk_crypto::WEAK_PASSPHRASE_WARNING)
    );
    assert!(declared().await);
    let here = view.spaces.iter().find(|held| held.space == space).unwrap();
    assert!(here.messages >= 1);
    assert_eq!(
        here.omitted,
        [BackupOmittedView {
            reason: BackupOmission::BurnClass,
            messages: 1,
        }]
    );
    let full = download(&b, &view.backup).await;
    for canary in [&b"worth keeping"[..], b"gone tomorrow", b"correct horse"] {
        assert!(
            !full.windows(canary.len()).any(|window| window == canary),
            "the backup is only ciphertext"
        );
    }
    b.close().await;

    // The disk comes back from before the last tightening of Bob's consent; the backup is older
    // than both. Bob's spaces are rejoined, never restored from it.
    let bob = restore::restore(bob, &dir, &fixture.address, async |bob| {
        say(bob, space, "after the backup", false).await;
    })
    .await;
    let tightened = tighten(&bob).await;
    let b = api::Api::start(&dir, bob.clone()).await;
    let backup = upload(&b, 2, &full).await;
    let wrong = upload(&b, 3, &[9; 32]).await;
    let refused = b
        .call::<ops::BackupRestore>(&BackupRestoreRequest {
            backup,
            key: BackupKey::Recovery { upload: wrong },
        })
        .await;
    assert_eq!(outcome(refused.reply), Outcome::DecryptFailed);

    let seed = upload(&b, 4, &SEED).await;
    let restored = api::completed(
        b.call::<ops::BackupRestore>(&BackupRestoreRequest {
            backup,
            key: BackupKey::Recovery { upload: seed },
        })
        .await,
    );
    assert!(restored.consent, "what it refused is refused here");
    let held = bob
        .endpoint()
        .consent_manifest(bob.principal())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.statement, tightened);
    let read = async |b: &api::Api| {
        api::completed(
            b.call::<ops::BackupRead>(&BackupReadRequest {
                after: None,
                limit: 16,
            })
            .await,
        )
        .messages
    };
    let messages = read(&b).await;
    assert_eq!(restored.messages, messages.len() as u64);
    let message = messages.iter().find(|m| m.message == kept).unwrap();
    assert_eq!(message.text.as_deref(), Some("worth keeping"));
    assert_eq!(message.author, bob.principal());
    assert!(
        messages.iter().all(|m| m.message != burns),
        "a message with a burn class is never backed up"
    );
    let info = bob.endpoint().space_info(space).await.unwrap();
    assert!(
        info.devices.is_empty(),
        "no MLS state comes back with a backup: the space is rejoined"
    );

    // The passphrase opens it as well; a backup without history restores none.
    let phrase = upload(&b, 5, b"correct horse battery staple").await;
    let again = b
        .call::<ops::BackupRestore>(&BackupRestoreRequest {
            backup,
            key: BackupKey::Passphrase { upload: phrase },
        })
        .await;
    assert_eq!(api::completed(again).messages, restored.messages);
    let backup = upload(&b, 6, &bare).await;
    let bare = b
        .call::<ops::BackupRestore>(&BackupRestoreRequest {
            backup,
            key: BackupKey::Recovery { upload: seed },
        })
        .await;
    assert_eq!(api::completed(bare).messages, 0);

    // Another principal cannot take over what the backup says of Bob.
    let a = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let (backup, seed) = (upload(&a, 1, &full).await, upload(&a, 2, &SEED).await);
    let foreign = a
        .call::<ops::BackupRestore>(&BackupRestoreRequest {
            backup,
            key: BackupKey::Recovery { upload: seed },
        })
        .await;
    assert_eq!(outcome(foreign.reply), Outcome::PolicyDenied);

    a.close().await;
    b.close().await;
    drop((alice, bob));
    fixture.close().await;
}
