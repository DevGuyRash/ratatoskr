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
use rtk_identity::RecoveryCode;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject, HeaderBurnClass,
    Payload, TextPayload,
};
use rtk_sdk::Compose;
use rtk_types::{BurnClass, BurnTrigger, DurationMs, MessageRef, Outcome, SpaceId, Timestamp};
use rtkd_core::{
    endpoint::EndpointRuntime,
    recovery::{NewBackupCode, backup_code_offered},
};

/// The backup's own key, as the holder of `code` unwraps it on a device of their own.
fn unwrapped(backup: &[u8], code: &RecoveryCode) -> Vec<u8> {
    let limits = rtk_codec::Limits {
        max_size: backup.len(),
        ..rtk_codec::Limits::DEFAULT
    };
    let envelope: rtk_sdk::BackupEnvelope =
        rtk_codec::from_slice_with_limits(backup, limits).unwrap();
    envelope.unwrap_key(&code.backup_key()).unwrap().to_vec()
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
        recovery_key: None,
        prf: None,
        at_authority: false,
        passphrase,
        expires,
    };

    // A code that is still on this device and nowhere else would be lost with it, so nothing is
    // sealed to it alone.
    bob.endpoint().prepare_recovery_handoff().await.unwrap();
    let refused = b
        .call::<ops::BackupCreate>(&create(BackupHistory::None, None, expires))
        .await;
    assert_eq!(outcome(refused.reply), Outcome::CapabilityAbsent);
    // Nor is a passphrase enough: whoever forgets it would have nothing. The refusal says how to get
    // a backup code, and with that one both open the backup.
    let phrase = upload(&b, 10, b"lantern orbit canyon velvet harbor").await;
    let refused = b
        .call::<ops::BackupCreate>(&create(BackupHistory::None, Some(phrase), expires))
        .await;
    let Reply::Reported {
        outcome: refused,
        reason,
        ..
    } = refused.reply
    else {
        panic!("a backup without a code was made");
    };
    assert_eq!(refused, Outcome::CapabilityAbsent);
    assert_eq!(backup_code_offered(&reason.unwrap()), Some(bob.principal()));
    let paper = NewBackupCode::make(bob.principal());
    let mut request = create(BackupHistory::None, Some(phrase), expires);
    request.recovery_key =
        Some(serde_json::from_value(paper.recovery_key().unwrap().into()).unwrap());
    let own = api::completed(b.call::<ops::BackupCreate>(&request).await);
    let named = paper.name().unwrap();
    assert!(own.notices.iter().any(|said| {
        said.contains(&format!("Your backup code named {named} opens this backup"))
            && said.contains("If you lose the code, only its passphrase or passkey does")
    }));
    let own = download(&b, &own.backup).await;
    let written = rtkd_core::recovery::typed(&paper.written()).unwrap();
    let opened = unwrapped(&own, &RecoveryCode::from_bytes(written.as_ref()).unwrap());
    let inspected = api::completed(
        b.call::<ops::BackupManage>(&BackupManageRequest::List {
            files: vec![upload(&b, 11, &own).await],
            at_authority: false,
        })
        .await,
    );
    assert_eq!(inspected.backups[0].opens, ["backup-code", "passphrase"]);
    assert_eq!(inspected.backups[0].recovery_key, Some(named));
    let restored = api::completed(
        b.call::<ops::BackupRestore>(&BackupRestoreRequest {
            backup: Some(upload(&b, 12, &own).await),
            key: BackupKey::Recovery {
                upload: upload(&b, 13, &opened).await,
            },
        })
        .await,
    );
    assert_eq!(restored.messages, 0);
    let code = bob.endpoint().unsaved_recovery_code().await.unwrap();
    let code = RecoveryCode::from_bytes(&code.unwrap()).unwrap();
    bob.endpoint().recovery_code_saved().await.unwrap();

    // Whoever asks cannot have it sealed to a code of their own, or to what Bob's code said of
    // somebody else.
    let stranger = RecoveryCode::from_bytes(&[61; 16]).unwrap();
    for forged in [
        stranger.bind_backup_key(bob.principal()).unwrap(),
        code.bind_backup_key(alice.principal()).unwrap(),
    ] {
        let mut request = create(BackupHistory::Recent, None, expires);
        request.recovery_key = Some(Rce::new(&forged).unwrap());
        let refused = b.call::<ops::BackupCreate>(&request).await;
        assert_eq!(outcome(refused.reply), Outcome::SignatureInvalid);
    }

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
            backup: Some(backup),
            key: BackupKey::Recovery { upload: wrong },
        })
        .await;
    assert_eq!(outcome(refused.reply), Outcome::DecryptFailed);

    let key = upload(&b, 4, &unwrapped(&full, &code)).await;
    let restored = api::completed(
        b.call::<ops::BackupRestore>(&BackupRestoreRequest {
            backup: Some(backup),
            key: BackupKey::Recovery { upload: key },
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
    assert_eq!(message.on_behalf_of, None);
    assert_eq!(message.copy_attribution, Some(CopyAttribution::Unknown));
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
            backup: Some(backup),
            key: BackupKey::Passphrase { upload: phrase },
        })
        .await;
    assert_eq!(api::completed(again).messages, restored.messages);
    let backup = upload(&b, 6, &bare).await;
    let restore = async |key| {
        b.call::<ops::BackupRestore>(&BackupRestoreRequest {
            backup: Some(backup),
            key: BackupKey::Recovery { upload: key },
        })
        .await
    };
    // What opened one backup opens no other, and Bob's code opens each.
    assert_eq!(outcome(restore(key).await.reply), Outcome::DecryptFailed);
    let own = upload(&b, 7, &unwrapped(&bare, &code)).await;
    assert_eq!(api::completed(restore(own).await).messages, 0);

    // Another principal cannot take over what the backup says of Bob.
    let a = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let backup = upload(&a, 1, &full).await;
    let key = upload(&a, 2, &unwrapped(&full, &code)).await;
    let foreign = a
        .call::<ops::BackupRestore>(&BackupRestoreRequest {
            backup: Some(backup),
            key: BackupKey::Recovery { upload: key },
        })
        .await;
    assert!(
        matches!(
            &foreign.reply,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                reason: Some(reason),
                ..
            } if reason.contains("rtk --start-daemon enroll --recover")
        ),
        "{:?}",
        foreign.reply
    );

    a.close().await;
    b.close().await;
    drop((alice, bob));
    fixture.close().await;
}
