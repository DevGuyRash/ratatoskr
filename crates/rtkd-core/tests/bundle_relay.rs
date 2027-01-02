//! Offline sending by bundle (PRD §5.1): a member that cannot reach the sequencer writes its
//! sends into a bundle addressed to the sequencer, and a connected member that imports the bundle
//! carries them there, where they are sequenced as their sender's own sends, exactly once.
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod governance;

use rtk_api::{dto::*, ops};
use rtk_broker::wire::RelayedSend;
use rtk_proto::{BundleItem, SendAccepted, SendMessage, Signed, UnverifiedBundle};
use rtk_types::{HasOutcome, Outcome};
use std::time::Duration;

async fn import(api: &api::Api, upload: u8, bundle: &[u8]) -> BundleResult {
    let upload = TransferId([upload; 16]);
    api::completed(
        api.call::<ops::BlobWrite>(&BlobWriteRequest {
            upload,
            offset: 0,
            data: bundle.to_vec(),
            complete: true,
        })
        .await,
    );
    api::completed(
        api.call::<ops::BundleImport>(&BundleImportRequest {
            uploads: vec![upload],
        })
        .await,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connected_importer_carries_offline_sends_to_the_sequencer_once() {
    let fixture = governance::Fixture::with_members(2).await;
    let space = fixture.space;
    let (alice, bob) = (fixture.members[0].clone(), fixture.members[1].clone());
    let thread = bob.endpoint().space_info(space).await.unwrap().main_thread;
    let courier = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;

    // Bob loses the sequencer and writes a send into a bundle addressed to it.
    bob.sequencer().await.unwrap().stop().await.unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "written while offline".into(),
            supersedes: None,
        }),
    );
    compose.wake = rtk_types::WakeLevel::Normal;
    compose.wake_targets = [alice.principal()].into();
    bob.endpoint().send(compose).await.unwrap();
    let bundles = bob
        .endpoint()
        .export_bundle(
            space,
            rtk_types::Seq(0),
            rtk_proto::MAX_BUNDLE_LEN,
            rtk_proto::MAX_BUNDLE_ITEMS,
        )
        .await
        .unwrap();
    assert_eq!(bundles.len(), 1);

    // Alice imports it while connected: the outbound send reaches the sequencer.
    let result = import(&courier, 1, &bundles[0]).await;
    assert!(
        !result.outcomes.contains(&Outcome::CapabilityAbsent),
        "{result:?}"
    );
    let delivered = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let found = alice
                .endpoint()
                .search_after(space, "written while offline".into(), None, 10)
                .await
                .unwrap();
            if let Some(message) = found.into_iter().next() {
                break message;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the relayed send is sequenced and delivered");
    let entry = alice
        .endpoint()
        .history_entry(delivered)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.sender, bob.principal(), "sequenced as Bob's own send");

    // Carrying the bundle again sequences nothing new.
    let again = import(&courier, 2, &bundles[0]).await;
    assert!(
        !again.outcomes.contains(&Outcome::CapabilityAbsent),
        "{again:?}"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        alice
            .endpoint()
            .search_after(space, "written while offline".into(), None, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    // Read the original broker decision, even though the recipient was live.
    let identity = bob.endpoint().identity().await.unwrap();
    let message = outbound(&bundles[0], &bob.endpoint().device_key())
        .pop()
        .unwrap();
    assert_eq!(
        message.statement.header.statement.wake_requested,
        rtk_types::WakeLevel::Normal
    );
    let prior = alice
        .sequencer()
        .await
        .unwrap()
        .request::<_, SendAccepted>(
            &RelayedSend {
                message,
                certificate: identity.certificate,
                credential: identity.credential,
            },
            governance::WAIT,
        )
        .await
        .unwrap();
    assert!(prior.deduplicated);
    assert_eq!(
        prior.annotation.statement.wake_granted,
        rtk_types::WakeLevel::None
    );
    courier.close().await;
    drop((alice, bob));
    fixture.close().await;
}

/// The outbound sends a bundle carries, as their sender signed them.
fn outbound(bundle: &[u8], exporter: &rtk_crypto::VerifyingKey) -> Vec<Signed<SendMessage>> {
    UnverifiedBundle::decode(bundle)
        .unwrap()
        .verify(exporter)
        .unwrap()
        .items()
        .iter()
        .filter_map(|item| match item {
            BundleItem::SignedOutbound(send) => Some(send.clone()),
            _ => None,
        })
        .collect()
}

/// PRD §5.1 and §4.6: a bundle is transport, not authority. Whoever carries another member's
/// offline sends to the sequencer can change none of what that member's device signed (its
/// ciphertext, its header, or the monotonic state generation the sequencer keeps for it), cannot
/// present them under another certificate, and replaying them, by either route, sequences
/// nothing twice and moves no register.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_courier_can_change_nothing_in_a_relayed_send() {
    let fixture = governance::Fixture::with_members(2).await;
    let governance::Fixture {
        dirs,
        members,
        space,
        broker,
        address,
        devices,
        ..
    } = fixture;
    let (alice, bob) = (members[0].clone(), members[1].clone());
    let thread = bob.endpoint().space_info(space).await.unwrap().main_thread;
    let a = alice.sequencer().await.unwrap();

    // Bob loses the sequencer and writes two sends into a bundle addressed to it.
    let b = bob.sequencer().await.unwrap();
    b.stop().await.unwrap();
    governance::until(async || {
        !matches!(
            *b.status().borrow(),
            rtk_sdk::ClientStatus::Connected { .. }
        )
    })
    .await;
    drop(b);
    let mut ids = Vec::new();
    for text in ["first offline send", "second offline send"] {
        ids.push(
            bob.endpoint()
                .send_text(space, thread, text.into())
                .await
                .unwrap(),
        );
    }
    let bundles = bob
        .endpoint()
        .export_bundle(
            space,
            rtk_types::Seq(0),
            rtk_proto::MAX_BUNDLE_LEN,
            rtk_proto::MAX_BUNDLE_ITEMS,
        )
        .await
        .unwrap();
    let sends = outbound(&bundles[0], &bob.endpoint().device_key());
    assert_eq!(sends.len(), 2, "each offline send travels signed by Bob");
    let (first, second) = (sends[0].clone(), sends[1].clone());
    let bobs = bob.endpoint().identity().await.unwrap();
    let alices = alice.endpoint().identity().await.unwrap();
    let carry = |message: Signed<SendMessage>| RelayedSend {
        message,
        certificate: bobs.certificate.clone(),
        credential: bobs.credential.clone(),
    };
    let relay = async |relayed: RelayedSend| {
        a.request::<_, SendAccepted>(&relayed, Duration::from_secs(10))
            .await
    };

    // The carrier raises the generation Bob's device signed: refused, nothing sequenced.
    let mut raised = first.clone();
    raised.statement.device_generation = 1_000_000_000;
    assert_eq!(
        relay(carry(raised)).await.unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    // The carrier changes the ciphertext Bob's device signed.
    let mut altered = first.clone();
    let last = altered.statement.mls.len() - 1;
    altered.statement.mls[last] ^= 1;
    assert_eq!(
        relay(carry(altered)).await.unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    // The carrier presents Bob's send under its own certificate and credential.
    assert_eq!(
        relay(RelayedSend {
            message: first.clone(),
            certificate: alices.certificate.clone(),
            credential: alices.credential.clone(),
        })
        .await
        .unwrap_err()
        .outcome(),
        Outcome::SignatureInvalid
    );
    // Even a send Bob's own device signed is checked as its send would be: a header whose
    // ciphertext is another message's (the MLS framing's AAD is not this header) is refused.
    let spliced = Signed::sign(
        SendMessage {
            file_instruction: None,
            audit: None,
            parent_proof: None,
            header: first.statement.header.clone(),
            mls: second.statement.mls.clone(),
            device_generation: first.statement.device_generation,
        },
        &devices[1],
    )
    .unwrap();
    assert_eq!(
        relay(carry(spliced)).await.unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    let found = alice
        .endpoint()
        .search_after(space, "offline send".into(), None, 10)
        .await
        .unwrap();
    let mut texts = Vec::new();
    for message in &found {
        texts.push(alice.endpoint().history_entry(*message).await.unwrap());
    }
    assert!(found.is_empty(), "no altered send was sequenced: {texts:?}");

    // The send as Bob signed it is sequenced once; carried again, it is the same result.
    let accepted = relay(carry(first.clone())).await.unwrap();
    assert!(!accepted.deduplicated);
    let again = relay(carry(first.clone())).await.unwrap();
    assert!(again.deduplicated);
    assert_eq!(
        again.annotation.statement.seq,
        accepted.annotation.statement.seq
    );
    let mut replayed = first.clone();
    replayed.statement.device_generation += 1;
    assert_eq!(
        relay(carry(replayed)).await.unwrap_err().outcome(),
        Outcome::SignatureInvalid,
        "a replay cannot carry another generation"
    );

    // Bob comes back on a new session: his own outbox sends what the courier carried without
    // sequencing it twice, and the register holds no generation his device did not reach, so he
    // is not taken for a restored copy.
    let connector = rtkd_core::endpoint::remote_connector(
        &address,
        std::fs::read(dirs[0].path().join("broker/tls.der")).unwrap(),
        vec![std::net::Ipv4Addr::LOCALHOST.into()],
    )
    .unwrap();
    let b = rtk_sdk::BrokerClient::start_bootstrap(bob.endpoint().clone(), connector);
    b.connected(governance::WAIT).await.unwrap();
    assert_eq!(
        b.wait_accepted(ids[0], governance::WAIT).await.unwrap(),
        accepted.annotation.statement.seq,
        "Bob's own retry is the relayed send"
    );
    b.wait_accepted(ids[1], governance::WAIT).await.unwrap();
    let delivered = async |text: &'static str| {
        tokio::time::timeout(governance::WAIT, async {
            loop {
                let found = alice
                    .endpoint()
                    .search_after(space, text.into(), None, 10)
                    .await
                    .unwrap();
                if !found.is_empty() {
                    break found.len();
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("delivered")
    };
    assert_eq!(delivered("second offline send").await, 1);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        delivered("first offline send").await,
        1,
        "the relayed send and Bob's own retry are one message"
    );
    assert_eq!(
        b.synchronize_endpoint().await.unwrap(),
        rtk_sdk::StartupState::Normal
    );
    b.close().await;
    drop((a, alice, bob, members, dirs));
    broker.shutdown().await;
}

/// The public import response distinguishes buffered text from refusals
/// and carries a manifest warning even if every individual item succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn import_reports_the_missing_position_and_stale_text_history() {
    let fixture = governance::Fixture::with_members(2).await;
    let space = fixture.space;
    let (alice, bob) = (&fixture.members[0], &fixture.members[1]);
    let reader = api::Api::start(fixture.dirs[1].path(), bob.clone()).await;
    let sender = alice.endpoint();
    let thread = sender.space_info(space).await.unwrap().main_thread;
    let a = alice.sequencer().await.unwrap();
    let b = bob.sequencer().await.unwrap();
    b.stop().await.unwrap();
    let before = bob.endpoint().space_info(space).await.unwrap().cursor;
    let mut messages = Vec::new();
    for text in ["first", "second", "third"] {
        let id = sender.send_text(space, thread, text.into()).await.unwrap();
        a.wait_accepted(id, governance::WAIT).await.unwrap();
        messages.push(sender.sent_ref(id).await.unwrap());
    }
    assert_eq!(messages[0].seq.0, before.0 + 1);
    let file = sender
        .export_bundle_with_options(space, before, rtk_proto::MAX_BUNDLE_LEN, 100, false)
        .await
        .unwrap()
        .remove(0);
    let source = UnverifiedBundle::decode(&file)
        .unwrap()
        .verify(&sender.device_key())
        .unwrap();
    let seal = |items, stamp| {
        rtk_proto::Bundle::seal(
            &fixture.devices[0],
            sender.device(),
            space,
            stamp,
            1,
            1,
            items,
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let mut stamp = source.manifest().stamp;
    let tail = seal(source.items()[1..].to_vec(), stamp);
    let waiting = import(&reader, 81, &tail).await;
    assert_eq!(
        (waiting.accepted, waiting.history, waiting.rejected),
        (0, 0, 0)
    );
    assert_eq!(
        waiting.waiting,
        [BundleWait {
            space,
            position: messages[0].seq,
            count: 2
        }]
    );
    assert!(bob.endpoint().body(messages[2]).await.is_err());

    stamp.policy_generation = rtk_types::Generation(0);
    let stale = seal(vec![source.items()[0].clone()], stamp);
    let result = import(&reader, 82, &stale).await;
    assert_eq!(
        (result.accepted, result.history, result.rejected),
        (0, 1, 0)
    );
    assert!(result.waiting.is_empty());
    assert!(result.outcomes.contains(&Outcome::BundleStale));
    assert_eq!(
        bob.endpoint()
            .inbox_entry(messages[0])
            .await
            .unwrap()
            .unwrap()
            .state,
        rtk_sdk::InboxState::HistoryOnly
    );
    assert!(bob.endpoint().body(messages[2]).await.is_ok());
    reader.close().await;
    drop((a, b));
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qr_export_reuses_transfer_slots_across_a_long_conversation() {
    let fixture = governance::Fixture::with_members(2).await;
    let space = fixture.space;
    let alice = &fixture.members[0];
    let api = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let sender = alice.endpoint();
    let info = sender.space_info(space).await.unwrap();
    let a = alice.sequencer().await.unwrap();
    let bob = &fixture.members[1];
    bob.sequencer().await.unwrap().stop().await.unwrap();
    let mut receiver = rtk_sdk::QrReceiver::new(bob.endpoint().clone());
    let mut messages = Vec::new();
    // The text alone needs more than 256 symbols at 1024 bytes each.
    for i in 0..17 {
        let id = sender
            .send_text(
                space,
                info.main_thread,
                format!("{i} {}", "word ".repeat(3200)),
            )
            .await
            .unwrap();
        a.wait_accepted(id, governance::WAIT).await.unwrap();
        messages.push(sender.sent_ref(id).await.unwrap());
    }
    let last = sender
        .send_text(space, info.main_thread, "end".into())
        .await
        .unwrap();
    let end = a.wait_accepted(last, governance::WAIT).await.unwrap();
    messages.push(sender.sent_ref(last).await.unwrap());
    assert_eq!(
        bob.endpoint().space_info(space).await.unwrap().cursor,
        info.cursor
    );
    let mut request = BundleExportRequest {
        spaces: vec![space],
        after: Some(info.cursor),
        include_outbox: false,
        qr: true,
        cursor: None,
    };
    let mut count = 0;
    let mut sequences = 0;
    let mut late = None;
    let mut first_cursor = None;
    loop {
        let page = api::completed(api.call::<ops::BundleExport>(&request).await);
        let parts = page.items;
        assert!(parts.len() <= 256);
        if request.cursor.is_none() {
            // The first sequence fits once, but not twice. A failed attempt
            // must leave the spare slots free and the first page intact.
            assert!(parts.len() > 128 && parts.len() < 256);
            assert!(matches!(
                api.call::<ops::BundleExport>(&request).await.reply,
                Reply::Reported {
                    outcome: Outcome::Overloaded,
                    ..
                }
            ));
            let probe = TransferId([43; 16]);
            api::completed(
                api.call::<ops::BlobWrite>(&BlobWriteRequest {
                    upload: probe,
                    offset: 0,
                    data: vec![1],
                    complete: true,
                })
                .await,
            );
            api::completed(
                api.call::<ops::BlobRemove>(&BlobRequest { upload: probe })
                    .await,
            );
        }
        count += parts.len();
        let total = parts.len();
        for (index, part) in parts.into_iter().enumerate() {
            let chunk = api::completed(
                api.call::<ops::BlobRead>(&BlobReadRequest {
                    upload: part.upload,
                    offset: 0,
                    length: u32::try_from(part.size).unwrap(),
                })
                .await,
            );
            assert!(chunk.complete);
            assert_eq!(
                receiver.scan(&chunk.data).await.unwrap().is_some(),
                index + 1 == total
            );
            api::completed(
                api.call::<ops::BlobRemove>(&BlobRequest {
                    upload: part.upload,
                })
                .await,
            );
        }
        sequences += 1;
        assert!(sequences <= 18);
        let Some(cursor) = page.next_cursor else {
            break;
        };
        if sequences == 1 {
            first_cursor = Some(cursor.clone());
            // Shrink the already exported prefix by multiple messages, so
            // repacking from the beginning would move the next boundary.
            for &message in &messages[..2] {
                bob.endpoint().body(message).await.unwrap();
                sender.burn_local(message).await.unwrap();
                assert!(sender.body(message).await.is_err());
            }
            let id = sender
                .send_text(space, info.main_thread, "after snapshot".into())
                .await
                .unwrap();
            a.wait_accepted(id, governance::WAIT).await.unwrap();
            late = Some(sender.sent_ref(id).await.unwrap());
        }
        request.cursor = Some(cursor);
    }
    assert!(count > 256 && sequences >= 2);
    assert!(bob.endpoint().body(late.unwrap()).await.is_err());
    assert_eq!(bob.endpoint().space_info(space).await.unwrap().cursor, end);
    for message in messages {
        bob.endpoint().body(message).await.unwrap();
    }
    drop(receiver);
    // A different scan is still at the first boundary. A deletion in
    // its unread suffix must be reported instead of silently skipping it.
    request.cursor = first_cursor;
    sender
        .burn_local(sender.sent_ref(last).await.unwrap())
        .await
        .unwrap();
    let reply = api.call::<ops::BundleExport>(&request).await;
    assert!(matches!(reply.reply, Reply::Reported {
        outcome: Outcome::BundleStale, reason: Some(reason), ..
    } if reason.contains("begin again")));
    request.after = Some(end);
    request.cursor = None;
    assert!(
        !api::completed(api.call::<ops::BundleExport>(&request).await)
            .items
            .is_empty()
    );
    api.close().await;
    drop(a);
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_outbox_sends_in_a_published_page_are_beyond_recall() {
    let fixture = governance::Fixture::with_members(2).await;
    let space = fixture.space;
    let bob = &fixture.members[1];
    bob.sequencer().await.unwrap().stop().await.unwrap();
    let api = api::Api::start(fixture.dirs[1].path(), bob.clone()).await;
    let sender = bob.endpoint();
    let info = sender.space_info(space).await.unwrap();
    let mut settings = sender.operational_defaults().await.unwrap();
    settings.bundle_max_items = 1;
    sender
        .configure_operational_defaults(settings)
        .await
        .unwrap();
    let send = |text: &str| sender.send_text(space, info.main_thread, text.to_owned());
    let first = send("first page").await.unwrap();
    let second = send("later page").await.unwrap();
    let mut request = BundleExportRequest {
        spaces: vec![space],
        after: Some(info.cursor),
        include_outbox: true,
        qr: true,
        cursor: None,
    };
    let page = api::completed(api.call::<ops::BundleExport>(&request).await);
    assert!(page.next_cursor.is_some());
    assert!(!sender.withdraw_text(first).await.unwrap());
    assert!(sender.withdraw_text(second).await.unwrap());

    // Leave the first page staged and use every remaining transfer slot.
    for index in page.items.len()..256 {
        api::completed(
            api.call::<ops::BlobWrite>(&BlobWriteRequest {
                upload: TransferId((index as u128).to_be_bytes()),
                offset: 0,
                data: Vec::new(),
                complete: true,
            })
            .await,
        );
    }
    // Put the new send in the refused page alongside the first, which
    // remains in the offline outbox until the broker acknowledges it.
    let mut settings = sender.operational_defaults().await.unwrap();
    settings.bundle_max_items = 2;
    sender
        .configure_operational_defaults(settings)
        .await
        .unwrap();
    for qr in [true, false] {
        request.qr = qr;
        let refused = send("no room").await.unwrap();
        assert!(matches!(
            api.call::<ops::BundleExport>(&request).await.reply,
            Reply::Reported {
                outcome: Outcome::Overloaded,
                ..
            }
        ));
        assert!(sender.withdraw_text(refused).await.unwrap());
    }
    assert!(!sender.withdraw_text(first).await.unwrap());
    api.close().await;
    fixture.close().await;
}

async fn reconnect(f: &governance::Fixture, index: usize) -> rtk_sdk::BrokerClient {
    let connector = rtkd_core::endpoint::remote_connector(
        &f.address,
        std::fs::read(f.dirs[0].path().join("broker/tls.der")).unwrap(),
        vec![std::net::Ipv4Addr::LOCALHOST.into()],
    )
    .unwrap();
    let client =
        rtk_sdk::BrokerClient::start_bootstrap(f.members[index].endpoint().clone(), connector);
    client.connected(governance::WAIT).await.unwrap();
    client
}

async fn queued_file(f: &governance::Fixture, index: usize) -> Vec<u8> {
    let sender = f.members[index].endpoint();
    let after = sender.space_info(f.space).await.unwrap().cursor;
    let mut files = sender
        .export_bundle(
            f.space,
            after,
            rtk_proto::MAX_BUNDLE_LEN,
            rtk_proto::MAX_BUNDLE_ITEMS,
        )
        .await
        .unwrap();
    assert_eq!(files.len(), 1);
    files.remove(0)
}

/// §5.1 T-BUN-14 and §24 T31. The courier cannot reseal the text or repeat
/// a losing admission. Only the original device can send the text again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_losing_offline_commit_is_refused_and_the_sender_reseals_the_message_once() {
    let f = governance::Fixture::with_members(4).await;
    let (owner, sender) = (&f.members[0], &f.members[1]);
    let a = owner.sequencer().await.unwrap();
    let rights = ["space:admin", "invite"].map(|name| rtk_policy::Right::new(name).unwrap());
    let grant = owner
        .endpoint()
        .extend_authority(&a, f.space, sender.principal(), rights.into())
        .await
        .unwrap();
    let base = a.wait_accepted(grant, governance::WAIT).await.unwrap();
    governance::until(async || sender.endpoint().space_info(f.space).await.unwrap().cursor >= base)
        .await;
    let invitation = sender
        .endpoint()
        .invite(f.space, f.members[3].principal())
        .await
        .unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = f.members[3]
        .endpoint()
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("the fixture allows the admission")
    };
    sender.sequencer().await.unwrap().stop().await.unwrap();
    let before = sender.endpoint().space_info(f.space).await.unwrap();
    let text = "from the losing epoch";
    let id = sender
        .endpoint()
        .send_text(f.space, before.main_thread, text.into())
        .await
        .unwrap();
    let pending = sender.endpoint().admit(*offer).await.unwrap();
    let file = queued_file(&f, 1).await;
    let sends = outbound(&file, &sender.endpoint().device_key());
    let digest = sends[0].statement.header.digest().unwrap();

    governance::admit(owner, &f.members[2], owner, f.space).await;
    let courier = api::Api::start(f.dirs[0].path(), owner.clone()).await;
    let report = import(&courier, 31, &file).await;
    assert!(report.outcomes.contains(&Outcome::EpochStale), "{report:?}");
    assert_eq!(report.accepted, 0);
    let b = reconnect(&f, 1).await;
    let seq = b.wait_accepted(id, governance::WAIT).await.unwrap();
    let message = sender.endpoint().sent_ref(id).await.unwrap();
    assert_eq!(message.header_digest, digest);
    assert_eq!(
        b.wait_accepted(pending.commit, governance::WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::EpochStale
    );
    governance::until(async || owner.endpoint().space_info(f.space).await.unwrap().cursor >= seq)
        .await;
    assert_eq!(
        owner
            .endpoint()
            .search_after(f.space, text.into(), None, 10)
            .await
            .unwrap(),
        vec![message]
    );
    for member in [owner, sender] {
        let info = member.endpoint().space_info(f.space).await.unwrap();
        assert_eq!(info.epoch, before.epoch + 1);
        assert!(info.members.contains(&f.members[2].principal()));
        assert!(!info.members.contains(&f.members[3].principal()));
    }
    b.close().await;
    courier.close().await;
    drop(a);
    f.close().await;
}

/// §5.1 T-BUN-17. The broker orders both encrypted writes. The losing
/// writer learns the conditional outcome when it reads that order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_offline_writers_learn_the_register_order_chosen_by_bundle_delivery() {
    let f = governance::Fixture::new().await;
    let (carrier, first, second) = (&f.members[0], &f.members[1], &f.members[2]);
    governance::admit(carrier, second, first, f.space).await;
    let thread = carrier
        .endpoint()
        .space_info(f.space)
        .await
        .unwrap()
        .main_thread;
    let name = || "owner".to_owned();
    let initial = carrier
        .endpoint()
        .write_register(f.space, thread, name(), vec![0], None)
        .await
        .unwrap();
    let base = carrier
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(initial, governance::WAIT)
        .await
        .unwrap();
    for writer in [first, second] {
        governance::until(async || {
            writer
                .endpoint()
                .register(f.space, name())
                .await
                .unwrap()
                .is_some_and(|value| value.seq == base)
        })
        .await;
        writer.sequencer().await.unwrap().stop().await.unwrap();
    }
    let losing = first
        .endpoint()
        .write_register(f.space, thread, name(), vec![1], Some(base))
        .await
        .unwrap();
    let winning = second
        .endpoint()
        .write_register(f.space, thread, name(), vec![2], Some(base))
        .await
        .unwrap();
    let earlier = queued_file(&f, 1).await;
    let later = queued_file(&f, 2).await;
    let courier = api::Api::start(f.dirs[0].path(), carrier.clone()).await;
    assert_eq!(import(&courier, 41, &later).await.accepted, 1);
    assert_eq!(import(&courier, 42, &earlier).await.accepted, 1);
    let b = reconnect(&f, 1).await;
    let c = reconnect(&f, 2).await;
    let won = c.wait_accepted(winning, governance::WAIT).await.unwrap();
    assert_eq!(
        b.wait_accepted(losing, governance::WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    for member in &f.members {
        governance::until(async || {
            member.endpoint().space_info(f.space).await.unwrap().cursor > won
        })
        .await;
        let current = member
            .endpoint()
            .register(f.space, name())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.seq, won);
        assert_eq!(current.value, vec![2]);
    }
    b.close().await;
    c.close().await;
    courier.close().await;
    f.close().await;
}
