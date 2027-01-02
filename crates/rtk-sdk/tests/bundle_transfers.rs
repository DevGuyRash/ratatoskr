mod common;
use common::{Member, Pki, WAIT, introduce};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    BundleItem, Payload, PrincipalKind, SecretEnvelope, SecretPayload, UnverifiedBundle,
};
use rtk_sdk::{BrokerClient, Compose, JoinDecision, SpaceKind};
use rtk_types::{DurationMs, HasOutcome, Outcome};

async fn transfers<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 6601, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 6602, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let before = alice
        .endpoint
        .send_text(space, thread, "before admission".into())
        .await
        .unwrap();
    a.wait_accepted(before, WAIT).await.unwrap();
    let earlier = alice.endpoint.sent_ref(before).await.unwrap();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let JoinDecision::Offer(offer) = bob.endpoint.consider_invitation(invitation).await.unwrap()
    else {
        panic!("group admission allowed")
    };
    let pending = alice.endpoint.admit(*offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    let after = welcome.commit.statement.seq;
    let file = alice
        .endpoint
        .export_welcome_bundle(welcome.clone(), bob.device)
        .await
        .unwrap();
    let sent = alice
        .endpoint
        .send_text(space, thread, "after admission".into())
        .await
        .unwrap();
    a.wait_accepted(sent, WAIT).await.unwrap();
    let later = alice.endpoint.sent_ref(sent).await.unwrap();
    let messages = alice
        .endpoint
        .export_bundle(space, rtk_types::Seq(0), 4 * 1024 * 1024, 128)
        .await
        .unwrap();
    for bytes in &messages {
        let denied = bob.endpoint.import_bundle(bytes.clone()).await.unwrap();
        assert!(
            denied
                .items
                .iter()
                .any(|item| item.outcome == Some(Outcome::NotAdmitted))
        );
    }
    let missing = bob.endpoint.import_bundle(file.clone()).await.unwrap();
    assert_eq!(missing.items[0].outcome, Some(Outcome::PolicyInputStale));
    assert!(bob.endpoint.space_info(space).await.is_err());
    // Checkpoint verification comes after the MLS join and deletion of
    // pending consent. A bad private binding must leave both retryable.
    let mut bad = welcome.clone();
    bad.checkpoint.statement.epoch_authenticator[0] ^= 1;
    let rejected = bob
        .endpoint
        .import_bundle_with_welcomes(file.clone(), vec![bad])
        .await
        .unwrap();
    assert_eq!(rejected.items[0].outcome, Some(Outcome::SignatureInvalid));
    assert!(bob.endpoint.space_info(space).await.is_err());
    let imported = bob
        .endpoint
        .import_bundle_with_welcomes(file.clone(), vec![welcome.clone()])
        .await
        .unwrap();
    assert_eq!(imported.items[0].outcome, None);
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, after);
    let repeat = bob
        .endpoint
        .import_bundle_with_welcomes(file, vec![welcome])
        .await
        .unwrap();
    assert_eq!(repeat.items[0].outcome, None);
    for _ in 0..2 {
        for bytes in &messages {
            bob.endpoint.import_bundle(bytes.clone()).await.unwrap();
        }
        assert_eq!(
            bob.endpoint.space_info(space).await.unwrap().cursor,
            later.seq
        );
        assert!(bob.endpoint.body(earlier).await.is_err());
        assert!(bob.endpoint.body(later).await.is_ok());
    }
    let key = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(6603));
    let envelope =
        rtk_crypto::hpke_seal(&key.public_key(), b"custody", b"", b"opaque custody input").unwrap();
    let handle = rtk_types::SecretHandle::new(
        rtk_types::SecretHandleId::from_bytes([43; 16]),
        "opaque handle".into(),
        rtk_types::SecretKind::Token,
        Vec::new(),
        None,
        pki.now().saturating_add(DurationMs::from_days(1)),
        Vec::new(),
    );
    let id = alice
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Secret(SecretPayload {
                handle,
                envelopes: vec![SecretEnvelope {
                    device: bob.device,
                    custodian_key: key.public_key(),
                    envelope: envelope.clone(),
                }],
                policy: vec![1, 2, 3],
                authority: None,
            }),
        ))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let source = alice.endpoint.sent_ref(id).await.unwrap();
    let files = alice
        .endpoint
        .export_bundle(space, after, 4 * 1024 * 1024, 128)
        .await
        .unwrap();
    let mut found = None;
    for file in files {
        let bundle = UnverifiedBundle::decode(&file)
            .unwrap()
            .verify(&alice.endpoint.device_key())
            .unwrap();
        let index = bundle
            .items()
            .iter()
            .position(|item| matches!(item, BundleItem::Secret(_)));
        let mut report = bob.endpoint.import_bundle(file.clone()).await.unwrap();
        if report.freshness == Some(Outcome::OfflineStale) {
            bob.endpoint.release_offline_stale().await.unwrap();
            report = bob.endpoint.import_bundle(file).await.unwrap();
        }
        if let Some(index) = index {
            assert_eq!(report.items[index].outcome, None);
            found = Some((report.bundle, index));
        }
    }
    let (bundle, index) = found.expect("secret-envelope item exported");
    let verified = bob
        .endpoint
        .bundle_secret_for_custodian(bundle, index, source, key.public_key())
        .await
        .unwrap();
    assert_eq!(verified.message(), source);
    assert_eq!(verified.payload().envelopes[0].envelope, envelope);
    bob.endpoint.burn_local(source).await.unwrap();
    assert_eq!(
        bob.endpoint
            .bundle_secret_for_custodian(bundle, index, source, key.public_key())
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::TargetBurned
    );
    a.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfers_on_sqlite() {
    let pki = common::system_pki();
    transfers(&pki, &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfers_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    transfers(&pki, &broker).await;
}

#[tokio::test]
async fn withdrawal_during_staging_invalidates_the_whole_handoff() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 6610, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let first = endpoint
        .send_text(space, thread, "still private".into())
        .await
        .unwrap();
    let second = endpoint
        .send_text(space, thread, "withdrawn".into())
        .await
        .unwrap();
    let (files, receipt) = endpoint
        .stage_bundle_files(space, rtk_types::Seq(0), rtk_proto::MAX_BUNDLE_LEN, 1, true)
        .await
        .unwrap();
    assert_eq!(files.len(), 2);
    assert!(endpoint.withdraw_text(second).await.unwrap());
    assert_eq!(
        endpoint
            .publish_bundles(vec![receipt])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BundleStale
    );
    assert!(endpoint.withdraw_text(first).await.unwrap());
}

/// The sealed uses of a file are made afresh on every release (§7.9). The export compares a staged
/// send with a new release of it, and a QR continuation recognizes the sends of the next page. Both
/// have to work for a message with a file, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_sends_with_files_travel_in_bundles_and_qr_pages() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 6620, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let info = endpoint.space_info(space).await.unwrap();
    let mut files = Vec::new();
    for bytes in [b"map".as_slice(), b"timetable"] {
        let file = endpoint.prepare_attachment(
            space,
            std::io::Cursor::new(bytes.to_vec()),
            "note.txt".into(),
            "text/plain".into(),
            1024,
            &client,
        );
        files.push(file.await.unwrap());
    }
    client.close().await;
    let mut expected = Vec::new();
    for file in files {
        let text = rtk_proto::TextPayload {
            text: "written on the road".into(),
            supersedes: None,
        };
        let mut compose = Compose::new(space, info.main_thread, Payload::Text(text));
        compose.attachments.push(file);
        expected.push(endpoint.send(compose).await.unwrap());
    }
    let carried = |file: &[u8]| {
        let bundle = UnverifiedBundle::decode(file)
            .unwrap()
            .verify(&endpoint.device_key())
            .unwrap();
        let mut sends = Vec::new();
        for item in bundle.items() {
            if let BundleItem::SignedOutbound(send) = item {
                sends.push(send.clone());
            }
        }
        sends
    };
    let mut envelopes = Vec::new();
    for _ in 0..2 {
        let after = rtk_types::Seq(u64::MAX);
        let files = endpoint
            .export_bundle(space, after, rtk_proto::MAX_BUNDLE_LEN, 128)
            .await
            .unwrap();
        let sends = carried(&files[0]);
        assert_eq!(sends.len(), 2);
        for send in sends {
            send.verify(&endpoint.device_key()).unwrap();
            envelopes.push(send.statement.file_instruction.unwrap());
        }
    }
    assert_ne!(envelopes[0], envelopes[2], "every release seals afresh");
    endpoint
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            bundle_max_items: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    let mut cursor = None;
    let mut scanned = Vec::new();
    loop {
        let after = rtk_types::Seq(u64::MAX);
        let page = endpoint.export_qr_page(vec![space], after, true, cursor);
        let (parts, next) = page.await.unwrap();
        let mut file = Vec::new();
        for part in parts {
            file.extend_from_slice(rtk_proto::QrPart::decode(&part).unwrap().data());
        }
        for send in carried(&file) {
            scanned.push(rtk_sdk::OutboxId(
                send.statement.header.statement.idempotency_key.0,
            ));
        }
        assert!(scanned.len() <= expected.len());
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(scanned, expected);
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    for id in expected {
        client.wait_accepted(id, WAIT).await.unwrap();
    }
    client.close().await;
}

use common as sdk;
#[path = "common/large_cards.rs"]
mod large_cards;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_welcome_transfers_stored_cards_only_in_the_private_binding() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 6670, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 6671, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let sender = &alice.endpoint;
    let space = sender
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let mut members = Vec::new();
    for seed in 6672..6676 {
        let member = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        introduce(&alice, &member).await;
        let peer = BrokerClient::start(member.endpoint.clone(), broker.connector());
        peer.connected(WAIT).await.unwrap();
        common::join(&pki, &alice, &a, &member, space).await;
        peer.close().await;
        members.push(member);
    }
    large_cards::grow(&pki, sender, &members).await;
    let invitation = sender.invite(space, bob.principal).await.unwrap();
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        JoinDecision::Offer(offer) => *offer,
        JoinDecision::Held { .. } => common::accept_from_airlock(&bob, space).await,
        JoinDecision::Declined => panic!("group admission allowed"),
    };
    sender
        .prepare_introductions(&a, None, space, bob.principal)
        .await
        .unwrap();
    let pending = sender.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = sender.welcome(pending).await.unwrap();
    assert!(welcome.stored.is_some());
    a.close().await;
    assert_eq!(
        sender
            .export_welcome_bundle(welcome.clone(), bob.device)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    let (file, binding) = sender
        .export_portable_welcome_bundle(welcome, bob.device)
        .await
        .unwrap();
    assert!(binding.stored.is_none());
    assert_eq!(binding.introductions.len(), 5);
    let bundle = UnverifiedBundle::decode(&file)
        .unwrap()
        .verify(&sender.device_key())
        .unwrap();
    assert!(
        matches!(bundle.items(), [BundleItem::Welcome { space: id, invitee, mls }]
        if *id == space && *invitee == bob.device && *mls == binding.welcome)
    );
    let report = bob
        .endpoint
        .import_bundle_with_welcomes(file, vec![binding])
        .await
        .unwrap();
    assert_eq!(report.items[0].outcome, None);
    let joined = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(joined.members.len(), 6);
    assert!(
        members
            .iter()
            .all(|member| joined.members.contains(&member.principal))
    );
}
