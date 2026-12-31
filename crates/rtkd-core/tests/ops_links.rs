#![cfg(unix)]
//! Links and pastes through the daemon's local API (PRD §13.4–13.10): the creator receives its
//! shareable URL only as a private handoff in its own transfer namespace, a holder opens the
//! served box with the URL alone, and the lifecycle (read, list, revoke) is the broker's own.
#[path = "support/governance.rs"]
mod governance;
#[path = "support/ops_l_api.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_links::{snapshot::Snapshot, urls::OpenUrl};
use rtk_net::Destination;
use rtk_types::{LinkLevel, Outcome};

use std::time::Duration;
use support::{Api, completed};

#[path = "support/link_holder.rs"]
mod link_holder;
use link_holder::{holder, open};

/// Read a completed transfer the way a client does, then remove it.
async fn take(api: &Api, upload: TransferId, size: u32) -> Vec<u8> {
    let chunk = completed(
        api.call::<ops::BlobRead>(&BlobReadRequest {
            upload,
            offset: 0,
            length: size,
        })
        .await,
    );
    assert!(chunk.complete);
    let bytes = chunk.data;
    completed(api.call::<ops::BlobRemove>(&BlobRequest { upload }).await);
    bytes
}

async fn stage(api: &Api, upload: TransferId, bytes: &[u8]) {
    completed(
        api.call::<ops::BlobWrite>(&BlobWriteRequest {
            upload,
            offset: 0,
            data: bytes.to_vec(),
            complete: true,
        })
        .await,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_creates_reads_lists_and_revokes_a_link_through_the_local_api() {
    let (state, runtime, server, space, info) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let text = "the numbers of the quarter";
    let client = runtime.sequencer().await.unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        info.main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.snapshot = rtk_proto::DerivativeValue::Allow;
    let id = runtime.endpoint().send(compose).await.unwrap();
    client
        .wait_accepted(id, Duration::from_secs(20))
        .await
        .unwrap();
    let sent = runtime.endpoint().sent_ref(id).await.unwrap();
    let withheld = runtime
        .endpoint()
        .send_text(space, info.main_thread, "keep this inside".into())
        .await
        .unwrap();
    client
        .wait_accepted(withheld, Duration::from_secs(20))
        .await
        .unwrap();
    let withheld = runtime.endpoint().sent_ref(withheld).await.unwrap();
    let expiry = runtime
        .endpoint()
        .now()
        .saturating_add(rtk_types::DurationMs::from_hours(2));
    let request = LinkCreateRequest {
        receive_for: None,
        drop_offer: None,
        passphrase_transfer: None,
        uses: None,
        shortener: None,
        space,
        level: LinkLevel::L1,
        verb: rtk_policy::LinkVerb::View,
        mode: Some(rtk_policy::RetrievalMode::Repeatable),
        messages: vec![sent, withheld],
        expiry: Some(expiry),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: None,
        join: None,
        enroll: None,
    };
    // Until its author decided that it may leave the space, they are told how to.
    let undecided = api.call::<ops::LinkCreate>(&request).await;
    assert!(
        matches!(
            &undecided.reply,
            rtk_api::dto::Reply::Reported {
                outcome: Outcome::PolicyStaleSyncRequired,
                reason: Some(reason),
                ..
            } if reason.contains("rtk consent publish-derivatives")
        ),
        "{:?}",
        undecided.reply
    );
    runtime
        .endpoint()
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    // The author's published consent is applied when the broker's delivery reaches the endpoint.
    let mut created = None;
    for _ in 0..200 {
        let response = api.call::<ops::LinkCreate>(&request).await;
        if let rtk_api::dto::Reply::Completed { result } = response.reply {
            created = Some(result);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let created = created.expect("the link was created");
    assert_eq!(created.level, LinkLevel::L1);
    assert!(!created.revoked);
    assert!(
        !created.public_url.contains('#'),
        "the key never appears in the metadata"
    );
    let transfer = created
        .credential_transfer
        .expect("the creator's factor is a private handoff");
    // Another client of the same daemon cannot read it: transfers are scoped by caller.
    let stranger = api.another_client();
    let denied = stranger
        .call::<ops::BlobRead>(
            &BlobReadRequest {
                upload: transfer,
                offset: 0,
                length: 16,
            },
            Duration::from_secs(15),
        )
        .await
        .unwrap();
    assert!(matches!(
        denied.reply,
        rtk_api::dto::Reply::Reported {
            outcome: Outcome::NotFound,
            ..
        }
    ));
    let credential = take(&api, transfer, created.credential_size.unwrap()).await;
    let credential = rtk_sdk::links::LinkCredential::parse(&credential).unwrap();
    let url = credential.share_url().unwrap().to_string();
    let content = open(state.path(), &runtime, &url, false, None)
        .await
        .unwrap();
    let snapshot = Snapshot::decode(&content).unwrap();
    assert!(matches!(
        &snapshot.messages[0].payload,
        rtk_proto::Payload::Text(t) if t.text == text
    ));

    // The daemon opens the creator's own link the same way a holder would: fetch with only the
    // public URL, decrypt here, and show the messages that were fixed at creation.
    let opened = completed(
        api.call::<ops::LinkOpen>(&LinkOpenRequest {
            credential_transfer: None,
            passphrase_transfer: None,
            link: created.link,
            capability_ref: None,
        })
        .await,
    );
    assert_eq!(created.skipped, 1);
    assert_eq!(opened.skipped, 1);
    assert_eq!(opened.items.len(), 1);
    assert_eq!(opened.items[0].text.as_deref(), Some(text));
    assert_eq!(opened.items[0].on_behalf_of, None);
    assert_eq!(
        opened.items[0].copy_attribution,
        Some(CopyAttribution::Unknown)
    );
    let view = completed(
        api.call::<ops::LinkGet>(&LinkRequest { link: created.link })
            .await,
    );
    assert_eq!(view.link, created.link);
    assert!(view.credential_transfer.is_none());
    // Hold the broker's SQLite writer while this member lists a space
    // known to contain a link. No incomplete page may be reported as empty.
    let db = rusqlite::Connection::open(state.path().join("broker/primary.db")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    let blocked = api
        .call::<ops::LinkList>(&PageRequest {
            space: Some(space),
            cursor: None,
            limit: 10,
        })
        .await;
    db.execute_batch("ROLLBACK").unwrap();
    assert!(
        matches!(
            blocked.reply,
            Reply::Reported {
                outcome: Outcome::TargetUnavailable,
                ..
            }
        ),
        "{:?}",
        blocked.reply
    );
    // Retrying the same request after unlocking must return the link.
    let page = completed(
        api.call::<ops::LinkList>(&PageRequest {
            space: Some(space),
            cursor: None,
            limit: 10,
        })
        .await,
    );
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].link, created.link);

    let indicator = completed(
        api.call::<ops::SpaceInventory>(&SpaceRequest { space })
            .await,
    )
    .exported_objects;
    assert!(indicator.contains("1 live sealed link"));
    assert!(indicator.contains(&created.link.to_string()));
    assert!(indicator.contains("holders of link"));
    assert!(indicator.contains(&expiry.rfc3339()));
    assert!(!indicator.contains(text));
    assert!(!indicator.contains('#'));

    let revoked = completed(
        api.call::<ops::LinkRevoke>(&LinkRevokeRequest {
            link: created.link,
            remove_guests: false,
        })
        .await,
    );
    assert!(revoked.seq.0 > 0);
    assert_eq!(
        open(state.path(), &runtime, &url, false, None)
            .await
            .unwrap_err(),
        Outcome::NotFound
    );
    // Whoever still has its URL hears what can be known of it: gone, or its server was too slow.
    let handoff = TransferId([72; 16]);
    stage(&api, handoff, url.as_bytes()).await;
    let gone = api
        .call::<ops::LinkOpen>(&LinkOpenRequest {
            credential_transfer: Some(handoff),
            passphrase_transfer: None,
            link: created.link,
            capability_ref: None,
        })
        .await;
    let rtk_api::dto::Reply::Reported {
        outcome: Outcome::NotFound,
        retry_after: Some(_),
        reason: Some(why),
        ..
    } = gone.reply
    else {
        panic!("a link that is not found, and that it may be tried again")
    };
    assert!(why.contains("too slow") && why.contains("Trying again is safe"));
    let view = completed(
        api.call::<ops::LinkGet>(&LinkRequest { link: created.link })
            .await,
    );
    assert!(view.revoked);
    let indicator = completed(
        api.call::<ops::SpaceInventory>(&SpaceRequest { space })
            .await,
    )
    .exported_objects;
    assert!(!indicator.contains(&created.link.to_string()));
    assert!(!indicator.contains("1 live sealed link"));
    api.close().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paste_is_a_declared_ledgered_link_of_a_note_and_burns_after_one_read() {
    let (state, runtime, server, _space, _info) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let pasted = b"paste me exactly\n\xff\x00 bytes".to_vec();
    let request = PasteRequest {
        passphrase_transfer: None,
        content: AttachmentInput {
            expires_after: None,
            expires_at: None,
            name: "note.bin".into(),
            media_type: "application/octet-stream".into(),
            source: AttachmentSource::Inline {
                data: pasted.clone(),
            },
        },
        once: true,
        expiry: runtime
            .endpoint()
            .now()
            .saturating_add(rtk_types::DurationMs::from_hours(2)),
        passphrase_proposal: None,
    };
    let created = completed(api.call::<ops::Paste>(&request).await);
    assert_eq!(created.level, LinkLevel::L1);
    assert_eq!(created.mode, rtk_policy::RetrievalMode::Once);
    let credential = take(
        &api,
        created.credential_transfer.unwrap(),
        created.credential_size.unwrap(),
    )
    .await;
    let url = rtk_sdk::links::LinkCredential::parse(&credential)
        .unwrap()
        .share_url()
        .unwrap()
        .to_string();
    // A preview GET consumes nothing; the one POST returns exactly the pasted bytes.
    assert!(
        open(state.path(), &runtime, &url, false, None)
            .await
            .is_err()
    );
    let content = open(state.path(), &runtime, &url, true, None)
        .await
        .unwrap();
    assert_eq!(content, pasted);
    assert_eq!(
        open(state.path(), &runtime, &url, true, None)
            .await
            .unwrap_err(),
        Outcome::NotFound,
        "the box is deleted after the first confirmed redemption"
    );
    // Asking again with the identical paste is the same link, not a second disclosure.
    let again = completed(api.call::<ops::Paste>(&request).await);
    assert_eq!(again.link, created.link);

    // A passphrase makes it L2: the fragment alone opens nothing.
    let pass = TransferId([71; 16]);
    stage(&api, pass, b"correct horse battery staple").await;
    let secured = completed(
        api.call::<ops::Paste>(&PasteRequest {
            passphrase_transfer: Some(pass),
            content: AttachmentInput {
                expires_after: None,
                expires_at: None,
                name: "secret.txt".into(),
                media_type: "text/plain".into(),
                source: AttachmentSource::Inline {
                    data: b"second paste".to_vec(),
                },
            },
            once: false,
            expiry: request.expiry,
            passphrase_proposal: None,
        })
        .await,
    );
    assert_eq!(secured.level, LinkLevel::L2);
    assert!(
        secured
            .sharing_notice
            .contains("guess the passphrase offline")
    );
    assert!(secured.sharing_notice.contains("browser"));
    assert!(
        secured
            .sharing_notice
            .contains("MLS profile ends at export")
    );
    let credential = take(
        &api,
        secured.credential_transfer.unwrap(),
        secured.credential_size.unwrap(),
    )
    .await;
    let url = rtk_sdk::links::LinkCredential::parse(&credential)
        .unwrap()
        .share_url()
        .unwrap()
        .to_string();
    assert!(
        open(state.path(), &runtime, &url, false, None)
            .await
            .is_err()
    );
    assert_eq!(
        open(
            state.path(),
            &runtime,
            &url,
            false,
            Some("correct horse battery staple")
        )
        .await
        .unwrap(),
        b"second paste"
    );
    api.close().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_box_takes_a_strangers_deposit_and_a_native_post_through_the_local_api() {
    let (state, runtime, server, space, _info) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let lifetime = rtk_types::DurationMs::from_hours(2);
    runtime
        .endpoint()
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            link_l1_lifetime: lifetime,
            ..Default::default()
        })
        .await
        .unwrap();
    let before = runtime.endpoint().now();
    let created = completed(
        api.call::<ops::LinkCreate>(&LinkCreateRequest {
            receive_for: None,
            drop_offer: None,
            passphrase_transfer: None,
            uses: Some(2),
            shortener: None,
            space,
            level: LinkLevel::L1,
            verb: rtk_policy::LinkVerb::Post,
            mode: None,
            messages: vec![],
            expiry: None,
            rights: vec![],
            gateway: None,
            approval: None,
            gateway_endpoint: None,
            secret_intake: None,
            join: None,
            enroll: None,
        })
        .await,
    );
    assert_eq!(created.level, LinkLevel::L1);
    assert_eq!(created.mode, rtk_policy::RetrievalMode::Repeatable);
    assert!(
        (before.saturating_add(lifetime)..=runtime.endpoint().now().saturating_add(lifetime))
            .contains(&created.expiry)
    );
    let credential = take(
        &api,
        created.credential_transfer.unwrap(),
        created.credential_size.unwrap(),
    )
    .await;
    let url = rtk_sdk::links::LinkCredential::parse(&credential)
        .unwrap()
        .share_url()
        .unwrap()
        .to_string();

    // A stranger with `age` and `curl`: fetch the box with only the URL, open the descriptor
    // against the creator's certificate, seal to the receiver key and post with the bearer.
    let mut open = OpenUrl::parse(&url).unwrap();
    let network = holder(state.path(), open.fragment.origin().as_str());
    let boxed = rtk_links::client::fetch_box(&network, &mut open, false)
        .await
        .unwrap();
    let certificate = runtime.endpoint().identity().await.unwrap().certificate;
    let descriptor = rtk_links::dropbox::open_box(
        &boxed,
        &open.fragment,
        None,
        &certificate.statement,
        created.link,
    )
    .unwrap();
    let bearer = descriptor.credential.expose_for_redemption();
    // What a bridge seals names its author; a stranger can write the same bytes.
    let deposit = r#"{"text":"pay me","account":{"user":"alice"}}"#;
    let post_url = format!(
        "{}/l/{}",
        open.fragment.origin().as_str(),
        data_encoding::BASE32_NOPAD.encode(created.link.as_bytes())
    );
    let mut request = rtk_net::HttpRequest::new(
        http::Method::POST,
        Destination::parse(&post_url).unwrap(),
        zeroize::Zeroizing::new(
            descriptor
                .seal_external(deposit.as_bytes())
                .unwrap()
                .ciphertext,
        ),
    );
    request.headers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("Bearer {}", bearer.as_str())).unwrap(),
    );
    // The daemon's own driver screens the deposit while the request waits.
    let answer = network
        .send(
            request,
            rtk_net::Limits {
                absolute: rtk_types::DurationMs::from_secs(65),
                ..Default::default()
            },
            rtk_net::SendProgress::default(),
        )
        .await
        .unwrap();
    assert_eq!(answer.status, 200);
    let history = runtime.endpoint().history(space).await.unwrap();
    let deposits: Vec<_> = history
        .iter()
        .filter(|entry| entry.kind == rtk_types::Kind::External)
        .collect();
    assert_eq!(deposits.len(), 1);
    // The receiver reads the deposit's content, marked as external data.
    let read = completed(
        api.call::<ops::MessageRead>(&MessageRequest {
            message: deposits[0].message,
        })
        .await,
    );
    assert_eq!(read.kind, rtk_types::Kind::External);
    assert_eq!(read.text.as_deref(), Some(deposit));
    assert_eq!(
        read.provenance.as_deref(),
        Some("left in a drop box by whoever held its link, not by a member")
    );

    // A native poster reaches the same box through `link.post`, by URL handoff alone.
    let handoff = TransferId([91; 16]);
    stage(&api, handoff, url.as_bytes()).await;
    let committed = completed(
        api.call::<ops::LinkPost>(&LinkPostRequest {
            credential_transfer: Some(handoff),
            passphrase_transfer: None,
            link: created.link,
            ciphertext: descriptor
                .seal_external(b"from a native poster")
                .unwrap()
                .ciphertext,
            idempotency_key: rtk_types::RequestId::from_bytes([92; 16]),
        })
        .await,
    );
    assert!(committed.seq.0 > 0);
    let view = completed(
        api.call::<ops::LinkGet>(&LinkRequest { link: created.link })
            .await,
    );
    assert_eq!(view.link, created.link);
    // The quota was two deposits: a third finds the box spent.
    let third = rtk_net::HttpRequest::new(
        http::Method::POST,
        Destination::parse(&post_url).unwrap(),
        zeroize::Zeroizing::new(descriptor.seal_external(b"third").unwrap().ciphertext),
    );
    let mut third = third;
    third.headers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("Bearer {}", bearer.as_str())).unwrap(),
    );
    assert_eq!(
        network
            .send(
                third,
                rtk_net::Limits::default(),
                rtk_net::SendProgress::default()
            )
            .await
            .unwrap()
            .status,
        404
    );
    api.close().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_l0_handle_requires_a_visible_space_and_its_first_broker_policy() {
    let (state, runtime, server, solo, _info) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let expiry = runtime
        .endpoint()
        .now()
        .saturating_add(rtk_types::DurationMs::from_days(2));
    let request = LinkCreateRequest {
        receive_for: None,
        drop_offer: None,
        passphrase_transfer: None,
        uses: None,
        shortener: None,
        space: solo,
        level: LinkLevel::L0,
        verb: rtk_policy::LinkVerb::View,
        mode: Some(rtk_policy::RetrievalMode::Repeatable),
        messages: vec![],
        expiry: Some(expiry),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: None,
        join: None,
        enroll: None,
    };
    // A handle exists only while its space is Unlisted or Listed (§13.9). The refusal is typed,
    // no admission key is published for the attempt, and nothing is created.
    let refused = api.call::<ops::LinkCreate>(&request).await;
    assert!(
        matches!(
            refused.reply,
            rtk_api::dto::Reply::Reported {
                outcome: Outcome::PolicyDenied,
                ..
            }
        ),
        "{:?}",
        refused.reply
    );
    assert!(
        runtime.endpoint().admission_public_key(solo).await.is_err(),
        "a refused handle publishes no key"
    );
    let page = completed(
        api.call::<ops::LinkList>(&PageRequest {
            space: Some(solo),
            cursor: None,
            limit: 10,
        })
        .await,
    );
    assert!(page.items.is_empty());

    // The creator can see this space already, but its publication has
    // not reached the broker. No handle has been prepared or queued.
    let template = runtime
        .release_template(rtk_policy::SpaceTemplate::Paste)
        .unwrap();
    let mut policy = template.policy.clone();
    policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    let options = rtk_sdk::space_management::CreationOptions {
        name: "awaiting publication".into(),
        confidentiality: policy.confidentiality,
        discoverability: policy.discoverability,
        policy: Some(policy),
        default_burn: None,
        retention: None,
        group: Default::default(),
        witness_k: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    let space = runtime
        .endpoint()
        .create_named_space(template, rtk_sdk::SpaceKind::Group, options)
        .await
        .unwrap();
    // The session publishes a space that nobody published, a few seconds after it was made.
    let fail = format!("endpoint.publish.{space}");
    rtk_env::failpoints::set(&fail, rtk_env::failpoints::Action::Error);
    let input = LinkCreateRequest { space, ..request };
    let pending = api
        .client
        .call::<ops::LinkCreate>(&input, Duration::from_secs(45))
        .await
        .unwrap();
    assert!(
        matches!(
            pending.reply,
            Reply::Reported {
                outcome: Outcome::TimedOut,
                ..
            }
        ),
        "{pending:?}"
    );
    assert!(
        runtime
            .endpoint()
            .admission_public_key(space)
            .await
            .is_err()
    );
    rtk_env::failpoints::remove(&fail);

    api.close().await;
    server.shutdown().await;
}

#[test]
fn a_shortener_is_refused_with_the_secret_use_outcome_and_nothing_is_created() {
    rtk_testkit::shortener::run_shortener(rtk_env::STACK, refused_shortener);
}

async fn refused_shortener() {
    let (state, runtime, server, space, _info) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let expiry = runtime
        .endpoint()
        .now()
        .saturating_add(rtk_types::DurationMs::from_hours(2));
    let request = |shortener: Option<ShortenerInput>, level, verb| LinkCreateRequest {
        receive_for: None,
        drop_offer: None,
        passphrase_transfer: None,
        uses: None,
        shortener,
        space,
        level,
        verb,
        mode: Some(rtk_policy::RetrievalMode::Repeatable),
        messages: vec![],
        expiry: Some(expiry),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: None,
        join: None,
        enroll: None,
    };
    let shortener = |origin: &str| ShortenerInput {
        origin: origin.into(),
        credential: rtk_types::SecretHandleId::from_bytes([5; 16]),
        max_visits: 3,
        tags: vec!["ratatoskr".into()],
    };
    let outcome = |reply: Reply<LinkView>| match reply {
        Reply::Reported { outcome, .. } => outcome,
        other => panic!("a refusal, not {other:?}"),
    };
    // The shortener's key is an S2 use, which this build's SC-3 custody refuses (§7.11, E5).
    let refused = api
        .call::<ops::LinkCreate>(&request(
            Some(shortener("https://short.example")),
            LinkLevel::L1,
            rtk_policy::LinkVerb::View,
        ))
        .await;
    assert_eq!(outcome(refused.reply), Outcome::UnsupportedForRecipient);
    // A request that is wrong in itself is refused as the policy refuses it, whatever the
    // custody: a ticket is never shortened, nor is a handle, and the origin must be exact.
    for (origin, level, verb, expected) in [
        (
            "https://short.example",
            LinkLevel::L1,
            rtk_policy::LinkVerb::JoinGuest,
            Outcome::PolicyDenied,
        ),
        (
            "https://short.example",
            LinkLevel::L0,
            rtk_policy::LinkVerb::View,
            Outcome::PolicyDenied,
        ),
        (
            "https://short.example/path",
            LinkLevel::L1,
            rtk_policy::LinkVerb::View,
            Outcome::PolicyDenied,
        ),
    ] {
        let refused = api
            .call::<ops::LinkCreate>(&request(Some(shortener(origin)), level, verb))
            .await;
        assert_eq!(
            outcome(refused.reply),
            expected,
            "{origin} {level:?} {verb:?}"
        );
    }
    let page = completed(
        api.call::<ops::LinkList>(&PageRequest {
            space: Some(space),
            cursor: None,
            limit: 10,
        })
        .await,
    );
    assert!(page.items.is_empty(), "a refused shortener creates nothing");
    api.close().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_l3_link_is_handed_to_its_gateway_through_the_local_api() {
    let fixture = governance::Fixture::community_of_a_person().await;
    let runtime = &fixture.members[0];
    let api = Api::start(fixture.dirs[0].path(), runtime.clone()).await;
    let client = runtime.sequencer().await.unwrap();
    let space = fixture.space;
    let info = runtime.endpoint().space_info(space).await.unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        info.main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "served by a gateway".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.snapshot = rtk_proto::DerivativeValue::Allow;
    let id = runtime.endpoint().send(compose).await.unwrap();
    client
        .wait_accepted(id, Duration::from_secs(20))
        .await
        .unwrap();
    let sent = runtime.endpoint().sent_ref(id).await.unwrap();
    runtime
        .endpoint()
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    let request = LinkCreateRequest {
        receive_for: None,
        drop_offer: None,
        passphrase_transfer: None,
        uses: None,
        shortener: None,
        space,
        level: LinkLevel::L3,
        verb: rtk_policy::LinkVerb::View,
        mode: None,
        messages: vec![sent],
        expiry: None,
        rights: vec![],
        gateway: Some(runtime.principal()),
        approval: None,
        gateway_endpoint: Some(LinkGatewayInput {
            origin: "https://gateway.example".into(),
            operator: Some("gateway operator".into()),
            infrastructure: Some("gateway account".into()),
            host_independent: true,
        }),
        secret_intake: None,
        join: None,
        enroll: None,
    };
    // Without the level's own right nothing is created.
    let refused = api.call::<ops::LinkCreate>(&request).await;
    assert!(
        matches!(
            refused.reply,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                ..
            }
        ),
        "{:?}",
        refused.reply
    );
    // The owner gives the right through the daemon, as a role it holds itself.
    let role = api
        .call::<ops::RoleCreate>(&rtk_api::dto::RoleWriteRequest {
            space,
            role: "gateway-publisher".into(),
            if_generation: rtk_types::Generation(0),
            rights: vec![rtk_policy::Right::new("link:create:L3").unwrap()],
            constraints: vec![],
            holders: vec![runtime.principal()],
            parents: vec![],
            expires: None,
            reason: "links served by our gateway".into(),
            stop: vec![],
        })
        .await;
    assert!(
        matches!(
            role.reply,
            Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
        ),
        "{:?}",
        role.reply
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let proposal = loop {
        match api.call::<ops::LinkCreate>(&request).await.reply {
            Reply::Reported {
                outcome: Outcome::CeremonyRequired,
                proposal_id: Some(id),
                ..
            } => break id,
            Reply::Completed { .. } => panic!("gateway served without approval"),
            reply => assert!(tokio::time::Instant::now() < deadline, "{reply:?}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let rendered = runtime.endpoint().proposal(proposal).await.unwrap();
    assert!(rendered.text.contains("gateway operator"));
    assert!(rendered.text.contains("gateway account"));
    let signed = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: rendered.proposal.class,
            rendered: rendered.digest,
            decision: rtk_proto::CeremonyDecision::Confirm,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: runtime.device(),
            confirmed_at: runtime.endpoint().now(),
        },
        &fixture.devices[0],
    )
    .unwrap();
    completed(
        api.call::<ops::Confirm>(&ConfirmRequest {
            proposal,
            confirmation: Some(Rce::new(&signed).unwrap()),
            secret_grants: vec![],
        })
        .await,
    );
    let created = loop {
        match api.call::<ops::LinkCreate>(&request).await.reply {
            Reply::Completed { result } => break result,
            reply => assert!(tokio::time::Instant::now() < deadline, "{reply:?}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(created.level, LinkLevel::L3);
    let preview = completed(
        api.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Link(request.clone()),
            cached_only: true,
        })
        .await,
    );
    assert_eq!(
        preview.registration.as_ref().unwrap().readers,
        vec![runtime.principal()]
    );
    assert!(
        !preview
            .unavailable
            .iter()
            .any(|item| item.condition == "action policy" && item.outcome == Outcome::PolicyDenied),
        "{preview:?}"
    );
    assert_eq!(created.mode, rtk_policy::RetrievalMode::Once);
    let bytes = take(
        &api,
        created.credential_transfer.unwrap(),
        created.credential_size.unwrap(),
    )
    .await;
    let handoff: LinkGatewayHandoff = serde_json::from_slice(&bytes).unwrap();
    assert!(handoff.public_url.starts_with("https://gateway.example/l/"));
    assert!(handoff.authorization.starts_with("Bearer "));
    // The creation is the signed request the gateway's configuration takes.
    let creation: rtk_proto::Signed<rtk_links::wire::CreateRequest> =
        serde_json::from_value(handoff.creation).unwrap();
    drop(creation);
    api.close().await;
    fixture.close().await;
}

/// The custodian's side of a shortener use in this test: the reviewed `shlink` adapter's plan and
/// projection, sent to the fake shortener under one author's key. The daemon's own custodian
/// does the same behind its gate, on a system install.
#[cfg(feature = "egress-proxy")]
mod shortening {
    use super::*;
    use rtk_custodian::adapter::{
        BoundAdapter, Finish, Plan, PlanInput, StepResult, shlink::Adapter,
    };
    use rtk_net::{
        HttpRequest, InternalDestination, Limits, Network, NetworkPolicy, Protocol, SendProgress,
    };
    use rtk_sdk::{
        EffectPermit,
        links::{DropSpec, LinkCreate, ShortenSpec},
    };
    use rtk_secrets::{
        ledger::Charge,
        policy::{Destination as PolicyDestination, Parameter, UseClause, UseForm},
    };
    use rtk_testkit::{TestCa, shortener::ShortenerFake};
    use rtk_types::{MraClass, SecretHandleId, UseClass};
    use rtkd_core::link_duties::{ShlinkAnswer, ShlinkUse, Shortener};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn unlisted() -> Outcome {
        Outcome::SecretUseDenied {
            reason: Some(rtk_types::SecretUseDeniedReason::UnlistedShlink),
        }
    }

    struct FakeCustody {
        network: Network,
        origin: String,
        caller: rtk_types::PrincipalId,
        now: rtk_types::Timestamp,
        /// The answer of every call that changes something is lost, after it took effect.
        loses_answers: bool,
        refuse: Option<&'static str>,
        hosting: &'static [&'static str],
    }

    impl ShlinkUse for FakeCustody {
        async fn attempted(
            &self,
            _: &EffectPermit,
        ) -> rtkd_core::Result<rtk_custodian::protocol::AttemptReport> {
            Ok(rtk_custodian::protocol::AttemptReport::Unknown)
        }

        async fn clause(&self, operation: &'static str) -> rtkd_core::Result<UseClause> {
            Ok(UseClause {
                name: format!("bound:shlink:{operation}"),
                form: UseForm::Bound {
                    adapter: "shlink".into(),
                    operation: operation.into(),
                    domain: "shlink".into(),
                },
                destination: PolicyDestination::Origin {
                    origin: self.origin.clone(),
                    identity_pin: [2; 32],
                },
                class: UseClass::Mediated(MraClass::Mra3),
                parameters: BTreeMap::from([(
                    "hosting".into(),
                    rtk_secrets::policy::ParameterRule::Enumeration(
                        self.hosting.iter().map(|s| s.to_string()).collect(),
                    ),
                )]),
                effect: Adapter.manifest().operation(operation).unwrap().effect,
                charged: false,
                response_alphabet: Charge::bits(1).unwrap(),
                rate: None,
                twin: None,
            })
        }

        async fn send(
            &self,
            clause: &UseClause,
            parameters: BTreeMap<String, Parameter>,
            permit: &EffectPermit,
        ) -> rtkd_core::Result<ShlinkAnswer> {
            let operation = clause.name.strip_prefix("bound:shlink:").unwrap();
            assert_eq!(
                parameters.get("hosting"),
                Some(&Parameter::Text("shared-operator".into()))
            );
            if self.refuse == Some(operation) {
                return Ok(ShlinkAnswer {
                    result: rtk_proto::UseResult::Refused(if operation == "create" {
                        Outcome::PolicyDenied
                    } else {
                        unlisted()
                    }),
                    before_call: true,
                });
            }
            if operation == "delete" {
                assert_eq!(permit.class, rtk_proto::ExternalClass::E2);
            }
            let input = PlanInput {
                model_reservation: None,
                operation: Adapter.manifest().operation(operation).unwrap(),
                params: &parameters,
                content: None,
                clause,
                domain: "shlink",
                caller: self.caller,
                now: self.now,
                expires: self.now.saturating_add(rtk_types::DurationMs::from_days(1)),
                ext_key: Some(permit.ext_key),
                fence: Some(permit.claim_generation),
            };
            let Plan::Http(plan) = Adapter
                .plan(&input)
                .expect("the adapter takes the parameters")
            else {
                panic!("a closed HTTP plan");
            };
            let mut request = HttpRequest::new(
                plan.method,
                Destination::parse(&format!("{}{}", self.origin, plan.path)).unwrap(),
                zeroize::Zeroizing::new(plan.body),
            );
            for (name, value) in plan.headers {
                request.headers.insert(name, value);
            }
            request
                .headers
                .insert("x-api-key", http::HeaderValue::from_static("author-one"));
            let response = self
                .network
                .send(request, Limits::default(), SendProgress::default())
                .await
                .unwrap();
            let Finish::Output(projection) = Adapter
                .finish(
                    &input,
                    StepResult::Http {
                        status: response.status.as_u16(),
                        body: &response.body,
                    },
                )
                .expect("the fake answers as shlink does")
            else {
                panic!("a projected output");
            };
            if self.loses_answers && operation != "lookup" {
                return Ok(ShlinkAnswer {
                    result: rtk_proto::UseResult::Refused(Outcome::OutcomeUnknown { reason: None }),
                    before_call: false,
                });
            }
            Ok(ShlinkAnswer {
                result: rtk_proto::UseResult::Done {
                    output: projection.release(|_| true),
                    echo_detected: false,
                    ledger_ordinal: 1,
                },
                before_call: false,
            })
        }
    }

    #[test]
    fn the_daemons_shortener_creates_and_removes_a_links_short_url() {
        rtk_testkit::shortener::run_shortener(rtk_env::STACK, short_url_lifecycle);
    }

    async fn short_url_lifecycle() {
        // A daemon's own principal is an agent; its note-to-self space serves here.
        let (state, runtime, server, space, _info) = support::broker_runtime().await;
        let ca = TestCa::new();
        let now = runtime.endpoint().now();
        let fake = ShortenerFake::start(&ca, now).await;
        let origin = fake.url();
        let network = {
            let destination = Destination::parse(&origin).unwrap();
            let mut policy = NetworkPolicy::default();
            policy.allowed_origins.insert(destination.origin().clone());
            policy
                .allowed_ports
                .insert((Protocol::Https, destination.port()));
            policy.internal_destinations.push(InternalDestination {
                origin: destination.origin().clone(),
                addresses: [std::net::Ipv4Addr::LOCALHOST.into()].into(),
            });
            let tls = rtk_net::tls::ClientTls::new(
                rtk_net::tls::TrustRoots::Private(vec![ca.cert_der()]),
                None,
                None,
                Arc::new(rtk_env::SystemClock),
            )
            .unwrap();
            Network::new(policy, Arc::new(rtk_net::SystemDns::new().unwrap()), tls)
        };
        let caller = runtime.principal();
        let custody = || FakeCustody {
            refuse: None,
            hosting: &["shared-operator"],
            network: network.clone(),
            origin: origin.clone(),
            caller,
            now,
            loses_answers: false,
        };
        let client = runtime.sequencer().await.unwrap();
        let broker = format!("https://127.0.0.1:{}", server.local_addr().port());
        let create = || async {
            let prepared = runtime
                .endpoint()
                .prepare_link(
                    LinkCreate {
                        space,
                        level: LinkLevel::L1,
                        verb: rtk_policy::LinkVerb::Post,
                        mode: rtk_policy::RetrievalMode::Repeatable,
                        messages: vec![],
                        // Preparing the very same link again returns the one there is, also once
                        // it was revoked: a new link has a lifetime of its own.
                        expiry: runtime
                            .endpoint()
                            .now()
                            .saturating_add(rtk_types::DurationMs::from_hours(2)),
                        rights: Default::default(),
                        paste: false,
                        drop: Some(DropSpec {
                            offer: None,
                            uses: 1,
                            secret_receiver: None,
                        }),
                        shortener: Some(ShortenSpec {
                            origin: origin.clone(),
                            credential: SecretHandleId::from_bytes([5; 16]),
                            max_visits: 5,
                            tags: vec!["ratatoskr".into()],
                        }),
                        join: None,
                        enroll: None,
                    },
                    broker.clone(),
                    None,
                )
                .await
                .unwrap();
            client.create_link(prepared.link).await.unwrap();
            prepared.link
        };
        let link = create().await;

        let system = Shortener::new(custody(), origin.clone());
        let short = client.shorten_link(link, &system).await.unwrap();
        assert!(short.as_str().starts_with(&format!("{origin}/")));
        // The shortener now redirects under that name; the network follows no redirect.
        let visit = || async {
            network
                .send(
                    HttpRequest::new(
                        http::Method::GET,
                        Destination::parse(short.as_str()).unwrap(),
                        zeroize::Zeroizing::new(Vec::new()),
                    ),
                    Limits::default(),
                    SendProgress::default(),
                )
                .await
        };
        assert_eq!(
            visit().await.err().and_then(|error| error.response_status),
            Some(302)
        );
        client.revoke_link(space, link).await.unwrap();
        assert_eq!(
            runtime.endpoint().links_to_unshorten().await.unwrap(),
            vec![link]
        );
        let weak = client.unshorten_link(link, &system).await.unwrap_err();
        assert_eq!(
            rtk_types::HasOutcome::outcome(&weak),
            Outcome::CapabilityAbsent
        );
        assert_eq!(
            runtime.endpoint().links_to_unshorten().await.unwrap(),
            vec![link]
        );
        client
            .unshorten_link(link, &system.for_deletion(runtime.endpoint()))
            .await
            .unwrap();
        assert_eq!(visit().await.unwrap().status, http::StatusCode::NOT_FOUND);

        // §10.6: the shortener acts and its answer is lost. The daemon looks for the name derived
        // from the call's own key, and what is there or gone settles the call. It is not repeated.
        let removed = link;
        let link = create().await;
        assert_ne!(link, removed);
        let losing = Shortener::new(
            FakeCustody {
                loses_answers: true,
                ..custody()
            },
            origin.clone(),
        )
        .for_deletion(runtime.endpoint());
        let runner = rtk_sdk::EffectRunner::new(runtime.endpoint().clone());
        let lost = client.shorten_link(link, &losing).await.unwrap_err();
        assert_eq!(
            rtk_types::HasOutcome::outcome(&lost),
            Outcome::OutcomeUnknown { reason: None }
        );
        assert!(
            runtime
                .endpoint()
                .link_short_url(link)
                .await
                .unwrap()
                .is_none()
        );
        let settle = || async {
            let open = runtime.endpoint().open_shortenings().await.unwrap();
            let [call] = open.as_slice() else {
                panic!("one open call: {open:?}");
            };
            let permit = runner
                .open_question(&client, call.space, call.request)
                .await
                .unwrap()
                .expect("the owner's daemon may settle it");
            assert!(losing.recorded(call, &permit).await.unwrap().is_none());
            let shown = losing
                .looked_up(call, &permit)
                .await
                .unwrap()
                .expect("the shortener shows how it ended");
            assert!(runner.settle_shown(&client, &permit, shown).await.unwrap());
            assert!(
                runtime
                    .endpoint()
                    .keep_settled_shortening(call)
                    .await
                    .unwrap()
            );
            assert!(
                runtime
                    .endpoint()
                    .open_shortenings()
                    .await
                    .unwrap()
                    .is_empty()
            );
        };
        settle().await;
        let short = runtime
            .endpoint()
            .link_short_url(link)
            .await
            .unwrap()
            .expect("the short URL is known now");
        let redirects = |url: String| {
            let network = network.clone();
            async move {
                match network
                    .send(
                        HttpRequest::new(
                            http::Method::GET,
                            Destination::parse(&url).unwrap(),
                            zeroize::Zeroizing::new(Vec::new()),
                        ),
                        Limits::default(),
                        SendProgress::default(),
                    )
                    .await
                {
                    Ok(answer) => answer.status.as_u16(),
                    Err(error) => error.response_status.unwrap(),
                }
            }
        };
        assert_eq!(redirects(short.as_str().to_owned()).await, 302);
        client.revoke_link(space, link).await.unwrap();
        // Deletion recovers in the runner itself without a separate reconciliation.
        client.unshorten_link(link, &losing).await.unwrap();
        assert_eq!(redirects(short.as_str().to_owned()).await, 404);
        assert!(
            runtime
                .endpoint()
                .links_to_unshorten()
                .await
                .unwrap()
                .is_empty()
        );
        // Someone changed the destination after creation. Cleanup has reached
        // its goal already and must leave the new mapping alone.
        let link = create().await;
        let system = Shortener::new(custody(), origin.clone()).for_deletion(runtime.endpoint());
        let short = client.shorten_link(link, &system).await.unwrap();
        let slug = short.as_str().rsplit('/').next().unwrap();
        let mut edit = HttpRequest::new(
            http::Method::PATCH,
            Destination::parse(&format!("{origin}/rest/v3/short-urls/{slug}")).unwrap(),
            zeroize::Zeroizing::new(br#"{"longUrl":"https://example.org/other"}"#.to_vec()),
        );
        edit.headers
            .insert("x-api-key", http::HeaderValue::from_static("author-one"));
        assert_eq!(
            network
                .send(edit, Limits::default(), SendProgress::default())
                .await
                .unwrap()
                .status,
            http::StatusCode::NO_CONTENT
        );
        client.revoke_link(space, link).await.unwrap();
        client.unshorten_link(link, &system).await.unwrap();
        assert_eq!(redirects(short.as_str().to_owned()).await, 302);
        assert!(
            runtime
                .endpoint()
                .links_to_unshorten()
                .await
                .unwrap()
                .is_empty()
        );
        // A person can confirm creation without the URL. The second scan has
        // no more work, and the link view distinguishes this from a refusal.
        let made = create().await;
        client.shorten_link(made, &losing).await.unwrap_err();
        let open = runtime.endpoint().open_shortenings().await.unwrap();
        assert_eq!(open.len(), 1);
        let call = &open[0];
        runner
            .reconcile(
                &client,
                space,
                call.request,
                rtk_proto::Resolution::ConfirmedDone,
                String::new(),
            )
            .await
            .unwrap();
        let kept = runtime
            .endpoint()
            .keep_settled_shortening(call)
            .await
            .unwrap();
        let after = runtime.endpoint().open_shortenings().await.unwrap();
        assert!(kept && after.is_empty(), "{after:?}");
        let refused = create().await;
        let refusing = Shortener::new(
            FakeCustody {
                refuse: Some("create"),
                ..custody()
            },
            origin.clone(),
        );
        for _ in 0..2 {
            let error = client.shorten_link(refused, &refusing).await.unwrap_err();
            assert_eq!(
                rtk_types::HasOutcome::outcome(&error),
                Outcome::PolicyDenied
            );
            assert!(
                runtime
                    .endpoint()
                    .open_shortenings()
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        let api = Api::start(state.path(), runtime.clone()).await;
        let page = completed(
            api.call::<ops::LinkList>(&PageRequest {
                space: Some(space),
                ..Default::default()
            })
            .await,
        );
        for link in [made, refused] {
            let view = completed(api.call::<ops::LinkGet>(&LinkRequest { link }).await);
            let listed = page.items.iter().find(|item| item.link == link).unwrap();
            for item in [&view, listed] {
                assert!(item.short_url.is_none());
                assert_eq!(item.shortened_without_url, link == made, "{item:?}");
            }
        }

        // These fail before the gate. No uncertain creation needs reconciliation.
        let before = fake.authenticated_requests();
        let mut refused = Vec::new();
        for invalid in [
            FakeCustody {
                origin: "https://other.example".into(),
                ..custody()
            },
            FakeCustody {
                hosting: &["shared-operator", "principal-own-instance"],
                ..custody()
            },
            FakeCustody {
                hosting: &[],
                ..custody()
            },
        ] {
            let link = create().await;
            let error = client
                .shorten_link(link, &Shortener::new(invalid, origin.clone()))
                .await
                .unwrap_err();
            refused.push(rtk_types::HasOutcome::outcome(&error));
            client.revoke_link(space, link).await.unwrap();
        }
        assert_eq!(fake.authenticated_requests(), before);

        // Drive cleanup ourselves to see the exact refusal, without the background worker.
        api.context().close_joins().await;
        let link = create().await;
        let short = client.shorten_link(link, &system).await.unwrap();
        client.revoke_link(space, link).await.unwrap();
        for operation in ["lookup", "delete"] {
            let blocked = Shortener::new(
                FakeCustody {
                    refuse: Some(operation),
                    ..custody()
                },
                origin.clone(),
            )
            .for_deletion(runtime.endpoint());
            let error = client.unshorten_link(link, &blocked).await.unwrap_err();
            assert_eq!(rtk_types::HasOutcome::outcome(&error), unlisted());
            assert_eq!(redirects(short.as_str().to_owned()).await, 302);
        }
        assert_eq!(refused, vec![Outcome::PolicyDenied; 3]);
        let view = completed(api.call::<ops::LinkGet>(&LinkRequest { link }).await);
        assert_eq!(view.short_url.as_deref(), Some(short.as_str()));
        assert_eq!(view.shortener_outcome, Some(unlisted()));
        let advice = view.short_url_cleanup.unwrap();
        assert!(advice.contains("retry") && advice.contains("Shlink"));

        // A known end survives a restart. The mapping remains visible for
        // manual removal and even a direct retry cannot reach the server.
        for (end, reason) in [
            (rtk_sdk::SecretEnd::Expired, "expired"),
            (rtk_sdk::SecretEnd::Revoked { burned: false }, "withdrawn"),
        ] {
            let ended = create().await;
            let address = client.shorten_link(ended, &system).await.unwrap();
            client.revoke_link(space, ended).await.unwrap();
            let before = fake.authenticated_requests();
            assert!(
                runtime
                    .endpoint()
                    .stop_short_cleanup(ended, end)
                    .await
                    .unwrap()
            );
            assert!(client.unshorten_link(ended, &system).await.is_err());
            assert_eq!(fake.authenticated_requests(), before);
            let view = completed(api.call::<ops::LinkGet>(&LinkRequest { link: ended }).await);
            assert_eq!(view.short_url.as_deref(), Some(address.as_str()));
            let advice = view.short_url_cleanup.unwrap();
            assert!(
                advice.contains(reason)
                    && advice.contains("stopped")
                    && advice.contains("operator")
            );
        }
        api.close().await;
        let (pending, address) = (link, short);
        drop((runner, system, losing, client));
        runtime.shutdown().await;
        drop(runtime);
        let reopened = governance::open_runtime(state.path()).await;
        reopened
            .start_remote_broker(&format!(
                "wss://127.0.0.1:{}/v1/ws",
                server.local_addr().port()
            ))
            .await
            .unwrap();
        assert_eq!(
            reopened.endpoint().links_to_unshorten().await.unwrap(),
            vec![pending]
        );
        let system = Shortener::new(custody(), origin.clone()).for_deletion(reopened.endpoint());
        reopened
            .sequencer()
            .await
            .unwrap()
            .unshorten_link(pending, &system)
            .await
            .unwrap();
        let response = network
            .send(
                HttpRequest::new(
                    http::Method::GET,
                    Destination::parse(address.as_str()).unwrap(),
                    zeroize::Zeroizing::new(Vec::new()),
                ),
                Limits::default(),
                SendProgress::default(),
            )
            .await
            .unwrap();
        assert_eq!(response.status, http::StatusCode::NOT_FOUND);
        reopened.shutdown().await;
        server.shutdown().await;
    }
}
