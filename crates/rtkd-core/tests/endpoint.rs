#![cfg(unix)]

use rtkd_core::endpoint::EndpointRuntime;

#[path = "support/ops_l_api.rs"]
mod api;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_enrollment_and_display_publication_use_the_pinned_broker() {
    use rtk_api::{dto::*, ops};
    use rtkd_core::endpoint::{PublicBootstrap, RemoteBrokerProvision};
    use std::{collections::BTreeSet, sync::Arc};
    let state = tempfile::tempdir().unwrap();
    let first = EndpointRuntime::open(state.path()).await.unwrap();
    let bootstrap: PublicBootstrap =
        rtk_codec::from_slice(&std::fs::read(state.path().join("endpoint-bootstrap.rce")).unwrap())
            .unwrap();
    let broker_state = tempfile::tempdir().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    rtk_sdk::local_broker::prepare(broker_state.path(), bootstrap.anchor.clone(), port).unwrap();
    rtk_sdk::local_broker::provision_identity(broker_state.path(), &bootstrap.identity)
        .await
        .unwrap();
    let ca = std::fs::read(broker_state.path().join("tls.der")).unwrap();
    let tls = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![ca.clone().into()],
        zeroize::Zeroizing::new(std::fs::read(broker_state.path().join("tls-key.der")).unwrap()),
    )
    .unwrap();
    let clock: Arc<dyn rtk_env::Clock> = Arc::new(rtk_env::SystemClock);
    let broker = rtk_sdk::local_broker::listen(
        broker_state.path(),
        &tls,
        None,
        clock.clone(),
        ([127, 0, 0, 1], 0).into(),
    )
    .await
    .unwrap();
    let address = broker.local_addr();
    let endpoint = format!("wss://{address}/v1/ws");
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&RemoteBrokerProvision {
            endpoint: endpoint.clone(),
            ca: ca.clone(),
            broker: rtk_sdk::local_broker::key(broker_state.path()).unwrap(),
            anchor: bootstrap.anchor.clone(),
            addresses: vec![address.ip()],
            behind_proxy: false,
        })
        .unwrap(),
    )
    .unwrap();
    // An unreadable direct space must neither hide the solo space nor abort publication of the rest.
    let direct = first
        .endpoint()
        .create_space(
            first
                .release_template(rtk_policy::SpaceTemplate::Direct)
                .unwrap(),
            rtk_sdk::SpaceKind::Direct {
                peer: rtk_types::PrincipalId::from_bytes([96; 16]),
            },
        )
        .await
        .unwrap();
    let (solo, _) = first.ensure_solo().await.unwrap();
    drop(first);
    let runtime = Arc::new(EndpointRuntime::open(state.path()).await.unwrap());
    let server = api::Api::start(state.path(), runtime.clone()).await;
    let enrolled = api::completed(
        server
            .call::<ops::Enroll>(&EnrollRequest {
                new_device: false,
                principal: None,
                display_name: "remote owner regression".into(),
                org: Some(bootstrap.anchor.org),
                link: None,
            })
            .await,
    );
    let credential = enrolled.credential.unwrap().decode().unwrap();
    assert_eq!(credential.statement.principal_id, runtime.principal());
    assert_eq!(enrolled.device, runtime.device());
    rtk_env::failpoints::set(
        &format!("endpoint.describe.{direct}"),
        rtk_env::failpoints::Action::Error,
    );
    assert!(runtime.endpoint().space_info(direct).await.is_err());
    let up = api::completed(
        server
            .call::<ops::Up>(&UpRequest {
                broker: Some(endpoint),
                display_name: None,
            })
            .await,
    );
    assert_eq!(runtime.ensure_solo().await.unwrap().0, solo);
    rtk_env::failpoints::remove(&format!("endpoint.describe.{direct}"));
    assert!(runtime.endpoint().space_info(direct).await.is_ok());
    assert!(!up.embedded_broker);
    assert_eq!(up.principal, credential.statement.principal_id);
    let search = async || {
        let request = DirectorySearchRequest {
            direct_fetch_disclosed: true,
            query: "remote owner regression".into(),
            page: PageRequest {
                space: None,
                cursor: None,
                limit: 10,
            },
        };
        let found = api::completed(server.call::<ops::DirectorySearch>(&request).await);
        found.items.iter().any(|entry| {
            let card = entry.card.decode().unwrap();
            card.subject == rtk_proto::CardSubject::Principal(runtime.principal())
                && card.owner == runtime.principal()
                && card.name == "remote owner regression"
        })
    };
    // A display name lists nobody (PRD §13.1): its principal does that, and then it is the name
    // the directory shows.
    assert!(!search().await);
    api::completed(
        server
            .call::<ops::DirectoryList>(&ListingEditRequest::default())
            .await,
    );
    assert!(search().await);
    let located = api::completed(
        server
            .call::<ops::Locate>(&LocateRequest {
                target: rtk_proto::LocatorTarget {
                    space: up.solo.space,
                    kind: rtk_proto::LocatorKind::Space,
                    seq: rtk_types::Seq(0),
                    header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
                },
                web: true,
            })
            .await,
    );
    let locator_url = url::Url::parse(located.url.as_deref().unwrap()).unwrap();
    assert_eq!(
        locator_url.origin().ascii_serialization(),
        format!("https://{address}")
    );
    let origin = rtk_net::Origin::parse(&format!("https://{address}")).unwrap();
    let mut policy = rtk_net::NetworkPolicy::default();
    policy
        .allowed_ports
        .insert((rtk_net::Protocol::Https, address.port()));
    policy
        .internal_destinations
        .push(rtk_net::InternalDestination {
            origin: origin.clone(),
            addresses: BTreeSet::from([address.ip()]),
        });
    let network = rtk_net::Network::new(
        policy,
        Arc::new(rtk_net::SystemDns::new().unwrap()),
        rtk_net::tls::ClientTls::new(
            rtk_net::tls::TrustRoots::Private(vec![ca.into()]),
            None,
            None,
            clock,
        )
        .unwrap(),
    );
    let response = network
        .send(
            rtk_net::HttpRequest::new(
                http::Method::GET,
                rtk_net::Destination::parse(&format!(
                    "{}/v1/directory?q=remote%20owner",
                    origin.as_str()
                ))
                .unwrap(),
                zeroize::Zeroizing::new(Vec::new()),
            ),
            rtk_net::Limits::default(),
            rtk_net::SendProgress::default(),
        )
        .await
        .unwrap();
    assert_eq!(response.status, http::StatusCode::OK);
    let cards: Vec<rtk_proto::Signed<rtk_proto::Card>> =
        rtk_codec::from_slice(&response.body).unwrap();
    let card = cards
        .iter()
        .find(|card| card.statement.name == "remote owner regression")
        .unwrap();
    card.verify(&runtime.endpoint().device_key()).unwrap();
    server.close().await;
    drop(runtime);
    broker.shutdown().await;
}

#[tokio::test]
async fn persistent_endpoint_bootstraps_identity_and_idempotent_solo_space() {
    let directory = tempfile::tempdir().unwrap();
    let first = EndpointRuntime::open(directory.path()).await.unwrap();
    let (space, info) = first.ensure_solo().await.unwrap();
    assert_eq!(info.space, space);
    assert_eq!(first.endpoint().spaces().await.unwrap(), vec![space]);
    let principal = first.principal();
    drop(first);

    let reopened = EndpointRuntime::open(directory.path()).await.unwrap();
    assert_eq!(reopened.principal(), principal);
    let fail = format!("endpoint.describe.{space}");
    rtk_env::failpoints::set(&fail, rtk_env::failpoints::Action::Error);
    assert!(reopened.ensure_solo().await.is_err());
    rtk_env::failpoints::remove(&fail);
    assert_eq!(reopened.endpoint().spaces().await.unwrap(), vec![space]);
    let (same_space, _) = reopened.ensure_solo().await.unwrap();
    assert_eq!(same_space, space);
}

#[tokio::test]
async fn an_empty_database_cannot_replace_an_enrolled_device_key() {
    let directory = tempfile::tempdir().unwrap();
    let first = EndpointRuntime::open(directory.path()).await.unwrap();
    let key = first.endpoint().device_key();
    let principal = first.principal();
    drop(first);
    let database = directory.path().join("endpoint.db");
    let backup = directory.path().join("saved.db");
    std::fs::rename(&database, &backup).unwrap();
    let error = EndpointRuntime::open(directory.path()).await.err().unwrap();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&error),
        rtk_types::Outcome::CasConflict
    );
    std::fs::remove_file(&database).unwrap();
    std::fs::rename(&backup, &database).unwrap();
    let reopened = EndpointRuntime::open(directory.path()).await.unwrap();
    assert_eq!(reopened.principal(), principal);
    assert_eq!(reopened.endpoint().device_key(), key);
}

/// No key an installation trusts comes from the source code: two fresh installations have none in
/// common. A key built into the program, whose private half anybody can read, would be in both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_installations_pin_no_key_in_common() {
    let mut pinned = Vec::new();
    for _ in 0..2 {
        let state = tempfile::tempdir().unwrap();
        let runtime = EndpointRuntime::open(state.path()).await.unwrap();
        let (kt, ..) = runtime.endpoint().monitoring_inputs().await.unwrap();
        let anchor = runtime.broker_anchor().await.unwrap();
        let mut keys = vec![
            ("log", kt.log_key.to_bytes().to_vec()),
            ("log VRF", kt.vrf.to_bytes().to_vec()),
            ("org root", anchor.root.to_bytes().to_vec()),
            ("authority", anchor.authorities[0].key.to_bytes().to_vec()),
            (
                "broker",
                rtk_sdk::local_broker::key(&state.path().join("broker"))
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            ),
        ];
        for witness in &kt.witnesses.witnesses {
            keys.push(("co-signer", witness.public_key.to_bytes().to_vec()));
            keys.push(("declaration", witness.declaration_key.to_bytes().to_vec()));
        }
        assert_eq!(
            kt.witnesses.k, 0,
            "an embedded broker's log claims no independent witness (PRD §7.6)"
        );
        pinned.push(keys);
    }
    for (what, key) in &pinned[0] {
        assert!(
            pinned[1].iter().all(|(_, other)| other != key),
            "both installations trust the same {what} key"
        );
    }
}

#[tokio::test]
async fn development_layout_is_refused_before_opening_any_registration() {
    use rtk_types::{HasOutcome, Outcome, RegistrationId};
    use std::fs;

    let directory = tempfile::tempdir().unwrap();
    let state = directory.path();
    let first = EndpointRuntime::open(state).await.unwrap();
    let (space, _) = first.ensure_solo().await.unwrap();
    drop(first);

    // Revision 2 used prefixed filenames. Revision 3 still stored the previous
    // retention controls and could reopen a directory containing those files.
    let database = state.join("endpoint.db");
    for revision in [0x5254_4b02_u32, 0x5254_4b03] {
        let db = rusqlite::Connection::open(&database).unwrap();
        let old = rtk_codec::to_vec(&revision).unwrap();
        assert_eq!(
            db.execute(
                "UPDATE sdk_records SET value=?1 WHERE kind='singleton' AND key=?2",
                rusqlite::params![old, b"sdk-record-version".as_slice()],
            )
            .unwrap(),
            1
        );
        drop(db);
        let before = fs::read(&database).unwrap();
        let notify = state.join("notify");
        let hooks = state.join("webhooks");
        fs::create_dir_all(&notify).unwrap();
        fs::create_dir_all(&hooks).unwrap();
        let id = RegistrationId::from_bytes([7; 16]);
        let files = [
            notify.join("index.rce"),
            notify.join(format!("{space}.db")),
            hooks.join(format!("{id}.rce")),
            hooks.join(format!("{id}-queued.event")),
        ];
        for file in &files {
            fs::write(file, b"untouched").unwrap();
        }

        let error = EndpointRuntime::open(state).await.err().unwrap();
        assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
        let reason = error.explanation().unwrap();
        assert!(reason.contains("development build") && reason.contains("Set it up anew"));
        assert_eq!(fs::read(&database).unwrap(), before);
        for file in files {
            assert_eq!(fs::read(file).unwrap(), b"untouched");
        }
        assert!(
            !notify
                .join(format!("{}.db", space.to_bare_string()))
                .exists()
        );
        assert!(!hooks.join(format!("{}.rce", id.to_bare_string())).exists());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_retries_publication_of_the_solo_it_returns() {
    use rtk_api::{
        dto::{Reply, UpRequest},
        ops,
    };
    use std::sync::Arc;
    let state = tempfile::tempdir().unwrap();
    let runtime = Arc::new(EndpointRuntime::open(state.path()).await.unwrap());
    let (endpoint, broker) = api::provision_broker(&state, &runtime).await;
    let (space, info) = runtime.ensure_solo().await.unwrap();
    let server = api::Api::start(state.path(), runtime.clone()).await;
    let request = UpRequest {
        broker: Some(endpoint),
        display_name: None,
    };
    let fail = format!("endpoint.publish.{space}");
    rtk_env::failpoints::set(&fail, rtk_env::failpoints::Action::Error);
    let first = server.call::<ops::Up>(&request).await;
    rtk_env::failpoints::remove(&fail);
    assert!(matches!(first.reply, Reply::Reported { .. }), "{first:?}");
    let up = api::completed(server.call::<ops::Up>(&request).await);
    assert_eq!(up.solo.space, space);
    let note = rtk_sdk::Compose::new(
        space,
        info.main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "a note after retry".into(),
            supersedes: None,
        }),
    );
    let id = runtime.endpoint().send(note).await.unwrap();
    runtime
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(id, std::time::Duration::from_secs(20))
        .await
        .unwrap();
    server.close().await;
    drop(runtime);
    broker.shutdown().await;
}

/// A device with a solo and a direct space, both made offline, and the server it then attaches to.
struct MadeOffline {
    state: tempfile::TempDir,
    runtime: std::sync::Arc<EndpointRuntime>,
    broker: rtk_sdk::local_broker::LocalSequencer,
    up: rtk_api::dto::UpRequest,
    solo: rtk_types::SpaceId,
    direct: rtk_types::SpaceId,
}

impl MadeOffline {
    async fn new() -> Self {
        let state = tempfile::tempdir().unwrap();
        let runtime = std::sync::Arc::new(EndpointRuntime::open(state.path()).await.unwrap());
        let (address, broker) = api::provision_broker(&state, &runtime).await;
        let (solo, _) = runtime.ensure_solo().await.unwrap();
        let template = runtime.release_template(rtk_policy::SpaceTemplate::Direct);
        let peer = rtk_types::PrincipalId::from_bytes([96; 16]);
        let kind = rtk_sdk::SpaceKind::Direct { peer };
        let direct = runtime.endpoint().create_space(template.unwrap(), kind);
        let direct = direct.await.unwrap();
        let up = rtk_api::dto::UpRequest {
            broker: Some(address),
            display_name: None,
        };
        Self {
            state,
            runtime,
            broker,
            up,
            solo,
            direct,
        }
    }

    fn failpoint(&self) -> String {
        format!("endpoint.publish.{}", self.direct)
    }

    async fn send(&self, space: rtk_types::SpaceId) -> rtk_sdk::OutboxId {
        let info = self.runtime.endpoint().space_info(space).await.unwrap();
        let text = rtk_proto::TextPayload {
            text: "a note".into(),
            supersedes: None,
        };
        let payload = rtk_proto::Payload::Text(text);
        let note = rtk_sdk::Compose::new(space, info.main_thread, payload);
        self.runtime.endpoint().send(note).await.unwrap()
    }

    async fn accepted(&self, id: rtk_sdk::OutboxId) {
        let client = self.runtime.sequencer().await.unwrap();
        let wait = std::time::Duration::from_secs(60);
        client.wait_accepted(id, wait).await.unwrap();
    }

    /// Work in the other spaces goes on, and nobody is told that the server lost something.
    async fn undisturbed(&self) {
        let client = self.runtime.sequencer().await.unwrap();
        client.refresh_authority().await.unwrap();
        let endpoint = self.runtime.endpoint();
        endpoint.require_fresh_authority().await.unwrap();
        assert!(!endpoint.broker_regressed(), "the broker lost nothing");
        self.accepted(self.send(self.solo).await).await;
    }
}

/// Until a space whose publication failed is published, on the same connection, it holds up nothing
/// but itself, and `daemon.status` names it. What was written there leaves then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_whose_publication_failed_waits_alone_and_is_published_without_a_restart() {
    use rtk_api::{dto::Empty, ops};
    let made = MadeOffline::new().await;
    let server = api::Api::start(made.state.path(), made.runtime.clone()).await;
    rtk_env::failpoints::set(&made.failpoint(), rtk_env::failpoints::Action::Error);
    let up = api::completed(server.call::<ops::Up>(&made.up).await);
    assert_eq!(up.solo.space, made.solo);
    let waiting = made.send(made.direct).await;
    // Long enough for several tries, each after a longer pause.
    tokio::time::sleep(std::time::Duration::from_secs(8)).await;
    made.undisturbed().await;
    let status = api::completed(server.call::<ops::DaemonStatus>(&Empty {}).await);
    let [unpublished] = &status.unpublished[..] else {
        panic!("{status:?}")
    };
    assert_eq!(unpublished.space, made.direct);
    assert!(status.held.is_none(), "{status:?}");

    rtk_env::failpoints::remove(&made.failpoint());
    made.accepted(waiting).await;
    made.undisturbed().await;
    let status = api::completed(server.call::<ops::DaemonStatus>(&Empty {}).await);
    assert!(status.unpublished.is_empty(), "{status:?}");
    server.close().await;
    let MadeOffline {
        runtime, broker, ..
    } = made;
    drop(runtime);
    broker.shutdown().await;
}

/// The server refuses the space for good. That stops neither the connection nor the next start, and
/// `daemon.status` says that the space is not published, and why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_the_server_refuses_for_good_waits_alone_and_is_shown() {
    use rtk_api::{dto::Empty, ops};
    let mut made = MadeOffline::new().await;
    let refused = {
        let owner = &made.runtime;
        owner
            .start_remote_broker(made.up.broker.as_ref().unwrap())
            .await
            .unwrap();
        let directory = made.state.path().join("agents").join("second");
        let other = EndpointRuntime::open_agent(&directory, owner, None);
        let other = other.await.unwrap();
        other.attach_with(owner).await.unwrap();
        let template = owner.release_template(rtk_policy::SpaceTemplate::Direct);
        let peer = rtk_types::PrincipalId::from_bytes([97; 16]);
        let kind = rtk_sdk::SpaceKind::Direct { peer };
        let refused = owner
            .endpoint()
            .create_space(template.unwrap(), kind)
            .await
            .unwrap();
        // Another identity has a space of this name there already.
        let taken = rtk_broker::wire::SpaceCreate {
            space: refused,
            epoch: 0,
            policy: rtk_broker::SpacePolicy::new_private(other.principal()),
            retention: None,
        };
        let _: rtk_broker::wire::SpaceCreated = other
            .sequencer()
            .await
            .unwrap()
            .request(&taken, std::time::Duration::from_secs(10))
            .await
            .unwrap();
        refused
    };
    for restarted in [false, true] {
        if restarted {
            made.runtime.shutdown().await;
            let before = std::sync::Arc::into_inner(made.runtime);
            drop(before.expect("nothing holds the runtime after its end"));
            made.runtime =
                std::sync::Arc::new(EndpointRuntime::open(made.state.path()).await.unwrap());
        }
        let server = api::Api::start(made.state.path(), made.runtime.clone()).await;
        api::completed(server.call::<ops::Up>(&made.up).await);
        let told = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            loop {
                let status = api::completed(server.call::<ops::DaemonStatus>(&Empty {}).await);
                if let [unpublished] = &status.unpublished[..] {
                    break unpublished.clone();
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        });
        let told = told.await.unwrap();
        assert_eq!(told.space, refused);
        assert_eq!(told.outcome, rtk_types::Outcome::PolicyDenied);
        made.undisturbed().await;
        made.accepted(made.send(made.direct).await).await;
        server.close().await;
    }
    let MadeOffline {
        runtime, broker, ..
    } = made;
    drop(runtime);
    broker.shutdown().await;
}
