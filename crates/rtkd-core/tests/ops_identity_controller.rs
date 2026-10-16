#![cfg(unix)]
//! The principal identity lifecycle through the daemon's local API (PRD §4.3, §4.6, §12.9):
//! a device linked out of band, a controller change proposed, broadcast to the principal's
//! spaces, vetoed by the other device, and a change that matures after its objection window
//! and is published through KT.
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_broker::wire::{KtCurrent, KtRead};
use rtk_crypto::{KeyClass, KeyStore, SeededRng, SigningKey};
use rtk_proto::{ControllerSetChange, ControllerStatementBody, KeyMaterial, Signed};
use rtk_types::{DurationMs, Outcome, PrincipalId, ProposalId};
use rtkd_core::endpoint::{EndpointRuntime, RemoteBrokerProvision};
use std::{sync::Arc, time::Duration};
use support::{Fixture, WAIT, until};

const REQUEST: Duration = Duration::from_secs(20);

fn proposed<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) -> ProposalId {
    match response.reply {
        Reply::Reported {
            outcome,
            proposal_id: Some(proposal),
            ..
        } if outcome == expected => proposal,
        reply => panic!("expected {expected} with a proposal: {reply:?}"),
    }
}

fn reported<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) {
    assert!(
        matches!(response.reply, Reply::Reported { ref outcome, .. } if *outcome == expected),
        "expected {expected}, got {response:?}"
    );
}

/// A path-2 controller change: one key of the set signs, so an objection window opens.
fn one_key_change(
    principal: PrincipalId,
    working: &SigningKey,
    change: ControllerSetChange,
    now: rtk_types::Timestamp,
) -> ControllerStatementRequest {
    let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                change,
                proposed_at: now,
            },
            signed_at: now,
        },
        &[working],
    )
    .unwrap();
    ControllerStatementRequest {
        statement: Rce::new(&statement).unwrap(),
    }
}

fn new_controller(seed: u64) -> KeyMaterial {
    KeyMaterial::Ed25519(
        SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::Controller).verifying_key(),
    )
}

/// A daemon state directory provisioned for the fixture's org and broker, as a new device of
/// an existing principal starts out: it holds the org's public trust and no space.
async fn new_device(f: &Fixture) -> (tempfile::TempDir, Arc<EndpointRuntime>) {
    let dir = tempfile::tempdir().unwrap();
    let store = support::keys(dir.path());
    for (name, key) in &f.shared_keys {
        store.put_signing_key(name, key).unwrap();
    }
    drop(store);
    let anchor = f.members[0].broker_anchor().await.unwrap();
    std::fs::write(dir.path().join("daemon.org"), anchor.org.as_bytes()).unwrap();
    let broker = f.dirs[0].path().join("broker");
    std::fs::write(
        dir.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&RemoteBrokerProvision {
            endpoint: f.address.clone(),
            ca: std::fs::read(broker.join("tls.der")).unwrap(),
            broker: rtk_sdk::local_broker::key(&broker).unwrap(),
            anchor,
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        })
        .unwrap(),
    )
    .unwrap();
    let runtime = Arc::new(EndpointRuntime::open(dir.path()).await.unwrap());
    (dir, runtime)
}

/// A ceremony confirmation of `proposal`, signed on the approving device over exactly the
/// rendering this library produces.
async fn confirmation(
    a: &api::Api,
    endpoint: &rtk_sdk::Endpoint,
    device: &SigningKey,
    proposal: ProposalId,
) -> Rce<Signed<rtk_proto::CeremonyConfirmation>> {
    let view = api::completed(a.call::<ops::ProposalGet>(&ProposalRequest { proposal }).await);
    let rendered = endpoint
        .render_proposal(&view.proposal.decode().unwrap())
        .unwrap();
    Rce::new(
        &Signed::sign(
            rtk_proto::CeremonyConfirmation {
                proposal,
                class: rendered.proposal.class,
                decision: rtk_proto::CeremonyDecision::Confirm,
                rendered: rendered.digest,
                channel: rtk_proto::CeremonyChannel::SeparateDevice,
                device: endpoint.device(),
                confirmed_at: endpoint.now(),
            },
            device,
        )
        .unwrap(),
    )
    .unwrap()
}

fn enroll(link: EnrollLink) -> EnrollRequest {
    EnrollRequest {
        new_device: false,
        principal: None,
        display_name: String::new(),
        org: None,
        link: Some(link),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_linked_device_vetoes_a_broadcast_controller_change() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;

    // §4.3: the new device answers an invitation shown out of band; both show the same code.
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let invitation = api::completed(a.call::<ops::Enroll>(&enroll(EnrollLink::Invite)).await)
        .invitation
        .unwrap();
    let offered = api::completed(
        d.call::<ops::Enroll>(&enroll(EnrollLink::Offer {
            invitation: invitation.clone(),
        }))
        .await,
    );
    let (offer, code) = (offered.offer.unwrap(), offered.code.unwrap());
    let approve = enroll(EnrollLink::Approve { invitation, offer });
    let proposal = proposed(
        a.call::<ops::Enroll>(&approve).await,
        Outcome::CeremonyRequired,
    );
    let rendered = f.members[0]
        .endpoint()
        .proposal(proposal)
        .await
        .unwrap()
        .text;
    assert!(rendered.contains(&code), "the ceremony shows the code to compare");
    // A confirmation from the shared shell is refused; only the separated channel completes.
    let mut shell = confirmation(&a, f.members[0].endpoint(), &f.devices[0], proposal)
        .await
        .decode()
        .unwrap();
    shell.statement.channel = rtk_proto::CeremonyChannel::SharedShell;
    let shell = Rce::new(&Signed::sign(shell.statement, &f.devices[0]).unwrap()).unwrap();
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(shell),
            proposal,
        })
        .await,
        Outcome::SeparationRequired,
    );
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(
                confirmation(&a, f.members[0].endpoint(), &f.devices[0], proposal).await,
            ),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    let approval = api::completed(a.call::<ops::Enroll>(&approve).await)
        .approval
        .unwrap();

    // The addition is announced in the principal's spaces, with the device that approved it,
    // and recorded in KT by the org's identity authority.
    let device = approval.decode().unwrap().certificate.statement.device;
    until(async || {
        f.members[1]
            .endpoint()
            .identity_devices(principal)
            .await
            .is_ok_and(|devices| devices.len() == 2)
    })
    .await;
    let client = f.members[0].sequencer().await.unwrap();
    let kt: KtCurrent = client.request(&KtRead { principal }, REQUEST).await.unwrap();
    assert!(
        kt.entry
            .unwrap()
            .devices
            .iter()
            .any(|certificate| certificate.device == device)
    );

    // The new device takes on the linked identity and authenticates to the broker as it.
    let installed = api::completed(
        d.call::<ops::Enroll>(&enroll(EnrollLink::Install { approval }))
            .await,
    );
    assert_eq!(
        installed.credential.unwrap().decode().unwrap().statement.principal_id,
        principal
    );
    d.close().await;
    drop(d_runtime);
    let d_runtime = Arc::new(EndpointRuntime::open(d_dir.path()).await.unwrap());
    assert_eq!(d_runtime.principal(), principal);
    assert_eq!(d_runtime.device(), device);
    d_runtime.start_remote_broker(&f.address).await.unwrap();
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;

    // §12.9 path 2: one key signs, the change is journaled and broadcast when proposed.
    let change = one_key_change(
        principal,
        &f.working,
        ControllerSetChange::AddKey(new_controller(71)),
        f.members[0].endpoint().now(),
    );
    let pending = proposed(
        a.call::<ops::ControllerChange>(&change).await,
        Outcome::DurablyQueued,
    );
    let view = api::completed(a.call::<ops::ControllerGet>(&PrincipalRequest { principal }).await);
    assert_eq!(view.pending, vec![pending]);
    assert_eq!(view.controller_set.decode().unwrap().version(), 1);
    // A member of the principal's space sees the proposal.
    until(async || {
        f.members[1]
            .endpoint()
            .identity_events(principal)
            .await
            .is_ok_and(|state| {
                state
                    .pending()
                    .any(|record| rtk_sdk::proposal_id(&record.digest) == pending)
            })
    })
    .await;

    // The other device of the principal learns of it from the journal and vetoes it.
    let seen = api::completed(d.call::<ops::ControllerGet>(&PrincipalRequest { principal }).await);
    assert_eq!(seen.pending, vec![pending]);
    reported(
        b.call::<ops::IdentityVeto>(&IdentityVetoRequest {
            proposal: pending,
            recovery: None,
        })
        .await,
        Outcome::NotFound,
    );
    reported(
        d.call::<ops::IdentityVeto>(&IdentityVetoRequest {
            proposal: pending,
            recovery: None,
        })
        .await,
        Outcome::DurablyQueued,
    );
    let view = api::completed(a.call::<ops::ControllerGet>(&PrincipalRequest { principal }).await);
    assert!(view.pending.is_empty());
    assert_eq!(view.controller_set.decode().unwrap().version(), 1);
    until(async || {
        f.members[1]
            .endpoint()
            .identity_events(principal)
            .await
            .is_ok_and(|state| {
                state.statements.iter().any(|record| {
                    rtk_sdk::proposal_id(&record.digest) == pending
                        && record.state == rtk_identity::StatementState::Vetoed
                })
            })
    })
    .await;
    // A vetoed change cannot be vetoed again.
    reported(
        d.call::<ops::IdentityVeto>(&IdentityVetoRequest {
            proposal: pending,
            recovery: None,
        })
        .await,
        Outcome::NotFound,
    );
    d.close().await;
    a.close().await;
    b.close().await;
    drop(d_runtime);
    f.close().await;
}

/// One daemon whose endpoint and broker share a manual clock, so an objection window can pass.
struct Clocked {
    dir: tempfile::TempDir,
    runtime: Arc<EndpointRuntime>,
    client: Arc<rtk_sdk::BrokerClient>,
    broker: rtk_sdk::local_broker::LocalSequencer,
    clock: Arc<rtk_env::ManualClock>,
    authority: SigningKey,
    working: SigningKey,
}

impl Clocked {
    async fn start() -> Self {
        use rtk_env::Clock;
        let dir = tempfile::tempdir().unwrap();
        let first = EndpointRuntime::open(dir.path()).await.unwrap();
        let anchor = first.broker_anchor().await.unwrap();
        let identity = first.endpoint().identity().await.unwrap();
        drop(first);
        let keys = support::keys(dir.path());
        let key = |name: &str| keys.signing_key(name).unwrap().unwrap();
        let (release, authority, working) = (
            key("daemon-release-signer"),
            key("daemon-identity-authority"),
            key("daemon-working-controller"),
        );
        let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::SystemClock.now()));
        let directory = dir.path().join("broker");
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        rtk_sdk::local_broker::prepare(&directory, anchor.clone(), port).unwrap();
        drop(listener);
        rtk_sdk::local_broker::provision_identity(&directory, &identity)
            .await
            .unwrap();
        let tls = rtk_net::tls::TlsIdentity::from_pkcs8(
            vec![std::fs::read(directory.join("tls.der")).unwrap().into()],
            zeroize::Zeroizing::new(std::fs::read(directory.join("tls-key.der")).unwrap()),
        )
        .unwrap();
        let broker = rtk_sdk::local_broker::listen(
            &directory,
            &tls,
            None,
            clock.clone(),
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        )
        .await
        .unwrap();
        let profiles = rtk_mls::ApprovedProfiles::verify(
            &[Signed::sign(
                rtk_mls::ProfileRegistry {
                    generation: rtk_types::Generation(1),
                    suites: vec![rtk_mls::SuiteApproval {
                        suite: 1,
                        published_specification: "RFC 9420".into(),
                        independent_interop: "test fixture".into(),
                        review_record: "test fixture".into(),
                    }],
                },
                &release,
            )
            .unwrap()],
            &[release.verifying_key()],
            1,
            None,
        )
        .unwrap();
        let endpoint = rtk_sdk::Endpoint::open(
            rtk_store::EndpointStore::open(dir.path().join("endpoint.db")).unwrap(),
            rtk_sdk::EndpointConfig {
                keystore: keys.clone(),
                clock: clock.clone(),
                rng: Box::new(rand_core::OsRng),
                pool: Arc::new(
                    rtk_crypto::ComputePool::new(2.try_into().unwrap(), 64.try_into().unwrap())
                        .unwrap(),
                ),
                profiles,
                trust: rtk_sdk::TrustAnchors {
                    kt: rtkd_core::endpoint::local_kt_trust(),
                    org_roots: vec![rtk_identity::OrgRoot::new(anchor.org, anchor.root)],
                    broker: rtk_sdk::local_broker::key(&directory).unwrap(),
                    release_signers: vec![release.verifying_key()],
                },
                operations: rtk_policy::OperationRegistry::core(),
                wake: Default::default(),
            },
        )
        .await
        .unwrap();
        let client = Arc::new(rtk_sdk::BrokerClient::start(
            endpoint.clone(),
            rtk_sdk::local_broker::connector(&directory, broker.local_addr().port(), clock.clone())
                .unwrap(),
        ));
        client.connected(WAIT).await.unwrap();
        let runtime = Arc::new(
            EndpointRuntime::from_endpoint(
                endpoint,
                release,
                anchor.root,
                dir.path().to_owned(),
                Some(client.clone()),
            )
            .await
            .unwrap(),
        );
        Self {
            dir,
            runtime,
            client,
            broker,
            clock,
            authority,
            working,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unvetoed_change_matures_after_its_window_and_is_published_through_kt() {
    let daemon = Clocked::start().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let added = new_controller(72);
    let change = one_key_change(
        principal,
        &daemon.working,
        ControllerSetChange::AddKey(added.clone()),
        daemon.runtime.endpoint().now(),
    );
    let pending = proposed(
        a.call::<ops::ControllerChange>(&change).await,
        Outcome::DurablyQueued,
    );
    // Before the window closes the set in force is unchanged and nothing new is published.
    rtkd_core::identity::maintain_with(
        daemon.runtime.endpoint(),
        &daemon.client,
        Some(&daemon.authority),
    )
    .await
    .unwrap();
    let kt: KtCurrent = daemon
        .client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    let before = kt.entry.unwrap().controller_set.unwrap();
    assert_eq!(before.version(), 1);
    assert!(!before.keys().contains(&added));
    let view = api::completed(a.call::<ops::ControllerGet>(&PrincipalRequest { principal }).await);
    assert_eq!(view.pending, vec![pending]);

    // The default 72-hour window passes with no veto, measured from the sequencer's time.
    daemon.clock.advance(DurationMs::from_hours(72));
    daemon.clock.advance(DurationMs::from_mins(1));
    let published = tokio::time::timeout(WAIT, async {
        loop {
            match rtkd_core::identity::maintain_with(
                daemon.runtime.endpoint(),
                &daemon.client,
                Some(&daemon.authority),
            )
            .await
            {
                Ok(published) => break published,
                // The session the clock outlived is re-established.
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await
    .unwrap();
    assert!(published.is_some(), "the matured set is published");
    let kt: KtCurrent = daemon
        .client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    let after = kt.entry.unwrap().controller_set.unwrap();
    assert_eq!(after.version(), 2);
    assert!(after.keys().contains(&added));
    let view = api::completed(a.call::<ops::ControllerGet>(&PrincipalRequest { principal }).await);
    assert!(view.pending.is_empty());
    assert_eq!(view.controller_set.decode().unwrap(), after);
    // Publishing again changes nothing.
    assert!(
        rtkd_core::identity::maintain_with(
            daemon.runtime.endpoint(),
            &daemon.client,
            Some(&daemon.authority),
        )
        .await
        .unwrap()
        .is_none()
    );
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}
