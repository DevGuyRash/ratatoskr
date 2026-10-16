#![cfg(unix)]
//! The principal identity lifecycle through the daemon's local API (PRD §4.3, §4.6, §12.9):
//! a device linked out of band, a controller change proposed, broadcast to the principal's
//! spaces, vetoed by the other device, and a change that matures after its objection window
//! and is published through KT.
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/identity.rs"]
mod identity;
#[path = "support/governance.rs"]
mod support;

use identity::{
    confirmation, enroll, install, new_device, new_device_with_key, posture, proposed, reported,
};
use rtk_api::{dto::*, ops};
use rtk_broker::wire::{KtCurrent, KtRead};
use rtk_crypto::{KeyClass, KeyStore, SeededRng, SigningKey};
use rtk_proto::{ControllerSetChange, ControllerStatementBody, KeyMaterial, Signed};
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId};
use rtkd_core::endpoint::EndpointRuntime;
use std::{sync::Arc, time::Duration};
use support::{Fixture, WAIT, until};

const REQUEST: Duration = Duration::from_secs(20);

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
    assert!(
        rendered.contains(&code),
        "the ceremony shows the code to compare"
    );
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
    let kt: KtCurrent = client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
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
        installed
            .credential
            .unwrap()
            .decode()
            .unwrap()
            .statement
            .principal_id,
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
    let view = api::completed(
        a.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    );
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
    let seen = api::completed(
        d.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    );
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
    let view = api::completed(
        a.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    );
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
    let view = api::completed(
        a.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    );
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
    let view = api::completed(
        a.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    );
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

/// Run the out-of-band link between member 0's daemon `a` and the new device's daemon `d`:
/// invitation, offer, and the device-linking ceremony confirmed on the approving device.
async fn approve_link(f: &Fixture, a: &api::Api, d: &api::Api) -> Rce<rtk_identity::LinkApproval> {
    let invitation = api::completed(a.call::<ops::Enroll>(&enroll(EnrollLink::Invite)).await)
        .invitation
        .unwrap();
    let offer = api::completed(
        d.call::<ops::Enroll>(&enroll(EnrollLink::Offer {
            invitation: invitation.clone(),
        }))
        .await,
    )
    .offer
    .unwrap();
    let approve = enroll(EnrollLink::Approve { invitation, offer });
    let proposal = proposed(
        a.call::<ops::Enroll>(&approve).await,
        Outcome::CeremonyRequired,
    );
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(
                confirmation(a, f.members[0].endpoint(), &f.devices[0], proposal).await,
            ),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    api::completed(a.call::<ops::Enroll>(&approve).await)
        .approval
        .unwrap()
}

fn invite(f: &Fixture) -> MemberRequest {
    MemberRequest {
        space: f.space,
        principal: f.members[2].principal(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_surviving_device_replaces_a_lost_one_in_an_objection_window() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    // The principal holds `secret:share` and `spend` in its space.
    let endpoint = f.members[0].endpoint();
    let mut rights = endpoint
        .authority_view(f.space, principal)
        .await
        .unwrap()
        .rights;
    rights.extend(["secret:share", "spend"].map(|right| rtk_policy::Right::new(right).unwrap()));
    let published = endpoint
        .publish_authority(
            f.space,
            principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    f.members[0]
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(published, WAIT)
        .await
        .unwrap();
    until(async || {
        endpoint
            .secret_gate_state(f.space, "secret:share".into())
            .await
            .is_ok()
    })
    .await;
    // Two more devices of the principal: one that will be lost, and its replacement.
    let (lost_dir, lost_runtime) = new_device(&f).await;
    let lost = api::Api::start(lost_dir.path(), lost_runtime.clone()).await;
    let lost_device = approve_link(&f, &a, &lost)
        .await
        .decode()
        .unwrap()
        .certificate
        .statement
        .device;
    lost.close().await;
    drop(lost_runtime);
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let approval = approve_link(&f, &a, &d).await;
    let replacement = approval.decode().unwrap().certificate.statement.device;
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;

    // §4.6, first loss case: the surviving device removes the lost one and announces the
    // replacement it approved; the event opens an objection window.
    let recover = RecoverRequest {
        principal,
        lost_devices: vec![lost_device],
    };
    let proposal = proposed(
        a.call::<ops::Recover>(&recover).await,
        Outcome::CeremonyRequired,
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
    let devices = f.members[0]
        .endpoint()
        .identity_devices(principal)
        .await
        .unwrap();
    assert!(
        !devices
            .iter()
            .any(|certificate| certificate.statement.device == lost_device),
        "the lost device is removed"
    );
    let state = f.members[0].endpoint().identity_state().await.unwrap();
    let event = state.recoveries.last().unwrap();
    assert!(matches!(
        event.state,
        rtk_identity::RecoveryState::WindowOpen { .. }
    ));
    let event = event.event.as_ref().unwrap();
    assert_eq!(event.device, Some(replacement));
    assert_eq!(event.removed_device, Some(lost_device));
    assert_eq!(event.approving_device, Some(f.members[0].device()));

    // High-risk rights are withheld at the principal's own device and at the members of its
    // spaces until the window closes: `invite`, `secret:share` and spending among them.
    reported(
        a.call::<ops::SpaceInvite>(&invite(&f)).await,
        Outcome::PolicyDenied,
    );
    assert_eq!(
        endpoint
            .secret_gate_state(f.space, "secret:share".into())
            .await
            .err()
            .map(|error| error.outcome()),
        Some(Outcome::PolicyDenied)
    );
    let spend = async || {
        let capability = endpoint
            .grant_capability(
                f.space,
                endpoint.device_key(),
                [rtk_policy::Right::new("send").unwrap()].into(),
                DurationMs::from_mins(10),
            )
            .await
            .unwrap();
        endpoint
            .request_with_budget(
                rtk_sdk::RequestSpec {
                    space: f.space,
                    thread: endpoint.space_info(f.space).await.unwrap().main_thread,
                    op: "summary".into(),
                    args: rtk_codec::to_vec(&"bounded work").unwrap(),
                    capability,
                    deadline: endpoint.now().saturating_add(DurationMs::from_mins(10)),
                    parent: None,
                    audience: rtk_proto::Audience::Principals([f.members[1].principal()].into()),
                    wake: rtk_types::WakeLevel::Normal,
                    wake_targets: [f.members[1].principal()].into(),
                },
                Some(rtk_proto::BudgetClaim {
                    ledger: "tokens".into(),
                    amount: 1,
                }),
            )
            .await
    };
    assert_eq!(spend().await.unwrap_err().outcome(), Outcome::PolicyDenied);
    until(async || {
        f.members[1]
            .endpoint()
            .high_risk_withheld(principal, f.members[0].device())
            .await
            .unwrap()
    })
    .await;

    // The recovery event is pending like a controller change; a surviving device vetoes it.
    let pending = rtk_sdk::proposal_id(&event.digest().unwrap());
    let seen = api::completed(
        d.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    );
    assert!(seen.pending.contains(&pending));
    reported(
        d.call::<ops::IdentityVeto>(&IdentityVetoRequest {
            proposal: pending,
            recovery: None,
        })
        .await,
        Outcome::DurablyQueued,
    );
    api::completed(
        a.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    );
    let state = f.members[0].endpoint().identity_state().await.unwrap();
    assert_eq!(
        state.recoveries.last().unwrap().state,
        rtk_identity::RecoveryState::Vetoed
    );
    // The vetoed replacement holds no high-risk right, here, on itself and at the members of
    // the principal's spaces; the approving device does again.
    assert!(
        state
            .vetoed_recovery_devices()
            .any(|device| device == replacement)
    );
    assert!(
        endpoint
            .high_risk_withheld(principal, replacement)
            .await
            .unwrap()
    );
    until(async || {
        d_runtime
            .endpoint()
            .high_risk_withheld(principal, replacement)
            .await
            .unwrap()
    })
    .await;
    until(async || {
        f.members[1]
            .endpoint()
            .high_risk_withheld(principal, replacement)
            .await
            .unwrap()
    })
    .await;
    assert!(
        !endpoint
            .high_risk_withheld(principal, f.members[0].device())
            .await
            .unwrap()
    );
    endpoint
        .secret_gate_state(f.space, "secret:share".into())
        .await
        .unwrap();
    spend().await.unwrap();
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_external_key_is_bound_published_and_revoked_through_ceremonies() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let now = f.members[0].endpoint().now();
    let external = SigningKey::generate(&mut SeededRng::from_u64(73), KeyClass::Controller);
    let material = KeyMaterial::ExternalEd25519(external.verifying_key());
    let id: ControllerKeyId = material.id().unwrap().into();
    let expiry = now.saturating_add(DurationMs::from_days(1));
    // §4.11: the controller and the external key each sign one direction, and the controller
    // set at its change threshold signs the role binding.
    let attestation = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        material.clone(),
        now,
        expiry,
        &f.working,
        &external,
        None,
    )
    .unwrap();
    let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: rtk_proto::BindingRole::Controller,
                key: material.clone(),
                validity_start: now,
                expiry,
                status_sources: vec![],
            }),
            signed_at: now,
        },
        &[&f.working, &f.recovery],
    )
    .unwrap();
    let proposal = proposed(
        a.call::<ops::KeyBind>(&KeyBindRequest {
            statement: Rce::new(&statement).unwrap(),
            evidence: Rce::new(&attestation.evidence(None, None)).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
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
    let keys = |response: Response<Page<KeyView>>| api::completed(response).items;
    let request = PrincipalPageRequest {
        principal,
        cursor: None,
        limit: 10,
    };
    // A binding signed in one direction only is never journaled, so never shown as bound.
    let impostor = SigningKey::generate(&mut SeededRng::from_u64(75), KeyClass::Controller);
    let other = SigningKey::generate(&mut SeededRng::from_u64(76), KeyClass::Controller);
    let other_material = KeyMaterial::ExternalEd25519(other.verifying_key());
    let one_way = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        other_material.clone(),
        now,
        expiry,
        &f.working,
        &impostor,
        None,
    )
    .unwrap();
    let one_way_statement = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: rtk_proto::BindingRole::Controller,
                key: other_material.clone(),
                validity_start: now,
                expiry,
                status_sources: vec![],
            }),
            signed_at: now,
        },
        &[&f.working, &f.recovery],
    )
    .unwrap();
    let proposal = proposed(
        a.call::<ops::KeyBind>(&KeyBindRequest {
            statement: Rce::new(&one_way_statement).unwrap(),
            evidence: Rce::new(&one_way.evidence(None, None)).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
    );
    let refused = a
        .call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(
                confirmation(&a, f.members[0].endpoint(), &f.devices[0], proposal).await,
            ),
            proposal,
        })
        .await;
    assert!(
        !matches!(
            refused.reply,
            Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
        ),
        "{refused:?}"
    );
    let other_id: ControllerKeyId = other_material.id().unwrap().into();
    assert!(
        !keys(a.call::<ops::KeyList>(&request).await)
            .iter()
            .any(|key| key.key == other_id)
    );

    let bound = keys(a.call::<ops::KeyList>(&request).await);
    let view = bound.iter().find(|key| key.key == id).unwrap();
    assert_eq!(view.bindings.len(), 1);
    assert!(!view.revoked);
    // The identity authority records the binding in KT.
    let client = f.members[0].sequencer().await.unwrap();
    let published = |entry: rtk_kt::KtEntry| {
        entry
            .attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                rtk_kt::KtAttribute::ExternalKeyRole(binding)
                    if binding.key_fingerprint == id.0.to_vec() =>
                {
                    Some(binding)
                }
                _ => None,
            })
    };
    let kt: KtCurrent = client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    let recorded = published(kt.entry.unwrap()).unwrap();
    assert_eq!(recorded.role, "controller");
    assert_eq!(recorded.revoked_at, None);
    assert_eq!(recorded.expires_at, Some(expiry));

    // Renewal re-signs both directions before the binding expires (§4.5): the same binding
    // runs to the new expiry, and KT records it.
    let renewed_from = f.members[0].endpoint().now();
    let renewed_until = renewed_from.saturating_add(DurationMs::from_days(2));
    let renewal_attestation = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        material.clone(),
        renewed_from,
        renewed_until,
        &f.working,
        &external,
        None,
    )
    .unwrap();
    let renewal = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: rtk_proto::BindingRole::Controller,
                key: material.clone(),
                validity_start: renewed_from,
                expiry: renewed_until,
                status_sources: vec![],
            }),
            signed_at: renewed_from,
        },
        &[&f.working, &f.recovery],
    )
    .unwrap();
    let proposal = proposed(
        a.call::<ops::KeyBind>(&KeyBindRequest {
            statement: Rce::new(&renewal).unwrap(),
            evidence: Rce::new(&renewal_attestation.evidence(None, None)).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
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
    let installed = f.members[0].endpoint().external_bindings().await.unwrap();
    assert_eq!(installed.len(), 1, "renewed in place");
    assert_eq!(installed[0].expiry(), renewed_until);
    let kt: KtCurrent = client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    assert_eq!(
        published(kt.entry.unwrap()).unwrap().expires_at,
        Some(renewed_until)
    );

    // Revoking it needs the controller set at its change threshold.
    let binding = f.members[0].endpoint().external_bindings().await.unwrap();
    let revocation = rtk_identity::BindingRevocation {
        principal,
        binding: binding[0].binding_id().unwrap(),
        compromised_since: None,
    };
    let sign = |key: &SigningKey| {
        (
            KeyMaterial::Ed25519(key.verifying_key()).id().unwrap(),
            rtk_proto::ControllerSignature::Ed25519(
                key.sign(rtk_identity::BINDING_REVOCATION, &revocation)
                    .unwrap(),
            ),
        )
    };
    let proof = rtk_identity::BindingRevocationProof::Controllers {
        statement: revocation.clone(),
        signatures: vec![sign(&f.working), sign(&f.recovery)],
    };
    let proposal = proposed(
        a.call::<ops::KeyRevoke>(&KeyRequest {
            principal,
            key: id,
            proof: Rce::new(&proof).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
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
    let revoked = keys(a.call::<ops::KeyList>(&request).await);
    assert!(revoked.iter().find(|key| key.key == id).unwrap().revoked);
    let kt: KtCurrent = client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    assert!(published(kt.entry.unwrap()).unwrap().revoked_at.is_some());
    a.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compromised_keys_loosening_is_reverted_and_explained() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let endpoint = f.members[0].endpoint();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let confirm = async |proposal| {
        reported(
            a.call::<ops::Confirm>(&ConfirmRequest {
                secret_grants: vec![],
                confirmation: Some(confirmation(&a, endpoint, &f.devices[0], proposal).await),
                proposal,
            })
            .await,
            Outcome::DurablyQueued,
        );
    };
    // An external key bound to the controller role and added to the set (§4.11).
    let now = endpoint.now();
    let external = SigningKey::generate(&mut SeededRng::from_u64(74), KeyClass::Controller);
    let material = KeyMaterial::ExternalEd25519(external.verifying_key());
    let key_id = material.id().unwrap();
    let both = [&f.working, &f.recovery];
    let binding = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: rtk_proto::BindingRole::Controller,
                key: material.clone(),
                validity_start: now,
                expiry: now.saturating_add(DurationMs::from_days(1)),
                status_sources: vec![],
            }),
            signed_at: now,
        },
        &both,
    )
    .unwrap();
    let evidence = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        material.clone(),
        now,
        now.saturating_add(DurationMs::from_days(1)),
        &f.working,
        &external,
        None,
    )
    .unwrap()
    .evidence(None, None);
    confirm(proposed(
        a.call::<ops::KeyBind>(&KeyBindRequest {
            statement: Rce::new(&binding).unwrap(),
            evidence: Rce::new(&evidence).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
    ))
    .await;
    let add = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                change: ControllerSetChange::AddKey(material),
                proposed_at: now,
            },
            signed_at: now,
        },
        &both,
    )
    .unwrap();
    reported(
        a.call::<ops::ControllerChange>(&ControllerStatementRequest {
            statement: Rce::new(&add).unwrap(),
        })
        .await,
        Outcome::DurablyQueued,
    );

    // The external key and the working key loosen the consent manifest at once.
    let compromised_since = endpoint.now();
    let old = endpoint
        .consent_manifest(principal)
        .await
        .unwrap()
        .unwrap()
        .statement;
    let observation = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Anyone,
        rtk_proto::ConsentAction::Observation,
        rtk_proto::ConsentDecision::Allow,
        None,
        rtk_proto::ConsentScope::Global,
        Some(now.saturating_add(DurationMs::from_days(30))),
        false,
        None,
        None,
    )
    .unwrap();
    let statement = rtk_proto::ControllerStatement {
        principal,
        body: ControllerStatementBody::ConsentLoosen(rtk_proto::ConsentManifest {
            version: old.version + 1,
            base_version: Some(old.version),
            rules: [old.rules.clone(), vec![observation.clone()]].concat(),
            ..old.clone()
        }),
        signed_at: endpoint.now(),
    };
    let mut loosen =
        rtk_proto::SignedControllerStatement::sign_ed25519(statement.clone(), &[&f.working])
            .unwrap();
    loosen.signatures.push((
        key_id,
        rtk_proto::ControllerSignature::Ed25519(
            external
                .sign(
                    rtk_proto::Statement::statement_class(&statement),
                    &statement,
                )
                .unwrap(),
        ),
    ));
    reported(
        a.call::<ops::ConsentLoosen>(&ControllerStatementRequest {
            statement: Rce::new(&loosen).unwrap(),
        })
        .await,
        Outcome::DurablyQueued,
    );
    let version = async || {
        endpoint
            .consent_manifest(principal)
            .await
            .unwrap()
            .unwrap()
            .statement
            .version
    };
    assert_eq!(version().await, old.version + 1);
    // A device of the principal then narrows the manifest with a deny of its own.
    let deny = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Principal(f.members[2].principal()),
        rtk_proto::ConsentAction::Contact,
        rtk_proto::ConsentDecision::Deny,
        None,
        rtk_proto::ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap();
    reported(
        a.call::<ops::ConsentNarrow>(&ConsentNarrowRequest {
            base_version: old.version + 1,
            changes: vec![ConsentNarrowChange::AddDeny {
                subject: rtk_proto::ConsentSubject::Principal(f.members[2].principal()),
                action: rtk_proto::ConsentAction::Contact,
                scope: rtk_proto::ConsentScope::Global,
                bridge: None,
            }],
        })
        .await,
        Outcome::DurablyQueued,
    );
    assert_eq!(version().await, old.version + 2);

    // The controller set revokes the binding, declaring the key compromised since before the
    // loosening: the loosening is suspect and is undone, while the later deny stands and the
    // manifest's version moves on (§4.11, P11).
    let id = endpoint.external_bindings().await.unwrap()[0]
        .binding_id()
        .unwrap();
    let revocation = rtk_identity::BindingRevocation {
        principal,
        binding: id,
        compromised_since: Some(compromised_since),
    };
    let sign = |key: &SigningKey| {
        (
            KeyMaterial::Ed25519(key.verifying_key()).id().unwrap(),
            rtk_proto::ControllerSignature::Ed25519(
                key.sign(rtk_identity::BINDING_REVOCATION, &revocation)
                    .unwrap(),
            ),
        )
    };
    let proof = rtk_identity::BindingRevocationProof::Controllers {
        statement: revocation.clone(),
        signatures: vec![sign(&f.working), sign(&f.recovery)],
    };
    confirm(proposed(
        a.call::<ops::KeyRevoke>(&KeyRequest {
            principal,
            key: key_id.into(),
            proof: Rce::new(&proof).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
    ))
    .await;
    let reverted = endpoint
        .consent_manifest(principal)
        .await
        .unwrap()
        .unwrap()
        .statement;
    assert_eq!(reverted.version, old.version + 3);
    assert!(reverted.rules.contains(&deny), "the later deny stands");
    assert!(
        !reverted.rules.contains(&observation),
        "the suspect loosening is undone"
    );
    // After its revocation, the key's statements are rejected.
    let statement = rtk_proto::ControllerStatement {
        principal,
        body: ControllerStatementBody::ConsentLoosen(rtk_proto::ConsentManifest {
            version: old.version + 1,
            base_version: Some(old.version),
            ..old.clone()
        }),
        signed_at: endpoint.now(),
    };
    let alone = rtk_proto::SignedControllerStatement {
        signatures: vec![(
            key_id,
            rtk_proto::ControllerSignature::Ed25519(
                external
                    .sign(
                        rtk_proto::Statement::statement_class(&statement),
                        &statement,
                    )
                    .unwrap(),
            ),
        )],
        statement,
    };
    reported(
        a.call::<ops::ConsentLoosen>(&ControllerStatementRequest {
            statement: Rce::new(&alone).unwrap(),
        })
        .await,
        Outcome::PolicyDenied,
    );
    assert_eq!(version().await, old.version + 3);

    // `explain` names the suspect range and what happened inside it.
    let explained = api::completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Controller(principal),
            diagram: false,
        })
        .await,
    );
    let trace = explained.controller.unwrap();
    assert_eq!(trace.suspect_ranges.len(), 1);
    assert_eq!(trace.suspect_ranges[0].key, key_id.into());
    assert_eq!(trace.suspect_ranges[0].start, compromised_since);
    let detail = explained.detail.unwrap().to_string();
    let loosening = rtk_sdk::proposal_id(&loosen.digest().unwrap()).to_string();
    assert!(detail.contains(&loosening), "{detail}");
    let mut revocation_id = [0; 16];
    revocation_id.copy_from_slice(&id[..16]);
    let explained = api::completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Revocation(
                rtk_proto::RevocationId::from_bytes(revocation_id).into(),
            ),
            diagram: false,
        })
        .await,
    );
    let actions = explained.revocation.unwrap().suspect_range_actions;
    assert_eq!(actions.len(), 1);
    assert!(actions[0].contains(&loosening), "{actions:?}");
    a.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmed_decision_whose_step_failed_completes_when_retried() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    // A linked device of the principal proposes binding an external key.
    let (d_dir, d_runtime, d_key) = new_device_with_key(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let approval = approve_link(&f, &a, &d).await;
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    let now = d_runtime.endpoint().now();
    let controllers = f.members[0].endpoint().controller_set().await.unwrap();
    d_runtime
        .endpoint()
        .record_posture(posture(
            &f,
            principal,
            d_runtime.device(),
            &controllers,
            now,
        ))
        .await
        .unwrap();
    let external = SigningKey::generate(&mut SeededRng::from_u64(77), KeyClass::Controller);
    let material = KeyMaterial::ExternalEd25519(external.verifying_key());
    let id: ControllerKeyId = material.id().unwrap().into();
    let expiry = now.saturating_add(DurationMs::from_days(1));
    let attestation = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        material.clone(),
        now,
        expiry,
        &f.working,
        &external,
        None,
    )
    .unwrap();
    let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: rtk_proto::BindingRole::Controller,
                key: material,
                validity_start: now,
                expiry,
                status_sources: vec![],
            }),
            signed_at: now,
        },
        &[&f.working, &f.recovery],
    )
    .unwrap();
    let proposal = proposed(
        d.call::<ops::KeyBind>(&KeyBindRequest {
            statement: Rce::new(&statement).unwrap(),
            evidence: Rce::new(&attestation.evidence(None, None)).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
    );
    let confirm = ConfirmRequest {
        secret_grants: vec![],
        confirmation: Some(confirmation(&d, d_runtime.endpoint(), &d_key, proposal).await),
        proposal,
    };

    // The human confirms, but the device holds no fresh KT head yet, so the binding cannot be
    // journaled: the decision is authorized and its work is not done.
    reported(
        d.call::<ops::Confirm>(&confirm).await,
        Outcome::PolicyInputStale,
    );

    // Once the input arrives, the same confirmation completes what it authorized; after that
    // the decision is spent.
    let mut feeds = f.feeds.clone();
    feeds.kt_at = Some(d_runtime.endpoint().now());
    d_runtime
        .endpoint()
        .apply_feeds(Signed::sign(feeds, &f.broker_signer).unwrap())
        .await
        .unwrap();
    reported(
        d.call::<ops::Confirm>(&confirm).await,
        Outcome::DurablyQueued,
    );
    let bound = api::completed(
        d.call::<ops::KeyList>(&PrincipalPageRequest {
            principal,
            cursor: None,
            limit: 10,
        })
        .await,
    )
    .items;
    assert!(bound.iter().any(|key| key.key == id && !key.revoked));
    reported(d.call::<ops::Confirm>(&confirm).await, Outcome::NotFound);
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

/// Admit `principal`'s device behind `joiner` into `space`, created by `owner`, through the
/// ordinary consent-gated join: an invitation, the joiner's offer, the commit and its Welcome.
async fn admit(
    owner: &EndpointRuntime,
    joiner: &EndpointRuntime,
    space: rtk_types::SpaceId,
    principal: PrincipalId,
) {
    let invitation = owner.endpoint().invite(space, principal).await.unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = joiner
        .endpoint()
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("the invitee's manifest allows the join")
    };
    let pending = owner.endpoint().admit(*offer).await.unwrap();
    owner
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(pending.commit, WAIT)
        .await
        .unwrap();
    joiner
        .endpoint()
        .accept_welcome(owner.endpoint().welcome(pending).await.unwrap())
        .await
        .unwrap();
    until(async || joiner.endpoint().create_space_locator(space).await.is_ok()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_carries_a_proposal_it_received_in_one_space_into_its_others() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let approval = approve_link(&f, &a, &d).await;
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    let now = d_runtime.endpoint().now();
    let controllers = f.members[0].endpoint().controller_set().await.unwrap();
    // Each device holds the other's posture as the org's classifier declared it.
    for (endpoint, device) in [
        (d_runtime.endpoint(), d_runtime.device()),
        (d_runtime.endpoint(), f.members[0].device()),
        (f.members[0].endpoint(), d_runtime.device()),
    ] {
        endpoint
            .record_posture(posture(&f, principal, device, &controllers, now))
            .await
            .unwrap();
    }
    // The linked device finishes the startup gates every restarted daemon does before it admits
    // anyone: fresh authority feeds and its spaces' evidence.
    support::synchronize(
        d_runtime.endpoint(),
        &f.broker_signer,
        &f.feeds,
        &f.dirs[0].path().join("broker").join("evidence.db"),
    )
    .await;

    // The linked device shares a space with the first device only; the first device also
    // belongs to the fixture's space, where the linked device does not.
    let shared = d_runtime
        .endpoint()
        .create_space(
            d_runtime
                .release_template(rtk_policy::SpaceTemplate::Team)
                .unwrap(),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    d_runtime.publish_space(shared).await.unwrap();
    admit(&d_runtime, &f.members[0], shared, principal).await;
    assert!(
        !d_runtime
            .endpoint()
            .spaces()
            .await
            .unwrap()
            .contains(&f.space)
    );

    // The linked device proposes a change; it is journaled and sealed into its space, where the
    // first device receives it. The first device carries it on at once into the fixture's
    // space, so its other member sees the proposal without the first device reading the
    // journal itself.
    let change = one_key_change(
        principal,
        &f.working,
        ControllerSetChange::AddKey(new_controller(78)),
        d_runtime.endpoint().now(),
    );
    let pending = proposed(
        d.call::<ops::ControllerChange>(&change).await,
        Outcome::DurablyQueued,
    );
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
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_carries_an_open_proposal_into_a_space_it_joins_later() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let approval = approve_link(&f, &a, &d).await;
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    let controllers = f.members[0].endpoint().controller_set().await.unwrap();
    let now = d_runtime.endpoint().now();
    // The linked device and the third member hold each other's authenticated facts.
    let third = f.members[2].principal();
    d_runtime
        .endpoint()
        .record_principal(f.members[0].endpoint().identity_facts(third).await.unwrap())
        .await
        .unwrap();
    f.members[2]
        .endpoint()
        .record_principal(
            d_runtime
                .endpoint()
                .identity_facts(principal)
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    for (endpoint, device) in [
        (d_runtime.endpoint(), d_runtime.device()),
        (f.members[2].endpoint(), d_runtime.device()),
    ] {
        endpoint
            .record_posture(posture(&f, principal, device, &controllers, now))
            .await
            .unwrap();
    }
    support::synchronize(
        d_runtime.endpoint(),
        &f.broker_signer,
        &f.feeds,
        &f.dirs[0].path().join("broker").join("evidence.db"),
    )
    .await;

    // The linked device proposes a change while it shares no space with the third member.
    let change = one_key_change(
        principal,
        &f.working,
        ControllerSetChange::AddKey(new_controller(79)),
        d_runtime.endpoint().now(),
    );
    let pending = proposed(
        d.call::<ops::ControllerChange>(&change).await,
        Outcome::DurablyQueued,
    );
    // The device has read its journal past the proposal.
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();

    // While its window is open, the device opens a space with the third member. The proposal
    // reaches that space with the device's next journal round, so the new member sees it.
    let space = d_runtime
        .endpoint()
        .create_space(
            d_runtime
                .release_template(rtk_policy::SpaceTemplate::Team)
                .unwrap(),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    d_runtime.publish_space(space).await.unwrap();
    admit(&d_runtime, &f.members[2], space, third).await;
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    until(async || {
        f.members[2]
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
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_linked_device_holds_and_keeps_publishing_a_binding_another_device_made() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let now = f.members[0].endpoint().now();

    // The first device binds an external key to the controller role (§4.11).
    let external = SigningKey::generate(&mut SeededRng::from_u64(80), KeyClass::Controller);
    let material = KeyMaterial::ExternalEd25519(external.verifying_key());
    let id: ControllerKeyId = material.id().unwrap().into();
    let expiry = now.saturating_add(DurationMs::from_days(1));
    let attestation = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        material.clone(),
        now,
        expiry,
        &f.working,
        &external,
        None,
    )
    .unwrap();
    let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: rtk_proto::BindingRole::Controller,
                key: material,
                validity_start: now,
                expiry,
                status_sources: vec![],
            }),
            signed_at: now,
        },
        &[&f.working, &f.recovery],
    )
    .unwrap();
    let proposal = proposed(
        a.call::<ops::KeyBind>(&KeyBindRequest {
            statement: Rce::new(&statement).unwrap(),
            evidence: Rce::new(&attestation.evidence(None, None)).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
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
    let client = f.members[0].sequencer().await.unwrap();
    let recorded = async || {
        let kt: KtCurrent = client
            .request(&KtRead { principal }, REQUEST)
            .await
            .unwrap();
        kt.entry
            .unwrap()
            .attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                rtk_kt::KtAttribute::ExternalKeyRole(binding)
                    if binding.key_fingerprint == id.0.to_vec() =>
                {
                    Some(binding)
                }
                _ => None,
            })
    };
    assert!(recorded().await.is_some());

    // A device linked afterwards learns the binding from the principal's journal, with the
    // evidence it was installed from, and its maintenance keeps it in KT.
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let approval = approve_link(&f, &a, &d).await;
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    let mut feeds = f.feeds.clone();
    feeds.kt_at = Some(d_runtime.endpoint().now());
    d_runtime
        .endpoint()
        .apply_feeds(Signed::sign(feeds, &f.broker_signer).unwrap())
        .await
        .unwrap();
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    let held = d_runtime.endpoint().external_bindings().await.unwrap();
    assert!(
        held.iter()
            .any(|binding| binding.key().id().unwrap() == id.into()
                && binding.revoked_at().is_none())
    );
    let kept = recorded().await.unwrap();
    assert_eq!(kept.revoked_at, None);

    // The first device revokes it; the linked device records the revocation from the journal.
    let binding = f.members[0].endpoint().external_bindings().await.unwrap();
    let revocation = rtk_identity::BindingRevocation {
        principal,
        binding: binding[0].binding_id().unwrap(),
        compromised_since: None,
    };
    let sign = |key: &SigningKey| {
        (
            KeyMaterial::Ed25519(key.verifying_key()).id().unwrap(),
            rtk_proto::ControllerSignature::Ed25519(
                key.sign(rtk_identity::BINDING_REVOCATION, &revocation)
                    .unwrap(),
            ),
        )
    };
    let proof = rtk_identity::BindingRevocationProof::Controllers {
        statement: revocation.clone(),
        signatures: vec![sign(&f.working), sign(&f.recovery)],
    };
    let proposal = proposed(
        a.call::<ops::KeyRevoke>(&KeyRequest {
            principal,
            key: id,
            proof: Rce::new(&proof).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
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
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    let held = d_runtime.endpoint().external_bindings().await.unwrap();
    assert!(
        held.iter()
            .any(|binding| binding.key().id().unwrap() == id.into()
                && binding.revoked_at().is_some())
    );
    assert!(recorded().await.unwrap().revoked_at.is_some());
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removed_by_one_device_stays_out_of_kt_when_another_publishes() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    // Two more devices of the principal: one that will be lost, and a linked device that learned
    // of it before it was removed.
    let (lost_dir, lost_runtime) = new_device(&f).await;
    let lost = api::Api::start(lost_dir.path(), lost_runtime.clone()).await;
    let lost_device = approve_link(&f, &a, &lost)
        .await
        .decode()
        .unwrap()
        .certificate
        .statement
        .device;
    lost.close().await;
    drop(lost_runtime);
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let approval = approve_link(&f, &a, &d).await;
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    let listed = async || {
        let kt: KtCurrent = f.members[0]
            .sequencer()
            .await
            .unwrap()
            .request(&KtRead { principal }, REQUEST)
            .await
            .unwrap();
        kt.entry
            .unwrap()
            .devices
            .iter()
            .any(|certificate| certificate.device == lost_device)
    };
    assert!(listed().await);

    // The first device removes the lost one (§4.6, first loss case) and publishes the shrunk set.
    let proposal = proposed(
        a.call::<ops::Recover>(&RecoverRequest {
            principal,
            lost_devices: vec![lost_device],
        })
        .await,
        Outcome::CeremonyRequired,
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
    assert!(!listed().await);

    // The linked device's maintenance learns the removal from the principal's journal before it
    // publishes: the removed device never comes back.
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    assert!(!listed().await);
    assert!(
        !d_runtime
            .endpoint()
            .identity_devices(principal)
            .await
            .unwrap()
            .iter()
            .any(|certificate| certificate.statement.device == lost_device)
    );
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}
