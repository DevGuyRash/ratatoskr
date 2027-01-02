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
    approve_link, confirmation, enroll, install, new_device, new_device_with_key, owner_shell,
    posture, proposed, reported,
};
use rtk_api::{dto::*, ops};
use rtk_broker::wire::{KtCurrent, KtRead};
use rtk_crypto::{KeyClass, KeyStore, SeededRng, SigningKey};
use rtk_proto::{ControllerSetChange, ControllerStatementBody, KeyMaterial, Signed};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, PrincipalId};
use rtkd_core::endpoint::EndpointRuntime;
use std::{sync::Arc, time::Duration};
use support::{Fixture, WAIT, until};

const REQUEST: Duration = Duration::from_secs(20);

#[test]
fn key_list_reports_an_invalid_contact_proof() {
    let answer = rtkd_core::api::reported(
        rtk_api::OperationId::KeyList,
        Outcome::SignatureInvalid,
        None,
        None,
    )
    .unwrap();
    assert_eq!(answer["reply"]["outcome"], "signature-invalid");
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
    support::connect(&d_runtime, &f.address).await;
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
    // Its person need not ask about controllers to hear of it.
    let status = api::completed(d.call::<ops::DaemonStatus>(&Empty {}).await);
    let told: Vec<_> = (status.expiring.iter())
        .filter(|item| item.what == rtk_api::dto::ExpiringThing::StatementObjection)
        .collect();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].principal, principal);
    assert!(!told[0].lapsed);
    assert!(told[0].remedy.contains("controller object"));
    assert!(
        told[0].remedy.contains(&pending.to_string()),
        "{}",
        told[0].remedy
    );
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_writes_name_the_device_outside_the_note_to_self() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (dir, runtime) = new_device(&f).await;
    let d = api::Api::start(dir.path(), runtime.clone()).await;
    let approval = approve_link(&f, &a, &d).await;
    let (other, d) = install(&f, &dir, d, runtime, approval).await;
    let endpoint = f.members[0].endpoint();
    let principal = f.members[0].principal();
    for replace in [true, false] {
        let base = endpoint
            .consent_manifest(principal)
            .await
            .unwrap()
            .map_or(0, |m| m.statement.version);
        let next = rtk_proto::ConsentManifest {
            principal,
            base_version: Some(base),
            version: base + 1,
            rules: vec![],
            issued_at: endpoint.now(),
        };
        let body = if replace {
            ControllerStatementBody::ConsentReplace(next)
        } else {
            ControllerStatementBody::ConsentLoosen(next)
        };
        let signed = rtk_proto::SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal,
                signed_at: endpoint.now(),
                body: body.sealed(&mut rand_core::OsRng).unwrap(),
            },
            &[&f.working, &f.recovery],
        )
        .unwrap();
        let input = ControllerStatementRequest {
            statement: Rce::new(&signed).unwrap(),
        };
        let reply = if replace {
            a.call::<ops::ConsentReplace>(&input).await
        } else {
            a.call::<ops::ConsentLoosen>(&input).await
        };
        assert!(
            matches!(reply.reply, Reply::Reported { outcome: Outcome::DurablyQueued, reason: Some(ref reason), .. } if reason.contains(&other.device().to_string())),
            "{reply:?}"
        );
    }
    d.close().await;
    drop(other);
    a.close().await;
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
    recovery: SigningKey,
    /// The daemon's device key, which confirms its ceremonies.
    device: SigningKey,
    /// The org root key, which signs the org's declarations.
    root: SigningKey,
    /// The broker's signing key, which signs the authority heads it serves.
    broker_signer: SigningKey,
    /// What another endpoint of the same deployment is configured with.
    registry: Signed<rtk_mls::ProfileRegistry>,
    release: rtk_crypto::VerifyingKey,
    trust: rtk_sdk::TrustAnchors,
}

impl Clocked {
    async fn start() -> Self {
        use rtk_env::Clock;
        let dir = tempfile::tempdir().unwrap();
        let first = EndpointRuntime::open(dir.path()).await.unwrap();
        let anchor = first.broker_anchor().await.unwrap();
        let identity = first.endpoint().identity().await.unwrap();
        drop(first);
        let keys = support::keys(dir.path()).await;
        let key = |name: &str| keys.signing_key(name).unwrap().unwrap();
        let (release, authority, working, recovery, device, root) = (
            key("daemon-release-signer"),
            key("daemon-identity-authority"),
            key("daemon-working-controller"),
            key("daemon-recovery-controller"),
            key(rtk_sdk::DEVICE_KEY),
            key("daemon-org-root"),
        );
        let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::SystemClock.now()));
        let directory = dir.path().join("broker");
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        rtk_sdk::local_broker::prepare(&directory, anchor.clone(), port).unwrap();
        drop(listener);
        let broker_signer = {
            let seed =
                zeroize::Zeroizing::new(std::fs::read(directory.join("broker.seed")).unwrap());
            let mut signing = zeroize::Zeroizing::new([0; 32]);
            rtk_crypto::hkdf_sha256(
                b"ratatoskr.broker.keys/1",
                &seed,
                b"ratatoskr.broker.signing",
                &mut *signing,
            )
            .unwrap();
            SigningKey::generate(&mut SeededRng::from_seed(*signing), KeyClass::Broker)
        };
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
        let registry = Signed::sign(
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
        .unwrap();
        let profiles = rtk_mls::ApprovedProfiles::verify(
            std::slice::from_ref(&registry),
            &[release.verifying_key()],
            1,
            None,
        )
        .unwrap();
        let release_key = release.verifying_key();
        let trust = rtk_sdk::TrustAnchors {
            kt: support::static_kt::trust(),
            org_roots: vec![rtk_identity::OrgRoot::new(anchor.org, anchor.root)],
            broker: rtk_sdk::local_broker::key(&directory).unwrap(),
            release_signers: vec![release.verifying_key()],
        };
        let (runtime, client) = Self::open(&dir, &broker, &clock, keys, profiles, &trust).await;
        Self {
            dir,
            runtime,
            client,
            broker,
            clock,
            authority,
            working,
            recovery,
            device,
            root,
            broker_signer,
            registry,
            release: release_key,
            trust,
        }
    }

    /// Read the broker's authority heads as they are at the clock's time: a binding is installed
    /// only at a fresh KT head (§4.11). The daemon reads them by itself too, so a head that a test
    /// made up would be a step back behind what it already holds. A clock set on by more than the
    /// broker's session lasts ends the session, and what was asked in it is asked again.
    async fn read_feeds(&self) {
        tokio::time::timeout(WAIT, async {
            while let Err(error) = self.client.refresh_authority().await {
                assert!(
                    matches!(
                        error.outcome(),
                        Outcome::OutcomeUnknown { .. } | Outcome::TargetUnavailable
                    ),
                    "{error}"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(!self.runtime.endpoint().authority_due().await.unwrap());
    }

    /// Record the daemon's device as its org declares it with the controllers it has now: separated
    /// from any agent's host, so it confirms ceremonies as a separate device (§20.1).
    async fn declare_separated(&self) {
        let endpoint = self.runtime.endpoint();
        let now = endpoint.now();
        let set = endpoint.controller_set().await.unwrap();
        let held = endpoint.posture(self.runtime.device()).await.unwrap();
        let generation = held.map_or(1, |held| held.statement.generation.0 + 1);
        endpoint
            .record_posture(
                Signed::sign(
                    rtk_sdk::MemberPosture {
                        principal: self.runtime.principal(),
                        device: self.runtime.device(),
                        generation: rtk_types::Generation(generation),
                        at: now,
                        expires: now.saturating_add(DurationMs::from_days(30)),
                        declaration: rtk_policy::MemberDeclaration {
                            controller_separation: rtk_types::ControllerSeparation::Cc1,
                            ..Default::default()
                        },
                        controllers: set
                            .keys()
                            .iter()
                            .cloned()
                            .map(|key| rtk_sdk::ControllerLocation {
                                key,
                                separation: rtk_types::ControllerSeparation::Cc1,
                                on_agent_host: false,
                            })
                            .collect(),
                        issued: None,
                    },
                    &self.root,
                )
                .unwrap(),
            )
            .await
            .unwrap();
    }

    /// The daemon's endpoint opened from what `dir` stores, with its session to `broker`.
    async fn open(
        dir: &tempfile::TempDir,
        broker: &rtk_sdk::local_broker::LocalSequencer,
        clock: &Arc<rtk_env::ManualClock>,
        keys: Arc<rtk_crypto::FileKeyStore>,
        profiles: rtk_mls::ApprovedProfiles,
        trust: &rtk_sdk::TrustAnchors,
    ) -> (Arc<EndpointRuntime>, Arc<rtk_sdk::BrokerClient>) {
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
                trust: trust.clone(),
                operations: rtk_policy::OperationRegistry::core(),
                wake: Default::default(),
            },
        )
        .await
        .unwrap();
        let client = Arc::new(rtk_sdk::BrokerClient::start(
            endpoint.clone(),
            rtk_sdk::local_broker::connector(
                &dir.path().join("broker"),
                broker.local_addr().port(),
                clock.clone(),
            )
            .unwrap(),
        ));
        client.connected(WAIT).await.unwrap();
        let release = keys.signing_key("daemon-release-signer").unwrap().unwrap();
        let runtime = Arc::new(
            EndpointRuntime::from_endpoint(
                endpoint,
                release,
                trust.org_roots[0].key(),
                dir.path().to_owned(),
                Some(client.clone()),
            )
            .await
            .unwrap()
            .with_identity_keys(keys),
        );
        (runtime, client)
    }

    /// Stop the daemon and start it again from what it stored, on the same clock and broker.
    async fn restart(self) -> Self {
        self.restart_with(|_| {}).await
    }

    /// Stop the daemon, let `edit` change what it stored in its state directory, and start it
    /// again from that, on the same clock and broker.
    async fn restart_with(mut self, edit: impl FnOnce(&std::path::Path)) -> Self {
        drop((self.runtime, self.client));
        // The stopped daemon's broker session lets go of the key store as its task winds down.
        let keys = tokio::time::timeout(WAIT, async {
            loop {
                match support::try_keys(self.dir.path()) {
                    Ok(keys) => break keys,
                    Err(rtk_crypto::KeyStoreError::InUse) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Err(error) => panic!("reopening the daemon's key store: {error:?}"),
                }
            }
        })
        .await
        .unwrap();
        edit(self.dir.path());
        let profiles = rtk_mls::ApprovedProfiles::verify(
            std::slice::from_ref(&self.registry),
            &[self.release],
            1,
            None,
        )
        .unwrap();
        let (runtime, client) = Self::open(
            &self.dir,
            &self.broker,
            &self.clock,
            keys,
            profiles,
            &self.trust,
        )
        .await;
        self.runtime = runtime;
        self.client = client;
        self
    }

    /// Another endpoint of this deployment on the same clock, with no identity yet.
    async fn device(&self, seed: u64) -> (tempfile::TempDir, rtk_sdk::Endpoint) {
        self.device_with_store(seed, Arc::new(rtk_crypto::MemoryKeyStore::new()))
            .await
    }

    async fn device_with_store(
        &self,
        seed: u64,
        keystore: Arc<rtk_crypto::MemoryKeyStore>,
    ) -> (tempfile::TempDir, rtk_sdk::Endpoint) {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = rtk_sdk::Endpoint::create(
            rtk_store::EndpointStore::open(dir.path().join("endpoint.db")).unwrap(),
            rtk_sdk::EndpointConfig {
                keystore,
                clock: self.clock.clone(),
                rng: Box::new(SeededRng::from_u64(seed)),
                pool: Arc::new(
                    rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap())
                        .unwrap(),
                ),
                profiles: rtk_mls::ApprovedProfiles::verify(
                    std::slice::from_ref(&self.registry),
                    &[self.release],
                    1,
                    None,
                )
                .unwrap(),
                trust: self.trust.clone(),
                operations: rtk_policy::OperationRegistry::core(),
                wake: Default::default(),
            },
        )
        .await
        .unwrap();
        (dir, endpoint)
    }
}

fn confirm_enrollment(
    device: &rtk_sdk::Endpoint,
    keys: &rtk_crypto::MemoryKeyStore,
    view: rtk_sdk::RenderedProposal,
) -> (
    Signed<rtk_proto::CeremonyConfirmation>,
    rtk_identity::EnrollmentAuthentication,
) {
    use identity::{ORIGIN, PRESENT, Passkey, VERIFIED};
    let confirmation = Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: view.proposal.id,
            class: view.proposal.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: view.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: device.device(),
            confirmed_at: device.now(),
        },
        &keys.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap(),
    )
    .unwrap();
    let auth = Passkey::new().authenticate(&view.proposal, ORIGIN, PRESENT | VERIFIED);
    (confirmation, auth)
}

/// §4.2: expiry stops a new admission, but a lost reply to the exact confirmed
/// presentation must still install the original principal and release its working code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_redeemed_first_device_can_finish_after_ticket_expiry() {
    use identity::{ORIGIN, RP_ID};
    use rtk_sdk::TicketPresented;
    let daemon = Clocked::start().await;
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let configure = |endpoint: &rtk_sdk::Endpoint| {
        rtkd_core::identity::install_webauthn(
            endpoint,
            rtk_crypto::WebAuthnRelyingParty::new(RP_ID, ORIGIN).unwrap(),
        )
        .unwrap();
    };
    configure(daemon.runtime.endpoint());
    for (seed, admitted) in [(85, true), (86, false)] {
        let keys = Arc::new(rtk_crypto::MemoryKeyStore::new());
        let (_dir, device) = daemon.device_with_store(seed, keys.clone()).await;
        configure(&device);
        let native = rtk_crypto::X25519Secret::generate(&mut rand_core::OsRng);
        let grant = api::completed(
            a.call::<ops::Enroll>(&enroll(EnrollLink::IssueTicket {
                recipient: native.public_key().to_bytes(),
                principal: TicketPrincipal::Human,
                lifetime: Some(DurationMs::from_mins(1)),
                may_add_agents: false,
            }))
            .await,
        )
        .ticket
        .unwrap()
        .decode()
        .unwrap();
        let handoff = rtk_sdk::TicketHandoff::open(grant, &native).unwrap();
        let principal = handoff.ticket.principal.unwrap();
        let controllers =
            rtk_proto::ControllerSet::new(1, vec![new_controller(80), new_controller(81)], 1, 2)
                .unwrap();
        let present = async |confirmation, authentication| {
            device
                .present_enrollment_ticket(
                    rtk_codec::from_slice(&rtk_codec::to_vec(&handoff.ticket).unwrap()).unwrap(),
                    controllers.clone(),
                    Some(native.public_key()),
                    confirmation,
                    authentication,
                )
                .await
                .unwrap()
        };
        let TicketPresented::Ceremony(id) = present(None, None).await else {
            panic!("expected ceremony")
        };
        let view = device.proposal(id).await.unwrap();
        let (confirmation, auth) = confirm_enrollment(&device, &keys, view);
        let TicketPresented::Presentation(original) = present(Some(confirmation), Some(auth)).await
        else {
            panic!("expected presentation")
        };
        let redeem = |presentation| {
            enroll(EnrollLink::RedeemTicket {
                claim: Rce::new(&handoff.bearer.claim(presentation).unwrap()).unwrap(),
            })
        };
        if admitted {
            drop(api::completed(
                a.call::<ops::Enroll>(&redeem((*original).clone())).await,
            ));
        }
        daemon.clock.advance(DurationMs::from_mins(2));
        let TicketPresented::Presentation(retry) = present(None, None).await else {
            panic!("second ceremony")
        };
        assert_eq!(retry.digest().unwrap(), original.digest().unwrap());
        let reply = a.call::<ops::Enroll>(&redeem(*retry)).await;
        if !admitted {
            reported(reply, Outcome::NotAdmitted);
            continue;
        }
        let approval = api::completed(reply).approval.unwrap().decode().unwrap();
        let installed = device.install_link(approval).await.unwrap();
        assert_eq!(installed.certificate.statement.principal, principal);
        let released = device.first_device_recovery_code().await.unwrap().unwrap();
        let bytes = rtk_crypto::hpke_open(
            &native,
            rtk_sdk::RECOVERY_CODE_CONTEXT,
            id.as_bytes(),
            &released.code,
        )
        .unwrap();
        let signer = rtk_identity::RecoveryCode::from_bytes(&bytes).unwrap();
        assert_eq!(
            device.identity_facts(principal).await.unwrap().recovery_key,
            Some(signer.verifying_key())
        );
    }
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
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
    // The clock alone cannot tell us whether another device objected.
    let waiting = rtkd_core::renewal::overdue(&daemon.runtime).await;
    let notice = waiting
        .iter()
        .find(|item| item.what == rtk_api::dto::ExpiringThing::StatementObjection)
        .unwrap();
    assert!(notice.lapsed);
    assert!(notice.remedy.contains("unknown"));
    assert!(!notice.remedy.contains("controller object"));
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

/// What `daemon` accepts now.
async fn consent_of(daemon: &Clocked) -> rtk_proto::ConsentManifest {
    let endpoint = daemon.runtime.endpoint();
    let held = endpoint.consent_manifest(daemon.runtime.principal());
    held.await.unwrap().unwrap().statement
}

/// `from` without its contact allowance, as the version after `base`.
fn without_contact(from: &rtk_proto::ConsentManifest, base: u64) -> rtk_proto::ConsentManifest {
    let mut next = from.clone();
    next.rules
        .retain(|rule| rule.action() != rtk_proto::ConsentAction::Contact);
    next.base_version = Some(base);
    next.version = base + 1;
    next
}

fn allows_contact(manifest: &rtk_proto::ConsentManifest) -> bool {
    let mut rules = manifest.rules.iter();
    rules.any(|rule| rule.action() == rtk_proto::ConsentAction::Contact)
}

/// The event that carries `statement` into the journal.
fn journaled(statement: &rtk_proto::SignedControllerStatement) -> rtk_proto::AuthorityEvent {
    rtk_identity::IdentityEvent::Statement(statement.clone())
        .to_authority()
        .unwrap()
}

/// `body` as controllers sign it for the journal.
fn controller_request(
    daemon: &Clocked,
    body: ControllerStatementBody,
    keys: &[&SigningKey],
) -> ControllerStatementRequest {
    let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal: daemon.runtime.principal(),
            signed_at: daemon.runtime.endpoint().now(),
            body: body.sealed(&mut rand_core::OsRng).unwrap(),
        },
        keys,
    )
    .unwrap();
    ControllerStatementRequest {
        statement: Rce::new(&statement).unwrap(),
    }
}

fn replace_consent(
    daemon: &Clocked,
    manifest: rtk_proto::ConsentManifest,
    keys: &[&SigningKey],
) -> ControllerStatementRequest {
    controller_request(
        daemon,
        ControllerStatementBody::ConsentReplace(manifest),
        keys,
    )
}

/// §12.9: what one controller key signed waits out its objection window and then applies, however
/// often the allowances were issued again meanwhile. A lost replacement would go on renewing an
/// allowance that its controller withdrew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consent_replacement_outlives_every_renewal_in_its_window() {
    let daemon = Clocked::start().await;
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let lists = rtkd_core::config::ConsentConfig::default();
    let round = async || {
        maintain_clocked(&daemon).await;
        rtkd_core::consent::apply(&daemon.runtime, &daemon.runtime, &lists)
            .await
            .unwrap();
        consent_of(&daemon).await
    };
    // The founder signs its own first version, whose allowances are due again after 20 days.
    let decided = round().await;
    assert_eq!(decided.version, 1);
    daemon.clock.advance(DurationMs::from_days(19));
    assert_eq!(round().await, decided);

    let (shell, owner) = owner_shell(&a);
    let review = async || {
        shell
            .consent_step(
                owner,
                rtkd_core::consent::Request {
                    agent: None,
                    step: rtkd_core::consent::Step::Review { code: None },
                },
            )
            .await
            .unwrap()
    };
    let before = review().await;
    // A day before that renewal, one key of two withdraws the contact allowance.
    let withdrawn = without_contact(&decided, decided.version);
    let change = replace_consent(&daemon, withdrawn, &[&daemon.working]);
    proposed(
        a.call::<ops::ConsentReplace>(&change).await,
        Outcome::DurablyQueued,
    );
    let waiting = review().await;
    assert_ne!(
        before["reply"]["proposal_id"],
        waiting["reply"]["proposal_id"]
    );
    assert!(
        waiting["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("unless vetoed")
    );
    daemon.clock.advance(DurationMs::from_days(2));
    assert_eq!(
        round().await,
        decided,
        "nothing is renewed while a controller's statement is pending"
    );
    // Time passing changes a hint but neither the rules nor the pending decision.
    assert_eq!(
        waiting["reply"]["proposal_id"],
        review().await["reply"]["proposal_id"]
    );
    // A version issued all the same says what the controller decided about.
    let endpoint = daemon.runtime.endpoint();
    let again = endpoint
        .consent_approved_again(decided.clone())
        .await
        .unwrap();
    let again = replace_consent(&daemon, again, &[&daemon.working]);
    endpoint
        .approve_consent_again(again.statement.decode().unwrap())
        .await
        .unwrap();
    assert_eq!(consent_of(&daemon).await.version, 2);

    daemon.clock.advance(DurationMs::from_days(1));
    daemon.clock.advance(DurationMs::from_mins(1));
    let settled = round().await;
    assert!(!allows_contact(&settled), "the replacement was lost");
    // A round may renew it on the same day; it says nothing else than what was decided.
    assert!(settled.version >= 3);
    assert_eq!(settled.rules.len(), decided.rules.len() - 1);
    daemon.clock.advance(DurationMs::from_days(100));
    let expired = review().await;
    let reason = expired["reply"]["reason"].as_str().unwrap();
    assert!(reason.contains("lapsed"), "{reason}");
    drop(shell);
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// §12.9: devices count their versions on their own. A replacement made on another device from its
/// version 2 names a version 2 here that is this device's own block, which its controller never
/// saw: the replacement applies, and the block stays. One made here has seen it and may lift it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consent_replacement_from_elsewhere_keeps_what_this_device_blocked() {
    let daemon = Clocked::start().await;
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let endpoint = daemon.runtime.endpoint();
    let lists = rtkd_core::config::ConsentConfig::default();
    rtkd_core::consent::apply(&daemon.runtime, &daemon.runtime, &lists)
        .await
        .unwrap();
    let first = consent_of(&daemon).await;
    let block = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Principal(rtk_types::PrincipalId::from_bytes([9; 16])),
        rtk_proto::ConsentAction::Secrets,
        rtk_proto::ConsentDecision::Deny,
        None,
        rtk_proto::ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap();
    let mut blocked = first.clone();
    blocked.base_version = Some(first.version);
    blocked.version += 1;
    blocked.rules.push(block.clone());
    endpoint.narrow_consent(blocked).await.unwrap();

    // The other device journals its controller's statement, which waits out its window. The same
    // statement given to this device too was still made from the other device's version.
    let elsewhere = replace_consent(&daemon, without_contact(&first, 2), &[&daemon.working]);
    let statement = elsewhere.statement.decode().unwrap();
    let _: rtk_broker::wire::IdentityReceipt = daemon
        .client
        .request(
            &rtk_broker::wire::IdentitySubmit {
                event: journaled(&statement),
                authority: None,
            },
            REQUEST,
        )
        .await
        .unwrap();
    proposed(
        a.call::<ops::ConsentReplace>(&elsewhere).await,
        Outcome::DurablyQueued,
    );
    daemon.clock.advance(DurationMs::from_hours(72));
    daemon.clock.advance(DurationMs::from_mins(1));
    maintain_clocked(&daemon).await;
    let held = consent_of(&daemon).await;
    assert!(!allows_contact(&held), "the replacement applied");
    assert!(held.rules.contains(&block), "and removed a block");

    let both = [&daemon.working, &daemon.recovery];
    let mut lifted = without_contact(&held, held.version);
    lifted.rules.retain(|rule| *rule != block);
    let reply = a
        .call::<ops::ConsentReplace>(&replace_consent(&daemon, lifted.clone(), &both))
        .await;
    let Reply::Reported {
        outcome: Outcome::DurablyQueued,
        reason: Some(reason),
        ..
    } = reply.reply
    else {
        panic!("the reply names the block it lifts: {reply:?}");
    };
    assert!(
        reason.contains("lifts what was blocked on this device: Secrets"),
        "{reason}"
    );
    assert_eq!(consent_of(&daemon).await.rules, lifted.rules);
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// §12.9: a consent statement counts once. Anybody who reads the journal can hand it over a second
/// time with its signatures in another order, which gives it another digest: an opt-in that the
/// controllers took back since does not return with that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opt_in_that_was_taken_back_does_not_return_with_a_repeated_statement() {
    let daemon = Clocked::start().await;
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let lists = rtkd_core::config::ConsentConfig::default();
    rtkd_core::consent::apply(&daemon.runtime, &daemon.runtime, &lists)
        .await
        .unwrap();
    // The initial agent opt-in requires a separated signer (§12.9).
    daemon.declare_separated().await;
    let both = [&daemon.working, &daemon.recovery];
    let expiry = daemon
        .runtime
        .endpoint()
        .now()
        .saturating_add(DurationMs::from_days(20));
    let opt_in = controller_request(
        &daemon,
        ControllerStatementBody::BridgeOptIn {
            target: rtk_proto::BridgeTarget::Attachment(rtk_types::RegistrationId::from_bytes(
                [91; 16],
            )),
            space: None,
            expiry,
        },
        &both,
    );
    reported(
        a.call::<ops::ConsentBridgeOptIn>(&opt_in).await,
        Outcome::DurablyQueued,
    );
    let opted = consent_of(&daemon).await;
    let bridged = |manifest: &rtk_proto::ConsentManifest| {
        manifest.rules.iter().any(|rule| rule.bridge().is_some())
    };
    assert!(bridged(&opted));
    let mut without = opted.clone();
    without.rules.retain(|rule| rule.bridge().is_none());
    without.base_version = Some(opted.version);
    without.version += 1;
    reported(
        a.call::<ops::ConsentReplace>(&replace_consent(&daemon, without, &both))
            .await,
        Outcome::DurablyQueued,
    );
    assert!(!bridged(&consent_of(&daemon).await));

    let mut again = opt_in.statement.decode().unwrap();
    again.signatures.reverse();
    let _: rtk_broker::wire::IdentityReceipt = daemon
        .client
        .request(
            &rtk_broker::wire::IdentitySubmit {
                event: journaled(&again),
                authority: None,
            },
            REQUEST,
        )
        .await
        .unwrap();
    maintain_clocked(&daemon).await;
    assert!(
        !bridged(&consent_of(&daemon).await),
        "a repeated statement brought the opt-in back"
    );
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// `request` with the signature of the bound key `external` too.
fn also_signed(
    request: ControllerStatementRequest,
    external: &SigningKey,
) -> ControllerStatementRequest {
    let mut signed = request.statement.decode().unwrap();
    let signature = external
        .sign(
            rtk_proto::Statement::statement_class(&signed.statement),
            &*signed.statement.closed(),
        )
        .unwrap();
    signed.signatures.push((
        external_material(external).id().unwrap(),
        rtk_proto::ControllerSignature::Ed25519(signature),
    ));
    ControllerStatementRequest {
        statement: Rce::new(&signed).unwrap(),
    }
}

/// §12.9: a start anew ends what stands before it in the journal, also a statement that one key signed
/// and whose time to object is over only afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_anew_ends_a_statement_that_was_still_waiting() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let endpoint = daemon.runtime.endpoint();
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let lists = rtkd_core::config::ConsentConfig::default();
    rtkd_core::consent::apply(&daemon.runtime, &daemon.runtime, &lists)
        .await
        .unwrap();
    let both = [&daemon.working, &daemon.recovery];
    let external = external_controller(342);
    let start = endpoint.now();
    let until = start.saturating_add(DurationMs::from_days(20));
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &external,
                &daemon.working,
                &both,
                &[],
                start,
                until,
            ),
        )
        .await,
    );
    add_controller(&a, &daemon, &external, 1).await;

    let first = consent_of(&daemon).await;
    // An opt-in names no version that it was made from.
    let opt_in = ControllerStatementBody::BridgeOptIn {
        target: rtk_proto::BridgeTarget::Attachment(rtk_types::RegistrationId::from_bytes(
            [92; 16],
        )),
        space: None,
        expiry: until,
    };
    let waiting = controller_request(&daemon, opt_in, &[&daemon.working]);
    proposed(
        a.call::<ops::ConsentBridgeOptIn>(&waiting).await,
        Outcome::DurablyQueued,
    );
    let follows = endpoint.last_consent_statement().await.unwrap();
    let body = ControllerStatementBody::ConsentReset {
        follows,
        manifest: rtk_proto::ConsentManifest {
            version: 1,
            base_version: None,
            ..first.clone()
        },
    };
    let anew = also_signed(
        controller_request(&daemon, body, &[&daemon.recovery]),
        &external,
    );
    reported(
        a.call::<ops::ConsentReplace>(&anew).await,
        Outcome::DurablyQueued,
    );
    let held = consent_of(&daemon).await;
    assert!(held.version > first.version);
    daemon.clock.advance(DurationMs::from_hours(73));
    maintain_clocked(&daemon).await;
    assert_eq!(consent_of(&daemon).await, held);
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// A recorded CAS refusal never replaced anything. Revoking one of
/// its signers cannot roll back somebody else's later decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suspect_but_refused_reset_does_not_roll_back_a_good_change() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let endpoint = daemon.runtime.endpoint();
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    endpoint.install_reference_consent().await.unwrap();
    let both = [&daemon.working, &daemon.recovery];
    let external = external_controller(343);
    let start = endpoint.now();
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &external,
                &daemon.working,
                &both,
                &[],
                start,
                start.saturating_add(DurationMs::from_days(1)),
            ),
        )
        .await,
    );
    add_controller(&a, &daemon, &external, 1).await;
    daemon.clock.advance(DurationMs::from_secs(1));
    let since = endpoint.now();
    daemon.clock.advance(DurationMs::from_secs(1));
    daemon.read_feeds().await;
    let first = consent_of(&daemon).await;
    let bad = also_signed(
        controller_request(
            &daemon,
            ControllerStatementBody::ConsentReset {
                follows: Some([9; 32]),
                manifest: rtk_proto::ConsentManifest {
                    base_version: None,
                    version: 1,
                    ..first.clone()
                },
            },
            &[&daemon.working],
        ),
        &external,
    );
    let signed = bad.statement.decode().unwrap();
    let digest = signed.digest().unwrap();
    let _: rtk_broker::wire::IdentityReceipt = daemon
        .client
        .request(
            &rtk_broker::wire::IdentitySubmit {
                event: journaled(&signed),
                authority: None,
            },
            REQUEST,
        )
        .await
        .unwrap();
    reported(
        a.call::<ops::ConsentReplace>(&bad).await,
        Outcome::CasConflict,
    );
    daemon.clock.advance(DurationMs::from_secs(1));
    let good = without_contact(&first, first.version);
    reported(
        a.call::<ops::ConsentReplace>(&replace_consent(&daemon, good, &both))
            .await,
        Outcome::DurablyQueued,
    );
    let held = consent_of(&daemon).await;
    assert!(held.version > first.version);
    daemon.clock.advance(DurationMs::from_secs(1));
    revoke_compromised(&a, &daemon, &external, Some(since)).await;
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    assert!(
        endpoint
            .identity_state()
            .await
            .unwrap()
            .statements
            .iter()
            .any(|record| record.digest == digest
                && record.state == rtk_identity::StatementState::Suspect)
    );
    assert_eq!(consent_of(&daemon).await, held);
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// §4.11, §12.9: a start anew that a compromised key signed is undone. What it overtook counts again,
/// also a statement that no device can read any more. Nothing is more permissive than before, and the
/// person starts anew again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_undone_start_anew_leaves_nothing_wider_and_a_way_on() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let endpoint = daemon.runtime.endpoint();
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let lists = rtkd_core::config::ConsentConfig::default();
    rtkd_core::consent::apply(&daemon.runtime, &daemon.runtime, &lists)
        .await
        .unwrap();
    let both = [&daemon.working, &daemon.recovery];
    let rule = |action, decision, expires| {
        rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::Anyone,
            action,
            decision,
            None,
            rtk_proto::ConsentScope::Global,
            expires,
            false,
            None,
            None,
        )
        .unwrap()
    };
    let apply = async |request: &ControllerStatementRequest| {
        reported(
            a.call::<ops::ConsentReplace>(request).await,
            Outcome::DurablyQueued,
        );
    };
    let second = async || {
        daemon.clock.advance(DurationMs::from_secs(1));
        daemon.read_feeds().await;
    };
    let external = external_controller(341);
    let start = endpoint.now();
    let day = start.saturating_add(DurationMs::from_days(1));
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &external,
                &daemon.working,
                &both,
                &[],
                start,
                day,
            ),
        )
        .await,
    );
    add_controller(&a, &daemon, &external, 1).await;

    // The controllers block, and one more change of theirs is known to no device any more.
    let block = rule(
        rtk_proto::ConsentAction::Secrets,
        rtk_proto::ConsentDecision::Deny,
        None,
    );
    let next = |held: rtk_proto::ConsentManifest| rtk_proto::ConsentManifest {
        base_version: Some(held.version),
        version: held.version + 1,
        ..held
    };
    let mut blocked = next(consent_of(&daemon).await);
    blocked.rules.push(block.clone());
    apply(&replace_consent(&daemon, blocked, &both)).await;
    let unread = replace_consent(&daemon, next(consent_of(&daemon).await), &both);
    let _: rtk_broker::wire::IdentityReceipt = daemon
        .client
        .request(
            &rtk_broker::wire::IdentitySubmit {
                event: journaled(&unread.statement.decode().unwrap()),
                authority: None,
            },
            REQUEST,
        )
        .await
        .unwrap();
    maintain_clocked(&daemon).await;
    let before = consent_of(&daemon).await;
    assert!(before.rules.contains(&block));

    // Whoever has the external key starts the rules anew, with everything open.
    second().await;
    let since = endpoint.now();
    second().await;
    let anew = |follows, rules| ControllerStatementBody::ConsentReset {
        follows,
        manifest: rtk_proto::ConsentManifest {
            principal,
            version: 1,
            base_version: None,
            rules,
            issued_at: endpoint.now(),
        },
    };
    let wide = rule(
        rtk_proto::ConsentAction::Observation,
        rtk_proto::ConsentDecision::Allow,
        Some(day),
    );
    let last = endpoint.last_consent_statement().await.unwrap();
    let taken = also_signed(
        controller_request(&daemon, anew(last, vec![wide.clone()]), &[&daemon.working]),
        &external,
    );
    apply(&taken).await;
    let opened = consent_of(&daemon).await;
    assert!(opened.rules.contains(&wide) && !opened.rules.contains(&block));

    second().await;
    revoke_compromised(&a, &daemon, &external, Some(since)).await;
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    let undone = consent_of(&daemon).await;
    assert!(undone.rules.contains(&block) && !undone.rules.contains(&wide));
    for rule in &undone.rules {
        assert!(
            before.rules.contains(rule),
            "{rule:?} came with the undoing"
        );
    }

    // The way on names the last statement in the journal, which is the one that was undone.
    let last = endpoint.last_consent_statement().await.unwrap();
    let taken = taken.statement.decode().unwrap().digest().unwrap();
    assert_eq!(last, Some(taken));
    apply(&controller_request(
        &daemon,
        anew(last, vec![block.clone()]),
        &both,
    ))
    .await;
    assert_eq!(consent_of(&daemon).await.rules, vec![block]);
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_undone_start_anew_gives_back_what_was_unread() {
    late_refusal(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_unread_refusal_counts_without_a_start_anew() {
    late_refusal(false).await;
}

/// The same sealed statement opens against its original base or after
/// a rollback advanced the version (§4.11, §12.9).
async fn late_refusal(reset: bool) {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let endpoint = daemon.runtime.endpoint();
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let lists = rtkd_core::config::ConsentConfig::default();
    rtkd_core::consent::apply(&daemon.runtime, &daemon.runtime, &lists)
        .await
        .unwrap();
    let both = [&daemon.working, &daemon.recovery];
    let rule = |action, decision, expires| {
        rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::Anyone,
            action,
            decision,
            None,
            rtk_proto::ConsentScope::Global,
            expires,
            false,
            None,
            None,
        )
        .unwrap()
    };
    let apply = async |request: &ControllerStatementRequest| {
        reported(
            a.call::<ops::ConsentReplace>(request).await,
            Outcome::DurablyQueued,
        );
    };
    let second = async || {
        daemon.clock.advance(DurationMs::from_secs(1));
        daemon.read_feeds().await;
    };
    let external = external_controller(341);
    let start = endpoint.now();
    let day = start.saturating_add(DurationMs::from_days(1));
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &external,
                &daemon.working,
                &both,
                &[],
                start,
                day,
            ),
        )
        .await,
    );
    add_controller(&a, &daemon, &external, 1).await;

    // The controllers block, and one more change of theirs is known to no device any more.
    let block = rule(
        rtk_proto::ConsentAction::Secrets,
        rtk_proto::ConsentDecision::Deny,
        None,
    );
    let next = |held: rtk_proto::ConsentManifest| rtk_proto::ConsentManifest {
        base_version: Some(held.version),
        version: held.version + 1,
        ..held
    };
    let mut blocked = next(consent_of(&daemon).await);
    blocked.rules.push(block.clone());
    apply(&replace_consent(&daemon, blocked, &both)).await;
    let refused_there = rule(
        rtk_proto::ConsentAction::Wake,
        rtk_proto::ConsentDecision::Deny,
        None,
    );
    let mut unread_next = next(consent_of(&daemon).await);
    unread_next.rules.push(refused_there.clone());
    let permission = rule(
        rtk_proto::ConsentAction::Observation,
        rtk_proto::ConsentDecision::Allow,
        Some(day),
    );
    unread_next.rules.push(permission.clone());
    let unread = replace_consent(&daemon, unread_next, &both);
    let _: rtk_broker::wire::IdentityReceipt = daemon
        .client
        .request(
            &rtk_broker::wire::IdentitySubmit {
                event: journaled(&unread.statement.decode().unwrap()),
                authority: None,
            },
            REQUEST,
        )
        .await
        .unwrap();
    maintain_clocked(&daemon).await;
    let before = consent_of(&daemon).await;
    assert!(before.rules.contains(&block));

    let id = rtk_sdk::proposal_id(&unread.statement.decode().unwrap().digest().unwrap());
    let view = api::completed(
        a.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    );
    assert!(view.pending.is_empty());
    assert_eq!(view.unread_consent, [id]);
    let trace = api::completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Controller(principal),
            diagram: false,
        })
        .await,
    );
    assert_eq!(trace.controller.unwrap().unread_consent, [id]);
    let (context, caller) = owner_shell(&a);
    let review = context
        .consent_step(
            caller,
            rtkd_core::consent::Request {
                agent: None,
                step: rtkd_core::consent::Step::Review { code: None },
            },
        )
        .await
        .unwrap_err();
    assert_eq!(review.outcome(), Outcome::PolicyInputStale);
    assert!(review.to_string().contains(&id.to_string()));
    drop(context);

    if reset {
        // Whoever has the external key starts the rules anew, with everything open.
        second().await;
        let since = endpoint.now();
        second().await;
        let anew = |follows, rules| ControllerStatementBody::ConsentReset {
            follows,
            manifest: rtk_proto::ConsentManifest {
                principal,
                version: 1,
                base_version: None,
                rules,
                issued_at: endpoint.now(),
            },
        };
        let wide = rule(
            rtk_proto::ConsentAction::Observation,
            rtk_proto::ConsentDecision::Allow,
            Some(day),
        );
        let last = endpoint.last_consent_statement().await.unwrap();
        let taken = also_signed(
            controller_request(&daemon, anew(last, vec![wide.clone()]), &[&daemon.working]),
            &external,
        );
        apply(&taken).await;
        assert!(endpoint.unread_consent().await.unwrap().is_empty());
        let opened = consent_of(&daemon).await;
        assert!(opened.rules.contains(&wide) && !opened.rules.contains(&block));

        second().await;
        revoke_compromised(&a, &daemon, &external, Some(since)).await;
        daemon.read_feeds().await;
        maintain_clocked(&daemon).await;
        let undone = consent_of(&daemon).await;
        assert!(undone.rules.contains(&block) && !undone.rules.contains(&wide));
        for rule in &undone.rules {
            assert!(
                before.rules.contains(rule),
                "{rule:?} came with the undoing"
            );
        }
    }
    assert_eq!(endpoint.unread_consent().await.unwrap(), [id]);
    // Another device of the person is back and says what the unread statement refuses.
    let signed = unread.statement.decode().unwrap();
    let ControllerStatementBody::ConsentSealed(sealed) = &signed.statement.body else {
        unreachable!()
    };
    endpoint
        .take_consent_openings(vec![sealed.opening().unwrap().clone()])
        .await
        .unwrap();
    maintain_clocked(&daemon).await;
    assert!(
        consent_of(&daemon).await.rules.contains(&refused_there),
        "a refusal of the controllers is lost with the undone start anew"
    );
    assert_eq!(
        consent_of(&daemon).await.rules.contains(&permission),
        !reset
    );
    assert!(endpoint.unread_consent().await.unwrap().is_empty());
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// §12.9: a statement that was vetoed is still the last one in the journal, so a start anew names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_anew_names_the_last_statement_also_when_it_was_vetoed() {
    let daemon = Clocked::start().await;
    let endpoint = daemon.runtime.endpoint();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let lists = rtkd_core::config::ConsentConfig::default();
    rtkd_core::consent::apply(&daemon.runtime, &daemon.runtime, &lists)
        .await
        .unwrap();
    let first = consent_of(&daemon).await;
    let change = replace_consent(&daemon, without_contact(&first, 1), &[&daemon.working]);
    proposed(
        a.call::<ops::ConsentReplace>(&change).await,
        Outcome::DurablyQueued,
    );
    let digest = change.statement.decode().unwrap().digest().unwrap();
    let veto = ControllerStatementBody::Veto { change: digest };
    reported(
        a.call::<ops::ControllerVeto>(&controller_request(&daemon, veto, &[&daemon.recovery]))
            .await,
        Outcome::DurablyQueued,
    );
    // A key that signed a change signs no second one before the time to object to the first is over.
    daemon.clock.advance(DurationMs::from_hours(73));
    maintain_clocked(&daemon).await;
    assert_eq!(consent_of(&daemon).await, first);
    let last = endpoint.last_consent_statement().await.unwrap();
    assert_eq!(last, Some(digest));
    let both = [&daemon.working, &daemon.recovery];
    let anew = |follows| ControllerStatementBody::ConsentReset {
        follows,
        manifest: rtk_proto::ConsentManifest {
            version: 1,
            base_version: None,
            rules: Vec::new(),
            ..first.clone()
        },
    };
    reported(
        a.call::<ops::ConsentReplace>(&controller_request(&daemon, anew(None), &both))
            .await,
        Outcome::CasConflict,
    );
    assert_eq!(consent_of(&daemon).await, first);
    reported(
        a.call::<ops::ConsentReplace>(&controller_request(&daemon, anew(last), &both))
            .await,
        Outcome::DurablyQueued,
    );
    assert!(consent_of(&daemon).await.rules.is_empty());
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// A device linked later starts from the unsigned reference, while the statement was made from the
/// version another device of the principal holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consent_replacement_from_another_devices_version_applies_where_nobody_decided() {
    let daemon = Clocked::start().await;
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let endpoint = daemon.runtime.endpoint();
    endpoint.install_reference_consent().await.unwrap();
    let both = [&daemon.working, &daemon.recovery];
    let elsewhere = without_contact(&consent_of(&daemon).await, 6);
    reported(
        a.call::<ops::ConsentReplace>(&replace_consent(&daemon, elsewhere.clone(), &both))
            .await,
        Outcome::DurablyQueued,
    );
    let held = consent_of(&daemon).await;
    assert_eq!(held.version, 7);
    assert!(!allows_contact(&held));

    // This device now holds a decision: another one made from somewhere else is refused.
    reported(
        a.call::<ops::ConsentReplace>(&replace_consent(
            &daemon,
            without_contact(&elsewhere, 4),
            &both,
        ))
        .await,
        Outcome::CasConflict,
    );
    assert_eq!(consent_of(&daemon).await, held);
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

fn invite(f: &Fixture) -> InviteRequest {
    InviteRequest {
        space: f.space,
        target: PrincipalTarget::Id {
            principal: f.members[2].principal(),
        },
        note: None,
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
            .and_then(|state| state.require())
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
            .and_then(|state| state.require())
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
        .and_then(|state| state.require())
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

/// §4.11: a passkey plays the controller role only through a role binding the adopted WebAuthn
/// verifier checks: both directions of its attestation when it is bound, and each statement it
/// signs, over the digest of the domain-separated statement, counted through the live binding.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_bound_to_the_controller_role_signs_through_its_binding() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    rtkd_core::identity::install_webauthn(
        f.members[0].endpoint(),
        rtk_crypto::WebAuthnRelyingParty::new(identity::RP_ID, identity::ORIGIN).unwrap(),
    )
    .unwrap();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let confirm = async |proposal| {
        declare_as_is(&f).await;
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
    };
    let passkey = identity::Passkey::new();
    let material = passkey.material();
    let key_id = material.id().unwrap();
    let now = f.members[0].endpoint().now();
    let expiry = now.saturating_add(DurationMs::from_days(1));
    // The working controller signs "this passkey belongs to me", and the passkey asserts "I
    // belong to this principal", each over the canonical attestation (§4.11).
    #[derive(Clone, serde::Serialize)]
    struct Attestation {
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: rtk_types::Timestamp,
        expiry: rtk_types::Timestamp,
        direction: &'static str,
    }
    let class = rtk_crypto::StatementClass::new(
        "ratatoskr.identity.identity-attestation",
        KeyClass::Controller,
    );
    let controller_direction = Attestation {
        principal,
        key: material.clone(),
        validity_start: now,
        expiry,
        direction: "controller-to-external",
    };
    let attestation = rtk_identity::IdentityAttestation::from_signatures(
        principal,
        material.clone(),
        now,
        expiry,
        rtk_identity::AttestationSignature::Ed25519(
            f.working.sign(class, &controller_direction).unwrap(),
        ),
        rtk_identity::AttestationSignature::WebAuthn(passkey.sign(
            class,
            &Attestation {
                direction: "external-to-controller",
                ..controller_direction.clone()
            },
        )),
        None,
    )
    .unwrap();
    let binding = rtk_proto::SignedControllerStatement::sign_ed25519(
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
    confirm(proposed(
        a.call::<ops::KeyBind>(&KeyBindRequest {
            statement: Rce::new(&binding).unwrap(),
            evidence: Rce::new(&attestation.evidence(None, None)).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
    ))
    .await;
    let installed = f.members[0].endpoint().external_bindings().await.unwrap();
    assert!(matches!(
        installed.as_slice(),
        [bound] if bound.key() == &material && bound.role() == rtk_proto::BindingRole::Controller
    ));
    let client = f.members[0].sequencer().await.unwrap();
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    let kt: KtCurrent = client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    assert!(
        kt.entry
            .unwrap()
            .attributes
            .iter()
            .any(|attribute| matches!(
                attribute,
                rtk_kt::KtAttribute::ExternalKeyRole(binding)
                    if binding.key_fingerprint == key_id.as_bytes().to_vec()
                        && binding.role == "controller"
                        && binding.revoked_at.is_none()
            ))
    );

    // The passkey joins the controller set, then signs a change with the working key at the
    // change threshold: its assertion counts through the binding, so the change applies at once.
    let change = |base_version, change, passkey_signs: bool| {
        let now = f.members[0].endpoint().now();
        let statement = rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::ControllerChange {
                base_version,
                change,
                proposed_at: now,
            },
            signed_at: now,
        };
        let signers: &[&SigningKey] = if passkey_signs {
            &[&f.working]
        } else {
            &[&f.working, &f.recovery]
        };
        let mut signed =
            rtk_proto::SignedControllerStatement::sign_ed25519(statement.clone(), signers).unwrap();
        if passkey_signs {
            signed.signatures.push((
                key_id,
                passkey.sign(
                    rtk_proto::Statement::statement_class(&statement),
                    &statement,
                ),
            ));
        }
        ControllerStatementRequest {
            statement: Rce::new(&signed).unwrap(),
        }
    };
    reported(
        a.call::<ops::ControllerChange>(&change(
            1,
            ControllerSetChange::AddKey(material.clone()),
            false,
        ))
        .await,
        Outcome::DurablyQueued,
    );
    let version = async || {
        f.members[0]
            .endpoint()
            .identity_state()
            .await
            .unwrap()
            .controller_set
            .unwrap()
            .version()
    };
    assert_eq!(version().await, 2);
    reported(
        a.call::<ops::ControllerChange>(&change(
            2,
            ControllerSetChange::AddKey(new_controller(83)),
            true,
        ))
        .await,
        Outcome::DurablyQueued,
    );
    assert_eq!(version().await, 3);

    // The passkey, as a controller, authorizes other keys' role bindings and their renewals with
    // the working key and, separately, signs the controller direction of their attestations,
    // whatever the kind of key bound. Every one of its assertions is checked by the installed
    // verifier (§4.11).
    let statement_digest = |statement: &rtk_proto::ControllerStatement| {
        rtk_crypto::sha256(
            &rtk_crypto::signed_bytes(rtk_proto::Statement::statement_class(statement), statement)
                .unwrap(),
        )
    };
    // `authorizing`: the flags of the passkey's assertion when it signs the statement with the
    // working key; otherwise the recovery key does. `attesting`: the flags of its assertion when
    // it signs the controller direction; otherwise the working key does.
    let binding_request =
        |material: &KeyMaterial,
         external: &dyn Fn(&Attestation) -> rtk_identity::AttestationSignature,
         from: rtk_types::Timestamp,
         until: rtk_types::Timestamp,
         authorizing: Option<u8>,
         attesting: Option<u8>| {
            let statement = rtk_proto::ControllerStatement {
                principal,
                body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                    role: rtk_proto::BindingRole::Controller,
                    key: material.clone(),
                    validity_start: from,
                    expiry: until,
                    status_sources: vec![],
                }),
                signed_at: from,
            };
            let signed = match authorizing {
                Some(flags) => {
                    let mut signed = rtk_proto::SignedControllerStatement::sign_ed25519(
                        statement.clone(),
                        &[&f.working],
                    )
                    .unwrap();
                    signed.signatures.push((
                        key_id,
                        passkey.assert(identity::ORIGIN, &statement_digest(&statement), flags),
                    ));
                    signed
                }
                None => rtk_proto::SignedControllerStatement::sign_ed25519(
                    statement,
                    &[&f.working, &f.recovery],
                )
                .unwrap(),
            };
            let direction = Attestation {
                principal,
                key: material.clone(),
                validity_start: from,
                expiry: until,
                direction: "controller-to-external",
            };
            let controller_signature = match attesting {
                Some(flags) => rtk_identity::AttestationSignature::WebAuthn(passkey.assert(
                    identity::ORIGIN,
                    &rtk_crypto::sha256(&rtk_crypto::signed_bytes(class, &direction).unwrap()),
                    flags,
                )),
                None => rtk_identity::AttestationSignature::Ed25519(
                    f.working.sign(class, &direction).unwrap(),
                ),
            };
            let attestation = rtk_identity::IdentityAttestation::from_signatures(
                principal,
                material.clone(),
                from,
                until,
                controller_signature,
                external(&Attestation {
                    direction: "external-to-controller",
                    ..direction.clone()
                }),
                None,
            )
            .unwrap();
            KeyBindRequest {
                statement: Rce::new(&signed).unwrap(),
                evidence: Rce::new(&attestation.evidence(None, None)).unwrap(),
            }
        };
    let bind = async |request: KeyBindRequest| {
        confirm(proposed(
            a.call::<ops::KeyBind>(&request).await,
            Outcome::CeremonyRequired,
        ))
        .await;
    };
    let refused = async |request: KeyBindRequest, expected: Outcome| {
        let proposal = proposed(
            a.call::<ops::KeyBind>(&request).await,
            Outcome::CeremonyRequired,
        );
        declare_as_is(&f).await;
        reported(
            a.call::<ops::Confirm>(&ConfirmRequest {
                secret_grants: vec![],
                confirmation: Some(
                    confirmation(&a, f.members[0].endpoint(), &f.devices[0], proposal).await,
                ),
                proposal,
            })
            .await,
            expected,
        );
    };
    let expiry_of = async |material: &KeyMaterial| {
        f.members[0]
            .endpoint()
            .external_bindings()
            .await
            .unwrap()
            .iter()
            .find(|binding| binding.key() == material)
            .map(|binding| binding.expiry())
    };
    let verified = identity::PRESENT | identity::VERIFIED;
    let day = DurationMs::from_days(1);

    // An external Ed25519 key, authorized and attested by the passkey; its renewal authorized by
    // the passkey and attested by the working key.
    let other = SigningKey::generate(&mut SeededRng::from_u64(84), KeyClass::Controller);
    let other_material = KeyMaterial::ExternalEd25519(other.verifying_key());
    let other_signs = |direction: &Attestation| {
        rtk_identity::AttestationSignature::Ed25519(other.sign(class, direction).unwrap())
    };
    let from = f.members[0].endpoint().now();
    bind(binding_request(
        &other_material,
        &other_signs,
        from,
        from.saturating_add(day),
        Some(verified),
        Some(verified),
    ))
    .await;
    assert_eq!(
        expiry_of(&other_material).await,
        Some(from.saturating_add(day))
    );
    let from = f.members[0].endpoint().now();
    let until = from.saturating_add(DurationMs::from_days(2));
    bind(binding_request(
        &other_material,
        &other_signs,
        from,
        until,
        Some(verified),
        None,
    ))
    .await;
    assert_eq!(expiry_of(&other_material).await, Some(until));

    // An SSH key, authorized by the native keys and attested by the passkey alone.
    let ssh = identity::SshKey::from_seed(86);
    let ssh_material = ssh.material();
    let ssh_signs = |direction: &Attestation| {
        rtk_identity::AttestationSignature::Sshsig(ssh.sign(class, direction))
    };
    let from = f.members[0].endpoint().now();
    bind(binding_request(
        &ssh_material,
        &ssh_signs,
        from,
        from.saturating_add(day),
        None,
        Some(verified),
    ))
    .await;
    assert_eq!(
        expiry_of(&ssh_material).await,
        Some(from.saturating_add(day))
    );

    let kms = SigningKey::generate(&mut SeededRng::from_u64(89), KeyClass::Controller);
    let kms_material: KeyMaterial = serde_json::from_value(serde_json::json!({
        "cloud-kms": {"key": kms.verifying_key(), "operator": "example-provider"}
    }))
    .unwrap();
    let kms_signs = |direction: &Attestation| {
        rtk_identity::AttestationSignature::Ed25519(kms.sign(class, direction).unwrap())
    };
    bind(binding_request(
        &kms_material,
        &kms_signs,
        from,
        from.saturating_add(day),
        None,
        None,
    ))
    .await;
    let cards = api::completed(
        a.call::<ops::KeyList>(&PrincipalPageRequest {
            principal,
            cursor: None,
            limit: 20,
        })
        .await,
    );
    let disclosure = |key: &KeyMaterial| {
        let card = cards
            .items
            .iter()
            .find(|item| item.material.decode().unwrap() == *key)
            .unwrap();
        serde_json::to_value(card).unwrap()["signer_disclosure"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert!(disclosure(&material).contains("device-bound passkey"));
    assert!(disclosure(&kms_material).contains("example-provider"));
    let listing = f.members[0]
        .sequencer()
        .await
        .unwrap()
        .list_principal(rtk_sdk::CardEdit {
            name: Some("signers".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let description = listing.card.unwrap().description;
    assert!(description.contains("example-provider"));
    assert!(description.contains("the KMS operator can sign whenever its policy allows"));
    assert!(description.contains("device-bound passkey"));

    // A second passkey, authorized by the first; its renewal authorized and attested by it.
    let second = identity::Passkey {
        credential_id: vec![0x5b; 32],
        ..identity::Passkey::new()
    };
    let second_material = second.material();
    let second_signs = |direction: &Attestation| {
        rtk_identity::AttestationSignature::WebAuthn(second.sign(class, direction))
    };
    let from = f.members[0].endpoint().now();
    bind(binding_request(
        &second_material,
        &second_signs,
        from,
        from.saturating_add(day),
        Some(verified),
        None,
    ))
    .await;
    assert_eq!(
        expiry_of(&second_material).await,
        Some(from.saturating_add(day))
    );
    let from = f.members[0].endpoint().now();
    let until = from.saturating_add(DurationMs::from_days(2));
    bind(binding_request(
        &second_material,
        &second_signs,
        from,
        until,
        Some(verified),
        Some(verified),
    ))
    .await;
    assert_eq!(expiry_of(&second_material).await, Some(until));

    // An assertion made without user verification counts for nothing: the working key alone
    // does not put a binding in force at once, and would put this one in force only after an
    // objection window it does not outlive (F1); an attestation whose controller direction no
    // key of the set verifiably signed is invalid. Neither binding is installed.
    let unverified = SigningKey::generate(&mut SeededRng::from_u64(85), KeyClass::Controller);
    let unverified_material = KeyMaterial::ExternalEd25519(unverified.verifying_key());
    let unverified_signs = |direction: &Attestation| {
        rtk_identity::AttestationSignature::Ed25519(unverified.sign(class, direction).unwrap())
    };
    let from = f.members[0].endpoint().now();
    refused(
        binding_request(
            &unverified_material,
            &unverified_signs,
            from,
            from.saturating_add(day),
            Some(identity::PRESENT),
            None,
        ),
        Outcome::PolicyDenied,
    )
    .await;
    refused(
        binding_request(
            &unverified_material,
            &unverified_signs,
            from,
            from.saturating_add(day),
            None,
            Some(identity::PRESENT),
        ),
        Outcome::SignatureInvalid,
    )
    .await;
    assert_eq!(expiry_of(&unverified_material).await, None);

    // The passkey, a live controller of the set, co-authorizes the renewal of its own binding
    // with the working key and asserts its direction of the re-signed attestation (§4.5,
    // §4.11).
    let passkey_signs = |direction: &Attestation| {
        rtk_identity::AttestationSignature::WebAuthn(passkey.sign(class, direction))
    };
    let from = f.members[0].endpoint().now();
    let until = from.saturating_add(DurationMs::from_days(2));
    bind(binding_request(
        &material,
        &passkey_signs,
        from,
        until,
        Some(verified),
        None,
    ))
    .await;
    assert_eq!(expiry_of(&material).await, Some(until));
    // Once its binding is revoked, it renews no more: the same renewal is refused.
    let installed = f.members[0].endpoint().external_bindings().await.unwrap();
    let revocation = installed
        .iter()
        .find(|binding| binding.key() == &material)
        .unwrap()
        .revocation_statement(None)
        .unwrap();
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
    let from = f.members[0].endpoint().now();
    refused(
        binding_request(
            &material,
            &passkey_signs,
            from,
            from.saturating_add(DurationMs::from_days(3)),
            Some(verified),
            None,
        ),
        Outcome::PolicyDenied,
    )
    .await;
    assert_eq!(expiry_of(&material).await, Some(until));
    a.close().await;
    f.close().await;
}

/// §4.11: a revocation takes nothing back that the journal holds before it, also in the same
/// millisecond. The working key and a bound external controller authorize another key's binding,
/// and the external controller's binding is revoked right after it, both sequenced in one
/// instant: the binding they authorized stays installed and is published unrevoked. Revoked
/// first in such an instant, the controller signs nothing more: its next binding, which the
/// working key alone would put in force only after a window it does not outlive, is refused.
/// While live, the external controller also co-authorizes the renewal of its own binding.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_revoked_in_the_same_instant_keeps_the_binding_it_authorized_before() {
    let clock = support::PausableClock::default();
    let f = Fixture::with_broker_clock(3, Arc::new(clock.clone())).await;
    let principal = f.members[0].principal();
    let endpoint = f.members[0].endpoint();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let confirm = async |proposal| {
        declare_as_is(&f).await;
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
    let both = [&f.working, &f.recovery];
    let key = |seed| SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::Controller);
    let material = |key: &SigningKey| KeyMaterial::ExternalEd25519(key.verifying_key());
    // `external`'s controller binding from `from`, its statement signed by the native keys
    // `natives` and the bound keys `bound`.
    let binding = |external: &SigningKey,
                   natives: &[&SigningKey],
                   bound: &[&SigningKey],
                   from: rtk_types::Timestamp| {
        let statement = rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: rtk_proto::BindingRole::Controller,
                key: material(external),
                validity_start: from,
                expiry: from.saturating_add(DurationMs::from_days(1)),
                status_sources: vec![],
            }),
            signed_at: from,
        };
        let mut signed =
            rtk_proto::SignedControllerStatement::sign_ed25519(statement.clone(), natives).unwrap();
        for signer in bound {
            signed.signatures.push((
                material(signer).id().unwrap(),
                rtk_proto::ControllerSignature::Ed25519(
                    signer
                        .sign(
                            rtk_proto::Statement::statement_class(&statement),
                            &statement,
                        )
                        .unwrap(),
                ),
            ));
        }
        let evidence = rtk_identity::IdentityAttestation::sign_ed25519(
            principal,
            material(external),
            from,
            from.saturating_add(DurationMs::from_days(1)),
            &f.working,
            external,
            None,
        )
        .unwrap()
        .evidence(None, None);
        KeyBindRequest {
            statement: Rce::new(&signed).unwrap(),
            evidence: Rce::new(&evidence).unwrap(),
        }
    };
    let bind = async |request: KeyBindRequest| {
        confirm(proposed(
            a.call::<ops::KeyBind>(&request).await,
            Outcome::CeremonyRequired,
        ))
        .await;
    };
    let add = async |external: &SigningKey, base_version| {
        let now = endpoint.now();
        let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal,
                body: ControllerStatementBody::ControllerChange {
                    base_version,
                    change: ControllerSetChange::AddKey(material(external)),
                    proposed_at: now,
                },
                signed_at: now,
            },
            &both,
        )
        .unwrap();
        reported(
            a.call::<ops::ControllerChange>(&ControllerStatementRequest {
                statement: Rce::new(&statement).unwrap(),
            })
            .await,
            Outcome::DurablyQueued,
        );
    };
    let revoke = async |external: &SigningKey| {
        let installed = endpoint.external_bindings().await.unwrap();
        let revocation = installed
            .iter()
            .find(|binding| binding.key() == &material(external))
            .unwrap()
            .revocation_statement(None)
            .unwrap();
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
                key: material(external).id().unwrap().into(),
                proof: Rce::new(&proof).unwrap(),
            })
            .await,
            Outcome::CeremonyRequired,
        ))
        .await;
    };
    let revoked_at = async |external: &SigningKey| {
        endpoint
            .external_bindings()
            .await
            .unwrap()
            .iter()
            .find(|binding| binding.key() == &material(external))
            .map(|binding| binding.revoked_at())
    };

    // The native keys bind an external controller and add it to the set.
    let external = key(91);
    bind(binding(&external, &both, &[], endpoint.now())).await;
    add(&external, 1).await;
    // A live controller of the set co-authorizes the renewal of its own binding with the
    // working key (§4.5, §4.11): the binding runs to the renewed expiry.
    let renewed = endpoint.now();
    bind(binding(&external, &[&f.working], &[&external], renewed)).await;
    let installed = endpoint.external_bindings().await.unwrap();
    let renewed_binding = installed
        .iter()
        .find(|binding| binding.key() == &material(&external))
        .unwrap();
    assert_eq!(
        renewed_binding.expiry(),
        renewed.saturating_add(DurationMs::from_days(1))
    );

    // In one instant: the working key and the external controller bind a target key, then the
    // native keys revoke the external controller's binding.
    let target = key(92);
    let instant = clock.pause();
    bind(binding(&target, &[&f.working], &[&external], instant)).await;
    revoke(&external).await;
    clock.resume();
    let state = endpoint.identity_state().await.unwrap();
    let authorized = state
        .statements
        .iter()
        .find(|record| {
            matches!(
                &record.statement.statement.body,
                ControllerStatementBody::RoleBinding(binding) if binding.key == material(&target)
            )
        })
        .unwrap();
    let revocation = state.revocations.last().unwrap();
    // The clock stood still: the journal dates each entry a millisecond after the one before.
    let shortly = instant.saturating_add(DurationMs::from_millis(100));
    assert!(instant <= authorized.sequenced_at && revocation.sequenced_at < shortly);
    assert!(authorized.sequenced_at < revocation.sequenced_at);
    assert!(authorized.position < revocation.position);
    assert_eq!(revocation.state, rtk_identity::RevocationState::Authorized);
    assert!(matches!(revoked_at(&external).await, Some(Some(_))));
    assert_eq!(revoked_at(&target).await, Some(None));
    // Published as it stands: the target bound, the external controller revoked.
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    let client = f.members[0].sequencer().await.unwrap();
    let kt: KtCurrent = client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    let published = |key: &SigningKey| {
        kt.entry
            .as_ref()
            .unwrap()
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                rtk_kt::KtAttribute::ExternalKeyRole(binding)
                    if binding.key_fingerprint
                        == material(key).id().unwrap().as_bytes().to_vec() =>
                {
                    Some(binding.revoked_at.is_some())
                }
                _ => None,
            })
    };
    assert_eq!(published(&external), Some(true));
    assert_eq!(published(&target), Some(false));
    assert_eq!(revoked_at(&target).await, Some(None));

    // Revoked first in an instant, a controller's signature counts for nothing there: the
    // binding it would authorize next with the working key is refused, as the working key's
    // alone would come into force only after an objection window it does not outlive (F1).
    let second = key(93);
    bind(binding(&second, &both, &[], endpoint.now())).await;
    add(&second, 2).await;
    let refused_target = key(94);
    let instant = clock.pause();
    revoke(&second).await;
    let proposal = proposed(
        a.call::<ops::KeyBind>(&binding(
            &refused_target,
            &[&f.working],
            &[&second],
            instant,
        ))
        .await,
        Outcome::CeremonyRequired,
    );
    declare_as_is(&f).await;
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation(&a, endpoint, &f.devices[0], proposal).await),
            proposal,
        })
        .await,
        Outcome::PolicyDenied,
    );
    clock.resume();
    assert_eq!(revoked_at(&refused_target).await, None);

    // Caught up from one page of the journal: in one instant, the working key and a third
    // controller bind a key, then the native keys revoke the controller's binding and take the
    // controller out of the set. The binding is installed under the set and the controller's
    // binding as they stood where the journal holds it.
    let third = key(95);
    bind(binding(&third, &both, &[], endpoint.now())).await;
    add(&third, 3).await;
    let caught_up = key(96);
    let instant = clock.pause();
    let request = binding(&caught_up, &[&f.working], &[&third], instant);
    let statement: rtk_proto::SignedControllerStatement = request.statement.decode().unwrap();
    let evidence: rtk_identity::BindingEvidence = request.evidence.decode().unwrap();
    let held = endpoint.external_bindings().await.unwrap();
    let revocation = held
        .iter()
        .find(|binding| binding.key() == &material(&third))
        .unwrap()
        .revocation_statement(None)
        .unwrap();
    let revoked_by = |key: &SigningKey| {
        (
            KeyMaterial::Ed25519(key.verifying_key()).id().unwrap(),
            rtk_proto::ControllerSignature::Ed25519(
                key.sign(rtk_identity::BINDING_REVOCATION, &revocation)
                    .unwrap(),
            ),
        )
    };
    let removal = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::ControllerChange {
                base_version: 4,
                change: ControllerSetChange::RemoveKey(material(&third).id().unwrap()),
                proposed_at: instant,
            },
            signed_at: instant,
        },
        &both,
    )
    .unwrap();
    let client = f.members[0].sequencer().await.unwrap();
    for event in [
        rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::BindingEvidence {
            principal,
            statement: statement.digest().unwrap(),
            evidence,
        }),
        rtk_identity::IdentityEvent::Statement(statement),
        rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::BindingRevocation {
            proof: rtk_identity::BindingRevocationProof::Controllers {
                statement: revocation.clone(),
                signatures: vec![revoked_by(&f.working), revoked_by(&f.recovery)],
            },
            revocation: revocation.clone(),
        }),
        rtk_identity::IdentityEvent::Statement(removal),
    ] {
        let receipt: rtk_broker::wire::IdentityReceipt = client
            .request(
                &rtk_broker::wire::IdentitySubmit {
                    event: event.to_authority().unwrap(),
                    authority: None,
                },
                REQUEST,
            )
            .await
            .unwrap();
        let at = receipt.receipt.statement.sequenced_at;
        assert!(instant <= at && at < instant.saturating_add(DurationMs::from_millis(100)));
    }
    clock.resume();
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    assert_eq!(revoked_at(&caught_up).await, Some(None));
    assert!(matches!(revoked_at(&third).await, Some(Some(_))));
    let state = endpoint.identity_state().await.unwrap();
    assert!(
        !state
            .controller_set
            .unwrap()
            .keys()
            .contains(&material(&third))
    );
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
        declare_as_is(&f).await;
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
        })
        .sealed(&mut rand_core::OsRng)
        .unwrap(),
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
                    &*statement.closed(),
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
    // The external key and the working key change the controller set too, and KT publishes it.
    let statement = rtk_proto::ControllerStatement {
        principal,
        body: ControllerStatementBody::ControllerChange {
            base_version: 2,
            change: ControllerSetChange::AddKey(new_controller(75)),
            proposed_at: endpoint.now(),
        },
        signed_at: endpoint.now(),
    };
    let mut change =
        rtk_proto::SignedControllerStatement::sign_ed25519(statement.clone(), &[&f.working])
            .unwrap();
    change.signatures.push((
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
        a.call::<ops::ControllerChange>(&ControllerStatementRequest {
            statement: Rce::new(&change).unwrap(),
        })
        .await,
        Outcome::DurablyQueued,
    );
    let client = f.members[0].sequencer().await.unwrap();
    let published = async || {
        // The daemon's own round may publish at the same time, and one of the two is refused.
        until(async || rtkd_core::identity::maintain(&f.members[0]).await.is_ok()).await;
        let kt: KtCurrent = client
            .request(&KtRead { principal }, REQUEST)
            .await
            .unwrap();
        kt.entry.unwrap().controller_set.unwrap().version()
    };
    assert_eq!(published().await, 3);

    // The controller set revokes the binding, declaring the key compromised since before the
    // loosening: the loosening is suspect and is undone, while the later deny stands and the
    // manifest's version moves on (§4.11, P11). The set change in the range is reverted too, in
    // KT as well: the set returns to its last version before the range.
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
    assert_eq!(
        endpoint.controller_set().await.unwrap().version(),
        2,
        "the suspect set change is undone"
    );
    assert_eq!(published().await, 2);
    // After its revocation, the key's statements are rejected.
    let statement = rtk_proto::ControllerStatement {
        principal,
        body: ControllerStatementBody::ConsentLoosen(rtk_proto::ConsentManifest {
            version: old.version + 1,
            base_version: Some(old.version),
            ..old.clone()
        })
        .sealed(&mut rand_core::OsRng)
        .unwrap(),
        signed_at: endpoint.now(),
    };
    let alone = rtk_proto::SignedControllerStatement {
        signatures: vec![(
            key_id,
            rtk_proto::ControllerSignature::Ed25519(
                external
                    .sign(
                        rtk_proto::Statement::statement_class(&statement),
                        &*statement.closed(),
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
    let response = a
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Revocation(
                rtk_proto::RevocationId::from_bytes(revocation_id).into(),
            ),
            diagram: false,
        })
        .await;
    let Reply::Reported {
        outcome: Outcome::TargetUnavailable,
        result: Some(explained),
        reason: Some(reason),
        ..
    } = response.reply
    else {
        panic!("expected the observed portion of the revocation trace: {response:?}");
    };
    assert!(reason.contains("Partial revocation trace"));
    let actions = explained.revocation.unwrap().suspect_range_actions;
    assert_eq!(actions.len(), 2);
    let set_change = rtk_sdk::proposal_id(&change.digest().unwrap()).to_string();
    for proposal in [&loosening, &set_change] {
        assert!(
            actions.iter().any(|action| action.contains(proposal)),
            "{actions:?}"
        );
    }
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

    // The human confirms, but persisting the binding evidence fails after authorization:
    // the decision is authorized and its work is not done. The fault belongs only to this
    // device's database and does not depend on authority-refresh timing.
    let binding_writes = |blocked| {
        let connection = rusqlite::Connection::open_with_flags(
            d_dir.path().join("endpoint.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap();
        connection.busy_timeout(Duration::from_secs(5)).unwrap();
        // Fixture DDL commits atomically without requesting the live endpoint's WAL cleanup.
        connection
            .execute_batch(if blocked {
                "CREATE TRIGGER fail_binding_evidence BEFORE INSERT ON sdk_records \
                 WHEN NEW.kind = 'binding-evidence' \
                 BEGIN SELECT RAISE(ABORT, 'injected binding write fault'); END"
            } else {
                "DROP TRIGGER fail_binding_evidence"
            })
            .unwrap();
    };
    binding_writes(true);
    reported(d.call::<ops::Confirm>(&confirm).await, Outcome::Failed);

    // Once the storage fault is repaired, the same confirmation completes its work; after that
    // the decision is spent.
    binding_writes(false);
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

/// The org's classifier declares the first member's device again, with the controllers it has now.
/// What the member's own identity authority declares after each change of the set names a device
/// that holds them next to agents, which confirms nothing (§12.9).
async fn declare_as_is(f: &Fixture) {
    let endpoint = f.members[0].endpoint();
    let (principal, device) = (f.members[0].principal(), f.members[0].device());
    let controllers = endpoint.controller_set().await.unwrap();
    endpoint
        .record_posture(posture(f, principal, device, &controllers, endpoint.now()))
        .await
        .unwrap();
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
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team),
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
    f.list(&d_runtime).await;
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
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team),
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
    d_runtime
        .sequencer()
        .await
        .unwrap()
        .refresh_authority()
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
    // The first device publishes it, in its next round if another publication came first.
    until(async || {
        let _ = rtkd_core::identity::maintain(&f.members[0]).await;
        recorded()
            .await
            .is_some_and(|binding| binding.revoked_at.is_some())
    })
    .await;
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
    let (lost_dir, lost_runtime, lost_key) = new_device_with_key(&f).await;
    let lost = api::Api::start(lost_dir.path(), lost_runtime.clone()).await;
    let lost_device = approve_link(&f, &a, &lost)
        .await
        .decode()
        .unwrap()
        .certificate
        .statement
        .device;
    lost.close().await;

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

    // A pending link, confirmed by the device about to be removed, is still on the way.
    let (_place, next) = new_device(&f).await;
    let owner = d_runtime.endpoint();
    let invitation = owner.link_invitation().await.unwrap();
    let (offer, _) = next
        .endpoint()
        .link_offer(invitation.clone())
        .await
        .unwrap();
    let proposed_link = owner.propose_link(invitation, offer).await.unwrap();
    let rtk_sdk::LinkProposal::Pending(link) = proposed_link else {
        panic!("a new link needs a ceremony");
    };
    let answer = confirmation(&d, lost_runtime.endpoint(), &lost_key, link).await;
    drop(lost_runtime);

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

    // Before maintenance, the computer has not seen the removal. Confirmation itself
    // must catch up, even though this is a signed separate-device answer.
    assert!(owner.identity_certificate(lost_device).await.is_ok());
    reported(
        d.call::<ops::Confirm>(&ConfirmRequest {
            proposal: link,
            confirmation: Some(answer),
            secret_grants: vec![],
        })
        .await,
        Outcome::NotAdmitted,
    );
    assert!(owner.identity_certificate(next.device()).await.is_err());
    let detail = api::completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Device(lost_device),
            diagram: false,
        })
        .await,
    )
    .detail
    .unwrap();
    let id = serde_json::from_value(detail["revocation"].clone()).unwrap();
    let exposure = a
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Revocation(id),
            diagram: false,
        })
        .await;
    let Reply::Reported {
        outcome: Outcome::TargetUnavailable,
        result: Some(result),
        ..
    } = exposure.reply
    else {
        panic!("the surviving endpoint can establish only local exposure");
    };
    let trace = result.revocation.unwrap();
    assert!(
        trace.readable_epochs.is_empty(),
        "the lost device never joined the survivor's space"
    );
    assert!(
        trace
            .stops_at_expiry
            .iter()
            .any(|line| line.contains("one hour"))
    );

    let position = f.members[0]
        .endpoint()
        .removal_position(lost_device)
        .await
        .unwrap()
        .unwrap();
    let result = api::completed(
        a.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Device(lost_device),
            diagram: true,
        })
        .await,
    );
    let index = result
        .authority
        .iter()
        .position(|item| item.decode().unwrap().position == position.0)
        .unwrap();
    let head = result.authority[index].decode().unwrap();
    assert_eq!(head.scope, rtk_proto::Scope::Principal(principal));
    assert_eq!(result.generation, Some(head.generation));
    assert_eq!(result.role_version, None);
    let detail = result.detail.unwrap();
    assert_eq!(detail["authority_events"][index]["category"], "revocation");
    assert_eq!(detail["device"]["revocation_position"], position.0);
    assert!(
        detail["device"]["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["category"] == "device-removal")
    );
    assert!(
        !detail
            .to_string()
            .contains(&d_runtime.endpoint().device().to_string())
    );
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

/// A controller statement of the fixture principal with `body`, signed by `signers`.
fn signed_statement(
    principal: PrincipalId,
    body: ControllerStatementBody,
    signers: &[&SigningKey],
    now: rtk_types::Timestamp,
) -> ControllerStatementRequest {
    ControllerStatementRequest {
        statement: Rce::new(
            &rtk_proto::SignedControllerStatement::sign_ed25519(
                rtk_proto::ControllerStatement {
                    principal,
                    body,
                    signed_at: now,
                },
                signers,
            )
            .unwrap(),
        )
        .unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_identity_authority_vetoes_a_one_key_sets_change() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let now = f.members[0].endpoint().now();
    // The principal's set becomes one key: both keys lower the change threshold, then remove
    // the offline key.
    let both = [&f.working, &f.recovery];
    reported(
        a.call::<ops::ControllerChange>(&signed_statement(
            principal,
            ControllerStatementBody::ControllerChange {
                base_version: 1,
                change: ControllerSetChange::SetThresholds {
                    use_threshold: 1,
                    change_threshold: 1,
                },
                proposed_at: now,
            },
            &both,
            now,
        ))
        .await,
        Outcome::DurablyQueued,
    );
    reported(
        a.call::<ops::ControllerChange>(&signed_statement(
            principal,
            ControllerStatementBody::ControllerChange {
                base_version: 2,
                change: ControllerSetChange::RemoveKey(
                    KeyMaterial::Ed25519(f.recovery.verifying_key())
                        .id()
                        .unwrap(),
                ),
                proposed_at: now,
            },
            &both,
            now,
        ))
        .await,
        Outcome::DurablyQueued,
    );
    let set = f.members[0].endpoint().controller_set().await.unwrap();
    assert_eq!(set.keys().len(), 1);

    // Its one key proposes a change; no device can veto it (§12.9).
    let pending = proposed(
        a.call::<ops::ControllerChange>(&signed_statement(
            principal,
            ControllerStatementBody::ControllerChange {
                base_version: 3,
                change: ControllerSetChange::AddKey(new_controller(81)),
                proposed_at: now,
            },
            &[&f.working],
            now,
        ))
        .await,
        Outcome::DurablyQueued,
    );
    let status = api::completed(a.call::<ops::DaemonStatus>(&Empty {}).await);
    let notice = status
        .expiring
        .iter()
        .find(|item| item.what == ExpiringThing::StatementObjection && item.principal == principal)
        .unwrap();
    assert!(notice.remedy.contains("only the identity authority"));
    assert!(notice.remedy.contains(&pending.to_string()));
    assert!(!notice.remedy.contains("controller object"));
    reported(
        a.call::<ops::IdentityVeto>(&IdentityVetoRequest {
            proposal: pending,
            recovery: None,
        })
        .await,
        Outcome::PolicyDenied,
    );
    // The org's identity authority vetoes it.
    api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::AuthorityVeto {
            principal,
            proposal: pending,
        }))
        .await,
    );
    let view = api::completed(
        a.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    );
    assert!(view.pending.is_empty());
    assert_eq!(view.controller_set.decode().unwrap(), set);
    a.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_identity_authority_re_establishes_a_contested_controller_set() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let now = f.members[0].endpoint().now();
    let replacement =
        |version| rtk_proto::ControllerSet::new(version, vec![new_controller(83)], 1, 1).unwrap();
    // Nothing is contested yet: there is nothing to re-establish.
    reported(
        a.call::<ops::Enroll>(&enroll(EnrollLink::Reestablish {
            principal,
            controller_set: Rce::new(&replacement(2)).unwrap(),
        }))
        .await,
        Outcome::PolicyDenied,
    );

    // A thief holding one controller key and the holder of the other each propose a change and
    // veto the other's (§12.9 contested changes).
    let thief = one_key_change(
        principal,
        &f.working,
        ControllerSetChange::AddKey(new_controller(84)),
        now,
    );
    let holder = one_key_change(
        principal,
        &f.recovery,
        ControllerSetChange::AddKey(new_controller(85)),
        now,
    );
    let digest = |request: &ControllerStatementRequest| {
        request.statement.decode().unwrap().digest().unwrap()
    };
    for change in [&thief, &holder] {
        proposed(
            a.call::<ops::ControllerChange>(change).await,
            Outcome::DurablyQueued,
        );
    }
    for (change, signer) in [(&thief, &f.recovery), (&holder, &f.working)] {
        reported(
            a.call::<ops::ControllerVeto>(&signed_statement(
                principal,
                ControllerStatementBody::Veto {
                    change: digest(change),
                },
                &[signer],
                now,
            ))
            .await,
            Outcome::DurablyQueued,
        );
    }
    let state = f.members[0].endpoint().identity_state().await.unwrap();
    assert!(state.contested());

    // Only the identity authority re-establishes it, to a later version, in an objection window
    // the principal's members see.
    reported(
        a.call::<ops::Enroll>(&enroll(EnrollLink::Reestablish {
            principal,
            controller_set: Rce::new(&replacement(1)).unwrap(),
        }))
        .await,
        Outcome::Malformed,
    );
    let reestablished = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::Reestablish {
            principal,
            controller_set: Rce::new(&replacement(2)).unwrap(),
        }))
        .await,
    );
    let state = f.members[0].endpoint().identity_state().await.unwrap();
    let record = state.recoveries.last().unwrap();
    assert_eq!(
        reestablished.proposal,
        Some(rtk_sdk::proposal_id(
            &record.event.as_ref().unwrap().digest().unwrap()
        ))
    );
    assert!(matches!(
        record.state,
        rtk_identity::RecoveryState::WindowOpen { .. }
    ));
    assert_eq!(
        rtk_identity::member_visible_text_named(
            record.event.as_ref().unwrap(),
            "Alice",
            Some("Acme")
        ),
        "Alice's controller set was re-established by Acme after a contested change."
    );
    assert!(state.contested(), "it takes effect only after its window");
    until(async || {
        f.members[1]
            .endpoint()
            .identity_events(principal)
            .await
            .is_ok_and(|state| {
                state.recoveries.iter().any(|record| {
                    record.announcement.statement.kind
                        == rtk_identity::RecoveryEventKind::ControllerSetReestablished
                })
            })
    })
    .await;
    a.close().await;
    f.close().await;
}

/// Call `request` on `api` until the daemon's sequencer session, outlived by a clock that
/// jumped, is back and the call completes.
async fn completes<O: rtk_api::Operation>(api: &api::Api, request: &O::Request) -> O::Result
where
    O::Result: std::fmt::Debug,
{
    tokio::time::timeout(WAIT, async {
        loop {
            let response = api.call::<O>(request).await;
            if let Reply::Completed { .. } = &response.reply {
                return api::completed(response);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_established_controller_set_takes_effect_after_its_window_and_reaches_kt() {
    let daemon = Clocked::start().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let now = daemon.runtime.endpoint().now();
    // Two changes, each signed by one key, veto each other: the set is contested.
    let thief = one_key_change(
        principal,
        &daemon.working,
        ControllerSetChange::AddKey(new_controller(86)),
        now,
    );
    let holder = one_key_change(
        principal,
        &daemon.recovery,
        ControllerSetChange::AddKey(new_controller(87)),
        now,
    );
    for change in [&thief, &holder] {
        proposed(
            a.call::<ops::ControllerChange>(change).await,
            Outcome::DurablyQueued,
        );
    }
    for (change, signer) in [(&thief, &daemon.recovery), (&holder, &daemon.working)] {
        reported(
            a.call::<ops::ControllerVeto>(&signed_statement(
                principal,
                ControllerStatementBody::Veto {
                    change: change.statement.decode().unwrap().digest().unwrap(),
                },
                &[signer],
                now,
            ))
            .await,
            Outcome::DurablyQueued,
        );
    }
    assert!(
        daemon
            .runtime
            .endpoint()
            .identity_state()
            .await
            .unwrap()
            .contested()
    );

    // The org's identity authority re-establishes it; its window passes unvetoed.
    let set = rtk_proto::ControllerSet::new(2, vec![new_controller(88)], 1, 1).unwrap();
    api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::Reestablish {
            principal,
            controller_set: Rce::new(&set).unwrap(),
        }))
        .await,
    );
    daemon.clock.advance(DurationMs::from_hours(72));
    daemon.clock.advance(DurationMs::from_mins(1));
    tokio::time::timeout(WAIT, async {
        while rtkd_core::identity::maintain_with(
            daemon.runtime.endpoint(),
            &daemon.client,
            Some(&daemon.authority),
        )
        .await
        .is_err()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let state = daemon.runtime.endpoint().identity_state().await.unwrap();
    assert!(!state.contested());
    assert_eq!(state.controller_set.as_ref(), Some(&set));
    let kt: KtCurrent = daemon
        .client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    assert_eq!(kt.entry.unwrap().controller_set, Some(set));
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

#[test]
fn a_re_issued_principal_enrolls_after_an_unvetoed_window_without_continuity() {
    reissue(Reissue::Open);
}

#[test]
fn reissue_survives_a_cut_after_submission_and_expiry_of_the_unclaimed_ticket() {
    reissue(Reissue::LostReply);
}

#[test]
fn reissue_survives_restoring_the_authority_during_the_window() {
    reissue(Reissue::Restore);
}

#[test]
fn reissue_does_not_enroll_a_replacement_already_logged_since_the_copy() {
    reissue(Reissue::AlreadyLogged);
}

#[test]
fn reissue_cannot_be_claimed_after_expulsion() {
    reissue(Reissue::Expelled);
}

#[test]
fn reissue_checks_expulsion_after_showing_the_first_device_ceremony() {
    reissue(Reissue::DuringCeremony);
}

#[test]
fn reissue_restore_never_reuses_an_expelled_replacement() {
    reissue(Reissue::Ended);
}

#[test]
fn reissue_requested_after_the_backup_can_finish_after_restore() {
    reissue(Reissue::AfterBackup);
}

#[test]
fn reissue_started_and_redeemed_since_backup_cannot_be_repeated() {
    reissue(Reissue::AfterBackupUsed);
}

async fn expel(daemon: &Clocked, a: &api::Api, principal: PrincipalId) {
    daemon.declare_separated().await;
    let proposal = proposed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::Expel {
            principal,
            with_agents: false,
            stolen_since: None,
            keep_principal: false,
        }))
        .await,
        Outcome::CeremonyRequired,
    );
    in_force(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(
                confirmation(a, daemon.runtime.endpoint(), &daemon.device, proposal).await,
            ),
            proposal,
        })
        .await,
    );
    let kt: KtCurrent = daemon
        .client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    assert!(kt.entry.unwrap().devices.is_empty());
}

impl Clocked {
    fn backup(&self) {
        let dir = self.dir.path();
        rusqlite::Connection::open(dir.join("endpoint.db"))
            .unwrap()
            .execute("VACUUM INTO ?1", [dir.join("backup.db").to_str().unwrap()])
            .unwrap();
    }

    // Restore the authority from its older database, retaining the broker's complete log.
    async fn restore(self, a: api::Api) -> (Self, api::Api, usize) {
        a.close().await;
        let daemon = self
            .restart_with(|dir| {
                for name in ["endpoint.db-wal", "endpoint.db-shm"] {
                    let path = dir.join(name);
                    if path.exists() {
                        std::fs::remove_file(path).unwrap();
                    }
                }
                std::fs::rename(dir.join("backup.db"), dir.join("endpoint.db")).unwrap();
            })
            .await;
        let config =
            rtk_broker::BrokerConfig::load(&daemon.dir.path().join("broker/broker.toml")).unwrap();
        let logged = rtk_broker::logged_principals(&config).unwrap();
        let unknown = daemon
            .runtime
            .endpoint()
            .resume_from_copy(logged)
            .await
            .unwrap();
        daemon.read_feeds().await;
        let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
        (daemon, a, unknown)
    }
}

#[test]
fn members_wait_for_the_expelled_members_journal_after_restore() {
    reissue(Reissue::Roster);
}

#[test]
fn members_wait_for_an_unmet_member_until_expelled() {
    reissue(Reissue::Unmet);
}

enum Reissue {
    Roster,
    Unmet,
    Expelled,
    DuringCeremony,
    Ended,
    AfterBackup,
    AfterBackupUsed,
    Open,
    LostReply,
    Restore,
    AlreadyLogged,
}

// Run the full enrollment and restore journey with the daemon's debug-build stack.
fn reissue(case: Reissue) {
    std::thread::Builder::new()
        .stack_size(rtk_env::STACK)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(rtk_env::STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(run_reissue(case));
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

async fn run_reissue(case: Reissue) {
    let interrupted = matches!(case, Reissue::LostReply);
    use rtk_crypto::X25519Secret;
    let daemon = Clocked::start().await;
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let controllers = |seed| {
        rtk_proto::ControllerSet::new(
            1,
            vec![new_controller(seed), new_controller(seed + 1)],
            1,
            2,
        )
        .unwrap()
    };
    // Enroll `endpoint` with a ticket this daemon, the org's identity authority, issued.
    let enroll_with = async |endpoint: &rtk_sdk::Endpoint,
                             grant: &rtk_identity::TicketGrant,
                             native: &X25519Secret,
                             seed| {
        let token = rtk_crypto::hpke_open(
            native,
            rtk_identity::TICKET_GRANT_CONTEXT,
            &grant.ticket.id.0,
            &grant.sealed_token,
        )
        .unwrap();
        let rtk_sdk::TicketPresented::Presentation(presentation) = endpoint
            .present_enrollment_ticket(
                rtk_codec::from_slice(&rtk_codec::to_vec(&grant.ticket).unwrap()).unwrap(),
                controllers(seed),
                None,
                None,
                None,
            )
            .await
            .unwrap()
        else {
            panic!("an agent's ticket presents at once")
        };
        let claim = rtk_identity::TicketClaim {
            sealed_token: rtk_crypto::hpke_seal(
                &grant.claim_key,
                rtk_identity::TICKET_CLAIM_CONTEXT,
                &presentation.digest().unwrap(),
                &token,
            )
            .unwrap(),
            presentation: *presentation,
        };
        enroll(EnrollLink::RedeemTicket {
            claim: Rce::new(&claim).unwrap(),
        })
    };

    // An agent enrolled by ticket; then every device of it is lost.
    let native = X25519Secret::generate(&mut rand_core::OsRng);
    let grant = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::IssueTicket {
            recipient: native.public_key().to_bytes(),
            principal: TicketPrincipal::Agent,
            lifetime: None,
            may_add_agents: false,
        }))
        .await,
    )
    .ticket
    .unwrap()
    .decode()
    .unwrap();
    let previous = grant.ticket.principal.unwrap();
    if matches!(case, Reissue::Unmet) {
        daemon.backup();
    }
    let (old_dir, old) = daemon.device(93).await;
    let approval = api::completed(
        a.call::<ops::Enroll>(&enroll_with(&old, &grant, &native, 101).await)
            .await,
    )
    .approval
    .unwrap()
    .decode()
    .unwrap();
    old.install_link(approval).await.unwrap();
    drop((old, old_dir));
    if matches!(case, Reissue::Roster | Reissue::Unmet) {
        let known = matches!(case, Reissue::Roster);
        let page = PageRequest::default();
        let endpoint = daemon.runtime.endpoint();
        assert_eq!(
            api::completed(a.call::<ops::OrgRootMembers>(&page).await)
                .items
                .len(),
            2
        );
        endpoint.open_expulsion(previous).await.unwrap();
        reported(
            a.call::<ops::OrgRootMembers>(&page).await,
            Outcome::PolicyInputStale,
        );
        endpoint.close_expulsion(previous).await.unwrap();
        if known {
            daemon.backup();
            expel(&daemon, &a, previous).await;
        }
        let (daemon, a, unknown) = daemon.restore(a).await;
        assert_eq!(unknown, usize::from(!known));
        reported(
            a.call::<ops::OrgRootMembers>(&page).await,
            Outcome::PolicyInputStale,
        );
        if !known {
            expel(&daemon, &a, previous).await;
        }
        maintain_clocked(&daemon).await;
        let members = api::completed(a.call::<ops::OrgRootMembers>(&page).await);
        assert_eq!(members.items.len(), 1);
        assert_eq!(members.items[0].principal, daemon.runtime.principal());
        a.close().await;
        drop(daemon.runtime);
        daemon.broker.shutdown().await;
        return;
    }

    // The authority's re-identification procedure re-issues it: the new principal's ticket
    // redeems only once the re-issuance stood unvetoed through its window.
    let operator = X25519Secret::generate(&mut rand_core::OsRng);
    if matches!(case, Reissue::AfterBackup | Reissue::AfterBackupUsed) {
        daemon.backup();
    }
    let request = enroll(EnrollLink::Reissue {
        principal: previous,
        recipient: operator.public_key().to_bytes(),
        kind: if matches!(case, Reissue::DuringCeremony) {
            TicketPrincipal::Human
        } else {
            TicketPrincipal::Agent
        },
    });
    let (daemon, a) = if interrupted {
        let cut = format!("reissue.submitted.{previous}");
        rtk_env::failpoints::set(&cut, rtk_env::failpoints::Action::Error);
        // Neither the reply nor the recipient key survived. No ticket is available to cancel.
        let lost = enroll(EnrollLink::Reissue {
            principal: previous,
            recipient: X25519Secret::generate(&mut rand_core::OsRng)
                .public_key()
                .to_bytes(),
            kind: TicketPrincipal::Agent,
        });
        let response = a.call::<ops::Enroll>(&lost).await;
        rtk_env::failpoints::remove(&cut);
        reported(response, Outcome::Failed);
        let state = daemon
            .runtime
            .endpoint()
            .identity_events(previous)
            .await
            .unwrap();
        assert_eq!(state.recoveries.len(), 1);
        assert!(matches!(
            state.recoveries[0].state,
            rtk_identity::RecoveryState::WindowOpen { .. }
        ));
        a.close().await;
        let daemon = daemon.restart().await;
        let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
        daemon.clock.advance(DurationMs::from_hours(73));
        daemon.read_feeds().await;
        (daemon, a)
    } else {
        (daemon, a)
    };
    let reissued = api::completed(a.call::<ops::Enroll>(&request).await);
    let proposal = reissued.proposal.unwrap();
    if matches!(case, Reissue::Open) {
        daemon.declare_separated().await;
        let ack: EnrollRequest = serde_json::from_value(serde_json::json!({
            "new_device": false, "display_name": "untrusted caller text",
            "link": {"step": "acknowledge-reissue", "principal": previous, "event": proposal}
        }))
        .unwrap();
        let decision = proposed(a.call::<ops::Enroll>(&ack).await, Outcome::CeremonyRequired);
        assert_ne!(decision, proposal);
        let endpoint = daemon.runtime.endpoint();
        let rendered = endpoint.proposal(decision).await.unwrap();
        assert_eq!(
            rendered.proposal.class,
            rtk_proto::CeremonyClass::AcknowledgeReissue
        );
        assert!(
            rendered
                .text
                .contains("There is no cryptographic continuity.")
        );
        assert!(rendered.text.contains(&previous.to_string()));
        assert!(!rendered.text.contains("untrusted caller text"));

        let signed = confirmation(&a, endpoint, &daemon.device, decision).await;
        let mut shell = signed.decode().unwrap().statement;
        shell.channel = rtk_proto::CeremonyChannel::SharedShell;
        reported(
            a.call::<ops::Confirm>(&ConfirmRequest {
                secret_grants: vec![],
                confirmation: Some(
                    Rce::new(&Signed::sign(shell, &daemon.device).unwrap()).unwrap(),
                ),
                proposal: decision,
            })
            .await,
            Outcome::SeparationRequired,
        );
        assert_eq!(
            proposed(a.call::<ops::Enroll>(&ack).await, Outcome::CeremonyRequired),
            decision
        );
        in_force(
            a.call::<ops::Confirm>(&ConfirmRequest {
                secret_grants: vec![],
                confirmation: Some(signed),
                proposal: decision,
            })
            .await,
        );
        assert!(endpoint.proposal(decision).await.is_err());
        let seen = api::completed(a.call::<ops::Enroll>(&ack).await);
        assert!(seen.note.unwrap().contains("acknowledged"));
        assert!(matches!(
            endpoint.identity_events(previous).await.unwrap().recoveries[0].state,
            rtk_identity::RecoveryState::WindowOpen { .. }
        ));
    }
    let grant = reissued.ticket.unwrap().decode().unwrap();
    let principal = grant.ticket.principal.unwrap();
    let (reserved_for, signed) = daemon
        .runtime
        .endpoint()
        .reissued_by(grant.ticket.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reserved_for, previous);
    let home = signed.statement.replacement.unwrap();
    assert_eq!(
        rtk_proto::PrincipalCredential::id_for_home(grant.ticket.org, home),
        principal
    );
    daemon.clock.advance(DurationMs::from_mins(1));
    let repeated = api::completed(a.call::<ops::Enroll>(&request).await);
    assert_eq!(repeated.proposal, Some(proposal));
    assert!(repeated.ticket.unwrap().decode().unwrap() == grant);
    if matches!(case, Reissue::DuringCeremony) {
        use identity::{ORIGIN, RP_ID};
        let keys = Arc::new(rtk_crypto::MemoryKeyStore::new());
        let (_dir, device) = daemon.device_with_store(94, keys.clone()).await;
        for endpoint in [daemon.runtime.endpoint(), &device] {
            rtkd_core::identity::install_webauthn(
                endpoint,
                rtk_crypto::WebAuthnRelyingParty::new(RP_ID, ORIGIN).unwrap(),
            )
            .unwrap();
        }
        daemon.clock.advance(DurationMs::from_hours(72));
        daemon.read_feeds().await;
        let handoff = rtk_sdk::TicketHandoff::open(grant, &operator).unwrap();
        let present = async |confirmation, authentication| {
            device
                .present_enrollment_ticket(
                    rtk_codec::from_slice(&rtk_codec::to_vec(&handoff.ticket).unwrap()).unwrap(),
                    controllers(103),
                    Some(operator.public_key()),
                    confirmation,
                    authentication,
                )
                .await
                .unwrap()
        };
        let rtk_sdk::TicketPresented::Ceremony(id) = present(None, None).await else {
            panic!("expected ceremony")
        };
        let view = device.proposal(id).await.unwrap();
        expel(&daemon, &a, previous).await;
        let (confirmation, auth) = confirm_enrollment(&device, &keys, view);
        let rtk_sdk::TicketPresented::Presentation(presentation) =
            present(Some(confirmation), Some(auth)).await
        else {
            panic!("expected presentation")
        };
        let claim = handoff.bearer.claim(*presentation).unwrap();
        let result = a
            .call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
                claim: Rce::new(&claim).unwrap(),
            }))
            .await;
        assert_eq!(result.reply.outcome(), Some(&Outcome::PolicyDenied));
        a.close().await;
        drop(daemon.runtime);
        daemon.broker.shutdown().await;
        return;
    }
    if matches!(case, Reissue::Expelled) {
        expel(&daemon, &a, previous).await;
        daemon.clock.advance(DurationMs::from_hours(72));
        daemon.read_feeds().await;
    }
    // A mistaken kind or a lost recipient must not cost the replacement its marking.
    let (_new_dir, new) = daemon.device(94).await;
    let old_claim = enroll_with(&new, &grant, &operator, 103).await;
    if matches!(case, Reissue::Expelled) {
        let result = a.call::<ops::Enroll>(&old_claim).await;
        assert_eq!(result.reply.outcome(), Some(&Outcome::PolicyDenied));
        a.close().await;
        drop(daemon.runtime);
        daemon.broker.shutdown().await;
        return;
    }
    if matches!(case, Reissue::Ended | Reissue::AfterBackupUsed) {
        if matches!(case, Reissue::Ended) {
            daemon.backup();
        }
        daemon.clock.advance(DurationMs::from_hours(72));
        let approval = completes::<ops::Enroll>(&a, &old_claim)
            .await
            .approval
            .unwrap()
            .decode()
            .unwrap();
        new.install_link(approval).await.unwrap();
        if matches!(case, Reissue::Ended) {
            expel(&daemon, &a, principal).await;
        }
        let (daemon, a, unknown) = daemon.restore(a).await;
        assert_eq!(
            unknown,
            usize::from(matches!(case, Reissue::AfterBackupUsed))
        );
        let result = a.call::<ops::Enroll>(&request).await;
        assert_eq!(result.reply.outcome(), Some(&Outcome::PolicyDenied));
        a.close().await;
        drop(daemon.runtime);
        daemon.broker.shutdown().await;
        return;
    }
    if matches!(case, Reissue::AlreadyLogged) {
        // The copy predates redemption but the complete transparency log does not.
        daemon.clock.advance(DurationMs::from_hours(73));
        daemon
            .runtime
            .endpoint()
            .resume_from_copy([(previous, false), (principal, true)].into())
            .await
            .unwrap();
        daemon.read_feeds().await;
        reported(a.call::<ops::Enroll>(&request).await, Outcome::PolicyDenied);
        reported(
            a.call::<ops::Enroll>(&old_claim).await,
            Outcome::NotAdmitted,
        );
        a.close().await;
        drop(daemon.runtime);
        daemon.broker.shutdown().await;
        return;
    }
    let (daemon, a, redeem) = if matches!(case, Reissue::AfterBackup) {
        let (daemon, a, unknown) = daemon.restore(a).await;
        assert_eq!(unknown, 0);
        let result = a.call::<ops::Enroll>(&old_claim).await;
        let Reply::Reported {
            outcome: Outcome::NotAdmitted,
            reason,
            ..
        } = result.reply
        else {
            panic!("the old ticket must be refused");
        };
        let resumed = a.call::<ops::Enroll>(&request).await;
        assert_eq!(resumed.reply.outcome(), None);
        assert!(reason.is_some_and(|text| text.contains("re-issue")));
        let resumed = api::completed(resumed);
        assert_eq!(resumed.proposal, Some(proposal));
        let replacement = resumed.ticket.unwrap().decode().unwrap();
        assert_ne!(replacement.ticket.id, grant.ticket.id);
        assert_eq!(replacement.ticket.principal, Some(principal));
        let redeem = enroll_with(&new, &replacement, &operator, 103).await;
        daemon.clock.advance(DurationMs::from_mins(72 * 60 - 2));
        daemon.read_feeds().await;
        reported(a.call::<ops::Enroll>(&redeem).await, Outcome::PolicyDenied);
        daemon.clock.advance(DurationMs::from_mins(1));
        (daemon, a, redeem)
    } else {
        if matches!(case, Reissue::Restore) {
            daemon
                .runtime
                .endpoint()
                .resume_from_copy([(previous, true)].into())
                .await
                .unwrap();
            reported(
                a.call::<ops::Enroll>(&old_claim).await,
                Outcome::NotAdmitted,
            );
            let restored = api::completed(a.call::<ops::Enroll>(&request).await);
            assert_eq!(restored.proposal, Some(proposal));
            let restored = restored.ticket.unwrap().decode().unwrap();
            assert_ne!(restored.ticket.id, grant.ticket.id);
            assert_eq!(restored.ticket.principal, Some(principal));
        } else {
            let corrected = api::completed(
                a.call::<ops::Enroll>(&enroll(EnrollLink::Reissue {
                    principal: previous,
                    recipient: operator.public_key().to_bytes(),
                    kind: TicketPrincipal::Human,
                }))
                .await,
            );
            assert_eq!(corrected.proposal, Some(proposal));
            let corrected = corrected.ticket.unwrap().decode().unwrap();
            assert_eq!(
                corrected.ticket.mode,
                rtk_identity::EnrollmentMode::HumanFirstDevice
            );
            assert_eq!(corrected.ticket.principal, Some(principal));
            reported(
                a.call::<ops::Enroll>(&old_claim).await,
                Outcome::NotAdmitted,
            );
        }
        let new_operator = X25519Secret::generate(&mut rand_core::OsRng);
        let redirect = enroll(EnrollLink::Reissue {
            principal: previous,
            recipient: new_operator.public_key().to_bytes(),
            kind: TicketPrincipal::Agent,
        });
        let redirected = api::completed(a.call::<ops::Enroll>(&redirect).await);
        assert_eq!(redirected.proposal, Some(proposal));
        let grant = redirected.ticket.unwrap().decode().unwrap();
        assert_eq!(grant.ticket.principal, Some(principal));
        let old_claim = enroll_with(&new, &grant, &new_operator, 103).await;
        let cancellation = api::completed(
            a.call::<ops::Enroll>(&enroll(EnrollLink::CancelTicket {
                ticket: Rce::new(&grant.ticket).unwrap(),
            }))
            .await,
        );
        assert!(cancellation.note.unwrap().contains("re-issue"));
        let replaced = api::completed(a.call::<ops::Enroll>(&redirect).await);
        assert_eq!(replaced.proposal, Some(proposal));
        let grant = replaced.ticket.unwrap().decode().unwrap();
        assert_eq!(grant.ticket.principal, Some(principal));
        reported(
            a.call::<ops::Enroll>(&old_claim).await,
            Outcome::NotAdmitted,
        );
        let redeem = enroll_with(&new, &grant, &new_operator, 103).await;
        let redeem = if interrupted {
            daemon.clock.advance(DurationMs::from_hours(24));
            let replacement = completes::<ops::Enroll>(&a, &redirect).await;
            assert_eq!(replacement.proposal, Some(proposal));
            let renewed = replacement.ticket.unwrap().decode().unwrap();
            assert_ne!(renewed.ticket.id, grant.ticket.id);
            assert_eq!(renewed.ticket.principal, Some(principal));
            reported(a.call::<ops::Enroll>(&redeem).await, Outcome::NotAdmitted);
            enroll_with(&new, &renewed, &new_operator, 103).await
        } else {
            reported(a.call::<ops::Enroll>(&redeem).await, Outcome::PolicyDenied);
            daemon.clock.advance(DurationMs::from_hours(72));
            redeem
        };
        (daemon, a, redeem)
    };
    let original = daemon
        .runtime
        .endpoint()
        .identity_events(previous)
        .await
        .unwrap();
    assert_eq!(original.recoveries.len(), 1);
    assert!(matches!(
        original.recoveries[0].state,
        rtk_identity::RecoveryState::Applied { .. }
    ));
    let approval = completes::<ops::Enroll>(&a, &redeem)
        .await
        .approval
        .unwrap()
        .decode()
        .unwrap();
    assert_eq!(approval.credential.statement.principal_id, principal);
    approval.credential.statement.require_home().unwrap();
    assert_ne!(principal, previous);

    // A lost redemption reply must not restart the marked principal's own window.
    daemon.clock.advance(DurationMs::from_mins(1));
    let repeated = completes::<ops::Enroll>(&a, &redeem).await;
    assert!(repeated.approval.unwrap().decode().unwrap() == approval);

    // The replaced identity has ended: no device authenticates as it any more.
    let kt: KtCurrent = daemon
        .client
        .request(
            &KtRead {
                principal: previous,
            },
            REQUEST,
        )
        .await
        .unwrap();
    assert!(kt.entry.unwrap().devices.is_empty());
    // The new principal carries the re-issuance, without continuity, in an objection window of
    // its own that withholds its high-risk rights.
    let state = daemon
        .runtime
        .endpoint()
        .identity_events(principal)
        .await
        .unwrap();
    assert_eq!(state.recoveries.len(), 1);
    let record = state.recoveries.last().unwrap();
    assert!(matches!(
        record.state,
        rtk_identity::RecoveryState::WindowOpen { .. }
    ));
    let event = record.event.as_ref().unwrap();
    assert_eq!(event.device, Some(new.device()));
    assert_eq!(
        event.principal_marking().unwrap().text(),
        "reissued — no continuity"
    );
    assert_eq!(approval.credential.statement.home_nonce, Some(home));
    assert_eq!(
        serde_json::to_value(&approval.credential.statement).unwrap()["reissued"],
        true,
        "a prospective member must carry the no-continuity mark before sharing a space"
    );
    new.install_link(approval).await.unwrap();
    assert_eq!(
        new.identity()
            .await
            .unwrap()
            .credential
            .statement
            .principal_id,
        principal
    );

    // The end is terminal: the authority's routine maintenance keeps the replaced identity
    // closed, also after the authority restarts, and nothing is done for it any more.
    let closed = async |daemon: &Clocked| {
        rtkd_core::identity::maintain(&daemon.runtime)
            .await
            .unwrap();
        let kt: KtCurrent = daemon
            .client
            .request(
                &KtRead {
                    principal: previous,
                },
                REQUEST,
            )
            .await
            .unwrap();
        kt.entry.unwrap().devices.is_empty()
    };
    assert!(closed(&daemon).await);
    reported(
        a.call::<ops::Enroll>(&enroll(EnrollLink::Reissue {
            principal: previous,
            recipient: operator.public_key().to_bytes(),
            kind: TicketPrincipal::Agent,
        }))
        .await,
        Outcome::PolicyDenied,
    );
    a.close().await;
    let daemon = daemon.restart().await;
    assert!(closed(&daemon).await);
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// PRD §4.1, §4.6: a principal whose credential carries no controller set (§4.1 attaches one for
/// agents and services) still goes through recovery: its re-issuance is journaled and shown under
/// a proposal, its own device reads it and carries it into its spaces, where a member withholds
/// its high-risk rights while the window runs, and its device vetoes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_principal_without_a_controller_set_sees_and_vetoes_its_re_issuance() {
    use rtk_crypto::X25519Secret;
    let f = Fixture::new().await;
    let (target, device) = (f.members[1].principal(), f.members[1].device());
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    // A third member joins the principal's space and hears from it there.
    admit(
        &f.members[0],
        &f.members[2],
        f.space,
        f.members[2].principal(),
    )
    .await;
    say(&b, f.space, "the third member hears this", 1).await;
    heard(&c, f.space, "the third member hears this").await;
    // The org's identity authority renews that principal's credential as a human's, without a
    // controller set; its device and every member record it.
    let (_, authority) = f
        .shared_keys
        .iter()
        .find(|(name, _)| *name == "daemon-identity-authority")
        .unwrap();
    let identity = f.members[1].endpoint().identity().await.unwrap();
    let mut credential = identity.credential.statement.clone();
    credential.kind = rtk_proto::PrincipalKind::Human;
    credential.controller_set = None;
    let credential = Signed::sign(credential, authority).unwrap();
    f.members[1]
        .endpoint()
        .install_identity(rtk_sdk::Identity {
            credential: credential.clone(),
            ..identity
        })
        .await
        .unwrap();
    let mut facts = f.members[1]
        .endpoint()
        .identity_facts(target)
        .await
        .unwrap();
    facts.credential = credential;
    for member in &f.members {
        member
            .endpoint()
            .record_principal(facts.clone())
            .await
            .unwrap();
    }

    // The authority re-issues it: journaled and shown under a proposal.
    let operator = X25519Secret::generate(&mut rand_core::OsRng);
    let proposal = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::Reissue {
            principal: target,
            recipient: operator.public_key().to_bytes(),
            kind: TicketPrincipal::Human,
        }))
        .await,
    )
    .proposal
    .unwrap();
    // Its device reads it from its journal and carries it into its spaces; the third member
    // withholds the principal's high-risk rights while its window runs.
    rtkd_core::identity::maintain(&f.members[1]).await.unwrap();
    let state = f.members[1].endpoint().identity_state().await.unwrap();
    assert_eq!(state.controller_set, None);
    assert!(matches!(
        state.recoveries.as_slice(),
        [record] if matches!(record.state, rtk_identity::RecoveryState::WindowOpen { .. })
    ));
    until(async || {
        f.members[2]
            .endpoint()
            .high_risk_withheld(target, device)
            .await
            .unwrap()
    })
    .await;

    // Its device vetoes it, and the members of its spaces restore its rights.
    reported(
        b.call::<ops::IdentityVeto>(&IdentityVetoRequest {
            proposal,
            recovery: None,
        })
        .await,
        Outcome::DurablyQueued,
    );
    let state = f.members[1].endpoint().identity_state().await.unwrap();
    assert_eq!(
        state.recoveries.last().unwrap().state,
        rtk_identity::RecoveryState::Vetoed
    );
    until(async || {
        !f.members[2]
            .endpoint()
            .high_risk_withheld(target, device)
            .await
            .unwrap()
    })
    .await;
    a.close().await;
    b.close().await;
    c.close().await;
    f.close().await;
}

/// PRD §4.6, §12.9: a principal's identity event reaches every space it belongs to, also the
/// re-issuance of a principal that lost every device and has none left to broadcast it. The
/// identity authority journals the re-issuance in the principal's identity journal, and every
/// member of every space of the principal reads that journal through the space it shares with
/// the principal, in its own maintenance and holding no authority key: a member of the
/// authority's space, a member of another space of the principal the authority is not in, and a
/// fifth principal whose space holds only it and the principal, which no other member could
/// carry the event into. Each sees the re-issuance while its window is open and before any
/// device of the principal is readmitted, and withholds the principal's high-risk rights.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_issuance_of_a_principal_with_no_device_left_reaches_its_spaces() {
    use rtk_crypto::X25519Secret;
    let mut f = Fixture::with_members(5).await;
    let (target, device) = (f.members[1].principal(), f.members[1].device());
    // The authority's space holds the target and a member; the member's own space holds the
    // target and a fourth principal, not the authority; a fifth principal shares a third space
    // with the target alone, which no other principal is a member of.
    admit(
        &f.members[0],
        &f.members[2],
        f.space,
        f.members[2].principal(),
    )
    .await;
    let new_space = async |owner: &EndpointRuntime| {
        let space = owner
            .endpoint()
            .create_space(
                rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        owner.publish_space(space).await.unwrap();
        space
    };
    let other = new_space(&f.members[2]).await;
    admit(&f.members[2], &f.members[1], other, target).await;
    admit(
        &f.members[2],
        &f.members[3],
        other,
        f.members[3].principal(),
    )
    .await;
    let apart = new_space(&f.members[4]).await;
    admit(&f.members[4], &f.members[1], apart, target).await;

    // Every device of the target is lost.
    let placeholder = f.members[0].clone();
    drop(std::mem::replace(&mut f.members[1], placeholder));

    // The authority re-issues it.
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let operator = X25519Secret::generate(&mut rand_core::OsRng);
    api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::Reissue {
            principal: target,
            recipient: operator.public_key().to_bytes(),
            kind: TicketPrincipal::Agent,
        }))
        .await,
    );
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    // Every member of every space the target belongs to learns of it in its own maintenance,
    // holding no org key, while the window is open and before any readmission, and withholds
    // the target's high-risk rights.
    for member in [&f.members[2], &f.members[3], &f.members[4]] {
        let client = member.sequencer().await.unwrap();
        until(async || {
            rtkd_core::identity::maintain_with(member.endpoint(), &client, None)
                .await
                .unwrap();
            member
                .endpoint()
                .high_risk_withheld(target, device)
                .await
                .unwrap()
        })
        .await;
        let state = member.endpoint().identity_events(target).await.unwrap();
        assert!(matches!(
            state.recoveries.as_slice(),
            [record] if matches!(record.state, rtk_identity::RecoveryState::WindowOpen { .. })
        ));
    }
    a.close().await;
    f.close().await;
}

/// Send `text` in `space` through a daemon's local API.
async fn say(api: &api::Api, space: rtk_types::SpaceId, text: &str, key: u8) {
    assert!(matches!(
        api.call::<ops::MessageSend>(&MessageSendRequest {
            space,
            thread: None,
            text: text.into(),
            idempotency_key: rtk_types::RequestId::from_bytes([key; 16]),
            reply_to: None,
            automatic: None,
            quote: None,
            mentions: vec![],
            role_mentions: Vec::new(),
            refs: vec![],
            attachments: vec![],
            wake: rtk_types::WakeLevel::None,
            wake_targets: vec![],
            retention: None,
            burn: None,
            derivative_policy: None,
        })
        .await
        .reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
}

/// Wait until a daemon finds `text` in `space`.
async fn heard(api: &api::Api, space: rtk_types::SpaceId, text: &str) {
    let search = SearchRequest {
        space: Some(space),
        query: text.into(),
        page: PageRequest {
            space: Some(space),
            cursor: None,
            limit: 10,
        },
    };
    until(async || {
        !api::completed(api.call::<ops::MessageSearch>(&search).await)
            .items
            .is_empty()
    })
    .await;
}

/// §4.5: a device rotates its key. Its current key signs the new one; every space it belongs to
/// takes the new key into the device's leaf, and members are shown the rotation as a low-key
/// event; the rotation is journaled and KT lists the device's certificate with the new key, no
/// longer the old one. The device goes on with the new key, also after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_rotates_its_key_through_its_spaces_and_kt() {
    let mut f = Fixture::new().await;
    let principal = f.members[0].principal();
    let device = f.members[0].device();
    let old = f.devices[0].verifying_key();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    say(&a, f.space, "said before the rotation", 1).await;
    heard(&b, f.space, "said before the rotation").await;

    // Only the device that holds a key rotates it.
    reported(
        b.call::<ops::DeviceRotate>(&DeviceRequest { device }).await,
        Outcome::PolicyDenied,
    );
    let proposal = proposed(
        a.call::<ops::DeviceRotate>(&DeviceRequest { device }).await,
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
    let new = f.members[0].endpoint().device_key();
    assert_ne!(new, old, "the device acts with its new key");

    // KT lists the device's certificate naming the new key, which the old key does not match.
    let client = f.members[1].sequencer().await.unwrap();
    let current: KtCurrent = client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    let listed: Vec<_> = current
        .entry
        .unwrap()
        .devices
        .into_iter()
        .filter(|certificate| certificate.device == device)
        .collect();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].device_key, new);

    // The member was shown the rotation: the old key signed the new one.
    let rotations = f.members[1]
        .endpoint()
        .device_rotations(principal)
        .await
        .unwrap();
    assert_eq!(rotations.len(), 1);
    let rotation = &rotations[0];
    assert_eq!(
        (rotation.device, rotation.old_key, rotation.new_key),
        (device, old, new)
    );
    rotation.verify(principal).unwrap();
    let shown = rtk_identity::rotation_text(&principal.to_string(), rotation);
    let mut seen = false;
    for entry in f.members[1].endpoint().history(f.space).await.unwrap() {
        if entry.sender == principal
            && entry.kind == rtk_types::Kind::Control
            && let Reply::Completed { result } = b
                .call::<ops::MessageRead>(&MessageRequest {
                    message: entry.message,
                })
                .await
                .reply
        {
            seen |= result.text.as_deref() == Some(shown.as_str());
        }
    }
    assert!(seen, "the space shows the rotation as an event");

    // Both sides go on in the space: the rotated device's message and the member's.
    say(&a, f.space, "said with the new key", 2).await;
    heard(&b, f.space, "said with the new key").await;
    say(&b, f.space, "said to the rotated device", 3).await;
    heard(&a, f.space, "said to the rotated device").await;

    // Restarted, the device opens with its new key and goes on with it.
    a.close().await;
    let placeholder = f.members[2].clone();
    drop(std::mem::replace(&mut f.members[0], placeholder));
    let runtime = Arc::new(
        tokio::time::timeout(WAIT, async {
            loop {
                match EndpointRuntime::open(f.dirs[0].path()).await {
                    Ok(runtime) => break runtime,
                    // The stopped daemon's broker session lets go of the key store as its task
                    // winds down.
                    Err(error) if error.outcome() == Outcome::Failed => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Err(error) => panic!("reopening the rotated device: {error:?}"),
                }
            }
        })
        .await
        .unwrap(),
    );
    assert_eq!(runtime.endpoint().device_key(), new);
    support::synchronize(
        runtime.endpoint(),
        &f.broker_signer,
        &f.feeds,
        &f.dirs[0].path().join("broker").join("evidence.db"),
    )
    .await;
    support::connect(&runtime, &f.address).await;
    f.members[0] = runtime.clone();
    let a = api::Api::start(f.dirs[0].path(), runtime).await;
    say(&a, f.space, "said after a restart", 4).await;
    heard(&b, f.space, "said after a restart").await;
    a.close().await;
    b.close().await;
    f.close().await;
}

/// §4.5, §12.2 with §7.7: whoever signed a space's policy, its authority snapshots and its roles may
/// have rotated its device key since. The signatures stay what they were, and the signer's history
/// certifies both keys, so a device admitted afterwards takes the documents and is confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_is_admitted_after_the_policys_author_rotated_its_key() {
    let f = Fixture::new().await;
    let alice = f.members[0].endpoint();
    let (principal, device) = (f.members[0].principal(), f.members[0].device());
    let bob = &f.members[1];
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let old = alice.device_key();
    let base = alice.space_info(f.space).await.unwrap().policy_generation;
    let client = f.members[0].sequencer().await.unwrap();
    let (changed, generation) = alice
        .change_space_policy(
            f.space,
            base,
            rtk_sdk::space_management::PolicyChange {
                kt_max_staleness: Some(DurationMs::from_mins(50)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(changed, WAIT).await.unwrap();
    let mut rights = alice
        .authority_view(f.space, bob.principal())
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("call:join").unwrap());
    let snapshot = alice
        .publish_authority(
            f.space,
            bob.principal(),
            rtk_sdk::AuthorityRules {
                rights: Some(rights.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(snapshot, WAIT).await.unwrap();

    let proposal = proposed(
        a.call::<ops::DeviceRotate>(&DeviceRequest { device }).await,
        Outcome::CeremonyRequired,
    );
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation(&a, alice, &f.devices[0], proposal).await),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    assert_ne!(alice.device_key(), old);
    until(async || {
        bob.endpoint()
            .device_rotations(principal)
            .await
            .unwrap()
            .len()
            == 1
    })
    .await;

    let carol = &f.members[2];
    carol
        .endpoint()
        .record_principal(alice.identity_facts(principal).await.unwrap())
        .await
        .unwrap();
    admit(&f.members[0], carol, f.space, carol.principal()).await;
    let held = carol.endpoint().managed_policy(f.space).await.unwrap();
    assert_eq!(held.kt_max_staleness, DurationMs::from_mins(50));
    assert!(held.generation > generation);
    assert_eq!(
        carol
            .endpoint()
            .authority_view(f.space, bob.principal())
            .await
            .unwrap()
            .rights,
        rights
    );
    until(async || {
        carol.endpoint().state_confirmation(f.space).await.unwrap()
            == rtk_sdk::StateConfirmation::Confirmed
    })
    .await;
    a.close().await;
    drop(client);
    f.close().await;
}

/// §4.5 with §5.1: a member that was away reads a rotation, the commit that installs the new key and
/// a role signed under it from a bundle that is older than what it has heard of since. Content in
/// it would be history only; these are the next steps of the space, and it takes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_bundle_carries_a_member_across_a_key_rotation() {
    let f = Fixture::new().await;
    let alice = f.members[0].endpoint();
    let (principal, device) = (f.members[0].principal(), f.members[0].device());
    let bob = f.members[1].endpoint();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    // Carol stays connected and writes the file: Bob knows her key, and not yet the new one of Alice.
    let carol = f.members[2].endpoint();
    admit(
        &f.members[0],
        &f.members[2],
        f.space,
        f.members[2].principal(),
    )
    .await;
    until(async || {
        let known = bob.space_info(f.space).await.unwrap().epoch;
        known == alice.space_info(f.space).await.unwrap().epoch
    })
    .await;
    f.members[1]
        .sequencer()
        .await
        .unwrap()
        .stop()
        .await
        .unwrap();
    let old = alice.device_key();
    let proposal = proposed(
        a.call::<ops::DeviceRotate>(&DeviceRequest { device }).await,
        Outcome::CeremonyRequired,
    );
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation(&a, alice, &f.devices[0], proposal).await),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    assert_ne!(alice.device_key(), old);
    let client = f.members[0].sequencer().await.unwrap();
    let role = alice
        .write_role(
            f.space,
            rtk_sdk::RoleWrite {
                role: "caller".into(),
                expected: Generation(0),
                rights: [rtk_policy::Right::new("call:start").unwrap()].into(),
                constraints: Default::default(),
                holders: [f.members[1].principal()].into(),
                parents: vec![],
                expires: None,
                reason: "signed with the new key".into(),
                stop: Default::default(),
            },
            rtk_sdk::RoleMutation::Create,
        )
        .await
        .unwrap();
    client.wait_accepted(role, WAIT).await.unwrap();
    assert!(bob.device_rotations(principal).await.unwrap().is_empty());
    until(async || carol.role_record(f.space, "caller".into()).await.is_ok()).await;

    let bundles = carol
        .export_bundle(
            f.space,
            rtk_types::Seq(0),
            rtk_proto::MAX_BUNDLE_LEN,
            100_000,
        )
        .await
        .unwrap();
    // Bob has heard since of a log that went on without the file's author.
    let mut feeds = f.feeds.clone();
    (feeds.revocation_head, feeds.burn_head) = (None, None);
    feeds.kt_at = Some(bob.now());
    feeds.kt_head = Some(rtk_proto::KtTreeHead {
        tree_size: 1_000,
        root_hash: [9; 32],
    });
    bob.apply_feeds(Signed::sign(feeds, &f.broker_signer).unwrap())
        .await
        .unwrap();
    for bundle in bundles {
        let imported = bob.import_bundle(bundle).await.unwrap();
        assert_eq!(imported.freshness, Some(Outcome::BundleStale));
    }
    assert_eq!(bob.device_rotations(principal).await.unwrap().len(), 1);
    assert_eq!(
        bob.space_info(f.space).await.unwrap().epoch,
        alice.space_info(f.space).await.unwrap().epoch
    );
    let held = bob.role_record(f.space, "caller".into()).await.unwrap();
    assert_eq!(held.version, Generation(1));
    a.close().await;
    drop(client);
    f.close().await;
}

/// §4.5 with §4.1: a device another device of its principal admitted rotates its key. The device
/// holds no identity-authority key: the principal's identity authority (the first device's
/// daemon here) reads the rotation from the principal's journal and publishes the certificate
/// naming the new key in KT, through which the broker then authenticates the device; KT no
/// longer lists the old key. A member of the device's space is shown the rotation and reads what
/// the device says with its new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_linked_device_rotates_its_key_and_authenticates_with_it_through_kt() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (d_dir, d_runtime, d_key) = new_device_with_key(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let approval = approve_link(&f, &a, &d).await;
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    f.list(&d_runtime).await;
    let device = d_runtime.device();
    let controllers = f.members[0].endpoint().controller_set().await.unwrap();
    let now = d_runtime.endpoint().now();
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
        (d_runtime.endpoint(), device),
        (f.members[2].endpoint(), device),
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
    let space = d_runtime
        .endpoint()
        .create_space(
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    d_runtime.publish_space(space).await.unwrap();
    admit(&d_runtime, &f.members[2], space, third).await;
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;

    let proposal = proposed(
        d.call::<ops::DeviceRotate>(&DeviceRequest { device }).await,
        Outcome::CeremonyRequired,
    );
    reported(
        d.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation(&d, d_runtime.endpoint(), &d_key, proposal).await),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    // Until KT lists the new certificate the device goes on with its old key.
    assert_eq!(d_runtime.endpoint().device_key(), d_key.verifying_key());
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    let new = d_runtime.endpoint().device_key();
    assert_ne!(new, d_key.verifying_key());
    let client = f.members[2].sequencer().await.unwrap();
    let current: KtCurrent = client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    let devices = current.entry.unwrap().devices;
    assert!(
        devices
            .iter()
            .any(|certificate| certificate.device == device && certificate.device_key == new)
    );
    assert!(
        !devices
            .iter()
            .any(|certificate| certificate.device_key == d_key.verifying_key())
    );

    say(&d, space, "said by the linked device with its new key", 5).await;
    heard(&c, space, "said by the linked device with its new key").await;
    let rotations = f.members[2]
        .endpoint()
        .device_rotations(principal)
        .await
        .unwrap();
    assert!(rotations.iter().any(|rotation| rotation.device == device
        && rotation.old_key == d_key.verifying_key()
        && rotation.new_key == new));
    c.close().await;
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

/// A connector that never reaches a broker.
struct Unreachable;

impl rtk_sdk::Connector for Unreachable {
    type Transport = rtk_proto::MemoryTransport;

    async fn connect(&mut self) -> rtk_sdk::Result<(rtk_proto::MemoryTransport, Option<[u8; 32]>)> {
        Err(rtk_sdk::SdkError::Outcome(Outcome::TargetUnavailable))
    }
}

/// §4.3, §4.5, §4.6: a device links a phone and changes the recovery code, and stops before either is
/// journaled. Then it gets a new key. The old one signed both, so they count only ahead of the new one
/// in the journal: the owner and the other members have the phone and the code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_device_queued_is_journaled_before_its_next_key() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let own = f.members[0].endpoint();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (d_dir, d_runtime, _key) = new_device_with_key(&f).await;
    let phone = d_runtime.device();
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let client = f.members[0].sequencer().await.unwrap();
    own.prepare_recovery_handoff().await.unwrap();
    own.submit_device_set_changes(&client).await.unwrap();

    // As `approve_link`, up to where the decision is stored and nothing of it was sent.
    let invite = a.call::<ops::Enroll>(&enroll(EnrollLink::Invite)).await;
    let invitation = api::completed(invite).invitation.unwrap();
    let offer = enroll(EnrollLink::Offer {
        invitation: invitation.clone(),
    });
    let offer = api::completed(d.call::<ops::Enroll>(&offer).await)
        .offer
        .unwrap();
    let approve = enroll(EnrollLink::Approve { invitation, offer });
    let proposal = proposed(
        a.call::<ops::Enroll>(&approve).await,
        Outcome::CeremonyRequired,
    );
    let word = confirmation(&a, own, &f.devices[0], proposal).await;
    let confirmed = own.confirm_identity(&client, proposal, word.decode().unwrap());
    confirmed.await.unwrap();
    // Whoever is not connected can send nothing.
    let nobody = rtk_sdk::BrokerClient::start(own.clone(), Unreachable);
    let next = SigningKey::generate(&mut SeededRng::from_u64(84), KeyClass::RecoverySigner);
    let next = next.verifying_key();
    let unsent = own.replace_unreleased_code(&nobody, next, None).await;
    unsent.unwrap_err();
    nobody.close().await;

    let device = f.members[0].device();
    let proposal = proposed(
        a.call::<ops::DeviceRotate>(&DeviceRequest { device }).await,
        Outcome::CeremonyRequired,
    );
    let word = confirmation(&a, own, &f.devices[0], proposal).await;
    a.call::<ops::Confirm>(&ConfirmRequest {
        secret_grants: vec![],
        confirmation: Some(word),
        proposal,
    })
    .await;
    for _ in 0..2 {
        for member in &f.members[..2] {
            rtkd_core::identity::maintain(member).await.unwrap();
        }
    }
    for member in &f.members[..2] {
        let facts = member.endpoint().identity_facts(principal).await.unwrap();
        let mut chain = facts.chain.iter();
        assert!(chain.any(|entry| entry.certificate.statement.device == phone));
        let mut codes = facts.recovery_changes.iter();
        assert!(codes.any(|held| held.rotation.statement.new_key == next));
        assert_eq!(facts.rotations.len(), 1);
    }
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

/// A person gives their device a new key and at once removes a lost phone. The journal has the new key
/// already and the device still signs with the one before, so the removal counts for nobody as it
/// stands. The device makes it again once it uses the new key: everybody has the phone removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_made_while_the_key_changes_counts_for_everybody() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let device = f.members[0].device();
    let own = f.members[0].endpoint();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (lost_dir, lost_runtime) = new_device(&f).await;
    let lost = lost_runtime.device();
    let phone = api::Api::start(lost_dir.path(), lost_runtime.clone()).await;
    approve_link(&f, &a, &phone).await;
    phone.close().await;
    drop(lost_runtime);

    let old = own.device_key();
    let proposal = proposed(
        a.call::<ops::DeviceRotate>(&DeviceRequest { device }).await,
        Outcome::CeremonyRequired,
    );
    let word = confirmation(&a, own, &f.devices[0], proposal).await;
    let client = f.members[0].sequencer().await.unwrap();
    let confirmed = own.confirm_identity(&client, proposal, word.decode().unwrap());
    confirmed.await.unwrap();
    own.submit_device_set_changes(&client).await.unwrap();
    assert_eq!(own.device_key(), old);
    let _ = a
        .call::<ops::DeviceRevoke>(&DeviceRequest { device: lost })
        .await;
    for _ in 0..4 {
        for member in &f.members[..2] {
            rtkd_core::identity::maintain(member).await.unwrap();
        }
    }
    assert_ne!(own.device_key(), old);
    for member in &f.members[..2] {
        let devices = member.endpoint().identity_devices(principal).await.unwrap();
        let mut devices = devices.iter().map(|held| held.statement.device);
        assert!(!devices.any(|held| held == lost));
    }
    a.close().await;
    f.close().await;
}

/// §4.5: what KT publishes follows the principal's journal. A rotation a member learned in a
/// space ahead of it (while the device's other spaces still take the new key, the broker must
/// keep authenticating the old one) is not published by the identity authority until it is
/// journaled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kt_lists_a_rotated_key_only_once_the_rotation_is_journaled() {
    let f = Fixture::new().await;
    let principal = f.members[0].principal();
    let device = f.members[0].device();
    let member = f.members[1].endpoint();
    let next = SigningKey::generate(&mut SeededRng::from_u64(83), KeyClass::Device);
    let mut facts = member.identity_facts(principal).await.unwrap();
    facts.rotations.push(rtk_sdk::KeyRotationRecord {
        after_certificates: facts.chain.len(),
        rotation: rtk_identity::DeviceKeyRotation::sign(
            principal,
            device,
            &f.devices[0],
            &next,
            member.now(),
        )
        .unwrap(),
    });
    member.record_principal(facts).await.unwrap();
    assert_eq!(
        member.device_rotations(principal).await.unwrap().len(),
        1,
        "the member holds the rotation"
    );
    let entry = member
        .principal_kt_entry(principal, None, 0)
        .await
        .unwrap()
        .unwrap();
    let listed: Vec<_> = entry
        .devices
        .iter()
        .filter(|certificate| certificate.device == device)
        .collect();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].device_key, f.devices[0].verifying_key());
    f.close().await;
}

/// The key of an external controller, by seed.
fn external_controller(seed: u64) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::Controller)
}

fn external_material(key: &SigningKey) -> KeyMaterial {
    KeyMaterial::ExternalEd25519(key.verifying_key())
}

/// The request that binds `external` to `principal`'s controller role from `from` to `until`:
/// its statement signed by the native keys `natives` and the bound external keys `bound`, the
/// controller direction of its attestation by `attester`.
fn binding_request(
    principal: PrincipalId,
    external: &SigningKey,
    attester: &SigningKey,
    natives: &[&SigningKey],
    bound: &[&SigningKey],
    from: rtk_types::Timestamp,
    until: rtk_types::Timestamp,
) -> KeyBindRequest {
    let statement = rtk_proto::ControllerStatement {
        principal,
        body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
            role: rtk_proto::BindingRole::Controller,
            key: external_material(external),
            validity_start: from,
            expiry: until,
            status_sources: vec![],
        }),
        signed_at: from,
    };
    let mut signed =
        rtk_proto::SignedControllerStatement::sign_ed25519(statement.clone(), natives).unwrap();
    for signer in bound {
        signed.signatures.push((
            external_material(signer).id().unwrap(),
            rtk_proto::ControllerSignature::Ed25519(
                signer
                    .sign(
                        rtk_proto::Statement::statement_class(&statement),
                        &statement,
                    )
                    .unwrap(),
            ),
        ));
    }
    let evidence = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        external_material(external),
        from,
        until,
        attester,
        external,
        None,
    )
    .unwrap()
    .evidence(None, None);
    KeyBindRequest {
        statement: Rce::new(&signed).unwrap(),
        evidence: Rce::new(&evidence).unwrap(),
    }
}

/// Propose the binding `request` asks for and confirm it with `daemon`'s device: what the
/// confirmation reports.
async fn confirm_binding(
    a: &api::Api,
    daemon: &Clocked,
    request: &KeyBindRequest,
) -> Response<<ops::Confirm as rtk_api::Operation>::Result> {
    let proposal = proposed(
        a.call::<ops::KeyBind>(request).await,
        Outcome::CeremonyRequired,
    );
    // A declaration counts for the controllers it names, and those may have changed since.
    daemon.declare_separated().await;
    a.call::<ops::Confirm>(&ConfirmRequest {
        secret_grants: vec![],
        confirmation: Some(
            confirmation(a, daemon.runtime.endpoint(), &daemon.device, proposal).await,
        ),
        proposal,
    })
    .await
}

/// A confirmation that put its binding in force at once: durably queued, with no window open.
fn in_force<T: std::fmt::Debug>(response: Response<T>) {
    assert!(
        matches!(
            response.reply,
            Reply::Reported {
                outcome: Outcome::DurablyQueued,
                proposal_id: None,
                ..
            }
        ),
        "{response:?}"
    );
}

/// Add `external` to `daemon`'s controller set, based on `base_version`, signed by both
/// native keys.
async fn add_controller(a: &api::Api, daemon: &Clocked, external: &SigningKey, base_version: u64) {
    let now = daemon.runtime.endpoint().now();
    let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal: daemon.runtime.principal(),
            body: ControllerStatementBody::ControllerChange {
                base_version,
                change: ControllerSetChange::AddKey(external_material(external)),
                proposed_at: now,
            },
            signed_at: now,
        },
        &[&daemon.working, &daemon.recovery],
    )
    .unwrap();
    reported(
        a.call::<ops::ControllerChange>(&ControllerStatementRequest {
            statement: Rce::new(&statement).unwrap(),
        })
        .await,
        Outcome::DurablyQueued,
    );
}

/// Revoke `external`'s binding with both native keys' signatures, confirmed by `daemon`'s
/// device.
async fn revoke_binding(a: &api::Api, daemon: &Clocked, external: &SigningKey) {
    revoke_compromised(a, daemon, external, None).await;
}

/// Revoke `external`'s binding as [`revoke_binding`] does, declaring its key compromised since
/// `since`.
async fn revoke_compromised(
    a: &api::Api,
    daemon: &Clocked,
    external: &SigningKey,
    since: Option<rtk_types::Timestamp>,
) {
    let endpoint = daemon.runtime.endpoint();
    let revocation = endpoint
        .external_bindings()
        .await
        .unwrap()
        .iter()
        .find(|binding| binding.key() == &external_material(external))
        .unwrap()
        .revocation_statement(since)
        .unwrap();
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
        signatures: vec![sign(&daemon.working), sign(&daemon.recovery)],
    };
    let proposal = proposed(
        a.call::<ops::KeyRevoke>(&KeyRequest {
            principal: daemon.runtime.principal(),
            key: external_material(external).id().unwrap().into(),
            proof: Rce::new(&proof).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
    );
    daemon.declare_separated().await;
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation(a, endpoint, &daemon.device, proposal).await),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
}

/// Run `daemon`'s maintenance until a round completes: the session a clock advance outlived is
/// re-established first.
async fn maintain_clocked(daemon: &Clocked) {
    tokio::time::timeout(WAIT, async {
        while rtkd_core::identity::maintain_with(
            daemon.runtime.endpoint(),
            &daemon.client,
            Some(&daemon.authority),
        )
        .await
        .is_err()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
}

/// What KT publishes for `daemon`'s binding of `external`: whether it is revoked, and its
/// expiry.
async fn published(
    daemon: &Clocked,
    external: &SigningKey,
) -> Option<(bool, Option<rtk_types::Timestamp>)> {
    let kt: KtCurrent = daemon
        .client
        .request(
            &KtRead {
                principal: daemon.runtime.principal(),
            },
            REQUEST,
        )
        .await
        .unwrap();
    let fingerprint = external_material(external)
        .id()
        .unwrap()
        .as_bytes()
        .to_vec();
    kt.entry?
        .attributes
        .into_iter()
        .find_map(|attribute| match attribute {
            rtk_kt::KtAttribute::ExternalKeyRole(binding)
                if binding.key_fingerprint == fingerprint =>
            {
                Some((binding.revoked_at.is_some(), binding.expires_at))
            }
            _ => None,
        })
}

/// `daemon`'s installed bindings: each key, whether it is revoked, and its expiry, in key order.
async fn bindings_of(daemon: &Clocked) -> Vec<(KeyMaterial, bool, rtk_types::Timestamp)> {
    let mut held: Vec<_> = daemon
        .runtime
        .endpoint()
        .external_bindings()
        .await
        .unwrap()
        .iter()
        .map(|binding| {
            (
                binding.key().clone(),
                binding.revoked_at().is_some(),
                binding.expiry(),
            )
        })
        .collect();
    held.sort_by_key(|(key, ..)| key.id().unwrap());
    held
}

/// Appendix F1, §4.11: an external-key binding is a high-risk statement. Signed by one key of
/// the controller set, it opens the set's objection window: it is pending, neither installed nor
/// published, until the window passes unvetoed; then it is installed and published in KT. One
/// another key of the set vetoes within its window never takes effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_binding_one_key_signs_takes_effect_only_after_an_unvetoed_window() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let window = async || {
        daemon.clock.advance(DurationMs::from_hours(72));
        daemon.clock.advance(DurationMs::from_mins(1));
        daemon.read_feeds().await;
        maintain_clocked(&daemon).await;
    };

    let kept = external_controller(311);
    let from = daemon.runtime.endpoint().now();
    let until = from.saturating_add(DurationMs::from_days(30));
    let pending = proposed(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &kept,
                &daemon.working,
                &[&daemon.working],
                &[],
                from,
                until,
            ),
        )
        .await,
        Outcome::DurablyQueued,
    );
    maintain_clocked(&daemon).await;
    let view = api::completed(
        a.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    );
    assert_eq!(view.pending, vec![pending]);
    assert!(bindings_of(&daemon).await.is_empty());
    assert_eq!(published(&daemon, &kept).await, None);
    // The window passes unvetoed: the binding is installed and published.
    window().await;
    assert_eq!(
        bindings_of(&daemon).await,
        vec![(external_material(&kept), false, until)]
    );
    assert_eq!(published(&daemon, &kept).await, Some((false, Some(until))));

    // The working key alone binds another key; the recovery controller vetoes it in its window.
    let vetoed = external_controller(312);
    let from = daemon.runtime.endpoint().now();
    let request = binding_request(
        principal,
        &vetoed,
        &daemon.working,
        &[&daemon.working],
        &[],
        from,
        from.saturating_add(DurationMs::from_days(30)),
    );
    proposed(
        confirm_binding(&a, &daemon, &request).await,
        Outcome::DurablyQueued,
    );
    reported(
        a.call::<ops::ControllerVeto>(&signed_statement(
            principal,
            ControllerStatementBody::Veto {
                change: request.statement.decode().unwrap().digest().unwrap(),
            },
            &[&daemon.recovery],
            from,
        ))
        .await,
        Outcome::DurablyQueued,
    );
    window().await;
    assert_eq!(
        bindings_of(&daemon).await,
        vec![(external_material(&kept), false, until)]
    );
    assert_eq!(published(&daemon, &vetoed).await, None);
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// §4.5, §4.11: each step of the stored bindings is decided where the principal's journal holds
/// it, against the bindings as the steps before it left them. The native keys bind E, which
/// joins the set; the working key and E bind F, which joins the set; the working key and F renew
/// E. Both bindings stand, E to its renewed expiry, also after the daemon reopens, and KT
/// publishes both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_a_later_binding_co_signs_keeps_the_binding_that_authorized_it() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let (first, second) = (external_controller(321), external_controller(322));
    let natives = [&daemon.working, &daemon.recovery];
    let from = daemon.runtime.endpoint().now();
    let (day, two_days) = (
        from.saturating_add(DurationMs::from_days(1)),
        from.saturating_add(DurationMs::from_days(2)),
    );
    let bind = async |external, natives: &[&SigningKey], bound: &[&SigningKey], until| {
        in_force(
            confirm_binding(
                &a,
                &daemon,
                &binding_request(
                    principal,
                    external,
                    &daemon.working,
                    natives,
                    bound,
                    from,
                    until,
                ),
            )
            .await,
        );
    };
    bind(&first, &natives, &[], day).await;
    add_controller(&a, &daemon, &first, 1).await;
    bind(&second, &[&daemon.working], &[&first], day).await;
    add_controller(&a, &daemon, &second, 2).await;
    // The working key and the second renew the first.
    bind(&first, &[&daemon.working], &[&second], two_days).await;
    let expected = {
        let mut expected = vec![
            (external_material(&first), false, two_days),
            (external_material(&second), false, day),
        ];
        expected.sort_by_key(|(key, ..)| key.id().unwrap());
        expected
    };
    assert_eq!(bindings_of(&daemon).await, expected);
    a.close().await;
    let daemon = daemon.restart().await;
    assert_eq!(bindings_of(&daemon).await, expected);
    maintain_clocked(&daemon).await;
    assert_eq!(
        published(&daemon, &first).await,
        Some((false, Some(two_days)))
    );
    assert_eq!(published(&daemon, &second).await, Some((false, Some(day))));
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// §4.11, F1: a binding a key granted inside its declared compromise range counts for nothing,
/// as the binding verifier decides. The native keys bind E, which joins the set; a second later
/// the working key and E bind T, which joins the set and is published in KT; a second after that
/// the native keys revoke E's binding, declaring E compromised since a millisecond after the
/// start, before T's grant. T's grant is suspect: T is no longer held, the working key and T
/// together open only a one-key window for a controller change rather than apply it at once, and
/// KT stops publishing T. So it stays after the daemon reopens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_binding_granted_through_a_compromised_key_counts_for_nothing() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let (e, t) = (external_controller(331), external_controller(332));
    let natives = [&daemon.working, &daemon.recovery];
    let start = daemon.runtime.endpoint().now();
    let day = start.saturating_add(DurationMs::from_days(1));
    let second = async || {
        daemon.clock.advance(DurationMs::from_secs(1));
        daemon.read_feeds().await;
    };
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(principal, &e, &daemon.working, &natives, &[], start, day),
        )
        .await,
    );
    add_controller(&a, &daemon, &e, 1).await;
    second().await;
    let granted = daemon.runtime.endpoint().now();
    let t_request = binding_request(
        principal,
        &t,
        &daemon.working,
        &[&daemon.working],
        &[&e],
        granted,
        granted.saturating_add(DurationMs::from_days(1)),
    );
    in_force(confirm_binding(&a, &daemon, &t_request).await);
    add_controller(&a, &daemon, &t, 2).await;
    maintain_clocked(&daemon).await;
    assert_eq!(
        published(&daemon, &t).await.map(|(revoked, _)| revoked),
        Some(false)
    );
    second().await;
    revoke_compromised(
        &a,
        &daemon,
        &e,
        Some(start.saturating_add(DurationMs::from_millis(1))),
    )
    .await;
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;

    let digest = t_request.statement.decode().unwrap().digest().unwrap();
    let state = daemon.runtime.endpoint().identity_state().await.unwrap();
    assert_eq!(
        state
            .statements
            .iter()
            .find(|record| record.digest == digest)
            .map(|record| record.state.clone()),
        Some(rtk_identity::StatementState::Suspect)
    );
    assert_eq!(
        bindings_of(&daemon).await,
        vec![(external_material(&e), true, day)]
    );
    // The working key and T reduce both thresholds to one: only the working key counts.
    let now = daemon.runtime.endpoint().now();
    let change = rtk_proto::ControllerStatement {
        principal,
        body: ControllerStatementBody::ControllerChange {
            base_version: 3,
            change: ControllerSetChange::SetThresholds {
                use_threshold: 1,
                change_threshold: 1,
            },
            proposed_at: now,
        },
        signed_at: now,
    };
    let mut signed =
        rtk_proto::SignedControllerStatement::sign_ed25519(change.clone(), &[&daemon.working])
            .unwrap();
    signed.signatures.push((
        external_material(&t).id().unwrap(),
        rtk_proto::ControllerSignature::Ed25519(
            t.sign(rtk_proto::Statement::statement_class(&change), &change)
                .unwrap(),
        ),
    ));
    let written = daemon
        .runtime
        .endpoint()
        .submit_controller_statement(&daemon.client, signed)
        .await;
    assert!(
        matches!(written, Ok(rtk_sdk::ControllerWrite::Pending(_))),
        "{written:?}"
    );
    assert_eq!(
        daemon
            .runtime
            .endpoint()
            .controller_set()
            .await
            .unwrap()
            .version(),
        3
    );
    maintain_clocked(&daemon).await;
    assert_eq!(published(&daemon, &t).await, None);
    assert_eq!(published(&daemon, &e).await, Some((true, Some(day))));
    a.close().await;

    let daemon = daemon.restart().await;
    assert_eq!(
        bindings_of(&daemon).await,
        vec![(external_material(&e), true, day)]
    );
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    assert_eq!(published(&daemon, &t).await, None);
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// §4.5, §4.11, F1: a renewal one key signs comes into force after its objection window, and
/// whether the binding was still live for it is decided where the principal's journal holds it,
/// not when a device catches up. The native keys bind E until day 4; on day 0 the working key
/// alone renews it to day 30, which opens a window ending on day 3, before the old expiry. The
/// daemon's next maintenance runs on day 5, after that expiry: E runs to day 30, KT publishes
/// that, and so it stays after the daemon reopens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_caught_up_after_the_old_expiry_holds_where_the_journal_put_it() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let e = external_controller(341);
    let from = daemon.runtime.endpoint().now();
    let (day4, day30) = (
        from.saturating_add(DurationMs::from_days(4)),
        from.saturating_add(DurationMs::from_days(30)),
    );
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &e,
                &daemon.working,
                &[&daemon.working, &daemon.recovery],
                &[],
                from,
                day4,
            ),
        )
        .await,
    );
    let renewal = binding_request(
        principal,
        &e,
        &daemon.working,
        &[&daemon.working],
        &[],
        from,
        day30,
    );
    proposed(
        confirm_binding(&a, &daemon, &renewal).await,
        Outcome::DurablyQueued,
    );
    maintain_clocked(&daemon).await;
    assert_eq!(
        bindings_of(&daemon).await,
        vec![(external_material(&e), false, day4)]
    );
    daemon.clock.advance(DurationMs::from_days(5));
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    assert_eq!(
        bindings_of(&daemon).await,
        vec![(external_material(&e), false, day30)]
    );
    assert_eq!(published(&daemon, &e).await, Some((false, Some(day30))));
    a.close().await;

    let daemon = daemon.restart().await;
    assert_eq!(
        bindings_of(&daemon).await,
        vec![(external_material(&e), false, day30)]
    );
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// A stored role-binding record of the SDK, read in its current shape and written in the shape
/// stored before journal points were kept (§19): without where the journal holds its
/// authorization, its grant, its renewals or its revocations. Spelled out here independently of
/// the SDK's types.
mod before_journal_points {
    use rtk_broker::wire::compat;
    use rtk_identity::JournalPoint;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize)]
    pub struct Binding {
        authorization: rtk_proto::SignedControllerStatement,
        evidence: rtk_identity::BindingEvidence,
        set: rtk_proto::ControllerSet,
        installed_at: rtk_types::Timestamp,
        kt_head_at: rtk_types::Timestamp,
        renewals: Vec<Renewal>,
        revocations: Vec<Revocation>,
        #[serde(skip_serializing_if = "Option::is_none")]
        authorized: Option<JournalPoint>,
        #[serde(skip_serializing_if = "Option::is_none")]
        granted: Option<JournalPoint>,
    }

    impl<'de> Deserialize<'de> for Binding {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Fields {
                authorization: rtk_proto::SignedControllerStatement,
                evidence: rtk_identity::BindingEvidence,
                set: rtk_proto::ControllerSet,
                installed_at: rtk_types::Timestamp,
                kt_head_at: rtk_types::Timestamp,
                renewals: Vec<Renewal>,
                revocations: Vec<Revocation>,
                #[serde(default)]
                authorized: compat::Newer<Option<JournalPoint>>,
                #[serde(default)]
                granted: compat::Newer<Option<JournalPoint>>,
            }
            let fields: Fields = compat::fields(deserializer)?;
            Ok(Binding {
                authorization: fields.authorization,
                evidence: fields.evidence,
                set: fields.set,
                installed_at: fields.installed_at,
                kt_head_at: fields.kt_head_at,
                renewals: fields.renewals,
                revocations: fields.revocations,
                authorized: fields.authorized.0,
                granted: fields.granted.0,
            })
        }
    }

    #[derive(Serialize)]
    pub struct Renewal {
        authorization: rtk_proto::SignedControllerStatement,
        evidence: rtk_identity::BindingEvidence,
        set: rtk_proto::ControllerSet,
        at: rtk_types::Timestamp,
        kt_head_at: rtk_types::Timestamp,
        #[serde(skip_serializing_if = "Option::is_none")]
        authorized: Option<JournalPoint>,
    }

    impl<'de> Deserialize<'de> for Renewal {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Fields {
                authorization: rtk_proto::SignedControllerStatement,
                evidence: rtk_identity::BindingEvidence,
                set: rtk_proto::ControllerSet,
                at: rtk_types::Timestamp,
                kt_head_at: rtk_types::Timestamp,
                #[serde(default)]
                authorized: compat::Newer<Option<JournalPoint>>,
            }
            let fields: Fields = compat::fields(deserializer)?;
            Ok(Renewal {
                authorization: fields.authorization,
                evidence: fields.evidence,
                set: fields.set,
                at: fields.at,
                kt_head_at: fields.kt_head_at,
                authorized: fields.authorized.0,
            })
        }
    }

    #[derive(Serialize)]
    pub struct Revocation {
        proof: rtk_identity::BindingRevocationProof,
        statement: rtk_identity::BindingRevocation,
        at: rtk_types::Timestamp,
        #[serde(skip_serializing_if = "Option::is_none")]
        position: Option<u64>,
    }

    impl<'de> Deserialize<'de> for Revocation {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Fields {
                proof: rtk_identity::BindingRevocationProof,
                statement: rtk_identity::BindingRevocation,
                at: rtk_types::Timestamp,
                #[serde(default)]
                position: compat::Newer<Option<u64>>,
            }
            let fields: Fields = compat::fields(deserializer)?;
            Ok(Revocation {
                proof: fields.proof,
                statement: fields.statement,
                at: fields.at,
                position: fields.position.0,
            })
        }
    }

    impl Binding {
        /// The record as stored before journal points were kept; `None` when it holds none.
        fn earlier(self) -> Option<Self> {
            let held = self.authorized.is_some()
                || self.granted.is_some()
                || self
                    .renewals
                    .iter()
                    .any(|renewal| renewal.authorized.is_some())
                || (self.revocations.iter()).any(|revocation| revocation.position.is_some());
            held.then(|| Binding {
                authorized: None,
                granted: None,
                renewals: (self.renewals.into_iter())
                    .map(|renewal| Renewal {
                        authorized: None,
                        ..renewal
                    })
                    .collect(),
                revocations: (self.revocations.into_iter())
                    .map(|revocation| Revocation {
                        position: None,
                        ..revocation
                    })
                    .collect(),
                ..self
            })
        }
    }

    /// Store every role-binding record in the endpoint database of the state directory `dir`
    /// again, in the shape stored before journal points were kept; how many held them.
    pub fn store(dir: &std::path::Path) -> usize {
        let backend =
            |error: &dyn std::fmt::Display| rtk_store::StoreError::Backend(error.to_string());
        rtk_store::EndpointStore::open(dir.join("endpoint.db"))
            .unwrap()
            .with_txn(|tx| {
                let rows: Vec<(String, Vec<u8>, Vec<u8>)> = tx
                    .prepare(
                        "SELECT kind, key, value FROM sdk_records \
                         WHERE kind IN ('binding', 'peer-binding')",
                    )
                    .map_err(|error| backend(&error))?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                    .map_err(|error| backend(&error))?
                    .collect::<Result<_, _>>()
                    .map_err(|error| backend(&error))?;
                let mut stored = 0;
                for (kind, key, value) in &rows {
                    let record: Binding = rtk_codec::from_slice(value).unwrap();
                    let Some(earlier) = record.earlier() else {
                        continue;
                    };
                    tx.execute(
                        "UPDATE sdk_records SET value = ?1 WHERE kind = ?2 AND key = ?3",
                        (&rtk_codec::to_vec(&earlier).unwrap(), kind, key),
                    )
                    .map_err(|error| backend(&error))?;
                    stored += 1;
                }
                Ok(stored)
            })
            .unwrap()
    }
}

/// §4.11, §19: role-binding records stored before journal points were kept are decided, when
/// the daemon reopens, where the journal it holds puts each of their steps. In one instant: the
/// working key and E bind T, then the native keys revoke E; E2 is revoked first, so the working
/// key and E2 bind nothing (one key alone would put the binding in force only after a window it
/// does not outlive). Reopened from records stored as before journal points were kept, the
/// daemon still holds T unrevoked and E and E2 revoked, and KT publishes them so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bindings_stored_before_journal_points_were_kept_reopen_in_journal_order() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let (external, target) = (external_controller(331), external_controller(332));
    let (revoked_first, refused) = (external_controller(333), external_controller(334));
    let natives = [&daemon.working, &daemon.recovery];
    let from = daemon.runtime.endpoint().now();
    let until = from.saturating_add(DurationMs::from_days(1));
    let request = |key, natives: &[&SigningKey], bound: &[&SigningKey]| {
        binding_request(principal, key, &daemon.working, natives, bound, from, until)
    };
    in_force(confirm_binding(&a, &daemon, &request(&external, &natives, &[])).await);
    add_controller(&a, &daemon, &external, 1).await;
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &request(&target, &[&daemon.working], &[&external]),
        )
        .await,
    );
    revoke_binding(&a, &daemon, &external).await;
    in_force(confirm_binding(&a, &daemon, &request(&revoked_first, &natives, &[])).await);
    add_controller(&a, &daemon, &revoked_first, 2).await;
    revoke_binding(&a, &daemon, &revoked_first).await;
    reported(
        confirm_binding(
            &a,
            &daemon,
            &request(&refused, &[&daemon.working], &[&revoked_first]),
        )
        .await,
        Outcome::PolicyDenied,
    );
    let expected = {
        let mut expected = vec![
            (external_material(&external), true, until),
            (external_material(&target), false, until),
            (external_material(&revoked_first), true, until),
        ];
        expected.sort_by_key(|(key, ..)| key.id().unwrap());
        expected
    };
    assert_eq!(bindings_of(&daemon).await, expected);
    a.close().await;
    let mut stored = 0;
    let daemon = daemon
        .restart_with(|dir| stored = before_journal_points::store(dir))
        .await;
    assert_eq!(stored, 3);
    assert_eq!(bindings_of(&daemon).await, expected);
    maintain_clocked(&daemon).await;
    assert_eq!(
        published(&daemon, &target).await,
        Some((false, Some(until)))
    );
    for revoked in [&external, &revoked_first] {
        assert_eq!(published(&daemon, revoked).await, Some((true, Some(until))));
    }
    assert_eq!(published(&daemon, &refused).await, None);
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// PRD §4.11, §12.9 and F1: losing an upstream grant after 72 hours cannot invent
/// windows for originally immediate dependent grants or renewals.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transitively_voided_key_cannot_remain_a_second_controller() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let (e, t, u, r) = (
        external_controller(901),
        external_controller(902),
        external_controller(903),
        external_controller(904),
    );
    let start = daemon.runtime.endpoint().now();
    let day10 = start.saturating_add(DurationMs::from_days(10));
    let day20 = start.saturating_add(DurationMs::from_days(20));
    let natives = [&daemon.working, &daemon.recovery];
    for key in [&e, &r] {
        in_force(
            confirm_binding(
                &a,
                &daemon,
                &binding_request(principal, key, &daemon.working, &natives, &[], start, day10),
            )
            .await,
        );
    }
    add_controller(&a, &daemon, &e, 1).await;
    daemon.clock.advance(DurationMs::from_hours(1));
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    let at = daemon.runtime.endpoint().now();
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &t,
                &daemon.working,
                &[&daemon.working],
                &[&e],
                at,
                day10,
            ),
        )
        .await,
    );
    add_controller(&a, &daemon, &t, 2).await;
    daemon.clock.advance(DurationMs::from_hours(1));
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    let at = daemon.runtime.endpoint().now();
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &u,
                &daemon.working,
                &[&daemon.working],
                &[&t],
                at,
                day10,
            ),
        )
        .await,
    );
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &r,
                &daemon.working,
                &[&daemon.working],
                &[&t],
                at,
                day20,
            ),
        )
        .await,
    );
    assert_eq!(
        bindings_of(&daemon)
            .await
            .iter()
            .find(|(key, ..)| *key == external_material(&r))
            .unwrap()
            .2,
        day20
    );
    daemon.clock.advance(DurationMs::from_days(4));
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    add_controller(&a, &daemon, &u, 3).await;
    maintain_clocked(&daemon).await;
    assert_eq!(published(&daemon, &u).await, Some((false, Some(day10))));
    revoke_compromised(
        &a,
        &daemon,
        &e,
        Some(start.saturating_add(DurationMs::from_mins(30))),
    )
    .await;
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    let held = bindings_of(&daemon).await;
    assert!(
        !held.iter().any(|(key, ..)| *key == external_material(&u)),
        "dependent grant remained: {held:?}"
    );
    assert_eq!(
        held.iter()
            .find(|(key, ..)| *key == external_material(&r))
            .unwrap()
            .2,
        day10,
        "dependent renewal must revert"
    );
    let endpoint = daemon.runtime.endpoint();
    let now = endpoint.now();
    let statement = rtk_proto::ControllerStatement {
        principal,
        signed_at: now,
        body: ControllerStatementBody::ControllerChange {
            base_version: endpoint.controller_set().await.unwrap().version(),
            change: ControllerSetChange::SetThresholds {
                use_threshold: 1,
                change_threshold: 1,
            },
            proposed_at: now,
        },
    };
    let mut signed =
        rtk_proto::SignedControllerStatement::sign_ed25519(statement.clone(), &[&daemon.working])
            .unwrap();
    signed.signatures.push((
        external_material(&u).id().unwrap(),
        rtk_proto::ControllerSignature::Ed25519(
            u.sign(
                rtk_proto::Statement::statement_class(&statement),
                &statement,
            )
            .unwrap(),
        ),
    ));
    let write = endpoint
        .submit_controller_statement(&daemon.client, signed)
        .await;
    assert!(
        matches!(write, Ok(rtk_sdk::ControllerWrite::Pending(_)))
            || matches!(&write, Err(error) if error.outcome() == Outcome::PolicyDenied),
        "invalid dependent counted: {write:?}"
    );
    assert_eq!(published(&daemon, &u).await, None);
    a.close().await;
    let daemon = daemon.restart().await;
    assert_eq!(bindings_of(&daemon).await, held);
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    assert_eq!(published(&daemon, &u).await, None);
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// PRD §4.11: complete local evidence that disproves a two-way attestation must also
/// remove its KT attribute, including when the authorization itself has native signatures.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_binding_with_a_suspect_attestation_is_removed_from_kt() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let (e, target) = (external_controller(911), external_controller(912));
    let start = daemon.runtime.endpoint().now();
    let expiry = start.saturating_add(DurationMs::from_days(1));
    let natives = [&daemon.working, &daemon.recovery];
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(principal, &e, &daemon.working, &natives, &[], start, expiry),
        )
        .await,
    );
    add_controller(&a, &daemon, &e, 1).await;
    daemon.clock.advance(DurationMs::from_secs(1));
    daemon.read_feeds().await;
    let at = daemon.runtime.endpoint().now();
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(principal, &target, &e, &natives, &[], at, expiry),
        )
        .await,
    );
    maintain_clocked(&daemon).await;
    assert_eq!(
        published(&daemon, &target).await,
        Some((false, Some(expiry)))
    );
    daemon.clock.advance(DurationMs::from_secs(1));
    daemon.read_feeds().await;
    revoke_compromised(
        &a,
        &daemon,
        &e,
        Some(start.saturating_add(DurationMs::from_millis(1))),
    )
    .await;
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    assert!(
        !bindings_of(&daemon)
            .await
            .iter()
            .any(|(key, ..)| *key == external_material(&target))
    );
    assert_eq!(published(&daemon, &target).await, None);
    a.close().await;
    let daemon = daemon.restart().await;
    daemon.read_feeds().await;
    maintain_clocked(&daemon).await;
    assert_eq!(published(&daemon, &target).await, None);
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// PRD §4.11: a renewal's own controller-direction signature is suspect in its declared
/// compromise range, even when two native controllers authorized the renewal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewals_self_attesting_controller_cannot_escape_its_compromise() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let e = external_controller(921);
    let start = daemon.runtime.endpoint().now();
    let old = start.saturating_add(DurationMs::from_days(1));
    let next = start.saturating_add(DurationMs::from_days(2));
    let natives = [&daemon.working, &daemon.recovery];
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(principal, &e, &daemon.working, &natives, &[], start, old),
        )
        .await,
    );
    add_controller(&a, &daemon, &e, 1).await;
    daemon.clock.advance(DurationMs::from_secs(1));
    daemon.read_feeds().await;
    let at = daemon.runtime.endpoint().now();
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(principal, &e, &e, &natives, &[], at, next),
        )
        .await,
    );
    assert_eq!(
        bindings_of(&daemon).await,
        vec![(external_material(&e), false, next)]
    );
    daemon.clock.advance(DurationMs::from_secs(1));
    daemon.read_feeds().await;
    revoke_compromised(
        &a,
        &daemon,
        &e,
        Some(start.saturating_add(DurationMs::from_millis(1))),
    )
    .await;
    assert_eq!(
        bindings_of(&daemon).await,
        vec![(external_material(&e), true, old)]
    );
    a.close().await;
    let daemon = daemon.restart().await;
    assert_eq!(
        bindings_of(&daemon).await,
        vec![(external_material(&e), true, old)]
    );
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// PRD §4.7, §4.11: independently encoded legacy renewal records look up their
/// authorization position, before an ordinary same-instant revocation, after reopen.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_legacy_renewal_keeps_its_authority_before_same_instant_revocation() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    let principal = daemon.runtime.principal();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let (e, f) = (external_controller(931), external_controller(932));
    let from = daemon.runtime.endpoint().now();
    let old = from.saturating_add(DurationMs::from_days(1));
    let next = from.saturating_add(DurationMs::from_days(2));
    let natives = [&daemon.working, &daemon.recovery];
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(principal, &e, &daemon.working, &natives, &[], from, old),
        )
        .await,
    );
    add_controller(&a, &daemon, &e, 1).await;
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &f,
                &daemon.working,
                &[&daemon.working],
                &[&e],
                from,
                old,
            ),
        )
        .await,
    );
    add_controller(&a, &daemon, &f, 2).await;
    in_force(
        confirm_binding(
            &a,
            &daemon,
            &binding_request(
                principal,
                &e,
                &daemon.working,
                &[&daemon.working],
                &[&f],
                from,
                next,
            ),
        )
        .await,
    );
    revoke_binding(&a, &daemon, &f).await;
    let expected = bindings_of(&daemon).await;
    assert_eq!(
        expected
            .iter()
            .find(|(key, ..)| *key == external_material(&e))
            .unwrap()
            .2,
        next
    );
    a.close().await;
    let daemon = daemon
        .restart_with(|dir| assert_eq!(before_journal_points::store(dir), 2))
        .await;
    assert_eq!(bindings_of(&daemon).await, expected);
    maintain_clocked(&daemon).await;
    assert_eq!(published(&daemon, &e).await, Some((false, Some(next))));
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// PRD §4.6, §18.2: identity maintenance upgrades a native membership that predates
/// audience-bound entitlement; reopening keeps the verified proof, without a new join.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn maintenance_upgrades_a_legacy_membership_before_device_loss() {
    let daemon = Clocked::start().await;
    daemon.declare_separated().await;
    daemon.read_feeds().await;
    // This identity-only fixture starts a fresh broker after local enrollment. Publish its
    // pre-existing local spaces and register the initial state, as ordinary startup does.
    for space in daemon.runtime.endpoint().spaces().await.unwrap() {
        daemon
            .runtime
            .endpoint()
            .publish_space(&daemon.client, space)
            .await
            .unwrap();
    }
    daemon.client.register_endpoint_state().await.unwrap();
    daemon.client.synchronize_endpoint().await.unwrap();
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let view = api::completed(
        a.call::<ops::SpaceCreate>(&SpaceCreateRequest {
            external_rejoin: false,
            name: "legacy-membership".into(),
            template: "template.solo".parse().unwrap(),
            confidentiality: rtk_types::Confidentiality::Sealed,
            discoverability: rtk_types::Discoverability::Private,
            required_capabilities: vec![],
            required_proven: Vec::new(),
            keep_little: false,
            default_burn: None,
            retention: None,
            policy: None,
            profile: CryptoProfile::Standard,
            history_policy: HistoryPolicy::ReShare,
            archive_custodians: vec![],
            witnesses: None,
            kt_max_staleness: None,
            verified_within: None,
        })
        .await,
    );
    let stored = |dir: &std::path::Path| {
        use rusqlite::OptionalExtension;
        // Observe the live endpoint without starting a write transaction or truncating its
        // WAL. Cleanup belongs to the endpoint's writer, not to this fixture assertion.
        let connection = rusqlite::Connection::open_with_flags(
            dir.join("endpoint.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        connection
            .query_row(
                "SELECT value FROM sdk_records WHERE kind='identity-membership-upgraded' AND key=?1",
                [view.space.as_bytes().as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .unwrap()
    };
    assert_eq!(stored(daemon.dir.path()), None);
    maintain_clocked(&daemon).await;
    let bytes = stored(daemon.dir.path()).expect("maintenance installed the upgrade proof");
    let receipt: Signed<rtk_broker::identity_admission::AdmissionReceipt> =
        rtk_codec::from_slice(&bytes).unwrap();
    receipt
        .verify(&daemon.broker_signer.verifying_key())
        .unwrap();
    let permission = receipt.statement.validation.statement.permission;
    permission.verify(&daemon.device.verifying_key()).unwrap();
    assert_eq!(permission.statement.principal, daemon.runtime.principal());
    assert_eq!(permission.statement.space, view.space);
    assert_eq!(permission.statement.consent, None);
    daemon.client.register_endpoint_state().await.unwrap();
    a.close().await;
    let daemon = daemon.restart().await;
    daemon.client.synchronize_endpoint().await.unwrap();
    maintain_clocked(&daemon).await;
    assert_eq!(stored(daemon.dir.path()), Some(bytes));
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// §7.6: an alert about something the principal did add is cleared by its owner, in a ceremony
/// that shows the entry. An alert the owner did not name stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_accepts_a_key_transparency_alert_about_its_own_addition() {
    let f = Fixture::new().await;
    let endpoint = f.members[0].endpoint();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let before = api::completed(a.call::<ops::DeviceAlerts>(&Empty {}).await);
    // The daemon asked the log once, and none of its witnesses answers here.
    assert_eq!(before.state, SelfMonitorState::Stale);
    // The log grew with the other members since, and this device has seen that: only an answer from
    // where the log stands now is no replay.
    f.list(&f.members[0]).await;

    let proof = endpoint
        .identity_facts(f.members[0].principal())
        .await
        .unwrap()
        .kt
        .last()
        .cloned()
        .unwrap();
    let (trust, _, _) = endpoint.monitoring_inputs().await.unwrap();
    let direct: Vec<_> = trust
        .witnesses
        .witnesses
        .iter()
        .map(|witness| (witness.name.clone(), proof.checkpoint.clone()))
        .collect();
    // The log lists no controllers for this principal, and the device knows of its own two.
    assert!(proof.lookup.entry.controller_set.is_none());
    let observe = async || {
        endpoint
            .monitor_transparency(
                proof.checkpoint.clone(),
                vec![],
                proof.lookup.clone(),
                direct.clone(),
            )
            .await
            .unwrap()
    };
    observe().await;
    let raised = api::completed(a.call::<ops::DeviceAlerts>(&Empty {}).await);
    assert_eq!(raised.state, SelfMonitorState::Alert);
    assert_eq!(raised.alerts.len(), 1);
    assert!(raised.alerts[0].description.contains("controller set"));
    // §20. Nobody asks for alerts they don't know of: the status names it with the way out.
    let status = api::completed(a.call::<ops::DaemonStatus>(&Empty {}).await);
    assert_eq!(status.identity_alerts.len(), 1);
    let told = &status.identity_alerts[0];
    assert_eq!(told.principal, f.members[0].principal());
    assert_eq!(told.alert, raised.alerts[0].id);
    assert!(told.remedy.contains("rtk device revoke"), "{}", told.remedy);

    reported(
        a.call::<ops::DeviceAcceptAlerts>(&IdentityAlertsAcceptRequest {
            alerts: vec!["00".into()],
        })
        .await,
        Outcome::NotFound,
    );
    let proposal = proposed(
        a.call::<ops::DeviceAcceptAlerts>(&IdentityAlertsAcceptRequest {
            alerts: vec![raised.alerts[0].id.clone()],
        })
        .await,
        Outcome::CeremonyRequired,
    );
    let still = api::completed(a.call::<ops::DeviceAlerts>(&Empty {}).await);
    assert_eq!(still.alerts, raised.alerts, "asking clears nothing");
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation(&a, endpoint, &f.devices[0], proposal).await),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    let after = api::completed(a.call::<ops::DeviceAlerts>(&Empty {}).await);
    assert_eq!(after.state, SelfMonitorState::Fresh);
    assert!(after.alerts.is_empty());
    let status = api::completed(a.call::<ops::DaemonStatus>(&Empty {}).await);
    assert!(status.identity_alerts.is_empty());
    // What was accepted is expected from now on.
    assert_eq!(observe().await.state, rtk_sdk::MonitorState::Fresh);
    a.close().await;
    f.close().await;
}

/// §20.1: "acknowledging … evidence-gap decisions" needs a person. Whoever holds an API token gets
/// a proposal; the resolution is recorded when a separated device confirms it, and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_evidence_gap_is_settled_only_by_a_confirmed_decision() {
    let f = Fixture::new().await;
    let endpoint = f.members[0].endpoint();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    // An operation nobody declared acts outside the space, once at most (§10.2).
    let client = f.members[0].sequencer().await.unwrap();
    client.refresh_authority().await.unwrap();
    let right = endpoint
        .extend_authority(
            &client,
            f.space,
            f.members[0].principal(),
            ["pager.notify".parse().unwrap()].into(),
        )
        .await
        .unwrap();
    client.wait_accepted(right, WAIT).await.unwrap();
    drop(client);
    let request = rtk_types::RequestId::from_bytes([171; 16]);
    api::completed(
        a.call::<ops::RequestSubmit>(&RequestSubmitRequest {
            budget_claim: None,
            role: None,
            independently_reproducible_evidence: false,
            space: f.space,
            thread: endpoint.space_info(f.space).await.unwrap().main_thread,
            request,
            operation: "pager.notify".into(),
            args: serde_json::json!({"text": "work"}),
            capability_ref: None,
            parent_request: None,
            deadline: endpoint
                .now()
                .saturating_add(rtk_types::DurationMs::from_mins(10)),
            wake: rtk_types::WakeLevel::None,
            targets: vec![],
            idempotency_key: rtk_types::RequestId::from_bytes([172; 16]),
        })
        .await,
    );
    let reconcile = async |note: &str| {
        a.call::<ops::Reconcile>(&ReconcileRequest {
            request,
            attempt: None,
            resolution: rtk_proto::Resolution::Abandoned,
            note: note.into(),
        })
        .await
    };
    let asked = serde_json::to_value(reconcile("the agent's words").await.reply).unwrap();
    let way_out = asked["reason"].as_str().unwrap();
    assert!(
        way_out.contains("rtk enroll --add-device") && way_out.contains("rtkd device confirm"),
        "{way_out}"
    );
    let proposal = proposed(
        reconcile("the agent's words").await,
        Outcome::CeremonyRequired,
    );
    assert_eq!(
        proposed(reconcile("other words").await, Outcome::CeremonyRequired),
        proposal,
        "asking again records nothing and asks for the same decision"
    );
    let text = endpoint.proposal(proposal).await.unwrap().text;
    assert!(text.contains(&request.to_string()) && text.contains("evidence-gap"));
    assert!(text.contains("Abandon it?"), "{text}");
    assert!(
        !text.contains("the agent's words"),
        "what a person confirms never shows the asker's prose: {text}"
    );
    let noted = async || {
        let mut noted = false;
        for entry in endpoint.history(f.space).await.unwrap() {
            if entry.kind == rtk_types::Kind::Control
                && let Reply::Completed { result } = a
                    .call::<ops::MessageRead>(&MessageRequest {
                        message: entry.message,
                    })
                    .await
                    .reply
            {
                noted |= result
                    .text
                    .is_some_and(|text| text.ends_with("the agent's words"));
            }
        }
        noted
    };
    assert!(!noted().await, "nothing is said before the decision");
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation(&a, endpoint, &f.devices[0], proposal).await),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    assert!(
        endpoint.proposal(proposal).await.is_err(),
        "the decision is spent"
    );
    tokio::time::timeout(WAIT, async {
        while !noted().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the reason is in the space once the decision was confirmed");
    a.close().await;
    f.close().await;
}

/// A custodian whose class changed changes what the authority declares of its device, and the
/// declaration goes to the journal that the log's entry has to reflect (§7.11, §12.9). A round that
/// left it out would be refused, and SC-2 would wait for the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_round_declares_a_device_and_publishes_its_custodian() {
    let daemon = Clocked::start().await;
    let (endpoint, client) = (daemon.runtime.endpoint(), &daemon.client);
    let principal = daemon.runtime.principal();
    let carried = async || {
        let kt: KtCurrent = client
            .request(&KtRead { principal }, REQUEST)
            .await
            .unwrap();
        endpoint
            .custodian_published(kt.entry.unwrap())
            .await
            .unwrap()
    };
    for (round, class) in [
        rtk_types::CustodianClass::Sc3,
        rtk_types::CustodianClass::Sc2,
    ]
    .into_iter()
    .enumerate()
    {
        endpoint
            .state_standing(
                client,
                rtkd_core::second_device::host_mark(principal),
                Some(rtkd_core::platform::device_classes(endpoint.device())),
                vec![daemon.working.clone()],
            )
            .await
            .unwrap();
        endpoint
            .certify_custodian(
                rtk_crypto::X25519Public::from_bytes([9; 32]),
                endpoint.device_key(),
                Vec::new(),
                class,
                [round as u8; 32],
            )
            .await
            .unwrap();
        endpoint.state_custodian(client).await.unwrap();
        assert!(!carried().await);
        rtkd_core::identity::maintain_with(endpoint, client, Some(&daemon.authority))
            .await
            .unwrap();
        assert!(carried().await, "{class:?}");
    }
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contact_can_check_a_two_way_ssh_attestation_without_granting_a_role() {
    #[derive(Clone, serde::Serialize)]
    struct Direction {
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: rtk_types::Timestamp,
        expiry: rtk_types::Timestamp,
        direction: &'static str,
    }
    let f = Fixture::with_stranger(3).await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let principal = f.members[0].principal();
    let ssh = identity::SshKey::from_seed(89);
    let key = ssh.material();
    let KeyMaterial::Ssh(line) = &key else {
        unreachable!()
    };
    let fingerprint = ssh_key::PublicKey::from_openssh(line)
        .unwrap()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    let now = f.members[0].endpoint().now();
    let expiry = now.saturating_add(DurationMs::from_days(1));
    let class = rtk_crypto::StatementClass::new(
        "ratatoskr.identity.identity-attestation",
        KeyClass::Controller,
    );
    let claim = Direction {
        principal,
        key: key.clone(),
        validity_start: now,
        expiry,
        direction: "controller-to-external",
    };
    let evidence = rtk_identity::IdentityAttestation::from_signatures(
        principal,
        key.clone(),
        now,
        expiry,
        rtk_identity::AttestationSignature::Ed25519(f.working.sign(class, &claim).unwrap()),
        rtk_identity::AttestationSignature::Sshsig(ssh.sign(
            class,
            &Direction {
                direction: "external-to-controller",
                ..claim
            },
        )),
        None,
    )
    .unwrap()
    .evidence(None, None);
    let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: serde_json::from_value(serde_json::json!("identity-attestation")).unwrap(),
                key: key.clone(),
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
            evidence: Rce::new(&evidence).unwrap(),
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
    let page = api::completed(
        b.call::<ops::KeyList>(&PrincipalPageRequest {
            principal,
            cursor: None,
            limit: 10,
        })
        .await,
    );
    let card = page
        .items
        .iter()
        .find(|view| view.material.decode().unwrap() == key)
        .unwrap();
    let json = serde_json::to_value(card).unwrap();
    assert_eq!(json["fingerprint"], fingerprint);
    assert_eq!(json["attestations"][0]["purpose"], "identity-attestation");
    assert!(
        !f.members[0]
            .endpoint()
            .controller_set()
            .await
            .unwrap()
            .keys()
            .contains(&key)
    );
    b.close().await;
    a.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_replacement_cannot_add_an_allowance_after_a_renewal() {
    let daemon = Clocked::start().await;
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let lists = rtkd_core::config::ConsentConfig::default();
    rtkd_core::consent::apply(&daemon.runtime, &daemon.runtime, &lists)
        .await
        .unwrap();
    let endpoint = daemon.runtime.endpoint();
    let mut edit = consent_of(&daemon).await;
    let both = [&daemon.working, &daemon.recovery];
    let renewal = endpoint.consent_approved_again(edit.clone()).await.unwrap();
    endpoint
        .approve_consent_again(
            replace_consent(&daemon, renewal.clone(), &both)
                .statement
                .decode()
                .unwrap(),
        )
        .await
        .unwrap();
    edit.base_version = Some(edit.version);
    edit.version += 1;
    edit.rules.push(
        rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::Anyone,
            rtk_proto::ConsentAction::Dispatch,
            rtk_proto::ConsentDecision::Allow,
            None,
            rtk_proto::ConsentScope::Global,
            Some(endpoint.now().saturating_add(DurationMs::from_days(1))),
            false,
            None,
            None,
        )
        .unwrap(),
    );
    reported(
        a.call::<ops::ConsentReplace>(&replace_consent(&daemon, edit, &both))
            .await,
        Outcome::CasConflict,
    );
    assert_eq!(consent_of(&daemon).await, renewal);
    a.close().await;
    drop(daemon.runtime);
    daemon.broker.shutdown().await;
}

/// An approval of a high-authority call in the solo space of `runtime` that only a person can give.
async fn needs_a_person(runtime: &EndpointRuntime) -> rtk_types::ProposalId {
    let endpoint = runtime.endpoint();
    let (space, info) = runtime.ensure_solo().await.unwrap();
    let capability = endpoint
        .grant_capability(
            space,
            endpoint.device_key(),
            [rtk_policy::Right::new("fork").unwrap()].into(),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (_, request) = endpoint
        .request(rtk_sdk::RequestSpec {
            space,
            thread: info.main_thread,
            op: "fork".into(),
            args: rtk_codec::to_vec(&5_u32).unwrap(),
            capability,
            deadline: endpoint.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: rtk_types::WakeLevel::Normal,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    let asked = endpoint.approval_request(space, request).await.unwrap();
    let expiry = endpoint.now().saturating_add(DurationMs::from_mins(20));
    match endpoint
        .approve(asked, rtk_proto::ApprovalDecision::Approve, expiry)
        .await
    {
        Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => proposal,
        other => panic!("a person has to approve this: {other:?}"),
    }
}

/// §12.9 CC-2, §20.1 and §25 B3 and F1: somebody with one computer approves with a security key what
/// needs a person. Neither the code of a shared shell nor a touch does while their agents can reach
/// the session they read it in, and the refusal says both ways out. Where the installation's
/// custodian states that no agent does, the touch counts, for exactly the decision that was shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_touch_approves_for_a_person_only_where_no_agent_reaches_them() {
    use rtkd_core::ceremony::ShellDecision;
    let daemon = Clocked::start().await;
    daemon.read_feeds().await;
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let (context, owner) = owner_shell(&a);
    let context = Arc::new(context);
    let endpoint = daemon.runtime.endpoint();
    let approval = async || needs_a_person(&daemon.runtime).await;
    let ways_out = |error: rtkd_core::Error| {
        assert_eq!(error.outcome(), Outcome::SeparationRequired, "{error}");
        let reason = error.reason().unwrap().to_owned();
        for way in [
            "rtk enroll --add-device",
            "rtkd device join",
            "rtkd install --system --operator AGENTS --person YOU",
            "rtk enroll --security-key",
        ] {
            assert!(reason.contains(way), "{way}: {reason}");
        }
    };

    // ---- The shell that agents share ----
    let proposal = approval().await;
    let decide = async |proposal, answer: ShellDecision| {
        context
            .clone()
            .decide_in_shell(owner, proposal, answer)
            .await
    };
    let answer = |code, key| ShellDecision {
        code,
        decline: false,
        key,
        given: None,
    };
    let shown = decide(proposal, answer(None, None)).await.unwrap();
    let text = shown["reason"].as_str().unwrap();
    let (_, code) = text.rsplit_once("Code: ").unwrap();
    ways_out(
        decide(proposal, answer(Some(code.to_owned()), None))
            .await
            .unwrap_err(),
    );

    // ---- The key becomes the only controller ----
    let key = identity::Passkey::new();
    identity::decide_with(&context, owner, &[&key], None).await;
    let set = endpoint.controller_set().await.unwrap();
    assert_eq!(set.keys(), [key.material()]);
    let store = support::keys(daemon.dir.path()).await;
    for ours in ["daemon-working-controller", "daemon-recovery-controller"] {
        assert!(store.signing_key(ours).unwrap().is_none(), "{ours}");
    }

    // ---- A touch, over what `rendered` says was read ----
    let touch = async |proposal, rendered: Option<rtk_proto::RenderedDigest>| {
        identity::touch(&context, owner, proposal, &key, rendered).await
    };
    let by_key = async |proposal, touched: &(_, _)| {
        identity::by_key(&context, owner, proposal, touched).await
    };
    let touched = touch(proposal, None).await;
    ways_out(by_key(proposal, &touched).await.unwrap_err());
    // Nor does the endpoint take it from a program that signs with the device's key itself.
    let own = Signed::sign(
        touched.0.clone().confirmed_with(touched.1.clone()),
        &daemon.device,
    )
    .unwrap();
    let refused = endpoint.approve_with_ceremony(proposal, own).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::SeparationRequired);

    // ---- The custodian of the installation states that no agent reaches the person ----
    let state = async |apart: bool| {
        identity::agents_apart(&daemon.runtime, apart).await;
        maintain_clocked(&daemon).await;
    };
    // What key transparency says of the touch is what an authority and a custodian go by (§20.1).
    let listed = async |touched: &(rtk_proto::PresenceStatement, rtk_proto::Presence)| {
        let read = KtRead {
            principal: daemon.runtime.principal(),
        };
        let kt: KtCurrent = daemon.client.request(&read, REQUEST).await.unwrap();
        let confirmed = touched.0.clone().confirmed_with(touched.1.clone());
        kt.entry
            .unwrap()
            .touch_key(&confirmed, endpoint.now())
            .cloned()
    };
    assert_eq!(listed(&touched).await, None);
    // A change that only a person decides is proposed just where the key can confirm it.
    let rotate = async || {
        a.call::<ops::DeviceRotate>(&DeviceRequest {
            device: daemon.runtime.device(),
        })
        .await
    };
    reported(rotate().await, Outcome::SeparationRequired);
    state(true).await;
    proposed(rotate().await, Outcome::CeremonyRequired);
    // A touch over another text than the one it is given for decides nothing.
    let other = touch(proposal, Some(rtk_proto::RenderedDigest([7; 32]))).await;
    assert!(by_key(proposal, &other).await.is_err());
    let touched = touch(proposal, None).await;
    assert_eq!(listed(&touched).await, Some(key.material()));
    let approved = by_key(proposal, &touched).await.unwrap();
    assert_eq!(approved["outcome"], "durably-queued", "{approved}");

    // ---- It takes its word back when an administrator changed that ----
    let proposal = approval().await;
    state(false).await;
    reported(rotate().await, Outcome::SeparationRequired);
    let touched = touch(proposal, None).await;
    assert_eq!(listed(&touched).await, None);
    ways_out(by_key(proposal, &touched).await.unwrap_err());
}

/// §12.9, §20.1: a lost security key is replaced by the one that is left. That one alone waits out
/// the objection window, and until it closed both decide. Afterwards the lost key confirms nothing,
/// and the new one does. Somebody who has none left is told of the recovery code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_security_key_confirms_nothing_once_another_took_its_place() {
    use rtk_api::dto::Rce;
    use rtkd_core::security_key::KeyStep;
    let daemon = Clocked::start().await;
    daemon.read_feeds().await;
    let a = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let (context, owner) = owner_shell(&a);
    let context = Arc::new(context);
    let endpoint = daemon.runtime.endpoint();
    let [lost, left, new] = std::array::from_fn(|_| identity::Passkey::new());
    let set = async || endpoint.controller_set().await.unwrap().keys().to_vec();
    identity::decide_with(&context, owner, &[&lost, &left], None).await;
    assert_eq!(set().await, [lost.material(), left.material()]);
    identity::agents_apart(&daemon.runtime, true).await;
    maintain_clocked(&daemon).await;

    let id = lost.material().id().unwrap();
    let alone = context
        .key_step(
            owner,
            KeyStep::Plan {
                keys: vec![Rce::new(&new.material()).unwrap()],
                replaces: Some(id),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(alone.outcome(), Outcome::SeparationRequired);
    assert!(
        alone
            .to_string()
            .contains("`rtk enroll --recover-device` and your recovery code"),
        "{alone}"
    );

    let note = identity::decide_with(&context, owner, &[&new, &left], Some(id)).await;
    assert!(note.contains("Run the same command again"), "{note}");
    assert_eq!(set().await, [lost.material(), left.material()]);
    daemon.clock.advance(DurationMs::from_hours(72));
    daemon.clock.advance(DurationMs::from_mins(1));
    maintain_clocked(&daemon).await;
    daemon.read_feeds().await;
    let now = set().await;
    assert!(now.contains(&new.material()) && now.contains(&left.material()));
    assert!(!now.contains(&lost.material()));
    identity::decide_with(&context, owner, &[&new, &left], None).await;
    maintain_clocked(&daemon).await;

    let proposal = needs_a_person(&daemon.runtime).await;
    let old = identity::touch(&context, owner, proposal, &lost, None).await;
    let refused = identity::by_key(&context, owner, proposal, &old).await;
    assert!(refused.is_err(), "the lost key approves: {refused:?}");
    let good = identity::touch(&context, owner, proposal, &new, None).await;
    let approved = identity::by_key(&context, owner, proposal, &good).await;
    assert_eq!(approved.unwrap()["outcome"], "durably-queued");
}

/// §13.9 step 4, §20.1: the touch that says the codes are the same admits the member, and every
/// member of the space checks the key's signature that came with the Add. It stays good after the
/// key was replaced, because the Add was sequenced before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_member_accepts_an_admission_that_a_touch_confirmed() {
    let f = Fixture::with_humans(3, &[0]).await;
    f.publish_card().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    let (context, owner) = owner_shell(&a);
    let context = Arc::new(context);
    let approver = &f.members[0];
    let (key, other) = (identity::Passkey::new(), identity::Passkey::new());
    identity::decide_with(&context, owner, &[&key, &other], None).await;
    let request = api::completed(
        c.call::<ops::Join>(&JoinRequest {
            space: Some(f.space),
            link: None,
            note: "let me in".into(),
            accept_disclosure: false,
            introduction: None,
        })
        .await,
    )
    .request;
    until(async || {
        let waiting = approver.endpoint().join_requests(f.space).await.unwrap();
        waiting.iter().any(|waiting| waiting.request == request)
    })
    .await;
    reported(
        a.call::<ops::JoinApprove>(&JoinDecisionRequest {
            space: None,
            request,
            approve: true,
            proposal: None,
        })
        .await,
        Outcome::CeremonyRequired,
    );
    let asked = api::completed(a.call::<ops::JoinGet>(&JoinGetRequest { request }).await);
    let proposal = asked.proposal.expect("a ceremony waits");

    // Where agents reach the person, the touch admits nobody.
    let touched = identity::touch(&context, owner, proposal, &key, None).await;
    let refused = identity::by_key(&context, owner, proposal, &touched).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::SeparationRequired);

    identity::agents_apart(approver, true).await;
    rtkd_core::identity::maintain(approver).await.unwrap();
    let touched = identity::touch(&context, owner, proposal, &key, None).await;
    identity::by_key(&context, owner, proposal, &touched)
        .await
        .unwrap();
    let came = f.members[2].principal();
    let everywhere = async || {
        for member in &f.members {
            until(async || {
                let info = member.endpoint().space_info(f.space).await;
                info.is_ok_and(|info| info.members.contains(&came))
            })
            .await;
        }
    };
    everywhere().await;

    // Both keys are here, so the change needs no objection window.
    let next = identity::Passkey::new();
    let id = key.material().id().unwrap();
    identity::decide_with(&context, owner, &[&next, &key, &other], Some(id)).await;
    let set = approver.endpoint().controller_set().await.unwrap();
    assert!(!set.keys().contains(&key.material()));
    rtkd_core::identity::maintain(approver).await.unwrap();
    for member in &f.members[1..] {
        let client = member.sequencer().await.unwrap();
        // The daemon reads by itself as well, one at a time.
        until(async || {
            let read = member.endpoint().sync_member_identities(&client).await;
            read.is_ok()
        })
        .await;
    }
    everywhere().await;
    a.close().await;
    c.close().await;
    f.close().await;
}

/// §4.11. A controller still listed in the set cannot make a new decision
/// once the binding expires, even on a device with separated agents.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_touch_stops_counting_at_the_controller_role_deadline() {
    let daemon = Clocked::start().await;
    daemon.read_feeds().await;
    let api = api::Api::start(daemon.dir.path(), daemon.runtime.clone()).await;
    let (context, owner) = owner_shell(&api);
    let context = Arc::new(context);
    let key = identity::Passkey::new();
    identity::decide_with(&context, owner, &[&key], None).await;
    identity::agents_apart(&daemon.runtime, true).await;
    maintain_clocked(&daemon).await;
    let endpoint = daemon.runtime.endpoint();
    let (_, _, expiry) = bindings_of(&daemon)
        .await
        .into_iter()
        .find(|(material, _, _)| *material == key.material())
        .unwrap();
    let proposal = needs_a_person(&daemon.runtime).await;
    let (statement, presence) = identity::touch(&context, owner, proposal, &key, None).await;
    let confirmation = statement.confirmed_with(presence);
    endpoint
        .secret_activating_device(confirmation.clone())
        .await
        .unwrap();
    daemon.clock.set(expiry);
    daemon.read_feeds().await;
    assert!(
        endpoint
            .controller_set()
            .await
            .unwrap()
            .keys()
            .contains(&key.material())
    );
    assert_eq!(
        endpoint
            .secret_activating_device(confirmation)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
}
