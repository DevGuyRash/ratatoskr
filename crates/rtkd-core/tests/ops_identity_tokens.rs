#![cfg(any(unix, windows))]
use rtk_api::{LocalClient, Operation, dto::*, ops};
use rtk_types::{DurationMs, Generation, Outcome, PrincipalId};
use rtkd_core::{
    api::{ApiCaller, ApiExecutor, LocalApi},
    endpoint::EndpointRuntime,
    ops::DispatchContext,
};
use std::{sync::Arc, time::Duration};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
#[path = "../../rtk-sdk/tests/common/release.rs"]
#[allow(dead_code)]
mod release;
#[path = "support/static_kt.rs"]
mod static_kt;

struct Executor(Arc<DispatchContext>);
impl ApiExecutor for Executor {
    async fn execute(
        &self,
        caller: ApiCaller,
        request: rtk_api::Request,
    ) -> rtkd_core::Result<serde_json::Value> {
        rtkd_core::ops::dispatch_with_caller(
            Some(caller),
            request.operation(),
            request,
            self.0.clone(),
        )
        .await
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.0.changes.subscribe()
    }
    async fn apply_authority_feeds(
        &self,
        caller: rtkd_core::api::ApiCaller,
        feeds: rtk_proto::Signed<rtk_sdk::AuthorityFeeds>,
    ) -> rtkd_core::Result<()> {
        self.0.apply_authority_feeds(caller, feeds).await
    }
    async fn mint_agent(
        &self,
        caller: ApiCaller,
    ) -> rtkd_core::Result<rtkd_core::api::MintedAgent> {
        self.0.mint_agent(caller).await
    }
    async fn revoke_agent(
        &self,
        caller: ApiCaller,
        principal: PrincipalId,
    ) -> rtkd_core::Result<()> {
        self.0.revoke_agent(caller, principal).await
    }
}
pub(crate) struct Api {
    pub(crate) directory: tempfile::TempDir,
    pub(crate) runtime: Arc<EndpointRuntime>,
    pub(crate) client: LocalClient,
    context: Arc<DispatchContext>,
    header: rtk_ipc::BearerToken,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<rtkd_core::Result<()>>,
}
impl Api {
    async fn start() -> Self {
        let directory = rtk_testkit::private_tempdir().unwrap();
        let runtime = Arc::new(EndpointRuntime::open(directory.path()).await.unwrap());
        Self::with_runtime(directory, runtime).await
    }
    async fn with_runtime(directory: tempfile::TempDir, runtime: Arc<EndpointRuntime>) -> Self {
        let pool = Arc::new(
            rtk_crypto::ComputePool::new(1.try_into().unwrap(), 32.try_into().unwrap()).unwrap(),
        );
        let (changes, _) = watch::channel(0);
        let tokens = rtk_ipc::TokenRegistry::new();
        let token = tokens.mint(&mut rand_core::OsRng).unwrap();
        let context = Arc::new(DispatchContext {
            endpoint: Some(runtime.clone()),
            config: rtkd_core::config::ConfigStore::open(
                directory.path().join("daemon.toml"),
                Default::default(),
                pool,
            )
            .unwrap(),
            classes: ClassReport {
                construction_id: None,
                enforcement: rtk_types::EnforcementClass::X0,
                custodian: rtk_types::CustodianClass::Sc3,
                controller: rtk_types::ControllerSeparation::Cc3,
                delegate: rtk_types::DelegateClass::D2,
                basis: ClassBasis::Declared,
                s2_guidance: None,
                x2_unavailable: None,
                unavailable: vec![],
            },
            running: vec![DaemonRole::Endpoint],
            peers: vec![],
            custodian: None,
            state_dir: directory.path().to_owned(),
            embedded_broker: false,
            gateway: Default::default(),
            delegates: Default::default(),
            join_driver: Default::default(),
            changes,
            tokens: tokens.clone(),
            agents: rtkd_core::api::AgentDirectory::open(
                token.id(),
                &tokens,
                directory.path(),
                runtime.clone(),
            )
            .await
            .unwrap(),
            caller: None,
            lifecycle: Default::default(),
        });
        let socket = directory.path().join("api.sock");
        let server = LocalApi::bind(
            &socket,
            rtk_ipc::current_user_id(),
            tokens,
            Arc::new(Executor(context.clone())),
            &Default::default(),
        )
        .await
        .unwrap();
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let task = tokio::spawn(async move { server.run(cancel.cancelled()).await });
        let mut client = LocalClient::new(&socket, rtk_ipc::current_user_id());
        client.set_token(token.authorization_header());
        Self {
            directory,
            runtime,
            client,
            context,
            header: token.authorization_header(),
            stop,
            task,
        }
    }
    pub(crate) async fn call<O: Operation>(&self, input: &O::Request) -> Response<O::Result> {
        self.client
            .call::<O>(input, Duration::from_secs(30))
            .await
            .unwrap()
    }
    async fn shutdown(self) -> tempfile::TempDir {
        self.stop.cancel();
        self.task.await.unwrap().unwrap();
        self.directory
    }
    pub(crate) async fn close(self) {
        drop(self.shutdown().await);
    }
}
fn complete<T: std::fmt::Debug>(response: Response<T>) -> T {
    match response.reply {
        Reply::Completed { result } => result,
        other => panic!("expected completion: {other:?}"),
    }
}
fn refuse<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) {
    assert!(
        matches!(&response.reply, Reply::Reported { outcome, .. } if *outcome == expected),
        "expected {expected}, got {:?}",
        response.reply
    );
}
fn proposal<T: std::fmt::Debug>(response: Response<T>) -> rtk_types::ProposalId {
    match response.reply {
        Reply::Reported {
            outcome: Outcome::CeremonyRequired,
            proposal_id: Some(proposal),
            ..
        } => proposal,
        other => panic!("expected ceremony: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_agent_tokens_select_the_calling_identity_and_revocation_closes_admission() {
    let api = Api::start().await;
    let socket = api.directory.path().join("api.sock");
    let first = rtkd_core::api::mint_local_agent(&socket, rtk_ipc::current_user_id(), &api.header)
        .await
        .unwrap();
    let second = rtkd_core::api::mint_local_agent(&socket, rtk_ipc::current_user_id(), &api.header)
        .await
        .unwrap();
    assert_ne!(first.principal, second.principal);
    assert_ne!(first.principal, api.runtime.principal());
    let mut first_client = LocalClient::new(&socket, rtk_ipc::current_user_id());
    first_client.set_token(
        rtk_ipc::BearerToken::from_authorization(zeroize::Zeroizing::new(
            first.authorization.as_str().to_owned(),
        ))
        .unwrap(),
    );
    let devices = complete(
        first_client
            .call::<ops::DeviceList>(
                &PrincipalPageRequest {
                    principal: first.principal,
                    cursor: None,
                    limit: 10,
                },
                Duration::from_secs(20),
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        devices.items[0]
            .certificate
            .decode()
            .unwrap()
            .statement
            .device,
        first.device
    );
    refuse(
        first_client
            .call::<ops::DeviceRevoke>(
                &DeviceRequest {
                    device: api.runtime.device(),
                },
                Duration::from_secs(20),
            )
            .await
            .unwrap(),
        Outcome::PolicyDenied,
    );
    refuse(
        first_client
            .call::<ops::KeyList>(
                &PrincipalPageRequest {
                    principal: api.runtime.principal(),
                    cursor: None,
                    limit: 10,
                },
                Duration::from_secs(20),
            )
            .await
            .unwrap(),
        Outcome::NotFound,
    );
    assert!(
        rtkd_core::api::mint_local_agent(&socket, rtk_ipc::current_user_id(), &first.authorization)
            .await
            .is_err()
    );
    assert!(
        rtkd_core::api::revoke_local_agent(
            &socket,
            rtk_ipc::current_user_id(),
            &first.authorization,
            second.principal
        )
        .await
        .is_err()
    );
    rtkd_core::api::revoke_local_agent(
        &socket,
        rtk_ipc::current_user_id(),
        &api.header,
        first.principal,
    )
    .await
    .unwrap();
    async fn assert_revoked(client: &LocalClient, principal: PrincipalId) {
        let error = client
            .call::<ops::DeviceList>(
                &PrincipalPageRequest {
                    principal,
                    cursor: None,
                    limit: 10,
                },
                Duration::from_secs(20),
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind, rtk_api::ErrorKind::Authentication);
    }
    assert_revoked(&first_client, first.principal).await;
    let directory = api.shutdown().await;
    let stray = directory.path().join("agents/principal-noncanonical");
    std::fs::create_dir(&stray).unwrap();
    let runtime = Arc::new(EndpointRuntime::open(directory.path()).await.unwrap());
    let api = Api::with_runtime(directory, runtime).await;
    assert!(std::fs::read_dir(stray).unwrap().next().is_none());
    assert_revoked(&first_client, first.principal).await;
    let mut second_client = LocalClient::new(&socket, rtk_ipc::current_user_id());
    second_client.set_token(second.authorization);
    let devices = complete(
        second_client
            .call::<ops::DeviceList>(
                &PrincipalPageRequest {
                    principal: second.principal,
                    cursor: None,
                    limit: 10,
                },
                Duration::from_secs(20),
            )
            .await
            .unwrap(),
    );
    assert_eq!(devices.items.len(), 1);
    assert_eq!(
        devices.items[0]
            .certificate
            .decode()
            .unwrap()
            .statement
            .device,
        second.device
    );
    api.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_ceremonies_bind_the_operation_and_target_and_never_perform_a_mutation() {
    let api = Api::start().await;
    let device = api.runtime.device();
    let principal = api.runtime.principal();
    refuse(
        api.call::<ops::DeviceRevoke>(&DeviceRequest { device })
            .await,
        Outcome::PolicyDenied,
    );
    // Nobody here could confirm a change of this device's key, so none is proposed.
    refuse(
        api.call::<ops::DeviceRotate>(&DeviceRequest { device })
            .await,
        Outcome::SeparationRequired,
    );
    let recover = proposal(
        api.call::<ops::Recover>(&RecoverRequest {
            principal,
            lost_devices: vec![device],
        })
        .await,
    );
    let pending = complete(
        api.call::<ops::ProposalGet>(&ProposalRequest { proposal: recover })
            .await,
    )
    .proposal
    .decode()
    .unwrap();
    assert_eq!(
        rtk_codec::from_slice::<rtk_sdk::TypedDecision>(&pending.decision).unwrap(),
        rtk_sdk::TypedDecision::Identity(rtk_sdk::identity_ops::IdentityDecision::Recover {
            principal,
            lost_devices: vec![device],
        })
    );
    assert_eq!(
        complete(api.call::<ops::DeviceGet>(&DeviceRequest { device }).await)
            .certificate
            .decode()
            .unwrap()
            .statement
            .device,
        device
    );
    // A new device joins this principal only through an out-of-band link.
    refuse(
        api.call::<ops::Enroll>(&EnrollRequest {
            new_device: true,
            principal: Some(principal),
            display_name: "new device".into(),
            org: None,
            link: None,
        })
        .await,
        Outcome::Malformed,
    );
    refuse(
        api.call::<ops::Recover>(&RecoverRequest {
            principal: PrincipalId::from_bytes([99; 16]),
            lost_devices: vec![],
        })
        .await,
        Outcome::PolicyDenied,
    );
    refuse(
        api.call::<ops::Recover>(&RecoverRequest {
            principal,
            lost_devices: vec![rtk_types::DeviceId::from_bytes([99; 16])],
        })
        .await,
        Outcome::PolicyDenied,
    );
    let keys = complete(
        api.call::<ops::KeyList>(&PrincipalPageRequest {
            principal,
            cursor: None,
            limit: 1,
        })
        .await,
    );
    assert_eq!(keys.items.len(), 1);
    assert_eq!(keys.next_cursor.as_deref(), Some("1"));
    let key = keys.items[0].key;
    let proof = Rce::new(&rtk_identity::BindingRevocationProof::OpenPgp {
        certificate: "certificate".into(),
        revocation: "revocation".into(),
    })
    .unwrap();
    // A native controller key holds no binding: it leaves the set by a controller change.
    refuse(
        api.call::<ops::KeyRevoke>(&KeyRequest {
            principal,
            key,
            proof: proof.clone(),
        })
        .await,
        Outcome::PolicyDenied,
    );
    refuse(
        api.call::<ops::KeyRevoke>(&KeyRequest {
            principal: PrincipalId::from_bytes([99; 16]),
            key,
            proof,
        })
        .await,
        Outcome::PolicyDenied,
    );
    let now = api.runtime.endpoint().now();
    let statement = rtk_proto::SignedControllerStatement {
        statement: rtk_proto::ControllerStatement {
            principal,
            signed_at: now,
            body: rtk_proto::ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: rtk_proto::BindingRole::Controller,
                key: keys.items[0].material.decode().unwrap(),
                validity_start: now,
                expiry: now.saturating_add(rtk_types::DurationMs::from_hours(1)),
                status_sources: vec![],
            }),
        },
        signatures: vec![],
    };
    let evidence = Rce::new(&rtk_identity::BindingEvidence {
        controller_signature: rtk_identity::AttestationSignature::Sshsig("controller".into()),
        external_signature: rtk_identity::AttestationSignature::Sshsig("external".into()),
        openpgp_certificate: None,
        external_key_expiry: None,
        status: None,
    })
    .unwrap();
    proposal(
        api.call::<ops::KeyBind>(&KeyBindRequest {
            statement: Rce::new(&statement).unwrap(),
            evidence: evidence.clone(),
        })
        .await,
    );
    let mut foreign = statement;
    foreign.statement.principal = PrincipalId::from_bytes([99; 16]);
    refuse(
        api.call::<ops::KeyBind>(&KeyBindRequest {
            statement: Rce::new(&foreign).unwrap(),
            evidence,
        })
        .await,
        Outcome::PolicyDenied,
    );
    refuse(
        api.call::<ops::HandleIssue>(&HandleIssueRequest {
            principal,
            handle: "Alice@example.org".into(),
        })
        .await,
        Outcome::TargetUnavailable,
    );
    refuse(
        api.call::<ops::HandleRename>(&HandleRenameRequest {
            principal,
            from: "alice@example.org".into(),
            to: "bob@example.org".into(),
            forward_until: None,
            approval: None,
        })
        .await,
        Outcome::TargetUnavailable,
    );
    refuse(
        api.call::<ops::HandleIssue>(&HandleIssueRequest {
            principal: PrincipalId::from_bytes([99; 16]),
            handle: "alice@example.org".into(),
        })
        .await,
        Outcome::PolicyDenied,
    );
    refuse(
        api.call::<ops::HandleRename>(&HandleRenameRequest {
            principal,
            from: "alice@example.org".into(),
            to: "bob@elsewhere.org".into(),
            forward_until: None,
            approval: None,
        })
        .await,
        Outcome::PolicyDenied,
    );
    refuse(
        api.call::<ops::HandleResolve>(&HandleRequest {
            handle: "nobody@example.org".into(),
        })
        .await,
        Outcome::TargetUnavailable,
    );
    api.close().await;
}

/// A two-principal MLS fixture. The receipt driver signs with the fixture's own broker key;
/// admission uses real certificates, witnessed proofs, consent, commits and Welcome processing.
pub(crate) struct OrderedReceipts {
    // The pair fixture supplies the issuer of a later sibling certificate.
    #[allow(dead_code)]
    pub(crate) first: rtk_crypto::SigningKey,
    pub(crate) key: rtk_crypto::SigningKey,
    franking: rtk_crypto::BrokerFrankingKey,
    next: u64,
    log: Vec<rtk_proto::Deliver>,
    /// Where the log stands that the fixture's lookups come from.
    kt: rtk_proto::KtTreeHead,
}
impl OrderedReceipts {
    /// Start `runtime`'s own broker. Its log is not the one [`static_kt`] pins, so each round in
    /// which the daemon asks it takes the freshness of the log away. It stops asking here, and the
    /// broker's key says once more where the pinned log stands.
    // Used where `ops_identity_native_members` includes this file.
    #[allow(dead_code)]
    pub(crate) async fn start_broker(&self, runtime: &EndpointRuntime) {
        runtime.start_embedded_broker().await.unwrap();
        runtime.stop_monitoring().await;
        let feeds = rtk_sdk::AuthorityFeeds {
            kt_head: Some(self.kt),
            kt_at: Some(runtime.endpoint().now()),
            ..Default::default()
        };
        runtime
            .endpoint()
            .apply_feeds(rtk_proto::Signed::sign(feeds, &self.key).unwrap())
            .await
            .unwrap();
    }
    async fn drain(&mut self, sender: &rtk_sdk::Endpoint, recipient: Option<&rtk_sdk::Endpoint>) {
        for _ in 0..128 {
            let batch = sender.outbox_batch(128).await.unwrap();
            if batch.is_empty() {
                return;
            }
            for (id, wire) in batch {
                let space = wire.header.statement.space;
                let epoch = sender.space_info(space).await.unwrap().epoch;
                self.next = sender.space_info(space).await.unwrap().cursor.0 + 1;
                let seq = rtk_types::Seq(self.next);
                let context = rtk_crypto::FrankingContext {
                    sender: wire.header.statement.sender_device,
                    space,
                    epoch,
                    seq,
                };
                let annotation = rtk_proto::Signed::sign(
                    rtk_proto::DeliveryAnnotation {
                        wake_window: None,
                        readmitted: None,
                        proven_parent: None,
                        request_hop_limit: None,
                        claim_exhausted: false,
                        space,
                        seq,
                        generation: rtk_types::Generation(1),
                        delivered_at: sender.now(),
                        wake_granted: rtk_types::WakeLevel::None,
                        header_digest: wire.header.digest().unwrap(),
                        epoch,
                        franking_tag: rtk_crypto::broker_tag(
                            &self.franking,
                            &wire.header.statement.content_commitment,
                            &context,
                        ),
                    },
                    &self.key,
                )
                .unwrap();
                let delivery = rtk_proto::Deliver {
                    header: wire.header,
                    mls: wire.mls,
                    annotation,
                };
                self.log.push(delivery.clone());
                let reports = sender.process_delivery(delivery.clone()).await.unwrap();
                assert!(
                    matches!(
                        sender.outbox_status(id).await.unwrap(),
                        rtk_sdk::OutboxStatus::Accepted { .. }
                    ),
                    "fixture acceptance blocked: seq {seq:?}, cursor {:?}, reports {reports:?}",
                    sender.space_info(space).await.unwrap().cursor
                );
                if let Some(recipient) = recipient {
                    recipient.process_delivery(delivery).await.unwrap();
                }
            }
        }
        panic!("fixture outbox did not drain");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_member_spaces_enforce_administration_invitation_projection_and_thread_guards() {
    let (alice, bob, mut receipts) = member_pair().await;
    let a = alice.runtime.endpoint();
    let b = bob.runtime.endpoint();
    let mut create = support_create();
    create.name = "two member project".into();
    create.template = "template.team".parse().unwrap();
    create.history_policy = HistoryPolicy::None;
    let space = complete(alice.call::<ops::SpaceCreate>(&create).await);
    let invitation = a
        .invite(space.space, bob.runtime.principal())
        .await
        .unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = b.consider_invitation(invitation).await.unwrap()
    else {
        panic!("fixture consent permits admission");
    };
    let pending = a.admit(*offer).await.unwrap();
    receipts.drain(a, None).await;
    b.accept_welcome(a.welcome(pending).await.unwrap())
        .await
        .unwrap();
    for delivery in &receipts.log {
        if delivery.annotation.statement.seq > b.space_info(space.space).await.unwrap().cursor {
            b.process_delivery(delivery.clone()).await.unwrap();
        }
    }
    receipts.drain(a, Some(b)).await;
    assert_eq!(a.space_info(space.space).await.unwrap().members.len(), 2);
    assert_eq!(b.space_info(space.space).await.unwrap().members.len(), 2);
    let thread = complete(
        bob.call::<ops::ThreadCreate>(&ThreadCreateRequest {
            default_burn: None,
            space: space.space,
            title: "member thread".into(),
            retention: None,
        })
        .await,
    );
    // Bob's outbox must share the fixture sequencer's total order.
    receipts.drain(b, Some(a)).await;
    // Bob is in already: there is nobody left to bring in.
    let invite = |principal| InviteRequest {
        space: space.space,
        target: PrincipalTarget::Id { principal },
        note: None,
    };
    let again = invite(bob.runtime.principal());
    assert!(complete(alice.call::<ops::SpaceInvite>(&again).await).accepted);
    refuse(
        bob.call::<ops::SpaceInvite>(&invite(alice.runtime.principal()))
            .await,
        Outcome::PolicyDenied,
    );
    refuse(
        bob.call::<ops::SpaceRemove>(&RemoveRequest {
            space: space.space,
            principal: alice.runtime.principal(),
            since: None,
            device: None,
        })
        .await,
        Outcome::PolicyDenied,
    );
    let update: SpaceUpdateRequest =
        serde_json::from_value(serde_json::json!({ "space": space.space, "if_generation": 1 }))
            .unwrap();
    refuse(
        bob.call::<ops::SpaceUpdate>(&update).await,
        Outcome::PolicyDenied,
    );
    let envelope = EnvelopeRequest {
        existing_messages: None,
        space: space.space,
        if_generation: Generation(1),
        retention: rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(7)))
            .unwrap(),
        allowed_triggers: vec![],
        default_burn: None,
        compact_tombstones: true,
        force_mls_update: true,
        reporting: false,
        auditor: None,
    };
    refuse(
        bob.call::<ops::SpacePolicySetEnvelope>(&envelope).await,
        Outcome::PolicyDenied,
    );
    refuse(
        bob.call::<ops::SpaceLegalHoldApply>(&LegalHoldRequest {
            space: space.space,
            if_generation: Generation(1),
            floor: DurationMs::from_days(1),
            ceiling: None,
        })
        .await,
        Outcome::PolicyDenied,
    );
    let fake_source = rtk_types::MessageRef {
        space: space.space,
        seq: rtk_types::Seq(1),
        header_digest: rtk_types::HeaderDigest::from_bytes([11; 32]),
    };
    refuse(
        bob.call::<ops::SpaceFork>(&ForkRequest {
            create: support_create(),
            sources: vec![fake_source],
        })
        .await,
        Outcome::PolicyDenied,
    );
    refuse(
        bob.call::<ops::DeviceRevoke>(&DeviceRequest {
            device: alice.runtime.device(),
        })
        .await,
        Outcome::PolicyDenied,
    );
    refuse(
        bob.call::<ops::DeviceRotate>(&DeviceRequest {
            device: alice.runtime.device(),
        })
        .await,
        Outcome::PolicyDenied,
    );
    a.publish_authority(
        space.space,
        bob.runtime.principal(),
        rtk_sdk::AuthorityRules {
            rights: Some(std::collections::BTreeSet::new()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    receipts.drain(a, Some(b)).await;
    refuse(
        bob.call::<ops::ThreadCreate>(&ThreadCreateRequest {
            default_burn: None,
            space: space.space,
            title: "unauthorized".into(),
            retention: None,
        })
        .await,
        Outcome::PolicyDenied,
    );
    refuse(
        bob.call::<ops::ThreadList>(&PageRequest {
            space: Some(space.space),
            cursor: None,
            limit: 10,
        })
        .await,
        Outcome::NotVisible,
    );
    refuse(
        bob.call::<ops::ThreadFollow>(&ThreadRequest {
            space: space.space,
            thread: thread.thread,
        })
        .await,
        Outcome::PolicyDenied,
    );
    refuse(
        bob.call::<ops::ThreadUnfollow>(&ThreadRequest {
            space: space.space,
            thread: thread.thread,
        })
        .await,
        Outcome::PolicyDenied,
    );
    alice.close().await;
    bob.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaving_stops_send_and_processing_and_a_peer_consumes_the_self_remove() {
    let (alice, bob, mut receipts) = member_pair().await;
    let a = alice.runtime.endpoint();
    let b = bob.runtime.endpoint();
    let mut create = support_create();
    create.template = "template.team".parse().unwrap();
    create.history_policy = HistoryPolicy::None;
    let space = complete(alice.call::<ops::SpaceCreate>(&create).await).space;
    let rtk_sdk::JoinDecision::Offer(offer) = b
        .consider_invitation(a.invite(space, bob.runtime.principal()).await.unwrap())
        .await
        .unwrap()
    else {
        panic!("join consent");
    };
    let pending = a.admit(*offer).await.unwrap();
    receipts.drain(a, None).await;
    b.accept_welcome(a.welcome(pending).await.unwrap())
        .await
        .unwrap();
    for delivery in &receipts.log {
        if delivery.annotation.statement.space == space
            && delivery.annotation.statement.seq > b.space_info(space).await.unwrap().cursor
        {
            b.process_delivery(delivery.clone()).await.unwrap();
        }
    }
    let thread = b.space_info(space).await.unwrap().main_thread;
    let text = |value: &str| {
        rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: value.into(),
                supersedes: None,
            }),
        )
    };
    refuse(
        bob.call::<ops::SpaceLeave>(&SpaceLeaveRequest {
            space,
            leave_unadministered: true,
        })
        .await,
        Outcome::LeavePending,
    );
    let leave = b.request_space_leave(space).await.unwrap();
    let view = complete(bob.call::<ops::SpaceGet>(&SpaceRequest { space }).await);
    let pending = serde_json::to_value(&view).unwrap();
    let pending = &pending["pending_leaves"][0];
    assert_eq!(
        pending["principal"],
        serde_json::json!(bob.runtime.principal())
    );
    assert_eq!(pending["overdue"], false);
    assert!(!pending["due_at"].is_null());
    refuse(
        bob.call::<ops::SpaceLeave>(&SpaceLeaveRequest {
            space,
            leave_unadministered: true,
        })
        .await,
        Outcome::LeavePending,
    );
    assert_eq!(
        b.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Leaving
    );
    use rtk_types::HasOutcome;
    assert_eq!(
        b.send(text("refused after leave"))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(b.request_space_leave(space).await.unwrap(), leave);
    receipts.drain(b, Some(a)).await;
    let id = a.send(text("never processed by leaver")).await.unwrap();
    receipts.drain(a, Some(b)).await;
    assert_eq!(
        b.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Removed
    );
    assert!(
        !a.space_info(space)
            .await
            .unwrap()
            .members
            .contains(&bob.runtime.principal())
    );
    assert!(b.body(a.sent_ref(id).await.unwrap()).await.is_err());
    let explained = complete(
        bob.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Consent(bob.runtime.principal()),
            diagram: false,
        })
        .await,
    );
    assert!(
        explained.detail.unwrap()["consent"]["non_waivable"]
            .as_str()
            .unwrap()
            .contains("already removed")
    );
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_admin_peer_commits_the_creators_self_remove() {
    let (alice, bob, mut receipts) = member_pair().await;
    let a = alice.runtime.endpoint();
    let b = bob.runtime.endpoint();
    let mut create = support_create();
    create.template = "template.team".parse().unwrap();
    create.history_policy = HistoryPolicy::None;
    let space = complete(alice.call::<ops::SpaceCreate>(&create).await).space;
    let rtk_sdk::JoinDecision::Offer(offer) = b
        .consider_invitation(a.invite(space, bob.runtime.principal()).await.unwrap())
        .await
        .unwrap()
    else {
        panic!("join consent");
    };
    let pending = a.admit(*offer).await.unwrap();
    receipts.drain(a, None).await;
    b.accept_welcome(a.welcome(pending).await.unwrap())
        .await
        .unwrap();
    for delivery in &receipts.log {
        if delivery.annotation.statement.space == space
            && delivery.annotation.statement.seq > b.space_info(space).await.unwrap().cursor
        {
            b.process_delivery(delivery.clone()).await.unwrap();
        }
    }
    let a = bob.runtime.endpoint();
    let b = alice.runtime.endpoint();
    assert!(
        !a.authority_view(space, bob.runtime.principal())
            .await
            .unwrap()
            .rights
            .iter()
            .any(|right| right.as_str() == "space:admin")
    );
    let thread = b.space_info(space).await.unwrap().main_thread;
    let text = |value: &str| {
        rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: value.into(),
                supersedes: None,
            }),
        )
    };
    refuse(
        alice
            .call::<ops::SpaceLeave>(&SpaceLeaveRequest {
                space,
                leave_unadministered: true,
            })
            .await,
        Outcome::LeavePending,
    );
    let leave = b.request_space_leave(space).await.unwrap();
    refuse(
        alice
            .call::<ops::SpaceLeave>(&SpaceLeaveRequest {
                space,
                leave_unadministered: true,
            })
            .await,
        Outcome::LeavePending,
    );
    assert_eq!(
        b.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Leaving
    );
    use rtk_types::HasOutcome;
    assert_eq!(
        b.send(text("refused after leave"))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(b.request_space_leave(space).await.unwrap(), leave);
    receipts.drain(b, Some(a)).await;
    let id = a.send(text("never processed by leaver")).await.unwrap();
    receipts.drain(a, Some(b)).await;
    assert_eq!(
        b.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Removed
    );
    assert!(
        !a.space_info(space)
            .await
            .unwrap()
            .members
            .contains(&alice.runtime.principal())
    );
    assert!(b.body(a.sent_ref(id).await.unwrap()).await.is_err());
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forks_execute_at_the_same_label_and_consume_approval_when_the_label_weakens() {
    use rtk_types::{ConfidentialityLabel, HasOutcome};
    let (alice, bob, mut receipts) = member_pair().await;
    let a = alice.runtime.endpoint();
    a.verify_client_release(
        release::reviewed(3),
        release::update(3, a.now(), &[1, 2]),
        0,
    )
    .await
    .unwrap();
    let checkpoint = a
        .monitoring_inputs()
        .await
        .unwrap()
        .2
        .expect("authenticated admission head");
    a.apply_kt_checkpoint(checkpoint, vec![]).await.unwrap();
    let mut create = support_create();
    create.template = "template.team".parse().unwrap();
    create.history_policy = HistoryPolicy::None;
    let source = complete(alice.call::<ops::SpaceCreate>(&create).await).space;
    assert_eq!(
        a.space_info(source).await.unwrap().label,
        ConfidentialityLabel::HostConfidential
    );
    let thread = a.space_info(source).await.unwrap().main_thread;
    a.publish_derivative_consent(source, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    receipts.drain(a, None).await;
    let mut compose = rtk_sdk::Compose::new(
        source,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "selected fork content".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.project = rtk_proto::DerivativeValue::Allow;
    let id = a.send(compose).await.unwrap();
    receipts.drain(a, None).await;
    let reference = a.sent_ref(id).await.unwrap();
    let rights: std::collections::BTreeSet<_> = ["read", "send", "project"]
        .into_iter()
        .map(|right| rtk_policy::Right::new(right).unwrap())
        .collect();
    a.publish_authority(
        source,
        alice.runtime.principal(),
        rtk_sdk::AuthorityRules {
            rights: Some(rights.clone()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    receipts.drain(a, None).await;
    create.name = "selected fork".into();
    let spaces = a.spaces().await.unwrap().len();
    for denied in ["project", "*"] {
        a.publish_authority(
            source,
            alice.runtime.principal(),
            rtk_sdk::AuthorityRules {
                rights: Some(rights.clone()),
                restrictions: rtk_policy::MandatoryRestrictions {
                    denied_rights: [rtk_policy::Right::new(denied).unwrap()].into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
        receipts.drain(a, None).await;
        refuse(
            alice
                .call::<ops::SpaceFork>(&ForkRequest {
                    create: create.clone(),
                    sources: vec![reference],
                })
                .await,
            Outcome::PolicyDenied,
        );
        assert_eq!(a.spaces().await.unwrap().len(), spaces);
    }
    a.publish_authority(
        source,
        alice.runtime.principal(),
        rtk_sdk::AuthorityRules {
            rights: Some(rights),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    receipts.drain(a, None).await;
    let fork = complete(
        alice
            .call::<ops::SpaceFork>(&ForkRequest {
                create: create.clone(),
                sources: vec![reference],
            })
            .await,
    );
    assert_ne!(fork.space, source);
    assert_eq!(fork.name, "selected fork");
    receipts.drain(a, None).await;
    let copied = receipts
        .log
        .iter()
        .rev()
        .find(|delivery| delivery.annotation.statement.space == fork.space)
        .unwrap()
        .annotation
        .statement
        .message_ref();
    let manifest = a.projection_manifest(copied).await.unwrap();
    assert_eq!(manifest.statement.selection.sources, vec![reference]);
    assert!(!manifest.statement.declassified);
    let recorded = a.disclosures(source, None, 10).await.unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].intent.statement.path,
        rtk_proto::DisclosurePath::Projection
    );
    assert_eq!(
        recorded[0].intent.statement.object,
        rtk_proto::DisclosedObject::Message(reference)
    );
    let inventory = complete(
        alice
            .call::<ops::SpaceInventory>(&SpaceRequest { space: source })
            .await,
    );
    assert!(
        inventory
            .declared_destinations
            .contains(&format!("projection to {}", fork.space))
    );
    let rtk_proto::Payload::External(value) = a.body(copied).await.unwrap().payload else {
        panic!("derived copy");
    };
    let content: rtk_sdk::DerivedContent = rtk_codec::from_slice(&value.content).unwrap();
    assert!(
        matches!(&content.payloads[0], rtk_proto::Payload::Text(text) if text.text == "selected fork content")
    );

    // Frontend provenance follows nested message references and unfiltered space listings.
    let caller = ApiCaller {
        uid: rtk_ipc::current_user_id(),
        token: alice
            .context
            .tokens
            .verify_authorization(alice.header.as_str())
            .unwrap(),
        frontend: Some(rtkd_core::frontend::FrontendClass::HostTrusting),
        administrator: false,
        person: false,
    };
    let locator = a
        .create_locator_artifact(rtk_proto::LocatorTarget {
            space: source,
            kind: rtk_proto::LocatorKind::Message,
            seq: reference.seq,
            header_digest: reference.header_digest,
        })
        .await
        .unwrap();
    for request in [
        rtk_api::Request::LocatorResolve(LocatorResolveRequest {
            locator: Rce::new(&locator).unwrap(),
        }),
        rtk_api::Request::Dm(DmRequest::FromBridged {
            from_bridged: source,
        }),
        rtk_api::Request::MessageRead(
            serde_json::from_value(serde_json::json!({"message": reference})).unwrap(),
        ),
        rtk_api::Request::ThreadList(PageRequest {
            space: Some(source),
            cursor: None,
            limit: 10,
        }),
        rtk_api::Request::SpaceList(PageRequest {
            space: None,
            cursor: None,
            limit: 10,
        }),
        rtk_api::Request::Inbox(InboxRequest {
            page: PageRequest {
                space: None,
                cursor: None,
                limit: 10,
            },
            wait: DurationMs::ZERO,
            mentioned: false,
            replied_to: false,
        }),
        rtk_api::Request::MessageSearch(SearchRequest {
            space: None,
            query: "selected".into(),
            page: PageRequest {
                space: None,
                cursor: None,
                limit: 10,
            },
        }),
    ] {
        let error = rtkd_core::ops::dispatch_with_caller(
            Some(caller),
            request.operation(),
            request,
            alice.context.clone(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error.outcome(),
            Outcome::ProhibitedCombination { .. }
        ));
    }

    // A shorter destination freshness bound makes this label weaker; declassify is scoped
    // to that move, and the complete immutable selection is confirmed once.
    create.kt_max_staleness = Some(DurationMs::from_millis(1));
    refuse(
        alice
            .call::<ops::SpaceFork>(&ForkRequest {
                create: create.clone(),
                sources: vec![reference],
            })
            .await,
        Outcome::PolicyDenied,
    );
    let rights: std::collections::BTreeSet<_> = ["read", "send", "project", "declassify"]
        .into_iter()
        .map(|right| rtk_policy::Right::new(right).unwrap())
        .collect();
    // A grant alone is insufficient when this device cannot meet the source floor.
    let mut restricted = rtk_sdk::AuthorityRules {
        rights: Some(rights.clone()),
        ..Default::default()
    };
    restricted.minimums.require(
        rtk_policy::Right::new("declassify").unwrap(),
        rtk_types::EnforcementClass::X2,
    );
    a.publish_authority(source, alice.runtime.principal(), restricted)
        .await
        .unwrap();
    receipts.drain(a, None).await;
    refuse(
        alice
            .call::<ops::SpaceFork>(&ForkRequest {
                create: create.clone(),
                sources: vec![reference],
            })
            .await,
        Outcome::PolicyDenied,
    );
    a.publish_authority(
        source,
        alice.runtime.principal(),
        rtk_sdk::AuthorityRules {
            rights: Some(rights),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    receipts.drain(a, None).await;
    let proposal = proposal(
        alice
            .call::<ops::SpaceFork>(&ForkRequest {
                create,
                sources: vec![reference],
            })
            .await,
    );
    let pending = a.proposal(proposal).await.unwrap();
    let request = rtk_api::Request::ProposalGet(ProposalRequest { proposal });
    let error = rtkd_core::ops::dispatch_with_caller(
        Some(caller),
        request.operation(),
        request,
        alice.context.clone(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error.outcome(),
        Outcome::ProhibitedCombination { .. }
    ));
    let rtk_sdk::TypedDecision::SpaceFork { destination, .. } =
        rtk_codec::from_slice(&pending.proposal.decision).unwrap()
    else {
        panic!("fork decision");
    };
    assert!(a.space_info(destination).await.is_err());
    let confirmation = a
        .confirm_proposal(
            pending.proposal,
            rtk_proto::CeremonyDecision::Confirm,
            rtk_proto::CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let result = alice
        .call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: Vec::new(),
            proposal,
            confirmation: Some(Rce::new(&confirmation).unwrap()),
        })
        .await;
    assert_eq!(complete(result).generation, Generation(1));
    assert!(a.space_info(destination).await.is_ok());
    assert!(a.proposal(proposal).await.is_err());
    receipts.drain(a, None).await;
    let copied = receipts
        .log
        .iter()
        .rev()
        .find(|delivery| delivery.annotation.statement.space == destination)
        .unwrap()
        .annotation
        .statement
        .message_ref();
    assert!(
        a.projection_manifest(copied)
            .await
            .unwrap()
            .statement
            .declassified
    );
    assert_eq!(a.disclosures(source, None, 10).await.unwrap().len(), 2);
    alice.close().await;
    bob.close().await;
}

pub(crate) fn support_create() -> SpaceCreateRequest {
    SpaceCreateRequest {
        external_rejoin: false,
        name: "notes".into(),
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
    }
}

pub(crate) async fn member_pair() -> (Api, Api, OrderedReceipts) {
    member_pair_with_sibling(false).await
}

pub(crate) async fn member_pair_with_sibling(sibling: bool) -> (Api, Api, OrderedReceipts) {
    use rtk_crypto::{FileKeyStore, KeyStore, MachineId, MachineKey, Unlock};
    use rtk_proto::{
        ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
        Signed,
    };
    use rtk_types::{DurationMs, Generation};
    let alice = {
        let directory = rtk_testkit::private_tempdir().unwrap();
        let runtime = Arc::new(static_kt::open(directory.path()).await);
        Api::with_runtime(directory, runtime).await
    };
    let directory = rtk_testkit::private_tempdir().unwrap();
    rtk_ipc::ensure_secure_socket_dir(directory.path().join("endpoint")).unwrap();
    rtk_ipc::ensure_secure_socket_dir(directory.path().join("broker")).unwrap();
    for file in [
        "daemon.org",
        "endpoint/machine.key",
        "endpoint/keys.rce",
        "endpoint/keys.rce.params",
        "broker/broker.seed",
        "remote-broker.rce",
        "kt-trust.rce",
    ] {
        let mut source = std::fs::File::open(alice.directory.path().join(file)).unwrap();
        let mut dest = rtk_crypto::private_fs::create(directory.path().join(file)).unwrap();
        std::io::copy(&mut source, &mut dest).unwrap();
    }
    let machine = MachineId::detect().unwrap();
    let machine_key =
        MachineKey::load_or_create(&directory.path().join("endpoint/machine.key")).unwrap();
    let keys = FileKeyStore::open(
        &directory.path().join("endpoint/keys.rce"),
        Unlock::MachineKey(&machine_key),
        &machine,
    )
    .unwrap();
    let first = keys.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap();
    keys.remove(rtk_sdk::DEVICE_KEY).unwrap();
    keys.remove(rtk_sdk::WRAP_KEY).unwrap();
    let root = keys.signing_key("daemon-org-root").unwrap().unwrap();
    let release = keys.signing_key("daemon-release-signer").unwrap().unwrap();
    drop(keys);
    let mut runtime = Arc::new(EndpointRuntime::open(directory.path()).await.unwrap());
    if sibling {
        let a = alice.runtime.endpoint();
        let identity = a.identity().await.unwrap();
        let certificate = rtk_proto::Signed::sign(
            rtk_proto::DeviceCertificate {
                device: runtime.device(),
                principal: alice.runtime.principal(),
                device_key: runtime.endpoint().device_key(),
                client_class: identity.certificate.statement.client_class,
                key_custody: identity.certificate.statement.key_custody.clone(),
                issued_at: a.now(),
                admitted_by: rtk_proto::Admitter::Device(a.device()),
            },
            &first,
        )
        .unwrap();
        let mut facts = a.identity_facts(alice.runtime.principal()).await.unwrap();
        let invitation = a.link_invitation().await.unwrap();
        let (offer, _) = runtime
            .endpoint()
            .link_offer(invitation.clone())
            .await
            .unwrap();
        facts.chain.push(rtk_sdk::ChainEntry {
            proof: rtk_identity::DeviceProof::link(&invitation, &offer),
            certificate: certificate.clone(),
            signer: a.device_key(),
        });
        for endpoint in [a, runtime.endpoint()] {
            endpoint.record_principal(facts.clone()).await.unwrap();
        }
        runtime
            .endpoint()
            .install_identity(rtk_sdk::Identity {
                certificate,
                certificate_signer: a.device_key(),
                credential: identity.credential,
                authority: identity.authority,
            })
            .await
            .unwrap();
        runtime = Arc::new(
            EndpointRuntime::from_endpoint(
                runtime.endpoint().clone(),
                release,
                root.verifying_key(),
                directory.path().to_owned(),
                None,
            )
            .await
            .unwrap(),
        );
    }
    let bob = Api::with_runtime(directory, runtime).await;
    let a = alice.runtime.endpoint();
    let b = bob.runtime.endpoint();
    let seed = zeroize::Zeroizing::new(
        std::fs::read(alice.directory.path().join("broker/broker.seed")).unwrap(),
    );
    let derive = |label: &[u8]| {
        let mut output = [0; 32];
        rtk_crypto::hkdf_sha256(
            b"ratatoskr.broker.keys/1",
            &seed,
            &[b"ratatoskr.broker.".as_slice(), label].concat(),
            &mut output,
        )
        .unwrap();
        output
    };
    let broker = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_seed(derive(b"signing")),
        rtk_crypto::KeyClass::Broker,
    );
    let mut receipts = OrderedReceipts {
        first,
        key: broker,
        franking: rtk_crypto::BrokerFrankingKey::from_bytes(derive(b"franking")),
        next: 0,
        log: Vec::new(),
        kt: rtk_proto::KtTreeHead {
            tree_size: 0,
            root_hash: [0; 32],
        },
    };
    let now = a.now();
    let mut log = rtk_kt::TransparencyLog::open(
        "rtkd/kt",
        rtk_kt::VrfKey::from_secret(&[0x32; 32]),
        rtk_kt::MemoryStore::new(),
    )
    .unwrap();
    let mut principals = Vec::new();
    for runtime in [&alice.runtime, &bob.runtime] {
        let mut facts = runtime
            .endpoint()
            .identity_facts(runtime.principal())
            .await
            .unwrap();
        log.append(
            rtk_kt::LookupIdentifier::Principal(runtime.principal()),
            rtk_kt::KtEntry {
                principal: runtime.principal(),
                devices: facts
                    .chain
                    .iter()
                    .map(|entry| entry.certificate.statement.clone())
                    .collect(),
                custodian_keys: vec![],
                credentials: vec![facts.credential.statement.clone()],
                controller_set: facts.credential.statement.controller_set.clone(),
                attributes: vec![],
            },
            now,
        )
        .unwrap();
        facts.kt.clear();
        principals.push(facts);
    }
    receipts.kt = rtk_proto::KtTreeHead {
        tree_size: log.head().size,
        root_hash: log.head().root,
    };
    let log_key = rtk_kt::TransparencySigningKey::from_seed(
        rtk_broker::KT_KEY_NAME,
        rtk_kt::NoteRole::Log,
        &[0x31; 32],
    )
    .unwrap();
    let mut checkpoint = rtk_kt::CheckpointNote::sign(log.head(), &log_key).unwrap();
    for seed in [1, 2] {
        let key = rtk_kt::TransparencySigningKey::from_seed(
            format!("daemon-witness-{seed}"),
            rtk_kt::NoteRole::Witness,
            &[seed; 32],
        )
        .unwrap();
        let signature = rtk_kt::Cosignature::sign(&key, &checkpoint, now).unwrap();
        checkpoint = checkpoint
            .with_signature(signature.to_note_signature(&key.public_key()))
            .unwrap();
    }
    for facts in &mut principals {
        let rtk_kt::LookupResult::Found(lookup) = log
            .lookup(rtk_kt::LookupIdentifier::Principal(facts.principal()))
            .unwrap()
        else {
            panic!("recorded principal");
        };
        facts.kt.push(rtk_sdk::KtProof {
            checkpoint: checkpoint.clone(),
            lookup: *lookup,
        });
        for endpoint in [a, b] {
            endpoint.record_principal(facts.clone()).await.unwrap();
        }
    }
    for runtime in [&alice.runtime, &bob.runtime] {
        let endpoint = runtime.endpoint();
        let identity = endpoint.identity().await.unwrap();
        let posture = Signed::sign(
            rtk_sdk::MemberPosture {
                principal: runtime.principal(),
                device: runtime.device(),
                generation: Generation(1),
                at: now,
                expires: now.saturating_add(DurationMs::from_days(1)),
                declaration: rtk_policy::MemberDeclaration {
                    controller_separation: rtk_types::ControllerSeparation::Cc1,
                    ..Default::default()
                },
                controllers: identity
                    .credential
                    .statement
                    .controller_set
                    .as_ref()
                    .unwrap()
                    .keys()
                    .iter()
                    .map(|key| rtk_sdk::ControllerLocation {
                        key: key.clone(),
                        separation: rtk_types::ControllerSeparation::Cc1,
                        on_agent_host: false,
                    })
                    .collect(),
                issued: None,
            },
            &root,
        )
        .unwrap();
        for target in [a, b] {
            target.record_posture(posture.clone()).await.unwrap();
        }
        let rules = [
            ConsentAction::Contact,
            ConsentAction::Admission,
            ConsentAction::Dispatch,
            ConsentAction::Wake,
            ConsentAction::Mention,
            ConsentAction::SpacePosture,
            ConsentAction::Derivatives,
        ]
        .into_iter()
        .map(|action| {
            ConsentRule::new(
                ConsentSubject::Anyone,
                action,
                ConsentDecision::Allow,
                Some(rtk_types::WakeLevel::Normal),
                ConsentScope::Global,
                Some(now.saturating_add(DurationMs::from_days(1))),
                false,
                None,
                None,
            )
            .unwrap()
        })
        .collect();
        endpoint
            .configure_consent(
                Some(ConsentManifest {
                    principal: runtime.principal(),
                    version: 1,
                    base_version: None,
                    rules,
                    issued_at: now,
                }),
                Some(rtk_policy::AgentConsentPolicy {
                    own_org: Some(identity.credential.statement.org),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
        // `static_kt::open` opened this endpoint a second time, so it compares its state with the
        // broker's before it creates a group (§4.6).
        if endpoint.startup_state() == rtk_sdk::StartupState::Synchronizing {
            let state = endpoint.device_state().await.unwrap().statement;
            assert!(state.epochs.is_empty(), "no space is held yet");
            let challenge = endpoint.startup_challenge().await.unwrap();
            let evidence = rtk_sdk::StartupEvidence {
                device: state.device,
                nonce: challenge.nonce,
                generation: state.generation,
                at: endpoint.now(),
                epochs: Vec::new(),
            };
            let compared = endpoint
                .synchronize_startup(Signed::sign(evidence, &receipts.key).unwrap(), vec![])
                .await
                .unwrap();
            assert_eq!(compared, rtk_sdk::StartupState::Normal);
        }
        endpoint
            .apply_feeds(
                Signed::sign(
                    rtk_sdk::AuthorityFeeds {
                        revocation_head: Some((
                            rtk_proto::FeedHead {
                                position: 0,
                                hash: [0; 32],
                            },
                            now,
                        )),
                        revoked_tokens: vec![],
                        burn_head: Some((
                            rtk_proto::FeedHead {
                                position: 0,
                                hash: [0; 32],
                            },
                            now,
                        )),
                        tombstones: vec![],
                        kt_head: Some(receipts.kt),
                        kt_at: Some(now),
                    },
                    &receipts.key,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        // An endpoint that was opened before waits for these feeds before it acts on them.
        endpoint.complete_resync().await.unwrap();
    }
    (alice, bob, receipts)
}
