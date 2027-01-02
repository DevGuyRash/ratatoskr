//! The identity authority as a shipped role of `rtkd run` (PRD §4.2, §4.11, §17.5; spec 02):
//! every call goes through the daemon's authenticated local API into the supervised process.
#![cfg(unix)]
#[path = "../../rtkd-core/tests/support/ops_l_api.rs"]
mod api;
#[path = "support/second_device.rs"]
mod second_device;
#[path = "support/authority.rs"]
mod support;
use rtk_authority::{EnrollmentBearer, IssueTicket};
use rtk_env::{Clock, SystemClock};
use rtk_identity::{EnrollmentMode, EnrollmentProof};
use rtk_proto::{Admitter, DeviceCertificate, Signed};
use rtk_types::{DeviceId, DurationMs, HasOutcome, Outcome};
use rtkd_core::roles::{AuthorityRequest, AuthorityResponse};
use support::{Daemon, Org, again, enroll_approver, enrolled, issued, start_enrollment_host};

fn head(reply: AuthorityResponse) -> rtk_store::JournalHead {
    let AuthorityResponse::Status { head, .. } = reply else {
        panic!("a status")
    };
    head
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_without_a_provisioned_authority_refuses_authority_calls() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    assert_eq!(
        daemon
            .call(AuthorityRequest::Status)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::TargetUnavailable
    );
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_api_authenticates_every_call_before_the_role_sees_it() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (_, wrong) = rtkd_core::api::bootstrap_token(zeroize::Zeroizing::new([34; 32])).unwrap();
    assert_eq!(
        rtkd_core::roles::call_local_authority(
            &daemon.socket,
            nix::unistd::geteuid().as_raw(),
            &wrong.authorization_header(),
            &AuthorityRequest::Status,
            None
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::PolicyDenied
    );
    let before = head(daemon.call(AuthorityRequest::Status).await.unwrap().0);
    // A write whose token is revoked after the daemon authenticated it, but before the body
    // reaches the role, is refused: revocation takes effect before dispatch.
    let uid = nix::unistd::geteuid().as_raw();
    let agent = rtkd_core::api::mint_local_agent(&daemon.socket, uid, &daemon.token)
        .await
        .unwrap();
    let plan = org.human_plan(91);
    let invitation = org.invitation(&plan);
    let payload = [
        &[0u8][..],
        &rtk_codec::to_vec(&AuthorityRequest::IssueTicket(invitation)).unwrap(),
    ]
    .concat();
    let mut stream = tokio::net::UnixStream::connect(&daemon.socket)
        .await
        .unwrap();
    let headers = zeroize::Zeroizing::new(format!(
        "POST /v1/authority HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
        agent.authorization.as_str(),
        payload.len()
    ));
    stream.write_all(headers.as_bytes()).await.unwrap();
    // The interim "100 Continue" is sent when the handler starts reading the body, after its
    // token check: a transport barrier, not a timing guess.
    let mut interim = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !interim.ends_with(b"\r\n\r\n") {
            interim.push(stream.read_u8().await.unwrap());
            assert!(interim.len() < 1024);
        }
    })
    .await
    .unwrap();
    assert!(interim.starts_with(b"HTTP/1.1 100 Continue"));
    rtkd_core::api::revoke_local_agent(&daemon.socket, uid, &daemon.token, agent.principal)
        .await
        .unwrap();
    stream.write_all(&payload).await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_to_end(&mut reply),
    )
    .await
    .unwrap()
    .unwrap();
    let body = &reply[reply
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .unwrap()
        + 4..];
    let body: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body["outcome"], serde_json::json!(Outcome::PolicyDenied));
    assert_eq!(
        head(daemon.call(AuthorityRequest::Status).await.unwrap().0),
        before,
        "the refused write left no journal entry"
    );
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tickets_enroll_a_human_and_an_agent_once_and_publish_both_in_kt() {
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    // A request that carries a private payload it has no use for is malformed, and the role
    // answers the next request as usual.
    assert_eq!(
        daemon
            .call_with(AuthorityRequest::Status, Some(b"unwanted"))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::Malformed
    );
    let (human, redemption) = org.prepare_human(&daemon, 2).await;
    let replay = again(&redemption.request);
    let result = enrolled(
        daemon
            .call_with(redemption.request, Some(redemption.bearer.as_bytes()))
            .await
            .unwrap(),
    );
    assert_eq!(result.credential.statement.principal_id, human.principal);
    assert_eq!(
        org.kt_devices(&daemon, human.principal).await,
        vec![result.certificate.statement.clone()]
    );
    let alert = rtk_sdk::ContradictionNotice {
        principal: human.principal,
        device: human.device,
        space: rtk_types::SpaceId::from_bytes([42; 16]),
        kind: "sender-chain-gap".into(),
        evidence: [1; 32],
        found_at: SystemClock.now(),
    };
    let mut notice = Signed::sign(alert, &human.device_key).unwrap();
    let report = |notice| AuthorityRequest::Contradiction(Box::new(notice));
    assert!(matches!(
        daemon.call(report(notice.clone())).await,
        Ok((AuthorityResponse::Done, None))
    ));
    notice.statement.space = rtk_types::SpaceId::from_bytes([43; 16]);
    assert!(daemon.call(report(notice)).await.is_err());
    // The invitation is single use, and only its own bearer opens it.
    for bearer in [
        redemption.bearer.as_bytes().to_vec(),
        EnrollmentBearer::generate(&mut org.rng).as_bytes().to_vec(),
    ] {
        assert_eq!(
            daemon
                .call_with(again(&replay), Some(&bearer))
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::NotAdmitted
        );
    }

    // An agent: the operator issues a ticket naming the human's device as the admitting device.
    let controllers = org.controllers();
    let plan = org.agent_plan(3, controllers);
    let ticket_command = org.command(IssueTicket {
        admitting_device: Some(human.device),
        plan: plan.clone(),
        mode: EnrollmentMode::AgentTicket,
        lifetime: DurationMs::from_hours(1),
    });
    let (ticket, bearer) = issued(
        daemon
            .call(AuthorityRequest::IssueTicket(ticket_command))
            .await
            .unwrap(),
    );
    let device = DeviceId::from_bytes([3; 16]);
    let key = rtk_crypto::SigningKey::generate(&mut org.rng, rtk_crypto::KeyClass::Device);
    let certificate = Signed::sign(
        DeviceCertificate {
            device,
            principal: plan.principal,
            device_key: key.verifying_key(),
            client_class: plan.client_class,
            key_custody: plan.key_custody.clone(),
            admitted_by: Admitter::Device(human.device),
            issued_at: SystemClock.now(),
        },
        &human.device_key,
    )
    .unwrap();
    let proof = EnrollmentProof::sign(&ticket, &bearer.token().unwrap(), device, &key).unwrap();
    let redeem = || AuthorityRequest::Enroll {
        ticket: ticket.id,
        proof: proof.clone(),
        certificate: Some(certificate.clone()),
    };
    // A device cannot redeem without the bearer.
    assert_eq!(
        daemon.call(redeem()).await.err().unwrap().outcome(),
        Outcome::Malformed
    );
    let agent = enrolled(
        daemon
            .call_with(redeem(), Some(bearer.as_bytes()))
            .await
            .unwrap(),
    );
    assert_eq!(
        agent.certificate.statement.admitted_by,
        Admitter::Device(human.device)
    );
    assert_eq!(
        org.kt_devices(&daemon, plan.principal).await,
        vec![agent.certificate.statement.clone()]
    );
    assert_eq!(
        daemon
            .call_with(redeem(), Some(bearer.as_bytes()))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );

    // The published identities outlive the daemon.
    daemon.stop().await;
    let daemon = Daemon::start(org.state.path()).await;
    assert_eq!(org.kt_devices(&daemon, human.principal).await.len(), 1);
    assert_eq!(org.kt_devices(&daemon, plan.principal).await.len(), 1);
    daemon.stop().await;
}

async fn enrollment_proof(daemon: &Daemon, agent: rtk_types::PrincipalId) -> rtk_sdk::KtProof {
    let AuthorityResponse::Lookup(lookup) = daemon
        .call(AuthorityRequest::Lookup(
            rtk_kt::LookupIdentifier::Principal(agent),
        ))
        .await
        .unwrap()
        .0
    else {
        panic!("agent lookup");
    };
    let rtk_kt::LookupResult::Found(found) = *lookup else {
        panic!("admission persisted")
    };
    let AuthorityResponse::Checkpoint(Some(note)) =
        daemon.call(AuthorityRequest::Checkpoint).await.unwrap().0
    else {
        panic!("signed checkpoint")
    };
    rtk_sdk::KtProof {
        lookup: *found,
        checkpoint: *note,
    }
}

async fn enrollment_endpoint(
    org: &mut Org,
    state: &std::path::Path,
) -> (
    rtk_sdk::Endpoint,
    std::sync::Arc<rtk_crypto::MemoryKeyStore>,
    rtk_crypto::SigningKey,
) {
    use rtk_crypto::{KeyClass, MemoryKeyStore, SigningKey};
    use std::sync::Arc;
    let pins = &org.configuration.organization.statement;
    let kt = rtk_sdk::KtTrust {
        origin: format!("rtk.{}/kt/1", pins.namespace),
        log_key: pins.kt_log.clone(),
        vrf: pins.kt_vrf,
        ..support::static_kt::trust()
    };
    let keys = Arc::new(MemoryKeyStore::new());
    let release = SigningKey::generate(&mut org.rng, KeyClass::ReleaseSigner);
    let endpoint = rtk_sdk::Endpoint::create(
        rtk_store::EndpointStore::in_memory().unwrap(),
        rtk_sdk::EndpointConfig {
            keystore: keys.clone(),
            clock: Arc::new(SystemClock),
            rng: Box::new(rtk_crypto::OsRng),
            pool: Arc::new(
                rtk_crypto::ComputePool::new(2.try_into().unwrap(), 32.try_into().unwrap())
                    .unwrap(),
            ),
            profiles: rtk_mls::ApprovedProfiles::of_this_build(),
            trust: rtk_sdk::TrustAnchors {
                kt,
                org_roots: vec![rtk_identity::OrgRoot::new(org.org, org.configuration.root)],
                broker: rtk_sdk::local_broker::key(&state.join("broker")).unwrap(),
                release_signers: vec![release.verifying_key()],
            },
            operations: rtk_policy::OperationRegistry::core(),
            wake: rtk_sdk::WakeLimits::default(),
        },
    )
    .await
    .unwrap();
    (endpoint, keys, release)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_code_enrollment_needs_a_human_ceremony_on_a_separate_device() {
    use rtk_authority::{CodeSelection, DeviceCodeDecision, DeviceCodePoll};
    use rtk_crypto::{KeyClass, SigningKey};
    use rtk_proto::{
        CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, rendered_digest,
    };
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (human, _) = org.enroll_human(&daemon, 2).await;
    let agent = rtk_types::PrincipalId::from_bytes([5; 16]);

    // The headless machine asks for a code and proves possession of its fresh key.
    let (AuthorityResponse::DeviceCode { ticket, user_code }, Some(secret)) = daemon
        .call(AuthorityRequest::BeginDeviceCode(agent))
        .await
        .unwrap()
    else {
        panic!("a device code and its bearer")
    };
    let bearer = EnrollmentBearer::from_bytes(&secret).unwrap();
    use rtk_crypto::KeyStore;
    let state = tempfile::tempdir().unwrap();
    let (endpoint, keys, release) = enrollment_endpoint(&mut org, state.path()).await;
    let device = endpoint.device();
    let key = keys.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap();
    let proof = endpoint
        .enrollment_proof(&ticket, &bearer.token().unwrap())
        .unwrap();
    daemon
        .call_with(
            AuthorityRequest::ProveDeviceCode {
                ticket: ticket.id,
                proof,
            },
            Some(bearer.as_bytes()),
        )
        .await
        .unwrap();
    let poll = |key: &SigningKey| {
        AuthorityRequest::PollDeviceCode(
            Signed::sign(DeviceCodePoll { ticket: ticket.id }, key).unwrap(),
        )
    };
    let pending = daemon.call(poll(&key)).await.unwrap().0;
    assert!(matches!(pending, AuthorityResponse::DeviceCodeResult(None)));

    // A human reads the code off the headless machine and approves a plan on their own device.
    let controllers = org.controllers();
    let plan = org.agent_plan(5, controllers);
    let selection = Signed::sign(
        CodeSelection {
            code_digest: rtk_crypto::sha256(user_code.as_bytes()),
            plan,
            approver: human.device,
            expiry: SystemClock.now().saturating_add(DurationMs::from_mins(5)),
        },
        &human.device_key,
    )
    .unwrap();
    let (AuthorityResponse::Proposal(proposal), None) = daemon
        .call(AuthorityRequest::DeviceCodeProposal(selection))
        .await
        .unwrap()
    else {
        panic!("a ceremony proposal")
    };
    assert_eq!(proposal.class, CeremonyClass::ApproveOnRedeem);
    let decision: DeviceCodeDecision = rtk_codec::from_slice(&proposal.decision).unwrap();
    assert_eq!(decision.certificate.device, device);
    assert_eq!(
        decision.certificate.admitted_by,
        Admitter::Device(human.device)
    );

    // An approver that can only call the API gets `ceremony-required` and the proposal to
    // confirm; so does a confirmation from a shell sharing the agent's channel.
    let refusal = daemon
        .call(AuthorityRequest::ApproveDeviceCode {
            ticket: ticket.id,
            confirmation: None,
            certificate: None,
        })
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.outcome(), Outcome::CeremonyRequired);
    assert_eq!(refusal.proposal, Some(proposal.id));
    let confirm = |channel| {
        Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered: rendered_digest(&proposal, &decision.render().unwrap()).unwrap(),
                channel,
                device: human.device,
                confirmed_at: SystemClock.now(),
            },
            &human.device_key,
        )
        .unwrap()
    };
    let certificate = Signed::sign(decision.certificate.clone(), &human.device_key).unwrap();
    assert_eq!(
        daemon
            .call(AuthorityRequest::ApproveDeviceCode {
                ticket: ticket.id,
                confirmation: Some(confirm(CeremonyChannel::SharedShell)),
                certificate: Some(certificate.clone()),
            })
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::CeremonyRequired
    );
    assert!(matches!(
        daemon.call(poll(&key)).await.unwrap().0,
        AuthorityResponse::DeviceCodeResult(None)
    ));

    // The ceremony on the human's separate device signs the agent's certificate.
    let approve = || AuthorityRequest::ApproveDeviceCode {
        ticket: ticket.id,
        confirmation: Some(confirm(CeremonyChannel::SeparateDevice)),
        certificate: Some(certificate.clone()),
    };
    let result = enrolled(daemon.call(approve()).await.unwrap());
    assert_eq!(result.certificate.statement.principal, agent);
    assert_eq!(
        result.certificate.statement.admitted_by,
        Admitter::Device(human.device)
    );
    assert_eq!(
        org.kt_devices(&daemon, agent).await,
        vec![result.certificate.statement.clone()]
    );
    // Only the pending device's key retrieves the result, and an approval is consumed once.
    let AuthorityResponse::DeviceCodeResult(Some(polled)) =
        daemon.call(poll(&key)).await.unwrap().0
    else {
        panic!("the approved result")
    };
    assert_eq!(*polled, result);
    let other = SigningKey::generate(&mut org.rng, KeyClass::Device);
    assert_eq!(
        daemon.call(poll(&other)).await.err().unwrap().outcome(),
        Outcome::SignatureInvalid
    );
    assert!(daemon.call(approve()).await.is_err());
    daemon.stop().await;
    let daemon = Daemon::start(org.state.path()).await;
    let issue = org.command(rtk_authority::HandleAction::Issue {
        principal: agent,
        handle: "headless@roles.invalid".into(),
    });
    daemon
        .call(AuthorityRequest::ManageHandle(issue))
        .await
        .unwrap();
    let evidence = enrollment_proof(&daemon, agent).await;
    assert!(
        evidence
            .lookup
            .entry
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, rtk_kt::KtAttribute::Handle(_)))
    );
    assert!(evidence.lookup.entry.sponsored_admission().is_some());
    let authority = org.configuration.organization.statement.authority.clone();
    let install = |proof| {
        endpoint.install_sponsored_identity(
            polled.certificate.clone(),
            polled.credential.clone(),
            authority.clone(),
            proof,
        )
    };
    // Issuing a handle replaced the credential. The old credential must not
    // install until KT again publishes that exact identity after retirement.
    assert_eq!(
        install(evidence).await.unwrap_err().outcome(),
        Outcome::NotAdmitted
    );
    let retire = org.command(rtk_authority::HandleAction::Retire { principal: agent });
    daemon
        .call(AuthorityRequest::ManageHandle(retire))
        .await
        .unwrap();
    let evidence = enrollment_proof(&daemon, agent).await;
    assert!(
        evidence
            .lookup
            .entry
            .credentials
            .contains(&polled.credential.statement)
    );
    let mut omitted = evidence.clone();
    omitted.lookup.entry.attributes.clear();
    assert_eq!(
        install(omitted).await.unwrap_err().outcome(),
        Outcome::NotAdmitted
    );
    let mut changed = evidence.clone();
    changed.lookup.entry.controller_set = None;
    assert!(install(changed).await.is_err());
    assert!(endpoint.identity().await.is_err());
    install(evidence.clone()).await.unwrap();
    install(evidence).await.unwrap();
    let facts = endpoint.identity_facts(agent).await.unwrap();
    assert_eq!(facts.chain.len(), 1);
    assert_eq!(facts.chain[0].signer, human.device_key.verifying_key());
    assert_eq!(facts.chain[0].certificate, certificate);
    assert_eq!(
        endpoint
            .identity()
            .await
            .unwrap()
            .certificate
            .statement
            .device,
        device
    );
    let runtime = rtkd_core::endpoint::EndpointRuntime::from_endpoint(
        endpoint,
        release,
        org.configuration.root,
        state.path().to_owned(),
        None,
    )
    .await
    .unwrap();
    let (url, broker) = api::provision_broker(&state, &runtime).await;
    runtime.start_remote_broker(&url).await.unwrap();
    assert!(matches!(
        runtime.broker_status().await,
        Some(rtk_sdk::ClientStatus::Connected { .. })
    ));
    runtime.stop_monitoring().await;
    drop(runtime);
    broker.shutdown().await;
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unprovisioned_hsm_never_generates_an_approval_key_on_disk() {
    let mut org = Org::new();
    let setting = org.directory().join("approval-store");
    if setting.exists() {
        std::fs::remove_file(setting).unwrap();
    }
    let daemon = Daemon::start(org.state.path()).await;
    let (operator, _) = org.enroll_human(&daemon, 2).await;
    let agent = rtk_types::PrincipalId::from_bytes([7; 16]);
    let provision = org.command(rtk_authority::ProvisionApprovalKey {
        principal: agent,
        accountable_operator: operator.principal,
        operator_separation: rtk_types::ControllerSeparation::Cc1,
        keys_on_agent_host: false,
    });
    assert_eq!(
        daemon
            .call(AuthorityRequest::ProvisionApprovalKey(provision))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::TargetUnavailable
    );
    assert_eq!(
        daemon
            .call(AuthorityRequest::OrgManagedControllers(agent))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn org_managed_enrollment_is_admitted_by_the_org_and_says_so() {
    use rtk_authority::ProvisionApprovalKey;
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (operator, _) = org.enroll_human(&daemon, 2).await;
    let agent = rtk_types::PrincipalId::from_bytes([7; 16]);
    let provision = org.command(ProvisionApprovalKey {
        principal: agent,
        accountable_operator: operator.principal,
        operator_separation: rtk_types::ControllerSeparation::Cc1,
        keys_on_agent_host: false,
    });
    let (AuthorityResponse::ApprovalKey(service), None) = daemon
        .call(AuthorityRequest::ProvisionApprovalKey(provision))
        .await
        .unwrap()
    else {
        panic!("provisioned approval key")
    };
    let (AuthorityResponse::Controllers(controllers), None) = daemon
        .call(AuthorityRequest::OrgManagedControllers(agent))
        .await
        .unwrap()
    else {
        panic!("the provisioned controller set")
    };
    let ticket = |org: &mut Org, plan: rtk_authority::EnrollmentPlan, kind| {
        org.command(IssueTicket {
            admitting_device: None,
            plan,
            mode: kind,
            lifetime: DurationMs::from_hours(1),
        })
    };

    // The org-managed ticket must carry exactly the provisioned set, and only a configured
    // operator can issue it.
    let other = org.controllers();
    let wrong = org.agent_plan(7, other);
    let command = ticket(&mut org, wrong, EnrollmentMode::OrgManaged);
    assert_eq!(
        daemon
            .call(AuthorityRequest::IssueTicket(command))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    let plan = org.agent_plan(7, *controllers);
    let mut command = ticket(&mut org, plan.clone(), EnrollmentMode::OrgManaged);
    command.statement.nonce[15] ^= 1;
    assert_eq!(
        daemon
            .call(AuthorityRequest::IssueTicket(command))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::SignatureInvalid
    );

    let command = ticket(&mut org, plan.clone(), EnrollmentMode::OrgManaged);
    let (invitation, bearer) = issued(
        daemon
            .call(AuthorityRequest::IssueTicket(command))
            .await
            .unwrap(),
    );
    let device = DeviceId::from_bytes([7; 16]);
    let key = rtk_crypto::SigningKey::generate(&mut org.rng, rtk_crypto::KeyClass::Device);
    let proof = EnrollmentProof::sign(&invitation, &bearer.token().unwrap(), device, &key).unwrap();
    let result = enrolled(
        daemon
            .call_with(
                AuthorityRequest::Enroll {
                    ticket: invitation.id,
                    proof,
                    certificate: None,
                },
                Some(bearer.as_bytes()),
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        result.admitted_by_label.as_deref(),
        Some("admitted by roles.invalid enrollment")
    );
    assert_eq!(
        result.certificate.statement.admitted_by,
        Admitter::OrgEnrollment(org.org)
    );
    // The org's identity-authority key signed the certificate, and KT publishes it.
    result
        .certificate
        .verify(&org.configuration.organization.statement.authority.key)
        .unwrap();
    assert_eq!(
        org.kt_devices(&daemon, agent).await,
        vec![result.certificate.statement.clone()]
    );
    check_approval_service(&mut org, &daemon, &operator, agent, service).await;
    daemon.stop().await;
}

async fn check_approval_service(
    org: &mut Org,
    daemon: &Daemon,
    operator: &support::Human,
    agent: rtk_types::PrincipalId,
    service: rtk_crypto::VerifyingKey,
) {
    use rtk_authority::{
        CosignRequest, ManifestAuthorship, ReviewedManifest, approval_proposal, render_approval,
    };
    use rtk_proto::{
        CeremonyChannel, CeremonyConfirmation, CeremonyDecision, ConsentManifest,
        ControllerStatement, ControllerStatementBody, SignedControllerStatement, rendered_digest,
    };
    let (reviewer, _) = org.enroll_human(daemon, 82).await;
    let now = SystemClock.now();
    let body = ControllerStatementBody::BridgeOptIn {
        target: rtk_proto::BridgeTarget::Platform {
            platform: "slack".into(),
            operator: "Acme Bridges".into(),
        },
        space: None,
        expiry: now.saturating_add(DurationMs::from_days(30)),
    };
    let manifest = ConsentManifest {
        principal: agent,
        version: 1,
        base_version: None,
        rules: vec![],
        issued_at: now,
    };
    let version = ReviewedManifest {
        org: org.org,
        manifest: manifest.clone(),
        author: operator.principal,
        reviewer: reviewer.principal,
        reviewed_at: now,
        permitted_bodies: vec![body.clone()],
        approvers: vec![reviewer.principal],
    };
    let confirm = |principal: &support::Human, proposal: rtk_proto::Proposal, render: String| {
        Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered: rendered_digest(&proposal, &render).unwrap(),
                channel: CeremonyChannel::SeparateDevice,
                device: principal.device,
                confirmed_at: SystemClock.now(),
            },
            &principal.device_key,
        )
        .unwrap()
    };
    let confirmation = confirm(
        &reviewer,
        version.proposal().unwrap(),
        version.render().unwrap(),
    );
    let authorship = Signed::sign(
        ManifestAuthorship {
            author: operator.principal,
            device: operator.device,
            manifest,
        },
        &operator.device_key,
    )
    .unwrap();
    let (AuthorityResponse::ManifestReview(receipt), None) = daemon
        .call(AuthorityRequest::ReviewManifest {
            command: Box::new(org.command(version.clone())),
            confirmation,
            authorship: Box::new(authorship),
        })
        .await
        .unwrap()
    else {
        panic!("manifest receipt")
    };
    let authority = &org.configuration.organization.statement.authority.key;
    assert_eq!(receipt.verify(authority).unwrap().version, version);
    let (AuthorityResponse::ManifestReview(saved), None) = daemon
        .call(AuthorityRequest::ManifestReview(agent))
        .await
        .unwrap()
    else {
        panic!("retained receipt")
    };
    assert_eq!(saved.verify(authority).unwrap(), &receipt.statement);
    let statement = ControllerStatement {
        principal: agent,
        body: body.sealed(&mut rtk_crypto::OsRng).unwrap(),
        signed_at: SystemClock.now(),
    };
    let working = &operator.controllers[0];
    let mut request = CosignRequest {
        statement: SignedControllerStatement::sign_ed25519(statement.clone(), &[working]).unwrap(),
        operator: operator.principal,
        confirmation: None,
        exception: None,
    };
    assert_eq!(
        daemon
            .call(AuthorityRequest::Cosign(Box::new(request.clone())))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::CeremonyRequired
    );
    request.confirmation = Some(confirm(
        operator,
        approval_proposal(&statement, operator.principal).unwrap(),
        render_approval(&statement).unwrap(),
    ));
    let (AuthorityResponse::Cosigned(signed), None) = daemon
        .call(AuthorityRequest::Cosign(Box::new(request)))
        .await
        .unwrap()
    else {
        panic!("co-signed controller statement")
    };
    assert_eq!(signed.statement, statement);
    assert!(signed.verify_ed25519(&service).unwrap());
    assert!(signed.verify_ed25519(&working.verifying_key()).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_monitor_polls_registered_bindings_and_one_failing_source_stalls_nothing() {
    use std::sync::atomic::Ordering;
    let mut org = Org::new();
    let source = support::StatusSource::start().await;
    org.trust_status_origin(&source.ca, &source.origin, source.address);
    let daemon = Daemon::start(org.state.path()).await;
    let (human, _) = org.enroll_human(&daemon, 2).await;
    let polling = DurationMs::from_secs(3);
    let (good, registration) =
        org.monitor_binding(&human, vec![format!("{}/good", source.origin)], polling);
    daemon.call(registration).await.unwrap();
    let (bad, registration) =
        org.monitor_binding(&human, vec![format!("{}/bad", source.origin)], polling);
    daemon.call(registration).await.unwrap();
    let authority_key = org.configuration.organization.statement.authority.key;

    // Registration alone arms the poller: no explicit poll is ever requested.
    let first = wait_for(|| async {
        org.external_status(&daemon, human.principal, good)
            .await
            .high_water
    })
    .await;
    first.verify(&authority_key).unwrap();
    // A published document is only advisory evidence of the key's status.
    assert!(first.statement.advisory_only);
    assert_eq!(first.statement.principal, human.principal);

    // The failing source is retried on backoff, never in a hot loop, and its failures leave the
    // other binding on schedule.
    let refreshed = wait_for(|| async {
        let latest = org
            .external_status(&daemon, human.principal, good)
            .await
            .high_water?;
        (latest.statement.polled_at > first.statement.polled_at).then_some(latest)
    })
    .await;
    let status = org.external_status(&daemon, human.principal, bad).await;
    assert!(status.high_water.is_none() && status.stale);
    assert_eq!(status.label(), Some("external-status-stale"));
    assert_eq!(source.bad_polls.load(Ordering::SeqCst), 1);

    // The schedule is journaled state: a restarted authority keeps polling the same bindings.
    daemon.stop().await;
    let daemon = Daemon::start(org.state.path()).await;
    wait_for(|| async {
        let latest = org
            .external_status(&daemon, human.principal, good)
            .await
            .high_water?;
        (latest.statement.polled_at > refreshed.statement.polled_at).then_some(latest)
    })
    .await;

    // When the source stops answering, the last success ages past its polling bound and the
    // binding is labeled stale, but it stays listed and keeps its role until it expires.
    source.healthy.store(false, Ordering::SeqCst);
    wait_for(|| async {
        let status = org.external_status(&daemon, human.principal, good).await;
        status.stale.then_some(status)
    })
    .await;
    let status = org.external_status(&daemon, human.principal, good).await;
    assert_eq!(status.label(), Some("external-status-stale"));
    assert_eq!(
        status.warning(),
        Some("An external revocation could be unseen.")
    );
    assert!(status.high_water.is_some());
    let (AuthorityResponse::KeyBindings(bindings), None) = daemon
        .call(AuthorityRequest::KeyBindings(human.principal))
        .await
        .unwrap()
    else {
        panic!("key bindings")
    };
    assert_eq!(bindings.len(), 2);
    assert!(bindings.iter().all(|entry| !entry.revoked));

    let observed = |authority, key| AuthorityRequest::MonitoredKeys {
        authority: Box::new(authority),
        principal: human.principal,
        key,
    };
    let certificate = &org.configuration.organization.statement.authority;
    let (
        AuthorityResponse::MonitoredKeys {
            bindings: listed,
            status: None,
        },
        None,
    ) = daemon
        .call(observed(certificate.clone(), None))
        .await
        .unwrap()
    else {
        panic!("key list does not request an individual poll")
    };
    assert_eq!(listed, bindings);
    let (
        AuthorityResponse::MonitoredKeys {
            bindings: explained,
            status: Some(poll),
        },
        None,
    ) = daemon
        .call(observed(certificate.clone(), Some(good)))
        .await
        .unwrap()
    else {
        panic!("expected the supervised key observation")
    };
    assert_eq!(explained, bindings);
    assert_eq!(*poll, status);
    let mut foreign = certificate.clone();
    foreign.key = human.device_key.verifying_key();
    assert_eq!(
        daemon
            .call(observed(foreign, Some(good)))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_binding_is_polled_even_when_more_are_due_than_may_be_polled_at_once() {
    let mut org = Org::new();
    let source = support::StatusSource::start().await;
    org.trust_status_origin(&source.ca, &source.origin, source.address);
    let daemon = Daemon::start(org.state.path()).await;
    let (human, _) = org.enroll_human(&daemon, 2).await;
    // Five bindings polled every three seconds are always more than the four that may run at
    // once, and each is due again before the next scheduler tick: the oldest due must go first.
    let mut ids = Vec::new();
    for _ in 0..5 {
        let (id, request) = org.monitor_binding(
            &human,
            vec![format!("{}/good", source.origin)],
            DurationMs::from_secs(3),
        );
        daemon.call(request).await.unwrap();
        ids.push(id);
    }
    for id in ids {
        wait_for(|| async {
            org.external_status(&daemon, human.principal, id)
                .await
                .high_water
        })
        .await;
    }
    daemon.stop().await;
}

/// Poll `probe` until it answers, within a generous bound.
async fn wait_for<T, F: std::future::Future<Output = Option<T>>>(
    mut probe: impl FnMut() -> F,
) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(150), async {
        loop {
            if let Some(found) = probe().await {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("the awaited condition holds")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opaque_serves_backup_retrieval_and_scoped_web_sessions_and_nothing_else() {
    use rtk_authority::{
        OPAQUE_HOST_PATH, OpaquePurpose, OpaqueRegistration, OpaqueRegistrationUpload,
    };
    use rtk_crypto::{OpaqueClientLogin, OpaqueClientRegistration, Passphrase};
    use rtkd_core::roles::OpaqueOperation;
    use zeroize::Zeroizing;
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (human, result) = org.enroll_human(&daemon, 2).await;
    let device = result.certificate.statement.device;
    let expiry = || SystemClock.now().saturating_add(DurationMs::from_mins(5));
    let opaque = |operation| AuthorityRequest::Opaque(operation);

    // Register one passphrase per permitted purpose; the device that owns the principal signs
    // each registration and each upload, so a password alone never enrolls or changes anything.
    let mut passphrases = Vec::new();
    for (index, purpose) in [
        OpaquePurpose::GatewaySession,
        OpaquePurpose::BridgeSession,
        OpaquePurpose::BackupRetrieval,
    ]
    .into_iter()
    .enumerate()
    {
        let passphrase = Passphrase::generate(&mut org.rng, 96).unwrap();
        let (client, request) = OpaqueClientRegistration::start(&mut org.rng, &passphrase).unwrap();
        let registration = Signed::sign(
            OpaqueRegistration {
                purpose,
                principal: human.principal,
                device,
                request,
                expiry: expiry(),
            },
            &human.device_key,
        )
        .unwrap();
        let (
            AuthorityResponse::OpaqueMessage {
                response, label, ..
            },
            None,
        ) = daemon
            .call(opaque(OpaqueOperation::Register(registration)))
            .await
            .unwrap()
        else {
            panic!("a registration response")
        };
        // The record is held by the host operating this server, and says so.
        assert_eq!(label, OPAQUE_HOST_PATH);
        let (upload, _) = client.finish(&mut org.rng, &passphrase, &response).unwrap();
        let backup = (purpose == OpaquePurpose::BackupRetrieval)
            .then(|| b"user-held encrypted backup".to_vec());
        let authorization = Signed::sign(
            OpaqueRegistrationUpload {
                previous: 0,
                purpose,
                principal: human.principal,
                device,
                record_digest: rtk_crypto::sha256(&upload),
                backup_digest: backup.as_deref().map(rtk_crypto::sha256),
                nonce: [index as u8; 16],
                expiry: expiry(),
            },
            &human.device_key,
        )
        .unwrap();
        let store = |authorization: Signed<OpaqueRegistrationUpload>| {
            opaque(OpaqueOperation::Upload {
                authorization,
                encrypted_backup: backup.clone(),
            })
        };
        let mut forged = authorization.clone();
        forged.statement.record_digest[0] ^= 1;
        assert_eq!(
            daemon
                .call_with(store(forged), Some(&upload))
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::SignatureInvalid
        );
        daemon
            .call_with(store(authorization.clone()), Some(&upload))
            .await
            .unwrap();
        // An upload names its nonce once.
        assert_eq!(
            daemon
                .call_with(store(authorization), Some(&upload))
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::PolicyDenied
        );
        passphrases.push((purpose, passphrase, backup));
    }

    // A login for each purpose: backup retrieval returns the encrypted backup and no session;
    // a bridge or gateway login returns a credential that opens only that purpose.
    let login =
        |purpose: OpaquePurpose, passphrase: &Passphrase, rng: &mut rtk_crypto::SeededRng| {
            let (client, request) = OpaqueClientLogin::start(rng, passphrase).unwrap();
            (
                client,
                opaque(OpaqueOperation::Login {
                    principal: human.principal,
                    purpose,
                    request,
                }),
            )
        };
    let mut sessions = Vec::new();
    for (purpose, passphrase, backup) in &passphrases {
        let (client, request) = login(*purpose, passphrase, &mut org.rng);
        let (
            AuthorityResponse::OpaqueMessage {
                login: Some(id),
                response,
                ..
            },
            None,
        ) = daemon.call(request).await.unwrap()
        else {
            panic!("a login response")
        };
        let (finalization, _, _) = client.finish(passphrase, &response).unwrap();
        let (
            AuthorityResponse::OpaqueAccess {
                principal,
                purpose: scope,
                encrypted_backup,
                label,
                ..
            },
            credential,
        ) = daemon
            .call_with(opaque(OpaqueOperation::Finish(id)), Some(&finalization))
            .await
            .unwrap()
        else {
            panic!("an access")
        };
        assert_eq!(
            (principal, scope, &encrypted_backup),
            (human.principal, *purpose, backup)
        );
        assert_eq!(label, OPAQUE_HOST_PATH);
        // A login state is consumed by its finish.
        assert_eq!(
            daemon
                .call_with(opaque(OpaqueOperation::Finish(id)), Some(&finalization))
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::NotAdmitted
        );
        if *purpose == OpaquePurpose::BackupRetrieval {
            assert!(credential.is_none());
            continue;
        }
        let credential = credential.expect("a web-session credential");
        let other = if *purpose == OpaquePurpose::GatewaySession {
            OpaquePurpose::BridgeSession
        } else {
            OpaquePurpose::GatewaySession
        };
        assert_eq!(
            daemon
                .call_with(
                    opaque(OpaqueOperation::WebSession(other)),
                    Some(&credential)
                )
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::NotAdmitted
        );
        let (
            AuthorityResponse::OpaqueAccess {
                principal,
                purpose: scope,
                ..
            },
            _,
        ) = daemon
            .call_with(
                opaque(OpaqueOperation::WebSession(*purpose)),
                Some(&credential),
            )
            .await
            .unwrap()
        else {
            panic!("a session")
        };
        assert_eq!((principal, scope), (human.principal, *purpose));
        sessions.push((*purpose, Zeroizing::new(credential.to_vec())));
    }

    // A password never signs in to the broker or reads a link, whatever the build.
    for purpose in [OpaquePurpose::BrokerAuthentication, OpaquePurpose::LinkRead] {
        assert_eq!(
            daemon
                .call(opaque(OpaqueOperation::Login {
                    principal: human.principal,
                    purpose,
                    request: vec![],
                }))
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::PolicyDenied
        );
    }

    // Records outlive the daemon; sessions end with the process that issued them.
    daemon.stop().await;
    let daemon = Daemon::start(org.state.path()).await;
    let (purpose, credential) = &sessions[0];
    assert_eq!(
        daemon
            .call_with(
                opaque(OpaqueOperation::WebSession(*purpose)),
                Some(credential)
            )
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    let (purpose, passphrase, backup) = passphrases.pop().unwrap();
    let (client, request) = login(purpose, &passphrase, &mut org.rng);
    let (
        AuthorityResponse::OpaqueMessage {
            login: Some(id),
            response,
            ..
        },
        _,
    ) = daemon.call(request).await.unwrap()
    else {
        panic!("a login response after restart")
    };
    let (finalization, _, _) = client.finish(&passphrase, &response).unwrap();
    let (
        AuthorityResponse::OpaqueAccess {
            encrypted_backup, ..
        },
        _,
    ) = daemon
        .call_with(opaque(OpaqueOperation::Finish(id)), Some(&finalization))
        .await
        .unwrap()
    else {
        panic!("an access after restart")
    };
    assert_eq!(encrypted_backup, backup);

    // A principal's revocation ends what its passphrases opened: a live web session and a login
    // that has not finished are both refused afterwards.
    let (gateway, gateway_passphrase, _) = &passphrases[0];
    let (client, request) = login(*gateway, gateway_passphrase, &mut org.rng);
    let (
        AuthorityResponse::OpaqueMessage {
            login: Some(id),
            response,
            ..
        },
        _,
    ) = daemon.call(request).await.unwrap()
    else {
        panic!("a gateway login")
    };
    let (finalization, _, _) = client.finish(gateway_passphrase, &response).unwrap();
    let (_, credential) = daemon
        .call_with(opaque(OpaqueOperation::Finish(id)), Some(&finalization))
        .await
        .unwrap();
    let credential = credential.expect("a web-session credential");
    let (client, request) = login(purpose, &passphrase, &mut org.rng);
    let (
        AuthorityResponse::OpaqueMessage {
            login: Some(pending),
            response,
            ..
        },
        _,
    ) = daemon.call(request).await.unwrap()
    else {
        panic!("a backup login")
    };
    let (backup_finalization, _, _) = client.finish(&passphrase, &response).unwrap();
    let revocation = org.command(rtk_authority::Revoke {
        id: rtk_proto::RevocationId::from_bytes([24; 16]),
        target: rtk_proto::RevocationTarget::Principal(human.principal),
        compromised_since: None,
    });
    daemon
        .call(AuthorityRequest::Revoke(revocation))
        .await
        .unwrap();
    assert_eq!(
        daemon
            .call_with(
                opaque(OpaqueOperation::WebSession(*gateway)),
                Some(&credential)
            )
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    assert_eq!(
        daemon
            .call_with(
                opaque(OpaqueOperation::Finish(pending)),
                Some(&backup_finalization)
            )
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    daemon.stop().await;
}

/// Register a passphrase for backup retrieval and store `backup` under it, as the owner's device
/// would: the device signs the registration and the upload, whose digests cover the backup.
async fn store_backup(
    daemon: &Daemon,
    org: &mut Org,
    human: &support::Human,
    passphrase: &rtk_crypto::Passphrase,
    backup: &[u8],
    nonce: u8,
) -> Result<(), rtkd_core::roles::AuthorityRefusal> {
    register_opaque(
        daemon,
        org,
        human,
        passphrase,
        rtk_authority::OpaquePurpose::BackupRetrieval,
        Some(backup),
        nonce,
    )
    .await
}

async fn register_opaque(
    daemon: &Daemon,
    org: &mut Org,
    human: &support::Human,
    passphrase: &rtk_crypto::Passphrase,
    purpose: rtk_authority::OpaquePurpose,
    backup: Option<&[u8]>,
    nonce: u8,
) -> Result<(), rtkd_core::roles::AuthorityRefusal> {
    use rtk_authority::{OpaqueRegistration, OpaqueRegistrationUpload};
    use rtk_crypto::OpaqueClientRegistration;
    use rtkd_core::roles::OpaqueOperation;
    let expiry = || SystemClock.now().saturating_add(DurationMs::from_mins(5));
    let previous = if backup.is_some() {
        let query = rtk_authority::BackupControl {
            principal: human.principal,
            device: human.device,
            expiry: expiry(),
            remove: None,
            read: false,
        };
        let (AuthorityResponse::BackupStatus(status), _) = daemon
            .call(AuthorityRequest::Opaque(OpaqueOperation::Backup(
                Signed::sign(query, &human.device_key).unwrap(),
            )))
            .await?
        else {
            panic!("expected backup status")
        };
        status.generation
    } else {
        0
    };
    let (client, request) = OpaqueClientRegistration::start(&mut org.rng, passphrase).unwrap();
    let registration = Signed::sign(
        OpaqueRegistration {
            purpose,
            principal: human.principal,
            device: human.device,
            request,
            expiry: expiry(),
        },
        &human.device_key,
    )
    .unwrap();
    let (AuthorityResponse::OpaqueMessage { response, .. }, _) = daemon
        .call(AuthorityRequest::Opaque(OpaqueOperation::Register(
            registration,
        )))
        .await?
    else {
        panic!("a registration response")
    };
    let (upload, _) = client.finish(&mut org.rng, passphrase, &response).unwrap();
    let authorization = Signed::sign(
        OpaqueRegistrationUpload {
            previous,
            purpose,
            principal: human.principal,
            device: human.device,
            record_digest: rtk_crypto::sha256(&upload),
            backup_digest: backup.map(rtk_crypto::sha256),
            nonce: [nonce; 16],
            expiry: expiry(),
        },
        &human.device_key,
    )
    .unwrap();
    let backup = if let Some(bytes) = backup.filter(|b| b.len() > rtk_authority::BACKUP_PART) {
        let mut offset = 0;
        for part in bytes.chunks(rtk_authority::BACKUP_PART) {
            let step = OpaqueOperation::StageBackup {
                authorization: authorization.clone(),
                offset,
                bytes: part.to_vec(),
            };
            daemon.call(AuthorityRequest::Opaque(step)).await?;
            offset += part.len() as u32;
        }
        None
    } else {
        backup
    };
    daemon
        .call_with(
            AuthorityRequest::Opaque(OpaqueOperation::Upload {
                authorization,
                encrypted_backup: backup.map(<[u8]>::to_vec),
            }),
            Some(&upload),
        )
        .await
        .map(drop)
}

async fn installed_human(
    org: &mut Org,
    daemon: &Daemon,
    state: &tempfile::TempDir,
    number: u8,
) -> (
    support::Human,
    std::sync::Arc<rtkd_core::endpoint::EndpointRuntime>,
) {
    use rtk_crypto::KeyStore;
    use rtkd_core::endpoint::EndpointRuntime;
    use std::sync::Arc;
    let (endpoint, keys, release) = enrollment_endpoint(org, state.path()).await;
    let plan = org.human_plan(number);
    let (ticket, bearer) = issued(
        daemon
            .call(AuthorityRequest::IssueTicket(org.invitation(&plan)))
            .await
            .unwrap(),
    );
    let (human, redemption) = org.redeem_device(
        plan,
        ticket,
        bearer,
        endpoint.device(),
        keys.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap(),
    );
    let result = enrolled(
        daemon
            .call_with(redemption.request, Some(redemption.bearer.as_bytes()))
            .await
            .unwrap(),
    );
    endpoint
        .install_identity(rtk_sdk::Identity {
            certificate: result.certificate,
            credential: result.credential,
            certificate_signer: endpoint.device_key(),
            authority: org.configuration.organization.statement.authority.clone(),
        })
        .await
        .unwrap();
    let runtime = Arc::new(
        EndpointRuntime::from_endpoint(
            endpoint,
            release,
            org.configuration.root,
            state.path().to_owned(),
            None,
        )
        .await
        .unwrap(),
    );
    (human, runtime)
}

/// Register through the endpoint's public API. The broker is gone before the bridge reads.
async fn saved_bridge_choices(
    org: &mut Org,
    daemon: &Daemon,
    number: u8,
) -> (
    support::Human,
    rtk_types::RegistrationId,
    rtk_types::RegistrationId,
) {
    use rtk_api::{
        dto::{
            DigestCadence, DigestChoice, NotifyAddRequest, NotifySpace, Platform,
            RegistrationRequest,
        },
        ops,
    };
    let state = tempfile::tempdir().unwrap();
    let (human, runtime) = installed_human(org, daemon, &state, number).await;
    let (url, broker) = api::provision_broker(&state, &runtime).await;
    let (space, _) = runtime.ensure_solo().await.unwrap();
    runtime.start_remote_broker(&url).await.unwrap();
    let endpoint = runtime.endpoint();
    let now = endpoint.now();
    endpoint
        .configure_consent(
            Some(rtk_proto::ConsentManifest {
                principal: human.principal,
                version: 1,
                base_version: None,
                issued_at: now,
                rules: vec![
                    rtk_proto::ConsentRule::new(
                        rtk_proto::ConsentSubject::Anyone,
                        rtk_proto::ConsentAction::SpacePosture,
                        rtk_proto::ConsentDecision::Allow,
                        None,
                        rtk_proto::ConsentScope::Global,
                        Some(now.saturating_add(DurationMs::from_days(1))),
                        false,
                        None,
                        None,
                    )
                    .unwrap(),
                ],
            }),
            None,
        )
        .await
        .unwrap();
    let api = api::Api::start(org.state.path(), runtime.clone()).await;
    let input = NotifyAddRequest {
        platform: Platform::Email,
        destinations: vec![NotifySpace {
            space,
            space_alias: "private workspace".into(),
        }],
        mentions: true,
        replies: false,
        sender_alias: false,
        choice: DigestChoice::MentionsAndReplies,
        cadence: DigestCadence::Hourly,
        credential: Some(rtk_types::SecretHandleId::from_bytes([93; 16])),
        target: "recipient@example.test".into(),
    };
    let removed = api::completed(api.call::<ops::NotifyAdd>(&input).await).registration;
    api::completed(
        api.call::<ops::NotifyRemove>(&RegistrationRequest {
            registration: removed,
        })
        .await,
    );
    let saved = api::completed(api.call::<ops::NotifyAdd>(&input).await).registration;
    api.close().await;
    runtime.stop_monitoring().await;
    broker.shutdown().await;
    (human, saved, removed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_process_signs_in_a_human_and_rechecks_every_web_session() {
    use rtk_authority::{OPAQUE_HOST_PATH, OpaquePurpose};
    use rtk_crypto::{OpaqueClientLogin, Passphrase};
    use rtkd_core::{
        process::BridgePlatform,
        roles::{
            OpaqueOperation,
            bridge::{self, SessionRequest},
        },
    };

    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (human, registration, removed) = saved_bridge_choices(&mut org, &daemon, 2).await;
    let (_, other_owner, _) = saved_bridge_choices(&mut org, &daemon, 3).await;
    let password = Passphrase::generate(&mut org.rng, 96).unwrap();
    register_opaque(
        &daemon,
        &mut org,
        &human,
        &password,
        OpaquePurpose::BridgeSession,
        None,
        11,
    )
    .await
    .unwrap();
    let socket = bridge::socket(org.state.path(), BridgePlatform::Email);
    let mut child = tokio::process::Command::new(support::binary())
        .args(["bridge", "email", "--web-session-state"])
        .arg(org.state.path())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_for(|| async {
        tokio::net::UnixStream::connect(&socket)
            .await
            .ok()
            .map(drop)
    })
    .await;
    let root = org.state.path().to_owned();
    let call = async |request: SessionRequest, secret: Option<&[u8]>| {
        bridge::call(
            &root,
            BridgePlatform::Email,
            &daemon.token,
            &request,
            secret,
        )
        .await
    };
    let (client, request) = OpaqueClientLogin::start(&mut org.rng, &password).unwrap();
    let start = SessionRequest::Start {
        principal: human.principal,
        request,
    };
    let (_, wrong) = rtkd_core::api::bootstrap_token(zeroize::Zeroizing::new([44; 32])).unwrap();
    assert_eq!(
        bridge::call(
            &root,
            BridgePlatform::Email,
            &wrong.authorization_header(),
            &start,
            None
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::PolicyDenied
    );
    let (
        AuthorityResponse::OpaqueMessage {
            login: Some(id),
            response,
            label,
        },
        None,
    ) = call(start, None).await.unwrap()
    else {
        panic!("expected bridge challenge")
    };
    assert_eq!(label, OPAQUE_HOST_PATH);
    let (proof, _, _) = client.finish(&password, &response).unwrap();
    let (
        AuthorityResponse::OpaqueAccess {
            principal,
            purpose: OpaquePurpose::BridgeSession,
            encrypted_backup: None,
            expiry,
            label,
        },
        Some(credential),
    ) = call(SessionRequest::Finish(id), Some(&proof))
        .await
        .unwrap()
    else {
        panic!("expected bridge sign-in")
    };
    assert_eq!(principal, human.principal);
    assert_eq!(label, OPAQUE_HOST_PATH);
    assert!(
        expiry > SystemClock.now()
            && expiry <= SystemClock.now().saturating_add(DurationMs::from_mins(5))
    );
    assert_eq!(
        call(SessionRequest::Finish(id), Some(&proof))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    let (
        AuthorityResponse::OpaqueAccess {
            principal: signed_in,
            purpose: OpaquePurpose::BridgeSession,
            encrypted_backup: None,
            expiry: current,
            ..
        },
        None,
    ) = call(SessionRequest::Current, Some(&credential))
        .await
        .unwrap()
    else {
        panic!("expected bridge identity")
    };
    assert_eq!((signed_in, current), (human.principal, expiry));

    let preferences = |registration| SessionRequest::NotificationPreferences {
        platform: BridgePlatform::Email,
        registration,
    };
    assert!(matches!(
        call(preferences(registration), Some(&credential)).await.unwrap(),
        (AuthorityResponse::NotificationPreferences {
            registration: id, mentions: true, replies: false, sender_alias: false,
            cadence: rtk_api::dto::DigestCadence::Hourly,
        }, None) if id == registration
    ));
    let mismatch = SessionRequest::NotificationPreferences {
        platform: BridgePlatform::Slack,
        registration,
    };
    assert_eq!(
        call(mismatch, Some(&credential))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    for unavailable in [
        other_owner,
        removed,
        rtk_types::RegistrationId::from_bytes([8; 16]),
    ] {
        assert_eq!(
            call(preferences(unavailable), Some(&credential))
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::NotFound
        );
    }

    // A valid backup finalization stays with the authority even if presented to the bridge.
    store_backup(&daemon, &mut org, &human, &password, b"private backup", 12)
        .await
        .unwrap();
    let (client, request) = OpaqueClientLogin::start(&mut org.rng, &password).unwrap();
    let (
        AuthorityResponse::OpaqueMessage {
            login: Some(backup),
            response,
            ..
        },
        None,
    ) = daemon
        .call(AuthorityRequest::Opaque(OpaqueOperation::Login {
            principal: human.principal,
            purpose: OpaquePurpose::BackupRetrieval,
            request,
        }))
        .await
        .unwrap()
    else {
        panic!("expected backup challenge")
    };
    let (proof, _, _) = client.finish(&password, &response).unwrap();
    assert_eq!(
        call(SessionRequest::Finish(backup), Some(&proof))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    let (
        AuthorityResponse::OpaqueAccess {
            encrypted_backup: Some(bytes),
            ..
        },
        None,
    ) = daemon
        .call_with(
            AuthorityRequest::Opaque(OpaqueOperation::Finish(backup)),
            Some(&proof),
        )
        .await
        .unwrap()
    else {
        panic!("expected backup")
    };
    assert_eq!(bytes, b"private backup");
    // The session authorizes its own sign-out only. A gateway session cannot be closed here.
    register_opaque(
        &daemon,
        &mut org,
        &human,
        &password,
        OpaquePurpose::GatewaySession,
        None,
        14,
    )
    .await
    .unwrap();
    let (client, request) = OpaqueClientLogin::start(&mut org.rng, &password).unwrap();
    let (
        AuthorityResponse::OpaqueMessage {
            login: Some(gateway),
            response,
            ..
        },
        None,
    ) = daemon
        .call(AuthorityRequest::Opaque(OpaqueOperation::Login {
            principal: human.principal,
            purpose: OpaquePurpose::GatewaySession,
            request,
        }))
        .await
        .unwrap()
    else {
        panic!("expected gateway challenge")
    };
    let (proof, _, _) = client.finish(&password, &response).unwrap();
    let (_, Some(gateway)) = daemon
        .call_with(
            AuthorityRequest::Opaque(OpaqueOperation::Finish(gateway)),
            Some(&proof),
        )
        .await
        .unwrap()
    else {
        panic!("expected gateway session")
    };
    for op in [
        SessionRequest::Current,
        SessionRequest::SignOut,
        preferences(registration),
    ] {
        assert_eq!(
            call(op, Some(&gateway)).await.err().unwrap().outcome(),
            Outcome::NotAdmitted
        );
    }
    daemon
        .call_with(
            AuthorityRequest::Opaque(OpaqueOperation::WebSession(OpaquePurpose::GatewaySession)),
            Some(&gateway),
        )
        .await
        .unwrap();

    let challenge = async |rng: &mut rtk_crypto::SeededRng| {
        let (client, request) = OpaqueClientLogin::start(rng, &password).unwrap();
        let (
            AuthorityResponse::OpaqueMessage {
                login: Some(id),
                response,
                ..
            },
            None,
        ) = call(
            SessionRequest::Start {
                principal: human.principal,
                request,
            },
            None,
        )
        .await
        .unwrap()
        else {
            panic!("expected bridge challenge")
        };
        let (proof, _, _) = client.finish(&password, &response).unwrap();
        (id, proof)
    };
    let (id, proof) = challenge(&mut org.rng).await;
    assert!(call(SessionRequest::Finish(id), Some(&[0])).await.is_err());
    assert_eq!(
        call(SessionRequest::Finish(id), Some(&proof))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    let (id, proof) = challenge(&mut org.rng).await;
    let (_, Some(other)) = call(SessionRequest::Finish(id), Some(&proof))
        .await
        .unwrap()
    else {
        panic!("expected another session")
    };
    assert!(matches!(
        call(SessionRequest::SignOut, Some(&other)).await,
        Ok((AuthorityResponse::Done, None))
    ));
    assert_eq!(
        call(SessionRequest::Current, Some(&other))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    assert!(
        call(SessionRequest::Current, Some(&credential))
            .await
            .is_ok()
    );

    assert_eq!(
        call(preferences(registration), Some(&other))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    let replacement = Passphrase::generate(&mut org.rng, 96).unwrap();
    register_opaque(
        &daemon,
        &mut org,
        &human,
        &replacement,
        OpaquePurpose::BridgeSession,
        None,
        13,
    )
    .await
    .unwrap();
    assert_eq!(
        call(SessionRequest::Current, Some(&credential))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    let (client, request) = OpaqueClientLogin::start(&mut org.rng, &replacement).unwrap();
    let (
        AuthorityResponse::OpaqueMessage {
            login: Some(id),
            response,
            ..
        },
        None,
    ) = call(
        SessionRequest::Start {
            principal: human.principal,
            request,
        },
        None,
    )
    .await
    .unwrap()
    else {
        panic!("expected new challenge")
    };
    let (proof, _, _) = client.finish(&replacement, &response).unwrap();
    let (_, Some(live)) = call(SessionRequest::Finish(id), Some(&proof))
        .await
        .unwrap()
    else {
        panic!("expected replacement session")
    };
    daemon.stop().await;
    let daemon = Daemon::start(&root).await;
    assert_eq!(
        bridge::call(
            &root,
            BridgePlatform::Email,
            &daemon.token,
            &SessionRequest::Current,
            Some(&live)
        )
        .await
        .err()
        .unwrap()
        .outcome(),
        Outcome::NotAdmitted
    );
    child.kill().await.unwrap();
    daemon.stop().await;
}

/// Retrieve the backup stored under `passphrase` with a fresh OPAQUE login.
async fn fetch_backup(
    daemon: &Daemon,
    org: &mut Org,
    human: &support::Human,
    passphrase: &rtk_crypto::Passphrase,
) -> Vec<u8> {
    use rtk_authority::OpaquePurpose;
    use rtk_crypto::OpaqueClientLogin;
    use rtkd_core::roles::OpaqueOperation;
    let (client, request) = OpaqueClientLogin::start(&mut org.rng, passphrase).unwrap();
    let (
        AuthorityResponse::OpaqueMessage {
            login: Some(id),
            response,
            ..
        },
        _,
    ) = daemon
        .call(AuthorityRequest::Opaque(OpaqueOperation::Login {
            principal: human.principal,
            purpose: OpaquePurpose::BackupRetrieval,
            request,
        }))
        .await
        .unwrap()
    else {
        panic!("a login response")
    };
    let (finalization, session, _) = client.finish(passphrase, &response).unwrap();
    let mut reply = daemon
        .call_with(
            AuthorityRequest::Opaque(OpaqueOperation::Finish(id)),
            Some(&finalization),
        )
        .await
        .unwrap()
        .0;
    let mut read = Vec::new();
    loop {
        match reply {
            AuthorityResponse::OpaqueAccess {
                encrypted_backup: Some(bytes),
                ..
            } => return bytes,
            AuthorityResponse::BackupPart {
                principal,
                total,
                digest,
                bytes,
            } => {
                assert_eq!(principal, human.principal);
                read.extend_from_slice(&bytes);
                if read.len() == total as usize {
                    assert_eq!(rtk_crypto::sha256(&read), digest);
                    return read;
                }
                let offset = read.len() as u32;
                let next =
                    || AuthorityRequest::Opaque(OpaqueOperation::ReadBackup { login: id, offset });
                assert!(daemon.call(next()).await.is_err());
                let proof = id.part_proof(&session, offset);
                reply = daemon.call_with(next(), Some(&proof)).await.unwrap().0;
            }
            _ => panic!("expected an encrypted backup"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backups_up_to_the_declared_limit_come_back_whole_and_larger_ones_are_refused() {
    use rtk_authority::MAX_ENCRYPTED_BACKUP;
    use rtk_crypto::{Passphrase, rand_core::RngCore};
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (human, _) = org.enroll_human(&daemon, 2).await;
    let passphrase = Passphrase::generate(&mut org.rng, 96).unwrap();
    let mut stored = Vec::new();
    // A realistic backup holds contacts, verification state and history: far past a collection
    // limit on bytes. The declared limit is the largest the service stores.
    for (nonce, size) in [(1, 300 * 1024), (2, MAX_ENCRYPTED_BACKUP)] {
        let mut backup = vec![0; size];
        org.rng.fill_bytes(&mut backup);
        store_backup(&daemon, &mut org, &human, &passphrase, &backup, nonce)
            .await
            .unwrap_or_else(|error| panic!("{size} bytes: {error}"));
        assert_eq!(
            fetch_backup(&daemon, &mut org, &human, &passphrase).await,
            backup,
            "{size} bytes"
        );
        stored = backup;
    }
    // A staged prefix is not a replacement. A premature finalization fails
    // the signed whole-file digest and leaves the original readable.
    let partial = Signed::sign(
        rtk_authority::OpaqueRegistrationUpload {
            purpose: rtk_authority::OpaquePurpose::BackupRetrieval,
            principal: human.principal,
            device: human.device,
            previous: 2,
            record_digest: rtk_crypto::sha256(&[1]),
            backup_digest: Some(rtk_crypto::sha256(&stored)),
            nonce: [4; 16],
            expiry: SystemClock.now().saturating_add(DurationMs::from_mins(4)),
        },
        &human.device_key,
    )
    .unwrap();
    use rtkd_core::roles::OpaqueOperation;
    daemon
        .call(AuthorityRequest::Opaque(OpaqueOperation::StageBackup {
            authorization: partial.clone(),
            offset: 0,
            bytes: stored[..128].to_vec(),
        }))
        .await
        .unwrap();
    let refused = daemon
        .call_with(
            AuthorityRequest::Opaque(OpaqueOperation::Upload {
                authorization: partial,
                encrypted_backup: None,
            }),
            Some(&[1]),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    // One byte more is the service's refusal, not a malformed frame, and replaces nothing.
    let too_big = vec![1; MAX_ENCRYPTED_BACKUP + 1];
    let refusal = store_backup(&daemon, &mut org, &human, &passphrase, &too_big, 3)
        .await
        .unwrap_err();
    assert_eq!(refusal.outcome(), Outcome::PolicyDenied);
    assert_eq!(
        fetch_backup(&daemon, &mut org, &human, &passphrase).await,
        stored
    );
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_start_takes_the_next_generation_and_a_fenced_authority_writes_nothing() {
    use rtk_store::JournalStore;
    let mut org = Org::new();
    let scope = rtk_store::Scope::Org(org.org);
    let daemon = Daemon::start(org.state.path()).await;
    let first = head(daemon.call(AuthorityRequest::Status).await.unwrap().0).generation;
    daemon.stop().await;
    let daemon = Daemon::start(org.state.path()).await;
    let second = head(daemon.call(AuthorityRequest::Status).await.unwrap().0).generation;
    assert!(second > first, "a restart fences the earlier incarnation");

    // Another holder takes the org's fence while this authority runs: it must not write.
    let journal = rtk_store::SqliteJournalStore::open(org.directory().join("journal.db")).unwrap();
    journal
        .advance_generation(
            scope,
            rtk_types::Generation(second.0 + 10),
            rtk_proto::BrokerId::from_bytes([9; 32]),
        )
        .await
        .unwrap();
    let before = journal.head(scope).await.unwrap();
    let plan = org.human_plan(9);
    let command = org.invitation(&plan);
    assert_eq!(
        daemon
            .call(AuthorityRequest::IssueTicket(command))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::Fenced
    );
    assert_eq!(journal.head(scope).await.unwrap(), before);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_starts_racing_for_the_fence_leave_exactly_one_writer() {
    let mut org = Org::new();
    let Some(postgres) = support::Postgres::start(&org.directory()).await else {
        return;
    };
    org.configuration.postgres = Some(postgres.configuration.clone());
    org.write_configuration();
    let binary = rtk_testkit::bin_path_with_features("rtkd", "rtkd", &["postgres"]);
    // A first start creates the stores and takes generation 1.
    Daemon::start_with(org.state.path(), &binary)
        .await
        .stop()
        .await;
    let other = support::clone_authority_state(&org);

    // Hold the journal's fence row so that both authorities read the same head and then wait to
    // advance it: the interleaving that lets two starts share one generation.
    let session = postgres.journal_session().await;
    session
        .batch_execute("BEGIN; SELECT 1 FROM journal_heads FOR UPDATE")
        .await
        .unwrap();
    let first = Daemon::spawn(org.state.path(), &binary).await;
    let second = Daemon::spawn(other.path(), &binary).await;
    let observer = postgres.journal_session().await;
    wait_for(|| async {
        let waiting: i64 = observer
            .query_one(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        (waiting >= 2).then_some(())
    })
    .await;
    session.batch_execute("COMMIT").await.unwrap();

    // The incarnations take different generations: the first start took generation 1, one of
    // these two takes 2, and the other, refused as fenced, is restarted by its supervisor and
    // takes 3. A status reply before that restart shows generation 2 and is no failure, so wait
    // for the state the invariant is about: the fence at 3, seen from both.
    for daemon in [&first, &second] {
        wait_for(|| async {
            let reply = daemon.call(AuthorityRequest::Status).await.ok()?;
            (head(reply.0).generation == rtk_types::Generation(3)).then_some(())
        })
        .await;
    }
    let mut written = Vec::new();
    for (n, daemon) in [(9, &first), (10, &second)] {
        let plan = org.human_plan(n);
        let command = org.invitation(&plan);
        written.push(daemon.call(AuthorityRequest::IssueTicket(command)).await);
    }
    let writers = written.iter().filter(|result| result.is_ok()).count();
    assert_eq!(writers, 1, "exactly one incarnation keeps write authority");
    let refused = written
        .iter()
        .find_map(|result| result.as_ref().err())
        .unwrap();
    assert_eq!(refused.outcome(), Outcome::Fenced);
    first.stop().await;
    second.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_local_journal_fails_closed_and_never_claims_independence() {
    let mut org = Org::new();
    org.configuration.restored = true;
    org.write_configuration();
    let daemon = Daemon::start(org.state.path()).await;
    let AuthorityResponse::Status {
        independent,
        fail_closed,
        ..
    } = daemon.call(AuthorityRequest::Status).await.unwrap().0
    else {
        panic!("a status")
    };
    assert!(fail_closed && !independent);
    assert_eq!(
        daemon
            .call(AuthorityRequest::MonitoredKeys {
                authority: Box::new(org.configuration.organization.statement.authority.clone()),
                principal: org.human_plan(9).principal,
                key: None,
            })
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    let plan = org.human_plan(9);
    let command = org.invitation(&plan);
    assert_eq!(
        daemon
            .call(AuthorityRequest::IssueTicket(command))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::JournalUnavailable
    );
    daemon.stop().await;
}

/// The endpoint serves while the authority does not: its status, without the authority among the
/// running roles, and a cursor read of its history.
async fn endpoint_still_serves(daemon: &Daemon) {
    use rtk_api::{dto, ops};
    let client = daemon.client();
    let wait = std::time::Duration::from_secs(10);
    let status = client
        .call::<ops::DaemonStatus>(&dto::Empty {}, wait)
        .await
        .unwrap();
    let dto::Reply::Completed { result } = status.reply else {
        panic!("a daemon status")
    };
    assert!(result.running.contains(&dto::DaemonRole::Endpoint));
    assert!(!result.running.contains(&dto::DaemonRole::Authority));
    let inbox = client
        .call::<ops::Inbox>(
            &dto::InboxRequest {
                page: Default::default(),
                wait: DurationMs::ZERO,
                mentioned: false,
                replied_to: false,
            },
            wait,
        )
        .await
        .unwrap();
    assert!(matches!(inbox.reply, dto::Reply::Completed { .. }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_configuration_the_pinned_root_did_not_sign_refuses_authority_calls_and_creates_nothing()
{
    let mut org = Org::new();
    org.configuration.organization.statement.version += 1;
    org.write_configuration();
    let daemon = Daemon::start(org.state.path()).await;
    endpoint_still_serves(&daemon).await;
    // The typed reason is the diagnostic; no authority call is served.
    for request in [
        AuthorityRequest::Status,
        AuthorityRequest::KeyBindings(rtk_types::PrincipalId::from_bytes([1; 16])),
    ] {
        assert_eq!(
            daemon.call(request).await.err().unwrap().outcome(),
            Outcome::SignatureInvalid
        );
    }
    for created in ["primary.db", "journal.db"] {
        assert!(!org.directory().join(created).exists(), "{created}");
    }
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authority_without_its_provisioned_keys_refuses_authority_calls_and_creates_nothing() {
    let org = Org::new();
    std::fs::remove_file(org.directory().join("keys.rce")).unwrap();
    let daemon = Daemon::start(org.state.path()).await;
    endpoint_still_serves(&daemon).await;
    assert_eq!(
        daemon
            .call(AuthorityRequest::Status)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::TargetUnavailable
    );
    for created in ["primary.db", "journal.db", "keys.rce"] {
        assert!(!org.directory().join(created).exists(), "{created}");
    }
    daemon.stop().await;
}

/// Makes a directory unreadable for as long as it lives, and restores it when dropped, so a
/// failing assertion cannot leave a state directory that its owner cannot clean up.
struct Unreadable(std::path::PathBuf);
impl Unreadable {
    fn new(path: std::path::PathBuf) -> Self {
        Self::set(&path, 0o000);
        Self(path)
    }
    fn set(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    /// Whether the mode really denies this user (a privileged user ignores it).
    fn denies(&self) -> bool {
        std::fs::read_dir(&self.0).is_err()
    }
    fn restore(&self) {
        Self::set(&self.0, 0o700);
    }
}
impl Drop for Unreadable {
    fn drop(&mut self) {
        self.restore();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authority_directory_the_daemon_cannot_inspect_refuses_authority_calls_and_leaves_the_endpoint_serving()
 {
    let mut org = Org::new();
    let plan = org.human_plan(9);
    let command = org.invitation(&plan);
    let directory = Unreadable::new(org.directory());
    if !directory.denies() {
        return;
    }
    // The configuration cannot even be looked up, which is not the same as there being none.
    let daemon = Daemon::start(org.state.path()).await;
    endpoint_still_serves(&daemon).await;
    for request in [
        AuthorityRequest::Status,
        AuthorityRequest::IssueTicket(command),
    ] {
        assert_eq!(
            daemon.call(request).await.err().unwrap().outcome(),
            Outcome::TargetUnavailable
        );
    }
    daemon.stop().await;

    // Nothing was created while it could not be inspected, and the authority serves again as
    // soon as it can be.
    directory.restore();
    for created in ["primary.db", "journal.db"] {
        assert!(!org.directory().join(created).exists(), "{created}");
    }
    let daemon = Daemon::start(org.state.path()).await;
    wait_for(|| async { daemon.call(AuthorityRequest::Status).await.ok() }).await;
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_journal_the_authority_cannot_open_refuses_its_writes_and_leaves_the_endpoint_serving() {
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (human, enrolled) = org.enroll_human(&daemon, 2).await;
    daemon.stop().await;

    // The authority's journal becomes unreadable, as a failed disk or restore would leave it.
    // (SQLite keeps recent commits in the write-ahead log beside the file.)
    let files = ["journal.db", "journal.db-wal", "journal.db-shm"];
    let saved: Vec<_> = files
        .iter()
        .map(|name| std::fs::read(org.directory().join(name)).ok())
        .collect();
    for name in &files[1..] {
        let _ = std::fs::remove_file(org.directory().join(name));
    }
    std::fs::write(org.directory().join("journal.db"), vec![0x5a; 8192]).unwrap();
    let daemon = Daemon::start(org.state.path()).await;
    endpoint_still_serves(&daemon).await;
    // The supervisor gives the role its restarts; the daemon outlives them all.
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    endpoint_still_serves(&daemon).await;
    let plan = org.human_plan(9);
    let command = org.invitation(&plan);
    for request in [
        AuthorityRequest::IssueTicket(command),
        AuthorityRequest::Status,
        AuthorityRequest::Lookup(rtk_kt::LookupIdentifier::Principal(human.principal)),
    ] {
        assert_eq!(
            daemon.call(request).await.err().unwrap().outcome(),
            Outcome::TargetUnavailable
        );
    }
    daemon.stop().await;

    // With the journal back, the next start serves what it held.
    for (name, bytes) in files.iter().zip(saved) {
        let path = org.directory().join(name);
        match bytes {
            Some(bytes) => std::fs::write(path, bytes).unwrap(),
            None => {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    let daemon = Daemon::start(org.state.path()).await;
    wait_for(|| async { daemon.call(AuthorityRequest::Status).await.ok() }).await;
    assert_eq!(
        org.kt_devices(&daemon, human.principal).await,
        vec![enrolled.certificate.statement]
    );
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_killed_authority_is_restarted_by_the_supervisor_while_the_endpoint_keeps_serving() {
    let org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let before = wait_for(|| async {
        daemon
            .call(AuthorityRequest::Status)
            .await
            .ok()
            .map(|reply| head(reply.0).generation)
    })
    .await;
    // While it runs, the daemon reports it among its roles.
    let status = daemon
        .client()
        .call::<rtk_api::ops::DaemonStatus>(
            &rtk_api::dto::Empty {},
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();
    let rtk_api::dto::Reply::Completed { result } = status.reply else {
        panic!("a daemon status")
    };
    assert!(
        result
            .running
            .contains(&rtk_api::dto::DaemonRole::Authority)
    );
    // The role is the daemon's child whose command line names it; kill only that process.
    let daemon_pid = daemon.child.id().unwrap();
    let role = std::fs::read_dir(format!("/proc/{daemon_pid}/task"))
        .unwrap()
        .filter_map(|task| std::fs::read_to_string(task.unwrap().path().join("children")).ok())
        .flat_map(|children| {
            children
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .find(|pid| {
            std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|line| {
                line.split(|byte| *byte == 0)
                    .any(|word| word == b"authority")
            })
        })
        .expect("the supervised authority process");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(role.parse().unwrap()),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    // While it restarts the endpoint answers; afterwards the authority serves from a new
    // incarnation, which took a later generation of the fence.
    let after = wait_for(|| async { endpoint_still_serves_or_authority(&daemon).await }).await;
    assert!(after > before, "a new incarnation took a later generation");
    daemon.stop().await;
}

/// One round of the endpoint's reads, then the authority's generation once it answers again.
async fn endpoint_still_serves_or_authority(daemon: &Daemon) -> Option<rtk_types::Generation> {
    let client = daemon.client();
    client
        .call::<rtk_api::ops::DaemonStatus>(
            &rtk_api::dto::Empty {},
            std::time::Duration::from_secs(10),
        )
        .await
        .expect("the endpoint answers while the authority restarts");
    daemon
        .call(AuthorityRequest::Status)
        .await
        .ok()
        .map(|reply| head(reply.0).generation)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_authority_keeps_its_state_in_postgres_across_restarts() {
    let mut org = Org::new();
    let Some(postgres) = support::Postgres::start(&org.directory()).await else {
        return;
    };
    org.configuration.postgres = Some(postgres.configuration.clone());
    org.write_configuration();
    let binary = rtk_testkit::bin_path_with_features("rtkd", "rtkd", &["postgres"]);
    let daemon = Daemon::start_with(org.state.path(), &binary).await;
    let AuthorityResponse::Status {
        independent,
        fail_closed,
        head: first,
        ..
    } = daemon.call(AuthorityRequest::Status).await.unwrap().0
    else {
        panic!("a status")
    };
    // Both databases live on one cluster, so the journal does not claim independence.
    assert!(!fail_closed && !independent);
    let (human, result) = org.enroll_human(&daemon, 2).await;
    daemon.stop().await;
    assert!(!org.directory().join("primary.db").exists());
    let daemon = Daemon::start_with(org.state.path(), &binary).await;
    assert_eq!(
        org.kt_devices(&daemon, human.principal).await,
        vec![result.certificate.statement]
    );
    let second = head(daemon.call(AuthorityRequest::Status).await.unwrap().0);
    assert!(second.generation > first.generation && second.position > first.position);
    daemon.stop().await;
}

/// The authority's latest KT checkpoint, signed by the log key the org certified.
async fn checkpoint(
    daemon: &Daemon,
    log: &rtk_kt::TransparencyPublicKey,
) -> rtk_kt::CheckpointNote {
    let (AuthorityResponse::Checkpoint(Some(note)), None) =
        daemon.call(AuthorityRequest::Checkpoint).await.unwrap()
    else {
        panic!("a KT checkpoint")
    };
    note.verify_log_signature(log).unwrap();
    *note
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_facts_reach_kt_and_authority_events_reach_the_feed_once() {
    use rtk_authority::{AuthorityFeedRequest, Revoke};
    use rtk_proto::{RevocationId, RevocationTarget};
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (human, enrolled) = org.enroll_human(&daemon, 2).await;
    let log = org.configuration.organization.statement.kt_log.clone();
    let first = checkpoint(&daemon, &log).await;
    let (_, second_enrollment) = org.enroll_human(&daemon, 3).await;
    let second = checkpoint(&daemon, &log).await;
    // The log only grows: what was published stays published.
    assert!(second.head().size > first.head().size);
    let (AuthorityResponse::Consistency(proof), None) = daemon
        .call(AuthorityRequest::Consistency(first.head().clone()))
        .await
        .unwrap()
    else {
        panic!("a consistency proof")
    };
    rtk_kt::verify_consistency(first.head(), second.head(), &proof).unwrap();
    assert_eq!(
        org.kt_devices(&daemon, human.principal).await,
        vec![enrolled.certificate.statement.clone()]
    );

    // The revocation is acknowledged only once journaled, and appears in the feed exactly once.
    let revocation = org.command(Revoke {
        id: RevocationId::from_bytes([23; 16]),
        target: RevocationTarget::Principal(human.principal),
        compromised_since: None,
    });
    let (AuthorityResponse::Revoked(event), None) = daemon
        .call(AuthorityRequest::Revoke(revocation))
        .await
        .unwrap()
    else {
        panic!("a revocation event")
    };
    let read = |reader: &rtk_crypto::SigningKey| {
        AuthorityRequest::Feed(
            Signed::sign(
                AuthorityFeedRequest {
                    reader: reader.verifying_key(),
                    from: 1,
                    max: 128,
                    expiry: SystemClock.now().saturating_add(DurationMs::from_secs(30)),
                },
                reader,
            )
            .unwrap(),
        )
    };
    let AuthorityResponse::Feed(feed) = daemon.call(read(&org.feed_reader)).await.unwrap().0 else {
        panic!("a feed page")
    };
    assert_eq!(
        feed.events
            .iter()
            .filter(|(_, seen)| *seen == *event)
            .count(),
        1
    );
    assert!(
        feed.notifications
            .iter()
            .any(|(_, notice)| matches!(notice, rtk_authority::AuthorityNotification::Enrolled(result)
                if result.credential.statement.principal_id == second_enrollment.credential.statement.principal_id))
    );
    // Only a broker the org configured reads it.
    let outsider = rtk_crypto::SigningKey::generate(&mut org.rng, rtk_crypto::KeyClass::Broker);
    assert_eq!(
        daemon.call(read(&outsider)).await.err().unwrap().outcome(),
        Outcome::PolicyDenied
    );
    // The revoked principal's identity stays published, and the feed survives a restart.
    daemon.stop().await;
    let daemon = Daemon::start(org.state.path()).await;
    let AuthorityResponse::Feed(again) = daemon.call(read(&org.feed_reader)).await.unwrap().0
    else {
        panic!("a feed page after restart")
    };
    assert_eq!(again.events, feed.events);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_compromise_arriving_after_the_operator_revoked_the_binding_is_still_recorded() {
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (human, _) = org.enroll_human(&daemon, 2).await;
    let (key, id, request) = org.openpgp_binding(
        &human,
        true,
        "https://keys.example.org/key".into(),
        DurationMs::from_hours(1),
    );
    daemon.call(request).await.unwrap();

    // The binding is first ended by a statement that gives no compromise time.
    let revocation = org.command(rtk_authority::Revoke {
        id: rtk_proto::RevocationId::from_bytes([42; 16]),
        target: rtk_proto::RevocationTarget::ExternalBinding {
            principal: human.principal,
            key: id,
        },
        compromised_since: None,
    });
    daemon
        .call(AuthorityRequest::Revoke(revocation))
        .await
        .unwrap();
    assert_eq!(
        org.binding_state(&daemon, human.principal, id).await,
        (true, false)
    );

    // Anyone's genuine compromise evidence then supplies the time KT lacks.
    let submit = |document: &str| AuthorityRequest::SubmitExternalRevocation {
        principal: human.principal,
        key: id,
        document: document.as_bytes().to_vec(),
    };
    daemon.call(submit(&key.primary_revocation)).await.unwrap();
    assert_eq!(
        org.binding_state(&daemon, human.principal, id).await,
        (true, true)
    );

    // The same compromise in another form, and a genuine revocation that states none, add
    // nothing and journal nothing.
    let before = head(daemon.call(AuthorityRequest::Status).await.unwrap().0);
    for document in [&key.revoked_certificate, &key.plain_revocation] {
        daemon.call(submit(document)).await.unwrap();
    }
    let after = head(daemon.call(AuthorityRequest::Status).await.unwrap().0);
    assert_eq!(after, before);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_valid_openpgp_revocation_ends_the_binding_in_every_form_polled_or_submitted() {
    let mut org = Org::new();
    let source = support::StatusSource::start().await;
    org.trust_status_origin(&source.ca, &source.origin, source.address);
    let daemon = Daemon::start(org.state.path()).await;
    let (human, _) = org.enroll_human(&daemon, 2).await;
    let polling = DurationMs::from_secs(3);
    let serve = |path: &str, document: &str| {
        source
            .documents
            .lock()
            .unwrap()
            .insert(path.into(), document.as_bytes().to_vec());
    };

    // Bindings to a signing subkey whose status is polled from a source. Each source serves the
    // live certificate first, then the form of revocation under test.
    type Form = fn(&support::openpgp::Fixture) -> String;
    let polled: [(&str, &str, Form, bool); 5] = [
        (
            "/full",
            "certificate carrying the revocation",
            |k| k.revoked_certificate.clone(),
            true,
        ),
        (
            "/standalone",
            "standalone signature in GnuPG's armor",
            |k| k.primary_revocation_gnupg.clone(),
            true,
        ),
        (
            "/stripped",
            "primary revocation on a certificate without the subkey",
            |k| k.stripped_revoked_certificate.clone(),
            true,
        ),
        (
            "/subkey",
            "revocation of exactly the subkey",
            |k| k.subkey_revocation.clone().unwrap(),
            true,
        ),
        (
            "/forged",
            "signature by an unrelated key",
            |k| k.forged_revocation.clone(),
            false,
        ),
    ];
    let mut watched = Vec::new();
    for (path, form, evidence, revokes) in polled {
        let (key, id, request) =
            org.openpgp_binding(&human, true, format!("{}{path}", source.origin), polling);
        serve(path, &key.certificate);
        daemon.call(request).await.unwrap();
        watched.push((path, form, evidence, revokes, key, id));
    }
    // Live: each subkey's status is a fresh, non-advisory success.
    let mut live = Vec::new();
    for (_, form, _, _, _, id) in &watched {
        let mark = wait_for(|| async {
            org.external_status(&daemon, human.principal, *id)
                .await
                .high_water
        })
        .await;
        assert!(!mark.statement.advisory_only, "{form}");
        live.push(mark);
    }
    // The key's holder publishes revocation evidence at each source.
    for (path, _, evidence, _, key, _) in &watched {
        serve(path, &evidence(key));
    }
    for (_, form, _, revokes, _, id) in &watched {
        if *revokes {
            wait_for(|| async {
                org.binding_state(&daemon, human.principal, *id)
                    .await
                    .0
                    .then_some(())
            })
            .await;
            // A compromise time travels with the revocation.
            assert_eq!(
                org.binding_state(&daemon, human.principal, *id).await,
                (true, true),
                "{form}"
            );
        }
    }
    // The forgery revoked nothing and refreshed nothing: its poll fails and backs off.
    let (_, _, _, _, _, forged) = &watched[4];
    assert_eq!(
        org.binding_state(&daemon, human.principal, *forged).await,
        (false, false)
    );
    assert_eq!(
        org.external_status(&daemon, human.principal, *forged)
            .await
            .high_water,
        Some(live[4].clone())
    );

    // Anyone may submit evidence, to a primary-key or a subkey binding.
    let submit = |id: rtk_proto::ControllerKeyId, document: &str| {
        AuthorityRequest::SubmitExternalRevocation {
            principal: human.principal,
            key: id,
            document: document.as_bytes().to_vec(),
        }
    };
    for subkey in [false, true] {
        let (key, id, request) = org.openpgp_binding(
            &human,
            subkey,
            format!("{}/submitted", source.origin),
            polling,
        );
        daemon.call(request).await.unwrap();
        for (form, document, outcome) in [
            (
                "signature by an unrelated key",
                &key.forged_revocation,
                Outcome::SignatureInvalid,
            ),
            (
                "a genuine revocation of another key",
                &key.other_keys_revocation,
                Outcome::SignatureInvalid,
            ),
            (
                "not a revocation",
                &key.not_a_revocation,
                Outcome::SignatureInvalid,
            ),
            (
                "the live certificate",
                &key.certificate,
                Outcome::PolicyDenied,
            ),
            (
                "garbage",
                &"not a certificate".to_owned(),
                Outcome::Malformed,
            ),
            // Genuine, but it states a compromise that the daemon's clock has not reached.
            (
                "a compromise time still ahead",
                &key.future_compromise,
                Outcome::PolicyDenied,
            ),
        ] {
            assert_eq!(
                daemon
                    .call(submit(id, document))
                    .await
                    .err()
                    .unwrap()
                    .outcome(),
                outcome,
                "{form}, subkey={subkey}"
            );
        }
        assert_eq!(
            org.binding_state(&daemon, human.principal, id).await,
            (false, false)
        );
        let revocation = if subkey {
            &key.stripped_revoked_certificate
        } else {
            &key.primary_revocation
        };
        daemon.call(submit(id, revocation)).await.unwrap();
        assert_eq!(
            org.binding_state(&daemon, human.principal, id).await,
            (true, true),
            "subkey={subkey}"
        );
    }

    // The revocations are journaled: they survive a restart.
    daemon.stop().await;
    let daemon = Daemon::start(org.state.path()).await;
    for (_, form, _, revokes, _, id) in &watched {
        assert_eq!(
            org.binding_state(&daemon, human.principal, *id).await.0,
            *revokes,
            "{form}"
        );
    }
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parent_issues_a_single_use_ticket_for_its_agent_with_its_own_device() {
    use rtk_authority::ParentTicketRequest;
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (parent, _) = org.enroll_human(&daemon, 2).await;
    let controllers = org.controllers();
    let plan = org.agent_plan(6, controllers);
    let request = |signer: &rtk_crypto::SigningKey, nonce: u8| {
        AuthorityRequest::IssueParentTicket(
            Signed::sign(
                ParentTicketRequest {
                    parent: parent.principal,
                    device: parent.device,
                    nonce: [nonce; 16],
                    expiry: SystemClock.now().saturating_add(DurationMs::from_mins(5)),
                    request: IssueTicket {
                        admitting_device: Some(parent.device),
                        plan: plan.clone(),
                        mode: EnrollmentMode::AgentTicket,
                        lifetime: DurationMs::from_hours(1),
                    },
                },
                signer,
            )
            .unwrap(),
        )
    };
    // Only the parent's own device can speak for the parent.
    let stranger = rtk_crypto::SigningKey::generate(&mut org.rng, rtk_crypto::KeyClass::Device);
    assert_eq!(
        daemon
            .call(request(&stranger, 1))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let (ticket, bearer) = issued(daemon.call(request(&parent.device_key, 1)).await.unwrap());
    // A ticket request names its nonce once.
    assert!(daemon.call(request(&parent.device_key, 1)).await.is_err());

    let state = tempfile::tempdir().unwrap();
    let (endpoint, _, _) = enrollment_endpoint(&mut org, state.path()).await;
    let device = endpoint.device();
    let certificate = Signed::sign(
        DeviceCertificate {
            device,
            principal: plan.principal,
            device_key: endpoint.device_key(),
            client_class: plan.client_class,
            key_custody: plan.key_custody.clone(),
            admitted_by: Admitter::Device(parent.device),
            issued_at: SystemClock.now(),
        },
        &parent.device_key,
    )
    .unwrap();
    let proof = endpoint
        .enrollment_proof(&ticket, &bearer.token().unwrap())
        .unwrap();
    let redeem = AuthorityRequest::Enroll {
        ticket: ticket.id,
        proof,
        certificate: Some(certificate),
    };
    let agent = enrolled(
        daemon
            .call_with(again(&redeem), Some(bearer.as_bytes()))
            .await
            .unwrap(),
    );
    assert_eq!(
        agent.certificate.statement.admitted_by,
        Admitter::Device(parent.device)
    );
    assert_eq!(
        org.kt_devices(&daemon, plan.principal).await,
        vec![agent.certificate.statement.clone()]
    );
    assert!(
        daemon
            .call_with(redeem, Some(bearer.as_bytes()))
            .await
            .is_err()
    );
    endpoint
        .install_sponsored_identity(
            agent.certificate,
            agent.credential,
            org.configuration.organization.statement.authority.clone(),
            enrollment_proof(&daemon, plan.principal).await,
        )
        .await
        .unwrap();
    assert_eq!(
        endpoint.identity().await.unwrap().certificate_signer,
        parent.device_key.verifying_key()
    );
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_handle_lookups_follow_retirement_and_reissue_respects_a_device_veto() {
    use rtk_authority::{
        HandleAction, HandleLookup, Reidentification, ReidentificationCheck,
        ReidentificationMethod, ReissueVeto, Resolution,
    };
    let mut org = Org::new();
    let daemon = Daemon::start(org.state.path()).await;
    let (owner, _) = org.enroll_human(&daemon, 2).await;
    let (reader, _) = org.enroll_human(&daemon, 3).await;
    let name = "oak@roles.invalid";
    let issue = org.command(HandleAction::Issue {
        principal: owner.principal,
        handle: name.into(),
    });
    let (AuthorityResponse::Handle(Some(event)), None) = daemon
        .call(AuthorityRequest::ManageHandle(issue))
        .await
        .unwrap()
    else {
        panic!("an issued handle")
    };
    assert_eq!(event.new.as_deref(), Some(name));
    let org_id = org.org;
    let lookup = |expiry| {
        Signed::sign(
            HandleLookup {
                org: org_id,
                device: reader.device,
                handle: name.into(),
                expiry,
            },
            &reader.device_key,
        )
        .unwrap()
    };
    let valid = || lookup(SystemClock.now().saturating_add(DurationMs::from_secs(30)));
    let mut changed = valid();
    changed.statement.handle = "pine@roles.invalid".into();
    assert_eq!(
        daemon
            .call(AuthorityRequest::ResolveHandle(changed))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::SignatureInvalid
    );
    assert_eq!(
        daemon
            .call(AuthorityRequest::ResolveHandle(lookup(SystemClock.now())))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert!(
        matches!(daemon.call(AuthorityRequest::ResolveHandle(valid())).await.unwrap(),
        (AuthorityResponse::Resolution(Resolution::Principal(id)), None) if id == owner.principal)
    );
    let retire = org.command(HandleAction::Retire {
        principal: owner.principal,
    });
    daemon
        .call(AuthorityRequest::ManageHandle(retire))
        .await
        .unwrap();
    assert!(matches!(
        daemon
            .call(AuthorityRequest::ResolveHandle(valid()))
            .await
            .unwrap(),
        (
            AuthorityResponse::Resolution(Resolution::Retired { forward: None }),
            None
        )
    ));

    let replacement = org.human_plan(4);
    let check = Signed::sign(
        ReidentificationCheck {
            operator: org.operator.verifying_key(),
            old: owner.principal,
            new: replacement.principal,
            method: ReidentificationMethod::OutOfBandHumanCheck,
            checked_at: SystemClock.now(),
            expiry: SystemClock.now().saturating_add(DurationMs::from_hours(1)),
        },
        &org.operator,
    )
    .unwrap();
    let command = org.command(Reidentification {
        old: owner.principal,
        replacement,
        procedure_evidence: vec![check],
    });
    let (AuthorityResponse::Reidentified { ticket, notice }, Some(bytes)) = daemon
        .call(AuthorityRequest::Reidentify(Box::new(command)))
        .await
        .unwrap()
    else {
        panic!("a replacement ticket and private bearer")
    };
    assert_eq!(notice.ticket, ticket.id);
    assert_eq!(notice.old, owner.principal);
    assert!(!notice.inherits_membership());
    let (successor, redemption) =
        org.redeem_human(4, *ticket, EnrollmentBearer::from_bytes(&bytes).unwrap());
    let result = enrolled(
        daemon
            .call_with(redemption.request, Some(redemption.bearer.as_bytes()))
            .await
            .unwrap(),
    );
    assert_eq!(
        result.credential.statement.principal_id,
        successor.principal
    );
    let veto = Signed::sign(
        ReissueVeto {
            old: owner.principal,
            new: successor.principal,
            device: owner.device,
        },
        &owner.device_key,
    )
    .unwrap();
    daemon
        .call(AuthorityRequest::VetoReissue(veto))
        .await
        .unwrap();
    daemon.stop().await;
    let daemon = Daemon::start(org.state.path()).await;
    let (AuthorityResponse::ReissueNotice(Some(saved)), None) = daemon
        .call(AuthorityRequest::ReissueNotice(successor.principal))
        .await
        .unwrap()
    else {
        panic!("a durable veto")
    };
    assert!(saved.vetoed && !saved.finalized);
    assert_eq!(saved.ticket, notice.ticket);
    assert_eq!(
        daemon
            .call(AuthorityRequest::FinalizeReissue(successor.principal))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn installed_endpoint_reads_role_monitor_without_claiming_witnessed_kt() {
    use rtk_api::{
        dto::{ExplainRequest, ExplainTarget, PrincipalPageRequest, Reply},
        ops,
    };
    use rtkd_core::{
        process::ProcessRole,
        supervisor::{ChildSpec, RestartPolicy, Supervisor, SupervisorPlan},
    };
    use std::sync::Arc;
    let state = tempfile::tempdir().unwrap();
    let mut org = Org::new();
    let source = support::StatusSource::start().await;
    org.trust_status_origin(&source.ca, &source.origin, source.address);
    let daemon = Daemon::start(org.state.path()).await;
    let (human, runtime) = installed_human(&mut org, &daemon, &state, 2).await;
    let (good, registration) = org.monitor_binding(
        &human,
        vec![format!("{}/good", source.origin)],
        DurationMs::from_secs(60),
    );
    daemon.call(registration).await.unwrap();
    let poll = wait_for(|| async {
        org.external_status(&daemon, human.principal, good)
            .await
            .high_water
    })
    .await;
    daemon.stop().await;
    let (url, broker) = api::provision_broker(&state, &runtime).await;
    runtime.start_remote_broker(&url).await.unwrap();
    let supervisor = Supervisor::start_in(
        SupervisorPlan {
            executable: support::binary(),
            children: vec![ChildSpec {
                role: ProcessRole::Authority,
                required: false,
            }],
        },
        RestartPolicy::default(),
        Arc::new(SystemClock),
        org.state.path().to_owned(),
    )
    .unwrap();
    let mut peer = supervisor.role(ProcessRole::Authority).unwrap();
    peer.wait_running().await.unwrap();
    let api = api::Api::start_with_peers(
        state.path(),
        runtime.clone(),
        vec![(ProcessRole::Authority, peer)],
    )
    .await;
    let list = PrincipalPageRequest {
        principal: human.principal,
        cursor: None,
        limit: 20,
    };
    let listed = api::completed(api.call::<ops::KeyList>(&list).await);
    let view = listed
        .items
        .iter()
        .find(|item| item.key == good.into())
        .unwrap();
    assert_eq!(
        view.external_status_checked_at,
        Some(poll.statement.polled_at)
    );
    assert!(!view.revoked);
    let explanation = api
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Key(good.into()),
            diagram: false,
        })
        .await;
    let Reply::Reported {
        outcome: Outcome::PolicyInputStale,
        result: Some(report),
        ..
    } = explanation.reply
    else {
        panic!("polling alone does not certify KT acceptance")
    };
    assert_eq!(report.key.as_ref(), Some(view));
    assert_eq!(report.detail.unwrap()["external_status_stale"], false);
    supervisor.shutdown().await.unwrap();
    let offline = api::completed(api.call::<ops::KeyList>(&list).await);
    assert!(!offline.items.iter().any(|item| item.key == good.into()));
    api.close().await;
    runtime.stop_monitoring().await;
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provisioned_verifier_keeps_a_single_receipt_across_restart_and_fences_old_epochs() {
    use rtk_authority::{
        CellId, CommitAuthorization, CommitRequest, LogicalReleaseId, TakeoverCell,
        VerifierConfiguration, VerifierDeclaration,
    };
    use rtkd_core::roles::{VerifierRequest as Q, VerifierResponse as A};
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    async fn call(daemon: &Daemon, request: Q) -> A {
        let (AuthorityResponse::Verifier(answer), None) = daemon
            .call(AuthorityRequest::Verifier(Box::new(request)))
            .await
            .unwrap()
        else {
            panic!("a verifier reply")
        };
        *answer
    }
    let mut org = Org::new();
    let facts = |name: &str| rtk_kt::IndependenceStatement {
        controlling_entity: name.into(),
        administrators: vec![name.into()],
        hosting_account: name.into(),
        state_backend: name.into(),
        infrastructure: vec![name.into()],
    };
    let provision = || {
        let mut child = Command::new(support::binary())
            .args(["verifier-key", "--state-dir"])
            .arg(org.state.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(
                &serde_json::to_vec(&serde_json::json!({
                    "independence": facts("operator"), "availability_commitment": "operator-run"
                }))
                .unwrap(),
            )
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        serde_json::from_slice::<Signed<VerifierDeclaration>>(&output.stdout).unwrap()
    };
    let declaration = provision();
    let key = declaration.statement.key;
    declaration.verify(&key).unwrap();
    assert_eq!(provision().statement.key, key);
    assert_ne!(org.configuration.organization.statement.authority.key, key);
    let config = VerifierConfiguration {
        members: vec![declaration],
        quorum: 1,
        witnesses: Vec::new(),
        release_log: None,
        release_witness_quorum: 2,
        host: facts("operator"),
        custodian: facts("custodian"),
        bootstrap: true,
        trusted_clock: true,
    };
    // The daemon answers before its authority does, which has a second key store to open here.
    let serving = async |daemon: &Daemon| {
        wait_for(|| async { daemon.call(AuthorityRequest::Status).await.ok() })
            .await
            .0
    };
    let daemon = Daemon::start(org.state.path()).await;
    serving(&daemon).await;
    let (device, _) = org.enroll_human(&daemon, 2).await;
    let A::Epoch(beacon) = call(&daemon, Q::Configure(Box::new(org.command(config.clone())))).await
    else {
        panic!("initial epoch")
    };
    let epoch = beacon.verify(&key).unwrap().epoch;
    assert_eq!(epoch.config, config.id().unwrap());
    assert_eq!(epoch.counter, 0);
    assert!(beacon.statement.bootstrap);
    let cell = CellId([23; 32]);
    let A::Lease(lease) = call(
        &daemon,
        Q::Takeover(org.command(TakeoverCell {
            cell,
            device: device.device,
            expected_token: rtk_types::Generation(0),
            ttl_epochs: 3,
            wall_expiry: Some(SystemClock.now().saturating_add(DurationMs::from_hours(1))),
        })),
    )
    .await
    else {
        panic!("cell lease")
    };
    let token = lease.verify(&key).unwrap().token;
    assert_eq!(token, rtk_types::Generation(1));
    let auth = CommitAuthorization {
        epoch,
        cell,
        device: device.device,
        token,
        release: LogicalReleaseId([42; 32]),
        predecessor: [0; 32],
        commitment: [7; 32],
    };
    let sign =
        |authorization| Signed::sign(CommitRequest { authorization }, &device.device_key).unwrap();
    let A::Authorization(vote) = call(&daemon, Q::Authorize(sign(auth.clone()))).await else {
        panic!("commit vote")
    };
    assert_eq!(vote.verify(&key).unwrap(), &auth);
    let redeem = || Q::Redeem(sign(auth.clone()), vec![vote.clone()]);
    let A::Receipt(first) = call(&daemon, redeem()).await else {
        panic!("receipt")
    };
    assert_eq!(first.verify(&key).unwrap().authorization, auth);
    assert!(first.statement.bootstrap);
    daemon.stop().await;
    let daemon = Daemon::start(org.state.path()).await;
    let before = head(serving(&daemon).await);
    let A::Receipt(retry) = call(&daemon, redeem()).await else {
        panic!("retained receipt")
    };
    assert_eq!(first, retry);
    assert_eq!(
        before,
        head(daemon.call(AuthorityRequest::Status).await.unwrap().0)
    );
    let A::Epoch(next) = call(&daemon, Q::Advance(org.command(epoch))).await else {
        panic!("next epoch")
    };
    assert_eq!(next.verify(&key).unwrap().epoch.counter, 1);
    let stale = CommitAuthorization {
        release: LogicalReleaseId([43; 32]),
        predecessor: auth.commitment,
        ..auth
    };
    assert_eq!(
        daemon
            .call(AuthorityRequest::Verifier(Box::new(Q::Authorize(sign(
                stale
            )))))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::Fenced
    );
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neither_half_of_a_verifier_store_can_be_silently_reprovisioned() {
    let org = Org::new();
    let directory = org.directory().join("verifier");
    std::fs::create_dir(&directory).unwrap();
    for file in ["keys.rce", "machine.key"] {
        let half = directory.join(file);
        std::fs::write(&half, []).unwrap();
        assert_eq!(
            rtkd_core::roles::authority_provisioning(org.state.path())
                .unwrap_err()
                .outcome(),
            Outcome::TargetUnavailable
        );
        let input = rtkd_core::roles::VerifierProvisioning {
            independence: rtk_kt::IndependenceStatement {
                controlling_entity: "owner".into(),
                administrators: vec!["admin".into()],
                hosting_account: "host".into(),
                state_backend: "backend".into(),
                infrastructure: vec!["server".into()],
            },
            availability_commitment: "operator-run".into(),
        };
        assert_eq!(
            rtkd_core::roles::verifier_declaration(org.state.path(), input)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::TargetUnavailable
        );
        assert_eq!(std::fs::metadata(&half).unwrap().len(), 0);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        std::fs::remove_file(half).unwrap();
    }
}

/// T-ENR-5 across three independent state directories, authenticated local APIs, TLS,
/// separate approval, an authority restart, then an ordinary signed broker session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn headless_cli_joins_the_provisioned_org_after_separate_approval() {
    use rtk_authority::{CodeSelection, DeviceCodeDecision};
    use rtk_proto::rendered_digest;
    use rtkd_core::endpoint::PublicBootstrap;
    let mut org = Org::new();
    let (provision, kt) = org.enrollment_broker();
    let state = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let bootstrap = state.path().join("endpoint-bootstrap.rce");
    let binding = workspace.path().join(".ratatoskr/identity");
    let daemon_bin = support::binary();
    let cli = rtk_testkit::bin_path("rtk-cli", "rtk");
    let run = |args: &[&str]| {
        let output = std::process::Command::new(&cli)
            .current_dir(workspace.path())
            .env_clear()
            .env("RTKD_BIN", &daemon_bin)
            .args(["--json", "--start-daemon", "--state-dir"])
            .arg(state.path())
            .args(args)
            .output()
            .unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("CLI envelope");
        value["reply"].clone()
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    let begin = ["enroll"];
    assert_eq!(run(&begin)["outcome"], "policy-input-stale");
    let bundle = org.directory().join("public-kt.rce");
    std::fs::write(&bundle, rtk_codec::to_vec(&kt).unwrap()).unwrap();
    assert_eq!(
        run(&["install", "--kt-trust", bundle.to_str().unwrap()])["status"],
        "completed"
    );
    let daemon = start_enrollment_host(&org).await;
    let trusted = tempfile::tempdir().unwrap();
    for file in ["kt-trust.rce", "remote-broker.rce"] {
        std::fs::copy(state.path().join(file), trusted.path().join(file)).unwrap();
    }
    let human = enroll_approver(&mut org, &daemon, trusted.path()).await;
    // A valid local authority request has no remote representation. Even native
    // requests from a browser origin must be refused before reaching the role.
    let origin = provision
        .endpoint
        .replacen("wss://", "https://", 1)
        .replacen("/v1/ws", "", 1);
    let url = format!("{origin}/v1/enrollment/device-code");
    let network = rtk_net::Network::https(
        std::slice::from_ref(&url),
        std::slice::from_ref(&provision.ca),
        &[(origin, provision.addresses.clone())],
        std::sync::Arc::new(SystemClock),
    )
    .unwrap();
    for browser in [true, false] {
        let mut bytes = vec![0];
        bytes.extend(rtk_codec::to_vec(&AuthorityRequest::Status).unwrap());
        let mut request = rtk_net::HttpRequest::new(
            http::Method::POST,
            rtk_net::Destination::parse(&url).unwrap(),
            zeroize::Zeroizing::new(bytes),
        );
        request.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/octet-stream"),
        );
        if browser {
            request.headers.insert(
                http::header::ORIGIN,
                http::HeaderValue::from_static("https://example.invalid"),
            );
        }
        let response = network
            .send(
                request,
                rtk_net::Limits::default(),
                rtk_net::SendProgress::default(),
            )
            .await
            .unwrap();
        if browser {
            assert_eq!(response.status, http::StatusCode::NOT_FOUND);
        } else {
            assert_eq!(response.status, http::StatusCode::OK);
            assert_eq!(response.body.first(), Some(&0));
            #[derive(serde::Serialize, serde::Deserialize)]
            enum Refusal {
                Refused(rtkd_core::roles::AuthorityRefusal),
            }
            let Refusal::Refused(failure) = rtk_codec::from_slice(&response.body[1..]).unwrap();
            assert_eq!(failure.outcome, Outcome::Malformed);
        }
    }
    let start = run(&begin);
    assert_eq!(
        start["status"], "completed",
        "begin refused: {}",
        start["outcome"]
    );
    let start = &start["result"];
    let pending = &start["pending_device_code"];
    let reference = pending["ticket"].as_str().unwrap();
    assert_eq!(
        std::fs::read_to_string(state.path().join("device-code-ticket")).unwrap(),
        reference
    );
    let ticket = rtk_identity::EnrollmentTicketId(
        data_encoding::HEXLOWER
            .decode(reference.as_bytes())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let principal: rtk_types::PrincipalId =
        serde_json::from_value(pending["principal"].clone()).unwrap();
    let device: DeviceId = serde_json::from_value(start["device"].clone()).unwrap();
    let code = start["code"].as_str().unwrap();
    assert_eq!(code.len(), 10);
    assert!(start["credential"].is_null() && start["ticket"].is_null());
    let poll = ["enroll", "--poll-device-code", reference];
    let waiting = run(&poll);
    assert_eq!(waiting["result"]["pending_device_code"], *pending);
    assert!(waiting["result"]["code"].is_null());
    assert!(!bootstrap.exists() && !binding.exists());

    // The private enrollment token never appears in the agent response. The
    // same address has four starts left, then the exact quota delay is returned.
    let quota = Daemon::start(state.path()).await;
    let request = rtk_api::dto::EnrollRequest {
        new_device: false,
        principal: None,
        display_name: String::new(),
        org: None,
        link: Some(rtk_api::dto::EnrollLink::DeviceCode),
    };
    for _ in 0..4 {
        let reply = quota
            .client()
            .call::<rtk_api::ops::Enroll>(&request, std::time::Duration::from_secs(15))
            .await
            .unwrap()
            .reply;
        assert!(matches!(reply, rtk_api::dto::Reply::Completed { .. }));
    }
    let limit = quota
        .client()
        .call::<rtk_api::ops::Enroll>(&request, std::time::Duration::from_secs(15))
        .await
        .unwrap();
    assert!(matches!(limit.reply, rtk_api::dto::Reply::Reported {
        outcome: Outcome::Overloaded, retry_after: Some(delay), ..
    } if delay > DurationMs::from_millis(100) && delay <= DurationMs::from_mins(10)));
    quota.stop().await;
    // The org manages this agent's controllers: its approval service holds one of them.
    let managed = org.command(rtk_authority::ProvisionApprovalKey {
        principal,
        accountable_operator: human.principal,
        operator_separation: rtk_types::ControllerSeparation::Cc1,
        keys_on_agent_host: false,
    });
    daemon
        .call(AuthorityRequest::ProvisionApprovalKey(managed))
        .await
        .unwrap();
    let (AuthorityResponse::Controllers(controllers), None) = daemon
        .call(AuthorityRequest::OrgManagedControllers(principal))
        .await
        .unwrap()
    else {
        panic!("the provisioned controller set")
    };
    let mut plan = org.agent_plan(5, *controllers);
    plan.principal = principal;
    let plan_file = trusted.path().join("approval.json");
    std::fs::write(
        &plan_file,
        serde_json::to_vec(&serde_json::json!({"device":device,"plan":plan})).unwrap(),
    )
    .unwrap();
    // The person gives `reply` to what the device shows; "CONFIRM" stands for its code. What
    // `carried` adds to the code they brought along was there before the device showed anything.
    let approve = |carried: &str, reply: &str| {
        use std::io::{BufRead, Write};
        use std::process::{Command, Stdio};
        let mut child = Command::new(&cli)
            .current_dir(trusted.path())
            .env_clear()
            .args(["--json", "--state-dir"])
            .arg(trusted.path())
            .args([
                "enroll",
                "--approve-device-code",
                reference,
                "--args",
                "@approval.json",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        writeln!(input, "{code}{carried}").unwrap();
        let mut shown = String::new();
        let mut lines = std::io::BufReader::new(child.stderr.take().unwrap()).lines();
        for line in lines.by_ref().map_while(Result::ok) {
            shown.push_str(&line);
            shown.push('\n');
            if let Some((_, typed)) = line.split_once("To approve, type CONFIRM ") {
                let reply = match reply {
                    "CONFIRM" => format!("CONFIRM {typed}"),
                    other => other.to_owned(),
                };
                // A device that already took an earlier answer reads no more.
                let _ = writeln!(input, "{reply}");
                break;
            }
        }
        drop(input);
        let output = child.wait_with_output().unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("approver CLI envelope");
        (value["reply"].clone(), shown)
    };
    let (refused, shown) = approve("", "NO");
    assert_eq!(refused["outcome"], "ceremony-required", "{refused}");
    assert!(shown.contains(code));
    let selection = Signed::sign(
        CodeSelection {
            code_digest: rtk_crypto::sha256(code.as_bytes()),
            plan,
            approver: human.device,
            expiry: SystemClock.now().saturating_add(DurationMs::from_mins(5)),
        },
        &human.device_key,
    )
    .unwrap();
    let (AuthorityResponse::Proposal(proposal), None) = daemon
        .call(AuthorityRequest::DeviceCodeProposal(selection))
        .await
        .unwrap()
    else {
        panic!("trusted device did not receive a proposal");
    };
    let decision: DeviceCodeDecision = rtk_codec::from_slice(&proposal.decision).unwrap();
    assert_eq!(decision.certificate.device, device);
    assert_eq!(decision.certificate.principal, principal);
    assert_eq!(
        decision.certificate.admitted_by,
        Admitter::Device(human.device)
    );
    assert_eq!(refused["proposal_id"], serde_json::json!(proposal.id));
    let unsigned = daemon
        .call(AuthorityRequest::ApproveDeviceCode {
            ticket,
            confirmation: None,
            certificate: None,
        })
        .await
        .err()
        .unwrap();
    assert_eq!(unsigned.outcome, Outcome::CeremonyRequired);
    assert_eq!(unsigned.proposal, Some(proposal.id));
    assert_eq!(run(&poll)["result"]["pending_device_code"], *pending);
    let rendering = decision.render().unwrap();
    assert!(shown.contains(&rendering));
    let digest = rendered_digest(&proposal, &rendering).unwrap();
    // Whoever wrote the text the person carries over can compute what will be shown, and add an
    // answer to it. It is not the person's.
    let guessed = format!("\nCONFIRM {}", data_encoding::HEXLOWER.encode(&digest.0));
    let (forged, _) = approve(&guessed, "NO");
    assert_eq!(forged["outcome"], "ceremony-required", "{forged}");
    let (approved, confirmed) = approve("", "CONFIRM");
    assert_eq!(approved["status"], "completed", "{approved}");
    assert!(confirmed.contains(&rendering));
    daemon.stop().await;

    let daemon = start_enrollment_host(&org).await;
    // Even the device that approved the ticket cannot poll in the agent's place.
    let other = Signed::sign(rtk_authority::DeviceCodePoll { ticket }, &human.device_key).unwrap();
    let denied = daemon
        .call(AuthorityRequest::PollDeviceCode(other))
        .await
        .err()
        .unwrap();
    assert_eq!(denied.outcome, Outcome::SignatureInvalid);
    let installed = run(&poll);
    assert_eq!(installed["status"], "completed", "{installed}");
    assert!(installed["result"]["credential"].is_string() && binding.exists());
    let saved: PublicBootstrap =
        rtk_codec::from_slice(&std::fs::read(&bootstrap).unwrap()).unwrap();
    assert_eq!(
        saved
            .identity
            .certificate
            .verify(&human.device_key.verifying_key())
            .unwrap(),
        &decision.certificate
    );
    assert_eq!(
        saved.identity.certificate_signer,
        human.device_key.verifying_key()
    );
    assert_eq!(
        installed["result"]["credential"],
        approved["result"]["credential"]
    );
    assert_eq!(run(&begin)["outcome"], "policy-denied");
    assert_eq!(
        run(&poll)["result"]["credential"],
        installed["result"]["credential"]
    );
    // The next one-command daemon must reattach without another --broker.
    let first = run(&["up", "--broker", &provision.endpoint]);
    assert_eq!(first["result"]["embedded_broker"], false, "{first}");
    assert_eq!(first["result"]["device"], start["device"]);
    let next = run(&["daemon", "status"]);
    assert!(
        next["result"]["running"]
            .as_array()
            .is_some_and(|roles| roles.iter().any(|role| role == "broker")),
        "{next}"
    );
    // One daemon keeps the broker session: each start resynchronizes before it acts (PRD §4.6),
    // so a daemon started for a single command creates no space.
    let member = Daemon::start(state.path()).await;
    let ask = |args: &[&str]| {
        let output = std::process::Command::new(&cli)
            .current_dir(workspace.path())
            .env_clear()
            .env("RTK_API_SOCKET", &member.socket)
            .env("RTK_API_TOKEN", member.token.as_str())
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("CLI envelope");
        value["reply"].clone()
    };
    let connected = ask(&["up", "--broker", &provision.endpoint]);
    assert_eq!(connected["status"], "completed", "{connected}");
    assert_eq!(connected["result"]["principal"], pending["principal"]);
    assert_eq!(connected["result"]["device"], start["device"]);
    assert_eq!(connected["result"]["embedded_broker"], false);
    // The agent's machine holds none of its controllers. The org's authority, which set them up,
    // declares it, so the agent creates a space for several parties (PRD §12.1, §25 F1), and it
    // says on whose word each key's class rests.
    let custody = ask(&[
        "controller",
        "get",
        "--args",
        &serde_json::json!({ "principal": pending["principal"] }).to_string(),
    ]);
    let bases = custody["result"]["custody"].as_array().unwrap();
    assert_eq!(bases.len(), 3, "{custody}");
    let created = ask(&[
        "space",
        "create",
        "--args",
        &serde_json::json!({
            "name": "org team",
            "template": "template.team",
            "confidentiality": "sealed",
            "discoverability": "private",
            "required_capabilities": [],
            "retention": null,
            "policy": null,
            "witnesses": null,
            "kt_max_staleness": null,
        })
        .to_string(),
    ]);
    assert_eq!(created["status"], "completed", "{created}");
    member.stop().await;
    let live = rtkd_core::endpoint::EndpointRuntime::open(state.path())
        .await
        .unwrap();
    live.start_remote_broker(&provision.endpoint).await.unwrap();
    assert!(matches!(
        live.broker_status().await,
        Some(rtk_sdk::ClientStatus::Connected { .. })
    ));
    // The device-code authority names the active device too. Its agent
    // does not become a controller merely by getting a declaration.
    let posture = live
        .endpoint()
        .posture(live.device())
        .await
        .unwrap()
        .unwrap();
    let issued = posture.statement.issued.unwrap();
    let signed = issued
        .named
        .expect("device-code authority names its member");
    let named = signed.verify(&issued.authority.key).unwrap();
    assert_eq!(
        (named.principal, named.device, named.key),
        (principal, live.device(), live.endpoint().device_key())
    );
    assert_eq!(named.controller_set.as_ref(), Some(&issued.controller_set));
    assert!(named.controllers.is_empty());
    let revoke = org.command(rtk_authority::Revoke {
        id: rtk_proto::RevocationId::from_bytes([31; 16]),
        target: rtk_proto::RevocationTarget::Principal(principal),
        compromised_since: None,
    });
    daemon.call(AuthorityRequest::Revoke(revoke)).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while matches!(
            live.broker_status().await,
            Some(rtk_sdk::ClientStatus::Connected { .. })
        ) {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("revocation ends an idle session");
    drop(live);
    daemon.stop().await;
    let daemon = start_enrollment_host(&org).await;
    assert_eq!(run(&poll)["outcome"], "not-admitted");
    let reconnect = run(&["up", "--broker", &provision.endpoint]);
    assert_eq!(reconnect["status"], "reported", "{reconnect}");
    daemon.stop().await;
}

/// `rtk --json …` against the running daemon `at`.
fn ask(at: &Daemon, directory: &std::path::Path, args: &[&str]) -> serde_json::Value {
    ask_with(at, directory, args, std::process::Stdio::null())
}

fn ask_with(
    at: &Daemon,
    directory: &std::path::Path,
    args: &[&str],
    input: std::process::Stdio,
) -> serde_json::Value {
    let output = std::process::Command::new(rtk_testkit::bin_path("rtk-cli", "rtk"))
        .current_dir(directory)
        .env_clear()
        .env("RTK_API_SOCKET", &at.socket)
        .env("RTK_API_TOKEN", at.token.as_str())
        .arg("--json")
        .args(args)
        .stdin(input)
        .output()
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("CLI envelope");
    value["reply"].clone()
}

/// An org's operator hands the ticket for an agent the org manages over by link (§4.2, §13.5). The
/// box behind the URL opens nothing by itself. The link's creator compares the code on a device their
/// agents cannot drive (§20.1), which they link for it and the org's authority declares (§12.9). Then
/// the new machine gets what opens the ticket, takes it to the org's enrollment service, and is the
/// agent, admitted by the org.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enrollment_link_hands_an_orgs_ticket_to_the_machine_its_creator_compared() {
    use serde_json::json;
    let mut org = Org::new();
    let (provision, kt) = org.enrollment_broker();
    let config = org.directory().join("enrollment-broker.toml");
    let mut settings = std::fs::read_to_string(&config).unwrap();
    settings.push_str(
        "\n[rate]\nprobationary_divisor = 4\nlink_creations = { count = 4, per_ms = 3600000 }\n",
    );
    std::fs::write(config, settings).unwrap();
    let service = start_enrollment_host(&org).await;
    // As the organization sets its machines up: they know its server and its log.
    let machine = || {
        let state = tempfile::tempdir().unwrap();
        let file = state.path().join("remote-broker.rce");
        std::fs::write(file, rtk_codec::to_vec(&provision).unwrap()).unwrap();
        let file = state.path().join("kt-trust.rce");
        std::fs::write(file, rtk_codec::to_vec(&kt).unwrap()).unwrap();
        state
    };
    let (creator, agents) = (machine(), machine());
    let human = enroll_approver(&mut org, &service, creator.path()).await;
    support::keep_controllers(creator.path(), &human);
    // Whoever this authority enrolls gets the word of its log with the identity. The new machine
    // believes the link's creator by that alone.
    let of = rtk_kt::LookupIdentifier::Principal(human.principal);
    let (AuthorityResponse::Lookup(found), _) =
        service.call(AuthorityRequest::Lookup(of)).await.unwrap()
    else {
        panic!("a KT lookup")
    };
    let rtk_kt::LookupResult::Found(lookup) = *found else {
        panic!("the creator is in the log")
    };
    let (AuthorityResponse::Checkpoint(Some(checkpoint)), _) =
        service.call(AuthorityRequest::Checkpoint).await.unwrap()
    else {
        panic!("a KT checkpoint")
    };
    {
        let runtime = rtkd_core::endpoint::EndpointRuntime::open(creator.path());
        let runtime = runtime.await.unwrap();
        let facts = runtime.endpoint().identity_facts(human.principal).await;
        let mut facts = facts.unwrap();
        facts.kt = vec![rtk_sdk::KtProof {
            checkpoint: *checkpoint,
            lookup: *lookup,
        }];
        runtime.endpoint().record_principal(facts).await.unwrap();
    }

    // The org sets the agent's controllers up and issues its ticket to the operator.
    let agent = rtk_types::PrincipalId::from_bytes([7; 16]);
    let provisioned = org.command(rtk_authority::ProvisionApprovalKey {
        principal: agent,
        accountable_operator: human.principal,
        operator_separation: rtk_types::ControllerSeparation::Cc1,
        keys_on_agent_host: false,
    });
    let provisioned = AuthorityRequest::ProvisionApprovalKey(provisioned);
    service.call(provisioned).await.unwrap();
    let (AuthorityResponse::Controllers(controllers), None) = service
        .call(AuthorityRequest::OrgManagedControllers(agent))
        .await
        .unwrap()
    else {
        panic!("the provisioned controller set")
    };
    let plan = org.agent_plan(7, *controllers);
    let issue = org.command(IssueTicket {
        admitting_device: None,
        plan,
        mode: EnrollmentMode::OrgManaged,
        lifetime: DurationMs::from_hours(1),
    });
    let (ticket, bearer) = issued(
        service
            .call(AuthorityRequest::IssueTicket(issue))
            .await
            .unwrap(),
    );

    let host = Daemon::start(creator.path()).await;
    let at = |args: &[&str]| ask(&host, creator.path(), args);
    let connected = at(&["up", "--broker", &provision.endpoint]);
    assert_eq!(connected["status"], "completed", "{connected}");
    // The creator's agents could reach its only device, and the space says so.
    let create = [
        "space",
        "create",
        "--name",
        "operators",
        "--without-separation",
    ];
    let space = at(&create);
    assert_eq!(space["status"], "completed", "{space}");
    let secret = creator.path().join("bearer");
    std::fs::write(&secret, bearer.as_bytes()).unwrap();
    std::fs::set_permissions(&secret, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let held = creator.path().join("ticket");
    let text = serde_json::to_string(&rtk_api::dto::Rce::new(&ticket).unwrap()).unwrap();
    std::fs::write(&held, text).unwrap();
    let created = at(&[
        "invite",
        space["result"]["space"].as_str().unwrap(),
        "--link",
        "--enroll",
        "agent",
        "--org-ticket",
        held.to_str().unwrap(),
        "--org-ticket-bearer-file",
        secret.to_str().unwrap(),
    ]);
    assert_eq!(created["status"], "completed", "{created}");
    // The ticket ends in an hour, and no link outlives what it hands over.
    let ends = serde_json::from_value(created["result"]["expiry"].clone()).unwrap();
    assert!(ticket.expiry >= ends, "{created}");

    let url = agents.path().join("url");
    std::fs::write(&url, created["result"]["share_url"].as_str().unwrap()).unwrap();
    let url = format!("@{}", url.display());
    let enroll = ["enroll", "--link", &url];
    let new = Daemon::start(agents.path()).await;
    let seen = ask(&new, agents.path(), &enroll);
    assert_eq!(seen["status"], "completed", "{seen}");
    assert!(seen["result"]["credential"].is_null());
    let get = json!({"link": created["result"]["link"]}).to_string();
    let waiting = wait_for(|| async {
        let view = at(&["link", "get", "--args", &get]);
        let waiting = &view["result"]["enrolling"];
        (!waiting.is_null()).then(|| waiting.clone())
    })
    .await;
    assert_eq!(waiting["code"], seen["result"]["code"]);
    assert_eq!(waiting["principal"], json!(agent));
    // Nothing the machine holds yet opens the ticket.
    assert!(ask(&new, agents.path(), &enroll)["result"]["credential"].is_null());

    let proposal = serde_json::from_value(waiting["proposal"].clone()).unwrap();
    let request = rtk_api::dto::ProposalRequest { proposal };
    let limit = std::time::Duration::from_secs(15);
    let client = host.client();
    let shown = client.call::<rtk_api::ops::ProposalGet>(&request, limit);
    let rtk_api::dto::Reply::Completed { result } = shown.await.unwrap().reply else {
        panic!("the creator's proposal")
    };
    let shown = result.proposal.decode().unwrap();
    let rendered = rtk_sdk::render_proposal(&shown).unwrap();
    assert!(rendered.text.contains(waiting["code"].as_str().unwrap()));
    let confirmation = Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: shown.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: human.device,
            confirmed_at: SystemClock.now(),
        },
        &human.device_key,
    )
    .unwrap();
    let confirm = rtk_api::dto::ConfirmRequest {
        secret_grants: Vec::new(),
        confirmation: Some(rtk_api::dto::Rce::new(&confirmation).unwrap()),
        proposal,
    };
    let confirm = serde_json::to_string(&confirm).unwrap();
    // An agent could have given that answer, whatever the device says of its channel. The creator
    // is told what it takes, and the code can still be confirmed.
    let refused = at(&["confirm", "--args", &confirm]);
    assert_eq!(refused["outcome"], "separation-required", "{refused}");
    let reason = refused["reason"].as_str().unwrap();
    assert!(reason.contains("rtkd device join"), "{reason}");

    let rtkd = support::binary();
    let pocket = tempfile::tempdir().unwrap();
    let phone = second_device::SecondDevice::new(&pocket.path().join("phone"), None);
    let done = |args: &[&str]| {
        let mut reply = at(args);
        assert_eq!(reply["status"], "completed", "{args:?}: {reply}");
        reply["result"].take()
    };
    let admit = phone.join(&rtkd, &done(&["enroll", "--add-device"]));
    phone.finish(&rtkd, &done(&admit.each_ref().map(String::as_str)));
    assert_eq!(org.kt_devices(&service, human.principal).await.len(), 2);
    let get = json!({ "proposal": waiting["proposal"] }).to_string();
    let proposal = done(&["proposal", "get", "--args", &get]);
    let (_, confirmation) = phone.confirm(&rtkd, "confirm", &proposal.to_string());
    // It counts once the creator's daemon has read what the authority declares of the phone.
    wait_for(|| async {
        let confirmed = at(&["confirm", "--args", &confirmation]);
        if confirmed["outcome"] != "durably-queued" {
            assert_eq!(confirmed["outcome"], "separation-required", "{confirmed}");
            return None;
        }
        Some(())
    })
    .await;

    let credential: rtk_api::dto::Rce<Signed<rtk_proto::PrincipalCredential>> =
        wait_for(|| async {
            let reply = ask(&new, agents.path(), &enroll);
            serde_json::from_value(reply["result"]["credential"].clone()).ok()
        })
        .await;
    assert_eq!(credential.decode().unwrap().statement.principal_id, agent);
    new.stop().await;
    let new = Daemon::start(agents.path()).await;
    let connected = ask(
        &new,
        agents.path(),
        &["up", "--broker", &provision.endpoint],
    );
    assert_eq!(
        connected["result"]["principal"],
        json!(agent),
        "{connected}"
    );
    let published = org.kt_devices(&service, agent).await;
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].admitted_by, Admitter::OrgEnrollment(org.org));
    // The org admits this device itself. Its first paste uses its whole probationary share.
    let file = agents.path().join("paste.txt");
    std::fs::write(&file, "shared by link").unwrap();
    let paste = || {
        ask_with(
            &new,
            agents.path(),
            &["paste"],
            std::fs::File::open(&file).unwrap().into(),
        )
    };
    assert!(paste()["result"]["share_url"].is_string());
    let refused = paste();
    assert_eq!(refused["outcome"], "overloaded");
    let reason = refused["reason"].as_str().unwrap();
    assert!(reason.contains("org-root end-probation"), "{reason}");
    // The org's operator ends it at the authority. The broker and the machine hear of it there.
    let end = org.command(rtk_authority::EndProbation { principal: agent });
    let (AuthorityResponse::ProbationEnded(ended), _) = service
        .call(AuthorityRequest::EndProbation(end))
        .await
        .unwrap()
    else {
        panic!("the end of the probation")
    };
    assert!(!ended.statement.probationary);
    wait_for(|| async { paste()["result"]["share_url"].is_string().then_some(()) }).await;
    for daemon in [new, host, service] {
        daemon.stop().await;
    }
}

#[path = "support/security_key.rs"]
mod security_key;

/// §§4.2, 20.1. Use the real CLI, the daemon's owner route and the
/// provisioned authority. A valid touch alone cannot admit the agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_security_key_approves_a_device_code_only_in_a_separated_session() {
    use rtk_crypto::{KeyClass, SigningKey, X25519Public};
    use rtkd_core::endpoint::EndpointRuntime;
    use std::{
        io::Write,
        process::{Command, Stdio},
        sync::Arc,
    };
    let mut org = Org::new();
    let (provision, kt) = org.enrollment_broker();
    let service = start_enrollment_host(&org).await;
    let machine = || {
        let state = tempfile::tempdir().unwrap();
        let file = state.path().join("remote-broker.rce");
        std::fs::write(file, rtk_codec::to_vec(&provision).unwrap()).unwrap();
        let file = state.path().join("kt-trust.rce");
        std::fs::write(file, rtk_codec::to_vec(&kt).unwrap()).unwrap();
        state
    };
    let creator = machine();
    let human = enroll_approver(&mut org, &service, creator.path()).await;
    support::keep_controllers(creator.path(), &human);
    let runtime = Arc::new(EndpointRuntime::open(creator.path()).await.unwrap());
    runtime
        .start_remote_broker(&provision.endpoint)
        .await
        .unwrap();
    rtkd_core::identity::maintain(&runtime).await.unwrap();
    let local = api::Api::start(creator.path(), runtime.clone()).await;
    let key = security_key::SigningKey::new(creator.path().join("key"));
    let with_key = |args: &[&str], code: &str| {
        let mut child = Command::new(rtk_testkit::bin_path("rtk-cli", "rtk"))
            .env_clear()
            .current_dir(creator.path())
            .env("PATH", key.path())
            .env("RTK_API_SOCKET", creator.path().join("api.sock"))
            .env("RTK_API_TOKEN", local.owner.as_str())
            .args(["--json", "enroll", "--security-key"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if !code.is_empty() {
            writeln!(child.stdin.take().unwrap(), "{code}").unwrap();
        }
        let output = child.wait_with_output().unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        reply["reply"].clone()
    };
    let enrolled = with_key(&[], "");
    assert_eq!(enrolled["status"], "completed", "{enrolled}");
    let agent_state = machine();
    let agent = Daemon::start(agent_state.path()).await;
    let workspace = tempfile::tempdir().unwrap();
    let start = ask(&agent, workspace.path(), &["enroll", "--device-code"]);
    let pending = &start["result"]["pending_device_code"];
    let ticket = pending["ticket"].as_str().unwrap();
    let code = start["result"]["code"].as_str().unwrap();
    let controllers = org.controllers();
    let mut plan = org.agent_plan(5, controllers);
    plan.principal = serde_json::from_value(pending["principal"].clone()).unwrap();
    let selection = serde_json::json!({"device":start["result"]["device"],"plan":plan}).to_string();
    let args = ["--approve-device-code", ticket, "--args", &selection];
    let before = key.touches();
    let refused = with_key(&args, code);
    assert_eq!(refused["outcome"], "separation-required", "{refused}");
    assert_eq!(key.touches(), before);
    let signer = SigningKey::generate(&mut rtk_crypto::OsRng, KeyClass::Device);
    let custodian = X25519Public::from_bytes([84; 32]);
    let endpoint = runtime.endpoint();
    endpoint
        .certify_custodian(
            custodian,
            signer.verifying_key(),
            Vec::new(),
            rtk_types::CustodianClass::Sc2,
            [9; 32],
        )
        .await
        .unwrap();
    endpoint
        .state_agents_apart(Some(
            Signed::sign(rtk_identity::AgentsApart { custodian }, &signer).unwrap(),
        ))
        .await
        .unwrap();
    wait_for(|| async {
        rtkd_core::identity::maintain(&runtime).await.ok()?;
        let entry = org.kt_entry(&service, human.principal).await?;
        (entry
            .attributes
            .contains(&rtk_kt::KtAttribute::TouchDevice(human.device))
            && entry
                .attributes
                .iter()
                .any(|attribute| matches!(attribute, rtk_kt::KtAttribute::ExternalKeyRole(_))))
        .then_some(())
    })
    .await;
    let approved = with_key(&args, code);
    assert_eq!(approved["status"], "completed", "{approved}");
    assert_eq!(key.touches(), before + 1);
    let installed = ask(
        &agent,
        workspace.path(),
        &["enroll", "--poll-device-code", ticket],
    );
    assert!(installed["result"]["credential"].is_string(), "{installed}");
    agent.stop().await;
    local.close().await;
    service.stop().await;
}
