#![cfg(unix)]
//! Enrollment and recovery through the daemon's local API (PRD §4.2, §4.6, §24 T14): an agent
//! enrolled by a short-lived, single-use ticket and published in KT; a human's first device that
//! generates the recovery signer during enrollment and hands its code to the native client
//! once; and a new device that recovers the human with that code, consuming it, in an objection
//! window a surviving device can veto. A person's second device (§12.9, §20.1, §25 F1): its keys
//! become the principal's controllers, and the class follows from what was signed about them.
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/identity.rs"]
mod identity;
#[path = "support/governance.rs"]
mod support;

use identity::{
    ORIGIN, PRESENT, Passkey, RP_ID, VERIFIED, approve_link, classified, confirmation, decide_with,
    enroll, install, new_device, new_device_with_key, new_device_with_keys, owner_shell, posture,
    proposed, reported,
};
use rtk_api::{dto::*, ops};
use rtk_broker::wire::{KtCurrent, KtRead};
use rtk_crypto::{HpkeEnvelope, KeyClass, SeededRng, SigningKey, X25519Secret};
use rtk_identity::{
    EnrollmentProof, EnrollmentTicket, RecoveryCode, RecoveryKeyRotation, RecoveryState,
    TicketClaim, TicketGrant, TicketPresentation,
};
use rtk_proto::{Admitter, ControllerSet, DeviceCertificate, KeyMaterial, PrincipalKind, Signed};
use rtk_types::{ClientClass, DeviceId, DurationMs, KeyCustody, Outcome, PrincipalId, ProposalId};
use std::time::Duration;
use support::{Fixture, until};

/// The tests below, each on threads with the stack that the daemon's have: that of a test thread is
/// too small for the daemon's work in a debug build.
macro_rules! on_daemon_stack {
    ($($name:ident)*) => {
        mod on_daemon_stack {
            $(
                #[test]
                fn $name() {
                    super::run(super::$name);
                }
            )*
        }
    };
}

on_daemon_stack! {
    a_laptop_loses_its_admitting_computer_before_joining_notes
    order_review_adoption_after_a_code_change_and_a_recovery
    an_agent_enrolled_by_ticket_is_published_in_kt_and_its_ticket_redeems_once
    a_human_first_device_enrolls_in_a_ceremony_and_receives_its_recovery_code_once
    a_new_device_recovers_with_the_recovery_code_once_in_an_objection_window
    a_person_who_is_their_own_authority_recovers_with_their_code
    a_re_issuance_waits_out_its_window_and_a_surviving_device_vetoes_it
    a_persons_second_daemon_is_let_into_a_space_by_the_first
    a_device_is_let_in_only_once_the_server_has_the_recovery_code
    a_recovery_code_that_somebody_else_made_is_shown_to_the_person
    a_daemon_lets_nobody_in_with_a_code_that_came_before_its_own
    without_a_server_no_recovery_code_is_made_and_the_person_reads_why
    a_device_holding_no_org_key_enrolls_and_its_changes_reach_kt_through_the_authority
    controllers_on_the_agents_own_machine_are_refused_on_either_device
    security_keys_let_a_second_device_decide_beside_them
    an_organization_declares_a_member_whose_controllers_are_on_another_machine
    nothing_an_agent_changes_in_a_carried_text_is_taken
    a_key_an_agent_left_among_the_controllers_is_named
    a_peer_accepts_a_member_by_the_declaration_it_reads_in_the_members_journal
    a_lost_device_that_cannot_be_revoked_keeps_no_other_in
}

fn run<F: Future<Output = ()> + 'static>(test: fn() -> F) {
    let test = move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_stack_size(rtk_env::STACK)
            .enable_all()
            .build()
            .unwrap()
            .block_on(test());
    };
    std::thread::Builder::new()
        .stack_size(rtk_env::STACK)
        .spawn(test)
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

const REQUEST: Duration = Duration::from_secs(20);

/// How long `rtk` waits for an answer. A device whose authority is not attached is told so only once
/// the broker has held its request for 25 seconds.
const PATIENCE: Duration = Duration::from_secs(60);

/// The key of the native client that asks for a ticket or a recovery code.
fn native_key() -> X25519Secret {
    X25519Secret::generate(&mut rand_core::OsRng)
}

fn issue(
    native: &X25519Secret,
    principal: TicketPrincipal,
    lifetime: Option<DurationMs>,
) -> EnrollRequest {
    enroll(EnrollLink::IssueTicket {
        recipient: native.public_key().to_bytes(),
        principal,
        lifetime,
        may_add_agents: false,
    })
}

/// The ticket's bearer token, opened by the native client it was sealed to.
fn open(native: &X25519Secret, grant: &TicketGrant) -> zeroize::Zeroizing<Vec<u8>> {
    rtk_crypto::hpke_open(
        native,
        rtk_identity::TICKET_GRANT_CONTEXT,
        &grant.ticket.id.0,
        &grant.sealed_token,
    )
    .unwrap()
}

/// What the enrolling side's native client carries back: its presentation and the bearer
/// token sealed to the issuer's claim key, bound to that presentation.
fn claim(grant: &TicketGrant, token: &[u8], presentation: TicketPresentation) -> Rce<TicketClaim> {
    let sealed_token = rtk_crypto::hpke_seal(
        &grant.claim_key,
        rtk_identity::TICKET_CLAIM_CONTEXT,
        &presentation.digest().unwrap(),
        token,
    )
    .unwrap();
    Rce::new(&TicketClaim {
        presentation,
        sealed_token,
    })
    .unwrap()
}

/// Another agent's presentation of `ticket`, made with its own locally generated keys.
fn other_presentation(
    ticket: &EnrollmentTicket,
    seed: u8,
    now: rtk_types::Timestamp,
) -> TicketPresentation {
    let mut rng = SeededRng::from_u64(u64::from(seed));
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device = DeviceId::from_bytes([seed; 16]);
    let controller = |rng: &mut SeededRng| {
        KeyMaterial::Ed25519(SigningKey::generate(rng, KeyClass::Controller).verifying_key())
    };
    TicketPresentation {
        certificate: Signed::sign(
            DeviceCertificate {
                device,
                principal: ticket.principal.unwrap(),
                device_key: key.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(device),
                issued_at: now,
            },
            &key,
        )
        .unwrap(),
        controllers: ControllerSet::new(1, vec![controller(&mut rng), controller(&mut rng)], 1, 2)
            .unwrap(),
        recovery: None,
        proof: EnrollmentProof::sign_ticket(ticket.id, device, &key).unwrap(),
        ceremony: None,
        authentication: None,
    }
}

fn present(
    ticket: &EnrollmentTicket,
    recipient: Option<&X25519Secret>,
    confirmation: Option<Rce<Signed<rtk_proto::CeremonyConfirmation>>>,
    authentication: Option<&rtk_identity::EnrollmentAuthentication>,
) -> EnrollRequest {
    enroll(EnrollLink::PresentTicket {
        ticket: Rce::new(ticket).unwrap(),
        recipient: recipient.map(|key| key.public_key().to_bytes()),
        confirmation,
        authentication: authentication.map(|authentication| Rce::new(authentication).unwrap()),
    })
}

/// The recovery code a native client opens from its sealed handoff.
fn open_code(native: &X25519Secret, proposal: ProposalId, sealed: &HpkeEnvelope) -> RecoveryCode {
    RecoveryCode::from_bytes(
        &rtk_crypto::hpke_open(
            native,
            rtk_sdk::RECOVERY_CODE_CONTEXT,
            proposal.as_bytes(),
            sealed,
        )
        .unwrap(),
    )
    .unwrap()
}

/// The recovery code of the principal of `runtime`, as its native client gets it through a ceremony
/// that names it, confirmed with the device key `key`.
async fn written_code(
    f: &Fixture,
    daemon: &api::Api,
    runtime: &rtkd_core::endpoint::EndpointRuntime,
    key: &SigningKey,
    controllers: &ControllerSet,
) -> RecoveryCode {
    let operator = native_key();
    let setup = proposed(
        daemon
            .call::<ops::Enroll>(&enroll(EnrollLink::RecoverySetup {
                recipient: operator.public_key().to_bytes(),
            }))
            .await,
        Outcome::CeremonyRequired,
    );
    let endpoint = runtime.endpoint();
    let declared = posture(
        f,
        runtime.principal(),
        runtime.device(),
        controllers,
        endpoint.now(),
    );
    endpoint.record_posture(declared).await.unwrap();
    let confirmation = confirmation(daemon, endpoint, key, setup).await;
    let sealed = api::completed(
        daemon
            .call::<ops::Enroll>(&enroll(EnrollLink::RecoveryCode { confirmation }))
            .await,
    )
    .recovery_code
    .unwrap()
    .decode()
    .unwrap();
    open_code(&operator, setup, &sealed)
}

/// What a new device with `key` sends of itself, admitted by `certificate` with `code`, which
/// `rotation` replaces.
fn admitted_with(
    key: &SigningKey,
    certificate: &DeviceCertificate,
    code: &RecoveryCode,
    rotation: &RecoveryKeyRotation,
) -> Rce<rtk_identity::RecoveryAdmission> {
    let announcement = rtk_identity::RecoveryAnnouncement::recovered(certificate);
    Rce::new(&rtk_identity::RecoveryAdmission {
        announcement: Signed::sign(announcement, key).unwrap(),
        controllers: None,
        certificate: Signed {
            signature: code.sign(certificate).unwrap(),
            statement: certificate.clone(),
        },
        device_signature: key
            .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, rotation)
            .unwrap(),
        rotation: Signed {
            signature: code.sign(rotation).unwrap(),
            statement: rotation.clone(),
        },
    })
    .unwrap()
}

async fn kt_devices(f: &Fixture, principal: PrincipalId) -> Vec<DeviceCertificate> {
    let client = f.members[0].sequencer().await.unwrap();
    let current: KtCurrent = client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    current.entry.map(|entry| entry.devices).unwrap_or_default()
}

async fn an_agent_enrolled_by_ticket_is_published_in_kt_and_its_ticket_redeems_once() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;

    // §4.2: the operator's native client asks for a ticket; its bearer token comes back sealed
    // to that client's key, and the ticket lapses after 24 hours by default.
    let native = native_key();
    // One for a service is refused before anything of it is used: a daemon that is no bridge would
    // not start again as one (§17.5).
    let operator = "Acme Bridges".into();
    let service = TicketPrincipal::Service { operator };
    let service = api::completed(a.call::<ops::Enroll>(&issue(&native, service, None)).await);
    let service = service.ticket.unwrap().decode().unwrap().ticket;
    let service = present(&service, None, None, None);
    reported(d.call::<ops::Enroll>(&service).await, Outcome::NotAdmitted);
    let grant = api::completed(
        a.call::<ops::Enroll>(&issue(&native, TicketPrincipal::Agent, None))
            .await,
    )
    .ticket
    .unwrap()
    .decode()
    .unwrap();
    let token = open(&native, &grant);
    let principal = grant.ticket.principal.unwrap();
    assert_eq!(
        grant.ticket.expiry,
        grant
            .ticket
            .issued_at
            .saturating_add(DurationMs::from_hours(24))
    );

    // The agent presents the ticket with its locally generated key, as the first device of
    // the principal the ticket names.
    let presentation = api::completed(
        d.call::<ops::Enroll>(&present(&grant.ticket, None, None, None))
            .await,
    )
    .presentation
    .unwrap()
    .decode()
    .unwrap();
    let certificate = presentation.certificate.statement.clone();
    assert_eq!(
        certificate,
        DeviceCertificate {
            device: d_runtime.device(),
            principal,
            device_key: d_runtime.endpoint().device_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(d_runtime.device()),
            issued_at: certificate.issued_at,
        }
    );

    // Without a valid proof of possession the ticket is refused, and nothing is spent.
    let mut forged = presentation.clone();
    forged.proof.signature = EnrollmentProof::sign_ticket(
        grant.ticket.id,
        certificate.device,
        &SigningKey::generate(&mut SeededRng::from_u64(81), KeyClass::Device),
    )
    .unwrap()
    .signature;
    reported(
        a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
            claim: claim(&grant, &token, forged),
        }))
        .await,
        Outcome::SignatureInvalid,
    );

    // Redeemed: the org's identity authority certifies the agent and records its device in KT.
    let redeem = enroll(EnrollLink::RedeemTicket {
        claim: claim(&grant, &token, presentation.clone()),
    });
    let approval = api::completed(a.call::<ops::Enroll>(&redeem).await)
        .approval
        .unwrap();
    let credential = approval.decode().unwrap().credential.statement;
    assert_eq!(credential.principal_id, principal);
    assert_eq!(credential.kind, PrincipalKind::Agent);
    assert_eq!(
        credential.controller_set,
        Some(presentation.controllers.clone())
    );
    assert_eq!(kt_devices(&f, principal).await, vec![certificate.clone()]);
    // The same claim again answers with the same approval.
    assert_eq!(
        api::completed(a.call::<ops::Enroll>(&redeem).await).approval,
        Some(approval.clone())
    );

    // A second agent presenting the redeemed ticket is refused, and no device is added.
    let now = f.members[0].endpoint().now();
    reported(
        a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
            claim: claim(&grant, &token, other_presentation(&grant.ticket, 82, now)),
        }))
        .await,
        Outcome::NotAdmitted,
    );
    assert_eq!(kt_devices(&f, principal).await, vec![certificate.clone()]);

    // An expired ticket is refused.
    let short = api::completed(
        a.call::<ops::Enroll>(&issue(
            &native,
            TicketPrincipal::Agent,
            Some(DurationMs::from_secs(1)),
        ))
        .await,
    )
    .ticket
    .unwrap()
    .decode()
    .unwrap();
    let late = other_presentation(&short.ticket, 83, f.members[0].endpoint().now());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    reported(
        a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
            claim: claim(&short, &open(&native, &short), late),
        }))
        .await,
        Outcome::NotAdmitted,
    );
    assert!(
        kt_devices(&f, short.ticket.principal.unwrap())
            .await
            .is_empty()
    );

    // The agent takes on its identity and authenticates to the broker as it.
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    assert_eq!(d_runtime.principal(), principal);
    assert_eq!(d_runtime.device(), certificate.device);
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

async fn a_human_first_device_enrolls_in_a_ceremony_and_receives_its_recovery_code_once() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;

    // §4.2: a human's first device enrolls with an invitation from the org, in a ceremony that
    // names every key it generates and the native client its recovery code is released to.
    let (d_dir, d_runtime, d_key) = new_device_with_key(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let native = native_key();
    let grant = api::completed(
        a.call::<ops::Enroll>(&issue(&native, TicketPrincipal::Human, None))
            .await,
    )
    .ticket
    .unwrap()
    .decode()
    .unwrap();
    let token = open(&native, &grant);
    let principal = grant.ticket.principal.unwrap();
    let human = native_key();
    let ceremony = proposed(
        d.call::<ops::Enroll>(&present(&grant.ticket, Some(&human), None, None))
            .await,
        Outcome::CeremonyRequired,
    );
    let shown = d_runtime.endpoint().proposal(ceremony).await.unwrap();
    for warning in [
        "can phish it",
        "Losing every device and the recovery code loses this identity",
        "cannot be recovered",
        "the second controller key and the recovery signer are part of this enrollment",
    ] {
        assert!(shown.text.contains(warning), "{}", shown.text);
    }
    let recipient: String = human
        .public_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert!(
        shown.text.contains(&recipient),
        "the ceremony names the client"
    );
    let confirmed = confirmation(&d, d_runtime.endpoint(), &d_key, ceremony).await;
    let passkey = Passkey::new();
    let authentication = passkey.authenticate(&shown.proposal, ORIGIN, PRESENT | VERIFIED | 0x18);
    let presentation = api::completed(
        d.call::<ops::Enroll>(&present(
            &grant.ticket,
            Some(&human),
            Some(confirmed.clone()),
            Some(&authentication),
        ))
        .await,
    )
    .presentation
    .unwrap()
    .decode()
    .unwrap();
    let recovery_key = presentation.recovery.as_ref().unwrap().key;

    // Without the adopted WebAuthn verifier, the org's identity authority enrolls no human; the
    // invitation is not spent.
    let redeem = || {
        enroll(EnrollLink::RedeemTicket {
            claim: claim(&grant, &token, presentation.clone()),
        })
    };
    reported(
        a.call::<ops::Enroll>(&redeem()).await,
        Outcome::CapabilityAbsent,
    );
    // The daemon configured with its WebAuthn relying party verifies passkey assertions with
    // the adopted verifier.
    let config = rtkd_core::config::DaemonConfig::from_toml(&format!(
        "[webauthn]\nrp_id = \"{RP_ID}\"\norigin = \"{ORIGIN}\"\n"
    ))
    .unwrap();
    rtkd_core::identity::install_webauthn(
        f.members[0].endpoint(),
        config.webauthn().unwrap().unwrap(),
    )
    .unwrap();
    // An enrollment the human did not confirm is refused.
    let mut unconfirmed = presentation.clone();
    unconfirmed.ceremony = None;
    reported(
        a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
            claim: claim(&grant, &token, unconfirmed),
        }))
        .await,
        Outcome::PolicyDenied,
    );
    // So is an assertion made at another origin, over another challenge, without user
    // verification, by another passkey than it names, or that does not parse; the invitation
    // stays unspent.
    let other = Passkey::new();
    let mut misnamed = passkey.authenticate(&shown.proposal, ORIGIN, PRESENT | VERIFIED);
    misnamed.key = KeyMaterial::Passkey {
        credential_id: passkey.credential_id.clone(),
        cose_key: other.cose_key(),
    };
    let mut elsewhere = authentication.clone();
    elsewhere.assertion = passkey.assert(ORIGIN, &[9; 32], PRESENT | VERIFIED);
    let mut malformed = authentication.clone();
    malformed.assertion = rtk_proto::ControllerSignature::WebAuthn {
        authenticator_data: vec![0; 36],
        client_data_json: b"{".to_vec(),
        signature: vec![0; 70],
    };
    for refused in [
        passkey.authenticate(&shown.proposal, "https://evil.example", PRESENT | VERIFIED),
        elsewhere,
        passkey.authenticate(&shown.proposal, ORIGIN, PRESENT),
        misnamed,
        malformed,
    ] {
        let mut presented = presentation.clone();
        presented.authentication = Some(refused);
        reported(
            a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
                claim: claim(&grant, &token, presented),
            }))
            .await,
            Outcome::SignatureInvalid,
        );
    }
    let approval = api::completed(a.call::<ops::Enroll>(&redeem()).await)
        .approval
        .unwrap();
    let credential = approval.decode().unwrap().credential.statement;
    assert_eq!(credential.kind, PrincipalKind::Human);
    let controllers = credential.controller_set.clone().unwrap();
    assert_eq!(controllers.keys().len(), 2);
    assert_eq!(controllers.change_threshold(), 2);
    let first = presentation.certificate.statement.device;
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    assert_eq!(d_runtime.principal(), principal);
    assert_eq!(
        d_runtime
            .endpoint()
            .identity_facts(principal)
            .await
            .unwrap()
            .recovery_key,
        Some(recovery_key)
    );

    let listing = d_runtime
        .sequencer()
        .await
        .unwrap()
        .list_principal(rtk_sdk::CardEdit {
            name: Some("enrolled".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(listing.card.unwrap().description.contains("synced passkey"));

    // The enrollment's own confirmation releases the recovery code, once, to the client it
    // names. Nobody has declared yet that this device is apart from every agent, so the
    // confirmation alone is not enough: the passkey's signature the authority accepted is.
    reported(
        d.call::<ops::Enroll>(&enroll(EnrollLink::RecoveryCode {
            confirmation: confirmed.clone(),
        }))
        .await,
        Outcome::SeparationRequired,
    );
    rtkd_core::identity::install_webauthn(
        d_runtime.endpoint(),
        config.webauthn().unwrap().unwrap(),
    )
    .unwrap();
    let released = d_runtime
        .endpoint()
        .first_device_recovery_code()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(released.proposal, ceremony);

    // So is a declared separation; a shared shell releases nothing.
    d_runtime
        .endpoint()
        .record_posture(posture(
            &f,
            principal,
            first,
            &controllers,
            d_runtime.endpoint().now(),
        ))
        .await
        .unwrap();
    let mut shell = confirmed.decode().unwrap().statement;
    shell.channel = rtk_proto::CeremonyChannel::SharedShell;
    let code_request = |confirmation| enroll(EnrollLink::RecoveryCode { confirmation });
    reported(
        d.call::<ops::Enroll>(&code_request(
            Rce::new(&Signed::sign(shell, &d_key).unwrap()).unwrap(),
        ))
        .await,
        Outcome::SeparationRequired,
    );
    let sealed = api::completed(
        d.call::<ops::Enroll>(&code_request(confirmed.clone()))
            .await,
    )
    .recovery_code
    .unwrap()
    .decode()
    .unwrap();
    assert_eq!(sealed, released.code, "the code is released once");
    assert_eq!(
        open_code(&human, ceremony, &sealed).verifying_key(),
        recovery_key
    );
    // Any client repeating the request receives the same envelope, sealed to the named client:
    // no request names another.
    let another = api::completed(
        d.call::<ops::Enroll>(&code_request(confirmed.clone()))
            .await,
    )
    .recovery_code
    .unwrap()
    .decode()
    .unwrap();
    assert_eq!(another, sealed);
    let attacker = native_key();
    assert!(
        rtk_crypto::hpke_open(
            &attacker,
            rtk_sdk::RECOVERY_CODE_CONTEXT,
            ceremony.as_bytes(),
            &sealed
        )
        .is_err()
    );
    // With the code released, there is nothing left to propose releasing to another client.
    reported(
        d.call::<ops::Enroll>(&enroll(EnrollLink::RecoverySetup {
            recipient: attacker.public_key().to_bytes(),
        }))
        .await,
        Outcome::NotFound,
    );
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

async fn a_new_device_recovers_with_the_recovery_code_once_in_an_objection_window() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;

    // An agent enrolled by ticket; its device generated the recovery signer, which the org's
    // identity authority recorded at redemption.
    let (d_dir, d_runtime, d_key) = new_device_with_key(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let native = native_key();
    let grant = api::completed(
        a.call::<ops::Enroll>(&issue(&native, TicketPrincipal::Agent, None))
            .await,
    )
    .ticket
    .unwrap()
    .decode()
    .unwrap();
    let principal = grant.ticket.principal.unwrap();
    let presentation = api::completed(
        d.call::<ops::Enroll>(&present(&grant.ticket, None, None, None))
            .await,
    )
    .presentation
    .unwrap()
    .decode()
    .unwrap();
    let recovery_key = presentation.recovery.as_ref().unwrap().key;
    let approval = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
            claim: claim(&grant, &open(&native, &grant), presentation.clone()),
        }))
        .await,
    )
    .approval
    .unwrap();
    let controllers = approval
        .decode()
        .unwrap()
        .credential
        .statement
        .controller_set
        .unwrap();
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;

    // The operator's native client receives the recovery code through a ceremony that names it.
    let code = written_code(&f, &d, &d_runtime, &d_key, &controllers).await;
    assert_eq!(code.verifying_key(), recovery_key);

    // §4.6, second loss case: on a new device the native client derives the recovery signer
    // from the code and signs the device's certificate and the rotation to a fresh code. The
    // code itself never reaches a daemon.
    let (n_dir, n_runtime) = new_device(&f).await;
    let n = api::Api::start(n_dir.path(), n_runtime.clone()).await;
    let now = n_runtime.endpoint().now();
    let recovered = DeviceCertificate {
        device: n_runtime.device(),
        principal,
        device_key: n_runtime.endpoint().device_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(principal),
        issued_at: now,
    };
    let next = RecoveryCode::generate(&mut rand_core::OsRng);
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        new_key: next.verifying_key(),
        rotated_at: now,
        old_key: None,
    };
    let recover = enroll(EnrollLink::RecoverWithKey {
        certificate: Rce::new(&Signed {
            signature: code.sign(&recovered).unwrap(),
            statement: recovered.clone(),
        })
        .unwrap(),
        rotation: Rce::new(&Signed {
            signature: code.sign(&rotation).unwrap(),
            statement: rotation,
        })
        .unwrap(),
    });
    let patient = n.another_client();
    let admission = api::completed(
        patient
            .call::<ops::Enroll>(&recover, PATIENCE)
            .await
            .unwrap(),
    )
    .admission
    .unwrap();
    // A daemon of the person that is not their authority only carries the admission: whatever runs
    // there cannot announce a recovery (§4.6).
    let carry = enroll(EnrollLink::AdmitRecovery {
        admission: admission.clone(),
    });
    let patient = d.another_client();
    let carried = api::completed(patient.call::<ops::Enroll>(&carry, PATIENCE).await.unwrap());
    assert!(carried.approval.is_none());
    assert_eq!(
        carried.admission.unwrap().decode().unwrap(),
        admission.decode().unwrap()
    );
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    let state = d_runtime.endpoint().identity_state().await.unwrap();
    assert!(state.recoveries.is_empty(), "{:?}", state.recoveries);

    // The org's identity authority records the recovered device and the rotation, and
    // publishes the device in KT.
    let approval = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::AdmitRecovery { admission }))
            .await,
    )
    .approval
    .unwrap();
    assert!(kt_devices(&f, principal).await.contains(&recovered));

    // The authority announced it before it published the device: a device that survived learns of
    // the recovery although the new one never connected, as one a thief changed would not.
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    let state = d_runtime.endpoint().identity_state().await.unwrap();
    let announced = state.recoveries.last().unwrap();
    assert!(matches!(announced.state, RecoveryState::WindowOpen { .. }));
    assert_eq!(
        announced.announcement.statement.device,
        Some(recovered.device)
    );
    assert!(
        d_runtime
            .endpoint()
            .high_risk_withheld(principal, recovered.device)
            .await
            .unwrap()
    );

    // The code is consumed: a device it certifies now is refused.
    let thief = SigningKey::generate(&mut SeededRng::from_u64(84), KeyClass::Device);
    let stolen = DeviceCertificate {
        device: DeviceId::from_bytes([84; 16]),
        device_key: thief.verifying_key(),
        ..recovered.clone()
    };
    let again = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        new_key: RecoveryCode::generate(&mut rand_core::OsRng).verifying_key(),
        rotated_at: now,
        old_key: None,
    };
    let admit = |code: &RecoveryCode, rotation: &RecoveryKeyRotation| {
        let admission = admitted_with(&thief, &stolen, code, rotation);
        enroll(EnrollLink::AdmitRecovery { admission })
    };
    reported(
        a.call::<ops::Enroll>(&admit(&code, &again)).await,
        Outcome::NotAdmitted,
    );
    // The code in force admits nobody either where it cannot be replaced in the same step, as with
    // a change dated before the last one. Nothing of it is announced, and that code stays good.
    let backdated = RecoveryKeyRotation {
        role: None,
        controllers: None,
        rotated_at: rtk_types::Timestamp::from_millis(now.as_millis() - 1),
        ..again
    };
    reported(
        a.call::<ops::Enroll>(&admit(&next, &backdated)).await,
        Outcome::PolicyInputStale,
    );
    assert!(!kt_devices(&f, principal).await.contains(&stolen));
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    let after = d_runtime.endpoint().identity_state().await.unwrap();
    assert_eq!(after.recoveries.len(), state.recoveries.len());

    // The new device takes on the recovered identity. Until its announcement reaches the
    // sequencer, and then until the objection window closes, its high-risk rights are withheld.
    let (n_runtime, n) = install(&f, &n_dir, n, n_runtime, approval).await;
    assert_eq!(n_runtime.principal(), principal);
    assert!(
        n_runtime
            .endpoint()
            .high_risk_withheld(principal, n_runtime.device())
            .await
            .unwrap()
    );
    // The principal has a code, which this device never held and does not make again.
    let made = n_runtime.endpoint().prepare_recovery_handoff().await;
    assert_eq!(made.unwrap(), None);
    // Nobody is asked into a conversation this device could not open, and the refusal says why.
    let refused = async || {
        let template = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Direct);
        let asked = n_runtime
            .endpoint()
            .open_direct(template, f.members[0].principal(), true, None)
            .await;
        match asked {
            Err(rtk_sdk::SdkError::Withheld(why)) => why,
            other => panic!("{other:?}"),
        }
    };
    rtkd_core::identity::maintain(&n_runtime).await.unwrap();
    let state = n_runtime.endpoint().identity_state().await.unwrap();
    let record = state.recoveries.last().unwrap();
    let RecoveryState::WindowOpen { until: over } = record.state else {
        panic!("{record:?}");
    };
    assert_eq!(refused().await, rtk_sdk::Withheld::Until(over));
    let event = record.event.clone().unwrap();
    assert_eq!(
        rtk_identity::member_visible_text_named(&event, "Alice", None),
        "Alice recovered using a recovery key. No device survived."
    );
    assert!(
        n_runtime
            .endpoint()
            .high_risk_withheld(principal, n_runtime.device())
            .await
            .unwrap()
    );

    // The first device had in fact survived (the code was phished): it learns of the recovery
    // from the principal's journal and vetoes it.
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
    until(async || {
        rtkd_core::identity::maintain(&n_runtime).await.is_ok()
            && n_runtime
                .endpoint()
                .identity_state()
                .await
                .is_ok_and(|state| {
                    state.recoveries.last().map(|record| &record.state)
                        == Some(&RecoveryState::Vetoed)
                        && state
                            .vetoed_recovery_devices()
                            .any(|device| device == recovered.device)
                })
    })
    .await;
    assert_eq!(refused().await, rtk_sdk::Withheld::Objected);
    n.close().await;
    d.close().await;
    a.close().await;
    drop((n_runtime, d_runtime));
    f.close().await;
}

async fn a_re_issuance_waits_out_its_window_and_a_surviving_device_vetoes_it() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;

    // An agent enrolled by ticket through its org's identity authority.
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let native = native_key();
    let grant = api::completed(
        a.call::<ops::Enroll>(&issue(&native, TicketPrincipal::Agent, None))
            .await,
    )
    .ticket
    .unwrap()
    .decode()
    .unwrap();
    let principal = grant.ticket.principal.unwrap();
    let presentation = api::completed(
        d.call::<ops::Enroll>(&present(&grant.ticket, None, None, None))
            .await,
    )
    .presentation
    .unwrap()
    .decode()
    .unwrap();
    let approval = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
            claim: claim(&grant, &open(&native, &grant), presentation),
        }))
        .await,
    )
    .approval
    .unwrap();
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;

    // §4.6, third loss case: the identity authority's re-identification procedure re-issues the
    // principal as a new one. It journals the re-issuance for the principal under its own
    // access (the principal's devices are presumed lost) and hands its operator the ticket the
    // new principal enrolls with.
    let operator = native_key();
    let reissued = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::Reissue {
            principal,
            recipient: operator.public_key().to_bytes(),
            kind: TicketPrincipal::Agent,
        }))
        .await,
    );
    let proposal = reissued.proposal.unwrap();
    let ticket = reissued.ticket.unwrap().decode().unwrap();
    assert_ne!(ticket.ticket.principal, Some(principal));

    // A device that in fact survived reads it from its principal's journal, as members see it,
    // and its high-risk rights are withheld.
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    let state = d_runtime.endpoint().identity_state().await.unwrap();
    let record = state
        .recoveries
        .iter()
        .find(|record| {
            record
                .event
                .as_ref()
                .is_some_and(|event| rtk_sdk::proposal_id(&event.digest().unwrap()) == proposal)
        })
        .unwrap();
    assert!(matches!(record.state, RecoveryState::WindowOpen { .. }));
    let event = record.event.clone().unwrap();
    assert_eq!(
        rtk_identity::member_visible_text_named(&event, "Agent", Some("Acme")),
        "Agent's identity was re-issued by Acme. There is no cryptographic continuity."
    );
    assert_eq!(
        event.principal_marking().unwrap().text(),
        "reissued — no continuity"
    );
    assert!(
        d_runtime
            .endpoint()
            .high_risk_withheld(principal, d_runtime.device())
            .await
            .unwrap()
    );

    // While its window is open, the new principal's ticket does not redeem.
    let token = open(&operator, &ticket);
    let presented = other_presentation(&ticket.ticket, 92, f.members[0].endpoint().now());
    let redeem = || {
        enroll(EnrollLink::RedeemTicket {
            claim: claim(&ticket, &token, presented.clone()),
        })
    };
    reported(
        a.call::<ops::Enroll>(&redeem()).await,
        Outcome::PolicyDenied,
    );

    // Refusal alone cannot show whether the authority discarded the sealed grant.
    let retained = || {
        rusqlite::Connection::open_with_flags(
            f.dirs[0].path().join("endpoint.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        ).unwrap().query_row(
            "SELECT EXISTS(SELECT 1 FROM sdk_records WHERE key=?1 AND (instr(value, ?2)>0 OR instr(secret, ?2)>0))",
            rusqlite::params![principal.as_bytes(), rtk_codec::to_vec(&ticket.sealed_token).unwrap()],
            |row| row.get::<_, bool>(0),
        ).unwrap()
    };
    assert!(retained());

    // The surviving device vetoes the re-issuance: it never takes effect.
    reported(
        d.call::<ops::IdentityVeto>(&IdentityVetoRequest {
            proposal,
            recovery: None,
        })
        .await,
        Outcome::DurablyQueued,
    );
    reported(
        a.call::<ops::Enroll>(&redeem()).await,
        Outcome::PolicyDenied,
    );
    assert!(
        !retained(),
        "the verified veto ends delivery of the sealed grant"
    );
    // A veto rejects one request. A later loss requires a fresh decision
    // with its own full window, even when the operator uses the same key.
    let fresh = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::Reissue {
            principal,
            recipient: operator.public_key().to_bytes(),
            kind: TicketPrincipal::Agent,
        }))
        .await,
    );
    assert_ne!(fresh.proposal.unwrap(), proposal);
    let replacement = fresh.ticket.unwrap().decode().unwrap();
    assert_ne!(replacement.ticket.principal, ticket.ticket.principal);
    let state = f.members[0]
        .endpoint()
        .identity_events(principal)
        .await
        .unwrap();
    assert_eq!(state.recoveries.len(), 2);
    assert_eq!(state.recoveries[0].state, RecoveryState::Vetoed);
    let second = &state.recoveries[1];
    assert_eq!(
        second.state,
        RecoveryState::WindowOpen {
            until: second
                .sequenced_at
                .saturating_add(DurationMs::from_hours(72)),
        }
    );
    reported(
        a.call::<ops::Enroll>(&redeem()).await,
        Outcome::PolicyDenied,
    );
    let new_claim = claim(
        &replacement,
        &open(&operator, &replacement),
        other_presentation(&replacement.ticket, 93, f.members[0].endpoint().now()),
    );
    reported(
        a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket { claim: new_claim }))
            .await,
        Outcome::PolicyDenied,
    );
    assert!(!kt_devices(&f, principal).await.is_empty());
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

/// The first member's daemon, `a`, links `d` as another device of its person.
async fn linked(f: &Fixture, a: &api::Api, d: &api::Api) -> Rce<rtk_identity::LinkApproval> {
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
    let confirmed = confirmation(a, f.members[0].endpoint(), &f.devices[0], proposal).await;
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmed),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    api::completed(a.call::<ops::Enroll>(&approve).await)
        .approval
        .unwrap()
}

/// Close the native client after the daemon released the code, without delivering
/// the answer. Repeat both commands from scratch on the same devices.
async fn interrupted_save(state: &std::path::Path, daemon: &api::Api) -> RecoveryCode {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    let mut original = None;
    loop {
        let mut client = Command::new(&binary)
            .args(["recovery", "save", "--state-dir"])
            .arg(state)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = client.stdin.take().unwrap();
        let mut lines = BufReader::new(client.stdout.take().unwrap()).lines();
        let mut read =
            || serde_json::from_str::<serde_json::Value>(&lines.next().unwrap().unwrap()).unwrap();
        let recipient = data_encoding::HEXLOWER
            .decode(read()["recipient"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let id = proposed(
            daemon
                .call::<ops::Enroll>(&enroll(EnrollLink::RecoverySetup { recipient }))
                .await,
            Outcome::CeremonyRequired,
        );
        let view = api::completed(
            daemon
                .call::<ops::ProposalGet>(&ProposalRequest { proposal: id })
                .await,
        );
        writeln!(input, "{}", serde_json::json!({"proposal": view.proposal})).unwrap();
        writeln!(input, "CONFIRM {}", read()["code"].as_str().unwrap()).unwrap();
        let confirmation = serde_json::from_value(read()["confirmation"].take()).unwrap();
        let sealed = api::completed(
            daemon
                .call::<ops::Enroll>(&enroll(EnrollLink::RecoveryCode { confirmation }))
                .await,
        )
        .recovery_code
        .unwrap();
        let Some((first_id, first)) = &original else {
            original = Some((id, sealed.decode().unwrap()));
            client.kill().unwrap();
            client.wait().unwrap();
            reported(
                daemon
                    .call::<ops::Enroll>(&enroll(EnrollLink::RecoverySetup {
                        recipient: native_key().public_key().to_bytes(),
                    }))
                    .await,
                Outcome::NotFound,
            );
            continue;
        };
        assert_eq!(id, *first_id);
        assert!(sealed.decode().unwrap() == *first);
        writeln!(input, "{}", serde_json::json!({"recovery_code": sealed})).unwrap();
        let bytes = rtkd_core::recovery::typed(read()["code"].as_str().unwrap()).unwrap();
        writeln!(input, "CONFIRM {}", read()["code"].as_str().unwrap()).unwrap();
        assert!(client.wait().unwrap().success());
        return RecoveryCode::from_bytes(bytes.as_slice()).unwrap();
    }
}

/// A person whose own daemon is their identity authority recovers with their code (PRD §4.6): that
/// daemon announces it with the authority's access, and another device of theirs, which has none,
/// reads that the 72 hours have begun.
async fn a_person_who_is_their_own_authority_recovers_with_their_code() {
    let f = Fixture::new().await;
    let first = &f.members[0];
    let a = api::Api::start(f.dirs[0].path(), first.clone()).await;
    // As the first `rtk up` does: only a device that is alone makes the code.
    let made = first.endpoint().prepare_recovery_handoff().await.unwrap();
    assert!(made.is_some());
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let approval = linked(&f, &a, &d).await;
    rtkd_core::identity::maintain(first).await.unwrap();
    api::completed(
        d.call::<ops::Enroll>(&enroll(EnrollLink::Install { approval }))
            .await,
    );
    let controllers = first.endpoint().controller_set().await.unwrap();
    first
        .endpoint()
        .record_posture(posture(
            &f,
            first.principal(),
            d_runtime.device(),
            &controllers,
            first.endpoint().now(),
        ))
        .await
        .unwrap();
    d.close().await;
    drop(d_runtime);
    drop(support::keys(d_dir.path()).await);
    let code = interrupted_save(d_dir.path(), &a).await;
    let d_runtime = rtkd_core::endpoint::EndpointRuntime::open(d_dir.path())
        .await
        .unwrap();
    support::connect(&d_runtime, &f.address).await;
    let key = SigningKey::generate(&mut rand_core::OsRng, KeyClass::Device);
    let now = first.endpoint().now();
    let recovered = DeviceCertificate {
        device: DeviceId::from_bytes([85; 16]),
        principal: first.principal(),
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(first.principal()),
        issued_at: now,
    };
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal: first.principal(),
        new_key: RecoveryCode::generate(&mut rand_core::OsRng).verifying_key(),
        rotated_at: now,
        old_key: None,
    };
    let admission = admitted_with(&key, &recovered, &code, &rotation);
    api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::AdmitRecovery { admission }))
            .await,
    )
    .approval
    .unwrap();
    assert!(kt_devices(&f, first.principal()).await.contains(&recovered));
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    let state = d_runtime.endpoint().identity_state().await.unwrap();
    let announced = state.recoveries.last().unwrap();
    assert_eq!(
        announced.announcement.statement.device,
        Some(recovered.device)
    );
    assert!(matches!(announced.state, RecoveryState::WindowOpen { .. }));
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

/// What the first member's daemon says when it is asked to let in another device now.
async fn refused_link(f: &Fixture, a: &api::Api, d: &api::Api) -> (Outcome, String) {
    let invitation = api::completed(a.call::<ops::Enroll>(&enroll(EnrollLink::Invite)).await)
        .invitation
        .unwrap();
    let offer = enroll(EnrollLink::Offer {
        invitation: invitation.clone(),
    });
    let offer = api::completed(d.call::<ops::Enroll>(&offer).await);
    let approve = enroll(EnrollLink::Approve {
        invitation,
        offer: offer.offer.unwrap(),
    });
    let answer = a.call::<ops::Enroll>(&approve).await;
    let first = &f.members[0];
    let facts = first.endpoint().identity_facts(first.principal()).await;
    assert_eq!(facts.unwrap().chain.len(), 1);
    match answer.reply {
        Reply::Reported {
            outcome,
            reason: Some(reason),
            proposal_id: None,
            ..
        } => (outcome, reason),
        reply => panic!("expected a refusal with its reason: {reply:?}"),
    }
}

/// A person's first recovery code counts only where the server recorded it before their second device
/// (PRD §4.6). Without a connection the command that lets the device in says so and ends.
async fn a_device_is_let_in_only_once_the_server_has_the_recovery_code() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let client = f.members[0].sequencer().await.unwrap();
    let _ = client.stop().await;
    let (_, reason) = refused_link(&f, &a, &d).await;
    assert!(reason.contains("has not recorded the recovery code"));
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

/// A device that cannot ask its server whether a first recovery code was journaled before makes none
/// (PRD §4.6). `rtk enroll` and `rtk up` say that the server is out of reach and what to do.
async fn without_a_server_no_recovery_code_is_made_and_the_person_reads_why() {
    let f = Fixture::new().await;
    let first = f.members[0].clone();
    let a = api::Api::start(f.dirs[0].path(), first.clone()).await;
    let broker = f.dirs[0].path().join("broker");
    let provision = rtkd_core::endpoint::RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: f.address.clone(),
        ca: std::fs::read(broker.join("tls.der")).unwrap(),
        broker: rtk_sdk::local_broker::key(&broker).unwrap(),
        anchor: first.broker_anchor().await.unwrap(),
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        behind_proxy: false,
    };
    std::fs::write(
        f.dirs[0].path().join("remote-broker.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    rtkd_core::identity::maintain(&first).await.unwrap();
    let endpoint = first.endpoint();
    assert!(endpoint.identity_journal_through().await.unwrap() > 0);
    f.broker.shutdown().await;

    let plain = EnrollRequest {
        link: None,
        display_name: "Alice".into(),
        ..enroll(EnrollLink::Invite)
    };
    let up = UpRequest {
        broker: Some(f.address.clone()),
        display_name: None,
    };
    // The daemon waits for its server before it answers.
    let wait = Duration::from_secs(60);
    let up = a.client.call::<ops::Up>(&up, wait).await.unwrap();
    let enroll = a.client.call::<ops::Enroll>(&plain, wait).await.unwrap();
    let answers = [refusal(enroll), refusal(up)];
    for reason in &answers {
        assert!(reason.contains("its server"), "{answers:?}");
        assert!(reason.contains("again"), "{answers:?}");
    }
    let facts = endpoint.identity_facts(first.principal()).await;
    assert_eq!(facts.unwrap().recovery_key, None);
    a.close().await;
}

/// What a person reads of a refusal that proposes nothing.
fn refusal<T: std::fmt::Debug>(response: Response<T>) -> String {
    match response.reply {
        Reply::Reported {
            reason: Some(reason),
            result: None,
            proposal_id: None,
            ..
        } => reason,
        reply => panic!("expected a refusal with its reason: {reply:?}"),
    }
}

/// Somebody who has the key of the first member's only device journals a first recovery code of their
/// own, and gives it back.
async fn journal_foreign_code(f: &Fixture) -> RecoveryCode {
    let first = &f.members[0];
    let code = RecoveryCode::generate(&mut rand_core::OsRng);
    let binding = rtk_identity::RecoveryBinding {
        principal: first.principal(),
        key: code.verifying_key(),
        bound_at: first.endpoint().now(),
    };
    let binding = Signed::sign(binding, &f.devices[0]).unwrap();
    let bound = rtk_identity::DeviceSetChange::RecoveryBound { binding };
    let client = first.sequencer().await.unwrap();
    first
        .endpoint()
        .submit_identity_record(&client, rtk_identity::IdentityRecord::DeviceSet(bound))
        .await
        .unwrap();
    code
}

/// A person's daemon is their identity authority, and somebody with its key had a first recovery code
/// of their own journaled before the one the daemon made (PRD §4.6). The daemon goes by the journal,
/// and still lets nobody in with that code.
async fn a_daemon_lets_nobody_in_with_a_code_that_came_before_its_own() {
    let f = Fixture::new().await;
    let first = &f.members[0];
    let a = api::Api::start(f.dirs[0].path(), first.clone()).await;
    let made = first.endpoint().prepare_recovery_handoff().await.unwrap();
    assert!(made.is_some());
    let code = journal_foreign_code(&f).await;
    let client = first.sequencer().await.unwrap();
    first.endpoint().sync_identity(&client).await.unwrap();
    let facts = first.endpoint().identity_facts(first.principal()).await;
    assert_eq!(facts.unwrap().recovery_key, Some(code.verifying_key()));

    let key = SigningKey::generate(&mut rand_core::OsRng, KeyClass::Device);
    let now = first.endpoint().now();
    let thief = DeviceCertificate {
        device: DeviceId::from_bytes([86; 16]),
        principal: first.principal(),
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(first.principal()),
        issued_at: now,
    };
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal: first.principal(),
        new_key: RecoveryCode::generate(&mut rand_core::OsRng).verifying_key(),
        rotated_at: now,
        old_key: None,
    };
    let admission = admitted_with(&key, &thief, &code, &rotation);
    let admit = enroll(EnrollLink::AdmitRecovery { admission });
    let refused = a.call::<ops::Enroll>(&admit).await;
    assert!(
        matches!(
            &refused.reply,
            Reply::Reported {
                outcome: Outcome::NotAdmitted,
                reason: Some(reason),
                ..
            } if reason.contains("accept-alerts") && reason.contains("new identity")
        ),
        "{refused:?}"
    );
    assert!(!kt_devices(&f, first.principal()).await.contains(&thief));
    a.close().await;
    f.close().await;
}

/// Somebody who has the key of a person's only device journals a first recovery code of their own
/// (PRD §4.6, §7.6). The person reads that, with what they can do, among their alerts and in the
/// daemon's status, which every `rtk` command shows. They can link another device meanwhile, which is
/// told of no code and shows the same alert until they accept it there.
async fn a_recovery_code_that_somebody_else_made_is_shown_to_the_person() {
    let f = Fixture::new().await;
    let first = &f.members[0];
    let a = api::Api::start(f.dirs[0].path(), first.clone()).await;
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    journal_foreign_code(&f).await;
    // This daemon reads the journal before it makes a code, so it makes none beside that one.
    let plain = EnrollRequest {
        link: None,
        display_name: "Alice".into(),
        ..enroll(EnrollLink::Invite)
    };
    let enrolled = api::completed(a.call::<ops::Enroll>(&plain).await);
    assert!(enrolled.proposal.is_none());
    assert!(enrolled.note.unwrap().contains("did not make"));

    let alerts = api::completed(a.call::<ops::DeviceAlerts>(&Empty {}).await);
    assert_eq!(alerts.state, SelfMonitorState::Alert);
    let status = api::completed(a.call::<ops::DaemonStatus>(&Empty {}).await);
    let [shown] = &status.foreign_codes[..] else {
        panic!("{:?}", status.foreign_codes);
    };
    assert_eq!(shown.principal, first.principal());
    assert!(shown.description.contains("Object to every recovery"));
    let listed =
        |alert: &IdentityAlert| alert.id == shown.alert && alert.description == shown.description;
    assert!(alerts.alerts.iter().any(listed));

    let approval = linked(&f, &a, &d).await;
    rtkd_core::identity::maintain(first).await.unwrap();
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    let told = api::completed(d.call::<ops::DaemonStatus>(&Empty {}).await);
    let told: Vec<_> = told.foreign_codes.iter().map(|code| &code.alert).collect();
    assert_eq!(told, [&shown.alert]);
    let accept = IdentityAlertsAcceptRequest {
        alerts: vec![shown.alert.clone()],
    };
    let proposal = proposed(
        a.call::<ops::DeviceAcceptAlerts>(&accept).await,
        Outcome::CeremonyRequired,
    );
    let confirmed = confirmation(&a, first.endpoint(), &f.devices[0], proposal).await;
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmed),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    let status = api::completed(a.call::<ops::DaemonStatus>(&Empty {}).await);
    assert!(status.foreign_codes.is_empty());
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

/// One person with two computers: the second is linked, asks to come into a space the first is in,
/// and the first lets it in (PRD §13.9). A person is asked before they are added to a space, also when
/// the invitation answers their own request (PRD §12.9), so they accept it on the second. Each daemon
/// runs the exchange by itself, so the first polls for the answer before the second has given one.
async fn a_persons_second_daemon_is_let_into_a_space_by_the_first() {
    let f = Fixture::community_of_a_person().await;
    f.publish_card().await;
    let first = &f.members[0];
    let a = api::Api::start(f.dirs[0].path(), first.clone()).await;
    let (d_dir, d_runtime, d_key) = new_device_with_key(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let approval = linked(&f, &a, &d).await;
    rtkd_core::identity::maintain(first).await.unwrap();
    // The log shows the new device to both of them.
    f.list(first).await;
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    f.list(&d_runtime).await;
    assert_eq!(d_runtime.principal(), first.principal());
    let identity = first.endpoint().identity().await.unwrap();
    let controllers = identity.credential.statement.controller_set.unwrap();
    let endpoint = d_runtime.endpoint();
    let (principal, device, now) = (first.principal(), d_runtime.device(), endpoint.now());
    endpoint
        .record_posture(posture(&f, principal, device, &controllers, now))
        .await
        .unwrap();

    let join = JoinRequest {
        space: Some(f.space),
        link: None,
        note: "my laptop".into(),
        accept_disclosure: false,
        introduction: None,
    };
    let request = api::completed(d.call::<ops::Join>(&join).await).request;
    let page = PageRequest {
        space: Some(f.space),
        cursor: None,
        limit: 10,
    };
    until(async || {
        let page = api::completed(a.call::<ops::JoinList>(&page).await);
        page.items.iter().any(|item| item.request == request)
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
        Outcome::DurablyQueued,
    );
    let asked = async || {
        let airlock = api::completed(d.call::<ops::AirlockList>(&Empty {}).await);
        airlock.held.into_iter().find(|held| held.space == f.space)
    };
    until(async || asked().await.is_some()).await;
    let proposal = asked().await.unwrap().proposal;
    let accepted = confirmation(&d, d_runtime.endpoint(), &d_key, proposal).await;
    reported(
        d.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(accepted),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    until(async || {
        let space = d_runtime.endpoint().space_info(f.space).await;
        space.is_ok_and(|space| space.state == rtk_sdk::SpaceState::Active)
    })
    .await;
    let devices = first
        .endpoint()
        .managed_member_devices(f.space, first.principal(), false)
        .await
        .unwrap();
    assert!(devices.contains(&d_runtime.device()), "{devices:?}");
    d.close().await;
    a.close().await;
    drop(d_runtime);
    f.close().await;
}

async fn a_device_holding_no_org_key_enrolls_and_its_changes_reach_kt_through_the_authority() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;

    // A prospective device starts with the org's public trust only: no key of the org.
    let (d_dir, d_runtime, keys) = new_device_with_keys(&f).await;
    let d_key = keys.device.clone();
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let native = native_key();
    let grant = api::completed(
        a.call::<ops::Enroll>(&issue(&native, TicketPrincipal::Agent, None))
            .await,
    )
    .ticket
    .unwrap()
    .decode()
    .unwrap();
    let principal = grant.ticket.principal.unwrap();
    let presentation = api::completed(
        d.call::<ops::Enroll>(&present(&grant.ticket, None, None, None))
            .await,
    )
    .presentation
    .unwrap()
    .decode()
    .unwrap();
    let approval = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
            claim: claim(&grant, &open(&native, &grant), presentation),
        }))
        .await,
    )
    .approval
    .unwrap();
    let controllers = approval
        .decode()
        .unwrap()
        .credential
        .statement
        .controller_set
        .unwrap();
    let (d_runtime, d) = install(&f, &d_dir, d, d_runtime, approval).await;
    d_runtime
        .endpoint()
        .record_posture(posture(
            &f,
            principal,
            d_runtime.device(),
            &controllers,
            d_runtime.endpoint().now(),
        ))
        .await
        .unwrap();

    // That device links a second one in a ceremony on its separated channel. It holds no
    // authority key, so it cannot publish the grown device set itself: it journals the change.
    let (e_dir, e_runtime) = new_device(&f).await;
    let e = api::Api::start(e_dir.path(), e_runtime.clone()).await;
    let invitation = api::completed(d.call::<ops::Enroll>(&enroll(EnrollLink::Invite)).await)
        .invitation
        .unwrap();
    let offer = api::completed(
        e.call::<ops::Enroll>(&enroll(EnrollLink::Offer {
            invitation: invitation.clone(),
        }))
        .await,
    )
    .offer
    .unwrap();
    let approve = enroll(EnrollLink::Approve { invitation, offer });
    let proposal = proposed(
        d.call::<ops::Enroll>(&approve).await,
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
    // Do not hand over an approval that the broker would refuse. This daemon cannot sign
    // its organization's log. Retry the same request, without another ceremony.
    let waiting = d.call::<ops::Enroll>(&approve).await;
    assert!(
        matches!(
            &waiting.reply,
            Reply::Reported {
                outcome: Outcome::VerificationStale,
                ..
            }
        ),
        "{waiting:?}"
    );
    assert!(refusal(waiting).contains("authority"));
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    let linked = api::completed(d.call::<ops::Enroll>(&approve).await)
        .approval
        .unwrap()
        .decode()
        .unwrap()
        .certificate
        .statement;
    assert!(kt_devices(&f, principal).await.contains(&linked));
    // The approval was never carried over, and the person starts both commands again.
    let invitation = api::completed(d.call::<ops::Enroll>(&enroll(EnrollLink::Invite)).await)
        .invitation
        .unwrap();
    let offer = api::completed(
        e.call::<ops::Enroll>(&enroll(EnrollLink::Offer {
            invitation: invitation.clone(),
        }))
        .await,
    )
    .offer
    .unwrap();
    let again = d
        .call::<ops::Enroll>(&enroll(EnrollLink::Approve { invitation, offer }))
        .await;
    assert!(api::completed(again).approval.is_some());

    // The principal binds an external key to the controller role, changes its controller set
    // with it, renews it and revokes it as compromised. Each reaches KT through the authority,
    // which installs the binding from the principal's journal and evaluates the principal's
    // statements with it (§4.11).
    d_runtime
        .sequencer()
        .await
        .unwrap()
        .refresh_authority()
        .await
        .unwrap();
    let confirm = async |proposal| {
        reported(
            d.call::<ops::Confirm>(&ConfirmRequest {
                secret_grants: vec![],
                confirmation: Some(confirmation(&d, d_runtime.endpoint(), &d_key, proposal).await),
                proposal,
            })
            .await,
            Outcome::DurablyQueued,
        );
    };
    let external = SigningKey::generate(&mut SeededRng::from_u64(79), KeyClass::Controller);
    let material = KeyMaterial::ExternalEd25519(external.verifying_key());
    let key_id = material.id().unwrap();
    let both = [&keys.working, &keys.recovery];
    let bind = |from: rtk_types::Timestamp, expiry: rtk_types::Timestamp| {
        let statement = rtk_proto::SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal,
                body: rtk_proto::ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                    role: rtk_proto::BindingRole::Controller,
                    key: material.clone(),
                    validity_start: from,
                    expiry,
                    status_sources: vec![],
                }),
                signed_at: from,
            },
            &both,
        )
        .unwrap();
        let evidence = rtk_identity::IdentityAttestation::sign_ed25519(
            principal,
            material.clone(),
            from,
            expiry,
            &keys.working,
            &external,
            None,
        )
        .unwrap()
        .evidence(None, None);
        KeyBindRequest {
            statement: Rce::new(&statement).unwrap(),
            evidence: Rce::new(&evidence).unwrap(),
        }
    };
    let change = |base_version, change, signers: &[&SigningKey], external_signs: bool| {
        let now = d_runtime.endpoint().now();
        let statement = rtk_proto::ControllerStatement {
            principal,
            body: rtk_proto::ControllerStatementBody::ControllerChange {
                base_version,
                change,
                proposed_at: now,
            },
            signed_at: now,
        };
        let mut signed =
            rtk_proto::SignedControllerStatement::sign_ed25519(statement.clone(), signers).unwrap();
        if external_signs {
            signed.signatures.push((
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
        }
        ControllerStatementRequest {
            statement: Rce::new(&signed).unwrap(),
        }
    };
    let client = f.members[0].sequencer().await.unwrap();
    let published = async || {
        rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
        let entry = client
            .request::<_, KtCurrent>(&KtRead { principal }, REQUEST)
            .await
            .unwrap()
            .entry
            .unwrap();
        let binding = entry
            .attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                rtk_kt::KtAttribute::ExternalKeyRole(binding)
                    if binding.key_fingerprint == key_id.as_bytes().to_vec() =>
                {
                    Some(binding)
                }
                _ => None,
            });
        (binding, entry.controller_set.unwrap().version())
    };

    // Bound: the binding is in KT.
    let now = d_runtime.endpoint().now();
    confirm(proposed(
        d.call::<ops::KeyBind>(&bind(now, now.saturating_add(DurationMs::from_days(1))))
            .await,
        Outcome::CeremonyRequired,
    ))
    .await;
    assert_eq!(
        d_runtime
            .endpoint()
            .external_bindings()
            .await
            .unwrap()
            .len(),
        1
    );
    let (binding, version) = published().await;
    let binding = binding.expect("the binding is recorded in KT");
    assert_eq!(binding.role, "controller");
    assert_eq!(
        binding.expires_at,
        Some(now.saturating_add(DurationMs::from_days(1)))
    );
    assert_eq!(binding.revoked_at, None);
    assert_eq!(version, 1);

    // The key joins the controller set, and then signs a change of it with the working key: the
    // authority counts its signature through the binding.
    reported(
        d.call::<ops::ControllerChange>(&change(
            1,
            rtk_proto::ControllerSetChange::AddKey(material.clone()),
            &both,
            false,
        ))
        .await,
        Outcome::DurablyQueued,
    );
    let compromised_since = d_runtime.endpoint().now();
    let added = KeyMaterial::Ed25519(
        SigningKey::generate(&mut SeededRng::from_u64(81), KeyClass::Controller).verifying_key(),
    );
    reported(
        d.call::<ops::ControllerChange>(&change(
            2,
            rtk_proto::ControllerSetChange::AddKey(added),
            &[&keys.working],
            true,
        ))
        .await,
        Outcome::DurablyQueued,
    );
    assert_eq!(published().await.1, 3);

    // The org's classifier declares the device again for the keys the set now has.
    let set = d_runtime.endpoint().controller_set().await.unwrap();
    let renewed = d_runtime.endpoint().now();
    d_runtime
        .endpoint()
        .record_posture(posture(&f, principal, d_runtime.device(), &set, renewed))
        .await
        .unwrap();

    // Renewed before it expires: KT carries the new expiry.
    confirm(proposed(
        d.call::<ops::KeyBind>(&bind(
            renewed,
            renewed.saturating_add(DurationMs::from_days(2)),
        ))
        .await,
        Outcome::CeremonyRequired,
    ))
    .await;
    let (binding, _) = published().await;
    assert_eq!(
        binding.unwrap().expires_at,
        Some(renewed.saturating_add(DurationMs::from_days(2)))
    );

    // A revocation without the signatures it needs revokes nothing (§4.11). The endpoint
    // refuses to journal it, and one sent around the endpoint straight to the sequencer is
    // journaled there but honored neither by the identity authority, which keeps the binding
    // and the controller set it published, nor by the principal's device.
    let revocation = rtk_identity::BindingRevocation {
        principal,
        binding: d_runtime.endpoint().external_bindings().await.unwrap()[0]
            .binding_id()
            .unwrap(),
        compromised_since: Some(compromised_since),
    };
    let unsigned = rtk_identity::IdentityRecord::BindingRevocation {
        proof: rtk_identity::BindingRevocationProof::Controllers {
            statement: revocation.clone(),
            signatures: vec![],
        },
        revocation: revocation.clone(),
    };
    let d_client = d_runtime.sequencer().await.unwrap();
    let refused = d_runtime
        .endpoint()
        .submit_identity_record(&d_client, unsigned.clone())
        .await
        .unwrap_err();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&refused),
        Outcome::PolicyDenied
    );
    let _: rtk_broker::wire::IdentityReceipt = d_client
        .request(
            &rtk_broker::wire::IdentitySubmit {
                event: rtk_identity::IdentityEvent::Record(unsigned)
                    .to_authority()
                    .unwrap(),
                authority: None,
            },
            REQUEST,
        )
        .await
        .unwrap();
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    let (binding, version) = published().await;
    assert_eq!(binding.unwrap().revoked_at, None);
    assert_eq!(version, 3);
    let journaled = d_runtime.endpoint().identity_state().await.unwrap();
    assert!(matches!(
        journaled.revocations.as_slice(),
        [record] if record.state == rtk_identity::RevocationState::Refused(rtk_identity::IdentityError::PolicyDenied)
    ));
    assert_eq!(journaled.controller_set.unwrap().version(), 3);
    assert_eq!(
        d_runtime.endpoint().external_bindings().await.unwrap()[0].revoked_at(),
        None
    );
    assert!(
        d_runtime
            .endpoint()
            .controller_suspect_ranges()
            .await
            .unwrap()
            .is_empty()
    );

    // A second external key is bound. Then two revocations go straight to the sequencer and
    // are read in one page: the first key and the working key revoke the first key's binding,
    // and the same two sign the second binding's revocation. The first takes effect before the
    // second is decided, so the first key's signature no longer counts there and the second,
    // below the change threshold, revokes nothing, at the device and at the authority alike
    // (§4.11).
    let second = SigningKey::generate(&mut SeededRng::from_u64(83), KeyClass::Controller);
    let second_material = KeyMaterial::ExternalEd25519(second.verifying_key());
    let second_id = second_material.id().unwrap();
    let bound_at = d_runtime.endpoint().now();
    let second_until = bound_at.saturating_add(DurationMs::from_days(1));
    let second_statement = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal,
            body: rtk_proto::ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: rtk_proto::BindingRole::Controller,
                key: second_material.clone(),
                validity_start: bound_at,
                expiry: second_until,
                status_sources: vec![],
            }),
            signed_at: bound_at,
        },
        &both,
    )
    .unwrap();
    let second_evidence = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        second_material.clone(),
        bound_at,
        second_until,
        &keys.working,
        &second,
        None,
    )
    .unwrap()
    .evidence(None, None);
    confirm(proposed(
        d.call::<ops::KeyBind>(&KeyBindRequest {
            statement: Rce::new(&second_statement).unwrap(),
            evidence: Rce::new(&second_evidence).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
    ))
    .await;
    // The authority installs the second binding too, before either revocation reaches it.
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    let before = client
        .request::<_, KtCurrent>(&KtRead { principal }, REQUEST)
        .await
        .unwrap()
        .entry
        .unwrap();
    assert!(before.attributes.iter().any(|attribute| matches!(
        attribute,
        rtk_kt::KtAttribute::ExternalKeyRole(binding)
            if binding.key_fingerprint == second_id.as_bytes().to_vec()
                && binding.revoked_at.is_none()
    )));
    let installed = d_runtime.endpoint().external_bindings().await.unwrap();
    let binding_of = |material: &KeyMaterial| {
        installed
            .iter()
            .find(|binding| binding.key() == material)
            .unwrap()
            .clone()
    };
    let (first_binding, second_binding) = (binding_of(&material), binding_of(&second_material));
    let revoked_by = |binding: &rtk_identity::ExternalRoleBinding| {
        let statement = binding.revocation_statement(None).unwrap();
        let signatures = vec![
            (
                KeyMaterial::Ed25519(keys.working.verifying_key())
                    .id()
                    .unwrap(),
                rtk_proto::ControllerSignature::Ed25519(
                    keys.working
                        .sign(rtk_identity::BINDING_REVOCATION, &statement)
                        .unwrap(),
                ),
            ),
            (
                key_id,
                rtk_proto::ControllerSignature::Ed25519(
                    external
                        .sign(rtk_identity::BINDING_REVOCATION, &statement)
                        .unwrap(),
                ),
            ),
        ];
        rtk_identity::IdentityRecord::BindingRevocation {
            proof: rtk_identity::BindingRevocationProof::Controllers {
                statement: statement.clone(),
                signatures,
            },
            revocation: statement,
        }
    };
    let mut journaled = Vec::new();
    for record in [revoked_by(&first_binding), revoked_by(&second_binding)] {
        let receipt: rtk_broker::wire::IdentityReceipt = d_client
            .request(
                &rtk_broker::wire::IdentitySubmit {
                    event: rtk_identity::IdentityEvent::Record(record)
                        .to_authority()
                        .unwrap(),
                    authority: None,
                },
                REQUEST,
            )
            .await
            .unwrap();
        journaled.push(receipt.receipt.statement);
    }
    rtkd_core::identity::maintain(&d_runtime).await.unwrap();
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    let entry = client
        .request::<_, KtCurrent>(&KtRead { principal }, REQUEST)
        .await
        .unwrap()
        .entry
        .unwrap();
    let revoked_in_kt = |id: rtk_proto::ControllerKeyId| {
        entry
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                rtk_kt::KtAttribute::ExternalKeyRole(binding)
                    if binding.key_fingerprint == id.as_bytes().to_vec() =>
                {
                    Some(binding.revoked_at)
                }
                _ => None,
            })
    };
    assert!(matches!(revoked_in_kt(key_id), Some(Some(_))));
    assert_eq!(revoked_in_kt(second_id), Some(None));
    let installed = d_runtime.endpoint().external_bindings().await.unwrap();
    let revoked_here = |material: &KeyMaterial| {
        installed
            .iter()
            .find(|binding| binding.key() == material)
            .unwrap()
            .revocation()
    };
    // Recorded where the journal holds it: a statement journaled before it, even in the same
    // millisecond, keeps the key's signature (§4.11).
    assert_eq!(
        revoked_here(&material),
        Some(rtk_identity::JournalPoint {
            at: journaled[0].sequenced_at,
            position: journaled[0].position,
        })
    );
    assert_eq!(revoked_here(&second_material), None);

    // Revoked as compromised since before it signed the set change: KT records the revocation
    // and the set returns to its version before the range.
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
        signatures: vec![sign(&keys.working), sign(&keys.recovery)],
    };
    confirm(proposed(
        d.call::<ops::KeyRevoke>(&KeyRequest {
            principal,
            key: key_id.into(),
            proof: Rce::new(&proof).unwrap(),
        })
        .await,
        Outcome::CeremonyRequired,
    ))
    .await;
    let (binding, version) = published().await;
    assert!(binding.unwrap().revoked_at.is_some());
    assert_eq!(version, 2);
    e.close().await;
    d.close().await;
    a.close().await;
    drop((d_runtime, e_runtime));
    f.close().await;
}

/// Enroll a device that holds no key of the org by a ticket `a` issues and redeems.
async fn enroll_by_ticket(
    f: &Fixture,
    a: &api::Api,
) -> (
    tempfile::TempDir,
    std::sync::Arc<rtkd_core::endpoint::EndpointRuntime>,
    api::Api,
) {
    let (dir, runtime) = new_device(f).await;
    let d = api::Api::start(dir.path(), runtime.clone()).await;
    let native = native_key();
    let grant = api::completed(
        a.call::<ops::Enroll>(&issue(&native, TicketPrincipal::Agent, None))
            .await,
    )
    .ticket
    .unwrap()
    .decode()
    .unwrap();
    let presentation = api::completed(
        d.call::<ops::Enroll>(&present(&grant.ticket, None, None, None))
            .await,
    )
    .presentation
    .unwrap()
    .decode()
    .unwrap();
    let approval = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
            claim: claim(&grant, &open(&native, &grant), presentation),
        }))
        .await,
    )
    .approval
    .unwrap();
    let (runtime, d) = install(f, &dir, d, runtime, approval).await;
    (dir, runtime, d)
}

/// The marks of a machine that is not this one.
fn elsewhere(principal: PrincipalId) -> rtk_identity::HostMark {
    rtk_identity::HostMark::new(principal, Some(b"another machine"), Some(b"another kernel"))
}

/// Carry the texts between the daemon behind `a` and a second device on `host`'s machine.
async fn move_controllers(
    f: &Fixture,
    a: &api::Api,
    host: rtk_identity::HostMark,
) -> (
    tempfile::TempDir,
    std::sync::Arc<rtkd_core::endpoint::EndpointRuntime>,
    EnrollmentResult,
) {
    use rtkd_core::second_device;
    let (dir, device) = new_device(f).await;
    let invitation = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::InviteDevice))
            .await,
    )
    .handover
    .unwrap();
    let (answer, code) = second_device::answer(
        &device,
        second_device::invitation(&invitation).unwrap(),
        host,
    )
    .await
    .unwrap();
    // The person must have read the second device: a code that is not its own links nothing.
    reported(
        a.call::<ops::Enroll>(&enroll(EnrollLink::AdmitDevice {
            answer: answer.clone(),
            code: "000000".into(),
        }))
        .await,
        Outcome::PolicyDenied,
    );
    let admitted = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::AdmitDevice { answer, code }))
            .await,
    );
    (dir, device, admitted)
}

async fn controllers(a: &api::Api, principal: PrincipalId) -> ControllerView {
    api::completed(
        a.call::<ops::ControllerGet>(&PrincipalRequest { principal })
            .await,
    )
}

fn team(name: &str) -> SpaceCreateRequest {
    let golden: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut request = golden["space.create"].clone();
    request["name"] = name.into();
    request["template"] = "template.team".into();
    serde_json::from_value(request).unwrap()
}

/// A daemon whose own machine holds its controller keys is refused a multi-party space and told
/// what to do. A second device on the same machine changes nothing about the class, whatever the
/// person says of it; the daemon keeps no controller key, also after a restart.
async fn controllers_on_the_agents_own_machine_are_refused_on_either_device() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (dir, runtime, d) = enroll_by_ticket(&f, &a).await;
    let principal = runtime.principal();
    let declared = async || {
        rtkd_core::identity::maintain(&runtime).await.unwrap();
        rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
        rtkd_core::identity::maintain(&runtime).await.unwrap();
    };
    declared().await;
    let refused = async |name: &str| match d.call::<ops::SpaceCreate>(&team(name)).await.reply {
        Reply::Reported {
            outcome: Outcome::SeparationRequired,
            reason: Some(reason),
            ..
        } => reason,
        reply => panic!("a reachable controller is refused: {reply:?}"),
    };
    let reason = refused("co-located").await;
    assert!(reason.contains("rtk enroll --add-device"), "{reason}");
    assert!(reason.contains(&runtime.device().to_string()), "{reason}");

    let here = rtkd_core::second_device::host_mark(principal);
    let (_second_dir, second, _) = move_controllers(&f, &d, here).await;
    declared().await;
    let view = controllers(&d, principal).await;
    assert_eq!(view.controller_set.decode().unwrap().version(), 3);
    assert_eq!(view.custody.len(), 2);
    for key in view.custody {
        assert_eq!(
            key.separation,
            rtk_types::ControllerSeparation::Cc3,
            "{key:?}"
        );
        assert!(key.basis.contains("own machine"), "{key:?}");
    }
    // Nor does it confirm a secret: the agents' machine would be confirming to itself (§20.1).
    assert_eq!(
        rtk_types::HasOutcome::outcome(
            &runtime
                .endpoint()
                .secret_confirming_device(second.device())
                .await
                .unwrap_err()
        ),
        Outcome::SeparationRequired
    );
    let named = runtime
        .endpoint()
        .posture(second.device())
        .await
        .unwrap()
        .and_then(|posture| posture.statement.issued?.named)
        .unwrap()
        .statement;
    assert_eq!(named.key, second.endpoint().device_key());
    assert_eq!(named.controllers, [], "a custodian reveals nothing to it");
    let reason = refused("same machine").await;
    assert!(reason.contains(&second.device().to_string()), "{reason}");

    d.close().await;
    drop(runtime);
    drop(support::open_runtime(dir.path()).await);
    let keys = support::keys(dir.path()).await;
    for name in ["daemon-working-controller", "daemon-recovery-controller"] {
        assert!(
            rtk_crypto::KeyStore::signing_key(keys.as_ref(), name)
                .unwrap()
                .is_none(),
            "{name}"
        );
    }
}

/// §20.1, §12.9: somebody whose security keys decide, in an account their agents share, gets to a
/// device that decides apart from the agents with `rtk enroll --add-device`. The daemon holds no
/// controller and cannot let it decide: the keys sign that, one alone for an objection window and
/// both together at once. Until they did, the device is linked and decides nothing.
async fn security_keys_let_a_second_device_decide_beside_them() {
    use rtkd_core::{
        ceremony::{KeyAnswer, ShellDecision},
        second_device, security_key,
    };
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (_dir, runtime, d) = enroll_by_ticket(&f, &a).await;
    let principal = runtime.principal();
    rtkd_core::identity::maintain(&runtime).await.unwrap();
    let (context, owner) = owner_shell(&d);
    let (first, second) = (Passkey::new(), Passkey::new());
    decide_with(&context, owner, &[&first, &second], None).await;
    let endpoint = runtime.endpoint();
    let before = endpoint.controller_set().await.unwrap();
    assert_eq!(before.keys(), [first.material(), second.material()]);

    let (_second_dir, device) = new_device(&f).await;
    let invitation = api::completed(
        d.call::<ops::Enroll>(&enroll(EnrollLink::InviteDevice))
            .await,
    )
    .handover
    .unwrap();
    let (answer, code) = second_device::answer(
        &device,
        second_device::invitation(&invitation).unwrap(),
        elsewhere(principal),
    )
    .await
    .unwrap();
    let admit = async || {
        d.call::<ops::Enroll>(&enroll(EnrollLink::AdmitDevice {
            answer: answer.clone(),
            code: code.clone(),
        }))
        .await
    };
    let Reply::Reported {
        outcome: Outcome::CeremonyRequired,
        reason: Some(reason),
        ..
    } = admit().await.reply
    else {
        panic!("the daemon has nothing to let it decide with");
    };
    assert_eq!(endpoint.controller_set().await.unwrap(), before);
    let (_, rest) = reason.split_once("`rtk confirm ").expect(&reason);
    let proposal: ProposalId = rest.split_whitespace().next().unwrap().parse().unwrap();

    // ---- What `rtk confirm PROPOSAL --security-key` signs with both keys plugged in ----
    let shown = std::sync::Arc::new(context)
        .decide_in_shell(
            owner,
            proposal,
            ShellDecision {
                code: None,
                decline: false,
                key: Some(KeyAnswer::Show),
                given: None,
            },
        )
        .await
        .unwrap();
    let shown: security_key::Shown = serde_json::from_value(shown).unwrap();
    assert_eq!(shown.keys.len(), 2);
    let asked = shown.proposal.decode().unwrap();
    let rtk_sdk::TypedDecision::ControllerStatement(body) =
        rtk_sdk::proposal_decision(&asked).unwrap()
    else {
        panic!("a statement of the controllers");
    };
    let statement = rtk_proto::ControllerStatement {
        principal,
        body: *body,
        signed_at: shown.at,
    };
    let bytes = rtk_crypto::signed_bytes(
        rtk_proto::Statement::statement_class(&statement),
        &*statement.closed(),
    )
    .unwrap();
    let signed = rtk_proto::SignedControllerStatement {
        signatures: [&first, &second]
            .map(|key| (key.material().id().unwrap(), key.touched(&bytes)))
            .into(),
        statement,
    };
    let changed = d
        .call::<ops::ControllerChange>(&ControllerStatementRequest {
            statement: Rce::new(&signed).unwrap(),
        })
        .await;
    assert!(
        !matches!(
            changed.reply,
            Reply::Reported {
                outcome: Outcome::PolicyDenied | Outcome::SignatureInvalid,
                ..
            }
        ),
        "{changed:?}"
    );

    // ---- The same admission again ends it: the device decides, and so do the keys ----
    let admitted = api::completed(admit().await);
    assert!(
        admitted
            .note
            .as_ref()
            .unwrap()
            .contains("beside your security keys"),
        "{admitted:?}"
    );
    second_device::take_on(&device, &admitted.handover.unwrap())
        .await
        .unwrap();
    let set = endpoint.controller_set().await.unwrap();
    assert_eq!(set.version(), before.version() + 1);
    assert_eq!(set.keys()[..2], before.keys()[..]);
    assert_eq!(set.keys().len(), 3);
    // It is apart from the agents, so it answers what no touch in their account can.
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    rtkd_core::identity::maintain(&runtime).await.unwrap();
    endpoint
        .secret_confirming_device(device.device())
        .await
        .unwrap();
}

/// A member of an organization whose identity authority is another daemon: once its controllers
/// are keys made on another machine, the authority reads what the devices signed and declares the
/// class, and only then does the member hold a multi-party space's high-authority rights.
async fn an_organization_declares_a_member_whose_controllers_are_on_another_machine() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (dir, runtime, d) = enroll_by_ticket(&f, &a).await;
    let principal = runtime.principal();
    rtkd_core::identity::maintain(&runtime).await.unwrap();
    let (second_dir, second, admitted) = move_controllers(&f, &d, elsewhere(principal)).await;
    assert!(admitted.note.unwrap().contains("destroyed"));
    // Only the organization declares its members: until it has, nothing is claimed.
    reported(
        d.call::<ops::SpaceCreate>(&team("undeclared")).await,
        Outcome::SeparationRequired,
    );
    // Nor is there a name for a key: the authority has not followed this journal yet, so nothing can be
    // brought to a custodian that takes no key on this daemon's word.
    for device in [second.device(), runtime.device()] {
        let evidence = runtime.endpoint().named_key(principal, device, None).await;
        assert_eq!(
            rtk_types::HasOutcome::outcome(&evidence.unwrap_err()),
            Outcome::PolicyInputStale
        );
    }
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    rtkd_core::identity::maintain(&runtime).await.unwrap();
    let declared = runtime
        .endpoint()
        .posture(runtime.device())
        .await
        .unwrap()
        .unwrap()
        .statement;
    assert_eq!(
        declared.declaration.controller_separation,
        rtk_types::ControllerSeparation::Cc1
    );
    let issued = declared.issued.unwrap();
    assert_eq!(
        issued.authority,
        f.members[0].endpoint().identity().await.unwrap().authority
    );
    assert_eq!(
        issued.basis,
        vec![
            rtk_identity::CustodyBasis::OtherMachine {
                device: second.device()
            };
            2
        ]
    );
    // It says whose each key is, too, for a custodian that takes no key on this daemon's word
    // (§7.11, §17.5): the second device decides, and this one, where the agents are, does not.
    f.list(&runtime).await;
    let runtime_endpoint = runtime.endpoint();
    let root = runtime_endpoint
        .org_root(issued.authority.org)
        .await
        .unwrap();
    for (device, key, decides) in [
        (second.device(), second.endpoint().device_key(), true),
        (runtime.device(), runtime_endpoint.device_key(), false),
    ] {
        let evidence = runtime_endpoint
            .named_key(principal, device, None)
            .await
            .unwrap();
        let named = rtk_identity::NamedDevice::verify(
            &evidence.named,
            &evidence.authority,
            &root,
            runtime_endpoint.now(),
        )
        .unwrap();
        assert_eq!(
            (named.principal, named.device, named.key),
            (principal, device, key)
        );
        assert_eq!(named.controllers.len(), if decides { 2 } else { 0 });
        assert!(
            evidence
                .proof
                .lookup
                .entry
                .devices
                .iter()
                .any(|listed| listed.device == device && listed.device_key == key)
        );
    }
    let space = api::completed(d.call::<ops::SpaceCreate>(&team("separated")).await).space;
    assert!(
        runtime
            .endpoint()
            .authority_view(space, principal)
            .await
            .unwrap()
            .rights
            .contains(&rtk_policy::Right::new("space:admin").unwrap())
    );
    // The second device takes on the identity it was given, and knows its keys as the
    // controllers, which it signs a secret's grants and controller statements with.
    rtkd_core::second_device::take_on(&second, &admitted.handover.unwrap())
        .await
        .unwrap();
    let identity = second.endpoint().identity().await.unwrap();
    assert_eq!(
        second.endpoint().controller_set().await.unwrap(),
        runtime.endpoint().controller_set().await.unwrap()
    );
    assert_eq!(identity.certificate.statement.principal, principal);
    // Declaring again what already stands adds nothing to the journal.
    let before = runtime.endpoint().identity_journal_through().await.unwrap();
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    rtkd_core::identity::maintain(&runtime).await.unwrap();
    assert_eq!(
        runtime.endpoint().identity_journal_through().await.unwrap(),
        before
    );

    // The daemon's own device is declared CC-1 as well, because the controllers are elsewhere.
    // Its key is still where the agents run: what it signs is not the person's decision, whatever
    // channel it names. The person's own device decides the same proposal.
    d.close().await;
    drop(runtime);
    let key = |dir: std::path::PathBuf| async move {
        rtk_crypto::KeyStore::signing_key(support::keys(&dir).await.as_ref(), rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap()
    };
    let agents = key(dir.path().to_owned()).await;
    let runtime = std::sync::Arc::new(support::open_runtime(dir.path()).await);
    runtime.start_remote_broker(&f.address).await.unwrap();
    let d = api::Api::start(dir.path(), runtime.clone()).await;
    drop(second);
    let persons = key(second_dir.path().to_owned()).await;
    let second = support::open_runtime(second_dir.path()).await;
    let (third_dir, third, thirds) = new_device_with_key(&f).await;
    let e = api::Api::start(third_dir.path(), third.clone()).await;
    let invitation = api::completed(d.call::<ops::Enroll>(&enroll(EnrollLink::Invite)).await)
        .invitation
        .unwrap();
    let offer = api::completed(
        e.call::<ops::Enroll>(&enroll(EnrollLink::Offer {
            invitation: invitation.clone(),
        }))
        .await,
    )
    .offer
    .unwrap();
    let approve = enroll(EnrollLink::Approve { invitation, offer });
    let proposal = proposed(
        d.call::<ops::Enroll>(&approve).await,
        Outcome::CeremonyRequired,
    );
    for (endpoint, key, outcome) in [
        (runtime.endpoint(), &agents, Outcome::SeparationRequired),
        (second.endpoint(), &persons, Outcome::DurablyQueued),
    ] {
        let confirmation = Some(confirmation(&d, endpoint, key, proposal).await);
        reported(
            d.call::<ops::Confirm>(&ConfirmRequest {
                secret_grants: vec![],
                confirmation,
                proposal,
            })
            .await,
            outcome,
        );
    }

    // The person let that further daemon in. Agents run there too, and one of them can use its key
    // before the daemon has said anything of itself: it states a machine of its own, which serves no
    // agent, and is declared CC-1 like every device whose controllers are elsewhere. It still
    // confirms nothing in the person's name.
    // The authority publishes the grown device set, so that the new device can attach.
    rtkd_core::identity::maintain(&runtime).await.unwrap();
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    let linked = api::completed(d.call::<ops::Enroll>(&approve).await)
        .approval
        .unwrap();
    let (third, _e) = install(&f, &third_dir, e, third, linked).await;
    let lie = third
        .endpoint()
        .standing_for(
            principal,
            rtk_identity::HostMark::new(principal, Some(b"a third machine"), Some(b"its kernel")),
            Vec::new(),
        )
        .await
        .unwrap();
    third
        .endpoint()
        .submit_identity_record(
            &third.sequencer().await.unwrap(),
            rtk_identity::IdentityRecord::DeviceStanding(lie),
        )
        .await
        .unwrap();
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    rtkd_core::identity::maintain(&runtime).await.unwrap();
    let declared = runtime
        .endpoint()
        .posture(third.device())
        .await
        .unwrap()
        .expect("the authority declares it");
    assert_eq!(
        declared.statement.declaration.controller_separation,
        rtk_types::ControllerSeparation::Cc1
    );
    let (fourth_dir, fourth) = new_device(&f).await;
    let g = api::Api::start(fourth_dir.path(), fourth).await;
    let invitation = api::completed(d.call::<ops::Enroll>(&enroll(EnrollLink::Invite)).await)
        .invitation
        .unwrap();
    let offer = api::completed(
        g.call::<ops::Enroll>(&enroll(EnrollLink::Offer {
            invitation: invitation.clone(),
        }))
        .await,
    )
    .offer
    .unwrap();
    let proposal = proposed(
        d.call::<ops::Enroll>(&enroll(EnrollLink::Approve { invitation, offer }))
            .await,
        Outcome::CeremonyRequired,
    );
    let confirmation = Some(confirmation(&d, third.endpoint(), &thirds, proposal).await);
    reported(
        d.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation,
            proposal,
        })
        .await,
        Outcome::SeparationRequired,
    );
}

/// Everything a person carries between the daemon and their device passes where an agent can change
/// it. Each part of each of the three texts is swapped, one at a time, as it is and signed by the
/// agent, and with the code that belongs to what the person read and one that fits the swap. Each is
/// refused, and nothing changes.
async fn nothing_an_agent_changes_in_a_carried_text_is_taken() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{ControllerSetChange, ControllerStatementBody, KeyMaterial, Signed};
    use rtk_types::HasOutcome;
    use rtkd_core::second_device::{self, Answer, Handover, Invitation, parse, text};
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (_dir, runtime, d) = enroll_by_ticket(&f, &a).await;
    let principal = runtime.principal();
    let daemon = runtime.endpoint();
    rtkd_core::identity::maintain(&runtime).await.unwrap();
    // The agent has keys of its own, and a device that answers as the person's would.
    let (agent_dir, agents_device) = new_device(&f).await;
    drop(agents_device);
    let (agent, agents_controller) = {
        let keys = support::keys(agent_dir.path()).await;
        let key = |name| keys.signing_key(name).unwrap().unwrap();
        (key(rtk_sdk::DEVICE_KEY), key("daemon-working-controller"))
    };
    let agents_device = support::open_runtime(agent_dir.path()).await;
    let invite = async || {
        api::completed(
            d.call::<ops::Enroll>(&enroll(EnrollLink::InviteDevice))
                .await,
        )
        .handover
        .unwrap()
    };
    let admit = async |answer: String, code: String| {
        d.call::<ops::Enroll>(&enroll(EnrollLink::AdmitDevice { answer, code }))
            .await
    };
    let state = async || {
        (
            daemon.controller_set().await.unwrap(),
            daemon.identity_journal_through().await.unwrap(),
            daemon.had_separate_device().await.unwrap(),
        )
    };
    let before = state().await;
    let shown = invite().await;
    let (_person_dir, person) = new_device(&f).await;

    // ---- The invitation, on its way to the person's device ----
    type Swap<T> = (&'static str, Box<dyn Fn(&mut T)>);
    let other = agent.verifying_key();
    let invitations: Vec<Swap<Invitation>> = vec![
        (
            "principal",
            Box::new(|i| i.link.principal = PrincipalId::from_bytes([7; 16])),
        ),
        (
            "org",
            Box::new(|i| i.link.org = rtk_types::OrgId::from_bytes([7; 16])),
        ),
        (
            "approving device",
            Box::new(|i| i.link.approving_device = rtk_types::DeviceId::from_bytes([7; 16])),
        ),
        ("nonce", Box::new(|i| i.link.nonce = [7; 32])),
        (
            "expiry",
            Box::new(|i| {
                i.link.expires = i
                    .link
                    .expires
                    .saturating_add(rtk_types::DurationMs::from_days(1));
            }),
        ),
        (
            "broker address",
            Box::new(|i| i.broker.endpoint = "wss://agent.test/v1/ws".into()),
        ),
        ("broker certificate", Box::new(|i| i.broker.ca = vec![7])),
        ("broker key", Box::new(move |i| i.broker.broker = other)),
        ("org root", Box::new(move |i| i.broker.anchor.root = other)),
        (
            "broker addresses",
            Box::new(|i| i.broker.addresses = vec![[192, 0, 2, 7].into()]),
        ),
        (
            "keys to replace",
            Box::new(|i| i.controllers.as_mut().unwrap().1.truncate(1)),
        ),
        ("controllers", Box::new(|i| i.controllers = None)),
    ];
    for (part, swap) in &invitations {
        let mut swapped: Signed<Invitation> = parse(&shown, "test").unwrap();
        swap(&mut swapped.statement);
        assert_eq!(
            second_device::invitation(&text(&swapped).unwrap())
                .unwrap_err()
                .outcome(),
            Outcome::SignatureInvalid,
            "{part}"
        );
        // Signed by the agent the device cannot tell, and answers. The daemon can.
        swapped.statement.link.approving_key = other;
        let forged = Signed::sign(swapped.statement, &agent).unwrap();
        let forged = second_device::invitation(&text(&forged).unwrap()).unwrap();
        // A device answers one invitation in its life.
        let (_fooled_dir, fooled) = new_device(&f).await;
        let (answer, code) = second_device::answer(&fooled, forged, elsewhere(principal))
            .await
            .unwrap();
        reported(admit(answer, code).await, Outcome::PolicyDenied);
        assert_eq!(state().await, before, "{part}");
    }

    // ---- The answer, on its way back ----
    let genuine = second_device::invitation(&shown).unwrap();
    let (theirs, _) = second_device::answer(&agents_device, genuine.clone(), elsewhere(principal))
        .await
        .unwrap();
    let theirs: Answer = parse(&theirs, "test").unwrap();
    let later = second_device::invitation(&invite().await).unwrap();
    let (answered, code) = second_device::answer(&person, genuine, elsewhere(principal))
        .await
        .unwrap();
    let replace = |answer: &mut Answer, at: usize, key: KeyMaterial| {
        let ControllerStatementBody::ControllerChange {
            change: ControllerSetChange::ReplaceKey { new, .. },
            ..
        } = &mut answer.changes[at].statement.body
        else {
            panic!("a replacement");
        };
        *new = key;
    };
    let agents_key = KeyMaterial::Ed25519(agents_controller.verifying_key());
    let mut swaps: Vec<(&str, Answer)> = Vec::new();
    let mut swap = |part, change: &dyn Fn(&mut Answer)| {
        let mut answer: Answer = parse(&answered, "test").unwrap();
        change(&mut answer);
        swaps.push((part, answer));
    };
    swap("invitation", &|a| a.invitation = later.clone());
    let mut redirected: Answer = parse(&answered, "test").unwrap();
    redirected.recipient = theirs.recipient;
    assert_ne!(redirected.code().unwrap(), code);
    reported(
        admit(text(&redirected).unwrap(), code.clone()).await,
        Outcome::PolicyDenied,
    );
    swap("offer", &|a| a.offer = theirs.offer.clone());
    swap("standing", &|a| a.standing = theirs.standing.clone());
    swap("a device that serves agents", &|a| {
        let mut standing = theirs.standing.statement.clone();
        standing.serves_agents = true;
        a.offer = theirs.offer.clone();
        a.standing = Signed::sign(standing, &agent).unwrap();
        a.changes = theirs.changes.clone();
    });
    swap("changes", &|a| a.changes = theirs.changes.clone());
    swap("the first new key", &|a| replace(a, 0, agents_key.clone()));
    swap("the second new key", &|a| replace(a, 1, agents_key.clone()));
    swap("a passkey made in software", &|a| {
        replace(
            a,
            0,
            KeyMaterial::Passkey {
                credential_id: vec![7],
                cose_key: vec![7],
            },
        );
    });
    swap("order of the changes", &|a| a.changes.swap(0, 1));
    swap("a change left out", &|a| a.changes.truncate(1));
    swap("no change", &|a| a.changes.clear());
    for (part, swapped) in swaps {
        let fitting = swapped.code().unwrap();
        assert_ne!(fitting, code, "{part}");
        let swapped = text(&swapped).unwrap();
        for code in [code.clone(), fitting] {
            let reply = admit(swapped.clone(), code).await;
            reported(reply, Outcome::PolicyDenied);
            assert_eq!(state().await, before, "{part}");
        }
    }
    // Any single byte of it.
    let bytes = data_encoding::BASE64.decode(answered.as_bytes()).unwrap();
    for at in 0..bytes.len() {
        let mut bytes = bytes.clone();
        bytes[at] ^= 1;
        let answer = data_encoding::BASE64.encode(&bytes);
        let reply = admit(answer, code.clone()).await.reply;
        assert!(reply.outcome().is_some(), "byte {at}: {reply:?}");
    }
    assert_eq!(state().await, before);

    // ---- The hand-over, on its way to the person's device ----
    // Nothing the agent changed is in the way of what the person carries themselves.
    let handover = api::completed(admit(answered.clone(), code.clone()).await)
        .handover
        .unwrap();
    let after = state().await;
    assert_ne!(after, before);
    let swaps: Vec<Swap<Handover>> = vec![
        ("answer", Box::new(|h| h.answer = [7; 32])),
        ("private rules", Box::new(|h| h.openings.ciphertext[0] ^= 1)),
        (
            "approval",
            Box::new(|h| {
                h.approval.certificate.statement.device = rtk_types::DeviceId::from_bytes([7; 16])
            }),
        ),
        (
            "the end of the journal",
            Box::new(|h| drop(h.journal.pop())),
        ),
        ("the journal", Box::new(|h| h.journal.clear())),
        (
            "objection window",
            Box::new(|h| h.pending = Some(rtk_types::Timestamp::from_millis(1))),
        ),
    ];
    for (part, swap) in &swaps {
        let mut swapped: Signed<Handover> = parse(&handover, "test").unwrap();
        swap(&mut swapped.statement);
        let resigned = Signed::sign(swapped.statement.clone(), &agent).unwrap();
        for swapped in [swapped, resigned] {
            assert_eq!(
                second_device::take_on(&person, &text(&swapped).unwrap())
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::SignatureInvalid,
                "{part}"
            );
        }
        assert!(person.endpoint().identity().await.is_err(), "{part}");
    }
    // The daemon's controllers are destroyed by now. A spoiled or withheld result leaves nobody
    // without control: the device keeps to its answer, whatever else it is asked, and the same
    // admission gives the result again.
    let again = second_device::answer(&person, later, elsewhere(principal))
        .await
        .unwrap();
    assert_eq!(again, (answered.clone(), code.clone()));
    let handover = api::completed(admit(answered.clone(), code.clone()).await)
        .handover
        .unwrap();
    assert_eq!(state().await.0, after.0);
    // What the daemon signed for this answer is no other device's.
    assert_eq!(
        second_device::take_on(&agents_device, &handover)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    // A device that was cut off while it took the result on takes it on again.
    for _ in 0..2 {
        second_device::take_on(&person, &handover).await.unwrap();
    }
    assert_eq!(person.endpoint().controller_set().await.unwrap(), after.0);
}

/// Moving the controllers replaces the keys the daemon holds. One that an agent put into the set
/// before stays in force, so the person is told of it by name.
async fn a_key_an_agent_left_among_the_controllers_is_named() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{
        ControllerSetChange, ControllerStatement, ControllerStatementBody, KeyMaterial,
        SignedControllerStatement,
    };
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (dir, runtime, d) = enroll_by_ticket(&f, &a).await;
    let principal = runtime.principal();
    d.close().await;
    drop(runtime);
    let controllers = {
        let keys = support::keys(dir.path()).await;
        ["daemon-working-controller", "daemon-recovery-controller"]
            .map(|name| keys.signing_key(name).unwrap().unwrap())
    };
    let runtime = std::sync::Arc::new(support::open_runtime(dir.path()).await);
    runtime.start_remote_broker(&f.address).await.unwrap();
    let d = api::Api::start(dir.path(), runtime.clone()).await;
    let left = KeyMaterial::Ed25519(
        rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_u64(77),
            rtk_crypto::KeyClass::Controller,
        )
        .verifying_key(),
    );
    let endpoint = runtime.endpoint();
    let now = endpoint.now();
    let added = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::ControllerChange {
                base_version: endpoint.controller_set().await.unwrap().version(),
                change: ControllerSetChange::AddKey(left.clone()),
                proposed_at: now,
            },
            signed_at: now,
        },
        &controllers.iter().collect::<Vec<_>>(),
    )
    .unwrap();
    endpoint
        .submit_controller_statement(&runtime.sequencer().await.unwrap(), added)
        .await
        .unwrap();
    assert_eq!(endpoint.controller_set().await.unwrap().keys().len(), 3);
    let (_second_dir, _second, admitted) = move_controllers(&f, &d, elsewhere(principal)).await;
    let note = admitted.note.unwrap();
    let named = rtk_policy::render_key(&left).unwrap();
    assert!(
        note.contains("stay in force") && note.contains(&named),
        "{note}"
    );
    // Nothing is said where nothing is left. The org's classifier found this member's keys on its
    // agents' machine; the fixture had declared them apart, and then no shell links a device.
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let member = f.members[1].principal();
    let set = f.members[1].endpoint().controller_set().await.unwrap();
    let reachable = classified(
        &f,
        member,
        f.members[1].device(),
        &set,
        f.members[1].endpoint().now(),
        rtk_types::ControllerSeparation::Cc3,
    );
    f.members[1]
        .endpoint()
        .record_posture(reachable)
        .await
        .unwrap();
    let (_third_dir, _third, admitted) = move_controllers(&f, &b, elsewhere(member)).await;
    let note = admitted.note.unwrap();
    assert!(!note.contains("stay in force"), "{note}");
}

/// The device that holds the controllers is among the lost ones. The broker removes it for nobody who
/// only confirmed a recovery (§4.6), which is no reason to leave the one after it in.
async fn a_lost_device_that_cannot_be_revoked_keeps_no_other_in() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let alice = f.members[0].endpoint();
    let principal = f.members[0].principal();
    let mut linked = Vec::new();
    for _ in 0..2 {
        let (dir, runtime) = new_device(&f).await;
        let d = api::Api::start(dir.path(), runtime.clone()).await;
        let approval = approve_link(&f, &a, &d).await;
        linked.push(approval.decode().unwrap().certificate.statement.device);
        d.close().await;
    }
    // The org's classifier found the controllers on the agents' machine, so they move.
    let set = alice.controller_set().await.unwrap();
    let reachable = rtk_types::ControllerSeparation::Cc3;
    let device = f.members[0].device();
    let found = classified(&f, principal, device, &set, alice.now(), reachable);
    alice.record_posture(found).await.unwrap();
    let (dir, holder, admitted) = move_controllers(&f, &a, elsewhere(principal)).await;
    rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    rtkd_core::second_device::take_on(&holder, &admitted.handover.unwrap())
        .await
        .unwrap();
    drop(holder);
    let store = support::keys(dir.path()).await;
    let key = rtk_crypto::KeyStore::signing_key(store.as_ref(), rtk_sdk::DEVICE_KEY);
    let key = key.unwrap().unwrap();
    drop(store);
    let holder = support::open_runtime(dir.path()).await;

    let proposal = proposed(
        a.call::<ops::Recover>(&RecoverRequest {
            principal,
            lost_devices: vec![holder.device(), linked[0]],
        })
        .await,
        Outcome::CeremonyRequired,
    );
    let confirm = ConfirmRequest {
        secret_grants: vec![],
        confirmation: Some(confirmation(&a, holder.endpoint(), &key, proposal).await),
        proposal,
    };
    reported(
        a.call::<ops::Confirm>(&confirm).await,
        Outcome::SeparationRequired,
    );
    let devices = alice.identity_devices(principal).await.unwrap();
    let is_held = |device| devices.iter().any(|held| held.statement.device == device);
    assert!(is_held(holder.device()) && is_held(linked[1]));
    assert!(!is_held(linked[0]), "a device after the refused one stayed");
    a.close().await;
}

/// The other member of a shared space reads the change of the set and the declaration from the
/// principal's identity journal, and grants a high-authority right to it on their strength.
async fn a_peer_accepts_a_member_by_the_declaration_it_reads_in_the_members_journal() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let f = Fixture::new().await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let member = f.members[1].principal();
    // The org's classifier found the member's keys on its agents' machine.
    let set = f.members[1].endpoint().controller_set().await.unwrap();
    let reachable = classified(
        &f,
        member,
        f.members[1].device(),
        &set,
        f.members[1].endpoint().now(),
        rtk_types::ControllerSeparation::Cc3,
    );
    for reader in &f.members[..2] {
        reader
            .endpoint()
            .record_posture(reachable.clone())
            .await
            .unwrap();
    }
    let (second_dir, second, admitted) = move_controllers(&f, &b, elsewhere(member)).await;
    rtkd_core::identity::maintain(&f.members[1]).await.unwrap();
    let peer = f.members[0].endpoint();
    let known = async |device| {
        peer.posture(device)
            .await
            .unwrap()
            .is_some_and(|posture| posture.statement.issued.is_some())
    };
    let client = f.members[0].sequencer().await.unwrap();
    until(async || {
        peer.sync_member_identities(&client).await.unwrap();
        known(f.members[1].device()).await
    })
    .await;
    let mut rights = peer.authority_view(f.space, member).await.unwrap().rights;
    let invite = rtk_policy::Right::new("invite").unwrap();
    rights.insert(invite.clone());
    let change = peer
        .publish_authority(
            f.space,
            member,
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
        .wait_accepted(change, REQUEST)
        .await
        .unwrap();
    until(async || {
        f.members[1]
            .endpoint()
            .authority_view(f.space, member)
            .await
            .unwrap()
            .rights
            .contains(&invite)
    })
    .await;

    // The separate device confirms secrets. Whoever holds this daemon's token can ask to remove it,
    // and only it can agree (§4.6): an agent could otherwise take away the one device that decides.
    f.members[1]
        .endpoint()
        .secret_confirming_device(second.device())
        .await
        .unwrap();
    let removal = DeviceRequest {
        device: second.device(),
    };
    let asked = proposed(
        b.call::<ops::DeviceRevoke>(&removal).await,
        Outcome::CeremonyRequired,
    );
    let agree = async |endpoint: &rtk_sdk::Endpoint, key: &rtk_crypto::SigningKey| {
        let confirmation = Some(confirmation(&b, endpoint, key, asked).await);
        b.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation,
            proposal: asked,
        })
        .await
    };
    reported(
        agree(f.members[1].endpoint(), &f.devices[1]).await,
        Outcome::SeparationRequired,
    );
    f.members[1]
        .endpoint()
        .secret_confirming_device(second.device())
        .await
        .unwrap();
    rtkd_core::second_device::take_on(&second, &admitted.handover.unwrap())
        .await
        .unwrap();
    drop(second);
    let key = rtk_crypto::KeyStore::signing_key(
        support::keys(second_dir.path()).await.as_ref(),
        rtk_sdk::DEVICE_KEY,
    )
    .unwrap()
    .unwrap();
    let second = support::open_runtime(second_dir.path()).await;
    reported(agree(second.endpoint(), &key).await, Outcome::DurablyQueued);
    assert!(
        f.members[1]
            .endpoint()
            .secret_confirming_device(second.device())
            .await
            .is_err()
    );
    // Nor does its absence let anybody link one of their own in the shell instead (§20.1).
    reported(
        b.call::<ops::Enroll>(&enroll(EnrollLink::InviteDevice))
            .await,
        Outcome::SeparationRequired,
    );
}

/// §4.6. The first handle request opens the local authority. It adopts the
/// recovery following an ordinary change, including the code that change made.
async fn order_review_adoption_after_a_code_change_and_a_recovery() {
    let dir = rtk_testkit::private_tempdir().unwrap();
    let runtime = support::open_runtime(dir.path()).await;
    let endpoint = runtime.endpoint();
    endpoint.prepare_recovery_handoff().await.unwrap().unwrap();
    let first = endpoint.unsaved_recovery_code().await.unwrap().unwrap();
    let first = RecoveryCode::from_bytes(&first).unwrap();
    drop(runtime);
    let device = rtk_crypto::KeyStore::signing_key(
        support::keys(dir.path()).await.as_ref(),
        rtk_sdk::DEVICE_KEY,
    )
    .unwrap()
    .unwrap();
    let runtime = std::sync::Arc::new(support::open_runtime(dir.path()).await);
    let principal = runtime.principal();
    let endpoint = runtime.endpoint();
    let mut rng = SeededRng::from_u64(39170);
    let second = RecoveryCode::generate(&mut rng);
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        old_key: Some(first.verifying_key()),
        new_key: second.verifying_key(),
        rotated_at: endpoint.now(),
    };
    let approval = device
        .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
        .unwrap();
    let signed = Signed {
        signature: first.sign(&rotation).unwrap(),
        statement: rotation,
    };
    endpoint
        .record_recovery_change(signed, approval, device.verifying_key())
        .await
        .unwrap();
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    tokio::time::sleep(Duration::from_millis(5)).await;
    let recovered = DeviceCertificate {
        device: DeviceId::from_bytes([85; 16]),
        principal,
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(principal),
        issued_at: endpoint.now(),
    };
    let next = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        old_key: Some(second.verifying_key()),
        new_key: RecoveryCode::generate(&mut rng).verifying_key(),
        rotated_at: recovered.issued_at,
    };
    let admission = admitted_with(&key, &recovered, &second, &next)
        .decode()
        .unwrap();
    let authority = endpoint.identity().await.unwrap().authority.key;
    endpoint
        .admit_recovered_device(admission, authority)
        .await
        .unwrap();
    let api = api::Api::start(dir.path(), runtime).await;
    let request = HandleIssueRequest {
        principal,
        handle: "restored@local.invalid".into(),
    };
    let result = api::completed(api.call::<ops::HandleIssue>(&request).await);
    assert_eq!(result.principal, principal);
    api.close().await;
}

/// §4.6. The first computer was lost before the laptop answered its invitation.
async fn a_laptop_loses_its_admitting_computer_before_joining_notes() {
    let f = Fixture::new().await;
    let first = &f.members[0];
    let original = first.ensure_solo().await.unwrap().0;
    let a = api::Api::start(f.dirs[0].path(), first.clone()).await;
    let (dir, runtime, key) = new_device_with_key(&f).await;
    let d = api::Api::start(dir.path(), runtime.clone()).await;
    let approval = approve_link(&f, &a, &d).await;
    a.close().await;
    let (runtime, d) = install(&f, &dir, d, runtime, approval).await;
    assert!(runtime.ensure_solo().await.is_err());
    let principal = runtime.principal();
    let owner = runtime.endpoint();
    let controllers = owner.controller_set().await.unwrap();
    owner
        .record_posture(posture(
            &f,
            principal,
            runtime.device(),
            &controllers,
            owner.now(),
        ))
        .await
        .unwrap();
    let proposal = owner
        .prepare_identity_decision(rtk_sdk::identity_ops::IdentityDecision::RemoveDevice {
            device: first.device(),
        })
        .await
        .unwrap();
    let answer = confirmation(&d, owner, &key, proposal).await;
    reported(
        d.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(answer),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    assert!(
        !owner
            .identity_devices(principal)
            .await
            .unwrap()
            .iter()
            .any(|cert| cert.statement.device == first.device())
    );
    let replacement = runtime.ensure_solo().await.unwrap().0;
    assert_ne!(replacement, original);
    assert_eq!(runtime.ensure_solo().await.unwrap().0, replacement);
    d.close().await;
    drop(runtime);
    f.close().await;
}
