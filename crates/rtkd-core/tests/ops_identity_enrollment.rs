#![cfg(unix)]
//! Enrollment and recovery through the daemon's local API (PRD §4.2, §4.6, §24 T14): an agent
//! enrolled by a short-lived, single-use ticket and published in KT; a human's first device that
//! generates the recovery signer during enrollment and hands its code to the native client
//! once; and a new device that recovers the human with that code, consuming it, in an objection
//! window a surviving device can veto.
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/identity.rs"]
mod identity;
#[path = "support/governance.rs"]
mod support;

use identity::{confirmation, enroll, install, new_device, new_device_with_key, reported};
use rtk_api::{dto::*, ops};
use rtk_broker::wire::{KtCurrent, KtRead};
use rtk_crypto::{KeyClass, SeededRng, SigningKey, X25519Secret};
use rtk_identity::{
    EnrollmentProof, EnrollmentTicket, RecoveryCode, RecoveryKeyRotation, RecoveryState,
    TicketClaim, TicketGrant, TicketPresentation,
};
use rtk_proto::{Admitter, ControllerSet, DeviceCertificate, KeyMaterial, PrincipalKind, Signed};
use rtk_types::{ClientClass, DeviceId, DurationMs, KeyCustody, Outcome, PrincipalId};
use std::time::Duration;
use support::{Fixture, until};

const REQUEST: Duration = Duration::from_secs(20);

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
    }
}

async fn kt_devices(f: &Fixture, principal: PrincipalId) -> Vec<DeviceCertificate> {
    let client = f.members[0].sequencer().await.unwrap();
    let current: KtCurrent = client
        .request(&KtRead { principal }, REQUEST)
        .await
        .unwrap();
    current.entry.map(|entry| entry.devices).unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_enrolled_by_ticket_is_published_in_kt_and_its_ticket_redeems_once() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;

    // §4.2: the operator's native client asks for a ticket; its bearer token comes back sealed
    // to that client's key, and the ticket lapses after 24 hours by default.
    let native = native_key();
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
        d.call::<ops::Enroll>(&enroll(EnrollLink::PresentTicket {
            ticket: Rce::new(&grant.ticket).unwrap(),
        }))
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

/// A posture for `device`, as the org's classifier declares it: its controller keys held apart
/// from the agent host, so a ceremony confirmed on it is separated.
fn posture(
    f: &Fixture,
    principal: PrincipalId,
    device: DeviceId,
    controllers: &ControllerSet,
    now: rtk_types::Timestamp,
) -> Signed<rtk_sdk::MemberPosture> {
    let root = &f
        .shared_keys
        .iter()
        .find(|(name, _)| *name == "daemon-org-root")
        .unwrap()
        .1;
    Signed::sign(
        rtk_sdk::MemberPosture {
            principal,
            device,
            generation: rtk_types::Generation(1),
            at: now,
            expires: now.saturating_add(DurationMs::from_days(1)),
            declaration: rtk_policy::MemberDeclaration {
                controller_separation: rtk_types::ControllerSeparation::Cc1,
                ..Default::default()
            },
            controllers: controllers
                .keys()
                .iter()
                .cloned()
                .map(|key| rtk_sdk::ControllerLocation {
                    key,
                    separation: rtk_types::ControllerSeparation::Cc1,
                    on_agent_host: false,
                })
                .collect(),
        },
        root,
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_human_keeps_the_recovery_code_of_enrollment_and_recovers_with_it_once() {
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;

    // §4.2: a human's first device enrolls with an invitation from the org. During enrollment
    // it generates the human's recovery signer and a second controller key.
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
    let presentation = api::completed(
        d.call::<ops::Enroll>(&enroll(EnrollLink::PresentTicket {
            ticket: Rce::new(&grant.ticket).unwrap(),
        }))
        .await,
    )
    .presentation
    .unwrap()
    .decode()
    .unwrap();
    let recovery_key = presentation.recovery.as_ref().unwrap().key;
    let approval = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::RedeemTicket {
            claim: claim(&grant, &token, presentation.clone()),
        }))
        .await,
    )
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

    // The recovery code is handed to the human only through a separated ceremony whose screen
    // warns that it is a bearer secret that can be phished and what is lost without it.
    let setup = api::completed(
        d.call::<ops::Enroll>(&EnrollRequest {
            new_device: false,
            principal: None,
            display_name: "Alice".into(),
            org: None,
            link: None,
        })
        .await,
    )
    .proposal
    .unwrap();
    let rendered = d_runtime.endpoint().proposal(setup).await.unwrap().text;
    assert!(rendered.contains("can phish it"), "{rendered}");
    assert!(rendered.contains("Losing every device and this code loses this identity"));
    assert!(rendered.contains("cannot be recovered"));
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
    let code_request = |confirmation| {
        enroll(EnrollLink::RecoveryCode {
            confirmation,
            recipient: native.public_key().to_bytes(),
        })
    };
    let separated = confirmation(&d, d_runtime.endpoint(), &d_key, setup).await;
    let mut shell = separated.decode().unwrap().statement;
    shell.channel = rtk_proto::CeremonyChannel::SharedShell;
    reported(
        d.call::<ops::Enroll>(&code_request(
            Rce::new(&Signed::sign(shell, &d_key).unwrap()).unwrap(),
        ))
        .await,
        Outcome::SeparationRequired,
    );
    let sealed = api::completed(
        d.call::<ops::Enroll>(&code_request(separated.clone()))
            .await,
    )
    .recovery_code
    .unwrap()
    .decode()
    .unwrap();
    let code = RecoveryCode::from_bytes(
        &rtk_crypto::hpke_open(
            &native,
            rtk_sdk::RECOVERY_CODE_CONTEXT,
            setup.as_bytes(),
            &sealed,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(code.verifying_key(), recovery_key);
    // It is released once.
    reported(
        d.call::<ops::Enroll>(&code_request(separated)).await,
        Outcome::NotFound,
    );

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
        principal,
        new_key: next.verifying_key(),
        rotated_at: now,
    };
    let admission = api::completed(
        n.call::<ops::Enroll>(&enroll(EnrollLink::RecoverWithKey {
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
        }))
        .await,
    )
    .admission
    .unwrap();
    // The org's identity authority records the recovered device and the rotation, and
    // publishes the device in KT.
    let approval = api::completed(
        a.call::<ops::Enroll>(&enroll(EnrollLink::AdmitRecovery { admission }))
            .await,
    )
    .approval
    .unwrap();
    assert!(kt_devices(&f, principal).await.contains(&recovered));

    // The code is consumed: a device it certifies now is refused.
    let thief = SigningKey::generate(&mut SeededRng::from_u64(84), KeyClass::Device);
    let stolen = DeviceCertificate {
        device: DeviceId::from_bytes([84; 16]),
        device_key: thief.verifying_key(),
        ..recovered.clone()
    };
    let again = RecoveryKeyRotation {
        principal,
        new_key: RecoveryCode::generate(&mut rand_core::OsRng).verifying_key(),
        rotated_at: now,
    };
    reported(
        a.call::<ops::Enroll>(&enroll(EnrollLink::AdmitRecovery {
            admission: Rce::new(&rtk_identity::RecoveryAdmission {
                certificate: Signed {
                    signature: code.sign(&stolen).unwrap(),
                    statement: stolen,
                },
                device_signature: thief
                    .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &again)
                    .unwrap(),
                rotation: Signed {
                    signature: code.sign(&again).unwrap(),
                    statement: again,
                },
            })
            .unwrap(),
        }))
        .await,
        Outcome::NotAdmitted,
    );

    // The new device takes on the recovered identity. Until its announcement reaches the
    // sequencer, and then until the objection window closes, its high-risk rights are withheld.
    let (n_runtime, n) = install(&f, &n_dir, n, n_runtime, approval).await;
    assert_eq!(n_runtime.principal(), principal);
    assert!(
        n_runtime
            .endpoint()
            .high_risk_withheld(principal)
            .await
            .unwrap()
    );
    rtkd_core::identity::maintain(&n_runtime).await.unwrap();
    let state = n_runtime.endpoint().identity_state().await.unwrap();
    let record = state.recoveries.last().unwrap();
    assert!(matches!(record.state, RecoveryState::WindowOpen { .. }));
    let event = record.event.clone().unwrap();
    assert_eq!(
        rtk_identity::member_visible_text_named(&event, "Alice", None),
        "Alice recovered using a recovery key. No device survived."
    );
    assert!(
        n_runtime
            .endpoint()
            .high_risk_withheld(principal)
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
    n.close().await;
    d.close().await;
    a.close().await;
    drop((n_runtime, d_runtime));
    f.close().await;
}
