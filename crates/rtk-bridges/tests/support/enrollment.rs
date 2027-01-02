// Enrollment uses the SDK public APIs with bridge operations installed from the outset.
#![allow(dead_code)]
use super::{Platform, operation_descriptors, sdk};
use rtk_crypto::{MemoryKeyStore, SeededRng};
use rtk_identity::{EnrollmentMode, EnrollmentTicket, TicketIssuer};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    PrincipalCredential, PrincipalKind, Signed,
};
use rtk_sdk::{ChainEntry, Endpoint, Identity, PrincipalFacts};
use rtk_store::EndpointStore;
use rtk_types::{ClientClass, DurationMs, KeyCustody, PrincipalId, Timestamp};
use sdk::{Member, Pki};
use std::sync::Arc;
pub async fn enroll(pki: &Pki, seed: u64, kind: PrincipalKind) -> Member {
    enroll_custody(pki, seed, kind, KeyCustody::PrincipalHeld).await
}
pub async fn enroll_bridge(pki: &Pki, seed: u64) -> Member {
    enroll_custody(
        pki,
        seed,
        PrincipalKind::Service,
        KeyCustody::OperatedBy("bridge-operator".parse().unwrap()),
    )
    .await
}
pub async fn enroll_custody(
    pki: &Pki,
    seed: u64,
    kind: PrincipalKind,
    custody: KeyCustody,
) -> Member {
    enroll_with(pki, seed, kind, custody, Vec::new()).await
}
/// As [`enroll_custody`], with `extra` rules in the principal's first consent manifest. Adding
/// an allow later is a loosening that needs a controller statement, so a per-author bridge
/// opt-in is part of the manifest the author starts from.
pub async fn enroll_with(
    pki: &Pki,
    seed: u64,
    kind: PrincipalKind,
    custody: KeyCustody,
    extra: Vec<ConsentRule>,
) -> Member {
    let dir = tempfile::tempdir().unwrap();
    let keystore = Arc::new(MemoryKeyStore::new());
    let db = dir.path().join("endpoint.db");
    let store = EndpointStore::open(&db).unwrap();
    let mut config = pki.config(keystore.clone(), seed);
    for platform in Platform::ORDER {
        for descriptor in operation_descriptors(platform).unwrap() {
            config.operations.register(descriptor).unwrap();
        }
    }
    let endpoint = Endpoint::create(store, config).await.unwrap();
    let now = pki.now();
    let mut rng = SeededRng::from_u64(seed ^ 0xA5A5);
    let (mut ticket, token) = EnrollmentTicket::issue_default(
        TicketIssuer::Org(pki.org),
        pki.org,
        None,
        EnrollmentMode::AgentTicket,
        now,
        &mut rng,
    )
    .unwrap();
    let proof = endpoint.enrollment_proof(&ticket, &token).unwrap();
    let claim = ticket.redeem(&token, &proof, now).unwrap();
    let principal = PrincipalId::from_bytes({
        let mut bytes = [0; 16];
        rtk_crypto::rand_core::RngCore::fill_bytes(&mut rng, &mut bytes);
        bytes
    });
    let template = ticket
        .certificate_template(
            &claim,
            principal,
            ClientClass::Native,
            custody,
            now,
            Some(claim.device),
        )
        .unwrap();
    let certificate = endpoint.certify_device(template).await.unwrap();
    let credential = Signed::sign(
        PrincipalCredential {
            agent_of: None,
            may_add_agents: false,
            recovery_receipts: Vec::new(),
            external_roles: Vec::new(),
            enrollment_passkey: None,
            reissued: false,
            home_nonce: None,
            principal_id: principal,
            kind,
            org: pki.org,
            handle: None,
            controller_set: Some(sdk::controllers(principal)),
            objection_windows: Default::default(),
            issued_at: Timestamp::from_millis(now.as_millis() - 1_000),
            expiry: now.saturating_add(DurationMs::from_days(30)),
        },
        &pki.authority,
    )
    .unwrap();
    endpoint
        .install_identity(Identity {
            certificate: certificate.clone(),
            certificate_signer: endpoint.device_key(),
            credential: credential.clone(),
            authority: pki.authority_cert.clone(),
        })
        .await
        .unwrap();
    let facts = PrincipalFacts {
        credential,
        authority: pki.authority_cert.clone(),
        chain: vec![ChainEntry {
            proof: rtk_identity::DeviceProof::Enrollment,
            certificate,
            signer: endpoint.device_key(),
        }],
        recovery_key: None,
        recovery_binding: None,
        recovery_changes: Vec::new(),
        kt: vec![pki.kt(endpoint.identity().await.unwrap().certificate.statement)],
        removals: Vec::new(),
        rotations: Vec::new(),
    };
    endpoint.record_principal(facts.clone()).await.unwrap();
    pki.install_posture(&endpoint).await;
    // Nobody writes a manifest for a service: an installed bridge starts with the defaults.
    if kind != PrincipalKind::Service {
        configure_default_consent(pki, &endpoint, principal, extra).await;
    }
    endpoint.apply_feeds(pki.feeds(1)).await.unwrap();
    let device = endpoint.device();
    Member {
        endpoint,
        principal,
        device,
        facts,
        keystore,
        dir,
        db,
        seed,
    }
}
async fn configure_default_consent(
    pki: &Pki,
    endpoint: &Endpoint,
    principal: PrincipalId,
    extra: Vec<ConsentRule>,
) {
    let now = pki.now();
    let rule = |action| {
        ConsentRule::new(
            ConsentSubject::Anyone,
            action,
            ConsentDecision::Allow,
            None,
            ConsentScope::Global,
            Some(now.saturating_add(DurationMs::from_days(30))),
            false,
            None,
            None,
        )
        .unwrap()
    };
    endpoint
        .configure_consent(
            Some(ConsentManifest {
                principal,
                version: 1,
                base_version: None,
                rules: [
                    rule(ConsentAction::Contact),
                    rule(ConsentAction::Admission),
                    rule(ConsentAction::Dispatch),
                    rule(ConsentAction::Wake),
                    rule(ConsentAction::Secrets),
                    rule(ConsentAction::Mention),
                    rule(ConsentAction::ReplyNotification),
                    rule(ConsentAction::SpacePosture),
                    rule(ConsentAction::Derivatives),
                ]
                .into_iter()
                .chain(extra)
                .collect(),
                issued_at: now,
            }),
            Some(rtk_policy::AgentConsentPolicy {
                own_org: Some(pki.org),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
}
