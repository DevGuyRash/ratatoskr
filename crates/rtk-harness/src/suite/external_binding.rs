//! OpenPGP controller binding, external polling and KT ordering (PRD §4.11, §21.2 H-RPL-12).
use super::*;
use rtk_crypto::StatementClass;
use rtk_identity::{
    AttestationSignature, BindingState, BindingStatusUpdate, DeviceSet, ExternalRoleBinding,
    IdentityAttestation, IdentityAuthorityKeyCertificate, OpenPgpCert, OrgRoot, Principal,
    valid_controller_signature_count,
};
use rtk_proto::{
    Admitter, BindingRole, ControllerSet, ControllerSignature, ControllerStatement,
    ControllerStatementBody, DeviceCertificate, KeyMaterial, PrincipalCredential, PrincipalKind,
    RoleBinding, SignedControllerStatement,
};
use rtk_types::{ClientClass, KeyCustody, OrgId, SecretHandleId};

// The external signatures fix the principal, times and statement. Only public evidence is
// shared with the identity integration tests. Controller and authority keys vary by seed.
const CERT: &str = include_str!("../../../rtk-identity/tests/fixtures/lifecycle-public.asc");
const ATTESTATION: &str =
    include_str!("../../../rtk-identity/tests/fixtures/lifecycle-attestation.asc");
const SIGNATURE: &[u8] =
    include_bytes!("../../../rtk-identity/tests/fixtures/lifecycle-controller.asc");
const REVOCATION: &str =
    include_str!("../../../rtk-identity/tests/fixtures/lifecycle-revocation.asc");
const KT_BOUND: DurationMs = DurationMs::from_hours(1);

fn at(seconds: u64) -> Timestamp {
    Timestamp::from_millis(1_700_000_000_000 + seconds * 1000)
}

fn monitored_binding(rng: &mut SeededRng) -> Result<ExternalRoleBinding, Error> {
    #[derive(serde::Serialize)]
    struct Attestation {
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        direction: &'static str,
    }
    let cert = OpenPgpCert::from_armored(CERT)?;
    let fingerprint = cert.fingerprint();
    let key = KeyMaterial::OpenPgp {
        primary: fingerprint.clone(),
        fingerprint: fingerprint.clone(),
    };
    let principal = PrincipalId::from_bytes([50; 16]);
    let validity_start = at(0);
    let expiry = at(86_400);
    let first = SigningKey::generate(rng, KeyClass::Controller);
    let second = SigningKey::generate(rng, KeyClass::Controller);
    let controllers = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(first.verifying_key()),
            KeyMaterial::Ed25519(second.verifying_key()),
        ],
        1,
        2,
    )?;
    let signature = first.sign(
        StatementClass::new(
            "ratatoskr.identity.identity-attestation",
            KeyClass::Controller,
        ),
        &Attestation {
            principal,
            key: key.clone(),
            validity_start,
            expiry,
            direction: "controller-to-external",
        },
    )?;
    let attestation = IdentityAttestation::from_signatures(
        principal,
        key.clone(),
        validity_start,
        expiry,
        AttestationSignature::Ed25519(signature),
        AttestationSignature::OpenPgp {
            signer: fingerprint.clone(),
            armored: ATTESTATION.into(),
        },
        None,
    )?;
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            signed_at: validity_start,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                key,
                role: BindingRole::Controller,
                validity_start,
                expiry,
                status_sources: vec!["https://monitor.invalid/revocations".into()],
            }),
        },
        &[&first, &second],
    )?;
    let mut binding = ExternalRoleBinding::new_verified_external(
        principal,
        BindingRole::Controller,
        attestation,
        &controllers,
        &[],
        &authorization,
        Some((&cert, &fingerprint)),
        validity_start,
        None,
        validity_start,
        KT_BOUND,
        None,
        None,
    )?;
    binding.attach_openpgp_certificate(CERT)?;

    let root_key = SigningKey::generate(rng, KeyClass::OrgRoot);
    let issuer = SigningKey::generate(rng, KeyClass::IdentityAuthority);
    let org = OrgId::from_bytes([2; 16]);
    let root = OrgRoot::new(org, root_key.verifying_key());
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        issuer.verifying_key(),
        validity_start,
        expiry,
        &root_key,
    )?;
    let device = SigningKey::generate(rng, KeyClass::Device);
    let devices = DeviceSet::from_initial(
        Signed::sign(
            DeviceCertificate {
                principal,
                device: d(1),
                device_key: device.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(d(1)),
                issued_at: validity_start,
            },
            &device,
        )?,
        &device.verifying_key(),
        None,
    )?;
    let owner = Principal::from_verified(
        &Signed::sign(
            PrincipalCredential {
                agent_of: None,
                may_add_agents: false,
                recovery_receipts: Vec::new(),
                external_roles: Vec::new(),
                enrollment_passkey: None,
                reissued: false,
                home_nonce: None,
                principal_id: principal,
                org,
                kind: PrincipalKind::Human,
                handle: None,
                controller_set: Some(controllers),
                objection_windows: Default::default(),
                issued_at: validity_start,
                expiry,
            },
            &issuer,
        )?,
        &authority,
        &root,
        at(1),
        devices,
    )?;
    let poll = Signed::sign(
        BindingStatusUpdate {
            principal,
            binding: binding.binding_id()?,
            sources: binding.status_sources().to_vec(),
            polled_at: at(1),
        },
        &issuer,
    )?;
    binding.update_status(&poll, &owner, &authority, &root, at(1), at(1))?;
    Ok(binding)
}

pub(super) fn run(results: &mut Results, rng: &mut SeededRng) -> Result<(), Error> {
    let mut binding = monitored_binding(rng)?;
    let set = ControllerSet::new(1, vec![binding.key().clone()], 1, 1)?;
    let statement = SignedControllerStatement {
        statement: ControllerStatement {
            principal: binding.principal(),
            signed_at: at(20),
            body: ControllerStatementBody::Reveal {
                secret: SecretHandleId::from_bytes([51; 16]),
            },
        },
        signatures: vec![(
            binding.key().id()?,
            ControllerSignature::OpenPgp(SIGNATURE.to_vec()),
        )],
    };
    let count = |binding: &ExternalRoleBinding, sequenced, now| {
        valid_controller_signature_count(
            &set,
            &statement,
            std::slice::from_ref(binding),
            now,
            sequenced,
            now,
            KT_BOUND,
            None,
        )
    };
    let state = |binding: &ExternalRoleBinding, seconds| {
        let now = at(seconds);
        binding.state(now, DurationMs::from_mins(1), now, now, KT_BOUND)
    };
    let checks = results.entry("H-RPL-12").or_default();
    checks.push(check(
        "signed monitor poll goes stale only after the polling bound",
        state(&binding, 61)? == BindingState::Live
            && state(&binding, 62)? == BindingState::ExternalStatusStale,
    ));
    // Revocation created at +100s, submitted at +200s. The external monitor cannot
    // extend a binding, and an unseen revocation does not change the earlier KT view.
    checks.push(check(
        "published but unseen revocation leaves the unexpired signature valid",
        count(&binding, at(150), at(150))? == 1 && count(&binding, at(86_401), at(86_401))? == 0,
    ));
    binding.revoke_by_openpgp(CERT, REVOCATION, at(200), at(200))?;
    checks.push(check(
        "submitted evidence preserves earlier statements and marks the compromise interval",
        binding.statement_is_suspect(at(150))
            && count(&binding, at(150), at(201))? == 0
            && count(&binding, at(30), at(201))? == 1,
    ));
    checks.push(check(
        "KT order rejects a predated signature sequenced after revocation",
        state(&binding, 201)? == BindingState::Revoked && count(&binding, at(201), at(201))? == 0,
    ));
    Ok(())
}
