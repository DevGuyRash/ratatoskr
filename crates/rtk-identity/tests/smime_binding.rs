#![cfg(feature = "smime")]
//! An S/MIME key bound to a principal (PRD §4.11): both keys sign, the key signs only mail, and the
//! binding ends no later than the certificate its signature was made with.
use rtk_crypto::{SeededRng, signed_bytes};
use rtk_identity::*;
use rtk_proto::{ControllerStatementBody, RoleBinding};
use rtk_testkit::smime::MailKey;
use rtk_types::{DurationMs, PrincipalId, Timestamp};
use serde::Serialize;

const ATTESTATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.identity-attestation",
    KeyClass::Controller,
);
#[derive(Clone, Serialize)]
struct AttestationBody<'a> {
    principal: PrincipalId,
    key: &'a KeyMaterial,
    validity_start: Timestamp,
    expiry: Timestamp,
    direction: &'static str,
}

struct Holder {
    controller: SigningKey,
    cosigner: SigningKey,
    set: ControllerSet,
    now: Timestamp,
}
impl Holder {
    fn new() -> Self {
        let mut rng = SeededRng::from_u64(811);
        let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
        let cosigner = SigningKey::generate(&mut rng, KeyClass::Controller);
        let set = ControllerSet::new(
            1,
            vec![
                KeyMaterial::Ed25519(controller.verifying_key()),
                KeyMaterial::Ed25519(cosigner.verifying_key()),
            ],
            1,
            1,
        )
        .unwrap();
        Self {
            controller,
            cosigner,
            set,
            now: rtk_env::Clock::now(&rtk_env::SystemClock),
        }
    }
    /// Bind `signer`'s key as `role` until `expiry`, naming `key`.
    fn bind(
        &self,
        signer: &MailKey,
        key: &KeyMaterial,
        role: BindingRole,
        expiry: Timestamp,
    ) -> Result<ExternalRoleBinding, IdentityError> {
        let principal = PrincipalId::from_bytes([50; 16]);
        let body = AttestationBody {
            principal,
            key,
            validity_start: self.now,
            expiry,
            direction: "controller-to-external",
        };
        let attestation = IdentityAttestation::from_signatures(
            principal,
            key.clone(),
            self.now,
            expiry,
            AttestationSignature::Ed25519(self.controller.sign(ATTESTATION, &body).unwrap()),
            AttestationSignature::Cms(
                signer.sign(
                    &signed_bytes(
                        ATTESTATION,
                        &AttestationBody {
                            direction: "external-to-controller",
                            ..body
                        },
                    )
                    .unwrap(),
                ),
            ),
            None,
        )?;
        let authorization = SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal,
                signed_at: self.now,
                body: ControllerStatementBody::RoleBinding(RoleBinding {
                    role,
                    key: key.clone(),
                    validity_start: self.now,
                    expiry,
                    status_sources: vec![],
                }),
            },
            &[&self.controller, &self.cosigner],
        )
        .unwrap();
        ExternalRoleBinding::new_verified_external(
            principal,
            role,
            attestation,
            &self.set,
            &[],
            &authorization,
            None,
            self.now,
            None,
            self.now,
            DurationMs::from_hours(1),
            None,
            None,
        )
    }
}

#[test]
fn an_smime_key_is_bound_to_mail_and_nothing_else() {
    let holder = Holder::new();
    let mail = MailKey::new("member@example.test");
    let key = KeyMaterial::X509 { spki: mail.spki() };
    let soon = holder.now.saturating_add(DurationMs::from_days(5));
    let binding = holder
        .bind(&mail, &key, BindingRole::MailSigning, soon)
        .unwrap();
    assert_eq!(binding.key(), &key);
    assert_eq!(binding.role(), BindingRole::MailSigning);
    // Mail is encrypted to it as well, under a binding of its own.
    let read = holder
        .bind(&mail, &key, BindingRole::MailEncryption, soon)
        .unwrap();
    assert_eq!(read.role(), BindingRole::MailEncryption);
    for role in [
        BindingRole::Controller,
        BindingRole::IdentityAttestation,
        BindingRole::RecoverySigner,
    ] {
        assert!(holder.bind(&mail, &key, role, soon).is_err(), "{role:?}");
    }
    // Another key's signature proves nothing about this one.
    let other = MailKey::new("member@example.test");
    assert_eq!(
        holder
            .bind(&other, &key, BindingRole::MailSigning, soon)
            .unwrap_err(),
        IdentityError::SignatureInvalid
    );
    // A separate certificate can hold the reading role for this same principal.
    let encryption = KeyMaterial::X509 { spki: other.spki() };
    let separate = holder
        .bind(&other, &encryption, BindingRole::MailEncryption, soon)
        .unwrap();
    assert_eq!(separate.key(), &encryption);
    assert_ne!(binding.key(), separate.key());
    assert_eq!(binding.role(), BindingRole::MailSigning);
    assert_eq!(separate.role(), BindingRole::MailEncryption);
    // The certificate lasts 20 days, and the binding no longer than that.
    assert_eq!(
        holder
            .bind(
                &mail,
                &key,
                BindingRole::MailSigning,
                holder.now.saturating_add(DurationMs::from_days(25))
            )
            .unwrap_err(),
        IdentityError::PolicyDenied
    );
    // A key that signs neither OpenPGP nor S/MIME signs no mail.
    let device = KeyMaterial::Ed25519(
        SigningKey::generate(&mut SeededRng::from_u64(5), KeyClass::Controller).verifying_key(),
    );
    assert!(
        holder
            .bind(&mail, &device, BindingRole::MailSigning, soon)
            .is_err()
    );
}
