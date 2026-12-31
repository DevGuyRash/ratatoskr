//! A passkey on a software authenticator (PRD §4.2, §4.11), for the org whose identity authority
//! verifies assertions made at [`ORIGIN`].
#![allow(dead_code)]

/// The WebAuthn relying party the org's identity authority is configured with.
pub const RP_ID: &str = "example.org";
pub const ORIGIN: &str = "https://example.org";
/// Authenticator-data flags: user present, user verified.
pub const PRESENT: u8 = 0x01;
pub const VERIFIED: u8 = 0x04;

/// A passkey on a software authenticator: an ES256 key, as a platform authenticator holds it.
pub struct Passkey {
    pub key: rcgen::KeyPair,
    pub credential_id: Vec<u8>,
}

impl Passkey {
    pub fn new() -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        Passkey {
            credential_id: rtk_crypto::sha256(key.public_key_raw()).to_vec(),
            key,
        }
    }

    /// Its public key in the COSE encoding the authenticator reports (CTAP2 canonical CBOR).
    pub fn cose_key(&self) -> Vec<u8> {
        let point = self.key.public_key_raw();
        [
            &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20][..],
            &point[1..33],
            &[0x22, 0x58, 0x20],
            &point[33..65],
        ]
        .concat()
    }

    /// The passkey as key material.
    pub fn material(&self) -> rtk_proto::KeyMaterial {
        rtk_proto::KeyMaterial::Passkey {
            credential_id: self.credential_id.clone(),
            cose_key: self.cose_key(),
        }
    }

    /// Its assertion over `challenge`, made at `origin` with authenticator-data `flags`.
    pub fn assert(
        &self,
        origin: &str,
        challenge: &[u8],
        flags: u8,
    ) -> rtk_proto::ControllerSignature {
        self.assert_for(RP_ID, origin, challenge, flags)
    }

    /// What it signs over `bytes` as a security key at this computer, for its PIN and a touch.
    pub fn touched(&self, bytes: &[u8]) -> rtk_proto::ControllerSignature {
        self.assert_for(
            rtk_identity::SECURITY_KEY_PARTY,
            rtk_identity::SECURITY_KEY_ORIGIN,
            &rtk_crypto::sha256(bytes),
            PRESENT | VERIFIED,
        )
    }

    /// [`Self::assert`] for the relying party `party`.
    pub fn assert_for(
        &self,
        party: &str,
        origin: &str,
        challenge: &[u8],
        flags: u8,
    ) -> rtk_proto::ControllerSignature {
        let authenticator_data = [
            rtk_crypto::sha256(party.as_bytes()).as_slice(),
            &[flags],
            &7u32.to_be_bytes(),
        ]
        .concat();
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
            data_encoding::BASE64URL_NOPAD.encode(challenge)
        )
        .into_bytes();
        let signature = rcgen::SigningKey::sign(
            &self.key,
            &[
                authenticator_data.as_slice(),
                &rtk_crypto::sha256(&client_data_json),
            ]
            .concat(),
        )
        .unwrap();
        rtk_proto::ControllerSignature::WebAuthn {
            authenticator_data,
            client_data_json,
            signature,
        }
    }

    /// Its user-verified assertion, made at the relying party's origin, over the digest of
    /// `value` under `class`: how a passkey signs a domain-separated statement (§4.11).
    pub fn sign<T: serde::Serialize>(
        &self,
        class: rtk_crypto::StatementClass,
        value: &T,
    ) -> rtk_proto::ControllerSignature {
        let challenge = rtk_crypto::sha256(&rtk_crypto::signed_bytes(class, value).unwrap());
        self.assert(ORIGIN, &challenge, PRESENT | VERIFIED)
    }

    /// The human's assertion over the first-device enrollment `proposal` shows, made at
    /// `origin` with authenticator-data `flags`.
    pub fn authenticate(
        &self,
        proposal: &rtk_proto::Proposal,
        origin: &str,
        flags: u8,
    ) -> rtk_identity::EnrollmentAuthentication {
        let rtk_sdk::TypedDecision::FirstDeviceEnrollment(decision) =
            rtk_codec::from_slice(&proposal.decision).unwrap()
        else {
            panic!("not a first-device enrollment");
        };
        let challenge = rtk_identity::FirstDeviceAuthentication {
            ticket: decision.ticket,
            principal: proposal.principal,
            device: decision.device,
            device_key: decision.device_key,
            controllers: decision.controllers.clone(),
            recovery_key: decision.recovery_key,
            proposal: proposal.id,
        }
        .challenge()
        .unwrap();
        rtk_identity::EnrollmentAuthentication {
            assertion: self.assert(origin, &challenge, flags),
            key: self.material(),
        }
    }
}
