//! Passkeys (WebAuthn) as authenticators of a human (§4.2, §4.11): an authenticator's assertion
//! for a relying party, verified with the adopted `passkey-auth` implementation. Ratatoskr
//! writes no WebAuthn parsing or verification of its own.
//!
//! `passkey-auth` checks the client data's type (`webauthn.get`), its challenge and its exact
//! origin, the relying-party ID hash, the user-presence and user-verification flags in the
//! signed authenticator data, the COSE key, and the ECDSA signature over the authenticator data
//! and the client data's hash. What this wrapper adds (§4.11, spec 02 rule 175):
//! - the profile's allowed list: ES256 keys, in the canonical CTAP2 COSE encoding, only. The
//!   implementation also accepts Ed25519 keys and verifies them with the permissive equation,
//!   under which a small-order key accepts a signature anyone can make;
//! - a complete authenticator-data envelope (W3C WebAuthn §6.1): the implementation checks the
//!   extension data only when bytes follow the fixed part, so authenticator data that sets the
//!   extension-data flag and carries none would pass it. The wrapper refuses that, trailing
//!   bytes after the fixed part or the extension map, and attested credential data, which an
//!   assertion never carries (§6.3.3), before delegating;
//! - user verification is always required, as for authenticating a human to the identity
//!   authority;
//! - the relying party is a bare domain name, and its origin an exact `https` origin on that
//!   domain or a subdomain of it (`http://localhost` for a relying party `localhost`).
//!
//! The implementation does not check the client data's `crossOrigin` and `topOrigin`: the pages
//! that run a ceremony for the relying party must not be framed by other origins. Signature
//! counters are not tracked: each assertion is over a challenge that names the one decision it
//! authenticates.

use crate::CryptoError;

/// Whom the credentials that Ratatoskr's own programs make on a security key are for. It is no
/// domain name anybody can hold, so no web site can ask a key for a signature under it.
pub const SECURITY_KEY_PARTY: &str = "ratatoskr.controller";
/// The origin those programs name in the client data.
pub const SECURITY_KEY_ORIGIN: &str = "https://ratatoskr.controller";

/// The canonical CTAP2 encoding of an ES256 COSE key (RFC 9053 EC2, P-256, alg -7): a map of
/// `kty: 2, alg: -7, crv: 1, x: <32 bytes>, y: <32 bytes>` in this key order.
const ES256_PREFIX: [u8; 10] = [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
const ES256_Y: [u8; 3] = [0x22, 0x58, 0x20];
const ES256_LEN: usize = ES256_PREFIX.len() + 32 + ES256_Y.len() + 32;

/// ES256 as COSE names it.
const ES256: i64 = -7;

/// Upper bound on any assertion input this wrapper passes on.
const MAX_INPUT: usize = 64 * 1024;

/// The fixed part of authenticator data: the RP ID hash, the flags and the signature counter.
const FIXED: usize = 37;
/// Where the flags are in it, after the 32-byte RP ID hash.
const FLAGS: usize = 32;
/// Authenticator-data flags (W3C WebAuthn §6.1): attested credential data included, extension
/// data included.
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;
/// How deeply an extension map may nest.
const EXTENSION_DEPTH: usize = 16;

/// A WebAuthn relying party: the RP ID authenticators sign for and the exact origin its
/// ceremonies run on.
pub struct WebAuthnRelyingParty {
    rp_id: String,
    origin: String,
    verifier: passkey_auth::Webauthn,
}

impl std::fmt::Debug for WebAuthnRelyingParty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebAuthnRelyingParty")
            .field("rp_id", &self.rp_id)
            .field("origin", &self.origin)
            .finish()
    }
}

/// The options of a browser's `navigator.credentials.create()` call.
#[derive(Debug, serde::Serialize)]
#[serde(transparent)]
pub struct PasskeyOptions(passkey_auth::RegistrationChallenge);

/// A passkey being made: the challenge its answer has to carry.
#[derive(Debug)]
pub struct PasskeyRegistration(passkey_auth::RegistrationState);

impl WebAuthnRelyingParty {
    /// The relying party `rp_id`, a domain name, whose ceremonies run on `origin`. Refused as
    /// `malformed` unless `origin` is an exact `https` origin whose host is `rp_id` or a
    /// subdomain of it (`http://localhost` with an optional port for `localhost`).
    pub fn new(rp_id: &str, origin: &str) -> Result<Self, CryptoError> {
        let domain = |name: &str| {
            !name.is_empty()
                && name.len() <= 253
                && name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label.bytes().all(|byte| {
                            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                        })
                })
        };
        if !domain(rp_id) {
            return Err(CryptoError::Malformed);
        }
        let url = url::Url::parse(origin).map_err(|_| CryptoError::Malformed)?;
        let host = url.host_str().ok_or(CryptoError::Malformed)?;
        let on_domain = host == rp_id || host.ends_with(&format!(".{rp_id}"));
        let scheme = match url.scheme() {
            "https" => true,
            "http" => rp_id == "localhost",
            _ => false,
        };
        if !scheme || !on_domain || url.origin().ascii_serialization() != origin {
            return Err(CryptoError::Malformed);
        }
        Ok(WebAuthnRelyingParty {
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            verifier: passkey_auth::Webauthn::new(rp_id, rp_id, origin)
                .require_user_verification(true)
                .authenticator_attachment(passkey_auth::Attachment::Any)
                .strict_base64(true),
        })
    }

    /// The relying-party ID.
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// The origin its ceremonies run on.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Begin making a passkey for a person: the options for the browser's
    /// `navigator.credentials.create()`, with binary fields in unpadded base64url, and what
    /// [`Self::finish_registration`] checks the answer against. Platform authenticators and
    /// security keys both qualify, with an ES256 key only.
    pub fn start_registration(
        &self,
        user: &[u8],
        name: &str,
    ) -> (PasskeyOptions, PasskeyRegistration) {
        let (mut options, mut state) = self.verifier.start_registration(user, name, name, &[]);
        // The decision's own expiry bounds how long a person may take (§20.1), not this check.
        state.created_at = 0;
        options.pub_key_cred_params.retain(|kind| kind.alg == ES256);
        (PasskeyOptions(options), PasskeyRegistration(state))
    }

    /// The credential ID and COSE key of the passkey a browser made, from its attestation object
    /// and client data in unpadded base64url. Who made the authenticator is not established
    /// (§4.11): the attestation is not asked for.
    pub fn finish_registration(
        &self,
        registration: &PasskeyRegistration,
        credential_id: &str,
        attestation_object: &str,
        client_data_json: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        if [credential_id, attestation_object, client_data_json]
            .iter()
            .any(|input| input.is_empty() || input.len() > MAX_INPUT)
        {
            return Err(CryptoError::Malformed);
        }
        let made = self
            .verifier
            .finish_registration(
                &registration.0,
                &passkey_auth::RegistrationResponse {
                    id: credential_id.to_owned(),
                    transports: Vec::new(),
                    attestation_object: attestation_object.to_owned(),
                    client_data_json: client_data_json.to_owned(),
                },
            )
            .map_err(|_| CryptoError::VerificationFailed)?;
        if !es256(made.public_key_cose.as_bytes()) {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        Ok((made.id.0, made.public_key_cose.0))
    }

    /// Verify an assertion of the passkey `credential_id` with the COSE public key `cose_key`
    /// over `challenge`: `signature` over `authenticator_data` and the hash of
    /// `client_data_json`, made with user presence and user verification. Authenticator data
    /// that is not a complete assertion envelope is `Malformed`; a key off the allowed list is
    /// `UnsupportedAlgorithm`; anything else that does not verify is `VerificationFailed`, with
    /// no more detail.
    pub fn verify_assertion(
        &self,
        credential_id: &[u8],
        cose_key: &[u8],
        challenge: &[u8],
        authenticator_data: &[u8],
        client_data_json: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if [
            credential_id,
            challenge,
            authenticator_data,
            client_data_json,
            signature,
        ]
        .iter()
        .any(|input| input.is_empty() || input.len() > MAX_INPUT)
        {
            return Err(CryptoError::Malformed);
        }
        if !complete_envelope(authenticator_data) {
            return Err(CryptoError::Malformed);
        }
        if !es256(cose_key) {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        let encode = |bytes: &[u8]| data_encoding::BASE64URL_NOPAD.encode(bytes);
        let id = passkey_auth::CredentialId(credential_id.to_vec());
        // The challenge is the caller's own: no ceremony state is kept here and no clock is
        // read (`created_at` 0 leaves the implementation's age check out).
        let state = passkey_auth::AuthenticationState {
            challenge: passkey_auth::Challenge(challenge.to_vec()),
            allow_credentials: vec![id.clone()],
            created_at: 0,
            user_handle: None,
        };
        let response = passkey_auth::AuthenticationResponse {
            id: encode(credential_id),
            authenticator_data: encode(authenticator_data),
            signature: encode(signature),
            client_data_json: encode(client_data_json),
            user_handle: None,
        };
        let credential = passkey_auth::PasskeyCredential {
            id,
            public_key_cose: passkey_auth::CosePublicKey(cose_key.to_vec()),
            counter: 0,
            transports: Vec::new(),
            aaguid: [0; 16],
        };
        self.verifier
            .finish_authentication(&state, &response, &credential)
            .map(|_| ())
            .map_err(|_| CryptoError::VerificationFailed)
    }
}

/// Whether `authenticator_data` is a complete assertion envelope (W3C WebAuthn §6.1, §6.3.3):
/// the fixed part with no attested credential data, followed, when the extension-data flag is
/// set, by exactly one CBOR map that runs to its end, and by nothing when it is clear. The map
/// is read with the CBOR implementation the adopted verifier uses, never parsed here.
fn complete_envelope(authenticator_data: &[u8]) -> bool {
    let Some((fixed, rest)) = authenticator_data.split_at_checked(FIXED) else {
        return false;
    };
    let flags = fixed[FLAGS];
    if flags & FLAG_AT != 0 {
        return false;
    }
    if flags & FLAG_ED == 0 {
        return rest.is_empty();
    }
    let mut reader = std::io::Cursor::new(rest);
    matches!(
        ciborium::de::from_reader_with_recursion_limit::<ciborium::value::Value, _>(
            &mut reader,
            EXTENSION_DEPTH,
        ),
        Ok(ciborium::value::Value::Map(_))
    ) && usize::try_from(reader.position()).is_ok_and(|read| read == rest.len())
}

/// Whether `cose_key` is an ES256 key in the canonical CTAP2 COSE encoding.
fn es256(cose_key: &[u8]) -> bool {
    cose_key.len() == ES256_LEN
        && cose_key.starts_with(&ES256_PREFIX)
        && cose_key[ES256_PREFIX.len() + 32..ES256_PREFIX.len() + 32 + ES256_Y.len()] == ES256_Y
}
