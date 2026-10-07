//! OPAQUE through the adopted `opaque-ke` 3.0, for exactly the two §4.11 uses: a human's sign-in
//! to a bridge or gateway web session, and passphrase-based retrieval of an encrypted backup.
//! The server never sees the passphrase and a network attacker cannot test guesses offline;
//! whoever holds the server record can (§4.11). Which uses are permitted is enforced by the
//! callers; broker authentication never uses OPAQUE.
//!
//! `opaque-ke` 3.0 implements draft-irtf-cfrg-opaque-16, not the final RFC 9807, so
//! interoperability with RFC 9807 implementations is not claimed.
//!
//! Suite: ristretto255 OPRF and key exchange group, 3DH, and Argon2id at the §3.9 default cost
//! (256 MiB, 3 passes) as the key-stretching function, run in zeroized working memory (the
//! library's own Argon2 adapter uses a weaker default cost and leaves its memory unwiped).
//!
//! Messages travel as bytes; protocol state stays in memory in the typed state values. The
//! client's export key (for example, to unwrap a retrieved backup) and both sides' session keys
//! are 64-byte zeroizing secrets.

use chacha20poly1305::aead::generic_array::{ArrayLength, GenericArray};
use opaque_ke::errors::InternalError;
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    Ristretto255, ServerLogin, ServerLoginStartParameters, ServerRegistration, ServerSetup,
};
use zeroize::Zeroizing;

use crate::{Argon2Params, CryptoError, Passphrase, Rng};

struct Suite;

impl opaque_ke::CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeGroup = Ristretto255;
    type KeyExchange = opaque_ke::key_exchange::tripledh::TripleDh;
    type Ksf = Stretching;
}

/// The key-stretching function: Argon2id at [`Argon2Params::DEFAULT`] with the all-zero 16-byte
/// salt, as `opaque-ke`'s own Argon2 adapter computes it, but in zeroized working memory.
#[derive(Default)]
struct Stretching;

impl opaque_ke::ksf::Ksf for Stretching {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        let mut output = GenericArray::default();
        Argon2Params::DEFAULT
            .stretch(&input, &[0; 16], &mut output)
            .map_err(|_| InternalError::KsfError)?;
        Ok(output)
    }
}

/// A 64-byte OPAQUE output secret (session key or export key).
pub type OpaqueSecret = Zeroizing<[u8; 64]>;

fn secret(output: &[u8]) -> Result<OpaqueSecret, CryptoError> {
    let mut out = Zeroizing::new([0u8; 64]);
    if output.len() != 64 {
        return Err(CryptoError::InvalidLength);
    }
    out.copy_from_slice(output);
    Ok(out)
}

/// The server's long-term OPAQUE setup (OPRF seed and key-exchange key pair). Secret: no
/// `Debug` or serialization; persist it with [`to_bytes`](Self::to_bytes).
pub struct OpaqueServerSetup(ServerSetup<Suite>);

impl OpaqueServerSetup {
    /// A fresh server setup.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut rng = rng;
        OpaqueServerSetup(ServerSetup::new(&mut rng))
    }

    /// The setup's bytes, for sealed storage.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.serialize().to_vec())
    }

    /// Restore a setup from [`to_bytes`](Self::to_bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        ServerSetup::deserialize(bytes)
            .map(OpaqueServerSetup)
            .map_err(|_| CryptoError::Malformed)
    }

    /// Registration step 2 (server): answer a client's registration request for the account
    /// named `credential_id`.
    pub fn registration_response(
        &self,
        request: &[u8],
        credential_id: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let request =
            RegistrationRequest::deserialize(request).map_err(|_| CryptoError::Malformed)?;
        let result = ServerRegistration::<Suite>::start(&self.0, request, credential_id)
            .map_err(|_| CryptoError::Malformed)?;
        Ok(result.message.serialize().to_vec())
    }

    /// Login step 2 (server): answer a credential request. With no `record` (unknown account)
    /// the response's bytes are indistinguishable from a real one and login fails at the client;
    /// `opaque-ke` 3.0 builds that dummy response only on this path, so its timing can differ.
    pub fn login_start(
        &self,
        rng: &mut dyn Rng,
        record: Option<&OpaqueRecord>,
        request: &[u8],
        credential_id: &[u8],
    ) -> Result<(OpaqueServerLogin, Vec<u8>), CryptoError> {
        let mut rng = rng;
        let request =
            CredentialRequest::deserialize(request).map_err(|_| CryptoError::Malformed)?;
        let record = record.map(|record| record.0.clone());
        let result = ServerLogin::start(
            &mut rng,
            &self.0,
            record,
            request,
            credential_id,
            ServerLoginStartParameters::default(),
        )
        .map_err(|_| CryptoError::Malformed)?;
        Ok((
            OpaqueServerLogin(result.state),
            result.message.serialize().to_vec(),
        ))
    }
}

/// The server-held OPAQUE record for one account (the "password file"). Not a passphrase
/// verifier: it cannot be checked by receiving the passphrase, but its holder can test guesses
/// offline. It holds the account's masking key, so it is secret: no `Debug`, `Clone` or
/// serialization; persist it with [`to_bytes`](Self::to_bytes).
pub struct OpaqueRecord(ServerRegistration<Suite>);

impl OpaqueRecord {
    /// Registration step 4 (server): store the client's upload as the account's record.
    pub fn from_upload(upload: &[u8]) -> Result<Self, CryptoError> {
        let upload =
            RegistrationUpload::<Suite>::deserialize(upload).map_err(|_| CryptoError::Malformed)?;
        Ok(OpaqueRecord(ServerRegistration::finish(upload)))
    }

    /// The record's bytes, for sealed storage.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.serialize().to_vec())
    }

    /// Restore a record from [`to_bytes`](Self::to_bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        ServerRegistration::deserialize(bytes)
            .map(OpaqueRecord)
            .map_err(|_| CryptoError::Malformed)
    }
}

/// Client registration state between steps 1 and 3.
pub struct OpaqueClientRegistration(ClientRegistration<Suite>);

impl OpaqueClientRegistration {
    /// Registration step 1 (client): blind the passphrase; send the returned request.
    pub fn start(
        rng: &mut dyn Rng,
        passphrase: &Passphrase,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let mut rng = rng;
        let result = ClientRegistration::start(&mut rng, passphrase.as_bytes())
            .map_err(|_| CryptoError::Malformed)?;
        Ok((
            OpaqueClientRegistration(result.state),
            result.message.serialize().to_vec(),
        ))
    }

    /// Registration step 3 (client): finish with the server's response. Returns the upload to
    /// send and the export key.
    pub fn finish(
        self,
        rng: &mut dyn Rng,
        passphrase: &Passphrase,
        response: &[u8],
    ) -> Result<(Vec<u8>, OpaqueSecret), CryptoError> {
        let mut rng = rng;
        let response =
            RegistrationResponse::deserialize(response).map_err(|_| CryptoError::Malformed)?;
        let result = self
            .0
            .finish(
                &mut rng,
                passphrase.as_bytes(),
                response,
                ClientRegistrationFinishParameters::default(),
            )
            .map_err(|_| CryptoError::VerificationFailed)?;
        Ok((
            result.message.serialize().to_vec(),
            secret(&result.export_key)?,
        ))
    }
}

/// Client login state between steps 1 and 3.
pub struct OpaqueClientLogin(ClientLogin<Suite>);

impl OpaqueClientLogin {
    /// Login step 1 (client): send the returned credential request.
    pub fn start(
        rng: &mut dyn Rng,
        passphrase: &Passphrase,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let mut rng = rng;
        let result = ClientLogin::start(&mut rng, passphrase.as_bytes())
            .map_err(|_| CryptoError::Malformed)?;
        Ok((
            OpaqueClientLogin(result.state),
            result.message.serialize().to_vec(),
        ))
    }

    /// Login step 3 (client): finish with the server's response. Fails with
    /// [`CryptoError::VerificationFailed`] on a wrong passphrase or unknown account. Returns the
    /// finalization to send, the session key and the export key.
    pub fn finish(
        self,
        passphrase: &Passphrase,
        response: &[u8],
    ) -> Result<(Vec<u8>, OpaqueSecret, OpaqueSecret), CryptoError> {
        let response =
            CredentialResponse::deserialize(response).map_err(|_| CryptoError::Malformed)?;
        let result = self
            .0
            .finish(
                passphrase.as_bytes(),
                response,
                ClientLoginFinishParameters::default(),
            )
            .map_err(|_| CryptoError::VerificationFailed)?;
        Ok((
            result.message.serialize().to_vec(),
            secret(&result.session_key)?,
            secret(&result.export_key)?,
        ))
    }
}

/// Server login state between steps 2 and 4.
pub struct OpaqueServerLogin(ServerLogin<Suite>);

impl OpaqueServerLogin {
    /// Login step 4 (server): check the client's finalization; returns the session key.
    pub fn finish(self, finalization: &[u8]) -> Result<OpaqueSecret, CryptoError> {
        let finalization = CredentialFinalization::deserialize(finalization)
            .map_err(|_| CryptoError::Malformed)?;
        let result = self
            .0
            .finish(finalization)
            .map_err(|_| CryptoError::VerificationFailed)?;
        secret(&result.session_key)
    }
}
