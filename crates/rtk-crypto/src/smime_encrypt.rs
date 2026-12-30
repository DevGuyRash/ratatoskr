//! Mail encrypted to an S/MIME key (§17.6 "relay-sealed"): a CMS `AuthEnvelopedData` (RFC 5083) with
//! AES-256-GCM (RFC 5084), for one recipient.
//!
//! - An EC key (P-256, P-384 or P-521) takes ephemeral-static ECDH with the standard KDF and
//!   AES-256 key wrap (RFC 5753 §3.1, §7). An RSA key of at least 3072 bits takes RSAES-OAEP with
//!   SHA-256 (RFC 3560), never PKCS #1 v1.5.
//! - AES-GCM is what RFC 8551 §2.7.1.2 has a sender choose who does not know what the recipient's
//!   client can do. CBC is not offered: its ciphertext can be changed into something that sends its
//!   plaintext away when the mail is shown.
//!
//! A role binding names the key by its `SubjectPublicKeyInfo`; who issued the certificate is not
//! judged, as for signatures. The certificate gives the names the message calls its recipient by,
//! its validity period, and the uses its key is limited to.
use aws_lc_rs::{
    aead, agreement,
    key_wrap::{AES_256, KeyEncryptionKey, KeyWrap},
    rand::SystemRandom,
    rsa::{OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PublicEncryptingKey},
};
use cms::{
    cert::IssuerAndSerialNumber,
    content_info::{CmsVersion, ContentInfo},
    enveloped_data::{
        EncryptedContentInfo, KeyAgreeRecipientIdentifier, KeyAgreeRecipientInfo,
        KeyTransRecipientInfo, OriginatorIdentifierOrKey, OriginatorPublicKey,
        RecipientEncryptedKey, RecipientIdentifier, RecipientInfo, RecipientInfos,
    },
};
use der::{
    Any, Decode, Encode,
    asn1::{BitString, ObjectIdentifier, OctetString, SetOfVec},
};
use rtk_types::Timestamp;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::{Certificate, ext::pkix::KeyUsages, spki::AlgorithmIdentifierOwned};
use zeroize::Zeroizing;

use crate::smime::{
    EC, ID_DATA, P256, P384, P521, RSA, SHA_256, at, curve, large_enough, serves_mail,
};
use crate::{CryptoError, Rng};

/// Upper bound on a certificate we parse, as text.
const MAX_CERTIFICATE: usize = 64 * 1024;

const ID_AUTH_ENVELOPED_DATA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.23");
const AES_256_GCM: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.46");
const AES_256_WRAP: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.45");
const RSAES_OAEP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.7");
const MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
const ECDH_SHA_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.1.11.1");
const ECDH_SHA_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.1.11.2");
const ECDH_SHA_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.1.11.3");

/// RFC 5083 §2.1, without the optional fields.
#[derive(der::Sequence)]
struct AuthEnvelopedData {
    version: CmsVersion,
    recipients: RecipientInfos,
    content: EncryptedContentInfo,
    mac: OctetString,
}
/// RFC 5084 §3.2.
#[derive(der::Sequence)]
struct GcmParameters {
    nonce: OctetString,
    tag_length: u8,
}
/// RFC 5753 §7.2.
#[derive(der::Sequence)]
struct SharedInfo {
    key_info: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT")]
    key_bits: OctetString,
}
/// RFC 8017 §A.2.1, without the label, which is empty.
#[derive(der::Sequence)]
struct OaepParameters {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    hash: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT")]
    mask: AlgorithmIdentifierOwned,
}

/// Somebody's S/MIME certificate, checked to be one that mail can be encrypted to.
#[derive(Clone, Debug)]
pub struct SmimeRecipient {
    certificate: Certificate,
    not_after: Timestamp,
}

impl SmimeRecipient {
    /// Read a PEM certificate. Refused outside its validity period at `now`, for a key whose
    /// algorithm or size is not on the list above, and where the certificate limits its key to
    /// other uses. More than one certificate is refused: which one is meant would be a guess.
    pub fn from_pem(text: &str, now: Timestamp) -> Result<Self, CryptoError> {
        use rustls_pki_types::{CertificateDer, pem::PemObject};
        if text.len() > MAX_CERTIFICATE {
            return Err(CryptoError::Malformed);
        }
        let mut found = CertificateDer::pem_slice_iter(text.as_bytes());
        let (Some(Ok(der)), None) = (found.next(), found.next()) else {
            return Err(CryptoError::Malformed);
        };
        let certificate =
            Certificate::from_der(der.as_ref()).map_err(|_| CryptoError::Malformed)?;
        let tbs = &certificate.tbs_certificate;
        let key = &tbs.subject_public_key_info;
        let uses = match key.algorithm.oid {
            RSA if large_enough(key)? => KeyUsages::KeyEncipherment,
            EC if [P256, P384, P521].contains(&curve(key)?) => KeyUsages::KeyAgreement,
            _ => return Err(CryptoError::UnsupportedAlgorithm),
        };
        let not_after = at(&tbs.validity.not_after)?;
        if now < at(&tbs.validity.not_before)?
            || now >= not_after
            || !serves_mail(&certificate, &[uses])?
        {
            return Err(CryptoError::VerificationFailed);
        }
        Ok(Self {
            certificate,
            not_after,
        })
    }

    /// The key's DER `SubjectPublicKeyInfo`, by which a role binding names it.
    pub fn spki(&self) -> Result<Vec<u8>, CryptoError> {
        let key = &self.certificate.tbs_certificate.subject_public_key_info;
        key.to_der().map_err(|_| CryptoError::Malformed)
    }

    /// When the certificate stops being valid.
    pub fn not_after(&self) -> Timestamp {
        self.not_after
    }

    /// `content` as a DER `ContentInfo`, which only the holder of this key can read.
    pub fn encrypt(&self, content: &[u8], rng: &mut dyn Rng) -> Result<Vec<u8>, CryptoError> {
        let failed = |_| CryptoError::Malformed;
        let refused = |_| CryptoError::UnsupportedAlgorithm;
        let mut key = Zeroizing::new([0; 32]);
        rng.fill_bytes(&mut key[..]);
        // One message for each key, so one nonce is never used twice with it.
        let mut nonce = [0; 12];
        rng.fill_bytes(&mut nonce);
        let recipient = self.recipient(&key[..])?;
        let cipher = aead::UnboundKey::new(&aead::AES_256_GCM, &key[..]).map_err(refused)?;
        let mut sealed = content.to_vec();
        let tag = aead::LessSafeKey::new(cipher)
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::empty(),
                &mut sealed,
            )
            .map_err(refused)?;
        let gcm = GcmParameters {
            nonce: OctetString::new(nonce.to_vec()).map_err(failed)?,
            tag_length: 16,
        };
        let message = AuthEnvelopedData {
            version: CmsVersion::V0,
            recipients: RecipientInfos(SetOfVec::try_from(vec![recipient]).map_err(failed)?),
            content: EncryptedContentInfo {
                content_type: ID_DATA,
                content_enc_alg: algorithm(AES_256_GCM, Some(&gcm))?,
                encrypted_content: Some(OctetString::new(sealed).map_err(failed)?),
            },
            mac: OctetString::new(tag.as_ref()).map_err(failed)?,
        };
        ContentInfo {
            content_type: ID_AUTH_ENVELOPED_DATA,
            content: Any::encode_from(&message).map_err(failed)?,
        }
        .to_der()
        .map_err(failed)
    }

    fn recipient(&self, content_key: &[u8]) -> Result<RecipientInfo, CryptoError> {
        let failed = |_| CryptoError::Malformed;
        let refused = |_| CryptoError::UnsupportedAlgorithm;
        let tbs = &self.certificate.tbs_certificate;
        let public = &tbs.subject_public_key_info;
        let named = IssuerAndSerialNumber {
            issuer: tbs.issuer.clone(),
            serial_number: tbs.serial_number.clone(),
        };
        if public.algorithm.oid == RSA {
            let rsa =
                PublicEncryptingKey::from_der(&self.spki()?).map_err(|_| CryptoError::Malformed)?;
            let rsa = OaepPublicEncryptingKey::new(rsa).map_err(refused)?;
            let mut wrapped = vec![0; rsa.ciphertext_size()];
            let wrapped = rsa
                .encrypt(&OAEP_SHA256_MGF1SHA256, content_key, &mut wrapped, None)
                .map_err(refused)?;
            let hash = || algorithm::<Any>(SHA_256, Some(&Any::null()));
            let oaep = OaepParameters {
                hash: hash()?,
                mask: algorithm(MGF1, Some(&hash()?))?,
            };
            return Ok(RecipientInfo::Ktri(KeyTransRecipientInfo {
                version: CmsVersion::V0,
                rid: RecipientIdentifier::IssuerAndSerialNumber(named),
                key_enc_alg: algorithm(RSAES_OAEP, Some(&oaep))?,
                enc_key: OctetString::new(&*wrapped).map_err(failed)?,
            }));
        }
        let (exchange, scheme) = match curve(public)? {
            P256 => (&agreement::ECDH_P256, ECDH_SHA_256),
            P384 => (&agreement::ECDH_P384, ECDH_SHA_384),
            P521 => (&agreement::ECDH_P521, ECDH_SHA_512),
            _ => return Err(CryptoError::UnsupportedAlgorithm),
        };
        let theirs = public
            .subject_public_key
            .as_bytes()
            .ok_or(CryptoError::Malformed)?;
        let ours = agreement::EphemeralPrivateKey::generate(exchange, &SystemRandom::new())
            .map_err(refused)?;
        let shown = ours.compute_public_key().map_err(refused)?;
        let wrap = algorithm::<Any>(AES_256_WRAP, None)?;
        let info = SharedInfo {
            key_info: wrap.clone(),
            key_bits: OctetString::new(256u32.to_be_bytes().to_vec()).map_err(failed)?,
        }
        .to_der()
        .map_err(failed)?;
        let key = agreement::agree_ephemeral(
            ours,
            agreement::UnparsedPublicKey::new(exchange, theirs),
            CryptoError::VerificationFailed,
            |secret| Ok(derived(scheme, secret, &info)),
        )?;
        let mut wrapped = vec![0; content_key.len() + 8];
        let wrapped = KeyEncryptionKey::new(&AES_256, &key[..])
            .and_then(|key| key.wrap(content_key, &mut wrapped))
            .map_err(refused)?;
        Ok(RecipientInfo::Kari(KeyAgreeRecipientInfo {
            version: CmsVersion::V3,
            originator: OriginatorIdentifierOrKey::OriginatorKey(OriginatorPublicKey {
                algorithm: public.algorithm.clone(),
                public_key: BitString::from_bytes(shown.as_ref()).map_err(failed)?,
            }),
            ukm: None,
            key_enc_alg: algorithm(scheme, Some(&wrap))?,
            recipient_enc_keys: vec![RecipientEncryptedKey {
                rid: KeyAgreeRecipientIdentifier::IssuerAndSerialNumber(named),
                enc_key: OctetString::new(&*wrapped).map_err(failed)?,
            }],
        }))
    }
}

/// The X9.63 key derivation of `scheme` (RFC 5753 §7.2). One round gives at least the 32 bytes
/// taken.
fn derived(scheme: ObjectIdentifier, secret: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    fn round<D: Digest>(secret: &[u8], info: &[u8]) -> Zeroizing<Vec<u8>> {
        let round = D::new()
            .chain_update(secret)
            .chain_update(1u32.to_be_bytes())
            .chain_update(info);
        Zeroizing::new(round.finalize().to_vec())
    }
    let long = match scheme {
        ECDH_SHA_384 => round::<Sha384>(secret, info),
        ECDH_SHA_512 => round::<Sha512>(secret, info),
        _ => round::<Sha256>(secret, info),
    };
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&long[..32]);
    key
}

fn algorithm<T: der::EncodeValue + der::Tagged>(
    oid: ObjectIdentifier,
    parameters: Option<&T>,
) -> Result<AlgorithmIdentifierOwned, CryptoError> {
    Ok(AlgorithmIdentifierOwned {
        oid,
        parameters: parameters
            .map(Any::encode_from)
            .transpose()
            .map_err(|_| CryptoError::Malformed)?,
    })
}
