//! S/MIME keys as external signers (§4.11, §17.6): a detached CMS signature (RFC 5652, RFC 8551),
//! parsed with the adopted `cms` crate and verified with the adopted `rustls-webpki`.
//!
//! A role binding names the exact signing key by its `SubjectPublicKeyInfo`. Verification
//! establishes exactly the §4.11 properties and nothing else:
//! - the message has one signer, whose certificate it carries, and the signature is valid over the
//!   content: over the signed attributes, which name the content's digest and the plain data type;
//! - the key's algorithm and size are on the allowed list, the one OpenPGP keys answer to
//!   (Ed25519; ECDSA on P-256, P-384 or P-521; RSA of at least 3072 bits);
//! - the certificate is in its validity period and is not limited to a use other than signing mail.
//!
//! **Who issued the certificate is not judged.** A certification authority's statement about a
//! person is advisory, like a third party's OpenPGP certification: what ties the key to a principal
//! is the live two-way role binding, which the caller checks. Revocation by the issuer is not
//! consulted either; a binding ends by its expiry or a Ratatoskr revocation.
use cms::{
    cert::CertificateChoices,
    content_info::ContentInfo,
    signed_data::{SignedData, SignerIdentifier, SignerInfo},
};
use der::{Decode, Encode, asn1::ObjectIdentifier};
use rtk_types::Timestamp;
use serde::Serialize;
use sha2::{Digest, Sha256, Sha384, Sha512};
use webpki::aws_lc_rs as algorithms;
use x509_cert::{
    Certificate,
    ext::pkix::{ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectKeyIdentifier},
    spki::SubjectPublicKeyInfoOwned,
};

use crate::{CryptoError, StatementClass, signed_bytes};

/// Upper bound on a signature we parse, its certificates included.
const MAX_SIGNATURE: usize = 256 * 1024;
/// Deepest nesting read; a certificate's names and extensions stay well inside it.
const MAX_DEPTH: usize = 32;
/// Smallest RSA modulus accepted, in bits: the one OpenPGP signing keys answer to.
const MIN_RSA_BITS: usize = 3072;

pub(crate) const ID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
pub(crate) const SHA_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
pub(crate) const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
pub(crate) const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
pub(crate) const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
pub(crate) const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
pub(crate) const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const EMAIL_PROTECTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.4");
const ANY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");

/// Who a valid S/MIME signature is by: a key, never a person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmimeSigner {
    /// The signing key's DER `SubjectPublicKeyInfo`.
    pub spki: Vec<u8>,
    /// When its certificate stops being valid.
    pub not_after: Timestamp,
    /// When the signer says it signed (RFC 5652 §11.3), covered by the signature. A signature
    /// without it says nothing about its age.
    pub signed_at: Option<Timestamp>,
}

/// Verify a detached CMS signature over `content` as mail carries it (`application/pkcs7-signature`).
pub fn verify_smime_detached(
    content: &[u8],
    signature: &[u8],
    now: Timestamp,
) -> Result<SmimeSigner, CryptoError> {
    if signature.len() > MAX_SIGNATURE {
        return Err(CryptoError::Malformed);
    }
    let malformed = |_| CryptoError::Malformed;
    let der = definite(signature)?;
    let info = ContentInfo::from_der(&der).map_err(malformed)?;
    if info.content_type != ID_SIGNED_DATA {
        return Err(CryptoError::Malformed);
    }
    let signed: SignedData = info.content.decode_as().map_err(malformed)?;
    // Detached: content inside the signature would be a second message, and which of the two was
    // read would be the reader's choice.
    if signed.encap_content_info.econtent_type != ID_DATA
        || signed.encap_content_info.econtent.is_some()
    {
        return Err(CryptoError::Malformed);
    }
    let [signer] = signed.signer_infos.0.as_slice() else {
        return Err(CryptoError::Malformed);
    };
    let certificate = signed
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(certificate) => Some(certificate),
            CertificateChoices::Other(_) => None,
        })
        .find(|certificate| names(&signer.sid, certificate))
        .ok_or(CryptoError::VerificationFailed)?;
    let validity = &certificate.tbs_certificate.validity;
    let not_after = at(&validity.not_after)?;
    if now < at(&validity.not_before)? || now > not_after || !signs_mail(certificate)? {
        return Err(CryptoError::VerificationFailed);
    }
    let message = signed_message(signer, content)?;
    let signed_at = match &signer.signed_attrs {
        Some(attributes) => {
            let mut times = attributes
                .iter()
                .filter(|attribute| attribute.oid == SIGNING_TIME);
            match (times.next(), times.next()) {
                (None, _) => None,
                (Some(time), None) if time.values.len() == 1 => {
                    let time = time.values.get(0).ok_or(CryptoError::Malformed)?;
                    let time = time.to_der().map_err(malformed)?;
                    let time = x509_cert::time::Time::from_der(&time).map_err(malformed)?;
                    Some(at(&time)?)
                }
                // Two times would let two readers disagree about its age.
                _ => return Err(CryptoError::Malformed),
            }
        }
        None => None,
    };
    let encoded = certificate.to_der().map_err(malformed)?;
    let encoded = rustls_pki_types::CertificateDer::from(encoded);
    let key = webpki::EndEntityCert::try_from(&encoded).map_err(|_| CryptoError::Malformed)?;
    key.verify_signature(
        algorithm(signer, certificate)?,
        &message,
        signer.signature.as_bytes(),
    )
    .map_err(|_| CryptoError::VerificationFailed)?;
    Ok(SmimeSigner {
        spki: certificate
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(malformed)?,
        not_after,
        signed_at,
    })
}

/// Verify a detached CMS signature by the key `spki` over `value` as a statement of `class`.
pub fn verify_smime_statement<T: Serialize + ?Sized>(
    spki: &[u8],
    class: StatementClass,
    value: &T,
    signature: &[u8],
    now: Timestamp,
) -> Result<SmimeSigner, CryptoError> {
    let signer = verify_smime_detached(&signed_bytes(class, value)?, signature, now)?;
    if signer.spki == spki {
        Ok(signer)
    } else {
        Err(CryptoError::VerificationFailed)
    }
}

/// The time a certificate or a signature names.
pub(crate) fn at(time: &x509_cert::time::Time) -> Result<Timestamp, CryptoError> {
    u64::try_from(time.to_unix_duration().as_millis())
        .map(Timestamp::from_millis)
        .map_err(|_| CryptoError::Malformed)
}

fn names(sid: &SignerIdentifier, certificate: &Certificate) -> bool {
    let tbs = &certificate.tbs_certificate;
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            id.issuer == tbs.issuer && id.serial_number == tbs.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(id) => tbs
            .get::<SubjectKeyIdentifier>()
            .is_ok_and(|found| found.is_some_and(|(_, found)| found == *id)),
    }
}

/// A certificate that limits its key says so for signing and for mail (RFC 8551 §4.4).
fn signs_mail(certificate: &Certificate) -> Result<bool, CryptoError> {
    let signs = [KeyUsages::DigitalSignature, KeyUsages::NonRepudiation];
    serves_mail(certificate, &signs)
}

/// Whether `certificate` lets its key be used for mail, and for one of `uses`. One that states no
/// limit lets it be used for anything.
pub(crate) fn serves_mail(
    certificate: &Certificate,
    uses: &[KeyUsages],
) -> Result<bool, CryptoError> {
    let tbs = &certificate.tbs_certificate;
    let usage = tbs.get::<KeyUsage>().map_err(|_| CryptoError::Malformed)?;
    let extended = tbs
        .get::<ExtendedKeyUsage>()
        .map_err(|_| CryptoError::Malformed)?;
    Ok(
        usage.is_none_or(|(_, usage)| uses.iter().any(|one| usage.0.contains(*one)))
            && extended.is_none_or(|(_, extended)| {
                extended
                    .0
                    .iter()
                    .any(|purpose| *purpose == EMAIL_PROTECTION || *purpose == ANY_USAGE)
            }),
    )
}

/// The bytes the signature covers: the signed attributes, once they are found to name this
/// content, or the content itself where there are none (RFC 5652 §5.4).
fn signed_message(signer: &SignerInfo, content: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let Some(attributes) = &signer.signed_attrs else {
        return Ok(content.to_vec());
    };
    let digest = match signer.digest_alg.oid {
        SHA_256 => Sha256::digest(content).to_vec(),
        SHA_384 => Sha384::digest(content).to_vec(),
        SHA_512 => Sha512::digest(content).to_vec(),
        _ => return Err(CryptoError::UnsupportedAlgorithm),
    };
    // Each attribute appears once with one value; a second one would let two readers disagree.
    let single = |oid: ObjectIdentifier| {
        let mut found = attributes.iter().filter(|attribute| attribute.oid == oid);
        match (found.next(), found.next()) {
            (Some(attribute), None) if attribute.values.len() == 1 => attribute.values.get(0),
            _ => None,
        }
        .ok_or(CryptoError::VerificationFailed)
    };
    let content_type: ObjectIdentifier = single(CONTENT_TYPE)?
        .decode_as()
        .map_err(|_| CryptoError::Malformed)?;
    let named: der::asn1::OctetString = single(MESSAGE_DIGEST)?
        .decode_as()
        .map_err(|_| CryptoError::Malformed)?;
    if content_type != ID_DATA || named.as_bytes() != digest {
        return Err(CryptoError::VerificationFailed);
    }
    // The signature covers the attributes as a SET, not under the tag that carries them.
    attributes.to_der().map_err(|_| CryptoError::Malformed)
}

/// The verification algorithm for the certificate's key and the digest the signer used. A signature
/// algorithm that names another digest than the signer declares is refused.
fn algorithm(
    signer: &SignerInfo,
    certificate: &Certificate,
) -> Result<&'static dyn rustls_pki_types::SignatureVerificationAlgorithm, CryptoError> {
    let key = &certificate.tbs_certificate.subject_public_key_info;
    let digest = signer.digest_alg.oid;
    let declared = signer.signature_algorithm.oid.to_string();
    // The signature algorithm is the key's own (RSA mail often says only that) or one naming the
    // same digest.
    let consistent = |sha256: &str, sha384: &str, sha512: &str| {
        declared
            == match digest {
                SHA_256 => sha256,
                SHA_384 => sha384,
                SHA_512 => sha512,
                _ => return false,
            }
    };
    let refused = Err(CryptoError::UnsupportedAlgorithm);
    match key.algorithm.oid {
        RSA => {
            if !large_enough(key)?
                || !(declared == RSA.to_string()
                    || consistent(
                        "1.2.840.113549.1.1.11",
                        "1.2.840.113549.1.1.12",
                        "1.2.840.113549.1.1.13",
                    ))
            {
                return refused;
            }
            match digest {
                SHA_256 => Ok(algorithms::RSA_PKCS1_2048_8192_SHA256),
                SHA_384 => Ok(algorithms::RSA_PKCS1_2048_8192_SHA384),
                SHA_512 => Ok(algorithms::RSA_PKCS1_2048_8192_SHA512),
                _ => refused,
            }
        }
        EC => {
            if !consistent(
                "1.2.840.10045.4.3.2",
                "1.2.840.10045.4.3.3",
                "1.2.840.10045.4.3.4",
            ) {
                return refused;
            }
            match (curve(key)?, digest) {
                (P256, SHA_256) => Ok(algorithms::ECDSA_P256_SHA256),
                (P256, SHA_384) => Ok(algorithms::ECDSA_P256_SHA384),
                (P256, SHA_512) => Ok(algorithms::ECDSA_P256_SHA512),
                (P384, SHA_256) => Ok(algorithms::ECDSA_P384_SHA256),
                (P384, SHA_384) => Ok(algorithms::ECDSA_P384_SHA384),
                (P384, SHA_512) => Ok(algorithms::ECDSA_P384_SHA512),
                (P521, SHA_256) => Ok(algorithms::ECDSA_P521_SHA256),
                (P521, SHA_384) => Ok(algorithms::ECDSA_P521_SHA384),
                (P521, SHA_512) => Ok(algorithms::ECDSA_P521_SHA512),
                _ => refused,
            }
        }
        // RFC 8419: Ed25519 signs with SHA-512 as the attributes' digest.
        ED25519 if declared == ED25519.to_string() => Ok(algorithms::ED25519),
        _ => refused,
    }
}

/// Whether an RSA key has the smallest modulus accepted here.
pub(crate) fn large_enough(key: &SubjectPublicKeyInfoOwned) -> Result<bool, CryptoError> {
    #[derive(der::Sequence)]
    struct Key<'a> {
        modulus: der::asn1::UintRef<'a>,
        exponent: der::asn1::UintRef<'a>,
    }
    let raw = key
        .subject_public_key
        .as_bytes()
        .ok_or(CryptoError::Malformed)?;
    let parsed = Key::from_der(raw).map_err(|_| CryptoError::Malformed)?;
    let modulus = parsed.modulus.as_bytes();
    let unused = modulus
        .first()
        .map_or(0, |byte| byte.leading_zeros() as usize);
    Ok(modulus.len() * 8 - unused >= MIN_RSA_BITS && !parsed.exponent.as_bytes().is_empty())
}
/// The named curve of an EC key.
pub(crate) fn curve(key: &SubjectPublicKeyInfoOwned) -> Result<ObjectIdentifier, CryptoError> {
    key.algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.decode_as().ok())
        .ok_or(CryptoError::Malformed)
}

/// `input` with every length definite and minimal and every string in one piece. Mail clients
/// write CMS with indefinite lengths (BER), and the adopted parser reads only DER; nothing else
/// about the structure changes, so certificates, which are DER already, keep their exact bytes.
fn definite(input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut rest = input;
    let mut out = Vec::with_capacity(input.len());
    element(&mut rest, &mut out, 0)?;
    // Some clients pad the end of the attachment.
    if rest.iter().any(|byte| *byte != 0) {
        return Err(CryptoError::Malformed);
    }
    Ok(out)
}
fn take<'a>(rest: &mut &'a [u8], count: usize) -> Result<&'a [u8], CryptoError> {
    let (taken, after) = rest.split_at_checked(count).ok_or(CryptoError::Malformed)?;
    *rest = after;
    Ok(taken)
}
fn element(rest: &mut &[u8], out: &mut Vec<u8>, depth: usize) -> Result<(), CryptoError> {
    if depth > MAX_DEPTH {
        return Err(CryptoError::Malformed);
    }
    let start = *rest;
    let tag = take(rest, 1)?[0];
    if tag & 0x1f == 0x1f {
        while take(rest, 1)?[0] & 0x80 != 0 {}
    }
    let tag_bytes = &start[..start.len() - rest.len()];
    let constructed = tag & 0x20 != 0;
    let first = take(rest, 1)?[0];
    let mut body = Vec::new();
    if first == 0x80 {
        if !constructed {
            return Err(CryptoError::Malformed);
        }
        while !rest.starts_with(&[0, 0]) {
            element(rest, &mut body, depth + 1)?;
        }
        take(rest, 2)?;
    } else {
        let length = if first < 0x80 {
            usize::from(first)
        } else {
            let bytes = take(rest, usize::from(first & 0x7f))?;
            if bytes.len() > 4 {
                return Err(CryptoError::Malformed);
            }
            bytes
                .iter()
                .fold(0usize, |length, byte| (length << 8) | usize::from(*byte))
        };
        let mut content = take(rest, length)?;
        if constructed {
            while !content.is_empty() {
                element(&mut content, &mut body, depth + 1)?;
            }
        } else {
            body.extend_from_slice(content);
        }
    }
    // An OCTET STRING in pieces: its content is the content of each, in order.
    let whole;
    let tag_bytes = if tag == 0x24 {
        let mut pieces = body.as_slice();
        let mut joined = Vec::with_capacity(body.len());
        while !pieces.is_empty() {
            if take(&mut pieces, 1)?[0] != 0x04 {
                return Err(CryptoError::Malformed);
            }
            let length = definite_length(&mut pieces)?;
            joined.extend_from_slice(take(&mut pieces, length)?);
        }
        body = joined;
        whole = [0x04];
        whole.as_slice()
    } else {
        tag_bytes
    };
    out.extend_from_slice(tag_bytes);
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else {
        let length = body.len().to_be_bytes();
        let skip = length.iter().take_while(|byte| **byte == 0).count();
        out.push(0x80 | (length.len() - skip) as u8);
        out.extend_from_slice(&length[skip..]);
    }
    out.extend_from_slice(&body);
    Ok(())
}
/// A length this module wrote.
fn definite_length(rest: &mut &[u8]) -> Result<usize, CryptoError> {
    let first = take(rest, 1)?[0];
    if first < 0x80 {
        return Ok(usize::from(first));
    }
    Ok(take(rest, usize::from(first & 0x7f))?
        .iter()
        .fold(0usize, |length, byte| (length << 8) | usize::from(*byte)))
}
