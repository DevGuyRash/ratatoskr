//! A mail user's S/MIME key: a self-signed certificate and detached CMS signatures as mail clients
//! make them (RFC 5652, RFC 8551), written here byte by byte so that a verifier is not tested
//! against its own encoder.
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, SigningKey,
};

/// One DER element.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let length = content.len().to_be_bytes();
        let start = length.iter().take_while(|byte| **byte == 0).count();
        out.push(0x80 | (length.len() - start) as u8);
        out.extend_from_slice(&length[start..]);
    }
    out.extend_from_slice(content);
    out
}
/// Split the first DER element off `rest`: the whole element, and its content.
pub(crate) fn element<'a>(rest: &mut &'a [u8]) -> (&'a [u8], &'a [u8]) {
    let first = rest[1];
    let (header, length) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let count = usize::from(first & 0x7f);
        (
            2 + count,
            rest[2..2 + count]
                .iter()
                .fold(0, |length, byte| (length << 8) | usize::from(*byte)),
        )
    };
    let (whole, after) = rest.split_at(header + length);
    *rest = after;
    (whole, &whole[header..])
}

const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
const SHA_256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const ECDSA_SHA_256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

pub struct MailKey {
    key: KeyPair,
    certificate: Vec<u8>,
}
impl MailKey {
    /// An ECDSA P-256 key with a certificate for signing mail, valid for a few days around now.
    pub fn new(address: &str) -> Self {
        Self::for_purpose(address, ExtendedKeyUsagePurpose::EmailProtection)
    }
    /// The same with the one extended purpose `purpose`.
    pub fn for_purpose(address: &str, purpose: ExtendedKeyUsagePurpose) -> Self {
        let key = KeyPair::generate().expect("a mail key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("parameters");
        params.distinguished_name.push(DnType::CommonName, address);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![purpose];
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(20);
        let certificate = params
            .self_signed(&key)
            .expect("a certificate")
            .der()
            .to_vec();
        Self { key, certificate }
    }
    /// The DER `SubjectPublicKeyInfo` a role binding names.
    pub fn spki(&self) -> Vec<u8> {
        use rcgen::PublicKeyData;
        self.key.subject_public_key_info()
    }
    /// A detached signature over `content`, carrying the certificate.
    pub fn sign(&self, content: &[u8]) -> Vec<u8> {
        self.signed(content, false, Some(time::OffsetDateTime::now_utc()))
    }
    /// The same signature with the indefinite lengths streaming mail clients write.
    pub fn sign_streaming(&self, content: &[u8]) -> Vec<u8> {
        self.signed(content, true, Some(time::OffsetDateTime::now_utc()))
    }
    /// The same as made `seconds` after the epoch, or with no time in it at all.
    pub fn sign_streaming_at(&self, content: &[u8], seconds: Option<i64>) -> Vec<u8> {
        let at = seconds
            .map(|seconds| time::OffsetDateTime::from_unix_timestamp(seconds).expect("a time"));
        self.signed(content, true, at)
    }
    fn signed(
        &self,
        content: &[u8],
        streaming: bool,
        at: Option<time::OffsetDateTime>,
    ) -> Vec<u8> {
        // The certificate names its issuer and serial number for the signer's reference to it.
        let mut certificate = self.certificate.as_slice();
        let mut fields = element(&mut certificate).1;
        let mut body = element(&mut fields).1;
        element(&mut body);
        let serial = element(&mut body).0;
        element(&mut body);
        let issuer = element(&mut body).0;

        let digest = tlv(0x30, &tlv(0x06, SHA_256));
        let attribute =
            |name: &[u8], value: Vec<u8>| tlv(0x30, &[tlv(0x06, name), tlv(0x31, &value)].concat());
        let signing_time = at.map(|at| {
            let text = format!(
                "{:02}{:02}{:02}{:02}{:02}{:02}Z",
                at.year() % 100,
                u8::from(at.month()),
                at.day(),
                at.hour(),
                at.minute(),
                at.second()
            );
            attribute(SIGNING_TIME, tlv(0x17, text.as_bytes()))
        });
        // In the order DER gives a set: by encoding, so the shorter elements first.
        let attributes = [
            attribute(CONTENT_TYPE, tlv(0x06, DATA)),
            signing_time.unwrap_or_default(),
            attribute(MESSAGE_DIGEST, tlv(0x04, &rtk_crypto::sha256(content))),
        ]
        .concat();
        let signature = self
            .key
            .sign(&tlv(0x31, &attributes))
            .expect("a mail signature");
        let signer = tlv(
            0x30,
            &[
                tlv(0x02, &[1]),
                tlv(0x30, &[issuer, serial].concat()),
                digest.clone(),
                tlv(0xa0, &attributes),
                tlv(0x30, &tlv(0x06, ECDSA_SHA_256)),
                tlv(0x04, &signature),
            ]
            .concat(),
        );
        let outer = |tag: u8, content: Vec<u8>| {
            if streaming {
                [vec![tag, 0x80], content, vec![0, 0]].concat()
            } else {
                tlv(tag, &content)
            }
        };
        let data = outer(
            0x30,
            [
                tlv(0x02, &[1]),
                tlv(0x31, &digest),
                outer(0x30, tlv(0x06, DATA)),
                outer(0xa0, self.certificate.clone()),
                tlv(0x31, &signer),
            ]
            .concat(),
        );
        outer(0x30, [tlv(0x06, SIGNED_DATA), outer(0xa0, data)].concat())
    }
}
