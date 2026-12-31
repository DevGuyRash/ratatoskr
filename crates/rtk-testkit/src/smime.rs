//! A mail user's S/MIME key: a self-signed certificate, detached CMS signatures as mail clients
//! make them (RFC 5652, RFC 8551), and the reading of mail encrypted to it. All of it is written
//! here byte by byte, so that neither a verifier nor an encoder is tested against itself.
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
const AUTH_ENVELOPED_DATA: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
];
const AES_256_GCM: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2e];
const AES_256_WRAP: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d];
const RSAES_OAEP: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07];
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
        let uses = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyAgreement,
        ];
        Self::made(
            address,
            KeyPair::generate().expect("a mail key"),
            uses,
            purpose,
        )
    }
    /// A P-256 key whose certificate limits it to `uses`.
    pub fn limited_to(address: &str, uses: Vec<KeyUsagePurpose>) -> Self {
        let key = KeyPair::generate().expect("a mail key");
        Self::made(address, key, uses, ExtendedKeyUsagePurpose::EmailProtection)
    }
    /// An EC key on another curve, for mail.
    pub fn on_curve(address: &str, algorithm: &'static rcgen::SignatureAlgorithm) -> Self {
        let key = KeyPair::generate_for(algorithm).expect("a mail key");
        let uses = vec![KeyUsagePurpose::KeyAgreement];
        Self::made(address, key, uses, ExtendedKeyUsagePurpose::EmailProtection)
    }
    /// An RSA key of `size`, for mail.
    pub fn rsa(address: &str, size: rcgen::RsaKeySize) -> Self {
        let key = KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, size).expect("a mail key");
        let uses = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        Self::made(address, key, uses, ExtendedKeyUsagePurpose::EmailProtection)
    }
    fn made(
        address: &str,
        key: KeyPair,
        uses: Vec<KeyUsagePurpose>,
        purpose: ExtendedKeyUsagePurpose,
    ) -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("parameters");
        params.distinguished_name.push(DnType::CommonName, address);
        params.key_usages = uses;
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
    /// The certificate as its holder hands it out.
    pub fn certificate(&self) -> String {
        let text = data_encoding::BASE64_MIME.encode(&self.certificate);
        format!("-----BEGIN CERTIFICATE-----\r\n{text}-----END CERTIFICATE-----\r\n")
    }
    /// What a DER `AuthEnvelopedData` message encrypted to this key says (RFC 5083, RFC 5084), or
    /// `None` where this key cannot read it or it was changed.
    pub fn open(&self, message: &[u8]) -> Option<Vec<u8>> {
        use aws_lc_rs::aead;
        fn down<'a>(rest: &mut &'a [u8]) -> &'a [u8] {
            element(rest).1
        }
        let mut message = message;
        let mut info = down(&mut message);
        assert_eq!(down(&mut info), AUTH_ENVELOPED_DATA);
        let mut wrapped = down(&mut info);
        let mut data = down(&mut wrapped);
        assert_eq!(down(&mut data), [0], "the version");
        let mut recipients = down(&mut data);
        let kind = recipients[0];
        let mut recipient = down(&mut recipients);
        assert!(recipients.is_empty(), "one recipient");
        let key = if kind == 0xa1 {
            self.agreed(&mut recipient)?
        } else {
            self.transported(&mut recipient)?
        };
        let mut content = down(&mut data);
        assert_eq!(down(&mut content), DATA);
        let mut algorithm = down(&mut content);
        assert_eq!(down(&mut algorithm), AES_256_GCM);
        let mut parameters = down(&mut algorithm);
        let nonce = down(&mut parameters);
        assert_eq!(down(&mut parameters), [16], "the length of the tag");
        assert_eq!(content[0], 0x80, "the ciphertext in one piece");
        let mut sealed = down(&mut content).to_vec();
        sealed.extend_from_slice(down(&mut data));
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &key).ok()?;
        let opened = aead::LessSafeKey::new(key)
            .open_in_place(
                aead::Nonce::try_assume_unique_for_key(nonce).ok()?,
                aead::Aad::empty(),
                &mut sealed,
            )
            .ok()?;
        Some(opened.to_vec())
    }
    /// RSAES-OAEP (RFC 3560).
    fn transported(&self, recipient: &mut &[u8]) -> Option<Vec<u8>> {
        use aws_lc_rs::rsa::{
            OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey, PrivateDecryptingKey,
        };
        assert_eq!(element(recipient).1, [0]);
        let _named = element(recipient);
        let mut algorithm = element(recipient).1;
        assert_eq!(element(&mut algorithm).1, RSAES_OAEP);
        let wrapped = element(recipient).1;
        let key = PrivateDecryptingKey::from_pkcs8(&self.key.serialize_der()).ok()?;
        let key = OaepPrivateDecryptingKey::new(key).ok()?;
        let mut out = vec![0; key.min_output_size()];
        let read = key
            .decrypt(&OAEP_SHA256_MGF1SHA256, wrapped, &mut out, None)
            .ok()?;
        Some(read.to_vec())
    }
    /// Ephemeral-static ECDH (RFC 5753).
    fn agreed(&self, recipient: &mut &[u8]) -> Option<Vec<u8>> {
        use aws_lc_rs::{agreement, digest, key_wrap};
        use key_wrap::KeyWrap;
        assert_eq!(element(recipient).1, [3]);
        let mut originator = element(recipient).1;
        let mut originator = element(&mut originator).1;
        let _algorithm = element(&mut originator);
        // A bit string says first how many bits of its last byte are unused.
        let shown = &element(&mut originator).1[1..];
        let mut algorithm = element(recipient).1;
        let scheme = element(&mut algorithm).1;
        let (curve, hash) = match scheme.last()? {
            1 => (&agreement::ECDH_P256, &digest::SHA256),
            2 => (&agreement::ECDH_P384, &digest::SHA384),
            _ => (&agreement::ECDH_P521, &digest::SHA512),
        };
        let wrap = element(&mut algorithm).0;
        assert_eq!(wrap, tlv(0x30, &tlv(0x06, AES_256_WRAP)));
        let mut keys = element(recipient).1;
        let mut key = element(&mut keys).1;
        let _named = element(&mut key);
        let wrapped = element(&mut key).1;
        let ours =
            agreement::PrivateKey::from_private_key_der(curve, &self.key.serialize_der()).ok()?;
        // The shared information: the wrap, and the key's length of 256 bits.
        let info = tlv(
            0x30,
            &[wrap.to_vec(), tlv(0xa2, &tlv(0x04, &[0, 0, 1, 0]))].concat(),
        );
        let theirs = agreement::UnparsedPublicKey::new(curve, shown);
        let kek = agreement::agree(&ours, theirs, (), |secret| {
            let input = [secret, &[0, 0, 0, 1][..], &info].concat();
            Ok(digest::digest(hash, &input).as_ref()[..32].to_vec())
        })
        .ok()?;
        let mut out = vec![0; wrapped.len()];
        let read = key_wrap::KeyEncryptionKey::new(&key_wrap::AES_256, &kek)
            .and_then(|kek| kek.unwrap(wrapped, &mut out))
            .ok()?;
        Some(read.to_vec())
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
    fn signed(&self, content: &[u8], streaming: bool, at: Option<time::OffsetDateTime>) -> Vec<u8> {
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
