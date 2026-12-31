//! One OpenPGP key (optionally a cross-certified signing subkey under a primary) with its
//! certificate, the evidence that binds it to a principal, and every published form of its
//! revocation: a certificate carrying the revocation, a certificate stripped to the primary, the
//! standalone signature (`PGP SIGNATURE` armor and the `PUBLIC KEY BLOCK` armor GnuPG emits), and
//! forgeries. Shared by the library tests and the daemon tests through `#[path]`.
use pgp::{
    armor::BlockType,
    composed::{
        ArmorOptions, DetachedSignature, KeyType, SignedKeyDetails, SignedPublicKey,
        SignedPublicSubKey,
    },
    crypto::hash::HashAlgorithm,
    packet::{
        KeyFlags, PubKeyInner, PublicKey, PublicSubkey, RevocationCode, SecretKey, SecretSubkey,
        Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
    },
    types::{KeyDetails, KeyVersion, Password, SigningKey as PgpSigner, Timestamp as PgpTime},
};
use rtk_crypto::{SeededRng, SigningKey, StatementClass, signed_bytes};
use rtk_proto::KeyMaterial;
use rtk_types::{PrincipalId, Timestamp};

/// The bytes both attestation directions sign (rtk-identity's private body, field for field).
#[derive(Clone, serde::Serialize)]
struct AttestationBody<'a> {
    principal: PrincipalId,
    key: &'a KeyMaterial,
    validity_start: Timestamp,
    expiry: Timestamp,
    direction: &'static str,
}

/// The creation time of every revocation here; with a "key compromised" reason it is the
/// compromise time, which an authority refuses when its clock is earlier.
pub const REVOKED_AT: u64 = 1_700_001_000;

/// A creation time (seconds) far past every clock the tests run at.
pub const FUTURE_COMPROMISE: u32 = 2_000_000_000;

pub struct Fixture {
    /// The bound key: the primary, or the signing subkey when `subkey` was requested.
    pub material: KeyMaterial,
    /// The live certificate, with the cross-certified subkey when there is one.
    pub certificate: String,
    /// The key's signature over "I belong to principal P".
    pub external_signature: String,
    /// A certificate carrying a valid primary-key revocation (and the subkey, if any).
    pub revoked_certificate: String,
    /// The same revocation on a certificate stripped to the primary: it omits the bound subkey.
    pub stripped_revoked_certificate: String,
    /// The standalone primary-key revocation signature, in each armor.
    pub primary_revocation: String,
    pub primary_revocation_gnupg: String,
    /// The standalone revocation of exactly the bound subkey (only with a subkey).
    pub subkey_revocation: Option<String>,
    /// Signatures that must revoke nothing.
    pub forged_revocation: String,
    pub not_a_revocation: String,
    /// A real revocation of some other key.
    pub other_keys_revocation: String,
    /// The key's own compromise revocation, created at `FUTURE_COMPROMISE`: valid as a
    /// signature, impossible as a fact until the clock gets there.
    pub future_compromise: String,
    /// A genuine primary-key revocation that gives no reason, so states no compromise.
    pub plain_revocation: String,
    /// The primary key's compromise revocation signed at each requested time, in order. (The
    /// daemon tests include this file and ask for none.)
    #[allow(dead_code)]
    pub dated_compromises: Vec<(u32, String)>,
}

fn armored(signature: Signature) -> String {
    DetachedSignature::new(signature)
        .to_armored_string(ArmorOptions::default())
        .unwrap()
}

fn gnupg_armored(signature: Signature) -> String {
    let mut out = Vec::new();
    pgp::armor::write(
        &DetachedSignature::new(signature),
        BlockType::PublicKey,
        &mut out,
        None,
        true,
    )
    .unwrap();
    String::from_utf8(out).unwrap()
}

fn primary_key(rng: &mut SeededRng) -> (PublicKey, SecretKey) {
    let (public, secret) = KeyType::Ed25519.generate(&mut *rng).unwrap();
    let primary = PublicKey::from_inner(
        PubKeyInner::new(
            KeyVersion::V6,
            KeyType::Ed25519.to_alg(),
            PgpTime::from_secs(1_700_000_000),
            None,
            public,
        )
        .unwrap(),
    )
    .unwrap();
    let secret = SecretKey::new(primary.clone(), secret).unwrap();
    (primary, secret)
}

fn revocation_config(
    rng: &mut SeededRng,
    secret: &SecretKey,
    primary: &PublicKey,
    typ: SignatureType,
    compromised: bool,
    created: u32,
) -> SignatureConfig {
    let mut config = SignatureConfig::from_key(&mut *rng, secret, typ).unwrap();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(PgpTime::from_secs(
            created,
        )))
        .unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    if compromised {
        config.hashed_subpackets.push(
            Subpacket::regular(SubpacketData::RevocationReason(
                RevocationCode::KeyCompromised,
                b"compromised".to_vec().into(),
            ))
            .unwrap(),
        );
    }
    config
}

fn key_revocation(
    rng: &mut SeededRng,
    secret: &SecretKey,
    primary: &PublicKey,
    compromised: bool,
    created: u32,
) -> Signature {
    revocation_config(
        rng,
        secret,
        primary,
        SignatureType::KeyRevocation,
        compromised,
        created,
    )
    .sign_key(secret, &Password::empty(), primary)
    .unwrap()
}

impl Fixture {
    /// `controller` signs the controller direction of the attestation, which this returns beside
    /// the fixture; the key itself signs the other direction.
    pub fn generate(
        rng: &mut SeededRng,
        principal: PrincipalId,
        window: (Timestamp, Timestamp),
        controller: &SigningKey,
        subkey: bool,
        compromised: bool,
        dated: &[u32],
    ) -> (Self, rtk_crypto::Signature) {
        let (primary, secret) = primary_key(rng);
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let mut config = SignatureConfig::from_key(&mut *rng, &secret, SignatureType::Key).unwrap();
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(PgpTime::from_secs(
                1_700_000_000,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        let direct = config
            .sign_key(&secret, &Password::empty(), &primary)
            .unwrap();
        let details = || SignedKeyDetails::new(vec![], vec![direct.clone()], vec![], vec![]);

        // The signing subkey: bound by the primary and cross-certified by itself.
        let (subkey_public, subkey_secret, subkeys) = if subkey {
            let (public, secret_params) = KeyType::Ed25519.generate(&mut *rng).unwrap();
            let public = PublicSubkey::from_inner(
                PubKeyInner::new(
                    KeyVersion::V6,
                    KeyType::Ed25519.to_alg(),
                    PgpTime::from_secs(1_700_000_000),
                    None,
                    public,
                )
                .unwrap(),
            )
            .unwrap();
            let secret_subkey = SecretSubkey::new(public.clone(), secret_params).unwrap();
            let back = secret_subkey
                .sign_primary_key_binding(&mut *rng, &primary, &Password::empty())
                .unwrap();
            let mut sign = KeyFlags::default();
            sign.set_sign(true);
            let binding = public
                .sign(
                    &mut *rng,
                    &secret,
                    &primary,
                    &Password::empty(),
                    sign,
                    Some(back),
                )
                .unwrap();
            let bound = vec![SignedPublicSubKey::new(public.clone(), vec![binding])];
            (Some(public), Some(secret_subkey), bound)
        } else {
            (None, None, vec![])
        };
        let certificate = SignedPublicKey::new(primary.clone(), details(), subkeys.clone());
        let live = certificate
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        let primary_fingerprint = primary.fingerprint().as_bytes().to_vec();
        let bound = subkey_public
            .as_ref()
            .map_or(primary_fingerprint.clone(), |key| {
                key.fingerprint().as_bytes().to_vec()
            });
        let material = KeyMaterial::OpenPgp {
            fingerprint: bound,
            primary: primary_fingerprint.clone(),
        };

        // The attestation: the controller and the key each sign the other's statement.
        let class = StatementClass::new(
            "ratatoskr.identity.identity-attestation",
            rtk_crypto::KeyClass::Controller,
        );
        let body = AttestationBody {
            principal,
            key: &material,
            validity_start: window.0,
            expiry: window.1,
            direction: "controller-to-external",
        };
        let controller_signature = controller.sign(class, &body).unwrap();
        let bytes = signed_bytes(
            class,
            &AttestationBody {
                direction: "external-to-controller",
                ..body
            },
        )
        .unwrap();
        let external_signature = match &subkey_secret {
            Some(secret_subkey) => armored(sign_binary(rng, secret_subkey, &bytes)),
            None => armored(sign_binary(rng, &secret, &bytes)),
        };

        // Every published form of the primary key's revocation.
        let revocation = key_revocation(rng, &secret, &primary, compromised, REVOKED_AT as u32);
        let mut revoked = SignedPublicKey::new(primary.clone(), details(), subkeys);
        revoked
            .details
            .revocation_signatures
            .push(revocation.clone());
        let mut stripped = SignedPublicKey::new(primary.clone(), details(), vec![]);
        stripped
            .details
            .revocation_signatures
            .push(revocation.clone());
        let subkey_revocation = subkey_public.as_ref().map(|subkey| {
            armored(
                revocation_config(
                    rng,
                    &secret,
                    &primary,
                    SignatureType::SubkeyRevocation,
                    compromised,
                    REVOKED_AT as u32,
                )
                .sign_subkey_binding(&secret, &primary, &Password::empty(), subkey)
                .unwrap(),
            )
        });

        // Forgeries: signed by an unrelated key, a signature of the wrong kind, and a genuine
        // revocation of a different key.
        let (other_primary, other_secret) = primary_key(rng);
        let forged = revocation_config(
            rng,
            &other_secret,
            &primary,
            SignatureType::KeyRevocation,
            compromised,
            REVOKED_AT as u32,
        )
        .sign_key(&other_secret, &Password::empty(), &primary)
        .unwrap();
        let other = key_revocation(
            rng,
            &other_secret,
            &other_primary,
            compromised,
            REVOKED_AT as u32,
        );
        // A genuine compromise revocation that claims a compromise long after the fixtures'
        // clocks: a time the authority has not reached, which it cannot record.
        let future = key_revocation(rng, &secret, &primary, true, FUTURE_COMPROMISE);
        // The same genuine revocation without a reason: it ends the binding and states no
        // compromise. And the key's compromise revocation signed at each time asked for, to place
        // the compromise among the entries KT holds.
        let plain = key_revocation(rng, &secret, &primary, false, REVOKED_AT as u32);
        let dated = dated
            .iter()
            .map(|&at| {
                (
                    at,
                    armored(key_revocation(rng, &secret, &primary, true, at)),
                )
            })
            .collect();
        (
            Self {
                material,
                certificate: live,
                external_signature,
                revoked_certificate: revoked.to_armored_string(ArmorOptions::default()).unwrap(),
                stripped_revoked_certificate: stripped
                    .to_armored_string(ArmorOptions::default())
                    .unwrap(),
                primary_revocation: armored(revocation.clone()),
                primary_revocation_gnupg: gnupg_armored(revocation),
                subkey_revocation,
                forged_revocation: armored(forged),
                not_a_revocation: armored(direct),
                other_keys_revocation: armored(other),
                future_compromise: armored(future),
                plain_revocation: armored(plain),
                dated_compromises: dated,
            },
            controller_signature,
        )
    }
}

fn sign_binary<S: PgpSigner>(rng: &mut SeededRng, signer: &S, bytes: &[u8]) -> Signature {
    DetachedSignature::sign_binary_data(
        &mut *rng,
        signer,
        &Password::empty(),
        HashAlgorithm::Sha256,
        bytes,
    )
    .unwrap()
    .signature
}

/// Sign with the primary generated at the start of this same seeded fixture.
#[allow(dead_code)]
pub fn recovery_signature(
    seed: u64,
    mandate: &rtk_identity::RecoveryMandate,
) -> rtk_proto::ControllerSignature {
    let mut rng = SeededRng::from_u64(seed);
    let (_, secret) = primary_key(&mut rng);
    let bytes = signed_bytes(rtk_identity::RECOVERY_MANDATE, mandate).unwrap();
    let signature = armored(sign_binary(&mut rng, &secret, &bytes));
    rtk_proto::ControllerSignature::OpenPgp(signature.into_bytes())
}
