//! The broker's MLS framing reader (Appendix A): it reads real OpenMLS output exactly as the
//! key-holding implementation does (group, epoch, content type, and the header carried as
//! authenticated data) without any key-schedule code, and as a parser of untrusted input it never
//! panics and refuses anything it cannot read exactly.

use std::collections::BTreeSet;

use proptest::prelude::*;
use rtk_broker::mls::{
    ContentType, FramingError, check_welcome, read_envelope, welcome_references,
};
use rtk_crypto::{ContentCommitment, KeyClass, SeededRng, SigningKey};
use rtk_mls::{
    ApprovedProfiles, DeviceSigner, Group, GroupPolicy, MemoryKv, ProfileRegistry, Provider,
    RustCrypto, SuiteApproval, Validation, VerifiedJoinConsent,
};
use rtk_proto::{
    Admitter, AncestryDigest, Audience, ChainLink, DeviceCertificate, HeaderBurnClass,
    IdempotencyKey, JoinConsent, PublicHeader, Signed, SignedHeader, SizeBucket,
};
use rtk_types::{
    CapabilityId, ClientClass, DeviceId, DurationMs, Generation, KeyCustody, Kind, OpClass,
    PrincipalId, RequestId, RetentionClass, SpaceId, ThreadId, Timestamp, WakeLevel,
};

struct World {
    crypto: RustCrypto,
    profiles: ApprovedProfiles,
    supported: BTreeSet<CapabilityId>,
    now: Timestamp,
    recovery: SigningKey,
}

impl World {
    fn new() -> Self {
        let now = rtk_env::Clock::now(&rtk_env::SystemClock);
        let mut rng = SeededRng::from_u64(7);
        let release = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
        let registry = ProfileRegistry {
            generation: Generation(1),
            suites: vec![SuiteApproval {
                suite: 1,
                published_specification: "RFC 9420".into(),
                independent_interop: "test fixture".into(),
                review_record: "test fixture; not a production approval".into(),
            }],
        };
        let profiles = ApprovedProfiles::verify(
            &[Signed::sign(registry, &release).unwrap()],
            &[release.verifying_key()],
            1,
            None,
        )
        .unwrap();
        Self {
            crypto: RustCrypto::default(),
            profiles,
            supported: rtk_types::capabilities::all()
                .filter(|c| !c.is_withdrawn())
                .map(|c| c.capability_id())
                .collect(),
            now,
            recovery: SigningKey::generate(&mut rng, KeyClass::RecoverySigner),
        }
    }

    fn validation<'a>(
        &'a self,
        verify: &'a dyn Fn(&DeviceCertificate) -> Result<(), rtk_mls::Error>,
    ) -> Validation<'a> {
        Validation {
            now: self.now,
            supported: &self.supported,
            profiles: &self.profiles,
            verify_certificate: verify,
        }
    }
}

struct Device {
    signer: DeviceSigner,
    certificate: DeviceCertificate,
    rng: SeededRng,
    store: MemoryKv,
}

fn device(world: &World, n: u8) -> Device {
    let mut rng = SeededRng::from_u64(u64::from(n) + 100);
    let signer = DeviceSigner::generate(&mut rng).unwrap();
    let principal = PrincipalId::from_bytes([n; 16]);
    Device {
        certificate: DeviceCertificate {
            device: DeviceId::from_bytes([n; 16]),
            principal,
            device_key: signer.verifying_key().unwrap(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::RecoverySigner(principal),
            issued_at: world.now,
        },
        signer,
        rng,
        store: MemoryKv::default(),
    }
}

fn signed_header(device: &Device, space: SpaceId, op_class: OpClass) -> SignedHeader {
    let request = RequestId::from_bytes([3; 16]);
    device
        .signer
        .sign_statement(PublicHeader {
            space,
            thread: ThreadId::from_bytes([4; 16]),
            sender_device: device.certificate.device,
            kind: if op_class == OpClass::Membership {
                Kind::Control
            } else {
                Kind::Text
            },
            op_class,
            request_id: request,
            parent_request: None,
            ancestry_digest: AncestryDigest::root(&space, &request),
            hop_count: 0,
            claimed_state_change: None,
            claim_generation: Generation(0),
            size_bucket: SizeBucket(256),
            audience: Audience::ThreadSubscribers,
            wake_requested: WakeLevel::None,
            wake_targets: BTreeSet::new(),
            budget_claim: None,
            burn_class: HeaderBurnClass::default(),
            retention_class: RetentionClass::default(),
            effect_class: None,
            idempotency_key: IdempotencyKey([5; 16]),
            file_commitment: None,
            content_commitment: ContentCommitment([0; 32]),
            policy_generation: Generation(1),
            capability_ref: None,
            prev_link: ChainLink::GENESIS,
        })
        .unwrap()
}

/// Real OpenMLS frames, produced by `rtk-mls`, read by the broker without keys: an application
/// message and a commit carry their group, epoch, content type and header AAD; the Welcome is
/// recognized; and the reader agrees with OpenMLS's own envelope view.
#[test]
fn the_broker_reads_real_openmls_framing() {
    let world = World::new();
    let recovery = world.recovery.verifying_key();
    let certificates = std::sync::Mutex::new(Vec::<Signed<DeviceCertificate>>::new());
    let verify = |cert: &DeviceCertificate| -> Result<(), rtk_mls::Error> {
        let known = certificates.lock().unwrap();
        known
            .iter()
            .find(|signed| signed.statement == *cert)
            .ok_or(rtk_mls::Error::Credential)?
            .verify(&recovery)
            .map(|_| ())
            .map_err(|_| rtk_mls::Error::Credential)
    };
    let mut alice = device(&world, 1);
    let mut bob = device(&world, 2);
    for d in [&alice, &bob] {
        certificates
            .lock()
            .unwrap()
            .push(Signed::sign(d.certificate.clone(), &world.recovery).unwrap());
    }
    let validation = world.validation(&verify);
    let space = SpaceId::from_bytes([9; 16]);

    let tx = alice.store.transaction();
    let provider = Provider::new(&world.crypto, &mut alice.rng, &tx);
    let group = Group::create(
        &provider,
        space,
        &alice.signer,
        &alice.certificate,
        GroupPolicy::default(),
        &validation,
    )
    .unwrap();
    tx.commit();

    // An application message whose AAD is the sender-signed header.
    let header = signed_header(&alice, space, OpClass::Inform);
    let tx = alice.store.transaction();
    let provider = Provider::new(&world.crypto, &mut alice.rng, &tx);
    let app = group
        .encrypt(
            &provider,
            &alice.signer,
            &header,
            b"sealed text",
            &validation,
        )
        .unwrap();
    tx.commit();
    let envelope = read_envelope(&app).unwrap();
    assert_eq!(envelope.space, space);
    assert_eq!(envelope.content_type, ContentType::Application);
    assert_eq!(envelope.authenticated_data, header.aad().unwrap());
    let theirs = rtk_mls::Envelope::decode(&app).unwrap();
    assert_eq!(envelope.epoch, theirs.epoch);
    assert_eq!(envelope.authenticated_data, theirs.aad);
    assert_eq!(envelope.sender, None, "a private message hides its sender");

    // Adding Bob: a commit and a Welcome.
    let tx = bob.store.transaction();
    let provider = Provider::new(&world.crypto, &mut bob.rng, &tx);
    let package = rtk_mls::KeyPackage::generate(
        &provider,
        &bob.signer,
        &bob.certificate,
        DurationMs::from_days(1),
        &validation,
    )
    .unwrap();
    tx.commit();
    let consent = VerifiedJoinConsent::verify(
        bob.signer
            .sign_statement(JoinConsent {
                space,
                key_package_ref: package.reference(),
                inviter_principal: alice.certificate.principal,
                expiry: world.now.saturating_add(DurationMs::from_hours(1)),
                redemption: None,
            })
            .unwrap(),
        &package,
        space,
        alice.certificate.principal,
        &validation,
    )
    .unwrap();
    let membership = signed_header(&alice, space, OpClass::Membership);
    let tx = alice.store.transaction();
    let provider = Provider::new(&world.crypto, &mut alice.rng, &tx);
    let messages = group
        .add_member(
            &provider,
            &alice.signer,
            &membership,
            &consent,
            &validation,
            |_| Ok(()),
        )
        .unwrap();
    drop(tx);
    let commit = read_envelope(&messages.commit).unwrap();
    assert_eq!(commit.space, space);
    assert_eq!(commit.content_type, ContentType::Commit);
    assert_eq!(commit.epoch, envelope.epoch, "framed in the epoch it ends");
    let theirs = rtk_mls::Envelope::decode(&messages.commit).unwrap();
    assert_eq!(commit.epoch, theirs.epoch);
    assert_eq!(commit.authenticated_data, theirs.aad);
    assert_eq!(
        commit.authenticated_data,
        membership.aad().unwrap(),
        "the commit carries its header as AAD too"
    );
    check_welcome(&messages.welcome).expect("a real Welcome");
    assert_eq!(
        welcome_references(&messages.welcome).unwrap(),
        vec![package.reference()]
    );
    for cut in 0..messages.welcome.len() {
        assert!(
            welcome_references(&messages.welcome[..cut]).is_err(),
            "truncated Welcome at {cut}"
        );
    }
    let mut trailing = messages.welcome.clone();
    trailing.push(0);
    assert!(welcome_references(&trailing).is_err());
    assert_eq!(
        read_envelope(&messages.welcome).unwrap_err(),
        FramingError::WrongWireFormat
    );
    assert_eq!(
        check_welcome(&app).unwrap_err(),
        FramingError::WrongWireFormat
    );
}

/// The framing error is a public error, so it carries its typed outcome (architecture §3.1):
/// unreadable framing is `malformed`, and a Welcome or KeyPackage where the header declares a
/// group message is `header-mismatch`.
#[test]
fn framing_errors_map_to_their_typed_outcomes() {
    use rtk_types::HasOutcome;
    assert_eq!(FramingError::Malformed.outcome().to_string(), "malformed");
    assert_eq!(
        FramingError::WrongWireFormat.outcome().to_string(),
        "header-mismatch"
    );
    let error = read_envelope(&[0, 1, 0, 3, 9]).unwrap_err();
    assert_eq!(error, FramingError::WrongWireFormat);
    assert_eq!(
        rtk_broker::BrokerError::from(error),
        rtk_broker::BrokerError::Refused(rtk_types::Outcome::HeaderMismatch)
    );
}

/// An exactly framed `PrivateMessage` built from its parts.
fn private_message(
    space: [u8; 16],
    epoch: u64,
    content_type: u8,
    aad: &[u8],
    body: &[u8],
) -> Vec<u8> {
    fn vector(out: &mut Vec<u8>, bytes: &[u8]) {
        let len = bytes.len();
        if len < 0x40 {
            out.push(len as u8);
        } else if len < 0x4000 {
            out.extend_from_slice(&((len as u16) | 0x4000).to_be_bytes());
        } else {
            out.extend_from_slice(&((len as u32) | 0x8000_0000).to_be_bytes());
        }
        out.extend_from_slice(bytes);
    }
    let mut out = vec![0, 1, 0, 2];
    vector(&mut out, &space);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.push(content_type);
    vector(&mut out, aad);
    vector(&mut out, &[1; 12]);
    vector(&mut out, body);
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Arbitrary bytes never panic the reader; it answers or refuses.
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = read_envelope(&bytes);
        let _ = check_welcome(&bytes);
        let _ = welcome_references(&bytes);
    }

    /// A well-formed message reads back exactly; any truncation or trailing byte is refused,
    /// and a mutated byte either reads or is refused, never panics.
    #[test]
    fn framing_is_read_exactly(
        space in any::<[u8; 16]>(),
        epoch in any::<u64>(),
        content_type in 1u8..=3,
        aad in proptest::collection::vec(any::<u8>(), 0..600),
        body in proptest::collection::vec(any::<u8>(), 0..300),
        cut in any::<usize>(),
        flip in any::<(usize, u8)>(),
    ) {
        let bytes = private_message(space, epoch, content_type, &aad, &body);
        let envelope = read_envelope(&bytes).unwrap();
        prop_assert_eq!(envelope.space, SpaceId::from_bytes(space));
        prop_assert_eq!(envelope.epoch, epoch);
        prop_assert_eq!(envelope.authenticated_data, aad);
        let cut = cut % bytes.len();
        prop_assert!(read_envelope(&bytes[..cut]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        prop_assert_eq!(read_envelope(&longer).unwrap_err(), FramingError::Malformed);
        let mut mutated = bytes;
        let at = flip.0 % mutated.len();
        mutated[at] ^= flip.1.max(1);
        let _ = read_envelope(&mutated);
    }
}
