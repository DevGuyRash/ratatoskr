mod common;
use common::*;
use rtk_links::{
    LinkLevel, LinkVerb, admission::SealedJoinRequest, dropbox::Deposit, linkbox::Provenance,
    machine::*, ticket::Redemption,
};
use rtk_proto::{KeyPackageRef, Signed};
use rtk_types::*;

// Historical rows predate fresh guest proofs. Keep the compatibility vectors intact.
fn legacy_redemption(n: u8) -> Signed<Redemption> {
    Signed::sign(
        Redemption {
            link: id(n),
            principal: creator(),
            device: device(),
            public_key: signer().verifying_key(),
            key_package: Some(KeyPackageRef([17; 32])),
            made_at: NOW,
            fresh: None,
        },
        &signer(),
    )
    .unwrap()
}

// Public wire values plus canonical-byte digests are compatibility vectors. Cryptography
// itself is tested through interop; these fix the service's RCE schemas and statement tags.
fn wire_digest<T: serde::Serialize + serde::de::DeserializeOwned>(value: &T) -> String {
    let bytes = rtk_codec::to_vec(value).unwrap();
    let restored: T = rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(rtk_codec::to_vec(&restored).unwrap(), bytes);
    data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&bytes))
}

#[test]
fn creation_accepts_bounded_clock_skew_but_never_extends_expiry() {
    let plan = prepare(
        spec(230, LinkLevel::L0, LinkVerb::View),
        &authority(),
        NOW,
        &registry(),
    )
    .unwrap();
    let event = plan
        .disclosure_event(attempt(230), &effect_key(), &signer())
        .unwrap();
    let ledger = ledger_from_event(event.clone(), Some(plan.declaration().link));
    let expiry = plan.declaration().expiry;
    let frame = NewLink::new(
        plan.activate(&ledger, &effect_key(), NOW).unwrap(),
        None,
        None,
    )
    .unwrap()
    .into_request(vec![1], event, &signer())
    .unwrap();
    for millis in [1, 60_000] {
        let now = Timestamp::from_millis(NOW.as_millis() - millis);
        let (link, _) =
            rtk_links::wire::CreateRequest::verify(frame.clone(), &certificate(), &ledger, now)
                .unwrap();
        link.check(&facts(), now).unwrap();
    }
    for now in [Timestamp::from_millis(NOW.as_millis() - 60_001), expiry] {
        assert!(
            rtk_links::wire::CreateRequest::verify(frame.clone(), &certificate(), &ledger, now)
                .is_err()
        );
    }
}

#[test]
fn public_wire_records_match_compatibility_vectors() {
    let mut spec = spec(70, LinkLevel::L3, LinkVerb::View);
    spec.sources.push(source(1));
    spec.shortener = Some("https://short.example".into());
    let declaration = prepare(spec.clone(), &authority_for(&spec), NOW, &registry()).unwrap();
    let provenance = Signed::sign(
        Provenance {
            link: id(70),
            creator: creator(),
            device: device(),
            created_at: NOW,
            source_label: ConfidentialityLabel::Sealed,
            level: LinkLevel::L2,
            view_kind: None,
            content_digest: rtk_crypto::sha256(b"compatibility fixture"),
        },
        &signer(),
    )
    .unwrap();
    let redemption = legacy_redemption(70);
    // Synthetic ciphertext fixes the wire shape without pinning adopted HPKE randomness.
    let envelope = rtk_crypto::HpkeEnvelope {
        enc: [19; 32],
        ciphertext: vec![23; 16],
    };
    let request = SealedJoinRequest {
        id: RequestId::from_bytes([71; 16]),
        requester: creator(),
        space: space(),
        at: NOW,
        envelope: envelope.clone(),
    };
    let deposit = Deposit {
        link: id(70),
        receiver: creator(),
        depositor: Some(PrincipalId::from_bytes([8; 16])),
        secret: true,
        ciphertext: vec![23; 16],
    };
    let (live, _) = activate(common::spec(72, LinkLevel::L0, LinkVerb::View));
    let row = NewLink::new(live, None, None).unwrap().into_record();
    let actual = [
        wire_digest(&declaration.declaration().control_message().unwrap()),
        wire_digest(&provenance),
        wire_digest(&redemption),
        wire_digest(&request),
        wire_digest(&deposit),
        wire_digest(&row),
    ];
    assert_eq!(
        actual,
        [
            "e2ed8f140ca4cc85e8bfcfc44e3c6742d7884315fce274b95d2e8f8e05be7fee",
            "3595c4f0825392d045fa37165621a0d7775ab5c6669e041081869e25ddfc0374",
            "be5ffbb77efe3b9a12a8716938f3fab9e7b4fa3b0c8f29483f038239aadb2213",
            "ff774ee4d673c0cfa3ef03f51a0c7a3cd1af83adf421bf22627be8a0a7432575",
            "4e8bb66d49b9851843d551c484e4f20a9a82e10b1e0e19e8264395ff5411ed34",
            "f77211083f6e2a5e999cb59162a1b375aa9fc7e624240c46d50380a5f0bb511a",
        ]
    );
}

/// PRD §19: reservations moved out of the record, and a record stored with one is still read.
#[test]
fn a_record_stored_with_a_reservation_is_still_read() {
    let (live, _) = activate(common::spec(72, LinkLevel::L0, LinkVerb::View));
    let row = NewLink::new(live, None, None).unwrap().into_record();
    let bytes = rtk_codec::to_vec(&row).unwrap();
    // The field's key, then the tag of its `Option`.
    let none = b"\x07pending\x00";
    let at = bytes
        .windows(none.len())
        .position(|window| window == none)
        .expect("a new record says that nothing is reserved");
    let reservation = legacy_redemption(72).statement;
    let mut stored = bytes[..at + none.len() - 1].to_vec();
    stored.push(1);
    stored.extend(rtk_codec::to_vec(&reservation).unwrap());
    stored.extend(&bytes[at + none.len()..]);

    let read: rtk_links::machine::LinkRecord = rtk_codec::from_slice(&stored).unwrap();
    assert_eq!(read.declaration(), row.declaration());
    assert_eq!(read.state(NOW), State::Live);
    assert_eq!(read.redemptions(), 0, "a reservation used nothing up");
}

proptest::proptest! {
    #[test]
    fn domain_frames_reject_hostile_rce_without_panicking(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..8192)) {
        let _ = rtk_codec::from_slice::<Signed<rtk_links::wire::CreateRequest>>(&bytes);
        let _ = rtk_codec::from_slice::<Signed<rtk_links::wire::ConsumeTicket>>(&bytes);
        let _ = rtk_codec::from_slice::<Signed<rtk_links::wire::InvalidateLink>>(&bytes);
        let _ = rtk_codec::from_slice::<rtk_links::deposits::SecretDepositSubmission>(&bytes);
        let _ = rtk_codec::from_slice::<Signed<rtk_links::deposits::DepositAccept>>(&bytes);
        let _ = rtk_codec::from_slice::<Signed<rtk_links::deposits::DepositLanded>>(&bytes);
        let _ = rtk_codec::from_slice::<Signed<rtk_links::gateway::ReadRequest>>(&bytes);
        let _ = rtk_codec::from_slice::<Signed<rtk_links::gateway::PostRequest>>(&bytes);
        let _ = rtk_codec::from_slice::<Signed<rtk_links::gateway::PostPermit>>(&bytes);
        let (live, _) = activate(common::spec(221, LinkLevel::L1, LinkVerb::Post));
        let _ = Deposit::from_age(live.declaration(), None, bytes);
    }
}

#[test]
fn gateway_post_and_serving_revocation_wire_vectors() {
    use rtk_links::gateway::*;
    let request = PostRequest {
        request: RequestId::from_bytes([81; 16]),
        link: id(81),
        space: space(),
        deposit_digest: [18; 32],
        expiry: NOW.saturating_add(DurationMs::from_hours(1)),
        ip: IpClass::Public,
    };
    let signed = Signed::sign(request.clone(), &signer()).unwrap();
    let key = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(3),
        rtk_crypto::KeyClass::Broker,
    );
    let permit = Signed::sign(
        PostPermit {
            request,
            redemption: 1,
            at: NOW,
        },
        &key,
    )
    .unwrap();
    let ended = rtk_proto::AuthorityEvent::LinkEnded {
        space: space(),
        link: id(81),
        end: rtk_proto::LinkEnd::ServingRevoked,
    };
    assert_eq!(
        [
            wire_digest(&signed),
            wire_digest(&permit),
            wire_digest(&ended)
        ],
        [
            "e73d6f63fc1b143014441383359f1ce1e6b0072c7c016e126c9cef5e18496dbd",
            "51ea36121d94bc5d01f5c569c2000651c841553b799700fe4c9d6b9c27e8ea05",
            "2cef2b858a3a5e74fcfaa5ced7f964c0f5bb653ade64b48b588c08ccd4016193"
        ]
    );
}

#[test]
fn cross_process_requests_and_attestations_have_fixed_wire_vectors() {
    use rtk_crypto::{KeyClass, SeededRng, SigningKey};
    use rtk_links::{
        discovery::*, dropbox::*, gateway::*, serving::Method, ticket::EnrollmentAuthorization,
        wire::*,
    };
    let plan = prepare(
        common::spec(81, LinkLevel::L0, LinkVerb::View),
        &authority(),
        NOW,
        &registry(),
    )
    .unwrap();
    let event = plan
        .disclosure_event(attempt(81), &effect_key(), &signer())
        .unwrap();
    let ledger = ledger_from_event(event.clone(), Some(plan.declaration().link));
    let create = NewLink::new(
        plan.activate(&ledger, &effect_key(), NOW).unwrap(),
        None,
        None,
    )
    .unwrap()
    .into_request(vec![1], event, &signer())
    .unwrap();
    let redemption = legacy_redemption(81).statement;
    let consume = Signed::sign(
        ConsumeTicket {
            device: device(),
            space: space(),
            redemption,
            expiry: NOW.saturating_add(DurationMs::from_hours(1)),
            declaration_digest: [18; 32],
            turn: 0,
        },
        &signer(),
    )
    .unwrap();
    let invalidation = InvalidateLink {
        link: id(81),
        space: space(),
        device: device(),
        cause: InvalidationCause::Burn,
    };
    let invalidate = Signed::sign(invalidation.clone(), &signer()).unwrap();
    let read = ReadRequest {
        link: id(81),
        space: space(),
        scope_digest: [18; 32],
        ledger: rtk_proto::LedgerId::from_bytes([81; 16]),
        expiry: NOW.saturating_add(DurationMs::from_hours(1)),
        method: Method::Post,
        ip: IpClass::Public,
    };
    let read_request = Signed::sign(read.clone(), &signer()).unwrap();
    let broker_key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
    let permit = Signed::sign(
        ReadPermit {
            request: read,
            at: NOW,
        },
        &broker_key,
    )
    .unwrap();
    let authority_key =
        SigningKey::generate(&mut SeededRng::from_u64(44), KeyClass::IdentityAuthority);
    let enrollment = Signed::sign(
        EnrollmentAuthorization {
            link: id(81),
            org: OrgId::from_bytes([8; 16]),
            principal: creator(),
            device: device(),
            device_key: signer().verifying_key(),
            mode: rtk_identity::EnrollmentMode::HumanFirstDevice,
            device_code_required: true,
            device_code_approved: true,
            approver: creator(),
            issued_at: NOW,
            expiry: NOW.saturating_add(DurationMs::from_hours(1)),
        },
        &authority_key,
    )
    .unwrap();
    let depositor = Signed::sign(
        DepositorAuthorization {
            link: id(81),
            depositor: creator(),
            device: device(),
            digest: [18; 32],
        },
        &signer(),
    )
    .unwrap();
    let acceptance = Signed::sign(
        DepositAcceptance {
            link: id(81),
            deposit_digest: [18; 32],
            receiver: creator(),
            device: device(),
            poster: format!(
                "link:{}",
                data_encoding::BASE32_NOPAD.encode(id(81).as_bytes())
            ),
            importer: Some(creator()),
            origin: Some(rtk_proto::IngestOrigin::Import),
            trust_floor: "external".into(),
        },
        &signer(),
    )
    .unwrap();
    let root_key = SigningKey::generate(&mut SeededRng::from_u64(44), KeyClass::OrgRoot);
    let home = Signed::sign(
        HomeKtBinding {
            org: "org.example".into(),
            org_id: OrgId::from_bytes([8; 16]),
            origin: "org.example/kt/1".into(),
            log_key: rtk_kt::TransparencySigningKey::from_seed(
                "home-log",
                rtk_kt::NoteRole::Log,
                &[5; 32],
            )
            .unwrap()
            .public_key(),
            vrf: rtk_kt::VrfKey::from_secret(&[7; 32])
                .public_key()
                .to_bytes(),
            issued_at: NOW,
            expiry: NOW.saturating_add(DurationMs::from_days(1)),
        },
        &root_key,
    )
    .unwrap();
    let forward = Signed::sign(
        HandleForward {
            handle: "old@org.example".into(),
            device: device(),
            successor: PrincipalId::from_bytes([77; 16]),
            org: "successor.example".into(),
            issued_at: NOW,
            until: NOW.saturating_add(DurationMs::from_days(90)),
        },
        &signer(),
    )
    .unwrap();
    let actual = [
        ("create", wire_digest(&create)),
        ("consume", wire_digest(&consume)),
        ("invalidate", wire_digest(&invalidate)),
        ("authority-invalidation", wire_digest(&invalidation)),
        ("gateway-request", wire_digest(&read_request)),
        ("gateway-permit", wire_digest(&permit)),
        ("enrollment", wire_digest(&enrollment)),
        ("depositor", wire_digest(&depositor)),
        ("acceptance", wire_digest(&acceptance)),
        ("home", wire_digest(&home)),
        ("forward", wire_digest(&forward)),
        ("serving-revoked", wire_digest(&State::ServingRevoked)),
    ];
    assert_eq!(
        actual.map(|(_, digest)| digest),
        [
            "18827bf12e29bb65c050c3c92af521035cd545009e188ac5c009e3d4d9e6237f",
            "69c7700eff0606f910fa03cbbd0fa0f076b3e362596f5738bbfc7a57368e4b75",
            "e68401f2ac6c86f1de193aba51c2c9161373cfb9e5dc9075f06c550a31e4ebf1",
            "7df4aa826a459c427db20c17491c119b1ed1582276b63be262bfcef047b274a3",
            "84541c99f8a599207b29a0683b144cda62ebfad986dcec75a43241017eba15b7",
            "f5aa855f4626bcdea882d1d3fcfe0feb651d5898a36389f0acd45a2b72fba9a2",
            "f8f8246f807ee543be81bc380b7da1835a4563013bafcca796f8776d95a07e32",
            "17103932e5829f16a15f1bc14bea1f065de50a3f9a62578226ad081d450e46ac",
            "908f9f8da34dfc19639bd28a73202d598f73c6633db63b3230810ee378d95d6e",
            "85154f22202dc9ac5fc6d08c9b0b7b9ba186b87c422d347aaa050cb4ac48f4b0",
            "239aaa66a3294534e30f6dd94a40be9d3817e34b8c402f54eda650f4ae92db56",
            "40a1189cf8a849c1c88b37ac24ec5778e1723f5e8cd65d69474e61e0bbe0b723"
        ]
    );
}
