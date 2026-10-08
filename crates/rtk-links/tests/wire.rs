mod common;
use common::*;
use rtk_links::{
    LinkLevel, LinkVerb, admission::SealedJoinRequest, dropbox::Deposit, linkbox::Provenance,
    machine::*, ticket::Redemption,
};
use rtk_proto::{KeyPackageRef, Signed};
use rtk_types::*;

// Public wire values plus canonical-byte digests are compatibility vectors. Cryptography
// itself is tested through interop; these fix the service's RCE schemas and statement tags.
fn wire_digest<T: serde::Serialize + serde::de::DeserializeOwned>(value: &T) -> String {
    let bytes = rtk_codec::to_vec(value).unwrap();
    let restored: T = rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(rtk_codec::to_vec(&restored).unwrap(), bytes);
    data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&bytes))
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
            content_digest: rtk_crypto::sha256(b"compatibility fixture"),
        },
        &signer(),
    )
    .unwrap();
    let redemption = Redemption::sign(
        id(70),
        creator(),
        device(),
        Some(KeyPackageRef([17; 32])),
        &signer(),
    )
    .unwrap();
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
        depositor: PrincipalId::from_bytes([8; 16]),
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
            "3a13908becd2976e7ee9b4bf526ee39183b8f5d42c8c2e7bfba363c43e67f0ad",
            "ff774ee4d673c0cfa3ef03f51a0c7a3cd1af83adf421bf22627be8a0a7432575",
            "ca2378019e85f92d68b7afad569e1ebe8fd8b111be39c355e64df74c0deea042",
            "f77211083f6e2a5e999cb59162a1b375aa9fc7e624240c46d50380a5f0bb511a",
        ]
    );
}

proptest::proptest! {
    #[test]
    fn domain_frames_reject_hostile_rce_without_panicking(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..8192)) {
        let _ = rtk_codec::from_slice::<Signed<rtk_links::wire::CreateRequest>>(&bytes);
        let _ = rtk_codec::from_slice::<Signed<rtk_links::wire::ConsumeTicket>>(&bytes);
        let _ = rtk_codec::from_slice::<Signed<rtk_links::wire::InvalidateLink>>(&bytes);
        let _ = rtk_codec::from_slice::<rtk_links::dropbox::ScreenedDeposit>(&bytes);
        let _ = rtk_codec::from_slice::<Signed<rtk_links::gateway::ReadRequest>>(&bytes);
        let (live, _) = activate(common::spec(221, LinkLevel::L1, LinkVerb::Post));
        let _ = Deposit::from_age(live.declaration(), creator(), bytes);
    }
}
