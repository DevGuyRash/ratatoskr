mod common;
use rtk_types::{Outcome, RegistrationId};
use rtk_webhooks::{event::EventId, records::*, registration::Kind};

#[test]
fn webhook_control_bodies_have_stable_rce_encodings() {
    let declared = Declared {
        registration: common::driver::config("https://sink.example/hook", Kind::Ping, 1),
        approval_text: "approved".into(),
        internal_exception: None,
    };
    let dead = DeadLettered {
        registration: RegistrationId::from_bytes([1; 16]),
        event: EventId::new("event_1").unwrap(),
        at: common::now(),
        possible_duplicates: 2,
    };
    let skipped = Skipped {
        event: EventId::new("event_1").unwrap(),
        message: None,
        reason: Outcome::BurnedBeforeDelivery,
    };
    let actual: Vec<_> = [
        rtk_codec::to_vec(&declared).unwrap(),
        rtk_codec::to_vec(&dead).unwrap(),
        rtk_codec::to_vec(&skipped).unwrap(),
    ]
    .into_iter()
    .map(|bytes| data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&bytes)))
    .collect();
    assert_eq!(
        actual,
        [
            "4d7a9dbe1dece6a711730fdc644a060260b47d562301aacaa5633e88d4972b63",
            "2ca37dc0ace23e0ce4d8debcd1d5fb8ca5695ed717a6bcd66c5425515b02238a",
            "8f256c5870a4d1af4dace801b56fbc4935b0acc139ef0de8e8f71631a6ad1718"
        ]
    );
}
