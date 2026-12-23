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
            "ae339963c793cc0f6428a88ee88cf13d487309f8292b8f355b379133d5a212a0",
            "2ca37dc0ace23e0ce4d8debcd1d5fb8ca5695ed717a6bcd66c5425515b02238a",
            "8f256c5870a4d1af4dace801b56fbc4935b0acc139ef0de8e8f71631a6ad1718"
        ]
    );
}

/// PRD §4.2/§22.8: ca52d187 registrations need an explicit migration, never inert defaults.
#[test]
fn legacy_registration_encoding_has_a_typed_version_refusal() {
    use rtk_types::{DeviceId, Generation, HasOutcome, PrincipalId, SpaceId, Timestamp};
    use rtk_webhooks::registration::{Challenge, EffectScope, Registration, Stance};
    use rtk_webhooks::signing::SigningMode;
    use serde::{Deserialize, Serialize};
    /// A configuration from before a sink named who runs it.
    #[derive(Serialize, Deserialize)]
    struct LegacyConfig {
        id: RegistrationId,
        kind: Kind,
        registrant: PrincipalId,
        device: DeviceId,
        space: SpaceId,
        space_handle: String,
        sink_url: String,
        sink_generation: Generation,
        capability: rtk_proto::CapabilityRef,
        scope: EffectScope,
        stance: Stance,
        selector: String,
        expires: Timestamp,
        signing_mode: SigningMode,
    }
    #[derive(Serialize, Deserialize)]
    struct LegacyRegistration {
        config: LegacyConfig,
        declared: bool,
        verified_at: Option<Timestamp>,
        pending: Option<Challenge>,
        removed: bool,
        rotation_due: bool,
        internal_exception: Option<String>,
    }
    let config = common::driver::config("https://sink.example/hook", Kind::Ping, 1);
    let legacy = LegacyRegistration {
        config: LegacyConfig {
            id: config.id,
            kind: config.kind,
            registrant: config.registrant,
            device: config.device,
            space: config.space,
            space_handle: config.space_handle,
            sink_url: config.sink_url,
            sink_generation: config.sink_generation,
            capability: config.capability,
            scope: config.scope,
            stance: config.stance,
            selector: config.selector,
            expires: config.expires,
            signing_mode: config.signing_mode,
        },
        declared: false,
        verified_at: None,
        pending: None,
        removed: false,
        rotation_due: false,
        internal_exception: None,
    };
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ca52d187-registration.rce");
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, rtk_codec::to_vec(&legacy).unwrap()).unwrap();
    }
    let old = std::fs::read(path).unwrap();
    let decoded: LegacyRegistration = rtk_codec::from_slice(&old).unwrap();
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), old);
    assert_eq!(
        rtk_codec::from_slice::<Registration>(&old)
            .err()
            .unwrap()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    // The versioned layout that came between them holds the same configuration.
    let between = rtk_codec::to_vec(&(rtk_codec::RECORD_VERSION, &decoded)).unwrap();
    assert_eq!(
        rtk_codec::from_slice::<Registration>(&between)
            .err()
            .unwrap()
            .outcome(),
        Outcome::CapabilityAbsent
    );
}
