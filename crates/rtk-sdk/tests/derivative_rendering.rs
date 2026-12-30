//! PRD §6.6: copied prose is readable; nested untrusted copy bytes remain fallible.
use proptest::prelude::*;
use rtk_proto::{ExternalPayload, Payload, Signed, TextPayload};
use rtk_sdk::{DerivedContent, ExportSelection, ProjectionManifest};
use rtk_types::{
    DeviceId, DurationMs, Generation, MessageRef, RetentionClass, SpaceId, ThreadId, Timestamp,
};

fn content(payloads: Vec<Payload>) -> DerivedContent {
    let source = MessageRef {
        space: SpaceId::from_bytes([1; 16]),
        seq: rtk_types::Seq(1),
        header_digest: rtk_types::HeaderDigest::from_bytes([1; 32]),
    };
    let key = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_seed([1; 32]),
        rtk_crypto::KeyClass::Device,
    );
    DerivedContent {
        manifest: Signed::sign(
            ProjectionManifest {
                binding: None,
                selection: ExportSelection {
                    separate_export: false,
                    sources: vec![source],
                    destination: SpaceId::from_bytes([2; 16]),
                    thread: ThreadId::from_bytes([2; 16]),
                    selection_rule: "selected source".into(),
                    audience: Default::default(),
                    projection: true,
                },
                projector: DeviceId::from_bytes([1; 16]),
                source_policy: Generation(1),
                destination_policy: Generation(1),
                retention: RetentionClass::new(DurationMs::ZERO, None).unwrap(),
                burn: Default::default(),
                at: Timestamp::from_millis(1),
                content_digest: rtk_proto::tagged_digest(
                    "ratatoskr.sdk.derivative-content",
                    &payloads,
                )
                .unwrap(),
                attachments: Vec::new(),
                declassified: false,
                host_operated: false,
                limitation: "copied prose carries no execution authority".into(),
            },
            &key,
        )
        .unwrap(),
        payloads,
    }
}

#[test]
fn nested_copies_preserve_prose_order_and_hide_opaque_control_bytes() {
    let text = |text: &str| {
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        })
    };
    let nested = content(vec![
        text("middle"),
        Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "opaque-control".into(),
            body: vec![0, 1, 2],
        }),
    ]);
    let outer = content(vec![
        text("first"),
        Payload::External(ExternalPayload {
            source: "ratatoskr:space/source".into(),
            event_id: "copy".into(),
            content: rtk_codec::to_vec(&nested).unwrap(),
            received_at: Timestamp::from_millis(1),
        }),
        text("last"),
    ]);
    assert_eq!(
        outer.text().unwrap().as_deref(),
        Some("first\nmiddle\nlast")
    );
}

proptest! {
    #[test]
    fn malformed_nested_copy_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..8192)) {
        let outer = content(vec![Payload::External(ExternalPayload {
            source: "ratatoskr:space/source".into(), event_id: "copy".into(),
            content: bytes, received_at: Timestamp::from_millis(1),
        })]);
        let _ = outer.text();
    }
}
