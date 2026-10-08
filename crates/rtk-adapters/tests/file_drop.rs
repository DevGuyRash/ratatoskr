mod common;

use rtk_adapters::file_drop::FileDrop;
use rtk_crypto::{HpkeEnvelope, X25519Public};
use rtk_proto::{Payload, SecretEnvelope, SecretPayload};
use rtk_types::{DeviceId, SecretHandle, SecretHandleId, SecretKind, Timestamp, WakeLevel};
use rtk_wake::NotificationFlags;
use std::fs;

#[test]
fn only_dispatchable_content_and_local_flags_are_written() {
    let dir = tempfile::tempdir().unwrap();
    let drop = FileDrop::open(dir.path().join("inbox")).unwrap();
    let message = common::text("hello\nworld", WakeLevel::None);
    let flags = NotificationFlags {
        mentioned: true,
        replied_to: false,
    };
    let written = drop.write(&message, flags).unwrap();
    let contents = FileDrop::read(&written.path).unwrap();
    assert_eq!(contents.text, "hello\nworld");
    assert_eq!(contents.flags, flags);
    assert_eq!(
        contents.message,
        message.message().annotation().statement.message_ref()
    );
    assert_eq!(drop.write(&message, flags).unwrap(), written);
    assert_eq!(drop.records().unwrap(), vec![written.path]);
}

#[test]
fn secret_file_bytes_contain_only_the_handle() {
    let dir = tempfile::tempdir().unwrap();
    let drop = FileDrop::open(dir.path().join("inbox")).unwrap();
    let secret = SecretPayload {
        handle: SecretHandle::new(
            SecretHandleId::from_bytes([6; 16]),
            "sensitive-name".to_owned(),
            SecretKind::Token,
            Vec::new(),
            None,
            Timestamp::from_millis(100),
            Vec::new(),
        ),
        envelopes: vec![SecretEnvelope {
            device: DeviceId::from_bytes([4; 16]),
            custodian_key: X25519Public::from_bytes([7; 32]),
            envelope: HpkeEnvelope {
                enc: [8; 32],
                ciphertext: b"secret-envelope-sentinel".to_vec(),
            },
        }],
        policy: b"secret-policy-sentinel".to_vec(),
    };
    let handle = secret.handle.id().to_string();
    let message = common::dispatch(Payload::Secret(secret), WakeLevel::None);
    let written = drop.write(&message, NotificationFlags::default()).unwrap();
    let bytes = fs::read(&written.path).unwrap();
    assert!(bytes.windows(handle.len()).any(|s| s == handle.as_bytes()));
    for forbidden in [
        "secret-envelope-sentinel",
        "secret-policy-sentinel",
        "sensitive-name",
    ] {
        assert!(
            !bytes
                .windows(forbidden.len())
                .any(|s| s == forbidden.as_bytes())
        );
    }
    assert_eq!(
        FileDrop::read(written.path).unwrap().text,
        format!("secret handle: {handle}")
    );
}
