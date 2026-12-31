//! Broker and transparency log rotation through the private store (§7.6).
#![forbid(unsafe_code)]

use rtk_broker::{BrokerKeys, KT_KEY_NAME};
use rtk_types::Timestamp;

#[test]
fn each_new_signer_retires_without_revealing_its_seed_or_changing_the_index() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let first = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    let path = dir.join("broker.seed");
    let original = zeroize::Zeroizing::new(std::fs::read(&path).unwrap());
    let mut current = first;
    let vrf = current.transparency_vrf();
    for _ in 0..2 {
        let step = current
            .rotate(dir, None, Timestamp::from_millis(1000))
            .unwrap();
        let c = step.verify().unwrap();
        assert_eq!(c.previous, current.verifying_key());
        assert_eq!(c.previous_log, current.transparency_key());
        assert_ne!(c.previous, c.broker);
        assert_ne!(c.previous_log, c.log);
        assert!(
            current
                .rotate(dir, None, Timestamp::from_millis(1001))
                .is_err()
        );
        current = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
        assert_eq!(c.broker, current.verifying_key());
        assert_eq!(c.log, current.transparency_key());
        assert_eq!(vrf, current.transparency_vrf());
    }
    let mut bytes = zeroize::Zeroizing::new(std::fs::read(&path).unwrap());
    assert!(
        !bytes
            .windows(original.len())
            .any(|w| w == original.as_slice())
    );
    bytes[64] ^= 1;
    std::fs::write(path, bytes.as_slice()).unwrap();
    assert!(BrokerKeys::load_or_create(dir, KT_KEY_NAME).is_err());
}
