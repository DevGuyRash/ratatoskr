//! The new sealed coordination/control inputs use bounded canonical RCE (PRD §4.2, §6.6 and §14).
use proptest::prelude::*;
use rtk_delivery::{BudgetCommand, CoordinationCommand, SafetyCommand};

fn roundtrip<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) {
    if let Ok(value) = rtk_codec::from_slice_with_limits::<T>(
        bytes,
        rtk_codec::Limits {
            max_size: 4096,
            max_depth: 16,
            max_seq_len: 1024,
        },
    ) {
        assert_eq!(rtk_codec::to_vec(&value).unwrap(), bytes);
    }
}
proptest! {
    #[test]
    fn malformed_coordination_is_bounded_and_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        roundtrip::<CoordinationCommand>(&bytes);
        roundtrip::<SafetyCommand>(&bytes);
        roundtrip::<BudgetCommand>(&bytes);
    }
}
