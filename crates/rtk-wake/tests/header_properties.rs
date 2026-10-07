use proptest::prelude::*;
use rtk_types::{PrincipalId, WakeLevel};
use rtk_wake::*;
use serde_json::json;

proptest! {
    #[test]
    fn decoded_headers_always_preserve_wake_shape_and_target_cap(level in 0u8..4, targets in prop::collection::vec(any::<[u8; 16]>(), 0..300)) {
        let level = [WakeLevel::None, WakeLevel::Normal, WakeLevel::Urgent, WakeLevel::Interrupt][usize::from(level)];
        let targets: Vec<_> = targets.into_iter().map(PrincipalId::from_bytes).collect();
        let raw = json!({ "wake_requested": level, "wake_targets": targets });
        let result = serde_json::from_value::<WakeRequest>(raw);
        let unique: std::collections::BTreeSet<_> = targets.iter().copied().collect();
        let valid = (level == WakeLevel::None) == targets.is_empty() && targets.len() <= MAX_WAKE_TARGETS && unique.len() == targets.len();
        prop_assert_eq!(result.is_ok(), valid);
        prop_assert_eq!(WakeRequest::new(level, targets).is_ok(), valid);
        if let Ok(request) = result {
            prop_assert_eq!(request.wake_requested(), level);
            prop_assert_eq!(request.wake_targets(), &unique);
            let encoded = serde_json::to_vec(&request).unwrap();
            prop_assert_eq!(serde_json::from_slice::<WakeRequest>(&encoded).unwrap(), request);
        }
    }

    #[test]
    fn malformed_header_text_never_panics(input in prop::collection::vec(any::<u8>(), 0..8192)) {
        let _ = serde_json::from_slice::<WakeRequest>(&input);
    }
}

#[test]
fn serde_rejects_invariant_bypass_duplicate_and_oversized_targets() {
    let p = PrincipalId::from_bytes([1; 16]);
    for raw in [
        json!({"wake_requested": "none", "wake_targets": [p]}),
        json!({"wake_requested": "urgent", "wake_targets": []}),
        json!({"wake_requested": "urgent", "wake_targets": [p, p]}),
        json!({"wake_requested": "urgent", "wake_targets": vec![p; 100_000]}),
    ] {
        assert!(serde_json::from_value::<WakeRequest>(raw).is_err());
    }
    let oversized: Vec<_> = (0..=MAX_WAKE_TARGETS as u128)
        .map(|n| PrincipalId::from_bytes(n.to_le_bytes()))
        .collect();
    assert!(
        serde_json::from_value::<WakeRequest>(json!({
            "wake_requested": "urgent", "wake_targets": oversized,
        }))
        .is_err()
    );
    assert_eq!(
        WakeRequest::new(WakeLevel::Urgent, [p, p]),
        Err(WakeError::InvalidHeader)
    );
    // Construction also stops before consuming an unbounded caller iterator.
    assert_eq!(
        WakeRequest::new(WakeLevel::Normal, std::iter::repeat(p)),
        Err(WakeError::InvalidHeader)
    );
    assert_eq!(
        WakeRequest::new(
            WakeLevel::Normal,
            (0_u128..).map(|n| PrincipalId::from_bytes(n.to_le_bytes())),
        ),
        Err(WakeError::Overloaded)
    );
}
