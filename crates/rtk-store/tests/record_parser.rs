use proptest::prelude::*;
use rtk_store::SeqClaim;
use rtk_types::{Generation, RequestId};
proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]
    #[test]
    fn untrusted_claim_blobs_never_cross_the_recorded_identity_boundary(bytes in prop::collection::vec(any::<u8>(),0..8192), request in any::<[u8;16]>(),generation in any::<u64>()) {
        let expected=RequestId::from_bytes(request);
        if let Ok(claim)=SeqClaim::from_record(expected,Generation(generation),&bytes) {
            prop_assert_eq!(claim.request,expected);prop_assert_eq!(claim.generation,Generation(generation));
            prop_assert!(claim.closed_at.is_none_or(|at|at>=claim.claimable_at));
        }
    }
}

#[path = "common/mod.rs"]
#[allow(dead_code)]
mod common;
#[test]
fn invalid_claim_interval_is_rejected_before_persistence() {
    let mut claim = common::claim(RequestId::from_bytes([8; 16]));
    claim.closed_at = Some(rtk_types::Timestamp::UNIX_EPOCH);
    assert!(claim.to_record().is_err());
}

proptest::proptest! {
    #[test]
    fn restore_gate_rejects_unknown_strings(value in ".*") {
        let result=rtk_store::restore_refusal_from_record(Some(&value));
        proptest::prop_assert_eq!(result.is_ok(),value=="journal-unavailable" || value=="outcome-unknown: evidence-gap");
    }
}
