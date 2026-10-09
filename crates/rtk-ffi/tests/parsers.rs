//! Untrusted UTF-8/JSON and integer handles through the public ABI.
use proptest::prelude::*;
use rtk_ffi::*;

proptest! {
    #[test]
    fn arbitrary_input_and_invalid_handles_are_rejected_without_unwinding(bytes in prop::collection::vec(any::<u8>(), 0..8192), id in any::<u64>()) {
        // No resources are provisioned in this process; every integer is an invalid handle.
        // SAFETY: bytes owns the initialized input for the synchronous call.
        let result = unsafe { rtk_client_call(id, bytes.as_ptr(), bytes.len()) };
        prop_assert_eq!(result.code, 2);
        prop_assert_eq!(&result.outcome[..result.outcome_len as usize], b"malformed");
        prop_assert_eq!(result.value, 0);
        prop_assert_eq!(rtk_buffer_len(id).code, 2);
    }
}

#[test]
fn pointer_bounds_are_checked_before_access_and_headers_match_constants() {
    for len in [0, 1, MAX_BYTES + 1, isize::MAX as usize, usize::MAX] {
        // SAFETY: Null/zero and rejected null/oversized ranges need no readable allocation.
        assert_eq!(unsafe { rtk_client_call(0, std::ptr::null(), len) }.code, 2);
    }
    let header = include_str!("../include/rtk.h");
    assert!(header.contains(&format!("#define RTK_OUTCOME_BYTES {OUTCOME_BYTES}")));
    assert!(header.contains(&format!("#define RTK_MAX_WAIT_MS {MAX_WAIT_MS}u")));
    for outcome in rtk_api::outcomes::samples() {
        assert!(outcome.to_string().len() <= OUTCOME_BYTES);
    }
}
