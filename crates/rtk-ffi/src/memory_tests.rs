//! Pure ABI memory tests. Fixtures seed immutable output bytes; assertions exercise C exports.
//! These tests need no OS, crypto, SQLite, TLS or runtime and can run under Miri.
use super::*;

unsafe extern "C" fn noop(_: *mut c_void, _: u64) {}

#[test]
fn output_copy_checks_sizes_preserves_sentinels_and_rejects_stale_handles() {
    for data in [Vec::new(), b"a\0b".to_vec(), "UTF-8 ☃".as_bytes().to_vec()] {
        let handle = handles::insert(Resource::Buffer(data.clone())).unwrap();
        assert_eq!(rtk_buffer_len(handle).value, data.len() as u64);
        let mut dest = vec![0xa5; data.len() + 2];
        if !data.is_empty() {
            assert_eq!(
                // SAFETY: Short capacity is rejected without accessing dest.
                unsafe { rtk_buffer_copy(handle, dest.as_mut_ptr(), data.len() - 1) }.code,
                2
            );
            assert!(dest.iter().all(|byte| *byte == 0xa5));
            assert_eq!(
                // SAFETY: Null is rejected before access to this nonempty buffer.
                unsafe { rtk_buffer_copy(handle, std::ptr::null_mut(), data.len()) }.code,
                2
            );
        }
        // SAFETY: Destination has exactly data.len() writable bytes after offset 1, disjoint
        // from the stored fixture. The surrounding sentinel bytes are outside the copied range.
        let result = unsafe { rtk_buffer_copy(handle, dest.as_mut_ptr().add(1), data.len()) };
        assert_eq!(result.code, 0);
        assert_eq!(&dest[1..1 + data.len()], data);
        assert_eq!(dest[0], 0xa5);
        assert_eq!(dest[data.len() + 1], 0xa5);
        assert_eq!(rtk_free(handle).code, 0);
        assert_eq!(
            // SAFETY: Stale handles fail before the null destination can be accessed.
            unsafe { rtk_buffer_copy(handle, std::ptr::null_mut(), usize::MAX) }.code,
            2
        );
    }
}

#[test]
fn null_oversize_utf8_and_json_inputs_never_form_invalid_references() {
    for len in [0, 1, MAX_BYTES + 1, usize::MAX] {
        // SAFETY: All null ranges are empty or rejected before accessing memory.
        assert_eq!(unsafe { rtk_client_call(0, std::ptr::null(), len) }.code, 2);
    }
    for bytes in [
        b"{\"op\":\"device\"}".as_slice(),
        b"\xff",
        b"null",
        b"{}\0",
        b"{\"op\":\"device\"}{}",
    ] {
        assert_eq!(
            // SAFETY: Borrowed bytes remain initialized and immutable throughout the call.
            unsafe { rtk_client_call(0, bytes.as_ptr(), bytes.len()) }.code,
            2
        );
    }
    assert_eq!(
        // SAFETY: Invalid handles/null callback are rejected; no context is dereferenced.
        unsafe { rtk_stream_poll(0, 0, None, std::ptr::null_mut()) }.code,
        2
    );
}

#[test]
fn real_oversize_inputs_and_results_are_rejected_before_access_or_commit() {
    let bytes = vec![b' '; MAX_BYTES + 1];
    // SAFETY: `bytes` owns the initialized range for this synchronous call.
    assert_eq!(
        // SAFETY: The oversized length is rejected before the pointer is accessed.
        unsafe { rtk_client_call(0, bytes.as_ptr(), bytes.len()) }.code,
        2
    );

    let slot = handles::Reservation::new().unwrap();
    let value = serde_json::Value::String("x".repeat(MAX_BYTES + 1));
    assert_eq!(buffer(slot, value), Err(Outcome::Overloaded));
}

#[test]
fn poll_wait_bounds_are_checked_before_handle_lookup() {
    // SAFETY: The callback is a valid no-op and no context is dereferenced.
    let result = unsafe { rtk_stream_poll(0, MAX_WAIT_MS + 1, Some(noop), std::ptr::null_mut()) };
    assert_eq!(result.code, 2);
    assert_eq!(&result.outcome[..result.outcome_len as usize], b"malformed");
}
