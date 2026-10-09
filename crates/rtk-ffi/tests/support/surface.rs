#![allow(dead_code)]
use rtk_ffi::{RtkResult, rtk_buffer_copy, rtk_buffer_len, rtk_client_call, rtk_free};
use serde_json::Value;

pub fn outcome(result: &RtkResult) -> &str {
    std::str::from_utf8(&result.outcome[..result.outcome_len as usize]).unwrap()
}
pub fn success(result: RtkResult) -> u64 {
    assert_eq!(result.code, 0, "{}", outcome(&result));
    result.value
}
pub fn call(client: u64, request: Value) -> RtkResult {
    let data = serde_json::to_vec(&request).unwrap();
    // SAFETY: data is initialized, immutable and live for the synchronous call.
    unsafe { rtk_client_call(client, data.as_ptr(), data.len()) }
}
pub fn read(buffer: u64) -> Value {
    let len = success(rtk_buffer_len(buffer)) as usize;
    let mut bytes = vec![0; len];
    // SAFETY: bytes exclusively owns a writable destination of the exact required length.
    let copied = unsafe { rtk_buffer_copy(buffer, bytes.as_mut_ptr(), len) };
    assert_eq!(success(copied), len as u64);
    success(rtk_free(buffer));
    serde_json::from_slice(&bytes).unwrap()
}
pub fn value(client: u64, request: Value) -> Value {
    read(success(call(client, request)))
}
