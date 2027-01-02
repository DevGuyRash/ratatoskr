#ifndef RTK_FFI_H
#define RTK_FFI_H

/* Ratatoskr C ABI v1, PRD 17.5. Authoritative handwritten header, compiled and
 * exercised by tests/c_client.rs. Requires C11 or C++11, ordinary native layout
 * (no packing), and the target's C calling convention. No allocator crosses ABI.
 */
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RTK_ABI_VERSION 1u
#define RTK_OUTCOME_BYTES 192
#define RTK_MAX_BYTES 8388608u
#define RTK_MAX_WAIT_MS 60000u

/* Opaque, process-local IDs, never addresses; zero is invalid. Never forge, reuse
 * after free, or transfer between processes. Wrong-kind/stale IDs are rejected.
 */
typedef uint64_t rtk_handle;

/* code: rtk-api's outcome->exit-code table; see README.md. Success without a
 * reported outcome has code=0 and outcome_len=0. outcome is UTF-8, length
 * delimited, not necessarily NUL-terminated. Do not free it. value's meaning is
 * per function. Nonzero code can still return an owned buffer (send's queued ID,
 * ceremony-required's proposal_id). Free every returned handle exactly once.
 */
typedef struct rtk_result {
    uint32_t code;
    uint32_t outcome_len;
    uint64_t value;
    uint8_t outcome[RTK_OUTCOME_BYTES];
} rtk_result;

/* Opens an endpoint state directory and returns a configuration handle. The path
 * contains no secret value; keys, store and identity are created by the SDK.
 * Unsupported platform keystores return capability-absent. The path is UTF-8
 * bytes in one readable allocation and is bounded by RTK_MAX_BYTES.
 */
rtk_result rtk_endpoint_open(const uint8_t *path, size_t length);

/* Builds a pinned outbound WSS connector from a JSON document containing
 * endpoint, DER private CA bytes and an IP address allowlist. The document has
 * no endpoint keys or credentials. Returns a connector handle for
 * rtk_client_connect; free it after connecting. */
rtk_result rtk_connector_wss(const uint8_t *document, size_t length);

/* Returns RTK_ABI_VERSION for runtime/header compatibility checks. */
uint32_t rtk_abi_version(void);

/* Consumes a host-provisioned configuration once; configuration handle remains
 * owned by caller and must be freed. Returns client handle in value. The Rust
 * host uses rtk_ffi::prepare, prepare_existing, or rtk_endpoint_open (README.md).
 * Only rtk_client_secret accepts a secret value, and no function returns one.
 */
rtk_result rtk_client_create(rtk_handle configuration);

/* Consumes a host-provisioned rtk-net WSS connector once. Free its handle after
 * this call. Starts an owned SDK driver; return does not assert authentication
 * or delivery. A client can have only one driver; duplicates are cas-conflict.
 */
rtk_result rtk_client_connect(rtk_handle client, rtk_handle connector);

/* JSON request grammar in README.md. Input is readable initialized UTF-8 bytes
 * in one allocation, immutable until return; no pointer is retained. NULL is
 * allowed for len=0 only (empty input is malformed JSON). len>RTK_MAX_BYTES is
 * rejected before access. Returns an owned JSON buffer handle in value.
 * Invalid raw addresses cannot be checked: C must supply valid memory ranges.
 * Calls are synchronous, may block, and must run outside a Tokio runtime;
 * attempting one inside Tokio returns failed.
 * One client operation at a time: concurrent operations return overloaded.
 * A send returns durably-queued, code 8, and its outbox ID; do not resend merely
 * because its code is nonzero. Inspect outbox-status/sent-ref instead.
 * A view-once message is shown by take-view alone, which returns its content once:
 * acknowledge it when it was shown. receive never spends a view (README.md).
 */
rtk_result rtk_client_call(rtk_handle client, const uint8_t *data, size_t len);

/* A client of the running daemon. JSON document {"state_dir":..., "agent":...},
 * both optional; the environment names the daemon without a directory. Input
 * rules as rtk_client_call. No daemon is started. value is a client handle.
 */
rtk_result rtk_daemon_open(const uint8_t *data, size_t len);

/* secret.put and secret.restore with the value they store. Both ranges follow
 * the input rules of rtk_client_call. The value goes to the custodian only and
 * is in no answer. The library wipes its copy; wipe yours after the call.
 */
rtk_result rtk_client_secret(rtk_handle client, const uint8_t *data, size_t len,
                             const uint8_t *secret, size_t secret_len);

/* Answers of a streaming registry operation. value is an owned stream handle:
 * cancel with rtk_stream_cancel, release with rtk_free, both before the client.
 */
rtk_result rtk_answers_open(rtk_handle client, const uint8_t *data, size_t len);

/* Waits at most timeout_ms (RTK_MAX_WAIT_MS). value is an owned JSON buffer, or
 * zero with code 0 when none came in time. Ended or cancelled:
 * target-unavailable. A concurrent wait on the same stream: overloaded.
 */
rtk_result rtk_answers_next(rtk_handle answers, uint32_t timeout_ms);

/* value is a byte count, NOT a handle. */
rtk_result rtk_buffer_len(rtk_handle buffer);

/* Copies all bytes or none. Does not append NUL. Destination must be writable,
 * disjoint from library memory, and exclusively accessible until return.
 * Short capacity/NULL for nonempty data returns malformed, writing nothing.
 * value is bytes copied, NOT a handle. Buffers contain UTF-8 JSON.
 */
rtk_result rtk_buffer_copy(rtk_handle buffer, uint8_t *destination, size_t capacity);

/* Coalescing SDK inbox/outbox/space change notification. First poll immediately
 * signals the current revision; subsequent polls wait for change. Read snapshots
 * with client_call. Revisions may wrap and are not message cursors. Returns an
 * owned stream handle. The client must outlive all its streams.
 */
rtk_result rtk_stream_create(rtk_handle client);

typedef void (*rtk_event_callback)(void *context, uint64_t revision);

/* At most one callback per call, on the polling thread. Callback/context are
 * borrowed only for this call. Callback must not throw, unwind or longjmp.
 * It may call client operations or cancel this stream. Recursive poll/free of
 * this stream returns overloaded. Different streams may be polled concurrently.
 * Timeout: success with value=0 and no callback. Callback ran: value=1 (neither
 * is a handle). Cancelled stream: target-unavailable. NULL callback: malformed.
 */
rtk_result rtk_stream_poll(rtk_handle stream, uint32_t timeout_ms,
                           rtk_event_callback callback, void *context);

/* Wakes a pending poll. Safe from another thread or callback. Cancellation is
 * permanent; an already admitted callback may finish. Join the polling caller,
 * then free the stream before freeing context or unloading callback code.
 */
rtk_result rtk_stream_cancel(rtk_handle stream);

/* Releases any owned handle. Zero is a no-op; double free is malformed. Busy
 * stream/client or client with live streams: overloaded; handle remains owned.
 * After successful stream free no callback can run. Free streams first. Client
 * free closes/joins its SDK driver and drops the runtime. No automatic retry of
 * application operations occurs. A panic becomes outcome-unknown, code 6;
 * reconcile durable state before retrying a mutating operation.
 */
rtk_result rtk_free(rtk_handle handle);

#ifdef __cplusplus
}
#endif
#endif
