#include "rtk.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

typedef struct fixture {
    rtk_handle configuration;
    rtk_handle connector;
    const uint8_t *enrollment;
    size_t enrollment_len;
    const uint8_t *open_space;
    size_t open_space_len;
    const uint8_t *send;
    size_t send_len;
    const uint8_t *wss;
    size_t wss_len;
    size_t result_size;
    size_t result_alignment;
} fixture;
extern int rtk_fixture_run(int postgres, int (*exercise)(const fixture *));

static void success(rtk_result r) {
    if (r.code != 0) {
        fprintf(stderr, "C call failed: %.*s (code %u)\n", (int)r.outcome_len, r.outcome, r.code);
        abort();
    }
    assert(r.outcome_len == 0);
}
static void outcome_at(rtk_result r, uint32_t code, const char *text, unsigned line) {
    if (r.code != code || r.outcome_len != strlen(text) || memcmp(r.outcome, text, r.outcome_len) != 0) {
        fprintf(stderr, "C line %u expected %s (%u), got %.*s (%u)\n", line, text, code, (int)r.outcome_len, r.outcome, r.code);
    }
    assert(r.code == code);
    assert(r.outcome_len == strlen(text));
    assert(memcmp(r.outcome, text, r.outcome_len) == 0);
}
#define outcome(r, code, text) outcome_at((r), (code), (text), __LINE__)
static char *read_buffer(rtk_handle h) {
    rtk_result len = rtk_buffer_len(h);
    success(len);
    assert(len.value <= RTK_MAX_BYTES);
    char *s = malloc((size_t)len.value + 1);
    assert(s != NULL);
    memset(s, 0x55, (size_t)len.value + 1);
    if (len.value != 0) {
        outcome(rtk_buffer_copy(h, (uint8_t *)s, (size_t)len.value - 1), 2, "malformed");
        assert((unsigned char)s[0] == 0x55);
    }
    rtk_result copy = rtk_buffer_copy(h, (uint8_t *)s, (size_t)len.value);
    success(copy);
    assert(copy.value == len.value);
    assert((unsigned char)s[len.value] == 0x55); /* no terminator/overrun */
    s[len.value] = '\0';
    success(rtk_free(h));
    outcome(rtk_free(h), 2, "malformed");
    return s;
}
static rtk_result call(rtk_handle client, const char *json) {
    return rtk_client_call(client, (const uint8_t *)json, strlen(json));
}
struct callback_state {
    rtk_handle client;
    rtk_handle stream;
    pthread_t thread;
    size_t called;
};
static void event(void *context, uint64_t revision) {
    struct callback_state *state = context;
    (void)revision;
    assert(pthread_equal(state->thread, pthread_self()));
    state->called++;
    rtk_result result = call(state->client, "{\"op\":\"spaces\"}");
    success(result); /* reentrant call: no client lock is held */
    success(rtk_free(result.value));
    outcome(rtk_free(state->stream), 8, "overloaded");
}

static int exercise(const fixture *f) {
    assert(sizeof(rtk_result) == f->result_size);
    assert(_Alignof(rtk_result) == f->result_alignment);
    rtk_result connector = rtk_connector_wss(f->wss, f->wss_len);
    success(connector);
    success(rtk_free(connector.value));
    rtk_result made = rtk_client_create(f->configuration);
    success(made);
    rtk_handle client = made.value;
    outcome(rtk_client_create(f->configuration), 2, "malformed");
    success(rtk_free(f->configuration));
    outcome(rtk_buffer_len(client), 2, "malformed");
    outcome(rtk_client_call(client, NULL, 1), 2, "malformed");
    outcome(rtk_client_call(client, NULL, 0), 2, "malformed");
    outcome(rtk_client_call(client, NULL, SIZE_MAX), 2, "malformed");
    uint8_t invalid[] = {0xff};
    outcome(rtk_client_call(client, invalid, sizeof invalid), 2, "malformed");
    outcome(call(client, "{\"op\":\"device\",\"private_key\":[]}"), 2, "malformed");
    outcome(call(client, "{\"op\":\"secret-export\"}"), 2, "malformed");
    outcome(call(client, "{\"op\":\"pair\"}"), 4, "capability-absent");
    rtk_result enrolled = rtk_client_call(client, f->enrollment, f->enrollment_len);
    success(enrolled);
    success(rtk_free(enrolled.value));
    rtk_result opened = rtk_client_call(client, f->open_space, f->open_space_len);
    success(opened);
    char *info = read_buffer(opened.value);
    assert(strstr(info, "sealed") != NULL);
    free(info);
    success(rtk_client_connect(client, f->connector));
    success(rtk_free(f->connector));
    rtk_result subscribed = rtk_stream_create(client);
    success(subscribed);
    rtk_handle stream = subscribed.value;
    outcome(rtk_free(client), 8, "overloaded");
    struct callback_state state = {client, stream, pthread_self(), 0};
    rtk_result poll = rtk_stream_poll(stream, 0, event, &state);
    success(poll);
    assert(poll.value == 1 && state.called == 1);
    rtk_result sent = rtk_client_call(client, f->send, f->send_len);
    outcome(sent, 8, "durably-queued");
    char *id = read_buffer(sent.value);
    char status_request[256];
    int n = snprintf(status_request, sizeof status_request, "{\"op\":\"outbox-status\",\"id\":%s}", id);
    assert(n > 0 && (size_t)n < sizeof status_request);
    free(id);
    int accepted = 0;
    int received = 0;
    for (size_t attempt = 0; attempt < 60 && (!accepted || !received); ++attempt) {
        rtk_result status = call(client, status_request);
        success(status);
        char *status_json = read_buffer(status.value);
        accepted = strstr(status_json, "Accepted") != NULL;
        free(status_json);
        rtk_result inbox = call(client, "{\"op\":\"inbox\"}");
        success(inbox);
        char *entries = read_buffer(inbox.value);
        /* MessageRef is the SDK's fixed {space,seq,header_digest} object: extract only that
         * object, never parse arbitrary user content with this fixture helper. */
        const char *entry = entries;
        while ((entry = strstr(entry, "\"message\":")) != NULL) {
            const char *ref = entry + strlen("\"message\":");
            const char *end = strchr(ref, '}');
            assert(end != NULL && (size_t)(end-ref) < 160);
            char request[256];
            n = snprintf(request, sizeof request, "{\"op\":\"receive\",\"message\":%.*s}", (int)(end-ref+1), ref);
            assert(n > 0 && (size_t)n < sizeof request);
            rtk_result body = call(client, request);
            if (body.code == 0) {
                char *text = read_buffer(body.value);
                if (strstr(text, "hello from Rust") != NULL) received = 1;
                free(text);
            } else if (body.value != 0) { success(rtk_free(body.value)); }
            entry = end + 1;
        }
        free(entries);
        if (!accepted || !received) success(rtk_stream_poll(stream, 500, event, &state));
    }
    assert(accepted && received);
    success(rtk_stream_cancel(stream));
    size_t prior = state.called;
    outcome(rtk_stream_poll(stream, 0, event, &state), 4, "target-unavailable");
    assert(state.called == prior);
    success(rtk_free(stream));
    success(rtk_free(client));
    outcome(call(client, "{\"op\":\"device\"}"), 2, "malformed");
    success(rtk_free(0));
    return 0;
}
int main(int argc, char **argv) {
    assert(argc == 2);
    assert(rtk_abi_version() == RTK_ABI_VERSION);
    const char *tmpdir = getenv("TMPDIR");
    assert(tmpdir != NULL);
    char path[4096];
    int n = snprintf(path, sizeof path, "%s/standalone-%s", tmpdir, argv[1]);
    assert(n > 0 && (size_t)n < sizeof path);
    rtk_result configuration = rtk_endpoint_open((const uint8_t *)path, (size_t)n);
    success(configuration);
    rtk_result client = rtk_client_create(configuration.value);
    success(client);
    success(rtk_free(configuration.value));
    rtk_result device = call(client.value, "{\"op\":\"device\"}");
    success(device);
    char *document = read_buffer(device.value);
    assert(strstr(document, "\"device\":") != NULL);
    free(document);
    success(rtk_free(client.value));
    int rc = rtk_fixture_run(strcmp(argv[1], "postgres") == 0, exercise);
    if (rc == 0) puts("C ABI enrollment, messaging, streams and ownership passed");
    return rc;
}
