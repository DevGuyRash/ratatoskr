"""Ratatoskr for Python, over the C ABI. Generated from the operation registry; do not edit.

Client.daemon() asks a running daemon, Client.open(directory) carries the endpoint in this process.
Every method returns an Answer with the operation's own outcome. RtkError means that there is none.
"""
import ctypes
import json


class _Result(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint32),
        ("outcome_len", ctypes.c_uint32),
        ("value", ctypes.c_uint64),
        ("outcome", ctypes.c_uint8 * 192),
    ]


class RtkError(Exception):
    """The call has no answer. `outcome` is the exact typed outcome, `code` its group."""

    def __init__(self, outcome, code):
        super().__init__(outcome)
        self.outcome = outcome
        self.code = code


class Answer:
    """`outcome` is None when the operation completed. `result` can come with either."""

    def __init__(self, document, code):
        reply = document["reply"]
        self.document = document
        self.code = code
        self.outcome = reply.get("outcome")
        self.result = reply.get("result")
        self.proposal = reply.get("proposal_id")
        self.reason = reply.get("reason")


def load(path):
    """Load librtk_ffi from `path`. Call it once, before anything else."""
    global _library
    library = ctypes.CDLL(path)
    handle, size, data = ctypes.c_uint64, ctypes.c_size_t, ctypes.c_char_p
    for name, arguments in {
        "rtk_endpoint_open": [data, size],
        "rtk_daemon_open": [data, size],
        "rtk_client_create": [handle],
        "rtk_connector_wss": [data, size],
        "rtk_client_connect": [handle, handle],
        "rtk_client_call": [handle, data, size],
        "rtk_client_secret": [handle, data, size, ctypes.c_void_p, size],
        "rtk_answers_open": [handle, data, size],
        "rtk_answers_next": [handle, ctypes.c_uint32],
        "rtk_stream_cancel": [handle],
        "rtk_buffer_len": [handle],
        "rtk_buffer_copy": [handle, ctypes.c_void_p, size],
        "rtk_free": [handle],
    }.items():
        function = getattr(library, name)
        function.argtypes = arguments
        function.restype = _Result
    library.rtk_abi_version.restype = ctypes.c_uint32
    if library.rtk_abi_version() != ABI_VERSION:
        raise RtkError("capability-absent", 4)
    _library = library


_library = None


def _failure(result):
    return RtkError(bytes(result.outcome[: result.outcome_len]).decode(), result.code)


def _checked(result):
    if result.code:
        if result.value:
            _library.rtk_free(result.value)
        raise _failure(result)
    return result.value


def _document(result):
    if not result.value:
        raise _failure(result)
    try:
        length = _checked(_library.rtk_buffer_len(result.value))
        copy = ctypes.create_string_buffer(length)
        _checked(_library.rtk_buffer_copy(result.value, copy, length))
        return json.loads(copy.raw)
    finally:
        _library.rtk_free(result.value)


def _given(arguments):
    return {name: value for name, value in arguments.items() if value is not None}


class Answers:
    """The answers of a streaming operation. Iterating waits for each of them."""

    def __init__(self, handle):
        self._handle = handle

    def next(self, timeout_ms=60000):
        """The next Answer, or None when none came in time."""
        result = _library.rtk_answers_next(self._handle, timeout_ms)
        if not result.code and not result.value:
            return None
        return Answer(_document(result), result.code)

    def __iter__(self):
        while True:
            answer = self.next()
            if answer is not None:
                yield answer

    def cancel(self):
        """Wake whoever waits, from any thread."""
        _checked(_library.rtk_stream_cancel(self._handle))

    def close(self):
        if self._handle:
            _checked(_library.rtk_free(self._handle))
            self._handle = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Client:
    def __init__(self, handle):
        self._handle = handle

    @classmethod
    def daemon(cls, state_dir=None, agent=None):
        document = {"state_dir": state_dir, "agent": agent}
        data = json.dumps(document).encode()
        return cls(_checked(_library.rtk_daemon_open(data, len(data))))

    @classmethod
    def open(cls, state_dir):
        data = state_dir.encode()
        configuration = _checked(_library.rtk_endpoint_open(data, len(data)))
        try:
            return cls(_checked(_library.rtk_client_create(configuration)))
        finally:
            _library.rtk_free(configuration)

    def connect(self, endpoint, ca=b"", addresses=()):
        """Reach a broker from an endpoint in this process."""
        document = {"endpoint": endpoint, "ca": list(ca), "addresses": list(addresses)}
        data = json.dumps(document).encode()
        connector = _checked(_library.rtk_connector_wss(data, len(data)))
        try:
            _checked(_library.rtk_client_connect(self._handle, connector))
        finally:
            _library.rtk_free(connector)

    def call(self, operation, arguments, secret=None):
        """`secret` is a bytearray for secret.put and secret.restore. Wipe it afterwards."""
        data = json.dumps({"operation": operation, "arguments": arguments}).encode()
        if secret is None:
            result = _library.rtk_client_call(self._handle, data, len(data))
        else:
            value = (ctypes.c_char * len(secret)).from_buffer(secret)
            result = _library.rtk_client_secret(
                self._handle, data, len(data), value, len(secret)
            )
        return Answer(_document(result), result.code)

    def watch(self, operation, arguments):
        data = json.dumps({"operation": operation, "arguments": arguments}).encode()
        return Answers(_checked(_library.rtk_answers_open(self._handle, data, len(data))))

    def close(self):
        if self._handle:
            _checked(_library.rtk_free(self._handle))
            self._handle = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

