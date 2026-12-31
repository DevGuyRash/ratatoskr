"""Drives the library through its generated Python bindings: LIBRARY STATE_DIRECTORY."""
import sys

import ratatoskr

ratatoskr.load(sys.argv[1])
with ratatoskr.Client.open(sys.argv[2]) as client:
    spaces = client.space_list()
    assert spaces.outcome is None and spaces.result["items"] == [], spaces.document
    refused = client.up()
    assert refused.outcome == "capability-absent" and refused.code == 4, refused.document
    with client.inbox_watch() as pages:
        assert pages.next().document["operation"] == "inbox.watch"
        assert pages.next(timeout_ms=0) is None
    try:
        client.call("no.such.operation", {})
    except ratatoskr.RtkError as error:
        assert error.outcome == "malformed"
    else:
        raise AssertionError("an unknown operation has no answer")
