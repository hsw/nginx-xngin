"""$xngin_error across an internal redirect.

An error_page hop clears the module's request context, so the error of
the step that led to the error page was lost: the error page's access
log line read `-`. $xngin_error now keeps it there, unless the error
page's own location runs a step that sets an error of its own. The
other $xngin_* variables keep reading the current location alone.
"""

import pytest

import stacklib
import xnap
from resp_path_util import http_resp, raw_backend  # noqa: F401

LOG_FORMAT = ("log_format eplog '$request_uri $status "
              "err=$xngin_error';")
LOG = "access_log logs/ep.log eplog;"

# a verdict whose last entry does not decode (a truncated INT32 varint):
# err=proto, and the fail policy answers
MALFORMED = {"action": "allow",
             "raw_kv_hex": (xnap.enc_varint(1) + b"x"
                            + bytes([xnap.VT_INT32]) + b"\x80").hex()}


def _xloc(path, inner, timeout="300ms", fail="close"):
    return (f"location {path} {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout {timeout}; xngin_fail {fail}; {inner} }}\n")


def _stack(stack, rules, loc):
    return stack(agents_rules=[{"default": {"action": "allow"},
                                "rules": rules}],
                 main_extra=LOG_FORMAT, srv_extra=LOG,
                 loc_blocks=loc).start()


def _line(s, uri):
    """the ep.log line of `uri` (the client's), without the uri"""
    log = s.wait_log(lambda t: stacklib.uri_lines(t, uri), name="ep.log")
    lines = stacklib.uri_lines(log, uri)
    assert len(lines) == 1, (uri, log)
    return lines[0].split(" ", 1)[1]


def test_fail_close_timeout_error_kept_on_error_page(stack):
    """A fail-close timeout answers 503; error_page sends it to a page
    the module does not inspect. The line has err=timeout, as the same
    timeout without the hop has."""
    rules = [{"match": {"uri_contains": "/slow"},
              "verdict": {"action": "allow"},
              "behavior": {"delay_ms": 1500}}]
    loc = (_xloc("/t/", "error_page 503 /ep; proxy_pass http://backend;")
           + "location = /ep { return 503 'ep'; }\n")
    s = _stack(stack, rules, loc)
    st, _, body = s.request("/t/slow")
    assert (st, body) == (503, b"ep"), (st, body)
    assert _line(s, "/t/slow") == "503 err=timeout"


def test_deny_error_page_has_no_error(stack):
    """A deny is no error: after its error_page hop the line still has
    none, and no error from elsewhere shows up there"""
    rules = [{"match": {"uri_contains": "/d/"},
              "verdict": {"action": "deny", "status": 403}}]
    loc = (_xloc("/d/", "error_page 403 /ep; proxy_pass http://backend;")
           + "location = /ep { return 403 'ep'; }\n")
    s = _stack(stack, rules, loc)
    st, _, body = s.request("/d/1")
    assert (st, body) == (403, b"ep"), (st, body)
    assert _line(s, "/d/1") == "403 err=-"


@pytest.mark.parametrize("page, want", [
    ("/ep-ok", "proto"),        # its step has no error: the first one's
    ("/ep-slow", "timeout"),    # its step has an error: its own wins
])
def test_error_page_location_with_its_own_step(stack, raw_backend, page,
                                               want):
    """A malformed verdict under fail open lets the request through with
    err=proto; the upstream's 404 goes to an error page whose location
    runs a step of its own. Without an error of its own the line has the
    first step's; with one (a fail-open timeout), its own."""
    be = raw_backend({"/o/1": http_resp(404, {}, b"gone")})
    rules = [{"match": {"uri_contains": "/o/"}, "verdict": MALFORMED},
             {"match": {"uri_contains": "/ep-slow"},
              "verdict": {"action": "allow"},
              "behavior": {"delay_ms": 1500}}]
    loc = (_xloc("/o/", f"proxy_intercept_errors on; "
                        f"error_page 404 = {page}; "
                        f"proxy_pass http://{be.addr};", fail="open")
           + _xloc("= /ep-ok", "proxy_pass http://backend;", fail="open")
           + _xloc("= /ep-slow", "proxy_pass http://backend;",
                   fail="open"))
    s = _stack(stack, rules, loc)
    st, _, _ = s.request("/o/1")
    assert st == 200, st
    assert _line(s, "/o/1") == f"200 err={want}"
    # the error page's step ran: the agent got its NOTIFY
    a = s.agents[0]
    last = stacklib.poll(lambda: a.stats().get("last_request") or {},
                         lambda n: n.get("uri") == page, 3.0)
    assert last.get("uri") == page, last
