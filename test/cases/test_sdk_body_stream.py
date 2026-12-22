"""nginx + xngin + a Go or Rust SDK agent whose allow verdict sets
`BodyStream` / `body_stream` with a 200 KiB replacement: the SDK sends
the VERDICT without the body, then the replacement as BODY frames
within max-frame-size, LAST on the final one. The request replacement
reaches the upstream byte-exact, the response replacement the client.
Before the SDKs streamed it, the 200 KiB body went inline into the
VERDICT, a frame over the engine's 16384 cap: the engine closed the
conn (`bad frame len`) and the request failed closed.

A deny whose 200 KiB page (`Body` / `body`) does not fit one VERDICT
frame is streamed the same way, with or without the flag: the VERDICT
carries the status and content-type, the page follows as BODY frames,
and the client gets it byte-exact (the engine collects it until LAST,
`xngin_body_max` / `xngin_res_body_max` caps it). Before, the SDK
degraded such a deny to its bare status.

A verdict with the flag but no body field is a handler bug: the SDK
answers deny 500 at once instead of announcing BODY frames it never
sends (the engine would wait for them until `xngin_timeout`).

The agents are test helpers: `agents/go/internal/bodystreamagent` and
the Rust `body_stream_agent` example; both pick the verdict from the
`uri` (see their doc comments)."""

import os
import subprocess
import time

import pytest

from resp_tap_util import Backend
from test_sdk_sink import (ALLOW, _cargo_target, _fetch, _missing, _noise,
                           _tail)

GO = os.environ.get("XNGIN_GO", "go")
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# the replacement the test agents send (their fixed size): over one
# frame (16384) many times, under the 256k caps
N = 200 * 1024
# well under it a deny is not the timeout
TIMEOUT_S = 3
BAD_FRAME = "bad frame len"


def _fill(n, seed):
    """the agents' replacement: byte i is (i*7 + seed) % 251, seed 1 on
    a request and 2 on a response; their deny page: seed 3 on a request
    and 4 on a response"""
    return bytes((i * 7 + seed) % 251 for i in range(n))


def _build_go(out, agent="bodystreamagent"):
    try:
        r = subprocess.run(
            [GO, "build", "-o", out, f"./internal/{agent}"],
            cwd=os.path.join(REPO, "agents", "go"),
            capture_output=True, text=True, timeout=300)
    except OSError:
        _missing("go")
    except subprocess.TimeoutExpired as e:
        _missing(f"a working go build of {agent}",
                 "timed out after 300 s\n" + _tail(e.stderr))
    if r.returncode != 0:
        _missing(f"a working go build of {agent}", _tail(r.stderr))
    return out


def _build_rust():
    d = os.path.join(REPO, "agents", "rust")
    try:
        r = subprocess.run(
            ["cargo", "build", "--release", "--example",
             "body_stream_agent"],
            cwd=d, capture_output=True, text=True, timeout=900)
    except OSError:
        _missing("cargo")
    except subprocess.TimeoutExpired as e:
        _missing("a working cargo build of body_stream_agent",
                 "timed out after 900 s\n" + _tail(e.stderr))
    if r.returncode != 0:
        _missing("a working cargo build of body_stream_agent",
                 _tail(r.stderr))
    b = os.path.join(_cargo_target(d), "release", "examples",
                     "body_stream_agent")
    assert os.path.exists(b), b
    return b


@pytest.fixture(scope="module", params=["go", "rust"])
def agent_bin(request, tmp_path_factory):
    """the SDK's test agent, built once per language; skip when the
    toolchain is missing or the build fails (see _missing)"""
    if request.param == "go":
        out = tmp_path_factory.mktemp("bin") / "bodystreamagent"
        return _build_go(str(out))
    return _build_rust()


def _loc(path, be, res=False):
    """a location proxied to `be`, failing closed: request bodies
    inspected up to 256k (the replacement's cap too), held responses
    up to 256k with `res`; xngin_body_replace stays at its default on"""
    hold = "xngin_response on; xngin_res_body_max 256k; " if res else ""
    return (f"location {path} {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout {TIMEOUT_S}s; xngin_fail close; "
            f"xngin_body_inspect on; xngin_body_max 256k; {hold}"
            f"proxy_pass http://127.0.0.1:{be.port}/; }}\n")


def _start(stack, binary, be):
    return stack(agents_rules=[ALLOW],
                 go_agent=[binary, "--listen", "{listen}"],
                 loc_blocks=_loc("/q/", be) + _loc("/r/", be, res=True)
                 ).start()


def _req(s, method, path, body=None):
    """(status, body, seconds) of one request on a fresh connection"""
    t0 = time.monotonic()
    st, _, got = _fetch(s, method, path, body, timeout=TIMEOUT_S * 3)
    return st, got, time.monotonic() - t0


def _diff(got, want):
    """a short account of how `got` differs from `want`"""
    n = min(len(got), len(want))
    at = next((i for i in range(n) if got[i] != want[i]), n)
    return (f"got {len(got)} bytes, want {len(want)}; "
            f"first difference at {at}: {got[at:at + 16]!r}")


def test_request_replacement_reaches_upstream(stack, agent_bin):
    """a POST with a small body: the agent's 200 KiB request replacement
    is what the upstream gets, byte for byte, and the agent conn never
    sent an oversize frame"""
    be = Backend({"/stream": {"body": b"upstream"}})
    try:
        s = _start(stack, agent_bin, be)
        st, got, _ = _req(s, "POST", "/q/stream", _noise(1000, 3))
        assert (st, got) == (200, b"upstream"), (st, got[:200])
        assert [(m, p) for m, p, _ in be.hits] == [("POST", "/stream")]
        body = be.hits[0][2]
        want = _fill(N, 1)
        assert body == want, _diff(body, want)
        assert BAD_FRAME not in s.error_log()
    finally:
        be.close()


def test_response_replacement_reaches_client(stack, agent_bin):
    """a held response: the client gets the agent's 200 KiB response
    replacement byte for byte instead of the upstream body"""
    be = Backend({"/stream": {"headers": {"Content-Type": "text/plain"},
                              "body": _noise(3000, 5)}})
    try:
        s = _start(stack, agent_bin, be)
        st, got, _ = _req(s, "GET", "/r/stream")
        assert st == 200, (st, got[:200])
        want = _fill(N, 2)
        assert got == want, _diff(got, want)
        assert BAD_FRAME not in s.error_log()
    finally:
        be.close()


@pytest.mark.parametrize("method,path,seed", [
    ("POST", "/q/deny", 3),
    ("GET", "/r/deny", 4),
], ids=["request", "response"])
def test_deny_page_reaches_client(stack, agent_bin, method, path, seed):
    """a deny 403 with a 200 KiB text/html page: the client gets the
    status, the content-type and the page byte for byte; on the request
    stream the upstream is never asked. The agent conn never sent an
    oversize frame. Before, the SDK dropped the page (bare 403)"""
    be = Backend({"/deny": {"headers": {"Content-Type": "text/plain"},
                            "body": b"upstream"}})
    try:
        s = _start(stack, agent_bin, be)
        body = _noise(1000, 11) if method == "POST" else None
        st, hdrs, got = _fetch(s, method, path, body,
                               timeout=TIMEOUT_S * 3)
        assert st == 403, (st, got[:200])
        assert hdrs.get("content-type") == "text/html", hdrs
        want = _fill(N, seed)
        assert got == want, _diff(got, want)
        assert hdrs.get("content-length") == str(N), hdrs
        if method == "POST":
            assert be.hits == []
        else:
            assert [(m, p) for m, p, _ in be.hits] == [("GET", "/deny")]
        assert BAD_FRAME not in s.error_log()
    finally:
        be.close()


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/q/flag", _noise(1000, 7)),
    ("GET", "/r/flag", None),
], ids=["request", "response"])
def test_flag_without_body_is_denied_at_once(stack, agent_bin, method,
                                             path, body):
    """the flag with no body field: the SDK answers deny 500 at once
    (the request never reaches the upstream on the request stream),
    not the engine's 503 after xngin_timeout"""
    be = Backend({"/flag": {"headers": {"Content-Type": "text/plain"},
                            "body": b"upstream"}})
    try:
        s = _start(stack, agent_bin, be)
        st, got, took = _req(s, method, path, body)
        assert st == 500, (st, got[:200], took)
        assert took < TIMEOUT_S / 2, took
        if method == "POST":
            assert be.hits == []
        assert b"upstream" not in got
    finally:
        be.close()
