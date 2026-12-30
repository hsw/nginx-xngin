"""nginx + xngin + the leak_watch example agent end to end: phrases
(--pm-file) or regexes (--re-file) found in tapped (`xngin_response
async`) or held (`xngin_response on`) response bodies, any
Content-Encoding, one JSON event line per hit. A tap is only watched:
its response reaches the client as is. A held response with a hit is
denied under `--action deny`, else allowed. The agent's counters are
read from --metrics-listen's /metrics."""

import errno
import gzip
import json
import os
import pathlib
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import weakref

import pytest

import stacklib
from event_receiver import NO_SOCKET, EventReceiver, socket_lines
from resp_tap_util import FRAME, Backend, prom_parse, raw_get, type_map
from stacklib import poll

ALLOW = {"default": {"action": "allow"}, "rules": []}

PM = "# leak phrases\nSQL syntax error\nTraceback (most recent call last)\n"
RE = "# database errors\nORA-\\d{5}\n(?i)fatal error\n"

LOC = """xngin_response async; xngin_response_group waf if=$tapped;
    xngin_res_body_max 64k;
    xngin_header_include content-type host x-request-id;"""

# the types the locations tap (LOC) and hold (_hold)
TYPE_MAPS = (type_map("text/plain", "text/html", "application/json",
                      "application/javascript", "text/javascript",
                      var="$tapped")
             + type_map("text/plain", "text/html", "application/json",
                        var="$held"))

HOST = {"Host": "www.example.com"}


def _missing(what, detail=""):
    """a missing tool (or a cargo build that fails) skips the test; with
    XNGIN_REQUIRE_CARGO=1 (the CI job that must run these tests) it
    fails instead. `detail`: a stderr tail to show"""
    msg = f"{what} is missing" + (f":\n{detail}" if detail else "")
    if os.environ.get("XNGIN_REQUIRE_CARGO") == "1":
        pytest.fail(f"{msg}\n(XNGIN_REQUIRE_CARGO=1)")
    pytest.skip(msg)


def _tail(err):
    """the end of a build's stderr (str, bytes or None)"""
    if isinstance(err, bytes):
        err = err.decode(errors="replace")
    return (err or "")[-3000:]


@pytest.fixture(scope="module")
def leak_watch_bin():
    """release-build the leak_watch example agent; skip when cargo is
    missing, the build fails or times out (see _missing)"""
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                        "..", ".."))
    d = os.path.join(repo, "agents", "rust")
    try:
        r = subprocess.run(
            ["cargo", "build", "--release", "--example", "leak_watch"],
            cwd=d, capture_output=True, text=True, timeout=900)
    except OSError:
        _missing("cargo")
    except subprocess.TimeoutExpired as e:
        _missing("a working cargo build of leak_watch",
                 "timed out after 900 s\n" + _tail(e.stderr))
    if r.returncode != 0:
        _missing("a working cargo build of leak_watch", _tail(r.stderr))
    b = os.path.join(d, "target", "release", "examples", "leak_watch")
    assert os.path.exists(b), b
    return b


@pytest.fixture(scope="module")
def codecs():
    """(brotli.compress, zstd compress); skip when an encoder is
    missing (see _missing)"""
    try:
        import brotli
    except ImportError:
        _missing("the Python brotli module")
    try:
        import zstandard
    except ImportError:
        _missing("the Python zstandard module")
    return brotli.compress, zstandard.ZstdCompressor().compress


def _page(text):
    return (b"<html><body><h1>Error</h1><pre>" + text + b"</pre>"
            + b"x" * 3000 + b"</body></html>")


def _noise(n):
    """pseudo-random lower-case text, barely compressible (the Rust
    tests' noise())"""
    x, out = 7, bytearray()
    for _ in range(n):
        x = (x * 6364136223846793005 + 1) & 0xFFFFFFFFFFFFFFFF
        out.append(b"abcdefghijklmnopqrstuvwxyz .<>/"[(x >> 59) % 31])
    return bytes(out)


def _route(ct, body, ce=None):
    h = {"Content-Type": ct}
    if ce:
        h["Content-Encoding"] = ce
    return {"headers": h, "body": body}


def _pm_routes(codecs):
    br, zst = codecs
    p = _page(b"You have an error in your SQL syntax error near '1'")
    tb = b'{"err":"Traceback (most recent call last): x"}'
    # 48 KB of noise with the phrase near its end: each coding
    # compresses it to 20-60 KB, more than one BODY frame, all of it
    # within the 64k tap and the default --max-decoded
    big = _noise(47_000) + b" SQL syntax error " + _noise(1_000)
    r = {
        "/plain": _route("text/html", p),
        "/gz": _route("text/html", gzip.compress(p), "gzip"),
        "/json": _route("application/json", tb),
        "/json-br": _route("application/json", br(tb), "br"),
        "/json-zst": _route("application/json", zst(tb), "zstd"),
        "/big-gz": _route("text/plain", gzip.compress(big), "gzip"),
        "/big-br": _route("text/plain", br(big), "br"),
        "/big-zst": _route("text/plain", zst(big), "zstd"),
        # the phrase across the first BODY frame boundary
        "/straddle": _route("text/plain", b"z" * (FRAME - 8)
                            + b" SQL syntax error " + b"z" * 10000),
        "/clean": _route("text/html", b"<p>nothing here</p>"),
        # not a listed type: never tapped
        "/img": _route("image/png", b"\x89PNG SQL syntax error"),
        # past the 64k raw tap
        "/big": _route("text/plain", b"y" * 100000 + b" SQL syntax error"),
        # inside the tap of a body the tap cuts
        "/late": _route("text/plain", b"z" * 30000 + b" SQL syntax error "
                        + b"z" * 100000),
    }
    for u in ("/big-gz", "/big-br", "/big-zst"):
        n = len(r[u]["body"])
        assert FRAME < 20 * 1024 < n < 60 * 1024, (u, n)
    return r


def _hold(body_max="1m"):
    """the directives of a location that holds its responses for
    leak_watch (`xngin_response on`): the request step hold needs goes
    to the same agent, request bodies are inspected (a POST would
    stream BODY frames unless the agent answers at its NOTIFY), and
    the request is logged to logs/leak.log too (LEAK_LOG)"""
    return f"""xngin_enable on; xngin_group waf;
    xngin_timeout 5s; xngin_fail close;
    xngin_body_inspect on; xngin_body_max 1m;
    xngin_response on; xngin_response_group waf if=$held;
    xngin_res_body_max {body_max};
    xngin_header_include content-type host x-request-id;
    access_log logs/access.log xnginlog;
    access_log logs/leak.log leaklog;"""


# the verdict as nginx logged it, for a _hold() location
LEAK_LOG = ("log_format leaklog 'uri=$uri status=$status "
            "act=$xngin_action reason=\"$xngin_reason\" "
            "err=\"$xngin_error\" aus=$xngin_agent_us';")


# the /metrics port each stack's agent was given (_start's `metrics`)
_GIVEN_PORT = weakref.WeakKeyDictionary()


def _start(stack, tmp_path, binary, be, flag, text, extra=(), wrap=(),
           loc=LOC, loc_extra="", metrics=0):
    """`wrap`: argv in front of the agent's (a launcher that execs it).
    `loc`: the directives of location /w/ (default: a tap; _hold() for
    held responses); `loc_extra`: more blocks after location /w/.
    `metrics`: the loopback port of the agent's /metrics (see _metrics),
    0 for one the agent picks and names on stderr, None for no
    --metrics-listen"""
    lst = tmp_path / "list.txt"
    lst.write_text(text)
    ev = tmp_path / "events.jsonl"
    m = () if metrics is None else ("--metrics-listen",
                                    f"127.0.0.1:{metrics}")
    s = stack(agents_rules=[ALLOW],
              go_agent=[*wrap, binary, "--listen", "{listen}", flag, str(lst),
                        "--events", str(ev), *m, *extra],
              loc_blocks=(f"location /w/ {{ {loc}\n    "
                          f"proxy_pass http://127.0.0.1:{be.port}/; }}\n"
                          + loc_extra),
              main_extra=TYPE_MAPS + LEAK_LOG)
    s = s.start()
    if metrics:
        _GIVEN_PORT[s] = metrics
    return s, ev


def _header(headers, name):
    """the value of `name` (lower case) in an event's headers object,
    whose names keep the spelling nginx sent; None without it"""
    for k, v in (headers or {}).items():
        if k.lower() == name:
            return v
    return None


def _event(rec):
    """the fields of an event the tests check, read from its ModSecurity
    v3 audit-log record (the leak_watch README, "Events"), whose shape
    is checked on the way: `matched` is the first matched list line,
    `rules` the ruleIds of every one; `host`, `ct` and
    `encoding` are "" without one, `x_request_id` and `client_ip`
    absent; the `transaction.leak_watch` fields as they are"""
    assert list(rec) == ["transaction"], rec
    t = rec["transaction"]
    req, res, lw, msgs = (t["request"], t["response"], t["leak_watch"],
                          t["messages"])
    assert msgs and t["producer"]["connector"] == "xngin", t
    for m in msgs:
        d = m["details"]
        assert d["ruleId"] == d["lineNumber"] and d["ruleId"].isdigit(), m
    deny = lw["action"] == "deny"
    assert t["is_interrupted"] is deny, t
    assert t["producer"]["secrules_engine"] == \
        ("On" if deny else "DetectionOnly"), t
    e = {"uri": req["uri"], "method": req["method"],
         "host": req.get("hostname", ""), "status": res["http_code"],
         "ct": _header(res.get("headers"), "content-type") or "",
         "matched": msgs[0]["message"],
         "rules": [m["details"]["ruleId"] for m in msgs], **lw}
    if "client_ip" in t:
        e["client_ip"] = t["client_ip"]
    rid = _header(req.get("headers"), "x-request-id")
    if rid is not None:
        e["x_request_id"] = rid
    return e


def _events(ev, n, timeout=5.0):
    """the complete event lines (ending in a newline) once there are `n`
    (or at the timeout), each one read with _event: a line that is not
    JSON, or not an event record, fails"""
    end = time.time() + timeout
    out = []
    while time.time() < end:
        if ev.exists():
            out = [_event(json.loads(line)) for line in
                   ev.read_text().splitlines(keepends=True)
                   if line.endswith("\n")]
            if len(out) >= n:
                break
        time.sleep(0.1)
    return out


def _log(s):
    """the agent's stderr so far: `s` is a stack (its agent0.log) or the
    path of a file the agent's stderr goes to"""
    p = s if isinstance(s, (str, os.PathLike)) else \
        os.path.join(s.root, "agent0.log")
    with open(p) as f:
        return f.read()


def _metrics_port(s):
    """the port of the agent's /metrics: the one _start was given, or
    the one its startup line names (`s` as in _log)"""
    if not isinstance(s, (str, os.PathLike)) and s in _GIVEN_PORT:
        return _GIVEN_PORT[s]
    m = re.search(r"metrics on http://127\.0\.0\.1:(\d+)/metrics\n",
                  _log(s))
    assert m, _log(s)[-2000:]
    return int(m[1])


def _metrics(s):
    """the agent's /metrics, parsed strictly (prom_parse)"""
    st, h, body, _ = raw_get(_metrics_port(s), "/metrics")
    assert st == 200, (st, body[:300])
    assert h["content-type"] == "text/plain; version=0.0.4; charset=utf-8", h
    return prom_parse(body.decode())


def _flat(fams):
    """{short name: value} of the families without labels, the prefix
    (leak_watch_, xngin_rs_) and _total dropped: responses, hits,
    reloads, taps_skipped, conns_open, ..."""
    out = {}
    for name, f in fams.items():
        m = re.fullmatch(r"(?:leak_watch|xngin_rs)_(\w+?)(?:_total)?", name)
        if m and list(f["samples"]) == [()]:
            out[m[1]] = f["samples"][()]
    return out


def _stats(s):
    """the agent's counters now, as {short name: value} (see _flat)"""
    return _flat(_metrics(s))


def _wait_stats(s, want, timeout=10.0):
    """the counters once every one in `want` reached its value (or at
    the timeout)"""
    end = time.time() + timeout
    st = _stats(s)
    while time.time() < end:
        if all(st.get(k, -1) >= v for k, v in want.items()):
            break
        time.sleep(0.2)
        st = _stats(s)
    return st


def _settled(s, ev, responses, hits):
    """the events once the agent counted `responses` ended responses and
    `hits` hits: no response is still on its way, so no event can
    follow"""
    st = _wait_stats(s, {"responses": responses, "hits": hits})
    assert st.get("responses") == responses, st
    assert st.get("hits") == hits, st
    return _events(ev, hits)


def test_pm_hits_in_every_encoding(stack, tmp_path, leak_watch_bin,
                                   codecs):
    routes = _pm_routes(codecs)
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        for u in routes:
            h = dict(HOST)
            if u != "/plain":
                h["X-Request-ID"] = "rid" + u
            st, _, body, _ = raw_get(s.listen_port, "/w" + u, headers=h)
            assert st == 200 and body == routes[u]["body"], u
        sql, tb = "SQL syntax error", "Traceback (most recent call last)"
        want = {"/w/plain": sql, "/w/gz": sql, "/w/json": tb,
                "/w/json-br": tb, "/w/json-zst": tb, "/w/big-gz": sql,
                "/w/big-br": sql, "/w/big-zst": sql, "/w/straddle": sql,
                "/w/late": sql}
        # every route is tapped but /img
        got = _settled(s, ev, len(routes) - 1, len(want))
        assert len(got) == len(want), got
        assert {e["uri"]: e["matched"] for e in got} == want
        for e in got:
            assert e["kind"] == "pm"
            assert e["host"] == "www.example.com"
            assert e["client_ip"] == "127.0.0.1"
            assert e["status"] == 200
            assert e["method"] == "GET"
            # the list's lines 2 and 3 (line 1 is a comment)
            assert e["rules"] == [{sql: "2", tb: "3"}[e["matched"]]], e
            if e["uri"] == "/w/plain":
                assert "x_request_id" not in e, e
            else:
                assert e["x_request_id"] == "rid" + e["uri"][2:], e
        by = {e["uri"]: e for e in got}
        for u, enc in [("/w/gz", "gzip"), ("/w/json-br", "br"),
                       ("/w/json-zst", "zstd"), ("/w/big-gz", "gzip"),
                       ("/w/big-br", "br"), ("/w/big-zst", "zstd"),
                       ("/w/plain", ""), ("/w/straddle", "")]:
            assert by[u]["encoding"] == enc, by[u]
            assert by[u]["truncated"] is False, by[u]
        assert by["/w/plain"]["ct"] == "text/html"
        assert by["/w/json"]["ct"] == "application/json"
        # the hit stops the tap of /late (130 KB body, 64k tap) before
        # BODY LAST, whose TRUNCATED flag the event would report
        assert by["/w/late"]["truncated"] is False
    finally:
        be.close()


def test_re_list(stack, tmp_path, leak_watch_bin):
    ora = _page(b"java.sql.SQLException: ORA-00933: SQL command not "
                b"properly ended")
    routes = {
        "/ora": _route("text/html", gzip.compress(ora), "gzip"),
        "/fatal": _route("text/plain", b"PHP FATAL ERROR: Uncaught Exception"),
        # the regex is exact case: no hit
        "/lower": _route("text/plain", b"ora-00933 in lower case"),
    }
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--re-file", RE)
        for u in routes:
            st, _, body, _ = raw_get(s.listen_port, "/w" + u, headers=HOST)
            assert st == 200 and body == routes[u]["body"], u
        got = _settled(s, ev, 3, 2)
        assert {e["uri"]: (e["kind"], e["matched"]) for e in got} == {
            "/w/ora": ("re", "ORA-\\d{5}"),
            "/w/fatal": ("re", "(?i)fatal error")}
    finally:
        be.close()


@pytest.mark.parametrize("flag,text,body,matched", [
    ("--pm-icase", "sql syntax error\n", b"SQL Syntax ERROR at line 1",
     ("pm", "sql syntax error")),
    ("--re-icase", "ora-\\d{5}\n", b"ORA-00933: SQL command",
     ("re", "ora-\\d{5}")),
])
def test_icase_flags(stack, tmp_path, leak_watch_bin, flag, text, body,
                     matched):
    routes = {"/p": _route("text/html", _page(body))}
    be = Backend(routes)
    try:
        kind = "--pm-file" if flag == "--pm-icase" else "--re-file"
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, kind, text,
                       extra=(flag,))
        st, _, _, _ = raw_get(s.listen_port, "/w/p", headers=HOST)
        assert st == 200
        got = _settled(s, ev, 1, 1)
        assert [(e["kind"], e["matched"]) for e in got] == [matched]
    finally:
        be.close()


def test_max_decoded(stack, tmp_path, leak_watch_bin):
    """--max-decoded 1024: a phrase 2 KB into the body is past the cap,
    one 500 bytes in is found"""
    routes = {
        "/far": _route("text/plain", b"x" * 2048 + b" SQL syntax error"),
        "/near": _route("text/plain", b"x" * 500 + b" SQL syntax error "
                        + b"x" * 2048),
    }
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--max-decoded", "1024"))
        for u in routes:
            st, _, _, _ = raw_get(s.listen_port, "/w" + u, headers=HOST)
            assert st == 200
        got = _settled(s, ev, 2, 1)
        assert [e["uri"] for e in got] == ["/w/near"]
        # both bodies arrive in one frame that goes past the cap
        assert got[0]["truncated"] is True
        assert _stats(s)["truncated"] == 2
    finally:
        be.close()


def test_default_max_decoded(stack, tmp_path, leak_watch_bin):
    """no --max-decoded: a gzip copy well within the 64k tap that
    decodes to ~200 KB is scanned whole (default 256 KiB); a phrase
    300 KB in lies past the cap"""
    routes = {
        "/deep": _route("text/plain", gzip.compress(
            b"x" * 200_000 + b" SQL syntax error " + b"x" * 1000), "gzip"),
        "/deeper": _route("text/plain", gzip.compress(
            b"x" * 300_000 + b" SQL syntax error " + b"x" * 1000), "gzip"),
    }
    for u in routes:
        assert len(routes[u]["body"]) < 4096, u
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        for u in routes:
            st, _, _, _ = raw_get(s.listen_port, "/w" + u, headers=HOST)
            assert st == 200
        got = _settled(s, ev, 2, 1)
        assert [e["uri"] for e in got] == ["/w/deep"]
        assert got[0]["truncated"] is False
        assert _stats(s)["truncated"] == 1
    finally:
        be.close()


@pytest.fixture
def sock_dir():
    """a short directory for the agent's unix socket: tmp_path under a
    long --basetemp plus an xdist worker's popen-gwN dir comes close to
    the 107-byte sun_path limit"""
    d = tempfile.mkdtemp(prefix="xngin-lw-", dir="/tmp")
    yield pathlib.Path(d)
    shutil.rmtree(d, ignore_errors=True)


def _argv(sock_dir, binary, *args):
    """the agent's command line, listening in `sock_dir`"""
    return [binary, "--listen", f"unix:{sock_dir}/lw.sock", *args]


def _run(sock_dir, binary, *args, **kw):
    return subprocess.run(_argv(sock_dir, binary, *args),
                          capture_output=True, text=True, timeout=10, **kw)


def _startup_errors(tmp_path):
    """(args, names): command lines a start refuses with status 2, and
    what the message names"""
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    re_ok = tmp_path / "re.txt"
    re_ok.write_text(RE)
    bad = tmp_path / "bad.txt"
    bad.write_text("# c\nORA-\\d{5}\nunclosed(\n")
    missing = str(tmp_path / "missing.txt")
    return pm, re_ok, [
        # exactly one list: both, or neither, is an error
        (("--pm-file", str(pm), "--re-file", str(re_ok)),
         ["--pm-file", "--re-file"]),
        ((), ["--pm-file", "--re-file"]),
        # a bad regex names its line, a missing file its path
        (("--re-file", str(bad)), ["line 3"]),
        (("--pm-file", missing), [missing]),
        # a switch of the other list kind
        (("--pm-file", str(pm), "--re-icase"), ["--re-icase"]),
        (("--pm-file", str(pm), "--re-window", "100"), ["--re-window"]),
        # --re-window is at most 1 MiB
        (("--re-file", str(re_ok), "--re-window", "1048577"),
         ["--re-window is at most 1048576"]),
        (("--re-file", str(re_ok), "--re-window", "18446744073709551615"),
         ["--re-window is at most 1048576"]),
        (("--re-file", str(re_ok), "--pm-icase"), ["--pm-icase"]),
        # numbers
        (("--pm-file", str(pm), "--max-decoded", "0"), ["--max-decoded"]),
        (("--pm-file", str(pm), "--max-decoded", "abc"), ["--max-decoded"]),
        # the usage text names every flag, the hold and metrics ones
        # included
        (("--pm-file", str(pm), "--no-such-flag", "1"),
         ["usage", "--metrics-listen IP:PORT", "--action log|deny",
          "--deny-status", "--max-streams"]),
        # --action: log or deny; --deny-status: 400 to 599, with deny
        (("--pm-file", str(pm), "--action", "block"), ["--action", "block"]),
        (("--pm-file", str(pm), "--action", "Deny"), ["--action"]),
        (("--pm-file", str(pm), "--action", "deny", "--deny-status", "399"),
         ["--deny-status is 400 to 599"]),
        (("--pm-file", str(pm), "--action", "deny", "--deny-status", "600"),
         ["--deny-status is 400 to 599"]),
        (("--pm-file", str(pm), "--action", "deny", "--deny-status", "65536"),
         ["--deny-status"]),
        (("--pm-file", str(pm), "--action", "deny", "--deny-status", "4o3"),
         ["--deny-status"]),
        (("--pm-file", str(pm), "--deny-status", "403"),
         ["--deny-status goes with --action deny"]),
        (("--pm-file", str(pm), "--action", "log", "--deny-status", "403"),
         ["--deny-status goes with --action deny"]),
        (("--pm-file", str(pm), "--action"), ["usage"]),
        # --max-streams: at least 1
        (("--pm-file", str(pm), "--max-streams", "0"), ["--max-streams"]),
        (("--pm-file", str(pm), "--max-streams", "-1"), ["--max-streams"]),
        (("--pm-file", str(pm), "--max-streams", "x"), ["--max-streams"]),
        # gone: /metrics replaced the stats line
        (("--pm-file", str(pm), "--stats-interval", "1"), ["usage"]),
        (("--pm-file", str(pm), "--stats-json"), ["usage"]),
        # an IP literal and a port: no name, no default port, no socket
        (("--pm-file", str(pm), "--metrics-listen", "localhost:9464"),
         ["bad --metrics-listen: localhost:9464"]),
        (("--pm-file", str(pm), "--metrics-listen", "127.0.0.1"),
         ["bad --metrics-listen"]),
        (("--pm-file", str(pm), "--metrics-listen", ":9464"),
         ["bad --metrics-listen"]),
        (("--pm-file", str(pm), "--metrics-listen",
          f"unix:{tmp_path}/m.sock"), ["bad --metrics-listen"]),
        (("--pm-file", str(pm), "--metrics-listen"), ["usage"]),
    ]


def test_startup_errors(tmp_path, sock_dir, leak_watch_bin):
    pm, re_ok, cases = _startup_errors(tmp_path)
    for args, names in cases:
        r = _run(sock_dir, leak_watch_bin, *args)
        assert r.returncode == 2, (args, r.returncode, r.stderr)
        for n in names:
            assert n in r.stderr, (args, r.stderr)
    # an argument that is not UTF-8 is a usage error, not a panic
    for arg in [b"\xff", b"--events\xff"]:
        r = _run(sock_dir, leak_watch_bin, "--pm-file", str(pm), arg)
        assert r.returncode == 2, (arg, r.returncode, r.stderr)
        assert "panicked" not in r.stderr and "UTF-8" in r.stderr, \
            (arg, r.stderr)
    # exactly 1 MiB passes the --re-window check (made before the one
    # of --max-decoded): only --max-decoded 0 is reported
    r = _run(sock_dir, leak_watch_bin, "--re-file", str(re_ok),
             "--re-window", "1048576", "--max-decoded", "0")
    assert r.returncode == 2, r.stderr
    assert "--max-decoded" in r.stderr and "--re-window" not in r.stderr, \
        r.stderr
    # an I/O failure exits 1: an events file that cannot be opened, an
    # address it cannot listen on
    nodir = sock_dir / "no-such-dir"
    for args in [("--pm-file", str(pm), "--events", str(nodir / "ev.jsonl")),
                 ("--pm-file", str(pm), "--listen", f"unix:{nodir}/lw.sock")]:
        r = _run(sock_dir, leak_watch_bin, *args)
        assert r.returncode == 1, (args, r.returncode, r.stderr)
        assert str(nodir) in r.stderr, (args, r.stderr)
    # a --metrics-listen address in use: exit 1 before the agent listens
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        held.listen()
        at = "127.0.0.1:%d" % held.getsockname()[1]
        r = _run(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                 "--metrics-listen", at)
        assert r.returncode == 1, (r.returncode, r.stderr)
        assert f"--metrics-listen {at}" in r.stderr, r.stderr
        assert not (sock_dir / "lw.sock").exists()
    # stderr a pipe nobody reads: the message is lost, the exit status
    # is not (a panicking eprintln! exits 101)
    rd, wr = os.pipe()
    os.close(rd)
    try:
        for args, code in [(("--max-decoded", "0"), 2),
                           (("--events", str(nodir / "ev.jsonl")), 1)]:
            r = subprocess.run([leak_watch_bin, "--listen",
                                f"unix:{sock_dir}/lw.sock",
                                "--pm-file", str(pm), *args],
                               stdout=subprocess.DEVNULL, stderr=wr,
                               timeout=10)
            assert r.returncode == code, (args, r.returncode)
    finally:
        os.close(wr)


def _check(sock_dir, binary, *args, **kw):
    return _run(sock_dir, binary, "--check-config", *args, **kw)


_CHECK_OK = re.compile(r"leak_watch: config ok: (\d+) (pm|re) patterns, "
                       r"window (\d+)(, (packed|automaton) searcher)?"
                       r", context (\d+)"
                       r"(; events: a FIFO, a start waits for a reader)?"
                       r"(; events: a unix socket, not connected to)?\n")


def _check_ok(r):
    """the fields of --check-config's summary line; it exited 0, said
    nothing on stderr and printed exactly that line"""
    assert (r.returncode, r.stderr) == (0, ""), (r.returncode, r.stderr)
    m = _CHECK_OK.fullmatch(r.stdout)
    assert m, r.stdout
    return m


def test_check_config(tmp_path, sock_dir, leak_watch_bin):
    """--check-config loads the list and reports it: count, kind and the
    effective window (pm: the longest phrase less one; re: the window
    capped by the longest match); nothing is created"""
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    re_ok = tmp_path / "re.txt"
    re_ok.write_text(RE)
    m = _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm)))
    # the packed searcher depends on the CPU
    assert m.group(1, 2, 3) == ("2", "pm", str(len(
        "Traceback (most recent call last)") - 1)), m.group(0)
    assert m.group(5) in ("packed", "automaton") and not m.group(7), m[0]
    assert m.group(6) == "4096", m[0]
    m = _check_ok(_check(sock_dir, leak_watch_bin, "--re-file", str(re_ok),
                         "--re-icase", "--threads", "3"))
    assert m.group(1, 2) == ("2", "re") and not m.group(4), m.group(0)
    assert 0 < int(m.group(3)) < 4096, m.group(0)
    m = _check_ok(_check(sock_dir, leak_watch_bin, "--re-file", str(re_ok),
                         "--re-window", "10"))
    assert m.group(3) == "10", m.group(0)
    # the action and stream flags at their bounds
    for args in [("--action", "log"), ("--action", "deny"),
                 ("--action", "deny", "--deny-status", "400"),
                 ("--deny-status", "599", "--action", "deny"),
                 ("--max-streams", "1"), ("--max-streams", "4294967295")]:
        _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                         *args))
    # a missing events file is not created, nor the listen socket
    ev = tmp_path / "ev.jsonl"
    _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                     "--events", str(ev)))
    assert not ev.exists()
    assert list(sock_dir.iterdir()) == []
    # a bare name is in the current directory
    _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                     "--events", "ev.jsonl", cwd=tmp_path))
    assert not ev.exists()
    # an existing file is opened, not changed
    ev.write_text("old\n")
    st = ev.stat()
    _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                     "--events", str(ev)))
    assert ev.read_text() == "old\n" and ev.stat().st_mtime_ns == \
        st.st_mtime_ns
    # a FIFO nobody reads: a start would wait for a reader, the check
    # does not
    fifo = tmp_path / "ev.fifo"
    os.mkfifo(fifo)
    t0 = time.monotonic()
    m = _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                         "--events", str(fifo)))
    assert m.group(7) and time.monotonic() - t0 < 3, m.group(0)
    # nor opens it: a reader waiting in its open for a writer (a
    # shipper's `cat`) goes on waiting, and would read an end of file
    # after a write end opened and closed
    opened = threading.Event()

    def reader():
        with open(fifo, "rb") as f:
            opened.set()
            f.read()
    t = threading.Thread(target=reader, daemon=True)
    t.start()
    time.sleep(0.2)                    # into its open (not a check)
    _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                     "--events", str(fifo)))
    assert not opened.wait(0.5), "the check opened the FIFO"
    # let the reader go: a writer of our own
    os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
    t.join(5)
    assert opened.is_set() and not t.is_alive()
    # stdout a pipe nobody reads: the line is lost, the status is not
    # (a panicking println! exits 101)
    rd, wr = os.pipe()
    os.close(rd)
    try:
        r = subprocess.run([leak_watch_bin, "--check-config", "--listen",
                            f"unix:{sock_dir}/lw.sock", "--pm-file",
                            str(pm)], stdout=wr, stderr=subprocess.PIPE,
                           text=True, timeout=10)
    finally:
        os.close(wr)
    assert (r.returncode, r.stderr) == (0, ""), (r.returncode, r.stderr)


def _link_chain(d, n):
    """a chain of `n` symlinks in new directory `d`, the last one to the
    missing `d/target`; its first link"""
    d.mkdir()
    prev = "target"
    for i in range(n, 0, -1):
        (d / f"l{i}").symlink_to(prev)
        prev = f"l{i}"
    return d / prev


def test_check_config_errors(tmp_path, sock_dir, leak_watch_bin):
    """every command line a start refuses fails --check-config the same
    way (status 2, same message); an events path a start could not open
    exits 1"""
    pm, _, cases = _startup_errors(tmp_path)
    for args, names in cases:
        start = _run(sock_dir, leak_watch_bin, *args)
        r = _check(sock_dir, leak_watch_bin, *args)
        assert (r.returncode, r.stdout) == (2, ""), (args, r.returncode)
        assert r.stderr == start.stderr, (args, r.stderr, start.stderr)
        for n in names:
            assert n in r.stderr, (args, r.stderr)
    r = _check(sock_dir, leak_watch_bin, "--pm-file", str(pm), b"\xff")
    assert r.returncode == 2 and "UTF-8" in r.stderr, r.stderr
    nodir = sock_dir / "no-such-dir"
    ev = nodir / "ev.jsonl"
    r = _check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
               "--events", str(ev))
    assert (r.returncode, r.stdout) == (1, ""), (r.returncode, r.stderr)
    assert f"leak_watch: {ev}: " in r.stderr, r.stderr
    assert not nodir.exists()
    # paths a start fails to open, before it listens: the same status
    # and message. A unix socket fails as at start (ENXIO on Linux, as
    # a FIFO with no reader would in a non-blocking open)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_dir / "ev.sock"))
    dangling = tmp_path / "ev-link"
    dangling.symlink_to(nodir / "ev.jsonl")
    # a name ending in "/" (pathlib would drop the slash): a create
    # fails with EISDIR, existing or not, once its directory is found
    slash_link = tmp_path / "ev-slash-link"
    slash_link.symlink_to(f"{tmp_path}/ev-missing/")
    # a last name "." or ".." (pathlib would drop a "."): what is
    # missing is the directory before it
    dot_link = tmp_path / "ev-dot-link"
    dot_link.symlink_to(f"{nodir}/.")
    # more links than a lookup follows
    loop = _link_chain(tmp_path / "chain41", 41)
    try:
        for p, want in [(sock_dir / "ev.sock", ""),
                        (tmp_path, "Is a directory"),
                        # a create follows the link: its target's
                        # directory is missing
                        (dangling, "No such file or directory"),
                        (f"{sock_dir}/ev-missing/", "Is a directory"),
                        (f"{pm}/", "Is a directory"),
                        # its directory part is a file
                        (f"{pm}/ev/", "Not a directory"),
                        (slash_link, "Is a directory"),
                        (f"{nodir}/ev-missing/",
                         "No such file or directory"),
                        (f"{nodir}/.", "No such file or directory"),
                        (f"{nodir}/./", "No such file or directory"),
                        (f"{nodir}/..", "No such file or directory"),
                        # a line break does not split the message
                        (f"{nodir}/e\r\nv", "No such file or directory"),
                        (dot_link, "No such file or directory"),
                        (f"{pm}/.", "Not a directory"),
                        (f"{tmp_path}/.", "Is a directory"),
                        (loop, "Too many levels of symbolic links")]:
            args = ("--pm-file", str(pm), "--events", str(p))
            start = _run(sock_dir, leak_watch_bin, *args)
            r = _check(sock_dir, leak_watch_bin, *args)
            assert (start.returncode, r.returncode, r.stdout) == \
                (1, 1, ""), (p, start.stderr, r.stderr)
            assert r.stderr == start.stderr, (p, start.stderr, r.stderr)
            shown = str(p).replace("\r\n", r"\r\n")
            assert r.stderr.startswith(f"leak_watch: {shown}: ") and \
                want in r.stderr, (p, r.stderr)
        assert not nodir.exists()
        assert not (sock_dir / "ev-missing").exists()
        assert not (tmp_path / "ev-missing").exists()
        assert not (tmp_path / "chain41" / "target").exists()
    finally:
        srv.close()
    # a link to a missing file in a directory that exists: a start
    # creates the target (then fails to listen here), the check passes
    # and creates nothing
    target = tmp_path / "linked" / "ev.jsonl"
    target.parent.mkdir()
    link = tmp_path / "ev-ok-link"
    link.symlink_to(os.path.relpath(target, tmp_path))
    _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                     "--events", str(link)))
    assert not target.exists()
    start = _run(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                 "--events", str(link),
                 "--listen", f"unix:{nodir}/lw.sock")
    assert start.returncode == 1 and str(nodir) in start.stderr, \
        start.stderr
    assert target.exists()
    # as many links as a lookup follows (40 on Linux), to a file to
    # create: the same
    if sys.platform.startswith("linux"):
        target = tmp_path / "chain40" / "target"
        head = _link_chain(target.parent, 40)
        _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                         "--events", str(head)))
        assert not target.exists()
        start = _run(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                     "--events", str(head),
                     "--listen", f"unix:{nodir}/lw.sock")
        assert start.returncode == 1 and str(nodir) in start.stderr, \
            start.stderr
        assert target.exists()
    # the listen address is not looked at
    _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                     "--listen", f"unix:{nodir}/lw.sock"))
    # stderr a pipe nobody reads: the message is lost, the exit status
    # is not
    rd, wr = os.pipe()
    os.close(rd)
    try:
        for args, code in [(("--max-decoded", "0"), 2),
                           (("--events", str(ev)), 1)]:
            r = subprocess.run([leak_watch_bin, "--check-config",
                                "--listen", f"unix:{sock_dir}/lw.sock",
                                "--pm-file", str(pm), *args],
                               stdout=subprocess.DEVNULL, stderr=wr,
                               timeout=10)
            assert r.returncode == code, (args, r.returncode)
    finally:
        os.close(wr)


def test_check_config_permissions(tmp_path, sock_dir, leak_watch_bin):
    """an events path this user may not create or append to exits 1"""
    if os.geteuid() == 0:
        pytest.skip("root may write anywhere")
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    ro = tmp_path / "ro"
    ro.mkdir()
    (ro / "ev.jsonl").write_text("")
    ro.chmod(0o500)
    try:
        r = _check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                   "--events", str(ro / "new.jsonl"))
        assert r.returncode == 1 and "Permission denied" in r.stderr, \
            (r.returncode, r.stderr)
        (ro / "ev.jsonl").chmod(0o400)
        r = _check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                   "--events", str(ro / "ev.jsonl"))
        assert r.returncode == 1 and "Permission denied" in r.stderr, \
            (r.returncode, r.stderr)
        # a FIFO is not opened, but needs write permission as at start
        fifo = tmp_path / "ro.fifo"
        os.mkfifo(fifo, 0o400)
        args = ("--pm-file", str(pm), "--events", str(fifo))
        start = _run(sock_dir, leak_watch_bin, *args)
        r = _check(sock_dir, leak_watch_bin, *args)
        assert (start.returncode, r.returncode) == (1, 1), \
            (start.stderr, r.stderr)
        assert r.stderr == start.stderr and "Permission denied" in \
            r.stderr, (start.stderr, r.stderr)
    finally:
        ro.chmod(0o700)


def test_check_config_leaves_the_listen_socket(tmp_path, sock_dir,
                                               leak_watch_bin):
    """--check-config with the arguments of a running agent: its socket
    stays as it is and still accepts; its --metrics-listen port, held,
    is not bound (a start would fail on it)"""
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    path = sock_dir / "lw.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv, \
            socket.socket() as held:
        srv.bind(str(path))
        srv.listen(4)
        held.bind(("127.0.0.1", 0))
        held.listen()
        at = "127.0.0.1:%d" % held.getsockname()[1]
        ino = path.stat().st_ino
        _check_ok(_check(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                         "--metrics-listen", at))
        assert path.stat().st_ino == ino
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.connect(str(path))
            srv.settimeout(5)
            srv.accept()[0].close()


def _stalled_writer(stack, tmp_path, binary, be, n):
    """an agent whose --events is a FIFO the test holds unread, after
    `n` hits: more events than the pipe holds, so the writer is blocked
    and events are queued. (stack, the FIFO's read fd)"""
    ev = tmp_path / "events.jsonl"
    os.mkfifo(ev)
    rd = os.open(ev, os.O_RDONLY | os.O_NONBLOCK)
    s, _ = _start(stack, tmp_path, binary, be, "--pm-file", PM)
    for _ in range(n):
        st, _, _, _ = raw_get(s.listen_port, "/w/p", headers=HOST)
        assert st == 200
    st = _wait_stats(s, {"hits": n})
    assert st.get("hits") == n and st["events_dropped"] == 0, st
    assert s.agents[0].proc.poll() is None
    return s, rd


def _read_all(rd, timeout=10.0):
    """what the FIFO's writers write until they all close it; fails
    after `timeout` instead of hanging on a writer that never closes"""
    data = b""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            d = os.read(rd, 65536)
        except BlockingIOError:     # open, nothing to read yet
            time.sleep(0.01)
            continue
        if not d:
            return data
        data += d
    pytest.fail(f"FIFO still open after {timeout}s ({len(data)} bytes read)")


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT],
                         ids=["term", "int"])
def test_stop_writes_every_queued_event(stack, tmp_path, leak_watch_bin,
                                        sig):
    """SIGTERM or SIGINT: the agent stops listening, writes every event
    still queued and exits 0, once the events output takes them"""
    n = 400                     # ~140 KB of events: more than a pipe holds
    gate = threading.Event()
    be = Backend({"/p": _route("text/html", _page(b"SQL syntax error")),
                  "/open": dict(_route("text/html", b"<p>row</p>" * 2000),
                                gate=(100, gate))})
    rd, t = None, None
    try:
        s, rd = _stalled_writer(stack, tmp_path, leak_watch_bin, be, n)
        proc = s.agents[0].proc
        # a tap held open mid-body: the stop aborts it
        t = threading.Thread(target=raw_get, args=(s.listen_port, "/w/open"),
                             kwargs=dict(headers=HOST, timeout=15))
        t.start()
        end = time.time() + 5
        while "/open" not in be.hits and time.time() < end:
            time.sleep(0.05)
        time.sleep(0.5)             # the engine's NOTIFY follows the head
        assert _stats(s)["aborted"] == 0
        proc.send_signal(sig)
        # unread, the FIFO keeps the writer blocked: the agent waits for
        # it instead of exiting with events still queued, and /metrics
        # still answers meanwhile, with the open tap counted aborted
        st = _wait_stats(s, {"aborted": 1})
        assert (st["hits"], st["events_dropped"], st["write_errors"],
                st["aborted"]) == (n, 0, 0, 1), st
        assert proc.poll() is None, "exited before writing its events"
        lines = _read_all(rd).decode().splitlines()
        assert proc.wait(timeout=10) == 0
        assert len(lines) == n, len(lines)
        assert all(_event(json.loads(x))["matched"] == "SQL syntax error"
                   for x in lines)
        # nothing lost: no warning
        assert "events lost" not in _log(s), _log(s)
    finally:
        gate.set()
        if t is not None:
            t.join(15)
        if rd is not None:
            os.close(rd)
        be.close()


@pytest.mark.parametrize("second", [None, 0.5, 0.0],
                         ids=["wait", "second", "pair"])
def test_stop_gives_up_on_a_stuck_writer(stack, tmp_path, leak_watch_bin,
                                         second):
    """the events output never takes the queued events: the stop waits
    5 s for the writer (or until a second SIGTERM or SIGINT, even one
    right behind the first), then exits 1 with the events possibly
    lost counted as lost"""
    n = 400
    be = Backend({"/p": _route("text/html", _page(b"SQL syntax error"))})
    rd = None
    try:
        s, rd = _stalled_writer(stack, tmp_path, leak_watch_bin, be, n)
        proc = s.agents[0].proc
        t0 = time.time()
        proc.send_signal(signal.SIGTERM)
        if second is not None:
            time.sleep(second)
            assert proc.poll() is None
            proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=8) == 1
        took = time.time() - t0
        assert ((took < 2.0) if second is not None
                else (4.5 < took < 6.5)), took
        # the exit's one warning counts the events possibly lost
        warn = re.findall(r"the event writer did not finish; at most "
                          r"(\d+) events lost\n", _log(s))
        assert len(warn) == 1, _log(s)[-2000:]
        assert "did not finish in time" not in _log(s)
        lost = int(warn[0])
        assert 0 < lost <= n, lost
        # lost is an upper bound: what reached the pipe plus what was
        # counted lost covers every event (a batch half in the pipe
        # counts as lost whole)
        whole = [x for x in _read_all(rd).split(b"\n")[:-1]]
        assert len(whole) + lost >= n, (len(whole), lost)
    finally:
        if rd is not None:
            os.close(rd)
        be.close()


def test_stop_bounded_with_stderr_stuck(stack, tmp_path, leak_watch_bin):
    """events (stdout) and stderr share a pipe nobody reads: the stop
    diagnostic and the lost-events warning block as well as the writer,
    yet the agent exits 1 within the stop's bound"""
    n = 400
    be = Backend({"/p": _route("text/html", _page(b"SQL syntax error"))})
    out = tmp_path / "out.fifo"
    os.mkfifo(out)
    rd = os.open(out, os.O_RDONLY | os.O_NONBLOCK)
    try:
        s, _ = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                      extra=("--events", "-"),
                      wrap=("sh", "-c", 'exec "$@" >"$0" 2>&1', str(out)))
        for _ in range(n):
            assert raw_get(s.listen_port, "/w/p", headers=HOST)[0] == 200
        time.sleep(1.0)             # the writer fills the pipe and blocks
        proc = s.agents[0].proc
        assert proc.poll() is None
        t0 = time.time()
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=10) == 1
        assert time.time() - t0 < 6.5, time.time() - t0
    finally:
        os.close(rd)
        be.close()


def test_stop_gives_up_on_a_writer_stuck_reopening(stack, tmp_path,
                                                   leak_watch_bin):
    """the writer is stuck with nothing queued: a SIGHUP reopens an
    --events FIFO nobody reads any more, and the open blocks. The stop
    gives up after 5 s and exits 1 with a warning that counts nothing"""
    be = Backend({"/p": _route("text/html", _page(b"nothing here"))})
    ev = tmp_path / "events.jsonl"
    os.mkfifo(ev)
    rd = os.open(ev, os.O_RDONLY | os.O_NONBLOCK)
    try:
        s, _ = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        proc = s.agents[0].proc
        # the agent opened the FIFO at startup; with no reader left its
        # reopen blocks
        os.close(rd)
        rd = None
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.5)             # the writer looks every 100 ms
        assert proc.poll() is None
        t0 = time.time()
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=8) == 1
        took = time.time() - t0
        assert 4.5 < took < 6.5, took
        log = _log(s)
        assert "events lost" not in log, log[-2000:]
        assert log.count("the event writer did not finish in time\n") == 1, \
            log[-2000:]
    finally:
        if rd is not None:
            os.close(rd)
        be.close()


def test_sighup_reopens_events_under_backlog(stack, tmp_path,
                                             leak_watch_bin):
    """a SIGHUP while the queue never runs empty: the writer reopens
    between batches, so the queued events go on in the new file rather
    than all into the renamed one"""
    n = 1000
    be = Backend({"/p": _route("text/html", _page(b"SQL syntax error"))})
    rd = None
    try:
        s, rd = _stalled_writer(stack, tmp_path, leak_watch_bin, be, n)
        # take one pipe's worth: the writer moves on to the backlog and
        # blocks again in the middle of taking it from the queue
        head = b""
        end = time.monotonic() + 5
        while len(head) < 65536 and time.monotonic() < end:
            try:
                head += os.read(rd, 65536 - len(head))
            except BlockingIOError:
                time.sleep(0.01)
        time.sleep(0.5)
        ev = tmp_path / "events.jsonl"
        os.rename(ev, tmp_path / "events.jsonl.1")
        s.agents[0].proc.send_signal(signal.SIGHUP)
        time.sleep(0.2)
        # no more hits: what the new file gets comes from the backlog
        old = (head + _read_all(rd)).decode().splitlines()
        new = _events(ev, n - len(old))
        assert len(old) + len(new) == n, (len(old), len(new))
        assert len(new) > 0, "the whole backlog went to the renamed file"
        assert s.agents[0].proc.poll() is None
    finally:
        if rd is not None:
            os.close(rd)
        be.close()


def test_sighup_reopens_events(stack, tmp_path, leak_watch_bin):
    """a rotation renames --events and sends SIGHUP: the agent goes on
    in a new file at the path, and the renamed one keeps what came
    before"""
    routes = {u: _route("text/html", _page(b"SQL syntax error"))
              for u in ("/a", "/b")}
    be = Backend(routes)
    try:
        # the default: no --metrics-listen, the taps scanned all the same
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       metrics=None)
        assert raw_get(s.listen_port, "/w/a", headers=HOST)[0] == 200
        assert [e["uri"] for e in _events(ev, 1)] == ["/w/a"]
        old = tmp_path / "events.jsonl.1"
        os.rename(ev, old)
        s.agents[0].proc.send_signal(signal.SIGHUP)
        end = time.time() + 5
        while not ev.exists() and time.time() < end:
            time.sleep(0.05)
        assert ev.exists(), "no new events file after SIGHUP"
        assert raw_get(s.listen_port, "/w/b", headers=HOST)[0] == 200
        assert [e["uri"] for e in _events(ev, 1)] == ["/w/b"]
        assert [_event(json.loads(x))["uri"] for x in
                old.read_text().splitlines()] == ["/w/a"]
        assert s.agents[0].proc.poll() is None
        assert "metrics on " not in _log(s), _log(s)
    finally:
        be.close()


# Run argv[2:] with files capped at argv[1] bytes (a write past the cap
# fails with EFBIG: SIGXFSZ is ignored, and stays ignored across exec).
_FSIZE_CAP = (
    "import os, resource, signal, sys\n"
    "signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
    "n = int(sys.argv[1])\n"
    "resource.setrlimit(resource.RLIMIT_FSIZE, (n, n))\n"
    "os.execv(sys.argv[2], sys.argv[2:])\n")


def _held(proc, path):
    """the fds of `proc` open on `path` (a deleted file's link ends in
    ' (deleted)')"""
    d = f"/proc/{proc.pid}/fd"
    out = []
    for fd in os.listdir(d):
        try:
            link = os.readlink(os.path.join(d, fd))
        except FileNotFoundError:
            continue
        if link == str(path) or link == f"{path} (deleted)":
            out.append(fd)
    return out


@pytest.mark.parametrize("how", ["renamed", "deleted", "split"])
def test_sighup_moves_events_a_flush_could_not_write(stack, tmp_path,
                                                     leak_watch_bin, how):
    """a rotation while the events file is full (at its size cap): the
    event the writer still buffers cannot be flushed to it, so the SIGHUP
    counts the failed flush in write_errors and writes the event to the
    new file, and the agent lets go of the old one. `deleted`: the
    rotation removes the full file too (a compressing logrotate); the
    agent holds no fd to it, so its space is freed. `split`: the file
    had room for the first bytes of the line only; the rest starts the
    new file, nothing lost or written twice"""
    cap = 16384
    room = 10 if how == "split" else 0
    routes = {u: _route("text/html", _page(b"SQL syntax error"))
              for u in ("/a", "/b")}
    be = Backend(routes)
    try:
        ev = tmp_path / "events.jsonl"
        ev.write_bytes(b"\n" * (cap - room))   # the next write fails
        s, _ = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                      wrap=(sys.executable, "-I", "-c", _FSIZE_CAP,
                            str(cap)))
        proc = s.agents[0].proc
        assert raw_get(s.listen_port, "/w/a", headers=HOST)[0] == 200
        # the batch's flush failed once; the event (the part the file
        # did not take) stays buffered
        st = _wait_stats(s, {"write_errors": 1, "hits": 1})
        assert (st["write_errors"], st["hits"]) == (1, 1), st
        assert ev.stat().st_size == cap
        old = tmp_path / "events.jsonl.1"
        os.rename(ev, old)
        assert _held(proc, old)
        head = old.read_bytes()[cap - room:]
        if how == "deleted":
            os.unlink(old)
        proc.send_signal(signal.SIGHUP)
        # the reopen's flush fails too: counted, and the event goes on
        # in the new file
        end = time.time() + 5
        while time.time() < end and not (
                ev.exists() and ev.read_bytes().endswith(b"\n")):
            time.sleep(0.05)
        line = head + ev.read_bytes()
        assert line.count(b"\n") == 1 and line.endswith(b"\n"), \
            (line[:300], _log(s)[-2000:])
        assert _event(json.loads(line))["uri"] == "/w/a"
        st = _wait_stats(s, {"write_errors": 2})
        assert st["write_errors"] == 2, st
        said = [x for x in _log(s).splitlines()
                if "write failed" in x or "reopen" in x]
        assert said == [
            "event write failed: File too large (os error 27) "
            "(further failures are counted)",
            f"reopen {ev}: the old file's buffered events did not flush; "
            "writing them to the new file"], _log(s)[-2000:]
        assert _held(proc, old) == []
        if how != "deleted":
            assert old.stat().st_size == cap
        assert raw_get(s.listen_port, "/w/b", headers=HOST)[0] == 200
        end = time.time() + 5
        while time.time() < end and ev.read_bytes().count(b"\n") < 2:
            time.sleep(0.05)
        rest = ev.read_bytes()[len(line) - room:]
        assert _event(json.loads(rest))["uri"] == "/w/b", rest[:300]
        st = _wait_stats(s, {"hits": 2})
        assert (st["write_errors"], st["hits"]) == (2, 2), st
        assert proc.poll() is None
    finally:
        be.close()


def test_signals_during_startup(tmp_path, sock_dir, leak_watch_bin):
    """a SIGHUP while the lists load (a reload right after systemd
    started the agent) does not kill it, and a SIGTERM then stops it
    once it is up, promptly. The queued list reload finds a FIFO list,
    which it cannot reload; whether it says so depends on whether the
    stop came first (nothing syncs the reload thread with the signal
    thread), so that note is the one reload line allowed"""
    pm = tmp_path / "pm.fifo"
    os.mkfifo(pm)
    proc = subprocess.Popen(
        _argv(sock_dir, leak_watch_bin, "--pm-file", str(pm),
              "--events", str(tmp_path / "ev.jsonl")),
        stderr=subprocess.PIPE, text=True)
    try:
        # opening the FIFO blocks the load until the list is written
        _wait_caught(proc.pid, [signal.SIGHUP, signal.SIGTERM])
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.3)
        assert proc.poll() is None, "SIGHUP during startup killed it"
        proc.send_signal(signal.SIGTERM)
        _write_fifo(pm, proc, PM)
        t0 = time.monotonic()
        _, err = proc.communicate(timeout=10)
        assert time.monotonic() - t0 < 3, time.monotonic() - t0
        assert proc.returncode == 0, (proc.returncode, err)
        assert "listening on" in err and "SIGTERM, stopping" in err, err
        fifo_note = (f"leak_watch: reload {pm}: not a regular file; "
                     "list reload needs one")
        assert [x for x in err.splitlines() if "reload" in x] in \
            ([], [fifo_note]), err
        assert "running list" not in err, err
        # no --metrics-listen: no metrics address
        assert "metrics on " not in err, err
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_metrics_listen_ipv6(tmp_path, sock_dir, leak_watch_bin):
    """--metrics-listen takes an IPv6 literal in brackets: the startup
    line names the address, and /metrics answers on it"""
    try:
        with socket.socket(socket.AF_INET6) as t:
            t.bind(("::1", 0))
    except OSError as e:
        pytest.skip(f"no IPv6 loopback: {e}")
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    proc = subprocess.Popen(
        [leak_watch_bin, "--listen", f"unix:{sock_dir}/lw.sock",
         "--pm-file", str(pm), "--events", str(tmp_path / "ev.jsonl"),
         "--metrics-listen", "[::1]:0"],
        stderr=subprocess.PIPE, text=True)
    try:
        ready, _, _ = select.select([proc.stderr], [], [], 10)
        assert ready, "no startup line"
        line = proc.stderr.readline()
        m = re.search(r"metrics on http://\[::1\]:(\d+)/metrics$", line)
        assert m, line
        with socket.create_connection(("::1", int(m[1])), timeout=5) as c:
            c.sendall(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
            out = b""
            while d := c.recv(65536):
                out += d
        assert out.startswith(b"HTTP/1.1 200 "), out[:200]
        assert b"\nleak_watch_hits_total 0\n" in out, out[-2000:]
        proc.send_signal(signal.SIGTERM)
        _, err = proc.communicate(timeout=10)
        assert proc.returncode == 0, (proc.returncode, err)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_sighup_during_startup_unchanged_list(tmp_path, sock_dir,
                                              leak_watch_bin):
    """a SIGHUP while the agent starts, with the list file as it was
    loaded: no reload says or counts anything. A dropped request would
    pass too: that a startup SIGHUP is taken is
    test_sighup_fifo_list_said_once's"""
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    # the start waits in the open of the events FIFO, after the load
    # and before the reload thread starts
    ev = tmp_path / "ev.fifo"
    os.mkfifo(ev)
    log = tmp_path / "agent.log"
    proc = _spawn(sock_dir, leak_watch_bin, log, "--pm-file", str(pm),
                  "--events", str(ev), "--metrics-listen", "127.0.0.1:0")
    rd = None
    try:
        _wait_caught(proc.pid, [signal.SIGHUP, signal.SIGTERM])
        proc.send_signal(signal.SIGHUP)
        # a reader lets the start go on; it stays open for the reopen
        # the SIGHUP also asks for (non-blocking: an agent that exited
        # never opens the write end)
        rd = os.open(ev, os.O_RDONLY | os.O_NONBLOCK)
        # the whole startup line, /metrics address included
        assert "/metrics\n" in _wait_log(log, "/metrics\n"), _log(log)
        _quiet_reload(log)
        assert "leak_watch: reload" not in _log(log), _log(log)
        st = _stats(log)
        assert (st["reloads"], st["reload_errors"]) == (0, 0), st
        _stop(proc)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if rd is not None:
            os.close(rd)


def test_sighup_fifo_list_said_once(tmp_path, sock_dir, leak_watch_bin):
    """a list that is a FIFO loads at start but cannot be reloaded: the
    first SIGHUP says so, later ones say nothing; nothing is counted.
    The first one comes while the start waits for the list, before the
    reload thread runs: its note shows a startup SIGHUP is queued and
    taken, not dropped"""
    pm = tmp_path / "pm.fifo"
    os.mkfifo(pm)
    log = tmp_path / "agent.log"
    proc = _spawn(sock_dir, leak_watch_bin, log, "--pm-file", str(pm),
                  "--metrics-listen", "127.0.0.1:0")
    try:
        _wait_caught(proc.pid, [signal.SIGHUP, signal.SIGTERM])
        proc.send_signal(signal.SIGHUP)
        # the load ends only once the list is written
        _write_fifo(pm, proc, PM)
        # the whole startup line, /metrics address included
        assert "/metrics\n" in _wait_log(log, "/metrics\n"), _log(log)
        note = (f"leak_watch: reload {pm}: not a regular file; "
                "list reload needs one\n")
        assert note in _wait_log(log, note), _log(log)
        proc.send_signal(signal.SIGHUP)
        _quiet_reload(log)
        assert _log(log).count("leak_watch: reload") == 1, _log(log)
        st = _stats(log)
        assert (st["reloads"], st["reload_errors"]) == (0, 0), st
        _stop(proc)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def _replace(path, text):
    """write the list as a deploy should: a temp file renamed over it, so
    a reload never reads half of it"""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def _wait_log(s, needle, timeout=10.0):
    """the agent's stderr once it has `needle` (or at the timeout)"""
    end = time.time() + timeout
    log = _log(s)
    while needle not in log and time.time() < end:
        time.sleep(0.05)
        log = _log(s)
    return log


def _quiet_reload(s, wait=1.5):
    """after a SIGHUP whose reload says nothing: wait `wait` seconds,
    scraping /metrics meanwhile. Not a strict sync point (the reload
    runs on a thread of its own), but by then a reload thread that is
    not stuck has long read the file: a line or a counter it should
    not have written would be there"""
    end = time.time() + wait
    while time.time() < end:
        _stats(s)
        time.sleep(0.2)


def _wait_caught(pid, sigs, timeout=5.0):
    """once process `pid` has a handler for each signal in `sigs`
    (SigCgt in /proc/<pid>/status); without /proc, a short wait"""
    status = f"/proc/{pid}/status"
    if not os.path.exists(status):
        time.sleep(0.5)
        return
    want = sum(1 << (int(sig) - 1) for sig in sigs)
    end = time.time() + timeout
    while time.time() < end:
        with open(status) as f:
            cgt = next(int(x.split()[1], 16) for x in f
                       if x.startswith("SigCgt:"))
        if cgt & want == want:
            return
        time.sleep(0.02)
    pytest.fail(f"no handler for {sigs} after {timeout} s")


def _fifo_writer(path, proc, timeout=10.0):
    """a blocking write end of FIFO `path`, once `proc` opened (or waits
    in its open of) the read end; fails instead of hanging when `proc`
    exits first or after `timeout`"""
    end = time.monotonic() + timeout
    while True:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
        except OSError as e:
            if e.errno != errno.ENXIO:     # ENXIO: no reader yet
                raise
        else:
            os.set_blocking(fd, True)
            return fd
        if proc.poll() is not None:
            pytest.fail(f"exited {proc.returncode} before opening {path}")
        if time.monotonic() > end:
            pytest.fail(f"{path} not opened for reading after {timeout}s")
        time.sleep(0.01)


def _write_fifo(path, proc, text):
    """write `text` to FIFO `path` for `proc` to read, then close it"""
    fd = _fifo_writer(path, proc)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def _spawn(sock_dir, binary, log, *args):
    """the agent on its own (no stack), stderr into the file `log`"""
    with open(log, "w") as f:
        return subprocess.Popen(_argv(sock_dir, binary, *args),
                                stdout=subprocess.DEVNULL, stderr=f)


def _stop(proc):
    """SIGTERM: it exits 0, promptly"""
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=10) == 0


def test_sighup_reloads_the_list(stack, tmp_path, leak_watch_bin):
    """SIGHUP with the list unchanged does nothing; after an edit it
    swaps the new list in (new taps hit its phrases, not the dropped
    ones) and still reopens a rotated --events"""
    routes = {"/sql": _route("text/html", _page(b"SQL syntax error")),
              "/new": _route("text/html", _page(b"a new leak phrase"))}
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        proc = s.agents[0].proc
        lst = tmp_path / "list.txt"
        assert raw_get(s.listen_port, "/w/sql", headers=HOST)[0] == 200
        assert [e["uri"] for e in _settled(s, ev, 1, 1)] == ["/w/sql"]
        assert raw_get(s.listen_port, "/w/new", headers=HOST)[0] == 200
        _settled(s, ev, 2, 1)

        # unchanged: nothing to say or count
        proc.send_signal(signal.SIGHUP)
        _quiet_reload(s)
        assert "leak_watch: reload" not in _log(s), _log(s)
        st = _stats(s)
        assert (st["reloads"], st["reload_errors"]) == (0, 0), st
        # an edit together with a rotation
        old = tmp_path / "events.jsonl.1"
        os.rename(ev, old)
        _replace(lst, "Traceback (most recent call last)\nnew leak phrase\n")
        proc.send_signal(signal.SIGHUP)
        log = _wait_log(s, "leak_watch: reloaded")
        assert f"leak_watch: reloaded {lst}: 2 pm patterns" in log, log
        st = _wait_stats(s, {"reloads": 1})
        assert (st["reloads"], st["reload_errors"]) == (1, 0), st
        # the writer reopened: a new event goes to the new file
        end = time.time() + 5
        while not ev.exists() and time.time() < end:
            time.sleep(0.05)
        assert ev.exists(), "no new events file after SIGHUP"

        for u in ("/sql", "/new"):
            assert raw_get(s.listen_port, "/w" + u, headers=HOST)[0] == 200
        st = _wait_stats(s, {"responses": 4, "hits": 2})
        assert (st["responses"], st["hits"]) == (4, 2), st
        assert [(e["uri"], e["matched"]) for e in _events(ev, 1)] \
            == [("/w/new", "new leak phrase")]
        assert [_event(json.loads(x))["uri"] for x in
                old.read_text().splitlines()] == ["/w/sql"]
        log = _log(s)
        assert log.count("leak_watch: reloaded") == 1, log
        assert "leak_watch: reload " not in log, log
        assert proc.poll() is None
    finally:
        be.close()


def test_sighup_keeps_the_list_on_a_bad_one(stack, tmp_path,
                                             leak_watch_bin):
    """a list that does not compile leaves the old one running: the
    error names its line, reload_errors counts it once (the same broken
    file again is silent), and the agent goes on. The running list put
    back is said as such, a file that cannot be read is reported, and a
    good edit then goes in"""
    routes = {"/fatal": _route("text/html", _page(b"a Fatal Error here")),
              "/ora": _route("text/html", _page(b"ORA-12345"))}
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--re-file", RE)
        proc = s.agents[0].proc
        lst = tmp_path / "list.txt"
        _replace(lst, "# c\nORA-\\d{5}\nunclosed(\n")
        proc.send_signal(signal.SIGHUP)
        st = _wait_stats(s, {"reload_errors": 1})
        assert (st["reloads"], st["reload_errors"]) == (0, 1), st
        # on one line, unlike the error at start: a journal would split
        # the regex crate's lines into entries
        log = _wait_log(s, "keeping the old list (2 patterns)\n")
        assert re.search(rf"^leak_watch: reload {re.escape(str(lst))}: "
                         r"line 3: regex parse error: unclosed\(; "
                         r"error: unclosed group; "
                         r"keeping the old list \(2 patterns\)$",
                         log, re.M), log
        # the old list: its second line still hits
        assert raw_get(s.listen_port, "/w/fatal", headers=HOST)[0] == 200
        assert [e["matched"] for e in _settled(s, ev, 1, 1)] \
            == ["(?i)fatal error"]
        assert proc.poll() is None

        # the same broken file again: silent
        proc.send_signal(signal.SIGHUP)
        _quiet_reload(s)
        st = _stats(s)
        assert (st["reloads"], st["reload_errors"]) == (0, 1), st
        assert _log(s).count("leak_watch: reload") == 1, _log(s)
        # the running list's bytes back: said, nothing counted
        _replace(lst, RE)
        proc.send_signal(signal.SIGHUP)
        again = f"leak_watch: {lst} is the running list again\n"
        assert again in _wait_log(s, again), _log(s)
        # no file: every SIGHUP while it is missing says so
        os.rename(lst, tmp_path / "list.txt.away")
        gone = (f"leak_watch: reload {lst}: No such file or directory "
                "(os error 2); keeping the old list (2 patterns)\n")
        proc.send_signal(signal.SIGHUP)
        assert gone in _wait_log(s, gone), _log(s)
        st = _wait_stats(s, {"reload_errors": 2})
        assert (st["reloads"], st["reload_errors"]) == (0, 2), st
        # a good edit
        _replace(lst, "ORA-\\d{5}\n")
        proc.send_signal(signal.SIGHUP)
        log = _wait_log(s, "leak_watch: reloaded")
        assert f"leak_watch: reloaded {lst}: 1 re patterns" in log, log
        st = _wait_stats(s, {"reloads": 1})
        assert (st["reloads"], st["reload_errors"]) == (1, 2), st
        assert log.count("keeping the old list") == 2, log
        assert log.count("is the running list again") == 1, log
        for u in ("/fatal", "/ora"):
            assert raw_get(s.listen_port, "/w" + u, headers=HOST)[0] == 200
        assert [e["uri"] for e in _settled(s, ev, 3, 2)] \
            == ["/w/fatal", "/w/ora"]
        assert proc.poll() is None
    finally:
        be.close()


# a list that compiles, slowly: about a second (release build), just
# under the regex size limit
_SLOW_RE = "".join(f"leak{i:06d}x\n" for i in range(25000))
# a list over the size limit: about as slow to fail
_HUGE_RE = "".join(f"leak{i:05d}-[a-z]+\\d{{2,8}}\n" for i in range(3000))


@pytest.mark.parametrize("big", [_SLOW_RE, _HUGE_RE],
                         ids=["compiles", "too-large"])
def test_sighup_then_sigterm_stops_promptly(stack, tmp_path, sock_dir,
                                            leak_watch_bin, big):
    """a stop right behind a SIGHUP that asks to compile a large list
    does not wait for the reload: the reload thread keeps no event
    sender, so the writer ends at once, nothing is lost and the exit is
    0. The SIGHUP is handled before the SIGTERM is sent (its events
    reopen is seen). The reload then most likely is still compiling and
    takes no effect, but nothing here holds it: a reload that took
    effect first is allowed, its line said before the exit. That a stop
    keeps a pending reload from taking effect is the Rust reload
    tests'"""
    be = Backend({"/p": _route("text/html", _page(b"ORA-12345"))})
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--re-file", RE)
        proc = s.agents[0].proc
        assert raw_get(s.listen_port, "/w/p", headers=HOST)[0] == 200
        _settled(s, ev, 1, 1)
        st = _stats(s)
        assert (st["events_dropped"], st["reloads"], st["reload_errors"]) \
            == (0, 0, 0), st
        # the case is what it says: the list compiles, or is too large
        chk = tmp_path / "big.txt"
        chk.write_text(big)
        r = _check(sock_dir, leak_watch_bin, "--re-file", str(chk))
        if big is _SLOW_RE:
            _check_ok(r)
        else:
            assert r.returncode == 2 and "size limit" in r.stderr, \
                (r.returncode, r.stderr)
        _replace(tmp_path / "list.txt", big)
        os.rename(ev, tmp_path / "events.jsonl.1")
        proc.send_signal(signal.SIGHUP)
        end = time.monotonic() + 5
        while not ev.exists() and time.monotonic() < end:
            time.sleep(0.01)
        assert ev.exists(), "SIGHUP not handled: no events reopen"
        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=10) == 0
        assert time.monotonic() - t0 < 3, time.monotonic() - t0
        log = _log(s)
        assert "SIGTERM, stopping" in log, log
        assert "did not finish" not in log, log
        # the one event in the rotated file, none after it
        assert ev.read_text() == "", log
        assert len((tmp_path / "events.jsonl.1").read_text()
                   .splitlines()) == 1, log
        # at most the one reload, said before the exit
        said = [x for x in log.splitlines() if "leak_watch: reload" in x]
        assert len(said) <= 1, said
        assert all("reloaded" in x or "keeping the old list" in x
                   for x in said), said
    finally:
        be.close()


def test_events_file_mode(tmp_path, sock_dir, leak_watch_bin):
    """an events file the agent creates is 0640 less the umask; an
    existing one keeps its mode (the agent opens it, then fails to
    listen). The agent runs with umask 022, which would leave 0644 if
    it asked for the default 0666, whatever the test's own umask"""
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    new = tmp_path / "new.jsonl"
    kept = tmp_path / "kept.jsonl"
    kept.write_text("")
    kept.chmod(0o644)
    for ev in (new, kept):
        r = _run(sock_dir, leak_watch_bin, "--pm-file", str(pm),
                 "--events", str(ev),
                 "--listen", f"unix:{sock_dir}/no-such-dir/lw.sock",
                 umask=0o022)
        assert r.returncode == 1, (ev, r.returncode, r.stderr)
    assert new.stat().st_mode & 0o777 == 0o640, oct(new.stat().st_mode)
    assert kept.stat().st_mode & 0o777 == 0o644, oct(kept.stat().st_mode)


# Run argv[2:] with stderr on a pipe nobody reads and files capped at
# argv[1] bytes (a write past the cap fails with EFBIG: SIGXFSZ is
# ignored, and stays ignored across exec).
_BROKEN_STDERR = (
    "import os, resource, signal, sys\n"
    "r, w = os.pipe()\n"
    "os.close(r)\n"
    "os.dup2(w, 2)\n"
    "signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
    "n = int(sys.argv[1])\n"
    "resource.setrlimit(resource.RLIMIT_FSIZE, (n, n))\n"
    "os.execv(sys.argv[2], sys.argv[2:])\n")


def test_event_write_fails_with_stderr_broken(stack, tmp_path,
                                              leak_watch_bin):
    """an event write fails while stderr is a closed pipe: the failure
    cannot be reported, but the writer lives on, and once the events
    file takes writes again the next hit's event lands there. A stop
    while writes fail again exits 0 at once: a failed write is counted,
    it does not hold the writer up"""
    # room for two events: each holds the ~3 KB page as --context
    cap = 16384
    routes = {u: _route("text/html", _page(b"SQL syntax error"))
              for u in ("/a", "/b", "/c")}
    be = Backend(routes)
    try:
        ev = tmp_path / "events.jsonl"
        ev.write_bytes(b"\n" * cap)        # full: the next write fails
        # stderr is gone, so the port cannot come from the startup line
        s, _ = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                      wrap=(sys.executable, "-I", "-c", _BROKEN_STDERR,
                            str(cap)),
                      metrics=stacklib.free_port())
        st, _, _, _ = raw_get(s.listen_port, "/w/a", headers=HOST)
        assert st == 200
        # the writer tried and failed: counted on /metrics
        st = _wait_stats(s, {"write_errors": 1})
        assert st.get("write_errors", 0) >= 1 and st["hits"] == 1, st
        assert ev.stat().st_size == cap
        os.truncate(ev, 0)
        st, _, _, _ = raw_get(s.listen_port, "/w/b", headers=HOST)
        assert st == 200
        uris = {e["uri"] for e in _events(ev, 2)}
        assert "/w/b" in uris, (uris, ev.read_bytes()[:200])
        proc = s.agents[0].proc
        assert proc.poll() is None
        # full again, to the byte: the next write fails whole
        errs = _stats(s)["write_errors"]
        ev.write_bytes(b"\n" * cap)
        st, _, _, _ = raw_get(s.listen_port, "/w/c", headers=HOST)
        assert st == 200
        st = _wait_stats(s, {"write_errors": errs + 1, "hits": 3})
        assert st["write_errors"] > errs and st["hits"] == 3, st
        t0 = time.time()
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=10) == 0
        # well before the 5 s a blocked writer would be given
        assert time.time() - t0 < 3.0, time.time() - t0
        assert ev.stat().st_size == cap
    finally:
        be.close()


def test_events_socket(stack, tmp_path, sock_dir, leak_watch_bin):
    """--events unix:PATH: each hit reaches the receiver as one JSON
    line, all on one connection, which a SIGHUP leaves alone. The
    receiver goes away: the next event waits, and reaches the one that
    comes back, as do those after it. stderr says so without a byte of
    an event, and nothing is written to a file"""
    canary = "c4n4ry"
    page = _page(b"SQL syntax error near 'c4n4ry'")
    be = Backend({u: _route("text/html", page)
                  for u in ("/a", "/b", "/c", "/d")})
    path = sock_dir / "ev.sock"
    rx = EventReceiver(path)

    def hit(u):
        st, _, body, _ = raw_get(
            s.listen_port, f"/w/{u}?q={canary}",
            headers={**HOST, "X-Request-ID": canary})
        assert st == 200 and body == page, (u, st)

    def uris(n):
        got = [_event(json.loads(x)) for x in rx.lines(n)]
        assert all(e["x_request_id"] == canary
                   and e["matched"] == "SQL syntax error" for e in got), got
        return [e["uri"] for e in got]
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--events", f"unix:{path}"))
        hit("a")
        assert uris(1) == [f"/w/a?q={canary}"]
        s.agents[0].proc.send_signal(signal.SIGHUP)
        hit("b")
        assert uris(2) == [f"/w/a?q={canary}", f"/w/b?q={canary}"]
        assert len(rx.got) == 1, "the agent connected again"
        assert _stats(s)["write_errors"] == 0
        assert socket_lines(_log(s)) == [], _log(s)
        rx.close()
        hit("c")
        # the write fails, then the connects do
        st = _wait_stats(s, {"write_errors": 2, "hits": 3})
        assert st["write_errors"] >= 2 and st["events_dropped"] == 0, st
        rx = EventReceiver(path)
        assert uris(1) == [f"/w/c?q={canary}"]
        hit("d")
        assert uris(2) == [f"/w/c?q={canary}", f"/w/d?q={canary}"]
        assert len(rx.got) == 1
        _wait_log(s, f"event socket {path}: connected\n")
        said = socket_lines(_log(s))
        # the lost connection: EPIPE, or ECONNRESET
        assert said[0].startswith(("Broken pipe", "Connection reset")), said
        assert said[1:] == [NO_SOCKET, "connected"], said
        _stop(s.agents[0].proc)
        log = _log(s)
        assert canary not in log and "transaction" not in log, log
        assert "events lost" not in log, log
        assert not ev.exists()
        assert [p.name for p in sock_dir.iterdir()] == ["ev.sock"]
    finally:
        rx.close()
        be.close()


def test_events_socket_nobody_listens(stack, tmp_path, sock_dir,
                                      leak_watch_bin):
    """a start needs no receiver. With no event a stop exits 0; with
    events queued it tries until the stop's limit, then exits 1 and
    counts them as lost"""
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    path = sock_dir / "ev.sock"
    log = tmp_path / "alone.log"
    proc = _spawn(sock_dir, leak_watch_bin, log, "--pm-file", str(pm),
                  "--events", f"unix:{path}")
    try:
        _wait_log(log, "listening on")
        # to the end of the line: it is not written in one piece
        _wait_log(log, "events wait in the queue\n")
        assert socket_lines(_log(log)) == [NO_SOCKET], _log(log)
        _stop(proc)
    finally:
        proc.kill()
        proc.wait()
    assert "did not finish" not in _log(log), _log(log)
    assert not path.exists()

    page = _page(b"SQL syntax error")
    be = Backend({"/p": _route("text/html", page)})
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--events", f"unix:{path}"))
        for _ in range(3):
            st, _, body, _ = raw_get(s.listen_port, "/w/p", headers=HOST)
            assert st == 200 and body == page
        # the connect at the start, and one with an event at least
        st = _wait_stats(s, {"hits": 3, "write_errors": 2})
        assert (st["hits"], st["events_dropped"]) == (3, 0), st
        assert st["write_errors"] >= 2, st
        proc = s.agents[0].proc
        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=8) == 1
        assert time.monotonic() - t0 > 4.5, "gave up early"
        out = _log(s)
        assert out.count("the event writer did not finish; "
                         "at most 3 events lost\n") == 1, out
        # said once, however often it tried
        assert socket_lines(_log(s)) == [NO_SOCKET], out
        assert not ev.exists() and not path.exists()
    finally:
        be.close()


def test_events_socket_never_read(stack, tmp_path, sock_dir,
                                  leak_watch_bin):
    """the receiver takes the connection and never reads: the writer is
    stuck inside the first event, larger than the socket's buffers, and
    the queue fills up. Held responses still get their verdict (without
    one, `xngin_fail close` answers 503) and their body; the events past
    the queue are dropped and counted. A stop gives up at its limit"""
    queue, more = 1024, 5           # EVENT_QUEUE in main.rs
    # each control byte takes six in JSON, and an event has 64 KiB from
    # before the hit: ~400 KB on one line
    big = b"\x01" * 100_000 + b"SQL syntax error"
    small = b"<p>SQL syntax error</p>"
    be = Backend({"/big": _route("text/plain", big),
                  "/p": _route("text/html", small)})
    path = sock_dir / "ev.sock"
    rx = EventReceiver(path, read=False)
    try:
        s, _ = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                      extra=("--events", f"unix:{path}",
                             "--context", "65536"), loc=_hold())
        st, _, body, _ = raw_get(s.listen_port, "/w/big", headers=HOST)
        assert st == 200 and body == big, st
        # the start of the event is there: the writer has taken it off
        # the queue
        assert poll(lambda: len(rx.conns), bool, 10) == 1
        rx.conns[0].settimeout(10)
        assert rx.conns[0].recv(1, socket.MSG_PEEK) == b"{"
        for i in range(queue + more):
            st, _, body, _ = raw_get(s.listen_port, "/w/p", headers=HOST)
            assert st == 200 and body == small, (i, st)
        n = 1 + queue + more
        st = _wait_stats(s, {"hits": n, "events_dropped": more})
        assert (st["hits"], st["held_hits"], st["events_dropped"],
                st["write_errors"]) == (n, n, more, 0), st
        proc = s.agents[0].proc
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=8) == 1
        log = _log(s)
        assert log.count("the event writer did not finish; at most "
                         f"{1 + queue} events lost\n") == 1, log
        # it was stuck in the first event: what is left there is a part
        # of a line
        data = b""
        while d := rx.conns[0].recv(65536):
            data += d
        assert data.startswith(b'{"transaction":') and b"\n" not in data, \
            (len(data), data[:80])
        assert socket_lines(_log(s)) == [] and "transaction" not in log, log
    finally:
        rx.close()
        be.close()


def test_events_address(tmp_path, sock_dir, leak_watch_bin):
    """--events values that can never work: a start and --check-config
    both exit 2 with the same message and create nothing. A good socket
    path passes the check, a receiver there or not, and is not connected
    to; ./ in front makes a file of any name"""
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    cwd = tmp_path / "cwd"
    cwd.mkdir()

    def run(f, events):
        r = f(sock_dir, leak_watch_bin, "--pm-file", str(pm),
              "--events", events, cwd=cwd)
        assert list(cwd.iterdir()) == [], (events, list(cwd.iterdir()))
        return r
    for events, why in [
            ("unix:", "no socket path"),
            ("unix:ev.sock", "the socket path is not absolute"),
            ("unix:./ev.sock", "the socket path is not absolute"),
            (f"unix:{cwd}/{'x' * 120}", ""),       # the system's words
            ("tcp:127.0.0.1:9000", "not supported"),
            ("tls:logs.example.com:9000", "not supported")]:
        for f in (_run, _check):
            r = run(f, events)
            assert (r.returncode, r.stdout) == (2, ""), (events, r)
            assert re.fullmatch("leak_watch: bad --events: "
                                + re.escape(f"{events}: {why}") + ".*\n",
                                r.stderr), (events, r.stderr)
    path = sock_dir / "ev.sock"
    assert _check_ok(run(_check, f"unix:{path}"))[8]
    assert not path.exists()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
        srv.bind(str(path))
        srv.listen(4)
        assert _check_ok(run(_check, f"unix:{path}"))[8]
        srv.setblocking(False)
        with pytest.raises(BlockingIOError):
            srv.accept()
    for name in ("./unix:ev", "./tcp:ev"):
        assert not _check_ok(run(_check, name))[8]


def test_metrics_counters(stack, tmp_path, leak_watch_bin):
    """/metrics: the counters, the SDK's among them, every family with
    HELP and TYPE (prom_parse), process_* on Linux"""
    routes = {"/p": _route("text/html",
                           _page(b"Traceback (most recent call last)"))}
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        st, _, _, _ = raw_get(s.listen_port, "/w/p", headers=HOST)
        assert st == 200
        assert len(_settled(s, ev, 1, 1)) == 1
        # the tap's slot goes just after its end is counted
        end = time.time() + 10
        while True:
            fams = _metrics(s)
            st = _flat(fams)
            if st["taps_open"] == 0 or time.time() > end:
                break
            time.sleep(0.05)
        for k in ("truncated", "decode_partial", "decode_error",
                  "unsupported", "sniffed", "events_dropped",
                  "aborted", "reloads", "reload_errors", "taps_skipped",
                  "write_errors", "tls_errors",
                  "accept_errors", "protocol_errors", "notify_errors",
                  "taps_open", "held", "held_hits", "requests",
                  "requests_open"):
            assert st[k] == 0, (k, st)
        assert (st["no_encoding"], st["taps"]) == (1, 1), st
        assert st["conns_accepted"] >= 1 and st["conns_open"] >= 1, st
        # the held and request-stream families are there at 0 (a tap
        # is no request stream): test_hold_deny counts them
        for f in ("leak_watch_held_total", "leak_watch_held_hits_total",
                  "xngin_rs_requests_total"):
            assert fams[f]["type"] == "counter", (f, fams[f])
        assert fams["xngin_rs_requests_open"]["type"] == "gauge"
        if sys.platform == "linux":
            assert fams["process_resident_memory_bytes"]["samples"][()] > 0
            assert "process_cpu_seconds_total" in fams
    finally:
        be.close()


# the engine's own agent metrics, to compare the agent's conns with
STATUS_LOC = "location = /xstatus { xngin_status prometheus; }\n"


def test_metrics_conns_match_engine(stack, tmp_path, leak_watch_bin):
    """the agent's open conns equal the engine's ready conns to it"""
    be = Backend({"/p": _route("text/html", _page(b"nothing here"))})
    try:
        s, _ = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                      loc_extra=STATUS_LOC)
        end = time.time() + 10
        while True:
            st, _, body, _ = raw_get(s.listen_port, "/xstatus")
            assert st == 200, body[:300]
            conns = prom_parse(body.decode())["xngin_agent_conns"]["samples"]
            ready = sum(v for k, v in conns.items()
                        if dict(k)["state"] == "ready")
            mine = _stats(s)["conns_open"]
            if (ready > 0 and mine == ready) or time.time() > end:
                break
            time.sleep(0.2)
        assert ready > 0 and mine == ready, (mine, conns)
    finally:
        be.close()


def test_sigterm_with_a_scrape_held_open(stack, tmp_path, leak_watch_bin):
    """a scrape conn that never sends its request (and one stuck mid-
    head) does not delay the stop: exit 0 well before the 5 s conn
    deadline, with no lost-events warning"""
    be = Backend({"/p": _route("text/html", _page(b"nothing here"))})
    held = []
    try:
        s, _ = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        port = _metrics_port(s)
        for head in (b"", b"GET /metrics HTTP/1.1\r\nHost: x\r\n"):
            c = socket.create_connection(("127.0.0.1", port), timeout=5)
            c.sendall(head)
            held.append(c)
        # the conns are taken: a scrape still works next to them
        assert _stats(s)["responses"] == 0
        proc = s.agents[0].proc
        t0 = time.time()
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=10) == 0
        assert time.time() - t0 < 2.0, time.time() - t0
        assert "events lost" not in _log(s), _log(s)
    finally:
        for c in held:
            c.close()
        be.close()


def test_empty_bodies_counted(stack, tmp_path, leak_watch_bin):
    """an empty body is counted, its coding too, whether the engine
    sends it as a NOTIFY alone (Content-Length: 0) or with an empty
    LAST (chunked)"""
    routes = {}
    for mode in ("cl", "chunked"):
        routes[f"/{mode}"] = dict(_route("text/html", b""), mode=mode)
        routes[f"/{mode}-x"] = dict(_route("text/html", b"", "compress"),
                                    mode=mode)
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        for u in routes:
            st, _, body, _ = raw_get(s.listen_port, "/w" + u, headers=HOST)
            assert st == 200 and body == b"", (u, st, body)
        assert _settled(s, ev, 4, 0) == []
        st = _stats(s)
        assert (st["unsupported"], st["no_encoding"], st["truncated"]) \
            == (2, 2, 0), st
    finally:
        be.close()


def test_metrics_pattern_hits(stack, tmp_path, leak_watch_bin):
    """leak_watch_pattern_hits_total: absent before the first hit, then
    one series per list entry that hit; no stats line on stderr"""
    routes = {"/a": _route("text/html", _page(b"SQL syntax error")),
              "/b": _route("text/html",
                           _page(b"Traceback (most recent call last)"))}
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        fams = _metrics(s)
        assert "leak_watch_pattern_hits_total" not in fams, fams.keys()
        assert _flat(fams)["hits"] == 0
        for u in ("/a", "/b", "/a"):
            assert raw_get(s.listen_port, "/w" + u, headers=HOST)[0] == 200
        assert len(_settled(s, ev, 3, 3)) == 3
        fams = _metrics(s)
        f = fams["leak_watch_pattern_hits_total"]
        assert f["type"] == "counter", f
        assert f["samples"] == {
            (("matched", "SQL syntax error"),): 2,
            (("matched", "Traceback (most recent call last)"),): 1}, f
        st = _flat(fams)
        for k in ("truncated", "decode_partial", "decode_error",
                  "unsupported", "sniffed", "events_dropped", "aborted",
                  "reloads", "reload_errors", "taps_skipped",
                  "write_errors"):
            assert st[k] == 0, (k, st)
        assert st["no_encoding"] == 3, st
        assert "leak_watch: stats" not in _log(s)
    finally:
        be.close()


def _pattern_hits(s):
    """leak_watch_pattern_hits_total as {entry: hits}, {} before a hit"""
    f = _metrics(s).get("leak_watch_pattern_hits_total")
    return {dict(k)["matched"]: v for k, v in f["samples"].items()} \
        if f else {}


def test_metrics_across_reloads(stack, tmp_path, leak_watch_bin):
    """/metrics after a good reload: leak_watch_reloads_total 1, and
    the pattern hits are the new list's (an entry both lists have keeps
    its count, one the new list lacks goes, a new one shows once it
    hit). After a list that does not compile: reload_errors_total 1,
    the old list still scans and counts"""
    routes = {"/a": _route("text/html", _page(b"SQL syntax error")),
              "/b": _route("text/html",
                           _page(b"Traceback (most recent call last)")),
              "/new": _route("text/html", _page(b"a new leak phrase"))}
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        proc = s.agents[0].proc
        for u in ("/a", "/b", "/a"):
            assert raw_get(s.listen_port, "/w" + u, headers=HOST)[0] == 200
        assert len(_settled(s, ev, 3, 3)) == 3
        st = _stats(s)
        assert (st["reloads"], st["reload_errors"]) == (0, 0), st
        lst = tmp_path / "list.txt"
        _replace(lst, "new leak phrase\nSQL syntax error\n")
        proc.send_signal(signal.SIGHUP)
        assert f"leak_watch: reloaded {lst}: 2 pm patterns" in \
            _wait_log(s, "leak_watch: reloaded"), _log(s)
        st = _wait_stats(s, {"reloads": 1})
        assert (st["reloads"], st["reload_errors"]) == (1, 0), st
        assert _pattern_hits(s) == {"SQL syntax error": 2}
        for u in ("/new", "/a", "/b"):
            assert raw_get(s.listen_port, "/w" + u, headers=HOST)[0] == 200
        assert len(_settled(s, ev, 6, 5)) == 5
        assert _pattern_hits(s) == {"new leak phrase": 1,
                                    "SQL syntax error": 3}

        # not UTF-8: the list does not compile, the running one stays
        tmp = lst.with_name("list.txt.tmp")
        tmp.write_bytes(b"caf\xe9\n")
        os.replace(tmp, lst)
        proc.send_signal(signal.SIGHUP)
        st = _wait_stats(s, {"reload_errors": 1})
        assert (st["reloads"], st["reload_errors"]) == (1, 1), st
        assert "keeping the old list (2 patterns)" in \
            _wait_log(s, "keeping the old list"), _log(s)
        for u in ("/new", "/b"):
            assert raw_get(s.listen_port, "/w" + u, headers=HOST)[0] == 200
        assert [e["matched"] for e in _settled(s, ev, 8, 6)[5:]] == \
            ["new leak phrase"]
        assert _pattern_hits(s) == {"new leak phrase": 2,
                                    "SQL syntax error": 3}
        st = _stats(s)
        assert (st["reloads"], st["reload_errors"]) == (1, 1), st
        assert proc.poll() is None
    finally:
        be.close()


@pytest.mark.parametrize("tap_max", ["1", "0"])
def test_tap_max(stack, tmp_path, leak_watch_bin, tap_max):
    """--tap-max 1 (and 0, which means 1): with one tap open on the
    agent's only conn, a second one is skipped (taps_skipped) and never
    scanned; both clients get their whole response"""
    gate = threading.Event()
    # the phrase comes after the gate: the admitted tap cannot hit and
    # close before the second one opens
    body = b"<p>row</p>" * 2000 + b" SQL syntax error "
    routes = {u: dict(_route("text/html", body), gate=(100, gate))
              for u in ("/a", "/b")}
    be = Backend(routes)
    threads, got = [], {}

    def get(u):
        got[u] = raw_get(s.listen_port, "/w" + u, headers=HOST, timeout=15)

    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--tap-max", tap_max))
        for u in routes:
            t = threading.Thread(target=get, args=(u,))
            t.start()
            threads.append(t)
        # both responses are held mid-body at the backend: both taps are
        # open (the engine sends a tap's NOTIFY with the response head)
        st = _wait_stats(s, {"taps_skipped": 1})
        assert st.get("taps_skipped") == 1, st
        gate.set()
        for t in threads:
            t.join(15)
        for u in routes:
            assert u in got, u
            st, _, b, _ = got[u]
            assert st == 200 and b == body, (u, st, len(b))
        # only the admitted tap is scanned: one hit, one ended tap
        evs = _settled(s, ev, 1, 1)
        assert len(evs) == 1, evs
        assert evs[0]["uri"] in ("/w/a", "/w/b"), evs
        assert evs[0]["matched"] == "SQL syntax error", evs
        st = _stats(s)
        assert (st.get("responses"), st.get("taps_skipped")) == (1, 1), st
    finally:
        gate.set()
        for t in threads:
            t.join(15)
        be.close()


def test_agent_down_traffic_unaffected(stack, tmp_path, leak_watch_bin):
    routes = {"/plain": _route("text/html", _page(b"SQL syntax error"))}
    be = Backend(routes)
    try:
        s, _ = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        s.agents[0].proc.kill()
        s.agents[0].proc.wait()
        for _ in range(3):
            st, _, body, el = raw_get(s.listen_port, "/w/plain",
                                      headers=HOST)
            assert st == 200 and body == routes["/plain"]["body"]
            assert el < 1.0, el            # never waits on a dead agent
        assert "signal" not in s.error_log()
    finally:
        be.close()


# ---- held responses (xngin_response on) ----

def _leak_log(s, n, timeout=5.0):
    """logs/leak.log's lines once there are `n`, as {uri: line}"""
    log = s.wait_log(lambda t: t.count("\n") >= n, timeout, name="leak.log")
    return {ln.split(" ", 1)[0].removeprefix("uri="): ln
            for ln in log.splitlines()}


def _gated_hit_first():
    """the first part of a body whose upstream then stalls, with a hit
    near its start: 64 KB follow the hit, as nginx passes a part-filled
    proxy buffer on only at the end of the body, so the hit reaches the
    agent while the upstream stalls"""
    return _noise(1500) + b" SQL syntax error " + _noise(64000)


def _no_events(ev):
    """no event was written (the file is created at start)"""
    return not ev.exists() or ev.read_text() == ""


def test_hold_deny(stack, tmp_path, leak_watch_bin):
    """--action deny --deny-status 502: a held response with a hit gets
    the deny status and none of the upstream body; a hit in the first
    part of a body whose upstream then stalls is denied while it
    stalls, and nginx drops the upstream connection; a clean response
    passes intact. nginx logs the verdict with reason `leak`; the
    events say hold and deny; /metrics counts the held responses and
    their hits, and the SDK the request streams: three request steps
    and three held responses, none left open"""
    gate = threading.Event()
    first = _gated_hit_first()
    slow = first + _noise(40000)
    routes = {
        "/leak": _route("text/html", _page(b"SQL syntax error near '1'")),
        "/slow": dict(_route("text/plain", slow), gate=(len(first), gate)),
        "/clean": _route("text/html", _page(b"all good")),
    }
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--action", "deny", "--deny-status", "502"),
                       loc=_hold())
        st, _, body, _ = raw_get(s.listen_port, "/w/leak", headers=HOST)
        assert st == 502, (st, body[:200])
        assert b"SQL syntax" not in body and b"<h1>Error</h1>" not in body
        try:
            st, _, body, took = raw_get(s.listen_port, "/w/slow",
                                        headers=HOST, timeout=10)
            assert st == 502, (st, body[:200])
            assert took < 2.5, took
            assert first[:64] not in body and slow[-64:] not in body
            closed = poll(lambda: be.closed, lambda c: "/slow" in c, 3)
            assert "/slow" in closed, closed
        finally:
            gate.set()
        st, _, body, _ = raw_get(s.listen_port, "/w/clean", headers=HOST)
        assert st == 200 and body == routes["/clean"]["body"]
        want = {"responses": 3, "hits": 2, "held": 3, "held_hits": 2,
                "requests": 6}
        st = _wait_stats(s, want)
        assert {k: st.get(k) for k in want} == want, st
        assert (st["aborted"], st["taps"]) == (0, 0), st
        open_ = poll(lambda: _stats(s)["requests_open"], lambda k: k == 0, 5)
        assert open_ == 0, _stats(s)
        got = {e["uri"]: e for e in _events(ev, 2)}
        assert sorted(got) == ["/w/leak", "/w/slow"], got
        for e in got.values():
            assert (e["mode"], e["action"]) == ("hold", "deny"), e
            assert e["matched"] == "SQL syntax error", e
            assert e["status"] == 200, e
        log = _leak_log(s, 3)
        for u in ("/w/leak", "/w/slow"):
            assert log[u].startswith(
                f'uri={u} status=502 act=deny reason="leak" '), log
        assert log["/w/clean"].startswith(
            "uri=/w/clean status=200 act=allow "), log
        assert "patterns, action deny 502)" in _log(s), _log(s)
    finally:
        gate.set()
        be.close()


def test_hold_log(stack, tmp_path, leak_watch_bin):
    """the default --action log on held responses: a hit is an event
    with action log, and the response passes intact"""
    p = _page(b"Traceback (most recent call last): x")
    routes = {"/leak": _route("text/html", p),
              "/gz": _route("text/html", gzip.compress(p), "gzip")}
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       loc=_hold())
        for u in routes:
            st, _, body, _ = raw_get(s.listen_port, "/w" + u, headers=HOST)
            assert st == 200 and body == routes[u]["body"], u
        got = {e["uri"]: e for e in _settled(s, ev, 2, 2)}
        assert sorted(got) == ["/w/gz", "/w/leak"], got
        for e in got.values():
            assert (e["mode"], e["action"]) == ("hold", "log"), e
        assert got["/w/gz"]["encoding"] == "gzip"
        st = _stats(s)
        assert (st["held"], st["held_hits"]) == (2, 2), st
        log = _leak_log(s, 2)
        for u in routes:
            assert " status=200 act=allow " in log["/w" + u], log
    finally:
        be.close()


def test_tap_deny_only_logs(stack, tmp_path, leak_watch_bin):
    """--action deny on a tap: a tap cannot deny, so the response passes
    intact and the event says tap and log; a body the 64k tap cuts
    (LAST|TRUNCATED) with the phrase past the cut gives no event and
    counts as truncated, as under log; no held counts"""
    routes = {"/leak": _route("text/html", _page(b"SQL syntax error")),
              "/big": _route("text/plain",
                             _noise(100_000) + b" SQL syntax error ")}
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--action", "deny"))
        for u in routes:
            st, _, body, _ = raw_get(s.listen_port, "/w" + u, headers=HOST)
            assert st == 200 and body == routes[u]["body"], u
        got = _settled(s, ev, 2, 1)
        assert [(e["uri"], e["mode"], e["action"]) for e in got] \
            == [("/w/leak", "tap", "log")], got
        st = _stats(s)
        assert (st["truncated"], st["held"], st["held_hits"]) == (1, 0, 0), st
    finally:
        be.close()


def test_hold_deny_max_decoded_and_gzip(stack, tmp_path, leak_watch_bin):
    """--action deny --max-decoded 1024 on held responses: a phrase 2 KB
    into the body lies past the cap, so the response passes intact
    with no event; a gzip body whose phrase decodes within the cap is
    denied"""
    routes = {
        "/far": _route("text/plain", b"x" * 2048 + b" SQL syntax error"),
        "/gz": _route("text/plain", gzip.compress(
            b"x" * 500 + b" SQL syntax error " + b"x" * 2048), "gzip"),
    }
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--action", "deny", "--max-decoded", "1024"),
                       loc=_hold())
        st, _, body, _ = raw_get(s.listen_port, "/w/far", headers=HOST)
        assert st == 200 and body == routes["/far"]["body"]
        st, _, body, _ = raw_get(s.listen_port, "/w/gz", headers=HOST)
        assert st == 403 and body != routes["/gz"]["body"], st
        got = _settled(s, ev, 2, 1)
        assert [(e["uri"], e["encoding"], e["action"]) for e in got] \
            == [("/w/gz", "gzip", "deny")], got
        # both decode past the cap in one piece: truncated, as on a tap
        # (test_max_decoded)
        st = _stats(s)
        assert (st["truncated"], st["held"], st["held_hits"]) == (2, 2, 1), st
    finally:
        be.close()


def test_hold_deny_unsupported_and_broken_coding(stack, tmp_path,
                                                 leak_watch_bin):
    """--action deny on held responses whose coding cannot be scanned (an
    unsupported coding, a gzip body that is not gzip) with the phrase in
    the wire bytes: no scan, so no deny and no event; each passes
    intact and is counted"""
    routes = {
        "/x": _route("text/plain", b"x" * 100 + b" SQL syntax error",
                     "compress"),
        "/bad": _route("text/plain", b"not gzip SQL syntax error", "gzip"),
    }
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--action", "deny"), loc=_hold())
        for u in routes:
            st, _, body, _ = raw_get(s.listen_port, "/w" + u, headers=HOST)
            assert st == 200 and body == routes[u]["body"], (u, st)
        assert _settled(s, ev, 2, 0) == []
        st = _stats(s)
        assert (st["held"], st["unsupported"], st["decode_error"]) \
            == (2, 1, 1), st
    finally:
        be.close()


@pytest.mark.parametrize("oversize", ["pass", "fail"])
def test_hold_over_cap_aborts(stack, tmp_path, leak_watch_bin, oversize):
    """a chunked held body that grows past xngin_res_body_max (64k)
    gets the engine's ABORT, with the phrase past the cap: the sink is
    dropped unended (`aborted`), there is no event and no deny. The
    engine then releases the response intact (xngin_res_oversize pass)
    or runs its fail policy (`fail` under xngin_fail close: 503).
    The upstream stalls after 90 KB of noise and sends the phrase only
    once the agent counted the ABORT: the engine streams all the bytes
    nginx hands it in one go before it checks the cap, so a phrase in
    the piece that crosses the cap reaches the agent ahead of the
    ABORT (a slow nginx reads the body in large pieces)"""
    gate = threading.Event()
    # past the cap by more than the part-filled proxy buffer nginx
    # keeps back while the upstream stalls (4k buffers set explicitly:
    # the default is a page, 64k on some arm64 kernels); the gate
    # outlasts the ABORT wait so a slow runner cannot release the
    # phrase early
    first = _noise(90_000)
    body = first + b" SQL syntax error " + _noise(1000)
    routes = {"/big": dict(_route("text/plain", body), mode="chunked",
                           gate=(len(first), gate), gate_max=60)}
    be = Backend(routes)
    got, t = {}, None
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--action", "deny"),
                       loc=_hold("64k") + f" xngin_res_oversize {oversize};"
                       " proxy_buffer_size 4k; proxy_buffers 8 4k;")
        t = _get_in_thread(s, "/w/big", got)
        # the ABORT went out with the phrase still held at the gate
        st = _wait_stats(s, {"aborted": 1}, timeout=30)
        assert st.get("aborted") == 1 and "/big" not in be.done, st
        gate.set()
        t.join(15)
        code, _, out, _ = got["/w/big"]
        if oversize == "pass":
            assert code == 200 and out == body, (code, len(out))
        else:
            assert code == 503 and b"SQL syntax" not in out, (code, len(out))
        st = _wait_stats(s, {"aborted": 1})
        assert (st.get("aborted"), st["responses"], st["hits"],
                st["held"]) == (1, 0, 0, 0), st
        assert _no_events(ev)
    finally:
        gate.set()
        if t:
            t.join(15)
        be.close()


def test_hold_early_allow_then_over_cap(stack, tmp_path, leak_watch_bin):
    """--action deny --max-decoded 1024 on a chunked held body that
    grows past xngin_res_body_max (128k) under xngin_res_oversize fail,
    with the phrase past both caps: the first part (upstream stalled
    after it) is past --max-decoded, so the agent allows while the
    upstream stalls. That ends the hold: the rest passes unscanned and
    the oversize fail policy never runs (200, body intact, no abort)"""
    gate = threading.Event()
    first = _noise(65_518)
    body = first + _noise(80_000) + b" SQL syntax error " + _noise(1000)
    assert len(first) < 128 * 1024 < len(body)
    routes = {"/big": dict(_route("text/plain", body), mode="chunked",
                           gate=(len(first), gate))}
    be = Backend(routes)
    got, t = {}, None
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--action", "deny", "--max-decoded", "1024"),
                       loc=_hold("128k") + " xngin_res_oversize fail;")
        t = _get_in_thread(s, "/w/big", got)
        # the allow went out with the upstream still held at the gate
        _wait_stats(s, {"responses": 1})
        open_ = poll(lambda: sum(c["streams"] for c in _conns(s)),
                     lambda k: k == 0, 5)
        assert open_ == 0 and "/w/big" not in got, (open_, got)
        gate.set()
        t.join(15)
        code, _, out, _ = got["/w/big"]
        assert code == 200 and out == body, (code, len(out))
        st = _wait_stats(s, {"responses": 1})
        assert (st.get("held"), st.get("truncated"), st.get("hits"),
                st.get("aborted")) == (1, 1, 0, 0), st
        assert _no_events(ev)
        assert " status=200 act=allow " in _leak_log(s, 1)["/w/big"]
    finally:
        gate.set()
        if t:
            t.join(15)
        be.close()


@pytest.mark.parametrize("action", ["log", "deny"])
def test_hold_post_allowed_at_notify(stack, tmp_path, leak_watch_bin,
                                     action):
    """a POST to a hold location that inspects request bodies: requests
    are not scanned, so leak_watch allows at the NOTIFY under either
    action and buffers no upload. The client stalls 1 s mid-upload:
    the agent time nginx logs for both verdicts stays far below it, so
    the request's verdict did not wait for the body's end. The upload,
    with a phrase in it, reaches the upstream intact and gives no
    event"""
    routes = {"/up": _route("text/plain", b"stored")}
    be = Backend(routes)
    first = _noise(20000) + b" SQL syntax error " + _noise(2000)
    rest = _noise(20000)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--action", action), loc=_hold())
        sock = socket.create_connection(("127.0.0.1", s.listen_port), 5)
        try:
            sock.settimeout(10)
            sock.sendall(b"POST /w/up HTTP/1.1\r\nHost: www.example.com\r\n"
                         b"Connection: close\r\nContent-Type: text/plain\r\n"
                         b"Content-Length: %d\r\n\r\n"
                         % (len(first) + len(rest)) + first)
            time.sleep(1.0)
            sock.sendall(rest)
            buf = b""
            while True:
                d = sock.recv(65536)
                if not d:
                    break
                buf += d
        finally:
            sock.close()
        head, _, body = buf.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200 "), head
        assert body == b"stored", body[:200]
        assert [(m, p) for m, p, _ in be.hits] == [("POST", "/up")]
        assert be.hits[0][2] == first + rest
        line = _leak_log(s, 1)["/w/up"]
        assert " status=200 act=allow " in line, line
        aus = int(re.search(r" aus=(\d+)", line).group(1))
        assert aus < 500_000, line
        st = _wait_stats(s, {"responses": 1})
        assert (st.get("responses"), st["held"], st["hits"]) == (1, 1, 0), st
        assert _no_events(ev)
    finally:
        be.close()


def _conns(s):
    """the stack's agent conns, as xngin_status lists them"""
    return [c for g in s.status()["groups"] for a in g["agents"]
            for c in a["conns"]]


def _get_in_thread(s, path, got):
    """GET `path` in a thread that puts its raw_get result in got[path]"""
    def run():
        got[path] = raw_get(s.listen_port, path, headers=HOST, timeout=15)
    t = threading.Thread(target=run)
    t.start()
    return t


@pytest.mark.parametrize("n,want", [(1, 503), (2, 200)])
def test_max_streams(stack, tmp_path, leak_watch_bin, n, want):
    """--max-streams N is the max-streams the agent advertises: the
    engine's conn reports it, and keeps at most N streams open on it.
    With a held response open on the only conn (its upstream stalls
    mid-body), a second request needs another stream: at N=1 the conn
    is full and the request gets the fail policy (503 under xngin_fail
    close) at its request step; at N=2 it is inspected and passes. The
    stalled response passes intact once the upstream goes on"""
    gate = threading.Event()
    # past nginx's proxy buffers, so the held stream is open and busy
    first = _noise(70_000)
    routes = {"/a": dict(_route("text/plain", first + _noise(10_000)),
                         gate=(len(first), gate)),
              "/b": _route("text/html", _page(b"all good"))}
    be = Backend(routes)
    got, t = {}, None
    try:
        s, _ = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                      extra=("--max-streams", str(n)), loc=_hold())
        assert [c["max_streams"] for c in _conns(s)] == [n], _conns(s)
        t = _get_in_thread(s, "/w/a", got)
        # the request step's stream closes on its verdict before nginx
        # proxies, so once the upstream has the request the one busy
        # stream is the held response, not the request step
        assert poll(lambda: len(be.hits), lambda k: k >= 1, 5), be.hits
        busy = poll(lambda: sum(c["streams"] for c in _conns(s)),
                    lambda k: k == 1, 5)
        assert busy == 1, busy
        st, _, body, _ = raw_get(s.listen_port, "/w/b", headers=HOST)
        assert st == want, (st, body[:200])
        if want == 200:
            assert body == routes["/b"]["body"]
        gate.set()
        t.join(15)
        st, _, body, _ = got["/w/a"]
        assert st == 200 and body == routes["/a"]["body"], (st, len(body))
    finally:
        gate.set()
        if t:
            t.join(15)
        be.close()


def test_hold_log_allows_while_downloading(stack, tmp_path,
                                          leak_watch_bin):
    """--action log on a held response whose hit lies in the first part
    of a body whose upstream then stalls: the event is written and the
    response allowed (its stream closed) while the upstream still
    stalls; the client then gets the whole body"""
    gate = threading.Event()
    first = _gated_hit_first()
    slow = first + _noise(40000)
    routes = {"/slow": dict(_route("text/plain", slow),
                            gate=(len(first), gate))}
    be = Backend(routes)
    got, t = {}, None
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       loc=_hold())
        t = _get_in_thread(s, "/w/slow", got)
        evs = _events(ev, 1)
        assert [(e["uri"], e["mode"], e["action"]) for e in evs] \
            == [("/w/slow", "hold", "log")], evs
        # the verdict went out with the upstream still held at the gate
        open_ = poll(lambda: sum(c["streams"] for c in _conns(s)),
                     lambda k: k == 0, 5)
        assert open_ == 0 and "/w/slow" not in got, (open_, got)
        gate.set()
        t.join(15)
        st, _, body, _ = got["/w/slow"]
        assert st == 200 and body == slow, (st, len(body))
        st = _wait_stats(s, {"responses": 1, "hits": 1})
        assert (st.get("held"), st.get("held_hits"), st.get("aborted")) \
            == (1, 1, 0), st
        assert " status=200 act=allow " in _leak_log(s, 1)["/w/slow"]
    finally:
        gate.set()
        if t:
            t.join(15)
        be.close()


def test_hold_deny_chunked_under_cap(stack, tmp_path, leak_watch_bin):
    """--action deny on a chunked held body that will grow past
    xngin_res_body_max (128k), with the hit in its first part and the
    upstream stalled before the cap: the deny comes back first, so the
    response is denied (reason leak), not aborted, and nginx drops the
    upstream connection"""
    gate = threading.Event()
    first = _gated_hit_first()
    body = first + _noise(80_000)
    assert len(first) < 128 * 1024 < len(body)
    routes = {"/big": dict(_route("text/plain", body), mode="chunked",
                           gate=(len(first), gate))}
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--action", "deny"), loc=_hold("128k"))
        try:
            st, _, got, took = raw_get(s.listen_port, "/w/big",
                                       headers=HOST, timeout=10)
            assert st == 403, (st, got[:200])
            assert took < 2.5, took
            assert first[:64] not in got, len(got)
            closed = poll(lambda: be.closed, lambda c: "/big" in c, 3)
            assert "/big" in closed, closed
        finally:
            gate.set()
        evs = _events(ev, 1)
        assert [(e["uri"], e["mode"], e["action"]) for e in evs] \
            == [("/w/big", "hold", "deny")], evs
        st = _wait_stats(s, {"responses": 1, "hits": 1})
        assert (st.get("held_hits"), st.get("aborted")) == (1, 0), st
        assert _leak_log(s, 1)["/w/big"].startswith(
            'uri=/w/big status=403 act=deny reason="leak" '), _leak_log(s, 1)
    finally:
        gate.set()
        be.close()
