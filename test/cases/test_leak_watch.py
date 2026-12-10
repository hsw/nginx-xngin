"""nginx + xngin (async response tap) + the leak_watch example agent end
to end: phrases (--pm-file) or regexes (--re-file) found in tapped
response bodies, any Content-Encoding, one JSON event line per hit.
The agent only watches: every response reaches the client as is. Its
counters are read from --metrics-listen's /metrics."""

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
from resp_tap_util import FRAME, Backend, prom_parse, raw_get

ALLOW = {"default": {"action": "allow"}, "rules": []}

PM = "# leak phrases\nSQL syntax error\nTraceback (most recent call last)\n"
RE = "# database errors\nORA-\\d{5}\n(?i)fatal error\n"

LOC = """xngin_response async; xngin_response_group waf;
    xngin_res_body_max 64k;
    xngin_response_types text/plain text/html application/json
                         application/javascript text/javascript;
    xngin_header_include content-type host x-request-id;"""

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


# the /metrics port each stack's agent was given (_start's `metrics`)
_GIVEN_PORT = weakref.WeakKeyDictionary()


def _start(stack, tmp_path, binary, be, flag, text, extra=(), wrap=(),
           loc_extra="", metrics=0):
    """`wrap`: argv in front of the agent's (a launcher that execs it).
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
              loc_blocks=(f"location /w/ {{ {LOC}\n    "
                          f"proxy_pass http://127.0.0.1:{be.port}/; }}\n"
                          + loc_extra))
    s = s.start()
    if metrics:
        _GIVEN_PORT[s] = metrics
    return s, ev


def _events(ev, n, timeout=5.0):
    """the complete event lines (ending in a newline) once there are `n`
    (or at the timeout), each one parsed: a line that is not JSON fails"""
    end = time.time() + timeout
    out = []
    while time.time() < end:
        if ev.exists():
            out = [json.loads(line) for line in
                   ev.read_text().splitlines(keepends=True)
                   if line.endswith("\n")]
            if len(out) >= n:
                break
        time.sleep(0.1)
    return out


def _agent_log(s):
    with open(os.path.join(s.root, "agent0.log")) as f:
        return f.read()


def _metrics_port(s):
    """the port of the agent's /metrics: the one _start was given, or
    the one its startup line names"""
    if s in _GIVEN_PORT:
        return _GIVEN_PORT[s]
    m = re.search(r"metrics on http://127\.0\.0\.1:(\d+)/metrics\n",
                  _agent_log(s))
    assert m, _agent_log(s)[-2000:]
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
    taps_skipped, conns_open, ..."""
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
    """the events once the agent counted `responses` ended taps and
    `hits` hits: no tap is still on its way, so no event can follow"""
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
            assert "rule" not in e and "msg" not in e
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


def _run(sock_dir, binary, *args, **kw):
    return subprocess.run([binary, "--listen",
                           f"unix:{sock_dir}/lw.sock", *args],
                          capture_output=True, text=True, timeout=10, **kw)


def test_startup_errors(tmp_path, sock_dir, leak_watch_bin):
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    re_ok = tmp_path / "re.txt"
    re_ok.write_text(RE)
    bad = tmp_path / "bad.txt"
    bad.write_text("# c\nORA-\\d{5}\nunclosed(\n")
    missing = str(tmp_path / "missing.txt")
    for args, names in [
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
        (("--pm-file", str(pm), "--no-such-flag", "1"), ["usage"]),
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
          f"unix:{sock_dir}/m.sock"), ["bad --metrics-listen"]),
        (("--pm-file", str(pm), "--metrics-listen"), ["usage"]),
    ]:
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
        assert all(json.loads(x)["matched"] == "SQL syntax error"
                   for x in lines)
        # nothing lost: no warning
        assert "events lost" not in _agent_log(s), _agent_log(s)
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
                          r"(\d+) events lost\n", _agent_log(s))
        assert len(warn) == 1, _agent_log(s)[-2000:]
        assert "did not finish in time" not in _agent_log(s)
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
        log = _agent_log(s)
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
        assert [json.loads(x)["uri"] for x in
                old.read_text().splitlines()] == ["/w/a"]
        assert s.agents[0].proc.poll() is None
        assert "metrics" not in _agent_log(s), _agent_log(s)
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
            (line[:300], _agent_log(s)[-2000:])
        assert json.loads(line)["uri"] == "/w/a"
        st = _wait_stats(s, {"write_errors": 2})
        assert st["write_errors"] == 2, st
        assert "did not flush; writing them to the new file" in \
            _agent_log(s), _agent_log(s)[-2000:]
        assert _held(proc, old) == []
        if how != "deleted":
            assert old.stat().st_size == cap
        assert raw_get(s.listen_port, "/w/b", headers=HOST)[0] == 200
        end = time.time() + 5
        while time.time() < end and ev.read_bytes().count(b"\n") < 2:
            time.sleep(0.05)
        rest = ev.read_bytes()[len(line) - room:]
        assert json.loads(rest)["uri"] == "/w/b", rest[:300]
        st = _wait_stats(s, {"hits": 2})
        assert (st["write_errors"], st["hits"]) == (2, 2), st
        assert proc.poll() is None
    finally:
        be.close()


def test_signals_during_startup(tmp_path, sock_dir, leak_watch_bin):
    """a SIGHUP while the lists load (a reload right after systemd
    started the agent) does not kill it, and a SIGTERM then stops it
    once it is up"""
    pm = tmp_path / "pm.fifo"
    os.mkfifo(pm)
    sock = sock_dir / "lw.sock"
    proc = subprocess.Popen(
        [leak_watch_bin, "--listen", f"unix:{sock}", "--pm-file", str(pm),
         "--events", str(tmp_path / "ev.jsonl")],
        stderr=subprocess.PIPE, text=True)
    try:
        # opening the FIFO blocks the load until the list is written
        time.sleep(0.5)
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.3)
        assert proc.poll() is None, "SIGHUP during startup killed it"
        proc.send_signal(signal.SIGTERM)
        with open(pm, "w") as f:
            f.write(PM)
        _, err = proc.communicate(timeout=10)
        assert proc.returncode == 0, (proc.returncode, err)
        assert "listening on" in err and "SIGTERM, stopping" in err, err
        # no --metrics-listen: no metrics address
        assert "metrics" not in err, err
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
    cap = 4096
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
                  "aborted", "taps_skipped", "write_errors", "tls_errors",
                  "accept_errors", "protocol_errors", "notify_errors",
                  "taps_open"):
            assert st[k] == 0, (k, st)
        assert (st["no_encoding"], st["taps"]) == (1, 1), st
        assert st["conns_accepted"] >= 1 and st["conns_open"] >= 1, st
        # a tap-only agent: no request-stream families
        assert not [f for f in fams if f.startswith("xngin_rs_requests")]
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
        assert "events lost" not in _agent_log(s), _agent_log(s)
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
                  "taps_skipped", "write_errors"):
            assert st[k] == 0, (k, st)
        assert st["no_encoding"] == 3, st
        assert "leak_watch: stats" not in _agent_log(s)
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
