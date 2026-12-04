"""nginx + xngin (async response tap) + the leak_watch example agent end
to end: phrases (--pm-file) or regexes (--re-file) found in tapped
response bodies, any Content-Encoding, one JSON event line per hit.
The agent only watches: every response reaches the client as is."""

import gzip
import json
import os
import re
import subprocess
import time

import pytest

from resp_tap_util import Backend, raw_get

ALLOW = {"default": {"action": "allow"}, "rules": []}

PM = "# leak phrases\nSQL syntax error\nTraceback (most recent call last)\n"
RE = "# database errors\nORA-\\d{5}\n(?i)fatal error\n"

LOC = """xngin_response async; xngin_response_group waf;
    xngin_res_body_max 64k;
    xngin_response_types text/plain text/html application/json
                         application/javascript text/javascript;
    xngin_header_include content-type host x-request-id;"""

HOST = {"Host": "www.example.com"}


@pytest.fixture(scope="module")
def leak_watch_bin():
    """release-build the leak_watch example agent; skip only when cargo
    is missing (a build failure fails the tests)"""
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                        "..", ".."))
    d = os.path.join(repo, "agents", "rust")
    try:
        r = subprocess.run(
            ["cargo", "build", "--release", "--example", "leak_watch"],
            cwd=d, capture_output=True, text=True, timeout=900)
    except OSError:
        pytest.skip("cargo unavailable")
    assert r.returncode == 0, r.stderr[-3000:]
    b = os.path.join(d, "target", "release", "examples", "leak_watch")
    assert os.path.exists(b), b
    return b


def _page(text):
    return (b"<html><body><h1>Error</h1><pre>" + text + b"</pre>"
            + b"x" * 3000 + b"</body></html>")


def _optional_codings(r, path, ct, body):
    """add `path`-br and `path`-zst routes when the Python encoders are
    installed"""
    try:
        import brotli
        r[path + "-br"] = {"headers": {"Content-Type": ct,
                                       "Content-Encoding": "br"},
                           "body": brotli.compress(body)}
    except ImportError:
        pass
    try:
        import zstandard
        r[path + "-zst"] = {"headers": {"Content-Type": ct,
                                        "Content-Encoding": "zstd"},
                            "body": zstandard.ZstdCompressor().compress(body)}
    except ImportError:
        pass


def _pm_routes():
    p = _page(b"You have an error in your SQL syntax error near '1'")
    tb = b'{"err":"Traceback (most recent call last): x"}'
    r = {
        "/plain": {"headers": {"Content-Type": "text/html"}, "body": p},
        "/gz": {"headers": {"Content-Type": "text/html",
                            "Content-Encoding": "gzip"},
                "body": gzip.compress(p)},
        "/json": {"headers": {"Content-Type": "application/json"},
                  "body": tb},
        "/clean": {"headers": {"Content-Type": "text/html"},
                   "body": b"<p>nothing here</p>"},
        # not a listed type: never tapped
        "/img": {"headers": {"Content-Type": "image/png"},
                 "body": b"\x89PNG SQL syntax error"},
        # past the 64k raw tap
        "/big": {"headers": {"Content-Type": "text/plain"},
                 "body": b"y" * 100000 + b" SQL syntax error"},
        # inside the tap of a body the tap cuts
        "/late": {"headers": {"Content-Type": "text/plain"},
                  "body": b"z" * 30000 + b" SQL syntax error "
                  + b"z" * 100000},
    }
    _optional_codings(r, "/json", "application/json", tb)
    return r


def _start(stack, tmp_path, binary, be, flag, text, extra=(), stats="0"):
    lst = tmp_path / "list.txt"
    lst.write_text(text)
    ev = tmp_path / "events.jsonl"
    s = stack(agents_rules=[ALLOW],
              go_agent=[binary, "--listen", "{listen}", flag, str(lst),
                        "--events", str(ev), "--stats-interval", stats,
                        *extra],
              loc_blocks=(f"location /w/ {{ {LOC}\n    "
                          f"proxy_pass http://127.0.0.1:{be.port}/; }}\n"))
    return s.start(), ev


def _events(ev, n, timeout=5.0):
    """the event lines once there are `n` (or at the timeout), each one
    parsed: a line that is not JSON fails"""
    end = time.time() + timeout
    out = []
    while time.time() < end:
        if ev.exists():
            out = [json.loads(line) for line in ev.read_text().splitlines()
                   if line]
            if len(out) >= n:
                break
        time.sleep(0.1)
    return out


def _settled(ev, n):
    """the events after `n` arrived and a pause for any extra one"""
    _events(ev, n)
    time.sleep(0.5)
    return _events(ev, n)


def test_pm_hits_in_every_encoding(stack, tmp_path, leak_watch_bin):
    routes = _pm_routes()
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
        for u in routes:
            h = dict(HOST)
            if u != "/plain":
                h["X-Request-ID"] = "rid" + u
            st, _, body, _ = raw_get(s.listen_port, "/w" + u, headers=h)
            assert st == 200 and body == routes[u]["body"], u
        want = {"/w/plain": "SQL syntax error", "/w/gz": "SQL syntax error",
                "/w/json": "Traceback (most recent call last)",
                "/w/late": "SQL syntax error"}
        for u in routes:
            if u.startswith("/json-"):
                want["/w" + u] = "Traceback (most recent call last)"
        got = _settled(ev, len(want))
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
        assert by["/w/gz"]["encoding"] == "gzip"
        assert by["/w/plain"]["encoding"] == ""
        assert by["/w/plain"]["ct"] == "text/html"
        assert by["/w/json"]["ct"] == "application/json"
        assert by["/w/plain"]["truncated"] is False
        # the hit stops the tap of /late (130 KB body, 64k tap) before
        # BODY LAST, whose TRUNCATED flag the event would report
        assert by["/w/late"]["truncated"] is False
        if "/w/json-br" in by:
            assert by["/w/json-br"]["encoding"] == "br"
        if "/w/json-zst" in by:
            assert by["/w/json-zst"]["encoding"] == "zstd"
    finally:
        be.close()


def test_re_list(stack, tmp_path, leak_watch_bin):
    ora = _page(b"java.sql.SQLException: ORA-00933: SQL command not "
                b"properly ended")
    routes = {
        "/ora": {"headers": {"Content-Type": "text/html",
                             "Content-Encoding": "gzip"},
                 "body": gzip.compress(ora)},
        "/fatal": {"headers": {"Content-Type": "text/plain"},
                   "body": b"PHP FATAL ERROR: Uncaught Exception"},
        # the regex is exact case: no hit
        "/lower": {"headers": {"Content-Type": "text/plain"},
                   "body": b"ora-00933 in lower case"},
    }
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--re-file", RE)
        for u in routes:
            st, _, body, _ = raw_get(s.listen_port, "/w" + u, headers=HOST)
            assert st == 200 and body == routes[u]["body"], u
        got = _settled(ev, 2)
        assert {e["uri"]: (e["kind"], e["matched"]) for e in got} == {
            "/w/ora": ("re", "ORA-\\d{5}"),
            "/w/fatal": ("re", "(?i)fatal error")}
    finally:
        be.close()


def test_pm_icase_flag(stack, tmp_path, leak_watch_bin):
    routes = {"/p": {"headers": {"Content-Type": "text/html"},
                     "body": _page(b"SQL Syntax ERROR at line 1")}}
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file",
                       "sql syntax error\n", extra=("--pm-icase",))
        st, _, _, _ = raw_get(s.listen_port, "/w/p", headers=HOST)
        assert st == 200
        got = _settled(ev, 1)
        assert [(e["kind"], e["matched"]) for e in got] == [
            ("pm", "sql syntax error")]
    finally:
        be.close()


def _run(binary, *args):
    return subprocess.run([binary, "--listen",
                           f"unix:/tmp/xngin-lw-{os.getpid()}.sock", *args],
                          capture_output=True, text=True, timeout=30)


def test_startup_errors(tmp_path, leak_watch_bin):
    pm = tmp_path / "pm.txt"
    pm.write_text(PM)
    re_ok = tmp_path / "re.txt"
    re_ok.write_text(RE)
    bad = tmp_path / "bad.txt"
    bad.write_text("# c\nORA-\\d{5}\nunclosed(\n")
    # exactly one list: both, or neither, is an error
    r = _run(leak_watch_bin, "--pm-file", str(pm), "--re-file", str(re_ok))
    assert r.returncode != 0
    assert "--pm-file" in r.stderr and "--re-file" in r.stderr, r.stderr
    r = _run(leak_watch_bin)
    assert r.returncode != 0
    assert "--pm-file" in r.stderr and "--re-file" in r.stderr, r.stderr
    # a bad regex names its line
    r = _run(leak_watch_bin, "--re-file", str(bad))
    assert r.returncode != 0
    assert "line 3" in r.stderr, r.stderr
    r = _run(leak_watch_bin, "--pm-file", str(tmp_path / "missing.txt"))
    assert r.returncode != 0


def test_stats_line(stack, tmp_path, leak_watch_bin):
    """--stats-interval prints the counters, the SDK's skipped taps
    among them; --tap-max sets the tap budget"""
    routes = {"/p": {"headers": {"Content-Type": "text/html"},
                     "body": _page(b"Traceback (most recent call last)")}}
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM,
                       extra=("--tap-max", "4"), stats="1")
        st, _, _, _ = raw_get(s.listen_port, "/w/p", headers=HOST)
        assert st == 200
        assert len(_events(ev, 1)) == 1
        log = os.path.join(s.root, "agent0.log")
        line = None
        end = time.time() + 5
        while time.time() < end and line is None:
            with open(log) as f:
                line = next((x for x in f.read().splitlines()
                             if re.search(r"leak_watch: stats .*\bhits=1\b",
                                          x)), None)
            time.sleep(0.2)
        assert line is not None, open(log).read()[-2000:]
        assert re.search(r"\btaps_skipped=\d+\b", line), line
        assert re.search(r"\bresponses=\d+\b", line), line
    finally:
        be.close()


def test_agent_down_traffic_unaffected(stack, tmp_path, leak_watch_bin):
    routes = _pm_routes()
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, leak_watch_bin, be, "--pm-file", PM)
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
