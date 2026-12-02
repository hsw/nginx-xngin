"""nginx + xngin (async response tap, xngin_bypass) + the min_waf agent
end to end: R1 (pattern list in response bodies, any Content-Encoding)
and R2 (session id argument in form POST bodies)."""

import gzip
import json
import time

import pytest

from minwaf_util import WAF_SKIP_MAP, Backend, cargo_example, raw_get

PM = "# placeholder zones\nalpha.lan\nbeta.lan\n"

LOC = """xngin_enable on; xngin_group waf; xngin_mode async;
    xngin_bypass $waf_skip;
    xngin_body_inspect on; xngin_body_max 128k;
    xngin_body_uninspectable pass; xngin_body_replace off;
    xngin_header_include content-type; xngin_header_include host;
    xngin_response async; xngin_res_body_max 64k;
    xngin_response_types text/plain text/html text/xml application/json
                         application/javascript text/javascript;"""


@pytest.fixture(scope="module")
def minwaf_bin():
    return cargo_example("min_waf")


def _page(host):
    return (b"<html><body><h1>Error</h1><pre>PDOException: could not "
            b"connect to db1." + host + b":5432</pre>" + b"x" * 3000
            + b"</body></html>")


def _routes():
    brotli = pytest.importorskip("brotli")
    p = _page(b"Alpha.LAN")
    r = {
        "/plain": {"headers": {"Content-Type": "text/html"}, "body": p},
        "/gz": {"headers": {"Content-Type": "text/html",
                            "Content-Encoding": "gzip"},
                "body": gzip.compress(p)},
        "/br": {"headers": {"Content-Type": "application/json",
                            "Content-Encoding": "br"},
                "body": brotli.compress(b'{"err":"beta.lan down"}')},
        "/clean": {"headers": {"Content-Type": "text/html"},
                   "body": b"<p>nothing here</p>"},
        "/img": {"headers": {"Content-Type": "image/png"},
                 "body": b"\x89PNG alpha.lan"},
        "/big": {"headers": {"Content-Type": "text/plain"},
                 "body": b"y" * 100000 + b" alpha.lan"},
        "/late": {"headers": {"Content-Type": "text/plain"},
                  "body": b"z" * 30000 + b" beta.lan " + b"z" * 100000},
        "/form": {"headers": {"Content-Type": "text/plain"}, "body": b"ok"},
    }
    try:
        import zstandard
        r["/zst"] = {"headers": {"Content-Type": "text/javascript",
                                 "Content-Encoding": "zstd"},
                     "body": zstandard.ZstdCompressor().compress(p)}
    except ImportError:
        pass
    return r


def _start(stack, tmp_path, minwaf_bin, be):
    pm = tmp_path / "pm.data"
    pm.write_text(PM)
    ev = tmp_path / "events.jsonl"
    s = stack(agents_rules=[{"default": {"action": "allow"}, "rules": []}],
              main_extra=WAF_SKIP_MAP,
              go_agent=[minwaf_bin, "--listen", "{listen}", "--pm-file",
                        str(pm), "--events", str(ev),
                        "--stats-interval", "0"],
              loc_blocks=(f"location /w/ {{ {LOC}\n    "
                          f"proxy_pass http://127.0.0.1:{be.port}/; }}\n"))
    return s.start(), ev


def _events(ev, n, timeout=5.0):
    end = time.time() + timeout
    out = []
    while time.time() < end:
        if ev.exists():
            out = [json.loads(l) for l in ev.read_text().splitlines() if l]
            if len(out) >= n:
                break
        time.sleep(0.1)
    return out


def test_r1_response_bodies_all_encodings(stack, tmp_path, minwaf_bin):
    routes = _routes()
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, minwaf_bin, be)
        for u in routes:
            st, _, body, _ = raw_get(s.listen_port, "/w" + u)
            assert st == 200 and body == routes[u]["body"], u
        want = {"/w/plain": "Alpha.LAN", "/w/gz": "Alpha.LAN",
                "/w/br": "beta.lan", "/w/late": "beta.lan"}
        if "/zst" in routes:
            want["/w/zst"] = "Alpha.LAN"
        got = _events(ev, len(want))
        time.sleep(0.5)
        got = _events(ev, len(want))
        assert len(got) == len(want), got
        assert {e["uri"]: e["matched"] for e in got} == want
        assert all(e["rule"] == 951101 for e in got)
        # /big: the hit is past the 64 KiB prefix (ModSecurity
        # ProcessPartial with SecResponseBodyLimit 65536 misses it too);
        # /img: type not listed; /clean: nothing to find
        late = next(e for e in got if e["uri"] == "/w/late")
        assert late["truncated"] is True
    finally:
        be.close()


def test_r2_form_posts(stack, tmp_path, minwaf_bin):
    routes = _routes()
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, minwaf_bin, be)
        mp = (b"--BB\r\nContent-Disposition: form-data; "
              b"name=\"PHPSESSID\"\r\n\r\nabc\r\n--BB\r\n"
              b"Content-Disposition: form-data; name=\"f\"; "
              b"filename=\"a.bin\"\r\n\r\n" + b"q" * 300000
              + b"\r\n--BB--\r\n")
        posts = [
            ("application/x-www-form-urlencoded", b"a=1&PHPSESSID=x"),
            ("multipart/form-data; boundary=BB", mp),
            ("application/json", b'{"PHPSESSID":"x"}'),
            ("application/x-www-form-urlencoded", b"a=PHPSESSID"),
        ]
        for ct, body in posts:
            st, _, out = s.request("/w/form", method="POST", data=body,
                                   headers={"Content-Type": ct})
            assert st == 200 and out == b"ok"
        assert [h[2] for h in be.hits] == [b for _, b in posts]
        got = _events(ev, 2)
        time.sleep(0.5)
        got = [e for e in _events(ev, 2) if e["rule"] == 1009100]
        assert len(got) == 2
        assert {e["ct"].split(";")[0] for e in got} == {
            "application/x-www-form-urlencoded", "multipart/form-data"}
        assert got[1]["truncated"] is True
    finally:
        be.close()


def test_agent_down_traffic_unaffected(stack, tmp_path, minwaf_bin):
    routes = _routes()
    be = Backend(routes)
    try:
        s, ev = _start(stack, tmp_path, minwaf_bin, be)
        s.agents[0].proc.kill()
        s.agents[0].proc.wait()
        for _ in range(3):
            st, _, body, el = raw_get(s.listen_port, "/w/plain")
            assert st == 200 and body == routes["/plain"]["body"]
            assert el < 1.0, el            # never waits on a dead agent
            st, _, out = s.request("/w/form", method="POST",
                                   data=b"PHPSESSID=1", headers={
                                       "Content-Type":
                                       "application/x-www-form-urlencoded"})
            assert st == 200 and out == b"ok"
        assert "signal" not in s.error_log()
    finally:
        be.close()
