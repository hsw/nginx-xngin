"""Upstream 206 windows and *_store under xngin_response (issue items
8 and 13)."""

import os
import re

from resp_path_util import http_resp, raw_backend, rules, xloc  # noqa

SECRET = b"TOP-SECRET-TOKEN-RP11"
BODY = b"a" * 1000 + SECRET + b"b" * (2000 - 1000 - len(SECRET))


def _ranged(c, req):
    """Range-honouring backend for one fixed 2000-byte body."""
    m = re.match(r"bytes=(\d+)-(\d+)$", req.headers.get("range", ""))
    if not m:
        c.sendall(http_resp(200, {"Content-Type": "text/plain",
                                  "Accept-Ranges": "bytes"}, BODY))
        return
    a, b = int(m.group(1)), int(m.group(2))
    c.sendall(http_resp(206, {
        "Content-Type": "text/plain",
        "Content-Range": f"bytes {a}-{b}/{len(BODY)}"},
        BODY[a:b + 1], reason="Partial Content"))


def test_upstream_206_windows_do_not_bypass_leak_rule(stack, raw_backend):
    """Item 8 / RP-11: the client's Range reaches the backend, each 206
    window is inspected alone, and two windows that split the secret
    both pass. After the fix (Range stripped upstream, or 206 treated as
    uninspectable): the secret cannot be reassembled from allowed
    windows."""
    be = raw_backend({"/doc": _ranged})
    r = rules(res_rules=[{"match": {"body_contains": SECRET.decode()},
                          "verdict": {"action": "deny", "status": 403}}])
    s = stack(agents_rules=[r],
              loc_blocks=xloc("/doc", f"proxy_pass http://{be.addr};")
              ).start()
    st, _, _ = s.request("/doc")
    assert st == 403                       # the full body is denied
    got = b""
    statuses = []
    for rng in ("bytes=0-1009", "bytes=1010-1999"):
        st, _, body = s.request("/doc", headers={"Range": rng})
        statuses.append(st)
        if 200 <= st < 300:
            got += body
    assert SECRET not in got, statuses


def test_proxy_store_skips_denied_response(stack, tmp_path):
    """Item 13 / H-10 store: proxy_store writes the file when the
    upstream finishes, before the response verdict. The client gets 403
    but the denied body is on disk. After the fix: no stored file."""
    root = tmp_path / "store"
    root.mkdir()
    r = rules(res_default={"action": "deny", "status": 403})
    blocks = xloc("/ps/", f"root {root}; proxy_store on; "
                          f"proxy_pass http://backend;")
    s = stack(agents_rules=[r], loc_blocks=blocks).start()
    st, _, _ = s.request("/ps/f.json")
    assert st == 403
    stored = root / "ps" / "f.json"
    assert not os.path.exists(stored), stored.read_bytes()[:80]
