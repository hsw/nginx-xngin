"""xngin_response under `xngin_fail close`: responses the engine could
not inspect must run the fail policy, never pass uninspected, and the
engine's own 503 must not carry upstream representation headers.

The upstream here is a second server{} in the same nginx, so the test
controls response header sizes and Content-Encoding exactly.
"""

import os

import stacklib

DENY_RES = {"default": {"action": "allow"},
            "res_default": {"action": "deny", "status": 403},
            "rules": [], "res_rules": []}

ALLOW = {"default": {"action": "allow"},
         "res_default": {"action": "allow"},
         "rules": [], "res_rules": []}

PAD = "a" * 3500          # 6 headers x 3500 B ~ 21 KB > 16 KB max-frame


def _upstream(port):
    hdrs = "\n".join(f"add_header X-Pad-{i} $pad;" for i in range(6))
    return f"""
    server {{
        listen 127.0.0.1:{port};
        set $pad "{PAD}";
        location /big-headers {{ {hdrs} return 200 "bigevil\\n"; }}
        location /small {{ return 200 "small\\n"; }}
        location /ce-garbage {{
            add_header Content-Encoding gzip;
            add_header Set-Cookie "sid=upstream-session";
            add_header Cache-Control "public, max-age=3600";
            return 200 "GARBAGE-NOT-GZIP";
        }}
    }}
"""


def _loc(port, extra=""):
    return (f"location /u/ {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout 2s; xngin_fail close; xngin_response on; "
            f"xngin_res_body_max 64k; proxy_buffer_size 64k; "
            f"proxy_buffers 8 64k; {extra} "
            f"proxy_pass http://127.0.0.1:{port}/; }}\n")


def test_resp_notify_over_frame_cap_fails_closed(stack):
    """REG-h11-failopen (B) / H-2 response side: a response whose
    http-response NOTIFY can't fit max-frame-size even after the slim
    re-encode must get the fail-close 503 (or be inspected: 403), not
    200 with the uninspected body."""
    up = stacklib.free_port()
    s = stack(agents_rules=[DENY_RES], server_blocks=_upstream(up),
              loc_blocks=_loc(up)).start()
    # control: a small response is inspected and denied
    st, _, _ = s.request("/u/small")
    assert st == 403
    st, _, body = s.request("/u/big-headers")
    assert b"bigevil" not in body, f"uninspected body passed ({st})"
    assert st in (403, 503)


def test_resp_group_never_connected_fails_closed(stack, tmp_path):
    """REG-h11-failopen (C): a response group whose agent has been
    unreachable since worker start is a down agent, not an agent
    without RESP support: fail close must answer 503."""
    up = stacklib.free_port()
    dead = f"unix:/tmp/xngin-dead-{os.getpid()}-{up}.sock"
    s = stack(agents_rules=[ALLOW], server_blocks=_upstream(up),
              extra_groups={"dead": [dead]},
              loc_blocks=_loc(up, "xngin_response_group dead;")).start()
    st, _, body = s.request("/u/small")
    assert b"small" not in body, f"uninspected body passed ({st})"
    assert st == 503


def test_resp_undecodable_deny_drops_upstream_headers(stack):
    """XNAP v2: the agent's res_undecodable deny for an undecodable
    (corrupt gzip) response must not keep the upstream's
    Content-Encoding, Set-Cookie or Cache-Control."""
    up = stacklib.free_port()
    s = stack(agents_rules=[ALLOW], server_blocks=_upstream(up),
              loc_blocks=_loc(up)).start()
    st, hdrs, _ = s.request("/u/ce-garbage")
    assert st == 403                       # res_undecodable default deny
    h = {k.lower(): v for k, v in hdrs.items()}
    leaked = {k: h[k] for k in ("content-encoding", "set-cookie",
                                "cache-control") if k in h}
    assert not leaked, f"deny page carries upstream headers: {leaked}"
