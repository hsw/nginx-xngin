"""xngin_response on response headers nginx creates itself.

nginx pushes some headers_out entries without setting lowcase_key
(ETag for static files, WWW-Authenticate from auth_basic). The response
NOTIFY must still send them with lower-cased names (SPEC: "headers").
The agent denies on a lower-cased header match, so a wrong name shows
up as the upstream status; under ASan + NGX_DEBUG_PALLOC reading the
unset lowcase_key also crashes the worker. Requests repeat on one
worker so pool memory gets reused.
"""

import os

REPEAT = 12


def _rules(match):
    return {"default": {"action": "allow"},
            "res_default": {"action": "allow"},
            "rules": [],
            "res_rules": [{"match": {"res_header": match},
                           "verdict": {"action": "deny", "status": 403}}]}


def _loc(path, extra):
    return (f"location {path} {{ xngin_enable on; xngin_group waf; "
            f"xngin_timeout 2s; xngin_response on; "
            f"xngin_res_body_max 64k; {extra} }}\n")


def test_static_file_etag(stack, tmp_path):
    www = tmp_path / "www" / "st"
    www.mkdir(parents=True)
    f = www / "a.txt"
    f.write_bytes(b"static-body\n" * 100)
    st_ = os.stat(f)
    etag = '"%x-%x"' % (int(st_.st_mtime), st_.st_size)
    s = stack(agents_rules=[_rules({"etag": etag})],
              loc_blocks=_loc("/st/", f"root {tmp_path}/www;")).start()
    for _ in range(REPEAT):
        st, _, _ = s.request("/st/a.txt")
        assert st == 403
    assert "exited on signal" not in s.error_log()


def test_auth_basic_www_authenticate(stack, tmp_path):
    pw = tmp_path / "htpasswd"
    pw.write_text("u:{PLAIN}p\n")
    s = stack(agents_rules=[_rules({"www-authenticate": 'Basic realm="x"'})],
              loc_blocks=_loc("/ab/", f'auth_basic "x"; '
                              f"auth_basic_user_file {pw}; "
                              f"proxy_pass http://backend;")).start()
    for _ in range(REPEAT):
        st, _, _ = s.request("/ab/x")
        assert st == 403
    assert "exited on signal" not in s.error_log()
