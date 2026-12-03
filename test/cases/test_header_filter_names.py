"""xngin_header_include / xngin_header_exclude with several names per
directive. Each list is also written as repeated one-name directives:
both spellings must filter the same way."""

import subprocess

import pytest

import stacklib
from resp_path_util import (http_resp, raw_backend,  # noqa: F401
                            rules, wait_stat)


def _spell(directive, names, form):
    """`<directive> a b c;` (multi) or `<directive> a; <directive> b; ...`
    (repeated)."""
    if form == "multi":
        return f"{directive} {' '.join(names)}; "
    return "".join(f"{directive} {n}; " for n in names)


def _conf_test(s):
    return subprocess.run([stacklib.NGINX_BIN, "-t", "-c", s.conf,
                           "-p", s.root], capture_output=True, text=True,
                          timeout=10)


def _conf_ok(s):
    out = _conf_test(s)
    assert out.returncode == 0, out.stderr
    return s


def _start(s):
    return _conf_ok(s).start()


def _names(kvl):
    return [h[0] for h in kvl]


def _notify_for(agent, uri):
    n = wait_stat(agent, "last_notify",
                  lambda v: bool(v) and v.get("uri") == uri)
    assert n and n.get("uri") == uri, n
    return n


REQ_HDRS = {"cookie": "session=abc", "authorization": "Bearer tok",
            "x-api-key": "k1", "x-ok": "1"}


@pytest.mark.parametrize("form", ["multi", "repeated"])
def test_exclude_several_names(stack, form):
    """three names in one exclude list: none reach the agent."""
    s = _start(stack(agents_rules=[rules()],
                     loc_extra=_spell("xngin_header_exclude",
                                      ["cookie", "authorization",
                                       "x-api-key"], form)))
    st, _, _ = s.request("/", headers=REQ_HDRS)
    assert st == 200
    names = _names(_notify_for(s.agents[0], "/")["headers"])
    assert "x-ok" in names
    assert "host" in names
    for n in ("cookie", "authorization", "x-api-key"):
        assert n not in names


@pytest.mark.parametrize("form", ["multi", "repeated"])
def test_include_several_names(stack, form):
    """two names in one include list: only those reach the agent."""
    s = _start(stack(agents_rules=[rules()],
                     loc_extra=_spell("xngin_header_include",
                                      ["host", "x-ok"], form)))
    st, _, _ = s.request("/", headers=REQ_HDRS)
    assert st == 200
    names = _notify_for(s.agents[0], "/")["headers"]
    assert sorted(_names(names)) == ["host", "x-ok"]


def test_multi_and_repeated_directives_union(stack):
    """a multi-name directive and a repeated directive at one level
    add up to one list."""
    s = _start(stack(agents_rules=[rules()],
                     loc_extra="xngin_header_exclude cookie authorization; "
                               "xngin_header_exclude x-api-key; "
                               "xngin_header_include host x-ok; "
                               "xngin_header_include cookie x-api-key; "
                               "xngin_header_include user-agent;"))
    st, _, _ = s.request("/", headers=REQ_HDRS)
    assert st == 200
    names = _notify_for(s.agents[0], "/")["headers"]
    # include = {host, x-ok, cookie, x-api-key, user-agent},
    # then exclude drops cookie and x-api-key
    assert sorted(_names(names)) == ["host", "user-agent", "x-ok"]


@pytest.mark.parametrize("form", ["multi", "repeated"])
def test_location_list_replaces_server_list(stack, form):
    """a location with its own list replaces the server list; one
    without inherits it."""
    blocks = ("location /inh/ { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; proxy_pass http://backend; }\n")
    s = _start(stack(agents_rules=[rules()],
                     srv_extra=_spell("xngin_header_exclude",
                                      ["cookie", "authorization"], form),
                     loc_extra=_spell("xngin_header_exclude",
                                      ["x-api-key", "x-ok"], form),
                     loc_blocks=blocks))

    st, _, _ = s.request("/inh/x", headers=REQ_HDRS)
    assert st == 200
    names = _names(_notify_for(s.agents[0], "/inh/x")["headers"])
    assert "cookie" not in names
    assert "authorization" not in names
    assert "x-api-key" in names
    assert "x-ok" in names

    st, _, _ = s.request("/own", headers=REQ_HDRS)
    assert st == 200
    names = _names(_notify_for(s.agents[0], "/own")["headers"])
    assert "cookie" in names
    assert "authorization" in names
    assert "x-api-key" not in names
    assert "x-ok" not in names


RESP_HDRS = {"Content-Type": "text/plain", "Set-Cookie": "sid=1",
             "X-Internal": "i1", "X-Trace-Id": "t1", "X-Public": "p1"}


def _resp_stack(stack, raw_backend, extra):  # noqa: F811
    be = raw_backend({"/": http_resp(200, RESP_HDRS, b"body\n")})
    blocks = ("location /r/ { xngin_enable on; xngin_group waf; "
              "xngin_timeout 2s; xngin_response on; "
              f"xngin_res_body_max 64k; {extra} "
              f"proxy_pass http://{be.addr}; }}\n")
    return _start(stack(agents_rules=[rules()], loc_blocks=blocks))


def _response_notify(s):
    st, h, body = s.request("/r/x", headers=REQ_HDRS)
    assert st == 200 and body == b"body\n"
    lr = wait_stat(s.agents[0], "last_response",
                   lambda v: bool(v) and v.get("uri") == "/r/x")
    assert lr, "no http-response notify"
    return {k.lower() for k in h}, lr["kvs"]


@pytest.mark.parametrize("form", ["multi", "repeated"])
def test_response_exclude_several_names(stack, raw_backend, form):  # noqa
    """the exclude list filters response headers and the req-headers
    copy in the http-response NOTIFY."""
    s = _resp_stack(stack, raw_backend,
                    _spell("xngin_header_exclude",
                           ["set-cookie", "x-internal", "x-trace-id",
                            "cookie", "authorization"], form))
    client, kvs = _response_notify(s)
    # the client still gets every header; only the agent copy is filtered
    assert {"set-cookie", "x-internal", "x-trace-id"} <= client
    names = _names(kvs["headers"])
    assert "x-public" in names
    for n in ("set-cookie", "x-internal", "x-trace-id"):
        assert n not in names
    req = _names(kvs["req-headers"])
    assert "x-ok" in req and "x-api-key" in req
    assert "cookie" not in req
    assert "authorization" not in req


@pytest.mark.parametrize("form", ["multi", "repeated"])
def test_response_include_several_names(stack, raw_backend, form):  # noqa
    """the include list allowlists response headers and req-headers."""
    s = _resp_stack(stack, raw_backend,
                    _spell("xngin_header_include",
                           ["x-public", "x-trace-id", "x-ok"], form))
    client, kvs = _response_notify(s)
    assert {"set-cookie", "x-internal"} <= client
    assert sorted(_names(kvs["headers"])) == ["x-public", "x-trace-id"]
    assert sorted(_names(kvs["req-headers"])) == ["x-ok"]


@pytest.mark.parametrize("names", ['cookie "" x-ok', '"" cookie'],
                         ids=["later", "first"])
def test_empty_name_among_several_rejected(stack, names):
    """an empty name anywhere in the list fails the config."""
    s = stack(agents_rules=[rules()],
              loc_extra=f"xngin_header_exclude {names};")
    out = _conf_test(s)
    assert out.returncode != 0
    assert "empty header name" in out.stderr, out.stderr


@pytest.mark.parametrize("names,bad", [
    ("cookie, authorization", "cookie,"),
    ("x-a:", "x-a:"),
    ('"x a"', "x a"),
], ids=["comma", "colon", "space"])
def test_invalid_name_rejected(stack, names, bad):
    """a name with a character outside the header token set (a stray
    comma, a colon) fails the config instead of never matching."""
    s = stack(agents_rules=[rules()],
              loc_extra=f"xngin_header_exclude {names};")
    out = _conf_test(s)
    assert out.returncode != 0
    assert f'invalid header name "{bad}"' in out.stderr, out.stderr


def test_token_names_accepted(stack):
    """`_`, `.` and the other token punctuation are valid in a name."""
    s = stack(agents_rules=[rules()],
              loc_extra="xngin_header_exclude x_api_key; "
                        "xngin_header_exclude x.trace; "
                        "xngin_header_include X-Ok~1!;")
    out = _conf_test(s)
    assert out.returncode == 0, out.stderr
