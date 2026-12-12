"""Verdict req-uri / req-args: the agent rewrites the request target
forwarded upstream (SPEC §6). The rewrite applies after the verdict,
before the resumed phases evaluate the URI — like rewrite...break
(req-uri) and set $args (req-args): no re-routing, $request_uri keeps
the original target."""

import json

import pytest

ALLOW = {"default": {"action": "allow"}, "rules": []}


def rw_rules(verdict, match=None):
    """one rule matching *match* (default: every request) rewriting
    with *verdict*"""
    m = match or {"uri_contains": "/"}
    return {"default": {"action": "allow"}, "rules": [
        {"match": m, "verdict": dict({"action": "allow"}, **verdict)}]}


def echo_path(body):
    return json.loads(body)["path"]


def test_no_rewrite_unchanged(stack):
    """control: no rewrite fields — the upstream sees the request as
    sent."""
    s = stack(agents_rules=[ALLOW]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/orig?a=b"


def test_req_args_replaces_query(stack):
    s = stack(agents_rules=[rw_rules({"req_args": "x=1&y=2"})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/orig?x=1&y=2"


def test_req_args_empty_clears_query(stack):
    s = stack(agents_rules=[rw_rules({"req_args": ""})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/orig"


def test_req_uri_rewrites_path_and_query(stack):
    s = stack(agents_rules=[rw_rules({"req_uri": "/new?y=2"})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/new?y=2"


def test_req_uri_without_args_keeps_query(stack):
    """rewrite semantics: no '?' in the replacement keeps the request's
    args."""
    s = stack(agents_rules=[rw_rules({"req_uri": "/new"})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/new?a=b"


def test_req_uri_empty_args_clears_query(stack):
    """a trailing '?' with nothing after it clears the args."""
    s = stack(agents_rules=[rw_rules({"req_uri": "/new?"})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/new"


def test_req_uri_wins_over_req_args(stack):
    s = stack(agents_rules=[rw_rules({"req_uri": "/new?y=2",
                                      "req_args": "z=3"})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/new?y=2"


def test_req_uri_escaped_form_verbatim(stack):
    """the escaped form survives: %XX in the path decodes into r->uri
    and re-encodes to the same bytes upstream; the args go verbatim
    (a resolved value's %26 must not become a parameter separator)."""
    s = stack(agents_rules=[rw_rules({"req_uri": "/tg%20t?e=%26f"})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/tg%20t?e=%26f"


def test_invalid_req_uri_suppresses_req_args(stack):
    """req-uri wins over req-args even when it is then ignored: the
    query is not rewritten either (SPEC §6)."""
    s = stack(agents_rules=[rw_rules({"req_uri": "no-slash",
                                      "req_args": "z=3"})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/orig?a=b"


def test_req_uri_no_leading_slash_ignored(stack):
    s = stack(agents_rules=[rw_rules({"req_uri": "new?y=2"})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/orig?a=b"


@pytest.mark.parametrize("bad", ["/a b", "/a#frag?x=1", "/a\tx"])
def test_req_uri_unescaped_bytes_ignored(stack, bad):
    """a control/space/'#' can only go on the wire escaped: an
    unescaped one is an agent bug and the field is ignored."""
    s = stack(agents_rules=[rw_rules({"req_uri": bad})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/orig?a=b", bad


def test_req_uri_unparseable_ignored(stack):
    """/../ escaping the root does not parse as a request-line URI —
    the rewrite is ignored."""
    s = stack(agents_rules=[rw_rules({"req_uri": "/../x"})]).start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/orig?a=b"


def test_req_args_unescaped_bytes_ignored(stack):
    s = stack(agents_rules=[rw_rules({"req_args": "a=1 b=2"})]).start()
    st, _, body = s.request("/orig?x=y")
    assert st == 200
    assert echo_path(body) == "/orig?x=y"


def test_vars_reflect_rewrite(stack):
    """$uri/$args name the rewritten target after the verdict;
    $request_uri keeps what the client asked for (rewrite semantics)."""
    s = stack(agents_rules=[rw_rules({"req_uri": "/new?y=2"})],
              loc_extra="add_header x-echo-uri $uri always;"
                        " add_header x-echo-args $args always;"
                        " add_header x-echo-request-uri $request_uri always;"
              ).start()
    st, hdrs, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/new?y=2"
    assert hdrs.get("x-echo-uri") == "/new"
    assert hdrs.get("x-echo-args") == "y=2"
    assert hdrs.get("x-echo-request-uri") == "/orig?a=b"


PROXY_PFX = ("location /p/ { xngin_enable on; xngin_group waf;"
             " xngin_timeout 300ms; proxy_pass http://backend/fx/; }\n")


def test_req_uri_overrides_proxy_pass_uri_part(stack):
    """valid_location clears with the rewrite (rewrite...break): a
    proxy_pass URI part neither strips nor prefixes the rewritten
    target."""
    s = stack(agents_rules=[rw_rules({"req_uri": "/new?y=2"})],
              loc_blocks=PROXY_PFX).start()
    st, _, body = s.request("/p/foo?a=b")
    assert st == 200
    assert echo_path(body) == "/new?y=2"


def test_req_args_keeps_proxy_pass_uri_part(stack):
    """the path is untouched by req-args: the location prefix strip of
    a proxy_pass URI part still applies."""
    s = stack(agents_rules=[rw_rules({"req_args": "x=1"})],
              loc_blocks=PROXY_PFX).start()
    st, _, body = s.request("/p/foo?a=b")
    assert st == 200
    assert echo_path(body) == "/fx/foo?x=1"


def test_chain_second_step_sees_rewrite(stack):
    """the rewrite applies before the chain advances: step 2's NOTIFY
    carries the rewritten uri, so its rule matches it."""
    step1 = rw_rules({"req_uri": "/rewritten?tag=1"})
    step2 = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/rewritten"},
         "verdict": {"action": "deny", "status": 403, "reason": "rw"}}]}
    s = stack(agents_rules=[step1, step2],
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group="xngin_group auth;\n"
                        "            xngin_group waf2;").start()
    st, _, _ = s.request("/orig?a=b")
    assert st == 403


def test_rewrite_absent_in_later_step_no_reapply(stack):
    """step 1 rewrites, step 2 carries no rewrite: the target step 2's
    verdict forwards is still the rewrite — applied once, not reset."""
    step1 = rw_rules({"req_uri": "/rewritten?tag=1"})
    s = stack(agents_rules=[step1, ALLOW],
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group="xngin_group auth;\n"
                        "            xngin_group waf2;").start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/rewritten?tag=1"


def test_deny_with_req_uri_still_denies(stack):
    """a rewrite on a deny is meaningless (nothing goes upstream):
    the deny answers as usual."""
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/evil"},
         "verdict": {"action": "deny", "status": 403,
                     "req_uri": "/laundered"}}]}
    s = stack(agents_rules=[rules]).start()
    st, _, _ = s.request("/evil")
    assert st == 403
    st, _, body = s.request("/innocent")
    assert st == 200
    assert echo_path(body) == "/innocent"


def test_req_uri_on_response_verdict_ignored(stack):
    """response verdicts (http-response) ignore req-uri/req-args: the
    upstream exchange is over."""
    rules = {"default": {"action": "allow"}, "rules": [],
             "res_default": {"action": "allow",
                             "req_uri": "/evil?x=1",
                             "req_args": "x=1",
                             "res_hdr_set": {"x-res": "yes"}},
             "res_rules": []}
    s = stack(agents_rules=[rules],
              loc_extra="xngin_response on; xngin_res_body_max 64k;"
              ).start()
    st, hdrs, body = s.request("/orig?a=b")
    assert st == 200
    assert hdrs.get("x-res") == "yes"     # the response verdict applied
    assert echo_path(body) == "/orig?a=b"


def test_req_uri_async_ignored(stack):
    """ASYNC mode has already proxied the request: req-uri/req-args are
    ignored."""
    s = stack(agents_rules=[rw_rules({"req_uri": "/new?y=2",
                                      "req_args": "z=3"})],
              loc_extra="xngin_mode async;").start()
    st, _, body = s.request("/orig?a=b")
    assert st == 200
    assert echo_path(body) == "/orig?a=b"


@pytest.mark.parametrize("verdict,expected", [
    ({"req_uri": "/new?y=2", "cache_ttl": 60}, "/new?y=2"),
    ({"req_args": "y=2", "cache_ttl": 60}, "/orig?y=2"),
])
def test_rewrite_verdict_not_cached(stack, verdict, expected):
    """verdicts carrying req-uri or req-args are mutable and never enter
    the verdict cache — a second request still hits the agent and gets
    rewritten."""
    s = stack(agents_rules=[rw_rules(verdict)],
              main_extra="xngin_cache_zone vc:1m;",
              loc_extra="xngin_cache_key $uri;").start()
    for _ in range(2):
        st, _, body = s.request("/orig?a=b")
        assert st == 200
        assert echo_path(body) == expected


def test_chain_second_step_sees_req_args(stack):
    """req-args clears valid_unparsed_uri without setting r->internal:
    step 2's NOTIFY still carries the rewritten query."""
    step1 = rw_rules({"req_args": "tag=rewritten"})
    step2 = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "tag=rewritten"},
         "verdict": {"action": "deny", "status": 403, "reason": "rw"}}]}
    s = stack(agents_rules=[step1, step2],
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group="xngin_group auth;\n"
                        "            xngin_group waf2;").start()
    st, _, _ = s.request("/orig?a=b")
    assert st == 403


def test_chain_second_step_preserves_escaped_question_mark(stack):
    """%3F in a req-uri path stays escaped in step 2's NOTIFY, so step 2
    does not split the path on a literal '?'."""
    step1 = rw_rules({"req_uri": "/files/report%3Ffinal?view=1"})
    step2 = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/files/report%3Ffinal?view=1"},
         "verdict": {"action": "deny", "status": 403, "reason": "esc"}}]}
    s = stack(agents_rules=[step1, step2],
              extra_groups={"auth": [0], "waf2": [1]},
              loc_group="xngin_group auth;\n"
                        "            xngin_group waf2;").start()
    st, _, _ = s.request("/orig?a=b")
    assert st == 403
