"""Agent hdr-set/hdr-unset keep nginx's headers_in slots in step.

nginx points a headers_in member (host, user_agent, authorization, ...)
at the list elt of each header named in its ngx_http_headers_in[] table;
variables and modules read the member, not the list.  The module
re-points those members after an agent edit.  The slot readers used
here: $http_host, $http_user_agent, $http_referer, $http_via,
$http_x_forwarded_for, $http_cookie, $content_type, $remote_user
(Authorization; Proxy-Authorization on CONNECT) and
$proxy_add_x_forwarded_for ($http_via only in a build with gzip).
Every other $http_<name> walks the list, so for those names the tests
check the list, not the slot.
"""

import base64
import http.client
import json
import socket

import pytest

import stacklib
from resp_path_util import http_resp, raw_backend  # noqa: F401


def _basic(user):
    return "Basic " + base64.b64encode(f"{user}:pw".encode()).decode()


# every name some server's ngx_http_headers_in[] gives a slot, less the
# framing headers an agent may not edit (content-length,
# transfer-encoding) and Proxy-Connection (no slot: handler only).
# Names a build has no slot for (freenginx: proxy-authorization; no dav:
# depth, destination, overwrite, date; no realip: x-real-ip; no
# --with-compat: accept, accept-language) still go through the list.
SLOTTED = ["host", "connection", "if-modified-since", "if-unmodified-since",
           "if-match", "if-none-match", "user-agent", "referer",
           "content-range", "content-type", "range", "if-range", "te",
           "expect", "upgrade", "accept-encoding", "via", "authorization",
           "proxy-authorization", "keep-alive", "x-forwarded-for",
           "x-real-ip", "accept", "accept-language", "depth",
           "destination", "overwrite", "date", "cookie"]

# headers the agent sets them to: valid where nginx parses the value,
# and none that turns the proxied 200 into another status
AGENT = {n: f"agent-{n}" for n in SLOTTED}
AGENT.update({"host": "agent.test", "authorization": _basic("agent-a"),
              "proxy-authorization": _basic("agent-pa"),
              "x-forwarded-for": "192.0.2.7", "cookie": "a=agent"})
# and the client's
CLIENT = {n: f"client-{n}" for n in SLOTTED}
CLIENT.update({"host": "client.test", "authorization": _basic("client"),
               "proxy-authorization": _basic("client"),
               "x-forwarded-for": "192.0.2.1", "cookie": "a=client"})

# what proxy_pass sends instead of the client's (ngx_http_proxy_headers
# in nginx, Angie and freenginx alike)
PROXY_OWN = ("host", "connection", "te", "keep-alive", "expect", "upgrade")


def _var(name):
    return "$http_" + name.replace("-", "_")


def _echo_conf(names):
    return " ".join(f"proxy_set_header x-echo-{n} {_var(n)};"
                    for n in names)


# slot readers other than $http_<name>
SLOT_CONF = ("proxy_set_header x-slot-ct $content_type; "
             "proxy_set_header x-slot-ru $remote_user; "
             "proxy_set_header x-slot-xff $proxy_add_x_forwarded_for;")


def _raw_get(s, path, headers, version="1.1"):
    """GET with exactly these client headers (Stack.request goes through
    urllib, which adds Host, Connection, Accept-Encoding and User-Agent
    of its own); an HTTP/1.1 one gets Host: client.test when they hold
    no Host"""
    if version == "1.1" and not any(k.lower() == "host"
                                    for k, _ in headers):
        headers = [("Host", "client.test")] + list(headers)
    req = f"GET {path} HTTP/{version}\r\n" + "".join(
        f"{k}: {v}\r\n" for k, v in headers) + "\r\n"
    with socket.create_connection(("127.0.0.1", s.listen_port),
                                  timeout=5) as c:
        c.sendall(req.encode())
        r = http.client.HTTPResponse(c)
        r.begin()
        return r.status, r.read()


def _pa_rules(op):
    """an allow that hdr-sets or hdr-unsets Proxy-Authorization"""
    verdict = ({"hdr_set": {"Proxy-Authorization": _basic("agent-pa")}}
               if op == "set" else
               {"hdr_unset": ["proxy-authorization"]})
    return {"default": dict(action="allow", **verdict), "rules": []}


@pytest.mark.parametrize("client", [False, True],
                         ids=["pushed", "replaced"])
def test_hdr_set_every_slot_seen_after_verdict(stack, client):
    """An agent hdr-set of each slotted header is what the slot readers
    and $http_<name> give upstream afterwards, both for a header the
    client did not send (pushed: the slot must be pointed at the new
    elt; an HTTP/1.0 request, so Host too) and for one it sent
    (replaced: the elt is updated in place)."""
    rules = {"default": {"action": "allow", "hdr_set": AGENT},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra=_echo_conf(SLOTTED) + " " + SLOT_CONF).start()
    sent = list(CLIENT.items()) if client else []
    st, body = _raw_get(s, "/", sent, "1.1" if client else "1.0")
    assert st == 200
    bh = json.loads(body)["headers"]
    got = {n: bh.get(f"x-echo-{n}") for n in SLOTTED}
    assert got == AGENT
    assert bh.get("x-slot-ct") == AGENT["content-type"]
    assert bh.get("x-slot-ru") == "agent-a"
    assert bh.get("x-slot-xff") == "192.0.2.7, 127.0.0.1"
    # the list carries them too, less the ones proxy_pass sets itself
    assert {n: bh.get(n) for n in SLOTTED if n not in PROXY_OWN} == {
        n: v for n, v in AGENT.items() if n not in PROXY_OWN}
    assert "exited on signal" not in s.error_log()


def test_hdr_unset_slots_after_relocation(stack):
    """hdr-unset of Authorization and Proxy-Authorization among other
    headers takes both off upstream and empties $remote_user, while the
    slots of the headers that stay, moved by the removal, still name
    their own values."""
    unset = ["x-pad-0", "authorization", "proxy-authorization", "x-pad-3"]
    rules = {"default": {"action": "allow", "hdr_unset": unset},
             "rules": []}
    keep = ["user-agent", "referer", "via", "x-forwarded-for", "cookie",
            "content-type"]
    s = stack(agents_rules=[rules],
              loc_extra=_echo_conf(keep + ["authorization",
                                           "proxy-authorization"])
              + " " + SLOT_CONF).start()
    # X-Cred follows Authorization: a slot left behind would name it
    sent = [("X-Pad-0", "p0"), ("Authorization", _basic("client")),
            ("X-Cred", _basic("other")), ("User-Agent", "client-ua"),
            ("X-Pad-1", "p1"),
            ("Proxy-Authorization", _basic("client-pa")),
            ("Referer", "client-ref"), ("X-Pad-2", "p2"),
            ("Via", "1.1 client"), ("X-Pad-3", "p3"),
            ("X-Forwarded-For", "192.0.2.1"), ("Cookie", "a=client"),
            ("Content-Type", "text/x-client")]
    st, body = _raw_get(s, "/", sent)
    assert st == 200
    bh = json.loads(body)["headers"]
    for n in ["authorization", "proxy-authorization", "x-pad-0",
              "x-pad-3", "x-echo-authorization",
              "x-echo-proxy-authorization", "x-slot-ru"]:
        assert n not in bh, n
    assert {n: bh.get(f"x-echo-{n}") for n in keep} == {
        "user-agent": "client-ua", "referer": "client-ref",
        "via": "1.1 client", "x-forwarded-for": "192.0.2.1",
        "cookie": "a=client", "content-type": "text/x-client"}
    assert (bh.get("x-pad-1"), bh.get("x-pad-2"), bh.get("x-cred")) == \
        ("p1", "p2", _basic("other"))
    assert bh.get("x-slot-ct") == "text/x-client"
    assert bh.get("x-slot-xff") == "192.0.2.1, 127.0.0.1"
    assert "exited on signal" not in s.error_log()


def test_hdr_set_near_name_leaves_slot(stack):
    """An agent header whose name is a prefix of a slotted one (Refer,
    Referer) is a header of its own: the slot keeps the client's."""
    rules = {"default": {"action": "allow", "hdr_set": {"Refer": "agent"}},
             "rules": []}
    s = stack(agents_rules=[rules],
              loc_extra=_echo_conf(["referer", "refer"])).start()
    st, body = _raw_get(s, "/", [("Referer", "client-ref")])
    assert st == 200
    bh = json.loads(body)["headers"]
    assert (bh.get("x-echo-referer"), bh.get("x-echo-refer"),
            bh.get("referer"), bh.get("refer")) == \
        ("client-ref", "agent", "client-ref", "agent")
    assert "exited on signal" not in s.error_log()


@pytest.mark.parametrize("op", ["set", "unset"])
def test_hdr_proxy_authorization_upstream(stack, op):
    """Proxy-Authorization an agent sets reaches upstream, one it unsets
    does not, on every server (freenginx has no slot for it)."""
    s = stack(agents_rules=[_pa_rules(op)],
              loc_extra=_echo_conf(["proxy-authorization"])).start()
    st, body = _raw_get(s, "/", [("Proxy-Authorization",
                                  _basic("client-pa")),
                                 ("X-Other", "o")])
    assert st == 200
    bh = json.loads(body)["headers"]
    want = _basic("agent-pa") if op == "set" else None
    assert bh.get("proxy-authorization") == want
    assert bh.get("x-echo-proxy-authorization") == want
    assert bh.get("x-other") == "o"
    assert "exited on signal" not in s.error_log()


def _echo_list(c, req):
    """raw backend route: the request's header lines as a JSON list"""
    c.sendall(http_resp(200, {"Content-Type": "application/json"},
                        json.dumps(req.lines)))


def test_hdr_set_proxy_connection_keeps_list(stack, raw_backend):
    """Proxy-Connection is in nginx 1.31's and Angie's table without a
    slot (offset 0, the header list itself): an agent hdr-set of it,
    later pushes and an unset that moves elts leave the list whole."""
    be = raw_backend({"/": _echo_list})
    pushed = [["x-after-1", "a1"], ["user-agent", "agent-ua"],
              ["x-after-2", "a2"]]
    rules = {"default": {"action": "allow",
                         "hdr_set": {"Proxy-Connection": "agent-pc",
                                     **dict(pushed)},
                         "hdr_unset": ["x-pad"]},
             "rules": []}
    echo = ["user-agent", "proxy-connection"]
    loc = ("location /l/ { xngin_enable on; xngin_group waf; "
           + _echo_conf(echo) + f" proxy_pass http://{be.addr}; }}\n")
    s = stack(agents_rules=[rules], loc_blocks=loc).start()
    for sent, kept in (([], []),
                       ([("X-Pad", "p"), ("Proxy-Connection", "client-pc"),
                         ("X-Keep", "k")], [["x-keep", "k"]])):
        st, body = _raw_get(s, "/l/", sent)
        assert st == 200, sent
        hl = json.loads(body)
        echoed = dict(h for h in hl if h[0].startswith("x-echo-"))
        assert echoed == {"x-echo-user-agent": "agent-ua",
                          "x-echo-proxy-connection": "agent-pc"}, sent
        # proxy sends its own Host and Connection; nginx and Angie drop
        # Proxy-Connection upstream, freenginx passes it
        assert [h for h in hl
                if h[0] not in ("host", "connection", "proxy-connection")
                and not h[0].startswith("x-echo-")] == kept + pushed, sent
    assert "exited on signal" not in s.error_log()


def test_subrequest_hdr_unset_moves_own_slots(stack, tmp_path):
    """An inspected SSI subrequest edits its own copy of the parent's
    header list: its slots follow the copy, so the slot reader gives
    nothing once the agent unsets User-Agent there, while the parent's
    list, as a later plain include sends it, still holds it."""
    www = tmp_path / "www"
    (www / "page").mkdir(parents=True)
    (www / "page" / "p.html").write_text(
        '<!--# include virtual="/sub/x" wait="yes" -->|'
        '<!--# include virtual="/plain/x" wait="yes" -->')
    rules = {"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "/sub/"},
         "verdict": {"action": "allow", "hdr_unset": ["user-agent"]}}]}
    # the subrequest reads $http_user_agent first: no earlier read put
    # the parent's value in the variable cache both share
    loc = (f"location /page/ {{ ssi on; root {www}; }}\n"
           f"location /sub/ {{ xngin_enable on; xngin_group waf; "
           f"proxy_set_header x-echo-ua $http_user_agent; "
           f"proxy_pass http://backend; }}\n"
           f"location /plain/ {{ proxy_pass http://backend; }}\n")
    s = stack(agents_rules=[rules], loc_blocks=loc).start()
    st, body = _raw_get(s, "/page/p.html", [("User-Agent", "client-ua"),
                                            ("X-Other", "o")])
    assert st == 200
    sub, plain = (json.loads(p)["headers"]
                  for p in body.decode().split("|"))
    assert ("user-agent" in sub, "x-echo-ua" in sub, sub.get("x-other")) \
        == (False, False, "o")
    assert (plain.get("user-agent"), plain.get("x-other")) == \
        ("client-ua", "o")
    assert "exited on signal" not in s.error_log()


@pytest.mark.skipif(not stacklib.HAVE_TUNNEL,
                    reason="no CONNECT (tunnel_pass)")
@pytest.mark.parametrize("op,client", [("set", False), ("set", True),
                                       ("unset", True)],
                         ids=["set-pushed", "set-replaced", "unset"])
def test_connect_remote_user_follows_proxy_authorization(stack, op,
                                                         client):
    """On CONNECT, $remote_user reads headers_in.proxy_authorization: it
    gives the user of the Proxy-Authorization an agent sets, and nothing
    once the agent unsets the client's (the elt after it carries other
    credentials, so a slot left behind would name them)."""
    port = stacklib.free_port()

    def blocks(s):
        return (f"log_format ru 'ru=[$remote_user]';\n"
                f"server {{ listen 127.0.0.1:{port};\n"
                f"  access_log {s.root}/logs/connect.log ru;\n"
                f"  location / {{ xngin_enable on; xngin_group waf;\n"
                f"    xngin_timeout {s.timeout}; tunnel_pass; }} }}\n")

    s = stack(agents_rules=[_pa_rules(op)], server_blocks=blocks).start()
    target = f"127.0.0.1:{s.backend_port}"
    req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
    if client:
        req += f"Proxy-Authorization: {_basic('client-pa')}\r\n"
    req += f"X-Other: {_basic('other')}\r\n\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
        c.sendall(req.encode())
        head = c.recv(4096)
    assert head.startswith(b"HTTP/1.1 200"), head
    # the access log writes an empty value as "-"
    want = "ru=[agent-pa]" if op == "set" else "ru=[-]"
    assert want in s.wait_log(want, name="connect.log")
    assert "exited on signal" not in s.error_log()
