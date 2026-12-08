"""JA4 / JA4one from the raw ClientHello bytes, against the oracle in
harness/ja4.py.

Hellos the Python TLS client can send (TLS 1.2, odd ALPN, resumption,
a hello over the 64 KiB capture cap) complete the handshake: the access
log's $xngin_ja4 / $xngin_ja4one and the NOTIFY are checked against the
oracle run on the captured ch-raw.

Hellos it cannot send (GREASE, unknown or repeated extensions, odd
supported_versions, ALPN and sig-alg lists) are crafted byte by byte
and never finish a handshake. Each goes to a server whose only
xngin_tls_deny entry is the oracle's JA4 for it: the module computes
JA4 inside the ClientHello callback and answers a match with the fatal
alert illegal_parameter (47). The same bytes sent to a server without
that entry must not get 47, so the alert is the module's deny and not
the TLS library rejecting the hello; another case's hello sent to the
same server must not get it either, so the deny matches the value and
not any hello. A hello the TLS library itself refuses before the
callback never reaches the module: there both servers must get the
library's decode_error instead.
"""

import socket
import ssl
import struct

import pytest

import ja4
import stacklib
from ja4 import build_ch, u16s

ALLOW = {"default": {"action": "allow"}, "rules": []}

FP_LOG_FORMAT = "log_format fp '$uri $status $xngin_ja4 $xngin_ja4one';"
FP_LOG = "access_log logs/fp.log fp;"

CH_CAP = 65536          # the module's ClientHello capture cap

# a deny entry of a JA4's length that no hello here produces
DECOY = "t13d0000h2_aaaaaaaaaaaa_bbbbbbbbbbbb"


def _sni(name):
    n = name.encode()
    return struct.pack(">HBH", len(n) + 3, 0, len(n)) + n


def _sv(*vs):
    return bytes([len(vs) * 2]) + u16s(*vs)


def _alpn(*protos):
    lst = b"".join(bytes([len(p)]) + p for p in protos)
    return u16s(len(lst)) + lst


def _sigs(*algs):
    return u16s(len(algs) * 2) + u16s(*algs)


GROUPS = (0x000a, u16s(4, 0x001d, 0x0017))
SIGS = (0x000d, _sigs(0x0403, 0x0804, 0x0401))
PSK_MODES = (0x002d, bytes([1, 1]))
KEY_SHARE = (0x0033, u16s(0))          # an empty client_shares list
TLS13 = [0x1301, 0x1302, 0xc02f]
# ECH outer: type, HKDF-SHA256 / AES-128-GCM, config id, enc, payload
ECH_OUTER = (b"\0" + u16s(1, 1) + b"\x2a" + u16s(32) + b"\x11" * 32
             + u16s(16) + b"\x22" * 16)


def _v13(*exts, ciphers=TLS13):
    """a TLS 1.3 style hello: (ciphers, extensions after the SNI)"""
    return (ciphers, [(0x002b, _sv(0x0304, 0x0303)), GROUPS, SIGS,
                      KEY_SHARE, PSK_MODES] + list(exts))


# name -> (ciphers, extensions after the SNI, legacy_version)
CRAFTED = {
    # GREASE in ciphers, extension types, groups, versions and sig-algs
    "grease": ([0x0a0a, 0x1301, 0x1302, 0xc02f],
               [(0x1a1a, b""), (0x002b, _sv(0x2a2a, 0x0304, 0x0303)),
                (0x000a, u16s(6, 0x3a3a, 0x001d, 0x0017)),
                (0x000d, _sigs(0x4a4a, 0x0403, 0x0804)),
                KEY_SHARE, PSK_MODES, (0x0010, _alpn(b"h2")),
                (0x5a5a, b"\0")], 0x0303),
    # extensions the server does not act on: ALPS, an outer ECH
    # (well-formed: AWS-LC parses it even without ECH keys), unassigned
    "unknown": _v13((0x44cd, u16s(3) + b"\x02h2"), (0xfe0d, ECH_OUTER),
                    (0x0f0f, b"")) + (0x0303,),
    # one extension type twice
    "repeated": _v13((0x0f0f, b""), (0x0f0f, b"\x01")) + (0x0303,),
    # ALPN: the first value only; GREASE or non-alnum chars hex-encode
    "alpn_grease": _v13((0x0010, _alpn(b"\x1a\x1a", b"h2"))) + (0x0303,),
    "alpn_last_not_alnum": _v13((0x0010, _alpn(b"x-", b"h2"))) + (0x0303,),
    "alpn_empty_first": _v13((0x0010, _alpn(b"", b"h2"))) + (0x0303,),
    "alpn_short": _v13((0x0010, u16s(0))) + (0x0303,),
    "alpn_value_past_list": _v13(
        (0x0010, u16s(2) + bytes([5]) + b"http1")) + (0x0303,),
    # supported_versions: only GREASE / too short -> legacy_version;
    # a list length past the data; SSL 3, DTLS and unknown codes
    "sv_only_grease": ([0x1301, 0xc02f],
                       [(0x002b, _sv(0x1a1a)), GROUPS, SIGS], 0x0303),
    "sv_short": ([0x1301, 0xc02f],
                 [(0x002b, b"\x02\x03"), GROUPS, SIGS], 0x0301),
    "sv_len_past_data": ([0x1301, 0xc02f],
                         [(0x002b, bytes([8]) + u16s(0x0304)), GROUPS,
                          SIGS], 0x0303),
    "sv_ssl3": ([0x1301, 0xc02f], [(0x002b, _sv(0x0300)), GROUPS, SIGS],
                0x0303),
    "sv_dtls": ([0x1301, 0xc02f], [(0x002b, _sv(0xfeff)), GROUPS, SIGS],
                0x0303),
    "sv_unknown": ([0x1301, 0xc02f], [(0x002b, _sv(0x7f17)), GROUPS, SIGS],
                   0x0303),
    # TLS 1.2 / 1.1 / 1.0 hellos without supported_versions
    "tls12_only": ([0xc02f, 0xc030, 0x009c],
                   [GROUPS, SIGS, (0x000b, b"\x01\x00")], 0x0303),
    "tls11_legacy": ([0xc013, 0x002f], [GROUPS, (0x000b, b"\x01\x00")],
                     0x0302),
    "tls10_legacy": ([0xc013, 0x002f], [GROUPS, (0x000b, b"\x01\x00")],
                     0x0301),
    # sig-algs: none at all; a list length past the data
    "no_sigalgs": (TLS13, [(0x002b, _sv(0x0304)), GROUPS, KEY_SHARE,
                           PSK_MODES], 0x0303),
    "sigalgs_odd_len": ([0x1301, 0xc02f],
                        [(0x002b, _sv(0x0304)), GROUPS,
                         (0x000d, u16s(3) + b"\x04\x03\x08")], 0x0303),
    # no cipher suites at all: an all-zero cipher hash
    "no_ciphers": ([], [(0x002b, _sv(0x0304)), GROUPS, SIGS], 0x0303),
    # SNI and ALPN alone: counted in JA4_a, the hashed list is empty
    "only_sni_alpn": ([0xc02f, 0xc030], [(0x0010, _alpn(b"h2"))], 0x0303),
}


# hellos the TLS library refuses with decode_error before the ClientHello
# callback runs: AWS-LC rejects repeated extension types and an empty
# cipher suite list while parsing the hello
LIB_REJECTS = {"repeated", "no_ciphers"} if stacklib.IS_AWSLC else set()
ALERT_ILLEGAL_PARAMETER, ALERT_DECODE_ERROR = 47, 50


def _hello(name, sni):
    ciphers, exts, legacy = CRAFTED[name]
    return build_ch(ciphers, [(0x0000, _sni(sni))] + exts, legacy)


def _no_ext_block(ciphers):
    """a hello that ends after its compression methods: no extension
    block at all, so no SNI either"""
    ch = build_ch(ciphers, {})[:-2]              # drop the block length
    return bytes([1]) + (len(ch) - 4).to_bytes(3, "big") + ch[4:]


def _record(hs):
    return bytes([0x16, 3, 1]) + len(hs).to_bytes(2, "big") + hs


def _first_record(port, data, timeout=5):
    """send `data` on a fresh TCP conn; the first TLS record the server
    answers with, b"" if it closes without one"""
    with socket.create_connection(("127.0.0.1", port),
                                  timeout=timeout) as c:
        c.sendall(data)
        out = b""
        try:
            while True:
                if len(out) >= 5 and len(out) >= 5 + _u16(out, 3):
                    return out[:5 + _u16(out, 3)]
                chunk = c.recv(4096)
                if not chunk:
                    return out
                out += chunk
        except ConnectionResetError:
            return out


def _u16(b, i):
    return (b[i] << 8) | b[i + 1]


def _is_alert(rec, desc):
    # alert record, level fatal (2), description `desc`
    return len(rec) == 7 and rec[0] == 0x15 and rec[5:7] == bytes([2, desc])


def _is_alert_47(rec):
    return _is_alert(rec, ALERT_ILLEGAL_PARAMETER)


def _deny_servers(cases):
    """one TLS server per case on the stack's port, named <case>.test,
    whose only deny entry is the oracle JA4 of that case's hello"""
    def blocks(s):
        out = []
        for name, want in cases.items():
            out.append(f"""
    server {{
        listen {s.listen_port} ssl;
        server_name {name.replace('_', '-')}.test;
        ssl_certificate {s.cert};
        ssl_certificate_key {s.key};
        xngin_tls_inspect on;
        xngin_tls_deny {want};
        location / {{
            xngin_enable on;
            xngin_group waf;
            proxy_pass http://backend;
        }}
    }}""")
        return "".join(out)
    return blocks


def test_crafted_hello_ja4_matches_oracle(stack):
    """Each crafted hello's JA4, computed by the module at hello time,
    equals the oracle's: the server holding that value as its only deny
    entry aborts the handshake with alert 47, while neither the default
    server (a deny list that does not hold it) nor that same server
    given another case's hello does."""
    want = {n: ja4.compute_ja4(_hello(n, "x.test"))[0] for n in CRAFTED}
    # without its extension block, a hello has no SNI: it is checked on
    # the default server, whose deny list holds it behind a decoy
    noext, noext_other = _no_ext_block([0xc02f]), _no_ext_block([0xc030])
    noext_ja4 = ja4.compute_ja4(noext)[0]
    assert ja4.compute_ja4(noext_other)[0] != noext_ja4

    # GREASE never reaches a fingerprint: the same hello without it
    plain = build_ch([0x1301, 0x1302, 0xc02f],
                     [(0x0000, _sni("x.test")),
                      (0x002b, _sv(0x0304, 0x0303)),
                      (0x000a, u16s(4, 0x001d, 0x0017)),
                      (0x000d, _sigs(0x0403, 0x0804)), KEY_SHARE,
                      PSK_MODES, (0x0010, _alpn(b"h2"))])
    assert want["grease"] == ja4.compute_ja4(plain)[0]

    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra=("xngin_tls_inspect on; "
                         f"xngin_tls_deny {DECOY}; "
                         f"xngin_tls_deny {noext_ja4};"),
              server_blocks=_deny_servers(want)).start()
    workers = s.worker_pids()

    answers = {}
    for name in CRAFTED:
        host = name.replace("_", "-") + ".test"
        answers[name] = (
            _first_record(s.listen_port, _record(_hello(name, host))),
            _first_record(s.listen_port,
                          _record(_hello(name, "other.test"))))

    # A hello the TLS library refuses on its own still reaches the
    # ClientHello callback when the library calls it first, but then the
    # library's own answer — which can itself be illegal_parameter
    # (OpenSSL 3.0 sends it for an empty cipher list) — makes the deny
    # indistinguishable on this build; such cases are skipped, as
    # LIB_REJECTS are
    lib47 = {n for n, (_, other) in answers.items()
             if _is_alert_47(other)}

    # the negative control of each case: the next case, in a ring, whose
    # JA4 differs and whose hello's denial is attributable to the module
    reach = [n for n in CRAFTED
             if n not in LIB_REJECTS and n not in lib47]
    ctrl = {}
    for i, name in enumerate(reach):
        ctrl[name] = next(o for o in reach[i + 1:] + reach[:i]
                          if want[o] != want[name])

    wrong = []
    for name in CRAFTED:
        denied, other = answers[name]
        if name in LIB_REJECTS:
            if not (_is_alert(denied, ALERT_DECODE_ERROR)
                    and _is_alert(other, ALERT_DECODE_ERROR)):
                wrong.append((name, "library", denied.hex(), other.hex()))
            continue
        if name in lib47:
            continue
        host = name.replace("_", "-") + ".test"
        same = _first_record(s.listen_port,
                             _record(_hello(ctrl[name], host)))
        if (not _is_alert_47(denied) or _is_alert_47(other)
                or _is_alert_47(same)):
            wrong.append((name, want[name], denied.hex(), other.hex(),
                          ctrl[name], same.hex()))
    denied = _first_record(s.listen_port, _record(noext))
    other = _first_record(s.listen_port, _record(noext_other))
    if not _is_alert_47(other) and not _is_alert_47(denied):
        wrong.append(("no_ext_block", noext_ja4, denied.hex(), other.hex()))
    assert not wrong, wrong

    assert s.request("/")[0] == 200
    assert s.worker_pids() == workers
    assert s.agents[0].fresh_stats().get("notifies", 0) == 1


def _client_ctx(max_tls12=False, ciphers=None, alpn=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if max_tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if ciphers:
        ctx.set_ciphers(ciphers)
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return ctx


def _get(s, ctx, path, session=None):
    """one GET over a fresh TLS conn, then its NOTIFY at the stub;
    (status line, NOTIFY, the TLS session, whether it was resumed)"""
    raw = socket.create_connection(("127.0.0.1", s.listen_port), timeout=5)
    with ctx.wrap_socket(raw, server_hostname="localhost",
                         session=session) as c:
        c.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n"
                  "Connection: close\r\n\r\n".encode())
        out = b""
        while True:
            chunk = c.recv(65536)
            if not chunk:
                break
            out += chunk
        sess, reused = c.session, c.session_reused
    a = s.agents[0]
    n = stacklib.poll(lambda: a.stats().get("last_notify") or {},
                      lambda n: n.get("uri") == path, 3.0)
    assert n.get("uri") == path, f"no NOTIFY for {path}: {n.get('uri')}"
    return out.split(b"\r\n", 1)[0], n, sess, reused


def _fp_line(s, uri):
    """(status, ja4, ja4one) from the fp log line of `uri`"""
    log = s.wait_log(lambda t: stacklib.uri_lines(t, uri), name="fp.log")
    lines = stacklib.uri_lines(log, uri)
    assert len(lines) == 1, log
    return tuple(lines[0].split(" ")[1:])


def _fp_stack(stack, srv_extra=""):
    return stack(agents_rules=[ALLOW], ssl=True, main_extra=FP_LOG_FORMAT,
                 loc_extra=FP_LOG,
                 srv_extra="xngin_tls_inspect on; " + srv_extra).start()


def test_handshake_ja4_vars_match_oracle(stack):
    """Full handshakes the stock client can make: TLS 1.2 (default and
    a single cipher) and a non-alnum first ALPN value. $xngin_ja4 and
    $xngin_ja4one equal the NOTIFY's and the oracle's on its ch-raw.
    The cipher count is the oracle's: some client libraries add the
    renegotiation SCSV (0x00ff) to a configured list."""
    s = _fp_stack(stack)
    clients = {
        "/t12": (_client_ctx(max_tls12=True), "t12d", None),
        "/t12one": (_client_ctx(max_tls12=True,
                                ciphers="ECDHE-RSA-AES128-GCM-SHA256"),
                    "t12d", [0xc02f]),
        "/alpn": (_client_ctx(alpn=["-x-", "http/1.1"]), "t13d", None),
    }
    for uri, (ctx, head, suites) in clients.items():
        status, n, _, _ = _get(s, ctx, uri)
        assert status == b"HTTP/1.1 200 OK", (uri, status)
        raw = bytes.fromhex(n["ch-raw"]["bin"])
        o_ja4, o_one = ja4.compute_ja4(raw)[0], ja4.compute_ja4one(raw)[0]
        assert _fp_line(s, uri) == ("200", o_ja4, o_one), uri
        assert (n["ja4"], n["ja4one"]) == (o_ja4, o_one), uri
        assert o_ja4.startswith(head), (uri, o_ja4)
        if suites:
            sent = [c for c in ja4.parse_ch(raw)["ciphers"] if c != 0x00ff]
            assert sent == suites, (uri, [hex(c) for c in sent])
    alpn_ja4 = _fp_line(s, "/alpn")[1]
    assert alpn_ja4[8:10] == "2d", alpn_ja4       # '-' .. '-' as hex


def test_resumed_session_keeps_ja4one(stack):
    """A TLS 1.3 resumption adds pre_shared_key (0x0029) to the hello:
    JA4 changes, JA4one, which leaves it out, stays the same."""
    s = _fp_stack(stack)
    ctx = _client_ctx()
    status, n1, sess, _ = _get(s, ctx, "/r1")
    assert status == b"HTTP/1.1 200 OK", status
    status, n2, _, reused = _get(s, ctx, "/r2", session=sess)
    assert status == b"HTTP/1.1 200 OK", status
    if not reused:
        pytest.fail("setup: the second conn did not resume the session")
    first, second = (bytes.fromhex(n["ch-raw"]["bin"]) for n in (n1, n2))
    if ja4.EXT_PSK not in ja4.parse_ch(second)["ext_types"]:
        pytest.fail("setup: the resumed hello carries no pre_shared_key")

    _, ja4_1, one_1 = _fp_line(s, "/r1")
    _, ja4_2, one_2 = _fp_line(s, "/r2")
    assert (ja4_1, one_1) == (ja4.compute_ja4(first)[0],
                              ja4.compute_ja4one(first)[0])
    assert (ja4_2, one_2) == (ja4.compute_ja4(second)[0],
                              ja4.compute_ja4one(second)[0])
    assert ja4_1 != ja4_2
    assert one_1 == one_2


def _padded_ctx(total):
    """a client whose ALPN list holds `total` bytes of names before
    http/1.1, the one nginx selects; every list starts with the same
    name, so the JA4 ALPN chars do not change with the size"""
    names, i = [], 0
    while total >= 251:
        names.append(f"x{i:04d}" + "p" * 245)
        total -= 251
        i += 1
    if total >= 7:
        names.append(f"x{i:04d}" + "p" * (total - 6))
    return _client_ctx(alpn=names + ["http/1.1"])


def _hello_len(ctx):
    """the length of the ClientHello message `ctx` sends"""
    out = ssl.MemoryBIO()
    tls = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname="localhost")
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    data, n, i = out.read(), 0, 0
    while i + 5 <= len(data):
        ln = _u16(data, i + 3)
        n += ln
        i += 5 + ln
    return n


def _over_cap_ctx():
    """a client whose ClientHello is just past the capture cap, within
    the 64 KiB extension block cap. The hello does not grow linearly
    with the ALPN list (the padding extension, names dropped under 7
    bytes): measure it and adjust until it lands."""
    target = CH_CAP + 16
    pad = target - _hello_len(_padded_ctx(0))
    for _ in range(10):
        n = _hello_len(_padded_ctx(pad))
        if CH_CAP < n <= CH_CAP + 64:
            return _padded_ctx(pad)
        pad += target - n
    pytest.fail(f"setup: no padded hello just past the cap, last {n}")


@pytest.mark.skipif(stacklib.IS_AWSLC,
                    reason="AWS-LC refuses a ClientHello over 16 KiB unless "
                    "the server asks for a client certificate: a hello "
                    "over the 64 KiB capture cap never reaches the module")
def test_hello_over_capture_cap(stack):
    """A ClientHello over the 64 KiB capture cap: no ch-raw, so no
    $xngin_ja4one, while JA4, computed in the hello callback from
    OpenSSL's accessors, equals the one of the same client with a
    small hello. The request is served and nothing is logged."""
    big_ctx = _over_cap_ctx()

    s = _fp_stack(stack)
    status, small, _, _ = _get(s, _padded_ctx(1004), "/small")
    assert status == b"HTTP/1.1 200 OK", status
    status, big, _, _ = _get(s, big_ctx, "/big")
    assert status == b"HTTP/1.1 200 OK", status

    raw = bytes.fromhex(small["ch-raw"]["bin"])
    o_ja4, o_one = ja4.compute_ja4(raw)[0], ja4.compute_ja4one(raw)[0]
    assert _fp_line(s, "/small") == ("200", o_ja4, o_one)

    assert "ch-raw" not in big and "ja4one" not in big
    assert big["ja4"] == o_ja4
    assert "ch-raw" in big.get("fp-skipped", "").split(",")
    assert _fp_line(s, "/big") == ("200", o_ja4, "-")
    err = s.error_log()
    assert "[alert]" not in err and "[crit]" not in err, err


@pytest.mark.parametrize("srv, sent", [
    ("xngin_tls_inspect on;", True),
    ("xngin_h2_inspect on;", False),
    (f"xngin_tls_deny {DECOY};", False),
], ids=["tls_inspect", "h2_inspect", "tls_deny"])
def test_ja4_in_notifies_only_under_tls_inspect(stack, srv, sent):
    """SPEC 4.1 and 4.5: the request and the response NOTIFY carry ja4
    and ja4one when xngin_tls_inspect captured the hello. A server that
    captures it only for xngin_h2_inspect or xngin_tls_deny sends them
    in neither."""
    s = stack(agents_rules=[ALLOW], ssl=True, srv_extra=srv,
              loc_extra="xngin_response on;").start()
    status, _, _, _ = _get(s, _client_ctx(), "/r")
    assert status == b"HTTP/1.1 200 OK", status
    a = s.agents[0]
    req = stacklib.poll(lambda: a.stats().get("last_request") or {},
                        lambda n: n.get("uri") == "/r", 3.0)
    res = stacklib.poll(lambda: a.stats().get("last_response") or {},
                        lambda n: n.get("uri") == "/r", 3.0)
    assert req.get("uri") == "/r" and res.get("uri") == "/r", (req, res)
    res = res["kvs"]
    for key in ("ja4", "ja4one"):
        assert (key in req) == sent, (key, req)
        assert (key in res) == sent, (key, res)
        if sent:
            assert res[key] == req[key]
