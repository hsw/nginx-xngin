"""JA4T from SYNs an unprivileged client can shape: a TCP_MAXSEG, a small
SO_RCVBUF (window scale 0), TCP_FASTOPEN_CONNECT, IPv4 header options
(IP_OPTIONS) and IPv6.

The expected value comes from the same SYN: a twin client socket with
the same options connects to a listener of the test's own with
TCP_SAVE_SYN, and the oracle (harness/ja4t.py) runs on the SYN the
kernel saved there. Window, MSS and option layout depend on the kernel
and the loopback MTU, so no string is hard-coded; the asserts on top
check the part each option changes.
"""

import errno
import socket

import pytest

import ja4t
import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}

TCP_SAVE_SYN, TCP_SAVED_SYN = 27, 28
TCP_FASTOPEN_CONNECT = 30
TFO_KINDS = {"34", "254"}       # RFC 7413 option, or the experimental one

pytestmark = pytest.mark.skipif(not stacklib.HAVE_JA4T,
                                reason="TCP_SAVE_SYN is Linux-only")


def _has_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


def _maxseg(c):
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 536)


def _rcvbuf(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)


def _tfo(c):
    c.setsockopt(socket.IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)


def _ip_options(c):
    # three NOPs and an EOL: a 24-byte IPv4 header
    c.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, b"\x01\x01\x01\x00")


def _plain(c):
    pass


# variant -> (address family, client socket setup)
VARIANTS = {
    "maxseg": (socket.AF_INET, _maxseg),
    "rcvbuf": (socket.AF_INET, _rcvbuf),
    "fastopen": (socket.AF_INET, _tfo),
    "ip_options": (socket.AF_INET, _ip_options),
    "ipv6": (socket.AF_INET6, _plain),
}


# setsockopt errors that mean the host lacks the option, not a test bug
HOST_ERRNOS = {errno.EOPNOTSUPP, errno.ENOPROTOOPT, errno.EPERM}


def _sysctl(name):
    """a /proc/sys value, None if the host has no such entry"""
    try:
        with open(f"/proc/sys/{name}") as f:
            return f.read().strip()
    except OSError:
        return None


def _host_skip(variant, family, setup):
    """skip when the host cannot produce the variant's SYN: the
    sysctl it depends on is off, or the kernel refuses the option"""
    if variant == "rcvbuf" and _sysctl("net/ipv4/tcp_window_scaling") == "0":
        pytest.skip("net.ipv4.tcp_window_scaling is 0: the SYN carries "
                    "no window scale option")
    tfo = _sysctl("net/ipv4/tcp_fastopen")
    if variant == "fastopen" and tfo is not None and not int(tfo) & 1:
        pytest.skip(f"net.ipv4.tcp_fastopen is {tfo}: client Fast Open "
                    "is off")
    if family == socket.AF_INET6 and not _has_ipv6_loopback():
        pytest.skip("no IPv6 loopback")
    try:
        with socket.socket(family, socket.SOCK_STREAM) as c:
            setup(c)
    except OSError as e:
        if e.errno in HOST_ERRNOS:
            pytest.skip(f"{variant}: the kernel refuses the option: {e}")
        raise


def _free_port_v6(tries=20):
    """a port from the run's pool that is also free on ::1: the pool
    probes IPv4 only"""
    for _ in range(tries):
        p = stacklib.free_port()
        try:
            with socket.socket(socket.AF_INET6) as t:
                t.bind(("::1", p))
            return p
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
    pytest.skip(f"no port free on ::1 in {tries} tries")


def _host(family):
    return "127.0.0.1" if family == socket.AF_INET else "::1"


def _saved_syn(family, setup):
    """the SYN a client socket set up by `setup` sends, as saved by a
    TCP_SAVE_SYN listener of our own"""
    with socket.socket(family, socket.SOCK_STREAM) as lst:
        lst.setsockopt(socket.IPPROTO_TCP, TCP_SAVE_SYN, 1)
        lst.bind((_host(family), 0))
        lst.listen(1)
        lst.settimeout(5)
        with socket.socket(family, socket.SOCK_STREAM) as c:
            c.settimeout(5)
            setup(c)
            c.connect(lst.getsockname()[:2])
            # with a Fast Open cookie cached for the address, the SYN
            # waits for the first write
            c.sendall(b"x")
            a, _ = lst.accept()
            with a:
                return a.getsockopt(socket.IPPROTO_TCP, TCP_SAVED_SYN, 512)


def _get(family, port, setup, path):
    """GET `path` from a client socket set up by `setup`; the status
    line"""
    with socket.socket(family, socket.SOCK_STREAM) as c:
        c.settimeout(5)
        setup(c)
        c.connect((_host(family), port))
        c.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n"
                  "Connection: close\r\n\r\n".encode())
        out = b""
        while True:
            chunk = c.recv(65536)
            if not chunk:
                break
            out += chunk
    return out.split(b"\r\n", 1)[0]


@pytest.mark.parametrize("variant", list(VARIANTS))
def test_ja4t_of_shaped_syn(stack, variant):
    """$xngin_ja4t and the NOTIFY's ja4t equal the oracle's JA4T of the
    client's SYN, for each option an unprivileged client can set."""
    family, setup = VARIANTS[variant]
    _host_skip(variant, family, setup)

    if variant == "fastopen":
        # Linux keeps Fast Open state per destination address: to one it
        # has not seen, the second cookie request goes out in the
        # experimental form (option 254), the ones after it in the RFC
        # form again. Two SYNs first, so the twin's SYN and the one
        # nginx gets have the same form.
        for _ in range(2):
            _saved_syn(family, setup)
    pkt = _saved_syn(family, setup)
    want = ja4t.compute_ja4t(pkt)
    if want is None:
        pytest.fail(f"setup: the oracle cannot read the saved SYN "
                    f"{pkt.hex()}")
    win, kinds, mss, wscale = want.split("_")
    kinds = kinds.split("-")
    if variant == "maxseg" and mss != "536":
        plain = ja4t.compute_ja4t(_saved_syn(family, _plain)) or "___"
        plain_mss = plain.split("_")[2]
        if plain_mss.isdigit() and int(plain_mss) < 536:
            pytest.skip(f"the loopback MSS {plain_mss} is below 536")
        pytest.fail(f"setup: TCP_MAXSEG 536 gave the SYN {want}")
    if variant == "rcvbuf" and not ("3" in kinds and wscale == "00"):
        pytest.fail(f"setup: SO_RCVBUF 1024 gave the SYN {want}")
    if variant == "fastopen" and not TFO_KINDS & set(kinds):
        pytest.skip(f"no fast open option in the SYN: {want} "
                    "(net.ipv4.tcp_fastopen client bit off?)")
    if variant == "ip_options":
        if (pkt[0] & 0x0f) * 4 <= 20:
            pytest.fail(f"setup: IP_OPTIONS gave no IPv4 options: "
                        f"{pkt.hex()}")
        # the options must not shift the TCP header: the same JA4T as
        # a SYN without them
        assert want == ja4t.compute_ja4t(_saved_syn(family, _plain))

    srv_extra = "xngin_tcp_inspect on;"
    port = None
    if family == socket.AF_INET6:
        port = _free_port_v6()
        srv_extra = f"listen [::1]:{port};\n        " + srv_extra
    s = stack(agents_rules=[ALLOW], srv_extra=srv_extra,
              main_extra="log_format ja4t '$uri $status $xngin_ja4t';",
              loc_extra="access_log logs/ja4t.log ja4t;").start()
    path = f"/{variant}"
    status = _get(family, port or s.listen_port, setup, path)
    assert status == b"HTTP/1.1 200 OK", status

    n = stacklib.poll(lambda: s.agents[0].stats().get("last_notify") or {},
                      lambda n: n.get("uri") == path, 3.0)
    assert n.get("uri") == path, n
    assert n.get("ja4t") == want
    log = s.wait_log(lambda t: stacklib.uri_lines(t, path), name="ja4t.log")
    assert stacklib.uri_lines(log, path) == [f"{path} 200 {want}"]
