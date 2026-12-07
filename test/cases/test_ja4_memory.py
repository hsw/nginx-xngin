"""Per-connection memory of the JA4 parse.

The JA4 parse of a ClientHello sorts its cipher and extension lists and
hashes them joined as text. That scratch is as large as the lists: for
a hello near the 64 KiB capture cap it is a few hundred KiB, and it
must not stay with the connection once the fingerprint is final.
"""

import socket
import sys
import time

import pytest

import ja4
import stacklib
from ja4 import build_ch, u16s

ALLOW = {"default": {"action": "allow"}, "rules": []}

# a deny entry no hello here produces: the module computes JA4 inside the
# hello callback, and the handshake goes on
DECOY = "t13d0000h2_aaaaaaaaaaaa_bbbbbbbbbbbb"

CONNS = 40
RECORD_MAX = 16384


def _not_grease(v):
    return (v & 0x0f0f) != 0x0a0a


def _hello(n_ciphers, n_exts):
    """a TLS 1.2 hello the server answers (ECDHE-RSA-AES128-GCM-SHA256
    first) with `n_ciphers` - 1 unknown ciphers and `n_exts` empty
    extensions of unknown types after the ones it needs"""
    ciphers = [0xc02f] + [v for v in range(0x0100, 0x0100 + 2 * n_ciphers)
                          if _not_grease(v)][:n_ciphers - 1]
    exts = [(0x000a, u16s(4, 0x0017, 0x001d)),
            (0x000b, bytes([1, 0])),
            (0x000d, u16s(4, 0x0401, 0x0804))]
    exts += [(v, b"") for v in range(0x1000, 0x1000 + 2 * n_exts)
             if _not_grease(v)][:n_exts]
    return build_ch(ciphers, exts)


def _records(hs):
    out = b""
    for i in range(0, len(hs), RECORD_MAX):
        part = hs[i:i + RECORD_MAX]
        out += bytes([0x16, 3, 1]) + len(part).to_bytes(2, "big") + part
    return out


def _open(port, data):
    """a conn that sent `data` and got the server's first flight up to
    ServerHelloDone; it stays open, mid-handshake"""
    c = socket.create_connection(("127.0.0.1", port), timeout=5)
    c.sendall(data)
    got = b""
    while b"\x0e\x00\x00\x00" not in got:          # ServerHelloDone
        chunk = c.recv(65536)
        if not chunk:
            c.close()
            raise AssertionError(f"closed before ServerHelloDone: {got[:16]!r}")
        got += chunk
    return c


def _rss_kib(pid):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    raise AssertionError("no VmRSS")


def _asan(pid):
    """a sanitizer runtime in the worker (libasan, libclang_rt.asan, or
    linked in statically)"""
    with open(f"/proc/{pid}/maps") as f:
        if "asan" in f.read():
            return True
    with open(f"/proc/{pid}/exe", "rb") as f:
        return b"__asan_init" in f.read()


def _first_record(port, data):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
        c.sendall(data)
        out = b""
        while len(out) < 5 or len(out) < 5 + int.from_bytes(out[3:5], "big"):
            chunk = c.recv(65536)
            if not chunk:
                break
            out += chunk
        return out[:7]


def _per_conn_kib(s, pid, hello):
    data = _records(hello)
    keep = [_open(s.listen_port, data) for _ in range(4)]     # warm up
    before = _rss_kib(pid)
    keep += [_open(s.listen_port, data) for _ in range(CONNS)]
    time.sleep(0.2)
    after = _rss_kib(pid)
    for c in keep:
        c.close()
    return (after - before) / CONNS


@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="reads the worker's RSS from /proc")
@pytest.mark.skipif(stacklib.IS_AWSLC,
                    reason="AWS-LC refuses a ClientHello over 16 KiB unless "
                    "the server asks for a client certificate")
def test_large_hello_parse_scratch_freed(stack):
    """A ClientHello near the capture cap (8000 ciphers, 11000
    extensions: about 60 KiB) costs a held connection little more than
    a small one does beyond the hello's own copy: the parse's sorted
    lists and joined strings (about 200 KiB here) are freed once the
    JA4 is computed.

    A probe hello one extension short of the held ones is denied by its
    JA4: the module parsed the captured bytes, unknown extensions and
    all (the OpenSSL accessors it falls back to report none of them)."""
    big = _hello(8000, 11000)
    probe = _hello(8000, 10999)
    probe_ja4 = ja4.compute_ja4(probe)[0]
    assert probe_ja4 != ja4.compute_ja4(big)[0]
    s = stack(agents_rules=[ALLOW], ssl=True,
              srv_extra=f"xngin_tls_inspect on; xngin_tls_deny {DECOY}; "
                        f"xngin_tls_deny {probe_ja4};").start()
    pid = next(iter(s.worker_pids()))
    if _asan(pid):
        pytest.skip("ASan keeps freed memory in quarantine: RSS shows "
                    "no free")

    # fatal alert illegal_parameter: the module's deny
    assert _first_record(s.listen_port, _records(probe)) == \
        bytes([0x15, 3, 3, 0, 2, 2, 47])
    assert 56 * 1024 < len(big) < 64 * 1024, len(big)
    small = _per_conn_kib(s, pid, _hello(4, 4))
    large = _per_conn_kib(s, pid, big)
    extra = large - small
    print(f"per conn: small hello {small:.0f} KiB, "
          f"{len(big) // 1024} KiB hello {large:.0f} KiB")
    # the hello is kept (ch-raw) and OpenSSL buffers it while the
    # handshake is open: about two copies of it
    assert extra < 3 * len(big) / 1024, (small, large)
    assert "[alert]" not in s.error_log()
