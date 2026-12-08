"""free_port() under pytest-xdist: each worker hands out ports from its
own slice of the range below the kernel's ephemeral ports, skipping
ports busy on TCP or UDP. Without xdist, in a replacement worker, and
where the kernel leaves the default range too small, it keeps the old
bind(0) path. On Linux every port it hands out stays held (a TCP/IPv4
socket of the run stays bound to it) until the test ends, so another
session running this harness never takes it; UDP is checked free once,
not held.

The slices are built from injected /proc contents and environments, so
these tests never take ports from the slice of the xdist worker that
runs them."""

import os
import socket
import sys

import pytest

import stacklib

PROC = {stacklib.EPHEMERAL_RANGE_FILE: "32768\t60999\n"}


def _reader(files):
    def read(path):
        if path not in files:
            raise FileNotFoundError(path)
        return files[path]
    return read


def _env(worker, count, **extra):
    env = {"PYTEST_XDIST_WORKER": worker,
           "PYTEST_XDIST_WORKER_COUNT": str(count)}
    env.update(extra)
    return env


def _all_free(port):
    return True


def _slice(worker, count, files=PROC, **extra):
    return stacklib.worker_slice(_env(worker, count, **extra),
                                 read=_reader(files), is_free=_all_free)


def _take(sl, n):
    return [sl.take() for _ in range(n)]


def test_workers_get_disjoint_slices_of_unique_ports():
    sl0, sl3 = _slice("gw0", 4), _slice("gw3", 4)
    p0, p3 = _take(sl0, 200), _take(sl3, 200)
    for sl, ports in ((sl0, p0), (sl3, p3)):
        assert len(set(ports)) == len(ports)
        assert all(sl.start <= p < sl.end for p in ports), (sl, ports[:5])
    # [10000, 32768) split four ways
    assert (sl0.start, sl0.end) == (10000, 15692)
    assert (sl3.start, sl3.end) == (27076, 32768)
    assert not set(p0) & set(p3)


def test_slices_of_all_workers_do_not_overlap():
    bounds = sorted((s.start, s.end) for s in
                    (_slice(f"gw{n}", 4) for n in range(4)))
    for (_, end), (start, _) in zip(bounds, bounds[1:]):
        assert end <= start, bounds


def test_replacement_worker_takes_no_live_workers_slice():
    # xdist names the replacement of a crashed worker gw<count> and up;
    # which slice it replaces is unknown, and the others are in use
    assert _slice("gw4", 4) is None
    assert _slice("gw9", 4) is None


def test_3000_ports_fit_in_one_slice():
    for n in range(4):
        ports = _take(_slice(f"gw{n}", 4), 3000)
        assert len(set(ports)) == 3000


def test_exhausted_slice_raises_a_clear_error():
    sl = stacklib.PortSlice(20000, 20003, is_free=_all_free)
    assert _take(sl, 3) == [20000, 20001, 20002]
    with pytest.raises(RuntimeError, match=r"\[20000, 20003\)"):
        sl.take()


def test_busy_ports_are_skipped():
    busy = {20001, 20002}
    sl = stacklib.PortSlice(20000, 20004, is_free=lambda p: p not in busy)
    assert _take(sl, 2) == [20000, 20003]


def _held(kind, addr="127.0.0.1"):
    s = socket.socket(socket.AF_INET, kind)
    s.bind((addr, 0))
    if kind == socket.SOCK_STREAM:
        s.listen(128)
    return s


@pytest.mark.parametrize("kind,addr", [
    (socket.SOCK_STREAM, "127.0.0.1"),
    (socket.SOCK_DGRAM, "127.0.0.1"),
    # nginx listens on the wildcard address: a port another local
    # address holds is busy for it too
    pytest.param(socket.SOCK_STREAM, "127.0.0.2",
                 marks=pytest.mark.skipif(
                     not sys.platform.startswith("linux"),
                     reason="127.0.0.2 is a loopback address on Linux")),
], ids=["tcp", "udp", "tcp-other-addr"])
def test_real_probe_skips_a_port_busy_on_one_protocol(kind, addr):
    held = _held(kind, addr)
    try:
        port = held.getsockname()[1]
        assert not stacklib.port_is_free(port)
        sl = stacklib.PortSlice(port, port + 1)
        with pytest.raises(RuntimeError):
            sl.take()
    finally:
        held.close()


class _FakeSocket:
    """records what the probe and the hold do to their sockets; a bind
    of a (kind, port) in `busy` fails as the kernel's would"""
    ops = []
    busy = set()

    def __init__(self, family, kind):
        self.family, self.kind = family, kind

    def setsockopt(self, level, opt, value):
        _FakeSocket.ops.append(("setsockopt", self.kind, opt))

    def bind(self, addr):
        _FakeSocket.ops.append(("bind", self.kind, addr))
        if (self.kind, addr[1]) in _FakeSocket.busy:
            raise OSError(98, "Address already in use")

    def close(self):
        _FakeSocket.ops.append(("close", self.kind))


BUSY_CASES = [
    (set(), True),
    ({(socket.SOCK_STREAM, 20000)}, False),
    ({(socket.SOCK_DGRAM, 20000)}, False),
]
TCP_BIND = ("bind", socket.SOCK_STREAM, ("", 20000))
UDP_BIND = ("bind", socket.SOCK_DGRAM, ("", 20000))


def _fake(monkeypatch, busy):
    monkeypatch.setattr(_FakeSocket, "ops", [])
    monkeypatch.setattr(_FakeSocket, "busy", busy)
    monkeypatch.setattr(stacklib.socket, "socket", _FakeSocket)
    monkeypatch.setattr(stacklib, "_held", {})


@pytest.mark.parametrize("busy,free", BUSY_CASES)
def test_probe_binds_the_wildcard_on_tcp_and_udp(monkeypatch, busy, free):
    """the probe's bind results injected: a port is free only when the
    wildcard address binds on TCP and on UDP, without SO_REUSEADDR;
    the probe keeps no socket"""
    _fake(monkeypatch, busy)
    assert stacklib.port_is_free(20000) is free
    binds = [op for op in _FakeSocket.ops if op[0] == "bind"]
    assert binds == ([TCP_BIND] if (socket.SOCK_STREAM, 20000) in busy
                     else [TCP_BIND, UDP_BIND])
    assert not [op for op in _FakeSocket.ops if op[0] == "setsockopt"]
    assert len([op for op in _FakeSocket.ops if op[0] == "close"]) \
        == len(binds)


@pytest.mark.parametrize("busy,free", BUSY_CASES)
def test_hold_binds_without_options_then_keeps_tcp(monkeypatch, busy,
                                                   free):
    """the hold takes a port in one bind without SO_REUSEADDR (so two
    holds, or a hold and a probe, can never both get it), checks UDP,
    and only then turns SO_REUSEADDR on for the TCP socket it keeps;
    a busy port leaves nothing held"""
    monkeypatch.setattr(stacklib, "HOLD_PORTS", True)
    _fake(monkeypatch, busy)
    assert stacklib.hold_port(20000) is free
    ops = _FakeSocket.ops
    if free:
        assert ops == [TCP_BIND, UDP_BIND, ("close", socket.SOCK_DGRAM),
                       ("setsockopt", socket.SOCK_STREAM,
                        socket.SO_REUSEADDR)]
        assert list(stacklib._held) == [20000]
        stacklib.release_ports()
        assert ops[-1] == ("close", socket.SOCK_STREAM)
        assert stacklib._held == {}
    else:
        assert not [op for op in ops if op[0] == "setsockopt"]
        assert stacklib._held == {}
    sl = stacklib.PortSlice(20000, 20001)
    if free:
        assert sl.take() == 20000
    else:
        with pytest.raises(RuntimeError):
            sl.take()


needs_hold = pytest.mark.skipif(not stacklib.HOLD_PORTS,
                                reason="ports are held on Linux only")


def _hold_one():
    """a port below every worker slice held by hold_port()"""
    for port in range(stacklib.PORT_BASE - 1, stacklib.PORT_BASE - 200,
                      -1):
        if stacklib.hold_port(port):
            return port
    pytest.fail(f"no port to hold in {stacklib.PORT_BASE - 200}-"
                f"{stacklib.PORT_BASE - 1}")


@needs_hold
def test_held_port_is_busy_for_every_other_taker():
    """what another session does with a port this one holds: its probe
    and its hold see it busy, its bind(0) never returns it"""
    port = _hold_one()
    assert not stacklib.port_is_free(port)
    assert not stacklib.hold_port(port)
    with pytest.raises(OSError):
        socket.socket().bind(("127.0.0.1", port))


@needs_hold
@pytest.mark.parametrize("reuse", [False, True], ids=["plain", "reuseaddr"])
def test_bind0_never_picks_a_held_port(reuse):
    """the ports a serial run holds lie in the kernel's ephemeral range,
    where the bind(0) picks of other sessions' servers land: those
    (resp_tap_util.Backend, RawBackend) set SO_REUSEADDR as the hold
    does, and still must never get a held port"""
    for _ in range(300):
        stacklib._bind0_port()
    held = set(stacklib._held)
    assert len(held) == 300
    socks = []
    try:
        for _ in range(2000):
            s = socket.socket()
            socks.append(s)
            if reuse:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", 0))
            assert s.getsockname()[1] not in held
            if len(socks) >= 200:
                socks.pop(0).close()
    finally:
        for s in socks:
            s.close()


@needs_hold
def test_held_port_refuses_connects_and_lets_its_server_listen():
    """a port held for a test to leave closed refuses a connect; the
    server the port was held for (SO_REUSEADDR, as nginx, the backend
    and the stub set it) binds and listens on it while the hold stays,
    and is reached there"""
    port = _hold_one()
    with pytest.raises(ConnectionRefusedError):
        socket.create_connection(("127.0.0.1", port), 1).close()
    for addr in ("", "127.0.0.1"):
        srv = socket.socket()
        try:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((addr, port))
            srv.listen(8)
            c = socket.create_connection(("127.0.0.1", port), 1)
            a, _ = srv.accept()
            a.close()
            c.close()
        finally:
            srv.close()


@needs_hold
def test_release_ports_frees_the_held_ports():
    port = _hold_one()
    assert port in stacklib._held
    stacklib.release_ports()
    assert stacklib._held == {}
    assert stacklib.port_is_free(port)


def _bindable(port):
    """port binds on the wildcard address for TCP and UDP at once,
    checked with sockets of our own (released before returning)"""
    socks = []
    try:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            socks.append(socket.socket(socket.AF_INET, kind))
            socks[-1].bind(("", port))
        return True
    except OSError:
        return False
    finally:
        for s in socks:
            s.close()


def test_real_probe_takes_a_free_port():
    """the real kernel: a port below every worker slice and the
    ephemeral range (bind(0) and connect() never pick it) that binds
    on TCP and UDP passes the probe. Ports some other program holds
    are passed over; one that binds for us but fails the probe is a
    probe bug, unless it binds for us no longer either"""
    for port in range(stacklib.PORT_BASE - 1, stacklib.PORT_BASE - 200, -1):
        if not _bindable(port):
            continue
        try:
            assert stacklib.PortSlice(port, port + 1).take() == port
            return
        except RuntimeError:
            assert not _bindable(port), f"probe calls free {port} busy"
    pytest.fail(f"no bindable port in {stacklib.PORT_BASE - 200}-"
                f"{stacklib.PORT_BASE - 1}")


def test_slices_end_below_the_injected_ephemeral_range():
    files = dict(PROC)
    files[stacklib.EPHEMERAL_RANGE_FILE] = "20000 60999\n"
    sl = _slice("gw3", 4, files)
    assert sl.end == 20000


@pytest.mark.parametrize("files", [{}, {stacklib.EPHEMERAL_RANGE_FILE: ""},
                                   {stacklib.EPHEMERAL_RANGE_FILE: "x y"}],
                         ids=["missing", "empty", "garbage"])
def test_unreadable_ephemeral_range_warns_and_assumes_linux(files):
    """no readable range: Linux's default, which starts below the IANA
    dynamic ports, said in a warning; the slices end below it"""
    with pytest.warns(UserWarning, match="cannot read .*32768-60999"):
        assert stacklib.ephemeral_range(_reader(files)) == (32768, 60999)
    with pytest.warns(UserWarning, match="cannot read"):
        assert _slice("gw3", 4, files).end == 32768


@pytest.mark.skipif(not os.path.exists(stacklib.EPHEMERAL_RANGE_FILE),
                    reason="needs Linux /proc/sys/net")
def test_slices_avoid_this_kernels_ephemeral_ports():
    """the real /proc values: every worker's slice lies below the range
    the kernel picks bind(0) and connect() ports from, and the kernel's
    own picks stay out of all slices. A kernel whose ephemeral ports
    start too low for 4 slices gives none (bind(0) fallback)"""
    lo, hi = stacklib.ephemeral_range()
    if (lo - stacklib.PORT_BASE) // 4 < stacklib.MIN_SLICE:
        with pytest.warns(UserWarning, match="taking bind\\(0\\) ports"):
            slices = [stacklib.worker_slice(_env(f"gw{n}", 4),
                                            is_free=_all_free)
                      for n in range(4)]
        assert slices == [None] * 4, (lo, slices)
        slices = []
    else:
        slices = [stacklib.worker_slice(_env(f"gw{n}", 4),
                                        is_free=_all_free)
                  for n in range(4)]
        assert all(s.end <= lo for s in slices), (lo, slices)

    def in_a_slice(p):
        return any(s.start <= p < s.end for s in slices)

    srv = _held(socket.SOCK_STREAM)
    socks = [srv]
    try:
        picked = []
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            for _ in range(100):
                socks.append(_held(kind))
                picked.append(socks[-1].getsockname()[1])
        for _ in range(100):
            c = socket.create_connection(srv.getsockname(), 1)
            socks.append(c)
            picked.append(c.getsockname()[1])
        assert all(lo <= p <= hi for p in picked), (lo, hi, picked)
        assert not [p for p in picked if in_a_slice(p)]
    finally:
        for s in socks:
            s.close()


def test_port_range_sets_both_ends():
    sl0 = _slice("gw0", 4, XNGIN_PORT_RANGE="20000-23999")
    assert (sl0.start, sl0.end) == (20000, 21000)
    assert _take(sl0, 1) == [20000]
    sl3 = _slice("gw3", 4, XNGIN_PORT_RANGE="20000-23999")
    assert (sl3.start, sl3.end) == (23000, 24000)


def test_two_sessions_with_split_ranges_are_disjoint():
    """two parallel sessions on one host, each with its own half of
    the default range: no slice of one overlaps a slice of the other"""
    a = [_slice(f"gw{n}", 4, XNGIN_PORT_RANGE="10000-21383")
         for n in range(4)]
    b = [_slice(f"gw{n}", 4, XNGIN_PORT_RANGE="21384-32767")
         for n in range(4)]
    assert max(s.end for s in a) <= min(s.start for s in b), (a, b)
    assert max(s.end for s in b) == 32768


@pytest.mark.parametrize("rng", ["1000-2000", "20000-32768", "30000-20000",
                                 "20000", "a-b"])
def test_port_range_outside_the_usable_range_raises(rng):
    with pytest.raises(RuntimeError, match="XNGIN_PORT_RANGE"):
        _slice("gw0", 4, XNGIN_PORT_RANGE=rng)


def test_port_range_end_follows_the_injected_ephemeral_range():
    files = dict(PROC)
    files[stacklib.EPHEMERAL_RANGE_FILE] = "20000 60999\n"
    assert _slice("gw0", 1, files, XNGIN_PORT_RANGE="15000-19999").end \
        == 20000
    with pytest.raises(RuntimeError, match="XNGIN_PORT_RANGE"):
        _slice("gw0", 1, files, XNGIN_PORT_RANGE="15000-20000")


def test_too_small_default_slices_fall_back_to_bind0():
    # 22768 ports over 200 workers: 113 each
    with pytest.warns(UserWarning, match="113 ports each.*bind"):
        assert _slice("gw0", 200) is None


@pytest.mark.parametrize("low", ["1024", "10000", "10500"])
def test_low_ephemeral_range_falls_back_to_bind0(low):
    """a kernel whose ephemeral ports start at or near 10000 leaves the
    default range empty or too small, and XNGIN_PORT_RANGE must stay
    below them as well: the workers take bind(0) ports"""
    files = {stacklib.EPHEMERAL_RANGE_FILE: f"{low} 60999\n"}
    with pytest.warns(UserWarning, match="ports each.*bind"):
        assert _slice("gw0", 4, files) is None


def test_too_small_port_range_fails_early_naming_the_size():
    # 799 ports over 4 workers: 199 each, one short of the minimum
    assert _slice("gw0", 4, XNGIN_PORT_RANGE="20000-20799").end == 20200
    with pytest.raises(RuntimeError, match="199 ports"):
        _slice("gw0", 4, XNGIN_PORT_RANGE="20000-20798")


def test_without_xdist_the_old_path_runs_and_proc_is_not_read(
        monkeypatch):
    monkeypatch.delenv("PYTEST_XDIST_WORKER", raising=False)
    monkeypatch.delenv("PYTEST_XDIST_WORKER_COUNT", raising=False)

    def no_proc(path):
        raise AssertionError(f"read {path}")

    monkeypatch.setattr(stacklib, "_read_proc", no_proc)
    before = stacklib._worker_ports
    ports = [stacklib.free_port() for _ in range(50)]
    assert len(set(ports)) == 50
    assert stacklib._worker_ports is before


def test_under_xdist_free_port_uses_the_worker_slice(monkeypatch):
    monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw1")
    monkeypatch.setenv("PYTEST_XDIST_WORKER_COUNT", "4")
    monkeypatch.delenv("XNGIN_PORT_RANGE", raising=False)
    monkeypatch.setattr(stacklib, "_read_proc", _reader(PROC))
    # a private slice for this test: the worker's own stays untouched
    monkeypatch.setattr(stacklib, "_worker_ports", None)
    monkeypatch.setattr(stacklib, "hold_port", _all_free)
    p = stacklib.free_port()
    assert stacklib._worker_ports is not None
    assert 15692 <= p < 21384
    assert stacklib.free_port() == p + 1


def test_replacement_worker_free_port_takes_bind0_ports(monkeypatch):
    monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw4")
    monkeypatch.setenv("PYTEST_XDIST_WORKER_COUNT", "4")
    monkeypatch.setattr(stacklib, "_worker_ports", None)
    ports = [stacklib.free_port() for _ in range(20)]
    assert len(set(ports)) == 20
    assert stacklib._worker_ports is False
    if os.path.exists(stacklib.EPHEMERAL_RANGE_FILE):
        lo, hi = stacklib.ephemeral_range()
        assert all(lo <= p <= hi for p in ports), ports


def test_bind0_fallback_gives_up_on_ports_handed_out_already(monkeypatch):
    """a kernel that keeps returning ports this process handed out
    before: free_port() skips them, then gives up with an error
    instead of looping forever"""
    monkeypatch.setenv("PYTEST_XDIST_WORKER", "gw4")
    monkeypatch.setenv("PYTEST_XDIST_WORKER_COUNT", "4")
    monkeypatch.setattr(stacklib, "_worker_ports", None)
    monkeypatch.setattr(stacklib, "_ports_given", {40001, 40002})
    seq = iter([40001, 40002, 40003])
    monkeypatch.setattr(stacklib, "_bind0_port", lambda: next(seq))
    assert stacklib.free_port() == 40003
    calls = [0]

    def same():
        calls[0] += 1
        return 40001
    monkeypatch.setattr(stacklib, "_bind0_port", same)
    with pytest.raises(RuntimeError, match="handed out before"):
        stacklib.free_port()
    assert calls[0] == stacklib.BIND0_TRIES
