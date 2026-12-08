"""Harness waits without nginx: wait_nginx's launcher check and
deadline, agent spawn order and readiness, one urllib opener per Stack,
and the shared stats-poll routine."""

import http.server
import inspect
import os
import signal
import subprocess
import sys
import threading
import time
import warnings

import pytest

import resp_tap_util
import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}


class FakeLauncher:
    def __init__(self, rc):
        self.returncode = rc

    def poll(self):
        return self.returncode


def _stack(tmp_path, **kw):
    return stacklib.Stack(str(tmp_path), agents_rules=[ALLOW], **kw)


def _count_probes(s):
    n = [0]
    real = s.request

    def probe(*a, **kw):
        n[0] += 1
        return real(*a, **kw)

    s.request = probe
    return n


@pytest.mark.parametrize("http_ready", [True, False])
def test_wait_nginx_fails_fast_when_launcher_failed(tmp_path, http_ready):
    s = _stack(tmp_path, http_ready=http_ready)
    s._launcher = FakeLauncher(1)
    t0 = time.monotonic()
    with pytest.raises(RuntimeError, match="nginx exited with 1"):
        s.wait_nginx()
    assert time.monotonic() - t0 < 1.0


@pytest.mark.parametrize("rc", [None, 0], ids=["running", "daemonised"])
@pytest.mark.parametrize("http_ready", [True, False])
def test_wait_nginx_waits_out_its_deadline(tmp_path, http_ready, rc):
    """a launcher still running, or one that daemonised (exit 0), is no
    failure: wait_nginx goes on until the monotonic deadline, probing
    every 20 ms once the launcher has daemonised (not before: the port
    may be another server's until nginx has bound it)"""
    s = _stack(tmp_path, http_ready=http_ready)
    s._launcher = FakeLauncher(rc)
    probes = _count_probes(s)
    real_conn = stacklib.socket.create_connection
    conns = [0]

    def conn(*a, **kw):
        conns[0] += 1
        return real_conn(*a, **kw)

    stacklib.socket.create_connection = conn
    try:
        t0 = time.monotonic()
        with pytest.raises(RuntimeError, match="nginx"):
            s.wait_nginx(timeout=0.5)
        took = time.monotonic() - t0
    finally:
        stacklib.socket.create_connection = real_conn
    assert 0.5 <= took < 2.5, took
    n = probes[0] if http_ready else conns[0]
    if rc is None:
        assert n == 0, n
    else:
        assert n >= 10, n


class _Probe204(http.server.BaseHTTPRequestHandler):
    def version_string(self):
        return "nginx"

    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.mark.parametrize("http_ready", [True, False])
def test_wait_nginx_needs_the_launcher_done(tmp_path, http_ready):
    """a server that answers the probe like nginx is not ours while our
    launcher still runs (nginx retries a busy bind before it
    daemonises); once the launcher exits 0 it is"""
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Probe204)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        s = _stack(tmp_path, http_ready=http_ready)
        s.listen_port = srv.server_address[1]
        s._launcher = FakeLauncher(None)
        with pytest.raises(RuntimeError, match="nginx"):
            s.wait_nginx(timeout=0.3)
        s._launcher = FakeLauncher(0)
        s.wait_nginx(timeout=0.3)
    finally:
        srv.shutdown()
        srv.server_close()


class _Stall(http.server.BaseHTTPRequestHandler):
    """takes a request and answers it only after `hold` s"""
    hits = 0
    hold = 10.0

    def do_GET(self):
        type(self).hits += 1
        time.sleep(self.hold)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.mark.parametrize("http_ready", [True, False])
def test_wait_nginx_never_probes_before_the_launcher_ends(tmp_path,
                                                         http_ready):
    """a server on the port that stalls its answer: while the launcher
    runs it is not probed at all, so the launcher's failure is seen at
    once"""
    class H(_Stall):
        hits = 0
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        s = _stack(tmp_path, http_ready=http_ready)
        s.listen_port = srv.server_address[1]
        launcher = FakeLauncher(None)
        s._launcher = launcher
        threading.Timer(0.3, setattr, (launcher, "returncode", 1)).start()
        t0 = time.monotonic()
        with pytest.raises(RuntimeError, match="nginx exited with 1"):
            s.wait_nginx(timeout=10.0)
        assert time.monotonic() - t0 < 5.0
        assert H.hits == 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_wait_nginx_probe_keeps_the_deadline(tmp_path):
    """a probe that gets no answer ends at the deadline, not at the
    5 s request timeout"""
    class H(_Stall):
        hits = 0
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        s = _stack(tmp_path)
        s.listen_port = srv.server_address[1]
        s._launcher = FakeLauncher(0)
        t0 = time.monotonic()
        with pytest.raises(RuntimeError, match="did not come up"):
            s.wait_nginx(timeout=0.5)
        assert time.monotonic() - t0 < 2.5
        assert H.hits >= 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_wait_nginx_default_deadline():
    assert inspect.signature(
        stacklib.Stack.wait_nginx).parameters["timeout"].default == 10.0


class FakeAgent:
    def __init__(self, idx, log):
        self.idx, self.log = idx, log

    def spawn(self, root):
        self.log.append(("spawn", self.idx))

    def wait_ready(self):
        self.log.append(("wait", self.idx))

    def start(self, root):
        self.log.append(("start", self.idx))


def test_stack_start_spawns_all_agents_before_waiting(tmp_path,
                                                      monkeypatch):
    s = stacklib.Stack(str(tmp_path), agents_rules=[ALLOW] * 3)
    log = []
    s.agents = [FakeAgent(i, log) for i in range(3)]
    for name in ("_spawn_backend", "_start_nginx", "wait_backend",
                 "wait_agents"):
        monkeypatch.setattr(s, name, lambda name=name: log.append(name))
    assert s.start() is s
    assert log == ["_spawn_backend",
                   ("spawn", 0), ("spawn", 1), ("spawn", 2),
                   ("wait", 0), ("wait", 1), ("wait", 2),
                   "_start_nginx", "wait_backend", "wait_agents"]


@pytest.fixture
def agent(tmp_path):
    a = stacklib.Agent(str(tmp_path), 0, ALLOW)
    yield a
    a.kill()
    try:
        os.unlink(a.sock)
    except FileNotFoundError:
        pass


def test_wait_agents_timeout_shows_nginx_state_and_error_log(tmp_path):
    """the "agent conns not ready" failure carries the end of nginx's
    error.log and whether the master runs: a CI job log has no other
    copy of them"""
    s = _stack(tmp_path)
    s.agents[0].proc = FakeLauncher(None)      # the agent still runs
    with open(os.path.join(s.root, "logs", "error.log"), "w") as f:
        f.write("x" * 6000 + "\n[emerg] bind() to 0.0.0.0:1 failed\n")
    with pytest.raises(RuntimeError) as e:
        s.wait_agents(timeout=0.1)
    msg = str(e.value)
    assert msg.startswith("agent conns not ready after 0.1s"), msg
    assert "no master pid" in msg, msg
    assert msg.endswith("[emerg] bind() to 0.0.0.0:1 failed\n"), msg
    assert len(msg) < 5000, len(msg)


def test_agent_start_is_synchronous(tmp_path, agent):
    agent.start(str(tmp_path))
    assert os.path.exists(agent.stats_file)
    assert agent.proc.poll() is None


def test_agent_wait_ready_deadline(tmp_path, agent):
    # a foreign agent that never listens
    agent.cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
    agent.spawn(str(tmp_path))
    t0 = time.monotonic()
    with pytest.raises(RuntimeError, match="did not start"):
        agent.wait_ready(timeout=0.3)
    assert 0.3 <= time.monotonic() - t0 < 1.5
    assert inspect.signature(
        stacklib.Agent.wait_ready).parameters["timeout"].default == 5.0


@pytest.mark.parametrize("foreign", [False, True])
def test_agent_wait_ready_fails_fast_on_exit(tmp_path, agent, foreign):
    if foreign:
        agent.cmd = [sys.executable, "-c", "raise SystemExit(3)"]
    else:
        os.unlink(agent.rules_file)     # the stub cannot load its rules
    agent.spawn(str(tmp_path))
    t0 = time.monotonic()
    with pytest.raises(RuntimeError, match="exited"):
        agent.wait_ready()
    assert time.monotonic() - t0 < 3.0


# a foreign unix agent that binds its socket 0.3 s in and leaves the
# file behind when it is killed
_SLOW_UNIX_AGENT = (
    "import socket, sys, time; time.sleep(0.3); "
    "s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1][5:]); "
    "s.listen(8); time.sleep(30)")


def test_agent_restart_waits_for_the_new_listener(tmp_path, agent):
    """a restarted foreign unix agent: the socket file its killed run
    left is not readiness, start() waits for the new process's bind"""
    agent.cmd = [sys.executable, "-c", _SLOW_UNIX_AGENT, "{listen}"]
    agent.start(str(tmp_path))
    agent.kill()
    assert os.path.exists(agent.sock)       # left behind
    agent.start(str(tmp_path))
    c = stacklib.socket.socket(stacklib.socket.AF_UNIX)
    try:
        c.connect(agent.sock)               # refused on the stale file
    finally:
        c.close()


class _Redirect(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302 if self.path == "/r" else 200)
        self.send_header("Location", "/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def test_request_builds_one_opener(tmp_path, monkeypatch):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Redirect)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    built = []
    real = stacklib.urllib.request.build_opener

    def build(*a):
        built.append(a)
        return real(*a)

    monkeypatch.setattr(stacklib.urllib.request, "build_opener", build)
    try:
        s = _stack(tmp_path)
        s.listen_port = srv.server_address[1]
        for _ in range(3):
            assert s.request("/")[0] == 200
        assert s.request("/r")[0] == 302     # redirects not followed
    finally:
        srv.shutdown()
        srv.server_close()
    assert len(built) == 1


def test_poll_returns_on_pred():
    vals = iter(range(100))
    t0 = time.monotonic()
    assert stacklib.poll(lambda: next(vals), lambda v: v >= 3, 5.0) == 3
    # three 20 ms sleeps, far from the 5 s timeout
    assert time.monotonic() - t0 < 1.0


def test_poll_returns_last_value_at_deadline():
    vals = iter(range(1000))
    t0 = time.monotonic()
    v = stacklib.poll(lambda: next(vals), lambda v: False, 0.2)
    took = time.monotonic() - t0
    assert 0.2 <= took < 1.0, took
    assert v >= 5        # a 20 ms poll, plus a last check at the deadline


class FakeStatsAgent:
    def __init__(self, snaps):
        self.snaps = iter(snaps)
        self.last = {}

    def stats(self):
        self.last = next(self.snaps, self.last)
        return self.last


def test_wait_stat_contract():
    a = FakeStatsAgent([{}, {"x": 0}, {"x": 3}])
    # pred defaults to bool: 0 and a missing key are "not yet"
    assert resp_tap_util.wait_stat(a, "x") == 3
    a = FakeStatsAgent([{"x": 1}, {"x": 2}])
    assert resp_tap_util.wait_stat(a, "x", lambda v: v >= 2) == 2
    # timeout: the last value, None for a key never written
    a = FakeStatsAgent([{"x": 1}])
    assert resp_tap_util.wait_stat(a, "x", lambda v: v > 5,
                                   timeout=0.1) == 1
    a = FakeStatsAgent([{}])
    assert resp_tap_util.wait_stat(a, "x", timeout=0.1) is None


def test_wait_stats_contract():
    a = FakeStatsAgent([{}, {"x": 1}, {"x": 2}])
    # a KeyError in pred counts as "not yet"
    assert resp_tap_util.wait_stats(a, lambda s: s["x"] >= 2) == {"x": 2}
    a = FakeStatsAgent([{}, {"x": 1}])
    # timeout: the last snapshot
    assert resp_tap_util.wait_stats(a, lambda s: s["x"] > 5,
                                    timeout=0.1) == {"x": 1}


def _write_log(tmp_path, text):
    os.makedirs(tmp_path / "logs", exist_ok=True)
    (tmp_path / "logs" / "access.log").write_text(text)


def test_wait_log_waits_for_a_late_line(tmp_path):
    """nginx writes a request's access log line after the response, so
    a client can be done first: wait_log() waits for the line"""
    s = _stack(tmp_path)
    _write_log(tmp_path, "204 cache=-\n")
    t = threading.Timer(0.2, _write_log,
                        (tmp_path, "204 cache=-\n451 cache=hit\n"))
    t.start()
    try:
        assert "cache=hit" in s.wait_log("cache=hit")
        assert s.wait_log(lambda log: log.count("cache") == 2) \
            .endswith("451 cache=hit\n")
    finally:
        t.cancel()


def test_wait_log_returns_the_last_read_at_its_deadline(tmp_path):
    s = _stack(tmp_path)
    _write_log(tmp_path, "204 cache=-\n")
    t0 = time.monotonic()
    assert s.wait_log("cache=hit", timeout=0.2) == "204 cache=-\n"
    assert 0.2 <= time.monotonic() - t0 < 1.0


def test_wait_log_reads_the_named_file(tmp_path):
    s = _stack(tmp_path)
    _write_log(tmp_path, "200 x\n")
    (tmp_path / "logs" / "vars.log").write_text("act=deny\n")
    assert s.wait_log("act=", timeout=0.2, name="vars.log") == "act=deny\n"


def test_request_lines_drop_the_readiness_probe():
    assert stacklib.request_lines("204 act=-\n200 a\n403 b\n") \
        == ["200 a", "403 b"]


# a daemonised fake nginx: the launcher exits, its master (not a child
# of the test, so no zombie stays behind) leads a session and process
# group of its own as nginx's does (setsid), and it and its worker
# ignore SIGQUIT (SIG_IGN is inherited). The master replaces a worker
# that dies, as nginx's does, and logs every worker pid to argv[1].
# argv[2] "quits": the master exits on SIGQUIT, its worker stays
_FAKE_MASTER = r"""
import os, signal, subprocess, sys, time
os.setsid()
signal.signal(signal.SIGQUIT, signal.SIG_IGN)
log = open(sys.argv[1], "a")

def worker():
    w = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    log.write("%d\n" % w.pid)
    log.flush()
    return w

w = worker()
if sys.argv[2] == "quits":
    signal.signal(signal.SIGQUIT, lambda *a: os._exit(0))
print(os.getpid(), w.pid, flush=True)
end = time.monotonic() + 30
while time.monotonic() < end:
    if w.poll() is not None:
        w = worker()
    time.sleep(0.005)
"""


def _fake_nginx(tmp_path, monkeypatch, mode="stays"):
    wlog = tmp_path / "workers.log"
    launcher = subprocess.Popen(
        [sys.executable, "-c", "import subprocess, sys; "
         f"subprocess.Popen([sys.executable, '-c', {_FAKE_MASTER!r}, "
         f"{str(wlog)!r}, {mode!r}])"],
        stdout=subprocess.PIPE)
    try:
        master, worker = (int(x) for x in launcher.stdout.readline().split())
    finally:
        launcher.wait()
        launcher.stdout.close()
    assert stacklib._alive(master) and stacklib._alive(worker)
    assert os.getpgid(master) == master
    s = _stack(tmp_path)
    (tmp_path / "nginx.pid").write_text(f"{master}\n")
    s._track_group()        # as _start_nginx does
    assert s._pgid == master
    with open(s.ready_sock, "w"):
        pass
    monkeypatch.setenv("XNGIN_COVERAGE", "1")
    monkeypatch.setattr(stacklib, "COVERAGE_EXIT_WAIT", 0.3)
    return s, master, worker


def _workers(tmp_path):
    return [int(x) for x in (tmp_path / "workers.log").read_text().split()]


def _kill(*pids):
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _kill_group(master):
    try:
        if os.getpgid(master) == master:
            os.killpg(master, signal.SIGKILL)
    except OSError:
        pass


def test_stop_under_coverage_warns_and_kills_a_master_that_stays(
        tmp_path, monkeypatch):
    """XNGIN_COVERAGE=1: a master still running when stop()'s wait ends
    has not written its counters; stop() kills it and its worker (or
    the orphaned worker would write counters later), waits for both,
    removes the ready socket the killed master leaves behind, and says
    so"""
    s, master, worker = _fake_nginx(tmp_path, monkeypatch)
    real_kill = stacklib._kill_nginx

    def kill_after_replacement(*a):
        # the escalation comes once the replacement runs, however late
        # the master forks it
        stacklib.poll(lambda: _workers(tmp_path), lambda w: len(w) >= 2,
                      10.0)
        return real_kill(*a)
    monkeypatch.setattr(stacklib, "_kill_nginx", kill_after_replacement)
    try:
        # a worker that dies now is replaced as the cleanup runs: the
        # replacement must go too
        _kill(worker)
        with pytest.warns(UserWarning, match="coverage counters are lost"):
            s.stop()
        # stop() itself waited for all of them
        assert not stacklib._alive(master), "master lives"
        workers = _workers(tmp_path)
        assert len(workers) >= 2, workers
        assert not [w for w in workers if stacklib._alive(w)], workers
        assert not [p for p in stacklib._group(master)
                    if stacklib._alive(p)]
        assert not os.path.exists(s.ready_sock)
    finally:
        _kill_group(master)
        _kill(*_workers(tmp_path))


@pytest.mark.parametrize("dead_before_stop", [False, True])
def test_stop_under_coverage_waits_for_a_worker_its_master_left(
        tmp_path, monkeypatch, dead_before_stop):
    """XNGIN_COVERAGE=1: a master that exits (on SIGQUIT, or before
    stop() with its pid file left) while its worker still runs: stop()
    waits for the worker too (its process group, recorded at the start)
    and kills it at the deadline"""
    s, master, worker = _fake_nginx(tmp_path, monkeypatch, mode="quits")
    try:
        if dead_before_stop:
            _kill(master)
            assert stacklib.wait_gone([master], 5.0)
        with pytest.warns(UserWarning, match="coverage counters are lost"):
            s.stop()
        assert not stacklib._alive(master), "master lives"
        assert not stacklib._alive(worker), "worker lives"
        assert not [p for p in stacklib._group(master)
                    if stacklib._alive(p)]
        assert not os.path.exists(s.ready_sock)
    finally:
        _kill(worker, *_workers(tmp_path))


def test_stop_under_coverage_cleans_up_before_a_warning_raises(
        tmp_path, monkeypatch):
    """warnings as errors: the warning raises out of stop() only after
    the kill, the wait and the socket cleanup"""
    s, master, worker = _fake_nginx(tmp_path, monkeypatch)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            with pytest.raises(UserWarning,
                               match="coverage counters are lost"):
                s.stop()
        assert not stacklib._alive(master), "master lives"
        assert not stacklib._alive(worker), "worker lives"
        assert not os.path.exists(s.ready_sock)
    finally:
        _kill_group(master)


def test_stop_under_coverage_fails_on_a_process_that_survives_sigkill(
        tmp_path, monkeypatch):
    """a process still there after SIGKILL and the wait is an error
    naming it, raised after the socket cleanup"""
    s, master, worker = _fake_nginx(tmp_path, monkeypatch)
    real_alive = stacklib._alive
    monkeypatch.setattr(stacklib, "_alive",
                        lambda pid: pid == worker or real_alive(pid))
    monkeypatch.setattr(stacklib, "KILL_WAIT", 0.3)
    try:
        with pytest.raises(RuntimeError,
                           match=rf"\[{worker}\] still run .*SIGKILL"):
            s.stop()
        monkeypatch.undo()      # the real _alive: both were killed
        assert stacklib.wait_gone([master, worker], timeout=5.0)
        assert not os.path.exists(s.ready_sock)
    finally:
        _kill_group(master)


def test_session_end_waits_for_a_stopped_nginx(tmp_path, monkeypatch):
    """without XNGIN_COVERAGE, stop() sends SIGQUIT and goes on; the
    session end waits for that master (its exit-time sanitizer reports
    land before the CI scan)"""
    monkeypatch.delenv("XNGIN_COVERAGE", raising=False)
    monkeypatch.setattr(stacklib, "_stopping", [])
    master = subprocess.Popen([sys.executable, "-c",
                               "import signal, sys, time\n"
                               "signal.signal(signal.SIGQUIT, lambda *a: "
                               "(time.sleep(0.5), sys.exit(0)))\n"
                               "print(flush=True); time.sleep(30)"],
                              stdout=subprocess.PIPE)
    try:
        master.stdout.readline()        # the handler is set
        s = _stack(tmp_path)
        (tmp_path / "nginx.pid").write_text(f"{master.pid}\n")
        t0 = time.monotonic()
        s.stop()
        assert time.monotonic() - t0 < 0.3
        assert stacklib._stopping == [(master.pid, None)]
        assert stacklib.wait_stopped_nginx(timeout=5.0) == ([], [])
        assert not stacklib._alive(master.pid)
        assert stacklib._stopping == []
    finally:
        master.kill()
        master.wait()
        master.stdout.close()


def test_session_end_wait_is_bounded_and_kills(monkeypatch):
    """a master still running at the deadline is reported and killed"""
    p = subprocess.Popen([sys.executable, "-c", "import time; "
                          "time.sleep(30)"])
    monkeypatch.setattr(stacklib, "_stopping", [(p.pid, None)])
    try:
        t0 = time.monotonic()
        assert stacklib.wait_stopped_nginx(timeout=0.3) == ([p.pid], [])
        assert time.monotonic() - t0 < 1.5
        assert p.wait(timeout=5) == -signal.SIGKILL
    finally:
        p.kill()
        p.wait()


def test_session_end_kills_a_worker_its_master_left(tmp_path,
                                                    monkeypatch):
    """the session-end wait covers the whole process group: a worker
    whose master exited is waited for, then killed"""
    monkeypatch.delenv("XNGIN_COVERAGE", raising=False)
    monkeypatch.setattr(stacklib, "_stopping", [])
    s, master, worker = _fake_nginx(tmp_path, monkeypatch, mode="quits")
    monkeypatch.delenv("XNGIN_COVERAGE")
    try:
        s.stop()
        assert stacklib.wait_gone([master], 5.0)
        assert stacklib._stopping == [(master, master)]
        assert stacklib.wait_stopped_nginx(timeout=0.3) == ([master], [])
        assert not stacklib._alive(worker), "worker lives"
    finally:
        _kill(worker, *_workers(tmp_path))


# a cases-style session: the real cases conftest, one test that leaves
# a "master" for the session end to wait for, which exits within the
# wait or outlives it
_SESSION_CONFTEST = """
import importlib.util, sys
sys.path.insert(0, {harness!r})
spec = importlib.util.spec_from_file_location("cases_conftest", {real!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
pytest_sessionfinish = mod.pytest_sessionfinish
pytest_testnodedown = mod.pytest_testnodedown
stack = mod.stack
"""

_SESSION_TEST = """
import subprocess, sys
import stacklib

def test_leaves_a_master():
    stacklib.COVERAGE_EXIT_WAIT = 0.5
    p = subprocess.Popen([sys.executable, "-c",
                          "import time; time.sleep({life})"],
                         start_new_session=True)
    with open({pidlog!r}, "a") as f:
        f.write("%d\\n" % p.pid)
    stacklib._stopping.append((p.pid, p.pid))
"""


@pytest.mark.parametrize("xdist", [False, True], ids=["serial", "xdist"])
@pytest.mark.parametrize("stays", [False, True], ids=["exits", "stays"])
def test_session_end_fails_the_run_on_a_surviving_nginx(tmp_path, xdist,
                                                        stays):
    """pytest's exit status: an nginx still running at the session-end
    deadline fails the run (also when an xdist worker had it), one that
    exits in time does not"""
    harness = os.path.dirname(os.path.abspath(stacklib.__file__))
    real = os.path.join(os.path.dirname(harness), "cases", "conftest.py")
    pidlog = tmp_path / "pids"
    (tmp_path / "conftest.py").write_text(
        _SESSION_CONFTEST.format(harness=harness, real=real))
    (tmp_path / "test_one.py").write_text(_SESSION_TEST.format(
        life=30 if stays else 0.1, pidlog=str(pidlog)))
    argv = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
            "--rootdir", str(tmp_path), str(tmp_path / "test_one.py")]
    if xdist:
        pytest.importorskip("xdist")
        argv += ["-n", "1"]
    else:
        argv += ["-p", "no:xdist"]
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PYTEST_")}
    try:
        r = subprocess.run(argv, cwd=tmp_path, capture_output=True,
                           text=True, timeout=60, env=env)
        out = r.stdout + r.stderr
        assert "1 passed" in out, out
        if stays:
            assert r.returncode == pytest.ExitCode.TESTS_FAILED, out
            assert "still ran" in out or "outlived" in out, out
        else:
            assert r.returncode == 0, out
        # killed, or exited: the inner session waited (a killed one may
        # still be on its way to the reaper)
        pids = [int(p) for p in pidlog.read_text().split()]
        assert stacklib.wait_gone(pids, 5.0), (pids, out)
    finally:
        if pidlog.exists():
            _kill(*map(int, pidlog.read_text().split()))


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="no /proc")
def test_alive_takes_a_zombie_for_gone():
    """an exited process nobody reaped yet (a PID 1 that never reaps
    a daemon's master) has exited: no wait on it until the timeout"""
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    try:
        def state():
            with open(f"/proc/{p.pid}/stat") as f:
                st = f.read()
            return st[st.rindex(")") + 2]
        assert stacklib.poll(state, lambda st: st == "Z", 5.0) == "Z"
        assert not stacklib._alive(p.pid)
        t0 = time.monotonic()
        assert stacklib.wait_gone([p.pid], timeout=2.0)
        assert time.monotonic() - t0 < 0.5
    finally:
        p.wait()
    assert stacklib._alive(os.getpid())
