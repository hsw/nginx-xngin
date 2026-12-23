import glob
import hashlib
import os
import re
import shutil
import stat
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "harness"))

import stacklib  # noqa: E402
from dnsstub import DnsStub  # noqa: E402
from stacklib import Stack  # noqa: E402


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "serial: needs the host to itself or tests the serial-only path; "
        "a parallel run deselects it (-n 4 -m 'not serial') and runs it "
        "in a serial step (-m serial)")


# XNGIN_FAILED_LOGS=<dir>: a failed test's tmp_path files (error.log,
# agent and backend logs, nginx.conf, stats) are copied to
# <dir>/<test id>-<hash>/, so CI can upload what a flake left behind
# (tmp_path lives in the runner's /tmp and is gone with it). The copy
# runs after teardown, once the stacks stopped and wrote their last
# lines; failed.txt names the failed phases. nginx's *_temp dirs,
# sockets and files over FAILED_LOG_MAX are skipped, and no error of
# the copy reaches the test report
FAILED_LOGS = os.environ.get("XNGIN_FAILED_LOGS")
FAILED_LOG_MAX = 4 << 20
FAILED_LOG_WAIT = 3.0
_failed_phases = pytest.StashKey()
_started = pytest.StashKey()

# when this process stood still, too: a stub's log that says the same
# for the same time ("stub: stood still") means the whole host paused,
# without it only the stub was late
STALL_TICK = 0.05
STALL_MIN = 0.5
_stalls = []


def _watch_stalls():
    while True:
        t0 = time.monotonic()
        time.sleep(STALL_TICK)
        end = time.monotonic()
        late = end - t0 - STALL_TICK
        if late > STALL_MIN:
            _stalls.append((end, f"{late:.1f} s until "
                                 f"{time.strftime('%H:%M:%S')}"))


if FAILED_LOGS:
    threading.Thread(target=_watch_stalls, daemon=True).start()


def _save_failed_logs(item, phases, since):
    src = item.funcargs.get("tmp_path")
    if src is None or not os.path.isdir(src):
        return
    tag = hashlib.sha1(item.nodeid.encode()).hexdigest()[:8]
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", item.nodeid)[:160]
    dst = os.path.join(FAILED_LOGS, f"{name}-{tag}")
    os.makedirs(dst, exist_ok=True)
    # stop() sends nginx SIGQUIT without waiting (but in a coverage
    # run): give its shutdown lines time to land; the master removes
    # nginx.pid as it exits
    deadline = time.monotonic() + FAILED_LOG_WAIT
    pidfiles = glob.glob(os.path.join(src, "**", "nginx.pid"),
                         recursive=True)
    while any(map(os.path.exists, pidfiles)):
        if time.monotonic() > deadline:
            break
        time.sleep(0.05)
    running = [os.path.relpath(p, src) for p in pidfiles
               if os.path.exists(p)]
    with open(os.path.join(dst, "failed.txt"), "w") as f:
        f.write(f"{item.nodeid}\nfailed in: {' '.join(phases)}\n")
        if running:
            f.write(f"nginx still running at the copy: {running}\n")
        for end, what in list(_stalls):
            if end >= since:
                f.write(f"the test process stood still for {what}\n")
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if not d.endswith("_temp")]
        for fn in files:
            p = os.path.join(root, fn)
            try:
                st = os.lstat(p)
                if (not stat.S_ISREG(st.st_mode)
                        or st.st_size > FAILED_LOG_MAX):
                    continue
                out = os.path.join(dst, os.path.relpath(p, src))
                os.makedirs(os.path.dirname(out), exist_ok=True)
                shutil.copyfile(p, out)
            except OSError:
                continue


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    if not FAILED_LOGS:
        return
    rep = outcome.get_result()
    failed = item.stash.setdefault(_failed_phases, [])
    since = item.stash.setdefault(_started, time.monotonic()
                                  - call.duration)
    if rep.failed:
        failed.append(rep.when)
    if rep.when == "teardown" and failed:
        try:
            _save_failed_logs(item, failed, since)
        except Exception as e:  # never turn a failure into INTERNALERROR
            sys.stderr.write(f"XNGIN_FAILED_LOGS: {item.nodeid}: {e!r}\n")


# masters an xdist worker reported still running at its session end
# (the controller's view: the workers stop the stacks)
_left_on_workers = []


@pytest.hookimpl(optionalhook=True)
def pytest_testnodedown(node, error):
    _left_on_workers.extend(
        getattr(node, "workeroutput", {}).get("xngin_nginx_left", []))


def pytest_sessionfinish(session):
    # nginx writes sanitizer reports as it exits: the CI scan after
    # pytest must not run while the last stacks still shut down. One
    # still running at the deadline is killed (with its workers) and
    # fails the session: its reports may be cut short or come late
    left, survivors = stacklib.wait_stopped_nginx()
    if left:
        sys.stderr.write(
            f"nginx masters {left} still ran {stacklib.COVERAGE_EXIT_WAIT}"
            f" s after stop(): killed"
            + (f", {survivors} survive SIGKILL" if survivors else "")
            + "\n")
        workeroutput = getattr(session.config, "workeroutput", None)
        if workeroutput is not None:
            # a worker's exit status never reaches the controller
            workeroutput["xngin_nginx_left"] = left
    if left or _left_on_workers:
        if _left_on_workers:
            sys.stderr.write(f"nginx masters {_left_on_workers} outlived "
                             "stop() on xdist workers\n")
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture(autouse=True)
def _release_ports():
    """the ports free_port() held for a test go back once its
    fixtures (stacks first) are torn down: autouse, so set up
    before them and torn down after"""
    yield
    stacklib.release_ports()


@pytest.fixture
def stack(tmp_path):
    stacks = []

    def make(**kw):
        s = Stack(str(tmp_path), **kw)
        stacks.append(s)
        return s

    yield make
    # every stack stops even when one stop() raises (a coverage
    # warning under -W error); the first error is raised after
    errors = []
    for s in stacks:
        try:
            s.stop()
        except Exception as e:
            errors.append(e)
    if errors:
        raise errors[0]


@pytest.fixture
def dns_stub():
    """DnsStub(answer) factory: every stub it made stops at teardown"""
    stubs = []

    def make(answer):
        d = DnsStub(answer)
        stubs.append(d)
        return d

    yield make
    for d in stubs:
        d.close()
