import os
import sys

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
