import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "harness"))

import stacklib  # noqa: E402
from stacklib import Stack  # noqa: E402


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "serial: needs the host to itself or tests the serial-only path; "
        "a parallel run deselects it (-n 4 -m 'not serial') and runs it "
        "in a serial step (-m serial)")


def pytest_sessionfinish(session):
    # nginx writes sanitizer reports as it exits: the CI scan after
    # pytest must not run while the last stacks still shut down
    left = stacklib.wait_stopped_nginx()
    if left:
        sys.stderr.write(f"nginx masters {left} still run "
                         f"{stacklib.COVERAGE_EXIT_WAIT} s after stop()\n")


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
