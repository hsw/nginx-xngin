import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import stacklib  # noqa: E402
from stacklib import Stack  # noqa: E402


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
