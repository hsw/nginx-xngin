"""h3client's assumptions, without nginx: which builds run QUIC on
nginx's OpenSSL compatibility layer, that glibc overwrites freed memory
under FILL_FREED, and that a missing requirement can be made an error."""

import os
import platform
import subprocess
import sys

import pytest

import h3client
import stacklib


@pytest.mark.parametrize("version, built_with, compat", [
    ("nginx/1.31.8", "OpenSSL 3.5.5 27 Jan 2026", False),
    ("nginx/1.31.8", "OpenSSL 3.5.1 1 Jul 2025", False),
    ("nginx/1.31.8", "OpenSSL 3.5.0 8 Apr 2025", True),
    ("nginx/1.31.8", "OpenSSL 3.0.15 3 Sep 2024", True),
    ("nginx/1.29.1", "OpenSSL 3.5.1 1 Jul 2025", False),
    ("nginx/1.29.0", "OpenSSL 3.5.1 1 Jul 2025", True),
    ("nginx/1.28.0", "OpenSSL 3.5.5 27 Jan 2026", True),
    ("nginx/1.29.0", "OpenSSL 1.1.1 (compatible; AWS-LC 5.15.0)", False),
    ("nginx/1.29.0", "OpenSSL 1.1.1 (compatible; BoringSSL)", False),
    ("nginx/1.29.0", "OpenSSL 3.1.7+quic 3 Sep 2024", False),
    ("nginx/1.29.0", "LibreSSL 3.9.2", False),
    ("freenginx/1.31.6", "OpenSSL 3.5.5 27 Jan 2026", True),
    ("freenginx/1.31.6", "OpenSSL 1.1.1 (compatible; BoringSSL)", False),
])
def test_quic_compat(version, built_with, compat):
    v = f"nginx version: {version}\nbuilt with {built_with}\n"
    assert stacklib.quic_compat(v) is compat


@pytest.mark.parametrize("angie, base, compat", [
    ("1.12.6", "1.31.2", False), ("1.10.0", "1.27.5", True)])
def test_quic_compat_angie(angie, base, compat):
    """Angie also prints the nginx version it is based on"""
    v = (f"Angie version: Angie/{angie}\nnginx version: nginx/{base}\n"
         "built with OpenSSL 3.5.5 27 Jan 2026\n")
    assert stacklib.quic_compat(v) is compat


# how much of a freed block still holds what was written to it. Its
# first bytes are the allocator's list pointers in any case; the second
# block keeps the first from merging with the free memory behind it
FREED = """
import ctypes
libc = ctypes.CDLL(None)
libc.malloc.restype = ctypes.c_void_p
libc.free.argtypes = [ctypes.c_void_p]
n = 512
p, guard = libc.malloc(n), libc.malloc(n)
ctypes.memset(p, 0x11, n)
libc.free(p)
print(ctypes.string_at(p + 64, n - 64).count(0x11))
"""


@pytest.mark.skipif(platform.libc_ver()[0] != "glibc", reason="needs glibc")
def test_fill_freed_overwrites_freed_memory():
    """without the fill the tests that read freed memory see the old
    bytes and pass"""
    out = subprocess.run([sys.executable, "-c", FREED], check=True,
                         env={**os.environ, **h3client.FILL_FREED},
                         capture_output=True, text=True).stdout
    assert int(out) == 0


@pytest.mark.parametrize("require, ok, skips", [
    (None, False, True), (None, True, False), ("1", False, False)])
def test_skip_unless(monkeypatch, require, ok, skips):
    if require is None:
        monkeypatch.delenv("XNGIN_REQUIRE_H3_MODULES", raising=False)
    else:
        monkeypatch.setenv("XNGIN_REQUIRE_H3_MODULES", require)
    assert h3client.skip_unless(ok, "why").args == (skips,)
