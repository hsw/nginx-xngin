"""client_body_in_file_only: an in-cap body is never sent to the agent.

With client_body_in_file_only on, the body sits in a file buffer and
send_body skips in-file buffers (req.c:567): the NOTIFY carries
body-truncated with no BODY frames, although the body is under
xngin_body_max. The stub agent ignores body-truncated, so a body rule
never matches. Fixed: the body reaches the agent (403 here), or the
request is refused as uninspectable. A single step is inspected; a
two-step chain is not.
"""

import os
import shutil
import subprocess
import time

import pytest

RULES = {"default": {"action": "allow"}, "rules": [
    {"match": {"uri_contains": "/post", "body_contains": "union select"},
     "verdict": {"action": "deny", "status": 403}}]}


@pytest.mark.parametrize("steps", [1, 2])
def test_body_in_file_only_is_inspected(stack, steps):
    chain = "xngin_group waf; " * (steps - 1)   # stack adds the first
    s = stack(agents_rules=[RULES],
              loc_extra=f"{chain}xngin_body_inspect on; xngin_body_max 64k; "
                        "client_body_in_file_only on;").start()
    st, _, _ = s.request("/post", method="POST",
                         data=b"a=" + b"x" * 4000 + b"&q=1 union select pw",
                         headers={"content-type": "text/plain"})
    assert st == 403


# pread64 on a client_body_temp file, as XNGIN_SHORT_READ says: "half"
# returns at most half of what was asked, "eof" returns 0 (a truncated
# file); everything else goes through
SHORT_READ_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static int
body_file(int fd)
{
    char     link[64], path[4096];
    ssize_t  n;

    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    n = readlink(link, path, sizeof(path) - 1);
    if (n <= 0) {
        return 0;
    }
    path[n] = '\0';
    return strstr(path, "client_body_temp") != NULL;
}

/* read at load: nginx workers run with an environment of their own */
static int  mode;   /* 0 off, 1 half, 2 eof */

__attribute__((constructor)) static void
init(void)
{
    const char *v = getenv("XNGIN_SHORT_READ");

    if (v != NULL) {
        mode = strcmp(v, "eof") == 0 ? 2 : 1;
    }
}

static ssize_t
short_read(const char *sym, int fd, void *buf, size_t len, off_t off)
{
    ssize_t  (*real)(int, void *, size_t, off_t);

    real = (ssize_t (*)(int, void *, size_t, off_t)) dlsym(RTLD_NEXT, sym);
    if (mode && body_file(fd)) {
        if (mode == 2) {
            return 0;
        }
        if (len > 1) {
            len /= 2;
        }
    }
    return real(fd, buf, len, off);
}

ssize_t pread64(int fd, void *buf, size_t len, off_t off)
{
    return short_read("pread64", fd, buf, len, off);
}

ssize_t pread(int fd, void *buf, size_t len, off_t off)
{
    return short_read("pread", fd, buf, len, off);
}
"""


def _short_read_env(tmp_path, mode):
    """nginx_env that loads the short-read shim; skips without a C
    compiler"""
    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        pytest.skip("no C compiler for the short-read shim")
    src, so = tmp_path / "short_read.c", tmp_path / "short_read.so"
    src.write_text(SHORT_READ_C)
    out = subprocess.run([cc, "-shared", "-fPIC", "-o", str(so), str(src),
                          "-ldl"], capture_output=True, text=True,
                         timeout=60)
    if out.returncode != 0:
        pytest.skip("short-read shim not built: " + out.stderr[-300:])
    asan = os.environ.get("ASAN_OPTIONS", "")
    # a sanitizer build wants its runtime first in the library list
    return {"LD_PRELOAD": str(so), "XNGIN_SHORT_READ": mode,
            "ASAN_OPTIONS": (asan + ":" if asan else "")
            + "verify_asan_link_order=0"}


def test_body_in_file_short_reads_still_inspected(stack, tmp_path):
    """A two-step chain sends a file-backed body from the temp file.
    Every read returns at most half of what was asked: the module reads
    on until the body is in, and the agent gets all of it (the rule
    matches its tail) without waiting out xngin_timeout."""
    s = stack(agents_rules=[RULES], timeout="3s",
              loc_extra="xngin_group waf; xngin_body_inspect on; "
                        "xngin_body_max 64k; client_body_in_file_only on;",
              nginx_env=_short_read_env(tmp_path, "half")).start()
    t0 = time.time()
    st, _, _ = s.request("/post", method="POST",
                         data=b"a=" + b"x" * 4000 + b"&q=1 union select pw",
                         headers={"content-type": "text/plain"})
    assert st == 403
    assert time.time() - t0 < 2.0
    stats = s.agents[0].fresh_stats()
    assert stats.get("aborts", 0) == 0, stats
    assert stats.get("req_last", 0) == 1, stats


def test_body_in_file_read_eof_fails_at_once(stack, tmp_path):
    """The temp file ends before the body does (a read returns 0): the
    announced stream is aborted and xngin_fail applies at once (close:
    503), not after xngin_timeout."""
    s = stack(agents_rules=[RULES], timeout="3s",
              loc_extra="xngin_group waf; xngin_body_inspect on; "
                        "xngin_body_max 64k; client_body_in_file_only on;",
              nginx_env=_short_read_env(tmp_path, "eof")).start()
    t0 = time.time()
    st, _, _ = s.request("/post", method="POST",
                         data=b"a=" + b"x" * 4000 + b"&q=1 union select pw",
                         headers={"content-type": "text/plain"})
    assert st == 503
    assert time.time() - t0 < 2.0
    stats = s.agents[0].fresh_stats()
    assert stats.get("notifies", 0) == 1, stats
    assert stats.get("aborts", 0) == 1, stats
    assert stats.get("req_last", 0) == 0, stats
