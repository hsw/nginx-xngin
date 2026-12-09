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
import sys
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


# pread64 on a file under XNGIN_SHORT_READ_DIR (the test's pinned
# client_body_temp_path), as XNGIN_SHORT_READ says: "half" returns at
# most half of what was asked, "eof" returns 0 (a truncated file);
# everything else goes through.  XNGIN_SHORT_READ_LOG gets an "L" line
# when the shim loads and an "R" line per read it changes, so a test can
# tell a shim that never applied from one that missed the body file
SHORT_READ_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* read at load: nginx workers run with an environment of their own */
static int   mode;   /* 0 off, 1 half, 2 eof */
static char  dir[4096], log_path[4096];

static void
note(const char *line)
{
    int  fd;

    if (log_path[0] == '\0') {
        return;
    }
    fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd != -1) {
        (void) write(fd, line, strlen(line));
        close(fd);
    }
}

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
    return dir[0] != '\0' && strncmp(path, dir, strlen(dir)) == 0;
}

__attribute__((constructor)) static void
init(void)
{
    const char *v = getenv("XNGIN_SHORT_READ");
    const char *d = getenv("XNGIN_SHORT_READ_DIR");
    const char *l = getenv("XNGIN_SHORT_READ_LOG");

    if (v != NULL) {
        mode = strcmp(v, "eof") == 0 ? 2 : 1;
    }
    if (d != NULL) {
        snprintf(dir, sizeof(dir), "%s/", d);
    }
    if (l != NULL) {
        snprintf(log_path, sizeof(log_path), "%s", l);
    }
    note("L\n");
}

static ssize_t
short_read(const char *sym, int fd, void *buf, size_t len, off_t off)
{
    ssize_t  (*real)(int, void *, size_t, off_t);

    real = (ssize_t (*)(int, void *, size_t, off_t)) dlsym(RTLD_NEXT, sym);
    if (mode && body_file(fd)) {
        note("R\n");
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


def _short_read_stack(stack, tmp_path, mode):
    """A two-step client_body_in_file_only stack whose nginx loads the
    short-read shim, with client_body_temp_path pinned to the directory
    the shim matches.  Skips where the shim cannot apply: not Linux (no
    LD_PRELOAD, no /proc/self/fd), no C compiler, or no load marker from
    the started nginx.  Returns (stack, log path)"""
    if not sys.platform.startswith("linux") \
            or not os.path.isdir("/proc/self/fd"):
        pytest.skip("short-read shim needs Linux LD_PRELOAD and /proc")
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
    body_dir = tmp_path / "body_temp"
    body_dir.mkdir()
    log = tmp_path / "short_read.log"
    asan = os.environ.get("ASAN_OPTIONS", "")
    # a sanitizer build wants its runtime first in the library list
    env = {"LD_PRELOAD": str(so), "XNGIN_SHORT_READ": mode,
           "XNGIN_SHORT_READ_DIR": os.path.realpath(body_dir),
           "XNGIN_SHORT_READ_LOG": str(log),
           "ASAN_OPTIONS": (asan + ":" if asan else "")
           + "verify_asan_link_order=0"}
    s = stack(agents_rules=[RULES], timeout="3s",
              loc_extra="xngin_group waf; xngin_body_inspect on; "
                        "xngin_body_max 64k; client_body_in_file_only on; "
                        f"client_body_temp_path {body_dir};",
              nginx_env=env).start()
    if not log.exists() or "L" not in log.read_text().split():
        pytest.skip("short-read shim not loaded into nginx")
    return s, log


def _intercepted(log):
    return log.read_text().split().count("R")


def test_body_in_file_short_reads_still_inspected(stack, tmp_path):
    """A two-step chain sends a file-backed body from the temp file.
    Every read returns at most half of what was asked: the module reads
    on until the body is in, and the agent gets all of it (the rule
    matches its tail) without waiting out xngin_timeout."""
    s, log = _short_read_stack(stack, tmp_path, "half")
    t0 = time.time()
    st, _, _ = s.request("/post", method="POST",
                         data=b"a=" + b"x" * 4000 + b"&q=1 union select pw",
                         headers={"content-type": "text/plain"})
    assert st == 403
    assert time.time() - t0 < 2.0
    # more than one read of the body file: the loop ran
    assert _intercepted(log) >= 2, log.read_text()
    stats = s.agents[0].fresh_stats()
    assert stats.get("aborts", 0) == 0, stats
    assert stats.get("req_last", 0) == 1, stats


def test_body_in_file_read_eof_fails_at_once(stack, tmp_path):
    """The temp file ends before the body does (a read returns 0): the
    announced stream is aborted and xngin_fail applies at once (close:
    503), not after xngin_timeout."""
    s, log = _short_read_stack(stack, tmp_path, "eof")
    t0 = time.time()
    st, _, _ = s.request("/post", method="POST",
                         data=b"a=" + b"x" * 4000 + b"&q=1 union select pw",
                         headers={"content-type": "text/plain"})
    assert st == 503
    assert time.time() - t0 < 2.0
    assert _intercepted(log) >= 1, log.read_text()
    assert "xngin: request body file" in s.error_log()
    stats = s.agents[0].fresh_stats()
    assert stats.get("notifies", 0) == 1, stats
    assert stats.get("aborts", 0) == 1, stats
    assert stats.get("req_last", 0) == 0, stats
