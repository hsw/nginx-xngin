"""Helpers for the async response tap tests: a scriptable HTTP/1.1
backend (Content-Length, chunked or close-delimited bodies, optional
mid-body stall/close), stub-stats polling, the /status group view, how
many file bytes the nginx worker read, its CPU time and resident memory
(and whether ASan makes the latter useless), and a strict parser of the
Prometheus text format."""

import functools
import hashlib
import json
import os
import re
import select
import socket
import subprocess
import threading
import time

import pytest

import stacklib

# BODY payload per frame: an agent's 16 KiB max frame (the stub's, and
# the SDK's default) less the frame header
FRAME = 16384 - 32


def type_map(*types, var="$listed"):
    """a map (for http{}) that a response line can use as `if=$listed`:
    1 for a response of one of the media types, 0 for any other type
    and for a response without a Content-Type"""
    return (f"map $xngin_response_media_type {var} {{ volatile; default 0; "
            + " ".join(f'"{t}" 1;' for t in types) + " }\n")


class Backend:
    """routes: {path: dict(status=200, headers={...}, body=b"...",
    mode="cl"|"chunked"|"close", chunk=4096, head_delay=0.0, delay=0.0,
    pace=0.0, cut=None)}.  The body goes out in `chunk`-byte writes.
    `cut`: close the connection after that many body bytes (premature
    close). `head_delay`: sleep before the status line. `delay`: sleep
    before the body. `pace`: sleep after every chunk. `gate`: (n,
    threading.Event): send the head and the first n body bytes in one
    write, then wait for the event (at most 10 s) before the rest.
    `head_gate`: threading.Event to wait for (at most 10 s) before the
    status line.
    Unknown path -> 404.  `done` lists the paths whose reply went out
    in full; `closed` the paths whose peer closed the connection while
    their reply waited on its `gate`."""

    def __init__(self, routes):
        self.routes = routes
        self.hits = []
        self.req_headers = []     # per hit, lower-case header dict
        self.done = []            # paths whose whole reply was sent
        self.closed = []          # paths whose peer closed during a gate
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,),
                             daemon=True).start()

    def _read_req(self, c, buf):
        while b"\r\n\r\n" not in buf:
            d = c.recv(65536)
            if not d:
                return None, b""
            buf += d
        head, rest = buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        hdrs = {}
        for l in lines[1:]:
            k, v = l.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
        n = int(hdrs.get("content-length", "0"))
        while len(rest) < n:
            d = c.recv(65536)
            if not d:
                break
            rest += d
        return (method, path, hdrs, rest[:n]), rest[n:]

    def _serve(self, c):
        buf = b""
        try:
            c.settimeout(10)
            while True:
                req, buf = self._read_req(c, buf)
                if req is None:
                    return
                method, path, hdrs, body = req
                self.hits.append((method, path, body))
                self.req_headers.append(hdrs)
                rt = self.routes.get(path.split("?")[0])
                if rt is None:
                    c.sendall(b"HTTP/1.1 404 Not Found\r\n"
                              b"Content-Length: 0\r\n\r\n")
                    continue
                ok = self._reply(c, method, path, rt)
                if rt.get("cut") is None:
                    self.done.append(path)
                if not ok:
                    return
        except OSError:
            pass
        finally:
            c.close()

    def _gate_wait(self, c, ev, path, limit=10):
        """ev.wait(limit), noting in `closed` a peer that closes the
        connection meanwhile"""
        end = time.time() + limit
        watch = True
        while not ev.wait(0.02) and time.time() < end:
            if not watch or not select.select([c], [], [], 0)[0]:
                continue
            watch = False
            try:
                eof = c.recv(1, socket.MSG_PEEK) == b""
            except OSError:
                eof = True
            if eof:
                self.closed.append(path)

    def _reply(self, c, method, path, rt):
        if rt.get("head_delay"):
            time.sleep(rt["head_delay"])
        if rt.get("head_gate"):
            rt["head_gate"].wait(10)
        status = rt.get("status", 200)
        body = rt.get("body", b"")
        mode = rt.get("mode", "cl")
        head = [f"HTTP/1.1 {status} X"]
        for k, v in rt.get("headers", {}).items():
            head.append(f"{k}: {v}")
        if mode == "cl":
            head.append(f"Content-Length: {len(body)}")
        elif mode == "chunked":
            head.append("Transfer-Encoding: chunked")
        else:
            head.append("Connection: close")
        head = ("\r\n".join(head) + "\r\n\r\n").encode("latin-1")
        if method == "HEAD" or status in (204, 304):
            c.sendall(head)
            return mode != "close"
        cut = rt.get("cut")
        data = body if cut is None else body[:cut]
        start = 0
        if rt.get("gate"):
            start, ev = rt["gate"]
            first = data[:start]
            if mode == "chunked":
                first = b"%x\r\n" % len(first) + first + b"\r\n"
            c.sendall(head + first)
            self._gate_wait(c, ev, path, rt.get("gate_max", 10))
        else:
            c.sendall(head)
        if rt.get("delay"):
            time.sleep(rt["delay"])
        step = rt.get("chunk", 4096)
        for i in range(start, len(data), step):
            part = data[i:i + step]
            if mode == "chunked":
                c.sendall(b"%x\r\n" % len(part) + part + b"\r\n")
            else:
                c.sendall(part)
            if rt.get("pace"):
                time.sleep(rt["pace"])
        if cut is not None:
            return False
        if mode == "chunked":
            c.sendall(b"0\r\n\r\n")
        return mode != "close"

    def close(self):
        # close() alone does not wake the accept() thread on Linux
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


def wait_stats(agent, pred, timeout=8.0):
    """poll stub stats until pred(stats) is true; returns the last stats.
    The default ends before a Backend gate opens by itself (10 s)"""
    def ok(st):
        try:
            return pred(st)
        except (KeyError, TypeError, IndexError):
            return False
    return stacklib.poll(agent.stats, ok, timeout)


def wait_stat(agent, key, pred=bool, timeout=8.0):
    """poll stub stats until pred(stats.get(key)) is true; returns that
    value, or the last one at `timeout` (None while the key is missing)"""
    return stacklib.poll(lambda: agent.stats().get(key), pred, timeout)


def res_streams(agent, uri_part=None):
    st = agent.stats()
    assert st, "stub stats unreadable"    # {} would pass absence checks
    out = st["res_streams"]
    if uri_part is not None:
        out = [x for x in out if uri_part in (x.get("uri") or "")]
    return out


def wait_notify(s, uri):
    """the agent has the response NOTIFY for uri"""
    st = wait_stats(s.agents[0], lambda x: any(
        uri in (r.get("uri") or "") for r in x["res_streams"]))
    assert any(uri in (r.get("uri") or "") for r in st["res_streams"]), \
        f"no NOTIFY for {uri}"


def brief(rs):
    """streams in one line for an assertion message (pytest shortens a
    long dict)"""
    return "; ".join(f"{r.get('uri')} {r.get('status')} len={r['len']}"
                     + "".join(f" {k}" for k in ("last", "trunc", "aborted")
                               if r[k])
                     for r in rs)


def check_tap(rs, body, cap):
    """one stream that carries body up to the cap and ended LAST (with
    TRUNCATED only when the body is over the cap)"""
    assert len(rs) == 1, brief(rs)
    r = rs[0]
    n = min(cap, len(body))
    assert r["last"] and not r["aborted"], brief(rs)
    assert r["len"] == n, (n, brief(rs))
    assert r["trunc"] == (len(body) > cap), brief(rs)
    assert r["sha"] == sha(body[:n]), brief(rs)


def no_alerts(s, crit=False):
    """the stack's error log has no [alert] and no [emerg] (a worker
    that died on a signal is logged at [alert]); with *crit*, no [crit]
    either (a test whose agent or upstream is meant to be unreachable
    gets [crit] connect errors)"""
    bad = ("[alert]", "[emerg]", "exited on signal") + \
        (("[crit]",) if crit else ())
    lines = [ln for ln in s.error_log().splitlines()
             if any(b in ln for b in bad)]
    assert not lines, lines


# the engine closed an agent conn: no memory to queue a stream's ABORT,
# or to keep a frame whose request ended (conn_reset)
CONN_RESET = "conn reset: no memory for its send queue"


def conn_streams(s, name="waf"):
    """the open stream count of each conn of the group's first agent"""
    return [c["streams"] for c in group_stat(s, name)["agents"][0]["conns"]]


def down_logged(s, status):
    """the access log has a request answered `status` whose step
    failed as down"""
    pat = re.compile(rf"^{status} .* err=down ", re.M)
    log = s.wait_log(lambda t: pat.search(t) is not None)
    assert pat.search(log), log[-600:]


def raw_get(port, path, method="GET", headers=None, timeout=5):
    """one request on a fresh connection; returns (status, headers,
    body, elapsed) — reads a Content-Length or close-delimited body"""
    t0 = time.time()
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    h = {"Host": "example.test", "Connection": "close"}
    h.update(headers or {})
    req = f"{method} {path} HTTP/1.1\r\n" + "".join(
        f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
    c.sendall(req.encode())
    buf = b""
    try:
        while True:
            d = c.recv(65536)
            if not d:
                break
            buf += d
    except socket.timeout:
        pass
    c.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1]) if lines and lines[0] else 0
    hdrs = {}
    for l in lines[1:]:
        if ":" in l:
            k, v = l.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    if hdrs.get("transfer-encoding") == "chunked":
        out, rest = b"", body
        while rest:
            ln, _, rest = rest.partition(b"\r\n")
            n = int(ln.split(b";")[0] or b"0", 16)
            if n == 0:
                break
            out += rest[:n]
            rest = rest[n + 2:]
        body = out
    return status, hdrs, body, time.time() - t0


def group_stat(s, name="waf"):
    """one agent group from `location = /status`, which the test has to
    configure (frame_agent.group_status needs no location)"""
    st, _, body = s.request("/status")
    assert st == 200
    return next(g for g in json.loads(body)["groups"] if g["name"] == name)


def body_of(n, tag=b""):
    """an n-byte HTML-ish body, `tag` after the opening tag"""
    head = b"<html>" + tag
    pat = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
    out = head + pat * ((n - len(head)) // len(pat) + 1)
    return out[:n]


def sha(b):
    return hashlib.sha256(b).hexdigest()


@functools.lru_cache(maxsize=None)
def nginx_built_with(flag):
    """this nginx was configured with `flag` (e.g. --with-debug)"""
    out = subprocess.run([stacklib.NGINX_BIN, "-V"], capture_output=True,
                         text=True, timeout=30)
    return flag in out.stderr


# what a tapped request may read beyond the untapped one: the agent's
# replies on its conn, and run-to-run noise; below the smallest cap
READ_SLACK = 16384


def worker_pid(s):
    """the pid of the stack's one nginx worker process.  The test is
    skipped without a readable procfs or unless there is exactly one"""
    if not os.path.exists("/proc/self/cmdline"):
        pytest.skip("no /proc/<pid>/cmdline")

    def worker(p):
        try:
            with open(f"/proc/{p}/cmdline", "rb") as f:
                return b"worker process" in f.read()
        except OSError:
            return False

    # the master's other children are the cache manager and loader
    pids = [p for p in s.worker_pids() if worker(p)]
    if len(pids) != 1:
        pytest.skip(f"no single readable worker: {pids}")
    return pids[0]


def worker_rchar(s):
    """bytes the nginx worker has read so far: /proc/<pid>/io rchar,
    which read(), pread() and sendfile() add to (native file AIO does
    not).  The test is skipped without a readable procfs"""
    if not os.path.exists("/proc/self/io"):
        pytest.skip("no /proc/<pid>/io")
    pid = worker_pid(s)
    try:
        with open(f"/proc/{pid}/io") as f:
            for ln in f:
                k, v = ln.split(":")
                if k == "rchar":
                    return int(v)
    except (OSError, ValueError):
        pass
    pytest.skip("/proc/<pid>/io not readable")


def worker_cpu(s):
    """CPU seconds the nginx worker has used so far (user and system),
    in clock ticks of 10 ms.  The test is skipped without a readable
    procfs"""
    pid = worker_pid(s)
    try:
        with open(f"/proc/{pid}/stat") as f:
            stat = f.read()
    except OSError:
        pytest.skip("/proc/<pid>/stat not readable")
    utime, stime = stat[stat.rindex(")") + 2:].split()[11:13]
    return (int(utime) + int(stime)) / os.sysconf("SC_CLK_TCK")


def rss_kib(pid):
    """resident memory of a process, KiB"""
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    raise AssertionError("no VmRSS")


def has_asan(pid):
    """a sanitizer runtime in the process (libasan, libclang_rt.asan, or
    linked in statically)"""
    with open(f"/proc/{pid}/maps") as f:
        if "asan" in f.read():
            return True
    with open(f"/proc/{pid}/exe", "rb") as f:
        return b"__asan_init" in f.read()


_READ_RE = re.compile(r" (thread )?read: (\d+), (\w+), (\d+), (\d+)$")
_AIO_RE = re.compile(r" aio complete:\d @(\d+):(\d+) ")


def debug_reads(path, start):
    """bytes nginx read from files into memory, from the debug log past
    offset `start`: ngx_read_file, thread and native AIO reads.  The
    last two log the same read when they start it and when they collect
    it, so such a read counts once"""
    seen, total = set(), 0
    with open(path, "rb") as f:
        f.seek(start)
        for n, ln in enumerate(f.read().decode(errors="replace")
                               .splitlines()):
            m = _READ_RE.search(ln)
            if m:
                thread, fd, buf, size, off = m.groups()
                # every sync read counts
                key = ("t", fd, buf, off) if thread else n
            else:
                m = _AIO_RE.search(ln)
                if not m:
                    continue
                off, size = m.groups()
                key = ("a", off)
            if key not in seen:
                seen.add(key)
                total += int(size)
    return total


# ---- Prometheus text format ------------------------------------------

_LABEL = r'[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\[\\"n])*"'
_SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)'
                     rf'(?:\{{({_LABEL}(?:,{_LABEL})*)\}})? (0|[1-9]\d*)$')
_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\\n]|'
                       r'\\[\\"n])*)"')


def _unescape(v):
    return re.sub(r'\\(.)', lambda m: {"\\": "\\", '"': '"',
                                       "n": "\n"}[m[1]], v)


_ANGIE_HEAD = re.compile(r'# Angie Prometheus template "[^"\n]*"')


def prom_parse(text, angie=False):
    """strict 0.0.4 parser: {family: {"type", "help", "samples":
    {sorted label tuple: int}}}. Every family starts with HELP then
    TYPE, its samples follow contiguously, counters end in _total.
    angie: the output of Angie's `prometheus`, which starts with one
    `# Angie Prometheus template "<name>"` line"""
    assert text.endswith("\n"), text[-200:]
    lines = text[:-1].split("\n")
    if angie:
        assert _ANGIE_HEAD.fullmatch(lines[0]), lines[0]
        lines = lines[1:]
    fams, cur, want_type = {}, None, False
    for line in lines:
        if line.startswith("# HELP "):
            assert not want_type, line
            name, help_ = line[7:].split(" ", 1)
            assert name not in fams, f"family {name} twice"
            assert help_.strip(), line
            fams[name] = {"help": help_, "type": None, "samples": {}}
            cur, want_type = name, True
            continue
        if line.startswith("# TYPE "):
            name, typ = line[7:].split(" ")
            assert want_type and name == cur, line
            assert typ in ("counter", "gauge"), line
            assert name.endswith("_total") == (typ == "counter"), line
            fams[name]["type"] = typ
            want_type = False
            continue
        assert not want_type and not line.startswith("#"), line
        m = _SAMPLE.match(line)
        assert m, f"bad sample line {line!r}"
        assert m[1] == cur, f"{m[1]} outside its family ({cur})"
        labels = {}
        for k, v in _LABEL_RE.findall(m[2] or ""):
            assert k not in labels, line
            labels[k] = _unescape(v)
        key = tuple(sorted(labels.items()))
        assert key not in fams[cur]["samples"], f"duplicate {line!r}"
        fams[cur]["samples"][key] = int(m[3])
    assert not want_type
    return fams


GROUP_FAMS = {
    "xngin_shed_total": {None: "shed"},
    "xngin_held_total": {None: "held"},
    "xngin_held_timeout_total": {None: "held_timeout"},
    "xngin_head_oversize_total": {None: "head_oversize"},
    "xngin_control_dropped_total": {None: "control_dropped"},
    "xngin_tap_total": {("result", "sent"): "tap_sent",
                        ("result", "dropped"): "tap_dropped"},
    "xngin_tap_truncated_total": {
        ("reason", "cap"): "tap_trunc_cap",
        ("reason", "file"): "tap_trunc_file",
        ("reason", "queue"): "tap_trunc_queue",
        ("reason", "timeout"): "tap_trunc_timeout"},
}
AGENT_FAMS = {
    "xngin_agent_conns": {("state", "ready"): "conns_ready",
                          ("state", "down"): "conns_down"},
    "xngin_agent_streams": {None: "streams"},
    "xngin_agent_queued_bytes": {None: "queued_bytes"},
}


def prom_expect(doc):
    """the samples the Prometheus output must hold for a JSON status:
    {family: {label tuple: value}}; an agent address listed twice in a
    group is one series, the sum"""
    out = {}
    if doc["groups"]:
        for fam, spec in GROUP_FAMS.items():
            out[fam] = {}
            for g in doc["groups"]:
                if g.get("stats") is False:
                    continue
                for extra, key in spec.items():
                    lab = {"group": g["name"]}
                    if extra:
                        lab[extra[0]] = extra[1]
                    out[fam][tuple(sorted(lab.items()))] = g[key]
        for fam, spec in AGENT_FAMS.items():
            out[fam] = {}
            for g in doc["groups"]:
                for a in g["agents"]:
                    if a.get("stats") is False:
                        continue
                    for extra, key in spec.items():
                        lab = {"group": g["name"], "agent": a["addr"]}
                        if extra:
                            lab[extra[0]] = extra[1]
                        k = tuple(sorted(lab.items()))
                        out[fam][k] = out[fam].get(k, 0) + a[key]
    if doc["cache"]["enabled"]:
        out["xngin_cache_hits_total"] = {(): doc["cache"]["hits"]}
        out["xngin_cache_misses_total"] = {(): doc["cache"]["misses"]}
        out["xngin_cache_entries"] = {(): doc["cache"]["entries"]}
    return out


def prom_samples(fams):
    return {n: f["samples"] for n, f in fams.items()}
