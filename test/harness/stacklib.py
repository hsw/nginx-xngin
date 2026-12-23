"""Integration test stack: stub agent(s) + echo backend + nginx.

Requires:
  XNGIN_NGINX_BIN  nginx binary (default /tmp/nginx-xngin-install/sbin/nginx)
  XNGIN_MODULE_SO  module .so    (default /tmp/nginx-1.31.8/objs/...so)
"""

import errno
import hashlib
import itertools
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error
import warnings

HARNESS = os.path.dirname(os.path.abspath(__file__))
NGINX_BIN = os.environ.get("XNGIN_NGINX_BIN",
                           "/tmp/nginx-xngin-install/sbin/nginx")
MODULE_SO = os.environ.get("XNGIN_MODULE_SO",
                           "/tmp/nginx-1.31.8/objs/ngx_http_xngin_module.so")


def _nginx_v():
    try:
        out = subprocess.run([NGINX_BIN, "-V"], capture_output=True,
                             text=True, timeout=10)
        return out.stdout + out.stderr
    except OSError:
        return ""


_v = _nginx_v()
# nginx forks: Angie names itself in Server and -V, freenginx too
IS_ANGIE = "Angie version" in _v
IS_FREENGINX = "freenginx/" in _v
# the TLS library nginx is built with: only the "built with" line, the
# configure arguments may name an AWS-LC install path on any build
IS_AWSLC = any(line.startswith("built with ") and "AWS-LC" in line
               for line in _v.splitlines())
SERVER_NAMES = ("nginx", "Angie", "freenginx")
HAVE_H2 = "http_v2_module" in _v      # http2 on / h2c listeners
HAVE_H3 = "http_v3_module" in _v      # listen quic / HTTP-3
HAVE_AUTH = "http_auth_request_module" in _v  # auth_request directive
HAVE_SLICE = "http_slice_module" in _v  # slice directive
HAVE_CACHE = "--without-http-cache" not in _v  # *_cache directives
# upstream `zone` (peers in shm): CONTROL peer-down / peer-up need it
HAVE_UPSTREAM_ZONE = "--without-http_upstream_zone_module" not in _v
HAVE_JA4T = sys.platform == "linux"   # TCP_SAVE_SYN / TCP_SAVED_SYN
HAVE_DEBUG = "--with-debug" in _v     # error_log ... debug logs debug lines
HAVE_SANITIZER = "-fsanitize" in _v  # ASan/UBSan build: RSS is inflated
# the module's fault hook (module.h comment block for the syntax):
# XNGIN_FAULT=<site>[@<frame>]:<n> fails the n-th hit of a site;
# Stack(nginx_env={"XNGIN_FAULT": ...}) passes it on to the workers
HAVE_FAULT = "-DXNGIN_FAULT" in _v


def _version(name, v=_v):
    for line in v.splitlines():
        if line.startswith("nginx version: " + name + "/"):
            return tuple(int(x) for x in
                         line.split("/", 1)[1].split()[0].split("."))
    return None


def quic_compat(v=_v):
    """`v` (nginx -V) is of a build whose QUIC runs on nginx's
    compatibility layer for an OpenSSL without a QUIC API nginx can
    use: no 0-RTT over HTTP/3, and modules see no ClientHello message.
    nginx uses OpenSSL's own API from OpenSSL 3.5.1 and nginx 1.29.1 on
    (Angie names the nginx version it is based on), freenginx never
    does. AWS-LC and BoringSSL ("OpenSSL 1.1.1 (compatible; ...)"),
    quictls ("+quic") and LibreSSL have another API, which all use."""
    m = re.search(r"^built with OpenSSL (\d+)\.(\d+)\.(\d+)(.*)", v, re.M)
    if m is None or "(compatible;" in m[4] or "+quic" in m[4]:
        return False
    return (tuple(int(x) for x in m.group(1, 2, 3)) < (3, 5, 1)
            or (_version("nginx", v) or (0,)) < (1, 29, 1))


QUIC_COMPAT = quic_compat()
# there a module built without HTTP/3 has a ClientHello hook only if
# nginx's header, not its configure, selects the layer: from nginx
# 1.29.0 on, not in freenginx
NOV3_COMPAT_HOOK = (_version("nginx") or (0,)) >= (1, 29, 0)


# ngx_ssl_check_host() matches an IP address against the iPAddress SANs
# only from nginx 1.31.7 and freenginx 1.29.1 on; Angie's and older
# nginx's against the DNS SANs only
SSL_IP_NAME_IP_SAN_ONLY = (not IS_ANGIE
                           and ((_version("nginx") or (0,)) >= (1, 31, 7)
                                or (_version("freenginx") or (0,))
                                >= (1, 29, 1)))


def _knows(directive, http=""):
    """the server parses `directive` in a location, after `http` in
    the http block: a probe for features a fork or a build may lack.
    Only "unknown directive" and a regex without PCRE say no, so a
    probe that breaks otherwise leaves the test to fail, not skip."""
    with tempfile.TemporaryDirectory() as d:
        conf = os.path.join(d, "probe.conf")
        with open(conf, "w") as f:
            f.write(f"pid {d}/probe.pid;\nevents {{}}\n"
                    f"http {{ {http} server {{ listen 127.0.0.1:1; "
                    f"location / {{ {directive} }} }} }}\n")
        try:
            out = subprocess.run([NGINX_BIN, "-t", "-q", "-p", d,
                                  "-e", "stderr", "-c", conf],
                                 capture_output=True, text=True,
                                 timeout=10)
        except OSError:
            return True
    return not ("unknown directive" in out.stderr
                or "requires PCRE library" in out.stderr)


HAVE_EARLY_HINTS = _knows("early_hints 1;")  # not in freenginx
HAVE_PROXY_TRAILERS = _knows("proxy_pass_trailers on;")  # not in freenginx
HAVE_TUNNEL = _knows("tunnel_pass;")  # CONNECT; not in freenginx
HAVE_GZIP = _knows("gzip on;")  # --without-http_gzip_module
# Angie's API tree and its Prometheus renderer (both built by default);
# the module's template matches paths by regex, which needs PCRE
HAVE_API = IS_ANGIE and _knows("api /status/;")
HAVE_PROMETHEUS = IS_ANGIE and _knows(
    "prometheus probe;",
    "prometheus_template probe { 'x' $p8s_value 'path=~^/x$'; }")

try:
    _cv = subprocess.run(["curl", "--version"], capture_output=True,
                         text=True, timeout=10).stdout
    HAVE_CURL_H2 = "HTTP2" in _cv
    HAVE_CURL_H3 = "HTTP3" in _cv
except OSError:
    HAVE_CURL_H2 = HAVE_CURL_H3 = False

NGINX_CONF = """\
{load_module}
error_log {root}/logs/error.log {loglevel};
pid {root}/nginx.pid;
{core_env}
worker_processes {workers};
daemon on;
master_process on;

events {{ worker_connections {worker_connections}; }}

http {{
    log_format xnginlog '$status act=$xngin_action score=$xngin_score '
                        'err=$xngin_error rtt=$xngin_agent_rtt_us '
                        'cache=$xngin_cache rule=$xngin_rule '
                        'ja4=$xngin_ja4 aja4=$xngin_agent_ja4 '
                        'aja4r=$xngin_agent_ja4_r jm=$xngin_ja4_match '
                        'res=$xngin_res_rule agent=$xngin_agent';
    access_log {root}/logs/access.log xnginlog;

    {main_extra}

    upstream backend {{ server 127.0.0.1:{backend_port}; }}

    server {{
        listen {listen_port}{listen_opts};
        # the stack's timeout for every location of this server, the
        # loc_blocks ones included (else the module's 50 ms default): a
        # test that wants another value sets it in its location
        xngin_timeout {timeout};
        {srv_extra}

        location / {{
            xngin_enable on;
            {loc_group}
            xngin_timeout {timeout};
            xngin_fail {fail};
            {loc_extra}
            proxy_pass http://backend;
        }}
        # readiness probe path — no xngin_enable, so wait_nginx's
        # request can't dispatch a NOTIFY to whichever agent conn
        # happens to finish its hello first (races backup picks)
        location = /__xngin_probe__ {{ return 204; }}
        {loc_blocks}
    }}
    # harness-only: wait_agents reads the worker's agent conns here. A
    # server of its own on a unix socket, so tests' default servers,
    # server_names and TLS settings on the main listen don't apply.
    # With workers > 1 also a reuseport TCP listen: one socket per
    # worker, so new connections reach every worker, not the one the
    # unix socket's accept happens to wake.
    server {{
        listen unix:{ready_sock};
        {ready_tcp}
        access_log off;
        location = /__xngin_ready__ {{
            xngin_enable off;
            xngin_status;
        }}
    }}
    {server_blocks}
}}
"""


# process-wide: two live stacks in one test must not share a socket name
_sock_seq = itertools.count()


# ports free_port() has handed out in this process: the kernel may give
# a just-closed probe port out again, and two parts of one stack (nginx
# and its backend) on the same port make the probe hit the wrong server
_ports_given = set()

# Under pytest-xdist the workers' bind(0) picks are not coordinated: a
# probe port one worker closed is free for another worker's next pick
# until the first one's nginx binds it. So each worker hands out ports
# from its own slice of XNGIN_PORT_RANGE (default: 10000 up to the
# kernel's lowest ephemeral port): no worker picks another's ports, and
# no bind(0) or connect() of anyone gets one either.
#
# Two sessions on one host still share the default range (the same
# worker count gives both the same slices) and serial runs take bind(0)
# ports. So free_port() holds every port it hands out: a TCP socket of
# its own stays bound to it, until release_ports() at the end of the
# test. Another session running this harness sees it busy (its probe
# and hold bind without SO_REUSEADDR), the kernel's bind(0) and
# connect() never pick it, and a port a test keeps closed on purpose
# stays closed (a connect is refused). A program outside the harness,
# or an older harness that probes and then binds with SO_REUSEADDR,
# can still take it. The hold binds without SO_REUSEADDR, so taking a
# port is one atomic step, and turns SO_REUSEADDR on afterwards: a
# socket that sets it too and is not listening lets another such
# socket bind and listen on its port (Linux), which nginx, the harness
# backend and the stub agents all do. Only TCP on IPv4 is held: UDP
# (dnsstub, QUIC listens) is checked free once, as is ::1 by the tests
# that need it. Linux only; elsewhere the probe is released at once.
HOLD_PORTS = sys.platform.startswith("linux")
_held = {}               # port: the bound socket that holds it


def hold_port(port):
    """take port for this test when no TCP socket of anyone is bound
    to it (TIME_WAIT conns included) and it is free on UDP: keep a TCP
    socket bound to it until release_ports(). False when busy. Without
    HOLD_PORTS it only probes (port_is_free)"""
    if not HOLD_PORTS:
        return port_is_free(port)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("", port))
    except OSError:
        s.close()
        return False
    if not _udp_free(port):
        s.close()
        return False
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _held[port] = s
    return True


def release_ports():
    """close every hold free_port() took: the end of a test, once its
    stacks stopped (their own sockets keep the ports theirs while they
    run)"""
    while _held:
        _held.popitem()[1].close()
PORT_BASE = 10000
MIN_SLICE = 200          # fewer ports per worker: XNGIN_PORT_RANGE fails,
                         # the default range falls back to bind(0)
EPHEMERAL_RANGE_FILE = "/proc/sys/net/ipv4/ip_local_port_range"
LINUX_EPHEMERAL_RANGE = (32768, 60999)   # the kernel's default for it
_worker_ports = None     # this xdist worker's PortSlice, made lazily;
                         # False: it has none and takes bind(0) ports


def _read_proc(path):
    with open(path) as f:
        return f.read()


def ephemeral_range(read=None):
    """the kernel's (low, high) bind(0)/connect() port range; Linux's
    default, with a warning, where it cannot be read. The default
    starts below the IANA dynamic range (49152) that other systems use,
    so slices under it stay clear of those as well"""
    try:
        lo, hi = (int(x) for x in (read or _read_proc)(
            EPHEMERAL_RANGE_FILE).split())
        return lo, hi
    except (OSError, ValueError) as e:
        warnings.warn(f"free_port: cannot read the kernel's ephemeral "
                      f"port range ({e!r}); assuming "
                      f"{LINUX_EPHEMERAL_RANGE[0]}-"
                      f"{LINUX_EPHEMERAL_RANGE[1]}")
        return LINUX_EPHEMERAL_RANGE


def port_is_free(port):
    """nothing holds port on any IPv4 address, for TCP or UDP. No
    SO_REUSEADDR, so a port with TIME_WAIT conns counts as busy too."""
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(socket.AF_INET, kind)
        try:
            s.bind(("", port))
        except OSError:
            return False
        finally:
            s.close()
    return True


def _udp_free(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


class PortSlice:
    """ports [start, end) handed out in order, each at most once; busy
    ones are passed over. is_free(port) takes a port that is free
    (default: hold_port)"""

    def __init__(self, start, end, is_free=None):
        self.start, self.end = start, end
        self.next = start
        self.is_free = is_free

    def __repr__(self):
        return f"PortSlice[{self.start}, {self.end})"

    def take(self):
        is_free = self.is_free or hold_port
        while self.next < self.end:
            p = self.next
            self.next += 1
            if is_free(p):
                return p
        raise RuntimeError(
            f"free_port: no free port left in this worker's slice "
            f"[{self.start}, {self.end}) ({self.end - self.start} ports); "
            f"run fewer xdist workers or widen XNGIN_PORT_RANGE")


def port_range(text, low):
    """(first, last) of XNGIN_PORT_RANGE="first-last", or the default
    PORT_BASE..low-1; it must lie in [1024, low), below the kernel's
    ephemeral ports"""
    if not text:
        return PORT_BASE, low - 1
    try:
        a, b = (int(x) for x in text.split("-"))
    except ValueError:
        a = b = None
    if a is None or not 1024 <= a <= b < low:
        raise RuntimeError(f"free_port: XNGIN_PORT_RANGE={text!r} must be "
                           f"first-last within 1024-{low - 1}, below the "
                           f"kernel's ephemeral ports")
    return a, b


def worker_slice(env=None, read=None, is_free=None):
    """the PortSlice of xdist worker gwN out of PYTEST_XDIST_WORKER_COUNT,
    or None where the worker takes bind(0) ports as a serial run does:
    a replacement for a crashed worker (gw<count> and up: the slice of
    the worker it replaces is unknown, and any other is in use), and a
    kernel whose ephemeral ports leave the default range too small"""
    env = os.environ if env is None else env
    n = int(env["PYTEST_XDIST_WORKER"].lstrip("gw"))
    count = int(env["PYTEST_XDIST_WORKER_COUNT"])
    if n >= count:
        return None
    low = ephemeral_range(read)[0]
    text = env.get("XNGIN_PORT_RANGE")
    first, last = port_range(text, low)
    size = (last + 1 - first) // count
    if size < MIN_SLICE:
        why = (f"ports {first}-{last} over {count} xdist workers leave "
               f"{max(size, 0)} ports each, fewer than {MIN_SLICE}")
        if text:
            raise RuntimeError(f"free_port: {why}; run fewer workers or "
                               f"widen XNGIN_PORT_RANGE")
        warnings.warn(f"free_port: {why} (the kernel's ephemeral ports "
                      f"start at {low}); taking bind(0) ports instead, "
                      f"which another worker may pick too")
        return None
    start = first + n * size
    return PortSlice(start, start + size, is_free)


def free_port():
    """a port no other part of the run uses yet, for another process
    to bind or for a test to leave closed. Held until the test ends
    (see HOLD_PORTS): a socket a test binds to it must set
    SO_REUSEADDR first"""
    global _worker_ports
    if "PYTEST_XDIST_WORKER" in os.environ:
        if _worker_ports is None:
            _worker_ports = worker_slice() or False    # False: bind(0)
        if _worker_ports:
            p = _worker_ports.take()
            _ports_given.add(p)
            return p
    for _ in range(BIND0_TRIES):
        p = _bind0_port()
        if p not in _ports_given:
            _ports_given.add(p)
            return p
        # handed out by an earlier test: let it go again
        s = _held.pop(p, None)
        if s is not None:
            s.close()
    raise RuntimeError(f"free_port: bind(0) returned only ports this "
                       f"process handed out before, {BIND0_TRIES} times")


def free_port_v6(addr="::1", dual=False, tries=20):
    """a free_port() port that an IPv6 socket can bind on `addr` too:
    the pool probes IPv4 only. dual: a dual-stack socket, which shares
    the port with the pool's IPv4 hold, so the probe sets SO_REUSEADDR
    as nginx does. None when `tries` ports were all in use on `addr`;
    any other bind error raises"""
    for _ in range(tries):
        p = free_port()
        try:
            with socket.socket(socket.AF_INET6) as t:
                if dual:
                    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    t.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY,
                                 0)
                t.bind((addr, p))
            return p
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
    return None


def unix_listen_path(tmp_path):
    """a `listen unix:` path under tmp_path while it fits sun_path,
    else in /tmp like the harness's own sockets"""
    p = os.path.join(str(tmp_path), "u.sock")
    if len(p) >= 100:
        tag = hashlib.sha1(str(tmp_path).encode()).hexdigest()[:12]
        p = f"/tmp/xngin-{os.getpid()}-{tag}-u.sock"
    # a stale socket from an earlier failed start would fail the bind
    try:
        os.unlink(p)
    except OSError:
        pass
    return p


BIND0_TRIES = 1000


def _bind0_port():
    """a port the kernel picks for bind(0): held as hold_port() holds
    one (released at once without HOLD_PORTS)"""
    s = socket.socket()
    try:
        s.bind(("", 0))
        p = s.getsockname()[1]
    except BaseException:
        s.close()
        raise
    if HOLD_PORTS:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _held[p] = s
    else:
        s.close()
    return p


# how often the harness re-checks a condition it waits for
POLL_INTERVAL = 0.02


def poll(fetch, pred, timeout, interval=POLL_INTERVAL):
    """call fetch() until pred(value) is true or `timeout` seconds have
    passed; returns the last value either way, after one last check at
    the deadline. Sleeps `interval` after each check."""
    deadline = time.monotonic() + timeout
    while True:
        v = fetch()
        if pred(v):
            return v
        now = time.monotonic()
        if now >= deadline:
            return v
        time.sleep(min(interval, deadline - now))


def wait_hello(agent, timeout=3.0):
    """the TLS fields of the last hello a stub agent saw, None when it
    saw none within `timeout` seconds"""
    return poll(lambda: agent.stats().get("hello"), bool, timeout) or None


def request_lines(log):
    """access-log text as lines, without the readiness probe's 204: its
    line can land after a test reads its baseline"""
    return [ln for ln in log.splitlines() if not ln.startswith("204 ")]


# a log with the URI, for a test that must find its own request's line
# (the shared format has none, and a stray conn can add a 400 line):
# URI_LOG_FORMAT in main_extra, URI_LOG in the location
URI_LOG_FORMAT = "log_format urilog '$uri $status';"
URI_LOG = "access_log logs/uri.log urilog;"


def uri_lines(log, uri):
    """the lines of a URI_LOG log for `uri`"""
    return [ln for ln in log.splitlines() if ln.split(" ", 1)[0] == uri]


_FAULT_RE = re.compile(r"\[(\w+)\] .*xngin: fault (\S+) injected at hit (\d+)")


def fault_injections(log):
    """the fault hook's (-DXNGIN_FAULT) injections an error log names,
    in order: [(level, site, hit), ...]; asserts that no worker died"""
    assert "exited on signal" not in log, log[-600:]
    return [(lv, site, int(n)) for lv, site, n in _FAULT_RE.findall(log)]


def assert_injected(log, want):
    """the fault hook fired exactly `want`, [(site, hit), ...] in
    order, each a WARN line; no worker died and nothing logged an
    [alert]"""
    assert fault_injections(log) == [("warn", site, n) for site, n in want]
    assert "[alert]" not in log, log[-600:]


# how long Stack.stop() waits for nginx to exit under XNGIN_COVERAGE=1
COVERAGE_EXIT_WAIT = 30


def _alive(pid):
    """pid runs: an exited process its parent has not reaped yet (a
    zombie, e.g. under a PID 1 that never reaps) does not count"""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    try:
        with open(f"/proc/{pid}/stat") as f:
            stat = f.read()
    except FileNotFoundError:
        # gone since the kill(), or no /proc (macOS): kill() decides
        return not os.path.isdir("/proc/self")
    except OSError:
        # e.g. ESRCH from a process that is being reaped right now
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            pass
        return True
    # Z: exited, not reaped; X: being reaped
    return stat[stat.rindex(")") + 2:][:1] not in ("Z", "X")


def _children(pid):
    """the pids of pid's child processes"""
    out = subprocess.run(["pgrep", "-P", str(pid)],
                         capture_output=True, text=True).stdout
    return [int(p) for p in out.split()]


def _group(pgid):
    """the pids of process group pgid"""
    out = subprocess.run(["pgrep", "-g", str(pgid)],
                         capture_output=True, text=True).stdout
    return [int(p) for p in out.split()]


def _own_group(pid):
    """pid leads a process group of its own (a daemonised nginx's
    master: setsid), not the test runner's"""
    try:
        return os.getpgid(pid) == pid and pid != os.getpgrp()
    except OSError:
        return False


def _nginx_live(master, pgid):
    """the live pids of an nginx: every member of its process group
    pgid (the master may be gone with a worker left), else the master
    and its children"""
    if pgid is not None:
        pids = set(_group(pgid))
        if master is not None:
            pids.add(master)
    elif master is not None:
        pids = {master, *_children(master)}
    else:
        return []
    return sorted(p for p in pids if _alive(p))


def _nginx_running(master, pgid):
    """any process of the nginx runs; a live master answers without a
    pgrep"""
    return ((master is not None and _alive(master))
            or bool(_nginx_live(master, pgid)))


def _wait_nginx_gone(master, pgid, timeout):
    """wait until no process of the nginx (see _nginx_live) runs;
    False on timeout"""
    deadline = time.monotonic() + timeout
    while _nginx_live(master, pgid):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)
    return True


# (master, pgid) of every nginx Stack.stop() sent SIGQUIT and did not
# wait for
_stopping = []


def wait_stopped_nginx(timeout=None):
    """wait for every nginx Stack.stop() left shutting down, one
    deadline for all (default COVERAGE_EXIT_WAIT); SIGKILL the process
    group of each one still running then and wait for it. Returns
    (the masters still running at the deadline, the group id for one
    whose master is gone; the pids still running after the SIGKILL).
    For the end of a session: a sanitizer report written at exit lands
    before anything scans for it (stop() itself does not wait, outside
    XNGIN_COVERAGE=1)"""
    if timeout is None:
        timeout = COVERAGE_EXIT_WAIT
    entries, _stopping[:] = list(_stopping), []
    deadline = time.monotonic() + timeout
    left = []
    for master, pgid in entries:
        if not _wait_nginx_gone(master, pgid,
                                max(0.0, deadline - time.monotonic())):
            left.append((master, pgid))
    survivors = []
    for master, pgid in left:
        survivors += _kill_nginx(master, pgid)
    return [g if m is None else m for m, g in left], survivors


# how long Stack.stop() waits for nginx's processes after SIGKILL
KILL_WAIT = 5.0


def _kill_nginx(master, pgid=None):
    """SIGKILL nginx's master and workers and wait for them; returns
    the pids still running after KILL_WAIT s. A daemonised nginx leads a
    process group of its own (setsid) that its workers share: killing
    the group (pgid, recorded at its start) also gets a worker the
    master forks meanwhile, and one the master left behind when it
    died. Without one (pgid is another's, e.g. the test runner's), the
    master's children as they are now, workers first."""
    if pgid is None and master is not None and _own_group(master):
        pgid = master
    if pgid is None:
        if master is None:
            return []
        pids = [master] + _children(master)
        for pid in reversed(pids):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        if wait_gone(pids, KILL_WAIT):
            return []
        return [p for p in pids if _alive(p)]
    deadline = time.monotonic() + KILL_WAIT
    seen = set(_group(pgid))
    if master is not None:
        seen.add(master)
    while True:
        seen.update(_group(pgid))
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
        live = [p for p in seen | set(_group(pgid)) if _alive(p)]
        if not live or time.monotonic() > deadline:
            return sorted(live)
        time.sleep(0.05)


def wait_gone(pids, timeout=5.0):
    """Wait until none of pids is alive; False on timeout."""
    deadline = time.monotonic() + timeout
    while any(_alive(p) for p in pids):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)
    return True


class Agent:
    def __init__(self, root, idx, rules, tcp=False, tls=None):
        self.idx = idx
        self.tcp = tcp
        self.tls = tls          # {cert, key, client_ca} or None
        if tcp:
            self.port = free_port()
            self.listen = f"tcp:{self.port}"
            self.addr = f"127.0.0.1:{self.port}"
        else:
            # keep under AF_UNIX sun_path limit (~104 bytes on macOS):
            # pytest tmp_path is too deep, so sockets live in /tmp
            self.sock = (f"/tmp/xngin-{os.getpid()}-{idx}-"
                         f"{next(_sock_seq)}.sock")
            self.listen = f"unix:{self.sock}"
            self.addr = f"unix:{self.sock}"
        self.rules_file = os.path.join(root, f"rules{idx}.json")
        self.stats_file = os.path.join(root, f"stats{idx}.json")
        self.proc = None
        self.cmd = None            # non-stub agent command template
        with open(self.rules_file, "w") as f:
            json.dump(rules, f)

    def start(self, root):
        """spawn the agent and wait until it is ready"""
        self.spawn(root)
        self.wait_ready()

    def spawn(self, root):
        # a restart: the last run's stats file would pass wait_ready()
        # at once, and its seq would hold fresh_stats() off; so would
        # its unix socket file for a foreign agent (once that run is
        # gone: a live one still listens there)
        stale = [self.stats_file, self.stats_file + ".tmp"]
        if not self.tcp and (self.proc is None
                             or self.proc.poll() is not None):
            stale.append(self.sock)
        for path in stale:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        log = open(os.path.join(root, f"agent{self.idx}.log"), "w")
        if self.cmd:
            argv = [a.format(listen=self.listen) for a in self.cmd]
        else:
            argv = [sys.executable, os.path.join(HARNESS, "stub_agent.py"),
                    "--listen", self.listen,
                    "--rules", self.rules_file,
                    "--stats", self.stats_file]
            if self.tls:
                argv += ["--tls-cert", self.tls["cert"],
                         "--tls-key", self.tls["key"]]
                if self.tls.get("client_ca"):
                    argv += ["--tls-client-ca", self.tls["client_ca"]]
        self.proc = subprocess.Popen(argv, stdout=log, stderr=log)
        log.close()

    def _ready(self):
        if not self.cmd:
            # the stub writes its stats file once it listens
            return os.path.exists(self.stats_file)
        # no stats file for a foreign agent: probe the listen addr
        if not self.tcp:
            return os.path.exists(self.sock)
        try:
            socket.create_connection(("127.0.0.1", self.port), 0.2).close()
            return True
        except OSError:
            return False

    def wait_ready(self, timeout=5.0):
        deadline = time.monotonic() + timeout
        while True:
            # the process first: a file a dead agent left is no listener
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"agent{self.idx} exited early ({self.proc.returncode})")
            if self._ready():
                return
            if time.monotonic() > deadline:
                raise RuntimeError(f"agent{self.idx} did not start")
            time.sleep(0.01)

    def stats(self):
        """the stub's last stats snapshot; {} before its first write.
        The stub replaces the file atomically, so a read never sees a
        partial one."""
        try:
            with open(self.stats_file) as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

    def fresh_stats(self, timeout=15.0):
        """a snapshot the stub took after this call began, so it holds
        everything the stub had handled by then (e.g. the NOTIFY of a
        request whose response the caller already has). Waits for two
        more writes: the next one may have been taken before the call.
        A stub restarted meanwhile (another "gen") counts from 1 again:
        its second write is fresh. Raises when the stub writes none
        within `timeout`."""
        st0 = self.stats()
        seq0, gen0 = st0.get("seq", 0), st0.get("gen")

        def fresh(st):
            seq = st.get("seq", 0)
            if st.get("gen") != gen0:
                return seq >= 2
            return seq >= seq0 + 2

        st = poll(self.stats, fresh, timeout)
        assert fresh(st), (
            f"agent{self.idx}: no fresh stats within {timeout} s "
            f"(seq {seq0} -> {st.get('seq', 0)}, "
            f"stub exit {self.proc.poll() if self.proc else None})")
        return st

    def kill(self):
        if self.proc:
            self.proc.kill()
            self.proc.wait()


def gen_mtls_certs(root, agent_san="DNS:localhost,IP:127.0.0.1",
                   agent_cn="localhost"):
    """CA + agent server cert + engine client cert for agent mTLS."""
    def run(*a):
        subprocess.run(["openssl"] + list(a), check=True, capture_output=True)

    def sign(csr, ca, cakey, out, ext=None):
        a = ["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", cakey,
             "-CAcreateserial", "-out", out, "-days", "1"]
        if ext:
            a += ["-extfile", ext]
        run(*a)

    ca_key, ca = (os.path.join(root, "ca.key"),
                  os.path.join(root, "ca.pem"))
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", ca_key, "-out", ca, "-days", "1",
        "-subj", "/CN=xngin-test-ca")

    # agent (TLS server) cert, by default SAN localhost + 127.0.0.1
    a_key, a_csr, a_crt = (os.path.join(root, "agent.key"),
                           os.path.join(root, "agent.csr"),
                           os.path.join(root, "agent.pem"))
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", a_key,
        "-out", a_csr, "-subj", f"/CN={agent_cn}")
    ext = os.path.join(root, "san.ext")
    with open(ext, "w") as f:
        f.write(f"subjectAltName={agent_san}\n")
    sign(a_csr, ca, ca_key, a_crt, ext)

    # engine (TLS client) cert
    e_key, e_csr, e_crt = (os.path.join(root, "engine.key"),
                           os.path.join(root, "engine.csr"),
                           os.path.join(root, "engine.pem"))
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", e_key,
        "-out", e_csr, "-subj", "/CN=xngin-engine")
    sign(e_csr, ca, ca_key, e_crt)

    return {"ca": ca, "agent_cert": a_crt, "agent_key": a_key,
            "engine_cert": e_crt, "engine_key": e_key}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class Stack:
    def __init__(self, root, agents_rules, timeout="2s", fail="close",
                 loc_extra="", main_extra="", tcp_agents=False,
                 loglevel="warn", ssl=False, srv_extra="",
                 http_ready=True, sub="", go_agent=None, mtls=False,
                 quic=False,
                 agent_tls=True, client_cert=True, wrong_ca=False,
                 loc_blocks="", server_hosts=None, server_suffix=None,
                 group_extra="", extra_groups=None,
                 loc_group="xngin_group waf;", server_blocks=None,
                 module_so=None, backend_delay=0, agent_ready=True,
                 keepalive=1, worker_connections=512, workers=1,
                 agent_san=None, nginx_env=None):
        """workers: worker_processes (default 1). With N > 1 the main
        listen is reuseport (new client connections spread over the
        workers), the stack waits at start() until every worker has a
        ready conn to each agent, and statuses() reads every worker's
        xngin_status. The single-worker helpers status() and
        wait_ready() still work but read one worker only: whichever
        accepts on the unix socket.
        Tests that rely on what one worker saw (per-worker counters,
        "the" conn list, reload notes on the old worker) must keep
        workers=1. Linux only for N > 1 (reuseport)."""
        self.module_so = MODULE_SO if module_so is None else module_so
        # nginx_env: extra environment for the nginx master (an
        # LD_PRELOAD shim, sanitizer options); workers are forked from
        # it, so what it loads at start stays loaded in them.
        # XNGIN_FAULT (the module's fault hook) also gets an `env`
        # line, so the workers' cleared environment keeps it
        self.nginx_env = nginx_env
        if sub:
            root = os.path.join(root, sub)
        self.root = root
        self.ssl = ssl
        self.http_ready = http_ready
        self.keepalive = keepalive      # agent conns per worker and agent
        # agent_ready=False: the stack's agents never finish HELLO on
        # purpose (TLS or version mismatch), so start() must not wait
        # for their conns
        self.agent_ready = agent_ready
        self.backend_delay = backend_delay
        self.workers = workers
        # xngin_timeout of the generated server. 2 s: a slow runner can
        # stall a verdict past a few hundred ms, and the retry that
        # follows breaks exact counts. A test that waits for the
        # timeout sets a short one itself
        self.timeout = timeout
        self.listen_port = free_port()
        # one per-worker TCP listen for the readiness server (workers > 1)
        self.ready_port = free_port() if workers > 1 else None
        self.backend_port = free_port()
        # /tmp, not root: AF_UNIX sun_path limit (see Agent)
        self.ready_sock = (f"/tmp/xngin-{os.getpid()}-ready-"
                           f"{next(_sock_seq)}.sock")
        os.makedirs(os.path.join(root, "logs"), exist_ok=True)

        listen_opts = ""
        if ssl:
            self.cert = os.path.join(root, "cert.pem")
            self.key = os.path.join(root, "key.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", self.key, "-out", self.cert, "-days", "1",
                 "-subj", "/CN=localhost"],
                check=True, capture_output=True)
            listen_opts = " ssl"
            srv_extra = (f"ssl_certificate {self.cert};\n        "
                         f"ssl_certificate_key {self.key};\n        "
                         + srv_extra)
            if quic:
                # same port, UDP: quic implies TLS1.3 + h3
                srv_extra = (f"listen {self.listen_port} quic;\n        "
                             + srv_extra)

        # agent_san: the agent cert's subjectAltName (CN xngin-agent)
        certs = None
        if mtls:
            certs = (gen_mtls_certs(root) if agent_san is None else
                     gen_mtls_certs(root, agent_san, "xngin-agent"))
        agent_tls_cfg = ({"cert": certs["agent_cert"],
                          "key": certs["agent_key"],
                          "client_ca": certs["ca"]}
                         if certs and agent_tls else None)
        self.agents = [Agent(root, i, r, tcp=tcp_agents, tls=agent_tls_cfg)
                       for i, r in enumerate(agents_rules)]
        if go_agent:
            self.agents[0].cmd = go_agent
        # agent addresses wait_agents expects in xngin_status: the ones
        # written into the config as is; a TCP agent whose address is
        # replaced by a server_hosts hostname is not waited for
        self.wait_addrs = set()
        lines = []
        for i, a in enumerate(self.agents):
            addr = a.addr
            if server_hosts and server_hosts[i] and a.tcp:
                addr = f"{server_hosts[i]}:{a.port}"
            else:
                self.wait_addrs.add(addr)
            sfx = server_suffix[i] if server_suffix else ""
            lines.append(f"server {addr}{sfx};")
        servers = "\n        ".join(lines)

        tls_conf = ""
        if mtls:
            trusted = certs["ca"]
            if wrong_ca:
                # engine trusts an unrelated CA -> agent cert rejected
                ca2 = os.path.join(root, "ca2")
                os.makedirs(ca2, exist_ok=True)
                trusted = gen_mtls_certs(ca2)["ca"]
            lines = ["ssl on;",
                     f"ssl_trusted_certificate {trusted};"]
            if client_cert:
                lines += [f"ssl_certificate {certs['engine_cert']};",
                          f"ssl_certificate_key {certs['engine_key']};"]
            tls_conf = "\n        ".join(lines)

        self.conf = os.path.join(root, "nginx.conf")
        # extra server{} blocks (e.g. SNI vhosts on the same listen):
        # a callable receives this half-built Stack (ports and cert/key
        # paths are already set) and returns raw nginx config
        sblocks = server_blocks(self) if callable(server_blocks) \
            else (server_blocks or "")
        groups = ""
        for gname, spec in (extra_groups or {}).items():
            extra = ""
            if isinstance(spec, dict):
                extra = spec.get("extra", "")
                spec = spec["servers"]
            addrs = [a if isinstance(a, str) else self.agents[a].addr
                     for a in spec]
            self.wait_addrs.update(
                a for a in addrs if a in {x.addr for x in self.agents})
            srvs = "\n        ".join(f"server {a};" for a in addrs)
            groups += (f"\n    xngin_agent_group {gname} {{\n"
                       f"        {srvs}\n        {extra}\n"
                       f"        keepalive 1;\n    }}\n")

        # group_extra may set its own ping_interval
        ping = ("" if "ping_interval" in group_extra
                else "ping_interval 60s;")
        main = f"""
    xngin_agent_group waf {{
        {servers}
        {group_extra}
        {tls_conf}
        keepalive {keepalive};
        {ping}
    }}
{groups}
{main_extra}"""
        with open(self.conf, "w") as f:
            f.write(NGINX_CONF.format(
                load_module=("load_module %s;" % self.module_so
                             if self.module_so else ""),
                root=root, loglevel=loglevel,
                # nginx clears the workers' environment but for the
                # variables `env` names: the fault hook reads its
                # spec in the worker
                core_env=("env XNGIN_FAULT;"
                          if "XNGIN_FAULT" in (self.nginx_env or {})
                          else ""),
                worker_connections=worker_connections,
                backend_port=self.backend_port,
                listen_port=self.listen_port,
                # workers > 1: one socket per worker, so new client
                # connections reach every worker
                listen_opts=listen_opts
                + (" reuseport" if workers > 1 else ""),
                ready_sock=self.ready_sock,
                ready_tcp=(f"listen 127.0.0.1:{self.ready_port} reuseport;"
                           if self.ready_port else ""),
                workers=workers,
                srv_extra=srv_extra,
                timeout=timeout, fail=fail,
                loc_extra=loc_extra, loc_blocks=loc_blocks,
                loc_group=loc_group, server_blocks=sblocks,
                main_extra=main))
        self.procs = []
        self._launcher = None      # Popen of the last nginx start
        # the process group of the started nginx (its master leads one:
        # setsid), recorded once at the start: stop() needs it when the
        # master is gone and left a worker behind
        self._pgid = None
        self._opener = None

    def url(self, path="/"):
        scheme = "https" if self.ssl else "http"
        return f"{scheme}://127.0.0.1:{self.listen_port}{path}"

    def request(self, path="/", method="GET", headers=None, data=None,
                timeout=5):
        # one opener per stack: building one loads the CA bundle; a
        # second one built by a racing thread is harmless
        if self._opener is None:
            handlers = [_NoRedirect]
            if self.ssl:
                import ssl as _ssl
                handlers.append(urllib.request.HTTPSHandler(
                    context=_ssl._create_unverified_context()))
            self._opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(self.url(path), method=method,
                                     data=data, headers=headers or {})
        try:
            with self._opener.open(req, timeout=timeout) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def start(self):
        self._spawn_backend()
        self.start_agents()
        self._start_nginx()
        self.wait_backend()
        self.wait_agents()
        return self

    def _spawn_backend(self):
        blog = open(os.path.join(self.root, "backend.log"), "w")
        argv = [sys.executable, os.path.join(HARNESS, "backend.py"),
                str(self.backend_port)]
        if self.backend_delay:
            argv.append(str(self.backend_delay))
        self.procs.append(subprocess.Popen(argv, stdout=blog, stderr=blog))
        blog.close()

    def start_agents(self):
        """spawn every agent first, then wait for each: their start-ups
        overlap"""
        for a in self.agents:
            a.spawn(self.root)
        for a in self.agents:
            a.wait_ready()

    def _start_nginx(self):
        for _ in range(3):
            env = None
            if self.nginx_env:
                env = dict(os.environ, **self.nginx_env)
            self._launcher = subprocess.Popen(
                [NGINX_BIN, "-c", self.conf, "-p", self.root],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=env)
            self.procs.append(self._launcher)
            try:
                self.wait_nginx()
                self._track_group()
                return
            except RuntimeError:
                # a server outside the harness (or one with
                # SO_REUSEADDR, which the hold lets in) took the port
                # before nginx: retry on a fresh one when bind() was
                # the failure
                try:
                    bind_failed = "could not bind" in self.error_log()
                except OSError:
                    bind_failed = False
                if not bind_failed:
                    raise
                # the failed nginx bound the readiness socket and left
                # the file behind: the next one would fail on it
                with open(self.conf) as f:
                    conf = f.read()
                # so are any `listen unix:` sockets it bound before the
                # TCP listener failed
                for path in [self.ready_sock] + re.findall(
                        r"listen\s+unix:([^\s;]+)", conf):
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
                old, self.listen_port = self.listen_port, free_port()
                # port is always followed by ';' or ' ' (listen opts) —
                # the terminator keeps prefix ports safe
                conf = conf.replace(f"listen {old};",
                                    f"listen {self.listen_port};")
                conf = conf.replace(f"listen {old} ",
                                    f"listen {self.listen_port} ")
                # and a listen on a specific address of the same port
                # (`listen 127.0.0.1:<port> ssl;`) moves with it
                conf = re.sub(rf"(listen\s+\S+:){old}(?=[ ;])",
                              rf"\g<1>{self.listen_port}", conf)
                if self.ready_port:
                    oldr, self.ready_port = self.ready_port, free_port()
                    conf = conf.replace(
                        f"listen 127.0.0.1:{oldr} reuseport;",
                        f"listen 127.0.0.1:{self.ready_port} reuseport;")
                with open(self.conf, "w") as f:
                    f.write(conf)
        raise RuntimeError("nginx could not bind after 3 ports; see "
                           + os.path.join(self.root, "logs", "error.log"))

    def _track_group(self):
        """record the process group the new master leads. The pid file
        appears after the master's setsid (nginx writes it once
        daemonised); an nginx without a group of its own (daemon off)
        records none"""
        pidfile = os.path.join(self.root, "nginx.pid")

        def read():
            try:
                with open(pidfile) as f:
                    return int(f.read().strip())
            except (OSError, ValueError):
                return None
        master = poll(read, lambda m: m is not None, 5.0)
        self._pgid = master if master and _own_group(master) else None

    def wait_ready(self):
        """nginx answers, the backend listens and every harness agent
        has a ready conn in the worker (for the first request after a
        start or a reload). Relies on worker_processes 1 (with
        workers > 1 see wait_agents); after a reload, call it only once
        the old worker has exited, or the old worker may answer the
        status request."""
        self.wait_nginx()
        self.wait_backend()
        self.wait_agents()

    def _raise_if_nginx_failed(self):
        """the current launcher exited non-zero: nginx could not start
        (a daemonised launcher exits 0)"""
        rc = self._launcher.poll() if self._launcher else None
        if rc:
            raise RuntimeError(f"nginx exited with {rc}; see "
                               + os.path.join(self.root, "logs",
                                              "error.log"))

    def _launched(self):
        """the launcher daemonised (exit 0): nginx has bound every
        listen. Until then whatever answers on the port may be another
        server, even another nginx, while ours still retries its bind.
        A daemon off nginx IS the launcher: still running is all the
        startup there is, and only its own bound listen answers the
        probe with 204"""
        if self._launcher is None or self._launcher.poll() == 0:
            return True
        try:
            with open(self.conf) as f:
                foreground = "daemon off" in f.read()
        except OSError:
            foreground = False
        return foreground and self._launcher.poll() is None

    def wait_nginx(self, timeout=10.0):
        """nginx is up: its launcher daemonised (exit 0, so nginx has
        bound every listen: until then whatever answers on the port may
        be another server, even another nginx, while ours still retries
        its bind) and the port answers. No probe before that, and none
        past the deadline: a probe of a foreign server that stalls its
        answer must not hold up the launcher check"""
        deadline = time.monotonic() + timeout
        while True:
            self._raise_if_nginx_failed()
            left = deadline - time.monotonic()
            if left <= 0:
                raise RuntimeError(
                    ("nginx did not come up" if self.http_ready
                     else "nginx not listening")
                    + "; see " + os.path.join(self.root, "logs",
                                              "error.log"))
            if self._launched():
                try:
                    if not self.http_ready:
                        # handshake-level tests can't complete an HTTP
                        # probe
                        socket.create_connection(
                            ("127.0.0.1", self.listen_port),
                            min(1.0, left)).close()
                        return
                    # only nginx counts. Not the status: a stack whose
                    # default server is a vhost of its own answers the
                    # probe from there
                    st, hdrs, _ = self.request("/__xngin_probe__",
                                               timeout=min(5.0, left))
                    if st == 204 or hdrs.get("Server", "").startswith(
                            SERVER_NAMES):
                        return
                except Exception:
                    pass
            time.sleep(min(POLL_INTERVAL, max(0.0, left)))

    def wait_backend(self, timeout=20.0):
        deadline = time.monotonic() + timeout
        backend = self.procs[0]
        while True:
            try:
                socket.create_connection(
                    ("127.0.0.1", self.backend_port), 1).close()
                return
            except OSError:
                pass
            if backend.poll() is not None:
                raise RuntimeError("backend exited; see " + os.path.join(
                    self.root, "backend.log"))
            if time.monotonic() > deadline:
                raise RuntimeError(
                    f"backend not listening on {self.backend_port} "
                    f"after {timeout}s")
            time.sleep(0.02)

    def wait_agents(self, timeout=20.0):
        """Poll xngin_status until each (group, agent) entry naming one
        of this stack's agents has a ready conn. Other entries (dead
        sockets, hostnames) are not waited for. The deadline covers the
        engine's handshake deadline plus a reconnect. One worker
        answers (worker_processes 1); after a reload the old worker may
        answer until it exits. With workers > 1 it polls through the
        reuseport listen until `workers` distinct worker pids reported
        every agent ready; an old worker still draining after a reload
        may count as one of them."""
        mine = self.wait_addrs
        if not (self.agent_ready and mine):
            return
        deadline = time.monotonic() + timeout
        last = None
        ready_pids = set()
        while True:
            for a in self.agents:
                if a.addr in mine and a.proc.poll() is not None:
                    raise RuntimeError(
                        f"agent{a.idx} exited ({a.proc.returncode}); see "
                        + os.path.join(self.root, f"agent{a.idx}.log"))
            missing = None
            try:
                st, body = self._ready_status(tcp=self.workers > 1)
                last = body.decode(errors="replace")
                if st == 200:
                    doc = json.loads(body)
                    groups = doc["groups"]
                    seen = {a["addr"] for g in groups for a in g["agents"]}
                    missing = sorted(mine - seen)
                    pending = [
                        f"{g['name']}/{a['addr']}"
                        for g in groups
                        for a in g["agents"]
                        if a["addr"] in mine
                        and not any(c["ready"] for c in a["conns"])]
                    if not (missing or pending):
                        ready_pids.add(doc["worker"])
                        if len(ready_pids) >= self.workers:
                            return
                    last = (f"workers ready: {len(ready_pids)}/"
                            f"{self.workers}; not ready: "
                            + ", ".join(pending))
                else:
                    last = f"status {st}: {last}"
            except Exception as e:
                last = repr(e)
            if missing:
                # the status lists every configured agent: a miss means
                # its addr text no longer matches, not a slow start
                raise RuntimeError(
                    "agents not in any xngin_status group: "
                    + ", ".join(missing) + f" (status: {body!r:.300})")
            if time.monotonic() > deadline:
                raise RuntimeError(
                    f"agent conns not ready after {timeout}s ({last}); "
                    "pass agent_ready=False for agents that never finish "
                    "HELLO on purpose; " + self._nginx_state())
            time.sleep(0.02)

    def _nginx_state(self, tail=4000):
        """for a failed wait: whether the master still runs, and the
        end of error.log (a CI job log has no other copy of it)"""
        try:
            master = self.master_pid()
            state = f"master {master} " + (
                "running" if _alive(master) else "gone")
        except (OSError, ValueError) as e:
            state = f"no master pid ({e!r})"
        path = os.path.join(self.root, "logs", "error.log")
        try:
            with open(path, errors="replace") as f:
                log = f.read()
        except OSError as e:
            log = f"(unreadable: {e!r})"
        if len(log) > tail:
            log = "...\n" + log[-tail:]
        return f"{state}; {path}:\n{log}"

    def _ready_status(self, tcp=False):
        if tcp:
            # a new connection (new source port) per call: reuseport
            # hashes it to one of the workers' sockets
            sock = socket.socket()
            addr = ("127.0.0.1", self.ready_port)
        else:
            sock = socket.socket(socket.AF_UNIX)
            addr = self.ready_sock
        sock.settimeout(5)
        try:
            sock.connect(addr)
            sock.sendall(b"GET /__xngin_ready__ HTTP/1.0\r\n"
                         b"Host: localhost\r\n\r\n")
            data = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        finally:
            sock.close()
        head, _, body = data.partition(b"\r\n\r\n")
        return int(head.split(None, 2)[1]), body

    def status(self):
        """xngin_status of the worker as parsed JSON (one worker:
        worker_processes 1; with workers > 1 whichever worker accepts
        on the unix socket; after a reload the old worker may answer
        until it exits)."""
        st, body = self._ready_status()
        if st != 200:
            raise RuntimeError(f"xngin_status {st}: {body!r:.300}")
        return json.loads(body)

    def statuses(self, timeout=10.0):
        """{worker pid: parsed xngin_status} from `workers` distinct
        workers, read through the per-worker reuseport listen (needs
        workers > 1). After a reload an old worker still draining may
        be among them."""
        if not self.ready_port:
            raise RuntimeError("statuses() needs Stack(workers=N > 1)")
        deadline = time.monotonic() + timeout
        seen = {}
        while len(seen) < self.workers:
            st, body = self._ready_status(tcp=True)
            if st != 200:
                raise RuntimeError(f"xngin_status {st}: {body!r:.300}")
            doc = json.loads(body)
            seen[doc["worker"]] = doc
            if time.monotonic() > deadline:
                raise RuntimeError(
                    f"saw {len(seen)}/{self.workers} workers in {timeout}s")
        return seen

    def master_pid(self):
        with open(os.path.join(self.root, "nginx.pid")) as f:
            return int(f.read().strip())

    def worker_pids(self):
        return set(_children(self.master_pid()))

    def log(self, name):
        """the text of log file `name` under logs/"""
        with open(os.path.join(self.root, "logs", name)) as f:
            return f.read()

    def access_log(self):
        return self.log("access.log")

    def wait_log(self, pred, timeout=5.0, name="access.log"):
        """log file `name` once pred(log) holds (a str: once it contains
        that text), else the last read at `timeout`. nginx writes a
        request's line after sending the response, so the client can
        be done before the line is there"""
        if isinstance(pred, str):
            text = pred

            def has_text(log):
                return text in log
            pred = has_text
        return poll(lambda: self.log(name), pred, timeout)

    def error_log(self):
        return self.log("error.log")

    def nginx_t(self):
        """(returncode, stderr) of `nginx -t` on this stack's config"""
        p = subprocess.run([NGINX_BIN, "-t", "-c", self.conf, "-p", self.root],
                           capture_output=True, text=True)
        return p.returncode, p.stderr

    def stop(self):
        master = None
        pidfile = os.path.join(self.root, "nginx.pid")
        try:
            if os.path.exists(pidfile):
                with open(pidfile) as f:
                    master = int(f.read().strip())
                os.kill(master, signal.SIGQUIT)
        except Exception:
            # gone (or never started): its process group, recorded at
            # the start, may still hold a worker
            master = None
        pgid = self._pgid
        for a in self.agents:
            if a.proc:
                a.proc.terminate()
        for p in self.procs:
            p.terminate()
        for p in self.procs + [a.proc for a in self.agents if a.proc]:
            try:
                p.wait(timeout=3)
            except Exception:
                p.kill()
                try:
                    p.wait(timeout=3)   # reap it
                except Exception:
                    pass
        # gcov writes nginx's counters when its processes exit: a
        # coverage run waits for every one of them (the whole process
        # group: a worker can outlive its master), so the report never
        # misses a late exit. The kill, the waits and the socket
        # cleanup all come before the warning: under -W error it raises
        # out of stop()
        killed = survivors = None
        if ((master is not None or pgid is not None)
                and os.environ.get("XNGIN_COVERAGE") == "1"
                and not _wait_nginx_gone(master, pgid,
                                         COVERAGE_EXIT_WAIT)):
            # the workers too: an orphaned worker would write its
            # counters after the report was made
            killed = True
            survivors = _kill_nginx(master, pgid)
        # agents leave their unix socket files behind; nginx removes the
        # ready socket itself when the master exits, so unlink it only
        # when no master is left to do that (failed or killed start)
        socks = [a.sock for a in self.agents if not a.tcp]
        if master is None or killed or not _alive(master):
            socks.append(self.ready_sock)
        for path in socks:
            try:
                os.unlink(path)
            except OSError:
                pass
        if not killed and _nginx_running(master, pgid):
            _stopping[:] = ([e for e in _stopping if _nginx_running(*e)]
                            + [(master, pgid)])
        # done with the group (or _stopping has it): its id must not
        # name another's group in a later stop() once it is reused
        self._pgid = None
        if survivors:
            raise RuntimeError(
                f"nginx processes {survivors} still run {KILL_WAIT:g} s "
                f"after SIGKILL (master {master}, group {pgid}, "
                f"{self.root})")
        if killed:
            warnings.warn(f"nginx (master {master}, group {pgid}) still "
                          f"ran {COVERAGE_EXIT_WAIT} s after SIGQUIT: "
                          f"killed with its workers, their coverage "
                          f"counters are lost ({self.root})")
