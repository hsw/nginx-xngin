"""Integration test stack: stub agent(s) + echo backend + nginx.

Requires:
  XNGIN_NGINX_BIN  nginx binary (default /tmp/nginx-xngin-install/sbin/nginx)
  XNGIN_MODULE_SO  module .so    (default /tmp/nginx-1.31.8/objs/...so)
"""

import itertools
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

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
SERVER_NAMES = ("nginx", "Angie", "freenginx")
HAVE_H2 = "http_v2_module" in _v      # http2 on / h2c listeners
HAVE_H3 = "http_v3_module" in _v      # listen quic / HTTP-3
HAVE_AUTH = "http_auth_request_module" in _v  # auth_request directive
HAVE_SLICE = "http_slice_module" in _v  # slice directive
HAVE_JA4T = sys.platform == "linux"   # TCP_SAVE_SYN / TCP_SAVED_SYN


def _version(name):
    for line in _v.splitlines():
        if line.startswith("nginx version: " + name + "/"):
            return tuple(int(x) for x in
                         line.split("/", 1)[1].split()[0].split("."))
    return None


# ngx_ssl_check_host() matches an IP address against the iPAddress SANs
# only from nginx 1.31.7 and freenginx 1.29.1 on; Angie's and older
# nginx's against the DNS SANs only
SSL_IP_NAME_IP_SAN_ONLY = (not IS_ANGIE
                           and ((_version("nginx") or (0,)) >= (1, 31, 7)
                                or (_version("freenginx") or (0,))
                                >= (1, 29, 1)))


def _knows(directive):
    """the server parses `directive` in a location: a probe for
    features a fork may lack. Only "unknown directive" says no, so a
    probe that breaks otherwise leaves the test to fail, not skip."""
    with tempfile.TemporaryDirectory() as d:
        conf = os.path.join(d, "probe.conf")
        with open(conf, "w") as f:
            f.write(f"pid {d}/probe.pid;\nevents {{}}\n"
                    "http { server { listen 127.0.0.1:1; "
                    f"location / {{ {directive} }} }} }}\n")
        try:
            out = subprocess.run([NGINX_BIN, "-t", "-q", "-p", d,
                                  "-e", "stderr", "-c", conf],
                                 capture_output=True, text=True,
                                 timeout=10)
        except OSError:
            return True
    return "unknown directive" not in out.stderr


HAVE_EARLY_HINTS = _knows("early_hints 1;")  # not in freenginx
HAVE_PROXY_TRAILERS = _knows("proxy_pass_trailers on;")  # not in freenginx

try:
    _cv = subprocess.run(["curl", "--version"], capture_output=True,
                         text=True, timeout=10).stdout
    HAVE_CURL_H3 = "HTTP3" in _cv
except OSError:
    HAVE_CURL_H3 = False

NGINX_CONF = """\
{load_module}
error_log {root}/logs/error.log {loglevel};
pid {root}/nginx.pid;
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


def free_port():
    while True:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        if p not in _ports_given:
            _ports_given.add(p)
            return p


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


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
                         f"{free_port()}.sock")
            self.listen = f"unix:{self.sock}"
            self.addr = f"unix:{self.sock}"
        self.rules_file = os.path.join(root, f"rules{idx}.json")
        self.stats_file = os.path.join(root, f"stats{idx}.json")
        self.proc = None
        self.cmd = None            # non-stub agent command template
        with open(self.rules_file, "w") as f:
            json.dump(rules, f)

    def start(self, root):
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
        if self.cmd:
            # no stats file for a foreign agent: probe the listen addr
            for _ in range(100):
                if self.proc.poll() is not None:
                    raise RuntimeError(f"agent{self.idx} exited early")
                try:
                    if self.tcp:
                        socket.create_connection(
                            ("127.0.0.1", self.port), 0.2).close()
                        return
                    if os.path.exists(self.sock):
                        return
                except OSError:
                    pass
                time.sleep(0.05)
            raise RuntimeError("agent did not start")
        for _ in range(100):
            if os.path.exists(self.stats_file):
                return
            time.sleep(0.05)
        raise RuntimeError("agent did not start")

    def stats(self):
        for _ in range(20):
            try:
                with open(self.stats_file) as f:
                    return json.load(f)
            except Exception:
                time.sleep(0.05)
        return {}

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


class Stack:
    def __init__(self, root, agents_rules, timeout="300ms", fail="close",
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
                 agent_san=None):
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
        if sub:
            root = os.path.join(root, sub)
        self.root = root
        self.ssl = ssl
        self.http_ready = http_ready
        # agent_ready=False: the stack's agents never finish HELLO on
        # purpose (TLS or version mismatch), so start() must not wait
        # for their conns
        self.agent_ready = agent_ready
        self.backend_delay = backend_delay
        self.workers = workers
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

    def url(self, path="/"):
        scheme = "https" if self.ssl else "http"
        return f"{scheme}://127.0.0.1:{self.listen_port}{path}"

    def request(self, path="/", method="GET", headers=None, data=None):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None

        handlers = [NoRedirect]
        if self.ssl:
            import ssl as _ssl
            handlers.append(urllib.request.HTTPSHandler(
                context=_ssl._create_unverified_context()))
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(self.url(path), method=method,
                                     data=data, headers=headers or {})
        try:
            with opener.open(req, timeout=5) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def start(self):
        blog = open(os.path.join(self.root, "backend.log"), "w")
        argv = [sys.executable, os.path.join(HARNESS, "backend.py"),
                str(self.backend_port)]
        if self.backend_delay:
            argv.append(str(self.backend_delay))
        self.procs.append(subprocess.Popen(argv, stdout=blog, stderr=blog))
        for a in self.agents:
            a.start(self.root)
        for _ in range(3):
            self.procs.append(subprocess.Popen(
                [NGINX_BIN, "-c", self.conf, "-p", self.root],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            try:
                self.wait_nginx()
                break
            except RuntimeError:
                # free_port() race: the probe socket is closed before
                # nginx binds, so another process can grab the port —
                # retry on a fresh one when bind() was the failure
                try:
                    bind_failed = "could not bind" in self.error_log()
                except OSError:
                    bind_failed = False
                if not bind_failed:
                    raise
                # the failed nginx bound the readiness socket and left
                # the file behind: the next one would fail on it
                try:
                    os.unlink(self.ready_sock)
                except OSError:
                    pass
                old, self.listen_port = self.listen_port, free_port()
                with open(self.conf) as f:
                    conf = f.read()
                # port is always followed by ';' or ' ' (listen opts) —
                # the terminator keeps prefix ports safe
                conf = conf.replace(f"listen {old};",
                                    f"listen {self.listen_port};")
                conf = conf.replace(f"listen {old} ",
                                    f"listen {self.listen_port} ")
                if self.ready_port:
                    oldr, self.ready_port = self.ready_port, free_port()
                    conf = conf.replace(
                        f"listen 127.0.0.1:{oldr} reuseport;",
                        f"listen 127.0.0.1:{self.ready_port} reuseport;")
                with open(self.conf, "w") as f:
                    f.write(conf)
        else:
            raise RuntimeError("nginx could not bind after 3 ports; see "
                               + os.path.join(self.root, "logs", "error.log"))
        self.wait_backend()
        self.wait_agents()
        return self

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

    def wait_nginx(self):
        if not self.http_ready:
            # handshake-level tests can't complete an HTTP probe
            for _ in range(100):
                try:
                    socket.create_connection(
                        ("127.0.0.1", self.listen_port), 1).close()
                    return
                except OSError:
                    time.sleep(0.1)
            raise RuntimeError("nginx not listening; see "
                               + os.path.join(self.root, "logs", "error.log"))
        for _ in range(100):
            try:
                # only nginx counts: another server holding the port
                # (our nginx is still retrying its bind) must not pass.
                # Not the status: a stack whose default server is a
                # vhost of its own answers the probe from there
                st, hdrs, _ = self.request("/__xngin_probe__")
                if st == 204 or hdrs.get("Server", "").startswith(SERVER_NAMES):
                    return
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError("nginx did not come up; see "
                           + os.path.join(self.root, "logs", "error.log"))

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
                    "HELLO on purpose; see "
                    + os.path.join(self.root, "logs", "error.log"))
            time.sleep(0.02)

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
        out = subprocess.run(["pgrep", "-P", str(self.master_pid())],
                             capture_output=True, text=True).stdout
        return {int(p) for p in out.split()}

    def access_log(self):
        with open(os.path.join(self.root, "logs", "access.log")) as f:
            return f.read()

    def error_log(self):
        with open(os.path.join(self.root, "logs", "error.log")) as f:
            return f.read()

    def nginx_t(self):
        """(returncode, stderr) of `nginx -t` on this stack's config"""
        p = subprocess.run([NGINX_BIN, "-t", "-c", self.conf, "-p", self.root],
                           capture_output=True, text=True)
        return p.returncode, p.stderr

    def stop(self):
        master = None
        try:
            pidfile = os.path.join(self.root, "nginx.pid")
            if os.path.exists(pidfile):
                with open(pidfile) as f:
                    master = int(f.read().strip())
                os.kill(master, signal.SIGQUIT)
        except Exception:
            master = None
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
                    p.wait(timeout=3)   # reap: a zombie still passes _alive()
                except Exception:
                    pass
        # agents leave their unix socket files behind; nginx removes the
        # ready socket itself when the master exits, so unlink it only
        # when no master is left to do that (failed or killed start)
        socks = [a.sock for a in self.agents if not a.tcp]
        if master is None or not _alive(master):
            socks.append(self.ready_sock)
        for path in socks:
            try:
                os.unlink(path)
            except OSError:
                pass
