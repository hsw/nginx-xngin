#!/usr/bin/env python3
"""Worker-CPU cost of fingerprint capture, on/off.

bench_fp.py measures latency; the "no-patch costs CPU" claim needs the
worker CPU itself: run a FIXED amount of work against paired off/on
servers and read the worker's utime+stime from /proc.  Same conf as
bench_fp.py (plain server vs `xngin_h2_inspect on`; msg_callback + CH
capture + JA4 + recv tee all land on the "on" side).

Lanes:
  churn-h1c  cleartext conns, 1 req each       (ls->handler + tee alloc)
  churn-h1s  TLS conns, 1 req each             (CH capture + JA4 + tee)
  churn-h2s  TLS h2 conns, 1 req each          (full fp path)
  warm-h1s   keepalive h1s, N reqs/conn        (steady-state residue)
  warm-h2s   keepalive h2s, N reqs/conn        (tee must be gone)

Interleaved off/on/off/on rounds cancel drift.  Report: worker CPU per
unit work and aggregate throughput while one worker was loaded.

Env: XNGIN_NGINX_BIN, XNGIN_MODULE_SO (defaults per stacklib).
"""

import argparse
import os
import socket
import ssl
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "harness"))
import stacklib                                   # noqa: E402
import h2fp                                       # noqa: E402

CONF = """\
load_module {module_so};
error_log {root}/logs/error.log warn;
pid {root}/nginx.pid;
worker_processes 1;
daemon on;
master_process on;

events {{ worker_connections 512; }}

http {{
    access_log off;

    server {{
        listen {p_off};
        listen {ps_off} ssl;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        http2 on;
        keepalive_requests 1000000;
        location /baseline {{ empty_gif; }}
    }}

    server {{
        listen {p_on};
        listen {ps_on} ssl;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        http2 on;
        xngin_h2_inspect on;
        location /baseline {{ empty_gif; }}
    }}
}}
"""

SETTINGS = [(h2fp.S_TABLE, 65536), (h2fp.S_STREAMS, 1000),
            (h2fp.S_WINDOW, 6291456), (h2fp.S_FRAME, 16384)]
REQ = b"GET /baseline/x HTTP/1.1\r\nHost: x\r\n\r\n"

_tls_ctxs = {}
_tls_lock = threading.Lock()


def tls_ctx(alpn):
    with _tls_lock:
        if alpn not in _tls_ctxs:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            c.set_alpn_protocols([alpn])
            _tls_ctxs[alpn] = c
    return _tls_ctxs[alpn]


def drain_h1(s):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            raise EOFError
        buf += chunk
    head, _, buf = buf.partition(b"\r\n\r\n")
    clen = 0
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            clen = int(line.split(b":")[1])
    while len(buf) < clen:
        chunk = s.recv(65536)
        if not chunk:
            raise EOFError
        buf += chunk


def worker_jiffies(master_pid):
    """sum utime+stime of all children of the nginx master."""
    total = 0
    for ent in os.listdir("/proc"):
        if not ent.isdigit():
            continue
        try:
            with open(f"/proc/{ent}/stat") as f:
                stat = f.read()
            rparen = stat.rindex(")")
            fields = stat[rparen + 2:].split()
            if int(fields[1]) != master_pid:      # ppid
                continue
            total += int(fields[11]) + int(fields[12])  # utime, stime
        except (OSError, ValueError, IndexError):
            continue
    return total


def run_timed(fn, workers, total_work):
    """run fn(n) on `workers` threads splitting total_work; returns wall s"""
    per = total_work // workers
    errs = []

    def one(n):
        try:
            fn(n)
        except Exception as e:
            errs.append(e)

    ts = [threading.Thread(target=one, args=(per,)) for _ in range(workers)]
    t0 = time.perf_counter()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    if errs:
        raise errs[0]
    return time.perf_counter() - t0


# ---------- workloads: fn(n) consumes n units ----------

errors = [0]
reconnects = [0]


def new_conn(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(10)
    s.connect(("127.0.0.1", port))
    return s


def churn_h1(port, use_ssl):
    ctx = tls_ctx("http/1.1") if use_ssl else None

    def fn(n):
        for _ in range(n):
            try:
                s = new_conn(port)
                if ctx:
                    s = ctx.wrap_socket(s, server_hostname="localhost")
                s.sendall(REQ)
                drain_h1(s)
                s.close()
            except Exception:
                errors[0] += 1
                try:
                    s.close()
                except Exception:
                    pass
    return fn


def warm_h1(port, reqs):
    ctx = tls_ctx("http/1.1")

    def fn(n):
        s = None
        try:
            for _ in range(n):
                if s is None:
                    s = new_conn(port)
                    s = ctx.wrap_socket(s, server_hostname="localhost")
                try:
                    s.sendall(REQ)
                    drain_h1(s)
                except (EOFError, ConnectionError, OSError) as e:
                    reconnects[0] += 1
                    if reconnects[0] <= 3:
                        print(f"    warm conn dropped: {e!r}",
                              flush=True)
                    s.close()
                    s = None
        finally:
            if s:
                s.close()
    return fn


def _h2_read_headers(s, buf, sid):
    while True:
        while len(buf) < 9:
            buf += s.recv(65536)
        n = int.from_bytes(buf[:3], "big")
        while len(buf) < 9 + n:
            buf += s.recv(65536)
        ft, sid_ = buf[3], int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
        buf = buf[9 + n:]
        if ft == h2fp.HEADERS and sid_ == sid:
            return buf


def churn_h2(port):
    ctx = tls_ctx("h2")

    def fn(n):
        for _ in range(n):
            try:
                s = new_conn(port)
                s = ctx.wrap_socket(s, server_hostname="localhost")
                if s.selected_alpn_protocol() != "h2":
                    s.close()
                    raise RuntimeError("ALPN did not pick h2")
                block = h2fp.headers_block("m,a,s,p", scheme="https",
                                           authority="127.0.0.1",
                                           path="/baseline/x")
                s.sendall(b"".join([
                    h2fp.PREFACE, h2fp.settings_frame(SETTINGS),
                    h2fp.frame(h2fp.HEADERS, 0x1 | 0x4, 3, block)]))
                _h2_read_headers(s, b"", 3)
                s.close()
            except Exception:
                errors[0] += 1
                try:
                    s.close()
                except Exception:
                    pass
    return fn


def warm_h2(port, reqs):
    ctx = tls_ctx("h2")

    def fn(n):
        s = None
        buf = b""
        sid = 3
        try:
            for _ in range(n):
                if s is None:
                    s = new_conn(port)
                    s = ctx.wrap_socket(s, server_hostname="localhost")
                    if s.selected_alpn_protocol() != "h2":
                        s.close()
                        raise RuntimeError("ALPN did not pick h2")
                    s.sendall(b"".join([h2fp.PREFACE,
                                        h2fp.settings_frame(SETTINGS)]))
                    buf, sid = b"", 3
                block = h2fp.headers_block("m,a,s,p", scheme="https",
                                           authority="127.0.0.1",
                                           path="/baseline/x")
                try:
                    s.sendall(h2fp.frame(h2fp.HEADERS, 0x1 | 0x4, sid,
                                         block))
                    buf = _h2_read_headers(s, buf, sid)
                    sid += 2
                except (EOFError, ConnectionError, OSError) as e:
                    reconnects[0] += 1
                    if reconnects[0] <= 3:
                        print(f"    warm conn dropped: {e!r}",
                              flush=True)
                    s.close()
                    s = None
        finally:
            if s:
                s.close()
    return fn


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=10,
                    help="client threads")
    ap.add_argument("--conns", type=int, default=4000,
                    help="conns per churn lane sample")
    ap.add_argument("--reqs", type=int, default=20000,
                    help="requests per warm lane sample")
    ap.add_argument("--rounds", type=int, default=2,
                    help="off/on interleave rounds per lane")
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    only = set(filter(None, args.only.split(",")))

    if not stacklib.HAVE_H2:
        sys.exit("nginx built without http_v2")

    root = subprocess.run(["mktemp", "-d", "/tmp/xngin-fpcpu-XXXXXX"],
                          capture_output=True, text=True).stdout.strip()
    os.makedirs(os.path.join(root, "logs"), exist_ok=True)
    cert, key = os.path.join(root, "cert.pem"), os.path.join(root, "key.pem")
    if os.environ.get("XNGIN_BENCH_EC"):
        keygen = ["openssl", "req", "-x509", "-newkey", "ec",
                  "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                  "-keyout", key, "-out", cert, "-days", "1",
                  "-subj", "/CN=localhost"]
    else:
        keygen = ["openssl", "req", "-x509", "-newkey", "rsa:2048",
                  "-nodes", "-keyout", key, "-out", cert, "-days", "1",
                  "-subj", "/CN=localhost"]
    subprocess.run(keygen, check=True, capture_output=True)

    ports = {k: stacklib.free_port()
             for k in ("p_off", "ps_off", "p_on", "ps_on")}
    conf = CONF.format(module_so=stacklib.MODULE_SO, root=root,
                       cert=cert, key=key, **ports)
    conf_path = os.path.join(root, "nginx.conf")
    with open(conf_path, "w") as f:
        f.write(conf)

    proc = subprocess.Popen([stacklib.NGINX_BIN, "-c", conf_path,
                             "-p", root],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                probe = socket.create_connection(
                    ("127.0.0.1", ports["p_off"]), 0.2)
                probe.close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            sys.exit(f"nginx didn't start; see {root}/logs/error.log")

        master = int(open(os.path.join(root, "nginx.pid")).read().strip())
        lanes = [
            ("churn-h1c", lambda p: churn_h1(p, False), "p_off", "p_on",
             args.conns),
            ("churn-h1s", lambda p: churn_h1(p, True), "ps_off", "ps_on",
             args.conns),
            ("churn-h2s", lambda p: churn_h2(p), "ps_off", "ps_on",
             args.conns),
            ("warm-h1s", lambda p: warm_h1(p, args.reqs // args.workers),
             "ps_off", "ps_on", args.reqs),
            ("warm-h2s", lambda p: warm_h2(p, args.reqs // args.workers),
             "ps_off", "ps_on", args.reqs),
        ]

        hz = os.sysconf("SC_CLK_TCK")
        print(f"# worker cpu per unit ({hz} jiffies/s); "
              f"{args.workers} client threads\n")
        print(f"{'lane':10s} {'side':4s} {'cpu/unit':>10s} "
              f"{'units/s':>9s} {'cpu%':>6s}")

        for name, mk, kp_off, kp_on, units in lanes:
            if only and name not in only:
                continue
            res = {}
            for r in range(args.rounds):
                order = (0, 1) if r % 2 == 0 else (1, 0)
                for side in order:
                    port = ports[kp_on if side else kp_off]
                    fn = mk(port)
                    for _ in range(5):
                        try:
                            fn(4)            # warm the path
                            break
                        except Exception:
                            time.sleep(0.3)
                    j0 = worker_jiffies(master)
                    wall = run_timed(fn, args.workers, units)
                    j1 = worker_jiffies(master)
                    print(f"  {name} {'on' if side else 'off'} "
                          f"round {r}: {wall:.1f}s, "
                          f"{(j1-j0)/hz:.1f}s cpu", flush=True)
                    cpu_s = (j1 - j0) / hz
                    res.setdefault(side, []).append(
                        (cpu_s / units, units / wall, 100 * cpu_s / wall))
            off = [x for t in res[0] for x in [t]]
            on = [x for t in res[1] for x in [t]]
            mo = tuple(sum(c[i] for c in off) / len(off) for i in range(3))
            mn = tuple(sum(c[i] for c in on) / len(on) for i in range(3))
            print(f"{name:10s} off  {mo[0]*1e6:8.2f}us {mo[1]:9.0f} "
                  f"{mo[2]:5.1f}%")
            print(f"{name:10s} on   {mn[0]*1e6:8.2f}us {mn[1]:9.0f} "
                  f"{mn[2]:5.1f}%")
            d = (mn[0] - mo[0]) / mo[0] * 100 if mo[0] else 0
            print(f"{name:10s} delta cpu/unit: {d:+.1f}%  "
                  f"(conn errors: {errors[0]}, "
                  f"reconnects: {reconnects[0]})\n")
    finally:
        proc.terminate()
        pidfile = os.path.join(root, "nginx.pid")
        if os.path.exists(pidfile):
            try:
                os.kill(int(open(pidfile).read().strip()), 15)
            except OSError:
                pass


if __name__ == "__main__":
    main()
