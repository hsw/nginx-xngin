#!/usr/bin/env python3
"""Cross-implementation TLS fingerprint cost bench (Linux only).

Lanes (each gets its own nginx conf, run sequentially on one worker):
  vanilla  plain nginx+openssl, no fingerprinting — the baseline
  phuslu   phuslu/nginx-ssl-fingerprint: OpenSSL patch serializes a
           compact ja_data blob inside the client_hello cb on EVERY
           handshake (unconditional); `ja3|ja4 off` only gates the
           lazy ngx_ssl_ja4() at $http_ssl_ja4 access.  off port =
           capture only, on port = capture + lazy compute.
  standalone our patch-free ssl-fingerprint/ dynamic module on the
           VANILLA binary via load_module + --fp-so; off port =
           inspection disabled, on port = `xngin_tls_inspect on` and
           `return 200 "$http_ssl_ja4"` (capture + lazy parse+emit —
           same shape as phuslu's lazy model)
  xngin    our dynamic module; off port = plain, on port =
           `xngin_tls_inspect on` + `return 200 "$xngin_ja4"` —
           ch_raw capture at handshake + lazy JA4 compute on the
           var access (same shape as phuslu's lazy model)

Metric: nginx worker CPU per conn (/proc/<wpid>/stat utime+stime)
plus handshake wall median.  Absolute cpu/conn on each "off" port vs
vanilla's isolates capture-side cost; on-vs-off isolates compute.

Usage: bench_fp_compare.py --nginx vanilla=/path/nginx,phuslu=/p/n[,standalone=/p/n]
      [--fp-so /path/ngx_http_ssl_fingerprint_module.so]
      [--module-so /path/ngx_http_xngin_module.so] [--conns 400] [--rounds 2]
"""

import argparse
import json
import os
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "harness"))
import stacklib                                   # noqa: E402

CONF_HEAD = """\
error_log {root}/logs/error.log warn;
pid {root}/nginx.pid;
worker_processes 1;
daemon on;
master_process on;

events {{ worker_connections 4096; }}

http {{
    access_log off;
    ssl_certificate {cert};
    ssl_certificate_key {key};
{servers}
}}
"""

SRV_VANILLA = """\
    server {{
        listen {p1} ssl;
        location / {{ return 200 "ok\\n"; }}
    }}
    server {{
        listen {p2} ssl;
        location / {{ return 200 "ok\\n"; }}
    }}
"""

SRV_PHUSLU = """\
    server {{
        listen {p1} ssl;
        ja3 off;
        ja4 off;
        location / {{ return 200 "ok\\n"; }}
    }}
    server {{
        listen {p2} ssl;
        location / {{ return 200 "$http_ssl_ja4\\n"; }}
    }}
"""

SRV_STANDALONE = """\
    server {{
        listen {p1} ssl;
        xngin_tls_inspect off;
        xngin_h2_inspect off;
        ja4 off;
        location / {{ return 200 "ok\\n"; }}
    }}
    server {{
        listen {p2} ssl;
        xngin_tls_inspect on;
        xngin_h2_inspect off;
        ja4 on;
        location / {{ return 200 "$http_ssl_ja4\\n"; }}
    }}
"""

SRV_XNGIN = """\
    server {{
        listen {p1} ssl;
        location / {{ empty_gif; }}
    }}
    server {{
        listen {p2} ssl;
        xngin_tls_inspect on;
        location / {{ return 200 "$xngin_ja4\\n"; }}
    }}
"""


def worker_pid(master_pid):
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        if int(fields[1]) == master_pid:
            return int(d)
    raise RuntimeError("nginx worker not found")


def proc_cpu_us(pid):
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) * 10000


CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def hs_once(port):
    t0 = time.perf_counter_ns()
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s = CTX.wrap_socket(s, server_hostname="localhost")
    t_hs = (time.perf_counter_ns() - t0) / 1e3
    s.sendall(b"GET /x HTTP/1.0\r\nHost: x\r\n\r\n")
    while s.recv(65536):
        pass
    s.close()
    return t_hs


def q(v, p):
    s = sorted(v)
    return s[min(len(s) - 1, int(len(s) * p))] if v else 0.0


def run_pair(wpid, ports, conns):
    acc = [([], 0), ([], 0)]
    BLOCK = max(conns // 5, 50)
    done = [0, 0]
    while done[0] < conns or done[1] < conns:
        for side in (0, 1):
            if done[side] >= conns:
                continue
            n = min(BLOCK, conns - done[side])
            c0 = proc_cpu_us(wpid)
            for _ in range(n):
                acc[side][0].append(hs_once(ports[side]))
            acc[side] = (acc[side][0],
                         acc[side][1] + proc_cpu_us(wpid) - c0)
            done[side] += n
    return [{"hs_us": statistics.median(t),
             "hs_iqr": (q(t, .25), q(t, .75)),
             "cpu_per_conn": c / conns} for t, c in acc]


def blast(wpid, port, dur, threads):
    """`threads` workers churning handshake+GET for `dur` wall seconds.
    Returns sustained conns/s, worker CPU utilization %, and p50/p99
    handshake latency — the saturation metrics a sequential sampler
    can't see."""
    res = []
    deadline = time.monotonic() + dur

    def churn():
        n, lat = 0, []
        while time.monotonic() < deadline:
            try:
                lat.append(hs_once(port))
                n += 1
            except OSError:
                pass
        res.append((n, lat))

    c0 = proc_cpu_us(wpid)
    t0 = time.monotonic()
    ths = [threading.Thread(target=churn) for _ in range(threads)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    wall = time.monotonic() - t0
    cpu = proc_cpu_us(wpid) - c0

    conns = sum(n for n, _ in res)
    lats = [l for _, ls in res for l in ls]
    return {"conns": conns,
            "conns_per_s": conns / wall,
            "cpu_pct": cpu / (wall * 1e6) * 100,
            "cpu_per_conn": cpu / conns if conns else 0,
            "hs_p50": q(lats, .5), "hs_p99": q(lats, .99)}


class Lane:
    def __init__(self, name, nginx_bin, srv_block, load_module=""):
        self.name = name
        self.nginx = nginx_bin
        self.srv = srv_block
        self.load_module = load_module
        self.off = self.on = None


def start_lane(lane, work, cert, key):
    root = subprocess.run(["mktemp", "-d",
                           f"/tmp/fpcmp-{lane.name}-XXXXXX"],
                          capture_output=True, text=True).stdout.strip()
    os.makedirs(os.path.join(root, "logs"), exist_ok=True)
    p1, p2 = stacklib.free_port(), stacklib.free_port()
    conf = CONF_HEAD.format(root=root, cert=cert, key=key,
                            servers=lane.srv.format(p1=p1, p2=p2))
    if lane.load_module:
        conf = f"load_module {lane.load_module};\n" + conf
    conf_path = os.path.join(root, "nginx.conf")
    with open(conf_path, "w") as f:
        f.write(conf)
    proc = subprocess.Popen([lane.nginx, "-c", conf_path, "-p", root],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                pr = socket.create_connection(("127.0.0.1", p1), 0.2)
                pr.close()
                break
            except OSError:
                if proc.poll() is not None:
                    raise RuntimeError(
                        f"{lane.name} nginx died; conf {conf_path}")
                time.sleep(0.05)
        for p in (p1, p2):
            hs_once(p)
        master = int(open(os.path.join(root, "nginx.pid")).read().strip())
        return root, proc, master, worker_pid(master), (p1, p2)
    except Exception:
        proc.terminate()
        raise


def stop_lane(root, proc):
    proc.terminate()
    pidfile = os.path.join(root, "nginx.pid")
    if os.path.exists(pidfile):
        try:
            os.kill(int(open(pidfile).read().strip()), signal.SIGTERM)
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nginx", required=True,
                    help="name=/path/nginx[,name=/path...] for "
                         "vanilla/phuslu/xngin lanes")
    ap.add_argument("--module-so", default="",
                    help="ngx_http_xngin_module.so for the xngin lane")
    ap.add_argument("--fp-so", default="",
                    help="ngx_http_ssl_fingerprint_module.so for the "
                         "standalone lane (loaded on the same nginx "
                         "binary given for it — normally vanilla's)")
    ap.add_argument("--conns", type=int, default=400)
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--stress", type=int, default=0, metavar="SECS",
                    help="sustained-load mode: SECS seconds per blast "
                         "instead of the sequential sampler")
    ap.add_argument("--threads", type=int, default=48)
    args = ap.parse_args()

    bins = dict(kv.split("=", 1) for kv in args.nginx.split(","))
    lanes = []
    if "vanilla" in bins:
        lanes.append(Lane("vanilla", bins["vanilla"], SRV_VANILLA))
    if "phuslu" in bins:
        lanes.append(Lane("phuslu", bins["phuslu"], SRV_PHUSLU))
    if "standalone" in bins:
        if not args.fp_so:
            sys.exit("standalone lane needs --fp-so")
        lanes.append(Lane("standalone", bins["standalone"],
                          SRV_STANDALONE, load_module=args.fp_so))
    if "xngin" in bins:
        so = args.module_so or stacklib.MODULE_SO
        lanes.append(Lane("xngin", bins["xngin"], SRV_XNGIN,
                          load_module=so))
    if not lanes:
        sys.exit("no lanes configured")

    work = subprocess.run(["mktemp", "-d", "/tmp/fpcmp-XXXXXX"],
                          capture_output=True, text=True).stdout.strip()
    cert, key = os.path.join(work, "cert.pem"), os.path.join(work, "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", "1",
         "-subj", "/CN=localhost"], check=True, capture_output=True)

    results = {}
    for lane in lanes:
        root, proc, master, wpid, ports = start_lane(lane, work,
                                                     cert, key)
        try:
            print(f"--- {lane.name} (ports {ports[0]}/{ports[1]}) ---")
            off_r, on_r = [], []
            for _ in range(args.rounds):
                if args.stress:
                    off = blast(wpid, ports[0], args.stress,
                                args.threads)
                    on = blast(wpid, ports[1], args.stress,
                               args.threads)
                    print(f"  off {off['conns_per_s']:6.0f} c/s "
                          f"{off['cpu_pct']:5.1f}%cpu "
                          f"p50 {off['hs_p50']:6.0f} p99 {off['hs_p99']:6.0f}us"
                          f"   on {on['conns_per_s']:6.0f} c/s "
                          f"{on['cpu_pct']:5.1f}%cpu "
                          f"p50 {on['hs_p50']:6.0f} p99 {on['hs_p99']:6.0f}us"
                          f"   (d {on['conns_per_s'] - off['conns_per_s']:+5.0f} c/s)",
                          flush=True)
                else:
                    off, on = run_pair(wpid, ports, args.conns)
                    print(f"  off hs {off['hs_us']:7.0f}us "
                          f"cpu/conn {off['cpu_per_conn']:5.0f}   "
                          f"on hs {on['hs_us']:7.0f}us "
                          f"cpu/conn {on['cpu_per_conn']:5.0f}   "
                          f"(d {on['cpu_per_conn'] - off['cpu_per_conn']:+5.0f})",
                          flush=True)
                off_r.append(off); on_r.append(on)
            def med(key):
                return (statistics.median(r[key] for r in off_r),
                        statistics.median(r[key] for r in on_r))
            if args.stress:
                (o_cs, x_cs) = med("conns_per_s")
                (o_cp, x_cp) = med("cpu_per_conn")
                (o_p99, x_p99) = med("hs_p99")
                results[lane.name] = {
                    "off": {"conns_per_s": o_cs, "cpu_per_conn": o_cp,
                            "hs_p99": o_p99},
                    "on": {"conns_per_s": x_cs, "cpu_per_conn": x_cp,
                           "hs_p99": x_p99},
                    "d_cps": x_cs - o_cs, "d_cpu": x_cp - o_cp,
                }
            else:
                (o_hs, x_hs) = med("hs_us")
                (o_cp, x_cp) = med("cpu_per_conn")
                results[lane.name] = {
                    "off": {"hs_us": o_hs, "cpu_per_conn": o_cp},
                    "on": {"hs_us": x_hs, "cpu_per_conn": x_cp},
                    "d_cpu": x_cp - o_cp, "d_hs": x_hs - o_hs,
                }
        finally:
            stop_lane(root, proc)

    if args.stress:
        print("\n=== summary (median sustained) ===")
        for name, r in results.items():
            print(f"{name:8s} off {r['off']['conns_per_s']:6.0f} c/s "
                  f"({r['off']['cpu_per_conn']:4.0f}us cpu/conn)   "
                  f"on {r['on']['conns_per_s']:6.0f} c/s "
                  f"({r['on']['cpu_per_conn']:4.0f}us cpu/conn)   "
                  f"rate d {r['d_cps']:+5.0f} c/s   "
                  f"cpu d {r['d_cpu']:+4.0f}us")
    else:
        print("\n=== summary (median worker cpu/conn, us) ===")
        base = results.get("vanilla", {}).get("off", {}) \
                 .get("cpu_per_conn")
        for name, r in results.items():
            vs = (f"{r['off']['cpu_per_conn'] - base:+5.0f}"
                  if base else "    -")
            print(f"{name:8s} off {r['off']['cpu_per_conn']:5.0f} "
                  f"(vs vanilla {vs})   "
                  f"on {r['on']['cpu_per_conn']:5.0f} "
                  f"(on-off {r['d_cpu']:+5.0f})   "
                  f"dhs {r['d_hs']:+5.0f}us")
    out = os.path.join(work, "bench_fp_compare.json")
    with open(out, "w") as f:
        json.dump(results, f, indent=2)
    print("results:", out)


if __name__ == "__main__":
    main()
