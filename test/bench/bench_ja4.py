#!/usr/bin/env python3
"""JA4 (xngin_tls_inspect) per-handshake cost benchmark.

Two TLS server blocks on one worker — one plain, one
`xngin_tls_inspect on` — both `empty_gif` (no upstream/agent noise).
Per sample: TCP connect + TLS handshake + one GET, then close.

Metrics per lane (off vs on, interleaved to cancel drift):
  hs_us   wall-time of connect()+handshake, median (+IQR)
  cpu_us  nginx worker CPU consumed per conn — read from
          /proc/<wpid>/stat (utime+stime).  JA4's cost (ch_raw
          memcpy + byte-parse + 2xSHA256 + hello storage) is ~µs —
          invisible inside the ~ms handshake wall but it isolates
          in worker CPU since the fp path adds no syscalls.
  aa      A/A pair (off vs off) as the noise floor for both metrics.

Usage: python3 test/bench/bench_ja4.py [--conns 400]
Env: XNGIN_NGINX_BIN, XNGIN_MODULE_SO (defaults per stacklib).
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
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "harness"))
import stacklib                                   # noqa: E402

CONF = """\
load_module {module_so};
error_log {root}/logs/error.log warn;
pid {root}/nginx.pid;
worker_processes 1;
daemon on;
master_process on;

events {{ worker_connections 4096; }}

http {{
    access_log off;

    server {{
        listen {ps_off} ssl;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        location /baseline {{ empty_gif; }}
    }}

    server {{
        listen {ps_on} ssl;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        xngin_tls_inspect on;
        location /baseline {{ empty_gif; }}
    }}
}}
"""


def worker_pid(master_pid):
    """sole nginx worker: the child whose ppid is the master pid"""
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        # fields[1] is state (index 1 after comm), ppid is index 2
        if int(fields[1]) == master_pid:
            return int(d)
    raise RuntimeError("nginx worker not found under master "
                       + str(master_pid))


def proc_cpu_us(pid):
    """utime+stime jiffies -> microseconds (USER_HZ is 100 on linux)"""
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) * 10000


def make_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


CTX = make_ctx()


def hs_once(port):
    """connect+handshake wall us; one GET to close the handshake path"""
    t0 = time.perf_counter_ns()
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s = CTX.wrap_socket(s, server_hostname="localhost")
    t_hs = (time.perf_counter_ns() - t0) / 1e3
    s.sendall(b"GET /baseline/x HTTP/1.0\r\nHost: x\r\n\r\n")
    while s.recv(65536):
        pass
    s.close()
    return t_hs


def q(v, p):
    s = sorted(v)
    return s[min(len(s) - 1, int(len(s) * p))] if v else 0.0


def run_pair(wpid, ports, conns):
    """Alternate off/on in large blocks: drift cancels across block
    pairs while worker-CPU sampling noise (background + boundary)
    amortizes over whole blocks instead of per-chunk."""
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
    out = []
    for times, cpu in acc:
        out.append({"hs_us": statistics.median(times),
                    "hs_p25": q(times, .25), "hs_p75": q(times, .75),
                    "cpu_us_per_conn": cpu / conns, "n": len(times)})
    return out


def report(name, off, on):
    dhs = on["hs_us"] - off["hs_us"]
    dcpu = on["cpu_us_per_conn"] - off["cpu_us_per_conn"]
    print(f"{name:6s} hs {off['hs_us']:7.0f} -> {on['hs_us']:7.0f}us "
          f"({dhs:+6.0f})  iqr {off['hs_p25']:.0f}-{off['hs_p75']:.0f}"
          f" / {on['hs_p25']:.0f}-{on['hs_p75']:.0f}   "
          f"cpu/conn {off['cpu_us_per_conn']:6.0f} -> "
          f"{on['cpu_us_per_conn']:6.0f}us ({dcpu:+6.0f})",
          flush=True)
    return (name, off, on, dhs, dcpu)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--conns", type=int, default=400)
    ap.add_argument("--rounds", type=int, default=3)
    args = ap.parse_args()

    root = subprocess.run(["mktemp", "-d", "/tmp/xngin-ja4bench-XXXXXX"],
                          capture_output=True, text=True).stdout.strip()
    os.makedirs(os.path.join(root, "logs"), exist_ok=True)

    cert, key = os.path.join(root, "cert.pem"), os.path.join(root, "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", "1",
         "-subj", "/CN=localhost"], check=True, capture_output=True)

    ports = {"ps_off": stacklib.free_port(), "ps_on": stacklib.free_port()}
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
                    ("127.0.0.1", ports["ps_off"]), 0.2)
                probe.close()
                break
            except OSError:
                time.sleep(0.05)
        # warm + verify both sides serve TLS
        for p in ports.values():
            hs_once(p)

        master = int(open(os.path.join(root, "nginx.pid")).read().strip())
        wpid = worker_pid(master)

        rows = []
        dhs_a, dcpu_a, dhs_j, dcpu_j = [], [], [], []
        for rnd in range(args.rounds):
            # noise floor: off vs off
            off, on = run_pair(wpid, (ports["ps_off"], ports["ps_off"]),
                               args.conns)
            n, o, x, dh, dc = report(f"aa{rnd}", off, on)
            rows.append((n, o, x))
            dhs_a.append(dh); dcpu_a.append(dc)
            # ja4 lane: inspect off vs on
            off, on = run_pair(wpid, (ports["ps_off"], ports["ps_on"]),
                               args.conns)
            n, o, x, dh, dc = report(f"ja4{rnd}", off, on)
            rows.append((n, o, x))
            dhs_j.append(dh); dcpu_j.append(dc)

        print("\n=== mean deltas over rounds ===")
        print(f"aa   hs {statistics.median(dhs_a):+.0f}us   "
              f"cpu/conn {statistics.median(dcpu_a):+.0f}us  (noise)")
        print(f"ja4  hs {statistics.median(dhs_j):+.0f}us   "
              f"cpu/conn {statistics.median(dcpu_j):+.0f}us")

        print(f"\nresults dir: {root}")
        with open(os.path.join(root, "bench_ja4.json"), "w") as f:
            json.dump({
                "lanes": {n: {"off": o, "on": x} for n, o, x in rows},
                "aa_dcpu": dcpu_a, "ja4_dcpu": dcpu_j,
                "aa_dhs": dhs_a, "ja4_dhs": dhs_j}, f, indent=2)
    finally:
        proc.terminate()
        pidfile = os.path.join(root, "nginx.pid")
        if os.path.exists(pidfile):
            try:
                os.kill(int(open(pidfile).read().strip()),
                        signal.SIGTERM)
            except OSError:
                pass


if __name__ == "__main__":
    main()
