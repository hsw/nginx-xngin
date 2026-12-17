#!/usr/bin/env python3
"""Legacy fingerprint output spot-check: standalone ssl-fingerprint
module vs phuslu/nginx-ssl-fingerprint, byte-for-byte.

This compares the legacy JA4/greased variables and the common curl
h2 shape.  It is not a canonical h2-format contract: the standalone
module now intentionally uses xngin's canonical h2 rendering (for
example bare GREASE and priority frames), which phuslu does not
implement.

Spins each lane's nginx (phuslu patched binary; standalone = vanilla
binary + load_module .so) on its own port with an identical server
block returning the fingerprint variables, then fires several TLS
clients at both and diffs the response bodies:

  - python ssl ctx (default TLS1.3)
  - openssl s_client -tls1_2
  - curl --http1.1 and curl --http2 (nghttp2)

Usage:
  fp_parity.py --nginx phuslu=/p/nginx,standalone=/p/nginx --fp-so /p/x.so
"""

import argparse
import os
import socket
import ssl
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "harness"))
import stacklib                                   # noqa: E402

CONF = """\
error_log {root}/logs/error.log warn;
pid {root}/nginx.pid;
worker_processes 1;
daemon on;
master_process on;

events {{ worker_connections 1024; }}

http {{
    access_log off;
    ssl_certificate {cert};
    ssl_certificate_key {key};
    server {{
        listen {port} ssl;
        http2 on;
        location / {{
            return 200 "ja4=$http_ssl_ja4|greased=$http_ssl_greased|h2fp=$http2_fingerprint\\n";
        }}
    }}
}}
"""


def start(name, nginx, port, cert, key, load_module=""):
    root = subprocess.run(["mktemp", "-d", f"/tmp/fppar-{name}-XXXXXX"],
                          capture_output=True, text=True).stdout.strip()
    os.makedirs(os.path.join(root, "logs"), exist_ok=True)
    conf = CONF.format(root=root, cert=cert, key=key, port=port)
    if load_module:
        conf = f"load_module {load_module};\n" + conf
    conf_path = os.path.join(root, "nginx.conf")
    with open(conf_path, "w") as f:
        f.write(conf)
    proc = subprocess.Popen([nginx, "-c", conf_path, "-p", root],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return root, proc
        except OSError:
            if proc.poll() is not None:
                raise RuntimeError(f"{name} nginx died; conf {conf_path}")
            time.sleep(0.05)
    raise RuntimeError(f"{name} nginx never listened")


def get_pyssl(port, max_ver=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if max_ver:
        ctx.maximum_version = max_ver
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s = ctx.wrap_socket(s, server_hostname="localhost")
    s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
    out = b""
    while True:
        b = s.recv(65536)
        if not b:
            break
        out += b
    s.close()
    return out.split(b"\r\n\r\n", 1)[-1].decode().strip()


def get_sclient(port, *args):
    p = subprocess.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
         "-servername", "localhost", "-quiet", *args],
        input=b"GET / HTTP/1.0\r\nHost: x\r\n\r\n",
        capture_output=True, timeout=10)
    out = p.stdout
    return out.split(b"\r\n\r\n", 1)[-1].decode(
        "utf-8", "replace").strip()


def get_curl(port, *args):
    p = subprocess.run(
        ["curl", "-sk", "-o", "-", *args,
         f"https://127.0.0.1:{port}/"],
        capture_output=True, timeout=10)
    return p.stdout.decode().strip()


def get_greased(port):
    """Drive a real TLS 1.2 handshake whose ClientHello leads with
    GREASE 0x0a0a (plus a GREASE supported_group) via the pure-python
    client in grease_tls12.py. Wire-level injection can't work — a
    modified hello desyncs the TLS transcript — so we generate the
    hello ourselves."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import grease_tls12
    c = grease_tls12.TLS12Conn(port)
    c.handshake()
    return c.get()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nginx", required=True,
                    help="name=/path/nginx[,name=/path...]")
    ap.add_argument("--fp-so", default="",
                    help="ngx_http_ssl_fingerprint_module.so for the "
                         "standalone lane")
    args = ap.parse_args()

    bins = dict(kv.split("=", 1) for kv in args.nginx.split(","))
    lanes = {}
    for name in ("phuslu", "standalone"):
        if name not in bins:
            sys.exit(f"need both lanes: {name} missing from --nginx")

    work = subprocess.run(["mktemp", "-d", "/tmp/fppar-XXXXXX"],
                          capture_output=True, text=True).stdout.strip()
    cert, key = os.path.join(work, "cert.pem"), os.path.join(work, "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", "1",
         "-subj", "/CN=localhost"], check=True, capture_output=True)

    running = []
    try:
        for name in ("phuslu", "standalone"):
            port = stacklib.free_port()
            so = args.fp_so if name == "standalone" else ""
            lanes[name] = start(name, bins[name], port, cert, key,
                                load_module=so)
            running.append((name, port))
        print("lanes:", "  ".join(f"{n}=:{p}" for n, p in running))

        tests = [
            ("pyssl-tls13", lambda p: get_pyssl(p)),
            ("pyssl-tls12", lambda p: get_pyssl(
                p, max_ver=ssl.TLSVersion.TLSv1_2)),
            ("sclient-tls12", lambda p: get_sclient(p, "-tls1_2")),
            ("curl-http11", lambda p: get_curl(p, "--http1.1")),
            ("curl-http2", lambda p: get_curl(p, "--http2")),
            ("greased-ch", lambda p: get_greased(p)),
        ]

        fails = 0
        for tname, probe in tests:
            got = {}
            for lname, port in running:
                try:
                    got[lname] = probe(port)
                except Exception as e:
                    got[lname] = f"<error: {e}>"
            same = len(set(got.values())) == 1
            status = "MATCH" if same else "DIFF"
            print(f"\n[{status}] {tname}")
            for lname in ("phuslu", "standalone"):
                print(f"  {lname:10s} {got[lname]}")
            if not same:
                fails += 1

        print(f"\n{'PASS' if fails == 0 else 'FAIL'} "
              f"({len(tests) - fails}/{len(tests)} identical)")
        sys.exit(0 if fails == 0 else 1)
    finally:
        for name, (root, proc) in ((n, lanes[n]) for n in lanes):
            proc.terminate()
            pidf = os.path.join(root, "nginx.pid")
            if os.path.exists(pidf):
                try:
                    os.kill(int(open(pidf).read()), 15)
                except OSError:
                    pass


if __name__ == "__main__":
    main()
