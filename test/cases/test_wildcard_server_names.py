"""Wildcard server names on a shared listen.

At init_module the module ORs the xngin_h2_inspect / xngin_tcp_inspect
flags of every server bound to each listen address, walking the
address's virtual-name hashes. nginx's wildcard hashes (`*.example.com`,
`www.foo.*`) do not hold plain server confs: a value is tagged in its
two low bits and may point to a nested wildcard hash, whose own `value`
is a server conf again. Reading those values as server confs crashed
`nginx -t`, start and the master on reload, with no xngin directive in
the config.

These tests load the module with exact, leading-wildcard,
trailing-wildcard and regex names on one listen, and check that a vhost
reached only through a wildcard name still gets its fingerprint.
"""

import os
import re
import signal

import pytest

import h2fp as h2
import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}

requires_h2 = pytest.mark.skipif(
    not stacklib.HAVE_H2, reason="nginx built without http_v2")
requires_ja4t = pytest.mark.skipif(
    not stacklib.HAVE_JA4T, reason="TCP_SAVE_SYN is Linux-only")

# h2 client frames and their Akamai fingerprint
SETTINGS = [(h2.S_TABLE, 8192), (h2.S_STREAMS, 100),
            (h2.S_WINDOW, 6291456), (h2.S_FRAME, 16384), (h2.S_PUSH, 0)]
WINDOW = 15663105
PRIOS = [(5, True, 0, 200), (3, False, 0, 150)]
ORDER = "p,s,a,m"

# every shape of server name on one listen: exact, leading wildcard
# (also nested: *.sub.example.com sits below *.example.com), the
# ".example.net" form (with *.sub.example.net below it: a nested hash
# tagged 2, not 3), trailing wildcards (nested too) and a regex
NAMES = ["a.example.com", "*.example.com", "*.sub.example.com",
         ".example.net", "*.sub.example.net", "www.foo.*", "www.foo.bar.*",
         r"~^re\d+\.example\.org$"]

FP_LOG = ("log_format fp '$host h2=$xngin_h2fp ja4t=$xngin_ja4t';")


def _server(port, name, extra=""):
    return (f"\n    server {{\n"
            f"        listen {port};\n"
            f"        server_name {name};\n"
            f"        {extra}\n"
            f"        location / {{ return 204; }}\n"
            f"    }}\n")


def _vhosts(names, flagged=None, flag_extra=""):
    """server_blocks callable: one server per name on the stack's listen,
    `flag_extra` (inspect flags, fp log) only in the `flagged` one"""
    def make(s):
        return "".join(
            _server(s.listen_port, n,
                    flag_extra if n == flagged else "")
            for n in names if n)
    return make


def _no_crash(s):
    log = s.error_log()
    assert "signal" not in log, log


def test_wildcard_names_test_start_reload(stack):
    """nginx -t, start and a SIGHUP reload survive exact, wildcard and
    regex names on one listen; the master stays up and serves"""
    s = stack(agents_rules=[ALLOW],
              server_blocks=_vhosts(NAMES)).start()
    rc, err = s.nginx_t()
    assert rc == 0, err
    assert "signal" not in err, err

    master = s.master_pid()
    old = s.worker_pids()
    assert old
    os.kill(master, signal.SIGHUP)
    gone = stacklib.wait_gone(old)
    assert stacklib._alive(master), "master died on reload"
    assert gone, "old worker did not exit on reload"
    s.wait_ready()

    assert s.request("/")[0] == 200
    for host in ("a.example.com", "x.example.com", "y.sub.example.com",
                 "example.net", "x.example.net", "y.sub.example.net",
                 "www.foo.org", "www.foo.bar.org", "re7.example.org"):
        assert s.request("/", headers={"Host": host})[0] == 204, host
    _no_crash(s)


def test_reload_into_wildcard_names(stack):
    """a running nginx with exact names only reloads into a config that
    adds wildcard and regex names: the master survives the SIGHUP (its
    init_module walks the new config) and the new worker serves them"""
    extra = None

    def blocks(s):
        nonlocal extra
        extra = os.path.join(s.root, "wildcard.conf")
        open(extra, "w").close()
        return (_server(s.listen_port, "a.example.com")
                + f"\n    include {extra};\n")

    s = stack(agents_rules=[ALLOW], server_blocks=blocks).start()
    assert s.request("/", headers={"Host": "a.example.com"})[0] == 204

    with open(extra, "w") as f:
        f.write("".join(_server(s.listen_port, n)
                        for n in NAMES if n != "a.example.com"))
    master = s.master_pid()
    old = s.worker_pids()
    os.kill(master, signal.SIGHUP)
    gone = stacklib.wait_gone(old)
    assert stacklib._alive(master), "master died on reload"
    assert gone, "old worker did not exit on reload"
    s.wait_ready()
    assert s.request("/", headers={"Host": "x.example.com"})[0] == 204
    assert s.request("/", headers={"Host": "www.foo.org"})[0] == 204
    _no_crash(s)


# (flagged server name, Host that reaches it, decoy or None). Alone, the
# flagged server sits in a tagged bucket entry of a nested wildcard hash;
# the decoy makes nginx keep it only as the `value` of a nested wildcard
# hash instead: in no exact hash and no bucket entry. The regex case
# covers the regex list beside a wildcard hash
WILDCARDS = [
    pytest.param("*.example.com", "x.example.com", None, id="head"),
    pytest.param("*.example.com", "x.example.com", "*.sub.example.com",
                 id="head-nested"),
    pytest.param("www.foo.*", "www.foo.org", None, id="tail"),
    pytest.param("www.foo.*", "www.foo.org", "www.foo.bar.*",
                 id="tail-nested"),
    pytest.param(r"~^re\d+\.example\.org$", "re7.example.org",
                 "*.example.com", id="regex"),
]


def _fp_line(s, host):
    log = s.wait_log(f"{host} ", name="fp.log")
    lines = [ln for ln in log.splitlines() if ln.startswith(host + " ")]
    assert lines, log
    return lines[-1]


@requires_h2
@pytest.mark.parametrize("name,host,decoy", WILDCARDS)
def test_wildcard_vhost_h2_inspect(stack, name, host, decoy):
    """xngin_h2_inspect on a vhost reached only through a wildcard name
    turns the listen's h2 tee on: its h2c requests carry the fingerprint
    (the default server has no inspect flag)"""
    s = stack(agents_rules=[ALLOW], srv_extra="http2 on;",
              main_extra=FP_LOG,
              server_blocks=_vhosts(
                  ["a.example.com", name, decoy], flagged=name,
                  flag_extra=("http2 on; xngin_h2_inspect on; "
                              "access_log logs/fp.log fp;"))).start()
    sock = h2.connect("127.0.0.1", s.listen_port, use_ssl=False)
    try:
        h2.h2_handshake(sock, SETTINGS, WINDOW, PRIOS, order=ORDER,
                        scheme="http", authority=host)
    finally:
        sock.close()
    want = h2.akamai_fp(SETTINGS, WINDOW, PRIOS, ORDER)
    assert _fp_line(s, host) == f"{host} h2={want} ja4t=-", \
        s.log("fp.log")
    _no_crash(s)


@requires_ja4t
@pytest.mark.parametrize("name,host,decoy", WILDCARDS)
def test_wildcard_vhost_tcp_inspect(stack, name, host, decoy):
    """xngin_tcp_inspect on a vhost reached only through a wildcard name
    sets TCP_SAVE_SYN on the listen: its requests carry ja4t (the
    default server has no inspect flag)"""
    s = stack(agents_rules=[ALLOW], main_extra=FP_LOG,
              server_blocks=_vhosts(
                  ["a.example.com", name, decoy], flagged=name,
                  flag_extra=("xngin_tcp_inspect on; "
                              "access_log logs/fp.log fp;"))).start()
    assert s.request("/", headers={"Host": host})[0] == 204
    line = _fp_line(s, host)
    assert re.fullmatch(re.escape(host) + r" h2=- ja4t=\d+_[0-9-]+_\d+_\d+",
                        line), s.log("fp.log")
    _no_crash(s)
