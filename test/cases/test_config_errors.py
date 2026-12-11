"""`nginx -t` on configs the module rejects: each bad directive in an
xngin_agent_group, the group TLS settings, the shared zones and the
server and location directives fails the test with its own [emerg]
message. No stack is started. The value ranges of weight=, max_streams
and the timeouts are in test_config_bounds.py."""

import re
import subprocess

import pytest

import stacklib

ALLOW = {"default": {"action": "allow"}, "rules": []}
JA4 = "t13d1516h2_8daaf6152771_02713d6af862"


def _conf_test(s):
    return subprocess.run([stacklib.NGINX_BIN, "-t", "-c", s.conf,
                           "-p", s.root], capture_output=True, text=True,
                          timeout=10)


def _fails(s, msg):
    out = _conf_test(s)
    assert out.returncode == 1, (out.returncode, out.stderr)
    emerg = [ln for ln in out.stderr.splitlines() if "[emerg]" in ln]
    assert any(msg in ln for ln in emerg), out.stderr


# (kwargs for the stack, a substring of the [emerg] line)
CASES = {
    # ---- xngin_agent_group and the directives inside it
    "group-dup": (dict(main_extra="xngin_agent_group waf "
                                  "{ server 127.0.0.1:1; }"),
                  "duplicate xngin agent group"),
    "group-empty": (dict(main_extra="xngin_agent_group g2 "
                                    "{ keepalive 1; }"),
                    'agent group "g2" has no servers'),
    "group-unknown": (dict(loc_group="xngin_group nosuch;"),
                      'unknown agent group "nosuch"'),
    "server-noarg": (dict(group_extra="server;"),
                     "invalid number of arguments"),
    "server-port": (dict(group_extra="server 127.0.0.1:99999;"),
                    'invalid port in server "127.0.0.1:99999"'),
    "server-unix-resolve": (dict(group_extra="server unix:/x.sock resolve;"),
                            "resolve not allowed for unix socket"),
    "server-param": (dict(group_extra="server 127.0.0.1:1 bogus;"),
                     "invalid server parameter"),
    "keepalive-0": (dict(group_extra="keepalive 0;"), "invalid keepalive"),
    "keepalive-65": (dict(group_extra="keepalive 65;"), "invalid keepalive"),
    "keepalive-junk": (dict(group_extra="keepalive x;"),
                       "invalid keepalive"),
    "ping-interval": (dict(group_extra="ping_interval 500ms;"),
                      "invalid ping_interval"),
    "balance-one-arg": (dict(group_extra="balance hash;"),
                        'expected "balance hash <value>"'),
    "balance-not-hash": (dict(group_extra="balance rr $remote_addr;"),
                         'expected "balance hash <value>"'),
    "balance-dup": (dict(group_extra="balance hash $remote_addr; "
                                     "balance hash $uri;"),
                    "is duplicate"),
    "balance-bad-var": (dict(group_extra='balance hash "${x";'),
                        'the closing bracket in "x" variable is missing'),
    "resolve-interval": (dict(group_extra="resolve_interval 1s;"),
                         "invalid resolve_interval"),
    "send-queue": (dict(group_extra="send_queue 0;"), "invalid send_queue"),
    "ssl-off": (dict(group_extra="ssl off;"), 'expected "ssl on"'),
    "group-directive": (dict(group_extra="bogus 1;"),
                        'invalid directive "bogus" in agent group'),
    "server-name-args": (dict(group_extra="ssl_server_name a b;"),
                         "invalid number of arguments"),
    "server-name-dup": (dict(group_extra="ssl_server_name a; "
                                         "ssl_server_name b;"),
                        "is duplicate"),
    # ---- group TLS
    "tls-without-ssl": (dict(group_extra="ssl_trusted_certificate ca.pem;"),
                        'ssl_* directives require "ssl on"'),
    "ssl-without-ca": (dict(group_extra="ssl on;"),
                       '"ssl on" requires ssl_trusted_certificate'),
    "cert-without-key": (dict(group_extra="ssl on; "
                                          "ssl_trusted_certificate ca.pem; "
                                          "ssl_certificate c.pem;"),
                         "ssl_certificate requires ssl_certificate_key"),
    "key-without-cert": (dict(group_extra="ssl on; "
                                          "ssl_trusted_certificate ca.pem; "
                                          "ssl_certificate_key k.pem;"),
                         "ssl_certificate_key requires ssl_certificate"),
    # ---- shared zones
    "cache-zone-dup": (dict(main_extra="xngin_cache_zone a:1m; "
                                       "xngin_cache_zone b:1m;"),
                       '"xngin_cache_zone" directive is duplicate'),
    "cache-zone-form": (dict(main_extra="xngin_cache_zone a;"),
                        "expected name:size"),
    "cache-zone-size": (dict(main_extra="xngin_cache_zone a:64k;"),
                        "invalid zone size (min 80k)"),
    "ban-zone-dup": (dict(main_extra="xngin_ban_zone a:1m; "
                                     "xngin_ban_zone b:1m;"),
                     '"xngin_ban_zone" directive is duplicate'),
    "ban-zone-form": (dict(main_extra="xngin_ban_zone a;"),
                      "expected name:size"),
    "ban-zone-size": (dict(main_extra="xngin_ban_zone a:64k;"),
                      "invalid zone size (min 80k)"),
    # ---- ban stores: xngin_ip_bans / xngin_ja4_bans, the alias
    "ip-bans-local-0": (dict(main_extra="xngin_ip_bans local:0;"),
                        'use "off" to turn the bans off'),
    "ip-bans-local-x": (dict(main_extra="xngin_ip_bans local:x;"),
                        'invalid local ban count "local:x"'),
    "ip-bans-local-max": (dict(main_extra="xngin_ip_bans local:1048577;"),
                          'invalid local ban count "local:1048577"'),
    "ip-bans-local-empty": (dict(main_extra="xngin_ip_bans local:;"),
                            "expected off, local[:N] or "
                            "shared:name:size"),
    "ip-bans-shared-bare": (dict(main_extra="xngin_ip_bans shared:;"),
                            "expected shared:name:size"),
    "ip-bans-shared-nosize": (dict(main_extra="xngin_ip_bans shared:n;"),
                              "expected shared:name:size"),
    "ip-bans-shared-noname": (dict(main_extra="xngin_ip_bans shared::1m;"),
                              "empty ban zone name"),
    "ip-bans-shared-small": (dict(main_extra="xngin_ip_bans shared:n:1k;"),
                             "invalid zone size (min 80k)"),
    "ip-bans-shared-badsize": (dict(main_extra="xngin_ip_bans shared:n:x;"),
                               "invalid zone size (min 80k)"),
    "ip-bans-value": (dict(main_extra="xngin_ip_bans foo;"),
                      'invalid value "foo", expected off, local[:N] or '
                      'shared:name:size'),
    "ja4-bans-value": (dict(main_extra="xngin_ja4_bans on;"),
                       'invalid value "on", expected off, local[:N] or '
                       'shared:name:size'),
    "ja4-bans-local-0": (dict(main_extra="xngin_ja4_bans local:0;"),
                         'use "off" to turn the bans off'),
    "ip-bans-dup": (dict(main_extra="xngin_ip_bans off; "
                                    "xngin_ip_bans local;"),
                    '"xngin_ip_bans" directive is duplicate'),
    "ja4-bans-dup": (dict(main_extra="xngin_ja4_bans local:5; "
                                     "xngin_ja4_bans local:5;"),
                     '"xngin_ja4_bans" directive is duplicate'),
    "alias-then-ip": (dict(main_extra="xngin_ban_zone b:1m; "
                                      "xngin_ip_bans off;"),
                      '"xngin_ip_bans" directive is combined with '
                      'xngin_ban_zone'),
    "ip-then-alias": (dict(main_extra="xngin_ip_bans local; "
                                      "xngin_ban_zone b:1m;"),
                      '"xngin_ban_zone" directive is combined with '
                      'xngin_ip_bans'),
    "alias-then-ja4": (dict(main_extra="xngin_ban_zone b:1m; "
                                       "xngin_ja4_bans shared:b:1m;"),
                       '"xngin_ja4_bans" directive is combined with '
                       'xngin_ban_zone'),
    "ja4-then-alias": (dict(main_extra="xngin_ja4_bans off; "
                                       "xngin_ban_zone b:1m;"),
                       '"xngin_ban_zone" directive is combined with '
                       'xngin_ja4_bans'),
    "bans-same-name-sizes": (dict(main_extra="xngin_ip_bans shared:b:1m; "
                                             "xngin_ja4_bans shared:b:2m;"),
                             'conflicts with already declared size'),
    "bans-vs-cache-zone": (dict(main_extra="xngin_cache_zone v:1m; "
                                           "xngin_ip_bans shared:v:1m;"),
                           'the shared memory zone "v" is already '
                           'declared for a different use'),
    "cache-zone-vs-bans": (dict(main_extra="xngin_ja4_bans shared:v:1m; "
                                           "xngin_cache_zone v:1m;"),
                           'the shared memory zone "v" is already '
                           'declared for a different use'),
    # the stats zone is declared after every directive, so only this
    # order exists
    "bans-vs-stats-zone": (dict(main_extra="xngin_ip_bans "
                                           "shared:xngin_stats:1m;"),
                           'the shared memory zone "xngin_stats" is '
                           'already declared for a different use'),
    # ---- server and location directives
    "mode-dup": (dict(loc_extra="xngin_mode async; xngin_mode blocking;"),
                 '"xngin_mode" directive is duplicate'),
    "mode-value": (dict(loc_extra="xngin_mode fast;"),
                   "expected blocking|async"),
    # the harness location sets xngin_fail already
    "fail-dup": (dict(loc_extra="xngin_fail open;"),
                 '"xngin_fail" directive is duplicate'),
    "fail-value": (dict(fail="maybe"), "expected open|close"),
    "uninspectable-dup": (dict(loc_extra="xngin_body_uninspectable deny; "
                                         "xngin_body_uninspectable pass;"),
                          '"xngin_body_uninspectable" directive is '
                          'duplicate'),
    "uninspectable-value": (dict(loc_extra="xngin_body_uninspectable x;"),
                            "expected deny|pass"),
    "oversize-dup": (dict(loc_extra="xngin_res_oversize pass; "
                                    "xngin_res_oversize fail;"),
                     '"xngin_res_oversize" directive is duplicate'),
    "oversize-value": (dict(loc_extra="xngin_res_oversize x;"),
                       "expected pass|fail"),
    "step-fail": (dict(loc_group="xngin_group waf fail=maybe;"),
                  "expected fail=open|close"),
    "step-mode": (dict(loc_group="xngin_group waf mode=fast;"),
                  "expected mode=blocking|async"),
    "step-param": (dict(loc_group="xngin_group waf retries=1;"),
                   "invalid step parameter"),
    "cache-key-dup": (dict(loc_extra="xngin_cache_key $uri; "
                                     "xngin_cache_key $args;"),
                      '"xngin_cache_key" directive is duplicate'),
    "cache-key-bad-var": (dict(loc_extra='xngin_cache_key "${x";'),
                          'the closing bracket in "x" variable is missing'),
    "tls-deny-short": (dict(srv_extra="xngin_tls_deny t13d1516h2;"),
                       "expected a 36-char JA4 fingerprint (a_b_c)"),
    "tls-deny-form": (dict(srv_extra="xngin_tls_deny "
                                     + JA4.replace("_", "-") + ";"),
                      "expected a 36-char JA4 fingerprint (a_b_c)"),
    "var-empty-name": (dict(loc_extra='xngin_var "" $uri;'),
                       "empty variable name"),
    "var-bad-var": (dict(loc_extra='xngin_var a "${x";'),
                    'the closing bracket in "x" variable is missing'),
}


@pytest.mark.parametrize("kw,msg", CASES.values(), ids=CASES.keys())
def test_config_error(stack, kw, msg):
    _fails(stack(agents_rules=[ALLOW], **kw), msg)


def test_step_unknown_group_without_any_group(stack):
    """xngin_group in a config with no xngin_agent_group at all"""
    s = stack(agents_rules=[ALLOW])
    conf = open(s.conf).read()
    bare = re.sub(r"xngin_agent_group waf \{[^}]*\}", "", conf)
    assert "xngin_agent_group" not in bare
    with open(s.conf, "w") as f:
        f.write(bare)
    _fails(s, 'unknown agent group "waf"')


def test_step_mode_and_valid_tls_deny_accepted(stack):
    """the good values next to the bad ones above: a step mode=,
    a well-formed JA4 in xngin_tls_deny"""
    s = stack(agents_rules=[ALLOW],
              loc_group="xngin_group waf mode=blocking fail=open;",
              srv_extra=f"xngin_tls_deny {JA4};")
    out = _conf_test(s)
    assert out.returncode == 0, out.stderr


@pytest.mark.parametrize("bans", [
    "xngin_ip_bans off; xngin_ja4_bans off;",
    "xngin_ip_bans local; xngin_ja4_bans local:5;",
    "xngin_ip_bans local:1048576;",
    "xngin_ip_bans shared:b:1m; xngin_ja4_bans shared:b:1m;",
    "xngin_ip_bans shared:b:1m; xngin_ja4_bans off;",
    "xngin_ip_bans local:5; xngin_ja4_bans shared:j:80k;",
    "xngin_ip_bans shared:i:1m; xngin_ja4_bans shared:j:1m;",
    "xngin_ban_zone b:1m;",
], ids=["off", "local", "local-max", "shared-same", "shared-off",
        "local-shared", "shared-two", "alias"])
def test_ban_stores_accepted(stack, bans):
    """the good values next to the bad ones above"""
    s = stack(agents_rules=[ALLOW], main_extra=bans)
    out = _conf_test(s)
    assert out.returncode == 0, out.stderr
