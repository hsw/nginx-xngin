"""nginx + xngin + the crs_waf example agent end to end, with inline
SecRule confs (no CRS tree): verdicts on the request (phases 1+2, a
phase-1 deny at NOTIFY time for a request with a body) and on held
responses (phases 3+4), and the `--events` audit log: one ModSecurity
v3 JSON record per relevant decision, one record per line, rotated on
SIGHUP, written out in full on an ordered stop, or sent to a unix
socket."""

import gzip
import http.client
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from event_receiver import NO_SOCKET, EventReceiver, socket_lines
from resp_tap_util import Backend, type_map
from stacklib import poll

ALLOW = {"default": {"action": "allow"}, "rules": []}

HOST = "example.test"

# rule 1001 carries every RuleMessage field a record writes
RULES = """\
SecRuleEngine {engine}
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecComponentSignature "e2e-rules/1.0"
SecRule ARGS:q "@contains attack" \\
    "id:1001,phase:2,deny,status:403,msg:'attack in q',\\
logdata:'q=%{{MATCHED_VAR}}',severity:2,rev:'3',ver:'e2e/1',\\
tag:'attack/q',tag:'e2e',maturity:9,accuracy:8"
SecRule REQUEST_HEADERS:X-Evil "@streq yes" \\
    "id:1002,phase:1,deny,status:406,msg:'evil header'"
SecRule REQUEST_HEADERS:X-Mark "@streq yes" \\
    "id:1003,phase:1,pass,log,msg:'marked request'"
SecRule RESPONSE_BODY "@contains SECRET-LEAK" \\
    "id:1004,phase:4,deny,status:403,msg:'leak in response'"
SecRule RESPONSE_STATUS "@streq 500" \\
    "id:1005,phase:3,deny,status:502,msg:'upstream error'"
"""

# the key order of a record, level by level (the docs' field table);
# a key that does not apply is absent, never empty
ORDER = {
    "transaction": ["client_ip", "time_stamp", "server_id", "client_port",
                    "host_ip", "host_port", "unique_id", "is_interrupted",
                    "request", "response", "producer", "messages",
                    "crs_waf"],
    "request": ["method", "http_version", "hostname", "uri", "headers"],
    "response": ["http_code", "headers"],
    "producer": ["modsecurity", "connector", "secrules_engine",
                 "components"],
    "message": ["message", "details"],
    "details": ["match", "ruleId", "rev", "ver", "tags", "data",
                "severity", "maturity", "accuracy"],
    "crs_waf": ["profile", "stream", "score", "phase", "reason"],
}

CTIME = re.compile(r"[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d "
                   r"\d\d:\d\d:\d\d \d{4}")

# a header that makes every record over 1 KB: 400 of them are more than a
# pipe holds
PAD = {"X-Pad": "p" * 1000}


def _missing(what, detail=""):
    """a missing tool (or a cargo build that fails) skips the test; with
    XNGIN_REQUIRE_CARGO=1 (the CI job that must run these tests) it
    fails instead. `detail`: a stderr tail to show"""
    msg = f"{what} is missing" + (f":\n{detail}" if detail else "")
    if os.environ.get("XNGIN_REQUIRE_CARGO") == "1":
        pytest.fail(f"{msg}\n(XNGIN_REQUIRE_CARGO=1)")
    pytest.skip(msg)


def _tail(err):
    """the end of a build's stderr (str, bytes or None)"""
    if isinstance(err, bytes):
        err = err.decode(errors="replace")
    return (err or "")[-3000:]


@pytest.fixture(scope="module")
def crs_waf_bin():
    """release-build the crs_waf example agent; skip when cargo is
    missing, the build fails or times out (see _missing)"""
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                        "..", ".."))
    d = os.path.join(repo, "agents", "rust")
    try:
        r = subprocess.run(
            ["cargo", "build", "--release", "--example", "crs_waf"],
            cwd=d, capture_output=True, text=True, timeout=900)
    except OSError:
        _missing("cargo")
    except subprocess.TimeoutExpired as e:
        _missing("a working cargo build of crs_waf",
                 "timed out after 900 s\n" + _tail(e.stderr))
    if r.returncode != 0:
        _missing("a working cargo build of crs_waf", _tail(r.stderr))
    b = os.path.join(d, "target", "release", "examples", "crs_waf")
    assert os.path.exists(b), b
    return b


def _confs(tmp_path):
    """the --profile args: `enforce` (SecRuleEngine On) and `detect`
    (DetectionOnly), the same rules"""
    args = []
    for name, engine in [("enforce", "On"), ("detect", "DetectionOnly")]:
        p = tmp_path / f"{name}.conf"
        p.write_text(RULES.format(engine=engine))
        args += ["--profile", f"{name}={p}"]
    return args


def _start(stack, tmp_path, binary, be=None, events="default", wrap=(),
           blocks="", extra=()):
    """nginx with crs_waf: location / (the stack's, proxied to its echo
    backend) runs profile `enforce` with request bodies inspected;
    /detect/ runs `detect`; /r/ (with `be`, a resp_tap_util.Backend)
    holds text/plain responses for profile `enforce`. `events`: the
    --events argument ("default": events.jsonl in tmp_path), None for
    no --events. `wrap`: argv in front of the agent's. `blocks`: more
    location blocks. `extra`: more agent args. (stack, the events path
    or None)"""
    ev = tmp_path / "events.jsonl" if events == "default" else events
    ev_args = () if ev is None else ("--events", str(ev))
    blocks += """location /detect/ { xngin_enable on; xngin_group waf;
        xngin_var waf_profile "detect";
        proxy_pass http://backend; }
"""
    if be is not None:
        blocks += f"""location /r/ {{ xngin_enable on; xngin_group waf;
        xngin_var waf_profile "enforce";
        xngin_response on; xngin_response_group waf if=$listed;
        proxy_pass http://127.0.0.1:{be.port}/; }}
"""
    s = stack(agents_rules=[ALLOW],
              go_agent=[*wrap, binary, "--listen", "{listen}",
                        *_confs(tmp_path), *ev_args, *extra],
              loc_extra=('xngin_var waf_profile "enforce";\n'
                         "            xngin_body_inspect on; "
                         "xngin_body_max 1m;"),
              loc_blocks=blocks, main_extra=type_map("text/plain"))
    return s.start(), ev


def _req(s, path, method="GET", headers=None, body=None):
    """one request on a fresh connection: (status, body)"""
    c = http.client.HTTPConnection("127.0.0.1", s.listen_port, timeout=10)
    try:
        h = {"Host": HOST}
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def _lines(ev):
    """the complete lines (ending in a newline) of the events file"""
    if not os.path.exists(ev):
        return []
    with open(ev) as f:
        return [x for x in f.read().splitlines(keepends=True)
                if x.endswith("\n")]


def _records(ev, n, timeout=5.0):
    """the records once there are `n` complete lines (or at the
    timeout), each one parsed and its shape checked (_record)"""
    end = time.time() + timeout
    lines = _lines(ev)
    while len(lines) < n and time.time() < end:
        time.sleep(0.05)
        lines = _lines(ev)
    return [_record(x) for x in lines]


def _settled(ev, n, timeout=5.0):
    """exactly `n` records, none more after a short wait"""
    recs = _records(ev, n, timeout)
    assert len(recs) == n, recs
    time.sleep(0.5)
    recs = _records(ev, n, 0)
    assert len(recs) == n, recs
    return recs


def _in_order(d, level):
    keys = list(d)
    assert keys == [k for k in ORDER[level] if k in keys], (level, keys)
    assert set(keys) <= set(ORDER[level]), (level, keys)


def _record(line):
    """one record line, parsed: a single line of JSON with the keys of
    every level in the field table's order, nothing empty; returns its
    `transaction`"""
    assert line.count("\n") == 1 and line.endswith("\n"), line
    rec = json.loads(line)
    assert list(rec) == ["transaction"], rec
    t = rec["transaction"]
    _in_order(t, "transaction")
    for k in ("request", "response", "producer", "crs_waf"):
        _in_order(t[k], k)
    for m in t["messages"]:
        _in_order(m, "message")
        _in_order(m["details"], "details")
    assert CTIME.fullmatch(t["time_stamp"]), t
    assert t["unique_id"], t
    p = t["producer"]
    assert p["modsecurity"].startswith("crs_waf ") and \
        p["connector"] == "xngin", p
    assert p["components"] == ["e2e-rules/1.0"], p

    def no_empty(v, path):
        assert v not in ("", [], {}, None), path
        if isinstance(v, dict):
            for k, x in v.items():
                no_empty(x, f"{path}.{k}")
        elif isinstance(v, list):
            for i, x in enumerate(v):
                no_empty(x, f"{path}[{i}]")
    for k, v in t.items():
        if k not in ("is_interrupted", "messages"):
            no_empty(v, k)
    for i, m in enumerate(t["messages"]):
        no_empty(m, f"messages[{i}]")
    return t


def _rules(t):
    return [m["details"]["ruleId"] for m in t["messages"]]


def _header(headers, name):
    """the value of `name` (lower case) in a record's headers object"""
    for k, v in (headers or {}).items():
        if k.lower() == name:
            return v
    return None


def _log(s):
    """the agent's stderr (and stdout) so far"""
    with open(os.path.join(s.root, "agent0.log")) as f:
        return f.read()


def test_request_records(stack, tmp_path, crs_waf_bin):
    """the request stream: a denied GET makes one record with the whole
    field table; an allowed request none; DetectionOnly one, allowed;
    a POST denied by a phase-1 rule at its NOTIFY one record, as one
    denied by a phase-2 rule on its body"""
    s, ev = _start(stack, tmp_path, crs_waf_bin)
    # allowed: no record (the records below would come after one)
    st, body = _req(s, "/?q=hello")
    assert st == 200, body
    st, _ = _req(s, "/?q=attack-xyz&n=1",
                 headers={"User-Agent": "e2e", "X-Multi": "a"})
    assert st == 403
    t = _settled(ev, 1)[0]
    assert t["client_ip"] == "127.0.0.1", t
    # the listen's own address, best effort: 0.0.0.0 for a wildcard one
    assert re.fullmatch(r"[\d.]+", t["host_ip"]), t
    assert t["host_port"] == s.listen_port, t
    assert isinstance(t["client_port"], int) and t["client_port"] > 0, t
    # the engine's request-id
    assert re.fullmatch(r"\d+-\d+", t["unique_id"]), t
    assert t["is_interrupted"] is True
    assert t["request"]["method"] == "GET"
    assert t["request"]["http_version"] == "1.1"
    assert t["request"]["hostname"] == HOST
    assert t["request"]["uri"] == "/?q=attack-xyz&n=1"
    assert _header(t["request"]["headers"], "user-agent") == "e2e"
    assert _header(t["request"]["headers"], "x-multi") == "a"
    # no response yet: no headers, http_code the deny status
    assert t["response"] == {"http_code": 403}, t
    assert t["producer"]["secrules_engine"] == "On"
    assert t["messages"] == [{
        "message": "attack in q",
        "details": {
            "match": "Matched variable `ARGS:q' (Value: `attack-xyz')",
            "ruleId": "1001", "rev": "3", "ver": "e2e/1",
            "tags": ["attack/q", "e2e"], "data": "q=attack-xyz",
            "severity": "2", "maturity": "9", "accuracy": "8"}}], t
    assert t["crs_waf"] == {"profile": "enforce", "stream": "request",
                            "score": 0, "phase": 2}, t

    # DetectionOnly: allowed, recorded, not interrupted
    st, _ = _req(s, "/detect/?q=attack")
    assert st == 200
    t = _settled(ev, 2)[1]
    assert t["is_interrupted"] is False, t
    assert t["producer"]["secrules_engine"] == "DetectionOnly"
    assert t["response"] == {"http_code": 0}, t
    assert _rules(t) == ["1001"], t
    assert t["crs_waf"] == {"profile": "detect", "stream": "request",
                            "score": 0}, t

    # a phase-1 deny of a request with a body: early, at the NOTIFY
    st, _ = _req(s, "/", "POST", headers={
        "X-Evil": "yes", "Content-Type": "application/x-www-form-urlencoded"},
        body=b"a=b")
    assert st == 406
    # a phase-2 deny on the body itself
    st, _ = _req(s, "/", "POST", headers={
        "Content-Type": "application/x-www-form-urlencoded"},
        body=b"q=attack-in-body")
    assert st == 403
    early, body = _settled(ev, 4)[2:]
    assert early["is_interrupted"] is True
    assert early["request"]["method"] == "POST"
    assert early["response"] == {"http_code": 406}, early
    assert _rules(early) == ["1002"], early
    assert early["messages"][0]["message"] == "evil header"
    assert early["crs_waf"]["phase"] == 1, early
    assert _rules(body) == ["1001"], body
    assert body["crs_waf"]["phase"] == 2, body
    assert body["messages"][0]["details"]["data"] == "q=attack-in-body"
    assert len({t["unique_id"] for t in _records(ev, 4, 0)}) == 4


# a 1 KB inspection window that passes a longer body on, cut short
CUT = """location /cut-{p}/ {{ xngin_enable on; xngin_group waf;
        xngin_var waf_profile "{p}";
        xngin_body_inspect on; xngin_body_max 1k;
        xngin_body_uninspectable pass;
        proxy_pass http://backend; }}
"""


def test_truncated_body_denied_only_when_enforced(stack, tmp_path,
                                                  crs_waf_bin):
    """a body over xngin_body_max reaches crs_waf cut short (pass): the
    `enforce` profile denies it with crs_waf's own 403, the DetectionOnly
    one lets it through and records the allow with that 403's reason,
    a match in the prefix included"""
    s, ev = _start(stack, tmp_path, crs_waf_bin,
                   blocks=CUT.format(p="enforce") + CUT.format(p="detect"))
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    pad = b"&pad=" + b"x" * 4000
    st, _ = _req(s, "/cut-enforce/", "POST", headers=form,
                 body=b"a=benign" + pad)
    assert st == 403
    t = _settled(ev, 1)[0]
    assert t["is_interrupted"] is True, t
    assert t["response"] == {"http_code": 403}, t
    assert t["crs_waf"] == {"profile": "enforce", "stream": "request",
                            "score": 0,
                            "reason": "crs-waf: request body truncated"}, t
    st, body = _req(s, "/cut-detect/", "POST", headers=form,
                    body=b"a=benign" + pad)
    assert st == 200, body
    st, body = _req(s, "/cut-detect/", "POST", headers=form,
                    body=b"q=attack-in-prefix" + pad)
    assert st == 200, body
    benign, hit = _settled(ev, 3)[1:]
    for t in (benign, hit):
        assert t["is_interrupted"] is False, t
        assert t["producer"]["secrules_engine"] == "DetectionOnly", t
        assert t["response"] == {"http_code": 0}, t
        assert t["crs_waf"] == {"profile": "detect", "stream": "request",
                                "score": 0,
                                "reason": "crs-waf: request body truncated"}, t
    assert benign["messages"] == [], benign
    assert _rules(hit) == ["1001"], hit


# bodies the engine stops parsing before `q`: over 64 levels, over 4096
# values, a syntax error
UNPARSED = {
    "deep": '{"z":' + "[" * 70 + "]" * 70 + ',"q":"attack"}',
    "many": '{"z":[' + "1," * 4096 + '1],"q":"attack"}',
    "syntax": '{"z":1} "q":"attack"',
}


def _doc_body_errors():
    """body-errors.conf as docs/examples.md gives it"""
    doc = pathlib.Path(__file__).parents[2] / "docs" / "examples.md"
    m = re.search(r"^cat > /etc/crs/body-errors\.conf <<'EOF'\n(.*?)^EOF$",
                  doc.read_text(), re.M | re.S)
    assert m, "no body-errors.conf in docs/examples.md"
    return m[1]


def test_unparsed_body_denied_by_documented_rules(stack, tmp_path,
                                                  crs_waf_bin):
    """a JSON body the engine parses only in part passes a rule on ARGS
    and is denied 400 once the documented body-errors.conf joins that
    rule; a whole one gets the rule's own verdict in both profiles"""
    rules = RULES.format(engine="On").replace("ARGS:q", "ARGS")
    plain, errors = tmp_path / "plain.conf", tmp_path / "errors.conf"
    plain.write_text(rules)
    errors.write_text(rules + _doc_body_errors())
    s, ev = _start(stack, tmp_path, crs_waf_bin,
                   extra=("--profile", f"plain={plain}",
                          "--profile", f"errors={errors}"),
                   blocks="".join(f"""location /{name}/ {{ xngin_enable on;
        xngin_group waf; xngin_var waf_profile "{name}";
        xngin_body_inspect on; proxy_pass http://backend; }}
""" for name in ("plain", "errors")))
    js = {"Content-Type": "application/json"}
    for uri in "/plain/", "/errors/":
        assert _req(s, uri, "POST", js, '{"z":1}')[0] == 200, uri
        assert _req(s, uri, "POST", js, '{"q":"attack"}')[0] == 403, uri
    for name, body in UNPARSED.items():
        assert _req(s, "/plain/", "POST", js, body)[0] == 200, name
        assert _req(s, "/errors/", "POST", js, body)[0] == 400, name
    recs = _settled(ev, 2 + len(UNPARSED))
    assert [_rules(t) for t in recs[2:]] == [["200002"]] * len(UNPARSED)


@pytest.mark.parametrize("decode", [True, False],
                         ids=["decode", "wire-bytes"])
def test_coded_request_body(stack, tmp_path, crs_waf_bin, decode):
    """a gzip-coded form POST (xngin_body_inspect on) with an attack in
    `q`: --decode-request-body hands phase 2 the decoded body, which
    rule 1001 denies; without it phase 2 sees the wire bytes, as v3
    behind nginx does, and the request passes"""
    s, ev = _start(stack, tmp_path, crs_waf_bin,
                   extra=("--decode-request-body",) if decode else ())
    form = {"Content-Type": "application/x-www-form-urlencoded",
            "Content-Encoding": "gzip"}
    st, body = _req(s, "/", "POST", headers=form,
                    body=gzip.compress(b"a=1&q=attack-in-gzip"))
    if not decode:
        assert st == 200, body
        # nothing matched the wire bytes: no record
        _settled(ev, 0)
        return
    assert st == 403, body
    t = _settled(ev, 1)[0]
    assert _rules(t) == ["1001"], t
    assert t["messages"][0]["details"]["data"] == "q=attack-in-gzip", t
    st, body = _req(s, "/", "POST", headers=form,
                    body=gzip.compress(b"a=1&q=benign"))
    assert st == 200, body
    # the benign one adds no record
    _settled(ev, 1)


def test_response_records(stack, tmp_path, crs_waf_bin):
    """a held response denied by a phase-4 rule: its record holds the
    phase-4 message only (the request's phase-1 match is in the
    request's own record) and shares the request record's unique_id; a
    response no phase-3/4 rule matched makes no record"""
    be = Backend({
        "/leak": {"headers": {"Content-Type": "text/plain"},
                  "body": b"row 1\nSECRET-LEAK 42\nrow 3\n"},
        "/clean": {"headers": {"Content-Type": "text/plain"},
                   "body": b"nothing here\n"},
    })
    try:
        s, ev = _start(stack, tmp_path, crs_waf_bin, be=be)
        mark = {"X-Mark": "yes"}
        st, body = _req(s, "/r/leak", headers=mark)
        assert st == 403 and b"SECRET" not in body, (st, body)
        req, res = _settled(ev, 2)
        st, body = _req(s, "/r/clean", headers=mark)
        assert st == 200 and body == b"nothing here\n", (st, body)
        clean = _settled(ev, 3)[2]
    finally:
        be.close()
    # the request: allowed, recorded for its logged phase-1 match
    assert req["crs_waf"]["stream"] == "request", req
    assert _rules(req) == ["1003"], req
    assert req["is_interrupted"] is False
    assert req["response"] == {"http_code": 0}, req
    # the response: only its own phase-4 message
    assert res["crs_waf"] == {"profile": "enforce", "stream": "response",
                              "score": 0, "phase": 4}, res
    assert _rules(res) == ["1004"], res
    assert res["messages"][0]["message"] == "leak in response"
    assert res["messages"][0]["details"]["match"].startswith(
        "Matched variable `RESPONSE_BODY' (Value: `row 1"), res
    assert res["is_interrupted"] is True
    assert res["response"]["http_code"] == 403, res
    assert res["request"]["uri"] == "/r/leak"
    assert res["request"]["hostname"] == HOST, res
    # the request headers the response NOTIFY carried (req-headers)
    assert _header(res["request"]["headers"], "x-mark") == "yes", res
    # Content-Type and Content-Length ride their own NOTIFY fields
    rh = res["response"]["headers"]
    assert _header(rh, "content-type") == "text/plain", res
    assert _header(rh, "content-length") == "27", res
    # request-id joins a request's two records
    assert re.fullmatch(r"\d+-\d+", res["unique_id"]), res
    assert res["unique_id"] == req["unique_id"], (req, res)
    # /clean: the request record only
    assert clean["crs_waf"]["stream"] == "request", clean
    assert clean["request"]["uri"] == "/r/clean"
    assert clean["unique_id"] != req["unique_id"]


def test_response_status_rule(stack, tmp_path, crs_waf_bin):
    """the response NOTIFY's status reaches RESPONSE_STATUS: a held
    upstream 500 is replaced by the deny of a phase-3 status rule, a 200
    of the same route passes"""
    page = {"headers": {"Content-Type": "text/plain"},
            "body": b"nothing here\n"}
    be = Backend({"/err": dict(page, status=500), "/ok": page})
    try:
        s, ev = _start(stack, tmp_path, crs_waf_bin, be=be)
        st, body = _req(s, "/r/err")
        assert st == 502 and b"nothing here" not in body, (st, body)
        res = _settled(ev, 1)[0]
        st, body = _req(s, "/r/ok")
        assert st == 200 and body == b"nothing here\n", (st, body)
        _settled(ev, 1)
    finally:
        be.close()
    assert res["crs_waf"] == {"profile": "enforce", "stream": "response",
                              "score": 0, "phase": 3}, res
    assert _rules(res) == ["1005"], res
    assert res["is_interrupted"] is True, res
    assert res["response"]["http_code"] == 502, res


@pytest.mark.parametrize("sig", [signal.SIGHUP, signal.SIGTERM],
                         ids=["sighup", "sigterm"])
def test_no_events(stack, tmp_path, crs_waf_bin, sig):
    """without --events nothing is written, and SIGHUP and SIGTERM keep
    their default actions: they end the agent at once"""
    s, _ = _start(stack, tmp_path, crs_waf_bin, events=None)
    st, _ = _req(s, "/?q=attack")
    assert st == 403
    st, _ = _req(s, "/detect/?q=attack")
    assert st == 200
    time.sleep(0.5)
    log = _log(s)
    assert "{" not in log and "crs_waf:" not in log, log
    assert log.count("\n") == 3, log      # 2 profiles + listening
    proc = s.agents[0].proc
    proc.send_signal(sig)
    assert proc.wait(timeout=5) == -sig
    assert "stopping" not in _log(s), _log(s)
    assert not [x for x in os.listdir(tmp_path) if "events" in x]


def test_concurrent_records(stack, tmp_path, crs_waf_bin):
    """a burst of parallel denied requests on the agent's multi-thread
    runtime: every record a whole line, each request's once"""
    n = 64
    s, ev = _start(stack, tmp_path, crs_waf_bin)
    with ThreadPoolExecutor(16) as ex:
        sts = list(ex.map(
            lambda i: _req(s, f"/?q=attack&n={i}", headers=PAD)[0],
            range(n)))
    assert sts == [403] * n, sts
    recs = _settled(ev, n)
    assert sorted(t["request"]["uri"] for t in recs) == \
        sorted(f"/?q=attack&n={i}" for i in range(n))
    assert len({t["unique_id"] for t in recs}) == n


def test_write_failure_reported(stack, tmp_path, crs_waf_bin):
    """--events on a full device: the verdicts go on, the first failed
    write is said once, and the stop counts the failures and exits 0"""
    s, _ = _start(stack, tmp_path, crs_waf_bin, events="/dev/full")
    for i in range(3):
        assert _req(s, f"/?q=attack&n={i}")[0] == 403
    end = time.time() + 5
    while "event write failed" not in _log(s) and time.time() < end:
        time.sleep(0.05)
    proc = s.agents[0].proc
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=8) == 0
    log = _log(s)
    said = re.findall(r"^.*event write failed: .*$", log, re.M)
    assert said == ["event write failed: No space left on device "
                    "(os error 28) (further failures are counted)"], log
    # a failed flush per batch, and the last try at the stop: the writer
    # takes every record queued by then into one batch, so on a slow
    # host the three records can share it (one flush, then the stop's)
    failed = re.findall(r"^crs_waf: (\d+) event writes failed$", log, re.M)
    assert len(failed) == 1 and int(failed[0]) >= 2, log
    assert "dropped" not in log and "lost" not in log, log


def test_sighup_reopens_events(stack, tmp_path, crs_waf_bin):
    """a rotation renames --events and sends SIGHUP: the records after
    it go to a new file at the path, the renamed one keeps the ones
    before, and every record is a whole line in one of them"""
    n = 20
    s, ev = _start(stack, tmp_path, crs_waf_bin)
    for i in range(n):
        assert _req(s, f"/?q=attack&n={i}")[0] == 403
    assert len(_records(ev, n)) == n
    old = tmp_path / "events.jsonl.1"
    os.rename(ev, old)
    proc = s.agents[0].proc
    proc.send_signal(signal.SIGHUP)
    end = time.time() + 5
    while not ev.exists() and time.time() < end:
        time.sleep(0.05)
    assert ev.exists(), "no new events file after SIGHUP"
    for i in range(n, 2 * n):
        assert _req(s, f"/?q=attack&n={i}")[0] == 403
    new = _records(ev, n)
    assert [t["request"]["uri"] for t in _records(old, n, 0)] == \
        [f"/?q=attack&n={i}" for i in range(n)]
    assert [t["request"]["uri"] for t in new] == \
        [f"/?q=attack&n={i}" for i in range(n, 2 * n)]
    # nothing but whole lines
    for p in (old, ev):
        assert p.read_text().endswith("\n")
    assert proc.poll() is None
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=8) == 0
    assert "crs_waf: SIGTERM, stopping\n" in _log(s), _log(s)


def test_events_stdout(stack, tmp_path, crs_waf_bin):
    """--events - writes the records to stdout; a SIGHUP has nothing to
    reopen there and changes nothing"""
    out = tmp_path / "stdout.jsonl"
    s, _ = _start(stack, tmp_path, crs_waf_bin, events="-",
                  wrap=("sh", "-c", 'exec "$@" >"$0"', str(out)))
    assert _req(s, "/?q=attack&n=1")[0] == 403
    assert len(_records(out, 1)) == 1
    proc = s.agents[0].proc
    proc.send_signal(signal.SIGHUP)
    time.sleep(0.3)
    assert proc.poll() is None
    assert _req(s, "/?q=attack&n=2")[0] == 403
    recs = _settled(out, 2)
    assert [t["request"]["uri"] for t in recs] == \
        ["/?q=attack&n=1", "/?q=attack&n=2"]
    assert not (tmp_path / "events.jsonl").exists()
    proc.send_signal(signal.SIGINT)
    assert proc.wait(timeout=8) == 0
    assert "crs_waf: SIGINT, stopping\n" in _log(s), _log(s)


def _stalled_writer(stack, tmp_path, binary, n):
    """an agent whose --events is a FIFO the test holds unread, after
    `n` denied requests: more records than the pipe holds, so the writer
    is blocked and records are queued. (stack, the FIFO's read fd)"""
    ev = tmp_path / "events.jsonl"
    os.mkfifo(ev)
    rd = os.open(ev, os.O_RDONLY | os.O_NONBLOCK)
    try:
        s, _ = _start(stack, tmp_path, binary)
        for i in range(n):
            assert _req(s, f"/?q=attack&n={i}", headers=PAD)[0] == 403
        # every record was queued before its verdict went out
        assert s.agents[0].proc.poll() is None
    except BaseException:
        os.close(rd)
        raise
    return s, rd


def _read_all(rd, timeout=10.0):
    """what the FIFO's writers write until they all close it; fails
    after `timeout` instead of hanging on a writer that never closes"""
    data = b""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            d = os.read(rd, 65536)
        except BlockingIOError:     # open, nothing to read yet
            time.sleep(0.01)
            continue
        if not d:
            return data
        data += d
    pytest.fail(f"FIFO still open after {timeout}s ({len(data)} bytes read)")


def test_stop_writes_every_queued_record(stack, tmp_path, crs_waf_bin):
    """SIGTERM after a burst: the agent stops listening, writes every
    record still queued once the events output takes them, and exits 0
    with nothing said lost"""
    n = 400
    s, rd = _stalled_writer(stack, tmp_path, crs_waf_bin, n)
    try:
        proc = s.agents[0].proc
        proc.send_signal(signal.SIGTERM)
        # unread, the FIFO keeps the writer blocked: the agent waits
        time.sleep(0.5)
        assert proc.poll() is None, "exited before writing its records"
        lines = _read_all(rd).decode().splitlines(keepends=True)
        assert proc.wait(timeout=10) == 0
    finally:
        os.close(rd)
    assert len(lines) == n, len(lines)
    assert [_record(x)["request"]["uri"] for x in lines] == \
        [f"/?q=attack&n={i}" for i in range(n)]
    log = _log(s)
    assert "crs_waf: SIGTERM, stopping\n" in log, log
    assert "lost" not in log and "did not finish" not in log, log


@pytest.mark.parametrize("second", [None, 0.5], ids=["wait", "second"])
def test_stop_gives_up_on_a_stuck_writer(stack, tmp_path, crs_waf_bin,
                                         second):
    """the events output never takes the queued records: the stop waits
    5 s for the writer (or until a second signal), then exits 1 with
    one line counting the records possibly lost"""
    n = 400
    s, rd = _stalled_writer(stack, tmp_path, crs_waf_bin, n)
    try:
        proc = s.agents[0].proc
        t0 = time.time()
        proc.send_signal(signal.SIGTERM)
        if second is not None:
            time.sleep(second)
            assert proc.poll() is None
            proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=8) == 1
        took = time.time() - t0
        assert ((took < 2.0) if second is not None
                else (4.5 < took < 6.5)), took
        whole = _read_all(rd).split(b"\n")[:-1]
    finally:
        os.close(rd)
    log = _log(s)
    warn = re.findall(r"crs_waf: the event writer did not finish; at most "
                      r"(\d+) events lost\n", log)
    assert len(warn) == 1, log[-2000:]
    assert "did not finish in time" not in log, log[-2000:]
    lost = int(warn[0])
    assert 0 < lost <= n, lost
    # an upper bound: what reached the pipe plus what was counted lost
    # covers every record
    assert len(whole) + lost >= n, (len(whole), lost)


def test_stop_gives_up_on_a_writer_stuck_reopening(stack, tmp_path,
                                                   crs_waf_bin):
    """the writer is stuck with nothing queued: a SIGHUP reopens an
    --events FIFO nobody reads any more, and the open blocks. The stop
    gives up after 5 s and exits 1 saying the writer did not finish in
    time"""
    ev = tmp_path / "events.jsonl"
    os.mkfifo(ev)
    rd = os.open(ev, os.O_RDONLY | os.O_NONBLOCK)
    try:
        s, _ = _start(stack, tmp_path, crs_waf_bin)
    finally:
        # the agent opened the FIFO at startup; with no reader left its
        # reopen blocks
        os.close(rd)
    proc = s.agents[0].proc
    proc.send_signal(signal.SIGHUP)
    time.sleep(0.5)                 # the writer looks every 100 ms
    assert proc.poll() is None
    t0 = time.time()
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=8) == 1
    took = time.time() - t0
    assert 4.5 < took < 6.5, took
    log = _log(s)
    assert "lost" not in log, log[-2000:]
    assert log.count(
        "crs_waf: the event writer did not finish in time\n") == 1, \
        log[-2000:]


@pytest.fixture
def sock_dir():
    """a short directory for the agent's unix socket (the 107-byte
    sun_path limit)"""
    d = tempfile.mkdtemp(prefix="xngin-crs-", dir="/tmp")
    yield pathlib.Path(d)
    shutil.rmtree(d, ignore_errors=True)


def test_startup_errors(tmp_path, sock_dir, crs_waf_bin):
    """an --events path that cannot be opened fails the start with one
    line before the agent listens; a ruleset or a TLS key pair that
    fails to load creates no events file; a listen failure is one line;
    --events needs a value"""
    sock = sock_dir / "crs.sock"

    def run(*args, listen=sock, confs=True):
        return subprocess.run(
            [crs_waf_bin, "--listen", f"unix:{listen}",
             *(_confs(tmp_path) if confs else ()), *args],
            capture_output=True, text=True, timeout=10)

    bad = sock_dir / "no-such-dir" / "ev.jsonl"
    r = run("--events", str(bad))
    assert r.returncode == 1, (r.returncode, r.stderr)
    assert re.search(rf"^crs_waf: {re.escape(str(bad))}: .*No such file",
                     r.stderr, re.M), r.stderr
    assert "listening" not in r.stderr, r.stderr
    assert not sock.exists()

    ev = tmp_path / "ev.jsonl"
    missing = tmp_path / "missing.conf"
    r = run("--profile", f"x={missing}", "--events", str(ev), confs=False)
    assert r.returncode == 1, (r.returncode, r.stderr)
    assert f"profile 'x': {missing}" in r.stderr, r.stderr
    assert not ev.exists() and not sock.exists()

    # a TLS key pair that cannot be loaded fails the start before
    # --events is opened
    r = run("--tls-cert", str(tmp_path / "no-cert.pem"),
            "--tls-key", str(tmp_path / "no-key.pem"), "--events", str(ev))
    assert r.returncode == 1, (r.returncode, r.stderr)
    assert "listening" not in r.stderr, r.stderr
    assert not ev.exists() and not sock.exists()

    # a listen failure, with --events open: one line, exit 1
    nowhere = sock_dir / "no-such-dir" / "crs.sock"
    r = run("--events", str(ev), listen=nowhere)
    assert r.returncode == 1, (r.returncode, r.stderr)
    assert re.search(rf"^crs_waf: unix:{re.escape(str(nowhere))}: \S",
                     r.stderr, re.M), r.stderr

    r = run("--events")
    assert r.returncode == 2, (r.returncode, r.stderr)
    assert "usage" in r.stderr and \
        "--events PATH|unix:PATH|-" in r.stderr, r.stderr


def test_events_socket(stack, tmp_path, sock_dir, crs_waf_bin):
    """--events unix:PATH: each record reaches the receiver as one JSON
    line, all on one connection, which a SIGHUP leaves alone. A stop
    exits 0; nothing goes to a file or to stderr"""
    path = sock_dir / "ev.sock"
    rx = EventReceiver(path)
    try:
        s, _ = _start(stack, tmp_path, crs_waf_bin, events=f"unix:{path}")
        assert _req(s, "/?q=hello")[0] == 200
        assert _req(s, "/?q=attack&n=1")[0] == 403
        assert len(rx.lines(1)) == 1
        proc = s.agents[0].proc
        proc.send_signal(signal.SIGHUP)
        assert _req(s, "/detect/?q=attack&n=2")[0] == 200
        rx.lines(2)
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=8) == 0
        recs = [_record(x) for x in rx.lines(2)]
        assert [(t["request"]["uri"], t["is_interrupted"], _rules(t))
                for t in recs] == [
            ("/?q=attack&n=1", True, ["1001"]),
            ("/detect/?q=attack&n=2", False, ["1001"])], recs
        assert len(rx.got) == 1, "the agent connected again"
    finally:
        rx.close()
    log = _log(s)
    # 2 profiles, listening, stopping
    assert log.count("\n") == 4 and log.endswith(
        "crs_waf: SIGTERM, stopping\n"), log
    assert "{" not in log and "attack" not in log, log
    assert not [x for x in os.listdir(tmp_path) if "events" in x]


def test_events_socket_nobody_listens(stack, tmp_path, sock_dir,
                                      crs_waf_bin):
    """nobody listens at --events unix:PATH: the agent starts, says so
    once and gives the same verdicts. A stop with records queued tries
    for 5 s, then exits 1 and counts the records lost and the failed
    tries"""
    path = sock_dir / "ev.sock"
    start = time.monotonic()
    s, _ = _start(stack, tmp_path, crs_waf_bin, events=f"unix:{path}")
    # to the end of the line: it is not written in one piece
    waits = f"event socket {path}: {NO_SOCKET}; events wait in the queue\n"
    assert waits in poll(lambda: _log(s), lambda x: waits in x, 5)
    assert _req(s, "/?q=hello")[0] == 200
    for i in range(3):
        assert _req(s, f"/?q=attack&n={i}")[0] == 403
    assert _req(s, "/", headers={"X-Evil": "yes"})[0] == 406
    assert _req(s, "/detect/?q=attack")[0] == 200
    proc = s.agents[0].proc
    t0 = time.monotonic()
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=8) == 1
    end = time.monotonic()
    assert end - t0 > 4.5, "gave up early"
    log = _log(s)
    assert log.count("crs_waf: the event writer did not finish; "
                     "at most 5 events lost\n") == 1, log
    # the connect at the start, then with a record waiting one at once
    # and one a second
    failed = re.findall(r"^crs_waf: (\d+) event writes failed$", log, re.M)
    assert len(failed) == 1 and 3 <= int(failed[0]) <= end - start + 2, log
    # said once, however often it tried
    assert socket_lines(log) == [NO_SOCKET], log
    assert "dropped" not in log and "attack" not in log, log
    assert not path.exists()


def test_events_socket_stop_with_none_queued(stack, tmp_path, sock_dir,
                                             crs_waf_bin):
    """nobody listens at --events unix:PATH and no record is queued: a
    stop exits 0 and counts none as lost"""
    path = sock_dir / "ev.sock"
    s, _ = _start(stack, tmp_path, crs_waf_bin, events=f"unix:{path}")
    waits = f"event socket {path}: {NO_SOCKET}; events wait in the queue\n"
    assert waits in poll(lambda: _log(s), lambda x: waits in x, 5)
    proc = s.agents[0].proc
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=8) == 0
    log = _log(s)
    assert "did not finish" not in log and "lost" not in log, log


def test_events_address(tmp_path, sock_dir, crs_waf_bin):
    """--events values that can never work exit 2 with one line, before
    a profile loads, and create nothing; ./ in front makes a file of any
    name"""
    cwd = tmp_path / "cwd"
    cwd.mkdir()

    def run(events, listen, *args):
        return subprocess.run(
            [crs_waf_bin, "--listen", f"unix:{listen}", *args,
             "--events", events],
            capture_output=True, text=True, timeout=10, cwd=cwd)
    sock = sock_dir / "crs.sock"
    for events, why in [
            ("unix:", "no socket path"),
            ("unix:ev.sock", "the socket path is not absolute"),
            (f"unix:{cwd}/{'x' * 120}", ""),       # the system's words
            ("tcp:127.0.0.1:9000", "not supported"),
            ("tls:logs.example.com:9000", "not supported")]:
        r = run(events, sock, *_confs(tmp_path))
        assert (r.returncode, r.stdout) == (2, ""), (events, r)
        assert re.fullmatch("crs_waf: bad --events: "
                            + re.escape(f"{events}: {why}") + ".*\n",
                            r.stderr), (events, r.stderr)
        assert list(cwd.iterdir()) == [] and not sock.exists(), events
    # it opens its events file, then cannot listen
    r = run("./tcp:ev", sock_dir / "no-such-dir" / "crs.sock",
            *_confs(tmp_path))
    assert r.returncode == 1, r
    assert [p.name for p in cwd.iterdir()] == ["tcp:ev"], r.stderr
