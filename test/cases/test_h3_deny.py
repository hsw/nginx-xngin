"""A deny or a fail-close 503 over HTTP/3, answered from an agent's event
or a timer.

nginx sets rev->eof on a request stream once it has read the request to
its end: a request with neither a body nor a Content-Length, or one whose
body was read. The module once took that for a client that had left: the
stream was reset with no response and the access log said 499. A request
that the client cancels must still give 499, and one whose connection it
closes 000.
"""

import asyncio

import pytest

import h3client
import stacklib
from h3client import run, worker_state
from resp_path_util import hits

pytestmark = h3client.NEEDS_H3

PAGE = "<p>blocked by the agent</p>"
OK_PAGE = ("location = /ok { return 200 ok; }\n"
           "location = /__hits__ { proxy_pass http://backend; }\n")
# the agent allows it, and sends the verdict it held back (HOLD) first
RELEASE = ("location = /release { xngin_enable on; xngin_group waf; "
           "empty_gif; }\n")
HOLD = {"hold": True}
REQUESTS = 3        # one after another on one connection


def _rules(behavior=None, page=None):
    verdict = {"action": "deny", "status": 403}
    if page is not None:
        verdict.update(body=page, content_type="text/html")
    return {"default": {"action": "allow"},
            "rules": [{"match": {"uri_contains": "/evil/"},
                       "verdict": verdict, "behavior": behavior or {}}]}


def _stack(stack, rules, timeout="5s", inspect="off"):
    return stack(
        agents_rules=[rules], timeout=timeout, ssl=True, quic=True,
        main_extra=stacklib.URI_LOG_FORMAT,
        loc_blocks=OK_PAGE + RELEASE + "location /evil/ { xngin_enable on; "
        f"xngin_group waf; xngin_body_inspect {inspect}; "
        f"{stacklib.URI_LOG} "
        "proxy_pass http://backend; }\n").start()


def _logged_now(s):
    """the statuses logged for /evil/x so far"""
    return [ln.split()[1]
            for ln in stacklib.uri_lines(s.log("uri.log"), "/evil/x")]


def _logged(s, n):
    """the same, once there are n of them"""
    return stacklib.poll(lambda: _logged_now(s), lambda v: len(v) >= n, 5)


async def _agent_has_request(s):
    """return once the agent has the NOTIFY of the first request"""
    st = await asyncio.to_thread(
        stacklib.poll, s.agents[0].stats,
        lambda v: v.get("notifies", 0) >= 1, 5)
    assert st.get("notifies") == 1, st


async def _requests(port, body, n):
    """the answers to n denied requests and to one for /ok after them,
    all on one connection"""
    async with h3client.connect(port) as proto:
        got = [await proto.request("/evil/x", body=body) for _ in range(n)]
        return got, await proto.request("/ok")


def _check(s, status, page, body=None, n=REQUESTS):
    """n requests get `status` with `page` in the body and are logged
    with it, none goes upstream; the connection serves on"""
    workers = s.worker_pids()
    h0 = hits(s)
    got, after = run(_requests(s.listen_port, body, n), s, workers)
    state = worker_state(s, workers)
    assert [st for st, _ in got] == [status] * n, (got, state)
    assert all(page in text for _, text in got), got
    assert after == (200, "ok"), (after, state)
    assert _logged(s, n) == [str(status)] * n
    assert hits(s) == h0, "a denied request went upstream"
    assert s.worker_pids() == workers, state


@pytest.mark.parametrize("body", [None, b"x" * 3000], ids=["get", "post"])
@pytest.mark.parametrize("page", [None, PAGE], ids=["nginx_page", "agent_page"])
@pytest.mark.parametrize("delay", [0, 300])
def test_deny(stack, delay, page, body):
    # nginx reads a request body to its end only when someone wants it
    s = _stack(stack, _rules({"delay_ms": delay}, page),
               inspect="on" if body else "off")
    _check(s, 403, page or "403 Forbidden", body)


def test_fail_close_timeout(stack):
    s = _stack(stack, _rules({"drop": True}), timeout="200ms")
    _check(s, 503, "503 Service")


def test_fail_close_no_agent(stack):
    s = _stack(stack, _rules(), timeout="300ms")
    s.agents[0].kill()
    _check(s, 503, "503 Service")


def test_fail_close_agent_lost(stack):
    """the agent goes away while the request waits for its verdict.
    xngin_timeout is longer than the client waits for the answer, so the
    503 cannot come from it"""
    s = _stack(stack, _rules({"drop": True}), timeout="60s")

    async def client():
        async with h3client.connect(s.listen_port) as proto:
            answer = asyncio.create_task(proto.request("/evil/x"))
            await _agent_has_request(s)
            await asyncio.to_thread(s.agents[0].kill)
            return await answer

    workers = s.worker_pids()
    status, page = run(client(), s, workers)
    assert status == 503, (page, worker_state(s, workers))
    assert "503 Service" in page
    assert _logged(s, 1) == ["503"]


REQUEST_CANCELLED = 0x10c       # H3_REQUEST_CANCELLED


def _stop(quic, sid):
    quic.stop_stream(sid, REQUEST_CANCELLED)


def _reset(quic, sid):
    quic.reset_stream(sid, REQUEST_CANCELLED)


# how a client gives a request up -> what it does, and whether it had
# ended the request before: then only STOP_SENDING is left to send
LEAVE = {"stop": (_stop, True), "reset": (_reset, False)}


@pytest.mark.parametrize("how", list(LEAVE))
def test_client_gives_request_up(stack, how):
    """nothing acts on it while the request waits for its verdict; the
    deny finds the client gone"""
    leave, end = LEAVE[how]
    s = _stack(stack, _rules(HOLD), timeout="60s")

    async def client():
        async with h3client.connect(s.listen_port) as proto:
            sid = proto.send("/evil/x", end)
            await _agent_has_request(s)
            leave(proto._quic, sid)
            proto.transmit()
            await proto.ping()          # nginx has read it
            early = _logged_now(s)
            status, _ = await proto.request("/release")
            return early, status

    workers = s.worker_pids()
    early, status = run(client(), s, workers)
    state = worker_state(s, workers)
    assert early == [], state
    assert status == 200, state
    assert _logged(s, 1) == ["499"], state
    assert s.worker_pids() == workers, state


def test_client_closes_connection(stack):
    """nginx ends the request itself, with no status (000); the deny that
    comes later must find nothing to answer"""
    s = _stack(stack, _rules(HOLD), timeout="60s")

    async def client():
        async with h3client.connect(s.listen_port) as proto:
            proto.send("/evil/x")
            await _agent_has_request(s)
        ended = await asyncio.to_thread(_logged, s, 1)
        async with h3client.connect(s.listen_port) as proto:
            status, _ = await proto.request("/release")
            return ended, status, await proto.request("/ok")

    workers = s.worker_pids()
    ended, status, after = run(client(), s, workers)
    state = worker_state(s, workers)
    assert ended == ["000"], state
    assert (status, after) == (200, (200, "ok")), state
    assert _logged_now(s) == ended
    assert s.worker_pids() == workers, state
