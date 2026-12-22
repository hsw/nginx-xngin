"""An agent conn that fails while two subrequests of one page wait on it,
and the first one's failure tears the page down.

The stream table (8 slots for max_streams 4) probes linearly from a
stream's home slot, a hash of its id. Sid 3 stays open in slot 4, short
requests take the ids up to 33, and the page's SSI includes get sids 35
(home 4, so slot 5), 37 (answered, its slot is free again) and 39 (home
5, so slot 6). When the agent dies, the conn fails its streams in slot order.
The first include fails close, finds its client gone, and ends the page
with 499: the terminate runs the cleanup of the last include, whose
delete probes from slot 5. An engine that had just cleared that slot in
place would stop there and free the page's pool while slot 6 still
points at the include's ctx.

The ids are picked for the slots they get: with another hash the test
would pass without testing anything. So it checks the slots, which a
--with-debug build logs.
"""

import re
import socket
import threading
import time

import stacklib
from stacklib import poll


ROOT_RULES = {
    "default": {"action": "allow"},
    "rules": [{"match": {"uri_contains": "/wait/"},
               "behavior": {"drop": True}}],
}


def _slots(s):
    """{sid: (home slot, slot)} of every stream the engine opened"""
    return {int(sid): (int(home), int(slot)) for sid, home, slot in
            re.findall(r"xngin: stream (\d+) home (\d+) slot (\d+)",
                       s.error_log())}


def _notifies(s):
    return s.agents[0].stats().get("notifies", 0)


def _wait_notifies(s, n, timeout=5.0):
    st = poll(lambda: _notifies(s), lambda v: v >= n, timeout)
    assert st >= n, f"agent saw {st} NOTIFYs, waited for {n}"


def test_conn_fail_tears_down_sibling_subrequest(stack, tmp_path):
    www = tmp_path / "www"
    (www / "page").mkdir(parents=True)
    (www / "wait").mkdir()
    (www / "page" / "p.html").write_text(
        'A <!--# include virtual="/wait/one.html" --> B '
        '<!--# include virtual="/mid.html" --> C '
        '<!--# include virtual="/wait/two.html" --> D\n')
    (www / "wait" / "one.html").write_text("ONE")
    (www / "wait" / "two.html").write_text("TWO")
    (www / "wait" / "first.html").write_text("FIRST")
    loc = (f"location /page/ {{ ssi on; root {www}; }}\n"
           f"location /wait/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 30s; xngin_fail close; root {www}; }}\n")
    s = stack(agents_rules=[ROOT_RULES], loc_blocks=loc,
              group_extra="max_streams 4;",
              loglevel="debug" if stacklib.HAVE_DEBUG else "warn").start()
    workers = s.worker_pids()

    # sid 1: answered at once, its slot is free again
    assert s.request("/")[0] == 200
    _wait_notifies(s, 1)

    # sid 3: a main request whose verdict never comes
    first = {}

    def wait_first():
        first["res"] = s.request("/wait/first.html", timeout=20)

    t = threading.Thread(target=wait_first, daemon=True)
    t.start()
    _wait_notifies(s, 2)

    # sids 5..33
    for _ in range(15):
        assert s.request("/")[0] == 200
    _wait_notifies(s, 17)

    # sids 35, 37 and 39: the page's includes; 35 and 39 are left waiting
    page = socket.create_connection(("127.0.0.1", s.listen_port))
    page.sendall(b"GET /page/p.html HTTP/1.1\r\nHost: x\r\n\r\n")
    _wait_notifies(s, 20)
    # the layout above holds only if no other stream took a sid
    assert s.agents[0].fresh_stats()["notifies"] == 20
    conn = poll(lambda: s.status()["groups"][0]["agents"][0]["conns"][0],
                lambda c: c["streams"] == 3, 5.0)
    assert conn["streams"] == 3, conn
    if stacklib.HAVE_DEBUG:
        slots = _slots(s)
        assert (slots[3], slots[35], slots[39]) == \
            ((4, 4), (4, 5), (5, 6)), slots

    # the page's client leaves; a waiting subrequest does not read, so
    # only the conn failure finds out
    page.shutdown(socket.SHUT_WR)
    time.sleep(0.3)

    s.agents[0].kill()

    t.join(10)
    assert first.get("res", (None,))[0] == 503, first
    page.close()

    # the page ended through the client-gone terminate
    assert "\n499 " in s.wait_log("\n499 ")
    time.sleep(0.5)
    log = s.error_log()
    assert "exited on signal" not in log and "exited with code" not in log, \
        log[-3000:]
    assert s.worker_pids() == workers
