"""An agent conn that fails while two subrequests of one page wait on it,
and the first one's failure tears the page down.

The stream table probes linearly from home slot sid / 2 (mod the table
size: 8 for max_streams 4). The conn's first stream (sid 1, home 0)
stays open, 7 short requests take sids 3..15, and the page's two SSI
includes then get sids 17 (home 0, so slot 1) and 19 (home 1, so slot
2). When the agent dies, the conn fails its streams in slot order. The
first include fails close, finds its client gone, and ends the page
with 499: the terminate runs the cleanup of the second include, whose
delete probes from slot 1. That slot was already cleared, and frees the
page's pool while the second include's slot still points at its ctx.
"""

import socket
import threading
import time

from stacklib import poll


ROOT_RULES = {
    "default": {"action": "allow"},
    "rules": [{"match": {"uri_contains": "/wait/"},
               "behavior": {"drop": True}}],
}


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
        '<!--# include virtual="/wait/two.html" --> C\n')
    (www / "wait" / "one.html").write_text("ONE")
    (www / "wait" / "two.html").write_text("TWO")
    (www / "wait" / "first.html").write_text("FIRST")
    loc = (f"location /page/ {{ ssi on; root {www}; }}\n"
           f"location /wait/ {{ xngin_enable on; xngin_group waf; "
           f"xngin_timeout 30s; xngin_fail close; root {www}; }}\n")
    s = stack(agents_rules=[ROOT_RULES], loc_blocks=loc,
              group_extra="max_streams 4;").start()
    workers = s.worker_pids()

    # sid 1: a main request whose verdict never comes
    first = {}

    def wait_first():
        first["res"] = s.request("/wait/first.html", timeout=20)

    t = threading.Thread(target=wait_first, daemon=True)
    t.start()
    _wait_notifies(s, 1)

    # sids 3..15: answered at once, their slots are free again
    for _ in range(7):
        assert s.request("/")[0] == 200
    _wait_notifies(s, 8)

    # sids 17 and 19: the page's includes, both left waiting
    page = socket.create_connection(("127.0.0.1", s.listen_port))
    page.sendall(b"GET /page/p.html HTTP/1.1\r\nHost: x\r\n\r\n")
    _wait_notifies(s, 10)
    # the layout above holds only if no other stream took a sid
    assert s.agents[0].fresh_stats()["notifies"] == 10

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
