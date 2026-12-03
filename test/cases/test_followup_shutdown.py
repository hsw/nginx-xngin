"""REG-shutdown: the agent connection timer is cancelable, so a
gracefully exiting worker no longer waits for it, but the worker-exit
hook (ngx_http_xngin_conn_free_worker) closes nothing. nginx then
finds the agent sockets still open in ngx_worker_process_exit and
logs `[alert] open socket #N left in connection M` + `[alert]
aborting` on every graceful stop and reload (with `debug_points
abort` it dumps core).
"""

import os
import signal
import subprocess
import time

ALLOW = {"default": {"action": "allow"}, "rules": []}


def _master_pid(s):
    with open(os.path.join(s.root, "nginx.pid")) as f:
        return int(f.read().strip())


def _workers(master):
    out = subprocess.run(["pgrep", "-P", str(master)],
                         capture_output=True, text=True).stdout
    return {int(p) for p in out.split()}


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _wait_gone(pids, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end and any(_alive(p) for p in pids):
        time.sleep(0.05)
    return not any(_alive(p) for p in pids)


def _alerts(s):
    return [ln for ln in s.error_log().splitlines()
            if "open socket" in ln or "aborting" in ln]


def test_graceful_stop_closes_agent_conns(stack):
    """REG-shutdown (SIGQUIT). After the fix a graceful stop of a
    worker with live agent conns logs no `open socket ... left` and
    no `aborting`."""
    s = stack(agents_rules=[ALLOW]).start()
    assert s.request("/")[0] == 200
    master = _master_pid(s)
    os.kill(master, signal.SIGQUIT)
    assert _wait_gone([master]), "nginx did not stop"
    alerts = _alerts(s)
    assert not alerts, "\n".join(alerts)


def test_reload_closes_agent_conns(stack):
    """REG-shutdown (reload). After the fix the old worker exits on
    SIGHUP without `open socket ... left` / `aborting` alerts."""
    s = stack(agents_rules=[ALLOW]).start()
    assert s.request("/")[0] == 200
    master = _master_pid(s)
    old = _workers(master)
    assert old
    os.kill(master, signal.SIGHUP)
    assert _wait_gone(old), "old worker did not exit after reload"
    s.wait_ready()   # the new worker's agent conn
    assert s.request("/")[0] == 200
    alerts = _alerts(s)
    assert not alerts, "\n".join(alerts)
