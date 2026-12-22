"""$xngin_fp_skipped of the standalone ssl-fingerprint module lists what
a request comes too early for: `ja4l` in a 0-RTT request, `h2-fp` on an
HTTP/2 connection whose first request was accepted early data over TCP,
and `h3-fp` when the client sends no SETTINGS. All were empty without a
mark. The NOTIFY side: test_0rtt_notify.py."""

import asyncio
import os

import pytest

import earlydata
import h3client
import stacklib
from h3client import WAIT, run, worker_state

SHOW = """
        ssl_session_cache shared:S:1m;
        location = /fp {
            return 200 "$ssl_early_data $xngin_h2fp $xngin_ja4l $xngin_fp_skipped";
        }"""
NEEDS_FP = h3client.skip_unless(os.path.exists(h3client.FP_SO),
                                f"{h3client.FP_SO} not built")
AWSLC = "AWS-LC" in stacklib._v


def _h2_stack(stack, inspect):
    s = stack(agents_rules=[], ssl=True, module_so=h3client.FP_SO)
    conf = h3client.CONF.format(s=s, srv="http2 on; " + inspect + SHOW)
    if not stacklib.HAVE_H3:
        conf = conf.replace(f"listen {s.listen_port} quic;", "")
    with open(s.conf, "w") as f:
        f.write(conf)
    return s.start()


@NEEDS_FP
@pytest.mark.skipif(not stacklib.HAVE_H2, reason="nginx without http_v2")
@pytest.mark.skipif(AWSLC, reason="the order of events differs on AWS-LC")
@pytest.mark.parametrize("tls", ["on", "off"])
def test_h2_0rtt(stack, tmp_path, tls):
    """h2-fp is listed with xngin_tls_inspect off too"""
    s = _h2_stack(stack, f"xngin_tls_inspect {tls};")
    sess = str(tmp_path / "sess.pem")

    early, fp, ja4l, skip = earlydata.full_handshake(
        s.listen_port, "/fp", sess).split(" ")
    assert (early, fp, skip) == ("", earlydata.FP, "")
    assert bool(ja4l) == (tls == "on")

    with earlydata.Client(s.listen_port, "/fp", sess=sess) as c:
        first = c.answer().split(" ")
        later = c.get("/fp").split(" ")

    assert first == ["1", "", "", "ja4l,h2-fp" if tls == "on" else "h2-fp"]
    assert (later[0], later[1], later[3]) == ("", "", "h2-fp"), later
    assert bool(later[2]) == (tls == "on"), later


async def _h3(port):
    """(a 0-RTT request's /fp, a later one's), after a full handshake"""
    ticket = asyncio.get_running_loop().create_future()

    def on_ticket(t):
        if not ticket.done():
            ticket.set_result(t)

    async with h3client.connect(
            port, session_ticket_handler=on_ticket) as proto:
        await proto.get("/fp")
        t = await asyncio.wait_for(ticket, WAIT)
    async with h3client.connect(port, t, wait_connected=False) as proto:
        first = await proto.get("/fp")
        await asyncio.wait_for(proto.handshake, WAIT)
        return first, await proto.get("/fp")


@h3client.NEEDS_H3[0]
@h3client.NEEDS_H3[1]
@h3client.skip_unless(not stacklib.QUIC_COMPAT,
                      "nginx's OpenSSL compatibility layer for QUIC has no "
                      "early data")
@pytest.mark.parametrize("so", h3client.builds(h3client.FP_SO, "fp"))
def test_h3_0rtt(stack, so):
    s = h3client.module_stack(stack, so, SHOW)
    workers = s.worker_pids()
    first, later = run(_h3(s.listen_port), s, workers)
    state = worker_state(s, workers)
    assert first == "1   ja4l", state
    early, _, ja4l, skip = later.split(" ")
    assert (early, bool(ja4l), skip) == ("", True, ""), (later, state)
