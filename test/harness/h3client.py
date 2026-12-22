"""What the tests of the QUIC session state share: an aioquic HTTP/3
client that sends several requests on one connection, and an nginx that
loads one module .so and answers with its variables.

Without aioquic only HAVE_AIOQUIC and the parts that do not need it are
defined: a test module skips on it.
"""

import asyncio
import os
import ssl

import pytest

import fp_oracle
import stacklib

try:
    from aioquic import tls as aquic_tls
    from aioquic.asyncio import connect as aquic_connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.events import HandshakeCompleted
    HAVE_AIOQUIC = True
except ImportError:
    HAVE_AIOQUIC = False

# the standalone http module, built from ssl-fingerprint/ in the same
# nginx tree as the xngin module (test/awslc/build.sh does); the two
# must never be loaded together
FP_SO = os.path.join(os.path.dirname(stacklib.MODULE_SO),
                     "ngx_http_ssl_fingerprint_module.so")


def skip_unless(ok, reason):
    """a mark that skips a test whose requirement is missing. With
    XNGIN_REQUIRE_H3_MODULES=1 (the CI job that must run these tests) it
    does not skip: the test runs and fails."""
    required = os.environ.get("XNGIN_REQUIRE_H3_MODULES") == "1"
    return pytest.mark.skipif(not ok and not required, reason=reason)


# for the pytestmark of a test module
NEEDS_H3 = [skip_unless(stacklib.HAVE_H3, "nginx built without http_v3"),
            skip_unless(HAVE_AIOQUIC, "aioquic not installed")]


def builds(so, name):
    """pytest parameters for the two builds of a module, each skipped
    when it is not there: `so`, built with HTTP/3 like nginx itself, and
    nov3/ next to it, built without (test/awslc/build.sh does). An nginx
    built --with-compat loads both: the module signature is the same."""
    nov3 = os.path.join(os.path.dirname(so), "nov3", os.path.basename(so))
    return [
        pytest.param(so, id=name, marks=skip_unless(
            os.path.exists(so), f"{so} not built")),
        pytest.param(nov3, id=f"{name}-nov3", marks=[
            skip_unless(os.path.exists(nov3), f"{nov3} not built"),
            skip_unless(
                not stacklib.QUIC_COMPAT or stacklib.NOV3_COMPAT_HOOK,
                "nginx's OpenSSL compatibility layer for QUIC: a module "
                "built without HTTP/3 has no ClientHello hook here")]),
    ]


# A plain build reads the stale bytes back unchanged, so a use after
# free looks right: have glibc overwrite memory as it is freed.
# tcache_count=0 because a block that goes to the tcache is not filled.
# Compare with the expected value, never with a fill byte: memory in use
# again carries the allocation fill or new data, not the free fill.
FILL_FREED = {"GLIBC_TUNABLES":
              "glibc.malloc.perturb=165:glibc.malloc.tcache_count=0"}

# no agent: only the module's variables are read. Stack.start() moves
# both listens when their port is taken, and knows them in exactly this
# form
CONF = """\
load_module {s.module_so};
daemon on;
worker_processes 1;
error_log {s.root}/logs/error.log warn;
pid {s.root}/nginx.pid;
events {{ worker_connections 256; }}
http {{
    access_log off;
    server {{
        listen {s.listen_port} ssl;
        listen {s.listen_port} quic;
        ssl_certificate {s.cert};
        ssl_certificate_key {s.key};
        ssl_early_data on;
        location = /__xngin_probe__ {{ return 204; }}
        {srv}
    }}
}}
"""

WAIT = 5        # seconds, for each response, ticket or handshake
LIMIT = 45      # seconds, for all a client does: more than its WAITs


def module_stack(stack, so, srv):
    """a started nginx that loads only `so`; srv: directives and
    locations of its one server"""
    s = stack(agents_rules=[], ssl=True, module_so=so,
              nginx_env=FILL_FREED)
    with open(s.conf, "w") as f:
        f.write(CONF.format(s=s, srv=srv))
    return s.start()


def worker_state(s, workers):
    """what a failed request leaves behind: an ASan worker dies of the
    bad read, and the client sees only a timeout"""
    now = s.worker_pids()
    asan = [ln for ln in s.error_log().splitlines()
            if "AddressSanitizer" in ln]
    return "\n".join([f"worker pids {workers} -> {now}"
                      + ("" if now == workers else " (worker died)")] + asan)


def run(client, s, workers):
    """the result of a client coroutine. What it waits for by itself it
    reports as a value; a handshake that never completes ends here."""
    try:
        return asyncio.run(asyncio.wait_for(client, LIMIT))
    except (asyncio.TimeoutError, ConnectionError) as e:
        pytest.fail(f"client: {e!r}\n{worker_state(s, workers)}")


if HAVE_AIOQUIC:
    class H3Client(QuicConnectionProtocol):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self.h3 = H3Connection(self._quic)
            self.events = asyncio.Queue()
            self.handshake = asyncio.get_running_loop().create_future()

        def quic_event_received(self, event):
            if (isinstance(event, HandshakeCompleted)
                    and not self.handshake.done()):
                self.handshake.set_result(event)
            for ev in self.h3.handle_event(event):
                self.events.put_nowait(ev)

        async def _response(self, sid):
            """(status, body)"""
            status, body, done = None, b"", False
            while not done:
                ev = await self.events.get()
                if getattr(ev, "stream_id", None) != sid:
                    continue
                if isinstance(ev, HeadersReceived):
                    status = int(dict(ev.headers)[b":status"])
                elif isinstance(ev, DataReceived):
                    body += ev.data
                else:
                    continue
                done = ev.stream_ended
            return status, body.decode("latin-1")

        def send(self, path, end=True, body=None):
            """the stream id of a request sent now: a GET, or a POST with
            `body`. end: end the request stream after it"""
            sid = self._quic.get_next_available_stream_id()
            self.h3.send_headers(
                sid, [(b":method", b"GET" if body is None else b"POST"),
                      (b":scheme", b"https"),
                      (b":authority", b"localhost"),
                      (b":path", path.encode())],
                end_stream=end and body is None)
            if body is not None:
                self.h3.send_data(sid, body, end_stream=end)
            self.transmit()
            return sid

        async def request(self, path, end=True, body=None):
            """(status, body), or (None, a "no response" text the
            callers' asserts show next to the state of the worker);
            end, body: see send()"""
            sid = self.send(path, end, body)
            try:
                return await asyncio.wait_for(self._response(sid), WAIT)
            except asyncio.TimeoutError:
                return None, f"no response in {WAIT} s"

        async def get(self, path):
            """the body of a 200 response, or the "no response" text"""
            status, body = await self.request(path)
            assert status in (200, None), (status, body)
            return body

    def connect(port, ticket=None, **kw):
        cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                                verify_mode=ssl.CERT_NONE,
                                server_name="localhost",
                                session_ticket=ticket)
        return aquic_connect("127.0.0.1", port, configuration=cfg,
                             create_protocol=H3Client, **kw)

    async def get_all(port, path, n):
        """the bodies of n requests for path, one after another on one
        connection"""
        async with connect(port) as proto:
            return [await proto.get(path) for _ in range(n)]

    def record_hellos(monkeypatch):
        """the list every ClientHello message aioquic sends from now on
        is added to (4-byte handshake header included)"""
        sent = []
        orig = aquic_tls.push_client_hello

        def patched(buf, hello):
            if isinstance(buf, bytearray):      # aioquic 1.10 and later
                start = len(buf)
                orig(buf, hello)
                sent.append(bytes(buf[start:]))
            else:
                start = buf.tell()
                orig(buf, hello)
                sent.append(buf.data_slice(start, buf.tell()))

        monkeypatch.setattr(aquic_tls, "push_client_hello", patched)
        return sent

    def record_streams(monkeypatch):
        """a dict of what aioquic sends from now on, by stream id, in the
        order the streams were opened; for a test with one connection"""
        sent = {}
        orig = QuicConnection.send_stream_data

        def patched(self, stream_id, data, *a, **kw):
            sent[stream_id] = sent.get(stream_id, b"") + data
            return orig(self, stream_id, data, *a, **kw)

        monkeypatch.setattr(QuicConnection, "send_stream_data", patched)
        return sent


def h3fp(streams):
    """the h3 fingerprint of a connection that sent `streams`
    (record_streams) and no control frame but SETTINGS"""
    # client-initiated stream ids: 0, 4, ... requests, 2, 6, ... uni
    uni = [data for sid, data in streams.items() if sid % 4 == 2]
    request = streams[0]
    ftype, pos = fp_oracle.qvarint(request, 0)
    size, pos = fp_oracle.qvarint(request, pos)
    assert ftype == 1, "the request does not start with HEADERS"
    block = request[pos:pos + size]
    return "|".join([
        fp_oracle.parse_h3_control_settings(uni[0]), "",
        ",".join(str(fp_oracle.qvarint(data, 0)[0]) for data in uni),
        fp_oracle.qpack_summary(block),
        fp_oracle.parse_qpack_field_section(block)[8],
        fp_oracle.qpack_huffman(block)])
