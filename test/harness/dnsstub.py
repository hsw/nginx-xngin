"""A one-question DNS responder on UDP 127.0.0.1 for `server ...
resolve` tests: an answer callable decides each reply."""

import socket
import struct
import threading

import stacklib

# answer markers besides addresses
NXDOMAIN = "NXDOMAIN"     # rcode 3 for every query type


def reply(q, answer):
    """the reply to query `q`, echoing its question section, or None for
    a malformed query. `answer`: an IPv4 address or a list of them (A
    records for an A query, none for other types), None (NOERROR, no
    records) or NXDOMAIN."""
    if len(q) < 12:
        return None
    i = 12
    while i < len(q) and q[i]:
        i += q[i] + 1
    i += 1                      # root label
    qtype = struct.unpack(">H", q[i:i + 2])[0] if i + 2 <= len(q) else 0
    i += 4                      # qtype + qclass
    if i > len(q):
        return None
    hdr = bytearray(q[:12])
    hdr[2] = 0x81               # QR, RD
    hdr[3] = 0x83 if answer == NXDOMAIN else 0x80   # RA, rcode
    hdr[6:12] = bytes(6)        # no answer, authority, additional
    ips = [] if answer in (None, NXDOMAIN) or qtype != 1 else (
        [answer] if isinstance(answer, str) else list(answer))
    hdr[6:8] = struct.pack(">H", len(ips))
    ans = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 1, 4)
                   + socket.inet_aton(ip) for ip in ips)
    return bytes(hdr) + q[12:i] + ans


class DnsStub:
    """answer() decides each reply (see reply()); it is called once per
    query, A and AAAA alike. `queries` counts the queries received,
    `sent` holds the answer of each reply in the order sent, so a test
    that switches the answer can wait for a reply that carried the new
    one; `answered` is their number. A reply is counted before it goes
    out: a client that has it sees it counted. close() (or leaving a
    `with` block) stops the responder and frees its port."""

    def __init__(self, answer):
        self.answer = answer
        self.port = stacklib.free_port()
        self.queries = 0
        self.sent = []
        self._closing = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", self.port))
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    @property
    def answered(self):
        return len(self.sent)

    def _run(self):
        while True:
            try:
                data, peer = self.sock.recvfrom(512)
            except OSError:
                return
            if self._closing:
                return
            self.queries += 1
            ans = self.answer()
            resp = reply(data, ans)
            if resp:
                self.sent.append(ans)
                self.sock.sendto(resp, peer)

    def close(self):
        """stop the responder thread and close its socket"""
        if self.sock.fileno() < 0:
            return
        self._closing = True
        # a datagram to itself wakes the blocked recvfrom()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as w:
            w.sendto(b"", ("127.0.0.1", self.port))
        self.t.join(5)
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
