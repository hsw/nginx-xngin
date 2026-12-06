"""The DNS stub over UDP: A records (one or several), an empty NOERROR
for other query types or on demand, NXDOMAIN, and its counters."""

import socket
import struct

import pytest

import dnsstub

A, AAAA = 1, 28


def _query(qid, name, qtype):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", qtype, 1)


def _ask(dns, name, qtype, qid=0x1234):
    """(id, rcode, question echoed, IPv4 addresses) of the reply"""
    q = _query(qid, name, qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(q, ("127.0.0.1", dns.port))
        r, _ = s.recvfrom(512)
    rid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", r[:12])
    assert flags & 0x8000 and (qd, ns, ar) == (1, 0, 0), r
    qlen = len(q) - 12
    echoed = r[12:12 + qlen] == q[12:]
    ips, i = [], 12 + qlen
    for _ in range(an):
        assert r[i:i + 2] == b"\xc0\x0c", r
        rtype, rclass, _ttl, rdlen = struct.unpack(">HHIH", r[i + 2:i + 12])
        assert (rtype, rclass, rdlen) == (A, 1, 4), r
        ips.append(socket.inet_ntoa(r[i + 12:i + 16]))
        i += 16
    assert i == len(r), r
    return rid, flags & 0xf, echoed, ips


@pytest.mark.parametrize("answer,want", [
    ("127.0.0.1", ["127.0.0.1"]),
    (["127.0.0.2", "127.0.0.1"], ["127.0.0.2", "127.0.0.1"]),
    ([], []),
    (None, []),
])
def test_a_records(answer, want):
    with dnsstub.DnsStub(lambda: answer) as dns:
        rid, rcode, echoed, ips = _ask(dns, "agent.test", A, qid=0xbeef)
    assert (rid, rcode, echoed, ips) == (0xbeef, 0, True, want)


def test_aaaa_gets_no_records():
    with dnsstub.DnsStub(lambda: ["127.0.0.1", "127.0.0.2"]) as dns:
        assert _ask(dns, "agent.test", AAAA)[1:] == (0, True, [])


@pytest.mark.parametrize("qtype", [A, AAAA])
def test_nxdomain(qtype):
    with dnsstub.DnsStub(lambda: dnsstub.NXDOMAIN) as dns:
        assert _ask(dns, "agent.test", qtype)[1:] == (3, True, [])


def test_answer_per_query_and_counters():
    """answer() runs once per query, so a test can change the answer
    between queries; the counters and the answers sent follow, and a
    reply is counted by the time the client has it"""
    state = {"ans": "127.0.0.1"}
    with dnsstub.DnsStub(lambda: state["ans"]) as dns:
        assert _ask(dns, "agent.test", A)[3] == ["127.0.0.1"]
        assert (dns.queries, dns.sent) == (1, ["127.0.0.1"])
        state["ans"] = dnsstub.NXDOMAIN
        assert _ask(dns, "agent.test", A)[1] == 3
        assert (dns.queries, dns.answered) == (2, 2)
        assert dns.sent == ["127.0.0.1", dnsstub.NXDOMAIN]


def test_close_stops_responder():
    """close() stops the thread and frees the port; a second close()
    is a no-op"""
    dns = dnsstub.DnsStub(lambda: "127.0.0.1")
    assert _ask(dns, "agent.test", A)[3] == ["127.0.0.1"]
    dns.close()
    assert not dns.t.is_alive()
    assert dns.sock.fileno() == -1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", dns.port))
    dns.close()
    assert (dns.queries, dns.answered) == (1, 1)


def test_short_query_gets_no_reply():
    assert dnsstub.reply(b"\x00" * 11, "127.0.0.1") is None
    q = _query(1, "agent.test", A)
    assert dnsstub.reply(q[:-3], "127.0.0.1") is None
