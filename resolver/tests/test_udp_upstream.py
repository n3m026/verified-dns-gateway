"""Real UDP sockets: server behaviour, default bind address, and no upstream leak."""

from __future__ import annotations

import asyncio

import dns.asyncquery
import dns.message
import dns.rcode
import pytest

from bdns_resolver.__main__ import _upstream, parse_args
from bdns_resolver.core import Upstream
from bdns_resolver.udp import start_udp


@pytest.fixture
async def udp_server(make_resolver, upstream_spy):
    servers = []

    async def _start(with_upstream: bool):
        up = Upstream("127.0.0.1", upstream_spy.port, timeout=1.0) if with_upstream else None
        resolver = make_resolver(upstream=up)
        transport, proto = await start_udp(resolver, "127.0.0.1", 0)
        servers.append(transport)
        return resolver, transport.get_extra_info("sockname")[1]

    yield _start
    for t in servers:
        t.close()


async def ask(port: int, name: str, rdtype: str = "A") -> dns.message.Message:
    return await dns.asyncquery.udp(
        dns.message.make_query(name, rdtype), "127.0.0.1", port=port, timeout=2
    )


async def raw(port: int, payload: bytes, timeout: float = 0.5) -> bytes | None:
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()

    class P(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if not fut.done():
                fut.set_result(data)

    transport, _ = await loop.create_datagram_endpoint(P, remote_addr=("127.0.0.1", port))
    try:
        transport.sendto(payload)
        return await asyncio.wait_for(fut, timeout)
    except TimeoutError:
        return None
    finally:
        transport.close()


async def test_udp_end_to_end(udp_server):
    _, port = await udp_server(with_upstream=False)
    r = await ask(port, "example.bdns.")
    assert r.answer[0][0].address == "192.0.2.10"


async def test_udp_drops_headerless_garbage_and_formerrs_bad_body(udp_server):
    _, port = await udp_server(with_upstream=False)
    assert await raw(port, b"\x01\x02\x03") is None  # no header: silently dropped
    out = await raw(port, b"\xbe\xef\x01\x00" + b"\xff" * 20)
    assert out is not None and out[:2] == b"\xbe\xef"
    assert dns.message.from_wire(out).rcode() == dns.rcode.FORMERR


async def test_no_upstream_leak_for_managed_names(udp_server, upstream_spy):
    """With forwarding ENABLED, nothing under .bdns may ever reach the upstream, whatever
    the outcome: hit, NXDOMAIN, wrong type, odd case, deep label, or apex."""
    resolver, port = await udp_server(with_upstream=True)
    cases = [
        ("example.bdns.", "A", dns.rcode.NOERROR),
        ("nobody.bdns.", "A", dns.rcode.NXDOMAIN),
        ("NoBody.BDNS.", "AAAA", dns.rcode.NXDOMAIN),
        ("deep.sub.example.bdns.", "A", dns.rcode.NXDOMAIN),
        ("example.bdns.", "TXT", dns.rcode.NOERROR),
        ("bdns.", "SOA", dns.rcode.NOERROR),
    ]
    for name, rdtype, rcode in cases:
        assert (await ask(port, name, rdtype)).rcode() == rcode, name
    assert upstream_spy.seen == []
    assert resolver.upstream_queries == 0

    # Positive control: a non-managed name IS forwarded when enabled.
    r = await ask(port, "example.com.")
    assert r.answer[0][0].address == "203.0.113.53"
    assert upstream_spy.seen == ["example.com."]


async def test_lookalike_tld_is_not_managed(udp_server, upstream_spy):
    _, port = await udp_server(with_upstream=True)
    await ask(port, "example.bdnsx.")  # not under .bdns: forwarded, not answered from chain
    assert upstream_spy.seen == ["example.bdnsx."]


async def test_upstream_failure_is_servfail(make_resolver):
    resolver = make_resolver(upstream=Upstream("127.0.0.1", 9, timeout=0.3))  # discard port
    transport, _ = await start_udp(resolver, "127.0.0.1", 0)
    try:
        r = await ask(transport.get_extra_info("sockname")[1], "example.com.")
        assert r.rcode() == dns.rcode.SERVFAIL
    finally:
        transport.close()


def test_defaults_bind_loopback_and_disable_upstream(monkeypatch):
    for var in ("BDNS_UDP_HOST", "BDNS_DOH_HOST", "BDNS_UPSTREAM"):
        monkeypatch.delenv(var, raising=False)
    args = parse_args(["--registry", "0x" + "11" * 20])
    assert args.udp_host == "127.0.0.1" and args.doh_host == "127.0.0.1"
    assert args.upstream is None


def test_upstream_spec_parsing():
    assert _upstream(None) is None
    assert _upstream("1.1.1.1") == Upstream("1.1.1.1", 53)
    assert _upstream("1.1.1.1:5353") == Upstream("1.1.1.1", 5353)
    assert _upstream("2001:db8::1") == Upstream("2001:db8::1", 53)


async def test_overload_drops_instead_of_queueing(make_resolver):
    from bdns_resolver.udp import UdpServer

    server = UdpServer(make_resolver(), max_in_flight=0)
    server.datagram_received(b"\x00" * 12, ("127.0.0.1", 1))
    assert server.dropped == 1


async def test_unexpected_resolver_error_still_answers_formerr():
    from bdns_resolver.udp import UdpServer

    class Boom:
        async def handle(self, data, *, udp):
            raise RuntimeError("bug")

    sent = []

    class T:
        def sendto(self, data, addr):
            sent.append(data)

    server = UdpServer(Boom())  # type: ignore[arg-type]
    server.transport = T()  # type: ignore[assignment]
    q = dns.message.make_query("example.bdns.", "A")
    await server._answer(q.to_wire(), ("127.0.0.1", 1))
    assert dns.message.from_wire(sent[0]).rcode() == dns.rcode.FORMERR


def test_public_bind_warns_open_resolver(caplog):
    import logging

    from bdns_resolver.__main__ import _warn_if_public

    with caplog.at_level(logging.WARNING, logger="bdns_resolver"):
        _warn_if_public("UDP", "127.0.0.1", Upstream("1.1.1.1"))
        _warn_if_public("UDP", "localhost", None)
        assert caplog.records == []
        _warn_if_public("UDP", "0.0.0.0", Upstream("1.1.1.1"))  # nosec B104 - asserting the warning
    assert "OPEN RESOLVER" in caplog.records[0].getMessage()


def test_registry_address_from_file(tmp_path, monkeypatch):
    monkeypatch.delenv("BDNS_REGISTRY", raising=False)
    f = tmp_path / "registry-address"
    f.write_text("0x5FbDB2315678afecb367f032d93F642f64180aa3\n")
    args = parse_args(["--registry-file", str(f)])
    assert args.registry == "0x5FbDB2315678afecb367f032d93F642f64180aa3"
    with pytest.raises(SystemExit):
        parse_args(["--registry-file", str(tmp_path / "missing")])
