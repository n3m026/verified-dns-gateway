"""RFC 8484 endpoint tests against a real aiohttp server on an ephemeral port."""

from __future__ import annotations

import base64

import dns.rcode
import pytest
from aiohttp.test_utils import TestClient, TestServer

from bdns_resolver.core import MAX_QUERY_BYTES
from bdns_resolver.doh import DNS_MESSAGE, make_app

from .conftest import parse, query


@pytest.fixture
async def client(resolver):
    async with TestClient(TestServer(make_app(resolver))) as c:
        yield c


def b64url(wire: bytes) -> str:
    return base64.urlsafe_b64encode(wire).rstrip(b"=").decode()


async def test_get_rfc8484(client):
    # RFC 8484 recommends ID 0 for cache friendliness
    wire = query("example.bdns.", id=0)
    resp = await client.get("/dns-query", params={"dns": b64url(wire)})
    assert resp.status == 200
    assert resp.content_type == DNS_MESSAGE
    assert resp.headers["Cache-Control"] == "max-age=30"
    msg = parse(await resp.read())
    assert msg.id == 0 and msg.answer[0][0].address == "192.0.2.10"


async def test_post_rfc8484(client):
    resp = await client.post(
        "/dns-query", data=query("v6.bdns.", "AAAA"), headers={"Content-Type": DNS_MESSAGE}
    )
    assert resp.status == 200
    assert parse(await resp.read()).answer[0][0].address == "2001:db8::10"


async def test_nxdomain_over_doh_is_http_200(client):
    resp = await client.get("/dns-query", params={"dns": b64url(query("nobody.bdns."))})
    assert resp.status == 200
    assert parse(await resp.read()).rcode() == dns.rcode.NXDOMAIN
    assert resp.headers["Cache-Control"] == "max-age=5"


async def test_post_wrong_content_type_is_415(client):
    resp = await client.post(
        "/dns-query", data=query("example.bdns."), headers={"Content-Type": "text/plain"}
    )
    assert resp.status == 415


async def test_post_oversized_body_is_413(client):
    resp = await client.post(
        "/dns-query", data=b"\x00" * (MAX_QUERY_BYTES + 1), headers={"Content-Type": DNS_MESSAGE}
    )
    assert resp.status == 413


async def test_get_missing_param_is_400(client):
    assert (await client.get("/dns-query")).status == 400


@pytest.mark.parametrize("param", ["not base64!", "abc=", "a+b/", "A"])
async def test_get_rejects_non_base64url(client, param):
    assert (await client.get("/dns-query", params={"dns": param})).status == 400


async def test_get_oversized_param_is_414(client):
    resp = await client.get("/dns-query", params={"dns": "A" * 2000})
    assert resp.status == 414


@pytest.mark.parametrize("wire", [b"\x01\x02\x03", b"\xff" * 40])
async def test_malformed_wire_is_400(client, wire):
    resp = await client.post("/dns-query", data=wire, headers={"Content-Type": DNS_MESSAGE})
    assert resp.status == 400
    resp = await client.get("/dns-query", params={"dns": b64url(wire)})
    assert resp.status == 400


async def test_other_methods_and_paths(client):
    assert (await client.put("/dns-query", data=b"")).status == 405
    assert (await client.head("/dns-query")).status == 405
    assert (await client.get("/other")).status == 404
