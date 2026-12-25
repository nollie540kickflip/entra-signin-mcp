"""Unit tests for GraphClient, OData escaping, and IP classification."""

from __future__ import annotations

import httpx
import pytest
from azure.core.credentials import AccessToken

from entra_signin_mcp.config import Settings
from entra_signin_mcp.graph_client import GraphAPIError, GraphClient, escape_odata_string
from entra_signin_mcp.ip_enrichment import lookup_ip_intelligence


class FakeCredential:
    async def get_token(self, *_scopes: str, **_kwargs):
        return AccessToken("fake-token", 9999999999)

    async def close(self) -> None:
        return None


def _make_settings(**overrides) -> Settings:
    return Settings(
        azure_tenant_id="tenant-1",
        azure_client_id="client-1",
        azure_client_secret="secret-1",
        graph_max_retries=2,
        **overrides,
    )


def test_escape_odata_string() -> None:
    assert escape_odata_string("o'brien@contoso.com") == "o''brien@contoso.com"


async def test_graph_client_pagination_and_max_items() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if len(calls) == 1:
            return httpx.Response(
                200,
                json={
                    "value": [{"id": "1"}, {"id": "2"}],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=abc",
                },
            )
        return httpx.Response(
            200,
            json={"value": [{"id": "3"}, {"id": "4"}]},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = GraphClient(_make_settings(), credential=FakeCredential(), http_client=http_client)
        result = await client.get_paginated("auditLogs/signIns", max_items=3)

    assert [item["id"] for item in result.items] == ["1", "2", "3"]
    assert result.pages_fetched == 2
    assert result.has_more is True


async def test_graph_client_retries_on_429() -> None:
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"error": {"code": "TooManyRequests"}})
        return httpx.Response(200, json={"value": [{"id": "ok"}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = GraphClient(_make_settings(), credential=FakeCredential(), http_client=http_client)
        data = await client.request_json("auditLogs/signIns")

    assert attempts == 2
    assert data["value"][0]["id"] == "ok"


async def test_graph_client_403_produces_actionable_error() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            json={"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = GraphClient(_make_settings(), credential=FakeCredential(), http_client=http_client)
        with pytest.raises(GraphAPIError) as exc_info:
            await client.request_json("auditLogs/signIns")

    msg = exc_info.value.to_user_message()
    assert "403" in msg
    assert "Admin Consent" in msg


async def test_private_ip_skips_external_lookup() -> None:
    info = await lookup_ip_intelligence("10.20.30.40", _make_settings())
    assert info["is_private"] is True
    assert info["is_global"] is False
    assert info["source"] == "local_classification"
