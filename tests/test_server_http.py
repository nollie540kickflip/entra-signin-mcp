"""Integration tests for the localhost Streamable HTTP ASGI app."""

from __future__ import annotations

import httpx
import pytest
from azure.core.credentials import AccessToken

from entra_signin_mcp import server as server_module
from entra_signin_mcp.config import Settings
from entra_signin_mcp.graph_client import GraphClient
from entra_signin_mcp.server import create_app


class FakeCredential:
    async def get_token(self, *_scopes: str, **_kwargs):
        return AccessToken("fake-token", 9999999999)

    async def close(self) -> None:
        return None


MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


async def test_streamable_http_tools_and_prompts_list() -> None:
    settings = Settings(
        azure_tenant_id="t",
        azure_client_id="c",
        azure_client_secret="s",
        mcp_host="127.0.0.1",
        mcp_port=8765,
        mcp_api_key="super-secret-local-token",
    )
    graph = GraphClient(settings, credential=FakeCredential())
    app = create_app(settings, graph_client=graph)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1:8765",
        ) as client:
            # Unauthorized request without Bearer token is rejected
            unauth = await client.post(
                "/mcp",
                headers=MCP_HEADERS,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert unauth.status_code == 401

            auth_headers = {
                **MCP_HEADERS,
                "Authorization": "Bearer super-secret-local-token",
            }

            # DNS rebinding attempt with untrusted Host header is rejected
            bad_host = await client.post(
                "/mcp",
                headers={**auth_headers, "Host": "evil.example.com"},
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            )
            assert bad_host.status_code == 421

            # tools/list returns all 8 investigation tools
            tools_resp = await client.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            )
            assert tools_resp.status_code == 200
            tools = tools_resp.json()["result"]["tools"]
            tool_names = {t["name"] for t in tools}
            assert tool_names == {
                "entra_search_sign_ins",
                "entra_get_user_sign_in_baseline",
                "entra_correlate_ip_activity",
                "entra_get_risk_events",
                "entra_get_user_security_profile",
                "entra_search_directory_audits",
                "entra_get_user_oauth_grants",
                "entra_lookup_ip_info",
            }

            # prompts/list returns both playbooks
            prompts_resp = await client.post(
                "/mcp",
                headers=auth_headers,
                json={"jsonrpc": "2.0", "id": 4, "method": "prompts/list"},
            )
            assert prompts_resp.status_code == 200
            prompt_names = {p["name"] for p in prompts_resp.json()["result"]["prompts"]}
            assert prompt_names == {
                "investigate_suspicious_user",
                "investigate_suspicious_ip",
            }

    await graph.aclose()


def test_main_defaults_to_stdio_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    called: dict[str, object] = {}

    class DummyMCP:
        def run(self, *, transport: str = "stdio") -> None:
            called["mcp_transport"] = transport

    monkeypatch.delenv("MCP_TRANSPORT", raising=False)
    monkeypatch.setattr(server_module, "create_mcp_server", lambda _settings: DummyMCP())
    monkeypatch.setattr(
        server_module.uvicorn,
        "run",
        lambda *_args, **_kwargs: called.setdefault("uvicorn_called", True),
    )

    server_module.main([])

    assert called == {"mcp_transport": "stdio"}


def test_main_http_transport_flag_starts_uvicorn(monkeypatch: pytest.MonkeyPatch) -> None:
    called: dict[str, object] = {}

    monkeypatch.setattr(server_module, "create_app", lambda _settings: "dummy-app")

    def fake_uvicorn_run(app: object, *, host: str, port: int, log_level: str) -> None:
        called["app"] = app
        called["host"] = host
        called["port"] = port
        called["log_level"] = log_level

    monkeypatch.setattr(server_module.uvicorn, "run", fake_uvicorn_run)

    server_module.main(["--transport", "http"])

    assert called["app"] == "dummy-app"
    assert called["host"] == "127.0.0.1"
    assert called["port"] == 8765
    assert called["log_level"] == "info"
