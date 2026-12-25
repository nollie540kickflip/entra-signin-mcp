"""Unit tests for all Entra ID sign-in investigation MCP tools."""

from __future__ import annotations

import json

import httpx
from azure.core.credentials import AccessToken

from entra_signin_mcp.config import Settings
from entra_signin_mcp.graph_client import GraphClient
from entra_signin_mcp.server import create_mcp_server


class FakeCredential:
    async def get_token(self, *_scopes: str, **_kwargs):
        return AccessToken("fake-token", 9999999999)

    async def close(self) -> None:
        return None


SAMPLE_SIGN_INS = [
    {
        "id": "si-1",
        "createdDateTime": "2026-12-25T10:00:00Z",
        "userPrincipalName": "alice@contoso.com",
        "userDisplayName": "Alice",
        "appDisplayName": "Office 365 Exchange Online",
        "clientAppUsed": "Browser",
        "ipAddress": "198.51.100.10",
        "location": {"city": "Tokyo", "state": "Tokyo", "countryOrRegion": "JP"},
        "deviceDetail": {"operatingSystem": "Windows 11", "browser": "Edge", "isCompliant": True},
        "status": {"errorCode": 0, "failureReason": "Other."},
        "conditionalAccessStatus": "success",
        "riskLevelDuringSignIn": "none",
        "isInteractive": True,
    },
    {
        "id": "si-2",
        "createdDateTime": "2026-12-25T11:30:00Z",
        "userPrincipalName": "alice@contoso.com",
        "userDisplayName": "Alice",
        "appDisplayName": "Microsoft Teams",
        "clientAppUsed": "Mobile Apps and Desktop clients",
        "ipAddress": "203.0.113.77",
        "location": {"city": "Frankfurt", "state": "Hesse", "countryOrRegion": "DE"},
        "deviceDetail": {"operatingSystem": "Linux", "browser": "Chrome", "isCompliant": False},
        "status": {"errorCode": 50126, "failureReason": "Invalid username or password."},
        "conditionalAccessStatus": "failure",
        "riskLevelDuringSignIn": "high",
        "isInteractive": True,
    },
]


def _make_mock_handler():
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested_urls.append(url)
        path = request.url.path

        if path.endswith("/auditLogs/signIns"):
            # Return spray scenario when correlating 203.0.113.77
            if "203.0.113.77" in (request.url.params.get("$filter") or ""):
                spray_events = [
                    {
                        **SAMPLE_SIGN_INS[1],
                        "id": f"spray-{i}",
                        "userPrincipalName": f"user{i}@contoso.com",
                        "status": {"errorCode": 50126, "failureReason": "Invalid password"},
                    }
                    for i in range(5)
                ]
                spray_events.append(
                    {
                        **SAMPLE_SIGN_INS[0],
                        "id": "spray-hit",
                        "userPrincipalName": "victim@contoso.com",
                        "ipAddress": "203.0.113.77",
                    }
                )
                return httpx.Response(200, json={"value": spray_events})
            return httpx.Response(200, json={"value": SAMPLE_SIGN_INS})

        if path.endswith("/identityProtection/riskDetections"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "rd-1",
                            "detectedDateTime": "2026-12-25T11:31:00Z",
                            "userPrincipalName": "alice@contoso.com",
                            "riskEventType": "unfamiliarFeatures",
                            "riskLevel": "high",
                            "riskState": "atRisk",
                            "ipAddress": "203.0.113.77",
                            "location": {"city": "Frankfurt", "countryOrRegion": "DE"},
                        }
                    ]
                },
            )

        if path.endswith("/identityProtection/riskyUsers"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "user-uuid-1",
                            "userPrincipalName": "alice@contoso.com",
                            "userDisplayName": "Alice",
                            "riskLevel": "high",
                            "riskState": "atRisk",
                            "riskDetail": "aiConfirmedSigninSafe",
                            "riskLastUpdatedDateTime": "2026-12-25T11:35:00Z",
                        }
                    ]
                },
            )

        if path.endswith(("/users/alice@contoso.com", "/users/alice%40contoso.com")):
            return httpx.Response(
                200,
                json={
                    "id": "user-uuid-1",
                    "displayName": "Alice",
                    "userPrincipalName": "alice@contoso.com",
                    "accountEnabled": True,
                    "userType": "Member",
                    "lastPasswordChangeDateTime": "2026-10-01T00:00:00Z",
                },
            )

        if path.endswith("/users/user-uuid-1/authentication/methods"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
                            "id": "mfa-1",
                            "displayName": "iPhone 16",
                        }
                    ]
                },
            )

        if path.endswith("/users/user-uuid-1/transitiveMemberOf/microsoft.graph.directoryRole"):
            return httpx.Response(
                200,
                json={"value": [{"id": "role-1", "displayName": "Global Administrator"}]},
            )

        if path.endswith("/auditLogs/directoryAudits"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "da-1",
                            "activityDateTime": "2026-12-25T11:40:00Z",
                            "category": "UserManagement",
                            "activityDisplayName": "User registered security info",
                            "result": "success",
                            "initiatedBy": {"user": {"userPrincipalName": "alice@contoso.com"}},
                            "targetResources": [{"type": "User", "userPrincipalName": "alice@contoso.com"}],
                        }
                    ]
                },
            )

        if path.endswith("/users/user-uuid-1/oauth2PermissionGrants"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "grant-1",
                            "clientId": "sp-123",
                            "consentType": "Principal",
                            "resourceId": "graph-sp",
                            "scope": "Mail.Read User.Read",
                        }
                    ]
                },
            )

        if path.endswith("/servicePrincipals/sp-123"):
            return httpx.Response(200, json={"id": "sp-123", "displayName": "Suspicious Mail Sync"})

        return httpx.Response(404, json={"error": {"message": f"Unhandled path: {path}"}})

    return handler, requested_urls


async def _call_tool_text(mcp, name: str, params: dict) -> str:
    result = await mcp.call_tool(name, {"params": params})
    if hasattr(result, "content"):
        content_blocks = result.content
    elif isinstance(result, tuple):
        content_blocks = result[0]
    else:
        content_blocks = result
    return "".join(getattr(block, "text", str(block)) for block in content_blocks)


async def test_all_investigation_tools() -> None:
    handler, urls = _make_mock_handler()
    settings = Settings(
        azure_tenant_id="t",
        azure_client_id="c",
        azure_client_secret="s",
        enable_external_ip_lookup=False,
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        graph = GraphClient(settings, credential=FakeCredential(), http_client=http_client)
        mcp = create_mcp_server(settings, graph_client=graph)

        # 1. Search sign-ins (interactive + non-interactive beta switch)
        res = await _call_tool_text(
            mcp,
            "entra_search_sign_ins",
            {"user_principal_name": "alice@contoso.com", "include_non_interactive": True, "response_format": "json"},
        )
        parsed = json.loads(res)
        assert parsed["apiVersion"] == "beta"
        assert parsed["count"] == 2
        assert any("/beta/auditLogs/signIns" in u for u in urls)

        # 2. User baseline
        res = await _call_tool_text(
            mcp,
            "entra_get_user_sign_in_baseline",
            {"user_principal_name": "alice@contoso.com", "days_back": 14, "response_format": "json"},
        )
        baseline = json.loads(res)
        assert baseline["summary"]["successCount"] == 1
        assert baseline["summary"]["failureCount"] == 1
        assert baseline["summary"]["riskySignInCount"] == 1

        # 3. IP correlation (detects spray + successful hit)
        res = await _call_tool_text(
            mcp,
            "entra_correlate_ip_activity",
            {"ip_address": "203.0.113.77", "response_format": "json"},
        )
        corr = json.loads(res)
        assert corr["distinctUsers"] == 6
        assert "victim@contoso.com" in corr["usersWithSuccessfulSignIn"]
        assert any("password spray" in ind.lower() for ind in corr["indicators"])

        # 4. Risk events (P2)
        res = await _call_tool_text(
            mcp,
            "entra_get_risk_events",
            {"user_principal_name": "alice@contoso.com", "response_format": "json"},
        )
        risk = json.loads(res)
        assert len(risk["riskDetections"]) == 1
        assert len(risk["riskyUsers"]) == 1

        # 5. User security profile
        res = await _call_tool_text(
            mcp,
            "entra_get_user_security_profile",
            {"user_identifier": "alice@contoso.com", "response_format": "markdown"},
        )
        assert "Global Administrator" in res
        assert "iPhone 16" in res

        # 6. Directory audits
        res = await _call_tool_text(
            mcp,
            "entra_search_directory_audits",
            {"user_principal_name": "alice@contoso.com", "response_format": "markdown"},
        )
        assert "User registered security info" in res

        # 7. OAuth grants with resolved SP display name
        res = await _call_tool_text(
            mcp,
            "entra_get_user_oauth_grants",
            {"user_identifier": "alice@contoso.com", "response_format": "json"},
        )
        grants = json.loads(res)
        assert grants["grants"][0]["clientAppDisplayName"] == "Suspicious Mail Sync"

        # 8. Lookup IP info (private IP)
        res = await _call_tool_text(
            mcp,
            "entra_lookup_ip_info",
            {"ip_address": "192.168.1.5", "response_format": "json"},
        )
        ip_info = json.loads(res)
        assert ip_info["is_private"] is True
