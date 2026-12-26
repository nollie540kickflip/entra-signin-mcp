"""Streamable HTTP MCP server for investigating Microsoft 365 / Entra ID sign-ins."""

from __future__ import annotations

import argparse
import hmac
import logging
import sys
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from entra_signin_mcp import __version__
from entra_signin_mcp.config import Settings
from entra_signin_mcp.formatters import (
    build_ip_correlation,
    build_sign_in_baseline,
    format_output,
    normalize_auth_method,
    normalize_directory_audit,
    normalize_risk_detection,
    normalize_risky_user,
    normalize_sign_in,
    render_baseline_md,
    render_directory_audits_md,
    render_ip_correlation_md,
    render_ip_info_md,
    render_oauth_grants_md,
    render_risk_events_md,
    render_sign_ins_md,
    render_user_profile_md,
)
from entra_signin_mcp.graph_client import (
    GraphAPIError,
    GraphClient,
    encode_path_segment,
    escape_odata_string,
)
from entra_signin_mcp.ip_enrichment import lookup_ip_intelligence
from entra_signin_mcp.models import (
    CorrelateIpInput,
    DirectoryAuditsInput,
    LookupIpInfoInput,
    RiskEventsInput,
    SearchSignInsInput,
    UserBaselineInput,
    UserOAuthGrantsInput,
    UserProfileInput,
)
from entra_signin_mcp.prompts import register_prompts

logger = logging.getLogger("entra_signin_mcp")

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

OPEN_WORLD_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)


def _iso_utc_ago(*, hours: int = 0, days: int = 0) -> str:
    dt = datetime.now(UTC) - timedelta(hours=hours, days=days)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_error(exc: Exception) -> str:
    if isinstance(exc, GraphAPIError):
        return exc.to_user_message()
    if isinstance(exc, ValueError):
        return f"Error: {exc}"
    return f"Error: Unexpected error ({type(exc).__name__}): {exc}"


class BearerTokenAuthMiddleware(BaseHTTPMiddleware):
    """Optional Bearer token guard for localhost Streamable HTTP requests."""

    def __init__(self, app: Any, api_key: str) -> None:
        super().__init__(app)
        self._expected = f"Bearer {api_key}"

    async def dispatch(self, request: Request, call_next: Any) -> Any:
        auth_header = request.headers.get("authorization", "")
        if not hmac.compare_digest(auth_header, self._expected):
            return JSONResponse(
                {"error": "Unauthorized: valid Bearer token required."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        return await call_next(request)


def create_mcp_server(
    settings: Settings,
    *,
    graph_client: GraphClient | None = None,
) -> MCPServer:
    """Create and configure the MCPServer instance with all investigation tools and prompts."""
    owns_graph_client = graph_client is None
    client = graph_client or GraphClient(settings)

    @asynccontextmanager
    async def lifespan(_server: MCPServer):
        try:
            yield
        finally:
            if owns_graph_client:
                await client.aclose()

    mcp = MCPServer(
        name="entra_signin_mcp",
        title="Entra ID Suspicious Sign-In Investigator",
        description=(
            "Read-only Microsoft 365 / Entra ID MCP server for investigating suspicious "
            "sign-ins, P2 risk detections, directory audits, and OAuth consents."
        ),
        version=__version__,
        lifespan=lifespan,
    )

    # ------------------------------------------------------------------
    # Tool 1: Search Sign-In Logs
    # ------------------------------------------------------------------
    @mcp.tool(
        name="entra_search_sign_ins",
        title="Search Entra ID Sign-In Logs",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def entra_search_sign_ins(params: SearchSignInsInput) -> str:
        """Search Entra ID sign-in logs by user, IP, country, app, status, error code, or risk.

        Queries `auditLogs/signIns` (v1.0 by default, or beta when `include_non_interactive=true`)
        and returns a compact, investigation-focused view of matching events.
        """
        try:
            since = _iso_utc_ago(hours=params.hours_back)
            filters = [f"createdDateTime ge {since}"]

            if params.user_principal_name:
                upn = escape_odata_string(params.user_principal_name)
                filters.append(f"userPrincipalName eq '{upn}'")
            if params.ip_address:
                ip = escape_odata_string(params.ip_address)
                filters.append(f"ipAddress eq '{ip}'")
            if params.country_code:
                cc = escape_odata_string(params.country_code)
                filters.append(f"location/countryOrRegion eq '{cc}'")
            if params.app_display_name:
                app = escape_odata_string(params.app_display_name)
                filters.append(f"appDisplayName eq '{app}'")
            if params.status == "success":
                filters.append("status/errorCode eq 0")
            elif params.status == "failure":
                filters.append("status/errorCode ne 0")
            if params.error_code is not None:
                filters.append(f"status/errorCode eq {params.error_code}")
            if params.risk_level is not None:
                filters.append(f"riskLevelDuringSignIn eq '{params.risk_level}'")
            if params.include_non_interactive:
                filters.append(
                    "signInEventTypes/any(t: t eq 'interactiveUser' or t eq 'nonInteractiveUser')"
                )

            query_params = {
                "$filter": " and ".join(filters),
                "$orderby": "createdDateTime desc",
                "$top": str(min(params.max_results, 100)),
            }
            api_version = "beta" if params.include_non_interactive else "v1.0"
            page = await client.get_paginated(
                "auditLogs/signIns",
                params=query_params,
                api_version=api_version,
                max_items=params.max_results,
            )

            events = [normalize_sign_in(item) for item in page.items]
            data = {
                "hoursBack": params.hours_back,
                "apiVersion": api_version,
                "count": len(events),
                "hasMore": page.has_more,
                "events": events,
            }
            return format_output(data, params.response_format, render_sign_ins_md)
        except Exception as exc:  # noqa: BLE001
            return _format_error(exc)

    # ------------------------------------------------------------------
    # Tool 2: User Sign-In Baseline
    # ------------------------------------------------------------------
    @mcp.tool(
        name="entra_get_user_sign_in_baseline",
        title="Build User Sign-In Baseline",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def entra_get_user_sign_in_baseline(params: UserBaselineInput) -> str:
        """Aggregate a user's recent sign-ins to establish normal countries, IPs, apps, and OS.

        Use this early in an investigation to quickly spot deviations from normal user behavior
        without loading hundreds of raw sign-in records into context.
        """
        try:
            since = _iso_utc_ago(days=params.days_back)
            upn = escape_odata_string(params.user_principal_name)
            page = await client.get_paginated(
                "auditLogs/signIns",
                params={
                    "$filter": f"createdDateTime ge {since} and userPrincipalName eq '{upn}'",
                    "$orderby": "createdDateTime desc",
                    "$top": str(min(params.max_events, 100)),
                },
                max_items=params.max_events,
                max_pages=max(5, (params.max_events + 99) // 100),
            )
            events = [normalize_sign_in(item) for item in page.items]
            baseline = build_sign_in_baseline(
                params.user_principal_name,
                params.days_back,
                events,
                has_more=page.has_more,
            )
            return format_output(baseline, params.response_format, render_baseline_md)
        except Exception as exc:  # noqa: BLE001
            return _format_error(exc)

    # ------------------------------------------------------------------
    # Tool 3: Correlate IP Activity Across Tenant
    # ------------------------------------------------------------------
    @mcp.tool(
        name="entra_correlate_ip_activity",
        title="Correlate IP Sign-In Activity",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def entra_correlate_ip_activity(params: CorrelateIpInput) -> str:
        """Correlate all sign-in attempts from a given IP address across every user in the tenant.

        Helps detect password spraying, credential stuffing, and lateral access across accounts.
        """
        try:
            since = _iso_utc_ago(hours=params.hours_back)
            ip = escape_odata_string(params.ip_address)
            page = await client.get_paginated(
                "auditLogs/signIns",
                params={
                    "$filter": f"createdDateTime ge {since} and ipAddress eq '{ip}'",
                    "$orderby": "createdDateTime desc",
                    "$top": str(min(params.max_results, 100)),
                },
                max_items=params.max_results,
            )
            events = [normalize_sign_in(item) for item in page.items]
            summary = build_ip_correlation(
                params.ip_address,
                params.hours_back,
                events,
                has_more=page.has_more,
            )
            return format_output(summary, params.response_format, render_ip_correlation_md)
        except Exception as exc:  # noqa: BLE001
            return _format_error(exc)

    # ------------------------------------------------------------------
    # Tool 4: Entra ID Protection Risk Events & Risky Users (P2)
    # ------------------------------------------------------------------
    @mcp.tool(
        name="entra_get_risk_events",
        title="Get Entra ID Protection Risk Events",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def entra_get_risk_events(params: RiskEventsInput) -> str:
        """Retrieve Entra ID Protection (P2) risk detections and risky user statuses.

        Queries both `identityProtection/riskDetections` and `identityProtection/riskyUsers`.
        """
        try:
            since = _iso_utc_ago(days=params.days_back)
            det_filters = [f"detectedDateTime ge {since}"]
            user_filters: list[str] = []

            if params.user_principal_name:
                upn = escape_odata_string(params.user_principal_name)
                det_filters.append(f"userPrincipalName eq '{upn}'")
                user_filters.append(f"userPrincipalName eq '{upn}'")
            if params.risk_level:
                det_filters.append(f"riskLevel eq '{params.risk_level}'")
                user_filters.append(f"riskLevel eq '{params.risk_level}'")
            if params.risk_state:
                det_filters.append(f"riskState eq '{params.risk_state}'")
                user_filters.append(f"riskState eq '{params.risk_state}'")

            det_page = await client.get_paginated(
                "identityProtection/riskDetections",
                params={
                    "$filter": " and ".join(det_filters),
                    "$orderby": "detectedDateTime desc",
                    "$top": str(min(params.max_results, 100)),
                },
                max_items=params.max_results,
            )

            risky_user_params: dict[str, str] = {"$top": str(min(params.max_results, 100))}
            if user_filters:
                risky_user_params["$filter"] = " and ".join(user_filters)

            user_page = await client.get_paginated(
                "identityProtection/riskyUsers",
                params=risky_user_params,
                max_items=params.max_results,
            )

            data = {
                "daysBack": params.days_back,
                "riskDetections": [normalize_risk_detection(d) for d in det_page.items],
                "riskyUsers": [normalize_risky_user(u) for u in user_page.items],
                "hasMoreDetections": det_page.has_more,
                "hasMoreRiskyUsers": user_page.has_more,
            }
            return format_output(data, params.response_format, render_risk_events_md)
        except Exception as exc:  # noqa: BLE001
            return _format_error(exc)

    # ------------------------------------------------------------------
    # Tool 5: User Security Profile (User + MFA Methods + Directory Roles)
    # ------------------------------------------------------------------
    @mcp.tool(
        name="entra_get_user_security_profile",
        title="Get User Security Profile",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def entra_get_user_security_profile(params: UserProfileInput) -> str:
        """Fetch user account status, password change timestamp, MFA methods, and directory roles.

        Useful to evaluate blast radius (privileged roles) and check for suspicious MFA methods.
        """
        try:
            user = await client.resolve_user(params.user_identifier)
            user_id = encode_path_segment(str(user["id"]))
            warnings: list[str] = []

            auth_methods: list[dict[str, Any]] = []
            try:
                methods_page = await client.get_paginated(
                    f"users/{user_id}/authentication/methods",
                    max_items=50,
                )
                auth_methods = [normalize_auth_method(m) for m in methods_page.items]
            except GraphAPIError as exc:
                warnings.append(f"Could not read authentication methods: {exc.message}")

            directory_roles: list[dict[str, Any]] = []
            try:
                member_page = await client.get_paginated(
                    f"users/{user_id}/transitiveMemberOf/microsoft.graph.directoryRole",
                    params={"$select": "id,displayName,roleTemplateId"},
                    max_items=50,
                )
                directory_roles = [
                    {
                        "id": r.get("id"),
                        "displayName": r.get("displayName"),
                        "roleTemplateId": r.get("roleTemplateId"),
                    }
                    for r in member_page.items
                ]
            except GraphAPIError as exc:
                warnings.append(f"Could not read directory roles: {exc.message}")

            data = {
                "user": user,
                "authenticationMethods": auth_methods,
                "directoryRoles": directory_roles,
                "warnings": warnings,
            }
            return format_output(data, params.response_format, render_user_profile_md)
        except Exception as exc:  # noqa: BLE001
            return _format_error(exc)

    # ------------------------------------------------------------------
    # Tool 6: Directory Audit Logs
    # ------------------------------------------------------------------
    @mcp.tool(
        name="entra_search_directory_audits",
        title="Search Entra ID Directory Audits",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def entra_search_directory_audits(params: DirectoryAuditsInput) -> str:
        """Search Entra ID directory audit logs for persistence or privilege changes.

        Checks events such as MFA method additions/removals, password resets, app consents,
        and role assignment modifications.
        """
        try:
            since = _iso_utc_ago(days=params.days_back)
            filters = [f"activityDateTime ge {since}"]

            if params.category:
                cat = escape_odata_string(params.category)
                filters.append(f"category eq '{cat}'")
            if params.activity_display_name:
                act = escape_odata_string(params.activity_display_name)
                filters.append(f"activityDisplayName eq '{act}'")
            if params.user_principal_name:
                upn = escape_odata_string(params.user_principal_name)
                filters.append(
                    f"(initiatedBy/user/userPrincipalName eq '{upn}' "
                    f"or targetResources/any(t: t/userPrincipalName eq '{upn}'))"
                )

            page = await client.get_paginated(
                "auditLogs/directoryAudits",
                params={
                    "$filter": " and ".join(filters),
                    "$orderby": "activityDateTime desc",
                    "$top": str(min(params.max_results, 100)),
                },
                max_items=params.max_results,
            )
            entries = [normalize_directory_audit(e) for e in page.items]
            data = {
                "daysBack": params.days_back,
                "count": len(entries),
                "hasMore": page.has_more,
                "entries": entries,
            }
            return format_output(data, params.response_format, render_directory_audits_md)
        except Exception as exc:  # noqa: BLE001
            return _format_error(exc)

    # ------------------------------------------------------------------
    # Tool 7: User OAuth2 Permission Grants
    # ------------------------------------------------------------------
    @mcp.tool(
        name="entra_get_user_oauth_grants",
        title="Get User OAuth2 Permission Grants",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def entra_get_user_oauth_grants(params: UserOAuthGrantsInput) -> str:
        """List delegated OAuth2 permission grants consented by a user (detects illicit consent).

        Resolves service principal display names where possible for easier triage.
        """
        try:
            user = await client.resolve_user(params.user_identifier)
            user_id = str(user["id"])
            upn = str(user.get("userPrincipalName") or params.user_identifier)

            user_grants_page = await client.get_paginated(
                f"users/{encode_path_segment(user_id)}/oauth2PermissionGrants",
                max_items=100,
            )
            raw_grants = list(user_grants_page.items)

            if params.include_tenant_wide_grants:
                tenant_page = await client.get_paginated(
                    "oauth2PermissionGrants",
                    params={"$filter": "consentType eq 'AllPrincipals'", "$top": "50"},
                    max_items=50,
                )
                raw_grants.extend(tenant_page.items)

            # Resolve client service principal display names (best effort)
            sp_name_cache: dict[str, str | None] = {}
            for grant in raw_grants:
                cid = grant.get("clientId")
                if isinstance(cid, str) and cid and cid not in sp_name_cache:
                    try:
                        sp = await client.request_json(
                            f"servicePrincipals/{encode_path_segment(cid)}",
                            params={"$select": "id,displayName,appId"},
                        )
                        sp_name_cache[cid] = sp.get("displayName")
                    except GraphAPIError:
                        sp_name_cache[cid] = None

            grants = [
                {
                    "id": g.get("id"),
                    "clientId": g.get("clientId"),
                    "clientAppDisplayName": sp_name_cache.get(str(g.get("clientId") or "")),
                    "consentType": g.get("consentType"),
                    "resourceId": g.get("resourceId"),
                    "scope": (g.get("scope") or "").strip(),
                }
                for g in raw_grants
            ]
            data = {
                "userPrincipalName": upn,
                "userId": user_id,
                "count": len(grants),
                "grants": grants,
            }
            return format_output(data, params.response_format, render_oauth_grants_md)
        except Exception as exc:  # noqa: BLE001
            return _format_error(exc)

    # ------------------------------------------------------------------
    # Tool 8: IP Intelligence Enrichment (Optional External Lookup)
    # ------------------------------------------------------------------
    @mcp.tool(
        name="entra_lookup_ip_info",
        title="Lookup IP Intelligence",
        annotations=OPEN_WORLD_READ_ONLY_ANNOTATIONS,
    )
    async def entra_lookup_ip_info(params: LookupIpInfoInput) -> str:
        """Classify an IP address and (for public IPs) look up ASN, organization, and geolocation.

        Private, loopback, and reserved IPs are never sent to external services.
        """
        try:
            info = await lookup_ip_intelligence(params.ip_address, settings)
            return format_output(info, params.response_format, render_ip_info_md)
        except Exception as exc:  # noqa: BLE001
            return _format_error(exc)

    # Register investigation playbooks (MCP Prompts)
    register_prompts(mcp)

    return mcp


def create_app(
    settings: Settings | None = None,
    *,
    graph_client: GraphClient | None = None,
) -> Starlette:
    """Build the Starlette ASGI app serving Streamable HTTP on localhost."""
    cfg = settings or Settings()
    mcp = create_mcp_server(cfg, graph_client=graph_client)

    allowed_hosts = [
        f"{cfg.mcp_host}:{cfg.mcp_port}",
        cfg.mcp_host,
        f"localhost:{cfg.mcp_port}",
        "localhost",
        f"127.0.0.1:{cfg.mcp_port}",
        "127.0.0.1",
    ]
    allowed_origins = [
        f"http://{cfg.mcp_host}:{cfg.mcp_port}",
        f"http://localhost:{cfg.mcp_port}",
        f"http://127.0.0.1:{cfg.mcp_port}",
    ]

    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(dict.fromkeys(allowed_hosts)),
        allowed_origins=list(dict.fromkeys(allowed_origins)),
    )

    app = mcp.streamable_http_app(
        streamable_http_path=cfg.mcp_streamable_http_path,
        json_response=True,
        stateless_http=True,
        transport_security=transport_security,
        host=cfg.mcp_host,
    )

    if cfg.mcp_api_key:
        app.add_middleware(BearerTokenAuthMiddleware, api_key=cfg.mcp_api_key)

    return app


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="entra-signin-mcp",
        description="Read-only MCP server for investigating Microsoft Entra ID sign-ins.",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default=None,
        help="Transport protocol to use (overrides MCP_TRANSPORT; default: stdio).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint to run the MCP server over stdio (default) or Streamable HTTP."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    args = _parse_args(argv)
    settings = Settings()
    transport = args.transport or settings.mcp_transport

    if transport == "stdio":
        mcp = create_mcp_server(settings)
        logger.info("Starting entra-signin-mcp (stdio)")
        mcp.run(transport="stdio")
        return

    if settings.mcp_host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            "Binding to non-loopback host '%s'. Ensure strong authentication and TLS.",
            settings.mcp_host,
        )

    app = create_app(settings)
    logger.info(
        "Starting entra-signin-mcp (Streamable HTTP) at http://%s:%d%s (bearer_auth=%s)",
        settings.mcp_host,
        settings.mcp_port,
        settings.mcp_streamable_http_path,
        bool(settings.mcp_api_key),
    )
    uvicorn.run(
        app,
        host=settings.mcp_host,
        port=settings.mcp_port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
