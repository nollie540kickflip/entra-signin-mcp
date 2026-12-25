"""Async Microsoft Graph API client with app-only auth, pagination, and throttling support."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx
from azure.core.credentials_async import AsyncTokenCredential
from azure.identity.aio import CertificateCredential, ClientSecretCredential

from entra_signin_mcp.config import Settings

GRAPH_SCOPE = "https://graph.microsoft.com/.default"
GRAPH_BASE_URLS = {
    "v1.0": "https://graph.microsoft.com/v1.0",
    "beta": "https://graph.microsoft.com/beta",
}


class GraphAPIError(Exception):
    """Structured error raised when Microsoft Graph returns an error response."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.hint = hint

    def to_user_message(self) -> str:
        parts = [f"Error: {self.message}"]
        if self.status_code is not None:
            parts.append(f"(HTTP {self.status_code})")
        if self.error_code:
            parts.append(f"[{self.error_code}]")
        if self.hint:
            parts.append(f"Hint: {self.hint}")
        return " ".join(parts)


@dataclass(slots=True)
class PaginatedResult:
    """Collection result returned from Graph API pagination."""

    items: list[dict[str, Any]]
    pages_fetched: int
    has_more: bool


def escape_odata_string(value: str) -> str:
    """Escape a literal string for safe inclusion inside single-quoted OData $filter values."""
    return value.replace("'", "''")


def encode_path_segment(value: str) -> str:
    """URL-encode a single path segment (e.g., UPN or object ID)."""
    return quote(value.strip(), safe="")


class GraphClient:
    """Reusable async Microsoft Graph REST client using Azure Identity app-only credentials."""

    def __init__(
        self,
        settings: Settings,
        *,
        credential: AsyncTokenCredential | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings
        self._credential = credential
        self._owns_credential = credential is None
        self._http_client = http_client
        self._owns_http_client = http_client is None

    def _get_credential(self) -> AsyncTokenCredential:
        if self._credential is None:
            self._settings.validate_graph_credentials()
            if self._settings.azure_client_certificate_path:
                self._credential = CertificateCredential(
                    tenant_id=self._settings.azure_tenant_id,
                    client_id=self._settings.azure_client_id,
                    certificate_path=self._settings.azure_client_certificate_path,
                    password=self._settings.azure_client_certificate_password,
                )
            else:
                self._credential = ClientSecretCredential(
                    tenant_id=self._settings.azure_tenant_id,
                    client_id=self._settings.azure_client_id,
                    client_secret=self._settings.azure_client_secret,
                )
        return self._credential

    def _get_http_client(self) -> httpx.AsyncClient:
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(
                timeout=httpx.Timeout(self._settings.graph_timeout_seconds),
                headers={"Accept": "application/json"},
            )
        return self._http_client

    async def aclose(self) -> None:
        """Close owned HTTP and credential resources."""
        if self._owns_http_client and self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None
        if self._owns_credential and self._credential is not None:
            await self._credential.close()
            self._credential = None

    async def _get_access_token(self) -> str:
        try:
            credential = self._get_credential()
            token = await credential.get_token(GRAPH_SCOPE)
            return token.token
        except ValueError as exc:
            raise GraphAPIError(str(exc), hint="Check your `.env` configuration.") from exc
        except Exception as exc:
            raise GraphAPIError(
                f"Failed to acquire Microsoft Graph access token: {exc}",
                hint=(
                    "Verify AZURE_TENANT_ID, AZURE_CLIENT_ID, and AZURE_CLIENT_SECRET "
                    "(or certificate) and ensure the app registration is valid."
                ),
            ) from exc

    async def request_json(
        self,
        path_or_url: str,
        *,
        params: dict[str, Any] | None = None,
        api_version: str = "v1.0",
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Execute a GET request against Microsoft Graph with 429/5xx retry handling."""
        if path_or_url.startswith("https://"):
            url = path_or_url
        else:
            base = GRAPH_BASE_URLS.get(api_version)
            if base is None:
                raise ValueError(f"Unsupported Graph API version: {api_version}")
            clean_path = path_or_url.lstrip("/")
            url = f"{base}/{clean_path}"

        client = self._get_http_client()
        max_retries = self._settings.graph_max_retries

        for attempt in range(max_retries + 1):
            token = await self._get_access_token()
            headers = {"Authorization": f"Bearer {token}"}
            if extra_headers:
                headers.update(extra_headers)

            try:
                response = await client.get(url, params=params, headers=headers)
            except httpx.TimeoutException as exc:
                if attempt < max_retries:
                    await asyncio.sleep(min(2**attempt, 10))
                    continue
                raise GraphAPIError(
                    "Microsoft Graph request timed out.",
                    hint="Try narrowing the date range or reducing max_results.",
                ) from exc
            except httpx.HTTPError as exc:
                raise GraphAPIError(
                    f"Network error while calling Microsoft Graph: {exc}",
                    hint="Verify outbound HTTPS connectivity to graph.microsoft.com.",
                ) from exc

            if response.status_code in (429, 503, 504) and attempt < max_retries:
                retry_after = _parse_retry_after(response.headers.get("Retry-After"))
                delay = retry_after if retry_after is not None else min(2**attempt, 15.0)
                await asyncio.sleep(delay)
                continue

            if response.status_code >= 400:
                raise _build_graph_error(response)

            if not response.content:
                return {}
            return response.json()

        raise GraphAPIError(
            "Microsoft Graph request failed after maximum retries.",
            status_code=429,
            hint="Wait a moment and retry with a narrower filter.",
        )

    async def get_paginated(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        api_version: str = "v1.0",
        max_items: int = 50,
        max_pages: int | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> PaginatedResult:
        """Fetch a Graph collection following `@odata.nextLink` up to safe bounds."""
        items: list[dict[str, Any]] = []
        pages_limit = max_pages if max_pages is not None else self._settings.graph_default_max_pages
        pages_fetched = 0
        next_url: str | None = path
        next_params = dict(params) if params else None
        has_more = False

        while next_url is not None and pages_fetched < pages_limit and len(items) < max_items:
            payload = await self.request_json(
                next_url,
                params=next_params,
                api_version=api_version,
                extra_headers=extra_headers,
            )
            pages_fetched += 1
            page_values = payload.get("value", [])
            if isinstance(page_values, list):
                remaining = max_items - len(items)
                if len(page_values) > remaining:
                    items.extend(page_values[:remaining])
                    has_more = True
                    break
                items.extend(page_values)

            next_link = payload.get("@odata.nextLink")
            if isinstance(next_link, str) and next_link:
                next_url = next_link
                next_params = None  # nextLink already includes query parameters
                if pages_fetched >= pages_limit or len(items) >= max_items:
                    has_more = True
            else:
                next_url = None

        return PaginatedResult(items=items, pages_fetched=pages_fetched, has_more=has_more)

    async def resolve_user(self, user_identifier: str) -> dict[str, Any]:
        """Fetch core profile fields for a user by UPN or object ID."""
        encoded = encode_path_segment(user_identifier)
        select_fields = (
            "id,displayName,userPrincipalName,mail,accountEnabled,userType,"
            "jobTitle,department,createdDateTime,lastPasswordChangeDateTime,"
            "onPremisesSyncEnabled"
        )
        return await self.request_json(
            f"users/{encoded}",
            params={"$select": select_fields},
        )


def _parse_retry_after(raw: str | None) -> float | None:
    if not raw:
        return None
    try:
        seconds = float(raw)
        return max(0.0, min(seconds, 60.0))
    except ValueError:
        return None


def _build_graph_error(response: httpx.Response) -> GraphAPIError:
    status = response.status_code
    error_code: str | None = None
    error_message = f"Microsoft Graph returned HTTP {status}."

    try:
        body = response.json()
        err = body.get("error", {})
        if isinstance(err, dict):
            error_code = err.get("code")
            if err.get("message"):
                error_message = str(err["message"])
    except ValueError:
        if response.text:
            error_message = response.text[:300]

    hint_map = {
        401: "Authentication failed. Check app credentials and client secret expiration.",
        403: (
            "Permission denied. Ensure required Application permissions (e.g. AuditLog.Read.All, "
            "IdentityRiskEvent.Read.All, User.Read.All) are granted with Admin Consent."
        ),
        404: "Resource not found. Verify the user UPN/object ID or endpoint.",
        429: "Rate limit exceeded. Narrow your time window or wait before retrying.",
    }
    return GraphAPIError(
        error_message,
        status_code=status,
        error_code=error_code,
        hint=hint_map.get(status),
    )
