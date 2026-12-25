"""Optional IP intelligence lookup with safe handling of private/reserved addresses."""

from __future__ import annotations

import ipaddress
from typing import Any

import httpx

from entra_signin_mcp.config import Settings


async def lookup_ip_intelligence(
    ip: str,
    settings: Settings,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Return classification and (for public IPs) external ASN/geolocation enrichment."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{ip}'") from exc

    base_info: dict[str, Any] = {
        "ip": str(addr),
        "version": addr.version,
        "is_global": addr.is_global,
        "is_private": addr.is_private,
        "is_loopback": addr.is_loopback,
        "is_reserved": addr.is_reserved,
    }

    if not addr.is_global:
        return {
            **base_info,
            "source": "local_classification",
            "note": "Non-public IP address; skipped external lookup.",
        }

    if not settings.enable_external_ip_lookup:
        return {
            **base_info,
            "source": "disabled",
            "note": (
                "External IP lookup is disabled (ENABLE_EXTERNAL_IP_LOOKUP=false). "
                "Only local IP classification is returned."
            ),
        }

    url = f"https://ipinfo.io/{addr}/json"
    params = {"token": settings.ipinfo_token} if settings.ipinfo_token else None

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=httpx.Timeout(10.0))
    try:
        response = await client.get(url, params=params, headers={"Accept": "application/json"})
        response.raise_for_status()
        data = response.json()
    except httpx.HTTPStatusError as exc:
        return {
            **base_info,
            "source": "ipinfo.io",
            "error": f"External IP lookup failed with HTTP {exc.response.status_code}.",
        }
    except httpx.HTTPError as exc:
        return {
            **base_info,
            "source": "ipinfo.io",
            "error": f"External IP lookup network error: {exc}",
        }
    finally:
        if owns_client:
            await client.aclose()

    result: dict[str, Any] = {
        **base_info,
        "source": "ipinfo.io",
        "hostname": data.get("hostname"),
        "city": data.get("city"),
        "region": data.get("region"),
        "country": data.get("country"),
        "org": data.get("org"),
        "timezone": data.get("timezone"),
    }
    if "privacy" in data and isinstance(data["privacy"], dict):
        result["privacy"] = data["privacy"]
    if "asn" in data and isinstance(data["asn"], dict):
        result["asn"] = data["asn"]
    if "bogon" in data:
        result["bogon"] = data["bogon"]

    return result
