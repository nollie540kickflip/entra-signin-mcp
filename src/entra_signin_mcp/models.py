"""Pydantic v2 input models for Entra ID sign-in investigation MCP tools."""

from __future__ import annotations

import ipaddress
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ResponseFormat(str, Enum):
    """Output format for tool responses."""

    MARKDOWN = "markdown"
    JSON = "json"


class StrictBaseModel(BaseModel):
    """Base input model with strict validation and whitespace stripping."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        extra="forbid",
    )


class SearchSignInsInput(StrictBaseModel):
    """Parameters for searching Entra ID sign-in logs."""

    user_principal_name: str | None = Field(
        default=None,
        description="Filter by exact userPrincipalName (e.g., 'alice@contoso.com').",
        max_length=256,
    )
    ip_address: str | None = Field(
        default=None,
        description="Filter by exact client IP address (IPv4 or IPv6).",
        max_length=64,
    )
    country_code: str | None = Field(
        default=None,
        description="Filter by 2-letter ISO country code in location (e.g., 'JP', 'US', 'RU').",
        min_length=2,
        max_length=2,
    )
    app_display_name: str | None = Field(
        default=None,
        description="Filter by exact application display name (e.g., 'Microsoft Teams').",
        max_length=256,
    )
    status: Literal["all", "success", "failure"] = Field(
        default="all",
        description="Filter by sign-in outcome: 'all', 'success' (errorCode=0), or 'failure'.",
    )
    error_code: int | None = Field(
        default=None,
        description="Filter by specific AADSTS numeric error code (e.g., 50126, 53003).",
        ge=0,
    )
    risk_level: Literal["none", "low", "medium", "high"] | None = Field(
        default=None,
        description="Filter by Entra ID Protection riskLevelDuringSignIn.",
    )
    include_non_interactive: bool = Field(
        default=False,
        description=(
            "When true, query Graph beta endpoint to include non-interactive user sign-ins "
            "in addition to interactive sign-ins."
        ),
    )
    hours_back: int = Field(
        default=24,
        description="Lookback window in hours (1 to 720, i.e., up to 30 days).",
        ge=1,
        le=720,
    )
    max_results: int = Field(
        default=50,
        description="Maximum number of sign-in events to return (1 to 200).",
        ge=1,
        le=200,
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )

    @field_validator("ip_address")
    @classmethod
    def _validate_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_address(value))

    @field_validator("country_code")
    @classmethod
    def _normalize_country(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.upper()


class UserBaselineInput(StrictBaseModel):
    """Parameters for building a user's recent sign-in behavior baseline."""

    user_principal_name: str = Field(
        ...,
        description="Target user's UPN (e.g., 'alice@contoso.com').",
        min_length=3,
        max_length=256,
    )
    days_back: int = Field(
        default=14,
        description="Number of days to aggregate for baseline (1 to 30).",
        ge=1,
        le=30,
    )
    max_events: int = Field(
        default=200,
        description="Maximum sign-in events to sample for baseline aggregation (10 to 500).",
        ge=10,
        le=500,
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class CorrelateIpInput(StrictBaseModel):
    """Parameters for correlating sign-in attempts from a single IP across all users."""

    ip_address: str = Field(
        ...,
        description="Suspicious client IP address to correlate across the tenant.",
        max_length=64,
    )
    hours_back: int = Field(
        default=72,
        description="Lookback window in hours (1 to 720).",
        ge=1,
        le=720,
    )
    max_results: int = Field(
        default=100,
        description="Maximum sign-in events to inspect (1 to 300).",
        ge=1,
        le=300,
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )

    @field_validator("ip_address")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))


class RiskEventsInput(StrictBaseModel):
    """Parameters for querying Entra ID Protection risk detections and risky users (P2)."""

    user_principal_name: str | None = Field(
        default=None,
        description="Optional UPN to filter risk detections and risky user state.",
        max_length=256,
    )
    risk_level: Literal["low", "medium", "high"] | None = Field(
        default=None,
        description="Optional risk level filter ('low', 'medium', 'high').",
    )
    risk_state: Literal[
        "atRisk",
        "confirmedCompromised",
        "remediated",
        "dismissed",
    ] | None = Field(
        default=None,
        description="Optional risk state filter.",
    )
    days_back: int = Field(
        default=7,
        description="Lookback window in days for risk detections (1 to 90).",
        ge=1,
        le=90,
    )
    max_results: int = Field(
        default=50,
        description="Maximum records per category (1 to 100).",
        ge=1,
        le=100,
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class UserProfileInput(StrictBaseModel):
    """Parameters for fetching a user's security profile, MFA methods, and directory roles."""

    user_identifier: str = Field(
        ...,
        description="Target user's UPN (e.g., 'alice@contoso.com') or Entra object ID (GUID).",
        min_length=3,
        max_length=256,
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class DirectoryAuditsInput(StrictBaseModel):
    """Parameters for searching Entra ID directory audit logs."""

    user_principal_name: str | None = Field(
        default=None,
        description=(
            "Optional UPN to filter audits initiated by or targeting this user "
            "(matched against initiatedBy/targetResources)."
        ),
        max_length=256,
    )
    category: str | None = Field(
        default=None,
        description=(
            "Optional audit category filter (e.g., 'UserManagement', 'RoleManagement', "
            "'ApplicationManagement', 'Policy')."
        ),
        max_length=128,
    )
    activity_display_name: str | None = Field(
        default=None,
        description="Optional exact activityDisplayName filter (e.g., 'Reset user password').",
        max_length=256,
    )
    days_back: int = Field(
        default=7,
        description="Lookback window in days (1 to 30).",
        ge=1,
        le=30,
    )
    max_results: int = Field(
        default=50,
        description="Maximum audit entries to return (1 to 100).",
        ge=1,
        le=100,
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class UserOAuthGrantsInput(StrictBaseModel):
    """Parameters for inspecting delegated OAuth2 permission grants for a user."""

    user_identifier: str = Field(
        ...,
        description="Target user's UPN (e.g., 'alice@contoso.com') or Entra object ID (GUID).",
        min_length=3,
        max_length=256,
    )
    include_tenant_wide_grants: bool = Field(
        default=False,
        description="When true, also include tenant-wide AllPrincipals grants (capped at 50).",
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )


class LookupIpInfoInput(StrictBaseModel):
    """Parameters for enriching an IP address with ASN/geolocation context."""

    ip_address: str = Field(
        ...,
        description="IPv4 or IPv6 address to inspect.",
        max_length=64,
    )
    response_format: ResponseFormat = Field(
        default=ResponseFormat.MARKDOWN,
        description="Output format: 'markdown' or 'json'.",
    )

    @field_validator("ip_address")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))
