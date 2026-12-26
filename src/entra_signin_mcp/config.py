"""Configuration management for the Entra ID sign-in investigation MCP server."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Microsoft Entra ID app-only credentials (single tenant)
    azure_tenant_id: str = Field(default="", description="Entra ID Tenant ID (GUID)")
    azure_client_id: str = Field(default="", description="Entra ID App Registration Client ID")
    azure_client_secret: str = Field(default="", description="Client secret (if not using cert)")
    azure_client_certificate_path: str = Field(
        default="",
        description="Path to PEM/PFX certificate for CertificateCredential",
    )
    azure_client_certificate_password: str | None = Field(
        default=None,
        description="Optional password for encrypted certificate",
    )

    # MCP transport & local Streamable HTTP server settings
    mcp_transport: Literal["stdio", "http"] = Field(
        default="stdio",
        description="Transport mode: 'stdio' (client-managed) or 'http' (local Streamable HTTP)",
    )
    mcp_host: str = Field(default="127.0.0.1", description="Host interface to bind")
    mcp_port: int = Field(default=8765, ge=1, le=65535, description="TCP port to bind")
    mcp_streamable_http_path: str = Field(
        default="/mcp",
        description="HTTP path for the MCP Streamable HTTP endpoint",
    )
    mcp_api_key: str = Field(
        default="",
        description="Optional Bearer token required on incoming localhost requests",
    )

    # Graph API client tuning
    graph_timeout_seconds: float = Field(default=30.0, ge=1.0, le=120.0)
    graph_max_retries: int = Field(default=3, ge=0, le=10)
    graph_default_max_pages: int = Field(default=5, ge=1, le=50)

    # Optional external IP enrichment
    enable_external_ip_lookup: bool = Field(
        default=True,
        description="Allow querying external IP intelligence API for public IPs",
    )
    ipinfo_token: str = Field(
        default="",
        description="Optional ipinfo.io API token for higher rate limits and privacy/ASN data",
    )

    @model_validator(mode="after")
    def _normalize_path(self) -> Settings:
        if not self.mcp_streamable_http_path.startswith("/"):
            self.mcp_streamable_http_path = f"/{self.mcp_streamable_http_path}"
        return self

    def validate_graph_credentials(self) -> None:
        """Raise ValueError with an actionable message if Entra credentials are incomplete."""
        missing: list[str] = []
        if not self.azure_tenant_id:
            missing.append("AZURE_TENANT_ID")
        if not self.azure_client_id:
            missing.append("AZURE_CLIENT_ID")
        if not self.azure_client_secret and not self.azure_client_certificate_path:
            missing.append("AZURE_CLIENT_SECRET (or AZURE_CLIENT_CERTIFICATE_PATH)")

        if missing:
            raise ValueError(
                "Missing Microsoft Entra ID credentials: "
                + ", ".join(missing)
                + ". Configure them in `.env` or environment variables."
            )
