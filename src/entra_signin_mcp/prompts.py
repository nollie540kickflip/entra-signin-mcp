"""Reusable MCP Prompts (investigation playbooks) for Entra ID suspicious sign-ins."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer


def register_prompts(mcp: MCPServer) -> None:
    """Register standard incident investigation prompts on the MCP server."""

    @mcp.prompt(
        name="investigate_suspicious_user",
        title="Investigate Suspicious User Sign-Ins",
        description=(
            "Step-by-step Entra ID incident investigation playbook for a potentially "
            "compromised user account."
        ),
    )
    def investigate_suspicious_user(
        user_principal_name: str,
        hours_back: int = 72,
    ) -> str:
        return (
            f"Investigate potential unauthorized sign-in / account compromise for "
            f"`{user_principal_name}` over the last {hours_back} hours using the `entra_*` tools.\n\n"
            "Follow this investigation workflow in order:\n"
            f"1. Call `entra_get_user_sign_in_baseline` for `{user_principal_name}` (14 days) to "
            "establish normal countries, IPs, apps, and OS.\n"
            f"2. Call `entra_search_sign_ins` for `{user_principal_name}` over the last "
            f"{hours_back} hours (check both interactive and, if needed, non-interactive sign-ins) "
            "to identify anomalies deviating from baseline.\n"
            f"3. Call `entra_get_risk_events` for `{user_principal_name}` to inspect Entra ID "
            "Protection P2 risk detections and current risky user state.\n"
            f"4. Call `entra_get_user_security_profile` for `{user_principal_name}` to check "
            "account status, privileged roles, password change time, and registered MFA methods.\n"
            f"5. Call `entra_search_directory_audits` and `entra_get_user_oauth_grants` for "
            f"`{user_principal_name}` to look for post-compromise persistence (new MFA methods, "
            "password resets, suspicious OAuth app consents, role changes).\n"
            "6. For any suspicious IP addresses found, call `entra_lookup_ip_info` and "
            "`entra_correlate_ip_activity` to check ASN/hosting/VPN context and whether other "
            "tenant accounts were targeted.\n\n"
            "Conclude with:\n"
            "- **Assessment** (Likely Benign / Suspicious / Likely Compromised) with confidence\n"
            "- **Timeline of key events** (UTC timestamps, IPs, countries, apps, outcomes)\n"
            "- **Post-compromise indicators** found (or confirmed absent)\n"
            "- **Recommended containment actions** (e.g., revoke sessions, reset password, "
            "review MFA methods, revoke OAuth grants — note this server is read-only)."
        )

    @mcp.prompt(
        name="investigate_suspicious_ip",
        title="Investigate Suspicious IP Across Tenant",
        description=(
            "Cross-tenant investigation playbook for a suspicious source IP address "
            "(password spray, credential stuffing, or lateral access)."
        ),
    )
    def investigate_suspicious_ip(
        ip_address: str,
        hours_back: int = 72,
    ) -> str:
        return (
            f"Investigate sign-in activity originating from IP `{ip_address}` across the "
            f"Microsoft 365 tenant over the last {hours_back} hours using the `entra_*` tools.\n\n"
            "Follow this workflow:\n"
            f"1. Call `entra_lookup_ip_info` for `{ip_address}` to identify ASN, org, country, "
            "and hosting/VPN characteristics.\n"
            f"2. Call `entra_correlate_ip_activity` for `{ip_address}` (last {hours_back} hours) "
            "to enumerate all targeted users, success vs failure counts, and error codes.\n"
            "3. For every user who had a **successful** sign-in from this IP (or high failure count), "
            "call `entra_get_risk_events` and `entra_get_user_security_profile`.\n"
            "4. If any user shows signs of compromise, check `entra_search_directory_audits` and "
            "`entra_get_user_oauth_grants` for persistence indicators.\n\n"
            "Conclude with:\n"
            "- **Attack pattern classification** (e.g., password spray, credential stuffing, "
            "targeted compromise, corporate VPN/benign)\n"
            "- **Affected users** (highlighting any with successful sign-ins or admin roles)\n"
            "- **Recommended next steps** (Conditional Access named location block, session "
            "revocation, user verification)."
        )
