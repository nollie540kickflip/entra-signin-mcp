"""Normalization, aggregation, and Markdown/JSON formatters for Microsoft Graph payloads."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from entra_signin_mcp.models import ResponseFormat


def format_output(
    data: dict[str, Any],
    response_format: ResponseFormat,
    markdown_renderer: Any,
) -> str:
    """Format structured result as either JSON or Markdown."""
    if response_format == ResponseFormat.JSON:
        return json.dumps(data, indent=2, ensure_ascii=False)
    return markdown_renderer(data)


def normalize_sign_in(raw: dict[str, Any]) -> dict[str, Any]:
    """Extract investigation-relevant fields from a Graph signIn object."""
    status = raw.get("status") or {}
    location = raw.get("location") or {}
    device = raw.get("deviceDetail") or {}

    error_code = status.get("errorCode")
    applied_ca = [
        {
            "displayName": p.get("displayName"),
            "result": p.get("result"),
        }
        for p in (raw.get("appliedConditionalAccessPolicies") or [])
        if isinstance(p, dict) and p.get("result") not in ("notApplied", "notEnabled")
    ]

    return {
        "id": raw.get("id"),
        "createdDateTime": raw.get("createdDateTime"),
        "userPrincipalName": raw.get("userPrincipalName"),
        "userDisplayName": raw.get("userDisplayName"),
        "appDisplayName": raw.get("appDisplayName"),
        "clientAppUsed": raw.get("clientAppUsed"),
        "ipAddress": raw.get("ipAddress"),
        "location": {
            "city": location.get("city"),
            "state": location.get("state"),
            "countryOrRegion": location.get("countryOrRegion"),
        },
        "device": {
            "operatingSystem": device.get("operatingSystem"),
            "browser": device.get("browser"),
            "isCompliant": device.get("isCompliant"),
            "isManaged": device.get("isManaged"),
            "trustType": device.get("trustType"),
        },
        "status": {
            "succeeded": error_code == 0,
            "errorCode": error_code,
            "failureReason": status.get("failureReason"),
            "additionalDetails": status.get("additionalDetails"),
        },
        "conditionalAccessStatus": raw.get("conditionalAccessStatus"),
        "appliedConditionalAccessPolicies": applied_ca[:5],
        "riskLevelDuringSignIn": raw.get("riskLevelDuringSignIn"),
        "riskLevelAggregated": raw.get("riskLevelAggregated"),
        "riskState": raw.get("riskState"),
        "isInteractive": raw.get("isInteractive"),
        "authenticationRequirement": raw.get("authenticationRequirement"),
        "correlationId": raw.get("correlationId"),
    }


def build_sign_in_baseline(
    user_principal_name: str,
    days_back: int,
    sign_ins: list[dict[str, Any]],
    *,
    has_more: bool,
) -> dict[str, Any]:
    """Aggregate normal sign-in patterns for a user to make anomalies obvious."""
    total = len(sign_ins)
    success_count = sum(1 for s in sign_ins if s["status"]["succeeded"])
    failure_count = total - success_count

    countries = Counter(
        (s["location"].get("countryOrRegion") or "UNKNOWN") for s in sign_ins
    )
    ips = Counter((s.get("ipAddress") or "UNKNOWN") for s in sign_ins)
    apps = Counter((s.get("appDisplayName") or "UNKNOWN") for s in sign_ins)
    client_apps = Counter((s.get("clientAppUsed") or "UNKNOWN") for s in sign_ins)
    os_counter = Counter((s["device"].get("operatingSystem") or "UNKNOWN") for s in sign_ins)
    error_codes = Counter(
        str(s["status"]["errorCode"])
        for s in sign_ins
        if not s["status"]["succeeded"] and s["status"].get("errorCode") is not None
    )
    risky_events = [
        {
            "createdDateTime": s.get("createdDateTime"),
            "ipAddress": s.get("ipAddress"),
            "country": s["location"].get("countryOrRegion"),
            "app": s.get("appDisplayName"),
            "riskLevelDuringSignIn": s.get("riskLevelDuringSignIn"),
            "succeeded": s["status"]["succeeded"],
        }
        for s in sign_ins
        if s.get("riskLevelDuringSignIn") not in (None, "none", "hidden")
    ]

    return {
        "userPrincipalName": user_principal_name,
        "daysBack": days_back,
        "sampledEvents": total,
        "hasMore": has_more,
        "summary": {
            "successCount": success_count,
            "failureCount": failure_count,
            "failureRatePct": round((failure_count / total) * 100, 1) if total else 0.0,
            "uniqueIpCount": len(ips),
            "uniqueCountryCount": len(countries),
            "riskySignInCount": len(risky_events),
        },
        "topCountries": [{"country": k, "count": v} for k, v in countries.most_common(10)],
        "topIps": [{"ipAddress": k, "count": v} for k, v in ips.most_common(10)],
        "topApps": [{"appDisplayName": k, "count": v} for k, v in apps.most_common(10)],
        "topClientApps": [{"clientAppUsed": k, "count": v} for k, v in client_apps.most_common(10)],
        "topOperatingSystems": [{"os": k, "count": v} for k, v in os_counter.most_common(10)],
        "topFailureErrorCodes": [
            {"errorCode": k, "count": v} for k, v in error_codes.most_common(10)
        ],
        "riskyEvents": risky_events[:20],
    }


def build_ip_correlation(
    ip_address: str,
    hours_back: int,
    sign_ins: list[dict[str, Any]],
    *,
    has_more: bool,
) -> dict[str, Any]:
    """Summarize cross-user activity from a single IP address."""
    per_user: dict[str, dict[str, Any]] = {}
    apps = Counter()

    for event in sign_ins:
        upn = event.get("userPrincipalName") or "UNKNOWN"
        app = event.get("appDisplayName") or "UNKNOWN"
        apps[app] += 1

        bucket = per_user.setdefault(
            upn,
            {
                "userPrincipalName": upn,
                "total": 0,
                "successCount": 0,
                "failureCount": 0,
                "errorCodes": Counter(),
                "firstSeen": event.get("createdDateTime"),
                "lastSeen": event.get("createdDateTime"),
            },
        )
        bucket["total"] += 1
        if event["status"]["succeeded"]:
            bucket["successCount"] += 1
        else:
            bucket["failureCount"] += 1
            if event["status"].get("errorCode") is not None:
                bucket["errorCodes"][str(event["status"]["errorCode"])] += 1

        ts = event.get("createdDateTime")
        if ts:
            if not bucket["firstSeen"] or ts < bucket["firstSeen"]:
                bucket["firstSeen"] = ts
            if not bucket["lastSeen"] or ts > bucket["lastSeen"]:
                bucket["lastSeen"] = ts

    user_summaries = []
    for bucket in sorted(per_user.values(), key=lambda x: x["total"], reverse=True):
        user_summaries.append(
            {
                "userPrincipalName": bucket["userPrincipalName"],
                "total": bucket["total"],
                "successCount": bucket["successCount"],
                "failureCount": bucket["failureCount"],
                "errorCodes": dict(bucket["errorCodes"]),
                "firstSeen": bucket["firstSeen"],
                "lastSeen": bucket["lastSeen"],
            }
        )

    success_users = [u["userPrincipalName"] for u in user_summaries if u["successCount"] > 0]
    total_failures = sum(u["failureCount"] for u in user_summaries)

    indicators: list[str] = []
    if len(user_summaries) >= 5 and total_failures >= 5:
        indicators.append(
            f"Potential password spray: {len(user_summaries)} distinct users targeted with "
            f"{total_failures} failed attempts."
        )
    if success_users and total_failures > 0:
        indicators.append(
            f"Mixed failures and successful sign-ins ({len(success_users)} user(s) succeeded); "
            "prioritize checking successful accounts for compromise."
        )

    return {
        "ipAddress": ip_address,
        "hoursBack": hours_back,
        "totalEvents": len(sign_ins),
        "hasMore": has_more,
        "distinctUsers": len(user_summaries),
        "usersWithSuccessfulSignIn": success_users,
        "indicators": indicators,
        "topApps": [{"appDisplayName": k, "count": v} for k, v in apps.most_common(10)],
        "perUser": user_summaries,
        "recentEvents": sign_ins[:20],
    }


def normalize_risk_detection(raw: dict[str, Any]) -> dict[str, Any]:
    """Extract key fields from an Entra ID Protection riskDetection."""
    location = raw.get("location") or {}
    return {
        "id": raw.get("id"),
        "detectedDateTime": raw.get("detectedDateTime"),
        "activityDateTime": raw.get("activityDateTime"),
        "userPrincipalName": raw.get("userPrincipalName"),
        "riskEventType": raw.get("riskEventType"),
        "riskLevel": raw.get("riskLevel"),
        "riskState": raw.get("riskState"),
        "riskDetail": raw.get("riskDetail"),
        "detectionTimingType": raw.get("detectionTimingType"),
        "ipAddress": raw.get("ipAddress"),
        "location": {
            "city": location.get("city"),
            "countryOrRegion": location.get("countryOrRegion"),
        },
        "source": raw.get("source"),
    }


def normalize_risky_user(raw: dict[str, Any]) -> dict[str, Any]:
    """Extract key fields from an Entra ID Protection riskyUser."""
    return {
        "id": raw.get("id"),
        "userPrincipalName": raw.get("userPrincipalName"),
        "userDisplayName": raw.get("userDisplayName"),
        "riskLevel": raw.get("riskLevel"),
        "riskState": raw.get("riskState"),
        "riskDetail": raw.get("riskDetail"),
        "riskLastUpdatedDateTime": raw.get("riskLastUpdatedDateTime"),
        "isDeleted": raw.get("isDeleted"),
    }


def normalize_auth_method(raw: dict[str, Any]) -> dict[str, Any]:
    """Extract concise summary of a user's registered authentication method."""
    odata_type = str(raw.get("@odata.type") or "").replace("#microsoft.graph.", "")
    summary: dict[str, Any] = {
        "id": raw.get("id"),
        "type": odata_type or "unknown",
    }
    for key in (
        "displayName",
        "phoneNumber",
        "phoneType",
        "emailAddress",
        "deviceTag",
        "model",
        "createdDateTime",
    ):
        if raw.get(key) is not None:
            summary[key] = raw[key]
    return summary


def normalize_directory_audit(raw: dict[str, Any]) -> dict[str, Any]:
    """Extract investigation-relevant fields from a Graph directoryAudit entry."""
    initiated_by = raw.get("initiatedBy") or {}
    actor_user = (initiated_by.get("user") or {}).get("userPrincipalName")
    actor_app = (initiated_by.get("app") or {}).get("displayName")

    targets = []
    for target in raw.get("targetResources") or []:
        if not isinstance(target, dict):
            continue
        modified_props = [
            p.get("displayName")
            for p in (target.get("modifiedProperties") or [])
            if isinstance(p, dict) and p.get("displayName")
        ]
        targets.append(
            {
                "type": target.get("type"),
                "displayName": target.get("displayName"),
                "userPrincipalName": target.get("userPrincipalName"),
                "id": target.get("id"),
                "modifiedProperties": modified_props[:10],
            }
        )

    return {
        "id": raw.get("id"),
        "activityDateTime": raw.get("activityDateTime"),
        "category": raw.get("category"),
        "activityDisplayName": raw.get("activityDisplayName"),
        "result": raw.get("result"),
        "resultReason": raw.get("resultReason"),
        "initiatedBy": {
            "userPrincipalName": actor_user,
            "appDisplayName": actor_app,
            "ipAddress": (initiated_by.get("user") or {}).get("ipAddress"),
        },
        "targetResources": targets[:5],
    }


# --- Markdown Renderers ---


def render_sign_ins_md(data: dict[str, Any]) -> str:
    events = data["events"]
    lines = [
        f"## Entra ID Sign-In Logs ({len(events)} returned)",
        f"- **Lookback**: last {data['hoursBack']}h | **Has more**: {data['hasMore']}",
    ]
    if not events:
        lines.append("\nNo matching sign-in events found.")
        return "\n".join(lines)

    lines.append("")
    for ev in events:
        status_str = (
            "SUCCESS"
            if ev["status"]["succeeded"]
            else f"FAIL ({ev['status']['errorCode']}: {ev['status']['failureReason'] or 'unknown'})"
        )
        loc = ev["location"]
        loc_str = ", ".join(filter(None, [loc.get("city"), loc.get("countryOrRegion")])) or "Unknown"
        risk = ev.get("riskLevelDuringSignIn") or "none"
        lines.append(
            f"- **{ev.get('createdDateTime')}** | `{ev.get('userPrincipalName')}` | "
            f"**{status_str}** | IP: `{ev.get('ipAddress')}` ({loc_str}) | "
            f"App: {ev.get('appDisplayName')} ({ev.get('clientAppUsed')}) | "
            f"CA: {ev.get('conditionalAccessStatus')} | Risk: `{risk}`"
        )
    return "\n".join(lines)


def render_baseline_md(data: dict[str, Any]) -> str:
    s = data["summary"]
    lines = [
        f"## Sign-In Baseline: `{data['userPrincipalName']}` (last {data['daysBack']} days)",
        f"- **Sampled**: {data['sampledEvents']} events (has_more={data['hasMore']})",
        (
            f"- **Outcomes**: {s['successCount']} success / {s['failureCount']} failure "
            f"({s['failureRatePct']}% failure rate)"
        ),
        (
            f"- **Diversity**: {s['uniqueIpCount']} unique IPs, "
            f"{s['uniqueCountryCount']} unique countries, {s['riskySignInCount']} risky sign-ins"
        ),
        "",
        "### Top Countries",
        *[f"- {item['country']}: {item['count']}" for item in data["topCountries"]],
        "",
        "### Top IP Addresses",
        *[f"- `{item['ipAddress']}`: {item['count']}" for item in data["topIps"]],
        "",
        "### Top Applications",
        *[f"- {item['appDisplayName']}: {item['count']}" for item in data["topApps"]],
    ]
    if data["topFailureErrorCodes"]:
        lines.append("")
        lines.append("### Top Failure Error Codes")
        lines.extend(
            f"- AADSTS{item['errorCode']}: {item['count']}" for item in data["topFailureErrorCodes"]
        )
    if data["riskyEvents"]:
        lines.append("")
        lines.append("### Risky Sign-Ins Detected in Window")
        for ev in data["riskyEvents"]:
            lines.append(
                f"- {ev['createdDateTime']} | `{ev['ipAddress']}` ({ev['country']}) | "
                f"{ev['app']} | risk=`{ev['riskLevelDuringSignIn']}` | succeeded={ev['succeeded']}"
            )
    return "\n".join(lines)


def render_ip_correlation_md(data: dict[str, Any]) -> str:
    lines = [
        f"## IP Activity Correlation: `{data['ipAddress']}` (last {data['hoursBack']}h)",
        (
            f"- **Events**: {data['totalEvents']} (has_more={data['hasMore']}) | "
            f"**Distinct users**: {data['distinctUsers']}"
        ),
    ]
    if data["indicators"]:
        lines.append("")
        lines.append("### Key Indicators")
        lines.extend(f"- {ind}" for ind in data["indicators"])

    if data["usersWithSuccessfulSignIn"]:
        lines.append("")
        lines.append(
            "### Users with Successful Sign-Ins: "
            + ", ".join(f"`{u}`" for u in data["usersWithSuccessfulSignIn"])
        )

    if data["perUser"]:
        lines.append("")
        lines.append("### Per-User Breakdown")
        for u in data["perUser"]:
            lines.append(
                f"- `{u['userPrincipalName']}`: {u['total']} total "
                f"({u['successCount']} ok / {u['failureCount']} fail) | "
                f"window: {u['firstSeen']} .. {u['lastSeen']}"
            )
    else:
        lines.append("\nNo sign-in activity found for this IP in the selected window.")
    return "\n".join(lines)


def render_risk_events_md(data: dict[str, Any]) -> str:
    lines = [
        f"## Entra ID Protection Risk Summary (last {data['daysBack']} days)",
        f"- **Risk Detections**: {len(data['riskDetections'])} | **Risky Users**: {len(data['riskyUsers'])}",
    ]
    if data["riskyUsers"]:
        lines.append("")
        lines.append("### Risky Users")
        for u in data["riskyUsers"]:
            lines.append(
                f"- `{u['userPrincipalName']}` | level=`{u['riskLevel']}` | "
                f"state=`{u['riskState']}` | detail={u['riskDetail']} | "
                f"updated={u['riskLastUpdatedDateTime']}"
            )
    if data["riskDetections"]:
        lines.append("")
        lines.append("### Risk Detections")
        for d in data["riskDetections"]:
            loc = d["location"]
            loc_str = ", ".join(filter(None, [loc.get("city"), loc.get("countryOrRegion")])) or "Unknown"
            lines.append(
                f"- **{d['detectedDateTime']}** | `{d['userPrincipalName']}` | "
                f"`{d['riskEventType']}` | level=`{d['riskLevel']}` | state=`{d['riskState']}` | "
                f"IP: `{d['ipAddress']}` ({loc_str})"
            )
    if not data["riskyUsers"] and not data["riskDetections"]:
        lines.append("\nNo matching risk detections or risky users found.")
    return "\n".join(lines)


def render_user_profile_md(data: dict[str, Any]) -> str:
    u = data["user"]
    lines = [
        f"## User Security Profile: `{u.get('userPrincipalName')}`",
        f"- **Display Name**: {u.get('displayName')} (`{u.get('id')}`)",
        f"- **Account Enabled**: {u.get('accountEnabled')} | **User Type**: {u.get('userType')}",
        f"- **Department / Title**: {u.get('department') or '-'} / {u.get('jobTitle') or '-'}",
        f"- **Last Password Change**: {u.get('lastPasswordChangeDateTime') or 'unknown'}",
        f"- **On-Premises Synced**: {u.get('onPremisesSyncEnabled')}",
        "",
        f"### Registered Authentication Methods ({len(data['authenticationMethods'])})",
    ]
    if data["authenticationMethods"]:
        for m in data["authenticationMethods"]:
            detail = m.get("displayName") or m.get("phoneNumber") or m.get("emailAddress") or m.get("model") or ""
            lines.append(f"- `{m['type']}` {detail}".strip())
    else:
        lines.append("- None found (or insufficient permission)")

    lines.append("")
    lines.append(f"### Directory Roles ({len(data['directoryRoles'])})")
    if data["directoryRoles"]:
        for r in data["directoryRoles"]:
            lines.append(f"- **{r.get('displayName')}** (`{r.get('id')}`)")
    else:
        lines.append("- None")

    if data.get("warnings"):
        lines.append("")
        lines.append("### Warnings")
        lines.extend(f"- {w}" for w in data["warnings"])
    return "\n".join(lines)


def render_directory_audits_md(data: dict[str, Any]) -> str:
    entries = data["entries"]
    lines = [
        f"## Entra ID Directory Audits ({len(entries)} returned, last {data['daysBack']} days)",
    ]
    if not entries:
        lines.append("\nNo matching directory audit events found.")
        return "\n".join(lines)
    lines.append("")
    for e in entries:
        actor = e["initiatedBy"].get("userPrincipalName") or e["initiatedBy"].get("appDisplayName") or "system"
        targets = ", ".join(
            (t.get("userPrincipalName") or t.get("displayName") or t.get("type") or "?")
            for t in e["targetResources"]
        )
        lines.append(
            f"- **{e['activityDateTime']}** | `{e['category']}` | **{e['activityDisplayName']}** | "
            f"result=`{e['result']}` | actor=`{actor}` | targets={targets or '-'}"
        )
    return "\n".join(lines)


def render_oauth_grants_md(data: dict[str, Any]) -> str:
    grants = data["grants"]
    lines = [
        f"## OAuth2 Permission Grants for `{data['userPrincipalName']}` ({len(grants)} found)",
    ]
    if not grants:
        lines.append("\nNo delegated OAuth2 permission grants found.")
        return "\n".join(lines)
    lines.append("")
    for g in grants:
        lines.append(
            f"- **{g.get('clientAppDisplayName') or g.get('clientId')}** "
            f"(consentType=`{g.get('consentType')}`) | scopes: `{g.get('scope')}`"
        )
    return "\n".join(lines)


def render_ip_info_md(data: dict[str, Any]) -> str:
    lines = [
        f"## IP Intelligence: `{data['ip']}`",
        f"- **Source**: {data.get('source')} | **Public**: {data.get('is_global')}",
    ]
    if data.get("note"):
        lines.append(f"- **Note**: {data['note']}")
    if data.get("error"):
        lines.append(f"- **Error**: {data['error']}")
    for label, key in (
        ("Org / ASN", "org"),
        ("Hostname", "hostname"),
        ("Location", None),
        ("Timezone", "timezone"),
    ):
        if key is None:
            loc = ", ".join(
                filter(None, [data.get("city"), data.get("region"), data.get("country")])
            )
            if loc:
                lines.append(f"- **{label}**: {loc}")
        elif data.get(key):
            lines.append(f"- **{label}**: {data[key]}")
    if data.get("privacy"):
        lines.append(f"- **Privacy flags**: `{json.dumps(data['privacy'])}`")
    return "\n".join(lines)
