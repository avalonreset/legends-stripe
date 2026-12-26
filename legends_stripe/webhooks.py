"""Webhook endpoint fortification, offline HMAC-SHA256 Stripe-Signature signer/verifier, unsigned gate probe, and custom domain DNS checker."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from . import __version__
from .api import (
    MONEY_GUARD_WEBHOOK_EVENTS,
    SOFT_LAND_WEBHOOK_EVENTS,
    StripeClient,
    StripeError,
    build_pinned_https_opener,
    build_safe_opener,
    plan_digest,
    resolve_public_https_host,
    scrub_secrets,
    validate_public_https_host,
    validate_stripe_id,
)

EXPECTED_STRIPE_CNAME = "hosted-checkout.stripecdn.com"
_V2_THIN_OBJECT_TYPES = {"v2.core.event", "v2.core.event_notification", "event_notification"}
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SAFE_EVENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
_SAFE_V2_EVENT_ID_RE = re.compile(r"^evt_[A-Za-z0-9_-]{1,124}$")
_SAFE_STRIPE_PATH_RE = re.compile(r"^/v[12]/[A-Za-z0-9_./-]+$")
_STRIPE_API_ORIGIN = "https://api.stripe.com"

DNS_RCODE_MAP = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def sign_stripe_webhook_payload(
    payload: str | bytes,
    secret: str,
    *,
    timestamp: int | None = None,
) -> dict[str, Any]:
    """Generate a valid Stripe-Signature header (t=<timestamp>,v1=<hmac_sha256>) for offline webhook testing."""
    if not isinstance(secret, str) or not secret.strip():
        raise StripeError("Missing webhook signing secret.")
    raw_bytes = payload.encode("utf-8") if isinstance(payload, str) else payload
    ts = int(timestamp if timestamp is not None else time.time())
    signed_payload = f"{ts}.".encode("ascii") + raw_bytes
    sig = hmac.new(secret.strip().encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    header = f"t={ts},v1={sig}"
    return {
        "ok": True,
        "timestamp": ts,
        "v1": sig,
        "stripe_signature": header,
        "stripe_signature_header": header,
        "payload_sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }


def _normalize_safe_stripe_path(rel_url: Any) -> str | None:
    """Normalize a safe relative /v[12]/... path or canonical https://api.stripe.com/v[12]/... URL."""
    if not isinstance(rel_url, str) or _CONTROL_CHAR_RE.search(rel_url) or not rel_url.isascii():
        return None
    candidate = rel_url.strip()
    if candidate.startswith(f"{_STRIPE_API_ORIGIN}/v"):
        candidate = candidate[len(_STRIPE_API_ORIGIN):]
    if not _SAFE_STRIPE_PATH_RE.fullmatch(candidate):
        return None
    if "//" in candidate:
        return None
    segments = candidate.lstrip("/").split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        return None
    return candidate


def inspect_webhook_event_payload(payload: str | bytes) -> dict[str, Any]:
    """Classify a Stripe webhook payload as a v2 thin event_notification or classic v1 snapshot event."""
    raw_text = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else payload
    try:
        parsed = json.loads(raw_text)
    except Exception:
        return {"event_style": "unknown", "json_valid": False}
    if not isinstance(parsed, dict):
        return {"event_style": "unknown", "json_valid": True}

    obj_type = parsed.get("object")
    event_id = parsed.get("id")
    event_type = parsed.get("type")
    data_obj = parsed.get("data")
    has_snapshot_data = isinstance(data_obj, dict) and isinstance(data_obj.get("object"), dict)
    related_raw = parsed.get("related_object")

    is_thin = (
        (isinstance(obj_type, str) and obj_type in _V2_THIN_OBJECT_TYPES)
        or (isinstance(related_raw, dict) and obj_type != "event" and not has_snapshot_data)
        or (
            isinstance(event_type, str)
            and event_type.startswith(("v1.", "v2."))
            and obj_type != "event"
            and not has_snapshot_data
        )
    )

    if is_thin:
        issues: list[str] = []
        safe_event_id: str | None = None
        if not isinstance(event_id, str) or not event_id.strip():
            issues.append("Thin event notification is missing required string 'id'.")
        elif _CONTROL_CHAR_RE.search(event_id) or not event_id.isascii() or not _SAFE_EVENT_ID_RE.fullmatch(event_id.strip()):
            issues.append("Thin event 'id' contains unexpected characters.")
        else:
            safe_event_id = event_id.strip()

        if not isinstance(event_type, str) or not event_type.strip():
            issues.append("Thin event notification is missing required string 'type'.")

        related_summary: dict[str, Any] | None = None
        safe_related_url: str | None = None
        if related_raw is not None:
            if not isinstance(related_raw, dict):
                issues.append("Thin event 'related_object' must be a JSON object when present.")
            else:
                rel_id = related_raw.get("id")
                rel_type = related_raw.get("type")
                rel_url = related_raw.get("url")
                safe_rel_id: str | None = None
                if rel_id is not None:
                    if (
                        isinstance(rel_id, str)
                        and not _CONTROL_CHAR_RE.search(rel_id)
                        and rel_id.isascii()
                        and _SAFE_EVENT_ID_RE.fullmatch(rel_id.strip())
                    ):
                        safe_rel_id = rel_id.strip()
                    else:
                        issues.append("Thin event 'related_object.id' is not a safe Stripe resource identifier.")
                if rel_url is not None:
                    normalized_url = _normalize_safe_stripe_path(rel_url)
                    if normalized_url is not None:
                        safe_related_url = normalized_url
                    else:
                        issues.append("Thin event 'related_object.url' is not a safe Stripe /v1/ or /v2/ path.")
                if not rel_type or not isinstance(rel_type, str):
                    issues.append("Thin event 'related_object' is missing string 'type'.")
                related_summary = {
                    "id": safe_rel_id,
                    "type": rel_type if isinstance(rel_type, str) else None,
                    "url": safe_related_url,
                }

        event_endpoint = f"/v2/core/events/{safe_event_id}" if safe_event_id else "/v2/core/events/{id}"
        guidance = (
            f"Verified Stripe v2 thin event notification. Retrieve full event details via GET {event_endpoint}"
            + (
                f" or fetch the latest resource state via GET {safe_related_url}."
                if safe_related_url
                else " or fetch the related resource via related_object.url when present."
            )
        )
        out: dict[str, Any] = {
            "event_style": "thin",
            "json_valid": True,
            "event_object": obj_type if isinstance(obj_type, str) else None,
            "event_id": safe_event_id or (event_id if isinstance(event_id, str) else None),
            "event_type": event_type if isinstance(event_type, str) else None,
            "livemode": parsed.get("livemode") if isinstance(parsed.get("livemode"), bool) else None,
            "created": parsed.get("created"),
            "context": parsed.get("context"),
            "related_object": related_summary,
            "thin_event_valid": len(issues) == 0,
            "thin_event_issues": issues,
            "retrieval": {
                "event_endpoint": event_endpoint,
                "related_object_url": safe_related_url,
                "guidance": guidance,
            },
        }
        return out

    is_snapshot = (
        obj_type == "event"
        or has_snapshot_data
        or (isinstance(event_id, str) and isinstance(event_type, str))
    )
    if is_snapshot:
        out = {
            "event_style": "snapshot",
            "json_valid": True,
        }
        if isinstance(event_id, str):
            out["event_id"] = event_id
        if isinstance(event_type, str):
            out["event_type"] = event_type
        if isinstance(obj_type, str):
            out["event_object"] = obj_type
        return out

    return {"event_style": "unknown", "json_valid": True}


def fetch_v2_event(client: StripeClient, event_id: str) -> dict[str, Any]:
    """Retrieve a full Stripe v2 thin event object via GET /v2/core/events/{id}.

    Stripe /v2/ endpoints require an explicit Stripe-Version header; StripeClient.request()
    automatically falls back to DEFAULT_STRIPE_API_VERSION when the client uses the
    STRIPE_API_VERSION=account opt-out.
    """
    raw = str(event_id or "")
    if _CONTROL_CHAR_RE.search(raw) or not raw.isascii():
        raise StripeError(f"Invalid Stripe v2 event ID format: {scrub_secrets(raw)!r}")
    cleaned = raw.strip()
    if not _SAFE_V2_EVENT_ID_RE.fullmatch(cleaned):
        raise StripeError(f"Invalid Stripe v2 event ID format (expected evt_...): {scrub_secrets(cleaned)!r}")
    return client.request("GET", f"/v2/core/events/{cleaned}")


def verify_stripe_webhook_signature(
    payload: str | bytes,
    signature_header: str,
    secret: str,
    *,
    tolerance_seconds: int = 300,
    now_timestamp: int | None = None,
    expected_style: str | None = None,
) -> dict[str, Any]:
    """Verify a Stripe-Signature header against raw payload bytes using constant-time HMAC-SHA256."""
    raw_bytes = payload.encode("utf-8") if isinstance(payload, str) else payload

    if not signature_header or not signature_header.strip():
        return {"ok": False, "valid": False, "reason": "missing_signature_header"}
    if not secret or not secret.strip():
        return {"ok": False, "valid": False, "reason": "missing_webhook_secret"}
    if isinstance(tolerance_seconds, bool) or not isinstance(tolerance_seconds, int) or tolerance_seconds < 0:
        # Fail closed: a negative or non-integer tolerance must never silently disable replay protection.
        return {"ok": False, "valid": False, "reason": "invalid_tolerance"}

    timestamp: int | None = None
    v1_signatures: list[str] = []
    for item in signature_header.split(","):
        if "=" not in item:
            continue
        k, v = item.strip().split("=", 1)
        if k == "t":
            try:
                timestamp = int(v)
            except ValueError:
                return {"ok": False, "valid": False, "reason": "invalid_timestamp"}
        elif k == "v1" and v:
            v1_signatures.append(v)

    if timestamp is None:
        return {"ok": False, "valid": False, "reason": "missing_timestamp_in_header"}
    if not v1_signatures:
        return {"ok": False, "valid": False, "reason": "missing_v1_signature_in_header"}

    # HMAC over the exact raw bytes Stripe signed (never a lossy decode/re-encode of them).
    signed_payload = f"{timestamp}.".encode("ascii") + raw_bytes
    expected_sig = hmac.new(secret.strip().encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()

    # Compare bytes: compare_digest raises TypeError on non-ASCII str tokens; a malformed header must
    # be a clean signature_mismatch, not an unhandled exception.
    expected_bytes = expected_sig.encode("ascii")
    matched = any(
        hmac.compare_digest(expected_bytes, candidate.encode("utf-8", errors="replace"))
        for candidate in v1_signatures
    )
    if not matched:
        return {"ok": False, "valid": False, "reason": "signature_mismatch", "timestamp": timestamp}

    now_ts = int(now_timestamp if now_timestamp is not None else time.time())
    age_seconds = abs(now_ts - timestamp)
    if tolerance_seconds > 0 and age_seconds > tolerance_seconds:
        return {
            "ok": False,
            "valid": False,
            "reason": "timestamp_outside_tolerance",
            "timestamp": timestamp,
            "age_seconds": age_seconds,
            "tolerance_seconds": tolerance_seconds,
        }

    inspection = inspect_webhook_event_payload(raw_bytes)
    style = inspection["event_style"]
    json_valid = bool(inspection.get("json_valid", False))

    if expected_style in ("thin", "snapshot") and style != expected_style:
        return {
            "ok": False,
            "valid": False,
            "reason": "unexpected_event_style",
            "expected_style": expected_style,
            "event_style": style,
            "json_valid": json_valid,
            "timestamp": timestamp,
            "age_seconds": age_seconds,
            "tolerance_seconds": tolerance_seconds,
            "payload_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }

    if style == "thin" and not inspection.get("thin_event_valid", False):
        return {
            "ok": False,
            "valid": False,
            "reason": "invalid_thin_event_payload",
            "event_style": style,
            "json_valid": json_valid,
            "thin_event_valid": False,
            "thin_event_issues": inspection.get("thin_event_issues", []),
            "timestamp": timestamp,
            "age_seconds": age_seconds,
            "tolerance_seconds": tolerance_seconds,
            "payload_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }

    result: dict[str, Any] = {
        "ok": True,
        "valid": True,
        "timestamp": timestamp,
        "age_seconds": age_seconds,
        "tolerance_seconds": tolerance_seconds,
        "replay_protection": "enforced" if tolerance_seconds > 0 else "disabled",
        "payload_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "event_style": style,
        "json_valid": json_valid,
    }
    if "event_id" in inspection and inspection["event_id"] is not None:
        result["event_id"] = inspection["event_id"]
    if "event_type" in inspection and inspection["event_type"] is not None:
        result["event_type"] = inspection["event_type"]
    if style == "thin":
        result["event_object"] = inspection.get("event_object")
        result["livemode"] = inspection.get("livemode")
        result["created"] = inspection.get("created")
        result["related_object"] = inspection.get("related_object")
        result["thin_event_valid"] = inspection.get("thin_event_valid", False)
        result["thin_event_issues"] = inspection.get("thin_event_issues", [])
        result["retrieval"] = inspection.get("retrieval")
    return result


def audit_webhooks(
    client: StripeClient,
    *,
    expected_url: str | None = None,
    include_money_guard_events: bool = False,
) -> dict[str, Any]:
    """Audit registered Stripe webhook endpoints for Soft-Land subscription lifecycle coverage and duplicates."""
    endpoints = client.list_all("/v1/webhook_endpoints", {"limit": 100}, max_items=100)
    required_events = set(SOFT_LAND_WEBHOOK_EVENTS)
    money_guard_events = set(MONEY_GUARD_WEBHOOK_EVENTS)

    by_url: dict[str, list[str]] = {}
    rows: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    any_full_coverage = False
    any_money_guard_coverage = False

    for ep in endpoints:
        ep_id = ep.get("id", "unknown")
        url = (ep.get("url") or "").strip()
        status = ep.get("status") or "unknown"
        enabled = set(ep.get("enabled_events") or [])
        wildcard = "*" in enabled
        missing_soft_land = [] if wildcard else sorted(required_events - enabled)
        covers_soft_land = (status == "enabled") and (wildcard or not missing_soft_land)
        missing_money_guard = [] if wildcard else sorted(money_guard_events - enabled)
        covers_money_guard = (status == "enabled") and (wildcard or not missing_money_guard)
        if covers_soft_land:
            any_full_coverage = True
        if covers_money_guard:
            any_money_guard_coverage = True
        by_url.setdefault(url, []).append(ep_id)

        rows.append(
            {
                "id": ep_id,
                "url": url,
                "status": status,
                "api_version": ep.get("api_version"),
                "enabled_events": sorted(enabled),
                "covers_soft_land_contract": covers_soft_land,
                "missing_soft_land_events": missing_soft_land,
                "covers_money_guard_contract": covers_money_guard,
                "missing_money_guard_events": missing_money_guard,
            }
        )

        if status != "enabled":
            warnings.append(
                {
                    "kind": "disabled_webhook_endpoint",
                    "endpoint_id": ep_id,
                    "url": url,
                    "message": f"Webhook endpoint {ep_id} ({url}) has status '{status}'.",
                }
            )
        else:
            if missing_soft_land:
                warnings.append(
                    {
                        "kind": "incomplete_soft_land_events",
                        "endpoint_id": ep_id,
                        "url": url,
                        "missing_events": missing_soft_land,
                        "message": f"Webhook endpoint {ep_id} ({url}) is missing Soft-Land events: {', '.join(missing_soft_land)}",
                    }
                )
            if include_money_guard_events and missing_money_guard:
                warnings.append(
                    {
                        "kind": "incomplete_money_guard_events",
                        "endpoint_id": ep_id,
                        "url": url,
                        "missing_events": missing_money_guard,
                        "message": f"Webhook endpoint {ep_id} ({url}) is missing refund/dispute money-guard events: {', '.join(missing_money_guard)}",
                    }
                )

    for url, ids in by_url.items():
        if url and len(ids) > 1:
            warnings.append(
                {
                    "kind": "duplicate_webhook_url",
                    "url": url,
                    "endpoint_ids": ids,
                    "message": f"{len(ids)} webhook endpoints point to the identical URL '{url}': {', '.join(ids)}",
                }
            )

    expected_status: dict[str, Any] | None = None
    if expected_url:
        target = expected_url.strip()
        matched_rows = [r for r in rows if r["url"] == target]
        expected_status = {
            "expected_url": target,
            "registered": len(matched_rows) > 0,
            "matching_endpoint_ids": [r["id"] for r in matched_rows],
            "enabled_and_covers_soft_land": any(r["covers_soft_land_contract"] for r in matched_rows),
            "enabled_and_covers_money_guard": any(r["covers_money_guard_contract"] for r in matched_rows),
        }

    out: dict[str, Any] = {
        "ok": True,
        "mode": client.mode,
        "endpoint_count": len(rows),
        "soft_land_contract_events": list(SOFT_LAND_WEBHOOK_EVENTS),
        "has_active_soft_land_endpoint": any_full_coverage,
        "money_guard_coverage": {
            "required_events": list(MONEY_GUARD_WEBHOOK_EVENTS),
            "has_active_money_guard_endpoint": any_money_guard_coverage,
            "enforced": bool(include_money_guard_events),
        },
        "endpoints": rows,
        "warnings": warnings,
    }
    if expected_status is not None:
        out["expected_url_status"] = expected_status
    return out


def upsert_webhook_endpoint(
    client: StripeClient,
    *,
    url: str,
    events: list[str] | None = None,
    endpoint_id: str | None = None,
    description: str | None = None,
    apply: bool = False,
    confirm_plan: str | None = None,
    allow_live: bool = False,
    skip_dns_check: bool = False,
) -> dict[str, Any]:
    """Preview-first create or update a Stripe webhook endpoint without blind duplicate creation."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise StripeError("Webhook endpoint URL must be a valid https:// URL.")
    validate_public_https_host(parsed.hostname, resolve_dns=bool(apply and not skip_dns_check))
    if endpoint_id:
        endpoint_id = validate_stripe_id(endpoint_id, expected_prefix="we_", field_name="endpoint_id")

    chosen_events = list(events or SOFT_LAND_WEBHOOK_EVENTS)
    params: dict[str, Any] = {
        "url": url.strip(),
        "enabled_events": chosen_events,
    }
    if description:
        params["description"] = description

    action = "webhook-update" if endpoint_id else "webhook-create"
    prior_state_sha256: str | None = None
    if endpoint_id:
        prior = client.request("GET", f"/v1/webhook_endpoints/{endpoint_id}")
        prior_state_sha256 = plan_digest(
            "webhook-prior-state",
            {
                "url": prior.get("url"),
                "enabled_events": sorted(prior.get("enabled_events") or []),
                "status": prior.get("status"),
                "description": prior.get("description"),
            },
        )
    plan_obj: dict[str, Any] = {"mode": client.mode, "endpoint_id": endpoint_id, "params": params}
    if prior_state_sha256:
        plan_obj["prior_state_sha256"] = prior_state_sha256
    digest = plan_digest(action, plan_obj)

    if not apply:
        return {
            "ok": True,
            "preview": True,
            "action": action,
            "mode": client.mode,
            "plan_id": digest,
            "plan_sha256": digest,
            "planned": plan_obj,
            "next": f"Pass --apply --confirm-plan {digest}" + (" --live" if client.mode == "live" else ""),
        }

    client.require_mutation_gate(allow_live=allow_live)
    if confirm_plan != digest:
        raise StripeError(f"Confirmation hash mismatch: expected --confirm-plan {digest}, got {confirm_plan!r}.")

    path = f"/v1/webhook_endpoints/{endpoint_id}" if endpoint_id else "/v1/webhook_endpoints"
    created = client.request("POST", path, params, idempotency_key=f"legends-stripe:{action}:{digest[:32]}")
    # Never print the returned webhook signing secret raw in logs if created; report presence only
    has_secret = bool(created.get("secret"))
    created_id = validate_stripe_id(created.get("id") or "", expected_prefix="we_", field_name="webhook endpoint id")
    readback = client.request("GET", f"/v1/webhook_endpoints/{created_id}")
    authoritative = readback if readback.get("id") == created_id else created
    return {
        "ok": True,
        "preview": False,
        "action": action,
        "mode": client.mode,
        "plan_id": digest,
        "plan_sha256": digest,
        "endpoint": {
            "id": authoritative.get("id"),
            "url": authoritative.get("url"),
            "status": authoritative.get("status"),
            "enabled_events": authoritative.get("enabled_events"),
            "signing_secret_returned": has_secret,
        },
    }


def probe_unsigned_webhook_gate(url: str, *, timeout: int = 15) -> dict[str, Any]:
    """Send an unsigned POST {} to a public HTTPS webhook URL and verify it rejects unsigned traffic with HTTP 400/401/403."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise StripeError("Probe URL must be a valid public https:// URL.")
    _, resolved_ips = resolve_public_https_host(parsed.hostname, resolve_dns=True)

    req = urllib.request.Request(
        url.strip(),
        data=b"{}",
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"legends-stripe-webhook-gate-probe/{__version__}",
        },
        method="POST",
    )
    opener = build_pinned_https_opener(resolved_ips[0] if resolved_ips else None)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            body = resp.read(512).decode("utf-8", errors="replace")
            return {
                "ok": False,
                "url": url.strip(),
                "http_status": status,
                "rejects_unsigned_traffic": False,
                "warning": f"Endpoint accepted unsigned POST with HTTP {status}! Enforce Stripe-Signature verification immediately.",
                "response_preview": body[:200],
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(512).decode("utf-8", errors="replace") if exc.fp else ""
        rejected_properly = exc.code in (400, 401, 403)
        return {
            "ok": rejected_properly,
            "url": url.strip(),
            "http_status": exc.code,
            "rejects_unsigned_traffic": rejected_properly,
            "response_preview": body[:200],
        }
    except urllib.error.URLError as exc:
        return {
            "ok": False,
            "url": url.strip(),
            "http_status": None,
            "rejects_unsigned_traffic": False,
            "error": str(exc.reason),
        }


def _doh_lookup_detailed(name: str, record_type: str) -> dict[str, Any]:
    """Query Cloudflare DNS-over-HTTPS and return status, records, and authority zone."""
    q = urllib.parse.urlencode({"name": name, "type": record_type})
    req = urllib.request.Request(
        f"https://cloudflare-dns.com/dns-query?{q}",
        headers={"Accept": "application/dns-json", "User-Agent": f"legends-stripe/{__version__}"},
    )
    opener = build_safe_opener()
    try:
        with opener.open(req, timeout=10) as resp:
            payload = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
            rcode = int(payload.get("Status", -1))
            answers = payload.get("Answer") or []
            authority = payload.get("Authority") or []
            records = [str(a.get("data", "")).strip().rstrip(".") for a in answers if a.get("data")]
            auth_zone = str(authority[0].get("name", "")).strip().rstrip(".") if authority else None
            return {
                "status_code": rcode,
                "status": DNS_RCODE_MAP.get(rcode, f"RCODE_{rcode}"),
                "records": records,
                "authority_zone": auth_zone,
            }
    except Exception as exc:
        return {"status_code": -1, "status": "LOOKUP_ERROR", "records": [], "authority_zone": None, "error": str(exc)}


def check_custom_domain(hostname: str) -> dict[str, Any]:
    """Verify public CNAME, _acme-challenge TXT, and HTTPS reachability for a Stripe custom payment domain."""
    host = validate_public_https_host(hostname, resolve_dns=False)

    cname_info = _doh_lookup_detailed(host, "CNAME")
    txt_info = _doh_lookup_detailed(f"_acme-challenge.{host}", "TXT")
    cname_records = cname_info["records"]
    txt_records = txt_info["records"]
    cname_matches = any(r.lower() == EXPECTED_STRIPE_CNAME for r in cname_records)

    https_status: int | None = None
    try:
        _, resolved_ips = resolve_public_https_host(host, resolve_dns=True)
        req = urllib.request.Request(f"https://{host}/", headers={"User-Agent": f"legends-stripe/{__version__}"}, method="GET")
        opener = build_pinned_https_opener(resolved_ips[0] if resolved_ips else None)
        with opener.open(req, timeout=10) as resp:
            https_status = resp.status
    except urllib.error.HTTPError as exc:
        https_status = exc.code
    except Exception:
        https_status = None

    parts = host.split(".")
    zone_guess = cname_info.get("authority_zone") or (".".join(parts[-2:]) if len(parts) >= 2 else host)

    return {
        "ok": cname_matches and https_status in (200, 204, 301, 302, 404),
        "hostname": host,
        "dns_status": cname_info["status"],
        "authoritative_zone": zone_guess,
        "expected_cname_target": EXPECTED_STRIPE_CNAME,
        "cname_records": cname_records,
        "cname_verified": cname_matches,
        "acme_challenge_txt_records": txt_records,
        "acme_challenge_txt_present": bool(txt_records),
        "https_status": https_status,
        "cloudflare_commands": {
            "cname_preview": f"legends-cloudflare upsert --zone {zone_guess} --type CNAME --name {host} --content {EXPECTED_STRIPE_CNAME} --ttl 300 --proxied false",
            "txt_preview": f"legends-cloudflare upsert --zone {zone_guess} --type TXT --name _acme-challenge.{host} --content \"<STRIPE_ACME_TOKEN>\" --ttl 300",
        },
    }
