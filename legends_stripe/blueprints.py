"""Drop-in Astro v7, Node.js, and Python blueprints for Stripe Checkout, Customer Portal, and Soft-Land Webhooks."""
from __future__ import annotations

from typing import Any

from .api import DEFAULT_STRIPE_API_VERSION, SOFT_LAND_WEBHOOK_EVENTS, StripeError

BLUEPRINTS: dict[str, dict[str, str]] = {
    "astro-checkout": {
        "target_path": "src/pages/api/stripe/checkout.ts",
        "runtime": "Astro v7 Server Endpoint (TypeScript, zero SDK dependency)",
        "description": "Resolves Stripe Price by lookup_key across test/live modes, guards sk_test_ branding assets, and creates a Hosted Checkout Session.",
        "code": """export const prerender = false;

import type { APIRoute } from "astro";

const STRIPE_API = "https://api.stripe.com/v1";
const STRIPE_API_VERSION = "__STRIPE_API_VERSION__";

export const POST: APIRoute = async ({ request, url }) => {
  const secretKey = process.env.STRIPE_SECRET_KEY || import.meta.env.STRIPE_SECRET_KEY || "";
  if (!secretKey.startsWith("sk_") && !secretKey.startsWith("rk_")) {
    return new Response(JSON.stringify({ ok: false, error: "stripe_not_configured" }), { status: 500 });
  }
  const isTestMode = secretKey.startsWith("sk_test_") || secretKey.startsWith("rk_test_");

  const body = await request.json().catch(() => ({}));
  const lookupKey = String(body.lookup_key || "").trim();
  const explicitPriceId = String(body.price_id || "").trim();
  const customerEmail = String(body.email || "").trim();
  const rawIdemKey =
    typeof body.idempotency_key === "string"
      ? body.idempotency_key.trim()
      : (request.headers.get("idempotency-key") || "").trim();

  if (explicitPriceId && !/^price_[A-Za-z0-9_]+$/.test(explicitPriceId)) {
    return new Response(JSON.stringify({ ok: false, error: "invalid_price_id" }), { status: 400 });
  }
  if (rawIdemKey && !/^[\\x21-\\x7e]{1,255}$/.test(rawIdemKey)) {
    return new Response(JSON.stringify({ ok: false, error: "invalid_idempotency_key" }), { status: 400 });
  }

  let priceId = explicitPriceId;
  let mode: "payment" | "subscription" = body.mode === "subscription" ? "subscription" : "payment";

  if (!priceId && lookupKey) {
    const q = new URLSearchParams({ "lookup_keys[0]": lookupKey, active: "true", limit: "1" });
    const priceResp = await fetch(`${STRIPE_API}/prices?${q.toString()}`, {
      headers: {
        Authorization: `Bearer ${secretKey}`,
        "Stripe-Version": STRIPE_API_VERSION,
      },
    });
    const priceData = await priceResp.json();
    const resolved = priceData?.data?.[0];
    if (!resolved?.id) {
      return new Response(JSON.stringify({ ok: false, error: "price_lookup_key_not_found", lookup_key: lookupKey }), {
        status: 404,
      });
    }
    priceId = resolved.id;
    mode = resolved.type === "recurring" ? "subscription" : "payment";
  }

  if (!priceId) {
    return new Response(JSON.stringify({ ok: false, error: "missing_price_or_lookup_key" }), { status: 400 });
  }

  const origin = url.origin;
  const form = new URLSearchParams({
    mode,
    "line_items[0][price]": priceId,
    "line_items[0][quantity]": "1",
    success_url: `${origin}/checkout/success?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${origin}/checkout/cancel`,
  });
  if (customerEmail) {
    form.set("customer_email", customerEmail);
  }
  // Cross-mode safety: never pass live file_... branding IDs when running under sk_test_
  const liveLogoFile = process.env.STRIPE_LIVE_LOGO_FILE_ID || "";
  if (!isTestMode && liveLogoFile) {
    form.set("branding_settings[logo][type]", "file");
    form.set("branding_settings[logo][file]", liveLogoFile);
  }

  const sessionHeaders: Record<string, string> = {
    Authorization: `Bearer ${secretKey}`,
    "Content-Type": "application/x-www-form-urlencoded",
    "Stripe-Version": STRIPE_API_VERSION,
  };
  if (rawIdemKey) {
    sessionHeaders["Idempotency-Key"] = rawIdemKey;
  }

  const sessionResp = await fetch(`${STRIPE_API}/checkout/sessions`, {
    method: "POST",
    headers: sessionHeaders,
    body: form.toString(),
  });
  const session = await sessionResp.json();
  if (!sessionResp.ok || !session?.url) {
    return new Response(JSON.stringify({ ok: false, error: session?.error?.message || "checkout_create_failed" }), {
      status: sessionResp.status || 500,
    });
  }

  return new Response(JSON.stringify({ ok: true, id: session.id, url: session.url, mode }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
};
""".replace("__STRIPE_API_VERSION__", DEFAULT_STRIPE_API_VERSION),
    },
    "astro-webhook": {
        "target_path": "src/pages/api/stripe/webhook.ts",
        "runtime": "Astro v7 Server Endpoint (TypeScript, Node crypto HMAC-SHA256)",
        "description": "Verifies raw-body Stripe-Signature with constant-time HMAC-SHA256 and routes the 5-event Soft-Land Subscription Lifecycle.",
        "code": """export const prerender = false;

import type { APIRoute } from "astro";
import crypto from "node:crypto";

const TOLERANCE_SECONDS = 300;

export function verifyStripeSignature(
  rawBody: Buffer | Uint8Array | string,
  sigHeader: string,
  secret: string
): boolean {
  const trimmedSecret = typeof secret === "string" ? secret.trim() : "";
  if (!sigHeader || !trimmedSecret) return false;
  let timestamp = 0;
  const signatures: string[] = [];
  for (const part of sigHeader.split(",")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === "t") {
      if (!/^\\d+$/.test(v)) return false;
      timestamp = Number(v);
    } else if (k === "v1" && v) {
      signatures.push(v);
    }
  }
  if (!Number.isSafeInteger(timestamp) || timestamp <= 0 || signatures.length === 0) return false;

  const rawBuf = typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : Buffer.from(rawBody);
  const expected = crypto
    .createHmac("sha256", trimmedSecret)
    .update(Buffer.from(`${timestamp}.`, "ascii"))
    .update(rawBuf)
    .digest("hex");
  const expectedBuf = Buffer.from(expected, "ascii");

  const matched = signatures.some((candidate) => {
    const candBuf = Buffer.from(candidate, "utf8");
    return candBuf.length === expectedBuf.length && crypto.timingSafeEqual(candBuf, expectedBuf);
  });
  if (!matched) return false;

  const age = Math.abs(Math.floor(Date.now() / 1000) - timestamp);
  if (age > TOLERANCE_SECONDS) return false;
  return true;
}

export const POST: APIRoute = async ({ request }) => {
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET || import.meta.env.STRIPE_WEBHOOK_SECRET || "";
  const sigHeader = request.headers.get("stripe-signature") || "";
  const rawBody = Buffer.from(await request.arrayBuffer());

  if (!verifyStripeSignature(rawBody, sigHeader, webhookSecret)) {
    return new Response(JSON.stringify({ ok: false, error: "signature_invalid_or_missing" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  let event: Record<string, any>;
  try {
    const parsed = JSON.parse(rawBody.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("not_object");
    }
    event = parsed;
  } catch {
    return new Response(JSON.stringify({ ok: false, error: "invalid_json_payload" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }
  const type = String(event.type || "");
  const obj = event?.data?.object || {};

  // Soft-Land Subscription Lifecycle Classification
  let transition: "activate" | "past_due_grace" | "soft_land_base" | "ignore" = "ignore";
  if (type === "checkout.session.completed" || type === "invoice.paid") {
    transition = "activate";
  } else if (type === "invoice.payment_failed") {
    transition = "past_due_grace";
  } else if (type === "customer.subscription.deleted") {
    transition = "soft_land_base";
  } else if (type === "customer.subscription.updated") {
    if (obj.status === "active") transition = "activate";
    else if (obj.status === "past_due") transition = "past_due_grace";
    else if (obj.status === "canceled" || obj.status === "unpaid") transition = "soft_land_base";
  }

  return new Response(
    JSON.stringify({
      ok: true,
      event_id: event.id,
      type,
      transition,
    }),
    { status: 200, headers: { "Content-Type": "application/json" } }
  );
};
""",
    },
    "astro-portal": {
        "target_path": "src/pages/api/stripe/portal.ts",
        "runtime": "Astro v7 Server Endpoint (TypeScript)",
        "description": "Creates a Stripe Billing Customer Portal session for self-service plan changes and cancellation.",
        "code": """export const prerender = false;

import type { APIRoute } from "astro";

const STRIPE_API_VERSION = "__STRIPE_API_VERSION__";

export const POST: APIRoute = async ({ request, url }) => {
  const secretKey = process.env.STRIPE_SECRET_KEY || import.meta.env.STRIPE_SECRET_KEY || "";
  if (!secretKey.startsWith("sk_") && !secretKey.startsWith("rk_")) {
    return new Response(JSON.stringify({ ok: false, error: "stripe_not_configured" }), { status: 500 });
  }
  const body = await request.json().catch(() => ({}));
  const customerId = String(body.customer_id || "").trim();
  if (!/^cus_[A-Za-z0-9_]+$/.test(customerId)) {
    return new Response(JSON.stringify({ ok: false, error: "invalid_customer_id" }), { status: 400 });
  }

  let returnUrl = `${url.origin}/account`;
  if (typeof body.return_url === "string" && body.return_url.trim()) {
    try {
      const candidate = new URL(body.return_url.trim(), url.origin);
      if (candidate.origin === url.origin) {
        returnUrl = candidate.toString();
      }
    } catch {
      // Keep default same-origin returnUrl
    }
  }

  const form = new URLSearchParams({
    customer: customerId,
    return_url: returnUrl,
  });

  const resp = await fetch("https://api.stripe.com/v1/billing_portal/sessions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${secretKey}`,
      "Content-Type": "application/x-www-form-urlencoded",
      "Stripe-Version": STRIPE_API_VERSION,
    },
    body: form.toString(),
  });
  const session = await resp.json();
  if (!resp.ok || !session?.url) {
    return new Response(JSON.stringify({ ok: false, error: session?.error?.message || "portal_create_failed" }), {
      status: resp.status || 500,
    });
  }
  return new Response(JSON.stringify({ ok: true, url: session.url }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
};
""".replace("__STRIPE_API_VERSION__", DEFAULT_STRIPE_API_VERSION),
    },
    "astro-b2b-invoice": {
        "target_path": "src/pages/api/stripe/b2b-invoice.ts",
        "runtime": "Astro v7 Server Endpoint (TypeScript, zero SDK dependency)",
        "description": f"Issues authenticated orphan-free B2B Hosted Invoices (send_invoice) with {DEFAULT_STRIPE_API_VERSION} custom_fields guardrails (4 fields, name <= 40, value <= 140).",
        "code": """export const prerender = false;

import type { APIRoute } from "astro";
import crypto from "node:crypto";

const STRIPE_API = "https://api.stripe.com/v1";
const STRIPE_API_VERSION = "__STRIPE_API_VERSION__";
const EMAIL_RE = /^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/;
const SECRET_SCRUB_RE = /\\b(?:sk_live_|sk_test_|rk_live_|rk_test_|whsec_)[A-Za-z0-9_]+/g;

function verifyBearerToken(authHeader: string | null, expectedToken: string): boolean {
  if (!authHeader || !authHeader.startsWith("Bearer ") || !expectedToken) return false;
  const presented = Buffer.from(authHeader.slice(7).trim(), "utf8");
  const expected = Buffer.from(expectedToken, "utf8");
  return presented.length === expected.length && crypto.timingSafeEqual(presented, expected);
}

async function postStripeForm(
  secretKey: string,
  path: string,
  pairs: Array<[string, string]>,
  idempotencyKey: string
) {
  const body = new URLSearchParams(pairs).toString();
  const res = await fetch(`${STRIPE_API}${path}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${secretKey}`,
      "Content-Type": "application/x-www-form-urlencoded",
      "Stripe-Version": STRIPE_API_VERSION,
      "Idempotency-Key": idempotencyKey,
    },
    body,
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    throw new Error(data?.error?.message || `Stripe HTTP ${res.status}`);
  }
  return data;
}

export const POST: APIRoute = async ({ request }) => {
  const secretKey = process.env.STRIPE_SECRET_KEY || import.meta.env.STRIPE_SECRET_KEY || "";
  const adminToken = (process.env.STRIPE_B2B_INVOICE_TOKEN || import.meta.env.STRIPE_B2B_INVOICE_TOKEN || "").trim();
  if ((!secretKey.startsWith("sk_") && !secretKey.startsWith("rk_")) || !adminToken) {
    return new Response(JSON.stringify({ ok: false, error: "stripe_b2b_invoice_not_configured" }), { status: 500 });
  }
  if (!verifyBearerToken(request.headers.get("authorization"), adminToken)) {
    return new Response(JSON.stringify({ ok: false, error: "unauthorized" }), { status: 401 });
  }

  const body = await request.json().catch(() => ({}));
  const companyName = String(body.company_name || "").trim().slice(0, 140);
  const email = String(body.email || "").trim().toLowerCase();
  const invoiceRef = String(body.invoice_reference || "INV-B2B-001").trim().slice(0, 140).trim();
  const amountCents = body.amount_cents;
  const daysUntilDue =
    body.days_until_due === undefined || body.days_until_due === null ? 14 : body.days_until_due;
  const itemDescription = String(
    body.description || "Completed Technical Advisory & Engineering Services (rendered in full prior to issuance)"
  )
    .trim()
    .slice(0, 500);
  const rawCallerKey =
    typeof body.idempotency_key === "string"
      ? body.idempotency_key.trim()
      : (request.headers.get("idempotency-key") || "").trim();

  if (
    !companyName ||
    !invoiceRef ||
    email.length > 254 ||
    !EMAIL_RE.test(email) ||
    typeof amountCents !== "number" ||
    !Number.isInteger(amountCents) ||
    amountCents <= 0 ||
    amountCents > 99_999_999 ||
    typeof daysUntilDue !== "number" ||
    !Number.isInteger(daysUntilDue) ||
    daysUntilDue < 1 ||
    daysUntilDue > 365 ||
    (rawCallerKey && !/^[\\x21-\\x7e]{1,128}$/.test(rawCallerKey))
  ) {
    return new Response(JSON.stringify({ ok: false, error: "invalid_b2b_invoice_parameters" }), { status: 400 });
  }

  const requestHash = crypto
    .createHash("sha256")
    .update(
      JSON.stringify({
        caller_key: rawCallerKey || null,
        invoice_reference: invoiceRef,
        company_name: companyName,
        email,
        amount_cents: amountCents,
        days_until_due: daysUntilDue,
        description: itemDescription,
      })
    )
    .digest("hex")
    .slice(0, 32);

  try {
    // 1. Create Customer
    const customer = await postStripeForm(
      secretKey,
      "/customers",
      [
        ["name", companyName],
        ["email", email],
        ["metadata[company_name]", companyName],
        ["metadata[invoice_reference]", invoiceRef],
      ],
      `b2b-cust-${requestHash}`
    );

    // 2. Create Draft send_invoice (enforce 4 custom_fields: name <= 40 chars, value <= 140 chars on __STRIPE_API_VERSION__)
    const draft = await postStripeForm(
      secretKey,
      "/invoices",
      [
        ["customer", customer.id],
        ["collection_method", "send_invoice"],
        ["days_until_due", String(daysUntilDue)],
        ["auto_advance", "false"],
        ["description", `Invoice ${invoiceRef} - ${companyName}`.slice(0, 500)],
        ["custom_fields[0][name]", "Invoice Reference"],
        ["custom_fields[0][value]", invoiceRef.slice(0, 140)],
        ["custom_fields[1][name]", "Client Entity"],
        ["custom_fields[1][value]", companyName.slice(0, 140)],
        ["metadata[invoice_reference]", invoiceRef],
      ],
      `b2b-draft-${requestHash}`
    );

    // 3. Bind InvoiceItem explicitly to draft.id (prevents orphaned pending invoice items)
    await postStripeForm(
      secretKey,
      "/invoiceitems",
      [
        ["customer", customer.id],
        ["invoice", draft.id],
        ["amount", String(amountCents)],
        ["currency", "usd"],
        ["description", itemDescription],
      ],
      `b2b-item-${requestHash}`
    );

    // 4. Finalize with auto_advance=false and return Hosted Invoice URL + PDF
    const finalized = await postStripeForm(
      secretKey,
      `/invoices/${encodeURIComponent(draft.id)}/finalize`,
      [["auto_advance", "false"]],
      `b2b-fin-${requestHash}`
    );

    return new Response(
      JSON.stringify({
        ok: true,
        customer_id: customer.id,
        invoice_id: finalized.id,
        number: finalized.number,
        status: finalized.status,
        hosted_invoice_url: finalized.hosted_invoice_url,
        invoice_pdf: finalized.invoice_pdf,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : "b2b_invoice_failed";
    return new Response(
      JSON.stringify({ ok: false, error: rawMsg.replace(SECRET_SCRUB_RE, "[REDACTED_STRIPE_SECRET]") }),
      { status: 500, headers: { "Content-Type": "application/json" } }
    );
  }
};
""".replace("__STRIPE_API_VERSION__", DEFAULT_STRIPE_API_VERSION),
    },
    "python-webhook": {
        "target_path": "stripe_webhook_handler.py",
        "runtime": "Python 3.11+ Standard Library",
        "description": "Dependency-free Python Stripe-Signature HMAC-SHA256 verifier and Soft-Land event classifier.",
        "code": """import hashlib
import hmac
import json
import time


def classify_soft_land_event(raw_body: bytes, sig_header: str, webhook_secret: str, tolerance: int = 300) -> dict:
    if not isinstance(webhook_secret, str) or not webhook_secret.strip():
        raise ValueError("Missing webhook secret")
    if isinstance(tolerance, bool) or not isinstance(tolerance, int) or tolerance < 0:
        raise ValueError("Invalid Stripe-Signature tolerance")
    raw_bytes = raw_body.encode("utf-8") if isinstance(raw_body, str) else bytes(raw_body)
    ts = 0
    v1_sigs: list[str] = []
    for item in (sig_header or "").split(","):
        if "=" not in item:
            continue
        k, v = item.strip().split("=", 1)
        if k == "t":
            try:
                ts = int(v)
            except ValueError as exc:
                raise ValueError("Invalid Stripe-Signature timestamp") from exc
        elif k == "v1" and v:
            v1_sigs.append(v)
    if not ts or not v1_sigs:
        raise ValueError("Invalid Stripe-Signature header")
    signed = f"{ts}.".encode("ascii") + raw_bytes
    expected = hmac.new(webhook_secret.strip().encode("utf-8"), signed, hashlib.sha256).hexdigest().encode("ascii")
    if not any(hmac.compare_digest(expected, cand.encode("utf-8", errors="replace")) for cand in v1_sigs):
        raise ValueError("Stripe-Signature HMAC mismatch")
    if tolerance > 0 and abs(int(time.time()) - ts) > tolerance:
        raise ValueError("Expired Stripe-Signature timestamp")
    event = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(event, dict):
        raise ValueError("Invalid Stripe webhook event payload")
    etype = event.get("type", "")
    status = (event.get("data", {}).get("object") or {}).get("status", "")
    if etype in ("checkout.session.completed", "invoice.paid") or (etype == "customer.subscription.updated" and status == "active"):
        transition = "activate"
    elif etype == "invoice.payment_failed" or (etype == "customer.subscription.updated" and status == "past_due"):
        transition = "past_due_grace"
    elif etype == "customer.subscription.deleted" or (etype == "customer.subscription.updated" and status in ("canceled", "unpaid")):
        transition = "soft_land_base"
    else:
        transition = "ignore"
    return {"ok": True, "event_id": event.get("id"), "type": etype, "transition": transition}
""",
    },
}


def list_blueprints() -> dict[str, Any]:
    """Return metadata for all built-in integration blueprints."""
    return {
        "ok": True,
        "soft_land_webhook_events": list(SOFT_LAND_WEBHOOK_EVENTS),
        "blueprints": [
            {
                "name": name,
                "target_path": item["target_path"],
                "runtime": item["runtime"],
                "description": item["description"],
            }
            for name, item in BLUEPRINTS.items()
        ],
    }


def get_blueprint(name: str) -> dict[str, Any]:
    """Return a specific integration blueprint by name."""
    if name not in BLUEPRINTS:
        raise StripeError(f"Unknown blueprint '{name}'. Choose from: {', '.join(sorted(BLUEPRINTS))}")
    item = BLUEPRINTS[name]
    return {
        "ok": True,
        "name": name,
        "target_path": item["target_path"],
        "runtime": item["runtime"],
        "description": item["description"],
        "code": item["code"],
    }
