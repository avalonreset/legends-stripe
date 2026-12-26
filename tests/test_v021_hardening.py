"""Hermetic regression tests for v0.2.1 security, idempotency, telemetry, and webhook hardening (CS-01..CS-09)."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from legends_stripe import __version__
from legends_stripe.api import (
    DEFAULT_STRIPE_API_VERSION,
    MONEY_GUARD_WEBHOOK_EVENTS,
    SOFT_LAND_WEBHOOK_EVENTS,
    StripeClient,
    StripeError,
    validate_idempotency_key,
    validate_stripe_id,
)
from legends_stripe.blueprints import get_blueprint
from legends_stripe.catalog import run_checkout_canary, upsert_product
from legends_stripe.cli import main as cli_main
from legends_stripe.env_tools import audit_env_file
from legends_stripe.telemetry import build_treasury_telemetry, render_telemetry_markdown
from legends_stripe.webhooks import (
    audit_webhooks,
    sign_stripe_webhook_payload,
    upsert_webhook_endpoint,
    verify_stripe_webhook_signature,
)

TEST_KEY = "sk_test_" + "v021Hermetic001"
LIVE_KEY = "sk_live_" + "v021Hermetic001"
LIVE_RK = "rk_live_" + "v021Hermetic001"
WH_SECRET = "whsec_" + "v021HermeticSecret01"
NOW = 1_800_000_000


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._buf = io.BytesIO(body)
        self.status = status

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        return None


class _FakeOpener:
    def __init__(self, outcome) -> None:
        self.outcome = outcome
        self.requests: list = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


class _RecordingClient(StripeClient):
    def __init__(self, key: str = TEST_KEY, *, responses: dict | None = None) -> None:
        super().__init__(key)
        self.responses = responses or {}
        self.calls: list[tuple[str, str, dict | None, str | None]] = []

    def request(self, method, path, params=None, *, idempotency_key=None):  # type: ignore[override]
        self.calls.append((method, path, params, idempotency_key))
        val = self.responses.get((method, path), {"id": "stub_id", "object": "stub"})
        if isinstance(val, Exception):
            raise val
        return val(method, path, params, idempotency_key) if callable(val) else val

    def list_all(self, path, params=None, *, max_items=500):  # type: ignore[override]
        self.calls.append(("LIST", path, params, None))
        val = self.responses.get(("LIST", path), [])
        return list(val() if callable(val) else val)[:max_items]


def _run_node(script: str) -> dict:
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node runtime not installed")
    with tempfile.TemporaryDirectory() as tmp:
        script_path = Path(tmp) / "test_runner.mjs"
        script_path.write_text(script, encoding="utf-8")
        proc = subprocess.run(
            [node, str(script_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"Node runner failed (exit {proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        return json.loads(proc.stdout)


# ---------------------------------------------------------------------------
# CS-01: python-webhook & astro-webhook blueprint hardening
# ---------------------------------------------------------------------------
class BlueprintWebhookHardeningTests(unittest.TestCase):
    def _load_python_webhook_fn(self):
        code = get_blueprint("python-webhook")["code"]
        ns: dict = {}
        exec(code, ns)
        return ns["classify_soft_land_event"]

    def test_python_webhook_rejects_empty_whitespace_and_non_str_secrets(self) -> None:
        classify = self._load_python_webhook_fn()
        body = b'{"id":"evt_forged_1","type":"checkout.session.completed","data":{"object":{}}}'
        now_ts = int(time.time())
        for bad_secret in ("", "   ", "\t\n", None, 123):
            with self.subTest(secret=bad_secret):
                key_bytes = bad_secret.encode("utf-8") if isinstance(bad_secret, str) else b""
                forged_sig = hmac.new(key_bytes, f"{now_ts}.".encode("ascii") + body, hashlib.sha256).hexdigest()
                header = f"t={now_ts},v1={forged_sig}"
                with self.assertRaises(ValueError) as ctx:
                    classify(body, header, bad_secret)
                self.assertIn("Missing webhook secret", str(ctx.exception))

    def test_python_webhook_raw_bytes_hmac_before_tolerance_and_non_ascii_v1(self) -> None:
        classify = self._load_python_webhook_fn()
        body = b'{"id":"evt_1","type":"invoice.paid","data":{"object":{}}}'
        now_ts = int(time.time())

        # Non-ASCII v1 token must raise ValueError (HMAC mismatch), never TypeError.
        with self.assertRaises(ValueError) as ctx:
            classify(body, f"t={now_ts},v1=\u00fc", WH_SECRET)
        self.assertIn("HMAC mismatch", str(ctx.exception))

        # Forged + expired timestamp must report HMAC mismatch (verified BEFORE tolerance).
        with self.assertRaises(ValueError) as ctx:
            classify(body, f"t=100,v1={'0' * 64}", WH_SECRET)
        self.assertIn("HMAC mismatch", str(ctx.exception))

        # Valid signature with expired timestamp reports expired timestamp.
        stale_sig = sign_stripe_webhook_payload(body, WH_SECRET, timestamp=100)["stripe_signature"]
        with self.assertRaises(ValueError) as ctx:
            classify(body, stale_sig, WH_SECRET)
        self.assertIn("Expired", str(ctx.exception))

        # Negative / boolean tolerance rejected.
        valid_sig = sign_stripe_webhook_payload(body, WH_SECRET, timestamp=now_ts)["stripe_signature"]
        for bad_tol in (-1, True, "300"):
            with self.subTest(tolerance=bad_tol), self.assertRaises(ValueError):
                classify(body, valid_sig, WH_SECRET, tolerance=bad_tol)

        # Raw non-UTF-8 byte forgery: signing 0xff does NOT verify 0xfe.
        raw_ff = b'{"id":"evt_1","note":"\xff"}'
        raw_fe = b'{"id":"evt_1","note":"\xfe"}'
        ff_sig = sign_stripe_webhook_payload(raw_ff, WH_SECRET, timestamp=now_ts)["stripe_signature"]
        with self.assertRaises(ValueError) as ctx:
            classify(raw_fe, ff_sig, WH_SECRET)
        self.assertIn("HMAC mismatch", str(ctx.exception))

        # Trimmed secret matches valid signature.
        res = classify(body, valid_sig, f"  {WH_SECRET}  ")
        self.assertEqual((res["ok"], res["transition"]), (True, "activate"))

    def test_astro_webhook_blueprint_rejects_whitespace_secret_and_handles_raw_bytes_in_node(self) -> None:
        code = get_blueprint("astro-webhook")["code"]
        self.assertIn("arrayBuffer()", code)
        self.assertIn("secret.trim()", code)
        self.assertIn("invalid_json_payload", code)
        self.assertLess(code.index("timingSafeEqual"), code.index("age > TOLERANCE_SECONDS"))

        # Strip TypeScript syntax minimally and execute the real blueprint verifyStripeSignature & POST in Node.js.
        with tempfile.TemporaryDirectory() as tmp:
            ts_path = Path(tmp) / "webhook.ts"
            sanitized = code.replace('import type { APIRoute } from "astro";', "")
            sanitized = sanitized.replace("export const POST: APIRoute =", "export const POST =")
            sanitized = sanitized.replace("import.meta.env.STRIPE_WEBHOOK_SECRET", '""')
            ts_path.write_text(sanitized, encoding="utf-8")

            node_script = f"""
import crypto from "node:crypto";
import {{ verifyStripeSignature, POST }} from {json.dumps(ts_path.as_uri())};

const now = Math.floor(Date.now() / 1000);
const payload = Buffer.from('{{"id":"evt_1","type":"invoice.paid","data":{{"object":{{}}}}}}', "utf8");
const sign = (buf, sec, ts = now) => {{
  const mac = crypto.createHmac("sha256", sec).update(Buffer.from(`${{ts}}.`, "ascii")).update(buf).digest("hex");
  return `t=${{ts}},v1=${{mac}}`;
}};

const emptyAccepted = verifyStripeSignature(payload, sign(payload, ""), "");
const wsAccepted = verifyStripeSignature(payload, sign(payload, "   "), "   ");
const validAccepted = verifyStripeSignature(payload, sign(payload, "whsec_real"), "  whsec_real  ");
const nonAsciiAccepted = verifyStripeSignature(payload, `t=${{now}},v1=\\u00fc`, "whsec_real");

const rawFF = Buffer.from([0x7b, 0xff, 0x7d]);
const rawFE = Buffer.from([0x7b, 0xfe, 0x7d]);
const ffMatchesFE = verifyStripeSignature(rawFE, sign(rawFF, "whsec_real"), "whsec_real");
const ffMatchesFF = verifyStripeSignature(rawFF, sign(rawFF, "whsec_real"), "whsec_real");

process.env.STRIPE_WEBHOOK_SECRET = "whsec_real";
const badJsonBuf = Buffer.from("NOT_JSON", "utf8");
const badJsonResp = await POST({{
  request: new Request("https://example.com/api/stripe/webhook", {{
    method: "POST",
    headers: {{ "stripe-signature": sign(badJsonBuf, "whsec_real") }},
    body: badJsonBuf,
  }}),
}});

console.log(JSON.stringify({{
  emptyAccepted,
  wsAccepted,
  validAccepted,
  nonAsciiAccepted,
  ffMatchesFE,
  ffMatchesFF,
  badJsonStatus: badJsonResp.status,
  badJsonBody: await badJsonResp.json(),
}}));
"""
            res = _run_node(node_script)
            self.assertFalse(res["emptyAccepted"])
            self.assertFalse(res["wsAccepted"])
            self.assertTrue(res["validAccepted"])
            self.assertFalse(res["nonAsciiAccepted"])
            self.assertFalse(res["ffMatchesFE"])
            self.assertTrue(res["ffMatchesFF"])
            self.assertEqual(res["badJsonStatus"], 400)
            self.assertEqual(res["badJsonBody"]["error"], "invalid_json_payload")


# ---------------------------------------------------------------------------
# CS-03: env-audit inner whitespace, non-STRIPE secret detection, scrub, cross-source mode
# ---------------------------------------------------------------------------
class EnvAuditHardeningTests(unittest.TestCase):
    def test_quoted_inner_whitespace_and_non_stripe_var_secrets_are_detected_and_never_leaked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                f'STRIPE_PRICE_PRO="  {LIVE_KEY}  "\n'
                f'PAYMENT_API_TOKEN="{LIVE_RK}"\n'
                f'STRIPE_PRICE_VALID="  price_1ValidPrice  "\n'
                f'STRIPE_PRICE_EMBEDDED="prefix {LIVE_KEY}"\n'
                f'STRIPE_PRICE_PLAIN_BAD=not_a_price\n',
                encoding="utf-8",
            )
            out = audit_env_file(str(env_path))

        serialized = json.dumps(out)
        self.assertNotIn(LIVE_KEY, serialized)
        self.assertNotIn(LIVE_RK, serialized)
        self.assertEqual(out["summary"]["keys_detected"], 2)
        self.assertEqual(out["summary"]["secret_modes"], ["live"])
        self.assertEqual([r["id"] for r in out["referenced_ids"]], ["price_1ValidPrice"])

        malformed = [e for e in out["errors"] if e["kind"] == "malformed_resource_id"]
        self.assertEqual(len(malformed), 2)
        embedded_err = next(e for e in malformed if e["variable"] == "STRIPE_PRICE_EMBEDDED")
        self.assertNotIn("value", embedded_err)
        self.assertIn("[REDACTED_STRIPE_SECRET]", embedded_err["message"])
        plain_err = next(e for e in malformed if e["variable"] == "STRIPE_PRICE_PLAIN_BAD")
        self.assertEqual(plain_err["value"], "not_a_price")

    def test_cross_source_client_mode_mismatch_flagged_on_verify_live(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text("PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_onlyKey123\n", encoding="utf-8")

            live_client = _RecordingClient(LIVE_KEY)
            out_mismatch = audit_env_file(str(env_path), client=live_client, verify_live=True)
            self.assertFalse(out_mismatch["ok"])
            self.assertEqual([e["kind"] for e in out_mismatch["errors"]], ["client_env_mode_mismatch"])
            self.assertEqual(out_mismatch["errors"][0]["client_mode"], "live")
            self.assertEqual(out_mismatch["errors"][0]["publishable_modes"], ["test"])

            test_client = _RecordingClient(TEST_KEY)
            out_match = audit_env_file(str(env_path), client=test_client, verify_live=True)
            self.assertTrue(out_match["ok"])

    def test_mixed_secret_modes_inside_env_flagged_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(f"A_KEY={TEST_KEY}\nB_KEY={LIVE_KEY}\n", encoding="utf-8")
            out = audit_env_file(str(env_path))
        self.assertFalse(out["ok"])
        self.assertIn("key_mode_mismatch", [e["kind"] for e in out["errors"]])


# ---------------------------------------------------------------------------
# CS-04: 24h idempotency collisions on checkout-canary, product-upsert, webhook-upsert
# ---------------------------------------------------------------------------
class IdempotencyHardeningTests(unittest.TestCase):
    def test_checkout_canary_back_to_back_runs_never_collide_in_24h_idempotency_cache(self) -> None:
        idem_cache: dict[tuple[str, str], dict] = {}
        sessions: dict[str, dict] = {}
        counter = {"n": 0}

        class CachingStripeClient(StripeClient):
            def __init__(self) -> None:
                super().__init__(TEST_KEY)
                self.calls: list[tuple[str, str, str | None]] = []

            def request(self, method, path, params=None, *, idempotency_key=None):  # type: ignore[override]
                self.calls.append((method, path, idempotency_key))
                if method == "POST" and path == "/v1/checkout/sessions":
                    cache_key = (path, idempotency_key or "")
                    if idempotency_key and cache_key in idem_cache:
                        return dict(idem_cache[cache_key])
                    counter["n"] += 1
                    sid = f"cs_test_{counter['n']}"
                    obj = {"id": sid, "status": "open", "url": f"https://checkout.stripe.com/{sid}", "amount_total": 100, "currency": "usd", "livemode": False}
                    sessions[sid] = obj
                    if idempotency_key:
                        idem_cache[cache_key] = dict(obj)
                    return dict(obj)
                if method == "GET" and path.startswith("/v1/checkout/sessions/"):
                    sid = path.rsplit("/", 1)[-1]
                    return dict(sessions[sid])
                if method == "POST" and path.endswith("/expire"):
                    sid = path.split("/")[-2]
                    if sessions[sid]["status"] == "expired":
                        raise StripeError("This Session is not in an expireable state.", status=400)
                    sessions[sid]["status"] = "expired"
                    return dict(sessions[sid])
                raise AssertionError(f"Unexpected call: {method} {path}")

        client = CachingStripeClient()
        preview = run_checkout_canary(client, amount_cents=100)
        run1 = run_checkout_canary(client, amount_cents=100, apply=True, confirm_plan=preview["plan_sha256"])
        run2 = run_checkout_canary(client, amount_cents=100, apply=True, confirm_plan=preview["plan_sha256"])

        self.assertTrue(run1["cleaned_up"])
        self.assertTrue(run2["cleaned_up"])
        self.assertEqual((run1["session_id"], run2["session_id"]), ("cs_test_1", "cs_test_2"))

        expire_calls = [c for c in client.calls if c[1].endswith("/expire")]
        self.assertEqual(
            [c[2] for c in expire_calls],
            [
                "legends-stripe:checkout-canary-expire:cs_test_1",
                "legends-stripe:checkout-canary-expire:cs_test_2",
            ],
        )

    def test_checkout_canary_explicit_run_id_and_cleanup_expire_idempotency(self) -> None:
        client = _RecordingClient(
            responses={
                ("POST", "/v1/checkout/sessions"): {"id": "cs_test_99"},
                ("GET", "/v1/checkout/sessions/cs_test_99"): StripeError("readback 503", status=503),
                ("POST", "/v1/checkout/sessions/cs_test_99/expire"): {"id": "cs_test_99", "status": "expired"},
            }
        )
        p_a = run_checkout_canary(client, run_id="run-alpha")
        p_b = run_checkout_canary(client, run_id="run-beta")
        self.assertNotEqual(p_a["plan_sha256"], p_b["plan_sha256"])
        self.assertIn("--run-id run-alpha", p_a["next"])

        with self.assertRaises(StripeError) as ctx:
            run_checkout_canary(client, run_id="run-alpha", apply=True, confirm_plan=p_a["plan_sha256"])
        self.assertIn("session expired", str(ctx.exception))
        expire_calls = [c for c in client.calls if c[1].endswith("/expire")]
        self.assertEqual(expire_calls[0][3], "legends-stripe:checkout-canary-expire:cs_test_99")

        with self.assertRaises(StripeError):
            run_checkout_canary(client, run_id="bad\r\nid")

    def test_product_and_webhook_upsert_bind_prior_state_to_prevent_a_b_a_replay(self) -> None:
        # Product A -> B -> A: distinct prior_state_sha256 produces distinct plan_sha256 and Idempotency-Key.
        remote_prod = {"id": "prod_1", "name": "Init", "description": None, "active": True, "metadata": {}}
        prod_client = _RecordingClient(
            responses={
                ("GET", "/v1/products/prod_1"): lambda *_a: dict(remote_prod),
                ("POST", "/v1/products/prod_1"): lambda _m, _p, params, _i: {**remote_prod, **(params or {})},
            }
        )
        p_to_a_1 = upsert_product(prod_client, name="State A", product_id="prod_1")
        remote_prod["name"] = "State B"
        p_to_a_2 = upsert_product(prod_client, name="State A", product_id="prod_1")
        self.assertNotEqual(p_to_a_1["plan_sha256"], p_to_a_2["plan_sha256"])

        # Webhook update A -> B -> A + readback verification.
        remote_wh = {
            "id": "we_1",
            "url": "https://hooks.example.com/a",
            "status": "enabled",
            "enabled_events": ["invoice.paid"],
            "description": None,
        }
        wh_client = _RecordingClient(
            responses={
                ("GET", "/v1/webhook_endpoints/we_1"): lambda *_a: dict(remote_wh),
                ("POST", "/v1/webhook_endpoints/we_1"): lambda _m, _p, params, _i: {
                    "id": "we_1",
                    "url": (params or {})["url"],
                    "status": "enabled",
                    "enabled_events": (params or {})["enabled_events"],
                },
            }
        )
        w1 = upsert_webhook_endpoint(wh_client, url="https://hooks.example.com/a", endpoint_id="we_1", skip_dns_check=True)
        remote_wh["url"] = "https://hooks.example.com/b"
        w2 = upsert_webhook_endpoint(wh_client, url="https://hooks.example.com/a", endpoint_id="we_1", skip_dns_check=True)
        self.assertNotEqual(w1["plan_sha256"], w2["plan_sha256"])

        wh_client.calls.clear()
        applied = upsert_webhook_endpoint(
            wh_client,
            url="https://hooks.example.com/a",
            endpoint_id="we_1",
            apply=True,
            confirm_plan=w2["plan_sha256"],
            skip_dns_check=True,
        )
        self.assertEqual(applied["endpoint"]["id"], "we_1")
        self.assertEqual(
            [(c[0], c[1]) for c in wh_client.calls],
            [
                ("GET", "/v1/webhook_endpoints/we_1"),
                ("POST", "/v1/webhook_endpoints/we_1"),
                ("GET", "/v1/webhook_endpoints/we_1"),
            ],
        )


# ---------------------------------------------------------------------------
# CS-05: astro-b2b-invoice & astro-checkout strict int & step-scoped Idempotency-Key
# ---------------------------------------------------------------------------
class BlueprintMoneyHardeningTests(unittest.TestCase):
    def test_astro_b2b_invoice_rejects_float_bool_coercion_and_sends_step_idempotency_keys(self) -> None:
        code = get_blueprint("astro-b2b-invoice")["code"]
        self.assertNotIn("Math.round(Number(body.amount_cents))", code)
        self.assertIn('typeof amountCents !== "number"', code)
        self.assertIn("Number.isInteger(amountCents)", code)
        self.assertIn('"Idempotency-Key": idempotencyKey', code)
        for prefix in ("b2b-cust-", "b2b-draft-", "b2b-item-", "b2b-fin-"):
            self.assertIn(prefix, code)

        with tempfile.TemporaryDirectory() as tmp:
            ts_path = Path(tmp) / "b2b_invoice.ts"
            sanitized = code.replace('import type { APIRoute } from "astro";', "")
            sanitized = sanitized.replace("export const POST: APIRoute =", "export const POST =")
            sanitized = sanitized.replace("import.meta.env.STRIPE_SECRET_KEY", '""')
            sanitized = sanitized.replace("import.meta.env.STRIPE_B2B_INVOICE_TOKEN", '""')
            ts_path.write_text(sanitized, encoding="utf-8")

            node_script = f"""
import {{ POST }} from {json.dumps(ts_path.as_uri())};

process.env.STRIPE_SECRET_KEY = {json.dumps(TEST_KEY)};
process.env.STRIPE_B2B_INVOICE_TOKEN = "adm_tok_123";

const fetchCalls = [];
globalThis.fetch = async (url, init) => {{
  fetchCalls.push({{ url: String(url), headers: init.headers }});
  if (String(url).endsWith("/customers")) return new Response(JSON.stringify({{ id: "cus_1" }}), {{ status: 200 }});
  if (String(url).endsWith("/invoices")) return new Response(JSON.stringify({{ id: "in_1" }}), {{ status: 200 }});
  if (String(url).endsWith("/invoiceitems")) return new Response(JSON.stringify({{ id: "ii_1" }}), {{ status: 200 }});
  if (String(url).endsWith("/finalize")) return new Response(JSON.stringify({{ id: "in_1", status: "open", number: "INV-1", hosted_invoice_url: "https://invoice.stripe.com/i/1", invoice_pdf: "https://invoice.stripe.com/i/1/pdf" }}), {{ status: 200 }});
  return new Response("not found", {{ status: 404 }});
}};

const call = (body) => POST({{
  request: new Request("https://example.com/api/stripe/b2b-invoice", {{
    method: "POST",
    headers: {{ authorization: "Bearer adm_tok_123", "content-type": "application/json" }},
    body: JSON.stringify(body),
  }}),
}});

const base = {{ company_name: "Acme LLC", email: "ap@acme.example", invoice_reference: "INV-100", amount_cents: 5000 }};
const badStatuses = [];
for (const bad of [
  {{ ...base, amount_cents: 49.99 }},
  {{ ...base, amount_cents: "49.99" }},
  {{ ...base, amount_cents: "5000" }},
  {{ ...base, amount_cents: true }},
  {{ ...base, amount_cents: false }},
  {{ ...base, days_until_due: 14.5 }},
  {{ ...base, days_until_due: true }},
  {{ ...base, days_until_due: "14" }},
  {{ ...base, idempotency_key: "bad key with spaces" }},
]) {{
  const r = await call(bad);
  badStatuses.push(r.status);
}}
const callsAfterBad = fetchCalls.length;

const ok1 = await call(base);
const ok1Body = await ok1.json();
const run1Keys = fetchCalls.slice(0, 4).map((c) => c.headers["Idempotency-Key"]);

const ok2 = await call(base);
const run2Keys = fetchCalls.slice(4, 8).map((c) => c.headers["Idempotency-Key"]);

console.log(JSON.stringify({{
  badStatuses,
  callsAfterBad,
  ok1Status: ok1.status,
  ok1InvoiceId: ok1Body.invoice_id,
  ok2Status: ok2.status,
  run1Keys,
  run2Keys,
}}));
"""
            res = _run_node(node_script)
            self.assertEqual(res["badStatuses"], [400] * 9)
            self.assertEqual(res["callsAfterBad"], 0)
            self.assertEqual(res["ok1Status"], 200)
            self.assertEqual(res["ok1InvoiceId"], "in_1")
            self.assertEqual(res["run1Keys"], res["run2Keys"])
            self.assertEqual(len(set(res["run1Keys"])), 4)
            self.assertTrue(res["run1Keys"][0].startswith("b2b-cust-"))
            self.assertTrue(res["run1Keys"][1].startswith("b2b-draft-"))
            self.assertTrue(res["run1Keys"][2].startswith("b2b-item-"))
            self.assertTrue(res["run1Keys"][3].startswith("b2b-fin-"))

    def test_astro_checkout_validates_price_id_and_forwards_idempotency_key(self) -> None:
        code = get_blueprint("astro-checkout")["code"]
        self.assertIn("invalid_price_id", code)
        self.assertIn("invalid_idempotency_key", code)
        self.assertIn('"Idempotency-Key"', code)


# ---------------------------------------------------------------------------
# CS-06: telemetry refund_failure netting & Markdown refunds/disputes/other_fees
# ---------------------------------------------------------------------------
class TelemetryRefundAndMarkdownTests(unittest.TestCase):
    def test_refund_failure_offsets_refunds_gross_and_markdown_renders_all_deductions(self) -> None:
        txns = [
            {"id": "txn_c", "type": "charge", "amount": 50000, "fee": 1480, "net": 48520},
            {"id": "txn_r1", "type": "refund", "amount": -20000, "fee": 0, "net": -20000},
            {"id": "txn_rf", "type": "refund_failure", "amount": 20000, "fee": 0, "net": 20000},
            {"id": "txn_r2", "type": "refund", "amount": -20000, "fee": 0, "net": -20000},
            {"id": "txn_d", "type": "adjustment", "amount": -5000, "fee": 1500, "net": -6500, "source": "du_1"},
        ]
        charges = [
            {
                "id": "ch_1",
                "paid": True,
                "status": "succeeded",
                "amount": 50000,
                "amount_refunded": 20000,
                "refunded": False,
                "currency": "usd",
                "balance_transaction": "txn_c",
                "description": "Direct Checkout Order",
                "created": NOW,
                "billing_details": {"name": "Alice Smith", "email": "alice@example.com"},
            }
        ]
        client = _RecordingClient(
            responses={
                ("GET", "/v1/account"): {"id": "acct_1", "default_currency": "usd"},
                ("GET", "/v1/balance"): {"available": [{"amount": 22020, "currency": "usd"}], "pending": []},
                ("LIST", "/v1/balance_transactions"): txns,
                ("LIST", "/v1/charges"): charges,
                ("LIST", "/v1/payouts"): [],
            }
        )
        report = build_treasury_telemetry(client)
        rd = report["revenue_and_drag"]
        self.assertEqual(rd["refunds_gross_cents"], 20000)
        self.assertEqual(rd["refunds_gross_formatted"], "-$200.00 USD")
        self.assertEqual(rd["disputes_cents"], 5000)
        self.assertEqual(rd["disputes_formatted"], "-$50.00 USD")
        self.assertEqual(rd["other_fees_cents"], 1500)
        self.assertEqual(rd["other_fees_formatted"], "-$15.00 USD")
        self.assertTrue(rd["reconciled"])

        self.assertTrue(report["itemized_events"][0]["partially_refunded"])
        self.assertEqual(report["itemized_events"][0]["amount_refunded_cents"], 20000)
        self.assertEqual(report["revenue_streams"]["direct_checkout"]["refunded_count"], 1)
        self.assertEqual(report["revenue_streams"]["direct_checkout"]["amount_refunded_cents"], 20000)

        md = render_telemetry_markdown(report)
        self.assertNotIn("\u2014", md)
        self.assertNotIn("\u2013", md)
        self.assertIn("-$15.00 USD other/dispute fees", md)
        self.assertIn("Refunds: **-$200.00 USD**", md)
        self.assertIn("Disputes: **-$50.00 USD**", md)
        self.assertIn("[PARTIALLY REFUNDED: $200.00 USD]", md)

        # Lone refund_failure clamps refunds_gross_cents at 0.
        lone_rf = _RecordingClient(
            responses={
                ("GET", "/v1/account"): {"id": "acct_1", "default_currency": "usd"},
                ("GET", "/v1/balance"): {"available": [{"amount": 5000, "currency": "usd"}], "pending": []},
                ("LIST", "/v1/balance_transactions"): [
                    {"id": "txn_rf_only", "type": "payment_refund_failure", "amount": 5000, "fee": 0, "net": 5000}
                ],
                ("LIST", "/v1/charges"): [],
                ("LIST", "/v1/payouts"): [],
            }
        )
        self.assertEqual(build_treasury_telemetry(lone_rf)["revenue_and_drag"]["refunds_gross_cents"], 0)


# ---------------------------------------------------------------------------
# CS-08: webhook verify json_valid & audit --include-money-guard-events
# ---------------------------------------------------------------------------
class WebhookJsonValidAndMoneyGuardTests(unittest.TestCase):
    def test_verify_webhook_surfaces_json_valid_false_for_non_json_bytes(self) -> None:
        raw = b"NOT_JSON_AT_ALL"
        signed = sign_stripe_webhook_payload(raw, WH_SECRET, timestamp=NOW)
        res = verify_stripe_webhook_signature(raw, signed["stripe_signature"], WH_SECRET, now_timestamp=NOW)
        self.assertTrue(res["valid"])
        self.assertEqual(res["event_style"], "unknown")
        self.assertIn("json_valid", res)
        self.assertFalse(res["json_valid"])

        snap = '{"id":"evt_1","object":"event","type":"invoice.paid","data":{"object":{}}}'
        signed_snap = sign_stripe_webhook_payload(snap, WH_SECRET, timestamp=NOW)
        res_snap = verify_stripe_webhook_signature(snap, signed_snap["stripe_signature"], WH_SECRET, now_timestamp=NOW)
        self.assertTrue(res_snap["json_valid"])

    def test_audit_webhooks_money_guard_events_flag(self) -> None:
        client = _RecordingClient(
            responses={
                ("LIST", "/v1/webhook_endpoints"): [
                    {
                        "id": "we_soft_only",
                        "url": "https://app.example.com/api/stripe/webhook",
                        "status": "enabled",
                        "enabled_events": list(SOFT_LAND_WEBHOOK_EVENTS),
                    }
                ]
            }
        )
        default_out = audit_webhooks(client)
        self.assertEqual(default_out["warnings"], [])
        self.assertFalse(default_out["money_guard_coverage"]["has_active_money_guard_endpoint"])
        self.assertFalse(default_out["money_guard_coverage"]["enforced"])

        guarded_out = audit_webhooks(client, include_money_guard_events=True)
        self.assertTrue(guarded_out["money_guard_coverage"]["enforced"])
        self.assertEqual([w["kind"] for w in guarded_out["warnings"]], ["incomplete_money_guard_events"])
        self.assertEqual(sorted(guarded_out["warnings"][0]["missing_events"]), sorted(MONEY_GUARD_WEBHOOK_EVENTS))

        # With all money-guard events enabled, 0 warnings.
        client.responses[("LIST", "/v1/webhook_endpoints")][0]["enabled_events"] = list(SOFT_LAND_WEBHOOK_EVENTS) + list(
            MONEY_GUARD_WEBHOOK_EVENTS
        )
        clean_out = audit_webhooks(client, include_money_guard_events=True)
        self.assertEqual(clean_out["warnings"], [])
        self.assertTrue(clean_out["money_guard_coverage"]["has_active_money_guard_endpoint"])


# ---------------------------------------------------------------------------
# CS-09: Idempotency-Key validation, non-object JSON status, non-str IDs, signer strip
# ---------------------------------------------------------------------------
class DefensiveApiValidationTests(unittest.TestCase):
    def test_validate_idempotency_key_and_request_enforcement(self) -> None:
        self.assertEqual(validate_idempotency_key("  key-123  "), "key-123")
        self.assertIsNone(validate_idempotency_key(None))
        for bad in ("", "   ", "bad\r\nX-Injected: 1", "bad\x00key", "non_ascii_\u00fc", "a" * 256, 12345):
            with self.subTest(bad=bad), self.assertRaises(StripeError):
                validate_idempotency_key(bad)  # type: ignore[arg-type]

        client = StripeClient(TEST_KEY)
        with patch("legends_stripe.api.build_safe_opener", return_value=_FakeOpener(_FakeResponse(b'{"id":"cus_1"}'))):
            with self.assertRaises(StripeError):
                client.request("POST", "/v1/customers", {"email": "a@b.co"}, idempotency_key="bad\r\nheader")

    def test_non_object_json_preserves_http_status_and_validate_stripe_id_rejects_non_str(self) -> None:
        client = StripeClient(TEST_KEY)
        with patch("legends_stripe.api.build_safe_opener", return_value=_FakeOpener(_FakeResponse(b"[1,2,3]", status=200))):
            with self.assertRaises(StripeError) as ctx:
                client.request("GET", "/v1/balance")
        self.assertEqual(ctx.exception.status, 200)

        for bad_id in (12345, ["prod_1"], {"id": "prod_1"}):
            with self.subTest(bad_id=bad_id), self.assertRaises(StripeError):
                validate_stripe_id(bad_id)  # type: ignore[arg-type]

    def test_sign_stripe_webhook_payload_strips_and_validates_secret(self) -> None:
        payload = '{"id":"evt_1","type":"invoice.paid"}'
        s1 = sign_stripe_webhook_payload(payload, f"  {WH_SECRET}  ", timestamp=NOW)
        s2 = sign_stripe_webhook_payload(payload, WH_SECRET, timestamp=NOW)
        self.assertEqual(s1["stripe_signature"], s2["stripe_signature"])
        for bad in ("", "   ", None):
            with self.subTest(bad=bad), self.assertRaises(StripeError):
                sign_stripe_webhook_payload(payload, bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Release pin, version 0.2.1, and Stripe Tax OFF verification
# ---------------------------------------------------------------------------
class ReleaseVersionAndTaxOffTests(unittest.TestCase):
    def test_v021_version_endive_pin_and_stripe_tax_off(self) -> None:
        self.assertEqual(__version__, "0.2.1")
        self.assertEqual(DEFAULT_STRIPE_API_VERSION, "2026-12-16.endive")

        root = Path(__file__).resolve().parents[1]
        routes = json.loads((root / "routes.json").read_text(encoding="utf-8"))
        self.assertEqual(routes["version"], "0.2.1")
        self.assertEqual(routes["default_stripe_api_version"], "2026-12-16.endive")
        self.assertEqual(routes["stripe_cli_reference_version"], "1.57.0")

        pack = json.loads((root / "knowledge" / "stripe" / "pack.json").read_text(encoding="utf-8"))
        self.assertEqual(pack["version"], "0.2.1")

        # Verify Stripe Tax OFF invariant: zero automatic_tax / tax_behavior / tax_code references in package code.
        tax_re = re.compile(r"automatic_tax|tax_behavior|tax_code", re.IGNORECASE)
        for py_file in (root / "legends_stripe").rglob("*.py"):
            text = py_file.read_text(encoding="utf-8")
            self.assertIsNone(tax_re.search(text), f"Unexpected Stripe Tax reference in {py_file.name}")

        # CLI doctor offline check
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = cli_main(["doctor", "--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["version"], "0.2.1")
        self.assertEqual(doc["api_version"]["effective"], "2026-12-16.endive")


if __name__ == "__main__":
    unittest.main()
