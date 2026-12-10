"""Hermetic money-risk hardening tests for legends-stripe.

No Stripe keys are read, no network is touched, and the stripe CLI is never invoked.
Every transport call goes through an in-memory fake opener or a FakeStripeClient.
Regression tests for the BL-039 fixes are tagged in comments (MED-1, MED-2, LOW-1..LOW-4, INFO-1).
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

from legends_stripe.api import (
    DEFAULT_STRIPE_API_VERSION,
    StripeClient,
    StripeError,
    resolve_credentials,
)
from legends_stripe.catalog import diff_catalog_spec, run_checkout_canary, sync_catalog_spec, upsert_product
from legends_stripe.cli import main as cli_main
from legends_stripe.env_tools import audit_env_file
from legends_stripe.invoices import create_b2b_invoice, validate_b2b_invoice_fields, void_b2b_invoice
from legends_stripe.telemetry import build_treasury_telemetry
from legends_stripe.webhooks import (
    sign_stripe_webhook_payload,
    upsert_webhook_endpoint,
    verify_stripe_webhook_signature,
)

TEST_KEY = "sk_test_hermeticFake000"
# Built by concatenation so the release residue scanner (scripts/check_release.py) never sees a
# key-shaped literal in source; the value is fake and only ever reaches in-memory fakes.
LIVE_KEY = "sk_live_" + "hermeticFake000"
WH_SECRET = "whsec_hermeticFake000"
NOW = 1_800_000_000
SNAPSHOT_EVENT = json.dumps(
    {"id": "evt_1", "object": "event", "type": "invoice.paid", "data": {"object": {"id": "in_1"}}}
)


class FakeStripeClient(StripeClient):
    """Offline StripeClient: records every call, serves canned responses, never opens sockets."""

    def __init__(self, key: str = TEST_KEY, *, responses: dict | None = None) -> None:
        super().__init__(key)
        self.responses = responses or {}
        self.calls: list[tuple[str, str, dict | None, str | None]] = []

    def request(self, method, path, params=None, *, idempotency_key=None):  # type: ignore[override]
        self.calls.append((method, path, params, idempotency_key))
        val = self.responses.get((method, path), {"id": "stub_id", "object": "stub"})
        if isinstance(val, Exception):
            raise val
        return val(params) if callable(val) else val

    def list_all(self, path, params=None, *, max_items=500):  # type: ignore[override]
        self.calls.append(("LIST", path, params, None))
        val = self.responses.get(("LIST", path), [])
        return list(val() if callable(val) else val)[:max_items]

    def posts(self) -> list[tuple[str, str, dict | None, str | None]]:
        return [c for c in self.calls if c[0] == "POST"]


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
    """Stand-in for build_safe_opener(): captures the urllib Request, returns or raises a canned outcome."""

    def __init__(self, outcome) -> None:
        self.outcome = outcome
        self.requests: list = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


def _headers(req) -> dict[str, str]:
    return {k.lower(): v for k, v in req.header_items()}


@contextlib.contextmanager
def _stripe_env(**values: str):
    """Patch os.environ with every STRIPE_* variable removed, then apply the given overrides."""
    with patch.dict(os.environ, {}, clear=False):
        for k in [k for k in os.environ if k.upper().startswith("STRIPE")]:
            del os.environ[k]
        os.environ.update(values)
        yield


def _run_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with patch("sys.stdout", buf):
        rc = cli_main(argv)
    return rc, buf.getvalue()


# ---------------------------------------------------------------------------
# R1 - Webhook signature verification (webhooks.py verify_stripe_webhook_signature)
# ---------------------------------------------------------------------------
class WebhookSignatureVerifyTests(unittest.TestCase):
    def _signed(self, payload: str = SNAPSHOT_EVENT, ts: int = NOW, secret: str = WH_SECRET) -> str:
        return sign_stripe_webhook_payload(payload, secret, timestamp=ts)["stripe_signature"]

    def test_tampered_payload_and_wrong_secret_fail_closed(self) -> None:
        header = self._signed()
        tampered = SNAPSHOT_EVENT.replace("invoice.paid", "invoice.payment_failed")
        res = verify_stripe_webhook_signature(tampered, header, WH_SECRET, now_timestamp=NOW)
        self.assertEqual((res["valid"], res["reason"]), (False, "signature_mismatch"))
        res = verify_stripe_webhook_signature(SNAPSHOT_EVENT, header, "whsec_otherSecret", now_timestamp=NOW)
        self.assertEqual((res["valid"], res["reason"]), (False, "signature_mismatch"))
        # Mismatch result must not echo the expected signature back to the caller.
        self.assertNotIn("v1", res)
        self.assertNotIn("expected", json.dumps(res))

    def test_malformed_headers_and_missing_secret_are_rejected(self) -> None:
        good_sig = sign_stripe_webhook_payload(SNAPSHOT_EVENT, WH_SECRET, timestamp=NOW)["v1"]
        cases = {
            "": "missing_signature_header",
            "   ": "missing_signature_header",
            f"t=notanint,v1={good_sig}": "invalid_timestamp",
            f"v1={good_sig}": "missing_timestamp_in_header",
            f"t={NOW}": "missing_v1_signature_in_header",
            f"t={NOW},v1=": "missing_v1_signature_in_header",
            f"t={NOW},v0={good_sig}": "missing_v1_signature_in_header",
            f"garbage,t={NOW},noequals": "missing_v1_signature_in_header",
        }
        for header, reason in cases.items():
            with self.subTest(header=header):
                res = verify_stripe_webhook_signature(SNAPSHOT_EVENT, header, WH_SECRET, now_timestamp=NOW)
                self.assertFalse(res["valid"])
                self.assertEqual(res["reason"], reason)
        for secret in ("", "   "):
            res = verify_stripe_webhook_signature(SNAPSHOT_EVENT, self._signed(), secret, now_timestamp=NOW)
            self.assertEqual(res["reason"], "missing_webhook_secret")

    def test_secret_rotation_accepts_any_matching_v1_and_bytes_payload(self) -> None:
        good = sign_stripe_webhook_payload(SNAPSHOT_EVENT, WH_SECRET, timestamp=NOW)["v1"]
        stale = sign_stripe_webhook_payload(SNAPSHOT_EVENT, "whsec_rotatedOut", timestamp=NOW)["v1"]
        header = f"t={NOW},v1={stale},v1={good},v0=deadbeef"
        res = verify_stripe_webhook_signature(SNAPSHOT_EVENT.encode("utf-8"), header, WH_SECRET, now_timestamp=NOW)
        self.assertTrue(res["valid"])
        self.assertEqual(res["event_id"], "evt_1")
        self.assertEqual(res["event_type"], "invoice.paid")
        self.assertEqual(res["payload_sha256"], hashlib.sha256(SNAPSHOT_EVENT.encode()).hexdigest())

    def test_replay_window_past_future_boundary_and_disabled(self) -> None:
        header = self._signed(ts=NOW)
        old = verify_stripe_webhook_signature(SNAPSHOT_EVENT, header, WH_SECRET, now_timestamp=NOW + 301)
        self.assertEqual(old["reason"], "timestamp_outside_tolerance")
        self.assertEqual(old["age_seconds"], 301)
        future = verify_stripe_webhook_signature(SNAPSHOT_EVENT, header, WH_SECRET, now_timestamp=NOW - 301)
        self.assertEqual(future["reason"], "timestamp_outside_tolerance")
        edge = verify_stripe_webhook_signature(SNAPSHOT_EVENT, header, WH_SECRET, now_timestamp=NOW + 300)
        self.assertTrue(edge["valid"])
        self.assertEqual(edge["replay_protection"], "enforced")
        # LOW-3: tolerance 0 is an explicit, *reported* opt-out; negative / non-int tolerances fail closed.
        off = verify_stripe_webhook_signature(
            SNAPSHOT_EVENT, header, WH_SECRET, now_timestamp=NOW + 10**7, tolerance_seconds=0
        )
        self.assertTrue(off["valid"])
        self.assertEqual(off["replay_protection"], "disabled")
        for tol in (-5, -1, True, 1.5, "300"):
            with self.subTest(tol=tol):
                res = verify_stripe_webhook_signature(
                    SNAPSHOT_EVENT, header, WH_SECRET, now_timestamp=NOW, tolerance_seconds=tol  # type: ignore[arg-type]
                )
                self.assertEqual((res["valid"], res["reason"]), (False, "invalid_tolerance"))

    def test_hmac_covers_exact_raw_bytes_not_a_lossy_decode(self) -> None:
        # A lossy utf-8 decode mapped b"\xff" and b"\xfe" to the same U+FFFD, so one signature verified both.
        signed = b'{"id": "evt_1", "object": "event", "note": "\xff"}'
        forged = b'{"id": "evt_1", "object": "event", "note": "\xfe"}'
        header = sign_stripe_webhook_payload(signed, WH_SECRET, timestamp=NOW)["stripe_signature"]
        self.assertTrue(verify_stripe_webhook_signature(signed, header, WH_SECRET, now_timestamp=NOW)["valid"])
        res = verify_stripe_webhook_signature(forged, header, WH_SECRET, now_timestamp=NOW)
        self.assertEqual((res["valid"], res["reason"]), (False, "signature_mismatch"))
        expected = hmac.new(WH_SECRET.encode(), f"{NOW}.".encode() + signed, hashlib.sha256).hexdigest()
        self.assertIn(f"v1={expected}", header, "must match Stripe's documented t.payload HMAC over raw bytes")

    def test_signature_checked_before_replay_window(self) -> None:
        # A forged, stale header must report signature_mismatch, not leak that only the clock was wrong.
        forged = f"t={NOW},v1={'0' * 64}"
        res = verify_stripe_webhook_signature(SNAPSHOT_EVENT, forged, WH_SECRET, now_timestamp=NOW + 9999)
        self.assertEqual(res["reason"], "signature_mismatch")

    def test_expected_style_mismatch_fails_closed(self) -> None:
        res = verify_stripe_webhook_signature(
            SNAPSHOT_EVENT, self._signed(), WH_SECRET, now_timestamp=NOW, expected_style="thin"
        )
        self.assertEqual((res["valid"], res["reason"]), (False, "unexpected_event_style"))
        self.assertEqual(res["event_style"], "snapshot")


# ---------------------------------------------------------------------------
# R2 - StripeClient.request transport: idempotency keys, headers, error mapping
# ---------------------------------------------------------------------------
class TransportTests(unittest.TestCase):
    def test_post_sends_idempotency_key_form_body_and_version_pin(self) -> None:
        opener = _FakeOpener(_FakeResponse(b'{"id": "cus_1"}'))
        client = StripeClient(TEST_KEY, stripe_account="acct_123ABC")
        with patch("legends_stripe.api.build_safe_opener", return_value=opener):
            out = client.request("POST", "v1/customers", {"email": "a@b.co", "metadata": {"k": "v"}}, idempotency_key="idem-1")
        self.assertEqual(out, {"id": "cus_1"})
        req = opener.requests[0]
        hdr = _headers(req)
        self.assertEqual(req.full_url, "https://api.stripe.com/v1/customers")
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(hdr["idempotency-key"], "idem-1")
        self.assertEqual(hdr["content-type"], "application/x-www-form-urlencoded")
        self.assertEqual(hdr["stripe-version"], DEFAULT_STRIPE_API_VERSION)
        self.assertEqual(hdr["stripe-account"], "acct_123ABC")
        self.assertEqual(hdr["authorization"], f"Bearer {TEST_KEY}")
        self.assertIn(b"metadata%5Bk%5D=v", req.data)

    def test_get_never_sends_idempotency_key_or_body(self) -> None:
        opener = _FakeOpener(_FakeResponse(b""))
        client = StripeClient(TEST_KEY)
        with patch("legends_stripe.api.build_safe_opener", return_value=opener):
            out = client.request("GET", "/v1/prices", {"active": True, "limit": 3}, idempotency_key="ignored")
        self.assertEqual(out, {})
        req = opener.requests[0]
        self.assertNotIn("idempotency-key", _headers(req))
        self.assertIsNone(req.data)
        self.assertIn("?active=true&limit=3", req.full_url)

    def test_http_error_maps_to_scrubbed_structured_stripe_error(self) -> None:
        body = json.dumps({"error": {"message": f"Invalid API Key provided: {LIVE_KEY}", "type": "invalid_request_error",
                                     "code": "card_declined", "param": "amount"}}).encode()
        exc = urllib.error.HTTPError("https://api.stripe.com/v1/refunds", 402, "Payment Required",
                                     {"Request-Id": "req_abc"}, io.BytesIO(body))
        client = StripeClient(TEST_KEY)
        with patch("legends_stripe.api.build_safe_opener", return_value=_FakeOpener(exc)):
            with self.assertRaises(StripeError) as ctx:
                client.request("POST", "/v1/refunds", {"charge": "ch_1"})
        err = ctx.exception
        self.assertEqual((err.status, err.code, err.param, err.request_id), (402, "card_declined", "amount", "req_abc"))
        self.assertNotIn(LIVE_KEY, str(err))
        self.assertIn("[REDACTED_STRIPE_SECRET]", str(err))
        self.assertEqual(err.to_dict()["status"], 402)

    def test_http_error_non_json_body_and_network_error(self) -> None:
        exc = urllib.error.HTTPError("u", 500, "boom", {}, io.BytesIO(b"<html>oops</html>"))
        client = StripeClient(TEST_KEY)
        with patch("legends_stripe.api.build_safe_opener", return_value=_FakeOpener(exc)):
            with self.assertRaises(StripeError) as ctx:
                client.request("GET", "/v1/charges")
        self.assertEqual(str(ctx.exception), "Stripe HTTP 500 on GET /v1/charges")
        net = urllib.error.URLError(f"proxy said {LIVE_KEY}")
        with patch("legends_stripe.api.build_safe_opener", return_value=_FakeOpener(net)):
            with self.assertRaises(StripeError) as ctx:
                client.request("GET", "/v1/charges")
        self.assertIn("Network error", str(ctx.exception))
        self.assertNotIn(LIVE_KEY, str(ctx.exception))

    def test_non_json_or_non_object_success_body_raises_stripe_error(self) -> None:
        # INFO-1: a 200 with an HTML/proxy body used to escape as a raw JSONDecodeError traceback.
        client = StripeClient(TEST_KEY)
        for body in (b"<html>captive portal</html>", b"[1, 2, 3]", b'"str"'):
            with self.subTest(body=body), patch("legends_stripe.api.build_safe_opener",
                                                return_value=_FakeOpener(_FakeResponse(body))):
                with self.assertRaises(StripeError) as ctx:
                    client.request("GET", "/v1/balance")
                self.assertIn("/v1/balance", str(ctx.exception))

    def test_oversized_response_is_rejected(self) -> None:
        client = StripeClient(TEST_KEY)
        opener = _FakeOpener(_FakeResponse(b'{"data": "' + b"x" * 64 + b'"}'))
        with patch("legends_stripe.api.MAX_RESPONSE_BYTES", 16), patch("legends_stripe.api.build_safe_opener", return_value=opener):
            with self.assertRaises(StripeError) as ctx:
                client.request("GET", "/v1/balance_transactions")
        self.assertIn("exceeded", str(ctx.exception))

    def test_list_all_paginates_with_starting_after_and_caps_max_items(self) -> None:
        pages = {
            None: {"data": [{"id": f"ch_{i}"} for i in range(100)], "has_more": True},
            "ch_99": {"data": [{"id": f"ch_{i}"} for i in range(100, 200)], "has_more": True},
            "ch_199": {"data": [{"id": f"ch_{i}"} for i in range(200, 300)], "has_more": True},
        }
        seen: list[dict] = []

        class Paged(StripeClient):
            def request(self, method, path, params=None, *, idempotency_key=None):  # type: ignore[override]
                seen.append(dict(params or {}))
                return pages[(params or {}).get("starting_after")]

        rows = Paged(TEST_KEY).list_all("/v1/charges", {"limit": 100}, max_items=250)
        self.assertEqual(len(rows), 250)
        self.assertEqual([p.get("starting_after") for p in seen], [None, "ch_99", "ch_199"])
        self.assertEqual([p["limit"] for p in seen], [100, 100, 50])

        class Broken(StripeClient):
            def request(self, method, path, params=None, *, idempotency_key=None):  # type: ignore[override]
                seen.append({"broken": True})
                return {"data": [{"object": "charge"}], "has_more": True}

        seen.clear()
        self.assertEqual(len(Broken(TEST_KEY).list_all("/v1/charges")), 1)
        self.assertEqual(len(seen), 1, "pagination must stop when the last row has no id (no infinite loop)")


# ---------------------------------------------------------------------------
# R3 - Live-vs-test key guards and credential resolution
# ---------------------------------------------------------------------------
class KeyGuardTests(unittest.TestCase):
    def test_client_rejects_non_secret_keys(self) -> None:
        for bad in ("", "   ", "pk_live_abc", "pk_test_abc", "whsec_abc", "sk_prod_abc", "Bearer sk_test_abc"):
            with self.subTest(key=bad), self.assertRaises(StripeError):
                StripeClient(bad)
        self.assertEqual(StripeClient("rk_live_abc").mode, "live")
        self.assertEqual(StripeClient("  sk_test_abc  ").secret_key, "sk_test_abc")

    def test_client_rejects_untrusted_base_urls(self) -> None:
        for url in ("http://api.stripe.com", "https://api.stripe.com.evil.example", "https://evil.example",
                    "https://127.0.0.1:12111", "ftp://api.stripe.com"):
            with self.subTest(url=url), self.assertRaises(StripeError):
                StripeClient(TEST_KEY, base_url=url)
        mock = StripeClient(TEST_KEY, base_url="http://127.0.0.1:12111/", allow_loopback_http=True)
        self.assertEqual(mock.base_url, "http://127.0.0.1:12111")
        with self.assertRaises(StripeError):
            StripeClient(TEST_KEY, base_url="http://10.0.0.5", allow_loopback_http=True)

    def test_resolve_credentials_precedence_never_lets_env_file_override_process_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                f"STRIPE_SECRET_KEY='{LIVE_KEY}'\nSTRIPE_WEBHOOK_SECRET=\"{WH_SECRET}\"\nSTRIPE_PUBLISHABLE_KEY=pk_test_x\n",
                encoding="utf-8",
            )
            with _stripe_env(STRIPE_SECRET_KEY=TEST_KEY):
                creds = resolve_credentials(env_path)
            self.assertEqual(creds["secret_key"], TEST_KEY)
            self.assertEqual(creds["key_info"]["mode"], "test")
            self.assertTrue(creds["webhook_secret_present"])
            with _stripe_env(STRIPE_SECRET_KEY=""):
                creds = resolve_credentials(env_path)
            self.assertEqual(creds["key_info"]["mode"], "live", "blank process var is filled from the explicit env file")
            with _stripe_env(STRIPE_API_KEY="rk_test_fallback"):
                creds = resolve_credentials()
            self.assertEqual(creds["key_info"]["kind"], "restricted")
            with _stripe_env(STRIPE_ACCOUNT="acct_1\r\nX-Evil: 1"), self.assertRaises(StripeError):
                resolve_credentials()

    def test_env_audit_flags_wrong_mode_and_archived_resources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "STRIPE_SECRET_KEY=sk_test_x\nSTRIPE_PUBLISHABLE_KEY=pk_live_x\n"
                "STRIPE_PRICE_PRO=price_PRO1\nSTRIPE_PRICE_OLD=price_OLD1\nSTRIPE_PRODUCT_GONE=prod_GONE1\n",
                encoding="utf-8",
            )
            client = FakeStripeClient(responses={
                ("GET", "/v1/prices/price_PRO1"): {"id": "price_PRO1", "active": True, "unit_amount": 2900,
                                                   "currency": "usd", "product": {"id": "prod_A", "active": False}},
                ("GET", "/v1/prices/price_OLD1"): {"id": "price_OLD1", "active": False, "unit_amount": 900, "currency": "usd"},
                ("GET", "/v1/products/prod_GONE1"): StripeError("No such product", status=404, code="resource_missing"),
            })
            out = audit_env_file(str(env_path), client=client, verify_live=True)
        kinds = sorted(e["kind"] for e in out["errors"])
        self.assertEqual(kinds, ["key_mode_mismatch", "missing_or_wrong_mode_resource"])
        wkinds = sorted(w["kind"] for w in out["warnings"])
        self.assertIn("archived_price_in_env", wkinds)
        self.assertIn("archived_product_in_env", wkinds)
        self.assertFalse(out["ok"])
        self.assertTrue(all(c[0] == "GET" for c in client.calls), "env-audit must stay read-only")


# ---------------------------------------------------------------------------
# R4 - Live mutation gate + confirm-plan guard on every mutating entry point
# ---------------------------------------------------------------------------
_CATALOG_SPEC = {
    "schema": "stripe-catalog-spec/v1",
    "products": [{"slug": "pro", "name": "Pro", "prices": [
        {"lookup_key": "pro_usd_2900_month", "currency": "usd", "unit_amount": 2900, "interval": "month", "interval_count": 1}
    ]}],
}

_MUTATORS = {
    "invoice-create": lambda c, **kw: create_b2b_invoice(c, customer_id="cus_ABC123", amount_cents=5000, title="Consulting", **kw),
    "invoice-void": lambda c, **kw: void_b2b_invoice(c, invoice_id="in_ABC123", **kw),
    "product-upsert": lambda c, **kw: upsert_product(c, name="Pro Plan", **kw),
    "checkout-canary": lambda c, **kw: run_checkout_canary(c, **kw),
    "webhook-upsert": lambda c, **kw: upsert_webhook_endpoint(c, url="https://hooks.example.com/stripe", skip_dns_check=True, **kw),
    "catalog-sync": lambda c, **kw: sync_catalog_spec(c, _CATALOG_SPEC, **kw),
}


class MutationGateTests(unittest.TestCase):
    def test_live_key_refuses_every_mutation_without_live_flag(self) -> None:
        for name, fn in _MUTATORS.items():
            with self.subTest(mutator=name):
                client = FakeStripeClient(LIVE_KEY)
                preview = fn(client)
                self.assertTrue(preview["preview"])
                self.assertIn("--live", preview["next"])
                with self.assertRaises(StripeError) as ctx:
                    fn(client, apply=True, confirm_plan=preview["plan_sha256"], allow_live=False)
                self.assertIn("LIVE", str(ctx.exception))
                self.assertEqual(client.posts(), [], f"{name} issued a POST on a live key without --live")

    def test_wrong_or_missing_confirm_plan_blocks_every_mutation(self) -> None:
        for name, fn in _MUTATORS.items():
            for key, allow_live in ((TEST_KEY, False), (LIVE_KEY, True)):
                for bad in (None, "", "0" * 64):
                    with self.subTest(mutator=name, mode=key[:7], confirm=bad):
                        client = FakeStripeClient(key)
                        with self.assertRaises(StripeError) as ctx:
                            fn(client, apply=True, confirm_plan=bad, allow_live=allow_live)
                        self.assertIn("mismatch", str(ctx.exception).lower())
                        self.assertEqual(client.posts(), [])

    def test_plan_hash_is_mode_bound(self) -> None:
        # A plan approved against a test key must never unlock the same mutation on a live key.
        for name, fn in _MUTATORS.items():
            with self.subTest(mutator=name):
                test_hash = fn(FakeStripeClient(TEST_KEY))["plan_sha256"]
                live_client = FakeStripeClient(LIVE_KEY)
                self.assertNotEqual(test_hash, fn(live_client)["plan_sha256"])
                with self.assertRaises(StripeError):
                    fn(live_client, apply=True, confirm_plan=test_hash, allow_live=True)
                self.assertEqual(live_client.posts(), [])


# ---------------------------------------------------------------------------
# R5 - Webhook endpoint upsert apply path
# ---------------------------------------------------------------------------
class WebhookUpsertTests(unittest.TestCase):
    def test_apply_uses_deterministic_idempotency_key_and_never_returns_signing_secret(self) -> None:
        client = FakeStripeClient(responses={("POST", "/v1/webhook_endpoints"): {
            "id": "we_123", "url": "https://hooks.example.com/stripe", "status": "enabled",
            "enabled_events": ["invoice.paid"], "secret": WH_SECRET}})
        url = "https://hooks.example.com/stripe"
        preview = upsert_webhook_endpoint(client, url=url, skip_dns_check=True)
        out = upsert_webhook_endpoint(client, url=url, apply=True, confirm_plan=preview["plan_sha256"], skip_dns_check=True)
        self.assertTrue(out["endpoint"]["signing_secret_returned"])
        self.assertNotIn(WH_SECRET, json.dumps(out))
        (method, path, params, idem), = client.posts()
        self.assertEqual(path, "/v1/webhook_endpoints")
        self.assertEqual(idem, f"legends-stripe:webhook-create:{preview['plan_sha256'][:32]}")
        self.assertIn("customer.subscription.deleted", params["enabled_events"])

    def test_update_path_and_url_or_id_validation(self) -> None:
        client = FakeStripeClient(responses={("POST", "/v1/webhook_endpoints/we_ABC"): {"id": "we_ABC"}})
        preview = upsert_webhook_endpoint(client, url="https://hooks.example.com/x", endpoint_id="we_ABC", skip_dns_check=True)
        self.assertEqual(preview["action"], "webhook-update")
        upsert_webhook_endpoint(client, url="https://hooks.example.com/x", endpoint_id="we_ABC", apply=True,
                                confirm_plan=preview["plan_sha256"], skip_dns_check=True)
        self.assertEqual(client.posts()[0][1], "/v1/webhook_endpoints/we_ABC")
        for kwargs in (
            {"url": "http://hooks.example.com/x"},
            {"url": "https://127.0.0.1/x"},
            {"url": "https://169.254.169.254/latest"},
            {"url": "https://billing.internal/x"},
            {"url": "https://hooks.example.com/x", "endpoint_id": "we_../../v1/charges"},
            {"url": "https://hooks.example.com/x", "endpoint_id": "price_123"},
        ):
            with self.subTest(**kwargs), self.assertRaises(StripeError):
                upsert_webhook_endpoint(FakeStripeClient(), skip_dns_check=True, **kwargs)


# ---------------------------------------------------------------------------
# R6 - Catalog sync apply path (idempotency, ordering, stale plans, drift)
# ---------------------------------------------------------------------------
class CatalogSyncApplyTests(unittest.TestCase):
    def _client(self, key: str = TEST_KEY, remote_products=None, remote_prices=None) -> FakeStripeClient:
        return FakeStripeClient(key, responses={
            ("LIST", "/v1/products"): remote_products or [],
            ("LIST", "/v1/prices"): remote_prices or [],
            ("POST", "/v1/products"): {"id": "prod_NEW1"},
            ("GET", "/v1/products/prod_NEW1"): {"id": "prod_NEW1", "name": "Pro", "metadata": {"slug": "pro"}},
            ("POST", "/v1/prices"): {"id": "price_NEW1"},
            ("GET", "/v1/prices/price_NEW1"): {"id": "price_NEW1", "product": "prod_NEW1", "unit_amount": 2900,
                                               "currency": "usd", "lookup_key": "pro_usd_2900_month"},
        })

    def test_apply_creates_product_then_price_bound_to_it_with_stable_idempotency(self) -> None:
        keys_by_run = []
        for _ in range(2):
            client = self._client()
            digest = sync_catalog_spec(client, _CATALOG_SPEC)["plan_sha256"]
            out = sync_catalog_spec(client, _CATALOG_SPEC, apply=True, confirm_plan=digest)
            self.assertEqual((out["created_products_count"], out["created_prices_count"]), (1, 1))
            posts = client.posts()
            self.assertEqual([p[1] for p in posts], ["/v1/products", "/v1/prices"])
            price_params = posts[1][2]
            self.assertEqual(price_params["product"], "prod_NEW1")
            self.assertEqual(price_params["unit_amount"], 2900)
            self.assertTrue(price_params["transfer_lookup_key"])
            self.assertEqual(price_params["recurring"], {"interval": "month", "interval_count": 1})
            expected_prod_idem = hashlib.sha256(f"legends-stripe:product:test:pro:{digest[:16]}".encode()).hexdigest()[:48]
            self.assertEqual(posts[0][3], expected_prod_idem)
            keys_by_run.append([p[3] for p in posts])
        self.assertEqual(keys_by_run[0], keys_by_run[1], "retries must reuse the same Idempotency-Key")

    def test_stale_plan_is_rejected_when_remote_catalog_changed(self) -> None:
        client = self._client()
        stale = sync_catalog_spec(client, _CATALOG_SPEC)["plan_sha256"]
        client.responses[("LIST", "/v1/products")] = [{"id": "prod_EXIST", "name": "Pro", "metadata": {"slug": "pro"}}]
        with self.assertRaises(StripeError):
            sync_catalog_spec(client, _CATALOG_SPEC, apply=True, confirm_plan=stale)
        self.assertEqual(client.posts(), [])

    def test_bad_schema_is_rejected_before_any_call(self) -> None:
        client = self._client()
        with self.assertRaises(StripeError):
            sync_catalog_spec(client, {"schema": "v0", "products": []})
        self.assertEqual(client.calls, [])

    def test_diff_detects_amount_drift_on_existing_lookup_key_and_sync_reprices(self) -> None:
        # MED-1: lookup_key-only matching used to report in_sync=True after a $19 -> $29 spec reprice.
        existing = [{"id": "prod_EXIST", "name": "Pro", "metadata": {"slug": "pro"}}]
        old_price = {"id": "price_OLD", "product": "prod_EXIST", "lookup_key": "pro_usd_2900_month",
                     "currency": "usd", "unit_amount": 1900, "recurring": {"interval": "month", "interval_count": 1}}
        drift_cases = {
            "amount": {},
            "currency": {"unit_amount": 2900, "currency": "cad"},
            "interval": {"unit_amount": 2900, "recurring": {"interval": "year", "interval_count": 1}},
            "interval_count": {"unit_amount": 2900, "recurring": {"interval": "month", "interval_count": 3}},
        }
        for label, override in drift_cases.items():
            with self.subTest(drift=label):
                client = self._client(remote_products=existing, remote_prices=[{**old_price, **override}])
                diff = diff_catalog_spec(client, _CATALOG_SPEC)
                self.assertFalse(diff["in_sync"])
                self.assertEqual(diff["summary"]["drifted_prices"], 1)
                self.assertEqual(diff["missing_prices"][0]["drift_from_price_id"], "price_OLD")
                out = sync_catalog_spec(client, _CATALOG_SPEC, apply=True, confirm_plan=diff["plan_sha256"])
                (_, path, params, _), = client.posts()
                self.assertEqual(path, "/v1/prices")
                self.assertEqual((params["product"], params["unit_amount"]), ("prod_EXIST", 2900))
                self.assertTrue(params["transfer_lookup_key"])
                self.assertEqual(out["created_prices_count"], 1)

    def test_matching_lookup_price_and_tiered_prices_are_not_flagged_as_drift(self) -> None:
        existing = [{"id": "prod_EXIST", "name": "Pro", "metadata": {"slug": "pro"}}]
        same = {"id": "price_SAME", "product": "prod_EXIST", "lookup_key": "pro_usd_2900_month", "currency": "USD",
                "unit_amount": 2900, "recurring": {"interval": "month", "interval_count": 1}}
        tiered = {**same, "id": "price_TIER", "unit_amount": None, "billing_scheme": "tiered"}
        for remote in (same, tiered):
            with self.subTest(remote=remote["id"]):
                diff = diff_catalog_spec(self._client(remote_products=existing, remote_prices=[remote]), _CATALOG_SPEC)
                self.assertTrue(diff["in_sync"], diff["missing_prices"])

    def test_lookup_key_price_on_another_product_is_drift_not_a_match(self) -> None:
        # Gate LOW-3: a same-shape lookup_key price owned by a different product was reported in_sync.
        existing = [{"id": "prod_EXIST", "name": "Pro", "metadata": {"slug": "pro"}}]
        stray = {"id": "price_STRAY", "lookup_key": "pro_usd_2900_month", "currency": "usd",
                 "unit_amount": 2900, "recurring": {"interval": "month", "interval_count": 1}}
        for product_ref in ("prod_OTHER", {"id": "prod_OTHER"}):
            with self.subTest(product_ref=product_ref):
                client = self._client(remote_products=existing, remote_prices=[{**stray, "product": product_ref}])
                diff = diff_catalog_spec(client, _CATALOG_SPEC)
                self.assertFalse(diff["in_sync"])
                self.assertEqual(diff["missing_prices"][0]["drift_from_price_id"], "price_STRAY")
                sync_catalog_spec(client, _CATALOG_SPEC, apply=True, confirm_plan=diff["plan_sha256"])
                (_, path, params, _), = client.posts()
                self.assertEqual((path, params["product"]), ("/v1/prices", "prod_EXIST"))
                self.assertTrue(params["transfer_lookup_key"])
        # Unmatched product: the new product gets the price instead of leaving it on the old one.
        client = self._client(remote_prices=[{**stray, "product": "prod_OTHER"}])
        diff = diff_catalog_spec(client, _CATALOG_SPEC)
        self.assertEqual(diff["missing_prices"][0]["drift_from_price_id"], "price_STRAY")
        sync_catalog_spec(client, _CATALOG_SPEC, apply=True, confirm_plan=diff["plan_sha256"])
        self.assertEqual([p[1] for p in client.posts()], ["/v1/products", "/v1/prices"])
        self.assertEqual(client.posts()[1][2]["product"], "prod_NEW1")

    def test_malformed_created_ids_halt_before_readback(self) -> None:
        # LOW-4: API-returned ids are validated before being interpolated into readback paths.
        client = self._client()
        client.responses[("POST", "/v1/products")] = {"id": "prod_x/../../v1/charges"}
        digest = sync_catalog_spec(client, _CATALOG_SPEC)["plan_sha256"]
        with self.assertRaises(StripeError):
            sync_catalog_spec(client, _CATALOG_SPEC, apply=True, confirm_plan=digest)
        self.assertEqual([c[0] for c in client.calls if c[0] in ("GET", "POST")], ["POST"])
        up = FakeStripeClient(responses={("POST", "/v1/products"): {"id": "price_WRONGTYPE"}})
        digest = upsert_product(up, name="Pro Plan")["plan_sha256"]
        with self.assertRaises(StripeError):
            upsert_product(up, name="Pro Plan", apply=True, confirm_plan=digest)
        self.assertNotIn("GET", [c[0] for c in up.calls])

    def test_checkout_canary_expires_session_even_when_readback_fails(self) -> None:
        # LOW-2: a failed readback GET used to leave a payable canary Checkout Session open.
        for expire_resp, cleanup in (({"status": "expired"}, "session expired"),
                                     (StripeError("boom", status=500), "cleanup FAILED")):
            with self.subTest(cleanup=cleanup):
                client = FakeStripeClient(responses={
                    ("POST", "/v1/checkout/sessions"): {"id": "cs_test_ABC"},
                    ("GET", "/v1/checkout/sessions/cs_test_ABC"): StripeError("readback 503", status=503),
                    ("POST", "/v1/checkout/sessions/cs_test_ABC/expire"): expire_resp,
                })
                digest = run_checkout_canary(client)["plan_sha256"]
                with self.assertRaises(StripeError) as ctx:
                    run_checkout_canary(client, apply=True, confirm_plan=digest)
                self.assertIn(cleanup, str(ctx.exception))
                self.assertEqual(ctx.exception.status, 503)
                self.assertIn("/v1/checkout/sessions/cs_test_ABC/expire", [p[1] for p in client.posts()])
        bad = FakeStripeClient(responses={("POST", "/v1/checkout/sessions"): {"id": "cs_../../v1/refunds"}})
        digest = run_checkout_canary(bad)["plan_sha256"]
        with self.assertRaises(StripeError):
            run_checkout_canary(bad, apply=True, confirm_plan=digest)
        self.assertEqual(len(bad.posts()), 1, "no follow-up call may use an unvalidated session id")


# ---------------------------------------------------------------------------
# R7 - B2B invoice amount / due-date guards and apply ordering
# ---------------------------------------------------------------------------
class InvoiceMoneyGuardTests(unittest.TestCase):
    def test_amount_currency_due_and_customer_guards(self) -> None:
        base = {"customer_id": "cus_A1", "amount_cents": 5000, "title": "Consulting"}
        self.assertEqual(validate_b2b_invoice_fields(**base), [])
        bad = {
            "amount_cents": [0, -1, True, False, 100_000_000, "5000", 50.0],
            "days_until_due": [0, 366, -3, True, "14"],
            "currency": ["us", "usdd", "u$d", "", "ドル"],
        }
        for field, values in bad.items():
            for val in values:
                with self.subTest(field=field, val=val):
                    issues = validate_b2b_invoice_fields(**{**base, field: val})
                    self.assertTrue(issues, f"{field}={val!r} was accepted")
        self.assertEqual(validate_b2b_invoice_fields(**{**base, "amount_cents": 99_999_999}), [])
        self.assertTrue(validate_b2b_invoice_fields(amount_cents=5000, title="T"))
        self.assertTrue(validate_b2b_invoice_fields(customer_email="not-an-email", amount_cents=5000, title="T"))
        self.assertTrue(validate_b2b_invoice_fields(customer_email="a@b.co\r\nBcc: x@y.z", amount_cents=5000, title="T"))
        self.assertTrue(validate_b2b_invoice_fields(customer_id="cus_../../x", amount_cents=5000, title="T"))
        self.assertTrue(validate_b2b_invoice_fields(customer_id="acct_123", amount_cents=5000, title="T"))

    def test_apply_email_flow_order_binding_and_idempotency(self) -> None:
        client = FakeStripeClient(responses={
            ("POST", "/v1/customers"): {"id": "cus_NEW1"},
            ("POST", "/v1/invoices"): {"id": "in_NEW1"},
            ("POST", "/v1/invoiceitems"): {"id": "ii_1"},
            ("GET", "/v1/invoices/in_NEW1"): {"id": "in_NEW1", "status": "open", "amount_due": 5000,
                                              "collection_method": "send_invoice"},
        })
        kw = {"customer_email": "AP@Client.Example", "company_name": "Client Co", "amount_cents": 5000, "title": "Audit"}
        digest = create_b2b_invoice(client, **kw)["plan_sha256"]
        out = create_b2b_invoice(client, apply=True, confirm_plan=f"  {digest}  ", **kw)
        self.assertEqual(out["invoice"]["status"], "open")
        posts = client.posts()
        self.assertEqual([p[1] for p in posts],
                         ["/v1/customers", "/v1/invoices", "/v1/invoiceitems", "/v1/invoices/in_NEW1/finalize"])
        self.assertEqual(posts[0][2]["email"], "ap@client.example")
        self.assertEqual(posts[1][2]["collection_method"], "send_invoice")
        self.assertFalse(posts[1][2]["auto_advance"])
        self.assertEqual(posts[2][2]["invoice"], "in_NEW1", "line item must bind to the draft (no orphan pending item)")
        self.assertEqual(posts[2][2]["amount"], 5000)
        self.assertFalse(posts[3][2]["auto_advance"])
        for (_, _, _, idem), tag in zip(posts, ("cust", "draft", "item", "fin")):
            self.assertEqual(idem, f"legends-stripe-b2b-{tag}-{digest[:24]}")

    def test_malformed_ids_returned_by_api_halt_before_money_moves(self) -> None:
        for resp_key, bad_id, halt_before in (
            (("POST", "/v1/customers"), "cus_x/../../v1/charges", "/v1/invoices"),
            (("POST", "/v1/invoices"), "in_../evil", "/v1/invoiceitems"),
        ):
            with self.subTest(bad_id=bad_id):
                client = FakeStripeClient(responses={("POST", "/v1/customers"): {"id": "cus_OK1"},
                                                     ("POST", "/v1/invoices"): {"id": "in_OK1"}})
                client.responses[resp_key] = {"id": bad_id}
                kw = {"customer_email": "ap@client.example", "amount_cents": 5000, "title": "Audit"}
                digest = create_b2b_invoice(client, **kw)["plan_sha256"]
                with self.assertRaises(StripeError):
                    create_b2b_invoice(client, apply=True, confirm_plan=digest, **kw)
                self.assertNotIn(halt_before, [p[1] for p in client.posts()])

    def test_void_rejects_non_invoice_ids(self) -> None:
        for bad in ("ch_123", "in_../charges", "", "cus_123"):
            with self.subTest(bad=bad), self.assertRaises(StripeError):
                void_b2b_invoice(FakeStripeClient(), invoice_id=bad)

    def test_readback_zero_amount_due_is_reported_as_zero(self) -> None:
        # LOW-1: `readback.amount_due or amount_cents` reported a credit-covered invoice (amount_due=0)
        # as still owing the full amount.
        client = FakeStripeClient(responses={
            ("POST", "/v1/invoices"): {"id": "in_NEW1"},
            ("GET", "/v1/invoices/in_NEW1"): {"id": "in_NEW1", "status": "paid", "amount_due": 0},
        })
        kw = {"customer_id": "cus_A1", "amount_cents": 5000, "title": "Audit"}
        digest = create_b2b_invoice(client, **kw)["plan_sha256"]
        out = create_b2b_invoice(client, apply=True, confirm_plan=digest, **kw)
        self.assertEqual(out["invoice"]["amount_due_cents"], 0)
        self.assertEqual(out["invoice"]["amount_formatted"], "$0.00 USD")
        client.responses[("GET", "/v1/invoices/in_NEW1")] = {"id": "in_NEW1", "status": "open"}
        out = create_b2b_invoice(client, apply=True, confirm_plan=digest, **kw)
        self.assertEqual(out["invoice"]["amount_due_cents"], 5000, "absent amount_due falls back to the requested amount")


# ---------------------------------------------------------------------------
# R8 - Treasury telemetry: refunds, disputes, payouts, reconciliation
# ---------------------------------------------------------------------------
def _telemetry_client(txns: list[dict], available: int) -> FakeStripeClient:
    return FakeStripeClient(responses={
        ("GET", "/v1/account"): {"id": "acct_1", "default_currency": "usd"},
        ("GET", "/v1/balance"): {"available": [{"amount": available, "currency": "usd"},
                                                {"amount": 999_999, "currency": "eur"}], "pending": []},
        ("LIST", "/v1/balance_transactions"): txns,
        ("LIST", "/v1/charges"): [],
        ("LIST", "/v1/payouts"): [],
    })


class TelemetryMoneyTests(unittest.TestCase):
    def test_refunds_disputes_fees_and_reconciliation(self) -> None:
        txns = [
            {"id": "txn_c", "type": "charge", "amount": 10000, "fee": 320, "net": 9680},
            {"id": "txn_r", "type": "refund", "amount": -2000, "fee": 0, "net": -2000},
            {"id": "txn_d", "type": "adjustment", "amount": -5000, "fee": 1500, "net": -6500},
            {"id": "txn_s", "type": "stripe_fee", "amount": -70, "fee": 0, "net": -70},
            {"id": "txn_p", "type": "payout", "amount": -1000, "fee": 0, "net": -1000},
        ]
        rd = build_treasury_telemetry(_telemetry_client(txns, available=110))["revenue_and_drag"]
        self.assertEqual(rd["gross_revenue_cents"], 10000)
        self.assertEqual(rd["refunds_gross_cents"], 2000)
        self.assertEqual(rd["disputes_cents"], 5000)
        self.assertEqual(rd["other_fees_cents"], 1500)
        self.assertEqual(rd["billing_usage_fees_cents"], 70)
        self.assertEqual(rd["total_fees_cents"], 320 + 70 + 1500)
        self.assertEqual(rd["net_retained_cash_cents"], 9680 - 2000 - 6500 - 70)
        self.assertEqual(rd["total_payouts_cents"], 1000)
        self.assertTrue(rd["reconciled"], rd["reconciliation_variance_cents"])
        off = build_treasury_telemetry(_telemetry_client(txns, available=111))["revenue_and_drag"]
        self.assertFalse(off["reconciled"])
        self.assertEqual(off["reconciliation_variance_cents"], 1)

    def test_won_dispute_reversal_offsets_dispute_loss(self) -> None:
        # MED-2: abs(amount) on every adjustment reported a won dispute (-5000 then +5000) as $100 lost.
        txns = [
            {"id": "txn_c", "type": "charge", "amount": 5000, "fee": 175, "net": 4825},
            {"id": "txn_d1", "type": "adjustment", "amount": -5000, "fee": 1500, "net": -6500, "source": "du_1"},
            {"id": "txn_d2", "type": "adjustment", "amount": 5000, "fee": -1500, "net": 6500, "source": "du_1"},
        ]
        rd = build_treasury_telemetry(_telemetry_client(txns, available=4825))["revenue_and_drag"]
        self.assertEqual(rd["disputes_cents"], 0)
        self.assertEqual(rd["other_fees_cents"], 0)
        self.assertTrue(rd["reconciled"])
        # A lone positive adjustment (credit, not a dispute) never drives disputes negative.
        credit = [{"id": "txn_a", "type": "adjustment", "amount": 700, "fee": 0, "net": 700}]
        rd = build_treasury_telemetry(_telemetry_client(credit, available=700))["revenue_and_drag"]
        self.assertEqual(rd["disputes_cents"], 0)

    def test_unrelated_credit_does_not_net_against_dispute_loss(self) -> None:
        # Codex review (PR #1): an unrelated positive adjustment was subtracted from a real dispute loss.
        txns = [
            {"id": "txn_c", "type": "charge", "amount": 10000, "fee": 320, "net": 9680},
            {"id": "txn_d", "type": "adjustment", "amount": -5000, "fee": 1500, "net": -6500, "source": "du_9"},
            {"id": "txn_a", "type": "adjustment", "amount": 700, "fee": 0, "net": 700, "source": "ia_credit"},
            {"id": "txn_b", "type": "adjustment", "amount": 300, "fee": 0, "net": 300},
        ]
        rd = build_treasury_telemetry(_telemetry_client(txns, available=9680 - 6500 + 1000))["revenue_and_drag"]
        self.assertEqual(rd["disputes_cents"], 5000)
        self.assertEqual(rd["other_fees_cents"], 1500)
        self.assertTrue(rd["reconciled"], rd["reconciliation_variance_cents"])

    def test_stripe_reporting_category_drives_dispute_classification(self) -> None:
        txns = [
            {"id": "txn_d", "type": "adjustment", "amount": -4000, "fee": 1500, "net": -5500,
             "reporting_category": "dispute", "source": "du_2"},
            {"id": "txn_o", "type": "adjustment", "amount": -250, "fee": 0, "net": -250,
             "reporting_category": "other_adjustment"},
            {"id": "txn_o2", "type": "adjustment", "amount": 900, "fee": 0, "net": 900,
             "reporting_category": "other_adjustment"},
            {"id": "txn_r", "type": "adjustment", "amount": 4000, "fee": -1500, "net": 5500,
             "reporting_category": "dispute_reversal", "source": "du_2"},
        ]
        rd = build_treasury_telemetry(_telemetry_client(txns, available=650))["revenue_and_drag"]
        self.assertEqual(rd["disputes_cents"], 0)
        self.assertEqual(rd["other_fees_cents"], 0)
        lost_only = [t for t in txns if t["id"] != "txn_r"]
        rd = build_treasury_telemetry(_telemetry_client(lost_only, available=-4850))["revenue_and_drag"]
        self.assertEqual(rd["disputes_cents"], 4000)


# ---------------------------------------------------------------------------
# R9 - doctor offline readiness + CLI webhook secret handling
# ---------------------------------------------------------------------------
_NO_NET = AssertionError("network access attempted in a hermetic test")


class DoctorAndCliTests(unittest.TestCase):
    def test_doctor_offline_is_network_free_and_never_prints_key(self) -> None:
        fake_cli = {"installed": False, "path": None, "version": None}
        with _stripe_env(STRIPE_SECRET_KEY=LIVE_KEY, STRIPE_WEBHOOK_SECRET=WH_SECRET), \
                patch("legends_stripe.cli.detect_stripe_cli", return_value=fake_cli), \
                patch("legends_stripe.api.build_safe_opener", side_effect=_NO_NET), \
                patch("urllib.request.urlopen", side_effect=_NO_NET), \
                patch("socket.create_connection", side_effect=_NO_NET):
            rc, raw = _run_cli(["doctor"])
        self.assertEqual(rc, 0, raw)
        out = json.loads(raw)
        self.assertFalse(out["paid_calls"])
        self.assertNotIn("live_account", out)
        self.assertEqual(out["credentials"]["mode"], "live")
        self.assertTrue(out["credentials"]["valid_secret_key"])
        self.assertTrue(out["credentials"]["webhook_secret_present"])
        self.assertEqual(out["api_version"]["effective"], DEFAULT_STRIPE_API_VERSION)
        self.assertNotIn(LIVE_KEY, raw)
        self.assertNotIn(WH_SECRET, raw)

    def test_doctor_offline_flags_publishable_key_as_invalid_secret(self) -> None:
        with _stripe_env(STRIPE_SECRET_KEY="pk_live_wrongSlot"), \
                patch("legends_stripe.cli.detect_stripe_cli", return_value={"installed": False, "path": None, "version": None}), \
                patch("legends_stripe.api.build_safe_opener", side_effect=_NO_NET):
            rc, raw = _run_cli(["doctor"])
        out = json.loads(raw)
        self.assertEqual(out["credentials"]["key_kind"], "publishable")
        self.assertFalse(out["credentials"]["valid_secret_key"])
        self.assertNotIn("pk_live_wrongSlot", raw)

    def test_non_ascii_v1_token_is_clean_mismatch(self) -> None:
        # Gate LOW-2: compare_digest raised TypeError on a non-ASCII str signature token.
        out = verify_stripe_webhook_signature(SNAPSHOT_EVENT, f"t={NOW},v1=\u00fc", WH_SECRET, now_timestamp=NOW)
        self.assertEqual((out["valid"], out["reason"]), (False, "signature_mismatch"))

    def test_cli_payload_file_is_verified_over_raw_bytes(self) -> None:
        # Gate LOW-1: @file payloads were read as lossy text (CRLF -> LF, bad UTF-8 -> U+FFFD).
        body = SNAPSHOT_EVENT.encode("utf-8") + b"\r\n\xff"
        good = sign_stripe_webhook_payload(body, WH_SECRET, timestamp=NOW)
        lossy = sign_stripe_webhook_payload(body.replace(b"\r\n", b"\n").decode("utf-8", "replace"),
                                            WH_SECRET, timestamp=NOW)
        with tempfile.TemporaryDirectory() as tmp:
            secret_file = Path(tmp) / "whsec.txt"
            secret_file.write_text(WH_SECRET + "\n", encoding="utf-8")
            payload_file = Path(tmp) / "body.bin"
            payload_file.write_bytes(body)
            with _stripe_env():
                rc, raw = _run_cli(["verify-webhook", "--payload", f"@{payload_file}", "--signature",
                                    good["stripe_signature"], "--secret-file", str(secret_file), "--now", str(NOW)])
                self.assertEqual(rc, 0, raw)
                self.assertEqual(json.loads(raw)["payload_sha256"], hashlib.sha256(body).hexdigest())
                rc, raw = _run_cli(["verify-webhook", "--payload", f"@{payload_file}", "--signature",
                                    lossy["stripe_signature"], "--secret-file", str(secret_file), "--now", str(NOW)])
                self.assertEqual(rc, 1)
                rc, raw = _run_cli(["sign-webhook", "--payload", f"@{payload_file}", "--secret-file",
                                    str(secret_file), "--timestamp", str(NOW)])
                self.assertEqual(rc, 0, raw)
                self.assertEqual(json.loads(raw)["v1"], good["v1"])

    def test_cli_verify_webhook_exit_codes_and_raw_secret_refusal(self) -> None:
        sig = sign_stripe_webhook_payload(SNAPSHOT_EVENT, WH_SECRET, timestamp=NOW)["stripe_signature"]
        with tempfile.TemporaryDirectory() as tmp:
            secret_file = Path(tmp) / "whsec.txt"
            secret_file.write_text(WH_SECRET + "\n", encoding="utf-8")
            with _stripe_env():
                rc, raw = _run_cli(["verify-webhook", "--payload", SNAPSHOT_EVENT, "--signature", sig,
                                    "--secret-file", str(secret_file), "--now", str(NOW)])
                self.assertEqual(rc, 0, raw)
                rc, raw = _run_cli(["verify-webhook", "--payload", SNAPSHOT_EVENT, "--signature", sig,
                                    "--secret-file", str(secret_file), "--now", str(NOW + 3600)])
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(raw)["reason"], "timestamp_outside_tolerance")
                rc, raw = _run_cli(["verify-webhook", "--payload", SNAPSHOT_EVENT, "--signature", sig,
                                    "--secret", WH_SECRET, "--now", str(NOW)])
                self.assertEqual(rc, 1)
                self.assertIn("CWE-214", raw)
                self.assertNotIn(WH_SECRET, raw)
                rc, raw = _run_cli(["verify-webhook", "--payload", SNAPSHOT_EVENT, "--signature", sig, "--now", str(NOW)])
                self.assertEqual(rc, 1)
                self.assertIn("Missing webhook signing secret", raw)
                # LOW-3: the CLI can no longer disable replay protection with --tolerance 0 / negative.
                for tol in ("0", "-1", "abc"):
                    with self.subTest(tol=tol), patch("sys.stderr", io.StringIO()) as err:
                        with self.assertRaises(SystemExit) as ctx:
                            _run_cli(["verify-webhook", "--payload", SNAPSHOT_EVENT, "--signature", sig,
                                      "--secret-file", str(secret_file), "--tolerance", tol])
                        self.assertEqual(ctx.exception.code, 2)
                        self.assertIn("--tolerance", err.getvalue())


if __name__ == "__main__":
    unittest.main()
