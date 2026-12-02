"""Unit and contract tests for legends-stripe."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from legends_stripe import __version__
from legends_stripe.api import (
    DEFAULT_STRIPE_API_VERSION,
    StripeClient,
    StripeError,
    _reject_symlink_chain,
    classify_key,
    encode_stripe_form,
    flatten_stripe_params,
    resolve_api_version,
    resolve_credentials,
    scrub_secrets,
    validate_api_version,
    validate_metadata,
    validate_price_fields,
    validate_product_fields,
    validate_public_https_host,
    validate_statement_descriptor,
    validate_stripe_account,
    validate_stripe_id,
)
from legends_stripe.blueprints import BLUEPRINTS, get_blueprint, list_blueprints
from legends_stripe.catalog import (
    audit_catalog,
    diff_catalog_spec,
    export_catalog_spec,
    generate_ladder_spec,
    run_checkout_canary,
    sync_catalog_spec,
    upsert_product,
)
from legends_stripe.cli import build_parser, main as cli_main
from legends_stripe.env_tools import audit_env_file, build_price_map
from legends_stripe.invoices import (
    MAX_INVOICE_CUSTOM_FIELDS,
    MAX_INVOICE_CUSTOM_FIELD_NAME_LEN,
    MAX_INVOICE_CUSTOM_FIELD_VALUE_LEN,
    create_b2b_invoice,
    parse_custom_field_specs,
    scan_invoice_radar,
    validate_b2b_invoice_fields,
    validate_invoice_custom_fields,
    void_b2b_invoice,
)
from legends_stripe.resources import (
    _safe_join,
    resolve as resolve_resources,
    status as resources_status,
)
from legends_stripe.subscriptions import scan_subscription_radar
from legends_stripe.telemetry import (
    STRIPE_BILLING_PAYG_FEE_PCT,
    STRIPE_CARD_STANDARD_FEE_PCT,
    STRIPE_CARD_STANDARD_FIXED_CENTS,
    STRIPE_INVOICING_PLUS_FEE_PCT,
    STRIPE_INVOICING_STARTER_FEE_PCT,
    build_treasury_telemetry,
    render_telemetry_markdown,
)
from legends_stripe.webhooks import (
    audit_webhooks,
    fetch_v2_event,
    inspect_webhook_event_payload,
    probe_unsigned_webhook_gate,
    sign_stripe_webhook_payload,
    upsert_webhook_endpoint,
    verify_stripe_webhook_signature,
)
from scripts.check_release import check as check_release


class FakeStripeClient(StripeClient):
    """Deterministic offline StripeClient stub for unit tests."""

    def __init__(self, key: str = "sk_test_fake1234567890", *, responses: dict | None = None) -> None:
        super().__init__(key)
        self.responses = responses or {}
        self.calls: list[tuple[str, str, dict | None, str | None]] = []

    def request(
        self,
        method: str,
        path: str,
        params: dict | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> dict:
        self.calls.append((method, path, params, idempotency_key))
        key = (method, path)
        if key in self.responses:
            val = self.responses[key]
            if isinstance(val, Exception):
                raise val
            if callable(val):
                return val(method, path, params, idempotency_key)
            return val
        if path in self.responses:
            val = self.responses[path]
            if isinstance(val, Exception):
                raise val
            if callable(val):
                return val(method, path, params, idempotency_key)
            return val
        return {"id": "stub_id", "object": "stub"}

    def list_all(self, path: str, params: dict | None = None, *, max_items: int = 500) -> list[dict]:
        self.calls.append(("LIST", path, params, None))
        val = self.responses.get(("LIST", path), self.responses.get(path, []))
        if callable(val):
            return val(params)
        return list(val)[:max_items]


class ApiAndEncodingTests(unittest.TestCase):
    def test_flatten_and_encode_stripe_form(self) -> None:
        payload = {
            "name": "Pro Plan",
            "active": True,
            "line_items": [{"price": "price_123", "quantity": 2}],
            "metadata": {"slug": "pro_plan", "tier": "1"},
        }
        pairs = flatten_stripe_params(payload)
        self.assertIn(("name", "Pro Plan"), pairs)
        self.assertIn(("active", "true"), pairs)
        self.assertIn(("line_items[0][price]", "price_123"), pairs)
        self.assertIn(("line_items[0][quantity]", "2"), pairs)
        self.assertIn(("metadata[slug]", "pro_plan"), pairs)
        encoded = encode_stripe_form(payload).decode("utf-8")
        self.assertIn("line_items%5B0%5D%5Bprice%5D=price_123", encoded)

    def test_key_classification_and_mutation_gates(self) -> None:
        self.assertEqual(classify_key("sk_test_123")["mode"], "test")
        self.assertTrue(classify_key("sk_test_123")["valid_secret"])
        self.assertEqual(classify_key("sk_live_123")["mode"], "live")
        self.assertFalse(classify_key("pk_live_123")["valid_secret"])
        self.assertEqual(classify_key("whsec_123")["kind"], "webhook_secret")

        live_client = FakeStripeClient("sk_live_fake123")
        with self.assertRaises(StripeError):
            live_client.require_mutation_gate(allow_live=False)
        live_client.require_mutation_gate(allow_live=True)

    def test_field_validators(self) -> None:
        self.assertEqual(validate_statement_descriptor("LEGENDS PRO"), [])
        self.assertTrue(validate_statement_descriptor("AB"))
        self.assertTrue(validate_statement_descriptor("A" * 25))
        self.assertTrue(validate_statement_descriptor("BAD*CHAR"))

        self.assertTrue(validate_product_fields(name="Valid", description="x" * 501))
        self.assertTrue(validate_metadata({f"k{i}": "v" for i in range(55)}))
        self.assertTrue(validate_price_fields(currency="usd", unit_amount=-5))

    def test_ssrf_id_and_secret_scrub_defenses(self) -> None:
        self.assertEqual(validate_stripe_id("price_123Abc", expected_prefix="price_"), "price_123Abc")
        with self.assertRaises(StripeError):
            validate_stripe_id("price_../../v1/charges", expected_prefix="price_")
        with self.assertRaises(StripeError):
            validate_public_https_host("127.0.0.1", resolve_dns=False)
        with self.assertRaises(StripeError):
            validate_public_https_host("169.254.169.254", resolve_dns=False)
        with self.assertRaises(StripeError):
            validate_public_https_host("192.168.1.10", resolve_dns=False)
        with self.assertRaises(StripeError):
            validate_public_https_host("localhost", resolve_dns=False)
        with self.assertRaises(StripeError):
            probe_unsigned_webhook_gate("http://example.com/webhook")
        with self.assertRaises(StripeError):
            probe_unsigned_webhook_gate("https://127.0.0.1/webhook")

        redacted = scrub_secrets("Failed with key sk_test_abc123456 and whsec_xyz987654")
        self.assertNotIn("sk_test_abc123456", redacted)
        self.assertNotIn("whsec_xyz987654", redacted)
        self.assertIn("[REDACTED_STRIPE_SECRET]", redacted)


class TelemetryTests(unittest.TestCase):
    def test_treasury_reconciliation_and_3ds_filtering(self) -> None:
        client = FakeStripeClient(
            responses={
                "/v1/account": {
                    "id": "acct_1Test123",
                    "default_currency": "usd",
                    "charges_enabled": True,
                    "payouts_enabled": True,
                    "business_profile": {"name": "Test SaaS LLC"},
                    "settings": {"payouts": {"schedule": {"interval": "manual", "delay_days": 2}}},
                },
                "/v1/balance": {
                    "available": [{"amount": 18000, "currency": "usd"}],
                    "pending": [{"amount": 941, "currency": "usd"}],
                },
                "/v1/balance_transactions": [
                    {"id": "txn_1", "type": "charge", "amount": 20000, "fee": 610, "net": 19390},
                    {"id": "txn_2", "type": "charge", "amount": 1000, "fee": 59, "net": 941},
                    {"id": "txn_3", "type": "stripe_fee", "amount": -140, "fee": 0, "net": -140},
                    {"id": "txn_4", "type": "payout", "amount": -1250, "fee": 0, "net": -1250},
                ],
                "/v1/charges": [
                    {
                        "id": "ch_1",
                        "paid": True,
                        "status": "succeeded",
                        "amount": 20000,
                        "balance_transaction": "txn_1",
                        "created": 1762300000,
                        "description": "Subscription creation",
                        "billing_details": {"name": "Alice Smith", "email": "alice@example.com"},
                        "refunded": False,
                    },
                    {
                        "id": "ch_2",
                        "paid": True,
                        "status": "succeeded",
                        "amount": 1000,
                        "balance_transaction": "txn_2",
                        "created": 1762300100,
                        "description": "Auto-Recharge for Sub-Account - Client Wallet",
                        "billing_details": {"name": "Bob Jones", "email": "bob@example.com"},
                        "refunded": False,
                    },
                    {
                        "id": "ch_3ds",
                        "paid": True,
                        "status": "succeeded",
                        "amount": 100,
                        "balance_transaction": None,
                        "created": 1762300200,
                        "description": "Add new card: 3DS verification",
                        "billing_details": {"name": "Bob Jones", "email": "bob@example.com"},
                        "refunded": True,
                    },
                ],
                "/v1/payouts": [{"id": "po_1", "amount": 1250, "status": "paid"}],
            }
        )
        report = build_treasury_telemetry(client, redact_pii=True)
        rev = report["revenue_and_drag"]
        self.assertTrue(rev["reconciled"])
        self.assertEqual(rev["reconciliation_variance_cents"], 0)
        self.assertEqual(rev["gross_revenue_cents"], 21000)
        self.assertEqual(rev["card_processing_fees_cents"], 669)
        self.assertEqual(rev["billing_usage_fees_cents"], 140)
        self.assertEqual(rev["total_fees_cents"], 809)
        self.assertEqual(rev["verified_charges_count"], 2)
        self.assertEqual(rev["card_verifications_3ds_count"], 1)
        self.assertIn("subscription", report["revenue_streams"])
        self.assertIn("wallet_auto_recharge", report["revenue_streams"])

        md = render_telemetry_markdown(report)
        self.assertNotIn("\u2014", md)
        self.assertNotIn("alice@example.com", md)
        self.assertIn("a***@example.com", md)


class EnvToolsTests(unittest.TestCase):
    def test_env_audit_detects_mode_mismatch_empty_vars_and_live_prices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "\n".join(
                    [
                        "STRIPE_SECRET_KEY=sk_test_1234567890",
                        "STRIPE_PUBLISHABLE_KEY=pk_live_1234567890",
                        "STRIPE_WEBHOOK_SECRET=whsec_1234567890",
                        "NEXT_PUBLIC_STRIPE_PRICE_PRO=price_1TestActive",
                        "NEXT_PUBLIC_STRIPE_PRICE_EMPTY=",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            client = FakeStripeClient(
                "sk_test_1234567890",
                responses={
                    "/v1/prices/price_1TestActive": {
                        "id": "price_1TestActive",
                        "active": True,
                        "unit_amount": 4900,
                        "currency": "usd",
                        "recurring": {"interval": "month"},
                        "livemode": False,
                        "product": {"id": "prod_1Test", "name": "Pro Plan", "active": True},
                    }
                },
            )
            audit = audit_env_file(str(env_path), client=client, verify_live=True)
            self.assertFalse(audit["ok"])
            self.assertEqual(audit["summary"]["empty_stripe_vars_count"], 1)
            error_kinds = [e["kind"] for e in audit["errors"]]
            self.assertIn("key_mode_mismatch", error_kinds)
            self.assertEqual(audit["referenced_ids"][0]["formatted_amount"], "$49.00 USD")

    def test_price_map_formats(self) -> None:
        client = FakeStripeClient(
            responses={
                "/v1/products": [{"id": "prod_1", "name": "Starter Tier", "active": True}],
                "/v1/prices": [
                    {
                        "id": "price_1StarterMo",
                        "product": "prod_1",
                        "unit_amount": 1900,
                        "currency": "usd",
                        "recurring": {"interval": "month"},
                        "lookup_key": "starter_monthly",
                        "active": True,
                    }
                ],
            }
        )
        pmap = build_price_map(client)
        self.assertEqual(pmap["count"], 1)
        self.assertIn("STRIPE_PRICE_STARTER_MONTHLY=price_1StarterMo", pmap["dotenv"])
        self.assertIn('"starter_monthly": "price_1StarterMo"', pmap["typescript"])


class CatalogAndCascadingArchiveTests(unittest.TestCase):
    def test_ladder_diff_sync_and_cascading_archive(self) -> None:
        spec = generate_ladder_spec(
            prefix="Test Ladder",
            amounts_usd=[10, 20],
            intervals=["month"],
            currency="usd",
            statement_descriptor="TEST LADDER",
        )
        self.assertEqual(spec["product_count"], 2)
        self.assertEqual(spec["price_count"], 2)

        client = FakeStripeClient(
            responses={
                "/v1/products": [],
                "/v1/prices": [{"id": "price_child_1", "product": "prod_existing", "active": True}],
                ("POST", "/v1/prices/price_child_1"): {"id": "price_child_1", "active": False},
                ("POST", "/v1/products/prod_existing"): {
                    "id": "prod_existing",
                    "name": "Old Product",
                    "active": False,
                },
                ("GET", "/v1/products/prod_existing"): {
                    "id": "prod_existing",
                    "name": "Old Product",
                    "active": False,
                },
            }
        )
        preview = upsert_product(
            client,
            name="Old Product",
            product_id="prod_existing",
            active=False,
            apply=False,
        )
        self.assertTrue(preview["preview"])
        self.assertEqual(preview["planned"]["prices_to_deactivate"], ["price_child_1"])

        applied = upsert_product(
            client,
            name="Old Product",
            product_id="prod_existing",
            active=False,
            apply=True,
            confirm_plan=preview["plan_sha256"],
        )
        self.assertFalse(applied["preview"])
        self.assertEqual(applied["deactivated_prices"], ["price_child_1"])
        self.assertFalse(applied["product"]["active"])


class SubscriptionAndWebhookTests(unittest.TestCase):
    def test_subscription_radar_detects_duplicates_and_mrr(self) -> None:
        client = FakeStripeClient(
            responses={
                "/v1/subscriptions": [
                    {
                        "id": "sub_1",
                        "status": "active",
                        "customer": {"id": "cus_A", "email": "dup@example.com", "name": "Dup User"},
                        "items": {
                            "data": [
                                {
                                    "quantity": 1,
                                    "price": {
                                        "id": "price_1",
                                        "unit_amount": 10000,
                                        "currency": "usd",
                                        "recurring": {"interval": "month", "interval_count": 1},
                                    },
                                }
                            ]
                        },
                    },
                    {
                        "id": "sub_2",
                        "status": "active",
                        "customer": {"id": "cus_B", "email": "DUP@example.com", "name": "Dup User"},
                        "items": {
                            "data": [
                                {
                                    "quantity": 1,
                                    "price": {
                                        "id": "price_2",
                                        "unit_amount": 120000,
                                        "currency": "usd",
                                        "recurring": {"interval": "year", "interval_count": 1},
                                    },
                                }
                            ]
                        },
                    },
                ]
            }
        )
        radar = scan_subscription_radar(client, redact_pii=True)
        self.assertEqual(radar["summary"]["mrr_cents_by_currency"]["usd"], 20000)
        self.assertEqual(radar["summary"]["duplicate_billing_alerts_count"], 1)
        self.assertEqual(radar["duplicate_billing_alerts"][0]["kind"], "same_email_multiple_customers")

    def test_webhook_sign_verify_and_audit(self) -> None:
        payload = '{"id":"evt_1","type":"checkout.session.completed"}'
        secret = "whsec_unit_test_secret"
        signed = sign_stripe_webhook_payload(payload, secret, timestamp=1762350000)
        verified = verify_stripe_webhook_signature(
            payload,
            signed["stripe_signature"],
            secret,
            tolerance_seconds=300,
            now_timestamp=1762350100,
        )
        self.assertTrue(verified["valid"])

        expired = verify_stripe_webhook_signature(
            payload,
            signed["stripe_signature"],
            secret,
            tolerance_seconds=300,
            now_timestamp=1762350500,
        )
        self.assertFalse(expired["valid"])
        self.assertEqual(expired["reason"], "timestamp_outside_tolerance")

        client = FakeStripeClient(
            responses={
                "/v1/webhook_endpoints": [
                    {
                        "id": "we_1",
                        "url": "https://app.example.com/api/stripe/webhook",
                        "status": "enabled",
                        "enabled_events": [
                            "checkout.session.completed",
                            "invoice.paid",
                            "invoice.payment_failed",
                            "customer.subscription.updated",
                            "customer.subscription.deleted",
                        ],
                    }
                ]
            }
        )
        waud = audit_webhooks(client, expected_url="https://app.example.com/api/stripe/webhook")
        self.assertTrue(waud["has_active_soft_land_endpoint"])
        self.assertTrue(waud["expected_url_status"]["enabled_and_covers_soft_land"])


class ResourcesAndReleaseHygieneTests(unittest.TestCase):
    def test_resources_and_blueprints_and_release_gate(self) -> None:
        res = resolve_resources()
        self.assertTrue(res["complete"], res.get("note"))
        self.assertEqual(resources_status()["status"], "available")

        bps = list_blueprints()["blueprints"]
        self.assertEqual(len(bps), 5)
        for bp in bps:
            code = get_blueprint(bp["name"])["code"]
            self.assertTrue(len(code) > 100)

        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = cli_main(["doctor"])
        self.assertEqual(rc, 0)
        doc_out = json.loads(buf.getvalue())
        self.assertTrue(doc_out["ok"])

        self.assertEqual(check_release(), [])

    def test_security_hardening_canary_preview_argv_secrets_ssrf_and_blueprints(self) -> None:
        import socket

        # 1. checkout-canary preview-first + confirm_plan gate (STR-P1-02)
        client = FakeStripeClient(
            responses={
                ("POST", "/v1/checkout/sessions"): {"id": "cs_test_123", "status": "open", "url": "https://checkout.stripe.com/c/pay/cs_test_123"},
                ("GET", "/v1/checkout/sessions/cs_test_123"): {"id": "cs_test_123", "status": "open", "url": "https://checkout.stripe.com/c/pay/cs_test_123", "amount_total": 100, "currency": "usd", "livemode": False},
                ("POST", "/v1/checkout/sessions/cs_test_123/expire"): {"id": "cs_test_123", "status": "expired"},
            }
        )
        preview = run_checkout_canary(client, amount_cents=100, apply=False)
        self.assertTrue(preview["preview"])
        self.assertEqual(len(client.calls), 0)
        with self.assertRaises(StripeError):
            run_checkout_canary(client, amount_cents=100, apply=True, confirm_plan="wrong")
        applied = run_checkout_canary(client, amount_cents=100, apply=True, confirm_plan=preview["plan_sha256"])
        self.assertFalse(applied["preview"])
        self.assertTrue(applied["cleaned_up"])

        # 2. CWE-214 CLI argv raw secret rejection (STR-P1-03)
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc_bad = cli_main(["sign-webhook", "--payload", "{}", "--secret", "whsec_raw_arg"])
        self.assertEqual(rc_bad, 1)
        self.assertIn("CWE-214", buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            sec_file = Path(tmp) / "whsec.txt"
            sec_file.write_text("whsec_file_secret\n", encoding="utf-8")
            buf2 = io.StringIO()
            with patch("sys.stdout", buf2):
                rc_ok = cli_main(["sign-webhook", "--payload", "{}", "--secret", f"@{sec_file}"])
            self.assertEqual(rc_ok, 0)

        # 3. CWE-918 DNS fail-closed and CGNAT rejection (STR-P2-01)
        with self.assertRaises(StripeError):
            validate_public_https_host("100.64.0.1", resolve_dns=False)
        with patch("socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
            with self.assertRaises(StripeError):
                validate_public_https_host("unresolvable.example.invalid", resolve_dns=True)

        # 4. Blueprints: python-webhook multiple v1 rotation + malformed t, astro-portal sk_/rk_ check (STR-P2-02)
        portal_code = get_blueprint("astro-portal")["code"]
        self.assertIn('secretKey.startsWith("sk_")', portal_code)
        py_code = get_blueprint("python-webhook")["code"]
        ns: dict = {}
        exec(py_code, ns)
        classify_fn = ns["classify_soft_land_event"]
        raw_body = b'{"id":"evt_rot","type":"invoice.paid","data":{"object":{"status":"paid"}}}'
        signed = sign_stripe_webhook_payload(raw_body, "whsec_new_key")
        multi_sig = f"t={signed['timestamp']},v1=deadbeef,v1={signed['v1']}"
        res_rot = classify_fn(raw_body, multi_sig, "whsec_new_key")
        self.assertEqual(res_rot["transition"], "activate")
        with self.assertRaises(ValueError):
            classify_fn(raw_body, "t=not_an_int,v1=deadbeef", "whsec_new_key")

    def test_b2b_invoice_radar_create_void_and_blueprint(self) -> None:
        # 1. Custom field validation (2026-11-18.endive: max 4 fields, name <= 40 chars, value <= 140 chars)
        self.assertEqual(MAX_INVOICE_CUSTOM_FIELDS, 4)
        self.assertEqual(MAX_INVOICE_CUSTOM_FIELD_NAME_LEN, 40)
        self.assertEqual(MAX_INVOICE_CUSTOM_FIELD_VALUE_LEN, 140)
        self.assertEqual(
            validate_invoice_custom_fields([{"name": "Invoice Reference", "value": "INV-2026-11-001"}]),
            [],
        )
        self.assertEqual(
            validate_invoice_custom_fields([{"name": "N" * 40, "value": "V" * 140}]),
            [],
        )
        self.assertTrue(
            validate_invoice_custom_fields([{"name": "X" * 41, "value": "OK"}]),
        )
        self.assertTrue(
            validate_invoice_custom_fields([{"name": "OK", "value": "Y" * 141}]),
        )
        self.assertTrue(
            validate_invoice_custom_fields([{"name": "  " + ("A" * 39), "value": "OK"}]),
        )
        self.assertTrue(
            validate_invoice_custom_fields([{"name": "OK", "value": "OK", "extra": "bad"}]),
        )
        self.assertTrue(
            validate_invoice_custom_fields([{"name": f"F{i}", "value": "V"} for i in range(5)]),
        )
        parsed = parse_custom_field_specs(["Client VAT=DE123456789", "PO Number=PO-99"])
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["name"], "Client VAT")

        # 2. Invoice radar (open send_invoice overdue vs paid vs draft + scheduled payments governance)
        radar_client = FakeStripeClient(
            responses={
                "/v1/invoices": [
                    {
                        "id": "in_open_b2b",
                        "number": "INV-001",
                        "status": "open",
                        "collection_method": "send_invoice",
                        "subscription": None,
                        "customer": {"id": "cus_b2b1", "name": "Acme GmbH", "email": "ap@acme.example"},
                        "currency": "usd",
                        "amount_due": 102400,
                        "amount_paid": 0,
                        "amount_remaining": 102400,
                        "created": 1700000000,
                        "due_date": 1700086400,
                        "hosted_invoice_url": "https://invoice.stripe.com/i/acct_1/test_1",
                        "invoice_pdf": "https://pay.stripe.com/invoice/acct_1/test_1/pdf",
                        "custom_fields": [{"name": "Invoice Reference", "value": "INV-2026-11-001"}],
                    },
                    {
                        "id": "in_paid_sub",
                        "number": "SUB-002",
                        "status": "paid",
                        "collection_method": "charge_automatically",
                        "subscription": "sub_123",
                        "customer": "cus_sub1",
                        "currency": "usd",
                        "amount_due": 6400,
                        "amount_paid": 6400,
                        "amount_remaining": 0,
                        "created": 1700000000,
                    },
                    {
                        "id": "in_draft_orphan",
                        "status": "draft",
                        "collection_method": "send_invoice",
                        "subscription": None,
                        "customer": "cus_b2b1",
                        "currency": "usd",
                        "amount_due": 50000,
                        "amount_paid": 0,
                        "amount_remaining": 50000,
                        "created": 1700000000,
                    },
                ]
            }
        )
        radar = scan_invoice_radar(radar_client, redact_pii=True, now_timestamp=1700259200)
        self.assertTrue(radar["ok"])
        self.assertEqual(radar["summary"]["standalone_b2b_count"], 2)
        self.assertEqual(radar["summary"]["subscription_invoice_count"], 1)
        self.assertEqual(radar["summary"]["open_hosted_invoices_count"], 1)
        self.assertEqual(radar["summary"]["overdue_invoices_count"], 1)
        self.assertEqual(radar["summary"]["draft_invoices_count"], 1)
        self.assertEqual(radar["open_hosted_invoices"][0]["days_overdue"], 2)
        self.assertIn("***", radar["open_hosted_invoices"][0]["customer_email"])
        self.assertFalse(radar["scheduled_payments_governance"]["emits_scheduling_webhook"])

        # 3. Preview-first 4-step B2B invoice creation + bound invoiceitem
        inv_client = FakeStripeClient(
            responses={
                ("POST", "/v1/customers"): {"id": "cus_newb2b"},
                ("POST", "/v1/invoices"): {"id": "in_b2bdraft123", "status": "draft"},
                ("POST", "/v1/invoiceitems"): {"id": "ii_bound123"},
                ("POST", "/v1/invoices/in_b2bdraft123/finalize"): {"id": "in_b2bdraft123", "status": "open"},
                ("GET", "/v1/invoices/in_b2bdraft123"): {
                    "id": "in_b2bdraft123",
                    "number": "B2B-2026-001",
                    "status": "open",
                    "collection_method": "send_invoice",
                    "amount_due": 102400,
                    "due_date": 1701200000,
                    "hosted_invoice_url": "https://invoice.stripe.com/i/acct_1/b2b",
                    "invoice_pdf": "https://pay.stripe.com/invoice/acct_1/b2b/pdf",
                },
            }
        )
        preview = create_b2b_invoice(
            inv_client,
            customer_email="billing@client.example",
            company_name="Client Corp",
            amount_cents=102400,
            title="Completed Architecture Engagement",
            invoice_number_ref="INV-2026-11-001",
            custom_fields=[{"name": "Client VAT / Tax ID", "value": "CHE-123.456.789"}],
            apply=False,
        )
        self.assertTrue(preview["preview"])
        self.assertEqual(len(inv_client.calls), 0)
        with self.assertRaises(StripeError):
            create_b2b_invoice(
                inv_client,
                customer_email="billing@client.example",
                company_name="Client Corp",
                amount_cents=102400,
                title="Completed Architecture Engagement",
                invoice_number_ref="INV-2026-11-001",
                custom_fields=[{"name": "Client VAT / Tax ID", "value": "CHE-123.456.789"}],
                apply=True,
                confirm_plan="bad_hash",
            )
        created = create_b2b_invoice(
            inv_client,
            customer_email="billing@client.example",
            company_name="Client Corp",
            amount_cents=102400,
            title="Completed Architecture Engagement",
            invoice_number_ref="INV-2026-11-001",
            custom_fields=[{"name": "Client VAT / Tax ID", "value": "CHE-123.456.789"}],
            apply=True,
            confirm_plan=preview["plan_sha256"],
        )
        self.assertFalse(created["preview"])
        self.assertEqual(created["invoice"]["status"], "open")
        self.assertEqual(created["invoice"]["hosted_invoice_url"], "https://invoice.stripe.com/i/acct_1/b2b")
        # Verify Step 3 explicitly bound invoice=in_b2bdraft123 on /v1/invoiceitems
        ii_calls = [c for c in inv_client.calls if c[1] == "/v1/invoiceitems"]
        self.assertEqual(len(ii_calls), 1)
        self.assertEqual(ii_calls[0][2]["invoice"], "in_b2bdraft123")

        # 4. Preview-first invoice-void
        void_client = FakeStripeClient(
            responses={
                ("POST", "/v1/invoices/in_b2bdraft123/void"): {"id": "in_b2bdraft123", "status": "void"},
                ("GET", "/v1/invoices/in_b2bdraft123"): {"id": "in_b2bdraft123", "number": "B2B-2026-001", "status": "void"},
            }
        )
        v_prev = void_b2b_invoice(void_client, invoice_id="in_b2bdraft123", apply=False)
        self.assertTrue(v_prev["preview"])
        v_done = void_b2b_invoice(void_client, invoice_id="in_b2bdraft123", apply=True, confirm_plan=v_prev["plan_sha256"])
        self.assertEqual(v_done["invoice"]["status"], "void")

        # 5. Blueprint astro-b2b-invoice check
        b2b_bp = get_blueprint("astro-b2b-invoice")
        self.assertIn("collection_method", b2b_bp["code"])
        self.assertIn("send_invoice", b2b_bp["code"])
        self.assertIn("STRIPE_B2B_INVOICE_TOKEN", b2b_bp["code"])
        self.assertIn("timingSafeEqual", b2b_bp["code"])
        self.assertIn(DEFAULT_STRIPE_API_VERSION, b2b_bp["code"])


class EndivePinThinWebhookAndRoutesTests(unittest.TestCase):
    def test_default_stripe_version_header_and_account_opt_out(self) -> None:
        self.assertEqual(DEFAULT_STRIPE_API_VERSION, "2026-11-18.endive")

        captured_headers: list[dict[str, str]] = []

        class _FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _n: int = -1) -> bytes:
                return b'{"id":"acct_1PinTest","default_currency":"usd","charges_enabled":true,"payouts_enabled":true}'

        class _FakeOpener:
            def open(self, req, timeout: int = 30):
                captured_headers.append({k.lower(): v for k, v in req.header_items()})
                return _FakeResponse()

        # 1. Default pin sends Stripe-Version: 2026-11-18.endive
        default_client = StripeClient("sk_test_fake1234567890")
        self.assertEqual(default_client.api_version, "2026-11-18.endive")
        self.assertEqual(default_client.api_version_source, "default_pin")
        with patch("legends_stripe.api.build_safe_opener", return_value=_FakeOpener()):
            default_client.request("GET", "/v1/account")
        self.assertEqual(captured_headers[-1].get("stripe-version"), "2026-11-18.endive")

        # 2. Account opt-out omits Stripe-Version header
        acct_client = StripeClient("sk_test_fake1234567890", api_version="account")
        self.assertIsNone(acct_client.api_version)
        self.assertEqual(acct_client.api_version_source, "account")
        with patch("legends_stripe.api.build_safe_opener", return_value=_FakeOpener()):
            acct_client.request("GET", "/v1/account")
        self.assertNotIn("stripe-version", captured_headers[-1])

        # 3. Env var override and account opt-out in resolve_credentials + doctor / doctor --live
        with patch.dict(os.environ, {"STRIPE_SECRET_KEY": "sk_test_fake1234567890"}, clear=False):
            os.environ.pop("STRIPE_API_VERSION", None)
            creds_def = resolve_credentials()
            self.assertEqual(creds_def["api_version"], "2026-11-18.endive")
            self.assertEqual(creds_def["api_version_source"], "default_pin")

            buf = io.StringIO()
            with patch("sys.stdout", buf), patch("legends_stripe.api.build_safe_opener", return_value=_FakeOpener()):
                rc = cli_main(["doctor", "--live"])
            self.assertEqual(rc, 0)
            doc_live = json.loads(buf.getvalue())
            self.assertEqual(doc_live["api_version"]["effective"], "2026-11-18.endive")
            self.assertEqual(doc_live["api_version"]["source"], "default_pin")
            self.assertTrue(doc_live["api_version"]["sends_stripe_version_header"])
            self.assertEqual(doc_live["live_account"]["api_version"], "2026-11-18.endive")
            self.assertEqual(doc_live["live_account"]["api_version_source"], "default_pin")

        with patch.dict(os.environ, {"STRIPE_API_VERSION": "2025-03-31.basil"}, clear=False):
            buf_env = io.StringIO()
            with patch("sys.stdout", buf_env):
                rc_env = cli_main(["doctor"])
            self.assertEqual(rc_env, 0)
            doc_env = json.loads(buf_env.getvalue())
            self.assertEqual(doc_env["api_version"]["effective"], "2025-03-31.basil")
            self.assertEqual(doc_env["api_version"]["source"], "env")

        with patch.dict(os.environ, {"STRIPE_API_VERSION": "account"}, clear=False):
            buf_acc = io.StringIO()
            with patch("sys.stdout", buf_acc):
                rc_acc = cli_main(["doctor"])
            self.assertEqual(rc_acc, 0)
            doc_acc = json.loads(buf_acc.getvalue())
            self.assertIsNone(doc_acc["api_version"]["effective"])
            self.assertEqual(doc_acc["api_version"]["source"], "account")
            self.assertFalse(doc_acc["api_version"]["sends_stripe_version_header"])

        # 4. Control character injection rejected
        with self.assertRaises(StripeError):
            resolve_api_version("2026-11-18.endive\r\nX-Injected: 1")

    def test_v2_thin_event_webhook_verification_and_snapshot_compat(self) -> None:
        secret = "whsec_thin_unit_test_secret"
        thin_payload = json.dumps(
            {
                "id": "evt_test_65UIRNU7G1XbhCfOim416",
                "object": "v2.core.event",
                "type": "v2.core.account.updated",
                "livemode": False,
                "created": "2026-11-20T12:00:00.000Z",
                "context": None,
                "related_object": {
                    "id": "acct_1T93Q4Pmpb34Vto6",
                    "type": "v2.core.account",
                    "url": "/v2/core/accounts/acct_1T93Q4Pmpb34Vto6",
                },
            }
        )
        signed = sign_stripe_webhook_payload(thin_payload, secret, timestamp=1763640000)

        verified = verify_stripe_webhook_signature(
            thin_payload,
            signed["stripe_signature"],
            secret,
            tolerance_seconds=300,
            now_timestamp=1763640050,
        )
        self.assertTrue(verified["ok"])
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["event_style"], "thin")
        self.assertTrue(verified["thin_event_valid"])
        self.assertEqual(verified["event_id"], "evt_test_65UIRNU7G1XbhCfOim416")
        self.assertEqual(verified["event_type"], "v2.core.account.updated")
        self.assertEqual(verified["related_object"]["id"], "acct_1T93Q4Pmpb34Vto6")
        self.assertEqual(verified["retrieval"]["event_endpoint"], "/v2/core/events/evt_test_65UIRNU7G1XbhCfOim416")
        self.assertIn("/v2/core/events/evt_test_65UIRNU7G1XbhCfOim416", verified["retrieval"]["guidance"])

        # CLI verify-webhook --event-style thin and mismatch rejection
        with tempfile.TemporaryDirectory() as tmp:
            pfile = Path(tmp) / "thin.json"
            sfile = Path(tmp) / "whsec.txt"
            pfile.write_text(thin_payload, encoding="utf-8")
            sfile.write_text(secret, encoding="utf-8")

            buf_ok = io.StringIO()
            with patch("sys.stdout", buf_ok):
                rc_ok = cli_main(
                    [
                        "verify-webhook",
                        "--payload",
                        f"@{pfile}",
                        "--signature",
                        signed["stripe_signature"],
                        "--secret",
                        f"@{sfile}",
                        "--event-style",
                        "thin",
                        "--now",
                        "1763640050",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            cli_out = json.loads(buf_ok.getvalue())
            self.assertEqual(cli_out["event_style"], "thin")
            self.assertEqual(cli_out["retrieval"]["event_endpoint"], "/v2/core/events/evt_test_65UIRNU7G1XbhCfOim416")

            buf_wrong = io.StringIO()
            with patch("sys.stdout", buf_wrong):
                rc_wrong = cli_main(
                    [
                        "verify-webhook",
                        "--payload",
                        f"@{pfile}",
                        "--signature",
                        signed["stripe_signature"],
                        "--secret",
                        f"@{sfile}",
                        "--event-style",
                        "snapshot",
                        "--now",
                        "1763640050",
                    ]
                )
            self.assertEqual(rc_wrong, 1)
            self.assertEqual(json.loads(buf_wrong.getvalue())["reason"], "unexpected_event_style")

        # Unsafe related_object.url is flagged and not echoed as safe
        bad_thin = json.dumps(
            {
                "id": "evt_test_badurl",
                "object": "v2.core.event_notification",
                "type": "v1.billing.meter.error_report_triggered",
                "related_object": {"id": "mtr_1", "type": "billing.meter", "url": "https://evil.example/ssrf"},
            }
        )
        insp = inspect_webhook_event_payload(bad_thin)
        self.assertEqual(insp["event_style"], "thin")
        self.assertFalse(insp["thin_event_valid"])
        self.assertIsNone(insp["retrieval"]["related_object_url"])

        # Classic v1 snapshot event remains backwards-compatible
        snap_payload = '{"id":"evt_snap_1","object":"event","type":"invoice.paid","data":{"object":{"id":"in_1"}}}'
        snap_sig = sign_stripe_webhook_payload(snap_payload, secret, timestamp=1763640000)
        snap_res = verify_stripe_webhook_signature(
            snap_payload,
            snap_sig["stripe_signature"],
            secret,
            now_timestamp=1763640020,
        )
        self.assertTrue(snap_res["valid"])
        self.assertEqual(snap_res["event_style"], "snapshot")
        self.assertEqual(snap_res["event_type"], "invoice.paid")

        # fetch_v2_event helper and path traversal rejection
        v2_client = FakeStripeClient(
            responses={
                ("GET", "/v2/core/events/evt_test_65UIRNU7G1XbhCfOim416"): {
                    "id": "evt_test_65UIRNU7G1XbhCfOim416",
                    "object": "v2.core.event",
                }
            }
        )
        fetched = fetch_v2_event(v2_client, "evt_test_65UIRNU7G1XbhCfOim416")
        self.assertEqual(fetched["id"], "evt_test_65UIRNU7G1XbhCfOim416")
        with self.assertRaises(StripeError):
            fetch_v2_event(v2_client, "../v1/charges")

    def test_endive_schema_compat_and_fee_constants(self) -> None:
        # Fee reference constants verified against 2026-12 Stripe pricing
        self.assertEqual(STRIPE_CARD_STANDARD_FEE_PCT, 2.9)
        self.assertEqual(STRIPE_CARD_STANDARD_FIXED_CENTS, 30)
        self.assertEqual(STRIPE_BILLING_PAYG_FEE_PCT, 0.7)
        self.assertEqual(STRIPE_INVOICING_STARTER_FEE_PCT, 0.4)
        self.assertEqual(STRIPE_INVOICING_PLUS_FEE_PCT, 0.5)

        # Endive invoice uses parent.subscription_details.subscription (no top-level subscription)
        inv_client = FakeStripeClient(
            responses={
                "/v1/invoices": [
                    {
                        "id": "in_endive_sub",
                        "status": "paid",
                        "collection_method": "charge_automatically",
                        "parent": {
                            "type": "subscription_details",
                            "subscription_details": {"subscription": "sub_endive_1"},
                        },
                        "customer": "cus_1",
                        "currency": "usd",
                        "amount_due": 4900,
                        "amount_paid": 4900,
                        "amount_remaining": 0,
                    }
                ]
            }
        )
        inv_radar = scan_invoice_radar(inv_client)
        self.assertEqual(inv_radar["summary"]["subscription_invoice_count"], 1)
        self.assertEqual(inv_radar["summary"]["standalone_b2b_count"], 0)

        # Endive subscription puts current_period_end on items.data[0]
        sub_client = FakeStripeClient(
            responses={
                "/v1/subscriptions": [
                    {
                        "id": "sub_endive_1",
                        "status": "active",
                        "cancel_at_period_end": True,
                        "customer": {"id": "cus_1", "email": "endive@example.com", "name": "Endive Co"},
                        "items": {
                            "data": [
                                {
                                    "current_period_end": 1765000000,
                                    "price": {
                                        "id": "price_1",
                                        "unit_amount": 4900,
                                        "currency": "usd",
                                        "recurring": {"interval": "month", "interval_count": 1},
                                    },
                                }
                            ]
                        },
                    }
                ]
            }
        )
        sub_radar = scan_subscription_radar(sub_client)
        self.assertEqual(sub_radar["canceling_at_period_end"][0]["current_period_end"], "2025-12-06T05:46:40Z")

    def test_routes_json_integrity_and_cli_parity(self) -> None:
        routes_path = Path(__file__).resolve().parents[1] / "routes.json"
        self.assertTrue(routes_path.is_file(), "routes.json must exist at repo root")
        data = json.loads(routes_path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "legends.routes/v1")
        self.assertEqual(data["module"], "legends-stripe")
        self.assertEqual(data["version"], __version__)
        self.assertEqual(data["default_stripe_api_version"], DEFAULT_STRIPE_API_VERSION)

        # Extract all subcommand names registered in cli.build_parser()
        parser = build_parser()
        cli_commands: set[str] = set()
        for action in parser._actions:
            if getattr(action, "choices", None) and isinstance(action.choices, dict):
                cli_commands.update(action.choices.keys())

        cli_routes = [r for r in data["routes"] if r.get("surface") == "cli"]
        route_commands = {r["command"] for r in cli_routes}
        self.assertEqual(route_commands, cli_commands)

        seen_ids: set[str] = set()
        for route in data["routes"]:
            rid = route["id"]
            self.assertNotIn(rid, seen_ids, f"Duplicate route id: {rid}")
            seen_ids.add(rid)
            self.assertIn("safety_class", route)
            self.assertIn("cost_risk", route)
            self.assertIsInstance(route["endpoints"], list)
            if route["mutating"]:
                self.assertTrue(route["preview_first"], f"Mutating route {rid} must be preview_first")
                self.assertTrue(route["requires_confirm_plan"], f"Mutating route {rid} must require confirm-plan")
                self.assertTrue(route["requires_live_flag"], f"Mutating route {rid} must require --live in live mode")
                self.assertTrue(str(route["cost_risk"]).startswith("live_write_"))
            else:
                self.assertTrue(str(route["cost_risk"]).startswith("$0_"))


class Stage4RegressionTests(unittest.TestCase):
    def test_stripe_account_validation_rejects_crlf_and_invalid_ids(self) -> None:
        # Valid acct_ ID passes in validator, resolve_credentials, and StripeClient
        self.assertEqual(validate_stripe_account("acct_1S1usCKaqasdmIL3"), "acct_1S1usCKaqasdmIL3")
        self.assertIsNone(validate_stripe_account(None))
        self.assertIsNone(validate_stripe_account(""))
        self.assertIsNone(validate_stripe_account("   "))

        with patch.dict(os.environ, {"STRIPE_ACCOUNT": "acct_1S1usCKaqasdmIL3"}, clear=False):
            creds = resolve_credentials()
            self.assertEqual(creds["stripe_account"], "acct_1S1usCKaqasdmIL3")

        client = StripeClient("sk_test_fake1234567890", stripe_account="acct_1S1usCKaqasdmIL3")
        self.assertEqual(client.stripe_account, "acct_1S1usCKaqasdmIL3")

        bad_values = [
            "acct_123\r\nX-Injected: evil",
            "acct_123\n",
            "acct_123\x00",
            "cus_1234567890",
            "../v1/account",
            "not_a_stripe_account",
        ]
        for bad in bad_values:
            with self.assertRaises(StripeError, msg=f"validate_stripe_account failed to reject {bad!r}"):
                validate_stripe_account(bad)
            with self.assertRaises(StripeError, msg=f"StripeClient failed to reject {bad!r}"):
                StripeClient("sk_test_fake1234567890", stripe_account=bad)
            if "\x00" not in bad:
                with patch.dict(os.environ, {"STRIPE_ACCOUNT": bad}, clear=False):
                    with self.assertRaises(StripeError, msg=f"resolve_credentials failed to reject {bad!r}"):
                        resolve_credentials()

        # CLI doctor --live --json returns clean JSON StripeError (no traceback) on CRLF STRIPE_ACCOUNT
        with patch.dict(
            os.environ,
            {
                "STRIPE_SECRET_KEY": "sk_test_fake1234567890",
                "STRIPE_ACCOUNT": "acct_123\r\nX-Injected: evil",
            },
            clear=False,
        ):
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main(["doctor", "--live", "--json"])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertIn("control characters", payload["error"])

    def test_subscription_radar_mrr_multiplies_quantity_and_sums_all_items(self) -> None:
        client = FakeStripeClient(
            responses={
                "/v1/subscriptions": [
                    {
                        "id": "sub_qty_single",
                        "status": "active",
                        "customer": {"id": "cus_1", "email": "qty@example.com", "name": "Qty Co"},
                        "items": {
                            "data": [
                                {
                                    "quantity": 2,
                                    "current_period_end": 1796100000,
                                    "price": {
                                        "id": "price_seat",
                                        "unit_amount": 4900,
                                        "currency": "usd",
                                        "recurring": {"interval": "month", "interval_count": 1},
                                    },
                                }
                            ]
                        },
                    },
                    {
                        "id": "sub_multi_item",
                        "status": "active",
                        "customer": {"id": "cus_2", "email": "multi@example.com", "name": "Multi Co"},
                        "items": {
                            "data": [
                                {
                                    "quantity": 3,
                                    "price": {
                                        "id": "price_annual",
                                        "unit_amount": 12000,
                                        "currency": "usd",
                                        "recurring": {"interval": "year", "interval_count": 1},
                                    },
                                },
                                {
                                    # Missing quantity defaults to 1
                                    "price": {
                                        "id": "price_addon",
                                        "unit_amount": 1500,
                                        "currency": "usd",
                                        "recurring": {"interval": "month", "interval_count": 1},
                                    },
                                },
                                {
                                    # Zero quantity contributes 0
                                    "quantity": 0,
                                    "price": {
                                        "id": "price_zero_seats",
                                        "unit_amount": 5000,
                                        "currency": "usd",
                                        "recurring": {"interval": "month", "interval_count": 1},
                                    },
                                },
                            ]
                        },
                    },
                ]
            }
        )
        radar = scan_subscription_radar(client)
        # 4900*2 (9800) + 12000*3/12 (3000) + 1500*1 (1500) + 5000*0 (0) = 14300 cents ($143.00 USD)
        self.assertEqual(radar["summary"]["mrr_cents_by_currency"]["usd"], 14300)
        self.assertEqual(radar["summary"]["mrr_formatted"]["usd"], "$143.00 USD")

    def test_verify_webhook_any_style_fails_closed_on_unsafe_thin_event(self) -> None:
        secret = "whsec_stage4_thin_safety_secret"
        ts = 1796216400
        unsafe_payloads = [
            json.dumps(
                {
                    "id": "evt_2UnsafeExternalUrl",
                    "object": "v2.core.event",
                    "type": "v1.billing.meter.error_report_triggered",
                    "related_object": {
                        "id": "mtr_123",
                        "type": "billing.meter",
                        "url": "https://evil.example/v1/billing/meters/mtr_123",
                    },
                }
            ),
            json.dumps(
                {
                    "id": "evt_2TraversalUrl",
                    "object": "v2.core.event",
                    "type": "v1.billing.meter.error_report_triggered",
                    "related_object": {
                        "id": "mtr_123",
                        "type": "billing.meter",
                        "url": "/v1/billing/../../admin",
                    },
                }
            ),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            sfile = Path(tmp) / "whsec.txt"
            sfile.write_text(secret, encoding="utf-8")

            for idx, raw_payload in enumerate(unsafe_payloads):
                signed = sign_stripe_webhook_payload(raw_payload, secret, timestamp=ts)
                # Direct Python API in default (any) mode must fail closed
                res = verify_stripe_webhook_signature(
                    raw_payload,
                    signed["stripe_signature"],
                    secret,
                    now_timestamp=ts,
                    expected_style=None,
                )
                self.assertFalse(res["ok"])
                self.assertFalse(res["valid"])
                self.assertEqual(res["reason"], "invalid_thin_event_payload")
                self.assertEqual(res["event_style"], "thin")
                self.assertFalse(res["thin_event_valid"])

                # CLI verify-webhook --event-style any must also exit 1 with invalid_thin_event_payload
                pfile = Path(tmp) / f"unsafe_{idx}.json"
                pfile.write_text(raw_payload, encoding="utf-8")
                buf = io.StringIO()
                with patch("sys.stdout", buf):
                    rc = cli_main(
                        [
                            "verify-webhook",
                            "--payload",
                            f"@{pfile}",
                            "--signature",
                            signed["stripe_signature"],
                            "--secret-file",
                            str(sfile),
                            "--now",
                            str(ts),
                            "--event-style",
                            "any",
                            "--json",
                        ]
                    )
                self.assertEqual(rc, 1)
                cli_out = json.loads(buf.getvalue())
                self.assertFalse(cli_out["ok"])
                self.assertFalse(cli_out["valid"])
                self.assertEqual(cli_out["reason"], "invalid_thin_event_payload")

    def test_catalog_audit_emits_single_summary_warning_for_missing_lookup_keys(self) -> None:
        client_missing = FakeStripeClient(
            responses={
                "/v1/products": [
                    {
                        "id": "prod_1",
                        "name": "Pro Plan",
                        "description": "Monthly and annual Pro plan.",
                        "active": True,
                    }
                ],
                "/v1/prices": [
                    {
                        "id": "price_1",
                        "product": "prod_1",
                        "currency": "usd",
                        "unit_amount": 1900,
                        "recurring": {"interval": "month", "interval_count": 1},
                        "lookup_key": None,
                        "active": True,
                    },
                    {
                        "id": "price_2",
                        "product": "prod_1",
                        "currency": "usd",
                        "unit_amount": 19000,
                        "recurring": {"interval": "year", "interval_count": 1},
                        "lookup_key": "",
                        "active": True,
                    },
                ],
                "/v1/payment_links": [],
            }
        )
        res_missing = audit_catalog(client_missing)
        self.assertTrue(res_missing["ok"])
        self.assertEqual(res_missing["summary"]["active_prices_missing_lookup_key"], 2)
        self.assertEqual(res_missing["summary"]["warning_count"], 1)
        self.assertEqual(len(res_missing["warnings"]), 1)
        self.assertEqual(res_missing["warnings"][0]["kind"], "active_prices_missing_lookup_key")
        self.assertEqual(res_missing["warnings"][0]["count"], 2)

        client_clean = FakeStripeClient(
            responses={
                "/v1/products": [
                    {
                        "id": "prod_1",
                        "name": "Pro Plan",
                        "description": "Monthly Pro plan.",
                        "active": True,
                    }
                ],
                "/v1/prices": [
                    {
                        "id": "price_1",
                        "product": "prod_1",
                        "currency": "usd",
                        "unit_amount": 1900,
                        "recurring": {"interval": "month", "interval_count": 1},
                        "lookup_key": "pro_monthly_usd",
                        "active": True,
                    }
                ],
                "/v1/payment_links": [],
            }
        )
        res_clean = audit_catalog(client_clean)
        self.assertTrue(res_clean["ok"])
        self.assertEqual(res_clean["summary"]["active_prices_missing_lookup_key"], 0)
        self.assertEqual(res_clean["summary"]["warning_count"], 0)
        self.assertEqual(res_clean["warnings"], [])


class SecurityAndContractHardeningTests(unittest.TestCase):
    def test_blueprints_declare_stripe_api_version_and_send_header_on_all_stripe_fetches(self) -> None:
        expected_decl = f'const STRIPE_API_VERSION = "{DEFAULT_STRIPE_API_VERSION}";'
        checked_stripe_blueprints: set[str] = set()
        for name, item in BLUEPRINTS.items():
            code = item["code"]
            self.assertNotIn("__STRIPE_API_VERSION__", code, f"Unresolved placeholder in blueprint {name}")
            uses_stripe_api = "api.stripe.com" in code or "STRIPE_API_VERSION" in code or "Stripe-Version" in code
            if uses_stripe_api:
                checked_stripe_blueprints.add(name)
                self.assertIn(
                    expected_decl,
                    code,
                    f"Blueprint {name} uses Stripe API / STRIPE_API_VERSION without declaring {expected_decl}",
                )
                fetch_count = code.count("await fetch(")
                header_count = code.count('"Stripe-Version": STRIPE_API_VERSION')
                self.assertGreaterEqual(fetch_count, 1, f"Blueprint {name} expected at least one fetch() call")
                self.assertEqual(
                    fetch_count,
                    header_count,
                    f"Blueprint {name} has {fetch_count} fetch() calls but only {header_count} Stripe-Version headers",
                )
        self.assertEqual(checked_stripe_blueprints, {"astro-checkout", "astro-portal", "astro-b2b-invoice"})
        self.assertEqual(get_blueprint("astro-checkout")["code"].count("await fetch("), 2)

    def test_api_version_validation_rejects_raw_control_chars_non_ascii_and_invalid_tokens(self) -> None:
        # Valid inputs
        self.assertIsNone(validate_api_version(None))
        self.assertIsNone(validate_api_version(""))
        self.assertIsNone(validate_api_version("   "))
        self.assertEqual(validate_api_version("2026-11-18.endive"), "2026-11-18.endive")
        self.assertEqual(validate_api_version(" 2025-03-31.basil "), "2025-03-31.basil")
        self.assertEqual(validate_api_version("2024-06-20"), "2024-06-20")
        self.assertEqual(validate_api_version("account"), "account")
        self.assertEqual(validate_api_version("ACCOUNT"), "account")

        fake_live_secret = "sk_" + "live_dummy123456789012"
        bad_values = [
            "2026-11-18.endive\r\n",
            "2026-11-18.endive\n",
            "2026-11-18.endive\t",
            "account\r\n",
            "2026-11-18.endive\x00",
            "2026-11-18.endive\u2028X-Injected: 1",
            "2026-11-18.endive\u2028",
            "2026-11-18.endive\u20ac",
            "2026-11-18.endive\x85",
            "not-a-version",
            "2026-11-18.endive extra",
            "2026/11/18",
            fake_live_secret,
        ]
        for bad in bad_values:
            with self.assertRaises(StripeError, msg=f"validate_api_version failed to reject {bad!r}") as ctx:
                validate_api_version(bad)
            if bad == fake_live_secret:
                self.assertNotIn(fake_live_secret, str(ctx.exception))
                self.assertIn("[REDACTED_STRIPE_SECRET]", str(ctx.exception))

            with self.assertRaises(StripeError, msg=f"resolve_api_version failed to reject {bad!r}"):
                resolve_api_version(bad)

            with self.assertRaises(StripeError, msg=f"StripeClient failed to reject {bad!r}"):
                StripeClient("sk_test_fake1234567890", api_version=bad)

            if "\x00" not in bad:
                with patch.dict(os.environ, {"STRIPE_API_VERSION": bad}, clear=False):
                    with self.assertRaises(StripeError, msg=f"resolve_credentials failed to reject {bad!r}"):
                        resolve_credentials()

        # CLI doctor --api-version with non-ASCII U+2028 returns clean JSON StripeError (no UnicodeEncodeError)
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = cli_main(["doctor", "--api-version", "2026-11-18.endive\u2028X-Injected: 1", "--json"])
        self.assertEqual(rc, 1)
        payload = json.loads(buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertIn("non-ASCII", payload["error"])

    def test_v2_requests_always_send_stripe_version_and_guard_non_get_delete_methods(self) -> None:
        captured: list[tuple[str, str, dict[str, str]]] = []

        class _FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _n: int = -1) -> bytes:
                return b'{"id":"evt_v2_header_test","object":"v2.core.event"}'

        class _FakeOpener:
            def open(self, req, timeout: int = 30):
                captured.append((req.get_method(), req.full_url, {k.lower(): v for k, v in req.header_items()}))
                return _FakeResponse()

        # Account opt-out omits Stripe-Version on /v1/* but MUST fall back to DEFAULT_STRIPE_API_VERSION on /v2/*
        acct_client = StripeClient("sk_test_fake1234567890", api_version="account")
        with patch("legends_stripe.api.build_safe_opener", return_value=_FakeOpener()):
            acct_client.request("GET", "/v1/account")
            fetch_v2_event(acct_client, "evt_v2_header_test")

        self.assertNotIn("stripe-version", captured[0][2])
        self.assertEqual(captured[1][0], "GET")
        self.assertTrue(captured[1][1].endswith("/v2/core/events/evt_v2_header_test"))
        self.assertEqual(captured[1][2].get("stripe-version"), DEFAULT_STRIPE_API_VERSION)

        # Explicit non-default pin is preserved on /v2/*
        pinned_client = StripeClient("sk_test_fake1234567890", api_version="2025-03-31.basil")
        with patch("legends_stripe.api.build_safe_opener", return_value=_FakeOpener()):
            fetch_v2_event(pinned_client, "evt_v2_header_test")
        self.assertEqual(captured[2][2].get("stripe-version"), "2025-03-31.basil")

        # Non-GET/DELETE requests to /v2/* fail closed before opening any connection
        opener_called = False

        class _ExplodingOpener:
            def open(self, req, timeout: int = 30):
                nonlocal opener_called
                opener_called = True
                raise AssertionError("Should never send v1 form-encoded request to /v2/*")

        with patch("legends_stripe.api.build_safe_opener", return_value=_ExplodingOpener()):
            for method in ("POST", "PUT", "PATCH"):
                with self.assertRaises(StripeError) as ctx:
                    pinned_client.request(method, "/v2/billing/meter_events", {"event_name": "api_req"})
                self.assertIn("application/json", str(ctx.exception))
        self.assertFalse(opener_called)

    def test_fetch_v2_event_requires_evt_prefix_and_scrubs_secrets_in_errors(self) -> None:
        v2_client = FakeStripeClient(
            responses={
                ("GET", "/v2/core/events/evt_valid_123"): {"id": "evt_valid_123", "object": "v2.core.event"}
            }
        )
        self.assertEqual(fetch_v2_event(v2_client, "evt_valid_123")["id"], "evt_valid_123")

        fake_sk = "sk_" + "live_secretkey123456789"
        fake_rk = "rk_" + "live_restricted12345678"
        fake_wh = "whsec_" + "secretvalue1234567890!"
        for bad_id in ("cus_123456789", "acct_123456789", "evt_", "evt_123\r\n", fake_sk, fake_rk, fake_wh):
            with self.assertRaises(StripeError, msg=f"fetch_v2_event failed to reject {bad_id!r}") as ctx:
                fetch_v2_event(v2_client, bad_id)
            err_text = str(ctx.exception)
            if bad_id in (fake_sk, fake_rk, fake_wh):
                self.assertNotIn(bad_id.rstrip("!"), err_text)
                self.assertIn("[REDACTED_STRIPE_SECRET]", err_text)

    def test_thin_event_related_object_id_validation_and_canonical_url_normalization(self) -> None:
        secret = "whsec_thin_l02_test_secret"
        ts = 1796216400

        # 1. Canonical https://api.stripe.com/v2/... URL is accepted and normalized to /v2/...
        canonical_payload = json.dumps(
            {
                "id": "evt_test_canonical_url",
                "object": "v2.core.event_notification",
                "type": "v1.billing.meter.error_report_triggered",
                "related_object": {
                    "id": "mtr_test_12345",
                    "type": "billing.meter",
                    "url": "https://api.stripe.com/v2/billing/meter_events/mtr_test_12345",
                },
            }
        )
        signed = sign_stripe_webhook_payload(canonical_payload, secret, timestamp=ts)
        res = verify_stripe_webhook_signature(
            canonical_payload, signed["stripe_signature"], secret, now_timestamp=ts
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["valid"])
        self.assertTrue(res["thin_event_valid"])
        self.assertEqual(res["related_object"]["id"], "mtr_test_12345")
        self.assertEqual(res["related_object"]["url"], "/v2/billing/meter_events/mtr_test_12345")
        self.assertEqual(res["retrieval"]["related_object_url"], "/v2/billing/meter_events/mtr_test_12345")

        # 2. Invalid related_object.id fails closed (traversal, control chars, non-string)
        for bad_rel_id in ("../../admin", "mtr_123\r\n", 12345):
            bad_id_payload = json.dumps(
                {
                    "id": "evt_test_bad_rel_id",
                    "object": "v2.core.event_notification",
                    "type": "v1.billing.meter.error_report_triggered",
                    "related_object": {
                        "id": bad_rel_id,
                        "type": "billing.meter",
                        "url": "/v1/billing/meters/mtr_1",
                    },
                }
            )
            insp = inspect_webhook_event_payload(bad_id_payload)
            self.assertFalse(insp["thin_event_valid"])
            self.assertIsNone(insp["related_object"]["id"])
            bad_sig = sign_stripe_webhook_payload(bad_id_payload, secret, timestamp=ts)
            bad_res = verify_stripe_webhook_signature(
                bad_id_payload, bad_sig["stripe_signature"], secret, now_timestamp=ts
            )
            self.assertFalse(bad_res["ok"])
            self.assertFalse(bad_res["valid"])
            self.assertEqual(bad_res["reason"], "invalid_thin_event_payload")

        # 3. Unsafe related_object.url segments (//, ., .., spoofed origin, http) fail closed
        unsafe_urls = [
            "/v1/billing//meters/mtr_1",
            "/v1/billing/./meters/mtr_1",
            "/v1/billing/../admin",
            "https://api.stripe.com/v1/billing/../../admin",
            "https://api.stripe.com.evil.example/v1/billing/meters/mtr_1",
            "http://api.stripe.com/v1/billing/meters/mtr_1",
            "/v1/billing/meters/mtr_1\r\n",
        ]
        for bad_url in unsafe_urls:
            bad_url_payload = json.dumps(
                {
                    "id": "evt_test_bad_url_seg",
                    "object": "v2.core.event_notification",
                    "type": "v1.billing.meter.error_report_triggered",
                    "related_object": {
                        "id": "mtr_123",
                        "type": "billing.meter",
                        "url": bad_url,
                    },
                }
            )
            insp = inspect_webhook_event_payload(bad_url_payload)
            self.assertFalse(insp["thin_event_valid"], f"Failed to reject unsafe related_object.url: {bad_url!r}")
            self.assertIsNone(insp["related_object"]["url"])
            self.assertIsNone(insp["retrieval"]["related_object_url"])

    def test_docs_version_hygiene_and_ntfs_junction_rejection(self) -> None:
        root = Path(__file__).resolve().parents[1]
        kp_text = (root / "docs" / "KNOWLEDGE-PACK.md").read_text(encoding="utf-8")
        self.assertNotIn("0.1.1", kp_text)
        self.assertIn("knowledge/stripe/pack.json", kp_text)

        sec_text = (root / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("| 0.2.x | Yes |", sec_text)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "sub" / "file.txt"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("hello", encoding="utf-8")

            # _reject_symlink_chain must reject junctions on target or parent
            with patch.object(Path, "is_junction", return_value=True, create=True):
                with self.assertRaises(StripeError):
                    _reject_symlink_chain(target)

            # _safe_join must reject junctions inside pack traversal
            with patch.object(Path, "is_junction", return_value=True, create=True):
                self.assertIsNone(_safe_join(base, ["sub", "file.txt"]))


if __name__ == "__main__":
    unittest.main()
