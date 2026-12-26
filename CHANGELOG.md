# Changelog

## 0.2.1 (2026-12-26)

- Bumped tested default `Stripe-Version` pin (`DEFAULT_STRIPE_API_VERSION`) from `2026-11-18.endive` to `2026-12-16.endive`, bumped package/pack/routes version to `0.2.1`, and refreshed docs and knowledge pack references to Stripe CLI `1.57.0` while keeping Stripe Tax strictly OFF.
- Hardened `python-webhook` and `astro-webhook` blueprints (`legends_stripe/blueprints.py`) to reject empty or whitespace-only `STRIPE_WEBHOOK_SECRET` values, compute HMAC-SHA256 over exact raw bytes before replay-window checks, handle non-ASCII `v1=` signature tokens safely without raising `TypeError`, and wrap JSON parsing in `astro-webhook` with HTTP `400` error handling.
- Hardened `astro-b2b-invoice` and `astro-checkout` blueprints (`legends_stripe/blueprints.py`) with strict integer checks on `amount_cents` and `days_until_due` (blocking float/boolean coercion), deterministic step-scoped `Idempotency-Key` headers across all 4 B2B invoice POST steps, `price_...` validation in `astro-checkout`, and optional validated `Idempotency-Key` forwarding.
- Hardened `env-audit` (`legends_stripe/env_tools.py`) to strip inner whitespace inside quoted `.env` values, detect `sk_`/`rk_` keys regardless of environment variable name, scrub secrets from `malformed_resource_id` errors without echoing raw secret values, and flag cross-source `client.mode` vs `.env` key mode mismatches (`client_env_mode_mismatch`) under `--live`.
- Fixed 24-hour Stripe idempotency cache collisions (`legends_stripe/catalog.py`, `legends_stripe/webhooks.py`): `checkout-canary` now supports `--run-id` / `--nonce` and uses a fresh per-apply nonce when omitted plus deterministic `Idempotency-Key` headers on `/expire`, while `product-upsert` and `webhook-upsert` bind `prior_state_sha256` on updates and `webhook-upsert` performs `GET` readback verification.
- Fixed treasury telemetry refund netting and Markdown reporting (`legends_stripe/telemetry.py`): `refund_failure` and `payment_refund_failure` credits now offset `refunds_gross_cents` (clamped at 0), `render_telemetry_markdown` now renders `other_fees_formatted`, `refunds_gross_formatted`, and `disputes_formatted`, and refunded or partially-refunded charges are annotated in `revenue_streams` and `itemized_events`.
- Surfaced `json_valid` in `verify_stripe_webhook_signature` and added optional `--include-money-guard-events` (`charge.refunded`, `charge.refund.updated`, `charge.dispute.created`, `charge.dispute.closed`) plus `money_guard_coverage` to `webhook-audit` (`legends_stripe/webhooks.py`, `legends_stripe/cli.py`).
- Added `validate_idempotency_key` (`1..255` printable ASCII, zero control chars) on `StripeClient.request`, preserved HTTP `status` on non-object JSON `StripeError`, guarded non-string inputs in `validate_stripe_id`, and validated/stripped `secret` in `sign_stripe_webhook_payload`.
- Fixed catalog price drift: `diff_catalog_spec` now compares currency, `unit_amount`, interval and `interval_count` on lookup_key matches, so a repriced spec is planned as a new Price (`drift_from_price_id`, `summary.drifted_prices`) and `sync` transfers the lookup_key instead of reporting `in_sync`. Tiered prices without `unit_amount` are never flagged.
- Fixed treasury dispute totals: dispute withdrawals and their reversals are summed signed (clamped at 0), so a won-dispute reversal offsets the withdrawal instead of being counted as a second loss. Only credits Stripe tags `dispute_reversal` (or that share an identified dispute's `du_`/`dp_` source) offset a loss; unrelated adjustment credits never net against disputes.
- `diff_catalog_spec` treats a lookup_key price owned by a different or unmatched product as drift, so `sync` re-creates it on the spec's product and transfers the lookup_key.
- `verify-webhook`/`sign-webhook --payload @file` now read the file as exact raw bytes (CRLF and non-UTF-8 bytes preserved), and a non-ASCII `v1=` token returns `signature_mismatch` instead of raising `TypeError`.
- Fixed `invoice-create` reporting a credit-covered invoice (`amount_due = 0`) as owing the full amount.
- `checkout-canary` now validates the returned `cs_` id and still expires the session when the readback fails (the error reports whether cleanup succeeded).
- Catalog sync and `product-upsert` validate API-returned `prod_`/`price_` ids before building readback paths.
- Webhook verification now HMACs the exact raw payload bytes (no lossy UTF-8 decode), rejects negative or non-integer tolerances (`invalid_tolerance`), and reports `replay_protection: enforced|disabled`; `verify-webhook --tolerance` must be >= 1.
- `StripeClient.request` raises `StripeError` for non-JSON or non-object success bodies instead of leaking a raw `JSONDecodeError`.
- Added `tests/test_money_risk_hardening.py`: hermetic coverage for webhook verify, transport/idempotency, key guards, the live mutation gate on every mutator, webhook upsert, catalog sync, B2B invoices, treasury telemetry, env-audit, and offline `doctor`.

## 0.2.0 (2026-12-02)

- Pinned tested default `Stripe-Version` header to `2026-11-18.endive` (`DEFAULT_STRIPE_API_VERSION`) in `legends_stripe/api.py`, preserving `STRIPE_API_VERSION` and `--api-version` overrides plus `STRIPE_API_VERSION=account` opt-out for account Workbench defaults, and surfaced effective `api_version` + source (`default_pin`, `env`, `cli`, `account`) in `doctor` and `doctor --live`.
- Extended `webhooks.py` and `verify-webhook` (`--event-style any|snapshot|thin`) to recognize and validate Stripe v2 thin `event_notification` (`v2.core.event`) payloads with constant-time `Stripe-Signature` HMAC verification, surfacing `event_style`, `related_object`, and `/v2/core/events/{id}` retrieval guidance (plus `fetch_v2_event`) while preserving 100% backwards compatibility for classic snapshot webhooks.
- Added machine-readable `routes.json` at repo root cataloging all 23 CLI subcommands and the v2 thin-event Python lane with HTTP endpoints, mutation/preview/confirm safety classes, and `$0`/read vs live-write risk tags.
- Verified invoice validation limits and fee references against `2026-11-18.endive` docs: updated `invoices.py` `custom_fields` bounds (`name <= 40` chars, `value <= 140` chars, max 4 fields), added Endive `invoice.parent.subscription_details.subscription` and `subscription.items.data[0].current_period_end` compatibility, and updated `telemetry.py` pricing reference constants (`0.7%` Stripe Billing PAYG, `0.4%`/`0.5%` Stripe Invoicing Starter/Plus).
- Refreshed `docs/AGENT-RECIPE.md`, `references/sources.md`, `wiki/`, and the attachable `knowledge/stripe/` pack (`0.2.0`) to document Stripe CLI `1.55.17`, the official `2027-01-11` Stripe MCP Agent-key cutoff (and deprecated `stripe/agent-toolkit` / `@stripe/mcp`), and the Stripe + `legends-gohighlevel` single-A/R-system-of-record operating pattern.
- Synced vendored `cto-legends` router skill pin (`ff90a8bd2348`) and `docs/router-provenance.json`.

## 0.1.5 (2026-11-22)

- Sync vendored `cto-legends` router skill pin (`69ddc4f68faa`), enforce LF line endings via `.gitattributes`, and standardize release artifact checksums.

## 0.1.4 (2026-11-21)

- Added outlined Legends Font SVG architecture cards (`assets/cards/r1/`) and `scripts/render_cards.py` covering agent handoff, three-pillar B2B invoicing and catalog governance overview, plain-english operator execution chains, two-chamber preview-first plan lock and live audit architecture, and ad-hoc script comparison matrix.
- Reorganized `README.md` to the evergreen CTO Legends architecture and collapsible reference standard while preserving `setup.py` and `MANIFEST.in` wheel mirroring for `.svg` card assets.
- Bumped package and attachable knowledge pack version to `0.1.4`.

## 0.1.3 (2026-11-11)

- Added first-class B2B Hosted Invoicing lifecycle commands (`invoice-radar`, `invoice-create`, `invoice-void`) and Python exports (`scan_invoice_radar`, `create_b2b_invoice`, `void_b2b_invoice`, `validate_invoice_custom_fields`, `validate_b2b_invoice_fields`).
- Enforced orphan-free 4-step B2B invoice creation (`Customer -> Draft send_invoice -> Bound InvoiceItem with invoice=draft.id -> Finalize + Readback`) locked by preview-first SHA-256 `plan_sha256` confirmation and per-step idempotency keys.
- Added offline validation for Stripe Invoicing `custom_fields` (maximum 4 fields, 30 printable characters per `name` and `value`), 500-character invoice descriptions/footers, and `days_until_due` (`1..365`).
- Added the `astro-b2b-invoice` server blueprint (`src/pages/api/stripe/b2b-invoice.ts`) and the `invoicing-and-b2b-settlement.md` knowledge vault runbook covering Hosted Invoice Page mechanics and Customer-Scheduled Invoice Payments governance.

## 0.1.2 (2026-11-10)

- Made `checkout-canary` (`run_checkout_canary`) preview-by-default across Test and Live modes, requiring `--apply --confirm-plan <plan_sha256>` (plus `--live` on live keys) before creating or expiring a disposable Checkout Session.
- Hardened `sign-webhook` and `verify-webhook` (`_resolve_webhook_secret_arg`) to refuse raw `whsec_...` secret literals on CLI `argv` (CWE-214), accepting secrets via `STRIPE_WEBHOOK_SECRET`, `--secret @<file>`, `--secret-file <file>`, or `--secret-stdin`.
- Hardened `validate_public_https_host`, `upsert_webhook_endpoint`, `probe_unsigned_webhook_gate`, and `check_custom_domain` with fail-closed DNS resolution, CGNAT (`100.64.0.0/10`) and non-global IP refusal, `ProxyHandler({})`, and pinned-IP TLS connections (CWE-918).
- Updated `python-webhook` blueprint to evaluate all `v1=` signature headers during webhook secret rotation and handle malformed `t=` values cleanly, and added `sk_`/`rk_` key prefix validation to `astro-portal`.
- Synced `README.md` subcommands (`catalog-export`, `product-upsert`) and Python API exports (`audit_env_file`, `build_price_map`, `build_treasury_telemetry`) with `legends_stripe/__init__.py`, restricted `_MACOS_SYSTEM_SYMLINKS` exemptions to `sys.platform == "darwin"`, and added `.legends-module`, `.legends-router-pin`, `setup.py`, control-char checks, and `whsec_` scanning to `MANIFEST.in` and `scripts/check_release.py`.

## 0.1.1 (2026-11-05)

- Aligned `README.md` command tables and examples with CLI subcommand names (`subscription-radar`, `checkout-canary`, `webhook-upsert`, `verify-webhook --payload @event.json --signature`, and `--apply --confirm-plan <plan_hash> --live`).
- Fixed `MANIFEST.in` source distribution inclusion rule (`include NOTICE.md`).
- Bumped package and attachable knowledge pack version to `0.1.1`.

## 0.1.0 (2026-11-05)

- Initial release of `legends-stripe` CLI, attachable `legends.knowledge-pack/v1` Stripe reference vault (`knowledge/stripe/pack.json`), and drop-in server blueprints (`astro-checkout`, `astro-webhook`, `astro-portal`, `python-webhook`).
- Added pure Python 3.11+ standard-library Stripe API v1 client with recursive bracket form-encoder, `sk_test_`/`sk_live_`/`rk_`/`pk_`/`whsec_` key classifier, `Idempotency-Key` support, and preview-first SHA-256 plan locking.
- Added `telemetry` for cent-level balance reconciliation, Stripe Drag fee breakdown, Revenue Stream drag analysis, and automatic zero-fee 3DS card verification filtering.
- Added `env-audit` and `price-map` for `.env` test/live key parity checking, empty variable detection, live `price_...`/`prod_...` verification, and `.env` / TypeScript constant generation.
- Added `catalog-audit`, `catalog-export`, `ladder-plan`, `catalog-diff`, `catalog-sync`, `product-upsert` (with cascading child-price deactivation on `--inactive`), and `checkout-canary`.
- Added `subscription-radar` for normalized MRR, `past_due` dunning queues, and double-billed customer detection across `customer_id` and customer email.
- Added `webhook-audit`, `webhook-upsert`, `webhook-probe`, `sign-webhook`, `verify-webhook`, and `custom-domain-check`.
