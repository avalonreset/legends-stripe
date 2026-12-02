# Operating legends-stripe

This is an on-demand module recipe, not a registered skill. The central `cto-legends` router owns discovery.

## Select knowledge first

Read [the Stripe knowledge vault](../wiki/index.md). Choose the runbook matching the requested outcome. Follow its [primary sources](../references/sources.md) when Stripe API versions, field limits, or webhook event semantics matter. The vault is reusable knowledge; the user's private workspace holds account IDs, `.env` files, receipts, and business decisions.

## Readiness

1. Run `legends-stripe doctor` (or `cto-legends run legends-stripe -- doctor`). This is offline, free, and verifies Python 3.11+, local knowledge pack integrity, the effective `Stripe-Version` pin (`2026-11-18.endive` by default), and Stripe key prefix classification (`sk_test_`, `sk_live_`, `rk_test_`, `rk_live_`).
2. For authorized live reads or Test Mode work, ensure `STRIPE_SECRET_KEY` is supplied in the environment or via `--env-file <path>`. Never echo secret keys (`sk_`, `rk_`, `whsec_`) to terminal output or logs.
3. Run `legends-stripe doctor --live` to verify connectivity against `GET /v1/account` and confirm the active mode (`test` vs `live`) plus effective `Stripe-Version` header and source (`default_pin`, `env`, `cli`, or `account`). Override the default pin via `STRIPE_API_VERSION` or `--api-version`, or opt out to the Stripe account Workbench default via `STRIPE_API_VERSION=account` (or `--api-version account`).
4. Mutating commands (`catalog-sync`, `product-upsert`, `webhook-upsert`, `invoice-create`, `invoice-void`, `checkout-canary`) are preview-first and return a deterministic `plan_sha256` (`plan_id`). Applying requires `--apply --confirm-plan <sha256>`, and mutating a `live` account requires an explicit additional `--live` flag. See [routes.json](../routes.json) for the machine-readable catalog of all commands, HTTP endpoints, safety classes, and `$0`/read vs live-write risk tags.

| Goal | Command | Interpretation |
|---|---|---|
| Offline readiness | `doctor` | Checks Python 3.11+, key mode classification, effective `Stripe-Version` pin (`2026-11-18.endive`), and knowledge pack hashes |
| Live account check | `doctor --live` | Verifies `/v1/account` charges/payouts readiness, mode (`test` vs `live`), and effective `api_version` + source |
| Knowledge & blueprints | `resources` | Lists verified knowledge pack files and integration blueprints |
| Treasury reconciliation | `telemetry [--markdown] [--redact-pii]` | Reconciles balance, Gross Revenue, Stripe Drag fees, Revenue Streams, and Net Cash |
| Audit `.env` Stripe vars | `env-audit --target-env .env [--live]` | Checks test/live key parity, empty vars, and live `price_...`/`prod_...` status |
| Map active Prices | `price-map [--format json\|dotenv\|ts]` | Exports active Products and Prices to JSON, `.env` lines, or TypeScript constants |
| Audit catalog health | `catalog-audit` | Flags >500-char descriptions, bad statement descriptors, orphans, and missing `lookup_key` |
| Export catalog spec | `catalog-export [--prefix NAME]` | Exports active Products and Prices to `stripe-catalog-spec/v1` JSON |
| Plan price ladder | `ladder-plan --prefix NAME --amounts ...` | Generates a validated `stripe-catalog-spec/v1` price ladder offline |
| Diff catalog spec | `catalog-diff --spec FILE` | Compares a `stripe-catalog-spec/v1` file against the Stripe account |
| Sync catalog spec | `catalog-sync --spec FILE [--apply --confirm-plan HASH]` | Preview-first idempotent Product and Price creation with readback |
| Upsert / archive Product | `product-upsert --name NAME [--inactive]` | Preview-first Product create/update; `--inactive` cascades deactivation to child Prices |
| Zero-charge Checkout test | `checkout-canary` | Creates a disposable Checkout Session, verifies URL, and immediately expires it |
| Subscription & MRR radar | `subscription-radar [--redact-pii]` | Calculates MRR, lists `past_due` dunning, and detects double-billed customers |
| B2B Invoice & A/R radar | `invoice-radar [--redact-pii]` | Scans B2B `send_invoice` receivables, overdue aging, draft orphans, and custom-field limits |
| Issue B2B Hosted Invoice | `invoice-create --amount-cents N --title TITLE ...` | Preview-first 4-step orphan-free B2B Hosted Invoice (`send_invoice`) creation with readback |
| Void open B2B Invoice | `invoice-void --invoice-id in_...` | Preview-first void of an open Stripe invoice with readback verification |
| Audit webhook endpoints | `webhook-audit [--expected-url URL]` | Verifies the 5-event Soft-Land Subscription Lifecycle contract and flags duplicates |
| Upsert webhook endpoint | `webhook-upsert --url URL [--apply --confirm-plan HASH]` | Preview-first webhook endpoint creation or update |
| Probe unsigned gate | `webhook-probe --url URL` | Sends an unsigned `POST {}` to verify HTTP 400/401/403 rejection |
| Sign / verify webhook | `sign-webhook` / `verify-webhook [--event-style any\|snapshot\|thin]` | Offline HMAC-SHA256 `Stripe-Signature` generator and constant-time verifier for both v1 snapshot and v2 thin `event_notification` payloads (`/v2/core/events/{id}` guidance) |
| Check custom domain DNS | `custom-domain-check --hostname HOST` | Checks public DoH CNAME (`hosted-checkout.stripecdn.com`), ACME TXT, and HTTPS |
| Drop-in code blueprints | `blueprint --name astro-checkout\|astro-webhook\|astro-portal\|astro-b2b-invoice\|python-webhook` | Outputs production-ready server endpoints with raw-body signature verification |

## Upstream toolchain, MCP cutoff, and CRM synergy

- **Stripe API version pin**: `legends-stripe` defaults to `Stripe-Version: 2026-11-18.endive` (`DEFAULT_STRIPE_API_VERSION`) so calls do not float silently onto breaking release trains. Use `STRIPE_API_VERSION` or `--api-version` to pin another version, or set `STRIPE_API_VERSION=account` to opt out to the Stripe account Workbench default.
- **Stripe CLI and Official Stripe MCP (`2027-01-11` Agent-key cutoff)**: Keep optional local Stripe CLI installations updated to the `1.55.17` baseline (`stripe version`). `legends-stripe` runs deterministic direct REST over Python's standard library rather than ambient MCP; if a separate workflow connects to Stripe's hosted remote MCP (`https://mcp.stripe.com`), note that starting **January 11, 2027 (`2027-01-11`)**, Stripe MCP will reject full-access secret keys and non-agent restricted API keys with HTTP `401` and an OAuth discovery challenge (requiring an Agent API key or OAuth). Legacy `stripe/agent-toolkit` packages (`@stripe/agent-toolkit`, `stripe-agent-toolkit`, `@stripe/mcp`, `@stripe/ai-sdk`, `@stripe/token-meter`) are deprecated at `ai-packages-final` with no further security fixes.
- **Stripe + `legends-gohighlevel` single-A/R-system-of-record synergy**: When operating alongside `legends-gohighlevel`, treat **Stripe** as the single authoritative Accounts Receivable (A/R), invoicing, subscription, and cash-settlement ledger (`invoice-create`, `invoice-radar`, `subscription-radar`, `telemetry`), and treat GoHighLevel as the CRM, pipeline, and customer-communications system of record. Store Stripe `cus_...`, `in_...`, and `hosted_invoice_url` references in CRM notes/opportunity fields instead of issuing duplicate native invoices in both systems, preventing split-brain balances, double dunning, and broken reconciliation.

## Optional knowledge pack

The vault also ships as an attachable Empire knowledge pack (`knowledge/stripe/pack.json`, schema `legends.knowledge-pack/v1`, suggested home `wiki/library/legends-stripe/stripe`). Attachment is optional and explicit: preview the transaction into a selected vault, review it, then apply with the reviewed plan hash. See [knowledge packs](KNOWLEDGE-PACK.md) for the exact commands and ownership table.

## Limits and safety

- HTTPS `api.stripe.com` origin only for Stripe API traffic, with automatic HTTP redirects disabled.
- Never print `sk_live_`, `sk_test_`, `rk_`, or `whsec_` values in terminal output, logs, or receipts.
- Never read local browser profile databases, DPAPI stores, or global credential stores; read keys strictly from environment variables or an explicit `--env-file <path>`.
- Never spawn hidden consoles, execution-policy bypass shell wrappers, or bulk file-overwrite loops.
- Never execute mutations against a `live` key without explicit user authorization for the exact reviewed `plan_sha256` and `--live`.
- Archiving a Product with `product-upsert --inactive` automatically cascades `active=false` to its active child Prices so orphaned active Prices are not left behind.
