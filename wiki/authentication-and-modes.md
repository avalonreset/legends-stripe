# Authentication, Keys, and Modes

Stripe accounts operate in two isolated environments: **Test Mode** and **Live Mode**. Mixing credentials or resource IDs across modes is one of the most frequent causes of broken production checkouts.

## Key Classification

| Prefix | Kind | Mode | Valid for Server API (`/v1/*`) | Purpose |
|---|---|---|---|---|
| `sk_test_` | `secret` | `test` | Yes | Full server-side access in Test Mode |
| `rk_test_` | `restricted` | `test` | Yes (scoped) | Least-privilege server access in Test Mode |
| `sk_live_` | `secret` | `live` | Yes | Full server-side access in Live Mode |
| `rk_live_` | `restricted` | `live` | Yes (scoped) | Least-privilege server access in Live Mode |
| `pk_test_` | `publishable` | `test` | No | Client-side Stripe.js / Elements in Test Mode |
| `pk_live_` | `publishable` | `live` | No | Client-side Stripe.js / Elements in Live Mode |
| `whsec_` | `webhook_secret` | `agnostic` | No | HMAC-SHA256 signing secret for `Stripe-Signature` verification |

## Auditing Project `.env` Files (`env-audit`)

Applications frequently store `STRIPE_SECRET_KEY`, `STRIPE_PUBLISHABLE_KEY`, `STRIPE_WEBHOOK_SECRET`, and multiple `STRIPE_PRICE_*` variables in `.env`. Use `env-audit` to validate an environment file without exposing secret values:

```bash
legends-stripe env-audit --target-env .env --live
```

`env-audit` checks:
1. **Key Role Integrity**: Flags if a `pk_...` or `whsec_...` token is accidentally assigned to `STRIPE_SECRET_KEY`.
2. **Mode Parity**: Flags `key_mode_mismatch` if a `test` secret key is paired with a `live` publishable key (or vice versa).
3. **Empty Stripe Variables**: Flags any `*STRIPE*` variable with an empty value.
4. **Live Price and Product Verification (`--live`)**: Queries each `price_...` and `prod_...` ID against the configured Stripe account and confirms that the resource exists in that mode, `price.active` is `true`, and `product.active` is `true`.

## API Version Pinning (`Stripe-Version`)

`legends-stripe` pins `Stripe-Version: 2026-11-18.endive` by default so breaking Stripe release trains never alter response shapes silently.

- Inspect the active version and source (`default_pin`, `env`, `cli`, or `account`) via `legends-stripe doctor` or `legends-stripe doctor --live`.
- Override for a single run with `--api-version <version>` or in `.env` via `STRIPE_API_VERSION=<version>`.
- Opt out to the Stripe account Workbench default by setting `STRIPE_API_VERSION=account` or passing `--api-version account`.

## Stripe MCP Agent-Key Cutoff (`2027-01-11`) and Legacy Deprecations

`legends-stripe` intentionally calls Stripe REST endpoints directly rather than relying on ambient MCP. For separate operator workflows that connect to Stripe's official hosted MCP (`https://mcp.stripe.com`):

- **Official `2027-01-11` cutoff**: Starting January 11, 2027, Stripe MCP stops accepting full-access secret keys (`sk_...`) and non-agent restricted API keys (`rk_...`), returning HTTP `401` with an OAuth discovery challenge. Authorize an **Agent API key** (via Stripe Dashboard > Developers > API keys > "Authorizing agent access to your account") or reconnect via OAuth before `2027-01-11`.
- **Deprecated legacy packages**: `stripe/agent-toolkit` is frozen at `ai-packages-final`; `@stripe/agent-toolkit`, `stripe-agent-toolkit`, `@stripe/mcp`, `@stripe/ai-sdk`, and `@stripe/token-meter` are deprecated with no further security fixes.

## Related Runbooks

- [Index](index.md)
- [Catalog Governance and Price Ladders](catalog-and-price-ladders.md)
- [Troubleshooting and Failure Modes](troubleshooting.md)
