# Primary Sources

All operational rules and schema validators in `legends-stripe` are grounded in official Stripe API documentation and RFC standards:

1. **Stripe API Reference (v1 REST, Versioning, Form-Encoding, and Authentication)**:
   - https://docs.stripe.com/api
   - https://docs.stripe.com/api/versioning (tested default pin: `2026-11-18.endive`)
   - https://docs.stripe.com/changelog
   - https://docs.stripe.com/api/authentication
   - https://docs.stripe.com/api/idempotent_requests
2. **Products, Prices, and Lookup Keys**:
   - https://docs.stripe.com/api/products/object
   - https://docs.stripe.com/api/prices/object
   - https://docs.stripe.com/products-prices/manage-prices
3. **Statement Descriptors (5 to 22 ASCII Character Rules)**:
   - https://docs.stripe.com/get-started/account/statement-descriptors
4. **Hosted Checkout Sessions, Customer Portal, and Custom Domains**:
   - https://docs.stripe.com/api/checkout/sessions
   - https://docs.stripe.com/payments/checkout/custom-domains
   - https://docs.stripe.com/customer-management/integrate-customer-portal
5. **Webhooks, HMAC-SHA256 Signatures, v2 Thin Events, and Subscription Lifecycle**:
   - https://docs.stripe.com/webhooks
   - https://docs.stripe.com/webhooks/signatures
   - https://docs.stripe.com/billing/subscriptions/webhooks
   - https://docs.stripe.com/events/how-events-work
   - https://docs.stripe.com/api/v2/core/events/object
   - https://docs.stripe.com/api/v2/core/events/retrieve
6. **Balance, Balance Transactions, Charges, Payout Reconciliation, and Pricing**:
   - https://docs.stripe.com/api/balance/balance_object
   - https://docs.stripe.com/api/balance_transactions/object
   - https://docs.stripe.com/api/charges/object
   - https://docs.stripe.com/api/payouts/object
   - https://stripe.com/pricing (Stripe Billing 0.7% pay-as-you-go; Stripe Invoicing 0.4% Starter / 0.5% Plus; US online card 2.9% + $0.30)
7. **Stripe Invoicing, Hosted Invoice Page, and B2B Settlement**:
   - https://docs.stripe.com/invoicing
   - https://docs.stripe.com/api/invoices/object
   - https://docs.stripe.com/api/invoices/create (`custom_fields`: max 4 fields, `name` <= 40 chars, `value` <= 140 chars on `2026-11-18.endive`)
   - https://docs.stripe.com/api/invoiceitems/object
   - https://docs.stripe.com/invoicing/hosted-invoice-page
8. **Stripe CLI, Official Hosted MCP, and Agent API Key Policy**:
   - https://github.com/stripe/stripe-cli/releases (reference baseline: Stripe CLI `1.55.17`)
   - https://docs.stripe.com/mcp (hosted remote MCP at `https://mcp.stripe.com`; official **2027-01-11** cutoff for full-access secret keys and non-agent restricted keys)
   - https://docs.stripe.com/keys#agent-keys (Agent API key authorization tag)
   - https://github.com/stripe/agent-toolkit (deprecated `ai-packages-final`: `@stripe/agent-toolkit`, `stripe-agent-toolkit`, `@stripe/mcp`, `@stripe/ai-sdk`, `@stripe/token-meter`)
