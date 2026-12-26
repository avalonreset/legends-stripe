"""legends-stripe: portable Stripe payments, catalog governance, B2B invoicing, treasury telemetry, and webhook fortification CLI."""

__version__ = "0.2.1"

from .api import (
    DEFAULT_STRIPE_API_VERSION,
    MONEY_GUARD_WEBHOOK_EVENTS,
    StripeClient,
    StripeError,
    classify_key,
    classify_stripe_key,
    load_dotenv_file,
    resolve_api_version,
    scrub_secrets,
    validate_idempotency_key,
)
from .blueprints import get_blueprint, list_blueprints
from .catalog import (
    audit_catalog,
    diff_catalog_spec,
    export_catalog_spec,
    generate_ladder_spec,
    run_checkout_canary,
    sync_catalog_spec,
    upsert_product,
)
from .env_tools import audit_env_file, build_price_map
from .invoices import (
    create_b2b_invoice,
    scan_invoice_radar,
    validate_b2b_invoice_fields,
    validate_invoice_custom_fields,
    void_b2b_invoice,
)
from .subscriptions import scan_subscription_radar
from .telemetry import build_treasury_telemetry, render_telemetry_markdown
from .webhooks import (
    audit_webhooks,
    check_custom_domain,
    fetch_v2_event,
    inspect_webhook_event_payload,
    probe_unsigned_webhook_gate,
    sign_stripe_webhook_payload,
    upsert_webhook_endpoint,
    verify_stripe_webhook_signature,
)

__all__ = [
    "__version__",
    "DEFAULT_STRIPE_API_VERSION",
    "MONEY_GUARD_WEBHOOK_EVENTS",
    "StripeClient",
    "StripeError",
    "classify_key",
    "classify_stripe_key",
    "load_dotenv_file",
    "resolve_api_version",
    "scrub_secrets",
    "validate_idempotency_key",
    "audit_env_file",
    "build_price_map",
    "build_treasury_telemetry",
    "render_telemetry_markdown",
    "audit_catalog",
    "export_catalog_spec",
    "generate_ladder_spec",
    "diff_catalog_spec",
    "sync_catalog_spec",
    "upsert_product",
    "run_checkout_canary",
    "scan_subscription_radar",
    "scan_invoice_radar",
    "create_b2b_invoice",
    "void_b2b_invoice",
    "validate_invoice_custom_fields",
    "validate_b2b_invoice_fields",
    "audit_webhooks",
    "upsert_webhook_endpoint",
    "probe_unsigned_webhook_gate",
    "sign_stripe_webhook_payload",
    "verify_stripe_webhook_signature",
    "inspect_webhook_event_payload",
    "fetch_v2_event",
    "check_custom_domain",
    "list_blueprints",
    "get_blueprint",
]
