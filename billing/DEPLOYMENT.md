> **Legacy reference only (v0.4/v0.5 Stripe prototype).** ServerHarbor v0.6 uses Polar. Do not deploy this service for the current desktop client. See [Polar setup](POLAR-SETUP.md).

# Billing deployment — test mode first

This release contains a functioning Stripe API client, WSGI service, purchase store, signed-entitlement issuer and desktop client. It does **not** contain a live Stripe account, payment credentials, a deployed endpoint or real transactions. Do not accept live payments before an independent security review, real test-mode checkout/renewal/cancellation/restore tests, support and refund procedures, and applicable business/tax requirements are handled. No installer runs or payment is made automatically.

## 1. Create the three prices in Stripe

In your own Stripe **test mode** dashboard, create the ServerHarbor Pro product and exactly these USD prices:

| Plan | Cents | Type | Interval |
|---|---:|---|---|
| Monthly | 599 | Recurring | Every month |
| Annual | 5999 | Recurring | Every year |
| Lifetime | 7999 | One-time | None |

Annual saves $11.89 relative to 12 monthly charges ($71.88). Disable Adaptive Pricing/local currency conversion in Stripe for this USD-only implementation; verify actual charged currency. No trial, discount coupons or plan switching are required. Record the three Stripe price IDs. Configure a customer portal allowing customers to view invoices, update payment methods and cancel at the **end of their paid billing period**. Disable subscription price switching (the purchase is bound to its original plan); if changing plans is needed, support the customer through cancellation and a new purchase after expiry. Configure Stripe's renewal and failed-payment notices and retry settings. Copy the portal configuration ID. Keep test and live Stripe accounts/configs, databases, keys and endpoints separate.

The reference service pins Stripe API version 2024-06-20 to the invoice/payment object shape it validates; do not change that header without migrating and testing the integration against Stripe. Review https://docs.stripe.com/api/versioning and https://docs.stripe.com/billing/subscriptions/customer-portal for setup. Use Stripe-provided **test** payment methods with test keys, never real card details in testing.

## 2. Create separate signing keys and data directory

Run on the backend host, not on each customer server. Choose a secure directory accessible only by the dedicated billing service account. Example (replace paths as needed):

```bash
umask 077
mkdir -p "$HOME/serverharbor-billing-test"
openssl genpkey -algorithm ED25519 -out "$HOME/serverharbor-billing-test/signing.pem"
openssl pkey -in "$HOME/serverharbor-billing-test/signing.pem" -pubout -out "$HOME/serverharbor-billing-test/public.pem"
chmod 600 "$HOME/serverharbor-billing-test/signing.pem"
```

Back up the signing private key and persistent SQLite database securely. Lifetime offline backups rely on the same public key remaining trusted in future desktop versions. Key rotation/migration and loss-of-recovery-code support need a reviewed operational procedure. Do not send secrets here, store credentials in Git or copy the private key into a desktop Flatpak.

## 3. Configure the service

Copy the **source** to your managed billing host. A dedicated HTTPS subdomain you control is required; private IPs, HTTP and example.invalid are not production endpoints. Use a TLS reverse proxy (e.g. your existing reverse-proxy setup) to reach localhost:8787. Set these environment variables securely via the service manager, not in a world-readable file or command history.

| Variable | Value |
|---|---|
| SH_PUBLIC_ORIGIN | https://your-billing-domain (actual HTTPS origin) |
| SH_STRIPE_MODE | test initially, live only after verification |
| SH_STRIPE_SECRET | Stripe server API secret or appropriately scoped restricted key |
| SH_PRICE_MONTHLY | test monthly price ID |
| SH_PRICE_ANNUAL | test annual price ID |
| SH_PRICE_LIFETIME | test one-time price ID |
| SH_PORTAL_CONFIGURATION | test customer portal configuration ID |
| SH_SIGNING_KEY | absolute path to private signing.pem |
| SH_BILLING_DB | absolute path to persistent purchases.sqlite |
| SH_STRIPE_AUTOMATIC_TAX | false by default; true only once the Stripe Tax account/configuration is ready |

The service validates the price amount, currency, recurrence and test/live mode at checkout. Automatic tax is optional and not enabled by default; obtain appropriate tax and legal guidance for live sales.

For local development (loopback only):

```bash
cd /path/to/ServerHarbor-v0.4.0
python3 -m billing.service
```

For a deployed service, use a maintained production WSGI server (for example Gunicorn), HTTPS at the reverse proxy, a dedicated unprivileged user, and a persistent, backed-up owner-only database. Example once Gunicorn is installed in a deployment venv:

```bash
gunicorn --workers 2 --threads 4 --timeout 120 --bind 127.0.0.1:8787 'billing.service:create_app()'
```

Configure request limits (2 KiB request body; conservative per-IP rate limits and stricter Checkout creation limits), TLS, no sensitive request header/body logging, monitoring for failures, process supervision, secret rotation and backups. The local WSGI demo is not a production web server. The service has no public listing endpoint; recovery codes are high-entropy bearer secrets, stored hashed server-side. Stripe API keys and signing keys are never sent to desktop clients.
The client uses only HTTPS POST requests and refuses redirects; browser checkout/portal URLs are restricted to Stripe HTTPS domains.

## 4. Build a test Flatpak with the **public** key

Copy only the public PEM from the billing host to your build desktop. Run in the source root:

```fish
python3 scripts/configure-billing.py --api-url https://YOUR-REAL-TEST-DOMAIN --public-key /path/to/public.pem --mode test
bash scripts/build-local-flatpak.sh
flatpak run io.github.virus40.ServerHarbor
```

The local build includes only public endpoint, public key, Python desktop files and dependencies; the billing backend, database and secret keys are not packaged. Billing-configured builds disable the normal --pro-preview flag. The synthetic UI smoke test uses temporary fixtures only and cannot grant access to real profiles. Default unconfigured builds allow local preview but never initiate a real payment.

Click Upgrade, select a plan, review the price and open Stripe's hosted test checkout in the browser. Card details are never entered into ServerHarbor. Return and click Check purchase. The billing service retrieves live canonical Stripe objects via the server-only API key rather than trusting browser redirects or client claims. The app requests status at startup and every ten minutes while running, and immediately on demand; during the first 15 minutes after opening checkout, pending purchases are checked approximately every 20 seconds. The server derives paid-through time from verified paid invoices and matching non-prorated subscription line periods, rather than trusting a subscription's currently scheduled end date. Failed renewal doesn't extend the lease. Stripe handles recurring charges and dunning. No webhook receiver is required in this polling implementation; at larger scale, signed webhook-driven reconciliation and a background job queue are recommended to reduce provider API traffic. The browser return page never unlocks Pro.

## 5. Acceptance checklist before live activation

- Verify actual Checkout prices, first payment and renewals with Stripe test mode and test clocks. Check all three purchase flows, pending and failed payments, renewal failure, cancellation at paid-period end, refund, dispute/revocation and portal behavior.
- Test recovery code on a fresh app data directory, lifetime offline backup on a second machine, incorrect/tampered signature, expired lease, clock changes, unavailable billing service and checkout retry. Keep test and live signing keys separate; mode is also included in signed claims.
- Confirm free profile limit, locked extra profiles after expiration, restored extras on reactivation, dashboard settings preserved; no remote service/container is stopped by a downgrade itself except an interactive local SSH shell outside the Free slots. In-flight mutations already authorized are allowed to finish.
- Ensure price and paid-feature details are accurate in the app, website and store metadata. Configure legal business/payment details, privacy notice, tax handling, cancellation, refund terms, support, account verification and ongoing monitoring. Provide a reviewer-access arrangement (e.g. dedicated signed test/review entitlements) without shipping a universal production unlock flag.
- After an independent security review and complete real test-mode acceptance, create equivalent **live** Stripe prices/portal and a separate live key/database. Set SH_STRIPE_MODE=live, configure a live desktop build with --mode live, and repeat verification before collecting money.

## Entitlement behavior and trade-offs

Subscriptions auto-renew through Stripe, with signed leases limited to the earlier of the verified paid-through boundary and 24 hours. If a user is offline more than 24 hours they must reconnect to verify an otherwise paid subscription; no grace beyond paid-through. Offline expiry never erases a profile or dashboard settings. Lifetime purchases have non-expiring signed grants; use the recovery code to restore online or export the private signed lifetime backup for offline restoration. When online, a verified refund/dispute revokes lifetime access. An old offline lifetime backup can be used offline until the next online check (permanent offline operation versus immediate revocation is an unavoidable trade-off). Do not promise DRM-proof enforcement: users can modify a local open-source/available-source client or change their machine clock. The backend never grants a signed entitlement based on a local flag. Recovery code and backup act as bearer credentials and should be kept in a password manager. A lost code with no backup cannot automatically be recovered by this version; a support/identity-verified recovery process is still required.

## Flathub / KDE Discover

Build and install using scripts/build-local-flatpak.sh for private testing. Public publication requires a stable upstream repository/release, verified developer identity/app-ID ownership, legal redistribution and license choices, real screenshots, accurate metadata, and human-reviewed stable release. Current Flathub policy allows paid unlocks with meaningful benefit, reasonable upfront disclosed pricing and full access for reviewers, but requires case-by-case review. It prohibits AI-generated or AI-assisted **submission manifests** and automated/AI-generated submission PRs, descriptions, comments and reviews; the supplied manifest is local development only. A human maintainer must independently author the actual submission manifest and submission interactions and disclose affected generated code/docs/assets. No public listing has been created and no store approval is implied. See https://docs.flathub.org/docs/for-app-authors/requirements and https://docs.flathub.org/docs/for-app-authors/submission.
