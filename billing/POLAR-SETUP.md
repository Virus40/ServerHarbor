# Polar setup for ServerHarbor v0.8.0

The v0.8.0 release candidate already contains the user's supplied production configuration. The checkout buttons are mapped in the confirmed order: first monthly, second lifetime, third annual. Do not rerun the setup script unless you intend to change the public configuration, such as to test a separate sandbox build. No checkout prices, purchases or account approval have yet been verified live. The user confirmed sandbox activation in v0.6.3. To preserve an existing sandbox-configured Flatpak, use scripts/import-installed-polar.py --mode sandbox before rebuilding; it reads only the installed public configuration.

Start at https://sandbox.polar.sh/ so you can test without real charges. Production is separate at https://polar.sh/. No VPS, custom checkout page, merchant access token or webhook endpoint is required for this public-client design.

## Create Polar products

In the Polar organization, create a License Keys benefit under Catalog → Benefits. Name it **ServerHarbor Pro License**. Use an optional prefix such as SERVERHARBOR. Leave Expires, Limit Activations and Limit Usage disabled. The app uses a shared benefit for all Pro plans, with no device binding or credit quota. Polar grants it when purchased and revokes it when access ends. A recurring license may have no expiry timestamp; its actual status is what matters.

Under Catalog → Products, create the following fixed USD products and attach the **same** benefit to each:

| Product | Price | Billing |
|---|---:|---|
| ServerHarbor Pro Monthly | $5.99 | Every month |
| ServerHarbor Pro Annual | $59.99 | Every year |
| ServerHarbor Pro Lifetime | $79.99 | One-time |

Annual saves $11.89 versus twelve monthly payments. Do not add a trial, device activation cap, usage cap or expiration for the lifetime benefit. Ensure the displayed prices match the app. Do not buy the plans simultaneously; the app grants the same Pro feature set regardless of plan.

Under Catalog → Checkout Links, create one permanent link for each product (not a multi-product checkout). Copy the URL from its Link tab. Avoid checkout session URLs; sessions expire. Use the original unmodified link without query parameters. Collect:

- Environment: sandbox or live.
- Public Organization UUID from Settings → General.
- Public Pro License benefit UUID (the benefit detail page or dashboard's identifier).
- Organization slug (the part after polar.sh/ in your organization's customer portal URL).
- The permanent monthly, annual, and lifetime checkout links.

Do **not** copy access tokens, API secrets, merchant credentials, or customer license keys into source or build configuration.

## Upgrade from an existing sandbox source copy

Keep the extracted live release separate. Copy it into a new sandbox source directory, then copy only the existing sandbox serverharbor/billing_config.json into that directory. Test that the configured mode is sandbox before building. Existing customer licenses remain valid; do not purchase again just to test the input fix.

## Build and verify locally

From the extracted source directory on CachyOS:

```fish
python3 scripts/configure-polar.py
bash scripts/build-local-flatpak.sh
flatpak run io.github.virus40.ServerHarbor --version
flatpak run io.github.virus40.ServerHarbor
```

The interactive script writes only the public configuration. Enter sandbox when testing. Then open Upgrade. Test checkout using Polar's sandbox payment procedure, retrieve the license from your test customer portal, paste it into Activate / restore license, and confirm Pro features open. Test reopening the app, renewal and cancellation (including access through the paid period and revocation after), lifetime restoration, refund/revocation, malformed/wrong benefit keys, and temporary network loss. Confirm all existing saved layouts and profiles survive a downgrade. Test the actual price and one-time/recurring setting in each hosted checkout before live sales. The app cannot independently inspect catalog prices from public links; correct them in Polar and rebuild if necessary.

The free edition with no stored key makes no license-validation calls. A valid license is scoped to the configured organization plus benefit. Only a granted response over HTTPS unlocks Pro. A saved license key is not a saved entitlement; there must be a fresh network validation at startup. The app automatically checks every ten minutes; if network request fails, any already-granted access lasts no more than 30 minutes from its last successful check (or earlier expiry), and explicit denial locks immediately. An active lifetime license does not require another payment but still requires verification online. Local unlink does not cancel a purchase; users manage billing and retrieve their license in the portal. Keys are owner-only local secrets. No tamper-proof DRM is claimed, and users can share keys if no device limits are configured.

## Live and distribution

Complete Polar's merchant review and verified payout/account requirements. Polar may require a publicly reachable product page and verified support email; no custom domain or billing backend is technically necessary for the application. A public code/release page documenting the product may be a practical option to ask Polar about. Do not assume approval. Repeat the sandbox checklist in the separate production configuration and do not publish sandbox links. Use the same real product prices and benefit settings.

For KDE Discover public distribution, create an upstream project repository/release, decide the final license and app ID namespace, get human review of the code, and test the Flatpak on real Linux systems. See current Flathub rules:
- https://docs.flathub.org/docs/for-app-authors/requirements
- https://docs.flathub.org/docs/for-app-authors/submission

Flathub explicitly requires disclosure of included AI-generated material and prohibits AI-generated/AI-assisted submission manifests and AI-generated or automated submission PR interactions. This package only includes an AI-generated **local development** manifest; do not submit it. A human maintainer must independently author official packaging and submission materials. No publication or approval is implied.

References:
- https://polar.sh/docs/features/benefits/license-keys
- https://polar.sh/docs/features/benefits/validate-license-keys
- https://polar.sh/docs/features/checkout/links
- https://polar.sh/docs/features/customer-portal/introduction
- https://polar.sh/docs/merchant-of-record/review-checklist

Previous Stripe implementation/tests remain in the development source for continuity, but v0.6's actual desktop uses Polar only; no Stripe service is required.

If Polar returns a non-JSON HTTP 403, the public API request may be refused at an edge/security service before normal license validation. The client identifies itself truthfully as ServerHarbor with its version. If it still fails, record the safe status and Ray ID shown, if supplied, and contact Polar support. Do not paste license keys or raw response bodies into support chats.
