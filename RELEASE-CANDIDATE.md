# Historical RC qualification — ServerHarbor 1.0.0

RC3 follows owner-reported RC2 UI smoke success (15/15 each tier) and fixes the reported setup/test errors and resource warnings. Existing upstream license and screenshots are intentionally not replaced. The checker now also requires an HTTPS link to the approved proprietary license. RC4 adds additional cached package queries and starts native Windows UI qualification. See [Cross-platform qualification](CROSS-PLATFORM.md). Repeat target tests before stable promotion.

**Historical RC checklist.** The owner reported RC4 automated and graphical qualification plus remembered SSH login, sandbox Pro restart and revocation success. The current 1.0.0 preparation uses [LINUX-RELEASE.md](LINUX-RELEASE.md) for status and remaining sign-off. Keep the working RC4 source tag and Flatpak bundle for rollback. The procedures below describe the earlier candidates and remain useful for independent testing; historical status statements do not describe the current source version.

## 1. Local testing

This RC installs the intended upstream identity separately from RC1. Keep the old app and its data untouched while testing. The shipped public-only Polar configuration is live; no real purchase is needed to test the app. If your installed copy is the working sandbox build, preserve the sandbox configuration before building:

```fish
python3 scripts/import-installed-polar.py --mode sandbox --from-legacy
python3 scripts/check-release.py --mode sandbox
bash scripts/build-local-flatpak.sh
```

If import fails, stop and correct sandbox configuration using the Polar setup documentation rather than testing a live checkout by accident. If testing the unmodified live-configured candidate, run the check with `--mode live` instead and do not submit payment while testing. The local test build labels its bundle with the environment; the new installed ID is distinct from RC1 and each environment has its own license records. The build script uses the renamed private development manifest, **not a Flathub submission manifest**. Keep sandbox config changes in a separate extracted build copy.

```fish
flatpak run io.github.virus40.ServerHarbor --version
flatpak run --env=G_DEBUG=fatal-criticals io.github.virus40.ServerHarbor --ui-smoke-test
flatpak run --env=G_DEBUG=fatal-criticals io.github.virus40.ServerHarbor --ui-smoke-test --pro-preview
flatpak run io.github.virus40.ServerHarbor --keyring-check
```

Smoke runs use only a temporary fixture store, not your license, SSH profiles or local model; these commands do not open the normal profile store. If you want to import profiles, follow section 3 before your first normal launch. The keyring check detects an available backend but does not prove that your first remembered password saves. Real graphical and remote testing remains mandatory. Never enable fatal-criticals in normal use.

## 2. Target desktop and billing QA

RC1 evidence reported by the owner: version 1.0.0-rc1, 15/15 mapped Free pages and 15/15 mapped Pro-preview pages with expected fixtures, grouped navigation and appearance creation, focused Assistant redraw and Pro custom-card preview passed with GTK fatal criticals enabled. This is valuable target desktop evidence for RC1, not a real remote/billing test or RC2 result. Repeat after the identity change.

Use an authorized disposable Linux VM/container-capable test host, with a test account and data you can replace. Do not exercise upgrades, repairs, deployment or migration on production services. Record actual outcomes (Pass/Fail/Not run), date, desktop/runtime and any reproducible errors; do not count a mock or source test as a real integration pass.

| Group | Required checks |
|---|---|
| KDE Wayland and another tested Linux desktop | Install, launch, minimize, resize, keyboard navigation, close and reopen; run both 15-page smoke tests with fatal criticals; normal tab switching, focused assistant redraw, close during requests; inspect text, tooltips, contrast and light/dark appearance. |
| Free tier | First launch empty; add/edit/remove and restart; 2 active servers, no third unless Pro. Default port, SSH key/agent, password, host fingerprint confirmation, changed fingerprint refusal, auto-connect, reconnect and network loss. Verify a first remembered password, restart, successful saved sign-in, forget, and unavailable keyring fallback. |
| Core remote tools | Overview measurements, systemd and Docker inventories, ordinary and explicitly authorized admin access, read-only logs, interactive shell, file browse/upload/download, package update list and guided setup. Confirm failures appear locally without treating a valid SSH connection as broken. |
| Pro features | Third server and dashboard layout restore; Compose deploy only a disposable stack; read-only update detection and simulation; history export; HarborGuard findings and change history; Time Machine test-file capture and reviewed restore; Intelligent Recovery on a deliberately failing disposable service; Migration staged copy between independently verified endpoints, checksum and partial-transfer handling. |
| Assistant | Local scan, evidence/uncertainty, bounded logs, authorized Docker retry and deliberate offline operation. If testing Ollama, use a trusted local desktop model with cloud disabled; inspect exact prompt, decline sending sensitive material, confirm generated text cannot perform actions. Switch profile/lose entitlement mid-request and check stale result is discarded. |
| Checkout | In the Polar sandbox, verify all three product names, USD prices ($5.99, $59.99, $79.99), different checkout links, recurring versus one-time payments, and customer portal. No card details entered into ServerHarbor. |
| Subscription | Use actual sandbox subscription lifecycle events supported by Polar. Test initial grant, renewal, cancellation after paid period, failed renewal, expiry/revocation, refund as applicable, restart, and restore. Confirm paid-through behavior with Polar, not just a local clock change. |
| Lifetime | Confirm a one-time charge and non-expiring grant; restore on restart or another installation provided the benefit remains granted. Verify refund/revocation separately. Online checks are still required; no promise of perpetual offline access. |
| License failures | Invalid key/benefit/environment, missing license, offline and HTTP failures, entitlement timeout and downgrade, no lost profiles or designs. Verify saved extra profiles remain but are restricted until Pro is active; Free remains usable. |
| Live environment | Owner confirms live account approval, actual product/benefit settings, refund/support arrangements and pricing. Do not charge customers until sandbox QA and independent review pass. A controlled live verification is separate from sandbox and may entail actual charges. |
| Security | Independent human review of SSH trust, credential storage, shell argument handling, permission scopes, remote write confirmations, local recovery data and entitlement handling; investigate all high-impact findings. Recheck dependency security before release. |

Current release design validates Polar at startup and periodically (roughly 10 minutes) with a bounded in-memory lease (at most 30 minutes, also bounded by known expiry). A denied grant removes Pro; temporary network errors do not grant new access. The shared benefit attached to all subscription and lifetime products must be revoked by Polar when the subscription entitlement truly ends. The app cannot infer paid invoices from a grant lacking an expiry: the lifecycle tests are essential. License keys are not payment API credentials; they are sensitive and must never be committed, posted, printed or shared publicly. The desktop app is client-side software; its entitlement guard is not tamper-proof DRM.

## 3. Public identity and license

The owner created the private upstream repository **Virus40/ServerHarbor**, pushed the RC1 source and tag, and reported successful Free/Pro RC1 graphical smoke tests on CachyOS. RC2 uses `io.github.virus40.ServerHarbor` across app runtime, launcher, assets, local testing build and keyring namespace. The actual repository homepage and issue-tracker paths are recorded in upstream metadata; confirm availability publicly before stable submission. A GitHub repository can serve as the project's homepage and issue tracker; no independent website is required.

Before opening RC2 normally, optionally preview and apply migration from a desktop terminal with both apps closed:

```fish
python3 scripts/migrate-local-identity.py
and python3 scripts/migrate-local-identity.py --apply
```

The migration validates and stages the legacy server names/endpoints/login names/ports and allowed appearance preferences. Auto-connect is disabled. It refuses an existing new store and does not read/copy saved passwords, trust pins, customer license keys, dashboard notes or historical archives. Reverify SSH fingerprints independently, reenter SSH passwords and restore the same customer license from Polar. Do not request broad filesystem access or copy vault files. Test both installations side by side and keep RC1 as rollback.

Owner chose **proprietary with source available for review and optional paid Pro**. The existing MetaInfo has a provisional proprietary license identifier, not a legal license grant. Choose reviewed actual terms governing source access, app use, and legal redistribution by Flathub; ensure terms and identifier match, and include the license in source and installed distribution as applicable. Audit bundled dependency licenses and notices separately. Do not publish source code before selecting the terms. If any terms are unclear, seek qualified legal advice. Do not treat paying for Pro as a substitute for a distribution license.

## 4. Real store assets and upstream metadata

- Capture authentic screenshots from the running app on Linux with normal window styling, a separate disposable test server (neutral profile names, no live private infrastructure) and no other applications in frame. Suggested shots: Overview, Docker/Services, HarborGuard or Intelligent Recovery, dashboard editor, Assistant or migration preview. Aim for 3–6 useful screenshots around 1000x700 logical pixels where legible, with one default. Follow current Flathub screenshot guidance rather than using AI images, mockups, composited screenshots, overlays or fabricated results.
- Host those actual images publicly with stable HTTPS URLs pinned to a tag/commit. Add actual upstream homepage, issue tracker and screenshot URLs/captions once available. Check each URL and image manually. Review OARS using the official questionnaire, including optional purchase functionality. The RC's existing OARS entry is provisional.
- Keep the public description transparent about the Free two-server limit, Pro features and all prices. The privacy documentation describes the SSH and local data behavior, local AI and Polar verification. Provide a working support route, refund information, and a private arrangement for reviewers to test full Pro access without exposing customer keys or bypassing licensing.
- Run AppStream tools on the target desktop. A valid MetaInfo is not an approved store listing. Check actual accessibility, polished layout, license and privacy statements. Check the current requirements on the day of submission.

```fish
python3 scripts/check-release.py --stage publication --mode live
```

This is a local upstream structural checklist, not the official Flathub linter, legal review, security review or acceptance test. It currently **must fail**: RC version, missing authentic screenshots and actual license are structural blockers; private URLs still require public accessibility checks and the other qualification gates remain. Even a zero exit code later does not authorize publication. Complete the real tests, fix all discovered regressions, and only then create a stable release.

## 5. Human-owned Flathub submission

Read the [current requirements](https://docs.flathub.org/docs/for-app-authors/requirements) and [submission procedure](https://docs.flathub.org/docs/for-app-authors/submission) personally. The existing AI-assisted local manifest is for development only; it cannot be used as the Flathub submission manifest. Current policy prohibits AI-generated or AI-assisted Flathub manifests and AI-generated submission PR/commit/review interactions. You must independently author the public manifest and submission interactions, or engage a human maintainer to do so. This archive provides no public manifest or PR text. Do not use AI to adapt the local development manifest for submission.

Current policy also requires disclosure of known AI-generated material, including affected parts and approximate extent. The development history involves extensive AI-assisted application code, tests, documentation, upstream metadata, icon/packaging and the private local development manifest. Inspect actual provenance and describe it yourself accurately; do not minimize it or claim a human-only project. Reviewer discretion applies even after disclosure. The project also needs credible sustained development and real-world testing; do not manufacture activity or claim independent users/tests you do not have.

When ready, follow the official instructions yourself, including independent human packaging from the real stable source, supported runtime, build offline, legal dependency notices, minimum necessary permissions, local build/lint, and the human submission/review process. The private development package currently uses network for SSH/Polar/local model, SSH agent socket, graphical display/GPU/IPC and Secret Service for saved passwords; a human packaging reviewer must assess whether each is necessary and narrowly scoped. No public store PR, repository, payment or verification action was taken here. After acceptance, verify the release and actual Discover availability before announcing it.

## 6. Rollback

If any RC2 issue prevents ordinary use, close RC2 and launch RC1 with `flatpak run io.github.froaku.ServerHarbor`. Its profiles, keyring, trust, license and saved history remain in their original store. Do not uninstall either app with data deletion. RC2 does not introduce new remote operations or change the existing profile schema. Target-desktop migration, keyring and billing checks remain required.
