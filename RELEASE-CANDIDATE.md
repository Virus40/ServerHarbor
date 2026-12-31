# ServerHarbor 1.0.0-rc1 — private qualification and public release preparation

**Status: private RC, not submitted, not approved, not a public stable release.** Freeze feature development while qualifying this build. Keep the previously working 0.12.0 archive available for rollback. Public publication requires a separate stable source release after completing the checks below.

## 1. Local testing

The old ID is intentionally retained in this RC so it updates your existing local installation. It is not the intended new public identity. The shipped public-only Polar configuration is live; no real purchase is needed to test the app. If your installed copy is the working sandbox build, preserve the sandbox configuration before building:

```fish
python3 scripts/import-installed-polar.py --mode sandbox
python3 scripts/check-release.py --mode sandbox
bash scripts/build-local-flatpak.sh
```

If import fails, stop and correct sandbox configuration using the Polar setup documentation rather than testing a live checkout by accident. If testing the unmodified live-configured candidate, run the check with `--mode live` instead and do not submit payment while testing. The local test build labels its bundle with the environment; the installed application ID is unchanged, and the two environments' license key records remain separate. The build script uses the existing private development manifest, **not a Flathub submission manifest**.

```fish
flatpak run io.github.froaku.ServerHarbor --version
flatpak run --env=G_DEBUG=fatal-criticals io.github.froaku.ServerHarbor --ui-smoke-test
flatpak run --env=G_DEBUG=fatal-criticals io.github.froaku.ServerHarbor --ui-smoke-test --pro-preview
flatpak run io.github.froaku.ServerHarbor --keyring-check
flatpak run io.github.froaku.ServerHarbor
```

Smoke runs use only a temporary fixture store, not your license, SSH profiles or local model; the final command opens the normal app. The keyring check detects an available backend but does not prove that your first remembered password saves. Real graphical and remote testing remains mandatory. Never enable fatal-criticals in normal use.

## 2. Target desktop and billing QA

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

Owner chose the GitHub account **Virus40**, with assumed repository name **ServerHarbor** (confirm the exact repository URL and ownership). Intended public ID: `io.github.virus40.ServerHarbor` (verify with Flathub naming rules). This RC deliberately keeps its previous development ID. Create/verify the real upstream repository under the chosen account. A GitHub repository can serve as the project's homepage and issue tracker; no independent website is required. A stable tag and publicly accessible source archive must actually exist before references to them are used.

Before switching identities, plan and test migration: the public Flatpak will have a different app data directory, keyring namespace and launcher. Do not request unrestricted host filesystem access, copy desktop vault files or export SSH passwords. Preserve the original install during transition; safely transfer only explicitly reviewed non-secret profile/appearance data and verify SSH host keys again. Users can re-enter and optionally remember passwords, and manually restore a Polar customer license using the same environment/benefit. Confirm both installations remain isolated and the old one can still be used as rollback. No ID migration is implemented in this RC.

Owner chose **proprietary with source available for review and optional paid Pro**. The existing MetaInfo has a provisional proprietary license identifier, not a legal license grant. Choose reviewed actual terms governing source access, app use, and legal redistribution by Flathub; ensure terms and identifier match, and include the license in source and installed distribution as applicable. Audit bundled dependency licenses and notices separately. Do not publish source code before selecting the terms. If any terms are unclear, seek qualified legal advice. Do not treat paying for Pro as a substitute for a distribution license.

## 4. Real store assets and upstream metadata

- Capture authentic screenshots from the running app on Linux with normal window styling, a separate disposable test server (neutral profile names, no live private infrastructure) and no other applications in frame. Suggested shots: Overview, Docker/Services, HarborGuard or Intelligent Recovery, dashboard editor, Assistant or migration preview. Aim for 3–6 useful screenshots around 1000x700 logical pixels where legible, with one default. Follow current Flathub screenshot guidance rather than using AI images, mockups, composited screenshots, overlays or fabricated results.
- Host those actual images publicly with stable HTTPS URLs pinned to a tag/commit. Add actual upstream homepage, issue tracker and screenshot URLs/captions once available. Check each URL and image manually. Review OARS using the official questionnaire, including optional purchase functionality. The RC's existing OARS entry is provisional.
- Keep the public description transparent about the Free two-server limit, Pro features and all prices. The privacy documentation describes the SSH and local data behavior, local AI and Polar verification. Provide a working support route, refund information, and a private arrangement for reviewers to test full Pro access without exposing customer keys or bypassing licensing.
- Run AppStream tools on the target desktop. A valid MetaInfo is not an approved store listing. Check actual accessibility, polished layout, license and privacy statements. Check the current requirements on the day of submission.

```fish
python3 scripts/check-release.py --stage publication --mode live
```

This is a local upstream structural checklist, not the official Flathub linter, legal review, security review or acceptance test. It currently **must fail**: RC version, old app ID, missing real URLs/screenshots and actual license are blockers. Even a zero exit code later does not authorize publication. Complete the real tests, fix all discovered regressions, and only then create a stable release.

## 5. Human-owned Flathub submission

Read the [current requirements](https://docs.flathub.org/docs/for-app-authors/requirements) and [submission procedure](https://docs.flathub.org/docs/for-app-authors/submission) personally. The existing AI-assisted local manifest is for development only; it cannot be used as the Flathub submission manifest. Current policy prohibits AI-generated or AI-assisted Flathub manifests and AI-generated submission PR/commit/review interactions. You must independently author the public manifest and submission interactions, or engage a human maintainer to do so. This archive provides no public manifest or PR text. Do not use AI to adapt the local development manifest for submission.

Current policy also requires disclosure of known AI-generated material, including affected parts and approximate extent. The development history involves extensive AI-assisted application code, tests, documentation, upstream metadata, icon/packaging and the private local development manifest. Inspect actual provenance and describe it yourself accurately; do not minimize it or claim a human-only project. Reviewer discretion applies even after disclosure. The project also needs credible sustained development and real-world testing; do not manufacture activity or claim independent users/tests you do not have.

When ready, follow the official instructions yourself, including independent human packaging from the real stable source, supported runtime, build offline, legal dependency notices, minimum necessary permissions, local build/lint, and the human submission/review process. The private development package currently uses network for SSH/Polar/local model, SSH agent socket, graphical display/GPU/IPC and Secret Service for saved passwords; a human packaging reviewer must assess whether each is necessary and narrowly scoped. No public store PR, repository, payment or verification action was taken here. After acceptance, verify the release and actual Discover availability before announcing it.

## 6. Rollback

If any RC issue prevents ordinary use, close the app, return to your saved v0.12.0 source folder, ensure its Polar mode matches the one you intend to test, and rerun its local build script. Keep the same old app ID and do not delete user data. The RC changed only versioning, upstream metadata, documentation and private build/readiness tooling; it does not introduce new data schema or server operation changes. A future public ID change requires a separate migration plan.
