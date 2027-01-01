# Changelog

## v1.0.0 — 2026-12-31 — Linux stable-version preparation

- Promote RC4 application and AppStream version to 1.0.0 for final local qualification. No functional, pricing, credential-storage, entitlement-policy, permissions or platform changes.
- Record owner-reported RC4 x86_64 desktop qualification, remembered SSH login, sandbox Pro activation across restart and sandbox revocation returning to Free.
- Document remaining human sign-off and GitHub distribution process. This record is not proof that a public release or Flathub acceptance occurred.

## v1.0.0-rc4 — 2026-12-31 — Cross-platform qualification
- Native package manager detection and cached read-only Pacman/DNF/DNF5 queries; APT changes remain guarded and APT-only.
- Local desktop diagnostic and Windows native GTK offline UI test launcher. Non-Linux live mode remains blocked.
- Document Linux distribution and CPU architecture qualification; no Windows installer, remote expansion beyond tested systems, or public approval claimed.

## v1.0.0-rc3 — 2026-12-31 — Release qualification fixes

- Emit complete read-only setup probe records even when rolling distributions omit VERSION_ID; reject missing distro ID and keep automatic Docker installation restricted to the existing supported Ubuntu version.
- Make release tests independent of the real screenshot metadata and current version. Require a real HTTPS link to the approved proprietary license and reject obvious review-draft markers.
- Close failed Polar HTTP response streams without reading the body; close legacy Stripe response streams and SQLite connections while retaining commit and rollback behavior. No change to pricing, stored credentials, entitlement policy or remote mutation permissions.
- Owner-reported RC2: 15/15 Free and 15/15 Pro-preview graphical pages passed; 509 automated tests ran with one failure and one error, now addressed in RC3. Actual live billing and remote integration remain separate release gates.

## v1.0.0-rc2 — 2026-12-30 — Identity transition

- Switch app, assets, developer name and local testing identity to Virus40; record the real private repository URLs. Preserve the old RC1 install and cache.
- Add an explicit host-side profile/appearance migration with read-only preview, validated allowlist, disabled auto-connect and no credential, pin, license or archive transfer.
- Add legacy-source public Polar configuration import; no saved license is copied. Restore the customer key through the normal Pro activation UI.
- 509 automated checks passed. RC1 owner-reported Free/Pro graphical smoke tests passed; RC2 needs its own target desktop validation.
- Local packaging is private only, not a public submission.

## v1.0.0-rc1 — 2026-12-30 — Private release candidate

- Preserve the feature-complete v0.12.0 app and storage schema; no new server operations.
- Add local release checks for version, metadata, and the Polar environment. The publication check intentionally blocks prereleases, missing ownership URLs, missing licensing and missing authentic screenshots.
- Local bundles now identify their live or sandbox environment; source contains paid feature disclosures and a manual target-machine test matrix.
- Public submission is not performed: the local development manifest is not suitable for Flathub submission.

## v0.12.0 — 2026-12-30 — Assistant 2.0 & GTK stability

- Added richer resource context, evidence-ranked possible causes, exit-code interpretation with uncertainty, and authorized read-only Docker inventory retry.
- Explicit per-finding recent service/container log checks (80 lines, 8 KiB cap, normal access, six targets). Local keyword signals only enter the reviewed prompt automatically; no raw log submission or persistence.
- Optional reviewed follow-up using a short previous-answer excerpt and more structured model guidance with a larger generation budget.
- Release focus before clearing widget subtrees, disabling panels and hiding navigation; coalesce Assistant redraws on the idle loop, disable stack crossfade and defer automatic tab inventory. Added focused-redraw synthetic smoke coverage. GTK warning has not been reproduced here.
- Existing pricing, Polar billing, SSH credentials, Flatpak permissions and all 15 pages preserved.

## v0.11.0 — 2026-12-30 — Server Assistant

- New Pro Assistant under Recovery: fresh read-only health, service and Docker diagnostics, prioritized evidence, explicit incomplete checks and local review links. No model required for deterministic advice.
- Optional loopback Ollama model discovery and one-shot explanations after exact prompt review and explicit local-only confirmation. Aliased default evidence, no automatically collected logs; optional user question and bounded pasted logs with best-effort redaction. No model-driven tools or remote commands.
- Model catalog filters obvious cloud stubs, rechecks digest, refuses redirects and excessive/malformed responses, never uses system HTTP proxies. No model auto-download, cloud fallback or API key. User must disable and trust the local Ollama service.
- Fifteen content pages, preserved prior Free/Pro features, billing, saved profiles and Flatpak permissions. Pro expiry and profile changes clear assistant session data.
- Next: public release candidate checks, real desktop integration, packaging metadata and storefront review.

## v0.10.0 — 2026-12-30 — Server Migration

- New Pro Migration page under Manage: read-only endpoint and Compose discovery, explicit selected-path inventory, dry-run preview, distinct-machine check where machine identity is available, free-space check and SHA-256 manifest.
- Reviewed, bounded source-to-destination copying via independent pinned SSH requests. Private new staging folder, no existing-file overwrite, no source deletion, no automatic cutover or Compose deployment. Binary and empty files and directories are supported; destination is verified against the preview and the original source is inventoried again.
- 8 roots, 512 entries, 128 MiB per file and 512 MiB total per plan. No sudo, symlink following or special files. Stop between requests; no automatic retry, resume or cleanup of partial stages. Persistent metadata-only migration history.
- Fixed Adw/PyGI version ordering warning by requiring GTK4 and Adwaita 1 before importing the appearance module. Existing remembered-password flow unchanged.
- All thirteen existing pages preserved; new fourteenth page is Migration. Polar billing configuration and Flatpak permissions unchanged.
- Next: optional local-first AI assistant, then public release preparation.

## v0.9.0 — 2026-12-30 — Intelligent Recovery

- New Pro Recovery Center: combines live health scans, recent exact-target changes and optional Time Machine drift into prioritized, local rule-based incident plans.
- Reviewed normal-access recovery for selected failed services and unhealthy or failed containers. Explicit confirmation, fresh filesystem and target preflight, dispatch journal, one command, one follow-up inventory. No autonomous repair, elevated access, bulk rollback or automatic retry.
- Unknown outcomes require manual review/acknowledgement. Journal is profile and host-key scoped; contains metadata only and is bounded.
- Separate first-password authentication probe stores the remember preference before dashboard loading. Flatpak portal-aware libsecret verification avoids querying a different collection than the selected password backend. Direct-service checks retained when no portal is advertised. No plaintext fallback.
- Existing Pro billing, appearance, server profiles and all twelve existing tabs preserved; a thirteenth tab added within Recovery.
- Next planned milestones: server migration, optional AI assistant, then release candidate/Flathub review.

## v0.8.1 — 2026-12-30 — Modern workspace & password reliability

- Grouped the existing twelve pages into Dashboard, Manage, Tools and Recovery. All existing Free and Pro functionality remains accessible, including the Pro dashboard editor, HarborGuard and Time Machine.
- Moved per-server actions into Server options and placed appearance, password storage diagnostics and About in Settings. Added a persistent per-server credential status, compact server rows and a genuinely non-expanding sidebar.
- Appearance (Free and Pro): system/light/dark theme, custom or system accent, 88–100% window-background opacity (96% default), comfortable/compact spacing and 205–300 px sidebar width. Settings are local and independently resettable; Pro dashboard customization is unchanged. Actual compositing depends on the desktop.
- Remember password stores only after authenticated SSH, verifies keyring read-back, avoids marking an unverified save, and retries keyring lookup on new connection attempts. It refuses a session-only default collection. No plaintext fallback. Added a read-only keyring diagnostic and clearer feedback for failed saves and missing entries.
- Polar configuration, license validation, application identity and saved profile formats are unchanged.

## v0.8.0 — 2026-12-30 — Server Time Machine

- New Pro Time Machine tab, opt-in tracked text configuration paths, named recovery points, point-in-time drift checks, previous/live comparison and offline review.
- Track supported files directly from the Files tab. Capture up to eight 128 KiB files in each of sixteen points; explicit partial results, no silent eviction.
- Reviewed one-file restore with a durably saved and verified pre-restore point, checksum and identity checks, constrained same-directory replacement, current ownership/mode preservation and read-back verification. No sudo or automatic service restart.
- Refuse unsafe paths, symlinks, hardlinks, shared writable files, unsupported metadata, stale versions and overlarge/truncated comparisons.
- Recovery history remains local and tied to the original profile/account/host key; no telemetry or transfer to billing service.
- Expanded 12-tab synthetic UI smoke test and regression suite with real disposable local restore/undo and refusal tests.
- Full system rollback, privileged file restore, dependency graphs, migration and AI assistance remain later milestones.

## v0.7.0 — 2026-12-30 — HarborGuard foundation

- New HarborGuard tab with read-only CPU/RAM/filesystem, systemd and Docker health scans.
- Findings describe observed evidence and direct users to existing management tabs.
- Distinguish unavailable, inaccessible, malformed and partial probes from successful checks; no synthetic health score.
- Pro: installed package and listening socket inventory, per-profile local change timeline, bounded baselines and optional auto-scan while viewing HarborGuard.
- Explicit read-only Docker sudo retry; normal scans never request sudo automatically.
- Timeline stays on the device, works offline with verified Pro, survives entitlement loss, and is deleted with a removed profile.
- Public billing config import helper preserves an installed sandbox/live setup before rebuilding without copying licenses or credentials.
- No automated repairs, configuration restore, full migration, or AI assistant in this milestone.

## v0.6.3 — 2026-12-30 — API request identification and diagnostics

- License validation now identifies the actual ServerHarbor app and version in its User-Agent header, rather than the default Python library identifier. This addresses a potential cause of non-JSON HTTP 403 errors (not yet confirmed on Polar).
- Report HTTP error code, JSON/non-JSON refusal and a safely formatted Cloudflare Ray ID when supplied; never expose customer response bodies or keys.
- No alternate endpoint, authentication bypass, disabled TLS, or entitlement bypass. The existing Polar validation and grant requirements remain unchanged.

## v0.6.2 — 2026-12-30 — activation fix

- Accept Polar customer keys with printable custom prefixes including spaces; trim only surrounding clipboard whitespace. Reject embedded control characters and merchant API tokens.
- Preserve the exact license across HTTPS request, local save and subsequent startup; Polar must still grant access for the configured benefit.
- Clarify activation error messages. Configured live checkout links remain unchanged. Sandbox configurations can be copied forward separately.

## v0.6.1 — 2026-12-30 — production Polar configuration

- Embedded the supplied public Polar organization and benefit IDs, organization slug and three permanent checkout URLs. Correct mapping: monthly first, annual third, lifetime second.
- Ordinary Pro preview disabled; only a verified license grants access in normal launches. Synthetic smoke tests remain isolated.
- No customer key or merchant API token included; no live checkout, payment or renewal was performed. Target tests and merchant/store approval remain pending.

## v0.6.0 — 2026-12-30 — Polar billing

- Polar-hosted checkout and customer portal for monthly, annual and lifetime plans; no self-hosted backend or organization access token.
- Activate or restore using a customer license key, scoped to the configured organization and Pro benefit. Startup plus ten-minute checks; immediate downgrade on explicit denial, maximum thirty-minute in-session grant and no trusted offline grant across restarts.
- Sandbox and production configurations and saved keys are separate. Public-only interactive setup script disables Pro preview in configured builds.
- Local unlink does not cancel billing or remove server profiles. Existing Stripe prototype kept only as legacy development/reference code; not used by the desktop.
- 251 automated tests passed, including 43 new Polar tests with mocked API. Live and sandbox account checkout, actual GTK and Flatpak still require target testing.

## v0.5.0 — 2026-12-30 — Pro dashboard studio

- Live native dashboard editor with drag-to-reorder and accessible up/down controls; one to four columns, spans, heights, spacing, padding and corner rounding.
- Theme presets, dashboard/card color controls, value sizes and visibility of title, details, gauge, header and refresh switch.
- Add, duplicate, hide or delete metric, note, navigation, history, filesystem and quick-action cards. Custom data comes from existing collected metrics only.
- Shared layouts and per-server overrides, inheritance, draft reset/cancel, v0.4 migration and safe Free fallback. Profile removal clears its override.
- 208 automated tests passed (44 new); GTK editor smoke test extended but requires a target desktop. Billing provider and prices unchanged.

## v0.4.0 — 2026-12-30 — customizable dashboard and billing foundations

- Pro dashboard card visibility, ordering, one/two/three-column layouts, reset and local preferences. No application-specific integrations.
- Stripe-hosted Checkout integration with three advertised prices and separate customer portal, verified purchase status and signed Ed25519 access.
- Subscription access limited by paid invoices and 24-hour verification leases; lifetime signed non-expiring grants and offline backup/restore.
- Automatic refresh and safe downgrade: first two saved profiles stay usable, extras and dashboard preferences retained but locked until renewed.
- Billing-configured desktop disables ordinary Pro preview, preserves private source-build preview mode and uses no Stripe secrets. Separate backend, deployment guide and tests.
- Development source only; real Stripe, GTK/Flatpak and hosting tests not performed.

## v0.3.0 — 2026-12-30 — Free/Pro management expansion

- Free supports two new server profiles; Pro preview is unlimited. Existing profiles are never deleted on downgrade.
- Interactive VTE SSH terminal with pinned host keys and manual interactive authentication.
- Remote file browser, mkdir, bounded binary upload/download and explicit local replacement confirmation.
- Pro Compose YAML import, editor, export, unique remote staging, validation before deployment and explicit confirmation.
- APT cached update listing in Free; Pro metadata refresh, simulation and selected upgrades with no-removal guard.
- Pro Docker Buildx / Docker manifest CLI digest comparison; reports potential changes and unknown states without pulling images.
- Two navigation rows, server count, ten-tab UI smoke test, and separate command failures from SSH transport errors.
- 140 automated tests passed; live GTK/VTE, Flatpak and remote integration still require target-desktop testing.

## v0.2.0 — 2026-12-30 — guided setup and credentials

- Auto-connect verified profiles, last selected profile persistence and per-profile opt-out.
- Optional SSH password storage using the desktop Secret Service, saved only after successful SSH authentication; no plaintext fallback. Forget/remove/endpoint-change cleanup.
- Separate session-only sudo password prompt for permission failures, with validated authorization and privileged child stdin closed. No sudoers or group changes.
- Setup tab: read-only capability detection, fresh Ubuntu 24.04 Docker+Compose install, Portainer CE LTS, validated custom container deployment and named volume creation. Explicit command review, collision guards, loopback default port publishing, stop-on-failure reporting.
- Six-tab graphical smoke test and existing profile-format compatibility.
- 113 automated checks passed; actual GUI, remote sudo, keyring and installation integration are not yet verified in this environment.

## v0.1.2 — 2026-12-30 — critical visible-tab repair

- Mount the GTK page stack into the main layout before the footer, correcting the blank Overview, Services, Containers, Commands and Pro/History tabs even after successful SSH requests.
- Keep SSH connected status separate from remote command exit status.
- Explicit copyable inventory error details with actual command, output and exit status; classify missing tools, permission errors, unavailable Docker daemon/systemd bus, and invalid output.
- Explicit, optional authorized sudo -n inventory retry and confirmed service/container actions; never modifies remote permissions.
- Show loading state and fetch the currently selected unvisited tab after an in-flight request completes. Avoid automatic retry loops after failed inventory.
- Show inline transport/metric errors, retain clearly marked last-good overview data on collection failure, and pause automatic refresh.
- New --ui-smoke-test option checks actual GTK mapped allocation and expected synthetic content in all five tabs on a desktop, without any network or personal data.
- 82 automated checks passed, including 19 new regression, inventory and layout checks. Actual GUI smoke test must be run on the target desktop.

## v0.1.1 — 2026-12-30 — connection and profile fixes

- Paste a regular SSH command or username@server; default port 22 is implicit and custom port is optional.
- Password authentication prompt after SSH key rejection, with one-use private FIFO and session-only password cache.
- Proper edit and remove controls; sidebar labels no longer show text selection cursors.
- Persist profile removal before rebuilding sidebar, and prevent stale entries from resurfacing on add.
- Endpoint edits invalidate prior pins/history; renames preserve them.
- Connect/disconnect flow, first-visit service/container loading, improved connection diagnostics, generic examples.
- Preserve existing Flatpak ID and profiles on upgrade.
- 63 automated checks passed; actual GTK/Flatpak UI and remote password login still need real-device testing.

## v0.1.0 — 2026-12-29 — initial development release

- Native GTK 4/libadwaita desktop management interface and application icon.
- Unlimited saved SSH profiles; public-key authentication with agent access.
- Explicit SHA256 host-key verification and isolated, pinned known-hosts storage.
- Real Linux CPU, memory, load, uptime and filesystem monitoring.
- Optional 30-second polling while the overview is open.
- systemd service inventory, start/stop/restart, and recent journal logs.
- Docker container inventory, start/stop/restart, and recent logs.
- Confirmed, non-interactive remote command runner and exit status.
- Local-only, experimental Pro history retention and CSV export.
- Local Flatpak build script, desktop entry and development AppStream metadata.
- Bounded subprocess output and timeouts, validation and automated tests.

Known limitations: no live GUI/Flatpak/SSH integration verification in build environment; no checkout or paid licensing, no public listing, no password login, no interactive terminal, and no automatic privilege escalation. 
