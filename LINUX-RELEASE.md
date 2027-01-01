# ServerHarbor 1.0.0 — Linux launch preparation

## Release state

The 1.0.0 version is staged for a final local build from RC4. It is not a claim
that an installer has been distributed, a security audit has passed, or Flathub
has accepted the app. Only Linux x86_64 has owner-reported install evidence.
Windows development remains on hold. Do not publish a payment-enabled installer
or make a stable public tag until the remaining manual sign-off is complete.

### Evidence recorded

- Owner's RC4 on CachyOS x86_64/Python 3.14.10: 529/529 source unit tests,
  offline AppStream validation, successful local live Flatpak build/install,
  corresponding installed source and metadata, public billing configuration
  check (no network), 15/15 Free and 15/15 synthetic Pro tabs, navigation,
  Assistant focus and dashboard editor, Secret Service diagnostic.
- Owner subsequently confirmed that an SSH password was remembered after
  restarting, a sandbox license unlocked Pro after restart, and explicit
  sandbox license revocation followed by verification returned the app to Free.
  These are owner reports, not independently observed results.
- The owner pushed RC4 source commit 3ab1fe1 and tag v1.0.0-rc4; the locally
  checked upstream license reference and screenshot structure were present.
  External URL reachability and rights have not been independently validated.
- 1.0.0 changes only the version, upstream release entry and documentation.
  The owner's actual LICENSE, linked license reference, screenshot entries,
  public Polar configuration, app ID, permissions, remote commands and local
  data format are unchanged.

## Final local build

Keep the RC4 bundle and tag intact. On the normal Linux desktop, close
ServerHarbor, then from the 1.0.0 source checkout:

```sh
git diff --check
python3 -m unittest discover -s tests
python3 scripts/check-release.py --stage publication --mode live
bash scripts/build-local-flatpak.sh
flatpak run io.github.virus40.ServerHarbor --version
```

If any command fails, resolve that failure before proceeding. The private
build script is an upstream local-testing tool, not a Flathub manifest or a
public build pipeline. A successful publication-structure check is only a
local metadata check.

Run the previously supplied standalone Linux qualification tool in the project
directory, or repeat both UI smoke tests and the Secret Service diagnostic:

```sh
flatpak run --env=G_DEBUG=fatal-criticals io.github.virus40.ServerHarbor --ui-smoke-test
flatpak run --env=G_DEBUG=fatal-criticals io.github.virus40.ServerHarbor --ui-smoke-test --pro-preview
flatpak run io.github.virus40.ServerHarbor --keyring-check
```

No fixture can verify production billing or real remote write operations.

## Remaining manual sign-off

Record Pass/Fail/Not run, date and evidence separately. Never include actual
account tokens, SSH passwords, private IPs, license keys or server data in
public reports. Stop promotion for unresolved material security issues,
billing defects or unsafe actions.

- Confirm live merchant approval, actual checkout price, renewal cadence and
  correct shared benefit for all three products, support contact, customer
  refund/withdrawal terms and real purchaser restoration. Verify hosted live
  checkout access without charging real customers during qualification.
- Verify sandbox renewal, cancellation at the paid-period end, failed payment
  and final expiry, lifetime restoration/refund or revocation, invalid and
  offline licensing, Free two-active-profile enforcement and preservation of
  profiles/designs on downgrade. The already reported direct revocation test
  does not prove renewal behavior or paid-through cancellation.
- Verify host-key mismatch rejection, password forget and reconnect, real
  terminal/file operations, service/container actions, recovery and migration
  on authorized disposable test hosts, not the owner's production server.
- Exercise another supported Linux desktop; test Pacman/DNF cached update
  scans on real test hosts. Do not advertise ARM64, Windows, other distros or
  unavailable service managers as qualified.
- Have an independent human reviewer assess the application and dependency
  security, including SSH trust/agent scope, authorization, remote inputs,
  recovery/migration writes, credential and license storage, sandbox
  permissions, timeouts and privacy. Check runtime support and applicable
  advisories for the exact Flatpak host/runtime and bundled dependencies.
  Developer checks are not an independent audit.
- Verify actual public screenshot and license URLs, OARS questionnaire,
  distribution authority under the owner's license, dependency notices,
  support route, and a private way for reviewers to access Pro without
  distributing credentials or bypassing entitlements.

Only advertise confirmed functionality. A lifetime Pro entitlement still
requires periodic online validation, and desktop client-side license checks
are not tamper-proof DRM.

## GitHub distribution after sign-off

1. Verify the checkout contains only the intended Linux release changes and
   contains no secrets, local profile data, test keys or copied archives.
   Commit the reviewed 1.0.0 source, keep the RC4 tag, and create the stable
   v1.0.0 annotated tag from that exact reviewed commit. Push the release
   commit and tag to Virus40/ServerHarbor after sign-off.
2. Build the local Flatpak from that exact commit using the **live**
   configuration. The private build script prints the real bundle path.
   Confirm the version and all smoke checks again. A bundle built for x86_64
   is not aarch64 compatible.
3. Copy the exact reviewed bundle under a descriptive release filename and
   generate a SHA-256 checksum. Test install and uninstall on a clean
   non-production Linux desktop with the supported Flatpak runtime.
4. Use the upstream GitHub Releases page to create a release from v1.0.0.
   Upload the verified build and checksum, clearly disclose supported
   platforms, license terms, the two-server Free limit, the three Pro
   prices and renewal, online validation, support and known limitations.
   Keep the previous release as rollback. Track and respond to user issues.
   A directly downloaded Flatpak bundle does not by itself provide a
   maintained automatic update channel.

No release upload or publication is performed by this source patch.

## Flathub later

Flathub is separate from GitHub distribution. Read its current
[requirements](https://docs.flathub.org/docs/for-app-authors/requirements)
and [submission procedure](https://docs.flathub.org/docs/for-app-authors/submission).
Genuine use, a maintained project, appropriate permissions and independent
human review matter. The owner must independently author the Flathub
manifest and submission interactions and accurately disclose the extensive
AI-assisted application code, tests, documentation, metadata and development
materials. Do not use the included AI-assisted local manifest as a submission.
Acceptance is a reviewer decision; no store listing is claimed.

## Internal inspection scope

The 1.0.0 preparation included targeted developer inspection of SSH
argument construction, strict pinned known-hosts options, bounded output
capture, one-use password FIFO, the credential persistence path, and Polar
HTTPS response/lease handling. The application validates endpoints and pins,
uses local keyring storage for remembered SSH passwords, and does not grant
Pro solely from the saved license file. The local manifest pins FastFloat and
VTE sources, but their security and license status and the runtime's
current advisory status have not been fully audited.

This is limited code inspection, **not** an independent security audit or
proof against malicious remote hosts, host compromise, all race conditions,
unsafe administrator usage or licensing abuse. Full independent review and
real-system verification remain outstanding.
