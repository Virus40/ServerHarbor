# ServerHarbor v1.0.0-rc4 — Cross-platform qualification candidate

RC4 extends cached remote package checks and prepares an offline Windows UI qualification path; it remains a Linux development release. See [Cross-platform qualification](CROSS-PLATFORM.md). Keep your adopted upstream LICENSE and screenshot metadata. Real billing, security and packaging qualification still applies.

A native GTK 4/libadwaita Linux server management desktop app targeting KDE Discover (through Flatpak/Flathub). No ads, account, telemetry or server-side installer. This is a **source release**, not a published store listing and not a precompiled Flatpak. This RC uses the new Virus40 app ID and installs side by side with the old private RC1. Public repository ownership, licensing, authentic screenshots, target-desktop tests and review are still required. Start with [Release candidate checklist](RELEASE-CANDIDATE.md). The included AI-assisted local manifest is for private testing only; do not submit it to Flathub.

## Private RC and store preparation

Run `python3 scripts/check-release.py --mode live` for the shipped live configuration (or `--mode sandbox` for a separately configured private sandbox copy). `--stage publication` deliberately blocks this RC. The new identity is implemented and the repository has been created privately; public reachability and publication checks remain outstanding. Proprietary/source-available release terms have not yet been supplied. Read the [qualification checklist](RELEASE-CANDIDATE.md) before any public release.

## Editions

| Capability | Free | Pro |
|---|---|---|
| Active Linux SSH profiles | 2 | Unlimited |
| Full dashboard editor, custom cards, themes and per-server layouts | — | Yes |
| Host key verification / pinning | Yes | Yes |
| CPU / RAM / disks / uptime / load | Yes | Yes |
| 30-second overview refresh | Yes | Yes |
| systemd services, actions, logs | Yes | Yes |
| Docker containers, actions, logs | Yes | Yes |
| Non-interactive remote command runner | Yes | Yes |
| Auto-connect and verified optional desktop keyring | Yes | Yes |
| Global appearance (theme, accent, transparency, spacing, sidebar width) | Yes | Yes |
| Guided Docker/Portainer/container/volume setup | Yes | Yes |
| Interactive SSH shell | Yes | Yes |
| Remote file browsing, mkdir, upload/download | Yes | Yes |
| Cached APT, Pacman and DNF available-update list | Yes | Yes |
| Compose YAML editor, import/export and deployment | — | Yes |
| Container registry digest checks | — | Yes |
| APT metadata refresh, simulation and selected upgrades | — | Yes |
| Local history (last 1,000 samples/server) | — | Yes |
| CSV export of monitoring history | — | Yes |
| HarborGuard health scan and troubleshooting guidance | Yes | Yes |
| HarborGuard package/socket inventory, change timeline and 60s tab scans | — | Yes |
| Time Machine tracked configurations, recovery points, change checks and reviewed one-file restore | — | Yes |
| Intelligent Recovery: incident plans, reviewed actions, post-checks, journal | — | Yes |
| Server Migration: inspect, reviewed previews, staged file transfer and checksums | — | Yes |
| Server Assistant: local diagnostics and reviewed optional Ollama explanations | — | Yes |
| Fleet view, scheduled monitoring, alerts | — | Planned |
| Payment/entitlements | No purchase required | Monthly $5.99 / annual $59.99 / lifetime $79.99 |

Pro uses Polar-hosted checkout, customer portal and direct public-client license validation. This archive includes the supplied live Polar public organization/benefit IDs and three permanent checkout links. No merchant API credentials, payment data or customer license keys are included. No hosted payment server is needed. Ordinary --pro-preview is disabled. Keep this release private until sandbox and actual checkout lifecycle tests, account approval, and the target desktop build are complete. To make an independent sandbox build, use scripts/configure-polar.py in a separate source copy with sandbox public configuration. See [Polar setup](billing/POLAR-SETUP.md).


## Navigation and appearance

- **Dashboard**: Overview and Pro/History.
- **Manage**: Services, Containers, Compose, Updates and Migration.
- **Tools**: Terminal, Files, Commands and Setup.
- **Recovery**: Intelligent Recovery, HarborGuard, Time Machine and Assistant.

Select **Server options** in the sidebar to edit, verify, sign in with a password, forget a saved password, disconnect or remove the selected server. Double-click a server row to edit it.

Select **Settings → Appearance** to change theme, accent, window-background opacity, spacing and sidebar width. Save to apply and persist the preferences. Reset restores defaults when saved. Transparency alters background colors only, not text or all child surfaces; KDE/Wayland compositor support determines the actual result. Full per-server dashboard card customization is still exclusive to Pro.

## Remember password and reconnect

1. Connect or select **Server options → Sign in with password**.
2. Check **Remember password**, enter the server password and sign in.
3. Look for **Password saved • verified** in the sidebar. If saving fails, you remain able to use a session-only password and the sidebar identifies the problem.
4. Close ServerHarbor, reopen it, and allow auto-connect (or press Connect). A saved password that is retrieved and accepted displays **Saved password • sign-in successful**. If you use the interactive SSH terminal, it still uses its own sign-in prompts.

Use **Settings → Check password storage**, or run the following read-only diagnostic from your desktop:

```fish
flatpak run io.github.virus40.ServerHarbor --keyring-check
```

The check does not read or print any password, and does not retrieve a master secret or unlock a wallet. It checks whether the Flatpak Secret portal is advertised or a direct default collection is available. Portal advertisement does not prove successful storage. libsecret chooses its backend: an encrypted portal-backed keyring or the desktop Secret Service. Enable/unlock a compatible desktop wallet or portal provider and retry the remembered sign-in. First password sign-in verifies SSH with a separate read-only command and saves/verifies before collecting overview metrics. The app does not store a plaintext backup or save sudo passwords.

## Intelligent Recovery (Pro)

Open **Recovery → Intelligent Recovery → Analyze server**. The advisor combines live HarborGuard checks, exact-target change history from the last 24 hours, and drift of files explicitly tracked in Time Machine. It prioritizes observed issues and provides a checklist with navigation to the relevant tools. Timing and simultaneous failures are possible clues, never proof of root cause. The analysis runs locally with deterministic rules; no LLM or external AI API is used.

If a failed service or an unhealthy/failed container has an applicable normal-access action, **Review recovery** shows the exact command and requires confirmation. The app rechecks filesystem coverage/critical space and the exact live target state before dispatch. Protected system/network services, sudo-only targets, missing filesystem coverage, critical disk pressure, stale plans, replaced containers, and changed state require manual review. No permission policy is changed. No arbitrary command, autonomous repair, automatic rollback or retry is generated. Configuration changes link to Time Machine's existing manual review process; there is no bulk restore.

The local journal records dispatch intent before the remote command and records its observed result. A successful command with an inconclusive post-check is **needs review**, not recovery verified. Transport loss is **outcome unknown** and requires manual review and explicit acknowledgement before another guided action. A verified result reflects the immediate observed inventory only, not ongoing service availability. Restarting or starting applications can disrupt dependent services. Keep independent backups. The journal is scoped to the profile, SSH account and pinned host key, stores no raw logs or configuration bytes, retains up to 60 reviewed attempts and requires deliberate clearance at capacity. Pro expiration hides the advisor and journal without erasing them.

## Server Migration (Pro)

1. Add both Linux server profiles; connect to each once to verify its SSH host key and sign in. Select the source server in the sidebar.
2. Open **Manage → Migration** and select the destination.
3. Use **Inspect servers & discover Compose projects** for a read-only readiness check. It reports architecture, package manager, Docker/Compose availability and discoverable Compose project names and configuration-file paths (normal user access only). Explicitly select discovered Compose paths or type one absolute remote file/directory path per line.
4. Select **Preview migration (read-only)**. The preview inventories selected files/directories, computes SHA-256 file checksums, compares endpoint identity where possible and checks destination home free space. It does not create staging directories. Review all paths in the displayed or copied manifest.
5. Select **Review & stage transfer** and confirm. The app rechecks both endpoints and source inventory before writing. Progress is displayed as verified chunks are relayed through the desktop in memory, using independent pinned SSH connections and the corresponding profile's credentials. No local file-content cache is created.
6. The stage is a new owner-private directory under the destination user's home: `~/ServerHarbor-migrations/<migration-id>/files/`. Absolute source paths are reconstructed beneath it, so existing destination paths and running services remain untouched. File contents are verified against the preview SHA-256 checksums; source inventory is rechecked and destination tree verified before a `complete.json` marker is created.
7. Review the resulting copies, install missing software via Setup if appropriate, adjust paths/permissions and deploy explicitly through Compose or Terminal only when ready. There is no automatic cutover, install, overwrite, source removal or application-state restore.

Limits: **8 selected roots, 512 entries, 128 MiB per file, 512 MiB total**, plus 16 MiB free-space reserve. A plan expires after ten minutes. Python 3 on both Linux servers and normal read/write authorization are required; no sudo is attempted. Symlinks (including ancestor paths), special files, sensitive credential directories, SSH host keys and names starting with .env are refused. Configuration files can still contain secrets; migration is not a secret detector. Files are owner-only mode, and source ownership, executable bits, ACLs, extended attributes, timestamps, hardlink relationships and sparse layout are not preserved. Data is not an atomic live snapshot: quiesce active applications/databases or use purpose-built backups first. This is assisted staged migration of selected configurations and small data sets, not a full OS image, Docker volume backup or bulk media transfer tool.

A stop request takes effect between bounded SSH requests. On failed, stopped or uncertain transfers, the destination stage may contain partial data and no verified marker; inspect it manually. The app never retries writes, resumes a partial stage or deletes it automatically. A new preview creates a new unique stage. The local migration history records only metadata and destination staging paths, is source/profile/host-key scoped and retains up to 40 attempts per source. Clear copied local history deliberately to make room. Removing a source profile also removes its local history but does not remove the destination stage.

## Server Assistant (Pro)

Open **Recovery → Assistant → Analyze server**. A fresh normal-access SSH scan reads CPU, memory, load averages, uptime, filesystem usage (including root available space), systemd state and selected Docker inventory, using the same basic HarborGuard checks. Findings are prioritized locally even without an LLM. Incomplete checks are shown explicitly; a single scan cannot establish long-term health. Related evidence (Hxx) connects likely investigation priorities to specific findings (Fxx): for example, full filesystems alongside application failures, memory pressure alongside exit 137, or a failed runtime service alongside inaccessible Docker inventory. These are hypotheses, not verified causes. Exit 137 alone does not establish OOM. Use the finding cards to navigate to relevant management pages.

If normal Docker inventory is inaccessible, **Authorize Docker inventory retry** explicitly uses existing server sudo authorization, only for the fixed read-only Docker listing. No permission policy or container changes are made. Administrator credentials remain session-only. A successful retry replaces only the Docker evidence and re-derives aliases/findings, retaining the original snapshot timestamp; previous optional model responses and reviewed prompts are invalidated.

For a failed service or problematic container, select **Inspect recent logs** within its finding. Confirm the exact target. The app requests up to 80 lines from the last 24 hours, uses a ten-second remote command timeout and 8 KiB stdout cap, and allows at most six distinct target checks per snapshot. Commands use standard Bash, timeout, head, journalctl or docker with validated identifiers and normal authorization only (even if Docker inventory was elevated). Results include local keyword-match counts for storage-full, OOM, permissions, connectivity, DNS, dependency, read-only filesystem, port conflicts and missing-file messages. Counts are indicators, not proof of a current fault; unavailable and visibly partial results remain separate. A redaction attempt is applied to the local excerpt, but it may still contain secrets. No fetched log text is automatically added to the model prompt; only aliased keyword counts and evidence-linked hypotheses are included. Raw excerpts remain in memory until session/snapshot replacement. No logs or model answers are persisted by ServerHarbor.

Optional model explanations:

1. Run a trusted Ollama service on the **desktop running ServerHarbor**, listening on `127.0.0.1:11434`. Download or create a local GGUF chat model independently of ServerHarbor (for example, an existing local Animus model).
2. Disable Ollama cloud features on that service. Set `OLLAMA_NO_CLOUD=1` in the environment of the Ollama server process, not merely the client terminal, or set `"disable_ollama_cloud": true` in the Ollama server user's `~/.ollama/server.json`. Restart the service and verify its logs report that cloud is disabled. See [Ollama's local FAQ](https://docs.ollama.com/faq). Do not expose the API to the LAN.
3. Analyze the server, then choose **Find installed local models**. The app calls the loopback model catalog; it filters obvious cloud stubs and non-GGUF entries and checks the selected model digest again before sending. No downloads, cloud API keys, arbitrary URL or remote model hosts are supported.
4. Select a model and diagnostic topic. Optionally enter a question (800 characters) or paste a selected log excerpt (3,000 characters). The input is never collected from SSH terminal scrollback, environment, configuration files or logs automatically.
5. Confirm that cloud is disabled and the local service is trusted. Select **Preview prompt** and review the exact system instruction and diagnostic JSON. Only after **Send reviewed prompt** is pressed does ServerHarbor submit the reviewed text. Use Edit / cancel to remove or change optional text.
6. Read the model's prioritized explanation and inspect the referenced finding/hypothesis aliases (expand Findings & target aliases). Ask another question; optionally check Include a short excerpt of the previous AI answer. The excerpt is limited to 2,200 characters, treated as unverified context, redacted best-effort and shown in the next exact prompt preview. The answer is plain text only, unverified, and cannot run commands or call tools. Use the existing separately reviewed Intelligent Recovery and Time Machine controls for actions. No repair or deployment is triggered by a model response.

By default the model sees only numeric counters, coverage, bounded findings with aliases (F01 etc.), linked hypotheses (H01 etc.), and counts from explicitly requested local log checks; names, host addresses, usernames, SSH credentials, private keys, actual disk paths, image references, package names, sockets, recovery history and configuration contents are not included. Optional user text is best-effort scrubbed for common credential patterns, **not a guarantee**; only paste non-confidential snippets and inspect the full preview. No automatic diagnosis on a timer, prompt/answer storage, cloud AI fallback, model tools, arbitrary endpoint, or network proxy. ServerHarbor cannot prove the loopback service is Ollama, enforce its cloud configuration, or prevent that trusted service or OS from retaining/forwarding text. Keep Ollama in local-only mode. Model inference can be slow, and whether a model produces a helpful answer depends on that model. Each prompt stands alone by default. Only an explicitly selected previous-answer excerpt can be included in a new reviewed prompt; this is not automatic conversation history. The ten-minute diagnostic snapshot expires for new prompts, and the session is cleared on profile switch, explicit disconnect, Clear session or Pro expiration. An already submitted request may still finish on Ollama after app closure/entitlement loss; its answer is not used once access is lost.

The client uses Ollama's [model catalog](https://docs.ollama.com/api/tags) and [chat API](https://docs.ollama.com/api/chat); local inference and GPU memory use belong to Ollama, not the Flatpak. The AI explanation is a Pro feature but no AI provider fee or model bundle is included. Actual desktop Ollama compatibility should be tested before public release.

## Road to public release

1. v0.9.0 — Intelligent Recovery.
2. v0.10.0 — Server Migration.
3. v0.11.0 — Server Assistant; v0.12.0 — improved diagnosis and GTK stabilization.
4. v1.0.0-rc1 and rc2 — private release candidates — real desktop/remote tests, secure checkout and license lifecycle tests, documentation, accessibility, AppStream/Flatpak packaging and Flathub submission review. Discover availability is not guaranteed until Flathub accepts the application.

## CachyOS / Arch — test the source first

From a terminal in this directory:

```fish
sudo pacman -S --needed python-gobject gtk4 libadwaita openssh libsecret vte4 openssl
python3 -m unittest discover -s tests -v
python3 -m serverharbor
```

Normal Pro preview is disabled in this live-configured release. Test Pro using a customer license or use the synthetic UI smoke test with a temporary profile store.

## GTK focus warning troubleshooting

The release clears root focus before removing a focused widget subtree, before disabling management panels and before hiding a navigation subgroup; assistant rebuilds are coalesced and deferred to the GTK idle loop. Stack crossfade is disabled to avoid replacing descendants while a transition holds the outgoing subtree. These changes address plausible widget-lifecycle sources of `gtk_widget_is_ancestor: assertion 'GTK_IS_WIDGET (widget)' failed`; the exact cause has not been reproduced on a GTK4 desktop in the development environment.

After building, run the normal synthetic smoke test plus a diagnostic run with GLib critical assertions treated as fatal **only for the synthetic test**:

```fish
flatpak run --env=G_DEBUG=fatal-criticals io.github.virus40.ServerHarbor --ui-smoke-test
flatpak run --env=G_DEBUG=fatal-criticals io.github.virus40.ServerHarbor --ui-smoke-test --pro-preview
```

The Pro smoke includes a focused assistant button rebuild and checks that the old focused widget is detached. It never connects to SSH, Polar or Ollama. If the normal app still emits a critical, note which tab/button and whether it was opening, refreshing, switching or closing the window; this will help isolate the remaining lifecycle path. Do not set fatal-critical mode for normal server management.

## Install locally as Flatpak

```fish
sudo pacman -S --needed flatpak flatpak-builder
bash scripts/build-local-flatpak.sh
flatpak run io.github.virus40.ServerHarbor --version
flatpak run io.github.virus40.ServerHarbor --ui-smoke-test
flatpak run io.github.virus40.ServerHarbor
```

The optional UI smoke test opens a temporary, non-interactive window for a few seconds, checks that the Overview, Assistant, Intelligent Recovery, HarborGuard, Time Machine, Migration, Services, Containers, Commands, Setup, Terminal, Files, Compose, Updates and Pro/History pages are mapped, allocated space, and contain their expected synthetic fixtures, prints a PASS/FAIL result for each, then closes. It uses a separate temporary profile store and never connects to a server.

This installs GNOME Platform/SDK 50 and builds a local user Flatpak from source, installed into your app launcher. KDE Discover may list the installed app as local; it will **not** appear in public Flathub search without publication. The script also attempts a mode-labelled private bundle in your cache after a runtime preflight checks GTK, Adwaita, VTE, OpenSSH and OpenSSL. First build may require a few GB of downloads.

The unmodified source uses the live checkout URLs. An intentionally imported sandbox configuration retains its sandbox environment. No real payment is required to test Free or open and inspect a checkout page; do not submit payment until ready. The --ui-smoke-test --pro-preview combination runs only synthetic fixtures in a temporary data store.

Uninstall without deleting saved profiles:
```fish
flatpak uninstall --user io.github.virus40.ServerHarbor
```

## Transition from the previous private app identity

RC2 uses `io.github.virus40.ServerHarbor`; RC1 uses `io.github.froaku.ServerHarbor`. They are separate local installs with different stores and keyring namespaces. Keep RC1 as rollback. In a **separate extracted source copy**, not the Git checkout, preserve your working sandbox configuration before building:

```fish
python3 scripts/import-installed-polar.py --mode sandbox --from-legacy
and python3 scripts/check-release.py --mode sandbox
and bash scripts/build-local-flatpak.sh
```

If RC1 is configured for live billing and that is the intended environment, use the shipped live config instead. The import reads only validated public Polar IDs and links from the chosen installed Flatpak; it never copies the customer license. Stop if the requested mode does not match. Do not commit sandbox-specific config changes into the live upstream source.

Before opening the new app normally, close both applications and optionally transfer validated profiles and simple appearance preferences from the old Flatpak. Run this from the host terminal, not a Flatpak shell:

```fish
python3 scripts/migrate-local-identity.py
and python3 scripts/migrate-local-identity.py --apply
```

The first command is a read-only preview; the second creates the new store only if it does not exist. If you already started RC2 normally, migration refuses to overwrite even an empty store. Keep any existing data and enter profiles manually; no automatic destructive reset is supplied. Imported profiles retain their endpoint/name/port and have auto-connect disabled. Verify host fingerprints independently and sign in again; remember passwords only after authenticating. Re-enter the existing customer license through the app (matching sandbox/live), without purchasing again. Extra imported profiles remain subject to the two-server Free limit until Pro is granted. SSH vault entries, trust pins, licenses, notes, custom dashboard layouts, monitoring/change history and recovery/configuration archives stay in RC1, not exported to RC2.

After confirming the new installation is working, use its menu launcher or the explicit ID:

```fish
flatpak run io.github.virus40.ServerHarbor
```

For rollback, just launch `flatpak run io.github.froaku.ServerHarbor`. Neither local identity is automatically uninstalled. Retain the old installation to access historical data. The local test manifest remains private and is not a Flathub submission manifest.

## HarborGuard — diagnostics and change intelligence

Select a verified Linux server, connect, then open **HarborGuard**. The first visit scans automatically; use **Scan server** or Refresh to repeat. Free scans collect a one-second CPU sample, RAM and filesystem utilization, failed systemd services, and Docker container state. Warnings identify high resource usage, nearly-full volumes, failed services, nonzero container exits, restart loops and unhealthy containers. A cleanly stopped container is not automatically reported as broken. Findings link to existing management tabs. A failed or unavailable check is not treated as healthy. Some Docker installations require authorized sudo: select **Authorize Docker scan** for an explicit, read-only retry. Regular automatic scans use normal login access only.

Pro additionally inventories listening TCP/UDP endpoints (without process names) and installed package versions (dpkg/rpm/pacman). It compares successfully observed metadata against the previous baseline for the same profile and access mode. The timeline keeps at most 300 events, caps individual scan event detail, and retains prior baselines when checks fail. The baseline is metadata, **not a backup**. It can show package changes, newly observed or absent sockets, service state changes, container replacement/image-reference changes, and filesystem warning threshold changes. A container ID/reference change does not prove that the underlying image digest changed. A listening socket does not prove internet exposure or a port conflict. A scan is not a continuous security audit.

Pro users can opt into 60-second scans while connected and viewing the HarborGuard tab. No scans run after closing the app. The timeline is stored locally, can be reviewed while disconnected with active Pro, and can be copied or cleared. Expired Pro hides the advanced inventory and timeline without deleting it. Removing a profile removes that profile's local timeline. No automatic remediation, rollback, configuration file capture, service restarts or data deletion is implemented in HarborGuard. HarborGuard remains read-only; the separate Time Machine tab now supports narrow, reviewed file recovery. Guided repair, dependency mapping and migration remain later milestones.

## Server Time Machine (Pro)

Time Machine is a deliberately scoped **configuration history**, not a full-server or database backup. It works without a server-side agent using the existing pinned SSH connection and remote Python 3.

1. Select a verified, connected server and open **Time Machine**. Add a canonical absolute remote path, or select **Track** beside a supported file in the Files tab. Tracking alone does not read the contents.
2. Choose **Create recovery point**, name it (for example, "Before container upgrade"), and approve capture. You can track eight files per profile and save sixteen recovery points, including rollback points. Each file is limited to 128 KiB of UTF-8 text. There is a 24 MiB archive limit, with no automatic deletion.
3. Click **Check for changes** to compare current checksums and owner/group/mode against the latest successful saved version for each tracked path. It reports changes, missing baselines and unavailable files separately. This reads the files but retains only the status in session memory.
4. Expand a recovery point and choose **View**, **Compare prior** or **Compare live**. Saved versions can be reviewed offline while a Pro grant is active. A point with some inaccessible files is labeled partial; an entirely failed capture creates no point.
5. For an eligible live file, **Compare live → Review restore → Restore file** previews the diff and requires explicit approval. ServerHarbor saves and reads back a local pre-restore rollback point before sending a write. The replacement checks current content and identity against the reviewed version, stages a file beside the destination, preserves its current owner/group/mode, atomically renames it and verifies content and metadata on read-back. To undo, review and restore the automatically saved pre-restore point.

Supported examples: `compose.yaml`, JSON/TOML/INI configuration, ordinary `.conf` files and readable systemd unit files. The exact allowlist is in time_machine.py. System configurations outside the SSH user's real home directory can be captured if readable but cannot be directly restored. Direct restores are restricted to existing single-link, non-executable, owner-writable regular files under the real login home, in a parent directory owned by that user without group/other write permission. Shared writable files, special permissions, symlinks (including directory components), ACLs/extended attributes, credential-file extensions, restricted directories and unsupported binary files are refused. Python 3 and a compatible Linux filesystem are necessary. Changes are not syntax-validated for every application. Stop concurrent writers/editors first: metadata rechecks reduce stale-write risk but cannot provide an OS-level compare-and-swap against noncooperating writers. A disconnect or ambiguous response is reported as unverified, not success; inspect the file before retrying. No service restart, package rollback, container redeployment or automatic repair occurs.

Recovery points contain exact configuration text and metadata, stored in owner-only **unencrypted** JSON on the local device in the app data folder. Some supported config files may contain secrets; choose them intentionally. Sensitive path filtering is not a guarantee of secret removal. No remote logs, file data or snapshots are uploaded to Polar or a ServerHarbor service. Snapshots are captured sequentially, not atomically across files. They are bound to the profile, SSH destination/account and pinned host key; changing the account/key makes the previous archive inaccessible in the UI (it is retained). Expired Pro hides the archive without deleting it. Untracking retains saved versions; deleting a recovery point or removing the server profile removes local archive data, not the server files. Keep independent backups before production changes.

### Safe evaluation on a connected Linux host

Create a disposable test file in the login home using your normal SSH terminal, not a live Compose stack:

```bash
mkdir -m 700 "$HOME/serverharbor-recovery-test"
printf 'version: before\n' > "$HOME/serverharbor-recovery-test/test.yaml"
chmod 600 "$HOME/serverharbor-recovery-test/test.yaml"
printf '%s\n' "$HOME/serverharbor-recovery-test/test.yaml"
```

Track the printed absolute path, create a point, then use the same terminal to change only that test file:

```bash
printf 'version: after\n' > "$HOME/serverharbor-recovery-test/test.yaml"
```

Check for changes, compare live against the earlier point, review/restore, and confirm that the contents again read `version: before`. The new pre-restore point should contain `version: after`. Use it to test undo. Do not test with a running service's configuration.

## Connect to a server

1. Confirm your usual SSH command works in a terminal, for example `ssh username@server.lan`. Use your own username and actual address.
2. Click **Add server**, and paste the simple SSH command into **SSH connection**, or enter just `username@server.lan`. Display name is optional.
3. The default SSH port is 22. No separate port entry is required. For a custom port, use the advanced field, or paste a command such as `ssh -p 2222 username@server.lan`. For an SSH alias configured on the host, use the actual hostname, username and port shown by `ssh -G YOUR_ALIAS`; the sandbox does not automatically import host SSH config.
4. Click **Add & connect**. First connection requires confirming the server public host key fingerprint. From your trusted local server console (or a pre-existing independently verified connection), compare it with:
   ```bash
   for key in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$key"; done
   ```
   Match both algorithm and fingerprint. Do not accept a mismatch.
5. Verified profiles connect automatically when selected, starting with the last selected profile on launch. Edit a profile to disable automatic connection. A previously unverified host still requires explicit host-key verification.
6. ServerHarbor attempts a saved password (if opted in and available), otherwise key-based SSH. If rejected, enter your normal SSH password. In the dialog, check **Remember password** to save the password after successful authentication. This uses the libsecret default persistent backend, including the encrypted Secret portal backend on supported Flatpak desktops or a compatible KWallet/GNOME Keyring Secret Service. If unavailable or locked, ServerHarbor works with a session-only password and does not create a plaintext fallback. **Server options → Forget saved password** disables retrieval and requests deletion from the keyring. If deletion fails, remove the stale entry from your desktop keyring manager. Password material is never stored in server profile JSON, command arguments, environment variables or logs.
7. Once connected, the Overview displays live resource metrics. Services and Containers automatically load the first time their tabs are opened. Click Refresh to update, or enable 30s refresh on Overview.

For SSH keys already loaded in a desktop agent, check `ssh-add -l`. If no session agent exists, launch a temporary shell with `ssh-agent fish`, then run `ssh-add ~/.ssh/id_ed25519` (or your actual key path); run ServerHarbor from that same shell. Exit that shell when finished. If using password login, SSH-agent setup is not required.

## Edit or remove servers

- Single-click a sidebar entry to select it; double-click or use **Edit** to change its name, address, username or port.
- Changing hostname/port creates a new profile identity to avoid applying the old host key/history to a different destination. The updated profile must be independently verified.
- To delete a saved server, select it, click **Remove**, and confirm. The stored list is updated before the sidebar is rebuilt. Deleting a profile does not delete or change the remote server.
- RC2 changes the private development Flatpak ID. See the identity transition section for optional profile migration and fresh independent host key verification. The app name and example usernames in the user interface are generic.

## Administrator access

If Docker or systemd access is denied, use **Enter sudo password** in the affected tab or retry using authorized passwordless sudo. The sudo password is distinct from the SSH password; it remains in app session memory only and is never saved to the desktop keyring. ServerHarbor validates authorization with `sudo -S -v` then runs the approved fixed command through `sudo -n` in the same remote shell with the child stdin closed. This prevents forwarding password input to the managed command. Restrictive sudo policies or disabled timestamps may still reject noninteractive reuse; use your normal terminal in that case. No sudoers rules, Docker group memberships or remote permissions are changed. Elevated mutations require explicit confirmation.

## Guided Setup

Open the **Setup** tab after connecting and click Check server. The first visit runs a read-only capability probe.

| Wizard | Behavior |
|---|---|
| Docker + Compose | Fresh Ubuntu 24.04 systemd hosts only; installs distribution packages `docker.io` and `docker-compose-v2` from existing repositories, then enables Docker and verifies it. Existing Docker installations are not replaced. Requires sudo. |
| Portainer CE | Deploys `portainer/portainer-ce:lts` using the standard local Docker socket. Checks existing containers/images and named data volume first. HTTPS port 9443 by default; no Edge Agent port. |
| Deploy a container | Trusted image and container name, optional host/container port. No privileged mode or host mounts. |
| Create Docker volume | Creates one named data volume; refuses to overwrite/reuse an existing one. |

All setup commands are shown before explicit confirmation, use validated input and stop at the first failure. Earlier successful steps may remain; there is no automatic deletion, rollback or replay. Docker package installation can install/upgrade dependencies and start services. Keep the app open while installing. Long tasks are subject to per-step timeouts, and remote side effects may continue or remain after a local disconnect; verify remote state before retrying.

Portainer receives the Docker socket, which grants it broad host control. The default published HTTPS port is **loopback-only**; use a local terminal SSH tunnel, for example:

```bash
ssh -N -L 9443:127.0.0.1:9443 username@server.lan
```

Then open https://localhost:9443, checking the server and its initial self-signed certificate; complete setup promptly. The optional all-IPv4-interface binding requires deliberate selection: use only a trusted, properly secured network, and do not forward the port to the internet. Docker published ports may bypass some ordinary host firewall rules. For existing Docker installations or different distros, the Docker install wizard is intentionally disabled; standard local Docker socket is required for container/volume/Portainer wizards.

References checked for this implementation: https://docs.portainer.io/start/install-ce/server/docker/linux ; https://docs.portainer.io/start/upgrade/docker ; https://packages.ubuntu.com/noble/docker-compose-v2 ; https://gnome.pages.gitlab.gnome.org/libsecret/libsecret-python-examples.html .


Pinned SSH keys are stored in the app data folder, independently from host SSH known_hosts. Changed keys fail closed. When a server is legitimately reinstalled or rotated, independently re-verify, then remove and recreate the local profile. Never accept a key change without verifying it.

Native app data: `${XDG_DATA_HOME:-~/.local/share}/serverharbor`. Flatpak: normally `~/.var/app/io.github.virus40.ServerHarbor/data/serverharbor`. Profile removal deletes its local pin, history, dashboard override and saved-keyring reuse marker, and requests keyring entry cleanup, not remote data. No plaintext passwords are written to ServerHarbor profile data. The optional remembered SSH secret is stored by libsecret (desktop keyring or encrypted portal-backed storage). The retained measurements are recorded while Pro is active and performing refreshes. History is not encrypted at rest; protect your account.

## Customize dashboard (Pro)

Click **Edit dashboard** on Overview (including before connecting). The modal editor opens a live preview using current readings or clearly labeled sample data. The default dashboard stays simple outside edit mode.

- Select **Dashboard appearance**: five theme choices (including System), individual background, card background, text, accent/meter and border colors; 1–4 columns, gap, card padding, corner radius and header/refresh visibility.
- Add, duplicate, hide, show or delete cards. Select a card to edit its title, 1–4 column span, compact/normal/tall minimum height, value font size, title/details/meter visibility and independent colors. Drag a preview card handle onto another card, or use the up/down buttons for accessible reordering. Cards flow in a grid; there is no overlapping or unrestricted pixel positioning.
- Custom card types: metric/gauge (CPU, RAM usage/used/available/total, root disk or a specified mount's usage/used/free/capacity, uptime, load, hostname, OS, kernel), plain text/note, existing-tab navigation button, CPU/RAM/root disk history, filesystem list and quick actions. History requires recorded samples; missing mount points are shown as unavailable. Custom cards never run arbitrary commands.
- Save to All servers or This server only. An existing server override takes precedence over the shared layout. Use shared layout then Save to remove an override; Reset draft and Cancel are non-destructive. Up to 40 cards per layout (including hidden cards). An empty dashboard is allowed.
- The original v0.4 layout is migrated on load. Documents are saved locally using atomic owner-only writes. Free always displays the default layout, and Pro layouts survive an entitlement lapse. Deleting a server profile removes only its own dashboard override, not the shared design.

For a graphical test using temporary data, run:

```fish
flatpak run io.github.virus40.ServerHarbor --ui-smoke-test --pro-preview
```

It checks existing tabs plus a saved custom note and the editor preview. It does not connect to a real server. This release does not introduce application-specific integrations, arbitrary script cards.

## Payment and access

The Upgrade dialog opens Polar's hosted checkout in the browser. After purchase, customers retrieve the complete license in Polar's portal and paste it in Activate / restore license, including spaces in a custom prefix. The same non-expiring license benefit is attached to all three products; Polar revokes access when a subscription ends or a license is revoked. The app validates at startup and every ten minutes; a successful validation grants at most 30 minutes of in-session access, with immediate downgrade on explicit denial. There is no trusted offline grant across restarts; a lifetime purchase does not expire but requires periodic internet validation. The key is stored in an owner-only local file, not in the Flatpak package. Extra profiles and dashboard layouts remain preserved on downgrade. No app telemetry or payment card data goes through ServerHarbor. The local client is not tamper-proof. See billing/POLAR-SETUP.md.

## Terminal, files, Compose and updates

**Terminal (Free/Pro):** Open the Terminal tab after verifying the host key. The embedded VTE GTK4 widget starts OpenSSH with an allocated PTY, strict pinned known-hosts checking and the selected port. Type your password or other interactive prompts directly into the terminal; the app does not inject remembered passwords into the shell. The shell is separate from dashboard requests and remains open when moving between tabs; changing the selected server, disconnecting or closing the window ends it. This uses the SSH agent or interactive sign-in, with no host filesystem permissions added. Native source execution needs the GTK4 VTE typelib; the local Flatpak manifest includes pinned VTE and FastFloat dependency sources. The actual build and PTY behavior have not yet been verified.

**Files (Free/Pro):** Browse the selected account's remote home or an absolute directory, open subdirectories, move up, create a folder, upload and download. A remote Python 3 interpreter is required. This preview uses bounded SSH stdin/stdout, not SFTP. Individual transfers support regular files up to 4 MiB and listings up to 1,000 entries. Uploads refuse existing destinations and leaf symlinks. Downloads refuse symlinks, directories and other special files. No recursive copy, delete, rename or file-content editor. Local file selection uses the desktop chooser; a local replacement requires explicit confirmation. Files use ordinary account permissions, not sudo.

**Compose (Pro):** Enter a project name, edit UTF-8 YAML, import/export a local YAML file, and explicitly choose Validate & deploy. The remote Python 3 staging helper writes each revision in a unique private directory under `~/.local/share/serverharbor/compose`; it does not overwrite prior revisions. On the remote server, Compose v2 uses the `serverharbor-<name>` project prefix, validates with `config --quiet`, then runs `up -d` only if validation succeeds. Existing matching projects may be recreated, ports may be exposed and volumes can be modified. Use absolute bind mount paths and avoid secrets in YAML when practical; staged YAML persists remotely and may include secrets. External env files, relative build contexts and relative bind mounts are not imported. Save a local copy before switching profiles. Optional authorized sudo can give the YAML root-equivalent Docker access; review it carefully. There is no deployment rollback, destructive removal, active stack import, or fleet orchestration.

**Updates (Free/Pro):** Check available APT updates from the existing cache on Ubuntu/Debian. Pro can refresh configured repository metadata, select up to 50 packages, preview an APT simulation, review it, and apply approved upgrades with authorized sudo. The apply workflow repeats simulation and uses `--no-remove --only-upgrade`. Package dependencies and running services may change; no automatic reboot is requested. No unattended upgrades and no other package manager support in this release. Keep the app open during installations; a local timeout does not reliably stop remote package or Docker work.

**Container update checks (Pro):** Scan up to 30 containers, compare each container's actual image repository digests with the registry manifest via Docker Buildx (or Docker manifest inspect fallback), and show matches, pinned references, possible digest differences or unknown results. Requires a compatible Docker CLI and registry access/authentication on the remote server. Multi-architecture index and platform manifest digests may differ even when the running image hasn't changed. A differing digest is a candidate for review, not a guaranteed newer version. No images are pulled and no containers are restarted. Private registries or missing credentials may return unknown.

References: https://gnome.pages.gitlab.gnome.org/pygobject-docs/Vte-3.91/class-Terminal.html and https://docs.docker.com/reference/cli/docker/buildx/imagetools/inspect/.

## Upgrade or roll back

Close the running app before building and installing an update. Run the new release's local build script. The profile format is unchanged. RC2 changes the app ID, so RC1 profiles persist separately; use the identity transition procedure. For RC1 rollback close RC2 and launch the original app. The five-field servers.json profile format is unchanged; older versions do not enforce the new two-profile cap; older versions ignore auto-connect markers and do not use desktop keyring entries. The keyring entry may remain until explicitly forgotten or removed through the keyring manager.

## What is verified

See TEST-RESULTS.md. This release is not production-ready. A live SSH integration test, GTK UI smoke test and Flatpak build/install on a real Linux desktop are required prior to distribution. Only Linux hosts with procfs and GNU-style utilities are targeted. No remote Windows/macOS host support, in-app SSH tunneling, SFTP, automatic package/container updates, or background monitoring yet. The VTE terminal can present interactive SSH authentication prompts, but MFA for the non-interactive dashboard is not supported. Actual GTK, remote sudo and desktop keyring integration require target-system testing.

## Store publication / commercialization

The current Flathub requirements and AI policy (https://docs.flathub.org/docs/for-app-authors/requirements) require meaningful development history, security, clear pricing if paid, disclosure of AI-generated material, and prohibit AI-generated or AI-assisted **submission manifests** and AI-generated/automated submission PRs, messages or reviews. The local manifest here is AI-generated and must **not** be submitted. A human maintainer must independently author the official submission packaging; review, maintain and disclose this generated application source, tests, artwork and docs. Review is discretionary.

Before publishing:
- Confirm final name, reverse-DNS app ID/namespace ownership, trademark clearance, developer name, and code license. Nothing has been registered.
- Establish an upstream repository with sustained human-reviewed development history and tagged stable releases. The project metadata currently identifies a development build.
- Test against representative Ubuntu/Debian, Arch and Fedora servers; verify both Wayland and X11.
- Add accurate screenshots captured from the running application, proper support/issue URL and homepage to reviewed AppStream metadata.
- Perform independent security and accessibility review. Check runtime support and permissions.
- For the commercial version, configure Polar sandbox, verify real test-mode checkout and lifecycle, then configure a separate live organization/benefit/checkout set. Complete provider review, support/refund procedures, security review, and applicable legal obligations. Disclose pricing and preserve Free functionality.
- Human maintainer independently prepares Flathub manifest and submits after checking current policy. See https://docs.flathub.org/docs/for-app-authors/submission.

The source and packaging are provided for private evaluation/development. No public source-code license or store publication is granted by this draft; decide licensing before distribution.
