# Desktop and remote Linux compatibility — developer qualification

ServerHarbor 1.0.0 is prepared for Linux qualification only, not a Windows release. The
Linux client still uses the same app ID, Flatpak runtime, Polar configuration and
storage. No migration or second purchase is intended for a future Windows
edition, but Windows entitlement handling has not yet been implemented or tested.

## Linux desktops

Use the same privately built Flatpak on supported distributions with the
compatible GNOME 50 runtime and architecture. The build script builds for the
host architecture; a bundle built on x86_64 is not an ARM64 bundle. KDE and
GNOME support are not limited to those desktops. Other desktops need a usable
GTK display and, for password remembering, a working Secret Service/portal.
A missing credential backend must not be replaced with plaintext storage.

Qualification targets (actual installations required, not just fixtures):

| Desktop | Architecture | Status |
|---|---|---|
| CachyOS/Arch KDE | x86_64 | Owner verified CachyOS RC4; repeat 1.0.0 |
| Ubuntu LTS, Debian, Mint | x86_64 | Pending |
| Fedora Workstation / KDE | x86_64 | Pending |
| openSUSE Tumbleweed | x86_64 | Pending |
| Other Flatpak-compatible desktop | x86_64 | Pending |
| Supported aarch64 distribution | aarch64 | Separate native build and test pending |

For each prepared test machine, run the private build and the following tests
from a terminal inside its normal desktop session:

```bash
python3 scripts/check-platform.py
python3 -m unittest discover -s tests
bash scripts/build-local-flatpak.sh
flatpak run io.github.virus40.ServerHarbor --version
flatpak run --env=G_DEBUG=fatal-criticals io.github.virus40.ServerHarbor --ui-smoke-test
flatpak run --env=G_DEBUG=fatal-criticals io.github.virus40.ServerHarbor --ui-smoke-test --pro-preview
flatpak run io.github.virus40.ServerHarbor --keyring-check
```

Test SSH host verification, wrong-password handling, key auth, password save and
retrieval across process restarts, interactive terminal, file chooser, scaling,
and authorized read-only operations on a disposable test host. Free and Pro
fixture tests are not live billing tests. Test revocation and paid-through
expiration separately. Record failures without including keys or passwords.

## Remote Linux hosts

The client OS and the server OS do not have to match. Core metrics target Linux
/proc and standard tools. systemd management needs systemd; Docker management
needs Docker; file and staged migration tools require Python 3 on the server.
Remote package checking detects the native database and supports APT, Pacman,
DNF or DNF5 using existing metadata, never installing updates during a scan.
It may report incomplete results when caches are unavailable or outdated.
Package upgrades and refresh remain APT-only (with existing explicit
authorization and confirmation). Pacman/DNF scans are read-only; use each
distribution's supported full upgrade process rather than partial updates.
openSUSE/Zypper, Alpine/APK, NixOS, other package managers and non-systemd
service control need additional implementation and real-server testing.
Automatic Docker installation is still limited to the existing supported OS.

## Windows native developer preview (not an installer)

The first Windows target is Windows 11 x64. MSYS2's UCRT64 environment provides
native GTK4, libadwaita and PyGObject. On a Windows test PC, install MSYS2 from
https://www.msys2.org/ and follow its update instructions. Open its **UCRT64**
shell and install:

```bash
pacman -Syu
# Reopen UCRT64 and repeat the update if MSYS2 prompts.
pacman -S --needed mingw-w64-ucrt-x86_64-python mingw-w64-ucrt-x86_64-python-gobject mingw-w64-ucrt-x86_64-gtk4 mingw-w64-ucrt-x86_64-libadwaita
```

Copy or clone this source checkout onto Windows. From UCRT64 in the source
directory run:

```bash
python scripts/check-platform.py --ui-smoke
```

Alternatively, double-click `scripts/windows-preview.cmd` or run it in a
Command Prompt. It assumes C:\msys64 unless MSYS2_ROOT is set. The Free and Pro
smoke tests use temporary synthetic data, disable interaction, and do not
read real profiles or launch remote commands. They must finish with all 15
tabs passing; missing VTE in this runtime is an expected limitation, not
proof of working interactive SSH. **Do not enter personal credentials.**
Normal live mode is blocked on non-Linux platforms.

Reference: https://packages.msys2.org/base/mingw-w64-gtk4
https://packages.msys2.org/base/mingw-w64-libadwaita
https://packages.msys2.org/packages/mingw-w64-ucrt-x86_64-python-gobject

### Before publishing a Windows installer

- Port native SSH argument construction, host-key pinning and subprocess
  capture with bounded streams, deadlines and Windows child-process cleanup.
- Implement Windows Credential Manager/DPAPI with per-user ACLs and a secure,
  non-plaintext password handoff. Keep password sign-in disabled until tested.
- Use a Windows-native interactive terminal path (ConPTY or a suitably
  constrained external terminal), not Linux-only VTE assumptions.
- Store app data under LocalAppData with per-user permissions; test file
  selection, paths with spaces and Unicode, and atomic writes.
- Confirm Polar checkout and entitlement state transitions with the same
  product IDs; ensure real paid keys remain valid across the intended clients.
- Package a pinned, audited GTK/Python runtime and required licenses, produce a
  per-user Windows installer with uninstall support, sign and test it on a
  clean Windows VM. Do not distribute a development launcher as an installer.

No Windows execution, binary packaging or installer signing was performed in
the RC4 Linux development environment.
