#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$(realpath "$0")")/.."
command -v python3 >/dev/null || { echo "Install Python 3 first." >&2; exit 1; }
mode="$(python3 -c 'from serverharbor.polar_billing import load_config; print(load_config()["mode"])')"
python3 scripts/check-release.py --stage candidate --mode "$mode"
version="$(python3 -c 'from serverharbor import __version__; print(__version__)')"
echo "Private local testing build: ServerHarbor $version / Polar $mode. Not for Flathub submission."
command -v flatpak >/dev/null || { echo 'Install flatpak first.' >&2; exit 1; }
command -v flatpak-builder >/dev/null || { echo 'Install flatpak-builder first.' >&2; exit 1; }
flatpak remote-add --user --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo
flatpak install --user -y flathub org.gnome.Platform//50 org.gnome.Sdk//50
work="${XDG_CACHE_HOME:-$HOME/.cache}/serverharbor-flatpak-virus40"
mkdir -p "$work"
# AI-generated local development manifest; NOT a Flathub submission manifest.
flatpak-builder --user --install --force-clean --state-dir="$work/state" --repo="$work/repo" "$work/build" io.github.virus40.ServerHarbor.local.json
flatpak run --command=sh io.github.virus40.ServerHarbor -c "command -v openssl && command -v ssh && command -v ssh-keyscan && test -x /app/lib/serverharbor/serverharbor/askpass.py && python3 -c \"import gi; gi.require_version('Gtk','4.0'); gi.require_version('Adw','1'); gi.require_version('Vte','3.91'); from gi.repository import Gtk, Adw, Vte\"" || {
  echo 'Runtime preflight failed: verify GTK, VTE, OpenSSH and OpenSSL availability.' >&2; exit 1;
}
flatpak run --command=python3 io.github.virus40.ServerHarbor -c "import gi; gi.require_version('Secret','1'); from gi.repository import Secret; print('Optional Secret Service bindings available')" || echo 'Optional keyring bindings unavailable; password sign-in remains session-only.'
bundle="$work/ServerHarbor-v${version}-local-${mode}.flatpak"
flatpak build-bundle "$work/repo" "$bundle" io.github.virus40.ServerHarbor master
echo "Installed privately ($mode); bundle: $bundle"
