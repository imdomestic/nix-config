#!/bin/bash
# Runs on the Mac, in the directory that holds asahiInstaller's output
# (installer_data.json and os/asahi.zip): adds the Wi-Fi password to the package and
# starts the official Asahi installer with it. docs/runbooks/asahi-install.md
set -euo pipefail
cd "$(dirname "$0")"
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

[ "$(uname)" = Darwin ] && [ "$(sysctl -n hw.model)" = MacBookPro18,3 ] ||
  { echo "This package is for the M1 Pro MacBook Pro (MacBookPro18,3)."; exit 1; }
[ "$(id -u)" != 0 ] || { echo "Run it without sudo."; exit 1; }
[ -f installer_data.json ] && [ -f os/asahi.zip ] || { echo "os/asahi.zip is missing."; exit 1; }

if [ ! -x installer/install.sh ]; then
  base=https://cdn.asahilinux.org/installer
  version=$(curl -fsSL "$base/latest")
  echo "Downloading the Asahi installer $version"
  curl -fL --progress-bar -o installer.tar.gz "$base/installer-$version.tar.gz"
  mkdir -p installer
  tar xf installer.tar.gz -C installer
fi
cp -f installer_data.json installer/

umask 077
staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
zip -qd os/asahi.zip 'esp/wifi/*' >/dev/null 2>&1 || true
printf 'Wi-Fi name (empty for none): '
IFS= read -r ssid
if [ -n "$ssid" ]; then
  printf 'Wi-Fi password (not shown): '
  IFS= read -rs password
  echo
  [ ${#password} -ge 8 ] || { echo "A Wi-Fi password has at least 8 characters."; exit 1; }
  # iwd names a profile after the network, or after its hex form if the name has
  # anything but letters, digits, spaces, - and _.
  if printf '%s' "$ssid" | LC_ALL=C grep -qE '^[A-Za-z0-9 _-]+$'; then
    name=$ssid
    dir=esp/wifi
  else
    name=$(printf '%s' "$ssid" | xxd -p | tr -d '\n')
    dir=esp/wifi/hex # wifi-from-esp puts iwd's = in front
  fi
  value=${password//\\/\\\\}
  case $value in " "*) value="\\s${value# }" ;; esac
  mkdir -p "$staging/$dir"
  printf '[Security]\nPassphrase=%s\n' "$value" >"$staging/$dir/$name.psk"
  (cd "$staging" && zip -qr "$OLDPWD/os/asahi.zip" esp)
  unset password value
fi
rm -rf "$staging"

exec caffeinate -dis sudo env REPO_BASE="$PWD" ./installer/install.sh
