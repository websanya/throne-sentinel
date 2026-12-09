#!/usr/bin/env bash
set -euo pipefail

# Build a Debian/Ubuntu .deb package for throne-sentinel using dpkg-deb.
# Usage:
#   packaging/linux/build-deb.sh <version> <deb_arch> <bin_dir> <out_dir>
# Example:
#   packaging/linux/build-deb.sh 0.3.0 amd64 target/release dist

if [ "$#" -ne 4 ]; then
  echo "Usage: $0 <version> <deb_arch> <bin_dir> <out_dir>" >&2
  exit 1
fi

VERSION="$1"
DEB_ARCH="$2"
BIN_DIR="$3"
OUT_DIR="$4"

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

for bin in throne-sentinel throne-sentineld throne-sentinel-tray; do
  if [ ! -f "${BIN_DIR}/${bin}" ]; then
    echo "ERROR: missing binary ${BIN_DIR}/${bin}" >&2
    exit 1
  fi
done

STAGE="$(mktemp -d)"
chmod 0755 "$STAGE"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p \
  "${STAGE}/DEBIAN" \
  "${STAGE}/usr/bin" \
  "${STAGE}/etc/throne-sentinel" \
  "${STAGE}/usr/lib/systemd/system" \
  "${STAGE}/usr/share/polkit-1/actions" \
  "${STAGE}/usr/share/applications" \
  "${STAGE}/usr/share/doc/throne-sentinel"

install -m 0755 "${BIN_DIR}/throne-sentinel" "${STAGE}/usr/bin/throne-sentinel"
install -m 0755 "${BIN_DIR}/throne-sentineld" "${STAGE}/usr/bin/throne-sentineld"
install -m 0755 "${BIN_DIR}/throne-sentinel-tray" "${STAGE}/usr/bin/throne-sentinel-tray"

install -m 0644 "${REPO_ROOT}/packaging/linux/config.linux.toml" "${STAGE}/etc/throne-sentinel/config.toml"
install -m 0644 "${REPO_ROOT}/packaging/linux/throne-sentineld.service" "${STAGE}/usr/lib/systemd/system/throne-sentineld.service"
install -m 0644 "${REPO_ROOT}/packaging/linux/io.github.websanya.throne-sentinel.policy" "${STAGE}/usr/share/polkit-1/actions/io.github.websanya.throne-sentinel.policy"
install -m 0644 "${REPO_ROOT}/packaging/linux/throne-sentinel.desktop" "${STAGE}/usr/share/applications/throne-sentinel.desktop"
install -m 0644 "${REPO_ROOT}/README.md" "${STAGE}/usr/share/doc/throne-sentinel/README.md"
install -m 0644 "${REPO_ROOT}/LICENSE" "${STAGE}/usr/share/doc/throne-sentinel/copyright"
install -m 0644 "${REPO_ROOT}/packaging/linux/throne-headless.service.example" "${STAGE}/usr/share/doc/throne-sentinel/throne-headless.service.example"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: throne-sentinel
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Alexander <3403777+websanya@users.noreply.github.com>
Homepage: https://github.com/websanya/throne-sentinel
Depends: nftables, systemd
Recommends: polkitd | policykit-1, libnotify-bin, libayatana-appindicator3-1 | libappindicator3-1, libgtk-3-0t64 | libgtk-3-0
Description: Fail-closed fallback firewall guard and controller for Throne
 Throne Sentinel enforces a fail-closed nftables fallback guard
 (table inet throne_sentinel), provides a diagnostic CLI, desktop tray,
 and local web dashboard for Throne headless and GUI deployments.
EOF

cat > "${STAGE}/DEBIAN/conffiles" <<'EOF'
/etc/throne-sentinel/config.toml
EOF

cat > "${STAGE}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
mkdir -p /var/log/throne-sentinel
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl try-restart throne-sentineld.service 2>/dev/null || true
fi
echo "throne-sentinel installed."
echo "1. Review /etc/throne-sentinel/config.toml (set sentinel.user to your desktop user)."
echo "2. Start the fail-closed guard when Throne is ready:"
echo "   sudo systemctl enable --now throne-sentineld.service"
echo "3. Verify: throne-sentinel verify"
EOF
chmod 0755 "${STAGE}/DEBIAN/postinst"

cat > "${STAGE}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if [ -d /run/systemd/system ]; then
    systemctl disable --now throne-sentineld.service 2>/dev/null || true
  fi
  if command -v nft >/dev/null 2>&1; then
    printf 'add table inet throne_sentinel\ndelete table inet throne_sentinel\n' | nft -f - 2>/dev/null || true
  fi
fi
EOF
chmod 0755 "${STAGE}/DEBIAN/prerm"

cat > "${STAGE}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
if [ "$1" = "purge" ]; then
  rm -rf /var/log/throne-sentinel /var/lib/throne-sentinel
fi
EOF
chmod 0755 "${STAGE}/DEBIAN/postrm"

mkdir -p "$OUT_DIR"
DEB_FILE="${OUT_DIR}/throne-sentinel_${VERSION}_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$DEB_FILE"
echo "Built ${DEB_FILE}"
