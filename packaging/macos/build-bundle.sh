#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
RELEASE_DIR="$ROOT_DIR/target/release"
APP_DIR="${1:-$HOME/Applications/ThroneSentinel.app}"
BIN_DIR="$HOME/.local/bin"
LOG_DIR="$HOME/Library/Logs/ThroneSentinel"
AGENT_PLIST="$HOME/Library/LaunchAgents/local.throne-sentinel.tray.plist"

APP_VERSION="$(awk -F'"' '/^version = / { print $2; exit }' "$ROOT_DIR/Cargo.toml")"
if [ -z "$APP_VERSION" ]; then
  APP_VERSION="0.1.0"
fi

for bin in throne-sentinel throne-sentineld throne-sentinel-tray; do
  if [ ! -x "$RELEASE_DIR/$bin" ]; then
    echo "Missing $RELEASE_DIR/$bin. Run: cargo build --release --workspace" >&2
    exit 1
  fi
done

mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources" "$BIN_DIR" "$LOG_DIR" "$HOME/Library/LaunchAgents"

cp "$RELEASE_DIR/throne-sentinel-tray" "$APP_DIR/Contents/MacOS/throne-sentinel-tray"
cp "$RELEASE_DIR/throne-sentinel" "$APP_DIR/Contents/MacOS/throne-sentinel"
cp "$RELEASE_DIR/throne-sentineld" "$APP_DIR/Contents/MacOS/throne-sentineld"
chmod 755 "$APP_DIR/Contents/MacOS/"*

cat > "$APP_DIR/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>throne-sentinel-tray</string>
    <key>CFBundleIdentifier</key>
    <string>local.throne-sentinel.tray</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Throne Sentinel</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>$APP_VERSION</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

ln -sf "$APP_DIR/Contents/MacOS/throne-sentinel" "$BIN_DIR/throne-sentinel"

cat > "$AGENT_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>local.throne-sentinel.tray</string>
    <key>ProgramArguments</key>
    <array>
        <string>$APP_DIR/Contents/MacOS/throne-sentinel-tray</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>Crashed</key>
        <true/>
    </dict>
    <key>StandardOutPath</key>
    <string>$LOG_DIR/tray.log</string>
    <key>StandardErrorPath</key>
    <string>$LOG_DIR/tray.err.log</string>
</dict>
</plist>
PLIST

chmod 644 "$APP_DIR/Contents/Info.plist" "$AGENT_PLIST"

echo "Built bundle: $APP_DIR (v$APP_VERSION)"
echo "Linked CLI:   $BIN_DIR/throne-sentinel"
echo "LaunchAgent:  $AGENT_PLIST"
echo "Tray logs:    $LOG_DIR/tray.log"
