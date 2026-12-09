# Changelog

All notable changes to `throne-sentinel` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-09

Initial macOS Public Beta release.

### Added

- `throne-sentineld`: privileged fail-closed PF fallback guard daemon (`com.apple/001.throne-sentinel-fallback`), `pfctl -E` reference token tracking, corporate VPN coexistence (`allow_interfaces`, `extra_rules_file`, and `dynamic_rules_command`), timed bypass with automatic re-arm, indefinite DIRECT pause, and root-only Unix control socket (`0600` + `getpeereid`/`SO_PEERCRED` peer UID verification).
- `throne-sentinel`: native Rust Throne API v1 client (`HMAC-SHA256` + `ChaCha20-Poly1305`), profile/route switching, Anti-TSPU deep testing (`latency` + `ip` + `speed` with Fake-Green stall detection), live egress probing, clipboard diagnostic bundle, zero-leak `mode gui|headless` switching, `stop`/`start`, `unlock-direct`, `install`/`verify`/`rollback`, and clean `uninstall [--purge-config]`.
- `throne-sentinel-tray`: native macOS menu-bar controller (`tray-icon` + `muda` + `tao`) and loopback-only Battle-Card Web UI (`127.0.0.1:9097`) with fragment-passed session token, constant-time `X-Sentinel-Token` verification, `Host`/`Origin` checks, 64 KiB request body limit, strict CSP, and pure DOM rendering without `innerHTML`.
- Fail-closed release updaters (`update-throne` and package-manager-aware `self-update`) with mandatory SHA-256 verification (GitHub digest or `SHA256SUMS.txt`), bounded download/extraction limits, symlink and zip-slip rejection, `setuid` preservation on `ThroneCore`, private `0700` staging, and automatic health-check rollback.
- macOS distribution via `websanya/homebrew-tap` (built with `--features packaged`) and GitHub Releases (`macos-arm64`, `macos-amd64`, `SHA256SUMS.txt`, CycloneDX SBOM, and SLSA build provenance).
- CI and security pipelines: 40-char SHA-pinned GitHub Actions, `BetterLeaks`, `cargo-audit`, `cargo-deny`, `OSV-Scanner`, `CodeQL`, `Semgrep OSS`, `actionlint`, `shellcheck`, and cross-OS compilation checks (`macOS`, `Linux`, `Windows`).
