# Security policy

## Supported versions

| Version | Supported |
|---|---|
| `0.1.x` (`main`) | Yes (macOS Public Beta) |

## Reporting a vulnerability

Do not report security vulnerabilities through public GitHub issues.

Use GitHub Private Vulnerability Reporting (`Security` -> `Advisories` -> `Report a vulnerability`) on this repository. Include:

- affected crate, binary, command, or endpoint;
- minimal reproduction steps or proof-of-concept;
- estimated impact (for example: privilege escalation, firewall leak, auth bypass, updater tampering, or local web UI CSRF/XSS).

Reports are acknowledged within 72 hours so a fix can be prepared before public disclosure.

## Security architecture notes

- Fail-closed fallback guard: `throne-sentineld` pairs `com.apple/001.throne-sentinel-fallback` with Throne's `000.throne-guard.*` anchor and refuses to report success if `pfctl` fails to apply rules.
- Root control socket isolation: `/var/run/throne-sentineld.sock` uses mode `0600`, verifies peer UID `0` via `getpeereid` (macOS/BSD) or `SO_PEERCRED` (Linux), caps request lines at 8 KiB, and bounds concurrent handlers to 16.
- Root hook validation: `extra_rules_file` and `dynamic_rules_command` reject symlinks via `lstat`, check root ownership and non-writable permissions on both file and parent directory, run without a shell under a 3-second timeout and 64 KiB stdout cap, and validate syntax via `pfctl -nv -o none`.
- Local Battle-Card UI hardening: binds strictly to loopback (`127.0.0.1`), passes the per-session random token in the URL fragment (`#token=`), authenticates `/api/*` via `X-Sentinel-Token` with constant-time comparison (`subtle`), validates `Host` and `Origin` headers, bounds POST bodies to 64 KiB (`413`), emits strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'`), and uses DOM APIs only (zero `innerHTML`).
- Fail-closed updater: downloads over HTTPS only, requires a valid SHA-256 digest (GitHub release asset digest or `SHA256SUMS.txt`), enforces 256 MiB download / 4096 zip entry / 512 MiB extraction limits, rejects zip-slip and symlink entries, strips `setuid`/`setgid`/world-write bits on extracted files, checks `lstat` before restoring `setuid` on `ThroneCore`, uses private `0700` staging directories, and rolls back automatically on failed health checks.
- Supply-chain CI gates: all GitHub Actions are pinned to 40-character commit SHAs, scanner images are pinned by `@sha256:` digest, and pipelines run `BetterLeaks`, `cargo-audit`, `cargo-deny`, `OSV-Scanner`, `CodeQL`, `Semgrep OSS`, `actionlint`, `shellcheck`, CycloneDX SBOM generation, and SLSA build provenance attestation.
