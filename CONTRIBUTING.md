# Contributing to throne-sentinel

Contributions are welcome, especially for the upcoming `v0.2.0` Linux (`nftables` + `systemd`) and `v0.3.0` Windows (`WFP` + Windows Service) backends, as well as the `v1.0.0` native `gpui` desktop UI.

## Development setup

Requires Rust 1.85+ (`edition = "2024"`), `rustfmt`, `clippy`, and `node` (for dashboard JS syntax checks):

```bash
make check
```

`make check` runs formatting, strict Clippy (`--all-targets --all-features -- -D warnings`), the locked workspace test suite, JS syntax and `innerHTML` checks, shell script syntax checks, and secret hygiene scans.

## Design invariants to keep

- Fail closed by default. Firewall guard mutations, updater checksum checks, and privileged IPC must return explicit errors on failure rather than silently continuing.
- Manual profile switching only. Do not add automatic VPN profile failover.
- Keep `throne-sentineld` lean and free of UI dependencies.
- Keep local HTTP UI endpoints bound to loopback (`127.0.0.1`), authenticated with `X-Sentinel-Token` (constant-time compare), protected by strict CSP, and free of `innerHTML`.
- Never commit personal hostnames, real proxy credentials, internal IPs, or local filesystem paths.

## Pull requests

1. Open an issue first for architectural changes or new OS firewall backends.
2. Keep changes focused and include unit or mock integration tests for new logic.
3. Run `make check` before pushing and ensure all CI and security workflows pass.

For security vulnerabilities, see [SECURITY.md](SECURITY.md) instead of opening a public issue or PR.
