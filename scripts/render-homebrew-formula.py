#!/usr/bin/env python3
"""Render Formula/throne-sentinel.rb for websanya/homebrew-tap from SHA256SUMS.txt.

Usage:
  python3 scripts/render-homebrew-formula.py --version 0.2.0 --sha256sums dist/SHA256SUMS.txt --output dist/throne-sentinel.rb
  python3 scripts/render-homebrew-formula.py --self-test
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")


def parse_sha256sums(raw: str) -> dict[str, str]:
    digests: dict[str, str] = {}
    for line in raw.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        parts = trimmed.split()
        if len(parts) < 2:
            continue
        digest = parts[0].lower()
        filename = parts[-1].lstrip("*").split("/")[-1]
        if SHA256_RE.match(digest):
            digests[filename] = digest
    return digests


def render_formula(version: str, arm64_sha: str, amd64_sha: str) -> str:
    if not SEMVER_RE.match(version):
        raise ValueError(f"invalid version '{version}'")
    for label, digest in (("arm64", arm64_sha), ("amd64", amd64_sha)):
        if not SHA256_RE.match(digest):
            raise ValueError(f"invalid {label} sha256 '{digest}'")

    tag = f"v{version}"
    base = f"https://github.com/websanya/throne-sentinel/releases/download/{tag}"
    arm64_url = f"{base}/throne-sentinel-{tag}-macos-arm64-brew.tar.gz"
    amd64_url = f"{base}/throne-sentinel-{tag}-macos-amd64-brew.tar.gz"

    return f"""class ThroneSentinel < Formula
  desc "Fail-closed OS firewall guard, menu-bar controller, and updater for Throne"
  homepage "https://websanya.github.io/throne-sentinel/"
  license "MIT"

  on_macos do
    on_arm do
      url "{arm64_url}"
      sha256 "{arm64_sha}"
    end
    on_intel do
      url "{amd64_url}"
      sha256 "{amd64_sha}"
    end
  end

  def install
    bin.install "throne-sentinel", "throne-sentineld", "throne-sentinel-tray"
    pkgshare.install "config.example.toml"
  end

  def caveats
    <<~EOS
      Sample configuration was installed to:
        #{{opt_pkgshare}}/config.example.toml

      To install and verify the privileged PF fallback guard daemon:
        sudo #{{opt_bin}}/throne-sentinel install --with-headless
        sudo #{{opt_bin}}/throne-sentinel verify

      To stop daemons and return to DIRECT internet at any time:
        sudo #{{opt_bin}}/throne-sentinel stop

      To uninstall daemons, LaunchAgent, and PF anchors:
        sudo #{{opt_bin}}/throne-sentinel uninstall
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/throne-sentinel --version")
    assert_match "block drop out quick all", shell_output("#{{bin}}/throne-sentineld --print-rules")
  end
end
"""


def run_self_test() -> None:
    sample_sums = (
        f"{'a' * 64}  throne-sentinel-v0.2.0-macos-arm64-brew.tar.gz\n"
        f"{'b' * 64}  throne-sentinel-v0.2.0-macos-amd64-brew.tar.gz\n"
    )
    parsed = parse_sha256sums(sample_sums)
    assert parsed["throne-sentinel-v0.2.0-macos-arm64-brew.tar.gz"] == "a" * 64
    assert parsed["throne-sentinel-v0.2.0-macos-amd64-brew.tar.gz"] == "b" * 64

    rendered = render_formula("0.2.0", "a" * 64, "b" * 64)
    assert "on_arm do" in rendered
    assert "on_intel do" in rendered
    assert 'version "' not in rendered
    assert "throne-sentinel-v0.2.0-macos-arm64-brew.tar.gz" in rendered
    assert "throne-sentinel-v0.2.0-macos-amd64-brew.tar.gz" in rendered
    assert "block drop out quick all" in rendered


def main() -> int:
    parser = argparse.ArgumentParser(description="Render Homebrew formula from SHA256SUMS.txt")
    parser.add_argument("--version", help="Release version without leading 'v', e.g. 0.2.0")
    parser.add_argument("--sha256sums", type=Path, help="Path to SHA256SUMS.txt")
    parser.add_argument("--output", type=Path, help="Output path for Formula/throne-sentinel.rb")
    parser.add_argument("--self-test", action="store_true", help="Run internal validation self-test")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        print("render-homebrew-formula.py self-test OK")
        return 0

    if not args.version or not args.sha256sums:
        parser.error("--version and --sha256sums are required unless --self-test is set")

    version = args.version.lstrip("v")
    tag = f"v{version}"
    digests = parse_sha256sums(args.sha256sums.read_text(encoding="utf-8"))

    arm64_name = f"throne-sentinel-{tag}-macos-arm64-brew.tar.gz"
    amd64_name = f"throne-sentinel-{tag}-macos-amd64-brew.tar.gz"
    if arm64_name not in digests:
        raise SystemExit(f"missing {arm64_name} in {args.sha256sums}")
    if amd64_name not in digests:
        raise SystemExit(f"missing {amd64_name} in {args.sha256sums}")

    formula = render_formula(version, digests[arm64_name], digests[amd64_name])
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(formula, encoding="utf-8")
    else:
        sys.stdout.write(formula)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
