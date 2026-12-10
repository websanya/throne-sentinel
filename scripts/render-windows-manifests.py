#!/usr/bin/env python3
"""Render WinGet and Scoop manifests from release SHA256SUMS.txt."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

SEMVER_RE = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
WINGET_VERSION_LIMIT = 128
REPO = "https://github.com/websanya/throne-sentinel"
HOMEPAGE = "https://websanya.github.io/throne-sentinel/"
BINARIES = ("throne-sentinel.exe", "throne-sentineld.exe", "throne-sentinel-tray.exe")


def parse_sha256sums(raw: str) -> dict[str, str]:
    digests: dict[str, str] = {}
    for line in raw.splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) != 2 or not SHA256_RE.fullmatch(parts[0]):
            continue
        filename = parts[1].lstrip("*").rsplit("/", 1)[-1]
        if filename in digests:
            raise ValueError(f"duplicate checksum for {filename}")
        digests[filename] = parts[0].lower()
    return digests


def validate_version(version: str) -> None:
    if len(version) > WINGET_VERSION_LIMIT:
        raise ValueError(f"version exceeds WinGet's {WINGET_VERSION_LIMIT}-character limit")
    if not SEMVER_RE.fullmatch(version):
        raise ValueError(f"invalid version '{version}'")


def render_manifests(version: str, amd64_sha: str, arm64_sha: str) -> dict[str, str]:
    validate_version(version)
    for arch, digest in (("amd64", amd64_sha), ("arm64", arm64_sha)):
        if not SHA256_RE.fullmatch(digest):
            raise ValueError(f"invalid {arch} sha256")
    tag = f"v{version}"
    release = f"{REPO}/releases/tag/{tag}"
    base = f"{REPO}/releases/download/{tag}"
    urls = {arch: f"{base}/throne-sentinel-{tag}-windows-{arch}.zip" for arch in ("amd64", "arm64")}
    common = f"PackageIdentifier: websanya.ThroneSentinel\nPackageVersion: {json.dumps(version)}\n"
    version_yaml = common + "DefaultLocale: en-US\nManifestType: version\nManifestVersion: 1.9.0\n"
    files = "".join(f"  - RelativeFilePath: {name}\n" for name in BINARIES)
    installer_yaml = (common + "InstallerType: zip\nNestedInstallerType: portable\n"
                      + "ArchiveBinariesDependOnPath: true\nNestedInstallerFiles:\n" + files
                      + "Installers:\n"
                      + f'  - Architecture: x64\n    InstallerUrl: {urls["amd64"]}\n    InstallerSha256: "{amd64_sha.upper()}"\n'
                      + f'  - Architecture: arm64\n    InstallerUrl: {urls["arm64"]}\n    InstallerSha256: "{arm64_sha.upper()}"\n'
                      + "ManifestType: installer\nManifestVersion: 1.9.0\n")
    locale_yaml = (common + "PackageLocale: en-US\nPublisher: websanya\nPackageName: Throne Sentinel\n"
                   + "License: MIT\n" + f"PackageUrl: {HOMEPAGE}\nReleaseNotesUrl: {release}\n"
                   + "ShortDescription: Fail-closed firewall guard and controller for Throne\n"
                   + "ManifestType: defaultLocale\nManifestVersion: 1.9.0\n")
    scoop = {
        "version": version,
        "description": "Fail-closed firewall guard and controller for Throne",
        "homepage": HOMEPAGE,
        "license": "MIT",
        "architecture": {
            "64bit": {"url": urls["amd64"], "hash": amd64_sha.lower()},
            "arm64": {"url": urls["arm64"], "hash": arm64_sha.lower()},
        },
        "bin": list(BINARIES),
        "checkver": {"github": REPO},
        "autoupdate": {
            "architecture": {
                arch: {"url": f"{REPO}/releases/download/v$version/throne-sentinel-v$version-windows-{suffix}.zip"}
                for arch, suffix in (("64bit", "amd64"), ("arm64", "arm64"))
            },
            "hash": {"url": f"{REPO}/releases/download/v$version/SHA256SUMS.txt"},
        },
    }
    return {
        "winget/websanya.ThroneSentinel.yaml": version_yaml,
        "winget/websanya.ThroneSentinel.installer.yaml": installer_yaml,
        "winget/websanya.ThroneSentinel.locale.en-US.yaml": locale_yaml,
        "scoop/throne-sentinel.json": json.dumps(scoop, indent=4) + "\n",
    }


def run_self_test() -> None:
    names = [f"throne-sentinel-v1.2.3-windows-{arch}.zip" for arch in ("amd64", "arm64")]
    digests = parse_sha256sums(f"{'A' * 64}  {names[0]}\n{'b' * 64} *dist/{names[1]}\n")
    assert digests == {names[0]: "a" * 64, names[1]: "b" * 64}
    rendered = render_manifests("1.2.3", *digests.values())
    for suffix, kind in (("", "version"), (".installer", "installer"), (".locale.en-US", "defaultLocale")):
        manifest = rendered[f"winget/websanya.ThroneSentinel{suffix}.yaml"].splitlines()
        assert manifest[:2] == ["PackageIdentifier: websanya.ThroneSentinel", 'PackageVersion: "1.2.3"']
        assert manifest[-2:] == [f"ManifestType: {kind}", "ManifestVersion: 1.9.0"]
    installer = rendered["winget/websanya.ThroneSentinel.installer.yaml"].splitlines()
    assert installer[2:9] == [
        "InstallerType: zip",
        "NestedInstallerType: portable",
        "ArchiveBinariesDependOnPath: true",
        "NestedInstallerFiles:",
        *(f"  - RelativeFilePath: {name}" for name in BINARIES),
    ]
    base = f"{REPO}/releases/download/v1.2.3"
    assert installer[9:-2] == [
        "Installers:",
        "  - Architecture: x64",
        f"    InstallerUrl: {base}/{names[0]}",
        f'    InstallerSha256: "{"A" * 64}"',
        "  - Architecture: arm64",
        f"    InstallerUrl: {base}/{names[1]}",
        f'    InstallerSha256: "{"B" * 64}"',
    ]
    scoop = json.loads(rendered["scoop/throne-sentinel.json"])
    assert scoop["version"] == "1.2.3" and scoop["architecture"]["64bit"]["hash"] == "a" * 64
    assert scoop["architecture"]["arm64"]["hash"] == "b" * 64 and scoop["bin"] == list(BINARIES)
    assert scoop["architecture"]["64bit"]["url"] == f"{base}/{names[0]}"
    assert scoop["architecture"]["arm64"]["url"] == f"{base}/{names[1]}"
    render_manifests("1.2.3-rc.1+build.01", "a" * 64, "b" * 64)
    render_manifests("1.2.3+" + "a" * 122, "a" * 64, "1" * 64)
    for version, sha in (("v1.2.3", "a" * 64), ("1.02.3", "a" * 64), ("1.2.3-01", "a" * 64),
                         ("1.2.3+" + "a" * 123, "a" * 64),
                         ("1.2.3-", "a" * 64), ("1.2.3", "g" * 64), ("1.2.3", "a" * 63)):
        try:
            render_manifests(version, sha, "b" * 64)
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid input: {version}, {sha}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Render Windows manifests from SHA256SUMS.txt")
    parser.add_argument("--version", help="SemVer without leading v")
    parser.add_argument("--sha256sums", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        run_self_test()
        print("render-windows-manifests.py self-test OK")
        return 0
    if not args.version or not args.sha256sums or not args.output_dir:
        parser.error("--version, --sha256sums and --output-dir are required unless --self-test is set")
    try:
        validate_version(args.version)
        digests = parse_sha256sums(args.sha256sums.read_text(encoding="utf-8"))
        names = [f"throne-sentinel-v{args.version}-windows-{arch}.zip" for arch in ("amd64", "arm64")]
        missing = [name for name in names if name not in digests]
        if missing:
            raise ValueError(f"missing valid checksum for {', '.join(missing)}")
        rendered = render_manifests(args.version, *(digests[name] for name in names))
    except (OSError, ValueError) as error:
        parser.error(str(error))
    for name, content in rendered.items():
        path = args.output_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
