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
MANIFEST_VERSION = "1.28.0"
REPO = "https://github.com/websanya/throne-sentinel"
HOMEPAGE = "https://websanya.github.io/throne-sentinel/"
BINARIES = ("throne-sentinel.exe", "throne-sentineld.exe", "throne-sentinel-tray.exe")
VERSION_HEADER = (
    "# yaml-language-server: $schema=https://aka.ms/winget-manifest"
    f".version.{MANIFEST_VERSION}.schema.json\n\n"
)
INSTALLER_HEADER = (
    "# yaml-language-server: $schema=https://aka.ms/winget-manifest"
    f".installer.{MANIFEST_VERSION}.schema.json\n\n"
)
LOCALE_HEADER = (
    "# yaml-language-server: $schema=https://aka.ms/winget-manifest"
    f".defaultLocale.{MANIFEST_VERSION}.schema.json\n\n"
)
PUBLISHER_URL = "https://websanya.ru/"
PUBLISHER_SUPPORT_URL = f"{REPO}/issues"
LICENSE_URL = f"{REPO}/blob/main/LICENSE"
DOCUMENTATION_URL = f"{REPO}/blob/main/docs/windows-wfp.md"
TAGS = ("cli", "firewall", "kill-switch", "proxy", "rust", "vpn", "wfp")
INSTALLATION_NOTES = (
    "After installing or upgrading, run 'throne-sentinel install' and 'throne-sentinel verify' "
    "from an elevated PowerShell window so the service binaries in Program Files stay current. "
    "Run 'throne-sentinel uninstall' elevated before removing the package."
)
SCOOP_NOTES = (
    "After installing or upgrading, run 'throne-sentinel install' and 'throne-sentinel verify' "
    "in an elevated PowerShell window so the service binaries in Program Files stay current. "
    "Run 'throne-sentinel uninstall' elevated before removing the package."
)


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
    version_yaml = (VERSION_HEADER + common
                    + f"DefaultLocale: en-US\nManifestType: version\nManifestVersion: {MANIFEST_VERSION}\n")
    files = "".join(f"  - RelativeFilePath: {name}\n" for name in BINARIES)
    installer_yaml = (INSTALLER_HEADER + common
                      + "InstallerType: zip\nNestedInstallerType: portable\n"
                      + "ArchiveBinariesDependOnPath: true\nNestedInstallerFiles:\n" + files
                      + "Installers:\n"
                      + f'  - Architecture: x64\n    InstallerUrl: {urls["amd64"]}\n    InstallerSha256: "{amd64_sha.upper()}"\n'
                      + "    Dependencies:\n      PackageDependencies:\n        - PackageIdentifier: Microsoft.VCRedist.2015+.x64\n"
                      + f'  - Architecture: arm64\n    InstallerUrl: {urls["arm64"]}\n    InstallerSha256: "{arm64_sha.upper()}"\n'
                      + "    Dependencies:\n      PackageDependencies:\n        - PackageIdentifier: Microsoft.VCRedist.2015+.arm64\n"
                      + f"ManifestType: installer\nManifestVersion: {MANIFEST_VERSION}\n")
    locale_yaml = (LOCALE_HEADER + common
                   + "PackageLocale: en-US\nPublisher: websanya\n"
                   + f"PublisherUrl: {PUBLISHER_URL}\nPublisherSupportUrl: {PUBLISHER_SUPPORT_URL}\n"
                   + "Author: Alexander Goncharov\n"
                   + "PackageName: Throne Sentinel\n"
                   + f"PackageUrl: {HOMEPAGE}\n"
                   + "License: MIT\n"
                   + f"LicenseUrl: {LICENSE_URL}\n"
                   + "Moniker: throne-sentinel\n"
                   + "Tags:\n" + "".join(f"  - {tag}\n" for tag in TAGS)
                   + "ShortDescription: Fail-closed firewall guard and controller for Throne\n"
                   + f"InstallationNotes: {INSTALLATION_NOTES}\n"
                   + "Documentations:\n"
                   + f"  - DocumentLabel: Windows Setup Guide\n    DocumentUrl: {DOCUMENTATION_URL}\n"
                   + f"ReleaseNotesUrl: {release}\n"
                   + f"ManifestType: defaultLocale\nManifestVersion: {MANIFEST_VERSION}\n")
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
        "notes": SCOOP_NOTES,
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
    assert rendered["winget/websanya.ThroneSentinel.yaml"].startswith(VERSION_HEADER)
    assert rendered["winget/websanya.ThroneSentinel.installer.yaml"].startswith(INSTALLER_HEADER)
    assert rendered["winget/websanya.ThroneSentinel.locale.en-US.yaml"].startswith(LOCALE_HEADER)
    for suffix, kind in (("", "version"), (".installer", "installer"), (".locale.en-US", "defaultLocale")):
        manifest = rendered[f"winget/websanya.ThroneSentinel{suffix}.yaml"].splitlines()
        assert manifest[0].startswith("# yaml-language-server: $schema=https://aka.ms/winget-manifest.")
        assert manifest[1] == ""
        assert manifest[2:4] == ["PackageIdentifier: websanya.ThroneSentinel", 'PackageVersion: "1.2.3"']
        assert manifest[-2:] == [f"ManifestType: {kind}", f"ManifestVersion: {MANIFEST_VERSION}"]
    installer = rendered["winget/websanya.ThroneSentinel.installer.yaml"].splitlines()
    assert installer[4:11] == [
        "InstallerType: zip",
        "NestedInstallerType: portable",
        "ArchiveBinariesDependOnPath: true",
        "NestedInstallerFiles:",
        *(f"  - RelativeFilePath: {name}" for name in BINARIES),
    ]
    base = f"{REPO}/releases/download/v1.2.3"
    assert installer[11:-2] == [
        "Installers:",
        "  - Architecture: x64",
        f"    InstallerUrl: {base}/{names[0]}",
        f'    InstallerSha256: "{"A" * 64}"',
        "    Dependencies:",
        "      PackageDependencies:",
        "        - PackageIdentifier: Microsoft.VCRedist.2015+.x64",
        "  - Architecture: arm64",
        f"    InstallerUrl: {base}/{names[1]}",
        f'    InstallerSha256: "{"B" * 64}"',
        "    Dependencies:",
        "      PackageDependencies:",
        "        - PackageIdentifier: Microsoft.VCRedist.2015+.arm64",
    ]
    locale = rendered["winget/websanya.ThroneSentinel.locale.en-US.yaml"].splitlines()
    assert "PublisherUrl: https://websanya.ru/" in locale
    assert "PublisherSupportUrl: https://github.com/websanya/throne-sentinel/issues" in locale
    assert "Author: Alexander Goncharov" in locale
    assert "LicenseUrl: https://github.com/websanya/throne-sentinel/blob/main/LICENSE" in locale
    assert "Moniker: throne-sentinel" in locale
    tag_start = locale.index("Tags:")
    assert locale[tag_start + 1:tag_start + 1 + len(TAGS)] == [f"  - {tag}" for tag in TAGS]
    doc_start = locale.index("Documentations:")
    assert locale[doc_start + 1:doc_start + 3] == [
        "  - DocumentLabel: Windows Setup Guide",
        "    DocumentUrl: https://github.com/websanya/throne-sentinel/blob/main/docs/windows-wfp.md",
    ]
    assert "ShortDescription: Fail-closed firewall guard and controller for Throne" in locale
    assert f"InstallationNotes: {INSTALLATION_NOTES}" in locale
    scoop = json.loads(rendered["scoop/throne-sentinel.json"])
    assert scoop["notes"] == SCOOP_NOTES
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
