#!/usr/bin/env python3
"""Generate static HTML (EN/RU), JSON-LD @graph, sitemap.xml, llms.txt,
Markdown mirrors, site.webmanifest, and 404.html for websanya.github.io/throne-sentinel/.

Usage:
  python3 scripts/build-site.py          # write generated files into site/
  python3 scripts/build-site.py --check  # verify site/ and CHANGELOG parity (for CI)
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SITE_DIR = REPO_ROOT / "site"
CHANGELOG_PATH = REPO_ROOT / "CHANGELOG.md"

# Explicit release metadata checked against the top versioned entry in CHANGELOG.md
RELEASE_VERSION = "0.4.7"
RELEASE_DATE = "2027-01-01"
DATE_PUBLISHED = "2026-12-09"

HUB_ORIGIN = "https://websanya.github.io/"
HUB_RU = "https://websanya.github.io/ru/"
BASE_URL = "https://websanya.github.io/throne-sentinel/"
RU_URL = "https://websanya.github.io/throne-sentinel/ru/"
REPO_URL = "https://github.com/websanya/throne-sentinel"
TAP_URL = "https://github.com/websanya/homebrew-tap"
SCOOP_BUCKET_URL = "https://github.com/websanya/scoop-bucket"
RELEASE_TAG_URL = f"{REPO_URL}/releases/tag/v{RELEASE_VERSION}"
RELEASE_DOWNLOAD_URL = f"{REPO_URL}/releases/download/v{RELEASE_VERSION}"
DOWNLOAD_ARM64_URL = f"{RELEASE_DOWNLOAD_URL}/throne-sentinel-v{RELEASE_VERSION}-macos-arm64.zip"
WINDOWS_GUIDE_URL = f"{REPO_URL}/blob/main/docs/windows-wfp.md"
WINDOWS_GUIDE_RU_URL = f"{REPO_URL}/blob/main/docs/windows-wfp.ru.md"
WINDOWS_INSTALL = ".\\throne-sentinel.exe install\n.\\throne-sentinel.exe verify"
DEB_AMD64 = f"throne-sentinel_{RELEASE_VERSION}_amd64.deb"
DEB_INSTALL = (
    f"curl -fLO {RELEASE_DOWNLOAD_URL}/{DEB_AMD64} &&\n"
    f"curl -fLO {RELEASE_DOWNLOAD_URL}/SHA256SUMS.txt &&\n"
    f"deb_checksum=$(awk '$2 == \"{DEB_AMD64}\"' SHA256SUMS.txt) &&\n"
    "[ -n \"$deb_checksum\" ] && printf '%s\\n' \"$deb_checksum\" | sha256sum -c - &&\n"
    f"sudo apt install ./{DEB_AMD64} &&\n"
    "sudoedit /etc/throne-sentinel/config.toml &&\n"
    "sudo systemctl enable --now throne-sentineld.service &&\n"
    "throne-sentinel verify"
)

PERSON_ID = "https://websanya.ru/#/schema/person/d2396e7429f1981ab0b746873ae3a117"
EXTERNAL_PROFILES = [
    "https://github.com/websanya",
    "https://t.me/websanya",
    "https://habr.com/ru/users/websanya/",
    "https://contacts.usetech.ru/websanya/",
]
REL_ME_PROFILES = ["https://websanya.ru/", *EXTERNAL_PROFILES]

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'none';"
)

CHANGELOG_ENTRY_RE = re.compile(r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\] - ([0-9]{4}-[0-9]{2}-[0-9]{2})$")
RU_PREPOSITION_RE = re.compile(r"(^|[\s(«])([вксоуиаяВКСOУИАЯ])\s+")


def e(val: str) -> str:
    return html.escape(str(val), quote=True)


def plain_ascii_spaces(val: str) -> str:
    return str(val).replace("\u00a0", " ").replace("\u202f", " ")


def ru_nbsp(val: str) -> str:
    """Insert ordinary NBSP (U+00A0) after single-letter Russian prepositions in visible HTML body."""
    prev = None
    cur = plain_ascii_spaces(val)
    while cur != prev:
        prev = cur
        cur = RU_PREPOSITION_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}\u00a0", cur)
    return cur


def body_text(val: str, is_ru: bool) -> str:
    return e(ru_nbsp(val) if is_ru else plain_ascii_spaces(val))


def parse_latest_changelog_release() -> tuple[str, str]:
    raw = CHANGELOG_PATH.read_text(encoding="utf-8")
    for line in raw.splitlines():
        m = CHANGELOG_ENTRY_RE.match(line.strip())
        if m:
            return m.group(1), m.group(2)
    raise ValueError(f"no released version header found in {CHANGELOG_PATH}")


COPY = {
    "en": {
        "lang": "en",
        "locale": "en_US",
        "locale_alt": "ru_RU",
        "title": "throne-sentinel for Throne headless on macOS, Linux and Windows",
        "description": (
            "Fail-closed firewall for Throne headless on macOS, Linux and Windows (PF, nftables and WFP). "
            "Includes a tray, local Battle-Card, CLI and verified updates."
        ),
        "og_alt": "throne-sentinel macOS fail-closed PF guard and CLI status preview",
        "hero_img_alt": "Privilege separation and macOS Packet Filter anchor stack for throne-sentinel",
        "hero_caption": (
            "On macOS, the unprivileged tray and CLI talk to Throne API v1 "
            "while root throne-sentineld enforces anchor 001.throne-sentinel-fallback."
        ),
        "skip": "Skip to main content",
        "crumb_hub": "websanya Open Source",
        "nav": [
            ("Components", "#components"),
            ("Install", "#install"),
            ("Platforms", "#platforms"),
            ("FAQ", "#faq"),
        ],
        "eyebrow": f"v{RELEASE_VERSION} · macOS · Linux · Windows",
        "h1": "Fail-closed guard and controller for Throne headless",
        "lead": (
            "If Throne crashes, traffic can escape the tunnel. throne-sentinel keeps a fallback firewall armed "
            "through PF on macOS, nftables on Linux, and WFP on Windows. "
            "Use the tray or local Battle-Card to check the guard and switch profiles."
        ),
        "pills": [
            "3 Rust binaries",
            "Zero Electron",
            "Automatic WAN tracking",
            "No auto profile failover",
        ],
        "cta_install": "Install",
        "cta_github": "GitHub repository",
        "cta_arch": "Architecture docs",
        "sec_components_title": "Three small binaries, clear privilege boundary",
        "sec_components_intro": (
            "Daily tunnel controls run without administrator privileges. Bypass, mode changes, and updates "
            "require elevation through Touch ID or an admin prompt on macOS, Polkit on Linux, or UAC on Windows."
        ),
        "components": [
            (
                "Privileged daemon",
                "throne-sentineld",
                "Maintains a PF anchor on macOS, a dedicated nftables table on Linux, and persistent "
                "and boot-time WFP filters on Windows. Tracks the physical WAN interface and re-arms "
                "after timed bypasses. Privileged commands use a root-only Unix socket or an administrator-only named pipe.",
            ),
            (
                "CLI and updater",
                "throne-sentinel",
                "Speaks Throne API v1 directly over encrypted localhost TCP (HMAC-SHA256 + ChaCha20-Poly1305) "
                "with no thronectl dependency. Runs non-disruptive Anti-TSPU deep tests (latency, exit IP, "
                "throughput with Fake-Green stall detection), switches cleanly between GUI and headless modes, "
                "and verifies SHA-256 before upgrades. Platform-specific health checks can trigger rollback.",
            ),
            (
                "Unprivileged UI",
                "throne-sentinel-tray",
                "Runs in the macOS menu bar or the Linux or Windows system tray. Serves the Battle-Card on 127.0.0.1:9097. "
                "Both views use the same action states and labels. The dashboard checks a per-session token, "
                "Host, and Origin, and enforces a strict CSP.",
            ),
        ],
        "sec_install_title": "Install on macOS, Linux or Windows",
        "sec_install_intro": (
            "Use Homebrew on macOS, the .deb package on Debian and Ubuntu, or Scoop or a standalone ZIP on Windows. Enable the Throne API on "
            "127.0.0.1:9095. On Linux, run Throne in TUN mode and set sentinel.user and the Throne path "
            "before starting the service."
        ),
        "tabs": [
            (
                "homebrew",
                "Homebrew (macOS)",
                "brew tap websanya/tap\nbrew install throne-sentinel\nsudo throne-sentinel install --with-headless\nsudo throne-sentinel verify",
                "Use brew upgrade websanya/tap/throne-sentinel to update the Homebrew package.",
            ),
            (
                "deb",
                "Debian / Ubuntu (.deb)",
                DEB_INSTALL,
                "The example uses amd64. On ARM, use the arm64 package. On a fresh install, start the service after editing the config.",
            ),
            (
                "scoop",
                "Scoop (Windows)",
                f"scoop bucket add websanya {SCOOP_BUCKET_URL}\n"
                "scoop install websanya/throne-sentinel\n"
                "throne-sentinel install\n"
                "throne-sentinel verify",
                "Run throne-sentinel install and throne-sentinel verify in an Administrator PowerShell "
                "(use --with-headless to register ThroneHeadless too). After scoop update throne-sentinel, "
                "re-run install and verify elevated so the service copy updates. Run throne-sentinel uninstall "
                "elevated before removing the package via Scoop.",
            ),
            (
                "windows",
                "Windows (ZIP)",
                WINDOWS_INSTALL,
                "Download the x64 (amd64) or ARM64 ZIP and verify its SHA-256 against SHA256SUMS.txt before extracting. "
                "Start Throne with its local API enabled, then open PowerShell as administrator in the extracted directory.",
            ),
            (
                "releases",
                "Standalone (macOS)",
                f"curl -fLO {DOWNLOAD_ARM64_URL}\n"
                f"curl -fLO {RELEASE_DOWNLOAD_URL}/SHA256SUMS.txt\n"
                f"shasum -a 256 -c SHA256SUMS.txt --ignore-missing\n"
                f"xattr -dr com.apple.quarantine ./throne-sentinel*",
                "After a browser download, verify the archive checksum before clearing the macOS quarantine attribute.",
            ),
            (
                "source",
                "Build from source (macOS)",
                "cargo build --release --workspace --locked\n./packaging/macos/build-bundle.sh\nlaunchctl bootstrap \"gui/$(id -u)\" ~/Library/LaunchAgents/local.throne-sentinel.tray.plist\nsudo ~/.local/bin/throne-sentinel install --with-headless",
                "Requires Rust 1.90 or later. Logs go to /var/log/throne-sentinel/ and ~/Library/Logs/ThroneSentinel/.",
            ),
        ],
        "windows_links": (
            (f"Release v{RELEASE_VERSION}", RELEASE_TAG_URL),
            ("Windows setup guide", WINDOWS_GUIDE_URL),
        ),
        "windows_status": (
            "The Windows binaries are unsigned, so SmartScreen may prompt. Windows tests run in CI "
            "on windows-latest. Sentinel was also tested on a physical Windows 11 x64 PC with Throne 1.4.7."
        ),
        "copy_label": "Copy",
        "sec_cli_title": "Day-to-day commands and escape hatches",
        "sec_cli_intro": (
            "Run service commands from an administrator PowerShell on Windows. Prefix them with sudo "
            "on macOS and Linux."
        ),
        "cli_snippet": (
            "throne-sentinel status                 # Throne, active WAN, firewall guard, and egress IP\n"
            "throne-sentinel connect best --group 1 # Connect lowest-latency profile in group\n"
            "throne-sentinel test --kind deep       # Non-disruptive Anti-TSPU check (ping + IP + speed)\n"
            "throne-sentinel bypass 5               # Timed 5m DIRECT bypass with auto fail-closed re-arm\n"
            "throne-sentinel mode gui               # Switch back to desktop Throne\n"
            "throne-sentinel stop                   # Stop services and remove fallback rules\n"
            "throne-sentinel uninstall              # Remove a standalone install"
        ),
        "sec_coex_title": "Corporate VPN coexistence and layered config",
        "sec_coex_intro": (
            "System settings live in /Library/Application Support/Throne Sentinel/config.toml on macOS "
            "and /etc/throne-sentinel/config.toml on Linux. Windows uses C:\\ProgramData\\Throne Sentinel\\config.toml. "
            "The CLI and tray can read an overlay from ~/.config/throne-sentinel/config.toml on Unix "
            "or %APPDATA%\\Throne Sentinel\\config.toml on Windows. The daemon reads the system config."
        ),
        "coex_snippet": (
            "[throne]\n"
            "default_group = 1\n"
            "egress_endpoints = [\n"
            "  \"https://1.1.1.1/cdn-cgi/trace\",\n"
            "  \"https://api.ipify.org?format=json\",\n"
            "]\n\n"
            "[firewall]\n"
            "interface = \"auto\"\n"
            "allow_cidrs = [\"10.20.0.0/16\"]\n\n"
            "[firewall.coexistence]\n"
            "allow_interfaces = [\"wg0\"]\n"
            "dynamic_rules_command = \"/Library/Application Support/Throne Sentinel/hooks/corp-vpn-rules.sh\""
        ),
        "coex_note": (
            "The example uses a macOS hook path. Coexistence files and hooks must be regular, root-owned "
            "files with no group or world write bits. Hooks run without a shell, with a 3-second timeout "
            "and 64 KiB output cap. The daemon checks the rules with pfctl on macOS or nft on Linux. "
            "On Windows, use allow_interfaces and allow_cidrs for coexistence."
        ),
        "sec_platforms_title": "Supported platforms (3/3)",
        "platform_headers": ("Platform", "Firewall", "Service manager", "Privileged control"),
        "platform_rows": [
            ("macOS 13+", "PF", "launchd", "Unix socket, Touch ID or admin prompt"),
            ("Linux", "nftables", "systemd", "Unix socket, Polkit"),
            ("Windows 10/11 (x64, ARM64)", "WFP", "Windows Services", "Named pipe, UAC"),
        ],
        "sec_roadmap_title": "Roadmap to v1.0.0",
        "roadmap_headers": ("Version", "Platform and scope", "Status"),
        "roadmap_rows": [
            ("v0.1.0", "macOS Public Beta: PF fallback anchors, pfctl -E token, Touch ID elevation, Homebrew tap, hardened Battle-Card UI", "Released"),
            ("v0.2.0", "macOS Production: auto WAN tracking, Throne upgrade contract check, layered config isolation, default_group, dynamic inbound port, egress fallbacks, prebuilt Homebrew tap archives", "Released"),
            ("v0.3.0", "Linux with nftables, systemd, Polkit, .deb packages, and an RPM spec", "Released"),
            ("v0.4.0", "Windows with WFP filters, Windows Services, named pipes, UAC, and WinGet and Scoop manifests", "Released"),
            ("v0.4.1", "Windows runtime staging, hardened Session 0 user detection, WFP AppID updates, and physical Windows 11 x64 verification", "Released"),
            ("v0.4.2", "Windows updater path pre-check, Core.exe (Throne 1.4.7) recognition, UAC result reporting, consistent egress status in the CLI updater and tray, and more reliable desktop app launch", "Released"),
            ("v0.4.3", "Fixed missing & characters in tray menus on Windows, macOS, and Linux", "Released"),
            ("v0.4.4", "Linux two-chain nftables, hardened headless systemd unit and setuid checks, atomic portable config migration, tray self-update relaunch fix, verified on Ubuntu 26.04.1 LTS", "Released"),
            ("v0.4.5", "Statically linked Windows MSVC runtime (+crt-static) and removed the Microsoft.VCRedist.2015+ WinGet dependency", "Released"),
            ("v0.4.6", "Updated tiny_http to 0.12.2 to resolve RUSTSEC-2026-0729 and RUSTSEC-2026-0730", "Released"),
            (f"v{RELEASE_VERSION}", "Required an explicit mode flag (--service, --run-throne-service, --print-rules, or --foreground) for throne-sentineld.exe on Windows so no-arg launches do not arm persistent WFP filters", "Current"),
            ("v1.0.0", "Native gpui desktop window and signed installers", "Planned"),
        ],
        "sec_nongoals_title": "Explicit non-goals",
        "nongoals": [
            "No automatic VPN profile failover. Profile switching is always manual from the CLI, menu bar, or Battle-Card UI so traffic never silently jumps to another jurisdiction.",
            "No writes to Throne's profile database or routing rules. Sentinel treats Throne as the source of truth and communicates only over Throne API v1.",
            "Bypass, lock, mode switch, stop/start, uninstall, and binary upgrades require administrator privileges.",
        ],
        "sec_faq_title": "Frequently asked questions",
        "faqs": [
            (
                "Why not rely only on Throne's built-in kill switch?",
                "Throne's native 000.throne-guard.* anchor works while Throne is running, but if the process crashes, restarts during an update, or starts late after macOS wakes up, traffic can leave the interface unprotected. throne-sentineld keeps anchor 001.throne-sentinel-fallback armed independently and holds its own pfctl -E reference token.",
            ),
            (
                "What happens when I switch between Wi-Fi and a USB-C Ethernet dock?",
                "With firewall.interface set to auto, throne-sentineld checks macOS routing state via scutil, route, and netstat on each reconcile tick, skips virtual utun and loopback interfaces, and reloads the fallback anchor for the new physical interface automatically. During brief offline sleep/wake gaps, it keeps the last valid interface so PF stays fail closed.",
            ),
            (
                "Can I switch back to the normal desktop Throne.app window?",
                "Yes. Run throne-sentinel mode gui or choose Switch Throne to GUI in the menu bar. Sentinel stops the headless LaunchDaemon, keeps the PF fallback anchor armed, and opens Throne.app in your session.",
            ),
            (
                "How do I disable everything and get normal direct internet back?",
                "Run throne-sentinel stop to stop services and remove the fallback firewall rules. "
                "Use throne-sentinel unlock-direct to pause the guard indefinitely and keep the installation. "
                "Open an administrator PowerShell on Windows or prefix either command with sudo on macOS and Linux.",
            ),
        ],
        "theme_system": "Auto",
        "theme_light": "Light",
        "theme_dark": "Dark",
        "footer_copy": "Alexander Goncharov (websanya). Static HTML, self-hosted fonts, MIT license, zero trackers.",
        "footer_links": [
            ("GitHub", REPO_URL),
            ("Architecture", f"{REPO_URL}/blob/main/docs/ARCHITECTURE.md"),
            ("Linux setup", f"{REPO_URL}/blob/main/docs/linux-nftables.md"),
            ("Windows setup", WINDOWS_GUIDE_URL),
            ("Security", f"{REPO_URL}/blob/main/SECURITY.md"),
            ("llms.txt", "llms.txt"),
            ("Markdown", "index.md"),
            ("OSS Hub", HUB_ORIGIN),
            ("websanya.ru", "https://websanya.ru/"),
        ],
        "sw_reqs": "macOS 13+, Linux with nftables and systemd, or Windows 10/11 (x64, ARM64). Throne 1.4.6+ with the local API enabled.",
        "sw_features": [
            "Fail-closed macOS PF fallback guard daemon (com.apple/001.throne-sentinel-fallback)",
            "Linux nftables fallback guard (table inet throne_sentinel), systemd, and polkit",
            "Windows WFP fallback guard, Windows Services, named pipe IPC, and UAC",
            "Dynamic physical WAN interface tracking (firewall.interface = auto)",
            "Native Rust Throne API v1 client (HMAC-SHA256 + ChaCha20-Poly1305)",
            "Anti-TSPU deep testing with Fake-Green stall detection",
            "macOS menu bar, Linux and Windows system tray, and loopback-only Battle-Card UI (127.0.0.1:9097)",
            "Fail-closed SHA-256 updater with Throne compatibility contract check and automatic rollback",
            "Corporate VPN coexistence via root-verified static and dynamic PF hooks",
        ],
    },
    "ru": {
        "lang": "ru",
        "locale": "ru_RU",
        "locale_alt": "en_US",
        "title": "throne-sentinel для Throne headless на macOS, Linux и Windows",
        "description": (
            "Резервный файрвол для Throne headless на macOS, Linux и Windows (PF, nftables и WFP). "
            "В составе трей, локальный Battle-Card, CLI и проверка обновлений."
        ),
        "og_alt": "Резервный файрвол PF на macOS и вывод статуса throne-sentinel",
        "hero_img_alt": "Схема разделения привилегий и стека якорей macOS Packet Filter в throne-sentinel",
        "hero_caption": (
            "На macOS трей и CLI обращаются к Throne API v1 без повышения прав. "
            "Демон throne-sentineld держит резервный якорь 001.throne-sentinel-fallback."
        ),
        "skip": "Перейти к основному содержимому",
        "crumb_hub": "Открытые проекты websanya",
        "nav": [
            ("Компоненты", "#components"),
            ("Установка", "#install"),
            ("Платформы", "#platforms"),
            ("Вопросы", "#faq"),
        ],
        "eyebrow": f"v{RELEASE_VERSION} · macOS · Linux · Windows",
        "h1": "Fail-closed страж и контроллер для Throne headless",
        "lead": (
            "При падении Throne трафик может уйти мимо туннеля. throne-sentinel держит резервные правила "
            "в PF на macOS, nftables на Linux и WFP на Windows. "
            "Проверить состояние защиты и сменить профиль можно из трея или локального Battle-Card."
        ),
        "pills": [
            "3 бинарника на Rust",
            "Без Electron",
            "Автоопределение WAN",
            "Без автосмены профилей",
        ],
        "cta_install": "Установить",
        "cta_github": "Репозиторий GitHub",
        "cta_arch": "Архитектура",
        "sec_components_title": "Три небольших бинарника и четкая граница привилегий",
        "sec_components_intro": (
            "Для повседневного управления туннелем права администратора не нужны. Для обхода защиты, смены "
            "режима и обновлений CLI повышает права через Touch ID или диалог администратора на macOS, Polkit на Linux или UAC на Windows."
        ),
        "components": [
            (
                "Привилегированный демон",
                "throne-sentineld",
                "Держит якорь PF на macOS, отдельную таблицу nftables на Linux и постоянные и загрузочные "
                "фильтры WFP на Windows. Отслеживает физический WAN-интерфейс и восстанавливает защиту "
                "после временного обхода. Для привилегированных команд использует Unix-сокет или именованный канал Windows.",
            ),
            (
                "CLI и обновления",
                "throne-sentinel",
                "Говорит с Throne API v1 напрямую по шифрованному localhost TCP (HMAC-SHA256 и ChaCha20-Poly1305) "
                "без зависимости от thronectl. Запускает Anti-TSPU проверку (пинг, внешний IP, скорость с обнаружением "
                "зависаний Fake-Green) и переключает режимы GUI и headless. Перед обновлением сверяет SHA-256. "
                "Если проверка после установки выявит сбой, CLI может откатить обновление.",
            ),
            (
                "Интерфейс без прав администратора",
                "throne-sentinel-tray",
                "Работает в меню-баре macOS и системном трее Linux и Windows. Battle-Card открывается на 127.0.0.1:9097 "
                "и использует те же действия, подписи и состояния, что и меню. Веб-интерфейс проверяет "
                "сессионный токен, Host и Origin и применяет строгий CSP.",
            ),
        ],
        "sec_install_title": "Установка на macOS, Linux и Windows",
        "sec_install_intro": (
            "На macOS используйте Homebrew, на Debian и Ubuntu установите пакет .deb, на Windows используйте Scoop или скачайте ZIP-архив. Включите локальный API "
            "Throne на 127.0.0.1:9095. На Linux запустите Throne в режиме TUN, а перед запуском службы "
            "укажите sentinel.user и путь к Throne."
        ),
        "tabs": [
            (
                "homebrew",
                "Homebrew (macOS)",
                "brew tap websanya/tap\nbrew install throne-sentinel\nsudo throne-sentinel install --with-headless\nsudo throne-sentinel verify",
                "Обновляйте пакет командой brew upgrade websanya/tap/throne-sentinel.",
            ),
            (
                "deb",
                "Debian / Ubuntu (.deb)",
                DEB_INSTALL,
                "В примере пакет для amd64. На ARM установите пакет arm64. При первой установке запустите службу после настройки конфигурации.",
            ),
            (
                "scoop",
                "Scoop (Windows)",
                f"scoop bucket add websanya {SCOOP_BUCKET_URL}\n"
                "scoop install websanya/throne-sentinel\n"
                "throne-sentinel install\n"
                "throne-sentinel verify",
                "Команды throne-sentinel install и throne-sentinel verify выполняйте в PowerShell от имени "
                "администратора (добавьте --with-headless для регистрации ThroneHeadless). После "
                "scoop update throne-sentinel снова выполните install и verify от имени администратора, чтобы "
                "обновилась служба. Перед удалением через Scoop выполните throne-sentinel uninstall от имени администратора.",
            ),
            (
                "windows",
                "Windows (ZIP)",
                WINDOWS_INSTALL,
                "Скачайте ZIP для x64 (amd64) или ARM64 и перед распаковкой сверьте SHA-256 по SHA256SUMS.txt. "
                "Запустите Throne с включенным локальным API и откройте PowerShell от имени администратора в каталоге с распакованными файлами.",
            ),
            (
                "releases",
                "Архив (macOS)",
                f"curl -fLO {DOWNLOAD_ARM64_URL}\n"
                f"curl -fLO {RELEASE_DOWNLOAD_URL}/SHA256SUMS.txt\n"
                f"shasum -a 256 -c SHA256SUMS.txt --ignore-missing\n"
                f"xattr -dr com.apple.quarantine ./throne-sentinel*",
                "Если скачали архив в браузере, сверьте контрольную сумму перед снятием атрибута карантина macOS.",
            ),
            (
                "source",
                "Сборка из исходников (macOS)",
                "cargo build --release --workspace --locked\n./packaging/macos/build-bundle.sh\nlaunchctl bootstrap \"gui/$(id -u)\" ~/Library/LaunchAgents/local.throne-sentinel.tray.plist\nsudo ~/.local/bin/throne-sentinel install --with-headless",
                "Нужен Rust 1.90 или новее. Логи пишутся в /var/log/throne-sentinel/ и ~/Library/Logs/ThroneSentinel/.",
            ),
        ],
        "windows_links": (
            (f"Релиз v{RELEASE_VERSION}", RELEASE_TAG_URL),
            ("Руководство для Windows", WINDOWS_GUIDE_RU_URL),
        ),
        "windows_status": (
            "Бинарники Windows не подписаны, поэтому SmartScreen может показать предупреждение. "
            "Проверено в CI на windows-latest и на физическом ПК с Windows 11 x64 и Throne 1.4.7."
        ),
        "copy_label": "Копировать",
        "sec_cli_title": "Основные команды и быстрый возврат в прямой интернет",
        "sec_cli_intro": (
            "В Windows выполняйте команды управления службами в PowerShell от имени администратора. "
            "На macOS и Linux добавьте sudo перед командой."
        ),
        "cli_snippet": (
            "throne-sentinel status                 # Статус Throne, активный WAN, файрвол и внешний IP\n"
            "throne-sentinel connect best --group 1 # Подключить профиль с минимальным пингом в группе\n"
            "throne-sentinel test --kind deep       # Проверка Anti-TSPU без разрыва туннеля (пинг + IP + скорость)\n"
            "throne-sentinel bypass 5               # Пауза стража на 5 минут с автовозвратом в fail-closed\n"
            "throne-sentinel mode gui               # Переключиться на оконный Throne\n"
            "throne-sentinel stop                   # Остановить службы и снять резервные правила\n"
            "throne-sentinel uninstall              # Удалить автономную установку"
        ),
        "sec_coex_title": "Совместимость с корпоративным VPN и слоевой конфиг",
        "sec_coex_intro": (
            "Системные настройки лежат в /Library/Application Support/Throne Sentinel/config.toml на macOS "
            "и в /etc/throne-sentinel/config.toml на Linux. В Windows используется C:\\ProgramData\\Throne Sentinel\\config.toml. "
            "CLI и трей могут переопределять параметры из ~/.config/throne-sentinel/config.toml на Unix "
            "или %APPDATA%\\Throne Sentinel\\config.toml на Windows. Демон читает системную конфигурацию."
        ),
        "coex_snippet": (
            "[throne]\n"
            "default_group = 1\n"
            "egress_endpoints = [\n"
            "  \"https://1.1.1.1/cdn-cgi/trace\",\n"
            "  \"https://api.ipify.org?format=json\",\n"
            "]\n\n"
            "[firewall]\n"
            "interface = \"auto\"\n"
            "allow_cidrs = [\"10.20.0.0/16\"]\n\n"
            "[firewall.coexistence]\n"
            "allow_interfaces = [\"wg0\"]\n"
            "dynamic_rules_command = \"/Library/Application Support/Throne Sentinel/hooks/corp-vpn-rules.sh\""
        ),
        "coex_note": (
            "В примере указан путь к скрипту на macOS. Файлы и хуки coexistence должны принадлежать root, "
            "быть обычными файлами без прав записи для группы и остальных. Скрипты запускаются без оболочки, "
            "с таймаутом 3 секунды и лимитом вывода 64 КиБ. Демон проверяет правила через pfctl на macOS или nft на Linux. "
            "В Windows используйте allow_interfaces и allow_cidrs для совместной работы с другими VPN."
        ),
        "sec_platforms_title": "Поддерживаемые платформы (3/3)",
        "platform_headers": ("Платформа", "Файрвол", "Управление службами", "Привилегированные команды"),
        "platform_rows": [
            ("macOS 13+", "PF", "launchd", "Unix-сокет, Touch ID или диалог администратора"),
            ("Linux", "nftables", "systemd", "Unix-сокет, Polkit"),
            ("Windows 10/11 (x64, ARM64)", "WFP", "Службы Windows", "Именованный канал, UAC"),
        ],
        "sec_roadmap_title": "План до v1.0.0",
        "roadmap_headers": ("Версия", "Платформа и состав", "Статус"),
        "roadmap_rows": [
            ("v0.1.0", "macOS Public Beta: резервные якоря PF, токен pfctl -E, подтверждение через Touch ID, Homebrew tap, защищенный Battle-Card UI", "Выпущена"),
            ("v0.2.0", "macOS Production: автоопределение WAN (auto), проверка контракта при update-throne, слоевой конфиг с изоляцией root-демона, default_group, динамический порт inbound, резервные egress-эндпоинты, предсобранные архивы для Homebrew tap", "Выпущена"),
            ("v0.3.0", "Linux с nftables, systemd, Polkit, пакетами .deb и RPM-спецификацией", "Выпущена"),
            ("v0.4.0", "Windows с фильтрами WFP, службами Windows, именованным каналом, UAC и манифестами WinGet и Scoop", "Выпущена"),
            ("v0.4.1", "Копирование рантайма Windows по белому списку, определение пользователя в Session 0, обновления AppID в WFP и проверка на физическом ПК с Windows 11 x64", "Выпущена"),
            ("v0.4.2", "Предварительная проверка пути в Windows-апдейтере, распознавание Core.exe (Throne 1.4.7), возврат результатов UAC, согласованный статус egress в CLI-апдейтере и трее, более надежный запуск десктопного приложения", "Выпущена"),
            ("v0.4.3", "Исправлено пропадание символа & в меню трея на Windows, macOS и Linux", "Выпущена"),
            ("v0.4.4", "Двухцепочечный nftables в Linux, харденинг headless-юнита systemd и проверок setuid, атомарный перенос портативного config/, исправление перезапуска трея при self-update, проверка на Ubuntu 26.04.1 LTS", "Выпущена"),
            ("v0.4.5", "Статическая линковка рантайма MSVC в Windows (+crt-static) и удаление зависимости Microsoft.VCRedist.2015+ из манифестов WinGet", "Выпущена"),
            ("v0.4.6", "Обновлен tiny_http до 0.12.2 для закрытия RUSTSEC-2026-0729 и RUSTSEC-2026-0730", "Выпущена"),
            (f"v{RELEASE_VERSION}", "Обязательный явный флаг режима (--service, --run-throne-service, --print-rules или --foreground) для throne-sentineld.exe в Windows, чтобы запуск без аргументов не включал постоянные фильтры WFP", "Текущая"),
            ("v1.0.0", "Нативное окно на gpui и подписанные установщики", "В планах"),
        ],
        "sec_nongoals_title": "Чего проект намеренно не делает",
        "nongoals": [
            "Нет автоматического переключения между VPN-профилями. Смена узла выполняется только вручную через CLI, меню-бар или дашборд, чтобы трафик незаметно не ушел в другую юрисдикцию.",
            "Нет записи в базу профилей или маршрутизацию Throne. Sentinel использует Throne как источник истины и общается только через Throne API v1.",
            "Для bypass, lock, смены режима, остановки служб, удаления и обновления нужны права администратора.",
        ],
        "sec_faq_title": "Частые вопросы",
        "faqs": [
            (
                "Зачем нужен отдельный страж, если в Throne уже есть встроенный kill switch?",
                "Штатный якорь 000.throne-guard.* работает, пока запущен сам Throne. Если процесс упадет, перезапустится во время обновления или поднимется позже сетевого стека после сна macOS, трафик может уйти мимо туннеля. throne-sentineld держит якорь 001.throne-sentinel-fallback независимо и удерживает собственный токен pfctl -E.",
            ),
            (
                "Что происходит при переключении с Wi-Fi на USB-C Ethernet или док-станцию?",
                "При firewall.interface = auto демон на каждом тике проверяет состояние маршрутов macOS через scutil, route и netstat, отсекает виртуальные utun и loopback и автоматически перезагружает правила под новый физический интерфейс. Во время короткого офлайна при выходе из сна удерживается последний валидный интерфейс, чтобы PF оставался закрытым.",
            ),
            (
                "Можно ли вернуться обратно к обычному оконному Throne.app?",
                "Да. Выполните throne-sentinel mode gui или выберите «Switch Throne to GUI» в меню-баре. Sentinel остановит фоновый LaunchDaemon, сохранит резервный PF-якорь и откроет Throne.app в вашей сессии.",
            ),
            (
                "Как отключить все службы и вернуть обычный прямой интернет?",
                "Команда throne-sentinel stop останавливает службы и снимает резервные правила файрвола. "
                "Команда throne-sentinel unlock-direct приостанавливает защиту на неопределенный срок. "
                "В Windows запустите PowerShell от имени администратора. На macOS и Linux добавьте sudo перед командой.",
            ),
        ],
        "theme_system": "Авто",
        "theme_light": "Светлая",
        "theme_dark": "Темная",
        "footer_copy": "Александр Гончаров (websanya). Статический HTML, локальные шрифты, лицензия MIT, без трекеров.",
        "footer_links": [
            ("GitHub", REPO_URL),
            ("Архитектура", f"{REPO_URL}/blob/main/docs/ARCHITECTURE.ru.md"),
            ("Настройка Linux", f"{REPO_URL}/blob/main/docs/linux-nftables.ru.md"),
            ("Настройка Windows", WINDOWS_GUIDE_RU_URL),
            ("Безопасность", f"{REPO_URL}/blob/main/SECURITY.ru.md"),
            ("llms.txt", "../llms.txt"),
            ("Markdown", "index.md"),
            ("Каталог OSS", HUB_RU),
            ("websanya.ru", "https://websanya.ru/"),
        ],
        "sw_reqs": "macOS 13+, Linux с nftables и systemd или Windows 10/11 (x64, ARM64). Throne 1.4.6+ с включенным локальным API.",
        "sw_features": [
            "Fail-closed демон резервной защиты macOS PF (com.apple/001.throne-sentinel-fallback)",
            "Резервная защита Linux через nftables (table inet throne_sentinel), systemd и polkit",
            "Резервная защита WFP на Windows, службы Windows, IPC через именованный канал и UAC",
            "Автоопределение активного физического WAN-интерфейса (firewall.interface = auto)",
            "Нативный Rust-клиент Throne API v1 (HMAC-SHA256 и ChaCha20-Poly1305)",
            "Глубокая проверка Anti-TSPU с обнаружением зависаний Fake-Green",
            "Меню-бар macOS, системный трей Linux и Windows, локальный Battle-Card (127.0.0.1:9097)",
            "Fail-closed апдейтер с проверкой SHA-256, контракта Throne и автоматическим откатом",
            "Совместимость с корпоративными VPN через root-проверяемые статические и динамические хуки PF",
        ],
    },
}


def build_json_ld(lang: str) -> str:
    is_ru = lang == "ru"
    c = COPY[lang]
    page_url = RU_URL if is_ru else BASE_URL
    og_img = f"{BASE_URL}og-image-ru.png" if is_ru else f"{BASE_URL}og-image.png"
    hero_img = (
        f"{BASE_URL}assets/sentinel-overview-ru.webp"
        if is_ru
        else f"{BASE_URL}assets/sentinel-overview-en.webp"
    )
    person_name = "Александр Гончаров" if is_ru else "Alexander Goncharov"
    all_names = ["websanya", "Александр Гончаров", "Alexander Goncharov", "Вебсаня"]
    alt_names = [n for n in all_names if n != person_name]
    related_observer = (
        "https://websanya.github.io/muos-observer/ru/"
        if is_ru
        else "https://websanya.github.io/muos-observer/"
    )
    help_url = (
        f"{REPO_URL}/blob/main/docs/ARCHITECTURE.ru.md"
        if is_ru
        else f"{REPO_URL}/blob/main/docs/ARCHITECTURE.md"
    )

    faq_entities = [
        {
            "@type": "Question",
            "name": plain_ascii_spaces(q),
            "acceptedAnswer": {
                "@type": "Answer",
                "text": plain_ascii_spaces(a),
            },
        }
        for q, a in c["faqs"]
    ]

    graph = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "Person",
                "@id": PERSON_ID,
                "name": person_name,
                "alternateName": alt_names,
                "url": "https://websanya.ru/",
                "sameAs": EXTERNAL_PROFILES,
            },
            {
                "@type": "BreadcrumbList",
                "@id": f"{page_url}#breadcrumb",
                "itemListElement": [
                    {
                        "@type": "ListItem",
                        "position": 1,
                        "name": plain_ascii_spaces(c["crumb_hub"]),
                        "item": HUB_RU if is_ru else HUB_ORIGIN,
                    },
                    {
                        "@type": "ListItem",
                        "position": 2,
                        "name": "throne-sentinel",
                        "item": page_url,
                    },
                ],
            },
            {
                "@type": "WebPage",
                "@id": f"{page_url}#webpage",
                "url": page_url,
                "name": plain_ascii_spaces(c["title"]),
                "description": plain_ascii_spaces(c["description"]),
                "inLanguage": "ru" if is_ru else "en",
                "isPartOf": {"@id": f"{HUB_ORIGIN}#website"},
                "breadcrumb": {"@id": f"{page_url}#breadcrumb"},
                "author": {"@id": PERSON_ID},
                "datePublished": DATE_PUBLISHED,
                "dateModified": RELEASE_DATE,
                "relatedLink": [related_observer, "https://websanya.ru/"],
                "primaryImageOfPage": {
                    "@type": "ImageObject",
                    "url": og_img,
                    "width": 1200,
                    "height": 630,
                },
                "mainEntity": {"@id": f"{BASE_URL}#software"},
            },
            {
                "@type": ["SoftwareApplication", "SoftwareSourceCode"],
                "@id": f"{BASE_URL}#software",
                "name": "throne-sentinel",
                "description": plain_ascii_spaces(c["description"]),
                "url": page_url,
                "codeRepository": REPO_URL,
                "programmingLanguage": "Rust",
                "operatingSystem": "macOS 13+, Linux (nftables + systemd), Windows 10/11 (x64, ARM64)",
                "applicationCategory": "SecurityApplication",
                "softwareVersion": RELEASE_VERSION,
                "datePublished": DATE_PUBLISHED,
                "dateModified": RELEASE_DATE,
                "license": "https://opensource.org/license/mit",
                "downloadUrl": RELEASE_TAG_URL,
                "releaseNotes": RELEASE_TAG_URL,
                "installUrl": TAP_URL,
                "softwareRequirements": plain_ascii_spaces(c["sw_reqs"]),
                "softwareHelp": help_url,
                "featureList": [plain_ascii_spaces(f) for f in c["sw_features"]],
                "screenshot": {
                    "@type": "ImageObject",
                    "url": hero_img,
                    "width": 1280,
                    "height": 720,
                },
                "author": {"@id": PERSON_ID},
                "offers": {
                    "@type": "Offer",
                    "price": "0",
                    "priceCurrency": "USD",
                },
            },
            {
                "@type": "FAQPage",
                "@id": f"{page_url}#faq",
                "inLanguage": "ru" if is_ru else "en",
                "mainEntity": faq_entities,
            },
        ],
    }
    return json.dumps(graph, ensure_ascii=False, indent=2).replace("</", "<\\/")


def render_table(headers: tuple[str, ...], rows: list[tuple[str, ...]], is_ru: bool) -> str:
    columns = "\n".join(f'                <th scope="col">{body_text(label, is_ru)}</th>' for label in headers)
    body = []
    for label, *cells in rows:
        values = "\n".join(f"              <td>{body_text(value, is_ru)}</td>" for value in cells)
        body.append(
            "            <tr>\n"
            f'              <th scope="row">{body_text(label, is_ru)}</th>\n'
            f"{values}\n"
            "            </tr>"
        )
    return f"""        <div class="table-wrap">
          <table>
            <thead>
              <tr>
{columns}
              </tr>
            </thead>
            <tbody>
{chr(10).join(body)}
            </tbody>
          </table>
        </div>"""


def render_page(lang: str) -> str:
    is_ru = lang == "ru"
    c = COPY[lang]
    asset = "../" if is_ru else ""
    canonical = RU_URL if is_ru else BASE_URL
    og_img = f"{BASE_URL}og-image-ru.png" if is_ru else f"{BASE_URL}og-image.png"
    hero_rel = f"{asset}assets/sentinel-overview-{'ru' if is_ru else 'en'}.webp"
    md_alt = f"{RU_URL}index.md" if is_ru else f"{BASE_URL}index.md"

    rel_me_tags = "\n".join(f'  <link rel="me" href="{e(u)}">' for u in REL_ME_PROFILES)
    nav_links = "\n".join(
        f'          <a href="{e(href)}">{body_text(lbl, is_ru)}</a>'
        for lbl, href in c["nav"]
    )
    pill_html = "\n".join(
        f'          <span class="pill{" pill-jade" if idx == 0 else ""}">{body_text(p, is_ru)}</span>'
        for idx, p in enumerate(c["pills"])
    )
    comp_cards = []
    for tag, name, desc in c["components"]:
        comp_cards.append(
            "        <article class=\"card\">\n"
            f"          <span class=\"card-tag\">{body_text(tag, is_ru)}</span>\n"
            f"          <h3><code>{e(name)}</code></h3>\n"
            f"          <p>{body_text(desc, is_ru)}</p>\n"
            "        </article>"
        )

    tab_buttons = []
    tab_panels = []
    for idx, (tid, tlabel, tcmd, tnote) in enumerate(c["tabs"]):
        selected = "true" if idx == 0 else "false"
        tabindex = "0" if idx == 0 else "-1"
        code_id = f"code-install-{tid}"
        note = f'          <p class="section-intro">{body_text(tnote, is_ru)}</p>\n'
        if tid == "windows":
            links = " · ".join(f'<a href="{e(url)}">{body_text(label, is_ru)}</a>' for label, url in c["windows_links"])
            note += f'          <p class="section-intro">{links}</p>\n'
            note += f'          <p class="section-intro">{body_text(c["windows_status"], is_ru)}</p>\n'
        tab_buttons.append(
            f'          <button type="button" class="tab-btn" role="tab" id="tab-{tid}" '
            f'aria-controls="panel-{tid}" aria-selected="{selected}" tabindex="{tabindex}">'
            f'{body_text(tlabel, is_ru)}</button>'
        )
        tab_panels.append(
            f'        <div class="tab-panel" role="tabpanel" id="panel-{tid}" '
            f'aria-labelledby="tab-{tid}">\n'
            f'{note if tid == "windows" else ""}'
            '          <div class="code-block">\n'
            '            <div class="code-bar">\n'
            f'              <span>{body_text(tlabel, is_ru)}</span>\n'
            f'              <button type="button" class="copy-btn" data-copy-target="{code_id}">{e(c["copy_label"])}</button>\n'
            "            </div>\n"
            f'            <pre><code id="{code_id}">{e(tcmd)}</code></pre>\n'
            "          </div>\n"
            f'{note if tid != "windows" else ""}'
            "        </div>"
        )

    nongoals_html = "\n".join(
        f"          <li>{body_text(item, is_ru)}</li>" for item in c["nongoals"]
    )
    faq_html = "\n".join(
        "        <details>\n"
        f"          <summary>{body_text(q, is_ru)}</summary>\n"
        f"          <p>{body_text(a, is_ru)}</p>\n"
        "        </details>"
        for q, a in c["faqs"]
    )
    footer_links_html = "\n".join(
        f'          <a href="{e(href)}">{e(lbl)}</a>' for lbl, href in c["footer_links"]
    )

    if is_ru:
        lang_switch = (
            '          <a class="seg-btn" href="../" hreflang="en" lang="en">EN</a>\n'
            '          <a class="seg-btn" href="./" hreflang="ru" lang="ru" aria-current="page">RU</a>'
        )
        arch_doc_url = f"{REPO_URL}/blob/main/docs/ARCHITECTURE.ru.md"
        crumb_hub_href = HUB_RU
    else:
        lang_switch = (
            '          <a class="seg-btn" href="./" hreflang="en" lang="en" aria-current="page">EN</a>\n'
            '          <a class="seg-btn" href="ru/" hreflang="ru" lang="ru">RU</a>'
        )
        arch_doc_url = f"{REPO_URL}/blob/main/docs/ARCHITECTURE.md"
        crumb_hub_href = HUB_ORIGIN

    html_attr = ' data-asset-base="../"' if is_ru else ""
    title_clean = plain_ascii_spaces(c["title"])
    desc_clean = plain_ascii_spaces(c["description"])
    og_alt_clean = plain_ascii_spaces(c["og_alt"])
    json_ld = build_json_ld(lang)

    return f"""<!DOCTYPE html>
<html lang="{e(c['lang'])}" data-theme="light"{html_attr}>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">
  <meta name="referrer" content="strict-origin-when-cross-origin">
  <title>{e(title_clean)}</title>
  <meta name="description" content="{e(desc_clean)}">
  <meta name="color-scheme" content="light dark">
  <meta name="theme-color" content="#f4ede0" id="meta-theme-color">

  <link rel="canonical" href="{e(canonical)}">
  <link rel="alternate" hreflang="en" href="{e(BASE_URL)}">
  <link rel="alternate" hreflang="ru" href="{e(RU_URL)}">
  <link rel="alternate" hreflang="x-default" href="{e(BASE_URL)}">
  <link rel="alternate" type="text/markdown" href="{e(md_alt)}">
{rel_me_tags}

  <meta property="og:type" content="website">
  <meta property="og:site_name" content="websanya Open Source">
  <meta property="og:locale" content="{e(c['locale'])}">
  <meta property="og:locale:alternate" content="{e(c['locale_alt'])}">
  <meta property="og:title" content="{e(title_clean)}">
  <meta property="og:description" content="{e(desc_clean)}">
  <meta property="og:url" content="{e(canonical)}">
  <meta property="og:image" content="{e(og_img)}">
  <meta property="og:image:type" content="image/png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="{e(og_alt_clean)}">

  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="{e(title_clean)}">
  <meta name="twitter:description" content="{e(desc_clean)}">
  <meta name="twitter:image" content="{e(og_img)}">
  <meta name="twitter:image:alt" content="{e(og_alt_clean)}">

  <link rel="icon" href="{asset}favicon.ico" sizes="32x32">
  <link rel="icon" type="image/png" sizes="48x48" href="{asset}favicon-48x48.png">
  <link rel="icon" type="image/svg+xml" href="{asset}favicon.svg" sizes="any">
  <link rel="apple-touch-icon" sizes="180x180" href="{asset}apple-touch-icon.png">
  <link rel="manifest" href="{asset}site.webmanifest">
  <link rel="preload" as="image" href="{hero_rel}" fetchpriority="high">

  <script src="{asset}theme-init.js"></script>
  <link rel="stylesheet" href="{asset}styles.css">
  <script type="application/ld+json">
{json_ld}
  </script>
</head>
<body>
  <a class="skip-link" href="#main-content">{body_text(c['skip'], is_ru)}</a>

  <header class="site-header">
    <div class="container header-inner">
      <a class="brand" href="./">
        <img src="{asset}favicon.svg" alt="" width="24" height="24">
        <span>throne-sentinel</span>
      </a>
      <nav class="nav-links" aria-label="Primary">
{nav_links}
      </nav>
      <div class="controls">
        <div class="segmented" role="group" aria-label="Language">
{lang_switch}
        </div>
        <div class="segmented" role="group" aria-label="Theme">
          <button type="button" class="seg-btn" data-theme-choice="system" aria-pressed="true">{e(c['theme_system'])}</button>
          <button type="button" class="seg-btn" data-theme-choice="light" aria-pressed="false">{e(c['theme_light'])}</button>
          <button type="button" class="seg-btn" data-theme-choice="dark" aria-pressed="false">{e(c['theme_dark'])}</button>
        </div>
      </div>
    </div>
  </header>

  <main id="main-content">
    <div class="container">
      <nav class="breadcrumb" aria-label="Breadcrumb">
        <a href="{e(crumb_hub_href)}">{body_text(c['crumb_hub'], is_ru)}</a>
        <span aria-hidden="true">/</span>
        <span aria-current="page">throne-sentinel</span>
      </nav>

      <section class="hero">
        <span class="eyebrow">{e(c['eyebrow'])}</span>
        <h1>{body_text(c['h1'], is_ru)}</h1>
        <p class="lead">{body_text(c['lead'], is_ru)}</p>
        <div class="pill-row">
{pill_html}
        </div>
        <div class="hero-links">
          <a class="btn btn-primary" href="#install">{body_text(c['cta_install'], is_ru)}</a>
          <a class="btn" href="{e(REPO_URL)}">{body_text(c['cta_github'], is_ru)}</a>
          <a class="btn" href="{e(arch_doc_url)}">{body_text(c['cta_arch'], is_ru)}</a>
        </div>
        <figure class="hero-figure">
          <img src="{hero_rel}" alt="{e(plain_ascii_spaces(c['hero_img_alt']))}" width="1280" height="720" fetchpriority="high">
          <figcaption>{body_text(c['hero_caption'], is_ru)}</figcaption>
        </figure>
      </section>

      <section id="components">
        <h2>{body_text(c['sec_components_title'], is_ru)}</h2>
        <p class="section-intro">{body_text(c['sec_components_intro'], is_ru)}</p>
        <div class="card-grid">
{chr(10).join(comp_cards)}
        </div>
      </section>

      <section id="install">
        <h2>{body_text(c['sec_install_title'], is_ru)}</h2>
        <p class="section-intro">{body_text(c['sec_install_intro'], is_ru)}</p>
        <div class="panel">
          <div class="tablist" role="tablist" aria-label="{e(plain_ascii_spaces(c['sec_install_title']))}" hidden>
{chr(10).join(tab_buttons)}
          </div>
{chr(10).join(tab_panels)}
        </div>
      </section>

      <section id="cli">
        <h2>{body_text(c['sec_cli_title'], is_ru)}</h2>
        <p class="section-intro">{body_text(c['sec_cli_intro'], is_ru)}</p>
        <div class="code-block">
          <div class="code-bar">
            <span>CLI</span>
            <button type="button" class="copy-btn" data-copy-target="code-cli">{e(c['copy_label'])}</button>
          </div>
          <pre><code id="code-cli">{e(c['cli_snippet'])}</code></pre>
        </div>
      </section>

      <section id="coexistence">
        <h2>{body_text(c['sec_coex_title'], is_ru)}</h2>
        <p class="section-intro">{body_text(c['sec_coex_intro'], is_ru)}</p>
        <div class="code-block">
          <div class="code-bar">
            <span>config.toml</span>
            <button type="button" class="copy-btn" data-copy-target="code-coex">{e(c['copy_label'])}</button>
          </div>
          <pre><code id="code-coex">{e(c['coex_snippet'])}</code></pre>
        </div>
        <p class="section-intro">{body_text(c['coex_note'], is_ru)}</p>
      </section>

      <section id="platforms">
        <h2>{body_text(c['sec_platforms_title'], is_ru)}</h2>
{render_table(c["platform_headers"], c["platform_rows"], is_ru)}
      </section>

      <section id="roadmap">
        <h2>{body_text(c['sec_roadmap_title'], is_ru)}</h2>
{render_table(c["roadmap_headers"], c["roadmap_rows"], is_ru)}
      </section>

      <section id="non-goals">
        <h2>{body_text(c['sec_nongoals_title'], is_ru)}</h2>
        <div class="panel">
          <ul class="plain-list">
{nongoals_html}
          </ul>
        </div>
      </section>

      <section id="faq">
        <h2>{body_text(c['sec_faq_title'], is_ru)}</h2>
        <div class="faq-list">
{faq_html}
        </div>
      </section>
    </div>
  </main>

  <footer class="site-footer">
    <div class="container footer-inner">
      <span>{body_text(c['footer_copy'], is_ru)}</span>
      <div class="footer-links">
{footer_links_html}
      </div>
    </div>
  </footer>

  <script src="{asset}app.js" defer></script>
</body>
</html>
"""


def render_404() -> str:
    prefix = "/throne-sentinel/"
    return f"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">
  <meta name="referrer" content="strict-origin-when-cross-origin">
  <meta name="robots" content="noindex">
  <title>404 | throne-sentinel</title>
  <meta name="color-scheme" content="light dark">
  <meta name="theme-color" content="#f4ede0" id="meta-theme-color">

  <link rel="icon" href="{prefix}favicon.ico" sizes="32x32">
  <link rel="icon" type="image/png" sizes="48x48" href="{prefix}favicon-48x48.png">
  <link rel="icon" type="image/svg+xml" href="{prefix}favicon.svg" sizes="any">
  <link rel="apple-touch-icon" sizes="180x180" href="{prefix}apple-touch-icon.png">

  <script src="{prefix}theme-init.js"></script>
  <link rel="stylesheet" href="{prefix}styles.css">
</head>
<body>
  <header class="site-header">
    <div class="container header-inner">
      <a class="brand" href="{prefix}">
        <img src="{prefix}favicon.svg" alt="" width="24" height="24">
        <span>throne-sentinel</span>
      </a>
    </div>
  </header>

  <main id="main-content">
    <div class="container">
      <section class="hero">
        <span class="eyebrow">HTTP 404</span>
        <h1>Page not found</h1>
        <p class="lead">That path does not exist under websanya.github.io/throne-sentinel/. Use one of the links below.</p>
        <div class="hero-links">
          <a class="btn btn-primary" href="{prefix}">throne-sentinel (EN)</a>
          <a class="btn" href="{prefix}ru/">throne-sentinel (RU)</a>
          <a class="btn" href="{e(REPO_URL)}">GitHub repository</a>
        </div>
      </section>
    </div>
  </main>

  <footer class="site-footer">
    <div class="container footer-inner">
      <span>Alexander Goncharov (websanya)</span>
      <div class="footer-links">
        <a href="{e(HUB_ORIGIN)}">websanya.github.io</a>
        <a href="https://websanya.ru/">websanya.ru</a>
      </div>
    </div>
  </footer>
</body>
</html>
"""


def render_sitemap() -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
        xmlns:xhtml="http://www.w3.org/1999/xhtml">
  <url>
    <loc>{BASE_URL}</loc>
    <lastmod>{RELEASE_DATE}</lastmod>
    <xhtml:link rel="alternate" hreflang="en" href="{BASE_URL}" />
    <xhtml:link rel="alternate" hreflang="ru" href="{RU_URL}" />
    <xhtml:link rel="alternate" hreflang="x-default" href="{BASE_URL}" />
  </url>
  <url>
    <loc>{RU_URL}</loc>
    <lastmod>{RELEASE_DATE}</lastmod>
    <xhtml:link rel="alternate" hreflang="en" href="{BASE_URL}" />
    <xhtml:link rel="alternate" hreflang="ru" href="{RU_URL}" />
    <xhtml:link rel="alternate" hreflang="x-default" href="{BASE_URL}" />
  </url>
</urlset>
"""


def render_manifest() -> str:
    manifest = {
        "name": "throne-sentinel",
        "short_name": "throne-sentinel",
        "start_url": "/throne-sentinel/",
        "display": "browser",
        "background_color": "#f4ede0",
        "theme_color": "#f4ede0",
        "icons": [
            {"src": "icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "icon-512.png", "sizes": "512x512", "type": "image/png"},
        ],
    }
    return json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"


def render_llms_txt() -> str:
    return f"""# throne-sentinel

> `throne-sentinel` is a Rust companion for the Throne proxy client in headless mode. It keeps a fallback firewall armed with PF on macOS, nftables on Linux, and WFP on Windows. The tray, local Battle-Card, and CLI control Throne and check live egress. Alexander Goncharov (`websanya`) maintains it.

### Disambiguation
- The client project is `throneproj/Throne`. `throne-sentinel` is its companion guard maintained by `websanya`. Sentinel dVPN is a separate project.

### Facts
- Version `v{RELEASE_VERSION}` (`{RELEASE_DATE}`, MIT license) supports all three platforms (3/3). macOS 13+ uses PF, launchd, and Touch ID or an admin prompt. Linux uses nftables, systemd, and Polkit. Windows 10/11 (x64, ARM64) uses WFP, Windows Services, named pipes, and UAC.
- Source builds require Rust 1.90 or later (edition 2024). The three binaries are `throne-sentineld`, `throne-sentinel`, and `throne-sentinel-tray`.
- Throne 1.4.6 was tested on Apple Silicon in GUI and headless modes. Linux uses Throne in TUN mode. Windows builds are tested in CI on `windows-latest`. Throne 1.4.7 was tested with Sentinel on a physical Windows 11 x64 PC. Windows binaries are unsigned and can trigger SmartScreen.
- The daemon guards traffic with `com.apple/001.throne-sentinel-fallback` on macOS, `table inet throne_sentinel` with `policy drop` on Linux, and persistent and boot-time WFP filters on Windows. All three support automatic WAN tracking and configured coexistence rules.
- The Battle-Card listens on `127.0.0.1:9097`. API requests require a session token and pass `Host` and `Origin` checks. The dashboard applies a strict CSP and a 64 KiB request body limit.
- Profile switching is manual. Sentinel reads Throne status through the local API and leaves the profile database untouched. Privileged control requires root or administrator access.

### Citation
- Cite as `throne-sentinel (v{RELEASE_VERSION}) by Alexander Goncharov (websanya)`, linking `{BASE_URL}` and `{REPO_URL}`.

## Pages and Markdown mirrors
- [Landing and documentation (EN)]({BASE_URL}): English overview, installation guide, CLI reference, and FAQ
- [Markdown mirror (EN)]({BASE_URL}index.md): Plain Markdown copy of the English landing page
- [Landing and documentation (RU)]({RU_URL}): Russian overview, installation guide, CLI reference, and FAQ
- [Markdown mirror (RU)]({RU_URL}index.md): Plain Markdown copy of the Russian landing page

## Repository and documentation
- [GitHub repository]({REPO_URL}): Rust source code, CI/Security workflows, and Discussions
- [Release v{RELEASE_VERSION}]({RELEASE_TAG_URL}): macOS, Linux, and Windows arm64 and amd64 archives, Debian packages, checksums, and SBOMs
- [Architecture guide (EN)]({REPO_URL}/blob/main/docs/ARCHITECTURE.md): Privilege boundaries, firewall backends, Throne API v1, and updates
- [Architecture guide (RU)]({REPO_URL}/blob/main/docs/ARCHITECTURE.ru.md): Russian architecture and privilege separation reference
- [Linux setup guide (EN)]({REPO_URL}/blob/main/docs/linux-nftables.md): nftables, systemd, polkit, and Debian package installation
- [Linux setup guide (RU)]({REPO_URL}/blob/main/docs/linux-nftables.ru.md): Russian Linux setup and firewall reference
- [Windows setup guide (EN)]({WINDOWS_GUIDE_URL}): WFP rules, service installation, UAC, updates, and recovery
- [Windows setup guide (RU)]({WINDOWS_GUIDE_RU_URL}): Russian Windows setup and firewall reference
- [Security policy]({REPO_URL}/blob/main/SECURITY.md): Threat model, localhost UI hardening, and private vulnerability reporting
- [Homebrew tap]({TAP_URL}): `websanya/homebrew-tap` formula for macOS installation
- [Scoop bucket]({SCOOP_BUCKET_URL}): `websanya/scoop-bucket` bucket with the Windows Scoop manifest

## Related projects and author
- [websanya Open Source Hub]({HUB_ORIGIN}): Root GitHub Pages catalog of Alexander Goncharov's open-source projects
- [muos-observer](https://websanya.github.io/muos-observer/): Self-hosted Go playtime and battery telemetry collector for muOS Andromeda handhelds
- [muos-observer llms.txt](https://websanya.github.io/muos-observer/llms.txt): Project facts for muos-observer
- [Alexander Goncharov (`websanya`)](https://websanya.ru/): Author homepage, engineering writing, and consulting
- [Author llms.txt](https://websanya.ru/llms.txt): Canonical author profile and bibliography
"""


def render_markdown_mirror(lang: str) -> str:
    c = COPY[lang]
    lines: list[str] = []
    lines.append(f"# throne-sentinel ({'RU' if lang == 'ru' else 'EN'})")
    lines.append("")
    lines.append(plain_ascii_spaces(c["lead"]))
    lines.append("")
    lines.append(f"## {plain_ascii_spaces(c['sec_components_title'])}")
    lines.append("")
    lines.append(plain_ascii_spaces(c["sec_components_intro"]))
    lines.append("")
    for tag, name, desc in c["components"]:
        lines.append(f"### `{name}` ({plain_ascii_spaces(tag)})")
        lines.append("")
        lines.append(plain_ascii_spaces(desc))
        lines.append("")

    lines.append(f"## {plain_ascii_spaces(c['sec_install_title'])}")
    lines.append("")
    lines.append(plain_ascii_spaces(c["sec_install_intro"]))
    lines.append("")
    for tid, tlabel, tcmd, tnote in c["tabs"]:
        lines.append(f"### {plain_ascii_spaces(tlabel)}")
        lines.append("")
        if tid == "windows":
            lines.append(plain_ascii_spaces(tnote))
            lines.append("")
            lines.append(" · ".join(f"[{label}]({url})" for label, url in c["windows_links"]))
            lines.append("")
            lines.append(plain_ascii_spaces(c["windows_status"]))
            lines.append("")
        lines.append("```powershell" if tid in ("windows", "scoop") else "```bash")
        lines.append(tcmd)
        lines.append("```")
        lines.append("")
        if tid != "windows":
            lines.append(plain_ascii_spaces(tnote))
            lines.append("")

    lines.append(f"## {plain_ascii_spaces(c['sec_cli_title'])}")
    lines.append("")
    lines.append(plain_ascii_spaces(c["sec_cli_intro"]))
    lines.append("")
    lines.append("```bash")
    lines.append(c["cli_snippet"])
    lines.append("```")
    lines.append("")

    lines.append(f"## {plain_ascii_spaces(c['sec_coex_title'])}")
    lines.append("")
    lines.append(plain_ascii_spaces(c["sec_coex_intro"]))
    lines.append("")
    lines.append("```toml")
    lines.append(c["coex_snippet"])
    lines.append("```")
    lines.append("")
    lines.append(plain_ascii_spaces(c["coex_note"]))
    lines.append("")

    for section in ("platform", "roadmap"):
        title_key = "sec_platforms_title" if section == "platform" else "sec_roadmap_title"
        headers = c[f"{section}_headers"]
        lines.append(f"## {plain_ascii_spaces(c[title_key])}")
        lines.append("")
        lines.append("| " + " | ".join(headers) + " |")
        lines.append("|" + "---|" * len(headers))
        for row in c[f"{section}_rows"]:
            lines.append("| " + " | ".join(plain_ascii_spaces(value) for value in row) + " |")
        lines.append("")

    lines.append(f"## {plain_ascii_spaces(c['sec_nongoals_title'])}")
    lines.append("")
    for item in c["nongoals"]:
        lines.append(f"- {plain_ascii_spaces(item)}")
    lines.append("")

    lines.append(f"## {plain_ascii_spaces(c['sec_faq_title'])}")
    lines.append("")
    for q, a in c["faqs"]:
        lines.append(f"### {plain_ascii_spaces(q)}")
        lines.append("")
        lines.append(plain_ascii_spaces(a))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def check_invariants(outputs: dict[Path, str]) -> list[str]:
    errors: list[str] = []

    # 1. Verify RELEASE_VERSION and RELEASE_DATE against CHANGELOG.md
    cl_ver, cl_date = parse_latest_changelog_release()
    if cl_ver != RELEASE_VERSION or cl_date != RELEASE_DATE:
        errors.append(
            f"CHANGELOG.md latest release is {cl_ver} ({cl_date}), "
            f"but build-site.py has {RELEASE_VERSION} ({RELEASE_DATE})"
        )

    # 2. Verify title and description lengths and plain ASCII spaces
    for lang, c in COPY.items():
        t_len = len(c["title"])
        d_len = len(c["description"])
        if not (45 <= t_len <= 65):
            errors.append(f"{lang} title length {t_len} outside 45..65: {c['title']!r}")
        if not (125 <= d_len <= 160):
            errors.append(f"{lang} description length {d_len} outside 125..160: {c['description']!r}")

    # 3. Typography hygiene across all generated outputs
    for path, content in outputs.items():
        rel = path.relative_to(REPO_ROOT)
        if "\u202f" in content:
            errors.append(f"{rel}: contains forbidden U+202F narrow NBSP")
        if "\u2014" in content:
            errors.append(f"{rel}: contains forbidden U+2014 em dash")
        if "\u0451" in content or "\u0401" in content:
            errors.append(f"{rel}: contains forbidden U+0451 or U+0401")
        if path.suffix in {".md", ".txt", ".xml", ".json", ".webmanifest"} and "\u00a0" in content:
            errors.append(f"{rel}: contains U+00A0 outside HTML body")
        if path.suffix == ".html":
            head_part = content.split("</head>", 1)[0]
            if "\u00a0" in head_part:
                errors.append(f"{rel}: contains U+00A0 inside <head>")

    return errors


def build_all() -> dict[Path, str]:
    return {
        SITE_DIR / "index.html": render_page("en"),
        SITE_DIR / "ru" / "index.html": render_page("ru"),
        SITE_DIR / "404.html": render_404(),
        SITE_DIR / "sitemap.xml": render_sitemap(),
        SITE_DIR / "site.webmanifest": render_manifest(),
        SITE_DIR / "llms.txt": render_llms_txt(),
        SITE_DIR / "index.md": render_markdown_mirror("en"),
        SITE_DIR / "ru" / "index.md": render_markdown_mirror("ru"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build or check static GitHub Pages site")
    parser.add_argument("--check", action="store_true", help="Verify generated files match disk")
    args = parser.parse_args()

    outputs = build_all()
    errors = check_invariants(outputs)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if args.check:
        mismatches = 0
        for path, expected in outputs.items():
            if not path.exists():
                print(f"MISSING: {path.relative_to(REPO_ROOT)}", file=sys.stderr)
                mismatches += 1
                continue
            actual = path.read_text(encoding="utf-8")
            if actual != expected:
                print(f"DRIFT: {path.relative_to(REPO_ROOT)} (run python3 scripts/build-site.py)", file=sys.stderr)
                mismatches += 1
        if mismatches:
            return 1
        print(f"build-site.py --check OK ({len(outputs)} files verified against CHANGELOG v{RELEASE_VERSION})")
        return 0

    for path, content in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Wrote {path.relative_to(REPO_ROOT)} ({len(content.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
