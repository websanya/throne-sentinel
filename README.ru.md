# throne-sentinel

[English](README.md) | [Русский](README.ru.md) | [Сайт и документация](https://websanya.github.io/throne-sentinel/ru/)

[![CI](https://github.com/websanya/throne-sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/websanya/throne-sentinel/actions/workflows/ci.yml)
[![Security](https://github.com/websanya/throne-sentinel/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/websanya/throne-sentinel/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/websanya/throne-sentinel)](https://github.com/websanya/throne-sentinel/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

Резервный файрвол с политикой fail-closed, контроллер в трее, локальный интерфейс Battle-Card, CLI и обновления для `Throne --headless`.

Написан на Rust без Electron и зависимости от `thronectl`. Версия `v0.4.7` поддерживает macOS, Linux и Windows.

## Зачем нужен этот инструмент

Перевод Throne в режим `--headless` убирает десктопное окно, но оставляет три практические проблемы:

1. При падении, перезапуске или позднем старте Throne после сетевого стека ОС трафик может уйти мимо встроенного kill switch.
2. В меню-баре нет индикатора активного профиля, внешнего IP и статуса стража, а переключение на другой узел при деградации релея требует ручных команд.
3. При ручном обновлении Throne приходится сверять контрольную сумму, сохранять права на бинарники и следить, чтобы защита оставалась включенной.

`throne-sentinel` разделяет эти задачи между тремя небольшими бинарниками (замеры релизной сборки на macOS arm64):

- `throne-sentineld` (~1,0 МБ) держит системные правила файрвола и восстанавливает защиту после временного обхода для captive-порталов. Привилегированные команды идут через Unix-сокет с доступом для root или через именованный канал Windows с доступом для администраторов.
- `throne-sentinel` (~2,9 МБ): CLI с нативной реализацией Throne API v1 поверх TCP (`HMAC-SHA256` и `ChaCha20-Poly1305`), проверкой egress, тестами Anti-TSPU (ping, exit IP, speed), переключением режимов GUI и headless, а также апдейтером с обязательной проверкой SHA-256 и автооткатом.
- `throne-sentinel-tray` (~3,3 МБ): непривилегированное приложение в меню-баре (`tray-icon`, `muda`, `tao`) со встроенным локальным Battle-Card UI (`127.0.0.1:9097`, сессионный токен в `#token=`, строгий CSP, без `innerHTML`) и запуском обновлений в один клик.

## Архитектура

```mermaid
flowchart LR
    U[Пользователь / Терминал / Меню-бар] --> CLI[throne-sentinel CLI]
    U --> TRAY[throne-sentinel-tray]
    TRAY -->|127.0.0.1:9097 #token| UI[Battle-Card Web UI]
    TRAY -->|Touch ID / Admin| CLI
    CLI -->|Шифрованный TCP v1| THRONE[Throne --headless 127.0.0.1:9095]
    TRAY -->|Шифрованный TCP v1| THRONE
    CLI -->|Root-сокет 0600 + peer UID| DAEMON[throne-sentineld]
    DAEMON -->|000.coexistence + 001.fallback| PF[macOS PF]
    THRONE -->|000.throne-guard.*| PF
```

`throne-sentineld` работает в паре со встроенным якорем Throne `000.throne-guard.*`. Throne пропускает пакеты своего туннеля и до серверов прокси на приоритете `000`, а `com.apple/001.throne-sentinel-fallback` режет весь остальной исходящий трафик на активном WAN-интерфейсе, кроме локальной сети, DHCP и явно заданных правил coexistence. При `firewall.interface = "auto"` демон сам отслеживает переключение Wi-Fi, USB-C и Thunderbolt Ethernet и сохраняет fail-closed режим при выходе из сна. Если процесс Throne упадет, `001.throne-sentinel-fallback` останется активным до восстановления Throne или до ручной команды `bypass`, `direct`, `unlock-direct` либо `stop`.

Схема показывает macOS. Границы привилегий на всех платформах, протокол и порядок обновлений описаны в [документации по архитектуре](docs/ARCHITECTURE.ru.md).

## Поддерживаемые платформы (3/3)

| Платформа | Файрвол | Управление службами | Привилегированные команды |
|---|---|---|---|
| macOS 13+ | PF | `launchd` | Unix-сокет, Touch ID или диалог администратора |
| Linux | `nftables` | `systemd` | Unix-сокет, Polkit |
| Windows 10/11 (x64, ARM64) | WFP | Службы Windows | Именованный канал, UAC |

## План до v1.0.0

| Версия | Состав | Статус |
|---|---|---|
| `v0.1.0` | macOS Public Beta (якоря `PF` и ref-токен `pfctl -E`, Touch ID и Admin-диалог, Homebrew Tap, защищенный Battle-Card UI) | Выпущена |
| `v0.2.0` | macOS Production (`interface = "auto"` для WAN, проверка контракта совместимости при `update-throne`, слоевой конфиг с изоляцией root-демона, `default_group`, динамический порт inbound, резервные egress-эндпоинты, предсобранные архивы для Homebrew tap) | Выпущена |
| `v0.3.0` | Linux (таблица `nftables` `inet throne_sentinel`, `systemd`, `polkit`, пакеты `.deb`, RPM-спецификация), обновленные действия в трее и Battle-Card | Выпущена |
| `v0.4.0` | Windows (фильтры WFP, службы Windows, именованный канал, UAC, манифесты WinGet и Scoop) | Выпущена |
| `v0.4.1` | Копирование рантайма Windows по белому списку, определение пользователя в Session 0, обновления AppID в WFP и проверка на физическом ПК с Windows 11 x64 | Выпущена |
| `v0.4.2` | Предварительная проверка пути в Windows-апдейтере, распознавание Core.exe (Throne 1.4.7), возврат результатов UAC, согласованный статус egress в CLI-апдейтере и трее, более надежный запуск десктопного приложения | Выпущена |
| `v0.4.3` | Исправлено пропадание символа `&` в меню трея на Windows, macOS и Linux | Выпущена |
| `v0.4.4` | Двухцепочечный `nftables` в Linux, харденинг `throne-headless.service` и проверок `setuid`, атомарный перенос портативного `config/`, исправление перезапуска трея при `self-update`, проверка на Ubuntu 26.04.1 LTS | Выпущена |
| `v0.4.5` | Статическая линковка рантайма MSVC в Windows (`+crt-static`) и удаление зависимости `Microsoft.VCRedist.2015+` из манифестов WinGet | Выпущена |
| `v0.4.6` | Обновлен `tiny_http` до `0.12.2` для закрытия `RUSTSEC-2026-0729` и `RUSTSEC-2026-0730` | Выпущена |
| `v0.4.7` | Обязательный явный флаг режима (`--service`, `--run-throne-service`, `--print-rules` или `--foreground`) для `throne-sentineld.exe` в Windows, чтобы запуск без аргументов не включал постоянные фильтры WFP | Текущая |
| `v1.0.0` | Нативный интерфейс на `gpui` и подписанные установщики | В планах |

## Чего инструмент намеренно не делает

- Нет автоматического переключения между VPN-профилями. Переход на другой профиль выполняется только вручную (через меню-бар, Battle-Card UI или `throne-sentinel connect <target>`).
- База профилей и правила маршрутизации Throne не изменяются.
- Для команд `bypass` и `lock`, смены режима, управления службами, удаления и обновления нужны права администратора.

## Установка (macOS)

### Homebrew (рекомендуется)

```bash
brew tap websanya/tap
brew install throne-sentinel
```

Формула Homebrew собирает `throne-sentinel`, `throne-sentineld` и `throne-sentinel-tray` с флагом `packaged`. При такой установке команда `throne-sentinel self-update` не перезаписывает файлы в Cellar, а предлагает выполнить `brew upgrade websanya/tap/throne-sentinel`.

### Релизы GitHub (автономные бинарники)

Скачайте `throne-sentinel-v0.4.7-macos-arm64.zip` (Apple Silicon) или `throne-sentinel-v0.4.7-macos-amd64.zip` (Intel) со страницы релизов. Сверьте контрольную сумму по `SHA256SUMS.txt`.

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

Релизные архивы не подписаны сертификатом Apple Developer ID. После загрузки через браузер снимите атрибут карантина macOS один раз перед запуском:

```bash
xattr -dr com.apple.quarantine ./throne-sentinel*
```

### Сборка из исходников

Нужен Rust 1.90+ (`edition = "2024"`):

```bash
cargo build --release --workspace --locked
./packaging/macos/build-bundle.sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/local.throne-sentinel.tray.plist
```

## Установка (Linux)

Скачайте пакет для Debian или Ubuntu под `amd64` или `arm64` со страницы релизов GitHub и сверьте контрольную сумму по `SHA256SUMS.txt`. Запустите Throne в режиме TUN. Перед запуском службы укажите в конфигурации `sentinel.user` и путь к Throne.

```bash
sudo apt install ./throne-sentinel_0.4.7_amd64.deb
sudoedit /etc/throne-sentinel/config.toml
sudo systemctl enable --now throne-sentineld.service
throne-sentinel verify
```

Если скачали автономный архив, сверьте контрольную сумму, распакуйте архив и запустите установщик из полученного каталога.

```bash
sudo ./throne-sentinel install
```

Настройка режима TUN, служб systemd и повышения прав описана в [руководстве для Linux](docs/linux-nftables.ru.md).

## Установка (Windows)

Запустите Throne с включенным локальным API на `127.0.0.1:9095`.

### Scoop

```powershell
scoop bucket add websanya https://github.com/websanya/scoop-bucket
scoop install websanya/throne-sentinel
throne-sentinel install
throne-sentinel verify
```

Команды `throne-sentinel install` и `throne-sentinel verify` выполняйте в PowerShell от имени администратора (добавьте `--with-headless`, чтобы зарегистрировать и службу `ThroneHeadless`). Команда `scoop update throne-sentinel` обновляет только портативные файлы Scoop, поэтому после обновления снова выполните `throne-sentinel install` и `throne-sentinel verify` от имени администратора для обновления службы в `C:\Program Files\Throne Sentinel\bin\`. Перед удалением через `scoop uninstall throne-sentinel` выполните `throne-sentinel uninstall` от имени администратора.

### GitHub Releases (автономный ZIP)

Скачайте `throne-sentinel-v0.4.7-windows-amd64.zip` (x64) или `throne-sentinel-v0.4.7-windows-arm64.zip` (ARM64). Перед распаковкой сверьте SHA-256 архива по `SHA256SUMS.txt`. [Релиз v0.4.7](https://github.com/websanya/throne-sentinel/releases/tag/v0.4.7)

Откройте PowerShell от имени администратора в каталоге с распакованными файлами.

```powershell
.\throne-sentinel.exe install
.\throne-sentinel.exe verify
```

Флаг `--with-headless` регистрирует и запускает службу `ThroneHeadless`. Если Throne стоит в `%APPDATA%\Throne` или `%LOCALAPPDATA%\Programs\Throne`, `install --with-headless` может скопировать рантайм по белому списку в `%ProgramFiles%\Throne`, доступный на запись только администраторам. Команда печатает SHA-256 и требует подтверждения или `--yes`. Для любого другого каталога укажите `throne.app_path` в копии `config.toml.example` и передайте `--config` перед `install`. Если этот каталог доступен пользователю на запись, рантайм копируется так же. См. [руководство для Windows](docs/windows-wfp.ru.md).

Бинарники Windows не подписаны, поэтому SmartScreen может показать предупреждение. Проверено в CI на `windows-latest` и на физическом ПК с Windows 11 x64 и Throne 1.4.7.

## Быстрый старт (macOS)

Проверьте связь с уже запущенным Throne (API включен на `127.0.0.1:9095`):

```bash
throne-sentinel status
throne-sentinel profiles
throne-sentinel check-updates
```

Установите системный PF-демон. Флаг `--with-headless` дополнительно переводит `Throne.app` в фоновый LaunchDaemon `local.throne.headless` без разрыва kill switch:

```bash
sudo throne-sentinel install --with-headless
sudo throne-sentinel verify
```

Логи пишутся в `/var/log/throne-sentinel/` (системные демоны) и `~/Library/Logs/ThroneSentinel/` (иконка в меню-баре).

Вернуться к обычному прямому интернету можно в любой момент одной командой:

```bash
sudo throne-sentinel unlock-direct   # Отключить VPN и страж без таймера, сервисы остаются
sudo throne-sentinel stop            # Выгрузить оба демона и сбросить PF (0 фоновых служб)
sudo throne-sentinel start           # Снова включить демоны и fail-closed страж
sudo throne-sentinel rollback        # Удалить LaunchDaemon и сбросить якоря PF
sudo throne-sentinel uninstall       # Полностью удалить демоны, агент, бандл и якоря PF
```

Добавьте `--purge-config` к `uninstall`, если нужно заодно удалить `/Library/Application Support/Throne Sentinel/config.toml` и каталоги с логами.

## Основные команды CLI

```bash
throne-sentinel status                  # Сводка Throne, стража и egress (поддерживает --json)
throne-sentinel profiles                # Список профилей с активным маркером и пингом
throne-sentinel routes                  # Список профилей маршрутизации Throne
throne-sentinel connect <id|name|best>  # Подключение по ID, имени, подстроке, 'last' или 'best' (--group N)
throne-sentinel disconnect              # Отключить активный VPN-профиль
throne-sentinel test --kind deep        # Проверка Anti-TSPU без разрыва туннеля (--group N; ping + IP + speed)
throne-sentinel ip                      # Внешний IP, страна, дата-центр и задержка
throne-sentinel logs 40                 # Последние 40 строк лога ядра Throne
throne-sentinel diag --copy             # Вывести и скопировать диагностику в буфер обмена
throne-sentinel bypass 5                # Пауза стража на 5 минут с автовозвратом (admin)
throne-sentinel direct                  # Пауза VPN и стража до команды 'lock' (admin)
throne-sentinel lock                    # Немедленно вернуть fail-closed страж и VPN (admin)
throne-sentinel mode gui|headless       # Переключение между окном Throne.app и фоновым режимом
throne-sentinel stop                    # Выгрузить все демоны и очистить PF (чистый DIRECT)
throne-sentinel start                   # Поднять установленные демоны и страж
throne-sentinel check-updates           # Проверить релизы GitHub для Throne и throne-sentinel
throne-sentinel update-throne           # Скачать, сверить SHA-256, обновить Throne.app или откатить
throne-sentinel self-update             # Обновить автономные бинарники (подскажет brew при установке из tap)
throne-sentinel uninstall               # Чистое удаление демонов, агента, бандла и правил PF
```

## Конфигурация и совместимость с корпоративным VPN

Скопируйте [config.example.toml](config.example.toml) в `/Library/Application Support/Throne Sentinel/config.toml` (системный конфиг). Непривилегированные CLI и трей дополнительно подгружают поверх него `~/.config/throne-sentinel/config.toml`, переопределяя только указанные ключи (`throne.default_group`, `throne.egress_endpoints`, `sentinel.dashboard_addr`) без дублирования системных параметров. Root-демон `throne-sentineld` читает строго системный конфиг (или явный `--config`) и игнорирует пользовательские оверлеи.

Основные параметры для macOS:

- `firewall.interface = "auto"` автоматически определяет активный физический WAN (Wi-Fi, USB-C, Thunderbolt Ethernet) через `scutil`, `route` и `netstat`, отсекая `utun*` и `lo*`, и удерживает последний валидный интерфейс во время коротких офлайн-переходов и выхода из сна. При необходимости можно задать интерфейс явно, например `"en0"`.
- `throne.default_group` задает группу профилей по умолчанию для `connect best`, замеров пинга и Deep Test (переопределяется флагом `--group`).
- `throne.egress_endpoints` задает цепочку HTTPS-эндпоинтов для проверки внешнего IP (Cloudflare trace и JSON). Живой `inbound` адрес и порт из Throne `/v1/status` имеют приоритет над статическим `throne.proxy_addr`.

Если рядом с Throne работает корпоративный или split-tunnel VPN (Check Point, Cisco AnyConnect, GlobalProtect, WireGuard, Tailscale), настройте секции `[firewall]` и `[firewall.coexistence]`. Правила из этих секций загружаются в якорь `com.apple/000.throne-sentinel-coexistence` до блокирующего правила:

1. Статические подсети или постоянные интерфейсы:

```toml
[firewall]
allow_cidrs = ["10.20.0.0/16"]

[firewall.coexistence]
allow_interfaces = ["wg0"]
```

2. Статический файл PF-правил (`0600 root:wheel`):

```toml
[firewall.coexistence]
extra_rules_file = "/Library/Application Support/Throne Sentinel/hooks/corp-vpn.pf"
```

3. Динамический скрипт (`0700 root:wheel`) для клиентов, которые создают новый `utunX` и маршруты при каждом подключении:

```toml
[firewall.coexistence]
dynamic_rules_command = "/Library/Application Support/Throne Sentinel/hooks/corp-vpn-rules.sh"
```

Перед запуском `throne-sentineld` проверяет через `lstat`, что путь не указывает на симлинк, а файл и его родительский каталог принадлежат `root` и закрыты на запись для группы и остальных. Скрипт выполняется напрямую без шелла с таймаутом 3 секунды и лимитом вывода 64 КиБ, его вывод валидируется через `pfctl -nv -o none` и применяется атомарно. Пустой вывод или ненулевой код возврата очищают якорь coexistence.

## Безопасность

Описание модели угроз, мер защиты локального интерфейса и порядок приватного сообщения об уязвимостях приведены в [SECURITY.ru.md](SECURITY.ru.md) и [SECURITY.md](SECURITY.md).

---

[Поддержать разработку throne-sentinel на Boosty](https://boosty.to/websanya)

## Лицензия

MIT. Подробности в [LICENSE](LICENSE).
