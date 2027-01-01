# throne-sentinel (RU)

При падении Throne трафик может уйти мимо туннеля. throne-sentinel держит резервные правила в PF на macOS, nftables на Linux и WFP на Windows. Проверить состояние защиты и сменить профиль можно из трея или локального Battle-Card.

## Три небольших бинарника и четкая граница привилегий

Для повседневного управления туннелем права администратора не нужны. Для обхода защиты, смены режима и обновлений CLI повышает права через Touch ID или диалог администратора на macOS, Polkit на Linux или UAC на Windows.

### `throne-sentineld` (Привилегированный демон)

Держит якорь PF на macOS, отдельную таблицу nftables на Linux и постоянные и загрузочные фильтры WFP на Windows. Отслеживает физический WAN-интерфейс и восстанавливает защиту после временного обхода. Для привилегированных команд использует Unix-сокет или именованный канал Windows.

### `throne-sentinel` (CLI и обновления)

Говорит с Throne API v1 напрямую по шифрованному localhost TCP (HMAC-SHA256 и ChaCha20-Poly1305) без зависимости от thronectl. Запускает Anti-TSPU проверку (пинг, внешний IP, скорость с обнаружением зависаний Fake-Green) и переключает режимы GUI и headless. Перед обновлением сверяет SHA-256. Если проверка после установки выявит сбой, CLI может откатить обновление.

### `throne-sentinel-tray` (Интерфейс без прав администратора)

Работает в меню-баре macOS и системном трее Linux и Windows. Battle-Card открывается на 127.0.0.1:9097 и использует те же действия, подписи и состояния, что и меню. Веб-интерфейс проверяет сессионный токен, Host и Origin и применяет строгий CSP.

## Установка на macOS, Linux и Windows

На macOS используйте Homebrew, на Debian и Ubuntu установите пакет .deb, на Windows используйте Scoop или скачайте ZIP-архив. Включите локальный API Throne на 127.0.0.1:9095. На Linux запустите Throne в режиме TUN, а перед запуском службы укажите sentinel.user и путь к Throne.

### Homebrew (macOS)

```bash
brew tap websanya/tap
brew install throne-sentinel
sudo throne-sentinel install --with-headless
sudo throne-sentinel verify
```

Обновляйте пакет командой brew upgrade websanya/tap/throne-sentinel.

### Debian / Ubuntu (.deb)

```bash
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.4.7/throne-sentinel_0.4.7_amd64.deb &&
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.4.7/SHA256SUMS.txt &&
deb_checksum=$(awk '$2 == "throne-sentinel_0.4.7_amd64.deb"' SHA256SUMS.txt) &&
[ -n "$deb_checksum" ] && printf '%s\n' "$deb_checksum" | sha256sum -c - &&
sudo apt install ./throne-sentinel_0.4.7_amd64.deb &&
sudoedit /etc/throne-sentinel/config.toml &&
sudo systemctl enable --now throne-sentineld.service &&
throne-sentinel verify
```

В примере пакет для amd64. На ARM установите пакет arm64. При первой установке запустите службу после настройки конфигурации.

### Scoop (Windows)

```powershell
scoop bucket add websanya https://github.com/websanya/scoop-bucket
scoop install websanya/throne-sentinel
throne-sentinel install
throne-sentinel verify
```

Команды throne-sentinel install и throne-sentinel verify выполняйте в PowerShell от имени администратора (добавьте --with-headless для регистрации ThroneHeadless). После scoop update throne-sentinel снова выполните install и verify от имени администратора, чтобы обновилась служба. Перед удалением через Scoop выполните throne-sentinel uninstall от имени администратора.

### Windows (ZIP)

Скачайте ZIP для x64 (amd64) или ARM64 и перед распаковкой сверьте SHA-256 по SHA256SUMS.txt. Запустите Throne с включенным локальным API и откройте PowerShell от имени администратора в каталоге с распакованными файлами.

[Релиз v0.4.7](https://github.com/websanya/throne-sentinel/releases/tag/v0.4.7) · [Руководство для Windows](https://github.com/websanya/throne-sentinel/blob/main/docs/windows-wfp.ru.md)

Бинарники Windows не подписаны, поэтому SmartScreen может показать предупреждение. Проверено в CI на windows-latest и на физическом ПК с Windows 11 x64 и Throne 1.4.7.

```powershell
.\throne-sentinel.exe install
.\throne-sentinel.exe verify
```

### Архив (macOS)

```bash
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.4.7/throne-sentinel-v0.4.7-macos-arm64.zip
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.4.7/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
xattr -dr com.apple.quarantine ./throne-sentinel*
```

Если скачали архив в браузере, сверьте контрольную сумму перед снятием атрибута карантина macOS.

### Сборка из исходников (macOS)

```bash
cargo build --release --workspace --locked
./packaging/macos/build-bundle.sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/local.throne-sentinel.tray.plist
sudo ~/.local/bin/throne-sentinel install --with-headless
```

Нужен Rust 1.90 или новее. Логи пишутся в /var/log/throne-sentinel/ и ~/Library/Logs/ThroneSentinel/.

## Основные команды и быстрый возврат в прямой интернет

В Windows выполняйте команды управления службами в PowerShell от имени администратора. На macOS и Linux добавьте sudo перед командой.

```bash
throne-sentinel status                 # Статус Throne, активный WAN, файрвол и внешний IP
throne-sentinel connect best --group 1 # Подключить профиль с минимальным пингом в группе
throne-sentinel test --kind deep       # Проверка Anti-TSPU без разрыва туннеля (пинг + IP + скорость)
throne-sentinel bypass 5               # Пауза стража на 5 минут с автовозвратом в fail-closed
throne-sentinel mode gui               # Переключиться на оконный Throne
throne-sentinel stop                   # Остановить службы и снять резервные правила
throne-sentinel uninstall              # Удалить автономную установку
```

## Совместимость с корпоративным VPN и слоевой конфиг

Системные настройки лежат в /Library/Application Support/Throne Sentinel/config.toml на macOS и в /etc/throne-sentinel/config.toml на Linux. В Windows используется C:\ProgramData\Throne Sentinel\config.toml. CLI и трей могут переопределять параметры из ~/.config/throne-sentinel/config.toml на Unix или %APPDATA%\Throne Sentinel\config.toml на Windows. Демон читает системную конфигурацию.

```toml
[throne]
default_group = 1
egress_endpoints = [
  "https://1.1.1.1/cdn-cgi/trace",
  "https://api.ipify.org?format=json",
]

[firewall]
interface = "auto"
allow_cidrs = ["10.20.0.0/16"]

[firewall.coexistence]
allow_interfaces = ["wg0"]
dynamic_rules_command = "/Library/Application Support/Throne Sentinel/hooks/corp-vpn-rules.sh"
```

В примере указан путь к скрипту на macOS. Файлы и хуки coexistence должны принадлежать root, быть обычными файлами без прав записи для группы и остальных. Скрипты запускаются без оболочки, с таймаутом 3 секунды и лимитом вывода 64 КиБ. Демон проверяет правила через pfctl на macOS или nft на Linux. В Windows используйте allow_interfaces и allow_cidrs для совместной работы с другими VPN.

## Поддерживаемые платформы (3/3)

| Платформа | Файрвол | Управление службами | Привилегированные команды |
|---|---|---|---|
| macOS 13+ | PF | launchd | Unix-сокет, Touch ID или диалог администратора |
| Linux | nftables | systemd | Unix-сокет, Polkit |
| Windows 10/11 (x64, ARM64) | WFP | Службы Windows | Именованный канал, UAC |

## План до v1.0.0

| Версия | Платформа и состав | Статус |
|---|---|---|
| v0.1.0 | macOS Public Beta: резервные якоря PF, токен pfctl -E, подтверждение через Touch ID, Homebrew tap, защищенный Battle-Card UI | Выпущена |
| v0.2.0 | macOS Production: автоопределение WAN (auto), проверка контракта при update-throne, слоевой конфиг с изоляцией root-демона, default_group, динамический порт inbound, резервные egress-эндпоинты, предсобранные архивы для Homebrew tap | Выпущена |
| v0.3.0 | Linux с nftables, systemd, Polkit, пакетами .deb и RPM-спецификацией | Выпущена |
| v0.4.0 | Windows с фильтрами WFP, службами Windows, именованным каналом, UAC и манифестами WinGet и Scoop | Выпущена |
| v0.4.1 | Копирование рантайма Windows по белому списку, определение пользователя в Session 0, обновления AppID в WFP и проверка на физическом ПК с Windows 11 x64 | Выпущена |
| v0.4.2 | Предварительная проверка пути в Windows-апдейтере, распознавание Core.exe (Throne 1.4.7), возврат результатов UAC, согласованный статус egress в CLI-апдейтере и трее, более надежный запуск десктопного приложения | Выпущена |
| v0.4.3 | Исправлено пропадание символа & в меню трея на Windows, macOS и Linux | Выпущена |
| v0.4.4 | Двухцепочечный nftables в Linux, харденинг headless-юнита systemd и проверок setuid, атомарный перенос портативного config/, исправление перезапуска трея при self-update, проверка на Ubuntu 26.04.1 LTS | Выпущена |
| v0.4.5 | Статическая линковка рантайма MSVC в Windows (+crt-static) и удаление зависимости Microsoft.VCRedist.2015+ из манифестов WinGet | Выпущена |
| v0.4.6 | Обновлен tiny_http до 0.12.2 для закрытия RUSTSEC-2026-0729 и RUSTSEC-2026-0730 | Выпущена |
| v0.4.7 | Обязательный явный флаг режима (--service, --run-throne-service, --print-rules или --foreground) для throne-sentineld.exe в Windows, чтобы запуск без аргументов не включал постоянные фильтры WFP | Текущая |
| v1.0.0 | Нативное окно на gpui и подписанные установщики | В планах |

## Чего проект намеренно не делает

- Нет автоматического переключения между VPN-профилями. Смена узла выполняется только вручную через CLI, меню-бар или дашборд, чтобы трафик незаметно не ушел в другую юрисдикцию.
- Нет записи в базу профилей или маршрутизацию Throne. Sentinel использует Throne как источник истины и общается только через Throne API v1.
- Для bypass, lock, смены режима, остановки служб, удаления и обновления нужны права администратора.

## Частые вопросы

### Зачем нужен отдельный страж, если в Throne уже есть встроенный kill switch?

Штатный якорь 000.throne-guard.* работает, пока запущен сам Throne. Если процесс упадет, перезапустится во время обновления или поднимется позже сетевого стека после сна macOS, трафик может уйти мимо туннеля. throne-sentineld держит якорь 001.throne-sentinel-fallback независимо и удерживает собственный токен pfctl -E.

### Что происходит при переключении с Wi-Fi на USB-C Ethernet или док-станцию?

При firewall.interface = auto демон на каждом тике проверяет состояние маршрутов macOS через scutil, route и netstat, отсекает виртуальные utun и loopback и автоматически перезагружает правила под новый физический интерфейс. Во время короткого офлайна при выходе из сна удерживается последний валидный интерфейс, чтобы PF оставался закрытым.

### Можно ли вернуться обратно к обычному оконному Throne.app?

Да. Выполните throne-sentinel mode gui или выберите «Switch Throne to GUI» в меню-баре. Sentinel остановит фоновый LaunchDaemon, сохранит резервный PF-якорь и откроет Throne.app в вашей сессии.

### Как отключить все службы и вернуть обычный прямой интернет?

Команда throne-sentinel stop останавливает службы и снимает резервные правила файрвола. Команда throne-sentinel unlock-direct приостанавливает защиту на неопределенный срок. В Windows запустите PowerShell от имени администратора. На macOS и Linux добавьте sudo перед командой.
