# throne-sentinel (RU)

Когда Throne работает без окна в режиме --headless, его падение или поздний старт после сна могут выпустить трафик мимо туннеля. throne-sentinel держит отдельный root-якорь macOS PF, сам отслеживает переключение между Wi-Fi и проводным Ethernet и дает легкий меню-бар на Rust, локальный Battle-Card интерфейс и апдейтер с автооткатом. Проверено на Apple Silicon с Throne 1.4.6.

## Три небольших бинарника и четкая граница привилегий

Повседневное управление туннелем работает без прав администратора. Права root есть только у демона файрвола, а любой bypass, смена режима или обновление требуют подтверждения через Touch ID.

### `throne-sentineld` (root LaunchDaemon · ~1,0 МБ)

Держит якорь com.apple/001.throne-sentinel-fallback за нативным 000.throne-guard.* от Throne и собственный reference-токен pfctl -E. Отслеживает активный физический WAN (Wi-Fi, USB-C, Thunderbolt Ethernet), выдает временный bypass для captive-порталов с автовозвратом и принимает команды только по root-сокету 0600 с проверкой UID через getpeereid.

### `throne-sentinel` (CLI и апдейтер · ~2,9 МБ)

Говорит с Throne API v1 напрямую по шифрованному localhost TCP (HMAC-SHA256 и ChaCha20-Poly1305) без зависимости от thronectl. Запускает Anti-TSPU проверку (пинг, внешний IP, скорость с обнаружением зависаний Fake-Green), переключает режимы GUI и headless без утечек и обновляет Throne со сверкой SHA-256, проверкой контракта и автоматическим откатом .prev.

### `throne-sentinel-tray` (Непривилегированный UI · ~3,3 МБ)

Нативная иконка меню-бара macOS и встроенный Battle-Card дашборд строго на 127.0.0.1:9097. Каждый запрос к API защищен сессионным токеном из URL-фрагмента, сравнением за постоянное время, проверкой Host и Origin, строгим CSP и чистым DOM без innerHTML.

## Установка на macOS

Потребуется macOS (Apple Silicon или Intel) и установленный Throne с включенным локальным API на 127.0.0.1:9095. Боевые бэкенды для Linux и Windows пока не готовы.

### Homebrew tap

```bash
brew tap websanya/tap
brew install throne-sentinel
sudo throne-sentinel install --with-headless
sudo throne-sentinel verify
```

Сборка для Homebrew включает фичу packaged, поэтому команда throne-sentinel self-update не трогает файлы в Cellar, а подсказывает brew upgrade.

### Релизы GitHub

```bash
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.2.0/throne-sentinel-v0.2.0-macos-arm64.zip
curl -fLO https://github.com/websanya/throne-sentinel/releases/download/v0.2.0/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
xattr -dr com.apple.quarantine ./throne-sentinel*
```

Автономные архивы пока не подписаны сертификатом Apple Developer ID; после скачивания через браузер снимите карантин один раз.

### Сборка из исходников

```bash
cargo build --release --workspace --locked
./packaging/macos/build-bundle.sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/local.throne-sentinel.tray.plist
sudo ~/.local/bin/throne-sentinel install --with-headless
```

Нужен Rust 1.85+ (edition 2024). Логи пишутся в /var/log/throne-sentinel/ и ~/Library/Logs/ThroneSentinel/.

## Основные команды и быстрый возврат в прямой интернет

При проблемах с captive-порталом или локальной сетью можно одной командой временно открыть прямой доступ или полностью выгрузить все фоновые службы.

```bash
throne-sentinel status                 # Статус Throne, активный WAN, PF-страж и внешний IP
throne-sentinel connect best --group 1 # Подключить профиль с минимальным пингом в группе
throne-sentinel test --kind deep       # Проверка Anti-TSPU без разрыва туннеля (пинг + IP + скорость)
throne-sentinel bypass 5               # Пауза стража на 5 минут с автовозвратом в fail-closed
throne-sentinel mode gui               # Переход обратно в оконный Throne.app без утечек
sudo throne-sentinel stop              # Выгрузить оба демона и сбросить PF (0 служб в фоне)
sudo throne-sentinel uninstall         # Чистое удаление демонов, агента, бандла и якорей PF
```

## Совместимость с корпоративным VPN и слоевой конфиг

Системные настройки лежат в /Library/Application Support/Throne Sentinel/config.toml. Непривилегированные CLI и трей подгружают поверх него ~/.config/throne-sentinel/config.toml, переопределяя только указанные ключи вроде default_group и egress_endpoints. Root-демон throne-sentineld пользовательские оверлеи никогда не читает.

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

Файлы и хуки coexistence должны быть обычными файлами (не симлинками) во владении root:wheel без прав записи для группы и остальных. Скрипт запускается без шелла с таймаутом 3 секунды и лимитом вывода 64 КиБ, а правила проходят валидацию через pfctl -nv до загрузки.

## Поддержка платформ и план до v1.0.0

| Версия | Платформа и состав | Статус |
|---|---|---|
| `v0.1.0` | macOS Public Beta: резервные якоря PF, токен pfctl -E, подтверждение через Touch ID, Homebrew tap, защищенный Battle-Card UI | Выпущена |
| `v0.2.0` | macOS Production: автоопределение WAN (auto), проверка контракта при update-throne, слоевой конфиг с изоляцией root-демона, default_group, динамический порт inbound, резервные egress-эндпоинты, предсобранные архивы для Homebrew tap | Текущая |
| `v0.3.0` | Linux: таблица nftables throne_sentinel, юниты systemd, повышение прав через polkit, пакеты .deb и .rpm | В планах |
| `v0.4.0` | Windows: Windows Filtering Platform, Windows Service, UAC, пакеты WinGet и Scoop | В планах |
| `v1.0.0` | Нативное окно на gpui вместо временного локального веб-UI, подписанные инсталляторы, паритет по трем ОС | В планах |

## Чего проект намеренно не делает

- Нет автоматического переключения между VPN-профилями. Смена узла выполняется только вручную через CLI, меню-бар или дашборд, чтобы трафик незаметно не ушел в другую юрисдикцию.
- Нет записи в базу профилей или маршрутизацию Throne. Sentinel использует Throne как источник истины и общается только через Throne API v1.
- Нет неавторизованного канала управления. Bypass, lock, смена режима, остановка служб, удаление и обновление бинарников требуют root или подтверждения администратора macOS.

## Частые вопросы

### Зачем нужен отдельный страж, если в Throne уже есть встроенный kill switch?

Штатный якорь 000.throne-guard.* работает, пока запущен сам Throne. Если процесс упадет, перезапустится во время обновления или поднимется позже сетевого стека после сна macOS, трафик может уйти мимо туннеля. throne-sentineld держит якорь 001.throne-sentinel-fallback независимо и удерживает собственный токен pfctl -E.

### Что происходит при переключении с Wi-Fi на USB-C Ethernet или док-станцию?

При firewall.interface = auto демон на каждом тике проверяет состояние маршрутов macOS через scutil, route и netstat, отсекает виртуальные utun и loopback и автоматически перезагружает правила под новый физический интерфейс. Во время короткого офлайна при выходе из сна удерживается последний валидный интерфейс, чтобы PF оставался закрытым.

### Можно ли вернуться обратно к обычному оконному Throne.app?

Да. Выполните throne-sentinel mode gui или нажмите «Switch to Throne GUI» в меню-баре. Sentinel остановит фоновый LaunchDaemon, не снимая резервный PF-якорь, откроет десктопный Throne.app в пользовательской сессии и восстановит активный профиль без окна утечки.

### Как отключить все службы и вернуть обычный прямой интернет?

Выполните sudo throne-sentinel stop, чтобы выгрузить оба демона и очистить PF (в фоне не останется ни одной службы), либо sudo throne-sentinel unlock-direct для бессрочного прямого режима без удаления. Полностью убрать демоны, LaunchAgent, бандл и правила PF можно командой sudo throne-sentinel uninstall.
