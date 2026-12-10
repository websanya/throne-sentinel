# Архитектура

`throne-sentinel` разделяет привилегии вокруг `Throne --headless`. Системный kill switch остается закрытым (fail-closed) при падении, перезапуске или позднем старте Throne после сетевого стека ОС, а повседневный интерфейс и CLI работают без прав root.

В `v0.3.0` используются PF на macOS и `nftables` на Linux. На Linux демон загружает `table inet throne_sentinel` с политикой `drop` для исходящего трафика и работает под `systemd`. За повышение прав в графической сессии отвечает `polkit`. См. [руководство по настройке Linux](linux-nftables.ru.md).

## Структура воркспейса

Воркспейс Rust (`edition = "2024"`, MSRV `1.90`) разбит на три библиотеки и три бинарника:

- `crates/sentinel-core`: схема конфигурации, слоевой загрузчик TOML, валидация параметров (имена интерфейсов, имена пользователей, CIDR, HTTPS-эндпоинты egress), сравнение SemVer и типы IPC для Unix-сокета (`DaemonStatus`, `ControlRequest`, `ControlResponse`).
- `crates/sentinel-api`: нативный клиент шифрованного TCP-протокола Throne API v1, динамическое определение адреса локального `inbound`-прокси, проверка egress по цепочке HTTPS-эндпоинтов и fail-closed загрузчик релизов GitHub с проверкой SHA-256 и безопасной распаковкой ZIP.
- `crates/sentinel-fw` содержит трейт `FirewallBackend`, бэкенды `MacosPfBackend` и `LinuxNftBackend` (`linux-nftables`), а также заготовку `WindowsWfpBackend`.
- `crates/sentinel-daemon` (`throne-sentineld`) сверяет правила файрвола каждые `poll_interval_secs`, управляет временным bypass и бессрочным режимом DIRECT, слушает root-сокет управления.
- `crates/sentinel-cli` (`throne-sentinel`) обрабатывает команды, повышает права через `--gui-auth`, устанавливает службы LaunchDaemon или systemd, переключает режимы и выполняет атомарные обновления.
- `crates/sentinel-tray` (`throne-sentinel-tray`) работает без root в меню-баре macOS или системном трее Linux и обслуживает локальный Battle-Card Web UI (`tiny_http`).

## Границы процессов и привилегий macOS

```mermaid
flowchart TB
    subgraph Unprivileged["Непривилегированная сессия пользователя"]
        CLI["throne-sentinel CLI"]
        TRAY["throne-sentinel-tray (LaunchAgent)"]
        UI["Battle-Card Web UI (127.0.0.1:9097)"]
        TRAY --> UI
        TRAY -->|Touch ID / osascript| CLI
    end

    subgraph ThroneProc["Процесс Throne (пользователь + setuid ThroneCore)"]
        API["Throne API v1 (127.0.0.1:9095)"]
        CORE["ThroneCore (TUN + нативный PF guard)"]
        API --> CORE
    end

    subgraph Root["Привилегированный root LaunchDaemon"]
        DAEMON["throne-sentineld"]
        SOCK["/var/run/throne-sentineld.sock (0600, uid 0)"]
        STATUS["/var/run/throne-sentinel.status.json (0644)"]
        DAEMON --- SOCK
        DAEMON --> STATUS
    end

    subgraph Kernel["macOS Packet Filter (com.apple/*)"]
        G0["000.throne-guard.* (нативный Throne)"]
        C0["000.throne-sentinel-coexistence"]
        F1["001.throne-sentinel-fallback"]
    end

    CLI -->|Шифрованный TCP v1| API
    TRAY -->|Шифрованный TCP v1| API
    CLI -->|Привилегированный IPC| SOCK
    TRAY -.->|Чтение статуса| STATUS
    CORE --> G0
    DAEMON --> C0
    DAEMON --> F1
```

На каждой границе действуют два правила изоляции:

1. `throne-sentinel-tray` не имеет прав root и никогда не обращается напрямую к `/sbin/pfctl` или `/var/run/throne-sentineld.sock`. Любое привилегированное действие (`bypass`, `lock`, `unlock-direct`, `mode`, `stop`, `start`, `restart-throne`, `update-throne`) запускает `throne-sentinel --gui-auth` с нативным запросом Touch ID или пароля администратора macOS.
2. `throne-sentineld` читает конфиг строго через `SentinelConfig::load_for_daemon`: только явно переданный `--config` или системный `/Library/Application Support/Throne Sentinel/config.toml`. Пользовательский файл `~/.config/throne-sentinel/config.toml` демоном игнорируется, чтобы непривилегированный процесс не мог подменить `dynamic_rules_command` или ослабить правила файрвола. Непривилегированные CLI и трей подгружают `~/.config/throne-sentinel/config.toml` поверх системного файла, сохраняя нетронутые системные ключи и позволяя переопределить `default_group`, `egress_endpoints` или `dashboard_addr`.

## Стек якорей macOS PF и автоопределение WAN

macOS вычисляет подъякоря внутри `com.apple/*` в лексикографическом порядке:

1. `com.apple/000.throne-guard.*` (управляется Throne): пропускает исходящие пакеты в TUN-интерфейс VPN и пакеты до активного сервера прокси.
2. `com.apple/000.throne-sentinel-coexistence` (управляется `throne-sentineld`): опциональные исключения для корпоративных и split-tunnel VPN (`allow_interfaces`, статический `extra_rules_file` и динамический `dynamic_rules_command`).
3. `com.apple/001.throne-sentinel-fallback` (управляется `throne-sentineld`): пропускает `lo0`, DHCP/DHCPv6, NDP/ICMPv6, IGMP, явно заданные `allow_cidrs` и локальную подсеть на активном WAN-интерфейсе; блокирует утечки DNS на TCP/UDP `53` и `853`; режет весь не-LAN исходящий трафик на WAN-интерфейсе и завершается правилом `block drop out quick all`.

Якорь `001.throne-sentinel-fallback` стоит после `000.throne-guard.*`, поэтому рабочий туннель проходит на приоритете `000`. Если Throne упадет, зависнет или перезапустится во время загрузки системы или обновления, `000.throne-guard.*` исчезнет, а `001.throne-sentinel-fallback` останется активным и заблокирует весь трафик в публичный интернет.

Чтобы PF оставался включенным даже после освобождения собственной ссылки Throne, `throne-sentineld` берет отдельный reference-токен через `pfctl -E` и хранит его в `/var/run/throne-sentinel.pfref`. На каждом цикле сверки (по умолчанию 3 секунды) демон нормализует правила через `pfctl -nv -o none`, сравнивает с загруженным состоянием и перезагружает якорь только при дрейфе правил или смене WAN-интерфейса.

### Динамический WAN (`firewall.interface = "auto"`)

Когда задано `firewall.interface = "auto"`, `MacosPfBackend` определяет активный физический WAN-интерфейс на каждом цикле сверки в следующем порядке:

1. Запрос `scutil` к `State:/Network/Global/IPv4` (`PrimaryInterface`), затем `IPv6`.
2. Вывод `scutil --nwi` (`Network interfaces:`).
3. Маршрут по умолчанию `/sbin/route -n get default` (`interface:`).
4. Таблица маршрутизации `/usr/sbin/netstat -rn -f inet` (колонка `Netif` у маршрута `default`).

Виртуальные и туннельные префиксы (`lo*`, `utun*`, `tun*`, `tap*`, `wg*`, `ipsec*`, `ppp*`, `gif*`, `stf*`, `awdl*`, `llw*`, `anpi*`, `vmenet*`, `feth*`) отсекаются, поэтому активный `utun` от Throne никогда не попадает в правила как физический WAN. При подключении USB-C или Thunderbolt Ethernet (`en0` <-> `en5`) демон подхватывает новый интерфейс на следующем тике и пересобирает `001.throne-sentinel-fallback`. Во время короткого офлайна (сон или переключение Wi-Fi) `MacosPfBackend` удерживает последний валидный физический интерфейс (или `en0`, если интерфейс еще не определялся), чтобы PF не переходил в fail-open.

### Безопасность хуков coexistence

Перед чтением `extra_rules_file` или запуском `dynamic_rules_command` демон вызывает `lstat` для самого файла и его родительского каталога и проверяет четыре условия:

- путь указывает на обычный файл, а не на симлинк;
- и файл, и родительский каталог принадлежат UID `0` (`root`);
- у файла и каталога сняты биты записи для группы и остальных (`mode & 0o022 == 0`);
- для `dynamic_rules_command` выставлен бит исполнения владельца (`0o100`).

Скрипт запускается напрямую через `Command::new(path)` без шелла, с жестким таймаутом 3 секунды (при превышении процесс принудительно завершается) и лимитом вывода 64 КиБ. Правила проверяются через `pfctl -nv -o none` до загрузки. Ошибка синтаксиса, таймаут, переполнение stdout, ненулевой код возврата или пустой вывод очищают якорь `000.throne-sentinel-coexistence`.

## Управляющий сокет и порядок блокировок

`throne-sentineld` слушает `/var/run/throne-sentineld.sock` (`0600`). Для каждого подключения демон сверяет UID клиента (`0`) через `getpeereid` на macOS/BSD (`SO_PEERCRED` на Linux), ограничивает параллельные подключения до 16 и обрывает строки длиннее 8 КиБ.

Переходы `Bypass`, `PauseDirect` и `Lock` отпускают мьютекс состояния перед сетевым вызовом Throne API v1 по TCP. Пока `disarm_for_bypass` или `rearm_after_bypass` ждет ответа Throne, запросы `Ping` и `Status` продолжают отвечать без блокировки. При `Lock` резервный PF-якорь поднимается до повторного включения Throne, чтобы не возникало окна утечки.

## Протокол Throne API v1 и проверка egress

`sentinel-api` реализует шифрованный локальный протокол Throne напрямую:

1. Клиент подключается к `127.0.0.1:9095` и отправляет `0x01 || c_rand(16)`.
2. Сервер отвечает `s_rand(16)`.
3. Обе стороны выводят направленные 32-байтовые ключи через `HMAC-SHA256`:
   - `k_c2s = HMAC(api_key, "c2s" || s_rand || c_rand)`
   - `k_s2c = HMAC(api_key, "s2c" || c_rand || s_rand)`
4. Каждый JSON-фрейм шифруется `ChaCha20-Poly1305` с 12-байтовым счетчиком nonce (`4 нулевых байта || u64 counter`) и 4-байтовой big-endian длиной шифротекста в качестве AAD.

Для проверки egress и запросов к GitHub API функция `effective_proxy_addr` сначала берет живой `inbound.address` и `inbound.port` из `/v1/status` (нормализуя `0.0.0.0` и `::` в `127.0.0.1`), и только при их отсутствии откатывается на `throne.proxy_addr`. `probe_egress_with_endpoints` сначала проверяет наличие маршрута по умолчанию (при его отсутствии возвращает `offline: true`, чтобы трей показывал серый статус вместо ложной аварии), затем опрашивает `throne.egress_endpoints` (Cloudflare trace и `https://api.ipify.org?format=json`) и проверяет, что полученный IP парсится как валидный IPv4 или IPv6.

## Защита локального Battle-Card Web UI

`throne-sentinel-tray` биндит `tiny_http` строго на loopback (`127.0.0.1:9097` по умолчанию; любые не-loopback адреса отклоняются). При каждом старте трея генерируется случайный 128-битный токен сессии, который передается браузеру во фрагменте URL (`/#token=<hex>`). `dashboard.js` переносит токен в `sessionStorage`, очищает адресную строку через `history.replaceState` и отправляет токен в заголовке `X-Sentinel-Token`.

Сервер применяет шесть проверок:

- сравнение токена за постоянное время (`subtle::ConstantTimeEq`);
- белый список `Host` (`127.0.0.1`, `localhost`, `[::1]`) против DNS rebinding;
- белый список `Origin` на `POST /api/action` против межсайтовых запросов;
- ограничение тела запроса 64 КиБ (`413`) и не более 16 параллельных запросов (`503`);
- строгие заголовки безопасности (`Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`);
- сборка DOM без `innerHTML` и `outerHTML` (контролируется в CI).

## Атомарный апдейтер и контракт совместимости

Команды `update-throne` и `self-update` принимают только HTTPS-ссылки, сверяют SHA-256 по дайджесту релиза GitHub или `SHA256SUMS.txt` (падают fail-closed при отсутствии хеша), ограничивают размер скачивания и распаковки ZIP, отклоняют zip-slip и симлинки и используют приватный временный каталог с правами `0700` у `root`.

Во время `update-throne` на macOS:

1. Сохраняется состояние активной сессии (`was_running`, ID профиля, `tun`), а `001.throne-sentinel-fallback` остается включенным.
2. Текущий `Throne.app` переносится в `Throne.app.prev`, новый бандл распаковывается, с него снимается карантин, на `ThroneCore` выставляются права `4755 root:wheel`, и Throne запускается повторно.
3. До принятия обновления `evaluate_upgrade_contract` проверяет непустую версию, `capabilities.headless == true` (для LaunchDaemon), восстановление активного туннеля (`state == "running"` и `core == true`), `kill_switch == "armed"`, наличие PF-якоря `000.throne-guard.*` и живой egress (пропускается только в офлайне).
4. При отказе любой проверки за отведенный дедлайн `Throne.app.prev` возвращается на место и запускается автоматически.

Если `throne-sentinel` собран с фичей `--features packaged` (используется в Homebrew) или запущен из каталога пакетного менеджера (`/opt/homebrew/`, `/usr/local/Cellar/`, `/usr/bin/`), `self-update` не перезаписывает бинарники, а выводит команду обновления через пакетный менеджер.

## План по платформам

- `v0.2.0`: продакшен-релиз для macOS (динамический `auto` WAN, проверка контракта совместимости при `update-throne`, слоевой конфиг с изоляцией root-демона, настраиваемая группа профилей, динамический `inbound`-порт, резервные egress-эндпоинты и предсобранные архивы для Homebrew tap).
- В `v0.3.0` вышли бэкенд `nftables` для Linux, службы `systemd`, повышение прав через `polkit`, пакеты `.deb` и RPM-спецификация.
- `v0.4.0`: бэкенд Windows (Windows Filtering Platform, Windows Service, UAC, пакеты WinGet и Scoop).
- `v1.0.0`: нативное десктопное окно на `gpui` вместо временного локального веб-UI, подписанные инсталляторы и полный паритет по трем ОС.
