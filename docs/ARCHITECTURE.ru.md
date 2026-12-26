# Архитектура

`throne-sentinel` разделяет привилегии вокруг `Throne --headless`. Системный kill switch остается закрытым (fail-closed) при падении, перезапуске или позднем старте Throne после сетевого стека ОС, а повседневный интерфейс и CLI работают без прав root.

Версия `v0.4.2` поддерживает все три платформы (3/3).

| Платформа | Файрвол | Управление службами | Привилегированные команды |
|---|---|---|---|
| macOS 13+ | PF | `launchd` | Unix-сокет, Touch ID или диалог администратора |
| Linux | `nftables` | `systemd` | Unix-сокет, Polkit |
| Windows 10/11 (x64, ARM64) | WFP | Службы Windows | Именованный канал, UAC |

На Linux демон загружает `table inet throne_sentinel` с политикой `drop` для исходящего трафика. См. [руководство по настройке Linux](linux-nftables.ru.md).

## Структура воркспейса

Воркспейс Rust (`edition = "2024"`, MSRV `1.90`) разбит на три библиотеки и три бинарника:

- `crates/sentinel-core` определяет схему и порядок загрузки конфигурации, проверяет параметры, сравнивает версии SemVer и задает общие типы IPC (`DaemonStatus`, `ControlRequest`, `ControlResponse`).
- `crates/sentinel-api`: нативный клиент шифрованного TCP-протокола Throne API v1, динамическое определение адреса локального `inbound`-прокси, проверка egress по цепочке HTTPS-эндпоинтов и fail-closed загрузчик релизов GitHub с проверкой SHA-256 и безопасной распаковкой ZIP.
- `crates/sentinel-fw` содержит трейт `FirewallBackend` и бэкенды `MacosPfBackend`, `LinuxNftBackend` (`linux-nftables`) и `WindowsWfpBackend` (`windows-wfp`).
- `crates/sentinel-daemon` (`throne-sentineld`) сверяет правила файрвола каждые `poll_interval_secs`, управляет временным bypass и бессрочным режимом DIRECT, принимает привилегированные команды через Unix-сокет или именованный канал Windows.
- `crates/sentinel-cli` (`throne-sentinel`) обрабатывает команды, повышает права через `--gui-auth`, устанавливает службы, переключает режимы и выполняет обновления.
- `crates/sentinel-tray` (`throne-sentinel-tray`) работает без прав администратора в меню-баре macOS или системном трее Linux и Windows. Локальный Battle-Card работает на `tiny_http`.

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

## Службы Windows, файрвол и именованный канал

Диспетчер служб Windows (SCM) запускает `ThroneSentinel` после BFE. Дополнительная служба `ThroneHeadless` зависит от `ThroneSentinel` и `Tcpip`. Она запускает `Throne.exe --headless` от имени LocalSystem в объекте задания (Job Object) с флагом `KILL_ON_JOB_CLOSE`.

`WindowsWfpBackend` обращается к WFP через `windows-sys` 0.101. Постоянные фильтры работают в отдельном подслое на `ALE_AUTH_CONNECT_V4/V6`. Правило с весом 1 блокирует весь трафик, который не совпал с правилами выше. До запуска BFE действуют отдельные загрузочные фильтры. Демон переподключается к BFE и восстанавливает удаленные или измененные правила в одной транзакции. При `firewall.interface = "auto"` физический WAN-интерфейс определяет IP Helper.

Доступ к каналу `\\.\pipe\throne-sentineld` получают LocalSystem и встроенная группа администраторов по защищенному DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`. Флаг `PIPE_REJECT_REMOTE_CLIENTS` отклоняет удаленные подключения. Для привилегированного действия трей запускает CLI с `--gui-auth`. CLI вызывает `ShellExecuteExW` с `runas` для запроса UAC, убирает префикс verbatim из пути к исполняемому файлу и экранирует аргументы для разбора через `CommandLineToArgvW`. После повышения прав CLI управляет защитой через именованный канал, а службами через SCM.

Установка, порядок фильтров и команды восстановления описаны в [руководстве для Windows](windows-wfp.ru.md).

## Управляющий Unix-сокет и порядок блокировок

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

Команды `update-throne` и `self-update` загружают архивы по HTTPS и требуют совпадения SHA-256 с дайджестом релиза GitHub или `SHA256SUMS.txt`. Команды ограничивают объем скачивания и распаковки, отклоняют выход за пределы каталога и символические ссылки. В Unix обновления готовятся в закрытом временном каталоге. В Windows проверяются пути и права доступа, а имена устройств и альтернативные потоки данных в ZIP отклоняются.

Во время `update-throne` на macOS:

1. Сохраняется состояние активной сессии (`was_running`, ID профиля, `tun`), а `001.throne-sentinel-fallback` остается включенным.
2. Текущий `Throne.app` переносится в `Throne.app.prev`, новый бандл распаковывается, с него снимается карантин, на `ThroneCore` выставляются права `4755 root:wheel`, и Throne запускается повторно.
3. До принятия обновления `evaluate_upgrade_contract` проверяет непустую версию, `capabilities.headless == true` (для LaunchDaemon), восстановление активного туннеля (`state == "running"` и `core == true`), `kill_switch == "armed"`, наличие PF-якоря `000.throne-guard.*` и живой egress (пропускается только в офлайне).
4. При отказе любой проверки за отведенный дедлайн `Throne.app.prev` возвращается на место и запускается автоматически.

Если `throne-sentinel` собран с фичей `--features packaged` (используется в Homebrew) или запущен из каталога пакетного менеджера (`/opt/homebrew/`, `/usr/local/Cellar/`, `/usr/bin/`), `self-update` не перезаписывает бинарники, а выводит команду обновления через пакетный менеджер.

В Windows `self-update` переименовывает установленные бинарники в `.prev.<PID>` перед заменой. Команда `update-throne` готовит и заменяет каталог Throne целиком. При ошибке замены или последующей проверки обе команды пытаются вернуть предыдущую установку.

## План развития

В `v1.0.0` планируется заменить локальный Battle-Card нативным окном на `gpui` и выпустить подписанные установщики.
