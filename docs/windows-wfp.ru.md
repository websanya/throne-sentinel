# Защита через WFP и настройка служб Windows

[English](windows-wfp.md)

`throne-sentineld` использует Windows Filtering Platform (WFP). Если туннель Throne пропадает, фильтры блокируют исходящие соединения, которые могли бы уйти через физическую сеть.

## Как работает защита через WFP

Sentinel регистрирует отдельные провайдер и подслой WFP с именем Throne Sentinel. Постоянные фильтры работают на слоях `FWPM_LAYER_ALE_AUTH_CONNECT_V4` и `FWPM_LAYER_ALE_AUTH_CONNECT_V6`. Внутри подслоя срабатывает совпавший фильтр с наибольшим весом. Между подслоями `BLOCK` может перекрыть `PERMIT`. Например, брандмауэр Защитника Windows может заблокировать соединение, которое разрешил Sentinel. [Арбитраж фильтров WFP](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)

| Вес | Постоянное правило |
| --- | --- |
| 15 | Разрешить loopback, DHCP, multicast IGMP для IPv4, а также ICMPv6 для link-local адресов и link-local multicast. |
| 14 | Разрешить AppID исполняемых файлов по `throne.app_path`, доверенных `%ProgramFiles%\Throne Core\<hex8>\ThroneCore.exe` (`CoreElevation`) и, когда `throne.app_path` указывает на `%ProgramFiles%\Throne`, а `Throne.exe` там отсутствует, только `Throne.exe`, `ThroneCore.exe`, `Core.exe` и `core\ThroneCore.exe` в каталоге `%APPDATA%\Throne` или `%LOCALAPPDATA%\Programs\Throne` настроенного пользователя (резервный список с правом записи у пользователя исключает `sing-box.exe` и `xray.exe`; при его использовании Sentinel пишет одноразовое уведомление). |
| 13 | Разрешить активные адаптеры распознанных туннелей и адаптеры из `firewall.coexistence.allow_interfaces`. |
| 12 | Разрешить адреса назначения из `firewall.allow_cidrs`. |
| 10 | Блокировать TCP и UDP на удаленные порты 53 и 853, если включен `firewall.block_dns_leaks`. |
| 8 | Разрешить настроенные диапазоны локальной сети. |
| 2 | Блокировать соединения через выбранный WAN-адаптер. |
| 1 | Блокировать остальные соединения, даже если WAN-адаптер не найден. |

Правило с весом 10 действует и на DNS-запросы службы «DNS-клиент» (`Dnscache`) при Smart Multi-Homed Name Resolution. Разрешения с большим весом сохраняют приоритет. DNS over HTTPS на порту 443 обрабатывается остальными правилами. [Политика DNS-клиента Windows](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient#dns_smartmultihomednameresolution)

Пока активен резервный список из профиля пользователя с весом 14, любой процесс от настроенной учетной записи может положить в `%APPDATA%\Throne` или `%LOCALAPPDATA%\Programs\Throne` файл под любым из четырех разрешенных имен (`Throne.exe`, `ThroneCore.exe`, `Core.exe` или `core\ThroneCore.exe`) и получить это разрешение до установки Throne в `%ProgramFiles%\Throne`.

Отдельные фильтры `BOOTTIME` в универсальном подслое разрешают loopback с весом 15 и блокируют остальной трафик с весом 0. Когда запускается Base Filtering Engine (BFE), WFP переключается на фильтры `PERSISTENT`. При включенной защите демон проверяет правила каждые `poll_interval_secs` (по умолчанию каждые 3 секунды) и восстанавливает удаленные или измененные фильтры одной транзакцией WFP. [Работа WFP при загрузке](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation)

## Автоматический выбор WAN-адаптера

При `firewall.interface = "auto"` Sentinel ищет маршрут по умолчанию с наименьшей метрикой среди активных физических адаптеров IPv4 и IPv6. Loopback, туннели и виртуальные адаптеры Hyper-V, WSL, WireGuard и Tailscale исключаются. Если подходящего маршрута нет, Sentinel ищет активный физический адаптер Ethernet или Wi-Fi.

Если при выходе из сна или продлении аренды DHCP оба поиска возвращают пустой результат, демон сохраняет последний обнаруженный адаптер. Чтобы закрепить конкретный адаптер, укажите его псевдоним или имя, например `firewall.interface = "Ethernet 2"`.

## Совместная работа с брандмауэрами и туннелями

Брандмауэр Защитника Windows сохраняет свои правила. Команда `Get-NetAdapter` выводит псевдонимы адаптеров WireGuard, Tailscale, Hyper-V и WSL. Чтобы разрешить соединения Windows через нужный адаптер, добавьте его псевдоним в `firewall.coexistence.allow_interfaces`. Если VPN подключается к узлу или ретранслятору через физическую сеть, добавьте адрес назначения или диапазон в `firewall.allow_cidrs`.

Указывайте узкие диапазоны. Разрешения для адаптеров и CIDR действуют до блокировки DNS. Параметры `extra_rules_file` и `dynamic_rules_command` работают только на Unix. В Windows демон пропускает оба параметра и пишет предупреждение, если хотя бы один задан.

## Установка из ZIP

Скачайте архив Windows для x64 (`amd64`) или Arm64 из [релизов на GitHub](https://github.com/websanya/throne-sentinel/releases). Перед распаковкой сверьте SHA-256 архива с `SHA256SUMS.txt`. Исполняемые файлы без подписи, поэтому SmartScreen может показать предупреждение. [Проверка репутации SmartScreen](https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation)

Оставьте три исполняемых файла в одном каталоге. Откройте распакованный каталог в PowerShell с правами администратора и запустите установку.

```powershell
.\throne-sentinel.exe install
```

Чтобы также установить и запустить фоновую службу Throne, используйте `.\throne-sentinel.exe install --with-headless`. Только `install --with-headless` (но не `mode headless`) копирует рантайм по белому списку в каталог под правами администратора (исполняемые файлы, DLL, каталоги `core\`, `rule-sets\` и DLL плагинов Qt, без `config\`, `*.pdb` и установщиков) из `%APPDATA%\Throne`, `%LOCALAPPDATA%\Programs\Throne` или произвольного записываемого `throne.app_path` в `%ProgramFiles%\Throne`. Копирование идет атомарно через защищенный соседний каталог, команда печатает SHA-256 всех скопированных исполняемых файлов и DLL до размещения в `%ProgramFiles%\Throne` (без проверки по подписанному манифесту) и обновляет `throne.app_path` в системном `config.toml`, сохраняя профили в `%APPDATA%\Throne\config`.

Копирование из любого каталога, доступного пользователю на запись, требует подтверждения (интерактивного запроса `[y/N]`, если вызывающий процесс совпадает с `sentinel.user`, либо `--yes` для другой учетной записи и неинтерактивного запуска). Команда `mode headless` отказывается запускаться, если `throne.app_path` отсутствует или доступен пользователю на запись, поэтому сначала выполните `throne-sentinel install --with-headless`.

При первой установке в Session 0 (по SSH) явный `sentinel.user` из `--config` имеет приоритет. Иначе Sentinel проверяет окно интерактивного рабочего стола, затем единственного вошедшего пользователя с процессом `%SystemRoot%\explorer.exe` и наконец токен повышенного вызывающего процесса. Команда завершается с ошибкой, если вошло несколько пользователей интерактивного рабочего стола или доступен только `LocalSystem`.

Если Throne размещен за пределами `%ProgramFiles%\Throne`, `%APPDATA%\Throne` и `%LOCALAPPDATA%\Programs\Throne`, при первой установке измените копию `config.toml.example` из архива релиза (или `packaging/windows/config.windows.toml` при сборке из исходников) и передайте путь к ней через глобальный флаг `--config` перед `install`. При повторной установке правьте системный конфиг.

Установщик копирует файлы в `C:\Program Files\Throne Sentinel\bin\` и добавляет каталог в системный `PATH`. Запись `ThroneSentinelTray` в `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` запускает трей при входе в систему.

Системный конфиг хранится в `C:\ProgramData\Throne Sentinel\config.toml`, статус демона в `C:\ProgramData\Throne Sentinel\status.json`. При создании конфига установщик записывает учетную запись рабочего стола в `sentinel.user`. CLI и трей без прав администратора могут использовать переопределения из `%APPDATA%\Throne Sentinel\config.toml`. Служба читает системный конфиг.

Релиз собирает манифест Scoop для тех же архивов. Добавьте Scoop-bucket и установите портативные файлы:

```powershell
scoop bucket add websanya https://github.com/websanya/scoop-bucket
scoop install websanya/throne-sentinel
```

После установки выполните `throne-sentinel install` и `throne-sentinel verify` в PowerShell от имени администратора, чтобы зарегистрировать и запустить службы.

Обновление через Scoop заменяет только портативную папку, поэтому после него снова выполните `throne-sentinel install` и `throne-sentinel verify` от имени администратора для обновления копии службы в `C:\Program Files\Throne Sentinel\bin\`:

```powershell
scoop update throne-sentinel
```

Перед удалением через `scoop uninstall throne-sentinel` выполните `throne-sentinel uninstall` в PowerShell от имени администратора, чтобы чисто убрать службы, автозапуск и фильтры WFP.

Релиз также формирует манифесты WinGet `1.28.0` для портативных установок, но пакет в `microsoft/winget-pkgs` пока не опубликован.

## Службы, именованный канал и UAC

Служба `ThroneSentinel` запускает защиту и зависит от `BFE`. Дополнительная служба `ThroneHeadless` зависит от `ThroneSentinel` и `Tcpip`. Обертка для диспетчера служб Windows (SCM) запускает `Throne.exe --headless` внутри Job Object. При закрытии Job Object дочерние процессы завершаются.

Локальный канал управления называется `\\.\pipe\throne-sentineld`. Защищенный DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` дает доступ LocalSystem и встроенной группе администраторов. Флаг `PIPE_REJECT_REMOTE_CLIENTS` отклоняет удаленные подключения. Для действий с повышенными правами трей вызывает UAC через `ShellExecuteExW` с глаголом `runas`. Запускайте `install`, `verify` и `rollback` из терминала с правами администратора.

`ThroneHeadless` работает от `LocalSystem`. Служба проверяет, что непривилегированные учетные записи не могут менять исполняемые файлы Throne. При возврате через `throne-sentinel mode gui` Sentinel останавливает фоновую службу и при необходимости дает настроенной учетной записи доступ к общему каталогу `config` Throne. После запуска GUI Sentinel ждет до 12 секунд локальный API, восстанавливает `ThroneHeadless` при ошибке запуска и пишет некритичное уведомление, если GUI продолжает работать без локального API.

## Обновления

`self-update` и `update-throne` сверяют контрольные суммы релиза и проверяют пути и ACL каталога установки. `update-throne` готовит новый каталог рядом с текущим, переименовывает текущий каталог в резервную копию с суффиксом `.prev.<PID>` и ставит новый каталог на его место. Если запуск или проверка завершится ошибкой, команда пытается восстановить предыдущую установку. Когда `throne.app_path` указывает на `%ProgramFiles%\Throne`, `throne-sentinel update-throne` обновляет эту защищенную копию, а изменения, внесенные напрямую в `%APPDATA%\Throne`, не переносятся автоматически.

`self-update` переименовывает каждый установленный бинарник в `.prev.<PID>` и записывает замену с защищенной ACL. При ошибке замены или перезапуска служб команда пытается вернуть резервные копии. Каждое переименование атомарно. Обновление целиком занимает несколько операций с файлами.

`update-throne` проверяет наличие `Throne.exe` по пути `throne.app_path` перед скачиванием и распаковкой, поэтому установка только с GUI в профиле пользователя отклоняется заранее с подсказкой выполнить `install --with-headless`. После успешного обновления или самообновления резервные копии `.prev.<PID>` удаляются. Если Windows еще блокирует такой файл, он будет удален при следующей перезагрузке.

## Восстановление и удаление

Откройте PowerShell с правами администратора, чтобы посмотреть статус, проверить службы и канал управления, выгрузить активные фильтры WFP.

```powershell
throne-sentinel status
throne-sentinel verify
netsh wfp show filters
```

Найдите провайдер или подслой Throne Sentinel в выгрузке. `throne-sentineld --print-rules` выводит план фильтров по конфигу. В Windows `throne-sentineld.exe` работает под SCM с `--service`, использует `--run-throne-service` как внутренний режим SCM для `ThroneHeadless`, показывает план фильтров с `--print-rules` и требует `--foreground` для интерактивного запуска в консоли. При запуске без аргументов он выводит подсказку и завершается с кодом 0, не включая постоянные фильтры WFP, а при передаче `--config` без флага режима завершается с ошибкой и не запускает защиту. После выхода из режима `--foreground` постоянные фильтры WFP остаются включенными, пока не выполнена команда `throne-sentinel unlock-direct` или `throne-sentinel stop`.

- Выполните `throne-sentinel unlock-direct`, чтобы приостановить защиту и открыть прямой доступ. Если канал управления недоступен, команда остановит службы и сама очистит правила WFP.
- Выполните `throne-sentinel stop`, чтобы остановить установленные службы, перевести их в режим ручного запуска и снять защиту. Команда `throne-sentinel start` снова включает службы.
- Выполните `throne-sentinel rollback`, чтобы остановить службы и снять защиту, сохранив параметры запуска.

`throne-sentinel uninstall` снимает защиту и удаляет службы, установленные бинарники, запись в системном `PATH` и автозапуск трея. Удаляется только Sentinel, а Throne (включая копию в `%ProgramFiles%\Throne`, если она была создана) и `%APPDATA%\Throne\config` остаются нетронутыми. Windows может отложить удаление запущенных файлов до перезагрузки. Добавьте `--purge-config`, чтобы удалить `C:\ProgramData\Throne Sentinel\` вместе с конфигом и журналами.
