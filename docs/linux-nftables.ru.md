# Фаервол nftables и настройка systemd на Linux

На Linux `throne-sentineld` держит fail-closed страховку через отдельную таблицу `table inet throne_sentinel` с политикой `policy drop` в цепочке `output`. Чужие таблицы UFW, Docker, firewalld и самого Throne демон не трогает и не сбрасывает.

## Как работает table inet throne_sentinel

Netfilter прогоняет все базовые цепочки на хуке `output` по приоритету. Правило `drop` в любой таблице сразу отбрасывает пакет, а `accept` только завершает текущую цепочку и передает пакет дальше. Поэтому `throne-sentineld` держит свою таблицу изолированной и перезагружает ее одной атомарной транзакцией:

```nft
add table inet throne_sentinel
flush table inet throne_sentinel
table inet throne_sentinel {
    set sentinel_lan4 { ... }
    set sentinel_lan6 { ... }
    chain output {
        type filter hook output priority filter + 10; policy drop;
        ...
    }
}
```

Перед применением демон прогоняет синтаксис через `nft -c -f -`, а затем в одном пакете выполняет `add table`, `flush table` и загрузку правил. При первом запуске нет ошибки из-за отсутствующей таблицы, а при обновлении правил не возникает окна утечки.

Через `table inet throne_sentinel` проходят только пакеты, попавшие в явные исключения:

- Loopback (`oifname "lo"`), DHCPv4/DHCPv6, соседский обмен ICMPv6 (NDP/MLD) и IGMP.
- Трафик на loopback после DNAT-перенаправления (`ct status dnat ip daddr 127.0.0.0/8` и `ct status dnat ip6 daddr ::1`, комментарии `sentinel-local-redirect4` и `sentinel-local-redirect6`) принимается сразу после `oifname "lo"`. Throne и `sing-box` в режиме `auto_redirect` переписывают адрес назначения на loopback в хуке `nat` output до срабатывания `table inet throne_sentinel`, пока `oifname` остается физическим WAN-интерфейсом. Если `sing-box` остановится, эти пакеты не уйдут через физический интерфейс.
- Активные TUN-интерфейсы VPN (`tun*`, `utun*`, `throne*`, `nekoray*`, `singbox*`), которые ядро удаляет сразу после падения или остановки Throne.
- Пакеты UDP, ICMP и DNS после DNAT с входной меткой `sing-box` `auto_redirect` (`meta mark 0x00002023`, комментарий `sentinel-singbox-preroute`) пропускаются в `chain output` (где `oifname` еще равен исходному WAN-интерфейсу до перемаршрутизации), а парная цепочка `chain postrouting` (`type filter hook postrouting priority filter + 10; policy accept;`) разрешает `0x00002023` только при реальном выходном `oifname` из белого списка (`lo`, активные TUN-префиксы `tun*`, `utun*`, `throne*`, `nekoray*`, `singbox*` и интерфейсы сосуществования) и отбрасывает все остальное (`sentinel-drop-orphan-singbox`). Такая схема сохраняет рабочий ICMP/QUIC/DNS через VPN без `fib daddr oifname` (не поддерживается в `inet` output на ядре `7.0.0` в Ubuntu 26.04) и блокирует утечки `0x00002023` на любых физических интерфейсах сразу после исчезновения `throne-tun`.
- Исходящие сокеты самого прокси с ненулевой меткой ядра, кроме входной метки `sing-box` `auto_redirect` (`meta mark != 0 meta mark != 0x00002023`). Выставить `SO_MARK` на Linux может только процесс с `CAP_NET_ADMIN` (или `CAP_NET_RAW` начиная с Linux 5.17), а исключение `0x00002023` не дает осиротевшей таблице `table inet sing-box` пропустить UDP/ICMP на физический WAN после `SIGKILL` процесса `ThroneCore`.
- Интерфейсы сосуществования (`firewall.coexistence.allow_interfaces`), статические правила из `extra_rules_file` и вывод `dynamic_rules_command`.
- Явно разрешенные подсети из `firewall.allow_cidrs`.
- Локальные подсети (`@sentinel_lan4` и `@sentinel_lan6`) после опциональной блокировки открытого DNS на портах `53` и `853`.

Все остальные исходящие пакеты попадают под `policy drop`. Если Throne упал или потерял TUN, обычный трафик приложений не уйдет напрямую через физический WAN-интерфейс.

## Автодетект WAN-интерфейса

По умолчанию на Linux задано `firewall.interface = "auto"`. Демон читает `ip -4 route show default` и `ip -6 route show default`, выбирает физический интерфейс с минимальной метрикой и отфильтровывает виртуальные и контейнерные префиксы (`lo`, `tun*`, `wg*`, `tailscale*`, `docker*`, `br-*`, `veth*`, `virbr*`, `podman*`, `throne*`, `nekoray*`, `singbox*`). Если VPN-клиент подменил основной default-маршрут на `tun0`, срабатывает запасной разбор `ip -o link show up` с приоритетом `state UP`.

Во время короткого обновления DHCP или выхода из сна демон сохраняет последний рабочий WAN-интерфейс и не сбрасывает защиту.

## Совместимость с Docker, UFW, firewalld, WireGuard и Tailscale

- Форвардинг контейнеров Docker идет через `hook forward` и `nat`, не пересекаясь с цепочкой `output`. Трафик с хоста в RFC1918-сети контейнеров проходит через `@sentinel_lan4`, а нестандартные мосты можно добавить в `firewall.coexistence.allow_interfaces`.
- UFW и firewalld работают в своих таблицах (`inet filter`, `ip filter`, `inet firewalld`). `throne-sentineld` создает, очищает и удаляет только `inet throne_sentinel`.
- WireGuard (`wg0`) и Tailscale (`tailscale0`) работают параллельно с Throne, если добавить их интерфейсы в `firewall.coexistence.allow_interfaces`.

Файлы `extra_rules_file` и скрипты `dynamic_rules_command` должны быть обычными файлами во владении `root` (`uid=0`), не симлинками и без прав записи для группы и остальных (включая родительский каталог). Динамические хуки обрываются через 3 секунды и ограничены 64 КиБ вывода. Если правила сосуществования не проходят `nft -c -f -`, демон пишет ошибку в журнал и загружает базовую fail-closed таблицу без них.

## Установка на Debian/Ubuntu (.deb) и из архива

Из `.deb`-пакета GitHub Releases (собран с `--features packaged`):

```bash
sudo apt install ./throne-sentinel_<version>_amd64.deb
sudoedit /etc/throne-sentinel/config.toml
sudo systemctl enable --now throne-sentineld.service
throne-sentinel verify
```

Скрипт `postinst` намеренно не включает `throne-sentineld.service` сразу при установке пакета, чтобы обновление или установка по SSH не отрезали доступ до проверки `/etc/throne-sentinel/config.toml` и поля `sentinel.user`. При удалении пакета сервис останавливается, а `table inet throne_sentinel` удаляется.

Из standalone-архива (`.zip` или `.tar.gz`):

```bash
sudo ./throne-sentinel install
# Или сразу с управлением Throne headless через systemd:
sudo ./throne-sentinel install --with-headless
```

Команда `install` копирует бинарники в `/usr/local/lib/throne-sentinel/bin/`, ставит `/etc/systemd/system/throne-sentineld.service` и политику Polkit `/usr/share/polkit-1/actions/io.github.websanya.throne-sentinel.policy`, запускает демон и выполняет `verify`.

## Изоляция сервисов, Linux GUI и Polkit

`throne-sentineld.service` запускается `Before=network-pre.target` с флагами `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`, `LogsDirectory=throne-sentinel` и `CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE`.

При установке с `--with-headless` юнит `throne-headless.service` запускает `Throne --headless` от пользователя `sentinel.user` без переопределений `AmbientCapabilities=` и `CapabilityBoundingSet=`. Ядро Linux сбрасывает ambient capabilities при запуске `setuid`-файла, а ограниченный `CapabilityBoundingSet=` отбирает у `ThroneCore` (`04755 root:root`, как в штатном `.deb` Throne) права, нужные для проверки родительского процесса, TUN и таблицы kill switch с флагом `flags owner` (`table inet throne-guard-<pid>`).

Команды `sudo throne-sentinel install --with-headless` и `update-throne` проверяют, что `Throne`, `ThroneCore` и все родительские каталоги до `/` уже принадлежат `root` и не открыты на запись для группы и остальных (например, `/opt/Throne`). Пользовательские бинарники отклоняются до выставления прав `0755` на `Throne` и `04755` на `ThroneCore`. Поскольку `04755` (как и в upstream-пакете) дает локальным процессам вызов `ThroneCore` с правами `root`, держите `/opt/Throne` строго под управлением `root`. В режиме `mode gui` запускается `Throne -appdata`, поэтому настройки GUI остаются в `~/.config/Throne`, а не в принадлежащем `root` каталоге `/opt/Throne/config`.

Кнопки в трее (`bypass`, `direct`, `lock`, `mode`, `stop`, `start`) запрашивают права через `/usr/bin/pkexec` по установленной политике Polkit. На серверах без Polkit те же команды выполняются через `sudo`.

Ограничения на Linux-десктопах и в сети, о которых стоит знать заранее:

- В чистом GNOME значки AppIndicator скрыты, пока не включено расширение `gnome-shell-extension-appindicator`. Конфигурация проверена вживую на Ubuntu 26.04.1 LTS (GNOME 50 Wayland) с включенным `ubuntu-appindicators`. В KDE Plasma, XFCE, Cinnamon и MATE иконка трея работает сразу при наличии `libayatana-appindicator3-1` (стоит в `Recommends` у `.deb`).
- Распаковка отдельного upstream-архива `Throne-*-linux-amd64.zip` на минимальных Ubuntu/Debian-десктопах требует `libopengl0` (`libOpenGL.so.0`). Пакет `.deb` самого Throne ставит эту библиотеку автоматически, а `throne-sentinel install --with-headless` проверяет зависимости через `ldd` заранее, до изменения юнитов systemd.
- В минимальных оконных менеджерах (Sway, i3, Hyprland) для кнопок с `--gui-auth` в трее нужен запущенный Polkit-агент; без него `pkexec` вернет ошибку отсутствия агента, а привилегированные команды нужно запускать через `sudo` в терминале.
- В чистых сессиях Wayland без XWayland для кнопки копирования диагностики в буфер установите `wl-clipboard` (`wl-copy`).
- Netfilter прогоняет все базовые цепочки хука `output` независимо от `accept` в чужой таблице, поэтому Throne должен работать в TUN-режиме (трафик через `tun*`/`throne*`/`singbox*` и исходящие сокеты прокси с `SO_MARK != 0`). В режиме одного системного прокси без TUN понадобятся `allow_cidrs`, `coexistence` или `bypass`.
- Если системный `nftables.service` выполняет `flush ruleset` уже после старта `throne-sentineld.service` при загрузке, демон восстанавливает `table inet throne_sentinel` на следующем тике сверки (`poll_interval_secs`, по умолчанию 3 секунды).

## Диагностика, аварийный сброс и удаление

Проверить текущие правила без изменений:

```bash
sudo nft list table inet throne_sentinel
throne-sentinel status
```

Аварийный выход в прямой интернет (работает даже при остановленном `throne-sentineld`):

```bash
sudo throne-sentinel unlock-direct
```

Полное удаление юнитов systemd, политики Polkit, бинарников и таблицы `inet throne_sentinel`:

```bash
sudo throne-sentinel uninstall
# С флагом --purge-config также удалятся /etc/throne-sentinel и /var/log/throne-sentinel
```
