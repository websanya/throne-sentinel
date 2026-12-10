Name:           throne-sentinel
Version:        0.4.0
Release:        1%{?dist}
Summary:        Fail-closed fallback firewall guard and controller for Throne
License:        MIT
URL:            https://github.com/websanya/throne-sentinel

Requires:       nftables
Requires:       systemd
Recommends:     polkit
Recommends:     libnotify
Recommends:     gtk3
Recommends:     libayatana-appindicator-gtk3

%description
Throne Sentinel enforces a fail-closed nftables fallback guard
(table inet throne_sentinel), provides a diagnostic CLI, desktop tray,
and local web dashboard for Throne headless and GUI deployments.

%install
install -D -m 0755 %{_sourcedir}/throne-sentinel %{buildroot}%{_bindir}/throne-sentinel
install -D -m 0755 %{_sourcedir}/throne-sentineld %{buildroot}%{_bindir}/throne-sentineld
install -D -m 0755 %{_sourcedir}/throne-sentinel-tray %{buildroot}%{_bindir}/throne-sentinel-tray
install -D -m 0644 %{_sourcedir}/config.linux.toml %{buildroot}%{_sysconfdir}/throne-sentinel/config.toml
install -D -m 0644 %{_sourcedir}/throne-sentineld.service %{buildroot}%{_unitdir}/throne-sentineld.service
install -D -m 0644 %{_sourcedir}/io.github.websanya.throne-sentinel.policy %{buildroot}%{_datadir}/polkit-1/actions/io.github.websanya.throne-sentinel.policy
install -D -m 0644 %{_sourcedir}/throne-sentinel.desktop %{buildroot}%{_datadir}/applications/throne-sentinel.desktop

%post
mkdir -p /var/log/throne-sentinel
%systemd_post throne-sentineld.service

%preun
%systemd_preun throne-sentineld.service
if [ $1 -eq 0 ] && command -v nft >/dev/null 2>&1; then
  printf 'add table inet throne_sentinel\ndelete table inet throne_sentinel\n' | nft -f - 2>/dev/null || true
fi

%postun
%systemd_postun_with_restart throne-sentineld.service

%files
%license LICENSE
%doc README.md
%config(noreplace) %{_sysconfdir}/throne-sentinel/config.toml
%{_bindir}/throne-sentinel
%{_bindir}/throne-sentineld
%{_bindir}/throne-sentinel-tray
%{_unitdir}/throne-sentineld.service
%{_datadir}/polkit-1/actions/io.github.websanya.throne-sentinel.policy
%{_datadir}/applications/throne-sentinel.desktop
