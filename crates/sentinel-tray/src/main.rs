mod dashboard;
mod icons;
mod state;

use anyhow::Result;
use clap::Parser;
use muda::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use rand::RngCore;
use sentinel_api::ThroneClient;
use sentinel_core::{APP_VERSION, SentinelConfig};
use state::{
    AppSnapshot, HealthState, SharedSnapshot, build_diagnostics_text, copy_to_clipboard,
    lock_snapshot, notify_os, refresh_state, run_cli_privileged, set_explicit_config_path,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tao::event::Event;
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

#[cfg(target_os = "macos")]
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};

#[derive(Debug, Parser)]
#[command(name = "throne-sentinel-tray", version = APP_VERSION, about = "Native menu-bar controller and Battle-Card UI for Throne Sentinel")]
struct Args {
    /// Path to config.toml
    #[arg(short, long)]
    config: Option<PathBuf>,
}

#[derive(Debug, Clone)]
enum UserEvent {
    StateUpdated,
    MenuAction(MenuId),
}

#[derive(Debug, Clone)]
enum ActionKind {
    ConnectProfile(i64),
    Reconnect,
    Best,
    Disconnect,
    CheckEgress,
    TestLatencies,
    DeepTest,
    OpenDashboard,
    CopyDiag,
    CheckUpdates,
    InstallThroneUpdate,
    InstallSentinelUpdate,
    OpenReleaseUrl(String),
    Bypass(u64),
    Lock,
    UnlockDirect,
    SwitchToGui,
    SwitchToHeadless,
    StopDaemons,
    StartDaemons,
    RestartThrone,
    Quit,
}

fn random_token() -> String {
    let mut buf = [0u8; 16];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Deterministic fingerprint of everything displayed in the menu.
/// Prevents needless `tray.set_menu()` swaps on unchanged background ticks (eliminating
/// macOS AppKit `NSMenu` flicker and `muda` use-after-free while the menu is open).
fn menu_fingerprint(snap: &AppSnapshot, dashboard_ready: bool) -> String {
    let mut parts = Vec::new();
    parts.push(dashboard_ready.to_string());
    if let Some(st) = &snap.throne {
        parts.push(format!(
            "t:{}:{}:{}:{}:{:?}:{}",
            st.version,
            st.capabilities.headless,
            st.state,
            st.tun,
            st.profile.as_ref().map(|p| (p.id, &p.name)),
            st.kill_switch
        ));
    } else {
        parts.push("t:down".to_string());
    }
    if let Some(eg) = &snap.egress {
        parts.push(format!(
            "e:{}:{}:{:?}:{:?}",
            eg.ok, eg.offline, eg.ip, eg.loc
        ));
    }
    if let Some(ds) = &snap.daemon {
        // Bucket remaining bypass seconds to whole minutes so menu only updates once/min
        let bypass_min = ds.bypass_remaining_secs().map(|s| (s + 59) / 60);
        parts.push(format!(
            "d:{}:{:?}:{:?}:{}:{:?}",
            ds.fallback_active, ds.native_guard, ds.active_interface, ds.paused_direct, bypass_min
        ));
    } else {
        parts.push("d:none".to_string());
    }
    if let Some(u) = &snap.throne_update {
        parts.push(format!("tu:{}:{}", u.update_available, u.latest_version));
    }
    if let Some(u) = &snap.sentinel_update {
        parts.push(format!("su:{}:{}", u.update_available, u.latest_version));
    }
    for p in &snap.profiles {
        parts.push(format!(
            "p:{}:{}:{}:{}:{}",
            p.id, p.name, p.kind, p.running, p.latency_ms
        ));
    }
    parts.join("|")
}

#[cfg(target_os = "macos")]
const AUTH_LABEL: &str = "Touch ID";
#[cfg(not(target_os = "macos"))]
const AUTH_LABEL: &str = "Admin";

#[cfg(target_os = "macos")]
const DESKTOP_APP_LABEL: &str = "desktop Throne.app";
#[cfg(not(target_os = "macos"))]
const DESKTOP_APP_LABEL: &str = "desktop Throne GUI";

fn backend_short_label(backend: &str) -> &'static str {
    if backend.contains("nftables") {
        "nftables"
    } else if backend.contains("wfp") {
        "WFP"
    } else {
        "PF"
    }
}

fn build_menu(
    snap: &AppSnapshot,
    dashboard_url: Option<&str>,
) -> (Menu, HashMap<MenuId, ActionKind>) {
    let menu = Menu::new();
    let mut actions = HashMap::new();

    // Header status lines
    let throne_line = if let Some(st) = &snap.throne {
        let p = st
            .profile
            .as_ref()
            .map(|p| p.display_name())
            .unwrap_or_else(|| "Disconnected".to_string());
        format!("Throne v{} · {} ({})", st.version, p, st.state)
    } else {
        "Throne: Unreachable".to_string()
    };
    let _ = menu.append(&MenuItem::new(throne_line, false, None));

    let egress_line = match &snap.egress {
        Some(eg) if eg.ok => format!(
            "Egress: {} ({}, {}ms)",
            eg.ip.as_deref().unwrap_or("-"),
            eg.loc.as_deref().unwrap_or("-"),
            eg.latency_ms.unwrap_or(0)
        ),
        Some(eg) if eg.offline => "Egress: Network Offline".to_string(),
        Some(_) => "Egress: Probe Failed (check VPN)".to_string(),
        None => "Egress: Checking...".to_string(),
    };
    let _ = menu.append(&MenuItem::new(egress_line, false, None));

    let daemon_running = snap.daemon.is_some();
    let guard_line = match &snap.daemon {
        Some(ds) => {
            if ds.paused_direct {
                "Guard: DIRECT MODE (paused until Lock)".to_string()
            } else if let Some(rem) = ds.bypass_remaining_secs() {
                let mins = (rem + 59) / 60;
                format!("Guard: DIRECT BYPASS ({mins}m left)")
            } else if ds.fallback_active {
                let wan = ds
                    .active_interface
                    .as_deref()
                    .map(|i| format!(" · {i}"))
                    .unwrap_or_default();
                let fw_label = backend_short_label(&ds.backend);
                format!(
                    "Guard: Fail-Closed Armed ({}{wan})",
                    if ds.native_guard == Some(true) {
                        format!("{fw_label} + Native")
                    } else {
                        format!("{fw_label} Fallback")
                    }
                )
            } else {
                "Guard: Disarmed".to_string()
            }
        }
        None => "Guard: Daemon not installed (CLI: install)".to_string(),
    };
    let _ = menu.append(&MenuItem::new(guard_line, false, None));

    // Top-level 1-click install badge if an update is available
    if let Some(u) = &snap.throne_update {
        if u.update_available {
            let item = MenuItem::new(
                format!(
                    "Install Throne Update ({} -> {}) [{AUTH_LABEL}]",
                    u.current_version, u.latest_version
                ),
                true,
                None,
            );
            actions.insert(item.id().clone(), ActionKind::InstallThroneUpdate);
            let _ = menu.append(&item);
        }
    }
    if let Some(u) = &snap.sentinel_update {
        if u.update_available {
            let item = MenuItem::new(
                format!(
                    "Install Sentinel Update (v{} -> v{})",
                    u.current_version, u.latest_version
                ),
                true,
                None,
            );
            actions.insert(item.id().clone(), ActionKind::InstallSentinelUpdate);
            let _ = menu.append(&item);
        }
    }

    let _ = menu.append(&PredefinedMenuItem::separator());

    // List all Throne profiles generically; show [type] when names repeat across protocols
    let mut name_counts: HashMap<String, usize> = HashMap::new();
    for p in &snap.profiles {
        *name_counts.entry(p.display_name()).or_insert(0) += 1;
    }

    let max_inline = 12usize;
    let (inline_profiles, overflow_profiles) = if snap.profiles.len() > max_inline {
        snap.profiles.split_at(max_inline)
    } else {
        (snap.profiles.as_slice(), &[][..])
    };

    let format_profile_label = |p: &sentinel_api::ThroneProfile| -> String {
        let dot = if p.running { "● " } else { "   " };
        let name = p.display_name();
        let kind_suffix = if name_counts.get(&name).copied().unwrap_or(0) > 1 {
            format!(" [{}]", p.kind)
        } else {
            String::new()
        };
        let ping = if p.latency_ms > 0 {
            format!(" ({}ms)", p.latency_ms)
        } else {
            String::new()
        };
        format!("{dot}{name}{kind_suffix}{ping}")
    };

    for p in inline_profiles {
        let item = MenuItem::new(format_profile_label(p), true, None);
        actions.insert(item.id().clone(), ActionKind::ConnectProfile(p.id));
        let _ = menu.append(&item);
    }

    if !overflow_profiles.is_empty() {
        let sub = Submenu::new("More Profiles", true);
        for p in overflow_profiles {
            let item = MenuItem::new(format_profile_label(p), true, None);
            actions.insert(item.id().clone(), ActionKind::ConnectProfile(p.id));
            let _ = sub.append(&item);
        }
        let _ = menu.append(&sub);
    }

    let _ = menu.append(&PredefinedMenuItem::separator());

    // Quick VPN controls
    let reconnect = MenuItem::new("Reconnect", true, None);
    actions.insert(reconnect.id().clone(), ActionKind::Reconnect);
    let _ = menu.append(&reconnect);

    let best = MenuItem::new("Connect Best (Lowest Ping)", true, None);
    actions.insert(best.id().clone(), ActionKind::Best);
    let _ = menu.append(&best);

    let check_egress = MenuItem::new("Check Egress Now", true, None);
    actions.insert(check_egress.id().clone(), ActionKind::CheckEgress);
    let _ = menu.append(&check_egress);

    let test_lat = MenuItem::new("Test Profile Latencies", true, None);
    actions.insert(test_lat.id().clone(), ActionKind::TestLatencies);
    let _ = menu.append(&test_lat);

    let deep_test = MenuItem::new("Deep Test (Anti-TSPU Speed)", true, None);
    actions.insert(deep_test.id().clone(), ActionKind::DeepTest);
    let _ = menu.append(&deep_test);

    let disconnect = MenuItem::new("Disconnect", true, None);
    actions.insert(disconnect.id().clone(), ActionKind::Disconnect);
    let _ = menu.append(&disconnect);

    let _ = menu.append(&PredefinedMenuItem::separator());

    // Battle-Card & Diagnostics & Updates
    let open_dash = MenuItem::new("Open Battle-Card Dashboard", dashboard_url.is_some(), None);
    actions.insert(open_dash.id().clone(), ActionKind::OpenDashboard);
    let _ = menu.append(&open_dash);

    let copy_diag = MenuItem::new("Copy Diagnostics", true, None);
    actions.insert(copy_diag.id().clone(), ActionKind::CopyDiag);
    let _ = menu.append(&copy_diag);

    let upd_sub = Submenu::new("Updates (Throne & Sentinel)", true);
    let check_upd = MenuItem::new("Check Updates Now", true, None);
    actions.insert(check_upd.id().clone(), ActionKind::CheckUpdates);
    let _ = upd_sub.append(&check_upd);

    let (throne_upd_label, throne_upd_enabled) = match &snap.throne_update {
        Some(u) if u.update_available => (
            format!(
                "Install Throne {} -> {} [{AUTH_LABEL}]",
                u.current_version, u.latest_version
            ),
            true,
        ),
        Some(u) => (
            format!("Throne is up to date ({})", u.current_version),
            false,
        ),
        None => (format!("Install Throne Update [{AUTH_LABEL}]"), true),
    };
    let inst_throne = MenuItem::new(throne_upd_label, throne_upd_enabled, None);
    actions.insert(inst_throne.id().clone(), ActionKind::InstallThroneUpdate);
    let _ = upd_sub.append(&inst_throne);

    let (sent_upd_label, sent_upd_enabled) = match &snap.sentinel_update {
        Some(u) if u.update_available => (
            format!(
                "Install Sentinel v{} -> v{}",
                u.current_version, u.latest_version
            ),
            true,
        ),
        Some(u) => (
            format!("Sentinel is up to date (v{})", u.current_version),
            false,
        ),
        None => ("Install Sentinel Update".to_string(), true),
    };
    let inst_sent = MenuItem::new(sent_upd_label, sent_upd_enabled, None);
    actions.insert(inst_sent.id().clone(), ActionKind::InstallSentinelUpdate);
    let _ = upd_sub.append(&inst_sent);

    if let Some(u) = &snap.throne_update {
        let _ = upd_sub.append(&PredefinedMenuItem::separator());
        let rel = MenuItem::new("Open Throne Release Notes", true, None);
        actions.insert(
            rel.id().clone(),
            ActionKind::OpenReleaseUrl(u.release_url.clone()),
        );
        let _ = upd_sub.append(&rel);
    }
    let _ = menu.append(&upd_sub);

    let _ = menu.append(&PredefinedMenuItem::separator());

    // Privileged Guard Controls (Touch ID / Polkit / Admin)
    let bypass_label = if daemon_running {
        format!("Temporary DIRECT Bypass ({AUTH_LABEL})")
    } else {
        "Temporary Bypass (install daemon first)".to_string()
    };
    let bypass_sub = Submenu::new(bypass_label, daemon_running);
    for mins in [2u64, 5, 15] {
        let item = MenuItem::new(
            format!("Allow DIRECT traffic for {mins} min"),
            daemon_running,
            None,
        );
        actions.insert(item.id().clone(), ActionKind::Bypass(mins));
        let _ = bypass_sub.append(&item);
    }
    let _ = menu.append(&bypass_sub);

    let lock = MenuItem::new(
        format!("Lock & Resume VPN ({AUTH_LABEL})"),
        daemon_running,
        None,
    );
    actions.insert(lock.id().clone(), ActionKind::Lock);
    let _ = menu.append(&lock);

    let restart_throne = MenuItem::new(
        format!("Restart Throne Headless ({AUTH_LABEL})"),
        daemon_running,
        None,
    );
    actions.insert(restart_throne.id().clone(), ActionKind::RestartThrone);
    let _ = menu.append(&restart_throne);

    let is_headless = snap
        .throne
        .as_ref()
        .map(|t| t.capabilities.headless)
        .unwrap_or(false);
    if is_headless {
        let to_gui = MenuItem::new(format!("Switch to Throne GUI [{AUTH_LABEL}]"), true, None);
        actions.insert(to_gui.id().clone(), ActionKind::SwitchToGui);
        let _ = menu.append(&to_gui);
    } else {
        let to_headless = MenuItem::new(
            format!("Switch to Throne Headless [{AUTH_LABEL}]"),
            true,
            None,
        );
        actions.insert(to_headless.id().clone(), ActionKind::SwitchToHeadless);
        let _ = menu.append(&to_headless);
    }

    // Always-enabled DIRECT / emergency escape hatch (works with or without sentineld)
    let unlock_direct = MenuItem::new(
        format!("Disable VPN & Guard (Live in DIRECT) [{AUTH_LABEL}]"),
        true,
        None,
    );
    actions.insert(unlock_direct.id().clone(), ActionKind::UnlockDirect);
    let _ = menu.append(&unlock_direct);

    if daemon_running {
        let stop_all = MenuItem::new(
            format!("Unload All Daemons (Stop Completely) [{AUTH_LABEL}]"),
            true,
            None,
        );
        actions.insert(stop_all.id().clone(), ActionKind::StopDaemons);
        let _ = menu.append(&stop_all);
    } else {
        let start_all = MenuItem::new(
            format!("Start Daemons (Guard + Headless) [{AUTH_LABEL}]"),
            true,
            None,
        );
        actions.insert(start_all.id().clone(), ActionKind::StartDaemons);
        let _ = menu.append(&start_all);
    }

    let _ = menu.append(&PredefinedMenuItem::separator());

    let quit = MenuItem::new("Quit Throne Sentinel", true, None);
    actions.insert(quit.id().clone(), ActionKind::Quit);
    let _ = menu.append(&quit);

    (menu, actions)
}

fn cached_icon(cache: &HashMap<HealthState, Icon>, state: HealthState) -> Icon {
    cache
        .get(&state)
        .cloned()
        .unwrap_or_else(|| icons::shield_icon(state))
}

fn main() -> Result<()> {
    let args = Args::parse();
    if let Some(ref cfg_path) = args.config {
        set_explicit_config_path(cfg_path.clone());
    }
    let cfg = SentinelConfig::load(args.config.as_deref())?;

    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    #[cfg(target_os = "macos")]
    event_loop.set_activation_policy(ActivationPolicy::Accessory);

    let proxy = event_loop.create_proxy();
    let shared: SharedSnapshot = Arc::new(Mutex::new(AppSnapshot::default()));

    // Pre-build all 4 RGBA icons once so we never re-encode icons on background ticks
    let mut icon_cache: HashMap<HealthState, Icon> = HashMap::new();
    for st in [
        HealthState::Green,
        HealthState::Orange,
        HealthState::Red,
        HealthState::Gray,
    ] {
        icon_cache.insert(st, icons::shield_icon(st));
    }

    // Start embedded localhost Battle-Card Web UI
    let token = random_token();
    let proxy_dash = proxy.clone();
    let dashboard_url =
        dashboard::start_dashboard_server(cfg.clone(), Arc::clone(&shared), token, move || {
            let _ = proxy_dash.send_event(UserEvent::StateUpdated);
        });
    if let Some(ref url) = dashboard_url {
        let base = url.split("/#").next().unwrap_or("http://127.0.0.1");
        eprintln!("[tray] Battle-Card dashboard listening at {base}/ (session token redacted)");
    }

    // Forward muda menu clicks into tao event loop
    let proxy_menu = proxy.clone();
    MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
        let _ = proxy_menu.send_event(UserEvent::MenuAction(ev.id));
    }));

    // Initial menu + tray icon
    let (init_menu, mut action_map, mut last_fp) = {
        let snap = lock_snapshot(&shared).clone();
        let fp = menu_fingerprint(&snap, dashboard_url.is_some());
        let (m, map) = build_menu(&snap, dashboard_url.as_deref());
        (m, map, fp)
    };
    let mut last_health = HealthState::Gray;
    let mut last_title = " ...".to_string();

    let mut tray_icon: Option<TrayIcon> = Some(
        TrayIconBuilder::new()
            .with_menu(Box::new(init_menu))
            .with_tooltip("Throne Sentinel")
            .with_icon(cached_icon(&icon_cache, HealthState::Gray))
            .with_title(" ...")
            .build()?,
    );

    // Background polling thread (8s status, 30s egress, 6h updates)
    {
        let cfg_bg = cfg.clone();
        let shared_bg = Arc::clone(&shared);
        let proxy_bg = proxy.clone();
        thread::spawn(move || {
            refresh_state(&cfg_bg, &shared_bg, true, true);
            let _ = proxy_bg.send_event(UserEvent::StateUpdated);

            let mut last_egress = Instant::now();
            let mut last_updates = Instant::now();
            loop {
                thread::sleep(Duration::from_secs(8));
                let do_egress = last_egress.elapsed() >= Duration::from_secs(30);
                let do_updates = last_updates.elapsed() >= Duration::from_secs(6 * 3600);
                if do_egress {
                    last_egress = Instant::now();
                }
                if do_updates {
                    last_updates = Instant::now();
                }
                refresh_state(&cfg_bg, &shared_bg, do_egress, do_updates);
                let _ = proxy_bg.send_event(UserEvent::StateUpdated);
            }
        });
    }

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::UserEvent(UserEvent::StateUpdated) => {
                if let Some(ref tray) = tray_icon {
                    let snap = lock_snapshot(&shared).clone();
                    if snap.health != last_health {
                        let _ = tray.set_icon(Some(cached_icon(&icon_cache, snap.health)));
                        last_health = snap.health;
                    }
                    if snap.menu_title != last_title {
                        tray.set_title(Some(&snap.menu_title));
                        last_title = snap.menu_title.clone();
                    }
                    let fp = menu_fingerprint(&snap, dashboard_url.is_some());
                    if fp != last_fp {
                        let (new_menu, new_map) = build_menu(&snap, dashboard_url.as_deref());
                        tray.set_menu(Some(Box::new(new_menu)));
                        action_map = new_map;
                        last_fp = fp;
                    }
                }
            }
            Event::UserEvent(UserEvent::MenuAction(id)) => {
                let Some(act) = action_map.get(&id).cloned() else {
                    return;
                };
                match act {
                    ActionKind::Quit => {
                        tray_icon.take();
                        *control_flow = ControlFlow::Exit;
                    }
                    ActionKind::OpenDashboard => {
                        if let Some(ref url) = dashboard_url {
                            let _ = open::that_detached(url);
                        }
                    }
                    ActionKind::OpenReleaseUrl(url) => {
                        let _ = open::that_detached(url);
                    }
                    other => {
                        let cfg_w = cfg.clone();
                        let shared_w = Arc::clone(&shared);
                        let proxy_w = proxy.clone();
                        thread::spawn(move || {
                            match other {
                                ActionKind::ConnectProfile(pid) => {
                                    let _ = ThroneClient::from_config(&cfg_w)
                                        .and_then(|c| c.connect_profile(pid, false));
                                    refresh_state(&cfg_w, &shared_w, true, false);
                                }
                                ActionKind::Reconnect => {
                                    let _ = ThroneClient::from_config(&cfg_w)
                                        .and_then(|c| c.connect_last(true));
                                    refresh_state(&cfg_w, &shared_w, true, false);
                                }
                                ActionKind::Best => {
                                    let grp = cfg_w.throne.default_group;
                                    let _ = ThroneClient::from_config(&cfg_w)
                                        .and_then(|c| c.connect_best(Some(grp), 60));
                                    refresh_state(&cfg_w, &shared_w, true, false);
                                }
                                ActionKind::Disconnect => {
                                    let _ = ThroneClient::from_config(&cfg_w)
                                        .and_then(|c| c.disconnect());
                                    refresh_state(&cfg_w, &shared_w, false, false);
                                }
                                ActionKind::CheckEgress => {
                                    refresh_state(&cfg_w, &shared_w, true, false);
                                }
                                ActionKind::TestLatencies => {
                                    let grp = cfg_w.throne.default_group;
                                    let _ = ThroneClient::from_config(&cfg_w)
                                        .and_then(|c| c.test_latency(grp));
                                    refresh_state(&cfg_w, &shared_w, false, false);
                                }
                                ActionKind::DeepTest => {
                                    let grp = cfg_w.throne.default_group;
                                    notify_os(
                                        "Throne Sentinel",
                                        "Running non-disruptive Anti-TSPU Deep Test (latency + IP + speed)...",
                                    );
                                    if let Ok(c) = ThroneClient::from_config(&cfg_w) {
                                        let _ = c.test_kind("latency", Some(grp), None, 60);
                                        let _ = c.test_kind("ip", Some(grp), None, 90);
                                        let reachable: Vec<i64> = c
                                            .profiles()
                                            .unwrap_or_default()
                                            .into_iter()
                                            .filter(|p| p.group == grp && p.latency_ms > 0)
                                            .map(|p| p.id)
                                            .collect();
                                        if !reachable.is_empty() {
                                            let _ = c.test_kind("speed", None, Some(&reachable), 240);
                                        }
                                    }
                                    refresh_state(&cfg_w, &shared_w, false, false);
                                    notify_os(
                                        "Deep Test Complete",
                                        "Open Battle-Card Dashboard to inspect speeds and Fake-Green warnings.",
                                    );
                                }
                                ActionKind::CopyDiag => {
                                    let snap = lock_snapshot(&shared_w).clone();
                                    let text = build_diagnostics_text(&cfg_w, &snap);
                                    if copy_to_clipboard(&text).is_ok() {
                                        notify_os("Throne Sentinel", "Diagnostics copied to clipboard");
                                    } else {
                                        notify_os(
                                            "Throne Sentinel",
                                            "Clipboard unavailable (use `throne-sentinel diag`)",
                                        );
                                    }
                                }
                                ActionKind::CheckUpdates => {
                                    refresh_state(&cfg_w, &shared_w, false, true);
                                    let snap = lock_snapshot(&shared_w).clone();
                                    if let Some(u) = &snap.throne_update {
                                        if u.update_available {
                                            notify_os(
                                                "Throne Update Available",
                                                &format!(
                                                    "Throne {} -> {} is ready to install from the menu bar.",
                                                    u.current_version, u.latest_version
                                                ),
                                            );
                                        }
                                    }
                                }
                                ActionKind::InstallThroneUpdate => {
                                    notify_os(
                                        "Throne Sentinel",
                                        &format!(
                                            "Confirm {AUTH_LABEL} / password to upgrade Throne..."
                                        ),
                                    );
                                    match run_cli_privileged(&["update-throne", "--yes", "--gui-auth"]) {
                                        Ok(m) => {
                                            refresh_state(&cfg_w, &shared_w, true, true);
                                            let msg = m
                                                .lines()
                                                .last()
                                                .unwrap_or("Throne updated successfully");
                                            notify_os("Throne Updated", msg);
                                        }
                                        Err(e) => {
                                            notify_os("Throne Update Failed", &e.to_string());
                                        }
                                    }
                                }
                                ActionKind::InstallSentinelUpdate => {
                                    notify_os(
                                        "Throne Sentinel",
                                        "Downloading & verifying Throne Sentinel update...",
                                    );
                                    match run_cli_privileged(&["self-update", "--yes", "--gui-auth"]) {
                                        Ok(m) => {
                                            refresh_state(&cfg_w, &shared_w, false, true);
                                            let msg = m
                                                .lines()
                                                .last()
                                                .unwrap_or("Throne Sentinel updated");
                                            notify_os("Throne Sentinel Updated", msg);
                                        }
                                        Err(e) => {
                                            notify_os("Self-Update Failed", &e.to_string());
                                        }
                                    }
                                }
                                ActionKind::Bypass(mins) => {
                                    let m = mins.to_string();
                                    match run_cli_privileged(&["bypass", &m, "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            notify_os(
                                                "DIRECT Bypass Active",
                                                if msg.is_empty() {
                                                    "Temporary DIRECT traffic allowed"
                                                } else {
                                                    &msg
                                                },
                                            );
                                        }
                                        Err(e) => notify_os("Bypass Failed", &e.to_string()),
                                    }
                                }
                                ActionKind::Lock => {
                                    match run_cli_privileged(&["lock", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            notify_os(
                                                "Guard Armed",
                                                if msg.is_empty() {
                                                    "Fail-closed guard & Throne VPN restored"
                                                } else {
                                                    &msg
                                                },
                                            );
                                        }
                                        Err(e) => notify_os("Lock Failed", &e.to_string()),
                                    }
                                }
                                ActionKind::UnlockDirect => {
                                    match run_cli_privileged(&["unlock-direct", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            notify_os(
                                                "Unlocked to DIRECT",
                                                if msg.is_empty() {
                                                    "Direct internet restored"
                                                } else {
                                                    &msg
                                                },
                                            );
                                        }
                                        Err(e) => notify_os("Unlock Failed", &e.to_string()),
                                    }
                                }
                                ActionKind::SwitchToGui => {
                                    match run_cli_privileged(&["mode", "gui", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            let fallback = format!("Switched to {DESKTOP_APP_LABEL}");
                                            notify_os(
                                                "Throne GUI Active",
                                                if msg.is_empty() {
                                                    fallback.as_str()
                                                } else {
                                                    &msg
                                                },
                                            );
                                        }
                                        Err(e) => notify_os("Switch to GUI Failed", &e.to_string()),
                                    }
                                }
                                ActionKind::SwitchToHeadless => {
                                    match run_cli_privileged(&["mode", "headless", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            notify_os(
                                                "Throne Headless Active",
                                                if msg.is_empty() {
                                                    "Switched to background headless daemon"
                                                } else {
                                                    &msg
                                                },
                                            );
                                        }
                                        Err(e) => {
                                            notify_os("Switch to Headless Failed", &e.to_string())
                                        }
                                    }
                                }
                                ActionKind::StopDaemons => {
                                    match run_cli_privileged(&["stop", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            notify_os(
                                                "All Daemons Unloaded",
                                                if msg.is_empty() {
                                                    "Guard & Throne stopped (pure DIRECT)"
                                                } else {
                                                    &msg
                                                },
                                            );
                                        }
                                        Err(e) => notify_os("Stop Failed", &e.to_string()),
                                    }
                                }
                                ActionKind::StartDaemons => {
                                    match run_cli_privileged(&["start", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            notify_os(
                                                "Daemons Started",
                                                if msg.is_empty() {
                                                    "Guard & Throne headless active"
                                                } else {
                                                    &msg
                                                },
                                            );
                                        }
                                        Err(e) => notify_os("Start Failed", &e.to_string()),
                                    }
                                }
                                ActionKind::RestartThrone => {
                                    match run_cli_privileged(&["restart-throne", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            notify_os(
                                                "Throne Restarted",
                                                if msg.is_empty() {
                                                    "Restarted Throne headless"
                                                } else {
                                                    &msg
                                                },
                                            );
                                        }
                                        Err(e) => notify_os("Restart Failed", &e.to_string()),
                                    }
                                }
                                _ => {}
                            }
                            let _ = proxy_w.send_event(UserEvent::StateUpdated);
                        });
                    }
                }
            }
            _ => {}
        }
    });
}
