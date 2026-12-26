#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod dashboard;
mod icons;
mod state;

use anyhow::Result;
use clap::Parser;
use muda::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use rand::Rng;
use sentinel_api::ThroneClient;
use sentinel_core::{APP_VERSION, SentinelConfig};
use state::{
    AUTH_LABEL, AppSnapshot, HealthState, SharedSnapshot, build_diagnostics_text, compute_controls,
    copy_to_clipboard, is_profile_active, lock_snapshot, notify_os, refresh_state,
    run_cli_privileged, set_explicit_config_path,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tao::event::Event;
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

fn tray_tooltip(snap: &AppSnapshot) -> String {
    let guard = match snap.daemon.as_ref() {
        None => "unavailable",
        Some(d) if d.paused_direct => "direct",
        Some(d) if d.bypass_remaining_secs().is_some() => "bypassed",
        Some(d) if d.last_error.is_some() => "error",
        Some(d) if d.fallback_active => "active",
        Some(_) => "inactive",
    };
    let text = format!(
        "Throne Sentinel: {:?} | Guard: {guard} | {}",
        snap.health,
        snap.menu_title.trim()
    );
    let mut size = 0;
    text.chars()
        .filter(|ch| !ch.is_control())
        .take_while(|ch| {
            size += ch.len_utf16();
            size <= 127
        })
        .collect()
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum MenuNode {
    Label(String),
    Item {
        label: String,
        enabled: bool,
        action: ActionKind,
    },
    Submenu {
        label: String,
        enabled: bool,
        items: Vec<MenuNode>,
    },
    Separator,
}

fn random_token() -> String {
    let mut buf = [0u8; 16];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Deterministic fingerprint of everything displayed in or gating the menu.
/// Prevents needless `tray.set_menu()` swaps on unchanged background ticks (eliminating
/// macOS AppKit `NSMenu` flicker and `muda` use-after-free while the menu is open).
fn menu_fingerprint(snap: &AppSnapshot, dashboard_ready: bool) -> String {
    let mut parts = Vec::new();
    parts.push(dashboard_ready.to_string());
    parts.push(format!(
        "inst:{:?}:{:?}",
        snap.daemon_installed, snap.headless_installed
    ));
    if let Some(st) = &snap.throne {
        parts.push(format!(
            "t:{}:{}:{}:{}:{}:{}:{:?}:{}:{:?}:{:?}",
            st.version,
            st.capabilities.headless,
            st.core,
            st.state,
            st.tun,
            st.last_profile_id,
            st.profile.as_ref().map(|p| (p.id, &p.name)),
            st.kill_switch,
            st.degraded,
            st.kill_switch_error
        ));
    } else {
        parts.push("t:down".to_string());
    }
    if let Some(eg) = &snap.egress {
        // Deliberately exclude latency_ms so routine RTT jitter never triggers NSMenu swaps
        parts.push(format!(
            "e:{}:{}:{:?}:{:?}",
            eg.ok, eg.offline, eg.ip, eg.loc
        ));
    }
    if let Some(ds) = &snap.daemon {
        // Bucket remaining bypass seconds to whole minutes so menu only updates once/min
        let bypass_min = ds.bypass_remaining_secs().map(|s| (s + 59) / 60);
        parts.push(format!(
            "d:{}:{}:{:?}:{:?}:{}:{:?}:{:?}",
            ds.backend,
            ds.fallback_active,
            ds.native_guard,
            ds.active_interface,
            ds.paused_direct,
            bypass_min,
            ds.last_error
        ));
    } else {
        parts.push("d:none".to_string());
    }
    if let Some(u) = &snap.throne_update {
        parts.push(format!(
            "tu:{}:{}:{}",
            u.update_available, u.current_version, u.latest_version
        ));
    }
    if let Some(u) = &snap.sentinel_update {
        parts.push(format!(
            "su:{}:{}:{}",
            u.update_available, u.current_version, u.latest_version
        ));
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

fn build_menu_spec(snap: &AppSnapshot, dashboard_ready: bool) -> Vec<MenuNode> {
    let controls = compute_controls(snap);
    let mut nodes = Vec::new();

    // Group 1: Live status header (non-interactive labels)
    let throne_line = if let Some(st) = &snap.throne {
        let mode = if st.capabilities.headless {
            "Headless"
        } else {
            "GUI"
        };
        if controls.throne_connected {
            let prof = st
                .profile
                .as_ref()
                .map(|p| p.display_name())
                .unwrap_or_else(|| "Connected".to_string());
            if st.kill_switch != "armed" {
                format!("Throne v{} ({mode}) · {prof} (Kill Switch Off)", st.version)
            } else if st.degraded.is_some()
                || st
                    .kill_switch_error
                    .as_deref()
                    .is_some_and(|e| !e.trim().is_empty())
            {
                format!("Throne v{} ({mode}) · {prof} (Degraded)", st.version)
            } else {
                format!("Throne v{} ({mode}) · {prof}", st.version)
            }
        } else {
            format!("Throne v{} ({mode}) · Disconnected", st.version)
        }
    } else {
        "Throne: Offline (Unreachable)".to_string()
    };
    nodes.push(MenuNode::Label(throne_line));

    let ip_line = match &snap.egress {
        Some(eg) if eg.ok => {
            let ip = eg.ip.as_deref().unwrap_or("-");
            match eg.loc.as_deref().filter(|s| !s.is_empty()) {
                Some(loc) => format!("Public IP: {ip} ({loc})"),
                None => format!("Public IP: {ip}"),
            }
        }
        Some(eg) if eg.offline => "Public IP: No Network".to_string(),
        Some(_) if controls.is_direct_mode || controls.is_bypassed => {
            "Public IP: Check Failed (Direct Mode)".to_string()
        }
        Some(_) => "Public IP: Check Failed (Check VPN)".to_string(),
        None => "Public IP: Checking...".to_string(),
    };
    nodes.push(MenuNode::Label(ip_line));

    let bypass_mins = snap
        .daemon
        .as_ref()
        .and_then(|d| d.bypass_remaining_secs())
        .map(|s| (s + 59) / 60);

    let guard_line = match &snap.daemon {
        Some(ds) => {
            if ds.paused_direct {
                "Guard: Paused (Direct Mode)".to_string()
            } else if let Some(mins) = bypass_mins {
                format!("Guard: Bypassed ({mins}m left)")
            } else if ds.fallback_active {
                let wan = ds
                    .active_interface
                    .as_deref()
                    .map(|i| format!(" · {i}"))
                    .unwrap_or_default();
                let fw_label = backend_short_label(&ds.backend);
                if ds.native_guard == Some(true) {
                    format!("Guard: Armed ({fw_label} + Native{wan})")
                } else {
                    format!("Guard: Armed ({fw_label} Fallback{wan})")
                }
            } else {
                "Guard: Disarmed (Error)".to_string()
            }
        }
        None if snap.daemon_installed == Some(false) => {
            "Guard: Not Installed (Run CLI install)".to_string()
        }
        None => "Guard: Stopped".to_string(),
    };
    nodes.push(MenuNode::Label(guard_line));

    // Top-level 1-click update items (only when an update is actually available)
    if let Some(u) = &snap.throne_update
        && u.update_available
    {
        nodes.push(MenuNode::Item {
            label: format!(
                "Install Throne Update ({} -> {}) · {AUTH_LABEL}",
                u.current_version, u.latest_version
            ),
            enabled: true,
            action: ActionKind::InstallThroneUpdate,
        });
    }
    if let Some(u) = &snap.sentinel_update
        && u.update_available
    {
        nodes.push(MenuNode::Item {
            label: format!(
                "Install Sentinel Update (v{} -> v{}) · {AUTH_LABEL}",
                u.current_version, u.latest_version
            ),
            enabled: true,
            action: ActionKind::InstallSentinelUpdate,
        });
    }

    nodes.push(MenuNode::Separator);

    // Group 2: Profiles (active profile disabled; all disabled when Throne is unreachable)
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

    let build_profile_node = |p: &sentinel_api::ThroneProfile| -> MenuNode {
        let active = is_profile_active(snap, p);
        let dot = if active { "● " } else { "   " };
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
        MenuNode::Item {
            label: format!("{dot}{name}{kind_suffix}{ping}"),
            enabled: controls.throne_up && !active,
            action: ActionKind::ConnectProfile(p.id),
        }
    };

    for p in inline_profiles {
        nodes.push(build_profile_node(p));
    }
    if !overflow_profiles.is_empty() {
        nodes.push(MenuNode::Submenu {
            label: "More Profiles".to_string(),
            enabled: controls.can_connect_profiles,
            items: overflow_profiles.iter().map(build_profile_node).collect(),
        });
    }

    nodes.push(MenuNode::Separator);

    // Group 3: VPN connection controls
    nodes.push(MenuNode::Item {
        label: "Connect Fastest Profile".to_string(),
        enabled: controls.can_connect_best,
        action: ActionKind::Best,
    });
    nodes.push(MenuNode::Item {
        label: "Reconnect".to_string(),
        enabled: controls.can_reconnect,
        action: ActionKind::Reconnect,
    });
    nodes.push(MenuNode::Item {
        label: "Disconnect".to_string(),
        enabled: controls.can_disconnect,
        action: ActionKind::Disconnect,
    });

    nodes.push(MenuNode::Separator);

    // Group 4: Network diagnostics
    nodes.push(MenuNode::Item {
        label: "Check Public IP".to_string(),
        enabled: true,
        action: ActionKind::CheckEgress,
    });
    nodes.push(MenuNode::Item {
        label: "Test Profile Pings".to_string(),
        enabled: controls.can_test_profiles,
        action: ActionKind::TestLatencies,
    });
    nodes.push(MenuNode::Item {
        label: "Deep Test (Ping, IP & Speed)".to_string(),
        enabled: controls.can_test_profiles,
        action: ActionKind::DeepTest,
    });

    nodes.push(MenuNode::Separator);

    // Group 5: Guard & Direct mode (paired Pause / Resume)
    let bypass_parent_label = if let Some(mins) = bypass_mins.filter(|_| !controls.is_direct_mode) {
        format!("Guard Paused ({mins}m left)")
    } else if controls.is_direct_mode {
        "Pause Guard Temporarily (Already Direct)".to_string()
    } else if !controls.daemon_running {
        "Pause Guard Temporarily (Services Stopped)".to_string()
    } else {
        format!("Pause Guard Temporarily · {AUTH_LABEL}")
    };
    nodes.push(MenuNode::Submenu {
        label: bypass_parent_label,
        enabled: controls.can_pause_bypass,
        items: [2u64, 5, 15]
            .into_iter()
            .map(|mins| MenuNode::Item {
                label: format!("Allow Direct for {mins} min"),
                enabled: controls.can_pause_bypass,
                action: ActionKind::Bypass(mins),
            })
            .collect(),
    });

    let direct_label = if controls.daemon_running {
        format!("Pause Guard & VPN (Direct Mode) · {AUTH_LABEL}")
    } else {
        format!("Emergency Unlock to Direct · {AUTH_LABEL}")
    };
    nodes.push(MenuNode::Item {
        label: direct_label,
        enabled: controls.can_pause_direct,
        action: ActionKind::UnlockDirect,
    });
    nodes.push(MenuNode::Item {
        label: format!("Resume Guard & VPN · {AUTH_LABEL}"),
        enabled: controls.can_lock,
        action: ActionKind::Lock,
    });

    nodes.push(MenuNode::Separator);

    // Group 6: Throne mode (paired GUI / Headless + Restart)
    nodes.push(MenuNode::Item {
        label: format!("Switch Throne to GUI · {AUTH_LABEL}"),
        enabled: controls.can_switch_to_gui,
        action: ActionKind::SwitchToGui,
    });
    nodes.push(MenuNode::Item {
        label: format!("Switch Throne to Headless · {AUTH_LABEL}"),
        enabled: controls.can_switch_to_headless,
        action: ActionKind::SwitchToHeadless,
    });
    nodes.push(MenuNode::Item {
        label: format!("Restart Throne (Headless) · {AUTH_LABEL}"),
        enabled: controls.can_restart_throne,
        action: ActionKind::RestartThrone,
    });

    nodes.push(MenuNode::Separator);

    // Group 7: Background services (paired Start / Stop)
    nodes.push(MenuNode::Item {
        label: format!("Start Background Services · {AUTH_LABEL}"),
        enabled: controls.can_start_daemons,
        action: ActionKind::StartDaemons,
    });
    nodes.push(MenuNode::Item {
        label: format!("Stop Background Services · {AUTH_LABEL}"),
        enabled: controls.can_stop_daemons,
        action: ActionKind::StopDaemons,
    });

    nodes.push(MenuNode::Separator);

    // Group 8: Tools & Updates
    nodes.push(MenuNode::Item {
        label: "Open Battle-Card Dashboard".to_string(),
        enabled: dashboard_ready,
        action: ActionKind::OpenDashboard,
    });
    nodes.push(MenuNode::Item {
        label: "Copy Diagnostics".to_string(),
        enabled: true,
        action: ActionKind::CopyDiag,
    });

    let mut upd_items = vec![MenuNode::Item {
        label: "Check for Updates".to_string(),
        enabled: true,
        action: ActionKind::CheckUpdates,
    }];
    let (throne_upd_label, throne_upd_enabled) = match &snap.throne_update {
        Some(u) if u.update_available => (
            format!(
                "Install Throne Update ({} -> {}) · {AUTH_LABEL}",
                u.current_version, u.latest_version
            ),
            true,
        ),
        Some(u) => (format!("Throne Up to Date ({})", u.current_version), false),
        None => ("Throne Update: Not Checked".to_string(), false),
    };
    upd_items.push(MenuNode::Item {
        label: throne_upd_label,
        enabled: throne_upd_enabled,
        action: ActionKind::InstallThroneUpdate,
    });

    let (sent_upd_label, sent_upd_enabled) = match &snap.sentinel_update {
        Some(u) if u.update_available => (
            format!(
                "Install Sentinel Update (v{} -> v{}) · {AUTH_LABEL}",
                u.current_version, u.latest_version
            ),
            true,
        ),
        Some(u) => (
            format!("Sentinel Up to Date (v{})", u.current_version),
            false,
        ),
        None => ("Sentinel Update: Not Checked".to_string(), false),
    };
    upd_items.push(MenuNode::Item {
        label: sent_upd_label,
        enabled: sent_upd_enabled,
        action: ActionKind::InstallSentinelUpdate,
    });

    if snap.throne_update.is_some() || snap.sentinel_update.is_some() {
        upd_items.push(MenuNode::Separator);
        if let Some(u) = &snap.throne_update {
            upd_items.push(MenuNode::Item {
                label: "Open Throne Release Notes".to_string(),
                enabled: true,
                action: ActionKind::OpenReleaseUrl(u.release_url.clone()),
            });
        }
        if let Some(u) = &snap.sentinel_update {
            upd_items.push(MenuNode::Item {
                label: "Open Sentinel Release Notes".to_string(),
                enabled: true,
                action: ActionKind::OpenReleaseUrl(u.release_url.clone()),
            });
        }
    }

    nodes.push(MenuNode::Submenu {
        label: "Updates".to_string(),
        enabled: true,
        items: upd_items,
    });

    nodes.push(MenuNode::Separator);

    // Group 9: App exit
    nodes.push(MenuNode::Item {
        label: "Quit Throne Sentinel".to_string(),
        enabled: true,
        action: ActionKind::Quit,
    });

    nodes
}

fn escape_muda_mnemonic(label: &str) -> std::borrow::Cow<'_, str> {
    if !label.contains('&') {
        std::borrow::Cow::Borrowed(label)
    } else {
        std::borrow::Cow::Owned(label.replace('&', "&&"))
    }
}

fn append_nodes_to_submenu(
    sub: &Submenu,
    nodes: &[MenuNode],
    actions: &mut HashMap<MenuId, ActionKind>,
) {
    for node in nodes {
        match node {
            MenuNode::Label(text) => {
                let _ = sub.append(&MenuItem::new(escape_muda_mnemonic(text), false, None));
            }
            MenuNode::Item {
                label,
                enabled,
                action,
            } => {
                let item = MenuItem::new(escape_muda_mnemonic(label), *enabled, None);
                actions.insert(item.id().clone(), action.clone());
                let _ = sub.append(&item);
            }
            MenuNode::Submenu {
                label,
                enabled,
                items,
            } => {
                let nested = Submenu::new(escape_muda_mnemonic(label), *enabled);
                append_nodes_to_submenu(&nested, items, actions);
                let _ = sub.append(&nested);
            }
            MenuNode::Separator => {
                let _ = sub.append(&PredefinedMenuItem::separator());
            }
        }
    }
}

fn build_menu(
    snap: &AppSnapshot,
    dashboard_url: Option<&str>,
) -> (Menu, HashMap<MenuId, ActionKind>) {
    let spec = build_menu_spec(snap, dashboard_url.is_some());
    let menu = Menu::new();
    let mut actions = HashMap::new();

    for node in &spec {
        match node {
            MenuNode::Label(text) => {
                let _ = menu.append(&MenuItem::new(escape_muda_mnemonic(text), false, None));
            }
            MenuNode::Item {
                label,
                enabled,
                action,
            } => {
                let item = MenuItem::new(escape_muda_mnemonic(label), *enabled, None);
                actions.insert(item.id().clone(), action.clone());
                let _ = menu.append(&item);
            }
            MenuNode::Submenu {
                label,
                enabled,
                items,
            } => {
                let sub = Submenu::new(escape_muda_mnemonic(label), *enabled);
                append_nodes_to_submenu(&sub, items, &mut actions);
                let _ = menu.append(&sub);
            }
            MenuNode::Separator => {
                let _ = menu.append(&PredefinedMenuItem::separator());
            }
        }
    }

    (menu, actions)
}

fn cached_icon(cache: &HashMap<HealthState, Icon>, state: HealthState) -> Icon {
    cache
        .get(&state)
        .cloned()
        .unwrap_or_else(|| icons::shield_icon(state))
}

fn open_url(url: &str) {
    #[cfg(not(windows))]
    let _ = open::that_detached(url);
    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use windows_sys::{
            Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
            core::w,
        };
        if url.contains('\0') || !(url.starts_with("https://") || url.starts_with("http://")) {
            return;
        }
        let wide: Vec<u16> = url.encode_utf16().chain([0]).collect();
        // SAFETY: The URL and verb are live, NUL-terminated strings. Other parameters are optional.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let opened = unsafe {
            ShellExecuteW(
                null_mut(),
                w!("open"),
                wide.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        if opened as isize <= 32 {
            eprintln!("[tray] could not open browser");
        }
    }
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
                    let _ = tray.set_tooltip(Some(tray_tooltip(&snap)));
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
                            open_url(url);
                        }
                    }
                    ActionKind::OpenReleaseUrl(url) => {
                        open_url(&url);
                    }
                    other => {
                        let cfg_w = cfg.clone();
                        let shared_w = Arc::clone(&shared);
                        let proxy_w = proxy.clone();
                        thread::spawn(move || {
                            let set_msg = |msg: String| {
                                lock_snapshot(&shared_w).last_action_msg = Some(msg);
                            };
                            match other {
                                ActionKind::ConnectProfile(pid) => {
                                    match ThroneClient::from_config(&cfg_w)
                                        .and_then(|c| c.connect_profile(pid, false))
                                    {
                                        Ok(_) => set_msg(format!("Connected profile #{pid}")),
                                        Err(e) => set_msg(format!("Connect failed: {e}")),
                                    }
                                    refresh_state(&cfg_w, &shared_w, true, false);
                                }
                                ActionKind::Reconnect => {
                                    match ThroneClient::from_config(&cfg_w)
                                        .and_then(|c| c.connect_last(true))
                                    {
                                        Ok(_) => set_msg("Reconnected last profile".to_string()),
                                        Err(e) => set_msg(format!("Reconnect failed: {e}")),
                                    }
                                    refresh_state(&cfg_w, &shared_w, true, false);
                                }
                                ActionKind::Best => {
                                    let grp = cfg_w.throne.default_group;
                                    match ThroneClient::from_config(&cfg_w)
                                        .and_then(|c| c.connect_best(Some(grp), 60))
                                    {
                                        Ok(_) => set_msg("Connected best profile".to_string()),
                                        Err(e) => set_msg(format!("Connect best failed: {e}")),
                                    }
                                    refresh_state(&cfg_w, &shared_w, true, false);
                                }
                                ActionKind::Disconnect => {
                                    match ThroneClient::from_config(&cfg_w)
                                        .and_then(|c| c.disconnect())
                                    {
                                        Ok(_) => set_msg("Disconnected VPN".to_string()),
                                        Err(e) => set_msg(format!("Disconnect failed: {e}")),
                                    }
                                    refresh_state(&cfg_w, &shared_w, false, false);
                                }
                                ActionKind::CheckEgress => {
                                    refresh_state(&cfg_w, &shared_w, true, false);
                                    let msg = lock_snapshot(&shared_w)
                                        .egress
                                        .as_ref()
                                        .map(|e| {
                                            if e.ok {
                                                format!(
                                                    "Public IP: {} ({})",
                                                    e.ip.as_deref().unwrap_or("-"),
                                                    e.loc.as_deref().unwrap_or("-")
                                                )
                                            } else {
                                                format!(
                                                    "IP check failed: {}",
                                                    e.error.as_deref().unwrap_or("unreachable")
                                                )
                                            }
                                        })
                                        .unwrap_or_else(|| "IP check completed".to_string());
                                    set_msg(msg);
                                }
                                ActionKind::TestLatencies => {
                                    let grp = cfg_w.throne.default_group;
                                    match ThroneClient::from_config(&cfg_w)
                                        .and_then(|c| c.test_latency(grp))
                                    {
                                        Ok(_) => set_msg("Latency test completed".to_string()),
                                        Err(e) => set_msg(format!("Latency test failed: {e}")),
                                    }
                                    refresh_state(&cfg_w, &shared_w, false, false);
                                }
                                ActionKind::DeepTest => {
                                    let grp = cfg_w.throne.default_group;
                                    notify_os(
                                        "Throne Sentinel",
                                        "Running non-disruptive Anti-TSPU Deep Test (latency + IP + speed)...",
                                    );
                                    let ok = if let Ok(c) = ThroneClient::from_config(&cfg_w) {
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
                                        true
                                    } else {
                                        false
                                    };
                                    refresh_state(&cfg_w, &shared_w, false, false);
                                    set_msg(if ok {
                                        "Deep Test complete".to_string()
                                    } else {
                                        "Deep Test failed: Throne unreachable".to_string()
                                    });
                                    notify_os(
                                        "Deep Test Complete",
                                        "Open Battle-Card Dashboard to inspect speeds and Fake-Green warnings.",
                                    );
                                }
                                ActionKind::CopyDiag => {
                                    let snap = lock_snapshot(&shared_w).clone();
                                    let text = build_diagnostics_text(&cfg_w, &snap);
                                    if copy_to_clipboard(&text).is_ok() {
                                        set_msg("Diagnostics copied to clipboard".to_string());
                                        notify_os("Throne Sentinel", "Diagnostics copied to clipboard");
                                    } else {
                                        set_msg(
                                            "Clipboard unavailable (use `throne-sentinel diag`)"
                                                .to_string(),
                                        );
                                        notify_os(
                                            "Throne Sentinel",
                                            "Clipboard unavailable (use `throne-sentinel diag`)",
                                        );
                                    }
                                }
                                ActionKind::CheckUpdates => {
                                    refresh_state(&cfg_w, &shared_w, false, true);
                                    let snap = lock_snapshot(&shared_w).clone();
                                    if let Some(u) = &snap.throne_update
                                        && u.update_available
                                    {
                                        let msg = format!(
                                            "Throne {} -> {} is ready to install from the menu bar.",
                                            u.current_version, u.latest_version
                                        );
                                        set_msg(msg.clone());
                                        notify_os("Throne Update Available", &msg);
                                    } else if let Some(u) = &snap.sentinel_update
                                        && u.update_available
                                    {
                                        let msg = format!(
                                            "Sentinel {} -> {} is ready to install.",
                                            u.current_version, u.latest_version
                                        );
                                        set_msg(msg.clone());
                                        notify_os("Throne Sentinel Update Available", &msg);
                                    } else {
                                        set_msg("Updates checked".to_string());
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
                                            set_msg(msg.to_string());
                                            notify_os("Throne Updated", msg);
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            set_msg(format!("Throne update failed: {msg}"));
                                            notify_os("Throne Update Failed", &msg);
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
                                            set_msg(msg.to_string());
                                            notify_os("Throne Sentinel Updated", msg);
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            set_msg(format!("Self-update failed: {msg}"));
                                            notify_os("Self-Update Failed", &msg);
                                        }
                                    }
                                }
                                ActionKind::Bypass(mins) => {
                                    let m = mins.to_string();
                                    match run_cli_privileged(&["bypass", &m, "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            let text = if msg.is_empty() {
                                                "Temporary DIRECT traffic allowed"
                                            } else {
                                                &msg
                                            };
                                            set_msg(text.to_string());
                                            notify_os("DIRECT Bypass Active", text);
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            set_msg(format!("Bypass failed: {msg}"));
                                            notify_os("Bypass Failed", &msg);
                                        }
                                    }
                                }
                                ActionKind::Lock => {
                                    match run_cli_privileged(&["lock", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            let text = if msg.is_empty() {
                                                "Fail-closed guard & Throne VPN restored"
                                            } else {
                                                &msg
                                            };
                                            set_msg(text.to_string());
                                            notify_os("Guard Armed", text);
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            set_msg(format!("Lock failed: {msg}"));
                                            notify_os("Lock Failed", &msg);
                                        }
                                    }
                                }
                                ActionKind::UnlockDirect => {
                                    match run_cli_privileged(&["unlock-direct", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            let text = if msg.is_empty() {
                                                "Direct internet restored"
                                            } else {
                                                &msg
                                            };
                                            set_msg(text.to_string());
                                            notify_os("Unlocked to DIRECT", text);
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            set_msg(format!("Unlock failed: {msg}"));
                                            notify_os("Unlock Failed", &msg);
                                        }
                                    }
                                }
                                ActionKind::SwitchToGui => {
                                    match run_cli_privileged(&["mode", "gui", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            let fallback = format!("Switched to {DESKTOP_APP_LABEL}");
                                            let text = if msg.is_empty() {
                                                fallback.as_str()
                                            } else {
                                                &msg
                                            };
                                            set_msg(text.to_string());
                                            notify_os("Throne GUI Active", text);
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            set_msg(format!("Switch to GUI failed: {msg}"));
                                            notify_os("Switch to GUI Failed", &msg);
                                        }
                                    }
                                }
                                ActionKind::SwitchToHeadless => {
                                    match run_cli_privileged(&["mode", "headless", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            let text = if msg.is_empty() {
                                                "Switched to background headless daemon"
                                            } else {
                                                &msg
                                            };
                                            set_msg(text.to_string());
                                            notify_os("Throne Headless Active", text);
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            set_msg(format!("Switch to Headless failed: {msg}"));
                                            notify_os("Switch to Headless Failed", &msg);
                                        }
                                    }
                                }
                                ActionKind::StopDaemons => {
                                    match run_cli_privileged(&["stop", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            let text = if msg.is_empty() {
                                                "Guard & Throne stopped (pure DIRECT)"
                                            } else {
                                                &msg
                                            };
                                            set_msg(text.to_string());
                                            notify_os("All Daemons Unloaded", text);
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            set_msg(format!("Stop failed: {msg}"));
                                            notify_os("Stop Failed", &msg);
                                        }
                                    }
                                }
                                ActionKind::StartDaemons => {
                                    match run_cli_privileged(&["start", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            let text = if msg.is_empty() {
                                                "Guard & Throne headless active"
                                            } else {
                                                &msg
                                            };
                                            set_msg(text.to_string());
                                            notify_os("Daemons Started", text);
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            set_msg(format!("Start failed: {msg}"));
                                            notify_os("Start Failed", &msg);
                                        }
                                    }
                                }
                                ActionKind::RestartThrone => {
                                    match run_cli_privileged(&["restart-throne", "--gui-auth"]) {
                                        Ok(msg) => {
                                            refresh_state(&cfg_w, &shared_w, true, false);
                                            let text = if msg.is_empty() {
                                                "Restarted Throne headless"
                                            } else {
                                                &msg
                                            };
                                            set_msg(text.to_string());
                                            notify_os("Throne Restarted", text);
                                        }
                                        Err(e) => {
                                            let msg = e.to_string();
                                            set_msg(format!("Restart failed: {msg}"));
                                            notify_os("Restart Failed", &msg);
                                        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_api::types::{ThroneCapabilities, ThroneProfile, ThroneStatus};
    use sentinel_api::{EgressResult, UpdateCheckResult};
    use sentinel_core::{DaemonStatus, ipc::unix_now};

    #[test]
    fn escape_muda_mnemonic_doubles_ampersands_for_muda() {
        use std::borrow::Cow;

        let plain = escape_muda_mnemonic("Plain Label");
        assert!(matches!(plain, Cow::Borrowed(_)));
        assert_eq!(plain, "Plain Label");

        assert_eq!(
            escape_muda_mnemonic("Pause Guard & VPN"),
            "Pause Guard && VPN"
        );
        assert_eq!(escape_muda_mnemonic("A & B & C"), "A && B && C");

        let spec = build_menu_spec(&healthy_snapshot(), true);
        let (label, _) = find_item(&spec, &ActionKind::DeepTest).unwrap();
        assert!(label.contains(" & "));
        assert_eq!(escape_muda_mnemonic(label), "Deep Test (Ping, IP && Speed)");
    }

    #[test]
    fn tooltip_reports_guard_and_fits_windows_limit() {
        let mut snap = healthy_snapshot();
        snap.health = HealthState::Green;
        snap.menu_title = "Relay-Primary".into();
        let tip = tray_tooltip(&snap);
        assert!(
            tip.contains("Green") && tip.contains("Relay-Primary") && tip.contains("Guard: active")
        );
        snap.menu_title = "😀".repeat(200);
        assert!(tray_tooltip(&snap).encode_utf16().count() <= 127);
        snap.daemon = None;
        snap.menu_title.clear();
        assert!(tray_tooltip(&snap).contains("Guard: unavailable"));
    }

    fn sample_profiles() -> Vec<ThroneProfile> {
        vec![
            ThroneProfile {
                id: 1,
                name: "Relay-Primary".into(),
                kind: "vless".into(),
                running: true,
                latency_ms: 45,
                ..Default::default()
            },
            ThroneProfile {
                id: 2,
                name: "Relay-Backup".into(),
                kind: "vless".into(),
                running: false,
                latency_ms: 82,
                ..Default::default()
            },
        ]
    }

    fn healthy_snapshot() -> AppSnapshot {
        let profiles = sample_profiles();
        let active = profiles[0].clone();
        AppSnapshot {
            throne: Some(ThroneStatus {
                version: "1.4.6".into(),
                state: "running".into(),
                core: true,
                tun: true,
                kill_switch: "armed".into(),
                last_profile_id: 1,
                profile: Some(active),
                capabilities: ThroneCapabilities {
                    headless: true,
                    kill_switch: true,
                    tun: true,
                },
                ..Default::default()
            }),
            profiles,
            daemon: Some(DaemonStatus {
                at: unix_now(),
                version: APP_VERSION.into(),
                backend: "macos-pf".into(),
                active_interface: Some("en0".into()),
                fallback_active: true,
                native_guard: Some(true),
                bypass_until: None,
                bypass_reason: None,
                paused_direct: false,
                coexistence_active: false,
                coexistence_rules: 0,
                last_error: None,
            }),
            daemon_installed: Some(true),
            headless_installed: Some(true),
            egress: Some(EgressResult {
                ok: true,
                offline: false,
                ip: Some("203.0.113.10".into()),
                loc: Some("DE".into()),
                colo: Some("FRA".into()),
                latency_ms: Some(42),
                endpoint: None,
                error: None,
            }),
            ..Default::default()
        }
    }

    fn find_item<'a>(nodes: &'a [MenuNode], target: &ActionKind) -> Option<(&'a str, bool)> {
        for n in nodes {
            match n {
                MenuNode::Item {
                    label,
                    enabled,
                    action,
                } if action == target => return Some((label.as_str(), *enabled)),
                MenuNode::Submenu { items, .. } => {
                    if let Some(found) = find_item(items, target) {
                        return Some(found);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn find_submenu<'a>(
        nodes: &'a [MenuNode],
        prefix: &str,
    ) -> Option<(&'a str, bool, &'a [MenuNode])> {
        for n in nodes {
            if let MenuNode::Submenu {
                label,
                enabled,
                items,
            } = n
                && label.starts_with(prefix)
            {
                return Some((label.as_str(), *enabled, items.as_slice()));
            }
        }
        None
    }

    fn collect_all_labels<'a>(nodes: &'a [MenuNode], out: &mut Vec<&'a str>) {
        for n in nodes {
            match n {
                MenuNode::Label(l) => out.push(l.as_str()),
                MenuNode::Item { label, .. } => out.push(label.as_str()),
                MenuNode::Submenu { label, items, .. } => {
                    out.push(label.as_str());
                    collect_all_labels(items, out);
                }
                MenuNode::Separator => {}
            }
        }
    }

    #[test]
    fn healthy_locked_headless_disables_active_and_noop_items() {
        let snap = healthy_snapshot();
        let spec = build_menu_spec(&snap, true);

        let (p1_label, p1_en) = find_item(&spec, &ActionKind::ConnectProfile(1)).unwrap();
        assert!(p1_label.starts_with("● "));
        assert!(!p1_en);
        let (_, p2_en) = find_item(&spec, &ActionKind::ConnectProfile(2)).unwrap();
        assert!(p2_en);

        assert!(find_item(&spec, &ActionKind::Best).unwrap().1);
        assert!(find_item(&spec, &ActionKind::Reconnect).unwrap().1);
        assert!(find_item(&spec, &ActionKind::Disconnect).unwrap().1);
        assert!(find_item(&spec, &ActionKind::TestLatencies).unwrap().1);
        assert!(find_item(&spec, &ActionKind::DeepTest).unwrap().1);

        assert!(!find_item(&spec, &ActionKind::Lock).unwrap().1);
        assert!(find_item(&spec, &ActionKind::UnlockDirect).unwrap().1);
        assert!(find_submenu(&spec, "Pause Guard Temporarily").unwrap().1);

        assert!(!find_item(&spec, &ActionKind::SwitchToHeadless).unwrap().1);
        assert!(find_item(&spec, &ActionKind::SwitchToGui).unwrap().1);
        assert!(find_item(&spec, &ActionKind::RestartThrone).unwrap().1);

        assert!(!find_item(&spec, &ActionKind::StartDaemons).unwrap().1);
        assert!(find_item(&spec, &ActionKind::StopDaemons).unwrap().1);

        let sep_count = spec
            .iter()
            .filter(|n| matches!(n, MenuNode::Separator))
            .count();
        assert!(sep_count >= 7, "expected visual group separators");
    }

    #[test]
    fn disconnected_throne_disables_disconnect_and_clears_active_dot() {
        let mut snap = healthy_snapshot();
        if let Some(st) = &mut snap.throne {
            st.state = "disconnected".into();
            st.core = false;
            st.last_profile_id = 1;
        }
        let spec = build_menu_spec(&snap, true);
        assert!(!find_item(&spec, &ActionKind::Disconnect).unwrap().1);
        assert!(find_item(&spec, &ActionKind::Reconnect).unwrap().1);
        assert!(find_item(&spec, &ActionKind::Best).unwrap().1);
        let (p1_label, p1_en) = find_item(&spec, &ActionKind::ConnectProfile(1)).unwrap();
        assert!(!p1_label.starts_with("● "));
        assert!(p1_en);

        snap.throne.as_mut().unwrap().last_profile_id = 0;
        let spec2 = build_menu_spec(&snap, true);
        assert!(!find_item(&spec2, &ActionKind::Reconnect).unwrap().1);
    }

    #[test]
    fn degraded_or_disarmed_state_re_enables_resume_guard() {
        let mut s1 = healthy_snapshot();
        s1.throne.as_mut().unwrap().degraded = Some("dns leak".into());
        assert!(
            find_item(&build_menu_spec(&s1, true), &ActionKind::Lock)
                .unwrap()
                .1
        );

        let mut s2 = healthy_snapshot();
        s2.throne.as_mut().unwrap().kill_switch = "disarmed".into();
        assert!(
            find_item(&build_menu_spec(&s2, true), &ActionKind::Lock)
                .unwrap()
                .1
        );

        let mut s3 = healthy_snapshot();
        s3.throne.as_mut().unwrap().tun = false;
        assert!(
            find_item(&build_menu_spec(&s3, true), &ActionKind::Lock)
                .unwrap()
                .1
        );

        let mut s4 = healthy_snapshot();
        s4.daemon.as_mut().unwrap().fallback_active = false;
        assert!(
            find_item(&build_menu_spec(&s4, true), &ActionKind::Lock)
                .unwrap()
                .1
        );
    }

    #[test]
    fn direct_mode_disables_repeat_direct_and_temp_bypass() {
        let mut snap = healthy_snapshot();
        let ds = snap.daemon.as_mut().unwrap();
        ds.paused_direct = true;
        ds.fallback_active = false;
        let st = snap.throne.as_mut().unwrap();
        st.kill_switch = "disarmed".into();
        st.tun = false;

        let spec = build_menu_spec(&snap, true);
        assert!(!find_item(&spec, &ActionKind::UnlockDirect).unwrap().1);
        assert!(!find_submenu(&spec, "Pause Guard Temporarily").unwrap().1);
        assert!(!find_item(&spec, &ActionKind::Bypass(5)).unwrap().1);
        assert!(find_item(&spec, &ActionKind::Lock).unwrap().1);

        snap.throne.as_mut().unwrap().kill_switch = "armed".into();
        let spec2 = build_menu_spec(&snap, true);
        assert!(find_item(&spec2, &ActionKind::UnlockDirect).unwrap().1);
    }

    #[test]
    fn timed_bypass_disables_repeat_bypass_and_enables_lock_and_direct() {
        let mut snap = healthy_snapshot();
        let ds = snap.daemon.as_mut().unwrap();
        ds.bypass_until = Some(unix_now() + 180);
        ds.fallback_active = false;

        let spec = build_menu_spec(&snap, true);
        let (lbl, en, _) = find_submenu(&spec, "Guard Paused").unwrap();
        assert!(lbl.contains("3m left"));
        assert!(!en);
        assert!(!find_item(&spec, &ActionKind::Bypass(2)).unwrap().1);
        assert!(find_item(&spec, &ActionKind::Lock).unwrap().1);
        assert!(find_item(&spec, &ActionKind::UnlockDirect).unwrap().1);
    }

    #[test]
    fn unreachable_throne_disables_throne_actions_but_keeps_recovery_open() {
        let mut snap = healthy_snapshot();
        snap.throne = None;
        let spec = build_menu_spec(&snap, true);

        assert!(!find_item(&spec, &ActionKind::ConnectProfile(1)).unwrap().1);
        assert!(!find_item(&spec, &ActionKind::Best).unwrap().1);
        assert!(!find_item(&spec, &ActionKind::Reconnect).unwrap().1);
        assert!(!find_item(&spec, &ActionKind::Disconnect).unwrap().1);
        assert!(!find_item(&spec, &ActionKind::TestLatencies).unwrap().1);
        assert!(!find_item(&spec, &ActionKind::DeepTest).unwrap().1);

        assert!(find_item(&spec, &ActionKind::RestartThrone).unwrap().1);
        assert!(find_item(&spec, &ActionKind::SwitchToGui).unwrap().1);
        assert!(find_item(&spec, &ActionKind::SwitchToHeadless).unwrap().1);
        assert!(find_item(&spec, &ActionKind::UnlockDirect).unwrap().1);
        assert!(find_item(&spec, &ActionKind::StopDaemons).unwrap().1);
    }

    #[test]
    fn stopped_services_vs_not_installed_keeps_emergency_direct() {
        let mut snap = healthy_snapshot();
        snap.throne = None;
        snap.daemon = None;
        snap.daemon_installed = Some(true);
        let spec = build_menu_spec(&snap, true);

        let mut labels = Vec::new();
        collect_all_labels(&spec, &mut labels);
        assert!(labels.contains(&"Guard: Stopped"));
        assert!(find_item(&spec, &ActionKind::StartDaemons).unwrap().1);
        assert!(!find_item(&spec, &ActionKind::StopDaemons).unwrap().1);
        let (emerg_lbl, emerg_en) = find_item(&spec, &ActionKind::UnlockDirect).unwrap();
        assert!(emerg_lbl.starts_with("Emergency Unlock to Direct"));
        assert!(emerg_en);

        snap.daemon_installed = Some(false);
        let spec2 = build_menu_spec(&snap, true);
        let mut labels2 = Vec::new();
        collect_all_labels(&spec2, &mut labels2);
        assert!(labels2.iter().any(|l| l.contains("Not Installed")));
        assert!(!find_item(&spec2, &ActionKind::StartDaemons).unwrap().1);
    }

    #[test]
    fn gui_mode_disables_switch_to_gui_and_restart_headless() {
        let mut snap = healthy_snapshot();
        snap.throne.as_mut().unwrap().capabilities.headless = false;
        let spec = build_menu_spec(&snap, true);

        assert!(!find_item(&spec, &ActionKind::SwitchToGui).unwrap().1);
        assert!(!find_item(&spec, &ActionKind::RestartThrone).unwrap().1);
        assert!(find_item(&spec, &ActionKind::SwitchToHeadless).unwrap().1);
    }

    #[test]
    fn updates_auth_consistency_and_fingerprint_sensitivity() {
        let mut snap = healthy_snapshot();
        let spec0 = build_menu_spec(&snap, true);
        assert!(
            !find_item(&spec0, &ActionKind::InstallThroneUpdate)
                .unwrap()
                .1
        );
        assert!(
            !find_item(&spec0, &ActionKind::InstallSentinelUpdate)
                .unwrap()
                .1
        );

        snap.throne_update = Some(UpdateCheckResult {
            repo: "throneproj/Throne".into(),
            current_version: "1.4.6".into(),
            latest_version: "1.4.7".into(),
            update_available: true,
            release_url: "https://github.com/throneproj/Throne/releases/tag/1.4.7".into(),
            asset: None,
        });
        snap.sentinel_update = Some(UpdateCheckResult {
            repo: "websanya/throne-sentinel".into(),
            current_version: "0.2.0".into(),
            latest_version: "0.3.0".into(),
            update_available: true,
            release_url: "https://github.com/websanya/throne-sentinel/releases/tag/v0.3.0".into(),
            asset: None,
        });

        let spec = build_menu_spec(&snap, true);
        let (t_lbl, t_en) = find_item(&spec, &ActionKind::InstallThroneUpdate).unwrap();
        let (s_lbl, s_en) = find_item(&spec, &ActionKind::InstallSentinelUpdate).unwrap();
        assert!(t_en && t_lbl.contains(&format!("· {AUTH_LABEL}")));
        assert!(s_en && s_lbl.contains(&format!("· {AUTH_LABEL}")));

        let mut labels = Vec::new();
        collect_all_labels(&spec, &mut labels);
        for lbl in labels {
            assert!(
                !lbl.contains(&format!("[{AUTH_LABEL}]"))
                    && !lbl.contains(&format!("({AUTH_LABEL})")),
                "inconsistent auth suffix format in label: {lbl}"
            );
        }

        let fp1 = menu_fingerprint(&snap, true);
        snap.egress.as_mut().unwrap().latency_ms = Some(99);
        assert_eq!(fp1, menu_fingerprint(&snap, true));

        snap.throne.as_mut().unwrap().degraded = Some("stall".into());
        assert_ne!(fp1, menu_fingerprint(&snap, true));
    }
}
