mod daemon_ipc;
mod install_linux;
#[cfg(not(target_os = "windows"))]
mod install_macos;
#[cfg(target_os = "windows")]
mod install_windows;
mod updater_cmd;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use daemon_ipc::dispatch_privileged_request;
use sentinel_api::{ThroneClient, ThroneProfile, probe_egress_for_config};
use sentinel_core::{
    APP_VERSION, ControlRequest, DaemonStatus, SentinelConfig, config::is_safe_username,
    ipc::unix_now,
};
use serde_json::json;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "throne-sentinel",
    version = APP_VERSION,
    about = "Fail-closed guard controller, diagnostic CLI, and updater for Throne headless"
)]
struct Cli {
    /// Path to config.toml
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    /// Internal correlation ID used to pass elevated UAC status messages back to the caller
    #[arg(long, global = true, hide = true)]
    result_id: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show combined Throne, Sentinel guard, and egress status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List Throne profiles
    Profiles {
        #[arg(long)]
        json: bool,
    },
    /// List Throne routing profiles
    Routes {
        #[arg(long)]
        json: bool,
    },
    /// Connect to a profile by ID, name, substring, 'last', or 'best'
    Connect {
        target: String,
        #[arg(long)]
        restart: bool,
        /// Profile group for 'connect best' (defaults to throne.default_group from config)
        #[arg(long)]
        group: Option<i64>,
    },
    /// Disconnect active VPN profile
    Disconnect,
    /// Toggle TUN mode
    Tun {
        /// on or off
        state: String,
    },
    /// Switch active routing profile by ID
    Route { id: i64 },
    /// Run non-disruptive tests on profiles: latency, ip, speed, or deep (latency + ip + speed Anti-TSPU check)
    Test {
        /// Test kind: latency, ip, speed, or deep
        #[arg(short = 'k', long, default_value = "latency")]
        kind: String,
        /// Profile group to test (defaults to throne.default_group from config)
        #[arg(long)]
        group: Option<i64>,
        /// Optional specific profile IDs (defaults to entire group)
        ids: Vec<i64>,
    },
    /// Check live egress IP, country, and latency via Throne proxy
    Ip {
        #[arg(long)]
        json: bool,
    },
    /// Print recent Throne core logs
    Logs {
        #[arg(default_value_t = 40)]
        limit: usize,
    },
    /// Print (and optionally copy to clipboard) full diagnostic bundle
    Diag {
        #[arg(long)]
        copy: bool,
    },
    /// Temporarily pause fallback guard for N minutes (requires admin confirmation)
    Bypass {
        minutes: u64,
        #[arg(long, default_value = "captive portal / maintenance")]
        reason: String,
        /// Use OS GUI privilege prompt (Touch ID on macOS, Polkit pkexec on Linux, UAC on Windows)
        #[arg(long)]
        gui_auth: bool,
    },
    /// Pause VPN & fail-closed guard indefinitely to live on DIRECT internet (requires admin; re-arm via `lock`)
    Direct {
        #[arg(long)]
        gui_auth: bool,
    },
    /// Immediately cancel bypass/DIRECT and arm fail-closed guard + Throne VPN (requires admin)
    Lock {
        #[arg(long)]
        gui_auth: bool,
    },
    /// Reload throne-sentineld configuration and firewall rules (requires admin)
    Reload {
        #[arg(long)]
        gui_auth: bool,
    },
    /// Restart Throne headless service (requires admin)
    RestartThrone {
        #[arg(long)]
        gui_auth: bool,
    },
    /// Check GitHub Releases for both Throne and throne-sentinel updates
    CheckUpdates {
        #[arg(long)]
        json: bool,
    },
    /// Download, verify SHA-256, and atomically upgrade Throne (with auto-rollback)
    UpdateThrone {
        #[arg(short = 'y', long)]
        yes: bool,
        /// Use OS GUI privilege prompt (Touch ID on macOS, Polkit pkexec on Linux, UAC on Windows)
        #[arg(long)]
        gui_auth: bool,
        /// Override user owning Throne data directory (internal for elevated calls)
        #[arg(long)]
        user: Option<String>,
    },
    /// Self-update throne-sentinel binaries from GitHub Releases
    SelfUpdate {
        #[arg(short = 'y', long)]
        yes: bool,
        /// Use OS GUI privilege prompt (Touch ID on macOS, Polkit pkexec on Linux, UAC on Windows)
        #[arg(long)]
        gui_auth: bool,
        /// Override user owning tray/app directory (internal for elevated calls)
        #[arg(long)]
        user: Option<String>,
    },
    /// Install & start throne-sentineld system daemon (macOS LaunchDaemon / Linux systemd / Windows Service, requires administrator privileges)
    Install {
        /// Also install Throne headless system service (replaces desktop GUI with background daemon)
        #[arg(long)]
        with_headless: bool,
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Verify Throne API, guard daemon, firewall rules, and egress health
    Verify,
    /// Emergency rollback: unload sentinel daemons and flush fallback firewall rules
    Rollback,
    /// Emergency unlock to DIRECT internet (disarms Throne kill_switch/TUN + flushes fallback guard; works even without sentineld)
    UnlockDirect {
        #[arg(long)]
        gui_auth: bool,
        #[arg(long)]
        user: Option<String>,
    },
    /// Switch cleanly between 'gui' (desktop Throne) and 'headless' (system daemon) with zero leak
    Mode {
        /// Target mode: gui or headless
        target: String,
        #[arg(long)]
        gui_auth: bool,
        #[arg(long)]
        user: Option<String>,
    },
    /// Unload all daemons (sentineld + headless Throne), disable across reboots, and flush guard -> 0 background services, pure DIRECT
    Stop {
        #[arg(long)]
        gui_auth: bool,
        #[arg(long)]
        user: Option<String>,
    },
    /// Re-enable and start installed daemons (sentineld + headless Throne) and arm fail-closed guard
    Start {
        #[arg(long)]
        gui_auth: bool,
        #[arg(long)]
        user: Option<String>,
    },
    /// Cleanly uninstall daemons, desktop integration, and fallback guard rules (keeps config unless --purge-config)
    Uninstall {
        /// Also delete config.toml and log directories
        #[arg(long)]
        purge_config: bool,
        #[arg(long)]
        gui_auth: bool,
        #[arg(long)]
        user: Option<String>,
    },
}

fn apply_user_override(cfg: &SentinelConfig, user: Option<String>) -> Result<SentinelConfig> {
    let mut eff = cfg.clone();
    if let Some(u) = user {
        if !is_safe_username(&u) {
            bail!("invalid --user value '{u}'");
        }
        eff.sentinel.user = u;
    }
    Ok(eff)
}

fn resolve_profile_id(profiles: &[ThroneProfile], target: &str) -> Result<i64> {
    if let Ok(id) = target.parse::<i64>() {
        return Ok(id);
    }
    let lower = target.trim().to_lowercase();
    if let Some(p) = profiles
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(&lower))
    {
        return Ok(p.id);
    }
    if let Some(p) = profiles
        .iter()
        .find(|p| p.name.to_lowercase().contains(&lower))
    {
        return Ok(p.id);
    }
    bail!("profile '{target}' not found (run `throne-sentinel profiles` to list available IDs)")
}

fn format_status_human(
    cfg: &SentinelConfig,
    throne: Result<sentinel_api::ThroneStatus>,
    daemon: Option<DaemonStatus>,
    egress: sentinel_api::EgressResult,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("Throne Sentinel v{APP_VERSION}"));
    lines.push("────────────────────────────────────────".to_string());

    match throne {
        Ok(st) => {
            let prof = st
                .profile
                .as_ref()
                .map(|p| format!("#{} {} ({})", p.id, p.display_name(), p.kind))
                .unwrap_or_else(|| "none".to_string());
            let route = st
                .route
                .as_ref()
                .map(|r| format!("#{} {}", r.id, r.name))
                .unwrap_or_else(|| "none".to_string());
            lines.push(format!(
                "Throne:      v{} | state={} | core={} | tun={}",
                st.version, st.state, st.core, st.tun
            ));
            lines.push(format!("Profile:     {prof}"));
            lines.push(format!("Route:       {route}"));
            lines.push(format!(
                "Kill Switch: {}{}",
                st.kill_switch,
                st.kill_switch_error
                    .as_deref()
                    .map(|e| format!(" (err: {e})"))
                    .unwrap_or_default()
            ));
            if let Some(d) = st.degraded {
                lines.push(format!("Degraded:    {d}"));
            }
        }
        Err(e) => {
            lines.push(format!("Throne:      UNREACHABLE ({e})"));
        }
    }

    match daemon {
        Some(ds) => {
            let age = unix_now().saturating_sub(ds.at);
            let bypass_str = if ds.paused_direct {
                "DIRECT MODE (paused until manual lock)".to_string()
            } else {
                match ds.bypass_remaining_secs() {
                    Some(rem) => format!("BYPASS ACTIVE ({}m {}s left)", rem / 60, rem % 60),
                    None => "locked (fail-closed)".to_string(),
                }
            };
            let wan_part = ds
                .active_interface
                .as_deref()
                .map(|i| format!(" | wan={i}"))
                .unwrap_or_default();
            lines.push(format!(
                "Guard:       {}{wan_part} | fallback={} | native_guard={:?} | age={}s",
                ds.backend, ds.fallback_active, ds.native_guard, age
            ));
            lines.push(format!("Mode:        {bypass_str}"));
            if ds.coexistence_active {
                lines.push(format!(
                    "Coexistence: active ({} rule(s))",
                    ds.coexistence_rules
                ));
            }
            if let Some(err) = ds.last_error {
                lines.push(format!("Guard Error: {err}"));
            }
        }
        None => {
            lines.push(format!(
                "Guard:       not reporting (expected {})",
                cfg.sentinel.status_file
            ));
        }
    }

    if egress.ok {
        let mut meta = Vec::new();
        if let Some(loc) = egress.loc.as_deref().filter(|s| !s.is_empty()) {
            meta.push(loc.to_string());
        }
        if let Some(colo) = egress.colo.as_deref().filter(|s| !s.is_empty()) {
            meta.push(colo.to_string());
        }
        meta.push(format!("{}ms", egress.latency_ms.unwrap_or(0)));
        lines.push(format!(
            "Egress:      OK -> {} ({})",
            egress.ip.unwrap_or_default(),
            meta.join(", ")
        ));
    } else if egress.offline {
        lines.push("Egress:      OFFLINE (no default network route)".to_string());
    } else {
        lines.push(format!(
            "Egress:      FAILED ({})",
            egress.error.unwrap_or_else(|| "timeout".to_string())
        ));
    }

    lines.join("\n")
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    #[cfg(target_os = "windows")]
    if let Some(result_id) = cli.result_id.clone()
        && daemon_ipc::is_root()
        && daemon_ipc::is_valid_uac_result_id(&result_id)
    {
        daemon_ipc::sweep_stale_uac_results();
        let res = SentinelConfig::load(cli.config.as_deref()).and_then(|cfg| run_command(cli, cfg));
        let msg = match &res {
            Ok(()) => daemon_ipc::take_uac_notices(),
            Err(err) => format!("{err:#}"),
        };
        let _ = daemon_ipc::write_uac_result(&result_id, res.is_ok(), &msg);
        return res;
    }
    let cfg = SentinelConfig::load(cli.config.as_deref())?;
    run_command(cli, cfg)
}

fn run_command(cli: Cli, cfg: SentinelConfig) -> Result<()> {
    match cli.command {
        Commands::Status { json: as_json } => {
            let throne = ThroneClient::from_config(&cfg).and_then(|c| c.status());
            let daemon = DaemonStatus::load(&cfg.sentinel.status_file);
            let egress = probe_egress_for_config(&cfg, throne.as_ref().ok());
            if as_json {
                let out = json!({
                    "sentinel_version": APP_VERSION,
                    "throne": throne.as_ref().ok(),
                    "throne_error": throne.as_ref().err().map(|e| e.to_string()),
                    "daemon": daemon,
                    "egress": egress,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("{}", format_status_human(&cfg, throne, daemon, egress));
            }
        }
        Commands::Profiles { json: as_json } => {
            let client = ThroneClient::from_config(&cfg)?;
            let profiles = client.profiles()?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&profiles)?);
            } else {
                println!(
                    "{:<2} {:<4} {:<22} {:<12} {:<8} ADDRESS",
                    " ", "ID", "NAME", "TYPE", "PING"
                );
                for p in profiles {
                    let mark = if p.running { "*" } else { " " };
                    let ping = if p.latency_ms > 0 {
                        format!("{}ms", p.latency_ms)
                    } else {
                        "-".to_string()
                    };
                    println!(
                        "{:<2} {:<4} {:<22} {:<12} {:<8} {}",
                        mark,
                        p.id,
                        p.display_name(),
                        p.kind,
                        ping,
                        p.address
                    );
                }
            }
        }
        Commands::Routes { json: as_json } => {
            let client = ThroneClient::from_config(&cfg)?;
            let routes = client.routes()?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&routes)?);
            } else {
                for r in routes {
                    let mark = if r.active { "*" } else { " " };
                    println!("{mark} #{:<3} {} ({})", r.id, r.name, r.kind);
                }
            }
        }
        Commands::Connect {
            target,
            restart,
            group,
        } => {
            let client = ThroneClient::from_config(&cfg)?;
            let eff_group = group.unwrap_or(cfg.throne.default_group);
            if eff_group <= 0 {
                bail!("--group must be >= 1");
            }
            let st = match target.trim().to_lowercase().as_str() {
                "last" => client.connect_last(restart)?,
                "best" => client.connect_best(Some(eff_group), 60)?,
                _ => {
                    let profiles = client.profiles()?;
                    let id = resolve_profile_id(&profiles, &target)?;
                    client.connect_profile(id, restart)?
                }
            };
            let prof = st
                .profile
                .as_ref()
                .map(|p| format!("#{} {}", p.id, p.display_name()))
                .unwrap_or_else(|| "none".to_string());
            println!("Connected: {prof} (state={}, tun={})", st.state, st.tun);
        }
        Commands::Disconnect => {
            let client = ThroneClient::from_config(&cfg)?;
            let st = client.disconnect()?;
            println!("Disconnected (state={})", st.state);
        }
        Commands::Tun { state } => {
            let enabled = match state.to_lowercase().as_str() {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => bail!("expected 'on' or 'off'"),
            };
            let client = ThroneClient::from_config(&cfg)?;
            let st = client.set_tun(enabled)?;
            println!("TUN is now {} (state={})", st.tun, st.state);
        }
        Commands::Route { id } => {
            let client = ThroneClient::from_config(&cfg)?;
            let st = client.set_route(id)?;
            println!(
                "Active route: {}",
                st.route.map(|r| r.name).unwrap_or_else(|| id.to_string())
            );
        }
        Commands::Test { kind, group, ids } => {
            let group = group.unwrap_or(cfg.throne.default_group);
            if group <= 0 {
                bail!("--group must be >= 1");
            }
            let client = ThroneClient::from_config(&cfg)?;
            let id_slice = if ids.is_empty() {
                None
            } else {
                Some(ids.as_slice())
            };
            let k = kind.to_lowercase();
            match k.as_str() {
                "latency" | "ip" | "speed" => {
                    let timeout = if k == "speed" { 240 } else { 60 };
                    println!("Running non-disruptive '{k}' test (active tunnel untouched)...");
                    let job = client.test_kind(&k, Some(group), id_slice, timeout)?;
                    println!("Test job {} finished (state={})\n", job.id, job.state);
                }
                "deep" => {
                    println!(
                        "Running Anti-TSPU Deep Test (latency -> exit IP -> speed, active tunnel untouched)..."
                    );
                    let _ = client.test_kind("latency", Some(group), id_slice, 60)?;
                    let _ = client.test_kind("ip", Some(group), id_slice, 90)?;
                    let reachable: Vec<i64> = client
                        .profiles()?
                        .into_iter()
                        .filter(|p| {
                            let in_scope = id_slice
                                .map(|s| s.contains(&p.id))
                                .unwrap_or(p.group == group);
                            in_scope && p.latency_ms > 0
                        })
                        .map(|p| p.id)
                        .collect();
                    if !reachable.is_empty() {
                        println!(
                            "Running speed stress test on {} reachable profile(s) ({:?})...",
                            reachable.len(),
                            reachable
                        );
                        let _ = client.test_kind("speed", None, Some(&reachable), 240)?;
                    }
                    println!();
                }
                other => bail!("unsupported test kind '{other}' (use latency, ip, speed, or deep)"),
            }

            println!(
                "{:<2} {:<4} {:<24} {:<11} {:<8} {:<11} {:<11} {:<18} VERDICT",
                " ", "ID", "NAME", "TYPE", "PING", "DOWN", "UP", "EXIT IP"
            );
            for p in client.profiles()? {
                let in_scope = id_slice
                    .map(|s| s.contains(&p.id))
                    .unwrap_or(p.group == group);
                if !in_scope {
                    continue;
                }
                let mark = if p.running { "*" } else { " " };
                let ping = if p.latency_ms > 0 {
                    format!("{}ms", p.latency_ms)
                } else if p.latency_ms < 0 {
                    "unavail".to_string()
                } else {
                    "-".to_string()
                };
                let exit_str = if !p.ip_out.is_empty() {
                    if !p.country.is_empty() {
                        format!("{} ({})", p.ip_out, p.country)
                    } else {
                        p.ip_out.clone()
                    }
                } else {
                    "-".to_string()
                };
                let verdict = if p.latency_ms < 0 {
                    "BLOCKED"
                } else if p.is_fake_green() {
                    "FAKE-GREEN (TSPU stall)"
                } else if p.download_bps > 0 {
                    "OK"
                } else if p.latency_ms > 0 {
                    "ping-only"
                } else {
                    "-"
                };
                println!(
                    "{:<2} {:<4} {:<24} {:<11} {:<8} {:<11} {:<11} {:<18} {}",
                    mark,
                    p.id,
                    p.display_name(),
                    p.kind,
                    ping,
                    ThroneProfile::format_bps(p.download_bps),
                    ThroneProfile::format_bps(p.upload_bps),
                    exit_str,
                    verdict
                );
            }
        }
        Commands::Ip { json: as_json } => {
            let throne = ThroneClient::from_config(&cfg)
                .and_then(|c| c.status())
                .ok();
            let eg = probe_egress_for_config(&cfg, throne.as_ref());
            if as_json {
                println!("{}", serde_json::to_string_pretty(&eg)?);
            } else if eg.ok {
                let mut meta = Vec::new();
                if let Some(loc) = eg.loc.as_deref().filter(|s| !s.is_empty()) {
                    meta.push(loc.to_string());
                }
                if let Some(colo) = eg.colo.as_deref().filter(|s| !s.is_empty()) {
                    meta.push(colo.to_string());
                }
                meta.push(format!("{}ms", eg.latency_ms.unwrap_or(0)));
                println!("{} ({})", eg.ip.unwrap_or_default(), meta.join(", "));
            } else {
                bail!(
                    "egress probe failed: {}",
                    eg.error.unwrap_or_else(|| "unknown".into())
                );
            }
        }
        Commands::Logs { limit } => {
            let client = ThroneClient::from_config(&cfg)?;
            let logs = client.logs(limit)?;
            for line in logs.lines {
                println!("{}", line.text);
            }
        }
        Commands::Diag { copy } => {
            let throne = ThroneClient::from_config(&cfg).and_then(|c| c.status());
            let daemon = DaemonStatus::load(&cfg.sentinel.status_file);
            let egress = probe_egress_for_config(&cfg, throne.as_ref().ok());
            let mut report = format_status_human(&cfg, throne, daemon, egress);

            if let Ok(client) = ThroneClient::from_config(&cfg)
                && let Ok(logs) = client.logs(25)
            {
                report.push_str("\n\n--- Recent Throne Logs (25) ---\n");
                for l in logs.lines {
                    report.push_str(&l.text);
                    report.push('\n');
                }
            }

            println!("{report}");
            if copy {
                let mut cb = arboard::Clipboard::new().context("open system clipboard")?;
                cb.set_text(report)
                    .context("copy diagnostics to clipboard")?;
                eprintln!("\n[Copied diagnostic bundle to clipboard]");
            }
        }
        Commands::Bypass {
            minutes,
            reason,
            gui_auth,
        } => {
            if minutes == 0 || minutes > cfg.firewall.max_bypass_minutes {
                bail!(
                    "bypass duration must be between 1 and {} minutes",
                    cfg.firewall.max_bypass_minutes
                );
            }
            let req = ControlRequest::Bypass {
                duration_secs: minutes * 60,
                reason: reason.clone(),
            };
            let mut args = vec![
                "bypass".to_string(),
                minutes.to_string(),
                "--reason".to_string(),
                reason,
            ];
            if let Some(c) = &cli.config {
                args.insert(0, c.to_string_lossy().to_string());
                args.insert(0, "--config".to_string());
            }
            let msg = dispatch_privileged_request(&cfg, &req, &args, gui_auth)?;
            if !msg.is_empty() {
                println!("{msg}");
            }
        }
        Commands::Direct { gui_auth } => {
            let mut args = vec!["direct".to_string()];
            if let Some(c) = &cli.config {
                args.insert(0, c.to_string_lossy().to_string());
                args.insert(0, "--config".to_string());
            }
            let msg =
                dispatch_privileged_request(&cfg, &ControlRequest::PauseDirect, &args, gui_auth)?;
            if !msg.is_empty() {
                println!("{msg}");
            }
        }
        Commands::Lock { gui_auth } => {
            let mut args = vec!["lock".to_string()];
            if let Some(c) = &cli.config {
                args.insert(0, c.to_string_lossy().to_string());
                args.insert(0, "--config".to_string());
            }
            let msg = dispatch_privileged_request(&cfg, &ControlRequest::Lock, &args, gui_auth)?;
            if !msg.is_empty() {
                println!("{msg}");
            }
        }
        Commands::Reload { gui_auth } => {
            let mut args = vec!["reload".to_string()];
            if let Some(c) = &cli.config {
                args.insert(0, c.to_string_lossy().to_string());
                args.insert(0, "--config".to_string());
            }
            let msg =
                dispatch_privileged_request(&cfg, &ControlRequest::ReloadConfig, &args, gui_auth)?;
            if !msg.is_empty() {
                println!("{msg}");
            }
        }
        Commands::RestartThrone { gui_auth } => {
            let mut args = vec!["restart-throne".to_string()];
            if let Some(c) = &cli.config {
                args.insert(0, c.to_string_lossy().to_string());
                args.insert(0, "--config".to_string());
            }
            let msg =
                dispatch_privileged_request(&cfg, &ControlRequest::RestartThrone, &args, gui_auth)?;
            if !msg.is_empty() {
                println!("{msg}");
            }
        }
        Commands::CheckUpdates { json: as_json } => {
            updater_cmd::run_check_updates(&cfg, as_json)?;
        }
        Commands::UpdateThrone {
            yes,
            gui_auth,
            user,
        } => {
            let eff_cfg = apply_user_override(&cfg, user)?;
            updater_cmd::run_update_throne(&eff_cfg, yes, gui_auth, cli.config.as_deref())?;
        }
        Commands::SelfUpdate {
            yes,
            gui_auth,
            user,
        } => {
            let eff_cfg = apply_user_override(&cfg, user)?;
            updater_cmd::run_self_update(&eff_cfg, yes, gui_auth, cli.config.as_deref())?;
        }
        Commands::Install { with_headless, yes } => {
            #[cfg(target_os = "linux")]
            {
                install_linux::run_install(&cfg, with_headless, yes)?;
            }
            #[cfg(target_os = "windows")]
            {
                install_windows::run_install(&cfg, with_headless, yes, cli.config.as_deref())?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                install_macos::run_install(&cfg, with_headless, yes)?;
            }
        }
        Commands::Verify => {
            #[cfg(target_os = "windows")]
            install_windows::run_verify(&cfg)?;
            #[cfg(not(target_os = "windows"))]
            install_macos::run_verify(&cfg)?;
        }
        Commands::Rollback => {
            #[cfg(target_os = "linux")]
            {
                install_linux::run_rollback(&cfg)?;
            }
            #[cfg(target_os = "windows")]
            {
                install_windows::run_rollback(&cfg)?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                install_macos::run_rollback(&cfg)?;
            }
        }
        Commands::UnlockDirect { gui_auth, user } => {
            let eff_cfg = apply_user_override(&cfg, user)?;
            #[cfg(target_os = "linux")]
            {
                install_linux::run_unlock_direct(&eff_cfg, gui_auth, cli.config.as_deref())?;
            }
            #[cfg(target_os = "windows")]
            {
                install_windows::run_unlock_direct(&eff_cfg, gui_auth, cli.config.as_deref())?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                install_macos::run_unlock_direct(&eff_cfg, gui_auth, cli.config.as_deref())?;
            }
        }
        Commands::Mode {
            target,
            gui_auth,
            user,
        } => {
            let eff_cfg = apply_user_override(&cfg, user)?;
            #[cfg(target_os = "linux")]
            {
                install_linux::run_switch_mode(&eff_cfg, &target, gui_auth, cli.config.as_deref())?;
            }
            #[cfg(target_os = "windows")]
            {
                install_windows::run_switch_mode(
                    &eff_cfg,
                    &target,
                    gui_auth,
                    cli.config.as_deref(),
                )?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                install_macos::run_switch_mode(&eff_cfg, &target, gui_auth, cli.config.as_deref())?;
            }
        }
        Commands::Stop { gui_auth, user } => {
            let eff_cfg = apply_user_override(&cfg, user)?;
            #[cfg(target_os = "linux")]
            {
                install_linux::run_stop_daemons(&eff_cfg, gui_auth, cli.config.as_deref())?;
            }
            #[cfg(target_os = "windows")]
            {
                install_windows::run_stop_daemons(&eff_cfg, gui_auth, cli.config.as_deref())?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                install_macos::run_stop_daemons(&eff_cfg, gui_auth, cli.config.as_deref())?;
            }
        }
        Commands::Start { gui_auth, user } => {
            let eff_cfg = apply_user_override(&cfg, user)?;
            #[cfg(target_os = "linux")]
            {
                install_linux::run_start_daemons(&eff_cfg, gui_auth, cli.config.as_deref())?;
            }
            #[cfg(target_os = "windows")]
            {
                install_windows::run_start_daemons(&eff_cfg, gui_auth, cli.config.as_deref())?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                install_macos::run_start_daemons(&eff_cfg, gui_auth, cli.config.as_deref())?;
            }
        }
        Commands::Uninstall {
            purge_config,
            gui_auth,
            user,
        } => {
            let eff_cfg = apply_user_override(&cfg, user)?;
            #[cfg(target_os = "linux")]
            {
                install_linux::run_uninstall(
                    &eff_cfg,
                    purge_config,
                    gui_auth,
                    cli.config.as_deref(),
                )?;
            }
            #[cfg(target_os = "windows")]
            {
                install_windows::run_uninstall(
                    &eff_cfg,
                    purge_config,
                    gui_auth,
                    cli.config.as_deref(),
                )?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                install_macos::run_uninstall(
                    &eff_cfg,
                    purge_config,
                    gui_auth,
                    cli.config.as_deref(),
                )?;
            }
        }
    }

    Ok(())
}
