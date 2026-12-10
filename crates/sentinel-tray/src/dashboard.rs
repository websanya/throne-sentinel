use crate::state::{
    SharedSnapshot, build_diagnostics_text, copy_to_clipboard, lock_snapshot, refresh_state,
    run_cli_privileged,
};
use sentinel_api::ThroneClient;
use sentinel_core::SentinelConfig;
use serde::Deserialize;
use serde_json::json;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tiny_http::{Header, Method, Response, Server, StatusCode};

const DASHBOARD_HTML: &str = include_str!("dashboard.html");
const DASHBOARD_CSS: &str = include_str!("dashboard.css");
const DASHBOARD_JS: &str = include_str!("dashboard.js");

const MAX_ACTION_BODY_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 16;

const CSP_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[derive(Debug, Deserialize)]
struct ActionBody {
    action: String,
    profile_id: Option<i64>,
    minutes: Option<u64>,
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("valid static HTTP header")
}

fn with_security_headers<R: Read>(resp: Response<R>) -> Response<R> {
    resp.with_header(header("Content-Security-Policy", CSP_POLICY))
        .with_header(header("X-Content-Type-Options", "nosniff"))
        .with_header(header("X-Frame-Options", "DENY"))
        .with_header(header("Referrer-Policy", "no-referrer"))
        .with_header(header("Cache-Control", "no-store"))
}

fn json_response(status: u16, body: serde_json::Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let data = body.to_string().into_bytes();
    with_security_headers(
        Response::from_data(data)
            .with_status_code(StatusCode(status))
            .with_header(header("Content-Type", "application/json; charset=utf-8")),
    )
}

fn text_response(content_type: &str, body: &'static str) -> Response<std::io::Cursor<Vec<u8>>> {
    with_security_headers(
        Response::from_string(body).with_header(header("Content-Type", content_type)),
    )
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn has_valid_token_header(req: &tiny_http::Request, token: &str) -> bool {
    req.headers()
        .iter()
        .any(|h| h.field.equiv("X-Sentinel-Token") && constant_time_eq(h.value.as_str(), token))
}

fn is_allowed_host(req: &tiny_http::Request, port: u16) -> bool {
    let allowed_ip = format!("127.0.0.1:{port}");
    let allowed_lh = format!("localhost:{port}");
    let allowed_v6 = format!("[::1]:{port}");
    for h in req.headers() {
        if h.field.equiv("Host") {
            let v = h.value.as_str().trim().to_ascii_lowercase();
            return v == allowed_ip || v == allowed_lh || v == allowed_v6;
        }
    }
    true
}

fn is_allowed_origin(req: &tiny_http::Request, port: u16) -> bool {
    let allowed_ip = format!("http://127.0.0.1:{port}");
    let allowed_lh = format!("http://localhost:{port}");
    let allowed_v6 = format!("http://[::1]:{port}");
    for h in req.headers() {
        if h.field.equiv("Origin") {
            let v = h.value.as_str().trim().to_ascii_lowercase();
            return v == allowed_ip || v == allowed_lh || v == allowed_v6;
        }
    }
    true
}

fn read_bounded_body(req: &mut tiny_http::Request, max_bytes: usize) -> Result<String, ()> {
    let mut buf = Vec::new();
    let mut limited = req.as_reader().take((max_bytes + 1) as u64);
    if limited.read_to_end(&mut buf).is_err() {
        return Err(());
    }
    if buf.len() > max_bytes {
        return Err(());
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn start_dashboard_server<F>(
    cfg: SentinelConfig,
    shared: SharedSnapshot,
    token: String,
    notify_ui: F,
) -> Option<String>
where
    F: Fn() + Send + Sync + 'static,
{
    let addr: SocketAddr = cfg.sentinel.dashboard_addr.parse().ok()?;
    if !addr.ip().is_loopback() {
        eprintln!(
            "[tray] refusing to bind dashboard on non-loopback address {}",
            addr
        );
        return None;
    }

    let mut retries = 4;
    let server = loop {
        match Server::http(addr) {
            Ok(server) => break server,
            Err(error)
                if retries > 0
                    && error
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::AddrInUse) =>
            {
                retries -= 1;
                thread::sleep(Duration::from_millis(100));
            }
            Err(error) => {
                eprintln!("[tray] dashboard HTTP bind failed on {addr}: {error}");
                return None;
            }
        }
    };
    let actual_addr = server.server_addr().to_ip().unwrap_or(addr);
    let port = actual_addr.port();
    let bound_url = format!("http://{actual_addr}/#token={token}");

    let notify_ui = Arc::new(notify_ui);
    let active_reqs = Arc::new(AtomicUsize::new(0));

    thread::spawn(move || {
        for req in server.incoming_requests() {
            let prev = active_reqs.fetch_add(1, Ordering::AcqRel);
            if prev >= MAX_CONCURRENT_REQUESTS {
                active_reqs.fetch_sub(1, Ordering::AcqRel);
                let _ = req.respond(json_response(
                    503,
                    json!({"ok": false, "message": "server busy"}),
                ));
                continue;
            }

            let cfg_w = cfg.clone();
            let shared_w = Arc::clone(&shared);
            let token_w = token.clone();
            let notify_w = Arc::clone(&notify_ui);
            let active_w = Arc::clone(&active_reqs);

            thread::spawn(move || {
                struct ReqGuard(Arc<AtomicUsize>);
                impl Drop for ReqGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = ReqGuard(active_w);
                handle_http_request(req, &cfg_w, &shared_w, &token_w, port, notify_w.as_ref());
            });
        }
    });

    Some(bound_url)
}

fn handle_http_request<F>(
    mut req: tiny_http::Request,
    cfg: &SentinelConfig,
    shared: &SharedSnapshot,
    token: &str,
    port: u16,
    notify_ui: &F,
) where
    F: Fn(),
{
    if !is_allowed_host(&req, port) {
        let _ = req.respond(json_response(
            403,
            json!({"ok": false, "message": "forbidden host"}),
        ));
        return;
    }

    let path = req.url().split('?').next().unwrap_or("/");

    match (req.method(), path) {
        (&Method::Get, "/") => {
            let _ = req.respond(text_response("text/html; charset=utf-8", DASHBOARD_HTML));
        }
        (&Method::Get, "/styles.css") => {
            let _ = req.respond(text_response("text/css; charset=utf-8", DASHBOARD_CSS));
        }
        (&Method::Get, "/app.js") => {
            let _ = req.respond(text_response(
                "application/javascript; charset=utf-8",
                DASHBOARD_JS,
            ));
        }
        (&Method::Get, "/api/state") => {
            if !has_valid_token_header(&req, token) {
                let _ = req.respond(json_response(
                    401,
                    json!({"ok": false, "message": "unauthorized"}),
                ));
                return;
            }
            let snap = lock_snapshot(shared).clone();
            let _ = req.respond(json_response(
                200,
                serde_json::to_value(snap).unwrap_or(json!({})),
            ));
        }
        (&Method::Get, "/api/logs") => {
            if !has_valid_token_header(&req, token) {
                let _ = req.respond(json_response(
                    401,
                    json!({"ok": false, "message": "unauthorized"}),
                ));
                return;
            }
            let body = match ThroneClient::from_config(cfg).and_then(|c| c.logs(50)) {
                Ok(l) => serde_json::to_value(l).unwrap_or(json!({"lines": []})),
                Err(e) => json!({"lines": [{"seq": 0, "time": 0, "text": format!("error: {e}")}]}),
            };
            let _ = req.respond(json_response(200, body));
        }
        (&Method::Post, "/api/action") => {
            if !is_allowed_origin(&req, port) {
                let _ = req.respond(json_response(
                    403,
                    json!({"ok": false, "message": "forbidden origin"}),
                ));
                return;
            }
            if !has_valid_token_header(&req, token) {
                let _ = req.respond(json_response(
                    401,
                    json!({"ok": false, "message": "unauthorized"}),
                ));
                return;
            }
            let Ok(raw) = read_bounded_body(&mut req, MAX_ACTION_BODY_BYTES) else {
                let _ = req.respond(json_response(
                    413,
                    json!({"ok": false, "message": "request body exceeds 64 KiB limit"}),
                ));
                return;
            };
            let parsed: Result<ActionBody, _> = serde_json::from_str(&raw);
            let (ok, msg) = match parsed {
                Ok(act) => handle_action(cfg, shared, act),
                Err(e) => (false, format!("invalid request: {e}")),
            };
            {
                let mut g = lock_snapshot(shared);
                g.last_action_msg = Some(msg.clone());
            }
            notify_ui();
            let _ = req.respond(json_response(200, json!({"ok": ok, "message": msg})));
        }
        _ => {
            let _ = req.respond(json_response(
                404,
                json!({"ok": false, "message": "not found"}),
            ));
        }
    }
}

fn handle_action(cfg: &SentinelConfig, shared: &SharedSnapshot, act: ActionBody) -> (bool, String) {
    match act.action.as_str() {
        "refresh" => {
            refresh_state(cfg, shared, false, false);
            (true, "State refreshed".to_string())
        }
        "check_egress" => {
            refresh_state(cfg, shared, true, false);
            (true, "Egress checked".to_string())
        }
        "check_updates" => {
            refresh_state(cfg, shared, false, true);
            (
                true,
                "Checked GitHub releases for Throne & Sentinel".to_string(),
            )
        }
        "connect" => {
            let Some(id) = act.profile_id else {
                return (false, "missing profile_id".to_string());
            };
            match ThroneClient::from_config(cfg).and_then(|c| c.connect_profile(id, false)) {
                Ok(st) => {
                    refresh_state(cfg, shared, true, false);
                    let name = st
                        .profile
                        .map(|p| p.display_name())
                        .unwrap_or_else(|| format!("#{id}"));
                    (true, format!("Connected to {name}"))
                }
                Err(e) => (false, format!("Connect failed: {e}")),
            }
        }
        "reconnect" => match ThroneClient::from_config(cfg).and_then(|c| c.connect_last(true)) {
            Ok(_) => {
                refresh_state(cfg, shared, true, false);
                (true, "Reconnected active profile".to_string())
            }
            Err(e) => (false, format!("Reconnect failed: {e}")),
        },
        "best" => match ThroneClient::from_config(cfg)
            .and_then(|c| c.connect_best(Some(cfg.throne.default_group), 60))
        {
            Ok(st) => {
                refresh_state(cfg, shared, true, false);
                let name = st
                    .profile
                    .map(|p| p.display_name())
                    .unwrap_or_else(|| "best".into());
                (true, format!("Switched to best profile: {name}"))
            }
            Err(e) => (false, format!("Best profile failed: {e}")),
        },
        "disconnect" => match ThroneClient::from_config(cfg).and_then(|c| c.disconnect()) {
            Ok(_) => {
                refresh_state(cfg, shared, false, false);
                (true, "Disconnected".to_string())
            }
            Err(e) => (false, format!("Disconnect failed: {e}")),
        },
        "test_latencies" => match ThroneClient::from_config(cfg)
            .and_then(|c| c.test_latency(cfg.throne.default_group))
        {
            Ok(_) => {
                refresh_state(cfg, shared, false, false);
                (true, "Latency test completed".to_string())
            }
            Err(e) => (false, format!("Latency test failed: {e}")),
        },
        "deep_test" => match ThroneClient::from_config(cfg) {
            Ok(c) => {
                let grp = cfg.throne.default_group;
                let _ = c.test_kind("latency", Some(grp), None, 60);
                let _ = c.test_kind("ip", Some(grp), None, 90);
                let reachable: Vec<i64> = c
                    .profiles()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|p| p.group == grp && p.latency_ms > 0)
                    .map(|p| p.id)
                    .collect();
                let res = if reachable.is_empty() {
                    Ok(())
                } else {
                    c.test_kind("speed", None, Some(&reachable), 240)
                        .map(|_| ())
                };
                refresh_state(cfg, shared, false, false);
                match res {
                    Ok(()) => (
                        true,
                        "Anti-TSPU Deep Test completed (check Fake-Green badges)".into(),
                    ),
                    Err(e) => (false, format!("Deep test error: {e}")),
                }
            }
            Err(e) => (false, format!("Throne API error: {e}")),
        },
        "copy_diag" => {
            let snap = lock_snapshot(shared).clone();
            let text = build_diagnostics_text(cfg, &snap);
            match copy_to_clipboard(&text) {
                Ok(_) => (true, "Diagnostics copied to clipboard".to_string()),
                Err(e) => (false, format!("Clipboard error: {e}")),
            }
        }
        "bypass" => {
            let mins = act
                .minutes
                .unwrap_or(5)
                .clamp(1, cfg.firewall.max_bypass_minutes);
            let mins_s = mins.to_string();
            match run_cli_privileged(&["bypass", &mins_s, "--gui-auth"]) {
                Ok(m) => {
                    refresh_state(cfg, shared, false, false);
                    (
                        true,
                        if m.is_empty() {
                            format!("Bypass active for {mins}m")
                        } else {
                            m
                        },
                    )
                }
                Err(e) => (false, format!("Bypass failed: {e}")),
            }
        }
        "lock" => match run_cli_privileged(&["lock", "--gui-auth"]) {
            Ok(m) => {
                refresh_state(cfg, shared, false, false);
                (
                    true,
                    if m.is_empty() {
                        "Fail-closed guard armed".into()
                    } else {
                        m
                    },
                )
            }
            Err(e) => (false, format!("Lock failed: {e}")),
        },
        "restart_throne" => match run_cli_privileged(&["restart-throne", "--gui-auth"]) {
            Ok(m) => {
                refresh_state(cfg, shared, true, false);
                (
                    true,
                    if m.is_empty() {
                        "Restarted Throne headless".into()
                    } else {
                        m
                    },
                )
            }
            Err(e) => (false, format!("Restart failed: {e}")),
        },
        "unlock_direct" => match run_cli_privileged(&["unlock-direct", "--gui-auth"]) {
            Ok(m) => {
                refresh_state(cfg, shared, true, false);
                (
                    true,
                    if m.is_empty() {
                        "Unlocked to DIRECT internet".into()
                    } else {
                        m
                    },
                )
            }
            Err(e) => (false, format!("Unlock failed: {e}")),
        },
        "mode_gui" => match run_cli_privileged(&["mode", "gui", "--gui-auth"]) {
            Ok(m) => {
                refresh_state(cfg, shared, true, false);
                (
                    true,
                    if m.is_empty() {
                        "Switched to desktop Throne GUI".into()
                    } else {
                        m
                    },
                )
            }
            Err(e) => (false, format!("Switch to GUI failed: {e}")),
        },
        "mode_headless" => match run_cli_privileged(&["mode", "headless", "--gui-auth"]) {
            Ok(m) => {
                refresh_state(cfg, shared, true, false);
                (
                    true,
                    if m.is_empty() {
                        "Switched to Throne Headless".into()
                    } else {
                        m
                    },
                )
            }
            Err(e) => (false, format!("Switch to Headless failed: {e}")),
        },
        "stop_daemons" => match run_cli_privileged(&["stop", "--gui-auth"]) {
            Ok(m) => {
                refresh_state(cfg, shared, true, false);
                (
                    true,
                    if m.is_empty() {
                        "Unloaded all daemons (pure DIRECT)".into()
                    } else {
                        m
                    },
                )
            }
            Err(e) => (false, format!("Stop daemons failed: {e}")),
        },
        "start_daemons" => match run_cli_privileged(&["start", "--gui-auth"]) {
            Ok(m) => {
                refresh_state(cfg, shared, true, false);
                (
                    true,
                    if m.is_empty() {
                        "Started guard & headless daemons".into()
                    } else {
                        m
                    },
                )
            }
            Err(e) => (false, format!("Start daemons failed: {e}")),
        },
        "update_throne" => {
            crate::state::notify_os(
                "Throne Sentinel",
                "Downloading & verifying Throne update (admin confirmation required)...",
            );
            match run_cli_privileged(&["update-throne", "--yes", "--gui-auth"]) {
                Ok(m) => {
                    refresh_state(cfg, shared, true, true);
                    let msg = if m.is_empty() {
                        "Throne updated successfully".to_string()
                    } else {
                        m.lines().last().unwrap_or("Throne updated").to_string()
                    };
                    crate::state::notify_os("Throne Updated", &msg);
                    (true, msg)
                }
                Err(e) => {
                    let msg = format!("Throne update failed: {e}");
                    crate::state::notify_os("Throne Update Failed", &msg);
                    (false, msg)
                }
            }
        }
        "self_update" => {
            crate::state::notify_os(
                "Throne Sentinel",
                "Checking & installing Throne Sentinel update...",
            );
            match run_cli_privileged(&["self-update", "--yes", "--gui-auth"]) {
                Ok(m) => {
                    refresh_state(cfg, shared, false, true);
                    let msg = if m.is_empty() {
                        "Throne Sentinel updated".to_string()
                    } else {
                        m.lines()
                            .last()
                            .unwrap_or("Throne Sentinel updated")
                            .to_string()
                    };
                    crate::state::notify_os("Throne Sentinel Updated", &msg);
                    (true, msg)
                }
                Err(e) => {
                    let msg = format!("Self-update failed: {e}");
                    crate::state::notify_os("Self-Update Failed", &msg);
                    (false, msg)
                }
            }
        }
        other => (false, format!("unknown action '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppSnapshot;
    use std::sync::Mutex;

    fn spawn_test_dashboard() -> (String, String) {
        let mut cfg = SentinelConfig::default();
        cfg.sentinel.dashboard_addr = "127.0.0.1:0".to_string();
        let shared: SharedSnapshot = Arc::new(Mutex::new(AppSnapshot::default()));
        let token = "deadbeefcafebabe0123456789abcdef".to_string();
        let url = start_dashboard_server(cfg, shared, token.clone(), || {}).unwrap();
        assert!(url.contains("/#token="));
        let base = url.split("/#").next().unwrap().to_string();
        (base, token)
    }

    #[test]
    fn dashboard_enforces_auth_headers_origin_and_body_limits() {
        let (base, token) = spawn_test_dashboard();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();

        // 1. Static HTML & JS serve with strict security headers and zero innerHTML
        let r_html = agent.get(&format!("{base}/")).call().unwrap();
        assert_eq!(r_html.status(), 200);
        assert!(r_html.headers().get("content-security-policy").is_some());
        assert_eq!(
            r_html
                .headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            r_html
                .headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert_eq!(
            r_html
                .headers()
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );

        let r_js = agent.get(&format!("{base}/app.js")).call().unwrap();
        assert_eq!(r_js.status(), 200);
        let js_text = r_js.into_body().read_to_string().unwrap();
        assert!(!js_text.contains("innerHTML"));
        assert!(!js_text.contains("outerHTML"));

        // 2. /api/state rejects missing token AND query-string token
        let r_unauth = agent.get(&format!("{base}/api/state")).call().unwrap();
        assert_eq!(r_unauth.status(), 401);

        let r_query = agent
            .get(&format!("{base}/api/state?token={token}"))
            .call()
            .unwrap();
        assert_eq!(r_query.status(), 401);

        // 3. /api/state accepts X-Sentinel-Token header
        let r_ok = agent
            .get(&format!("{base}/api/state"))
            .header("X-Sentinel-Token", &token)
            .call()
            .unwrap();
        assert_eq!(r_ok.status(), 200);

        // 4. DNS rebinding Host rejected with 403
        let r_host = agent
            .get(&format!("{base}/api/state"))
            .header("Host", "evil.example:18999")
            .header("X-Sentinel-Token", &token)
            .call()
            .unwrap();
        assert_eq!(r_host.status(), 403);

        // 5. Cross-origin POST rejected with 403
        let r_origin = agent
            .post(&format!("{base}/api/action"))
            .header("Origin", "https://evil.example")
            .header("X-Sentinel-Token", &token)
            .send(r#"{"action":"refresh"}"#)
            .unwrap();
        assert_eq!(r_origin.status(), 403);

        // 6. Oversized POST (>64 KiB) rejected with 413
        let huge = "x".repeat(MAX_ACTION_BODY_BYTES + 1024);
        let r_big = agent
            .post(&format!("{base}/api/action"))
            .header("X-Sentinel-Token", &token)
            .send(huge.as_str())
            .unwrap();
        assert_eq!(r_big.status(), 413);
    }

    #[test]
    fn refuses_non_loopback_bind_address() {
        let mut cfg = SentinelConfig::default();
        cfg.sentinel.dashboard_addr = "0.0.0.0:18999".to_string();
        let shared: SharedSnapshot = Arc::new(Mutex::new(AppSnapshot::default()));
        assert!(start_dashboard_server(cfg, shared, "tok".into(), || {}).is_none());
    }
}
