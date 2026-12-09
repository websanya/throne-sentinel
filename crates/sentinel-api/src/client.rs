use crate::types::{
    LiveStats, LogsResponse, ProfilesResponse, RoutesResponse, TestJob, ThroneProfile, ThroneRoute,
    ThroneStatus,
};
use crate::wire::{ThroneKey, WireConn};
use anyhow::{Context, Result, anyhow, bail};
use sentinel_core::SentinelConfig;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Debug, Serialize)]
struct WireRequest<'a> {
    method: &'a str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    query: Option<BTreeMap<&'a str, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct WireError {
    code: String,
    message: String,
}

#[derive(Debug, Deserialize)]
struct WireResponse {
    status: u16,
    body: Option<Value>,
    error: Option<WireError>,
}

#[derive(Debug, Clone)]
pub struct ThroneClient {
    addr: String,
    key: ThroneKey,
}

impl ThroneClient {
    pub fn new(addr: impl Into<String>, key: ThroneKey) -> Self {
        Self {
            addr: addr.into(),
            key,
        }
    }

    pub fn from_config(cfg: &SentinelConfig) -> Result<Self> {
        let addr = cfg.resolve_api_addr();
        let key = if let Ok(env_key) = std::env::var("THRONE_KEY") {
            if !env_key.trim().is_empty() {
                ThroneKey::parse(&env_key)?
            } else {
                ThroneKey::from_file(&cfg.resolve_api_key_file())?
            }
        } else {
            ThroneKey::from_file(&cfg.resolve_api_key_file())?
        };
        Ok(Self::new(addr, key))
    }

    pub fn call(
        &self,
        method: &str,
        path: &str,
        query: Option<BTreeMap<&str, String>>,
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<Value> {
        let req = WireRequest {
            method,
            path,
            query,
            body,
        };
        let encoded = serde_json::to_vec(&req)?;
        let mut conn = WireConn::connect(&self.addr, &self.key, timeout)?;
        conn.send_frame(&encoded)?;
        let resp_bytes = conn.recv_frame()?;
        let resp: WireResponse =
            serde_json::from_slice(&resp_bytes).context("decode Throne API JSON response")?;

        if (200..300).contains(&resp.status) {
            Ok(resp.body.unwrap_or(Value::Null))
        } else if let Some(err) = resp.error {
            bail!("Throne API {} ({}): {}", resp.status, err.code, err.message)
        } else {
            bail!("Throne API returned HTTP status {}", resp.status)
        }
    }

    pub fn status(&self) -> Result<ThroneStatus> {
        let v = self.call("GET", "/v1/status", None, None, Duration::from_secs(5))?;
        serde_json::from_value(v).context("parse /v1/status")
    }

    pub fn profiles(&self) -> Result<Vec<ThroneProfile>> {
        let v = self.call("GET", "/v1/profiles", None, None, Duration::from_secs(5))?;
        let resp: ProfilesResponse = serde_json::from_value(v).context("parse /v1/profiles")?;
        Ok(resp.profiles)
    }

    pub fn routes(&self) -> Result<Vec<ThroneRoute>> {
        let v = self.call("GET", "/v1/routes", None, None, Duration::from_secs(5))?;
        let resp: RoutesResponse = serde_json::from_value(v).context("parse /v1/routes")?;
        Ok(resp.routes)
    }

    pub fn live_stats(&self) -> Result<LiveStats> {
        let v = self.call("GET", "/v1/stats/live", None, None, Duration::from_secs(4))?;
        serde_json::from_value(v).context("parse /v1/stats/live")
    }

    pub fn logs(&self, limit: usize) -> Result<LogsResponse> {
        let mut q = BTreeMap::new();
        q.insert("limit", limit.clamp(1, 1000).to_string());
        let v = self.call("GET", "/v1/logs", Some(q), None, Duration::from_secs(6))?;
        serde_json::from_value(v).context("parse /v1/logs")
    }

    pub fn connect_profile(&self, profile_id: i64, restart: bool) -> Result<ThroneStatus> {
        let body = json!({
            "profile": profile_id,
            "restart": restart,
            "wait": true,
            "timeout": 20
        });
        let v = self.call(
            "PUT",
            "/v1/connection",
            None,
            Some(body),
            Duration::from_secs(25),
        )?;
        serde_json::from_value(v).context("parse connect status")
    }

    pub fn connect_last(&self, restart: bool) -> Result<ThroneStatus> {
        let body = json!({
            "select": "last",
            "restart": restart,
            "wait": true,
            "timeout": 20
        });
        let v = self.call(
            "PUT",
            "/v1/connection",
            None,
            Some(body),
            Duration::from_secs(25),
        )?;
        serde_json::from_value(v).context("parse connect_last status")
    }

    pub fn connect_best(&self, group: Option<i64>, max_age_secs: u64) -> Result<ThroneStatus> {
        let mut obj = serde_json::Map::new();
        obj.insert("select".into(), json!("lowest_latency"));
        obj.insert("max_age".into(), json!(max_age_secs));
        obj.insert("wait".into(), json!(true));
        obj.insert("timeout".into(), json!(60));
        if let Some(g) = group {
            obj.insert("group".into(), json!(g));
        }
        let v = self.call(
            "PUT",
            "/v1/connection",
            None,
            Some(Value::Object(obj)),
            Duration::from_secs(65),
        )?;
        serde_json::from_value(v).context("parse connect_best status")
    }

    pub fn disconnect(&self) -> Result<ThroneStatus> {
        let body = json!({ "wait": true, "timeout": 15 });
        let v = self.call(
            "DELETE",
            "/v1/connection",
            None,
            Some(body),
            Duration::from_secs(20),
        )?;
        serde_json::from_value(v).context("parse disconnect status")
    }

    pub fn set_tun(&self, enabled: bool) -> Result<ThroneStatus> {
        let body = json!({ "tun": enabled, "wait": true, "timeout": 20 });
        let v = self.call(
            "PUT",
            "/v1/modes",
            None,
            Some(body),
            Duration::from_secs(25),
        )?;
        serde_json::from_value(v).context("parse set_tun status")
    }

    pub fn set_kill_switch(&self, enabled: bool) -> Result<Value> {
        let body = json!({ "settings": { "kill_switch": enabled } });
        self.call(
            "PUT",
            "/v1/settings",
            None,
            Some(body),
            Duration::from_secs(10),
        )
    }

    pub fn set_route(&self, route_id: i64) -> Result<ThroneStatus> {
        let body = json!({ "route": route_id, "wait": true, "timeout": 20 });
        let v = self.call(
            "PUT",
            "/v1/routes/active",
            None,
            Some(body),
            Duration::from_secs(25),
        )?;
        serde_json::from_value(v).context("parse set_route status")
    }

    pub fn test_latency(&self, group: i64) -> Result<TestJob> {
        self.test_kind("latency", Some(group), None, 60)
    }

    pub fn test_kind(
        &self,
        kind: &str,
        group: Option<i64>,
        profiles: Option<&[i64]>,
        timeout_secs: u64,
    ) -> Result<TestJob> {
        let mut obj = serde_json::Map::new();
        obj.insert("kind".into(), json!(kind));
        obj.insert("wait".into(), json!(true));
        obj.insert("timeout".into(), json!(timeout_secs));
        if let Some(ids) = profiles {
            if !ids.is_empty() {
                obj.insert("profiles".into(), json!(ids));
            }
        } else if let Some(g) = group {
            obj.insert("group".into(), json!(g));
        }
        let v = self.call(
            "POST",
            "/v1/tests",
            None,
            Some(Value::Object(obj)),
            Duration::from_secs(timeout_secs + 15),
        )?;
        serde_json::from_value(v).map_err(|e| anyhow!("parse test job: {e}"))
    }

    pub fn shutdown(&self) -> Result<()> {
        let _ = self.call("POST", "/v1/shutdown", None, None, Duration::from_secs(5))?;
        Ok(())
    }

    pub fn restart(&self) -> Result<()> {
        let _ = self.call("POST", "/v1/restart", None, None, Duration::from_secs(10))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{derive_session_keys, make_nonce};
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn start_mock_throne_server(server_key: [u8; 32], max_conns: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        thread::spawn(move || {
            for stream in listener.incoming().take(max_conns) {
                let Ok(mut stream) = stream else { continue };
                let mut client_hello = [0u8; 17];
                if stream.read_exact(&mut client_hello).is_err() {
                    continue;
                }
                if client_hello[0] != 0x01 {
                    continue;
                }
                let mut c_rand = [0u8; 16];
                c_rand.copy_from_slice(&client_hello[1..17]);
                let s_rand = [0xAAu8; 16];
                if stream.write_all(&s_rand).is_err() {
                    continue;
                }
                let (k_c2s, k_s2c) = derive_session_keys(&server_key, &s_rand, &c_rand);
                let rx = ChaCha20Poly1305::new_from_slice(&k_c2s).unwrap();
                let tx = ChaCha20Poly1305::new_from_slice(&k_s2c).unwrap();

                let mut len_be = [0u8; 4];
                if stream.read_exact(&mut len_be).is_err() {
                    continue;
                }
                let sealed_len = u32::from_be_bytes(len_be) as usize;
                let mut sealed = vec![0u8; sealed_len];
                if stream.read_exact(&mut sealed).is_err() {
                    continue;
                }
                let nonce0 = Nonce::from(make_nonce(0));
                let Ok(plain) = rx.decrypt(
                    &nonce0,
                    Payload {
                        msg: &sealed,
                        aad: &len_be,
                    },
                ) else {
                    // Wrong key -> close without reply
                    continue;
                };

                let req: Value = serde_json::from_slice(&plain).unwrap();
                let method = req["method"].as_str().unwrap_or("");
                let path = req["path"].as_str().unwrap_or("");

                let resp_json = match (method, path) {
                    ("GET", "/v1/status") => json!({
                        "status": 200,
                        "body": {
                            "version": "1.4.6",
                            "state": "running",
                            "core": true,
                            "tun": true,
                            "kill_switch": "armed",
                            "capabilities": { "headless": true, "kill_switch": true, "tun": true },
                            "profile": {
                                "id": 29,
                                "group": 1,
                                "name": "Relay-Primary",
                                "type": "vless",
                                "address": "198.51.100.10:443",
                                "running": true,
                                "latency_ms": 62
                            }
                        }
                    }),
                    ("GET", "/v1/profiles") => json!({
                        "status": 200,
                        "body": {
                            "profiles": [
                                {
                                    "id": 1,
                                    "group": 1,
                                    "name": "Healthy-Exit",
                                    "type": "vless",
                                    "latency_ms": 48,
                                    "download_bps": 45_000_000,
                                    "upload_bps": 22_000_000,
                                    "running": true
                                },
                                {
                                    "id": 2,
                                    "group": 1,
                                    "name": "Stalled-Exit",
                                    "type": "vless",
                                    "latency_ms": 55,
                                    "download_bps": -1,
                                    "upload_bps": -1,
                                    "running": false
                                }
                            ]
                        }
                    }),
                    ("POST", "/v1/tests") => json!({
                        "status": 200,
                        "body": {
                            "id": "job-42",
                            "kind": req["body"]["kind"].as_str().unwrap_or("latency"),
                            "state": "done"
                        }
                    }),
                    _ => json!({
                        "status": 404,
                        "error": { "code": "not_found", "message": "unknown route" }
                    }),
                };

                let resp_bytes = serde_json::to_vec(&resp_json).unwrap();
                let resp_len_be = ((resp_bytes.len() + 16) as u32).to_be_bytes();
                let resp_sealed = tx
                    .encrypt(
                        &nonce0,
                        Payload {
                            msg: &resp_bytes,
                            aad: &resp_len_be,
                        },
                    )
                    .unwrap();
                let _ = stream.write_all(&resp_len_be);
                let _ = stream.write_all(&resp_sealed);
                let _ = stream.flush();
            }
        });

        addr
    }

    #[test]
    fn mock_throne_api_status_profiles_fake_green_and_tests() {
        use rand::RngCore;

        let mut rng = rand::rng();
        let key_bytes: [u8; 32] = std::array::from_fn(|_| rng.next_u32() as u8);
        let addr = start_mock_throne_server(key_bytes, 4);
        let client = ThroneClient::new(&addr, ThroneKey::from_raw(key_bytes));

        let st = client.status().unwrap();
        assert_eq!(st.version, "1.4.6");
        assert!(st.capabilities.headless);
        assert_eq!(st.kill_switch, "armed");
        assert_eq!(st.profile.unwrap().id, 29);

        let profiles = client.profiles().unwrap();
        assert_eq!(profiles.len(), 2);
        assert!(!profiles[0].is_fake_green());
        assert!(profiles[1].is_fake_green());

        let job = client.test_kind("speed", None, Some(&[1, 2]), 30).unwrap();
        assert_eq!(job.state, "done");
        assert_eq!(job.kind, "speed");

        // Wrong key must fail authentication cleanly
        let mut wrong_key = key_bytes;
        wrong_key[0] ^= 0xFF;
        let bad_client = ThroneClient::new(&addr, ThroneKey::from_raw(wrong_key));
        assert!(bad_client.status().is_err());
    }
}
