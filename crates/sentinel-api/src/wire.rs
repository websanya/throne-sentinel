use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

pub const KEY_SIZE: usize = 32;
const PROTO_VERSION: u8 = 0x01;
const MAX_CLIENT_FRAME: usize = 1024 * 1024;
const MAX_SERVER_FRAME: usize = 64 * 1024 * 1024;

#[derive(Clone)]
pub struct ThroneKey {
    bytes: [u8; KEY_SIZE],
}

impl fmt::Debug for ThroneKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ThroneKey(redacted)")
    }
}

impl ThroneKey {
    pub fn parse(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        let decoded = URL_SAFE_NO_PAD
            .decode(trimmed.as_bytes())
            .context("invalid Throne API key (expected 43-char base64url without padding)")?;
        let bytes: [u8; KEY_SIZE] = decoded.try_into().map_err(|v: Vec<u8>| {
            anyhow!(
                "invalid Throne API key length: got {} bytes, expected {}",
                v.len(),
                KEY_SIZE
            )
        })?;
        Ok(Self { bytes })
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path)
            .with_context(|| format!("failed to read Throne API key file {}", path.display()))?;
        let text = decode_key_bytes(&raw);
        Self::parse(&text)
    }

    pub fn from_raw(bytes: [u8; KEY_SIZE]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.bytes
    }
}

fn decode_key_bytes(b: &[u8]) -> String {
    if let Some(rest) = b.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = b.strip_prefix(&[0xFF, 0xFE, 0x00, 0x00]) {
        return rest
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .filter_map(|c| char::from_u32(u32::from_le_bytes(c)))
            .collect();
    }
    if let Some(rest) = b.strip_prefix(&[0x00, 0x00, 0xFE, 0xFF]) {
        return rest
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .filter_map(|c| char::from_u32(u32::from_be_bytes(c)))
            .collect();
    }
    if let Some(rest) = b.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = b.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(b).into_owned()
}

pub fn derive_session_keys(
    key: &[u8; KEY_SIZE],
    server_hello: &[u8; 16],
    client_hello: &[u8; 16],
) -> ([u8; 32], [u8; 32]) {
    let mut mac_c2s =
        <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac_c2s.update(b"throne-api/1 c2s");
    mac_c2s.update(server_hello);
    mac_c2s.update(client_hello);
    let c2s_res = mac_c2s.finalize().into_bytes();

    let mut mac_s2c =
        <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac_s2c.update(b"throne-api/1 s2c");
    mac_s2c.update(server_hello);
    mac_s2c.update(client_hello);
    let s2c_res = mac_s2c.finalize().into_bytes();

    let k_c2s: [u8; 32] = c2s_res.into();
    let k_s2c: [u8; 32] = s2c_res.into();
    (k_c2s, k_s2c)
}

pub(crate) fn make_nonce(counter: u64) -> [u8; 12] {
    let full = u128::from(counter).to_be_bytes();
    full[4..16].try_into().expect("12-byte nonce slice")
}

pub struct WireConn {
    stream: TcpStream,
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    tx_counter: u64,
    rx_counter: u64,
}

impl WireConn {
    pub fn connect(addr: &str, key: &ThroneKey, timeout: Duration) -> Result<Self> {
        let sock_addr = addr
            .to_socket_addrs()
            .with_context(|| format!("resolve Throne API address '{addr}'"))?
            .next()
            .ok_or_else(|| anyhow!("no socket address resolved for '{addr}'"))?;

        let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(5))
            .with_context(|| format!("connect to Throne API at {addr}"))?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let _ = stream.set_nodelay(true);

        let mut c_rand = [0u8; 16];
        rand::rng().fill_bytes(&mut c_rand);
        let mut client_hello = [0u8; 17];
        client_hello[0] = PROTO_VERSION;
        client_hello[1..17].copy_from_slice(&c_rand);

        stream
            .write_all(&client_hello)
            .context("write Throne ClientHello")?;
        stream.flush().ok();

        let mut server_hello = [0u8; 16];
        stream
            .read_exact(&mut server_hello)
            .context("read Throne ServerHello (check if API key/version matches)")?;

        let (k_c2s, k_s2c) = derive_session_keys(key.as_bytes(), &server_hello, &c_rand);
        let tx_cipher = ChaCha20Poly1305::new_from_slice(&k_c2s).expect("32-byte key");
        let rx_cipher = ChaCha20Poly1305::new_from_slice(&k_s2c).expect("32-byte key");

        Ok(Self {
            stream,
            tx_cipher,
            rx_cipher,
            tx_counter: 0,
            rx_counter: 0,
        })
    }

    pub fn send_frame(&mut self, plaintext: &[u8]) -> Result<()> {
        let sealed_len = plaintext.len() + 16;
        if sealed_len > MAX_CLIENT_FRAME {
            bail!("request frame exceeds 1 MiB limit ({sealed_len} bytes)");
        }
        let len_be = (sealed_len as u32).to_be_bytes();
        let nonce_bytes = make_nonce(self.tx_counter);
        let nonce = Nonce::from(nonce_bytes);
        let sealed = self
            .tx_cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &len_be,
                },
            )
            .map_err(|_| anyhow!("ChaCha20-Poly1305 encryption failed"))?;
        self.tx_counter = self
            .tx_counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("tx counter overflow"))?;

        self.stream.write_all(&len_be)?;
        self.stream.write_all(&sealed)?;
        self.stream.flush()?;
        Ok(())
    }

    pub fn recv_frame(&mut self) -> Result<Vec<u8>> {
        let mut len_be = [0u8; 4];
        self.stream
            .read_exact(&mut len_be)
            .context("read Throne response length (authentication failed or closed)")?;
        let sealed_len = u32::from_be_bytes(len_be) as usize;
        if !(16..=MAX_SERVER_FRAME).contains(&sealed_len) {
            bail!("invalid Throne response frame length: {sealed_len}");
        }
        let mut sealed = vec![0u8; sealed_len];
        self.stream
            .read_exact(&mut sealed)
            .context("read Throne response frame body")?;

        let nonce_bytes = make_nonce(self.rx_counter);
        let nonce = Nonce::from(nonce_bytes);
        let plaintext = self
            .rx_cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed,
                    aad: &len_be,
                },
            )
            .map_err(|_| anyhow!("Throne frame authentication failed (wrong API key?)"))?;
        self.rx_counter = self
            .rx_counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("rx counter overflow"))?;
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random_test_array<const N: usize>() -> [u8; N] {
        let mut rng = rand::rng();
        std::array::from_fn(|_| rng.next_u32() as u8)
    }

    #[test]
    fn key_redacts_on_debug() {
        let k = ThroneKey::from_raw(random_test_array::<32>());
        assert_eq!(format!("{k:?}"), "ThroneKey(redacted)");
    }

    #[test]
    fn session_key_derivation_is_distinct_per_direction() {
        let k = random_test_array::<32>();
        let s = random_test_array::<16>();
        let c = random_test_array::<16>();
        let (c2s, s2c) = derive_session_keys(&k, &s, &c);
        assert_ne!(c2s, s2c);
        assert_eq!(c2s.len(), 32);
    }

    #[test]
    fn aead_roundtrip_matches_protocol() {
        let k = random_test_array::<32>();
        let s = random_test_array::<16>();
        let c = random_test_array::<16>();
        let (k_c2s, _) = derive_session_keys(&k, &s, &c);
        let cipher = ChaCha20Poly1305::new_from_slice(&k_c2s).unwrap();
        let msg = br#"{"method":"GET","path":"/v1/status"}"#;
        let len_be = ((msg.len() + 16) as u32).to_be_bytes();
        let nonce_bytes = make_nonce(0);
        let nonce = Nonce::from(nonce_bytes);
        let sealed = cipher
            .encrypt(&nonce, Payload { msg, aad: &len_be })
            .unwrap();
        let opened = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed,
                    aad: &len_be,
                },
            )
            .unwrap();
        assert_eq!(opened, msg);
    }
}
