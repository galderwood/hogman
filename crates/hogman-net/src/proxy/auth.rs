use std::fmt;
use std::net::SocketAddr;

use http::HeaderValue;
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{NetError, Result};

/// Fixed username embedded in the loopback proxy URL.
pub const LOOPBACK_PROXY_USERNAME: &str = "hogman";

/// In-memory 256-bit secret encoded as 64 lowercase hex characters for loopback proxy auth.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ProxySecret {
    hex64: String,
    expected_basic_b64: String,
}

impl fmt::Debug for ProxySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxySecret(<redacted>)")
    }
}

impl ProxySecret {
    /// Generates a fresh 256-bit CSPRNG secret backed by `aws-lc-rs`.
    pub fn generate() -> Result<Self> {
        let mut raw = Zeroizing::new([0u8; 32]);
        rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut *raw)
            .map_err(|_| NetError::Proxy("CSPRNG failed generating proxy secret".to_string()))?;
        Ok(Self::from_raw_bytes(&raw))
    }

    /// Constructs a [`ProxySecret`] from 32 raw secret bytes.
    pub fn from_raw_bytes(raw: &[u8; 32]) -> Self {
        let hex64 = encode_lower_hex(raw);
        let userpass = Zeroizing::new(format!("{LOOPBACK_PROXY_USERNAME}:{hex64}"));
        let expected_basic_b64 = base64_encode(userpass.as_bytes());
        Self {
            hex64,
            expected_basic_b64,
        }
    }

    /// Builds the `http://hogman:<hex64>@127.0.0.1:<port>` URL consumed by `iroh::Builder::proxy_url`.
    pub fn build_loopback_url(&self, addr: SocketAddr) -> Url {
        let raw = format!(
            "http://{LOOPBACK_PROXY_USERNAME}:{}@{}:{}",
            self.hex64,
            addr.ip(),
            addr.port()
        );
        Url::parse(&raw).expect("loopback proxy URL is always syntactically valid")
    }

    /// Constant-time verification of a `Proxy-Authorization: Basic <b64>` header value.
    pub fn verify_proxy_authorization(&self, header_value: &str) -> bool {
        let mut parts = header_value.split_ascii_whitespace();
        let Some(scheme) = parts.next() else {
            return false;
        };
        let Some(token) = parts.next() else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }
        bool::from(token.as_bytes().ct_eq(self.expected_basic_b64.as_bytes()))
    }
}

/// Builds a `Basic ...` `Proxy-Authorization` header value from a URL's userinfo, if present.
pub(crate) fn basic_proxy_auth_header_from_url(url: &Url) -> Option<HeaderValue> {
    if url.username().is_empty() && url.password().is_none() {
        return None;
    }
    let user = Zeroizing::new(percent_decode(url.username().as_bytes()));
    let pass = Zeroizing::new(percent_decode(
        url.password().unwrap_or_default().as_bytes(),
    ));
    let mut combined = Zeroizing::new(Vec::with_capacity(user.len() + 1 + pass.len()));
    combined.extend_from_slice(&user);
    combined.push(b':');
    combined.extend_from_slice(&pass);
    let encoded = Zeroizing::new(base64_encode(&combined));
    let raw_hdr = Zeroizing::new(format!("Basic {}", encoded.as_str()));
    let mut val = HeaderValue::from_str(&raw_hdr).ok()?;
    val.set_sensitive(true);
    Some(val)
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(input[i + 1]), hex_nibble(input[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
