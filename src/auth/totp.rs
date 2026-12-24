/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! RFC 6238 TOTP (6-digit, 30s period, HMAC-SHA1) with CSPRNG 160-bit Base32 secret generation,
//! `otpauth://` provisioning URI builder, accessible SVG QR rendering, constant-time verification
//! across `±1` clock step, and bounded TTL replay protection.

use hmac::{Hmac, Mac};
use moka::sync::Cache;
use qrcode::{QrCode, render::svg};
use rand::RngExt;
use sha1::Sha1;
use std::{sync::OnceLock, time::Duration};

type HmacSha1 = Hmac<Sha1>;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const TOTP_STEP_SECS: u64 = 30;

static USED_TOTP_STEPS: OnceLock<Cache<String, ()>> = OnceLock::new();

fn replay_cache() -> &'static Cache<String, ()> {
    USED_TOTP_STEPS.get_or_init(|| Cache::builder().max_capacity(16_384).time_to_live(Duration::from_secs(180)).build())
}

pub fn base32_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

pub fn base32_decode(encoded: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(encoded.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for ch in encoded.chars() {
        if ch == '=' || ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        let val: u32 = match upper {
            'A'..='Z' => u32::from(upper as u8 - b'A'),
            '2'..='7' => u32::from(upper as u8 - b'2') + 26,
            _ => return Err(format!("invalid Base32 character '{}'", ch)),
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    if out.is_empty() {
        return Err("empty Base32 secret".to_string());
    }
    Ok(out)
}

/// Generates a fresh 160-bit (20-byte) CSPRNG TOTP secret encoded as unpadded RFC 4648 Base32.
pub fn generate_totp_secret() -> String {
    let mut rng = rand::rng();
    let mut bytes = [0u8; 20];
    rng.fill(&mut bytes[..]);
    base32_encode(&bytes)
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Builds a standard `otpauth://totp/...` provisioning URI compatible with Google Authenticator, 1Password, and Authy.
pub fn build_otpauth_uri(issuer: &str, account_label: &str, secret_b32: &str) -> String {
    let clean_issuer = if issuer.trim().is_empty() { "Console" } else { issuer.trim() };
    let clean_account = if account_label.trim().is_empty() { "operator" } else { account_label.trim() };
    let enc_issuer = percent_encode_component(clean_issuer);
    let enc_account = percent_encode_component(clean_account);
    let clean_secret: String = secret_b32.chars().filter(|c| !c.is_ascii_whitespace() && *c != '=').collect::<String>().to_uppercase();
    format!("otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period=30", enc_issuer, enc_account, clean_secret, enc_issuer)
}

/// Renders an accessible inline SVG QR code (`min_dimensions = 220x220`) for an `otpauth://` URI.
pub fn render_qr_svg(data: &str) -> Result<String, String> {
    let code = QrCode::new(data.as_bytes()).map_err(|e| format!("failed to generate QR code: {}", e))?;
    let raw =
        code.render::<svg::Color>().min_dimensions(220, 220).dark_color(svg::Color("#111827")).light_color(svg::Color("#ffffff")).build();
    let without_xml = match raw.find("<svg") {
        Some(idx) => &raw[idx..],
        None => raw.as_str(),
    };
    Ok(without_xml.replacen("<svg", "<svg role=\"img\" aria-label=\"Authenticator setup QR code\"", 1))
}

pub fn compute_totp_code_for_step(secret_bytes: &[u8], step: u64) -> Result<String, String> {
    let mut mac = HmacSha1::new_from_slice(secret_bytes).map_err(|e| format!("invalid HMAC key: {}", e))?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Ok(format!("{:06}", binary % 1_000_000))
}

fn constant_time_eq_6(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 6 || b.len() != 6 {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..6 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Verifies a 6-digit TOTP code for `user_uid` across `[step-1, step, step+1]` with single-use replay protection.
pub fn verify_totp_for_user(user_uid: &str, secret_b32: &str, raw_code: &str, now_unix: u64) -> bool {
    let clean_code: String = raw_code.chars().filter(|c| !c.is_ascii_whitespace() && *c != '-').collect();
    if clean_code.len() != 6 || !clean_code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(secret_bytes) = base32_decode(secret_b32) else {
        return false;
    };

    let current_step = now_unix / TOTP_STEP_SECS;
    let candidates = [current_step.saturating_sub(1), current_step, current_step.saturating_add(1)];

    let mut matched_step: Option<u64> = None;
    for step in candidates {
        if let Ok(expected) = compute_totp_code_for_step(&secret_bytes, step)
            && constant_time_eq_6(clean_code.as_bytes(), expected.as_bytes())
        {
            matched_step = Some(step);
        }
    }
    let Some(step) = matched_step else {
        return false;
    };

    let replay_key = format!("{}:{}", user_uid, step);
    let cache = replay_cache();
    if cache.get(&replay_key).is_some() {
        return false;
    }
    cache.insert(replay_key, ());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vector_base32_qr_and_replay_protection() {
        // RFC 6238 SHA1 test vector: ASCII "12345678901234567890" at T = 59 -> step 1 -> 287082
        let secret_b32 = base32_encode(b"12345678901234567890");
        assert_eq!(base32_decode(&secret_b32).unwrap(), b"12345678901234567890");
        assert_eq!(compute_totp_code_for_step(b"12345678901234567890", 59 / 30).unwrap(), "287082");

        // First verification succeeds; immediate replay for same user+step must fail
        assert!(verify_totp_for_user("usr_test_1", &secret_b32, "287 082", 59));
        assert!(!verify_totp_for_user("usr_test_1", &secret_b32, "287082", 59));
        assert!(!verify_totp_for_user("usr_test_2", &secret_b32, "000000", 59));

        let uri = build_otpauth_uri("Bastiq Console", "ops@treasury.id", &secret_b32);
        assert!(uri.starts_with("otpauth://totp/Bastiq%20Console:ops%40treasury.id?secret="));
        let svg = render_qr_svg(&uri).unwrap();
        assert!(svg.starts_with("<svg role=\"img\""));
    }
}
