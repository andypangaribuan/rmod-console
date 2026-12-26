/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! CSPRNG numeric OTP generation, challenge tokens, and constant-time HMAC-SHA256 verification.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const MIN_OTP_SECRET_LEN: usize = 16;

fn derive_otp_key(domain_sep: &str, secret: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret.trim().as_bytes()).expect("HMAC accepts any key size");
    mac.update(domain_sep.as_bytes());
    mac.finalize().into_bytes().into()
}

fn update_otp_mac(mac: &mut HmacSha256, challenge_token: &str, code: &str) {
    let token_bytes = challenge_token.as_bytes();
    let code_bytes = code.trim().as_bytes();
    mac.update(&(token_bytes.len() as u64).to_be_bytes());
    mac.update(token_bytes);
    mac.update(b":");
    mac.update(code_bytes);
}

/// Generates a uniform random numeric OTP code (`4..=12` digits).
pub fn generate_numeric_otp(digits: u32) -> String {
    let count = digits.clamp(4, 12) as usize;
    let mut rng = rand::rng();
    let mut out = String::with_capacity(count);
    for _ in 0..count {
        out.push((b'0' + rng.random_range(0u8..10u8)) as char);
    }
    out
}

/// Generates a 32-byte URL-safe base64 challenge token.
pub fn generate_challenge_token() -> String {
    let mut rng = rand::rng();
    let mut buf = [0u8; 32];
    rng.fill(&mut buf[..]);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Fallible OTP hashing enforcing minimum secret length (`>= 16` chars) and non-empty inputs.
pub fn try_hash_otp(domain_sep: &str, secret: &str, challenge_token: &str, code: &str) -> Result<String, String> {
    if secret.trim().len() < MIN_OTP_SECRET_LEN {
        return Err(format!("OTP secret must be at least {} characters long", MIN_OTP_SECRET_LEN));
    }
    if challenge_token.is_empty() || code.trim().is_empty() {
        return Err("challenge_token and code must be non-empty".to_string());
    }
    let key = derive_otp_key(domain_sep, secret);
    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC accepts 32-byte key");
    update_otp_mac(&mut mac, challenge_token, code);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Computes `HMAC-SHA256(key, len(challenge_token) || challenge_token || ":" || code.trim())` as lowercase hex.
/// Prefer [`try_hash_otp`] in new code to reject misconfigured short secrets explicitly.
pub fn hash_otp(domain_sep: &str, secret: &str, challenge_token: &str, code: &str) -> String {
    let key = derive_otp_key(domain_sep, secret);
    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC accepts 32-byte key");
    update_otp_mac(&mut mac, challenge_token, code);
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time verification of a submitted OTP code against a stored hex HMAC digest.
/// Fails closed (`false`) if `secret.trim().len() < 16`, `challenge_token` is empty, or `code` is empty.
pub fn verify_otp_hash(domain_sep: &str, secret: &str, challenge_token: &str, code: &str, stored_hex: &str) -> bool {
    if secret.trim().len() < MIN_OTP_SECRET_LEN || challenge_token.is_empty() || code.trim().is_empty() {
        return false;
    }
    let Ok(expected) = hex::decode(stored_hex.trim()) else {
        return false;
    };
    let key = derive_otp_key(domain_sep, secret);
    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC accepts 32-byte key");
    update_otp_mac(&mut mac, challenge_token, code);
    mac.verify_slice(&expected).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_verifies_hmac_otp_without_delimiter_ambiguity() {
        let secret = "super-secret-32-char-signing-key!";
        let code = generate_numeric_otp(6);
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));

        let ch = generate_challenge_token();
        let h = try_hash_otp("rmod-console-otp:", secret, &ch, &code).unwrap();
        assert_eq!(h, hash_otp("rmod-console-otp:", secret, &ch, &code));
        assert!(verify_otp_hash("rmod-console-otp:", secret, &ch, &code, &h));
        assert!(!verify_otp_hash("rmod-console-otp:", secret, &ch, "000000", &h));

        // Length-prefixing prevents ("a:b", "c") == ("a", "b:c") collisions
        let h1 = hash_otp("sep:", secret, "a:b", "c");
        let h2 = hash_otp("sep:", secret, "a", "b:c");
        assert_ne!(h1, h2);

        // Short secrets fail closed
        assert!(try_hash_otp("sep:", "", "tok", "123456").is_err());
        assert!(!verify_otp_hash("sep:", "short", "tok", "123456", &h));
    }
}
