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
use hmac::{Hmac, Mac};
use rand::RngExt;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

fn derive_otp_key(domain_sep: &str, secret: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain_sep.as_bytes());
    h.update(secret.as_bytes());
    h.finalize().into()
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

/// Computes `HMAC-SHA256(key, "{challenge_token}:{code}")` as lowercase hex.
pub fn hash_otp(domain_sep: &str, secret: &str, challenge_token: &str, code: &str) -> String {
    let key = derive_otp_key(domain_sep, secret);
    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC accepts 32-byte key");
    mac.update(challenge_token.as_bytes());
    mac.update(b":");
    mac.update(code.trim().as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time verification of a submitted OTP code against a stored hex HMAC digest.
pub fn verify_otp_hash(domain_sep: &str, secret: &str, challenge_token: &str, code: &str, stored_hex: &str) -> bool {
    let Ok(expected) = hex::decode(stored_hex.trim()) else {
        return false;
    };
    let key = derive_otp_key(domain_sep, secret);
    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC accepts 32-byte key");
    mac.update(challenge_token.as_bytes());
    mac.update(b":");
    mac.update(code.trim().as_bytes());
    mac.verify_slice(&expected).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_verifies_hmac_otp() {
        let code = generate_numeric_otp(6);
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));

        let ch = generate_challenge_token();
        let h = hash_otp("rmod-console-otp:", "super-secret-32-char-signing-key!", &ch, &code);
        assert!(verify_otp_hash("rmod-console-otp:", "super-secret-32-char-signing-key!", &ch, &code, &h));
        assert!(!verify_otp_hash("rmod-console-otp:", "super-secret-32-char-signing-key!", &ch, "000000", &h));
    }
}
