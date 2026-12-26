/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! AES-256-GCM at-rest secret vault (`enc:v1:`) with domain-separated HMAC-SHA256 key derivation,
//! CSPRNG hex secret generation, and distinct `JWT_SECRET` / `VAULT_SECRET_KEY` validation.

use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use rmod::util::crypto;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const ENC_PREFIX: &str = "enc:v1:";
const MIN_SECRET_LEN: usize = 32;

fn derive_vault_key(domain_sep: &str, secret: &str) -> Result<[u8; 32], String> {
    let trimmed = secret.trim();
    if trimmed.len() < MIN_SECRET_LEN {
        return Err(format!("VAULT_SECRET_KEY must be at least {} characters long", MIN_SECRET_LEN));
    }
    let mut mac = HmacSha256::new_from_slice(trimmed.as_bytes()).map_err(|_| "invalid vault HMAC key".to_string())?;
    mac.update(domain_sep.as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

/// Key derivation of `v1.0.0`, which stored its secrets under the same `enc:v1:` prefix. Only for reading them.
fn derive_vault_key_v1_0_0(domain_sep: &str, vault_secret: &str) -> [u8; 32] {
    Sha256::new().chain_update(domain_sep).chain_update(vault_secret).finalize().into()
}

/// Encrypts `plaintext` with AES-256-GCM using a key derived via `HMAC-SHA256(vault_secret.trim(), domain_sep)`.
/// Validates `vault_secret` (`>= 32` chars) even when `plaintext` is empty; empty plaintext returns `""`.
pub fn encrypt_vault_with_key(domain_sep: &str, plaintext: &str, vault_secret: &str) -> Result<String, String> {
    let key = derive_vault_key(domain_sep, vault_secret)?;
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let cipher = crypto::encrypt_aead_bytes(plaintext.as_bytes(), &key)?;
    Ok(format!("{}{}", ENC_PREFIX, STANDARD.encode(cipher)))
}

/// Decrypts an `enc:v1:...` ciphertext previously produced by [`encrypt_vault_with_key`], also by the one of `v1.0.0`.
/// Validates `vault_secret` (`>= 32` chars) before inspecting `stored`; empty `stored` returns `Ok("")`
/// (callers requiring a mandatory secret should also verify the returned string is non-empty).
pub fn decrypt_vault_with_key(domain_sep: &str, stored: &str, vault_secret: &str) -> Result<String, String> {
    let key = derive_vault_key(domain_sep, vault_secret)?;
    if stored.is_empty() {
        return Ok(String::new());
    }
    let Some(b64) = stored.strip_prefix(ENC_PREFIX) else {
        return Err("stored vault secret is missing enc:v1: prefix".to_string());
    };
    let raw = STANDARD.decode(b64).map_err(|_| "invalid vault ciphertext base64".to_string())?;
    let plain = crypto::decrypt_aead_bytes(&raw, &key)
        .or_else(|err| crypto::decrypt_aead_bytes(&raw, &derive_vault_key_v1_0_0(domain_sep, vault_secret)).map_err(|_| err))?;
    String::from_utf8(plain).map_err(|_| "decrypted vault secret is not valid UTF-8".to_string())
}

/// Generates a cryptographically random hex secret of `num_bytes * 2` hex characters.
pub fn generate_hex_secret(num_bytes: usize) -> String {
    let mut rng = rand::rng();
    let mut buf = vec![0u8; num_bytes];
    rng.fill(&mut buf[..]);
    hex::encode(buf)
}

/// Enforces that `JWT_SECRET` and `VAULT_SECRET_KEY` are each `>= 32` bytes and distinct.
pub fn validate_distinct_secrets(jwt_secret: &str, vault_key: &str) -> Result<(), String> {
    if jwt_secret.trim().len() < MIN_SECRET_LEN {
        return Err("JWT_SECRET must be set and at least 32 characters long".to_string());
    }
    if vault_key.trim().len() < MIN_SECRET_LEN {
        return Err("VAULT_SECRET_KEY must be set and at least 32 characters long".to_string());
    }
    if jwt_secret.trim() == vault_key.trim() {
        return Err("VAULT_SECRET_KEY must be distinct from JWT_SECRET".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip_key_strength_trim_and_distinct_checks() {
        let sep = "rmod-console-vault-v1:";
        let key = "distinct-vault-secret-key-at-least-32-bytes";
        let enc = encrypt_vault_with_key(sep, "pg-secret-pw!", key).unwrap();
        assert!(enc.starts_with("enc:v1:"));
        // Trailing newline/whitespace in env secret trims consistently
        assert_eq!(decrypt_vault_with_key(sep, &enc, &format!("  {}\n", key)).unwrap(), "pg-secret-pw!");
        assert!(decrypt_vault_with_key(sep, &enc, "wrong-vault-secret-key-at-least-32-bytes").is_err());
        assert!(decrypt_vault_with_key("other-sep:", &enc, key).is_err());
        assert!(decrypt_vault_with_key(sep, "plaintext", key).is_err());

        // Short/empty secrets must be rejected even for empty plaintext/ciphertext
        assert!(encrypt_vault_with_key(sep, "", "").is_err());
        assert!(decrypt_vault_with_key(sep, "", "short").is_err());
        assert_eq!(encrypt_vault_with_key(sep, "", key).unwrap(), "");
        assert_eq!(decrypt_vault_with_key(sep, "", key).unwrap(), "");

        assert!(validate_distinct_secrets("short", key).is_err());
        assert!(validate_distinct_secrets(key, key).is_err());
        assert!(validate_distinct_secrets("distinct-jwt-secret-key-at-least-32-bytes", key).is_ok());

        let hex_sec = generate_hex_secret(32);
        assert_eq!(hex_sec.len(), 64);
    }

    #[test]
    fn vault_reads_secrets_stored_by_v1_0_0() {
        let sep = "rmod-console-vault-v1:";
        let key = "distinct-vault-secret-key-at-least-32-bytes";
        let stored = "enc:v1:c88VIyr1MHHg2D1X8THfZHFZzPnXtuI9TMgAB4mIiGdvOZEKkqqNHU4=";
        assert_eq!(decrypt_vault_with_key(sep, stored, key).unwrap(), "pg-secret-pw!");
        assert!(decrypt_vault_with_key(sep, stored, "wrong-vault-secret-key-at-least-32-bytes").is_err());
        assert!(decrypt_vault_with_key("other-sep:", stored, key).is_err());
    }
}
