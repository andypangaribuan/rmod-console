/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Google OAuth 2.0 Authorization Code + PKCE (`S256`) with stateless AES-256-GCM state cookie
//! and Moka-cached RS256 Google JWKS OIDC `id_token` verification.

use crate::guard::ssrf::build_ssrf_http_client;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use moka::future::Cache;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rand::RngExt;
use rmod::{Deserialize, Serialize, json, time, util::crypto};
use rsa::{
    BigUint, RsaPublicKey,
    pkcs1v15::{Signature, VerifyingKey},
    signature::Verifier,
};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::OnceLock, time::Duration};

const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";

#[derive(Debug, Clone)]
pub struct GoogleOAuthConfig<'a> {
    pub client_id: &'a str,
    pub client_secret: &'a str,
    pub callback_url: &'a str,
    pub cookie_secret: &'a str,
    pub cookie_domain_sep: &'a str,
    pub state_ttl_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rmod::serde")]
pub struct OAuthStatePayload {
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub exp_unix: i64,
}

#[derive(Debug, Clone)]
pub struct VerifiedGoogleAccount {
    pub email: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(crate = "rmod::serde")]
struct TokenResp {
    id_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(crate = "rmod::serde")]
struct JwksDoc {
    keys: Vec<JwkKey>,
}

#[derive(Debug, Deserialize)]
#[serde(crate = "rmod::serde")]
struct JwkKey {
    kid: String,
    kty: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(crate = "rmod::serde")]
struct JwtHeader {
    alg: String,
    kid: String,
}

#[derive(Debug, Deserialize)]
#[serde(crate = "rmod::serde")]
struct IdClaims {
    iss: String,
    aud: String,
    exp: i64,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    name: Option<String>,
}

static HTTP: OnceLock<reqwest::Client> = OnceLock::new();
static JWKS: OnceLock<Cache<String, HashMap<String, RsaPublicKey>>> = OnceLock::new();

fn http() -> &'static reqwest::Client {
    HTTP.get_or_init(|| {
        build_ssrf_http_client(Duration::from_secs(5), Duration::from_secs(10)).expect("failed to build Google OAuth HTTP client")
    })
}

fn jwks_cache() -> &'static Cache<String, HashMap<String, RsaPublicKey>> {
    JWKS.get_or_init(|| Cache::builder().max_capacity(4).time_to_live(Duration::from_secs(3_600)).build())
}

fn random_b64(n: usize) -> String {
    let mut rng = rand::rng();
    let mut buf = vec![0u8; n];
    rng.fill(&mut buf[..]);
    URL_SAFE_NO_PAD.encode(buf)
}

fn derive_state_key(domain_sep: &str, secret: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain_sep.as_bytes());
    h.update(secret.as_bytes());
    h.finalize().into()
}

/// Generates Google's Authorization Code + PKCE (`S256`) URL and encrypted stateless cookie value.
pub fn start_google_oauth(cfg: &GoogleOAuthConfig<'_>) -> Result<(String, String), String> {
    if cfg.client_id.trim().is_empty() || cfg.client_secret.trim().is_empty() {
        return Err("GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are not configured".to_string());
    }

    let state = random_b64(24);
    let nonce = random_b64(24);
    let code_verifier = random_b64(48);
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));

    let ttl = cfg.state_ttl_secs.clamp(60, 1_800);
    let payload = OAuthStatePayload { state: state.clone(), nonce: nonce.clone(), code_verifier, exp_unix: time::now().timestamp() + ttl };
    let raw = json::to_vec(&payload).map_err(|e| e.to_string())?;
    let cipher = crypto::encrypt_aead_bytes(&raw, &derive_state_key(cfg.cookie_domain_sep, cfg.cookie_secret))?;
    let cookie_val = URL_SAFE_NO_PAD.encode(cipher);

    let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256&prompt=select_account",
        GOOGLE_AUTH_URL,
        enc(cfg.client_id.trim()),
        enc(cfg.callback_url.trim()),
        enc("openid email profile"),
        enc(&state),
        enc(&nonce),
        enc(&code_challenge),
    );
    Ok((url, cookie_val))
}

/// Decrypts and validates expiry of the stateless OAuth state cookie.
pub fn decrypt_oauth_cookie(cfg: &GoogleOAuthConfig<'_>, val: &str) -> Result<OAuthStatePayload, String> {
    let raw = URL_SAFE_NO_PAD.decode(val.trim()).map_err(|_| "invalid oauth cookie".to_string())?;
    let plain = crypto::decrypt_aead_bytes(&raw, &derive_state_key(cfg.cookie_domain_sep, cfg.cookie_secret))?;
    let state: OAuthStatePayload = json::from_slice(&plain).map_err(|_| "invalid oauth state payload".to_string())?;
    if state.exp_unix <= time::now().timestamp() {
        return Err("oauth sign-in expired".to_string());
    }
    Ok(state)
}

/// Exchanges the authorization `code` + PKCE `code_verifier` at Google's token endpoint
/// and verifies the OIDC `id_token` RS256 signature + claims against cached Google JWKS.
pub async fn exchange_and_verify(
    cfg: &GoogleOAuthConfig<'_>,
    code: &str,
    state: &OAuthStatePayload,
) -> Result<VerifiedGoogleAccount, String> {
    let form = [
        ("code", code),
        ("client_id", cfg.client_id.trim()),
        ("client_secret", cfg.client_secret.trim()),
        ("redirect_uri", cfg.callback_url.trim()),
        ("grant_type", "authorization_code"),
        ("code_verifier", state.code_verifier.as_str()),
    ];

    let resp = http().post(GOOGLE_TOKEN_URL).form(&form).send().await.map_err(|e| format!("Google token request error: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("Google token exchange returned HTTP {}", resp.status().as_u16()));
    }
    let tr: TokenResp = resp.json().await.map_err(|e| format!("invalid Google token JSON: {}", e))?;
    let id_token = tr.id_token.ok_or_else(|| "missing id_token from Google".to_string())?;

    verify_google_id_token(&id_token, cfg.client_id.trim(), &state.nonce).await
}

async fn fetch_jwks(force: bool) -> Result<HashMap<String, RsaPublicKey>, String> {
    const K: &str = "google_jwks";
    if !force && let Some(cached) = jwks_cache().get(K).await {
        return Ok(cached);
    }
    let resp = http().get(GOOGLE_JWKS_URL).send().await.map_err(|e| format!("fetch Google JWKS: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("Google JWKS HTTP {}", resp.status().as_u16()));
    }
    let doc: JwksDoc = resp.json().await.map_err(|e| format!("parse Google JWKS: {}", e))?;
    let mut keys = HashMap::new();
    for k in doc.keys {
        if k.kty != "RSA" || k.alg.as_deref().map(|a| a != "RS256").unwrap_or(false) {
            continue;
        }
        let (Some(n_b64), Some(e_b64)) = (k.n.as_deref(), k.e.as_deref()) else {
            continue;
        };
        let (Ok(nb), Ok(eb)) = (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64)) else {
            continue;
        };
        if let Ok(pk) = RsaPublicKey::new(BigUint::from_bytes_be(&nb), BigUint::from_bytes_be(&eb)) {
            keys.insert(k.kid, pk);
        }
    }
    if keys.is_empty() {
        return Err("Google JWKS returned no usable RSA keys".to_string());
    }
    jwks_cache().insert(K.to_string(), keys.clone()).await;
    Ok(keys)
}

async fn verify_google_id_token(id_token: &str, expected_aud: &str, expected_nonce: &str) -> Result<VerifiedGoogleAccount, String> {
    let mut parts = id_token.split('.');
    let h_b64 = parts.next().ok_or("invalid id_token")?;
    let p_b64 = parts.next().ok_or("invalid id_token")?;
    let s_b64 = parts.next().ok_or("invalid id_token")?;
    if parts.next().is_some() {
        return Err("invalid id_token".to_string());
    }
    let header_bytes = URL_SAFE_NO_PAD.decode(h_b64).map_err(|_| "invalid id_token header")?;
    let hdr: JwtHeader = json::from_slice(&header_bytes).map_err(|_| "invalid id_token header JSON")?;
    if hdr.alg != "RS256" {
        return Err("unsupported id_token alg".to_string());
    }

    let keys = fetch_jwks(false).await?;
    let pk = match keys.get(&hdr.kid) {
        Some(k) => k.clone(),
        None => fetch_jwks(true).await?.get(&hdr.kid).cloned().ok_or("Google JWKS kid not found")?,
    };

    let sig_bytes = URL_SAFE_NO_PAD.decode(s_b64).map_err(|_| "invalid id_token signature")?;
    let sig = Signature::try_from(sig_bytes.as_slice()).map_err(|_| "invalid RSA signature")?;
    VerifyingKey::<Sha256>::new(pk)
        .verify(format!("{}.{}", h_b64, p_b64).as_bytes(), &sig)
        .map_err(|_| "Google ID token signature invalid")?;

    let payload_bytes = URL_SAFE_NO_PAD.decode(p_b64).map_err(|_| "invalid id_token payload")?;
    let claims: IdClaims = json::from_slice(&payload_bytes).map_err(|_| "invalid id_token claims")?;
    if claims.iss != "https://accounts.google.com" && claims.iss != "accounts.google.com" {
        return Err("invalid issuer".to_string());
    }
    if claims.aud != expected_aud || claims.exp <= time::now().timestamp() {
        return Err("invalid audience or expired token".to_string());
    }
    if claims.nonce.as_deref() != Some(expected_nonce) || claims.email_verified != Some(true) {
        return Err("nonce mismatch or unverified email".to_string());
    }
    let email = claims.email.unwrap_or_default().trim().to_ascii_lowercase();
    if email.is_empty() {
        return Err("missing email claim".to_string());
    }
    Ok(VerifiedGoogleAccount { email, name: claims.name.unwrap_or_default().trim().to_string() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_and_decrypts_pkce_state_cookie() {
        let cfg = GoogleOAuthConfig {
            client_id: "test-client.apps.googleusercontent.com",
            client_secret: "test-secret",
            callback_url: "https://console.example.com/oauth/google/callback",
            cookie_secret: "super-secret-32-char-signing-key!",
            cookie_domain_sep: "test-console-oauth:",
            state_ttl_secs: 300,
        };
        let (url, cookie) = start_google_oauth(&cfg).unwrap();
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("prompt=select_account"));
        let decoded = decrypt_oauth_cookie(&cfg, &cookie).unwrap();
        assert!(!decoded.state.is_empty());
        assert!(!decoded.code_verifier.is_empty());
    }
}
