/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Google OAuth 2.0 Authorization Code + PKCE (`S256`) with stateless AES-256-GCM state cookie,
//! constant-time `state`/`nonce` validation, and singleflight Moka-cached RS256 Google JWKS
//! OIDC `id_token` verification.

use crate::guard::{redirect::sanitize_redirect, ssrf::build_ssrf_http_client};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use moka::future::Cache;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rand::RngExt;
use rmod::{Deserialize, Serialize, json, time, util::crypto};
use rsa::{
    BoxedUint, PublicKey,
    pkcs1v15::{Signature, VerifyingKey},
    signature::Verifier,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    sync::OnceLock,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";
const MIN_COOKIE_SECRET_LEN: usize = 32;
const MAX_HTTP_JSON_BYTES: usize = 256 * 1024;
const JWKS_FORCE_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct GoogleOAuthConfig<'a> {
    pub client_id: &'a str,
    pub client_secret: &'a str,
    pub callback_url: &'a str,
    pub cookie_secret: &'a str,
    pub cookie_domain_sep: &'a str,
    pub state_ttl_secs: i64,
}

impl fmt::Debug for GoogleOAuthConfig<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleOAuthConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("callback_url", &self.callback_url)
            .field("cookie_secret", &"[REDACTED]")
            .field("cookie_domain_sep", &self.cookie_domain_sep)
            .field("state_ttl_secs", &self.state_ttl_secs)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(crate = "rmod::serde")]
pub struct OAuthStatePayload {
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub exp_unix: i64,
    #[serde(default)]
    pub next_path: String,
}

impl fmt::Debug for OAuthStatePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthStatePayload")
            .field("state", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .field("exp_unix", &self.exp_unix)
            .field("next_path", &self.next_path)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedGoogleAccount {
    pub sub: String,
    pub email: String,
    pub name: String,
    pub hd: Option<String>,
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
    #[serde(rename = "use", default)]
    key_use: Option<String>,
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
    nbf: Option<i64>,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    hd: Option<String>,
}

static HTTP: OnceLock<reqwest::Client> = OnceLock::new();
static JWKS: OnceLock<Cache<String, HashMap<String, PublicKey>>> = OnceLock::new();
static JWKS_FORCE_LOCK: OnceLock<rmod::tokio::sync::Mutex<Option<Instant>>> = OnceLock::new();

fn http() -> &'static reqwest::Client {
    HTTP.get_or_init(|| {
        build_ssrf_http_client(Duration::from_secs(5), Duration::from_secs(10)).expect("failed to build Google OAuth HTTP client")
    })
}

fn jwks_cache() -> &'static Cache<String, HashMap<String, PublicKey>> {
    JWKS.get_or_init(|| Cache::builder().max_capacity(4).time_to_live(Duration::from_secs(3_600)).build())
}

fn jwks_force_lock() -> &'static rmod::tokio::sync::Mutex<Option<Instant>> {
    JWKS_FORCE_LOCK.get_or_init(|| rmod::tokio::sync::Mutex::new(None))
}

fn random_b64(n: usize) -> String {
    let mut rng = rand::rng();
    let mut buf = vec![0u8; n];
    rng.fill(&mut buf[..]);
    URL_SAFE_NO_PAD.encode(buf)
}

fn derive_state_key(domain_sep: &str, secret: &str) -> Result<[u8; 32], String> {
    let trimmed = secret.trim();
    if trimmed.len() < MIN_COOKIE_SECRET_LEN {
        return Err(format!("cookie_secret must be at least {} characters long", MIN_COOKIE_SECRET_LEN));
    }
    let mut mac = HmacSha256::new_from_slice(trimmed.as_bytes()).map_err(|_| "invalid cookie HMAC key".to_string())?;
    mac.update(domain_sep.as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

fn validate_callback_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid OAuth callback_url: {}", e))?;
    match parsed.scheme() {
        "http" | "https" => Ok(trimmed.to_string()),
        other => Err(format!("OAuth callback_url scheme '{}' must be http or https", other)),
    }
}

async fn read_bounded_json<T: rmod::serde::de::DeserializeOwned>(mut resp: reqwest::Response, label: &str) -> Result<T, String> {
    if let Some(len) = resp.content_length()
        && len > MAX_HTTP_JSON_BYTES as u64
    {
        return Err(format!("{} response exceeds {} byte limit", label, MAX_HTTP_JSON_BYTES));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("{} body read error: {}", label, e))? {
        if buf.len().saturating_add(chunk.len()) > MAX_HTTP_JSON_BYTES {
            return Err(format!("{} response exceeds {} byte limit", label, MAX_HTTP_JSON_BYTES));
        }
        buf.extend_from_slice(&chunk);
    }
    json::from_slice(&buf).map_err(|e| format!("invalid {} JSON: {}", label, e))
}

/// Constant-time comparison for OAuth `state` parameters (RFC 6749 §10.12).
pub fn verify_oauth_state(expected: &str, actual: &str) -> bool {
    !expected.is_empty() && expected.as_bytes().ct_eq(actual.as_bytes()).into()
}

/// Generates Google's Authorization Code + PKCE (`S256`) URL and encrypted stateless cookie value.
pub fn start_google_oauth(cfg: &GoogleOAuthConfig<'_>) -> Result<(String, String), String> {
    start_google_oauth_with_next(cfg, "/")
}

/// Generates Google's Authorization Code + PKCE (`S256`) URL and encrypted stateless cookie value
/// carrying a sanitized post-login `next_path`.
pub fn start_google_oauth_with_next(cfg: &GoogleOAuthConfig<'_>, next_path: &str) -> Result<(String, String), String> {
    if cfg.client_id.trim().is_empty() || cfg.client_secret.trim().is_empty() {
        return Err("GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are not configured".to_string());
    }
    let callback = validate_callback_url(cfg.callback_url)?;
    let key = derive_state_key(cfg.cookie_domain_sep, cfg.cookie_secret)?;

    let state = random_b64(24);
    let nonce = random_b64(24);
    let code_verifier = random_b64(48);
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));

    let ttl = cfg.state_ttl_secs.clamp(60, 1_800);
    let safe_next = sanitize_redirect(next_path, &["/login", "/logout", "/oauth"]);
    let payload = OAuthStatePayload {
        state: state.clone(),
        nonce: nonce.clone(),
        code_verifier,
        exp_unix: time::now().timestamp() + ttl,
        next_path: safe_next,
    };
    let raw = json::to_vec(&payload).map_err(|e| e.to_string())?;
    let cipher = crypto::encrypt_aead_bytes(&raw, &key)?;
    let cookie_val = URL_SAFE_NO_PAD.encode(cipher);

    let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256&prompt=select_account",
        GOOGLE_AUTH_URL,
        enc(cfg.client_id.trim()),
        enc(&callback),
        enc("openid email profile"),
        enc(&state),
        enc(&nonce),
        enc(&code_challenge),
    );
    Ok((url, cookie_val))
}

/// Decrypts and validates expiry of the stateless OAuth state cookie.
pub fn decrypt_oauth_cookie(cfg: &GoogleOAuthConfig<'_>, val: &str) -> Result<OAuthStatePayload, String> {
    let key = derive_state_key(cfg.cookie_domain_sep, cfg.cookie_secret)?;
    let raw = URL_SAFE_NO_PAD.decode(val.trim()).map_err(|_| "invalid oauth cookie".to_string())?;
    let plain = crypto::decrypt_aead_bytes(&raw, &key)?;
    let state: OAuthStatePayload = json::from_slice(&plain).map_err(|_| "invalid oauth state payload".to_string())?;
    if state.exp_unix <= time::now().timestamp() {
        return Err("oauth sign-in expired".to_string());
    }
    Ok(state)
}

/// Recommended all-in-one OAuth callback handler: decrypts state cookie, verifies `callback_state`
/// in constant time, exchanges `code` + PKCE `code_verifier`, and verifies the Google RS256 `id_token`.
pub async fn verify_callback_and_exchange(
    cfg: &GoogleOAuthConfig<'_>,
    cookie_val: &str,
    callback_state: &str,
    code: &str,
) -> Result<(VerifiedGoogleAccount, OAuthStatePayload), String> {
    let payload = decrypt_oauth_cookie(cfg, cookie_val)?;
    if !verify_oauth_state(&payload.state, callback_state) {
        return Err("OAuth state mismatch".to_string());
    }
    let account = exchange_and_verify(cfg, code, &payload).await?;
    Ok((account, payload))
}

/// Exchanges the authorization `code` + PKCE `code_verifier` at Google's token endpoint
/// and verifies the OIDC `id_token` RS256 signature + claims against cached Google JWKS.
///
/// **Security Note:** Callers invoking this directly MUST first verify the callback query `state`
/// against `state.state` using [`verify_oauth_state`] (or prefer [`verify_callback_and_exchange`]).
pub async fn exchange_and_verify(
    cfg: &GoogleOAuthConfig<'_>,
    code: &str,
    state: &OAuthStatePayload,
) -> Result<VerifiedGoogleAccount, String> {
    if code.trim().is_empty() {
        return Err("missing authorization code".to_string());
    }
    let callback = validate_callback_url(cfg.callback_url)?;
    let form = [
        ("code", code),
        ("client_id", cfg.client_id.trim()),
        ("client_secret", cfg.client_secret.trim()),
        ("redirect_uri", callback.as_str()),
        ("grant_type", "authorization_code"),
        ("code_verifier", state.code_verifier.as_str()),
    ];

    let resp = http().post(GOOGLE_TOKEN_URL).form(&form).send().await.map_err(|e| format!("Google token request error: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("Google token exchange returned HTTP {}", resp.status().as_u16()));
    }
    let tr: TokenResp = read_bounded_json(resp, "Google token").await?;
    let id_token = tr.id_token.ok_or_else(|| "missing id_token from Google".to_string())?;

    verify_google_id_token(&id_token, cfg.client_id.trim(), &state.nonce).await
}

async fn fetch_jwks_from_google() -> Result<HashMap<String, PublicKey>, String> {
    let resp = http().get(GOOGLE_JWKS_URL).send().await.map_err(|e| format!("fetch Google JWKS: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("Google JWKS HTTP {}", resp.status().as_u16()));
    }
    let doc: JwksDoc = read_bounded_json(resp, "Google JWKS").await?;
    let mut keys = HashMap::new();
    for k in doc.keys {
        if k.kty != "RSA" || k.alg.as_deref().is_some_and(|a| a != "RS256") || k.key_use.as_deref().is_some_and(|u| u != "sig") {
            continue;
        }
        let (Some(n_b64), Some(e_b64)) = (k.n.as_deref(), k.e.as_deref()) else {
            continue;
        };
        let (Ok(nb), Ok(eb)) = (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64)) else {
            continue;
        };
        let n = BoxedUint::from_be_slice_vartime(&nb);
        let e = BoxedUint::from_be_slice_vartime(&eb);
        if let Ok(pk) = PublicKey::new_with_size_limits(n, e, 2048..=PublicKey::MAX_SIZE) {
            keys.insert(k.kid, pk);
        }
    }
    if keys.is_empty() {
        return Err("Google JWKS returned no usable >=2048-bit RSA signing keys".to_string());
    }
    Ok(keys)
}

async fn fetch_jwks(force: bool) -> Result<HashMap<String, PublicKey>, String> {
    const K: &str = "google_jwks";
    if !force {
        return jwks_cache().try_get_with(K.to_string(), fetch_jwks_from_google()).await.map_err(|e| (*e).clone());
    }

    // Coalesce forced unknown-kid refreshes behind a mutex + cooldown to prevent outbound amplification.
    let mut last_force = jwks_force_lock().lock().await;
    if let Some(prev) = *last_force
        && prev.elapsed() < JWKS_FORCE_REFRESH_COOLDOWN
        && let Some(cached) = jwks_cache().get(K).await
    {
        return Ok(cached);
    }
    let keys = fetch_jwks_from_google().await?;
    jwks_cache().insert(K.to_string(), keys.clone()).await;
    *last_force = Some(Instant::now());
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
    if hdr.alg != "RS256" || hdr.kid.trim().is_empty() {
        return Err("unsupported id_token alg or missing kid".to_string());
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
    let now = time::now().timestamp();
    if claims.iss != "https://accounts.google.com" && claims.iss != "accounts.google.com" {
        return Err("invalid issuer".to_string());
    }
    if claims.aud != expected_aud || claims.exp <= now {
        return Err("invalid audience or expired token".to_string());
    }
    if let Some(nbf) = claims.nbf
        && nbf > now + 60
    {
        return Err("token not yet valid (nbf)".to_string());
    }
    let nonce_ok =
        claims.nonce.as_deref().is_some_and(|n| !expected_nonce.is_empty() && bool::from(n.as_bytes().ct_eq(expected_nonce.as_bytes())));
    if !nonce_ok || claims.email_verified != Some(true) {
        return Err("nonce mismatch or unverified email".to_string());
    }
    let email = claims.email.unwrap_or_default().trim().to_ascii_lowercase();
    if email.is_empty() {
        return Err("missing email claim".to_string());
    }
    let sub = claims.sub.unwrap_or_default().trim().to_string();
    let hd = claims.hd.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    Ok(VerifiedGoogleAccount { sub, email, name: claims.name.unwrap_or_default().trim().to_string(), hd })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_decrypts_redacts_debug_and_validates_config() {
        let cfg = GoogleOAuthConfig {
            client_id: "test-client.apps.googleusercontent.com",
            client_secret: "super-sensitive-client-secret",
            callback_url: "https://console.example.com/oauth/google/callback",
            cookie_secret: "super-secret-32-char-signing-key!",
            cookie_domain_sep: "test-console-oauth:",
            state_ttl_secs: 300,
        };
        let dbg = format!("{:?}", cfg);
        assert!(!dbg.contains("super-sensitive-client-secret"));
        assert!(!dbg.contains("super-secret-32-char-signing-key!"));

        let (url, cookie) = start_google_oauth_with_next(&cfg, "/routes?tab=1").unwrap();
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("prompt=select_account"));
        let decoded = decrypt_oauth_cookie(&cfg, &cookie).unwrap();
        assert!(!decoded.state.is_empty());
        assert!(!decoded.code_verifier.is_empty());
        assert_eq!(decoded.next_path, "/routes?tab=1");
        assert!(verify_oauth_state(&decoded.state, &decoded.state));
        assert!(!verify_oauth_state(&decoded.state, "wrong-state"));

        let payload_dbg = format!("{:?}", decoded);
        assert!(!payload_dbg.contains(&decoded.code_verifier));

        // Open-redirect next_path sanitized to "/"
        let (_, cookie2) = start_google_oauth_with_next(&cfg, "https://evil.com").unwrap();
        assert_eq!(decrypt_oauth_cookie(&cfg, &cookie2).unwrap().next_path, "/");

        // Short cookie secret rejected
        let mut weak_cfg = cfg.clone();
        weak_cfg.cookie_secret = "short";
        assert!(start_google_oauth(&weak_cfg).is_err());
        assert!(decrypt_oauth_cookie(&weak_cfg, &cookie).is_err());

        // Invalid callback_url rejected
        let mut bad_cb = cfg;
        bad_cb.callback_url = "javascript:alert(1)";
        assert!(start_google_oauth(&bad_cb).is_err());
    }
}
