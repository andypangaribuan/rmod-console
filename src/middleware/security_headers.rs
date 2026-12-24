/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Post-handler (`defer`) response materializer, cookie/redirect response builders, and global HTTP
//! security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
//! `Referrer-Policy`, `Cache-Control: no-store, private`, optional HSTS).

use rmod::{
    axum::{
        Json,
        body::Body,
        http::{HeaderName, HeaderValue, StatusCode, header},
        response::{Html, IntoResponse, Response},
    },
    fuse::{FuseHtml, FuseRContext, FuseResult},
    json, log,
};
use std::sync::Arc;

/// Zero-CDN strict CSP used when `self-hosted-daisyui` is active and `datastar` is disabled (default).
pub const DEFAULT_CONSOLE_CSP_STRICT: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Zero-CDN CSP for `self-hosted-daisyui` + `datastar` (Datastar v1.0.1 compiles reactive expressions via `Function(...)`).
pub const DEFAULT_CONSOLE_CSP_STRICT_DATASTAR: &str = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// CSP allowing SRI-pinned jsDelivr CSS/fonts when `self-hosted-daisyui` is disabled.
pub const DEFAULT_CONSOLE_CSP_CDN: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// CSP for jsDelivr DaisyUI + `datastar` (`'unsafe-eval'` required for Datastar v1.0.1 expressions).
pub const DEFAULT_CONSOLE_CSP_CDN_DATASTAR: &str = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Active default CSP matched automatically to the enabled `self-hosted-daisyui` and `datastar` features.
#[cfg(all(feature = "self-hosted-daisyui", not(feature = "datastar")))]
pub const DEFAULT_CONSOLE_CSP: &str = DEFAULT_CONSOLE_CSP_STRICT;

#[cfg(all(feature = "self-hosted-daisyui", feature = "datastar"))]
pub const DEFAULT_CONSOLE_CSP: &str = DEFAULT_CONSOLE_CSP_STRICT_DATASTAR;

#[cfg(all(not(feature = "self-hosted-daisyui"), not(feature = "datastar")))]
pub const DEFAULT_CONSOLE_CSP: &str = DEFAULT_CONSOLE_CSP_CDN;

#[cfg(all(not(feature = "self-hosted-daisyui"), feature = "datastar"))]
pub const DEFAULT_CONSOLE_CSP: &str = DEFAULT_CONSOLE_CSP_CDN_DATASTAR;

#[derive(Debug, Clone)]
pub struct SecurityHeadersConfig {
    pub html_csp: String,
    pub clear_ctx_data: bool,
    pub hsts_max_age_secs: Option<u64>,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self { html_csp: DEFAULT_CONSOLE_CSP.to_string(), clear_ctx_data: true, hsts_max_age_secs: None }
    }
}

impl SecurityHeadersConfig {
    pub fn with_csp(mut self, csp: impl Into<String>) -> Self {
        self.html_csp = csp.into();
        self
    }

    /// Enables `Strict-Transport-Security: max-age=<secs>; includeSubDomains` on every response.
    pub fn with_hsts(mut self, max_age_secs: u64) -> Self {
        self.hsts_max_age_secs = Some(max_age_secs);
        self
    }

    /// Returns a configuration pre-tuned for Datastar reactive expressions (`'unsafe-eval'`).
    pub fn for_datastar() -> Self {
        let csp =
            if cfg!(feature = "self-hosted-daisyui") { DEFAULT_CONSOLE_CSP_STRICT_DATASTAR } else { DEFAULT_CONSOLE_CSP_CDN_DATASTAR };
        Self { html_csp: csp.to_string(), clear_ctx_data: true, hsts_max_age_secs: None }
    }
}

/// Builds an HTML response with one or more `Set-Cookie` headers and stores it in `ctx.response`.
/// `apply_security_headers` will automatically detect `text/html` and attach CSP + all security headers.
pub fn html_with_cookies(ctx: &mut FuseRContext, status: StatusCode, html: impl Into<String>, cookies: &[String]) -> FuseResult {
    let mut resp = (status, Html(html.into())).into_response();
    for c in cookies {
        if let Ok(hv) = HeaderValue::from_str(c) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
    ctx.response = Some(resp);
    ctx.ok(status, ())
}

/// Builds an HTTP 302 redirect response with `Cache-Control: no-store, private` and optional `Set-Cookie` headers.
pub fn redirect_with_cookies(ctx: &mut FuseRContext, location: &str, cookies: &[String]) -> FuseResult {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(hv) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, hv);
    } else {
        resp.headers_mut().insert(header::LOCATION, HeaderValue::from_static("/"));
    }
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
    for c in cookies {
        if let Ok(hv) = HeaderValue::from_str(c) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
    ctx.response = Some(resp);
    ctx.ok(StatusCode::FOUND, ())
}

/// Builds a JSON response with one or more `Set-Cookie` headers and stores it in `ctx.response`.
pub fn json_with_cookies(ctx: &mut FuseRContext, status: StatusCode, body: &json::Value, cookies: &[String]) -> FuseResult {
    let mut resp = (status, Json(body.clone())).into_response();
    for c in cookies {
        if let Ok(hv) = HeaderValue::from_str(c) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
    ctx.response = Some(resp);
    ctx.ok(status, ())
}

/// Materializes `ctx.response` from `ctx.res_status` / `ctx.res_body` (before `Fuse::res_handle`
/// runs its fallback) and attaches security headers to every HTML, JSON, plain-text, empty, and pre-built response.
pub fn apply_security_headers(ctx: &mut FuseRContext, cfg: &SecurityHeadersConfig) -> FuseResult {
    if cfg.clear_ctx_data {
        let mut guard = ctx.data.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clear();
    }

    let status = ctx.res_status.unwrap_or(StatusCode::OK);
    let mut is_html = false;

    if ctx.response.is_none()
        && let Some(ref body) = ctx.res_body
    {
        if let Some(html) = body.downcast_ref::<FuseHtml>() {
            is_html = true;
            ctx.response = Some((status, Html(html.0.clone())).into_response());
        } else if let Some(val) = body.downcast_ref::<json::Value>() {
            ctx.response = Some((status, Json(val.clone())).into_response());
        } else if let Some(text) = body.downcast_ref::<String>() {
            ctx.response = Some((status, text.clone()).into_response());
        } else if let Some(text) = body.downcast_ref::<&'static str>() {
            ctx.response = Some((status, (*text).to_string()).into_response());
        } else if let Some(bytes) = body.downcast_ref::<Vec<u8>>() {
            ctx.response = Some((status, bytes.clone()).into_response());
        } else if body.downcast_ref::<()>().is_some() {
            ctx.response = Some(status.into_response());
        }
    }

    if let Some(ref mut resp) = ctx.response {
        let h = resp.headers_mut();
        let content_is_html = is_html
            || h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|ct| {
                let mime = ct.split(';').next().unwrap_or("").trim();
                mime.eq_ignore_ascii_case("text/html") || mime.eq_ignore_ascii_case("application/xhtml+xml")
            });

        h.insert(HeaderName::from_static("x-content-type-options"), HeaderValue::from_static("nosniff"));
        h.insert(HeaderName::from_static("x-frame-options"), HeaderValue::from_static("DENY"));
        h.insert(HeaderName::from_static("referrer-policy"), HeaderValue::from_static("strict-origin-when-cross-origin"));
        if !h.contains_key(header::CACHE_CONTROL) {
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
        }
        if let Some(max_age) = cfg.hsts_max_age_secs
            && let Ok(hsts) = HeaderValue::from_str(&format!("max-age={}; includeSubDomains", max_age))
        {
            h.insert(header::STRICT_TRANSPORT_SECURITY, hsts);
        }
        if content_is_html && !h.contains_key(header::CONTENT_SECURITY_POLICY) {
            match HeaderValue::from_str(&cfg.html_csp) {
                Ok(csp) => {
                    h.insert(header::CONTENT_SECURITY_POLICY, csp);
                }
                Err(_) => {
                    log!("⚠️ [rmod-console] invalid custom html_csp header value; falling back to DEFAULT_CONSOLE_CSP");
                    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(DEFAULT_CONSOLE_CSP));
                }
            }
        }
    }

    let body = ctx.res_body.clone().unwrap_or_else(|| Arc::new(()));
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_csp_matches_feature_flags_and_blocks_objects() {
        assert!(DEFAULT_CONSOLE_CSP.contains("object-src 'none'"));
        assert!(DEFAULT_CONSOLE_CSP.contains("frame-ancestors 'none'"));
        #[cfg(feature = "self-hosted-daisyui")]
        assert!(!DEFAULT_CONSOLE_CSP.contains("cdn.jsdelivr.net"));
        #[cfg(feature = "datastar")]
        assert!(DEFAULT_CONSOLE_CSP.contains("'unsafe-eval'"));
        #[cfg(not(feature = "datastar"))]
        assert!(!DEFAULT_CONSOLE_CSP.contains("'unsafe-eval'"));
    }
}
