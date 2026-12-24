/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Post-handler (`defer`) response materializer and global HTTP security headers
//! (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`,
//! `Cache-Control: no-store, private`).

use rmod::{
    axum::{
        Json,
        http::{HeaderName, HeaderValue, StatusCode, header},
        response::{Html, IntoResponse},
    },
    fuse::{FuseHtml, FuseRContext, FuseResult},
    json,
};
use std::sync::Arc;

/// Zero-CDN strict CSP used when `self-hosted-daisyui` is active (default).
pub const DEFAULT_CONSOLE_CSP_STRICT: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// CSP allowing SRI-pinned jsDelivr CSS/fonts when `self-hosted-daisyui` is disabled.
pub const DEFAULT_CONSOLE_CSP_CDN: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; font-src 'self' https://cdn.jsdelivr.net; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Active default CSP matched automatically to the enabled `self-hosted-daisyui` feature.
#[cfg(feature = "self-hosted-daisyui")]
pub const DEFAULT_CONSOLE_CSP: &str = DEFAULT_CONSOLE_CSP_STRICT;

#[cfg(not(feature = "self-hosted-daisyui"))]
pub const DEFAULT_CONSOLE_CSP: &str = DEFAULT_CONSOLE_CSP_CDN;

#[derive(Debug, Clone)]
pub struct SecurityHeadersConfig {
    pub html_csp: String,
    pub clear_ctx_data: bool,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self { html_csp: DEFAULT_CONSOLE_CSP.to_string(), clear_ctx_data: true }
    }
}

impl SecurityHeadersConfig {
    pub fn with_csp(mut self, csp: impl Into<String>) -> Self {
        self.html_csp = csp.into();
        self
    }
}

/// Materializes `ctx.response` from `ctx.res_status` / `ctx.res_body` (before `Fuse::res_handle`
/// runs its fallback) and attaches security headers to every HTML, JSON, and plain-text response.
pub fn apply_security_headers(ctx: &mut FuseRContext, cfg: &SecurityHeadersConfig) -> FuseResult {
    if cfg.clear_ctx_data
        && let Ok(mut guard) = ctx.data.lock()
    {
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
        }
    }

    if let Some(ref mut resp) = ctx.response {
        let h = resp.headers_mut();
        h.insert(HeaderName::from_static("x-content-type-options"), HeaderValue::from_static("nosniff"));
        h.insert(HeaderName::from_static("x-frame-options"), HeaderValue::from_static("DENY"));
        h.insert(HeaderName::from_static("referrer-policy"), HeaderValue::from_static("strict-origin-when-cross-origin"));
        if !h.contains_key(header::CACHE_CONTROL) {
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
        }
        if is_html && let Ok(csp) = HeaderValue::from_str(&cfg.html_csp) {
            h.insert(HeaderName::from_static("content-security-policy"), csp);
        }
    }

    let body = ctx.res_body.clone().unwrap_or_else(|| Arc::new(()));
    Ok((status, body))
}
