/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Hardened Console cookie helpers (`__Host-` on HTTPS vs. plain cookies on local HTTP dev).

use rmod::axum::http::{HeaderMap, header};

/// Selects between a local dev cookie name and a production `__Host-` cookie name.
pub fn cookie_name<'a>(is_dev: bool, dev_name: &'a str, https_name: &'a str) -> &'a str {
    if is_dev { dev_name } else { https_name }
}

/// Builds a `Set-Cookie` header value with `Path=/; HttpOnly; SameSite=Lax` (and `; Secure` when `!is_dev`).
pub fn build_set_cookie(name: &str, value: &str, max_age_secs: i64, is_dev: bool) -> String {
    let sec = if is_dev { "" } else { "; Secure" };
    format!("{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}", name, value, max_age_secs.max(0), sec)
}

/// Builds a cookie-clearing `Set-Cookie` header (`Max-Age=0`).
pub fn build_clear_cookie(name: &str, is_dev: bool) -> String {
    let sec = if is_dev { "" } else { "; Secure" };
    format!("{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}", name, sec)
}

/// Extracts a named cookie across all `Cookie` request headers (RFC 9110 multi-header aware).
pub fn extract_cookie(headers: &HeaderMap, target: &str) -> Option<String> {
    for hv in headers.get_all(header::COOKIE) {
        let Ok(raw) = hv.to_str() else { continue };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k.trim() == target
            {
                let clean = v.trim();
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_extracts_cookies() {
        let prod = build_set_cookie("__Host-c_tok", "abc", 3600, false);
        assert!(prod.contains("; Secure"));
        assert!(prod.contains("Path=/; HttpOnly; SameSite=Lax"));

        let dev = build_set_cookie("c_tok", "abc", 3600, true);
        assert!(!dev.contains("; Secure"));

        let mut h = HeaderMap::new();
        h.append(header::COOKIE, "foo=1; c_tok=xyz".parse().unwrap());
        assert_eq!(extract_cookie(&h, "c_tok").as_deref(), Some("xyz"));
        assert_eq!(extract_cookie(&h, "missing"), None);
    }
}
