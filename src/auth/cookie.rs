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

fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

fn is_rfc6265_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

fn requires_secure_prefix(name: &str) -> bool {
    name.starts_with("__Host-") || name.starts_with("__Secure-")
}

/// Selects between a local dev cookie name and a production `__Host-` cookie name.
pub fn cookie_name<'a>(is_dev: bool, dev_name: &'a str, https_name: &'a str) -> &'a str {
    if is_dev { dev_name } else { https_name }
}

/// Strictly validates `name` (RFC 9110 token) and `value` (RFC 6265 `cookie-octet`s) before building
/// a `Set-Cookie` header value with `Path=/; HttpOnly; SameSite=Lax` (and `; Secure` when `!is_dev`
/// or when `name` uses a `__Host-` / `__Secure-` prefix).
pub fn try_build_set_cookie(name: &str, value: &str, max_age_secs: i64, is_dev: bool) -> Result<String, String> {
    if name.is_empty() || !name.bytes().all(is_rfc9110_tchar) {
        return Err("invalid cookie name (must be a non-empty RFC 9110 token)".to_string());
    }
    if !value.bytes().all(is_rfc6265_cookie_octet) {
        return Err("invalid cookie value (contains forbidden RFC 6265 characters)".to_string());
    }
    let sec = if !is_dev || requires_secure_prefix(name) { "; Secure" } else { "" };
    Ok(format!("{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}", name, value, max_age_secs.max(0), sec))
}

/// Builds a `Set-Cookie` header value with `Path=/; HttpOnly; SameSite=Lax` (and `; Secure` when `!is_dev`
/// or when `name` uses a `__Host-` / `__Secure-` prefix), stripping any forbidden RFC 6265 characters
/// so attribute/CRLF injection is impossible.
pub fn build_set_cookie(name: &str, value: &str, max_age_secs: i64, is_dev: bool) -> String {
    let clean_name: String = name.bytes().filter(|&b| is_rfc9110_tchar(b)).map(|b| b as char).collect();
    let clean_val: String = value.bytes().filter(|&b| is_rfc6265_cookie_octet(b)).map(|b| b as char).collect();
    let sec = if !is_dev || requires_secure_prefix(&clean_name) { "; Secure" } else { "" };
    format!("{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}", clean_name, clean_val, max_age_secs.max(0), sec)
}

/// Builds a cookie-clearing `Set-Cookie` header (`Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`).
pub fn build_clear_cookie(name: &str, is_dev: bool) -> String {
    let clean_name: String = name.bytes().filter(|&b| is_rfc9110_tchar(b)).map(|b| b as char).collect();
    let sec = if !is_dev || requires_secure_prefix(&clean_name) { "; Secure" } else { "" };
    format!("{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT{}", clean_name, sec)
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

/// Extracts a named cookie across all `Cookie` request headers (RFC 9110 multi-header aware,
/// parsing on raw bytes so an unrelated non-ASCII cookie never drops the target cookie).
pub fn extract_cookie(headers: &HeaderMap, target: &str) -> Option<String> {
    let target_bytes = target.as_bytes();
    for hv in headers.get_all(header::COOKIE) {
        for pair in hv.as_bytes().split(|&b| b == b';') {
            let trimmed = trim_ascii_ws(pair);
            let Some(eq_idx) = trimmed.iter().position(|&b| b == b'=') else {
                continue;
            };
            let k = trim_ascii_ws(&trimmed[..eq_idx]);
            if k == target_bytes {
                let v = trim_ascii_ws(&trimmed[eq_idx + 1..]);
                if !v.is_empty()
                    && let Ok(val_str) = std::str::from_utf8(v)
                {
                    return Some(val_str.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmod::axum::http::HeaderValue;

    #[test]
    fn builds_validates_and_extracts_cookies() {
        let prod = build_set_cookie("__Host-c_tok", "abc", 3600, false);
        assert!(prod.contains("; Secure"));
        assert!(prod.contains("Path=/; HttpOnly; SameSite=Lax"));

        // __Host- prefix enforces ; Secure even if is_dev == true
        let host_dev = build_set_cookie("__Host-c_tok", "abc", 3600, true);
        assert!(host_dev.contains("; Secure"));

        let dev = build_set_cookie("c_tok", "abc", 3600, true);
        assert!(!dev.contains("; Secure"));

        // Attribute/CRLF injection rejected by try_build_set_cookie and stripped by build_set_cookie
        assert!(try_build_set_cookie("c_tok", "abc; Domain=evil.com", 60, false).is_err());
        assert!(try_build_set_cookie("bad;name", "abc", 60, false).is_err());
        let stripped = build_set_cookie("c_tok", "abc; Path=/evil\r\nSet-Cookie: x=1", 60, false);
        assert!(!stripped.contains('\r'));
        assert!(!stripped.contains('\n'));
        assert!(!stripped.contains("Domain="));
        assert!(build_clear_cookie("c_tok", false).contains("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));

        // Unrelated non-ASCII cookie in same Cookie header must not drop target cookie
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, HeaderValue::from_bytes(b"other=\xff\xfe; c_tok=xyz").unwrap());
        assert_eq!(extract_cookie(&h, "c_tok").as_deref(), Some("xyz"));
        assert_eq!(extract_cookie(&h, "missing"), None);
    }
}
