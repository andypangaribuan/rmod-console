/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Strict Same-Origin CSRF validation (`scheme + host + port`, IPv6 bracket-aware)
//! using `Origin`, `Referer`, or `Sec-Fetch-Site: same-origin`.

use rmod::axum::http::{HeaderMap, header};
use url::Url;

fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    let trimmed = authority.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            let host = &trimmed[..=end];
            let port = trimmed[end + 1..].strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host, port);
        }
        return (trimmed, None);
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h, Some(port));
    }
    (trimmed, None)
}

/// Validates Same-Origin (`scheme + host + port`) on state-mutating Console endpoints.
/// When `allow_http_dev == false`, host-header fallback strictly requires `https` scheme.
pub fn validate_same_origin(headers: &HeaderMap, expected_public_url: &str, allow_http_dev: bool) -> bool {
    let expected = Url::parse(expected_public_url).ok();

    let url_matches = |candidate: &str| -> bool {
        let Ok(u) = Url::parse(candidate) else {
            return false;
        };
        let Some(h) = u.host_str() else {
            return false;
        };
        let cand_port = u.port_or_known_default();
        if let Some(ref exp) = expected
            && let Some(exp_h) = exp.host_str()
            && u.scheme().eq_ignore_ascii_case(exp.scheme())
            && h.eq_ignore_ascii_case(exp_h)
            && cand_port == exp.port_or_known_default()
        {
            return true;
        }
        if let Some(req_host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
            let (bare, req_port) = split_host_port(req_host);
            let scheme_ok = allow_http_dev || u.scheme().eq_ignore_ascii_case("https");
            let port_ok = match req_port {
                Some(p) => cand_port == Some(p),
                None => true,
            };
            if scheme_ok && port_ok && h.eq_ignore_ascii_case(bare) {
                return true;
            }
        }
        false
    };

    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        return url_matches(origin);
    }
    if let Some(referer) = headers.get(header::REFERER).and_then(|v| v.to_str().ok()) {
        return url_matches(referer);
    }
    headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()).map(|v| v.eq_ignore_ascii_case("same-origin")).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_scheme_host_port_and_ipv6() {
        let mut ok = HeaderMap::new();
        ok.insert(header::ORIGIN, "https://console.treasury.id".parse().unwrap());
        assert!(validate_same_origin(&ok, "https://console.treasury.id", false));

        let mut downgrade = HeaderMap::new();
        downgrade.insert(header::ORIGIN, "http://console.treasury.id".parse().unwrap());
        assert!(!validate_same_origin(&downgrade, "https://console.treasury.id", false));

        let mut evil = HeaderMap::new();
        evil.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!validate_same_origin(&evil, "https://console.treasury.id", false));

        let mut v6 = HeaderMap::new();
        v6.insert(header::ORIGIN, "http://[::1]:5020".parse().unwrap());
        assert!(validate_same_origin(&v6, "http://[::1]:5020", true));
    }
}
