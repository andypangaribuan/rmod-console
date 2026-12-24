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

fn split_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    if trimmed.starts_with('[') {
        let end = trimmed.find(']')?;
        let host = &trimmed[..=end];
        let rest = &trimmed[end + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        let port_str = rest.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if h.is_empty() || h.contains(':') || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = p.parse::<u16>().ok()?;
        return Some((h, Some(port)));
    }
    Some((trimmed, None))
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else {
        None
    }
}

/// Validates Same-Origin (`scheme + host + port`) on state-mutating Console endpoints.
///
/// Security invariants:
/// - Rejects duplicate `Origin`, `Referer`, or `Host` headers.
/// - Rejects contradictory `Sec-Fetch-Site: cross-site`.
/// - When `Origin` (or `Referer`) is present, evaluates strictly that header (never falls through on malformed/non-UTF8 values).
/// - In production (`allow_http_dev == false`) with a valid `expected_public_url`, enforces strict match against `expected_public_url`
///   without falling back to a potentially spoofable `Host` header.
/// - When falling back to `Host` (`allow_http_dev == true` or `expected_public_url` empty), enforces exact scheme (`https` only unless `allow_http_dev`),
///   exact host, and exact port (default scheme port when `Host` omits an explicit port).
pub fn validate_same_origin(headers: &HeaderMap, expected_public_url: &str, allow_http_dev: bool) -> bool {
    if headers.get_all(header::ORIGIN).iter().count() > 1
        || headers.get_all(header::REFERER).iter().count() > 1
        || headers.get_all(header::HOST).iter().count() > 1
    {
        return false;
    }

    if let Some(sfs_val) = headers.get("sec-fetch-site") {
        let Ok(sfs) = sfs_val.to_str() else {
            return false;
        };
        if sfs.trim().eq_ignore_ascii_case("cross-site") {
            return false;
        }
    }

    let expected_trimmed = expected_public_url.trim();
    let expected = if expected_trimmed.is_empty() {
        None
    } else {
        let Ok(u) = Url::parse(expected_trimmed) else {
            return false;
        };
        if !(u.scheme().eq_ignore_ascii_case("https") || u.scheme().eq_ignore_ascii_case("http")) {
            return false;
        }
        Some(u)
    };

    let url_matches = |candidate: &str| -> bool {
        let Ok(u) = Url::parse(candidate.trim()) else {
            return false;
        };
        let Some(h) = u.host_str() else {
            return false;
        };
        if !(u.scheme().eq_ignore_ascii_case("https") || u.scheme().eq_ignore_ascii_case("http")) {
            return false;
        }
        let cand_port = u.port_or_known_default();

        if let Some(ref exp) = expected {
            let exp_matches = exp.host_str().is_some_and(|exp_h| {
                u.scheme().eq_ignore_ascii_case(exp.scheme()) && h.eq_ignore_ascii_case(exp_h) && cand_port == exp.port_or_known_default()
            });
            if exp_matches {
                return true;
            }
            // In production with an explicit public URL configured, do not fall back to the Host header.
            if !allow_http_dev {
                return false;
            }
        }

        let fallback_scheme_ok = u.scheme().eq_ignore_ascii_case("https") || (allow_http_dev && u.scheme().eq_ignore_ascii_case("http"));
        if !fallback_scheme_ok {
            return false;
        }

        if let Some(req_host_hv) = headers.get(header::HOST)
            && let Ok(req_host) = req_host_hv.to_str()
            && let Some((bare, req_port)) = split_host_port(req_host)
        {
            let expected_port = req_port.or_else(|| default_port_for_scheme(u.scheme()));
            if expected_port.is_some() && cand_port == expected_port && h.eq_ignore_ascii_case(bare) {
                return true;
            }
        }
        false
    };

    if headers.contains_key(header::ORIGIN) {
        return headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()).is_some_and(url_matches);
    }
    if headers.contains_key(header::REFERER) {
        return headers.get(header::REFERER).and_then(|v| v.to_str().ok()).is_some_and(url_matches);
    }
    headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case("same-origin"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmod::axum::http::HeaderValue;

    #[test]
    fn enforces_scheme_host_port_ipv6_and_hardening() {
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
        // Explicit http expected_public_url (e.g. internal VPC) matches exact origin even when allow_http_dev == false
        assert!(validate_same_origin(&v6, "http://[::1]:5020", false));

        // Cross-port attack via Host fallback without explicit port must be rejected
        let mut cross_port = HeaderMap::new();
        cross_port.insert(header::HOST, "console.treasury.id".parse().unwrap());
        cross_port.insert(header::ORIGIN, "https://console.treasury.id:8443".parse().unwrap());
        assert!(!validate_same_origin(&cross_port, "", false));

        // Non-HTTP scheme must be rejected even in dev mode
        let mut ftp_dev = HeaderMap::new();
        ftp_dev.insert(header::HOST, "localhost:5020".parse().unwrap());
        ftp_dev.insert(header::ORIGIN, "ftp://localhost:5020".parse().unwrap());
        assert!(!validate_same_origin(&ftp_dev, "", true));

        // Spoofed Host header must NOT override configured expected_public_url in production
        let mut spoofed_host = HeaderMap::new();
        spoofed_host.insert(header::HOST, "evil.example".parse().unwrap());
        spoofed_host.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!validate_same_origin(&spoofed_host, "https://console.treasury.id", false));

        // Non-UTF8 Origin must NOT fall through to Sec-Fetch-Site
        let mut bad_origin = HeaderMap::new();
        bad_origin.insert(header::ORIGIN, HeaderValue::from_bytes(b"https://\xff.example").unwrap());
        bad_origin.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(!validate_same_origin(&bad_origin, "https://console.treasury.id", false));

        // Duplicate Origin headers must be rejected
        let mut dup = HeaderMap::new();
        dup.append(header::ORIGIN, "https://console.treasury.id".parse().unwrap());
        dup.append(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!validate_same_origin(&dup, "https://console.treasury.id", false));

        // Contradictory Sec-Fetch-Site: cross-site must be rejected
        let mut cross_site = HeaderMap::new();
        cross_site.insert(header::ORIGIN, "https://console.treasury.id".parse().unwrap());
        cross_site.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(!validate_same_origin(&cross_site, "https://console.treasury.id", false));

        // Malformed IPv6 port in Host header must be rejected
        let mut bad_v6 = HeaderMap::new();
        bad_v6.insert(header::HOST, "[::1]:abc".parse().unwrap());
        bad_v6.insert(header::ORIGIN, "http://[::1]".parse().unwrap());
        assert!(!validate_same_origin(&bad_v6, "", true));
    }
}
