/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Strict Open Redirect, URL-scheme (`javascript:`/`data:`), and redirect-loop guard for Console flows.

use percent_encoding::percent_decode_str;
use url::Url;

fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(|seg| seg == "." || seg == "..")
}

/// Accepts only safe ASCII same-site relative paths starting with a single `/`.
/// Rejects scheme-relative `//`, `/\`, backslashes, non-ASCII / control bytes, dot-segments
/// (`/.`, `/..`), and any path (raw or percent-decoded) starting with a forbidden prefix
/// (e.g. `"/oauth"`, `"/__bastiq"`). Falls back to `"/"` on any unsafe input.
pub fn sanitize_redirect(raw: &str, forbidden_prefixes: &[&str]) -> String {
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty()
        || !trimmed.is_ascii()
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/\\")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return "/".to_string();
    }

    let path_only = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let Ok(decoded) = percent_decode_str(path_only).decode_utf8() else {
        return "/".to_string();
    };
    if !decoded.is_ascii()
        || decoded.starts_with("//")
        || decoded.starts_with("/\\")
        || decoded.contains('\\')
        || decoded.bytes().any(|b| b < 0x20 || b == 0x7f)
        || has_dot_segment(&decoded)
    {
        return "/".to_string();
    }
    let decoded_lower = decoded.to_ascii_lowercase();
    for prefix in forbidden_prefixes {
        let p = prefix.trim().trim_end_matches('/').to_ascii_lowercase();
        if !p.is_empty() && (decoded_lower == p || decoded_lower.starts_with(&format!("{}/", p))) {
            return "/".to_string();
        }
    }

    trimmed.to_string()
}

/// Sanitizes an HTML `href` or `action` URL against dangerous schemes (`javascript:`, `vbscript:`, `data:`),
/// scheme-relative open redirects (`//evil.com`), and control bytes.
///
/// Permits safe same-origin relative paths (`/...`), in-page `#fragment` links, and (only when
/// `allow_external_https == true`) valid `https://` URLs without embedded credentials.
/// Falls back to `"/"` on any unsafe input.
pub fn sanitize_href(raw: &str, allow_external_https: bool) -> String {
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() || !trimmed.is_ascii() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return "/".to_string();
    }
    if trimmed.starts_with('/') {
        return sanitize_redirect(trimmed, &[]);
    }
    if trimmed.starts_with('#') {
        return trimmed.to_string();
    }
    if allow_external_https
        && let Ok(parsed) = Url::parse(trimmed)
        && parsed.scheme().eq_ignore_ascii_case("https")
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.host_str().is_some()
    {
        return parsed.to_string();
    }
    "/".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_open_redirects_dot_segments_non_ascii_and_dangerous_schemes() {
        assert_eq!(sanitize_redirect("/overview?tab=1", &["/login", "/oauth"]), "/overview?tab=1");
        assert_eq!(sanitize_redirect("https://evil.com", &[]), "/");
        assert_eq!(sanitize_redirect("//evil.com/path", &[]), "/");
        assert_eq!(sanitize_redirect("/\\evil.com", &[]), "/");
        assert_eq!(sanitize_redirect("/foo\tbar", &[]), "/");
        assert_eq!(sanitize_redirect("/overview\u{0085}", &[]), "/");
        assert_eq!(sanitize_redirect("/%6cogin", &["/login"]), "/");
        assert_eq!(sanitize_redirect("/oauth/google/callback", &["/oauth"]), "/");
        // Dot-segment traversal bypass blocked
        assert_eq!(sanitize_redirect("/foo/../oauth/google/callback", &["/oauth"]), "/");
        assert_eq!(sanitize_redirect("/./login", &["/login"]), "/");
        assert_eq!(sanitize_redirect("/%2e%2e/oauth", &["/oauth"]), "/");
        // Trailing slash in forbidden_prefixes normalized
        assert_eq!(sanitize_redirect("/oauth", &["/oauth/"]), "/");

        // sanitize_href neutralizes javascript:/data:/vbscript:
        assert_eq!(sanitize_href("javascript:alert(1)", true), "/");
        assert_eq!(sanitize_href("  JaVaScRiPt:alert(1)", true), "/");
        assert_eq!(sanitize_href("data:text/html,<script>alert(1)</script>", true), "/");
        assert_eq!(sanitize_href("//evil.com", true), "/");
        assert_eq!(sanitize_href("https://docs.example.com/guide", false), "/");
        assert_eq!(sanitize_href("https://docs.example.com/guide", true), "https://docs.example.com/guide");
        assert_eq!(sanitize_href("/overview", false), "/overview");
        assert_eq!(sanitize_href("#section-1", false), "#section-1");
    }
}
