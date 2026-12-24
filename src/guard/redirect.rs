/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Strict Open Redirect and redirect-loop guard for Console authentication flows.

use percent_encoding::percent_decode_str;

/// Accepts only safe same-site relative paths starting with a single `/`.
/// Rejects scheme-relative `//`, `/\`, backslashes, control bytes (`< 0x20` / `0x7f`),
/// and any path (raw or percent-decoded) starting with a forbidden prefix (e.g. `"/oauth"`, `"/__bastiq"`).
/// Falls back to `"/"` on any unsafe input.
pub fn sanitize_redirect(raw: &str, forbidden_prefixes: &[&str]) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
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
    if decoded.starts_with("//") || decoded.starts_with("/\\") || decoded.contains('\\') || decoded.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return "/".to_string();
    }
    let decoded_lower = decoded.to_ascii_lowercase();
    for prefix in forbidden_prefixes {
        let p = prefix.trim().to_ascii_lowercase();
        if !p.is_empty() && (decoded_lower == p || decoded_lower.starts_with(&format!("{}/", p.trim_end_matches('/')))) {
            return "/".to_string();
        }
    }

    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_open_redirects_control_bytes_and_forbidden_prefixes() {
        assert_eq!(sanitize_redirect("/overview?tab=1", &["/login", "/oauth"]), "/overview?tab=1");
        assert_eq!(sanitize_redirect("https://evil.com", &[]), "/");
        assert_eq!(sanitize_redirect("//evil.com/path", &[]), "/");
        assert_eq!(sanitize_redirect("/\\evil.com", &[]), "/");
        assert_eq!(sanitize_redirect("/foo\tbar", &[]), "/");
        assert_eq!(sanitize_redirect("/%6cogin", &["/login"]), "/");
        assert_eq!(sanitize_redirect("/oauth/google/callback", &["/oauth"]), "/");
    }
}
