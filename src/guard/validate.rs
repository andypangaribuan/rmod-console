/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Common console validators: RFC 1035/1123 domains, `APP_ID`, PostgreSQL schema names,
//! tuple URL origins, and `#RRGGBB` navbar tint colors with WCAG 2.1 contrast calculation.

use url::Url;

pub fn validate_domain(raw: &str) -> Result<String, String> {
    let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 {
        return Err("domain must be between 1 and 253 characters".to_string());
    }
    if d.contains("://") || d.contains('/') || d.contains(' ') || d.contains('@') {
        return Err("domain must be a bare hostname (e.g., dashboard.treasury.id)".to_string());
    }
    for label in d.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("domain contains an empty or >63-character label".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("domain labels must not start or end with '-'".to_string());
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("domain contains invalid hostname characters".to_string());
        }
    }
    Ok(d)
}

pub fn validate_app_id(raw: &str) -> Result<String, String> {
    let id = raw.trim().to_string();
    if id.len() < 8 || id.len() > 64 {
        return Err("APP_ID must be between 8 and 64 characters".to_string());
    }
    if !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err("APP_ID may only contain ASCII letters, digits, '_' and '-'".to_string());
    }
    Ok(id)
}

pub fn validate_pg_schema(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let s = if s.is_empty() { "public" } else { s };
    if s.len() > 63 {
        return Err("PostgreSQL schema name too long".to_string());
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return Err("PostgreSQL schema cannot be empty".to_string());
    };
    if !first.is_ascii_alphabetic() && first != '_' {
        return Err("PostgreSQL schema must start with a letter or '_'".to_string());
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("PostgreSQL schema may only contain letters, digits, and '_'".to_string());
    }
    Ok(s.to_string())
}

pub fn validate_hex_color(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 7 && trimmed.starts_with('#') && trimmed[1..].bytes().all(|b| b.is_ascii_hexdigit()) {
        trimmed.to_ascii_lowercase()
    } else {
        "#242a31".to_string()
    }
}

fn linearize_srgb_channel(byte: u8) -> f64 {
    let c = f64::from(byte) / 255.0;
    if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
}

fn relative_luminance(r: u8, g: u8, b: u8) -> f64 {
    0.2126 * linearize_srgb_channel(r) + 0.7152 * linearize_srgb_channel(g) + 0.0722 * linearize_srgb_channel(b)
}

fn contrast_ratio(l1: f64, l2: f64) -> f64 {
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

/// Computes WCAG 2.1 readable foreground color (`#ffffff` or `#0f172a`) for any `#RRGGBB` navbar tint
/// using linearized sRGB relative luminance and maximum contrast ratio.
pub fn contrast_text_for_hex(hex: &str) -> &'static str {
    let clean = hex.trim().trim_start_matches('#');
    if clean.len() != 6 || !clean.is_ascii() {
        return "#ffffff";
    }
    let r = u8::from_str_radix(&clean[0..2], 16).unwrap_or(36);
    let g = u8::from_str_radix(&clean[2..4], 16).unwrap_or(42);
    let b = u8::from_str_radix(&clean[4..6], 16).unwrap_or(49);
    let bg_l = relative_luminance(r, g, b);
    let white_l = 1.0_f64;
    let dark_l = relative_luminance(0x0f, 0x17, 0x2a);
    if contrast_ratio(bg_l, dark_l) > contrast_ratio(bg_l, white_l) { "#0f172a" } else { "#ffffff" }
}

/// Returns the canonical ASCII origin (`scheme://host[:port]`) for tuple origins (`http`/`https`),
/// or `""` for invalid or opaque origins (`javascript:`, `data:`, `file:`).
pub fn url_origin(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(u) if u.origin().is_tuple() => u.origin().ascii_serialization(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_domains_schemas_colors_contrast_and_origins() {
        assert_eq!(validate_domain("Dashboard.Treasury.ID.").unwrap(), "dashboard.treasury.id");
        assert_eq!(validate_domain("localhost").unwrap(), "localhost");
        assert!(validate_domain(".leading.dot").is_err());
        assert!(validate_domain("a..b.com").is_err());
        assert!(validate_domain("-bad.example.com").is_err());
        assert!(validate_domain("bad-.example.com").is_err());
        assert!(validate_domain(&format!("{}.example.com", "a".repeat(64))).is_err());

        assert_eq!(validate_pg_schema("").unwrap(), "public");
        assert_eq!(validate_pg_schema("bastiq_prod").unwrap(), "bastiq_prod");
        assert!(validate_pg_schema("public; DROP TABLE users;--").is_err());
        assert!(validate_pg_schema("1bad").is_err());

        assert_eq!(contrast_text_for_hex("#242a31"), "#ffffff");
        assert_eq!(contrast_text_for_hex("#f8fafc"), "#0f172a");
        assert_eq!(contrast_text_for_hex("#facc15"), "#0f172a");
        assert_eq!(contrast_text_for_hex("#ééé"), "#ffffff");
        assert_eq!(validate_hex_color("#10B981"), "#10b981");
        assert_eq!(validate_hex_color("javascript:alert(1)"), "#242a31");

        assert_eq!(url_origin("https://chat.internal:8443/api/v4"), "https://chat.internal:8443");
        assert_eq!(url_origin("javascript:alert(1)"), "");
        assert_eq!(url_origin("data:text/plain,hi"), "");
    }
}
