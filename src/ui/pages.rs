/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Reusable built-in Console pages: Error (403/404/500), Disconnected Node, and 2-step Login (OAuth + 2FA OTP / TOTP).

use crate::{
    guard::redirect::{sanitize_href, sanitize_redirect},
    ui::shell::{BareContext, ShellContext, render_bare, render_shell},
};
use rmod::http::askama::{self, Template};

fn sanitize_css_classes(raw: &str, fallback: &str) -> String {
    let clean: String = raw.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == ' ').collect();
    if clean.trim().is_empty() { fallback.to_string() } else { clean }
}

#[derive(Debug, Clone)]
pub struct ErrorPage {
    pub badge_label: String,
    pub badge_class: String,
    pub heading: String,
    pub message: String,
    pub action_href: String,
    pub action_label: String,
}

impl ErrorPage {
    pub fn not_found(console_name: &str, home_href: &str) -> Self {
        Self {
            badge_label: "HTTP 404".to_string(),
            badge_class: "badge-soft-warning".to_string(),
            heading: "Page Not Found".to_string(),
            message: format!("The requested {} page does not exist.", console_name),
            action_href: home_href.to_string(),
            action_label: "Return Home".to_string(),
        }
    }

    pub fn forbidden(message: impl Into<String>, home_href: &str) -> Self {
        Self {
            badge_label: "HTTP 403".to_string(),
            badge_class: "badge-soft-error".to_string(),
            heading: "Access Denied".to_string(),
            message: message.into(),
            action_href: home_href.to_string(),
            action_label: "Return Home".to_string(),
        }
    }

    pub fn internal_error(message: impl Into<String>, home_href: &str) -> Self {
        Self {
            badge_label: "HTTP 500".to_string(),
            badge_class: "badge-soft-error".to_string(),
            heading: "Unexpected Error".to_string(),
            message: message.into(),
            action_href: home_href.to_string(),
            action_label: "Retry".to_string(),
        }
    }
}

#[derive(Template)]
#[template(path = "error_page.html", askama = askama)]
struct ErrorPageTemplate<'a> {
    badge_label: &'a str,
    badge_class: String,
    heading: &'a str,
    message: &'a str,
    action_href: String,
    action_label: &'a str,
}

pub fn render_error_page(bare: &BareContext, page: &ErrorPage) -> Result<String, String> {
    let body = ErrorPageTemplate {
        badge_label: &page.badge_label,
        badge_class: sanitize_css_classes(&page.badge_class, "badge-soft-error"),
        heading: &page.heading,
        message: &page.message,
        action_href: sanitize_href(&page.action_href, true),
        action_label: &page.action_label,
    }
    .render()
    .map_err(|e| format!("render error page: {}", e))?;
    render_bare(bare, body)
}

#[derive(Debug, Clone)]
pub struct DisconnectedPage {
    pub badge_label: String,
    pub heading: String,
    pub description: String,
    pub error_detail: String,
    pub retry_endpoint: String,
    pub retry_payload_key: String,
    pub retry_target_id: String,
    pub retry_label: String,
    pub secondary_href: String,
    pub secondary_label: String,
}

impl Default for DisconnectedPage {
    fn default() -> Self {
        Self {
            badge_label: "DISCONNECTED".to_string(),
            heading: "Target Database Unreachable".to_string(),
            description: "The selected remote target could not be reached. Verify network connectivity and retry.".to_string(),
            error_detail: String::new(),
            retry_endpoint: String::new(),
            retry_payload_key: "uid".to_string(),
            retry_target_id: String::new(),
            retry_label: "Retry Connection".to_string(),
            secondary_href: "/".to_string(),
            secondary_label: "Return Home".to_string(),
        }
    }
}

impl DisconnectedPage {
    pub fn new(heading: impl Into<String>, description: impl Into<String>) -> Self {
        Self { heading: heading.into(), description: description.into(), ..Default::default() }
    }

    pub fn error_detail(mut self, detail: impl Into<String>) -> Self {
        self.error_detail = detail.into();
        self
    }

    pub fn retry(mut self, endpoint: impl Into<String>, payload_key: impl Into<String>, target_id: impl Into<String>) -> Self {
        self.retry_endpoint = endpoint.into();
        self.retry_payload_key = payload_key.into();
        self.retry_target_id = target_id.into();
        self
    }

    pub fn secondary_link(mut self, href: impl Into<String>, label: impl Into<String>) -> Self {
        self.secondary_href = href.into();
        self.secondary_label = label.into();
        self
    }
}

#[derive(Template)]
#[template(path = "disconnected_page.html", askama = askama)]
struct DisconnectedPageTemplate<'a> {
    badge_label: &'a str,
    heading: &'a str,
    description: &'a str,
    error_detail: &'a str,
    retry_endpoint: String,
    retry_payload_key: &'a str,
    retry_target_id: &'a str,
    retry_label: &'a str,
    secondary_href: String,
    secondary_label: &'a str,
}

pub fn render_disconnected_page(shell: &ShellContext, page: &DisconnectedPage) -> Result<String, String> {
    let retry_endpoint = if page.retry_endpoint.trim().is_empty() { String::new() } else { sanitize_redirect(&page.retry_endpoint, &[]) };
    let secondary_href = if page.secondary_href.trim().is_empty() { String::new() } else { sanitize_href(&page.secondary_href, false) };
    let body = DisconnectedPageTemplate {
        badge_label: &page.badge_label,
        heading: &page.heading,
        description: &page.description,
        error_detail: &page.error_detail,
        retry_endpoint,
        retry_payload_key: &page.retry_payload_key,
        retry_target_id: &page.retry_target_id,
        retry_label: &page.retry_label,
        secondary_href,
        secondary_label: &page.secondary_label,
    }
    .render()
    .map_err(|e| format!("render disconnected page: {}", e))?;
    render_shell(shell, body)
}

#[derive(Debug, Clone)]
pub struct LoginPage {
    pub brand_badge: String,
    pub brand_title: String,
    pub heading: String,
    pub subtitle: String,
    pub twofa_heading: String,
    pub twofa_subtitle: String,
    pub oauth_start_href: String,
    pub oauth_button_label: String,
    pub bootstrap_hint: String,
    pub logout_action: String,
    pub verify_endpoint: String,
    /// Leave empty `""` for TOTP-only 2FA flows where there is no OTP resend endpoint.
    pub resend_endpoint: String,
    pub success_redirect: String,
    pub step_2fa: bool,
    pub otp_digits: u32,
    pub otp_placeholder: String,
    pub twofa_email: String,
    pub error_message: String,
    /// Unix timestamp when OTP expires. Set `<= 0` for TOTP-only flows (hides countdown timer).
    pub expires_at_unix: i64,
    pub resend_ready_unix: i64,
}

impl Default for LoginPage {
    fn default() -> Self {
        Self {
            brand_badge: "C".to_string(),
            brand_title: "CONSOLE".to_string(),
            heading: "Operator Sign In".to_string(),
            subtitle: "Sign in with your Google Workspace account.".to_string(),
            twofa_heading: "2FA Verification".to_string(),
            twofa_subtitle: "Enter your 6-digit verification code.".to_string(),
            oauth_start_href: "/oauth/google/start".to_string(),
            oauth_button_label: "Sign in with Google".to_string(),
            bootstrap_hint: String::new(),
            logout_action: "/logout".to_string(),
            verify_endpoint: "/api/auth/2fa-verify".to_string(),
            resend_endpoint: String::new(),
            success_redirect: "/".to_string(),
            step_2fa: false,
            otp_digits: 6,
            otp_placeholder: "000000".to_string(),
            twofa_email: String::new(),
            error_message: String::new(),
            expires_at_unix: 0,
            resend_ready_unix: 0,
        }
    }
}

impl LoginPage {
    pub fn new(brand_title: impl Into<String>, brand_badge: impl Into<String>) -> Self {
        Self { brand_title: brand_title.into(), brand_badge: brand_badge.into(), ..Default::default() }
    }

    pub fn oauth_start_href(mut self, href: impl Into<String>) -> Self {
        self.oauth_start_href = href.into();
        self
    }

    pub fn success_redirect(mut self, path: impl Into<String>) -> Self {
        self.success_redirect = path.into();
        self
    }

    pub fn error_message(mut self, msg: impl Into<String>) -> Self {
        self.error_message = msg.into();
        self
    }

    pub fn bootstrap_hint(mut self, hint: impl Into<String>) -> Self {
        self.bootstrap_hint = hint.into();
        self
    }

    pub fn with_2fa(mut self, email: impl Into<String>, otp_digits: u32, expires_at_unix: i64, resend_ready_unix: i64) -> Self {
        let d = if otp_digits == 0 { 6 } else { otp_digits.clamp(4, 12) };
        self.step_2fa = true;
        self.twofa_email = email.into();
        self.otp_digits = d;
        self.otp_placeholder = "0".repeat(d as usize);
        self.expires_at_unix = expires_at_unix;
        self.resend_ready_unix = resend_ready_unix;
        self
    }

    pub fn resend_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.resend_endpoint = endpoint.into();
        self
    }
}

#[derive(Template)]
#[template(path = "login_page.html", askama = askama)]
struct LoginPageTemplate<'a> {
    brand_badge: &'a str,
    brand_title: &'a str,
    heading: &'a str,
    subtitle: &'a str,
    twofa_heading: &'a str,
    twofa_subtitle: &'a str,
    oauth_start_href: String,
    oauth_button_label: &'a str,
    bootstrap_hint: &'a str,
    logout_action: String,
    verify_endpoint: String,
    resend_endpoint: String,
    success_redirect: String,
    step_2fa: bool,
    otp_digits: u32,
    otp_placeholder: String,
    twofa_email: &'a str,
    error_message: &'a str,
    expires_at_unix: i64,
    resend_ready_unix: i64,
}

pub fn render_login_page(bare: &BareContext, page: &LoginPage) -> Result<String, String> {
    let digits = if page.otp_digits == 0 { 6 } else { page.otp_digits.clamp(4, 12) };
    let placeholder = if page.otp_placeholder.trim().is_empty() { "0".repeat(digits as usize) } else { page.otp_placeholder.clone() };
    let logout_raw = if page.logout_action.trim().is_empty() { "/logout" } else { page.logout_action.as_str() };
    let verify_raw = if page.verify_endpoint.trim().is_empty() { "/api/auth/2fa-verify" } else { page.verify_endpoint.as_str() };
    let resend_clean = if page.resend_endpoint.trim().is_empty() { String::new() } else { sanitize_redirect(&page.resend_endpoint, &[]) };
    let success_clean = sanitize_redirect(
        if page.success_redirect.trim().is_empty() { "/" } else { page.success_redirect.as_str() },
        &["/login", "/logout", "/oauth"],
    );

    let body = LoginPageTemplate {
        brand_badge: &page.brand_badge,
        brand_title: &page.brand_title,
        heading: &page.heading,
        subtitle: &page.subtitle,
        twofa_heading: &page.twofa_heading,
        twofa_subtitle: &page.twofa_subtitle,
        oauth_start_href: sanitize_href(&page.oauth_start_href, true),
        oauth_button_label: &page.oauth_button_label,
        bootstrap_hint: &page.bootstrap_hint,
        logout_action: sanitize_redirect(logout_raw, &[]),
        verify_endpoint: sanitize_redirect(verify_raw, &[]),
        resend_endpoint: resend_clean,
        success_redirect: success_clean,
        step_2fa: page.step_2fa,
        otp_digits: digits,
        otp_placeholder: placeholder,
        twofa_email: &page.twofa_email,
        error_message: &page.error_message,
        expires_at_unix: page.expires_at_unix,
        resend_ready_unix: page.resend_ready_unix,
    }
    .render()
    .map_err(|e| format!("render login page: {}", e))?;
    render_bare(bare, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_builtin_pages_with_valid_js_and_sanitized_urls() {
        let bare = BareContext::new("Sign In — Test");
        let err_html = render_error_page(&bare, &ErrorPage::not_found("Test Console", "javascript:alert(1)")).unwrap();
        assert!(err_html.contains("HTTP 404"));
        assert!(!err_html.contains("javascript:alert"));

        let login_html = render_login_page(
            &bare,
            &LoginPage::new("TEST CONSOLE", "T")
                .oauth_start_href("javascript:alert(2)")
                .success_redirect("javascript:alert(3)")
                .with_2fa("ops@treasury.id", 0, 1_900_000_000, 1_900_000_000)
                .resend_endpoint("/api/auth/2fa-resend"),
        )
        .unwrap();
        assert!(login_html.contains("ops@treasury.id"));
        assert!(login_html.contains("data-verify-url=\"/api/auth/2fa-verify\""));
        assert!(login_html.contains("data-resend-url=\"/api/auth/2fa-resend\""));
        assert!(login_html.contains("data-success-url=\"/\""));
        assert!(login_html.contains("maxlength=\"6\""));
        // Regression test for C1: must NEVER emit HTML-encoded quotes inside <script>
        assert!(!login_html.contains("&#34;/api/auth/2fa-verify"));
        assert!(!login_html.contains("javascript:alert"));

        // TOTP-only 2FA hides countdown timer and resend button when expires_at_unix == 0 and resend_endpoint == ""
        let totp_html = render_login_page(&bare, &LoginPage::new("TEST", "T").with_2fa("ops@treasury.id", 6, 0, 0)).unwrap();
        assert!(!totp_html.contains("id=\"c-otp-timer\""));
        assert!(!totp_html.contains("id=\"c-resend-btn\""));
    }
}
