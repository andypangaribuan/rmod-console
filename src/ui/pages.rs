/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Reusable built-in Console pages: Error (403/404/500), Disconnected Node, and 2-step Login (OAuth + 2FA OTP).

use crate::ui::{
    filters,
    shell::{BareContext, ShellContext, render_bare, render_shell},
};
use rmod::http::askama::{self, Template};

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
    badge_class: &'a str,
    heading: &'a str,
    message: &'a str,
    action_href: &'a str,
    action_label: &'a str,
}

pub fn render_error_page(bare: &BareContext, page: &ErrorPage) -> Result<String, String> {
    let body = ErrorPageTemplate {
        badge_label: &page.badge_label,
        badge_class: &page.badge_class,
        heading: &page.heading,
        message: &page.message,
        action_href: &page.action_href,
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

#[derive(Template)]
#[template(path = "disconnected_page.html", askama = askama)]
struct DisconnectedPageTemplate<'a> {
    badge_label: &'a str,
    heading: &'a str,
    description: &'a str,
    error_detail: &'a str,
    retry_endpoint: &'a str,
    retry_payload_key: &'a str,
    retry_target_id: &'a str,
    retry_label: &'a str,
    secondary_href: &'a str,
    secondary_label: &'a str,
}

pub fn render_disconnected_page(shell: &ShellContext, page: &DisconnectedPage) -> Result<String, String> {
    let body = DisconnectedPageTemplate {
        badge_label: &page.badge_label,
        heading: &page.heading,
        description: &page.description,
        error_detail: &page.error_detail,
        retry_endpoint: &page.retry_endpoint,
        retry_payload_key: &page.retry_payload_key,
        retry_target_id: &page.retry_target_id,
        retry_label: &page.retry_label,
        secondary_href: &page.secondary_href,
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
    pub resend_endpoint: String,
    pub success_redirect: String,
    pub step_2fa: bool,
    pub otp_digits: u32,
    pub otp_placeholder: String,
    pub twofa_email: String,
    pub error_message: String,
    pub expires_at_unix: i64,
    pub resend_ready_unix: i64,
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
    oauth_start_href: &'a str,
    oauth_button_label: &'a str,
    bootstrap_hint: &'a str,
    logout_action: &'a str,
    verify_endpoint: &'a str,
    resend_endpoint: &'a str,
    success_redirect: &'a str,
    step_2fa: bool,
    otp_digits: u32,
    otp_placeholder: &'a str,
    twofa_email: &'a str,
    error_message: &'a str,
    expires_at_unix: i64,
    resend_ready_unix: i64,
}

pub fn render_login_page(bare: &BareContext, page: &LoginPage) -> Result<String, String> {
    let body = LoginPageTemplate {
        brand_badge: &page.brand_badge,
        brand_title: &page.brand_title,
        heading: &page.heading,
        subtitle: &page.subtitle,
        twofa_heading: &page.twofa_heading,
        twofa_subtitle: &page.twofa_subtitle,
        oauth_start_href: &page.oauth_start_href,
        oauth_button_label: &page.oauth_button_label,
        bootstrap_hint: &page.bootstrap_hint,
        logout_action: if page.logout_action.is_empty() { "/logout" } else { &page.logout_action },
        verify_endpoint: if page.verify_endpoint.is_empty() { "/api/auth/2fa-verify" } else { &page.verify_endpoint },
        resend_endpoint: if page.resend_endpoint.is_empty() { "/api/auth/2fa-resend" } else { &page.resend_endpoint },
        success_redirect: if page.success_redirect.is_empty() { "/" } else { &page.success_redirect },
        step_2fa: page.step_2fa,
        otp_digits: page.otp_digits,
        otp_placeholder: &page.otp_placeholder,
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
    fn renders_builtin_error_and_login_pages() {
        let bare = BareContext { page_title: "Sign In — Test".to_string(), ..Default::default() };
        let err_html = render_error_page(&bare, &ErrorPage::not_found("Test Console", "/overview")).unwrap();
        assert!(err_html.contains("HTTP 404"));
        assert!(err_html.contains("/overview"));

        let login_html = render_login_page(
            &bare,
            &LoginPage {
                brand_badge: "B".to_string(),
                brand_title: "BASTIQ CONSOLE".to_string(),
                heading: "Sign In".to_string(),
                subtitle: "Use Google".to_string(),
                twofa_heading: "2FA".to_string(),
                twofa_subtitle: "Enter OTP".to_string(),
                oauth_start_href: "/oauth/google/start".to_string(),
                oauth_button_label: "Sign in with Google".to_string(),
                bootstrap_hint: String::new(),
                logout_action: "/logout".to_string(),
                verify_endpoint: "/api/auth/2fa-verify".to_string(),
                resend_endpoint: "/api/auth/2fa-resend".to_string(),
                success_redirect: "/overview".to_string(),
                step_2fa: true,
                otp_digits: 6,
                otp_placeholder: "000000".to_string(),
                twofa_email: "ops@treasury.id".to_string(),
                error_message: String::new(),
                expires_at_unix: 1_900_000_000,
                resend_ready_unix: 1_900_000_000,
            },
        )
        .unwrap();
        assert!(login_html.contains("ops@treasury.id"));
        assert!(login_html.contains("/api/auth/2fa-verify"));
    }
}
