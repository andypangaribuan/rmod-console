/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Minimal runnable web console starter powered by `rmod` + `rmod-console`.
//!
//! Run locally with:
//! ```bash
//! cargo run --example minimal_console
//! ```
//! Then visit `http://127.0.0.1:5099/overview` (and `/login`).

extern crate rmod as axum;
extern crate rmod as chrono;
extern crate rmod as serde;
extern crate rmod as tokio;

use rmod::{
    axum::http::StatusCode,
    fuse::{self, Fuse, FuseHandler},
    fuse_endpoints, fuse_handler, json, log,
};
use rmod_console::{
    assets::mount_framework_assets,
    middleware::{
        csrf::validate_same_origin,
        security_headers::{SecurityHeadersConfig, apply_security_headers},
    },
    ui::{
        BareContext, BrandConfig, ErrorPage, LoginPage, NavItem, NavbarOperator, ShellContext, icons, render_error_page, render_login_page,
        render_shell,
    },
};
use std::sync::OnceLock;

static HEADERS: OnceLock<SecurityHeadersConfig> = OnceLock::new();

#[fuse_handler]
async fn defer(ctx: &mut FuseRContext) -> FuseResult {
    let cfg = HEADERS.get_or_init(SecurityHeadersConfig::default);
    apply_security_headers(ctx, cfg)
}

#[fuse_handler]
async fn overview(ctx: &mut FuseRContext) -> FuseResult {
    let shell = ShellContext::new(BrandConfig::new("STARTER", "S", "/overview"), "overview", "Overview — Starter Console")
        .nav_bg_color("#1e293b")
        .operator(NavbarOperator::new("operator@example.com", "owner"))
        .nav_items(vec![
            NavItem::new("overview", "/overview", "Overview", icons::OVERVIEW),
            NavItem::new("settings", "/settings", "Settings", icons::SETTINGS).with_divider(),
        ]);

    let body = r#"
<div class="space-y-4">
  <div class="flex items-center justify-between">
    <div>
      <h1>Starter Console</h1>
      <p class="text-sm text-base-content/60 mt-1">Zero-CDN web console powered by rmod-console.</p>
    </div>
    <button type="button" class="btn btn-sm btn-primary" onclick="pingApi()">Ping POST API</button>
  </div>
  <div class="console-card p-5">
    <h2>Quick Check</h2>
    <p class="text-sm mt-2">Self-hosted DaisyUI, collapsible sidebar, dark/light theme, and Top-Layer toasts work out of the box.</p>
  </div>
</div>
<script>
  async function pingApi() {
    try { await window.consolePost('/api/ping', {}); } catch (_) {}
  }
</script>
"#;
    ctx.html(StatusCode::OK, render_shell(&shell, body).unwrap_or_default())
}

#[fuse_handler]
async fn login(ctx: &mut FuseRContext) -> FuseResult {
    let bare = BareContext::new("Sign In — Starter Console");
    let page = LoginPage {
        brand_badge: "S".to_string(),
        brand_title: "STARTER CONSOLE".to_string(),
        heading: "Operator Sign In".to_string(),
        subtitle: "Sign in with your Google Workspace account.".to_string(),
        twofa_heading: "2FA Verification".to_string(),
        twofa_subtitle: "Enter your 6-digit verification code.".to_string(),
        oauth_start_href: "/overview".to_string(),
        oauth_button_label: "Sign in with Google".to_string(),
        bootstrap_hint: "Example starter page — click button to preview /overview.".to_string(),
        logout_action: "/logout".to_string(),
        verify_endpoint: "/api/auth/2fa-verify".to_string(),
        resend_endpoint: "/api/auth/2fa-resend".to_string(),
        success_redirect: "/overview".to_string(),
        step_2fa: false,
        otp_digits: 6,
        otp_placeholder: "000000".to_string(),
        twofa_email: String::new(),
        error_message: String::new(),
        expires_at_unix: 0,
        resend_ready_unix: 0,
    };
    ctx.html(StatusCode::OK, render_login_page(&bare, &page).unwrap_or_default())
}

#[fuse_handler]
async fn api_ping(ctx: &mut FuseRContext) -> FuseResult {
    if !validate_same_origin(ctx.req.headers(), "http://127.0.0.1:5099", true) {
        return ctx.err(StatusCode::FORBIDDEN, json::json!({ "error": "Same-origin CSRF check failed" }));
    }
    ctx.ok(StatusCode::OK, json::json!({ "ok": true, "message": "Pong from rmod-console!" }))
}

#[fuse_handler]
async fn not_found(ctx: &mut FuseRContext) -> FuseResult {
    let bare = BareContext::new("404 — Starter Console");
    ctx.html(StatusCode::NOT_FOUND, render_error_page(&bare, &ErrorPage::not_found("Starter Console", "/overview")).unwrap_or_default())
}

fn setup_routes(fuse: &mut Fuse) {
    mount_framework_assets(fuse, defer as FuseHandler);
    fuse.endpoints(
        defer as FuseHandler,
        vec![],
        fuse_endpoints! {
            "GET: /" => overview,
            "GET: /overview" => overview,
            "GET: /login" => login,
            "POS: /api/ping" => api_ping,
            "GET: /404" => not_found,
        },
    );
}

#[rmod::main]
async fn main() {
    let addr = "127.0.0.1:5099";
    fuse::rest(
        addr,
        setup_routes,
        Some(move || {
            log!("🚀 [minimal_console] listening on http://{}", addr);
        }),
    )
    .await;
}
