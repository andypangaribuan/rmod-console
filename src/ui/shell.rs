/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Compositional Askama SSR Console Shell (`render_shell` and `render_bare`).
//!
//! Apps render their own Askama content fragment (auto-escaped at compile time) and pass it
//! into [`render_shell`] or [`render_bare`], eliminating cross-crate `{% extends %}` coupling
//! while sharing the locked 48px node-tinted navbar, collapsible 180px/45px sidebar,
//! Top-Layer toasts, theme toggle, and dialog helpers.

use crate::guard::validate::{contrast_text_for_hex, validate_hex_color};
use rmod::http::askama::{self, Template};

#[derive(Debug, Clone)]
pub struct BrandConfig {
    pub title: String,
    pub badge: String,
    pub home_href: String,
    pub default_theme: String,
}

impl Default for BrandConfig {
    fn default() -> Self {
        Self { title: "CONSOLE".to_string(), badge: "C".to_string(), home_href: "/".to_string(), default_theme: "dark".to_string() }
    }
}

#[derive(Debug, Clone)]
pub struct NavItem {
    pub id: String,
    pub href: String,
    pub label: String,
    pub icon_svg: String,
    pub divider_before: bool,
}

#[derive(Debug, Clone, Default)]
pub struct NavbarOperator {
    pub email: String,
    pub role: String,
    pub logout_action: String,
}

#[derive(Debug, Clone)]
pub struct ShellContext {
    pub brand: BrandConfig,
    pub page_title: String,
    pub active_nav: String,
    pub nav_bg_color: String,
    pub nav_items: Vec<NavItem>,
    pub navbar_controls_html: String,
    pub operator: NavbarOperator,
    pub head_extra: String,
    pub scripts_extra: String,
    pub asset_version: String,
}

#[derive(Debug, Clone)]
pub struct BareContext {
    pub page_title: String,
    pub default_theme: String,
    pub head_extra: String,
    pub scripts_extra: String,
    pub asset_version: String,
}

impl Default for BareContext {
    fn default() -> Self {
        Self {
            page_title: "Console".to_string(),
            default_theme: "dark".to_string(),
            head_extra: String::new(),
            scripts_extra: String::new(),
            asset_version: crate::VERSION.to_string(),
        }
    }
}

#[derive(Template)]
#[template(path = "shell.html", askama = askama)]
struct ShellTemplate<'a> {
    default_theme: &'a str,
    page_title: &'a str,
    asset_version: &'a str,
    head_extra: &'a str,
    scripts_extra: &'a str,
    nav_bg_color: String,
    nav_fg_color: &'static str,
    brand_home_href: &'a str,
    brand_badge: &'a str,
    brand_title: &'a str,
    navbar_controls_html: &'a str,
    operator_email: &'a str,
    operator_role: &'a str,
    logout_action: &'a str,
    nav_items: &'a [NavItem],
    active_nav: &'a str,
    content_html: String,
}

#[derive(Template)]
#[template(path = "bare.html", askama = askama)]
struct BareTemplate<'a> {
    default_theme: &'a str,
    page_title: &'a str,
    asset_version: &'a str,
    head_extra: &'a str,
    scripts_extra: &'a str,
    content_html: String,
}

/// Wraps a pre-rendered (Askama-escaped) page content fragment inside the full Console shell.
pub fn render_shell(ctx: &ShellContext, content_html: impl Into<String>) -> Result<String, String> {
    let bg = validate_hex_color(&ctx.nav_bg_color);
    let fg = contrast_text_for_hex(&bg);
    let logout = if ctx.operator.logout_action.trim().is_empty() { "/logout" } else { ctx.operator.logout_action.as_str() };
    let version = if ctx.asset_version.trim().is_empty() { crate::VERSION } else { ctx.asset_version.as_str() };
    let theme = if ctx.brand.default_theme == "light" { "light" } else { "dark" };

    let tpl = ShellTemplate {
        default_theme: theme,
        page_title: &ctx.page_title,
        asset_version: version,
        head_extra: &ctx.head_extra,
        scripts_extra: &ctx.scripts_extra,
        nav_bg_color: bg,
        nav_fg_color: fg,
        brand_home_href: &ctx.brand.home_href,
        brand_badge: &ctx.brand.badge,
        brand_title: &ctx.brand.title,
        navbar_controls_html: &ctx.navbar_controls_html,
        operator_email: &ctx.operator.email,
        operator_role: &ctx.operator.role,
        logout_action: logout,
        nav_items: &ctx.nav_items,
        active_nav: &ctx.active_nav,
        content_html: content_html.into(),
    };
    tpl.render().map_err(|e| format!("render shell template: {}", e))
}

/// Wraps a pre-rendered page fragment inside the minimal bare layout (for login, 403, 404, etc.).
pub fn render_bare(ctx: &BareContext, content_html: impl Into<String>) -> Result<String, String> {
    let version = if ctx.asset_version.trim().is_empty() { crate::VERSION } else { ctx.asset_version.as_str() };
    let theme = if ctx.default_theme == "light" { "light" } else { "dark" };

    let tpl = BareTemplate {
        default_theme: theme,
        page_title: &ctx.page_title,
        asset_version: version,
        head_extra: &ctx.head_extra,
        scripts_extra: &ctx.scripts_extra,
        content_html: content_html.into(),
    };
    tpl.render().map_err(|e| format!("render bare template: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_shell_with_sanitized_color_and_nav_items() {
        let ctx = ShellContext {
            brand: BrandConfig {
                title: "BASTIQ".to_string(),
                badge: "B".to_string(),
                home_href: "/overview".to_string(),
                default_theme: "dark".to_string(),
            },
            page_title: "Overview — Bastiq".to_string(),
            active_nav: "overview".to_string(),
            nav_bg_color: "javascript:alert(1)".to_string(),
            nav_items: vec![NavItem {
                id: "overview".to_string(),
                href: "/overview".to_string(),
                label: "Overview".to_string(),
                icon_svg: "<svg></svg>".to_string(),
                divider_before: false,
            }],
            navbar_controls_html: String::new(),
            operator: NavbarOperator {
                email: "andy@treasury.id".to_string(),
                role: "owner".to_string(),
                logout_action: "/logout".to_string(),
            },
            head_extra: String::new(),
            scripts_extra: String::new(),
            asset_version: "0.1.0".to_string(),
        };
        let html = render_shell(&ctx, "<h1>Hello</h1>").unwrap();
        assert!(html.contains("background-color: #242a31;"));
        assert!(html.contains("andy@treasury.id"));
        assert!(html.contains("/_fw/console.js?v=0.1.0"));
        assert!(html.contains("<h1>Hello</h1>"));
    }
}
