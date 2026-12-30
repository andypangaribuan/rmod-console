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

use crate::guard::{
    redirect::{sanitize_href, sanitize_redirect},
    validate::{contrast_text_for_hex, validate_hex_color},
};
use rmod::http::askama::{self, Template};

#[derive(Debug, Clone)]
pub struct BrandConfig {
    pub title: String,
    pub badge: String,
    pub home_href: String,
    /// `"dark"`, `"light"`, or `"system"` (follows OS `prefers-color-scheme` when no user choice is stored).
    pub default_theme: String,
}

impl Default for BrandConfig {
    fn default() -> Self {
        Self { title: "CONSOLE".to_string(), badge: "C".to_string(), home_href: "/".to_string(), default_theme: "dark".to_string() }
    }
}

impl BrandConfig {
    pub fn new(title: impl Into<String>, badge: impl Into<String>, home_href: impl Into<String>) -> Self {
        Self { title: title.into(), badge: badge.into(), home_href: home_href.into(), default_theme: "dark".to_string() }
    }

    pub fn with_default_theme(mut self, theme: impl Into<String>) -> Self {
        self.default_theme = theme.into();
        self
    }
}

#[derive(Debug, Clone)]
pub struct NavItem {
    pub id: String,
    pub href: String,
    pub label: String,
    /// Static inline `<svg>...</svg>` markup (prefer [`crate::ui::icons`] constants).
    /// Non-SVG or script-bearing payloads are stripped automatically by [`render_shell`].
    pub icon_svg: String,
    pub divider_before: bool,
    /// Optional uppercase group heading rendered above this item (e.g., `"NODE"`, `"DOMAIN"`, `"CONSOLE"`).
    pub section_title: String,
    /// Optional secondary scope context pill rendered beneath `section_title` (e.g., active node or domain).
    pub section_subtitle: String,
}

impl NavItem {
    pub fn new(id: impl Into<String>, href: impl Into<String>, label: impl Into<String>, icon_svg: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            href: href.into(),
            label: label.into(),
            icon_svg: icon_svg.into(),
            divider_before: false,
            section_title: String::new(),
            section_subtitle: String::new(),
        }
    }

    pub fn with_divider(mut self) -> Self {
        self.divider_before = true;
        self
    }

    pub fn with_section(mut self, title: impl Into<String>) -> Self {
        self.section_title = title.into();
        self
    }

    pub fn with_section_subtitle(mut self, subtitle: impl Into<String>) -> Self {
        self.section_subtitle = subtitle.into();
        self
    }
}

#[derive(Debug, Clone, Default)]
pub struct NavbarOperator {
    pub email: String,
    pub role: String,
    pub logout_action: String,
}

impl NavbarOperator {
    pub fn new(email: impl Into<String>, role: impl Into<String>) -> Self {
        Self { email: email.into(), role: role.into(), logout_action: "/logout".to_string() }
    }

    pub fn logout_action(mut self, action: impl Into<String>) -> Self {
        self.logout_action = action.into();
        self
    }
}

#[derive(Debug, Clone)]
pub struct ShellContext {
    pub brand: BrandConfig,
    pub page_title: String,
    pub active_nav: String,
    pub nav_bg_color: String,
    pub nav_items: Vec<NavItem>,
    /// **Security:** Rendered raw (`|safe`) inside the navbar. MUST come from a compile-time
    /// Askama template (never raw concatenated untrusted user input).
    pub navbar_controls_html: String,
    pub operator: NavbarOperator,
    /// **Security:** Rendered raw (`|safe`) inside `<head>`. Trusted static markup only.
    pub head_extra: String,
    /// **Security:** Rendered raw (`|safe`) before `</body>`. Trusted static markup only.
    pub scripts_extra: String,
    pub asset_version: String,
}

impl ShellContext {
    pub fn new(brand: BrandConfig, active_nav: impl Into<String>, page_title: impl Into<String>) -> Self {
        Self {
            brand,
            page_title: page_title.into(),
            active_nav: active_nav.into(),
            nav_bg_color: "#242a31".to_string(),
            nav_items: Vec::new(),
            navbar_controls_html: String::new(),
            operator: NavbarOperator::default(),
            head_extra: String::new(),
            scripts_extra: String::new(),
            asset_version: crate::VERSION.to_string(),
        }
    }

    pub fn nav_bg_color(mut self, color: impl Into<String>) -> Self {
        self.nav_bg_color = color.into();
        self
    }

    pub fn nav_items(mut self, items: Vec<NavItem>) -> Self {
        self.nav_items = items;
        self
    }

    pub fn navbar_controls(mut self, html: impl Into<String>) -> Self {
        self.navbar_controls_html = html.into();
        self
    }

    pub fn operator(mut self, operator: NavbarOperator) -> Self {
        self.operator = operator;
        self
    }

    pub fn head_extra(mut self, html: impl Into<String>) -> Self {
        self.head_extra = html.into();
        self
    }

    pub fn scripts_extra(mut self, html: impl Into<String>) -> Self {
        self.scripts_extra = html.into();
        self
    }

    pub fn asset_version(mut self, version: impl Into<String>) -> Self {
        self.asset_version = version.into();
        self
    }
}

#[derive(Debug, Clone)]
pub struct BareContext {
    pub page_title: String,
    /// `"dark"`, `"light"`, or `"system"`.
    pub default_theme: String,
    /// **Security:** Rendered raw (`|safe`) inside `<head>`. Trusted static markup only.
    pub head_extra: String,
    /// **Security:** Rendered raw (`|safe`) before `</body>`. Trusted static markup only.
    pub scripts_extra: String,
    pub asset_version: String,
}

impl BareContext {
    pub fn new(page_title: impl Into<String>) -> Self {
        Self { page_title: page_title.into(), ..Default::default() }
    }

    pub fn default_theme(mut self, theme: impl Into<String>) -> Self {
        self.default_theme = theme.into();
        self
    }

    pub fn head_extra(mut self, html: impl Into<String>) -> Self {
        self.head_extra = html.into();
        self
    }

    pub fn scripts_extra(mut self, html: impl Into<String>) -> Self {
        self.scripts_extra = html.into();
        self
    }

    pub fn asset_version(mut self, version: impl Into<String>) -> Self {
        self.asset_version = version.into();
        self
    }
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

fn normalize_default_theme(raw: &str) -> (&'static str, &'static str) {
    match raw.trim().to_ascii_lowercase().as_str() {
        "light" => ("light", "light"),
        "system" => ("dark", "system"),
        _ => ("dark", "dark"),
    }
}

fn sanitize_inline_svg(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("<svg") || !lower.ends_with("</svg>") {
        return String::new();
    }
    // Reject script tags, foreignObject, javascript:/data: hrefs, or inline event handlers (on*=)
    if lower.contains("<script")
        || lower.contains("<foreignobject")
        || lower.contains("javascript:")
        || lower.contains("data:")
        || has_inline_event_attr(&lower)
    {
        return String::new();
    }
    trimmed.to_string()
}

fn has_inline_event_attr(lower_svg: &str) -> bool {
    let bytes = lower_svg.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        let preceded_by_ws = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'<';
        if preceded_by_ws && bytes[i] == b'o' && bytes[i + 1] == b'n' && bytes[i + 2].is_ascii_alphabetic() {
            let mut j = i + 3;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                return true;
            }
        }
        i += 1;
    }
    false
}

struct SafeNavItem<'a> {
    id: &'a str,
    href: String,
    label: &'a str,
    icon_svg: String,
    divider_before: bool,
    section_title: &'a str,
    section_subtitle: &'a str,
}

#[derive(Template)]
#[template(path = "shell.html", askama = askama)]
struct ShellTemplate<'a> {
    default_theme: &'static str,
    theme_mode: &'static str,
    page_title: &'a str,
    asset_version: &'a str,
    self_hosted_daisyui: bool,
    include_datastar: bool,
    head_extra: &'a str,
    scripts_extra: &'a str,
    nav_bg_color: String,
    nav_fg_color: &'static str,
    nav_is_light: bool,
    brand_home_href: String,
    brand_badge: &'a str,
    brand_title: &'a str,
    navbar_controls_html: &'a str,
    operator_email: &'a str,
    operator_role: &'a str,
    logout_action: String,
    nav_items: Vec<SafeNavItem<'a>>,
    active_nav: &'a str,
    content_html: String,
}

#[derive(Template)]
#[template(path = "bare.html", askama = askama)]
struct BareTemplate<'a> {
    default_theme: &'static str,
    theme_mode: &'static str,
    page_title: &'a str,
    asset_version: &'a str,
    self_hosted_daisyui: bool,
    include_datastar: bool,
    head_extra: &'a str,
    scripts_extra: &'a str,
    content_html: String,
}

/// Wraps a pre-rendered (Askama-escaped) page content fragment inside the full Console shell.
/// Automatically sanitizes navbar colors, brand/nav/logout URLs, and inline sidebar SVG icons.
pub fn render_shell(ctx: &ShellContext, content_html: impl Into<String>) -> Result<String, String> {
    let bg = validate_hex_color(&ctx.nav_bg_color);
    let fg = contrast_text_for_hex(&bg);
    let nav_is_light = fg == "#0f172a";
    let logout_raw = if ctx.operator.logout_action.trim().is_empty() { "/logout" } else { ctx.operator.logout_action.as_str() };
    let logout_action = sanitize_redirect(logout_raw, &[]);
    let brand_home_href = sanitize_href(&ctx.brand.home_href, false);
    let version = if ctx.asset_version.trim().is_empty() { crate::VERSION } else { ctx.asset_version.as_str() };
    let (default_theme, theme_mode) = normalize_default_theme(&ctx.brand.default_theme);

    let safe_nav_items = ctx
        .nav_items
        .iter()
        .map(|item| SafeNavItem {
            id: &item.id,
            href: sanitize_href(&item.href, true),
            label: &item.label,
            icon_svg: sanitize_inline_svg(&item.icon_svg),
            divider_before: item.divider_before,
            section_title: item.section_title.trim(),
            section_subtitle: item.section_subtitle.trim(),
        })
        .collect();

    let tpl = ShellTemplate {
        default_theme,
        theme_mode,
        page_title: &ctx.page_title,
        asset_version: version,
        self_hosted_daisyui: cfg!(feature = "self-hosted-daisyui"),
        include_datastar: cfg!(feature = "datastar"),
        head_extra: &ctx.head_extra,
        scripts_extra: &ctx.scripts_extra,
        nav_bg_color: bg,
        nav_fg_color: fg,
        nav_is_light,
        brand_home_href,
        brand_badge: &ctx.brand.badge,
        brand_title: &ctx.brand.title,
        navbar_controls_html: &ctx.navbar_controls_html,
        operator_email: &ctx.operator.email,
        operator_role: &ctx.operator.role,
        logout_action,
        nav_items: safe_nav_items,
        active_nav: &ctx.active_nav,
        content_html: content_html.into(),
    };
    tpl.render().map_err(|e| format!("render shell template: {}", e))
}

/// Wraps a pre-rendered page fragment inside the minimal bare layout (for login, 403, 404, etc.).
pub fn render_bare(ctx: &BareContext, content_html: impl Into<String>) -> Result<String, String> {
    let version = if ctx.asset_version.trim().is_empty() { crate::VERSION } else { ctx.asset_version.as_str() };
    let (default_theme, theme_mode) = normalize_default_theme(&ctx.default_theme);

    let tpl = BareTemplate {
        default_theme,
        theme_mode,
        page_title: &ctx.page_title,
        asset_version: version,
        self_hosted_daisyui: cfg!(feature = "self-hosted-daisyui"),
        include_datastar: cfg!(feature = "datastar"),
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
    fn renders_shell_and_sanitizes_colors_urls_and_svg_icons() {
        let ctx =
            ShellContext::new(BrandConfig::new("TEST", "T", "javascript:alert(1)").with_default_theme("light"), "overview", "Overview")
                .nav_bg_color("javascript:alert(1)")
                .operator(NavbarOperator::new("ops@example.com", "owner").logout_action("javascript:evil()"))
                .asset_version("1.0.1")
                .nav_items(vec![
                    NavItem::new("overview", "/overview", "Overview", "<svg><rect/></svg>")
                        .with_section("NODE")
                        .with_section_subtitle("p2 kubernetes"),
                    NavItem::new("evil", "javascript:alert(2)", "Evil", "<svg onload='alert(1)'></svg>")
                        .with_divider()
                        .with_section("DOMAIN")
                        .with_section_subtitle("<script>x</script>"),
                ]);

        let html = render_shell(&ctx, "<h1>Hello</h1>").unwrap();
        assert!(html.contains("background-color: #242a31;"));
        assert!(html.contains("data-theme=\"light\""));
        assert!(html.contains("data-theme-mode=\"light\""));
        assert!(html.contains("ops@example.com"));
        assert!(html.contains("/_fw/console.js?v=1.0.1"));
        assert!(html.contains("<h1>Hello</h1>"));
        assert!(html.contains("sidebar-section-title\">NODE</div>"));
        assert!(html.contains("sidebar-section-sub\" title=\"p2 kubernetes\">p2 kubernetes</div>"));
        assert!(html.contains("aria-current=\"page\""));
        assert!(!html.contains("<script>x</script>"));
        assert!(!html.contains("javascript:alert"));
        assert!(!html.contains("javascript:evil"));
        assert!(!html.contains("onload="));
    }
}
