# rmod-console Developer Guide

This guide explains how to build a new internal management web console using `rmod` + `rmod-console`.

---

## 1. Feature Flags

| Feature | Default | Purpose |
| :--- | :---: | :--- |
| `oauth-google` | Yes | Google OAuth 2.0 Authorization Code + PKCE (`S256`), AES-256-GCM state cookie, Moka-cached RS256 JWKS verification |
| `twofa-mattermost` | Yes | Self-hosted Mattermost Bot DM sender (`@username`, `email`, or 26-char ID) with SSRF DNS resolver |
| `ui-shell` | Yes | Compositional Askama SSR Console Shell (`render_shell`, `render_bare`, `render_login_page`, `render_disconnected_page`, `render_error_page`), inline SVG `icons`, Askama `|js` filter, `/_fw/tailwind.css`, `/_fw/console.css`, `/_fw/console.js` |
| `self-hosted-daisyui` | Yes | Embeds gzipped SRI-verified DaisyUI `v4.12.10` (`171 KB`) served at `/_fw/daisyui.min.css` — **zero external CDN**, strict `'self'`-only default CSP |
| `datastar` | No | Embeds gzipped SRI-verified Datastar `v1.0.1` (`13 KB`) served at `/_fw/datastar.js` and auto-loaded by `shell.html` / `bare.html` |
| `totp` | No | RFC 6238 6-digit TOTP (`HMAC-SHA1`, 30s period, `±1` step drift, Moka TTL replay protection) + `otpauth://` URI + SVG QR renderer |

### Minimal / Custom Feature Combinations
```toml
# Standard console (zero-CDN DaisyUI + Google OAuth + Mattermost 2FA + UI shell)
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.0.0" }

# Console with Datastar SSE + TOTP Authenticator QR (e.g., Supervise-style console)
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.0.0", features = ["datastar", "totp"] }

# Backend security & auth core only (no HTML shell / CSS)
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.0.0", default-features = false, features = ["oauth-google"] }
```

> **Important Cargo Unification Rule:** Ensure your app's `rmod` git tag matches the `rmod` tag pinned by the version of `rmod-console` you consume (currently `rmod` `v1.0.42`).

---

## 2. Compositional Askama Shell Pattern

Askama compiles templates relative to each crate's `res/html/`, so cross-crate `{% extends %}` is avoided by design. Instead:

1. Write your page template in your app's `res/html/` as a **pure HTML content fragment** (no `<html>`, no navbar, no sidebar, no toast container).
2. Re-export the `|js` filter in your page module so Askama templates can safely pass values to inline JS handlers:
   ```rust
   mod filters {
       pub use rmod_console::ui::filters::js;
   }
   ```
3. Build a `ShellContext` and wrap your rendered fragment with `rmod_console::ui::render_shell`:
   ```rust
   let shell = ShellContext::new(BrandConfig::new("MYAPP", "M", "/overview"), "overview", "Overview — MyApp")
       .nav_bg_color("#1e293b")
       .operator(NavbarOperator::new(op.email, op.role))
       .nav_items(vec![
           NavItem::new("overview", "/overview", "Overview", icons::OVERVIEW),
           NavItem::new("settings", "/settings", "Settings", icons::SETTINGS).with_divider(),
       ]);
   let html = render_shell(&shell, MyContentTemplate { rows }.render()?)?;
   ```

---

## 3. Security Defaults Built In

- **Response Headers (`middleware::security_headers`):** Materializes `ctx.response` before `Fuse` fallback so every HTML, JSON, and plain-text response receives `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cache-Control: no-store, private` (unless explicitly set, e.g. static assets), and strict zero-CDN `Content-Security-Policy` on HTML.
- **Same-Origin CSRF (`middleware::csrf`):** Enforces scheme + host + port matching (including bracketed IPv6) via `Origin`, `Referer`, or `Sec-Fetch-Site: same-origin`.
- **Rate Limiting (`middleware::rate_limit`):** Lock-free `FixedWindowRateLimiter` using Moka + `AtomicU32`.
- **SSRF Protection (`guard::ssrf`):** Blocks metadata hostnames, IPv4 link-local/unspecified/multicast, IPv6 link-local/IPv4-mapped/IPv4-compatible/NAT64 `64:ff9b::/96`, and enforces post-DNS checking via `SsrfReqwestResolver`.
- **CSV Export Safety (`guard::csv`):** Neutralizes Excel/Sheets formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`).

---

## 4. Client-Side JS Runtime (`/_fw/console.js`)

Available globally on every `render_shell` / `render_bare` page:
- `window.toggleTheme()` — switches `light` / `dark` theme with `localStorage` persistence (pre-paint FOUC-free).
- `window.toggleSidebar()` — toggles desktop `180px` ↔ `45px` collapsed sidebar with floating hover tooltips.
- `window.showPopup(message, type)` — Top-Layer `popover="manual"` toast (`info`, `success`, `warning`, `error`) with `document.ariaNotify()` / `aria-live` fallback.
- `window.consolePost(url, payload)` — JSON `POST` helper with automatic success/error toast display.
- `window.refreshZones(silent)` & `window.handleRefreshButton(btn)` — targeted `[data-refresh-zone]` DOM patching (auto-pauses while `<dialog open>` or `[data-dirty="true"]`).
- `window.toggleColumnVisibility(colClass)` & `window.restoreColumnVisibility()` — per-route table column visibility persistence.
- `window.copyToClipboard(text, label)` — clipboard helper with toast feedback.

See [examples/minimal_console.rs](../examples/minimal_console.rs) for a complete runnable starter app.
