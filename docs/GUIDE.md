# rmod-console Developer Guide

Quick reference for building internal management web consoles using `rmod` + `rmod-console`.

For full AI-agent specifications, read [`md/README.md`](../md/README.md) (`01`–`06`) or download the printable PDF reference at [`docs/rmod-console-guide.pdf`](./rmod-console-guide.pdf).

---

## 1. Feature Flags

| Feature | Default | Purpose |
| :--- | :---: | :--- |
| `oauth-google` | Yes | Google OAuth 2.0 Authorization Code + PKCE (`S256`), AES-256-GCM state cookie, `verify_callback_and_exchange`, singleflight RS256 JWKS verification |
| `twofa-mattermost` | Yes | Self-hosted Mattermost Bot DM sender (`@username`, `email`, or 26-char ID) with cached `/users/me` and SSRF DNS resolver |
| `ui-shell` | Yes | Compositional Askama SSR Console Shell (`render_shell`, `render_bare`, `render_login_page`, `render_disconnected_page`, `render_error_page`), inline SVG `icons`, Askama `|js` & `|js_script` filters, `/_fw/tailwind.css`, `/_fw/console.css`, `/_fw/console.js` |
| `self-hosted-daisyui` | Yes | Embeds gzipped SRI-verified DaisyUI `v4.12.10` (`174 KB` gz / `2.93 MB` plain) served at `/_fw/daisyui.min.css` — **zero external CDN**, strict `'self'`-only default CSP |
| `datastar` | No | Embeds gzipped SRI-verified Datastar `v1.0.5` (`14 KB` gz) served at `/_fw/datastar.js`, auto-loaded by `shell.html` / `bare.html`, and auto-adds `'unsafe-eval'` to `DEFAULT_CONSOLE_CSP` |
| `totp` | No | RFC 6238 6-digit TOTP (`HMAC-SHA1`, 30s period, `±1` step drift, atomic monotonic replay cache + `verify_totp_step` for multi-replica SQL) + `otpauth://` URI + SVG QR renderer |

### Minimal / Custom Feature Combinations
```toml
# Standard console (zero-CDN DaisyUI + Google OAuth + Mattermost 2FA + UI shell)
rmod = { git = "https://github.com/andypangaribuan/rmod", tag = "v1.0.49" }
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.2" }

# Console with Datastar SSE + TOTP Authenticator QR (e.g., Supervise-style console)
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.2", features = ["datastar", "totp"] }

# Backend security & auth core only (no HTML shell / CSS)
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.2", default-features = false, features = ["oauth-google"] }
```

> **Important Cargo Unification Rule:** Ensure your app's `rmod` git tag matches the exact `rmod` tag pinned by `rmod-console` (`v1.0.49`).
>
> **Important `clog` Operational Rule:** Always add `"/_fw/"` to your `rmod::clog` `exclusion_routes` so static framework CSS/JS bundles (`daisyui.min.css`) are never buffered and shipped to ClickHouse.

---

## 2. Compositional Askama Shell & Filter Safety

Askama compiles templates relative to each crate's `res/html/`, so cross-crate `{% extends %}` is avoided by design:

1. Write your page template in your app's `res/html/` as a **pure HTML content fragment** (no `<html>`, no navbar, no sidebar, no toast container).
2. Re-export the JS filters in your page module:
   ```rust
   mod filters {
       pub use rmod_console::ui::filters::{js, js_script};
   }
   ```
   - Use **`|js`** strictly inside **HTML event attributes** (`onclick='editRow({{ row.uid|js }})'`).
   - Use **`|js_script`** (or HTML `data-*` attributes) strictly inside **`<script>` blocks** (`const url = {{ endpoint|js_script }};`). Never use `|js` inside `<script>` (Askama emits `&#34;` causing a JS `SyntaxError`).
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

## 3. Security Defaults & Helpers Built In

- **Response Headers & Builders (`middleware::security_headers`):** `apply_security_headers` materializes `ctx.response` (including empty `204` responses) and attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store, private` (unless already set), optional HSTS (`.with_hsts(...)`), and `Content-Security-Policy` on **all** HTML responses (including pre-built responses created via `html_with_cookies`, `redirect_with_cookies`, or `json_with_cookies`).
- **Same-Origin CSRF (`middleware::csrf`):** Enforces scheme + host + exact port matching (IPv6-aware), rejects duplicate headers and `Sec-Fetch-Site: cross-site`, and enforces strict `expected_public_url` matching in production.
- **Rate Limiting (`middleware::rate_limit`):** Lock-free `FixedWindowRateLimiter` using Moka + `AtomicU32::try_update` saturating CAS (`check()` returns `RateLimitDecision`, `allow()` returns `bool`).
- **SSRF Protection (`guard::ssrf`):** `SsrfPolicy` + `validate_http_url_ssrf*` + `build_ssrf_http_client*` (`.no_proxy()`, `redirect::Policy::none()`, post-DNS blocking for IPv4/IPv6/NAT64/6to4/SIIT). Always validate dynamic URLs with `validate_http_url_ssrf` before calling `reqwest` (IP literals bypass DNS resolvers).
- **CSV, Duration, Redirect & Validators (`guard::{csv, duration, redirect, validate}`):** Formula-injection CSV escaping, canonical `<N><s|m|h|d>` durations, dot-segment-safe Open Redirect & `javascript:`/`data:` URL sanitizer, RFC 1035/1123 domain validation, and WCAG 2.1 linearized color contrast.

---

## 4. Client-Side JS Runtime (`/_fw/console.js`)

Available globally on every `render_shell` / `render_bare` page:
- `window.toggleTheme()` — switches `light` / `dark` theme with safe `try/catch` `localStorage` persistence.
- `window.toggleSidebar()` — toggles desktop `180px` ↔ `45px` collapsed sidebar with hover & keyboard-focus floating tooltips.
- `window.showPopup(message, type)` — Top-Layer `popover="manual"` toast (`info`, `success`, `warning`, `error`) with `document.ariaNotify()` / `#console-aria-live` fallback.
- `window.consolePost(url, payload)` — same-origin JSON `POST` helper (`Accept: application/json`) with network-error toasts, expired-session redirect detection, and automatic success/error toasts.
- `window.refreshZones(silent)` & `window.handleRefreshButton(btn)` — safe `[data-refresh-zone]` DOM patching (guards overlapping polls, re-checks `<dialog open>` / `[data-dirty="true"]` after fetch, stops/redirects on `401`).
- `window.toggleColumnVisibility(colClass)` & `window.restoreColumnVisibility()` — per-route table column visibility persistence.
- `window.copyToClipboard(text, label)` — clipboard helper with toast feedback.

See [examples/minimal_console.rs](../examples/minimal_console.rs) for a complete runnable starter app.
