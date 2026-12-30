# 04 — UI Shell, Design System & Client Runtime

Active when Cargo feature `ui-shell` is enabled (included in `default`).

---

## 1. Compositional Askama SSR Shell Pattern

Askama compiles templates relative to each crate's own `askama.toml` (`dirs = ["res/html"]`), so cross-crate `{% extends %}` is avoided by design. Instead, `rmod-console` uses **compositional SSR**:

1. Every app page template in your crate's `res/html/*.html` is a **pure HTML content fragment** (no `<!DOCTYPE html>`, no `<head>`, no navbar, no sidebar, no toast container).
2. Render your Askama template (which compile-time HTML-escapes all interpolated variables).
3. Wrap the rendered fragment inside `render_shell(&shell_ctx, fragment_html)` (workspace layout) or `render_bare(&bare_ctx, fragment_html)` (minimal centered layout for auth/error screens).

### `ShellContext` & Fluent Builders

```rust
use rmod_console::ui::{BrandConfig, NavItem, NavbarOperator, ShellContext, icons, render_shell};

let shell = ShellContext::new(
        BrandConfig::new("MYCONSOLE", "M", "/overview").with_default_theme("dark"), // "dark" | "light" | "system"
        "overview",               // active_nav (matches NavItem.id)
        "Overview — MyConsole",   // HTML <title>
    )
    .nav_bg_color("#1e293b")      // Any #RRGGBB; auto-computes WCAG 2.1 foreground (#ffffff or #0f172a)
    .navbar_controls(controls_html) // Optional Askama-rendered <select class="nav-ctx-select"> controls
    .operator(NavbarOperator::new(op.email, op.role).logout_action("/logout"))
    .nav_items(vec![
        NavItem::new("overview", "/overview", "Overview", icons::OVERVIEW)
            .with_section("NODE")
            .with_section_subtitle("prod-node-01"),
        NavItem::new("routes", "/routes", "Routes", icons::ROUTES),
        NavItem::new("settings", "/settings", "Settings", icons::SETTINGS)
            .with_divider()
            .with_section("CONSOLE"),
    ])
    .head_extra("")               // Trusted static <link>/<style> only
    .scripts_extra("")            // Trusted static <script> only
    .asset_version(rmod_console::VERSION);

let html = render_shell(&shell, page_fragment)?;
```

### Automatic Defense-in-Depth Inside `render_shell` / `render_bare`
- **`nav_bg_color`:** Validated against `#RRGGBB` (falls back to `#242a31`); foreground color and `.nav-theme-light` / `.nav-theme-dark` class are computed via WCAG 2.1 linearized relative luminance so light navbar tints (e.g., `#f8fafc`, `#facc15`) automatically use dark text and dark-alpha badges/selects.
- **URL Scheme Neutralization:** `brand.home_href`, `logout_action`, and every `NavItem.href` pass through `guard::redirect::sanitize_href` / `sanitize_redirect` (neutralizing `javascript:`, `data:`, `vbscript:`, `//evil.com`).
- **SVG Sanitization:** `NavItem.icon_svg` must start with `<svg` and end with `</svg>` with no `<script`, `<foreignObject`, `javascript:`, `data:`, or `on*=` attributes — otherwise it is stripped to `""`.
- **Theme Initialization (`data-theme-mode`):** Pre-paint inline script reads `localStorage.getItem('theme')` (wrapped in `try/catch`). If unset, `"light"` / `"dark"` honor the server-configured `default_theme`; `"system"` queries `prefers-color-scheme`.

---

## 2. Built-in Console Pages (`ui::pages`)

| Type & Renderer | Layout | Purpose & Notable Behavior |
| :--- | :--- | :--- |
| `LoginPage` + `render_login_page(&bare, &page)` | `bare.html` | 2-step login: Step 1 (Google OAuth button + optional bootstrap hint), Step 2 (2FA OTP or TOTP verification with live expiry timer, resend cooldown, numeric sanitization, double-submit lock). Implements `Default` + fluent builders (`LoginPage::new(title, badge).with_2fa(...)`). **TOTP-only mode:** set `expires_at_unix = 0` and leave `resend_endpoint = ""` to automatically hide the countdown timer and Resend button! |
| `DisconnectedPage` + `render_disconnected_page(&shell, &page)` | `shell.html` | Recovery view for unreachable spoke/target databases with an in-flight-locked `POST` Retry button (`data-*` attributes, prototype-safe JSON payload) and secondary link. Implements `Default` + fluent builders (`DisconnectedPage::new(...).retry(...)`). |
| `ErrorPage` + `render_error_page(&bare, &page)` | `bare.html` | Ready-made `ErrorPage::not_found`, `ErrorPage::forbidden`, and `ErrorPage::internal_error` cards with sanitized `action_href` and `badge_class`. |

All dynamic URLs (`oauth_start_href`, `logout_action`, `verify_endpoint`, `resend_endpoint`, `success_redirect`, `retry_endpoint`, `secondary_href`, `action_href`) are automatically sanitized inside the renderers, and `login_page.html` / `disconnected_page.html` pass runtime config via HTML `data-*` attributes rather than template interpolation inside `<script>`.

---

## 3. Askama JS Filters (`ui::filters`) — Critical Dual-Context Rule

Always re-export the filters in any Rust module defining Askama templates that pass dynamic data to JS:

```rust
mod filters {
    pub use rmod_console::ui::filters::{js, js_script};
}
```

| Context | Filter / Mechanism | Example | Why |
| :--- | :--- | :--- | :--- |
| **HTML event attributes** (`onclick='...'`, `onchange="..."`) | **`\|js`** | `onclick='editUser({{ u.uid\|js }}, {{ u.email\|js }})'` | Returns `String`; Askama HTML-escapes JSON `"` -> `&#34;` so quotes cannot break out of HTML attributes, and the browser HTML-decodes the attribute before executing JS. |
| **Inside `<script>` tags** | **`\|js_script`** *(or HTML `data-*` attributes)* | `const apiBase = {{ base_url\|js_script }};` | Returns `askama::filters::Safe<String>`; emits real JSON `"` delimiters while escaping `<`, `>`, `&`, `'`, `/`, U+2028, U+2029 so `</script>` cannot break out. |
| **NEVER DO THIS** | `var x = {{ val\|js }};` inside `<script>` | **BROKEN!** | Renders `var x = &#34;...&#34;;` -> browser **`SyntaxError: Unexpected token '&'`**. |
| **NEVER DO THIS** | `onclick="fn({{ val\|js_script }})"` | **XSS!** | Emits unescaped `"` inside double-quoted HTML attribute -> attribute breakout! |

---

## 4. Inline SVG Icons (`ui::icons`)

Zero external icon fonts or CDNs. All 13 constants are 16×16 `stroke="currentColor" stroke-width="2" class="shrink-0"` inline SVGs:

- `icons::OVERVIEW` · `icons::ROUTES` · `icons::USERS` · `icons::LOCK` · `icons::SHIELD` · `icons::SHIELD_MINUS` · `icons::CHAT` · `icons::SETTINGS` · `icons::FILE_TEXT` · `icons::SERVER` · `icons::BOOK` · `icons::TERMINAL` · `icons::ACTIVITY`

---

## 5. CSS Design System Tokens (`/_fw/console.css` + `/_fw/tailwind.css` + `/_fw/daisyui.min.css`)

| Class / Element | Specification |
| :--- | :--- |
| `#console-navbar` | Strictly locked `48px` height (`min-height/height/max-height: 48px !important`), tinted via `nav_bg_color`, adaptive `.nav-theme-light` / `.nav-theme-dark` contrast rules. |
| `select.nav-ctx-select` | Compact `30px` navbar switcher dropdowns (e.g., Node/Cluster + Domain pickers inside `navbar_controls`). |
| `#sidebar` | Sticky collapsible desktop sidebar (`180px` expanded ↔ `45px` collapsed at `>= 1024px`) with body-mounted `#sidebar-tooltip` (`role="tooltip"`) on hover and keyboard focus. |
| `main h1 / h2 / h3` | Locked typography scale (`30px` bold page title / `12px` uppercase section kicker / `16px` subheading). |
| `.console-card` | Surface card (`oklch(var(--b1))`, `1px solid oklch(var(--b3))`, `10px` radius). |
| `.console-table` + `.col-shrink` | Compact `11px` uppercase table headers, `12px` cells, hover highlight, and `width: 1%; white-space: nowrap;` shrink-wrap columns for actions/badges. |
| `.badge-soft-*` | Soft semantic pills: `badge-soft-success`, `badge-soft-error`, `badge-soft-warning`, `badge-soft-info`, `badge-soft-neutral`. |
| `.toolbar-icon-btn` / `.row-action-btn` | Locked square icon buttons (`32×32px` for toolbars, `24×24px` for table row actions). |
| `.form-label-caps` | Uppercase `11px` bold form field label. |
| `dialog.modal` | Native HTML `<dialog class="modal" closedby="any">` with blurred dark backdrop + delegated fallback polyfill for older browsers. |
| `#u-popup-box` | Bottom-right `popover="manual"` Top-Layer toast container (always renders above open `<dialog>` modals) + `#console-aria-live` screen-reader fallback. |

---

## 6. Client-Side JavaScript Runtime (`/_fw/console.js`)

Loaded automatically by `shell.html` and `bare.html` (all `localStorage` calls guarded against restricted/private browser contexts):

| Global Function | Behavior |
| :--- | :--- |
| `window.toggleTheme()` | Flips `data-theme` (`dark` ↔ `light`) and persists to `localStorage.theme`. |
| `window.toggleSidebar()` | Toggles `html.sidebar-is-collapsed`, hides open tooltip, and persists to `localStorage['sidebar-collapsed']`. |
| `window.showPopup(message, type)` | Displays a Top-Layer toast (`type`: `'info' \| 'success' \| 'warning' \| 'error'`), announces via `document.ariaNotify` or `#console-aria-live`, auto-dismisses (`3.8s`, or `6.0s` for `'error'`, pausing while focused inside the toast), and cleans timers on manual dismiss. |
| `window.consolePost(url, payload)` | Sends same-origin `POST` JSON with `Accept: application/json` and `X-Requested-With: XMLHttpRequest`. Shows error toast on network failure or non-`2xx` HTTP status, detects expired-session HTML redirects (`res.redirected`) and `401` `login_url`, and auto-toasts `data.message` on success. |
| `window.refreshZones(silent)` | Fetches `window.location.href` with `X-Console-Refresh: 1` and patches all matching `[data-refresh-zone="..."]` blocks without CSS selector injection. Guards against overlapping in-flight requests, pauses while `document.hidden`, `<dialog open>`, or `[data-dirty="true"]` (re-checked *after* `await fetch` to prevent async clobbering), and stops polling / redirects on `401` or auth redirect. |
| `window.handleRefreshButton(btn)` | Single-click triggers immediate `refreshZones(false)`. Double-click (`<= 350ms`) toggles 1-second live auto-refresh (`btn-success live-pulse`), automatically stopping if `btn` is detached from DOM. |
| `window.toggleColumnVisibility(colClass)` / `restoreColumnVisibility()` | Persists hidden table columns (matching `/^col-[a-z0-9-]+$/`) per `window.location.pathname` via a dynamic `<style>` element. |
| `window.copyToClipboard(text, label)` | Copies text to clipboard and displays a success/warning toast. |
