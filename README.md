# rmod-console

Shared Rust 2024 web console framework built on top of [`rmod`](https://github.com/andypangaribuan/rmod) — focused exclusively on internal management/admin web consoles (`bastiq-console`, `supervise-web`, `partner-console`, `partner-dashboard`, etc.).

## Modules

- **`middleware`**:
  - `security_headers` — Response-materializing `defer` helper enforcing `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control: no-store, private`, and configurable HTML `Content-Security-Policy`.
  - `csrf` — Strict Same-Origin (`scheme + host + port`, IPv6-safe) validation for `Origin`, `Referer`, and `Sec-Fetch-Site`.
  - `rate_limit` — Lock-free fixed-window atomic Moka rate limiter.
- **`auth`**:
  - `cookie` — `__Host-` HTTPS vs. dev HTTP cookie builder/clearer/extractor.
  - `vault` — AES-256-GCM secret vault (`enc:v1:`), CSPRNG hex secret generator, and distinct secret validator.
  - `otp` — Uniform CSPRNG numeric OTP generator and constant-time HMAC-SHA256 verification.
  - `oauth_google` *(feature `oauth-google`)* — Google OAuth 2.0 Authorization Code + PKCE (`S256`), AES-256-GCM stateless state cookie, and Moka-cached RS256 Google JWKS OIDC verification.
  - `mattermost` *(feature `twofa-mattermost`)* — Self-hosted Mattermost Bot DM sender (`@username`, email, or 26-char user ID) backed by SSRF-safe DNS resolution.
- **`guard`**:
  - `ssrf` — Cloud metadata / link-local / IPv4-compatible / NAT64 IPv6 blocker + `SsrfReqwestResolver` (`reqwest::dns::Resolve`).
  - `csv` — Spreadsheet formula-injection-safe CSV cell escaping.
  - `duration` — Canonical `<N><s|m|h|d>` duration parser & validator.
  - `redirect` — Open-redirect & redirect-loop sanitizer.
  - `validate` — Domain, `APP_ID`, PostgreSQL schema, URL origin, hex color, and WCAG contrast helpers.
- **`ui` & `assets`** *(feature `ui-shell`)*:
  - Embedded framework CSS (`/_fw/tailwind.css`, `/_fw/console.css`) and JS (`/_fw/console.js`) with build-version cache busting — zero Node.js required.
  - Compositional Askama SSR Console Shell (`render_shell`, `render_bare`) featuring the locked `48px` node-tinted navbar, collapsible `180px` ↔ `45px` sticky sidebar with floating tooltips, light/dark theme persistence, Top-Layer `popover="manual"` toasts (`showPopup`) with `ariaNotify` / `aria-live`, `<dialog closedby>` modals, `consolePost` JSON helper, and `[data-refresh-zone]` live DOM patching.
  - Reusable Askama `|js` filter (`rmod_console::ui::filters::js`) for safe inline JS literal escaping.

## Usage

```toml
[dependencies]
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v0.1.1" }
```

## Task Runner

```bash
./.taskfile check             # cargo check, clippy (-D warnings), fmt --check
./.taskfile test              # cargo test -q -- --test-threads=1
./.taskfile upload --dry-run  # preview GitHub release plan
./.taskfile upload            # prompt version, verify, commit, push & publish GitHub release
./.taskfile shell             # open global Devbox Rust 1.100.0 shell
```
