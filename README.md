# rmod-console

Shared **Rust 2024** web console framework built on top of [`rmod`](https://github.com/andypangaribuan/rmod) — designed exclusively for internal management/admin web consoles (`bastiq-console`, `supervise-web`, `partner-console`, `partner-dashboard`, etc.).

## Highlights

- **Zero Node.js & Zero External CDN (Default):** Self-hosts SRI-verified DaisyUI `v4.12.10` (`171 KB` gzipped) and optional Datastar `v1.0.1` (`13 KB` gzipped) right inside the Rust binary with `Accept-Encoding: gzip` negotiation and a strict `'self'`-only default CSP.
- **Compositional Askama SSR Shell (`ui` + `assets`):** Locked `48px` node-tinted navbar with automatic WCAG contrast foreground, collapsible `180px` ↔ `45px` sticky sidebar with floating tooltips, light/dark FOUC-free theme toggle, Top-Layer `popover="manual"` toasts (`showPopup`), `<dialog closedby>` modals, `[data-refresh-zone]` live DOM patching, column visibility persistence, 13 inline SVG icons, and built-in Login/2FA, Disconnected, and Error pages.
- **Hardened Security & Auth (`middleware`, `auth`, `guard`):**
  - Global security headers (`CSP`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `no-store`), Same-Origin CSRF, and atomic fixed-window rate limiting.
  - `__Host-` cookies, AES-256-GCM secret vault (`enc:v1:`), HMAC-SHA256 OTPs, Google OAuth 2.0 PKCE (`S256`) + cached RS256 JWKS verification, self-hosted Mattermost Bot DM 2FA, and optional RFC 6238 TOTP + SVG QR codes (`feature = "totp"`).
  - SSRF URL + post-DNS `reqwest` resolver (IPv4/IPv6/NAT64), CSV formula-injection escaping, canonical `<N><s|m|h|d>` duration parser, and Open Redirect guard.

## Quick Start

```toml
[dependencies]
rmod = { git = "https://github.com/andypangaribuan/rmod", tag = "v1.0.42" }
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.0.0" }
```

Enable optional features as needed (`datastar`, `totp`):

```toml
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.0.0", features = ["datastar", "totp"] }
```

Try the included runnable starter console:

```bash
./.taskfile shell
cargo run --example minimal_console
```

See [docs/GUIDE.md](./docs/GUIDE.md) for full documentation and feature flags.

## Task Runner

```bash
./.taskfile check             # cargo check, clippy (-D warnings), fmt --check
./.taskfile test              # cargo test -q -- --test-threads=1
./.taskfile upload --dry-run  # preview GitHub release plan
./.taskfile upload            # save via sq git -s, prompt version, verify, push & publish release
./.taskfile shell             # open global Devbox Rust 1.100.0 shell
```
