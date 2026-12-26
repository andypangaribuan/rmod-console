# rmod-console

Shared **Rust 2024** web console framework built on top of [`rmod`](https://github.com/andypangaribuan/rmod) — designed exclusively for internal management/admin web consoles (`bastiq-console`, `supervise-web`, `partner-console`, `partner-dashboard`, etc.).

## Documentation & AI-Agent Entry Points

- **AI-Agent Instructions:** [AGENTS.md](./AGENTS.md) · Machine-readable index: [llms.txt](./llms.txt)
- **Full Specifications (`./md/`):** [md/README.md](./md/README.md) (`01` Architecture · `02` Middleware & Guards · `03` Auth & Crypto · `04` UI Shell & Design System · `05` AI-Agent Blueprint · `06` Release & Versioning)
- **Printable PDF Guide:** [docs/rmod-console-guide.pdf](./docs/rmod-console-guide.pdf)
- **Quick Developer Guide:** [docs/GUIDE.md](./docs/GUIDE.md)
- **Runnable Starter App:** [examples/minimal_console.rs](./examples/minimal_console.rs)

## Using with AI Agents

Any developer building a new internal web console can point their AI coding agent (Antigravity, Claude Code, Cursor, Codex, etc.) at this repository with a single prompt:

> *"Build a new Rust 2024 web console using `https://github.com/andypangaribuan/rmod-console`. Read `AGENTS.md`, `md/README.md`, and `md/05-implementation-blueprint-for-agents.md` first, match its pinned `rmod` tag (`v1.0.47`), follow all 12 anti-patterns rules, and verify with `cargo clippy --all-targets -- -D warnings` and `cargo test`."*

## Highlights

- **Zero Node.js & Zero External CDN (Default):** Self-hosts SRI-verified DaisyUI `v4.12.10` (`174 KB` gzipped) and optional Datastar `v1.0.5` (`14 KB` gzipped) inside the Rust binary with RFC 9110 `Accept-Encoding: gzip` quality negotiation, `OnceLock`-cached decompression, and strict `'self'`-only default CSP (`'unsafe-eval'` auto-enabled only when `feature = "datastar"` is active).
- **Compositional Askama SSR Shell (`ui` + `assets`):** Locked `48px` node-tinted navbar with true WCAG 2.1 contrast foreground & adaptive light/dark chrome, collapsible `180px` ↔ `45px` sticky sidebar with hover/focus floating tooltips, `"dark" | "light" | "system"` FOUC-free theme toggle, Top-Layer `popover="manual"` toasts (`showPopup`), delegated `<dialog closedby="any">` polyfill, hardened `consolePost` & `[data-refresh-zone]` polling, column visibility persistence, dual-context `|js` (HTML attr) & `|js_script` (`<script>`) filters, 13 inline SVG icons, and built-in Login/2FA (OTP & TOTP-only), Disconnected, and Error pages.
- **Hardened Security & Auth (`middleware`, `auth`, `guard`):**
  - Global security headers (`CSP` on both `FuseHtml` and pre-built HTML responses, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `no-store`, optional HSTS), `html_with_cookies` / `redirect_with_cookies` / `json_with_cookies` helpers, hardened Same-Origin CSRF, and saturating-CAS fixed-window rate limiting (`check()` & `allow()`).
  - RFC 6265-validated `__Host-` cookies, `enc:v1:` AES-256-GCM secret vault (`HMAC-SHA256` KDF), length-prefixed HMAC-SHA256 OTPs, Google OAuth 2.0 PKCE (`S256`) + `verify_callback_and_exchange` + singleflight RS256 JWKS verification, self-hosted Mattermost Bot DM 2FA (with cached `/users/me`), and optional RFC 6238 TOTP + atomic monotonic replay protection + SVG QR codes (`feature = "totp"`).
  - Policy-configurable SSRF URL + post-DNS `reqwest` resolver (`.no_proxy()`, IPv4/IPv6/NAT64/6to4/SIIT), CSV formula-injection escaping, canonical `<N><s|m|h|d>` duration parser, RFC 1035/1123 domain validator, and Open Redirect / URL-scheme guard.

## Quick Start

```toml
[dependencies]
# CRITICAL: Match the exact `rmod` tag pinned by `rmod-console`
rmod = { git = "https://github.com/andypangaribuan/rmod", tag = "v1.0.47" }
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.1" }
```

Enable optional features as needed (`datastar`, `totp`):

```toml
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.1", features = ["datastar", "totp"] }
```

Try the included runnable starter console:

```bash
./.taskfile shell
cargo run --example minimal_console
```

## Task Runner

```bash
./.taskfile check             # full 6-combination feature-matrix clippy (-D warnings) + fmt --check
./.taskfile test              # unit + live HTTP integration tests across feature matrices
./.taskfile upload --dry-run  # preview GitHub release plan
./.taskfile upload            # save via sq git -s, prompt version, sync docs, verify, push & publish release
./.taskfile shell             # open global Devbox Rust 1.100.0 shell
```
