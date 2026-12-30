# rmod-console — AI-Agent & Engineering Specification Index

**`rmod-console`** is the shared **Rust 2024** (`1.100.0` via Devbox) web console framework built on top of [`rmod`](https://github.com/andypangaribuan/rmod), designed **exclusively** for internal management and operations web consoles (`bastiq-console`, `supervise-web`, `partner-console`, `partner-dashboard`, etc.).

> **Mandatory Rule for AI Agents:** Before writing any code that consumes or modifies `rmod-console`, read this index and the relevant specification documents below. Every API contract, feature flag, security invariant, and Askama template rule in these files is authoritative and verified by unit and live HTTP integration tests.

---

## Document Index

| Document | Audience & Scope |
| :--- | :--- |
| [01-overview-and-architecture.md](./01-overview-and-architecture.md) | Crate scope, layered architecture, Cargo feature matrix, self-hosted zero-CDN vendor assets (`daisyui`, `datastar`), and separation of concerns vs. `rmod`. |
| [02-backend-middleware-and-guards.md](./02-backend-middleware-and-guards.md) | `middleware::{security_headers, csrf, rate_limit}` and `guard::{ssrf, redirect, csv, duration, validate}` contracts, invariants, and usage patterns. |
| [03-authentication-and-crypto.md](./03-authentication-and-crypto.md) | `auth::{cookie, vault, otp, oauth_google, mattermost, totp}` cryptographic primitives, key derivation, PKCE/JWKS verification, and replay protection. |
| [04-ui-shell-and-design-system.md](./04-ui-shell-and-design-system.md) | Compositional Askama SSR Shell (`render_shell`, `render_bare`), built-in pages, `|js` vs. `|js_script` filter safety, inline SVG icons, CSS tokens, and `/_fw/console.js` client runtime. |
| [05-implementation-blueprint-for-agents.md](./05-implementation-blueprint-for-agents.md) | Copy-paste-ready blueprint for building a brand-new web console from scratch, plus the 12-item AI-agent anti-patterns checklist. |
| [06-release-and-versioning.md](./06-release-and-versioning.md) | SemVer rules, `rmod` git-tag unification, `./.taskfile upload` workflow, feature-matrix verification, and upgrading consumer consoles. |

Printable PDF reference: [`docs/rmod-console-guide.pdf`](../docs/rmod-console-guide.pdf) · Quick developer reference: [`docs/GUIDE.md`](../docs/GUIDE.md) · Runnable starter app: [`examples/minimal_console.rs`](../examples/minimal_console.rs).

---

## Quick Cargo Dependency Pinning

```toml
[dependencies]
# CRITICAL: App's `rmod` tag MUST match the exact `rmod` tag pinned by `rmod-console`!
rmod = { git = "https://github.com/andypangaribuan/rmod", tag = "v1.0.49" }
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.3" }
```

With optional features (`datastar` for SSE reactive islands, `totp` for Authenticator app QR 2FA):

```toml
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.3", features = ["datastar", "totp"] }
```

---

## Non-Negotiable Rules for Consuming Apps

1. **Exact `rmod` Tag Unification:** Because `rmod-console` exposes `rmod::fuse::Fuse` and `rmod::fuse::FuseRContext` in public function signatures, every consumer MUST pin the **exact same** `rmod` git tag as `rmod-console` (`v1.0.49` for `rmod-console v1.1.3+`). Mismatched tags cause Cargo to compile two incompatible `rmod` crate graphs.
2. **Exclude `"/_fw/"` from `clog` Logging:** `mount_framework_assets` registers `/_fw/*` on `rmod::fuse::Fuse`. Always include `"/_fw/"` in `clog`'s `exclusion_routes` so `rmod` does not buffer and ship `daisyui.min.css` (`2.93 MB` uncompressed) to ClickHouse on every non-gzip fetch.
3. **Never Use `|js` Inside `<script>` Tags:** `rmod_console::ui::filters::js` returns `String` (Askama HTML-escapes `"` to `&#34;`) and is **strictly for HTML event attributes** (`onclick='fn({{ x|js }})'`). Inside `<script>` tags, always use `|js_script` (returns `Safe<String>`) or HTML `data-*` attributes read via `el.dataset.*`.
4. **Always Validate Dynamic URLs Before `reqwest`:** `build_ssrf_http_client` enforces post-DNS SSRF blocking via `SsrfReqwestResolver`, but `reqwest`/`hyper` bypasses DNS resolvers for direct IP literals (`http://169.254.169.254/`). Always call `validate_http_url_ssrf(...)` before issuing outbound requests to dynamic URLs.
5. **Distinct `JWT_SECRET` and `VAULT_SECRET_KEY` (`>= 32` chars):** Call `auth::vault::validate_distinct_secrets(...)` during startup and use an app-specific domain separator constant (e.g., `"myapp-console-vault-v1:"`).
6. **Multi-Replica TOTP Replay Protection:** `auth::totp::verify_totp_for_user` protects single-instance consoles with an atomic in-process Moka cache. Multi-replica Kubernetes deployments MUST call `auth::totp::verify_totp_step` and enforce `last_totp_step < $step` atomically in PostgreSQL.
7. **Always Run `apply_security_headers` in `defer`:** Every `fuse.endpoints(...)` registration (including `mount_framework_assets`) must use a `defer` handler calling `middleware::security_headers::apply_security_headers` so every HTML, JSON, redirect, empty `204`, and pre-built `Set-Cookie` response carries full security headers and CSP.
