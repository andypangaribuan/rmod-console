# AI-Agent & Workspace Guide — `rmod-console`

`rmod-console` is the shared **Rust 2024** web console framework built on top of [`rmod`](https://github.com/andypangaribuan/rmod), designed exclusively for internal management and operations web consoles (`bastiq-console`, `supervise-web`, `partner-console`, `partner-dashboard`, etc.).

Whether you are an AI agent **building a brand-new web console that consumes `rmod-console`** OR **maintaining `rmod-console` itself**, start with the documentation map below.

---

## 1. Documentation Map (`md/`, `docs/`, `examples/`)

| Path | Purpose | When an AI Agent Must Read It |
| :--- | :--- | :--- |
| [llms.txt](./llms.txt) | Compact machine-readable index for external AI agents | First fetch when integrating `rmod-console` from a new repository |
| [md/README.md](./md/README.md) | Master spec index, Cargo pinning, and 7 mandatory consumer rules | Always read first |
| [md/01-overview-and-architecture.md](./md/01-overview-and-architecture.md) | Layered architecture, module tree, Cargo feature matrix, self-hosted DaisyUI/Datastar | Selecting features & planning app structure |
| [md/02-backend-middleware-and-guards.md](./md/02-backend-middleware-and-guards.md) | Security headers/CSP, cookie/redirect builders, CSRF, rate limit, SSRF, CSV, duration, validators | Wiring `defer`, API handlers, and outbound HTTP clients |
| [md/03-authentication-and-crypto.md](./md/03-authentication-and-crypto.md) | `__Host-` cookies, AES-256-GCM vault, HMAC OTP, Google OAuth2 PKCE + JWKS, Mattermost 2FA, RFC 6238 TOTP | Implementing login, sessions, 2FA, and encrypted secrets |
| [md/04-ui-shell-and-design-system.md](./md/04-ui-shell-and-design-system.md) | Compositional Askama shell (`render_shell`, `render_bare`), built-in pages, `\|js` vs `\|js_script`, SVG icons, CSS tokens, `/_fw/console.js` | Building HTML pages, navbars, tables, modals, and live zones |
| [md/05-implementation-blueprint-for-agents.md](./md/05-implementation-blueprint-for-agents.md) | Copy-paste blueprint (`Cargo.toml`, `.env`, `main.rs`, `defer.rs`, `precondition.rs`, `auth.rs`, `pages.rs`, CRUD `<dialog>` modal, TOTP SQL) + 12 anti-patterns | Scaffolding or integrating a new console app end-to-end |
| [md/06-release-and-versioning.md](./md/06-release-and-versioning.md) | SemVer policy, 6-feature verification matrix, `./.taskfile upload`, consumer upgrades | Releasing `rmod-console` or upgrading pinned tags |
| [docs/GUIDE.md](./docs/GUIDE.md) | Concise quick-reference developer guide | Fast API lookup |
| [docs/rmod-console-guide.pdf](./docs/rmod-console-guide.pdf) | Printable 6-page reference manual with tables, code blocks, and checklists | Offline/printable sharing & onboarding |
| [examples/minimal_console.rs](./examples/minimal_console.rs) | Minimal runnable single-file console app (`cargo run --example minimal_console`) | Live working reference |

---

## 2. For AI Agents Building a New Console App (Consumer Mode)

Follow this exact sequence to integrate `rmod-console` cleanly with zero defects:

1. **Read** [md/README.md](./md/README.md) and [md/05-implementation-blueprint-for-agents.md](./md/05-implementation-blueprint-for-agents.md) before generating files.
2. **Pin Matching Git Tags in `Cargo.toml`:** Pin `rmod` to the **exact same tag** used by `rmod-console` (`rmod` `v1.0.49` for `rmod-console` `v1.1.3+`), plus optional features (`features = ["datastar", "totp"]`) if needed.
3. **Wire Global Plumbing First:**
   - Mount `/_fw/*` assets via `rmod_console::assets::mount_framework_assets(fuse, defer as FuseHandler)`.
   - Exclude `"/_fw/"` and `"/healthz"` from `rmod::clog` `exclusion_routes` (prevents shipping 2.93 MB uncompressed CSS to ClickHouse).
   - Wire `rmod_console::middleware::security_headers::apply_security_headers` inside `defer` for **every** route group.
   - Validate `JWT_SECRET` and `VAULT_SECRET_KEY` (`>= 32` chars, distinct) on startup via `auth::vault::validate_distinct_secrets`.
4. **Wire Authentication & Precondition Guards:**
   - Use `auth::oauth_google::verify_callback_and_exchange` (never skip `state` verification) and `middleware::security_headers::{redirect_with_cookies, html_with_cookies, json_with_cookies}`.
   - In `precondition.rs`, return `401 Unauthorized` JSON (`{"error":"unauthenticated","login_url":"/login"}`) when `Accept: application/json` or `X-Requested-With: XMLHttpRequest` is present, and `302 /login` for browser page navigations.
   - Enforce `middleware::csrf::validate_same_origin` on **every** state-mutating endpoint (`POST`/`PUT`/`PATCH`/`DELETE`, including `/logout` and 2FA endpoints).
   - For multi-replica TOTP deployments, use `auth::totp::verify_totp_step` with atomic PostgreSQL `WHERE last_totp_step < $step` updates.
5. **Author Pure Content Fragment Templates:**
   - Never put `<!DOCTYPE html>`, `<head>`, navbar, sidebar, or `#u-popup-box` in app templates — wrap fragments with `ui::render_shell` or `ui::render_bare`.
   - Use Askama `|js` **strictly inside HTML attributes** (`onclick='edit({{ uid|js }})'`) and `|js_script` (or HTML `data-*` attributes) **strictly inside `<script>` tags**. Never put `|js` inside `<script>` (emits `&#34;` `SyntaxError`).
   - Use standard framework classes (`.console-card`, `.console-table`, `.col-shrink`, `.badge-soft-*`, `.toolbar-icon-btn`, `.row-action-btn`, `dialog.modal[closedby="any"]`, `[data-refresh-zone]`).
6. **Verify Before Finishing:** Run `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, `cargo test -- --test-threads=1`, and check the 12-item anti-patterns table in [md/05-implementation-blueprint-for-agents.md](./md/05-implementation-blueprint-for-agents.md).

---

## 3. For AI Agents Modifying `rmod-console` Itself (Maintainer Mode)

### Toolchain
- **Maintainer workspaces (Devbox):** Always use the global Devbox Rust `1.100.0` toolchain (`~/.devbox/global/rust-1.100/devbox.json`) via `./.taskfile check` and `./.taskfile test`. Never invoke system/Homebrew `cargo` directly when `DEVBOX_SHELL_ENABLED != "1"`, and never create repo-local `.cargo`/`.rustup` directories.
- **External contributors / consumer machines:** Any Rust Edition `2024` toolchain (tested on `1.100.0`) works via standard `cargo`.

```bash
./.taskfile check             # full 6-combination feature-matrix clippy (-D warnings) + fmt --check
./.taskfile test              # single-threaded unit + live HTTP integration tests across feature matrices
./.taskfile upload --dry-run  # preview GitHub release plan
```

### Non-Negotiable Framework Invariants
1. **Web Console UI/UX Only:** Never put headless API/proxy/cron logic in `rmod-console` (belongs in `rmod`), and never embed app-specific DB schemas, RBAC logic, or CSS/JS identifiers (like `#bastiq-*`) in `rmod-console`.
2. **Zero Node.js & Zero External CDN (Default):** All framework CSS, JS, vendored gzipped bundles (`daisyui.min.css.gz`, `datastar.js.gz`), and Askama shell templates compile into the crate with RFC 9110 `Accept-Encoding: gzip` negotiation, `OnceLock`-cached decompression, and strict `'self'`-only default CSP (`'unsafe-eval'` auto-enabled only under `feature = "datastar"`).
3. **Full Feature-Matrix Cleanliness:** Keep optional integrations behind Cargo features (`oauth-google`, `twofa-mattermost`, `ui-shell`, `self-hosted-daisyui`, `datastar`, `totp`) with **0 Clippy warnings** across all 6 combinations.
4. **Release Hygiene (`./.taskfile upload`):** Never publish a tag while `Cargo.toml` points at a local `path =` for `rmod`. Preserve `0644` permissions when updating text/doc files (`cat "$tmp" > "$file"`).
5. **Keep Docs & Tests Synchronized:** Whenever changing any public API, feature flag, security invariant, filter, CSS token, JS runtime helper, or pinned `rmod` tag, update `md/README.md`, `md/01`–`md/06`, `docs/GUIDE.md`, `docs/rmod-console-guide.pdf`, `README.md`, `llms.txt`, `examples/minimal_console.rs`, and `tests/integration.rs` in the same commit.
6. **Code Style:** Follow [rustfmt.toml](./rustfmt.toml) (`max_width = 140`, `use_small_heuristics = "Max"`), annotate derived serde structs with `#[serde(crate = "rmod::serde")]`, annotate Askama templates with `#[template(path = "...", askama = askama)]`, and include the project copyright header on every `.rs` file.
