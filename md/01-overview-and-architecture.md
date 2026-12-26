# 01 — Overview & Architecture

## 1. Purpose & Scope Boundary

`rmod-console` is a **library crate** built on top of [`rmod`](https://github.com/andypangaribuan/rmod) that extracts all shared web-console infrastructure, security middleware, authentication primitives, input guards, and SSR UI/UX shell into one versioned repository.

| Layer | Repository | Owns | Must NEVER Own |
| :--- | :--- | :--- | :--- |
| **Core Runtime** | `rmod` | HTTP/gRPC/Streaming server (`Fuse`), PostgreSQL/Redis/ClickHouse/NATS clients, `clog`, `jwt`, `crypto`, `uid`, `time`, `askama` re-export | Web console UI, CSS/JS assets, CSRF, OAuth flows |
| **Console Framework** | `rmod-console` | Security headers & CSP, Same-Origin CSRF, rate limiting, `__Host-` cookies, AES-256-GCM vault, HMAC OTP, Google OAuth2 PKCE + JWKS, Mattermost DM 2FA, RFC 6238 TOTP + QR SVG, SSRF/CSV/Duration/Redirect/Domain guards, Compositional Askama SSR Shell, `/_fw/*` zero-CDN assets & `console.js` runtime | Headless proxy/cron/worker logic; app-specific DB schemas, entity structs, RBAC roles, or domain views |
| **Consumer App** | `bastiq-console`, `supervise-web`, etc. | App PostgreSQL schema & repos, operator RBAC, app routes & handlers, pure HTML content fragment templates (`res/html/*.html`), app-specific navbar controls | Re-implementing shell layout, toast container, theme toggle, CSRF, SSRF, OAuth PKCE, or vault crypto |

---

## 2. Layered Architecture

```mermaid
flowchart TB
    Browser["Operator Browser"]

    subgraph App["Consumer Console Binary (e.g., bastiq-console / supervise-web)"]
        Main["main.rs (rmod::fuse::rest)"]
        Pages["App Page Handlers + Pure Content Fragment Askama Templates"]
        AuthApp["App Auth Handlers (Sessions, RBAC, DB Tokens)"]
        AppDB["App PostgreSQL / Target Databases"]
    end

    subgraph FW["rmod-console (Pinned Git Tag vX.Y.Z)"]
        Assets["assets::mount_framework_assets (/_fw/* + gzip negotiation)"]
        UI["ui::{shell, pages, icons, filters} (Compositional Askama Shell)"]
        MW["middleware::{security_headers, csrf, rate_limit}"]
        Auth["auth::{cookie, vault, otp, oauth_google, mattermost, totp}"]
        Guard["guard::{ssrf, redirect, csv, duration, validate}"]
    end

    subgraph Core["rmod (Exact Same Git Tag)"]
        Fuse["rmod::fuse::Fuse (Axum Router + precondition/defer)"]
        Clog["rmod::clog (exclude '/_fw/')"]
        Crypto["rmod::util::{crypto, jwt}"]
    end

    Browser -->|"HTTPS (GET pages, /_fw/*, POST /api/*)"| Fuse
    Fuse --> Assets
    Fuse --> Pages
    Fuse --> AuthApp
    Pages --> UI
    AuthApp --> Auth
    AuthApp --> Guard
    AuthApp --> AppDB
    Fuse -->|"defer handler"| MW
    Fuse --> Clog
    Auth --> Crypto
```

---

## 3. Module Map

```text
rmod-console/
├── Cargo.toml                  # Feature flags, rmod tag pin, minimal dependencies
├── askama.toml                 # dirs = ["res/html"]
├── res/
│   ├── css/
│   │   ├── tailwind.css        # Compact pre-built utility stylesheet (~5 KB, zero Node.js)
│   │   └── console.css         # Design system tokens (48px navbar, 180/45px sidebar, cards, tables, toasts)
│   ├── js/
│   │   └── console.js          # Client UI runtime (theme, sidebar, toasts, consolePost, refreshZones, dialog polyfill)
│   ├── vendor/
│   │   ├── daisyui.min.css.gz  # Self-hosted SRI-verified DaisyUI v4.12.10 (171 KB gzipped / 2.93 MB plain)
│   │   └── datastar.js.gz      # Optional SRI-verified Datastar v1.0.5 (14 KB gzipped)
│   └── html/
│       ├── shell.html          # Full workspace shell (48px navbar + collapsible sidebar + main + top-layer toast)
│       ├── bare.html           # Minimal centered shell (login, 403, 404, 500)
│       ├── login_page.html     # Built-in 2-step OAuth + OTP/TOTP login page
│       ├── disconnected_page.html # Built-in unreachable-target recovery page
│       └── error_page.html     # Built-in 403 / 404 / 500 error card
├── src/
│   ├── lib.rs                  # Public module exports & compile-time VERSION constant
│   ├── assets/mod.rs           # /_fw/* handlers, RFC 9110 Accept-Encoding negotiation, OnceLock plain cache
│   ├── middleware/
│   │   ├── security_headers.rs # defer response materializer, CSP/HSTS, cookie/redirect response builders
│   │   ├── csrf.rs             # Strict Same-Origin (scheme+host+port, IPv6-aware) CSRF guard
│   │   └── rate_limit.rs       # Lock-free Moka + AtomicU32 saturating CAS fixed-window limiter
│   ├── auth/
│   │   ├── cookie.rs           # __Host- cookies, RFC 6265 validation, raw-byte Cookie parser
│   │   ├── vault.rs            # enc:v1: AES-256-GCM vault with HMAC-SHA256 KDF
│   │   ├── otp.rs              # CSPRNG numeric OTP, challenge tokens, length-prefixed HMAC-SHA256
│   │   ├── oauth_google.rs     # Google OAuth2 PKCE S256 + AES-256-GCM state cookie + RS256 JWKS
│   │   ├── mattermost.rs       # Self-hosted Mattermost Bot DM sender + SSRF + cached /users/me
│   │   └── totp.rs             # RFC 6238 TOTP (HMAC-SHA1, ±1 drift, atomic monotonic replay, SVG QR)
│   ├── guard/
│   │   ├── ssrf.rs             # SsrfPolicy, URL validator, IPv4/IPv6/NAT64/6to4 blocker, reqwest DNS resolver
│   │   ├── redirect.rs         # Open Redirect & dangerous URL-scheme (javascript:/data:) sanitizer
│   │   ├── csv.rs              # Spreadsheet formula-injection CSV escaper
│   │   ├── duration.rs         # Canonical <N><s|m|h|d> parser & validator
│   │   └── validate.rs         # RFC 1035/1123 domain, APP_ID, PG schema, WCAG 2.1 hex contrast, tuple origin
│   └── ui/
│       ├── filters.rs          # Askama |js (HTML attr) and |js_script (<script>) filters
│       ├── icons.rs            # 13 standard 16x16 inline SVG stroke icons
│       ├── shell.rs            # ShellContext, BareContext, render_shell, render_bare
│       └── pages.rs            # LoginPage, DisconnectedPage, ErrorPage + renderers
├── examples/minimal_console.rs # Runnable starter app
└── tests/integration.rs        # End-to-end live HTTP integration test suite
```

---

## 4. Cargo Feature Matrix

| Feature | Default | Pulls Dependencies | Enables |
| :--- | :---: | :--- | :--- |
| `oauth-google` | **Yes** | `rsa`, `reqwest` | `auth::oauth_google`, `guard::ssrf::{SsrfReqwestResolver, PolicySsrfResolver, build_ssrf_http_client*}` |
| `twofa-mattermost` | **Yes** | `reqwest` | `auth::mattermost`, `guard::ssrf::{SsrfReqwestResolver, PolicySsrfResolver, build_ssrf_http_client*}` |
| `ui-shell` | **Yes** | *(none)* | `assets::*` (`/_fw/{tailwind.css,console.css,console.js}`), `ui::{filters, icons, shell, pages}` |
| `self-hosted-daisyui` | **Yes** | `ui-shell`, `flate2` | `/_fw/daisyui.min.css` embedded gzipped DaisyUI `v4.12.10` + zero-CDN strict `'self'` default CSP |
| `datastar` | No | `ui-shell`, `flate2` | `/_fw/datastar.js` embedded gzipped Datastar `v1.0.5`, `<script type="module">` tag in `shell.html`/`bare.html`, automatic `'unsafe-eval'` CSP support |
| `totp` | No | `sha1`, `qrcode` | `auth::totp` (RFC 6238 TOTP, `otpauth://` URI, inline SVG QR rendering) |

### Recommended Feature Profiles

1. **Standard Zero-CDN Console (`bastiq-console`):**
   ```toml
   rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.1" }
   ```
2. **Reactive Datastar + Authenticator TOTP Console (`supervise-web`):**
   ```toml
   rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.1", features = ["datastar", "totp"] }
   ```
3. **Minimal Backend Auth/Security Core (no HTML/UI):**
   ```toml
   rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.1.1", default-features = false, features = ["oauth-google", "totp"] }
   ```

---

## 5. Zero-CDN Self-Hosted Vendor Asset Architecture

`rmod-console` eliminates both Node.js build pipelines and external runtime CDNs:

- **DaisyUI `v4.12.10` (`res/vendor/daisyui.min.css.gz`):**
  - Compressed size: `174 KB` (`2.93 MB` uncompressed).
  - Verified SHA-384 SRI digest: `sha384-yxrQVVFFRZdq4Z/YbeTDzSYbn1W6VnVonm2vAgnxtxUMehcccE4k2NufOz2tJnOe`.
- **Datastar `v1.0.5` (`res/vendor/datastar.js.gz`):**
  - Compressed size: `14 KB` (`35.7 KB` uncompressed).
  - Verified SHA-384 SRI digest: `sha384-I5ZBss7tGk4woQRId7UUph5fK/sRNd610VQSd68g7pwCBr4VnUB9GwSvBez2roGF`.
- **RFC 9110 §12.5.3 Negotiation (`src/assets/mod.rs`):**
  - Parses `Accept-Encoding` quality values (`q=0` explicitly disables gzip; supports `gzip` and `x-gzip`).
  - Clients accepting gzip receive zero-copy static `&'static [u8]` compressed bytes with `Content-Encoding: gzip`, `Vary: Accept-Encoding`, and `Cache-Control: public, max-age=86400`.
  - Non-gzip clients receive cached `Bytes` decompressed **once** into a `OnceLock` (eliminating per-request CPU/memory amplification).
  - Cache-busting query string `?v={{ asset_version }}` defaults to `rmod_console::VERSION`.
- **Fallback CDN Mode (`default-features = false, features = ["ui-shell", ...]`):**
  - When `self-hosted-daisyui` is explicitly disabled, `shell.html` and `bare.html` load DaisyUI `v4.12.10` from jsDelivr with `integrity="sha384-..." crossorigin="anonymous" referrerpolicy="no-referrer"` and `DEFAULT_CONSOLE_CSP` switches automatically to `DEFAULT_CONSOLE_CSP_CDN`.
