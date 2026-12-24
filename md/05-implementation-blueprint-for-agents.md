# 05 — Implementation Blueprint for AI Agents

Follow this step-by-step recipe whenever creating a brand-new internal management web console powered by `rmod` + `rmod-console`.

---

## 1. Recommended Directory Layout

```text
my-console/
├── Cargo.toml
├── askama.toml             # dirs = ["res/html"]
├── rustfmt.toml            # max_width = 140, use_small_heuristics = "Max"
├── .env.example            # Required runtime environment variables
├── res/
│   └── html/
│       ├── overview.html   # Pure content fragment ONLY (no <html>, navbar, sidebar, or toasts)
│       ├── navbar_controls.html # Optional Askama-rendered context selectors
│       └── ...
└── src/
    ├── main.rs             # extern crate rmod aliases, clog ("/_fw/" excluded), mount_framework_assets, routes
    ├── app/
    │   ├── env.rs          # Validates JWT_SECRET & VAULT_SECRET_KEY via validate_distinct_secrets
    │   └── setup.rs        # DB init & startup checks
    ├── db/                 # App-specific PostgreSQL entities & queries
    └── handler/
        ├── defer.rs        # apply_security_headers
        ├── precondition.rs # Session verification + 401 JSON vs 302 /login + CSRF check
        ├── auth.rs         # /login, /oauth/google/start, /oauth/google/callback, /api/auth/2fa-*, /logout
        ├── pages.rs        # ShellContext builder + page fragment handlers
        └── api.rs          # Mutating JSON API handlers (protected by validate_same_origin)
```

---

## 2. Exact `Cargo.toml`, `askama.toml`, and `.env.example`

```toml
# Cargo.toml
[package]
name = "my-console"
version = "1.0.0"
edition = "2024"

[dependencies]
# CRITICAL: Match the exact rmod tag pinned inside rmod-console!
rmod = { git = "https://github.com/andypangaribuan/rmod", tag = "v1.0.42" }
rmod-console = { git = "https://github.com/andypangaribuan/rmod-console", tag = "v1.0.0" }
# Optional features: features = ["datastar", "totp"]
```

```toml
# askama.toml
[general]
dirs = ["res/html"]
```

```env
# .env.example
APP_NAME=my-console
APP_ENV=dev
APP_PORT=5020
CONSOLE_PUBLIC_URL=http://127.0.0.1:5020

# MUST be >= 32 characters AND distinct (validated at startup via validate_distinct_secrets)
JWT_SECRET=replace-with-64-char-hex-jwt-signing-secret-0123456789abcdef0123
VAULT_SECRET_KEY=replace-with-distinct-64-char-hex-vault-key-fedcba98765432109876

# Google OAuth 2.0 (Authorized redirect URI: ${CONSOLE_PUBLIC_URL}/oauth/google/callback)
GOOGLE_CLIENT_ID=your-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-client-secret

# Optional centralized logging (rmod::clog)
# CENTRAL_LOG_URL=http://clog-writer:8080
```

Startup validation in `src/app/env.rs`:
```rust
pub fn validate_startup_secrets() -> Result<(), String> {
    rmod_console::auth::vault::validate_distinct_secrets(&jwt_secret(), &vault_secret_key())
}
```

---

## 3. Core Wiring Files

### `src/main.rs`
```rust
extern crate rmod as axum;
extern crate rmod as chrono;
extern crate rmod as serde;
extern crate rmod as tokio;

use rmod::{clog, fuse::{self, Fuse, FuseHandler}, fuse_endpoints, fuse_handlers};
use rmod_console::assets::mount_framework_assets;

fn init_clog(app_name: &str, app_env: &str, clog_url: Option<String>) {
    if let Some(url) = clog_url {
        clog::init(clog::Config {
            service_name: app_name.to_string(),
            central_log_url: Some(url),
            // CRITICAL: Always exclude "/_fw/" so 2.93 MB plain DaisyUI CSS is never shipped to ClickHouse
            exclusion_routes: vec![
                "/_fw/".to_string(),
                "/healthz".to_string(),
                "/oauth/google".to_string(),
                "/api/auth".to_string(),
            ],
            environment: app_env.to_string(),
        });
    }
}

fn setup_routes(fuse: &mut Fuse) {
    // 1. Mount /_fw/{tailwind.css, console.css, console.js, daisyui.min.css, [datastar.js]}
    mount_framework_assets(fuse, handler::defer::handle as FuseHandler);

    // 2. Public auth & health routes (still run defer -> security headers!)
    fuse.endpoints(
        handler::defer::handle as FuseHandler,
        vec![],
        fuse_endpoints! {
            "GET: /healthz" => handler::health::healthz,
            "GET: /login" => handler::auth::login_page,
            "GET: /oauth/google/start" => handler::auth::oauth_start,
            "GET: /oauth/google/callback" => handler::auth::oauth_callback,
            "POS: /api/auth/2fa-verify" => handler::auth::verify_2fa,
            "POS: /api/auth/2fa-resend" => handler::auth::resend_2fa,
            "POS: /logout" => handler::auth::logout,
        },
    );

    // 3. Authenticated workspace pages & mutating JSON APIs
    fuse.endpoints(
        handler::defer::handle as FuseHandler,
        fuse_handlers!([handler::precondition::require_operator]),
        fuse_endpoints! {
            "GET: /" => handler::pages::overview,
            "GET: /overview" => handler::pages::overview,
            "POS: /api/items/save" => handler::api::save_item,
            "POS: /api/items/delete" => handler::api::delete_item,
        },
    );
}
```

### `src/handler/defer.rs`
```rust
use rmod::{fuse::{FuseRContext, FuseResult}, fuse_handler};
use rmod_console::middleware::security_headers::{SecurityHeadersConfig, apply_security_headers};
use std::sync::OnceLock;

static HEADERS: OnceLock<SecurityHeadersConfig> = OnceLock::new();

#[fuse_handler]
pub async fn handle(ctx: &mut FuseRContext) -> FuseResult {
    let cfg = HEADERS.get_or_init(|| {
        let base = SecurityHeadersConfig::default();
        if crate::app::env::is_dev() { base } else { base.with_hsts(31_536_000) }
    });
    apply_security_headers(ctx, cfg)
}
```

### `src/handler/precondition.rs` (Session Auth + `401` JSON vs `302 /login` + CSRF)
```rust
use rmod::{
    axum::http::{Method, StatusCode, header},
    fuse::{FuseRContext, FuseResult},
    fuse_handler, json,
    util::jwt,
};
use rmod_console::{
    auth::cookie,
    middleware::{csrf::validate_same_origin, security_headers::redirect_with_cookies},
};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct AuthOperator {
    pub uid: String,
    pub email: String,
    pub role: String,
}

const CTX_KEY_OPERATOR: &str = "auth_operator";

fn wants_json(ctx: &FuseRContext) -> bool {
    let h = ctx.req.headers();
    h.get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("application/json"))
        || h.get("x-requested-with").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("xmlhttprequest"))
        || ctx.req.uri().path().starts_with("/api/")
}

#[fuse_handler]
pub async fn require_operator(ctx: &mut FuseRContext) -> FuseResult {
    // 1. Enforce Same-Origin CSRF on every state-mutating method
    if !matches!(*ctx.req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
        && !validate_same_origin(ctx.req.headers(), &crate::app::env::console_public_url(), crate::app::env::is_dev())
    {
        return ctx.err(StatusCode::FORBIDDEN, json::json!({ "error": "Cross-origin request rejected" }));
    }

    // 2. Verify session cookie JWT + server-side DB token (revocation check)
    let cookie_name = cookie::cookie_name(crate::app::env::is_dev(), "my_console_token", "__Host-my_console_token");
    if let Some(tok) = cookie::extract_cookie(ctx.req.headers(), cookie_name)
        && let Ok(claims) = jwt::decode_with_issuer(&tok, &crate::app::env::jwt_secret(), "my-console")
        && let Some(op) = crate::db::verify_active_session(&claims.sub).await
    {
        if let Ok(mut guard) = ctx.data.lock() {
            guard.insert(CTX_KEY_OPERATOR.to_string(), Arc::new(op));
        }
        return ctx.ok(StatusCode::OK, ());
    }

    // 3. Return 401 JSON for AJAX/consolePost requests, 302 /login for browser page loads
    if wants_json(ctx) {
        return ctx.err(StatusCode::UNAUTHORIZED, json::json!({ "error": "unauthenticated", "login_url": "/login" }));
    }
    redirect_with_cookies(ctx, "/login", &[])
}

pub fn current_operator(ctx: &FuseRContext) -> Option<AuthOperator> {
    ctx.data.lock().ok()?.get(CTX_KEY_OPERATOR)?.downcast_ref::<AuthOperator>().cloned()
}
```

### `src/handler/auth.rs` (OAuth Callback Pattern)
```rust
use rmod_console::{
    auth::{cookie, oauth_google::{GoogleOAuthConfig, verify_callback_and_exchange}},
    middleware::security_headers::redirect_with_cookies,
};

// Inside oauth_callback(ctx):
let clear_oauth = cookie::build_clear_cookie(oauth_cookie_name, is_dev);
let (Some(code), Some(state), Some(raw_cookie)) = (
    q.get("code"),
    q.get("state"),
    cookie::extract_cookie(ctx.req.headers(), oauth_cookie_name),
) else {
    return redirect_with_cookies(ctx, "/login?error=Missing+OAuth+parameters", &[clear_oauth]);
};

let (account, payload) = match verify_callback_and_exchange(&oauth_cfg, &raw_cookie, state, code).await {
    Ok(v) => v,
    Err(_) => return redirect_with_cookies(ctx, "/login?error=Google+sign-in+failed", &[clear_oauth]),
};
// Check account.email / account.hd against your operator DB, start 2FA if enabled, or issue session cookie!
// Redirect to payload.next_path (already sanitized against Open Redirects!).
```

### Multi-Replica TOTP Pattern (Optional `feature = "totp"`)
```rust
// Enrollment: generate secret, encrypt via auth::vault, render inline SVG QR
let secret_b32 = rmod_console::auth::totp::generate_totp_secret();
let uri = rmod_console::auth::totp::try_build_otpauth_uri("My Console", &op.email, &secret_b32)?;
let qr_svg = rmod_console::auth::totp::render_qr_svg(&uri)?; // render safely inside Askama template

// Verification across multiple Kubernetes replicas:
let Some(step) = rmod_console::auth::totp::verify_totp_step(&secret_b32, &submitted_code, now_unix) else {
    return ctx.err(StatusCode::BAD_REQUEST, json::json!({ "error": "Invalid authenticator code" }));
};
// Atomic monotonic update in PostgreSQL (prevents replay across all pods):
// UPDATE console_user SET last_totp_step = $1 WHERE uid = $2 AND last_totp_step < $1 RETURNING uid
```

### `src/handler/pages.rs` & Pure Content Fragment with CRUD `<dialog>` Modal
```rust
mod filters {
    pub use rmod_console::ui::filters::{js, js_script};
}

#[derive(rmod::http::askama::Template)]
#[template(path = "overview.html", askama = rmod::http::askama)]
struct OverviewFragment {
    rows: Vec<ItemRow>,
}
```

```html
<!-- res/html/overview.html — PURE FRAGMENT (no <html>, navbar, sidebar, or toast box) -->
<div class="space-y-4">
  <div class="flex items-center justify-between gap-2">
    <h1>Overview</h1>
    <div class="flex items-center gap-2">
      <button type="button" class="btn btn-sm btn-ghost" onclick="handleRefreshButton(this)" title="Click to refresh, double-click for 1s live mode">Refresh</button>
      <button type="button" class="btn btn-sm btn-primary" onclick="openItemModal('', '')">New Item</button>
    </div>
  </div>

  <div data-refresh-zone="items" class="console-card overflow-hidden">
    <table class="console-table">
      <thead><tr><th>Name</th><th class="col-shrink">Actions</th></tr></thead>
      <tbody>
        {% for row in rows %}
        <tr>
          <td>{{ row.name }}</td>
          <td class="col-shrink">
            <!-- HTML attribute context: ALWAYS use |js -->
            <button type="button" class="row-action-btn btn btn-xs btn-ghost"
                    onclick='openItemModal({{ row.uid|js }}, {{ row.name|js }})' title="Edit">&#9998;</button>
            <button type="button" class="row-action-btn btn btn-xs btn-ghost text-error"
                    onclick='deleteItem({{ row.uid|js }})' title="Delete">&#128465;</button>
          </td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</div>

<!-- Native Top-Layer Modal (toasts automatically float above it; refreshZones pauses while open) -->
<dialog id="item-modal" class="modal" closedby="any">
  <div class="modal-box max-w-md space-y-3">
    <h3 id="item-modal-title">Item</h3>
    <form id="item-form" class="space-y-3" onsubmit="saveItem(event)">
      <input type="hidden" id="item-uid" />
      <div>
        <label class="form-label-caps" for="item-name">Name</label>
        <input id="item-name" type="text" class="input input-bordered input-sm w-full" required />
      </div>
      <div class="flex justify-end gap-2 pt-2">
        <button type="button" class="btn btn-sm btn-ghost" onclick="document.getElementById('item-modal').close()">Cancel</button>
        <button type="submit" class="btn btn-sm btn-primary">Save</button>
      </div>
    </form>
  </div>
</dialog>

<script>
  function openItemModal(uid, name) {
    document.getElementById('item-uid').value = uid || '';
    document.getElementById('item-name').value = name || '';
    document.getElementById('item-modal-title').textContent = uid ? 'Edit Item' : 'New Item';
    document.getElementById('item-modal').showModal();
  }
  async function saveItem(ev) {
    ev.preventDefault();
    try {
      await window.consolePost('/api/items/save', {
        uid: document.getElementById('item-uid').value,
        name: document.getElementById('item-name').value
      });
      document.getElementById('item-modal').close();
      window.refreshZones(true);
    } catch (_) {}
  }
  async function deleteItem(uid) {
    try {
      await window.consolePost('/api/items/delete', { uid: uid });
      window.refreshZones(true);
    } catch (_) {}
  }
</script>
```

---

## 4. The 12-Item AI-Agent Anti-Patterns Checklist

| # | Anti-Pattern (WRONG) | Correct Pattern (RIGHT) |
| :-: | :--- | :--- |
| 1 | Pinning `rmod = "v1.0.41"` while `rmod-console` pins `rmod = "v1.0.42"` | Pin the **exact same** `rmod` tag in both Cargo manifests (`v1.0.42`). |
| 2 | Putting `var u = {{ url\|js }};` inside a `<script>` block | Use `var u = {{ url\|js_script }};` or HTML `data-url="{{ url }}"` read via `el.dataset.url`. |
| 3 | Putting `onclick="fn({{ val\|js_script }})"` inside a double-quoted HTML attribute | Use `onclick='fn({{ val\|js }})'` (HTML-escaped `&#34;`). |
| 4 | Writing `<!DOCTYPE html>` or `#u-popup-box` inside app page templates | Keep app templates as pure content fragments and wrap with `render_shell` / `render_bare`. |
| 5 | Calling `oauth_google::exchange_and_verify` without checking `query.state` | Always call `verify_callback_and_exchange` (or check `verify_oauth_state` first). |
| 6 | Omitting `validate_same_origin` on `POST /logout` or `POST /api/auth/2fa-*` | Enforce `validate_same_origin` on **every** state-mutating endpoint. |
| 7 | Calling `reqwest` from `build_ssrf_http_client` on an unvalidated dynamic URL | Always call `validate_http_url_ssrf(raw, label)?` first (IP literals bypass custom DNS resolvers). |
| 8 | Reusing `JWT_SECRET` as `VAULT_SECRET_KEY` | Call `validate_distinct_secrets` on startup and enforce two independent `>= 32`-byte secrets. |
| 9 | Relying on `verify_totp_for_user` across multiple Kubernetes replicas | Call `verify_totp_step` and enforce `WHERE last_totp_step < $step` atomically in PostgreSQL. |
| 10 | Forgetting `"/_fw/"` in `clog` `exclusion_routes` | Always exclude `"/_fw/"` from `clog` so 2.93 MB CSS payloads are never shipped to ClickHouse. |
| 11 | Building `ctx.response = Some(...)` manually with wrong/missing headers | Use `html_with_cookies`, `redirect_with_cookies`, or `json_with_cookies` + `apply_security_headers` in `defer`. |
| 12 | Enabling `features = ["datastar"]` with a hand-written CSP missing `'unsafe-eval'` | Use `SecurityHeadersConfig::default()` (auto-enables `'unsafe-eval'` under `datastar`) or `SecurityHeadersConfig::for_datastar()`. |
