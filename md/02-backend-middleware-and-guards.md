# 02 — Backend Middleware & Guards

All middleware and guard modules compile with `--no-default-features` (zero UI/HTML overhead), except `guard::ssrf::{SsrfReqwestResolver, PolicySsrfResolver, build_ssrf_http_client*}` which activate when `oauth-google` or `twofa-mattermost` is enabled.

---

## 1. Security Headers & Response Materializer (`middleware::security_headers`)

### Why Materialization Happens in `defer`
In `rmod::fuse::Fuse`, `defer` executes **before** `FuseRContext::res_handle` converts `ctx.res_body` into an `axum::response::Response`. Calling `apply_security_headers(ctx, cfg)` inside your `defer` handler:
1. Clears `ctx.data` (even on poisoned mutex) when `cfg.clear_ctx_data == true` (default).
2. Materializes `ctx.response` from `FuseHtml`, `json::Value`, `String`, `&'static str`, `Vec<u8>`, or `()` (`204 No Content` / empty `200 OK`, avoiding `rmod`'s `404` fallback on `()`).
3. Attaches mandatory headers to **every** response (including pre-built `ctx.response = Some(...)` responses):
   - `X-Content-Type-Options: nosniff`
   - `X-Frame-Options: DENY`
   - `Referrer-Policy: strict-origin-when-cross-origin`
   - `Cache-Control: no-store, private` *(only if the handler did not already set `Cache-Control`, preserving `public, max-age=86400` on `/_fw/*` assets)*
   - `Strict-Transport-Security: max-age=<N>; includeSubDomains` *(when configured via `.with_hsts(secs)`)*
   - `Content-Security-Policy` on **all** HTML responses (detected via both `FuseHtml` AND `Content-Type: text/html` / `application/xhtml+xml` on pre-built responses!), unless the handler explicitly attached a custom CSP. Invalid custom CSP strings log a warning and fall back to `DEFAULT_CONSOLE_CSP` rather than omitting CSP.

### Automatic Default CSP Matrix

| `self-hosted-daisyui` | `datastar` | `DEFAULT_CONSOLE_CSP` Constant | External Domains | `'unsafe-eval'` |
| :---: | :---: | :--- | :--- | :---: |
| Enabled | Disabled | `DEFAULT_CONSOLE_CSP_STRICT` | None (`'self'` only) | No |
| Enabled | Enabled | `DEFAULT_CONSOLE_CSP_STRICT_DATASTAR` | None (`'self'` only) | Yes *(required by Datastar v1.0.1 `Function(...)`)* |
| Disabled | Disabled | `DEFAULT_CONSOLE_CSP_CDN` | `https://cdn.jsdelivr.net` (style/font) | No |
| Disabled | Enabled | `DEFAULT_CONSOLE_CSP_CDN_DATASTAR` | `https://cdn.jsdelivr.net` (style/font) | Yes |

All default CSP policies enforce `object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`.

### Cookie & Redirect Response Builders
Because `rmod::FuseRContext` has no standalone `res_headers` map, use these built-in helpers instead of manually constructing `axum::response::Response`:

```rust
use rmod::axum::http::StatusCode;
use rmod_console::middleware::security_headers::{
    SecurityHeadersConfig, apply_security_headers,
    html_with_cookies, json_with_cookies, redirect_with_cookies,
};

// Pre-built HTML response with Set-Cookie (automatically receives CSP + all security headers in defer!)
html_with_cookies(ctx, StatusCode::OK, rendered_html, &[cookie_header])

// 302 Found redirect with Cache-Control: no-store, private and multiple Set-Cookie headers
redirect_with_cookies(ctx, "/overview", &[clear_oauth_cookie, session_cookie])

// JSON response with Set-Cookie headers (e.g., POST /api/auth/2fa-verify)
json_with_cookies(ctx, StatusCode::OK, &rmod::json::json!({ "ok": true, "message": "Signed in" }), &[clear_2fa, session_cookie])
```

---

## 2. Same-Origin CSRF Guard (`middleware::csrf`)

```rust
pub fn validate_same_origin(
    headers: &HeaderMap,
    expected_public_url: &str,
    allow_http_dev: bool,
) -> bool
```

Call on **every** state-mutating endpoint (`POST`, `PUT`, `PATCH`, `DELETE`, including `/logout` and `/api/auth/2fa-*`):

```rust
if !validate_same_origin(ctx.req.headers(), &env::console_public_url(), env::is_dev()) {
    return ctx.err(StatusCode::FORBIDDEN, json::json!({ "error": "Cross-origin request rejected" }));
}
```

### Security Invariants Enforced
- **Duplicate headers rejected:** Rejects requests with `> 1` `Origin`, `Referer`, or `Host` header.
- **Contradictory Fetch Metadata rejected:** Any `Sec-Fetch-Site: cross-site` immediately fails closed.
- **No fallthrough on malformed headers:** If `Origin` is present (even non-UTF8 or `null`), ONLY `Origin` is evaluated; if `Referer` is present, ONLY `Referer` is evaluated; otherwise `Sec-Fetch-Site: same-origin` is required.
- **Strict production `expected_public_url`:** When `allow_http_dev == false` and `expected_public_url` is non-empty, `Origin`/`Referer` MUST strictly match `expected_public_url` (`scheme + host + port`, IPv6 bracket-aware) with **no `Host` header fallback**.
- **Exact port & scheme on `Host` fallback (`allow_http_dev == true` or `expected_public_url == ""`):**
  - Only `https` (plus `http` when `allow_http_dev == true`) is allowed; `ftp://`, `ws://`, etc. are always rejected.
  - When `Host` omits a port (e.g., `Host: console.example.com`), the candidate port MUST match the scheme's default port (`443` for `https`, `80` for `http`), blocking cross-port attacks (`https://console.example.com:8443`).
  - Malformed `Host` authorities (e.g., `[::1]:abc`) are rejected.

---

## 3. Atomic Fixed-Window Rate Limiter (`middleware::rate_limit`)

```rust
static AUTH_RL: OnceLock<FixedWindowRateLimiter> = OnceLock::new();

let rl = AUTH_RL.get_or_init(|| FixedWindowRateLimiter::new(20_000, Duration::from_secs(60)));
let decision = rl.check("oauth_start", &ctx.client_ip(), 30).await;
if !decision.allowed {
    return ctx.err(StatusCode::TOO_MANY_REQUESTS, json::json!({
        "error": format!("Too many requests. Retry in {}s.", decision.window_secs)
    }));
}
// Or boolean shorthand:
if !rl.allow("2fa_verify", &ctx.client_ip(), 20).await { /* 429 */ }
```

- Keyed by `(String, String)` tuple `(namespace, subject)` — immune to `:` delimiter collisions with IPv6 client IPs (`::1`, `2001:db8::1`).
- Uses `AtomicU32::try_update` saturating CAS — counter stops at `max_requests` and can never wrap around modulo `2^32`.

---

## 4. SSRF Protection (`guard::ssrf`)

| Function / Type | Purpose |
| :--- | :--- |
| `SsrfPolicy::default()` | Blocks all cloud metadata, link-local, unspecified, multicast, IPv6-tunnelled metadata, and disables ambient env proxies (`.no_proxy()`), while allowing internal VPC/Docker/loopback targets. |
| `SsrfPolicy::strict_public()` | Additionally blocks loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), and IPv6 ULA (`fc00::/7`). |
| `validate_http_url_ssrf(raw, label)` | Validates scheme (`http`/`https`), rejects control bytes (`< 0x20`, `0x7f`) and embedded credentials (`user:pass@`), checks blocked hostnames & IPs, and returns the **canonicalized** `Url::as_str()` without trailing `/`. |
| `validate_http_url_ssrf_with_policy(raw, label, policy)` | Same validation with explicit [`SsrfPolicy`]. |
| `build_ssrf_http_client(connect, timeout)` | Builds a `reqwest::Client` with `redirect::Policy::none()`, `.no_proxy()`, and post-DNS `PolicySsrfResolver` (defends against DNS rebinding). |
| `build_ssrf_http_client_with_policy(connect, timeout, policy)` | Builds a `reqwest::Client` with explicit [`SsrfPolicy`]. |

### Blocked Targets (Default Policy)
- **Hostnames (exact & subdomain):** `metadata.google.internal`, `metadata.goog`, `metadata`, `instance-data`, `instance-data.ec2.internal`, `metadata.azure.internal`.
- **IPv4:** `169.254.0.0/16` (cloud metadata / link-local), `100.100.100.200` (Alibaba Cloud metadata), `0.0.0.0/8` (unspecified), `224.0.0.0/4` through `255.255.255.255` (multicast/reserved/broadcast).
- **IPv6:** `::`, `ff00::/8`, `fe80::/10` (link-local), `fec0::/10` (deprecated site-local), `fd00:ec2::254` (AWS EC2 IMDSv2), IPv4-mapped `::ffff:0:0/96`, IPv4-compatible `::/96`, SIIT IPv4-translated `::ffff:0:0:0/96`, well-known NAT64 `64:ff9b::/96`, local-use NAT64 `64:ff9b:1::/48`, and 6to4 `2002::/16` (inspecting embedded IPv4).

> **CRITICAL:** `reqwest`/`hyper` skips custom DNS resolvers when a URL uses a direct IP literal (e.g., `http://169.254.169.254/`). **Always** call `validate_http_url_ssrf` on every dynamic URL before sending a request through `build_ssrf_http_client`!

---

## 5. Input, Redirect, CSV, Duration & Color Guards

### Open Redirect & URL Scheme Guard (`guard::redirect`)
- `sanitize_redirect(raw, forbidden_prefixes) -> String`:
  - Accepts only ASCII same-origin relative paths starting with a single `/`.
  - Rejects `//`, `/\`, `\`, non-ASCII / control bytes (`< 0x20`, `0x7f`), percent-encoded or raw dot-segments (`/.`, `/..`), and any path matching `forbidden_prefixes` (trailing-slash normalized, e.g., `"/oauth/"` blocks both `"/oauth"` and `"/oauth/..."`).
  - Falls back to `"/"`.
- `sanitize_href(raw, allow_external_https) -> String`:
  - Permits safe relative paths (`/...`), `#fragment` anchors, and (when `allow_external_https == true`) credential-free `https://` URLs.
  - Neutralizes `javascript:`, `vbscript:`, `data:`, `//evil.com`, and control characters to `"/"`.

### CSV Formula-Injection Guard (`guard::csv`)
- `csv_escape_safe(raw) -> String`:
  - Prepends `'` if the first char is `\t`, `\r`, or `\n`, OR if `raw.trim_start()` starts with `=`, `+`, `-`, `@`, or `|`.
  - Quotes and escapes internal `"` as `""` whenever the output contains `,`, `"`, `\n`, `\r`, or `\t`.

### Canonical Duration Parser (`guard::duration`)
- Format: `<N><s|m|h|d>` (case-insensitive, e.g., `0s`, `30s`, `1m`, `3h`, `7d`).
- `parse_duration(raw) -> Result<Duration, String>`
- `validate_duration_range(raw, min_secs, max_secs) -> Result<String, String>` (strips leading zeros and lowercases: `"0003H"` -> `"3h"`).
- `parse_duration_clamped(raw, min, max, fallback) -> Duration` (never panics even if `min > max`).
- `to_time_delta(duration) -> TimeDelta` (saturates to `TimeDelta::MAX` on overflow).

### Common Validators (`guard::validate`)
- `validate_domain(raw) -> Result<String, String>`: RFC 1035/1123 per-label validation (`1..=63` chars per label, `<= 253` total, no empty labels, no leading/trailing `-`).
- `validate_app_id(raw) -> Result<String, String>`: `8..=64` ASCII `[A-Za-z0-9_-]`.
- `validate_pg_schema(raw) -> Result<String, String>`: defaults empty to `"public"`, `<= 63` chars, starts with `[A-Za-z_]`, body `[A-Za-z0-9_]`.
- `validate_hex_color(raw) -> String`: `#RRGGBB` lowercase or fallback `"#242a31"`.
- `contrast_text_for_hex(hex) -> &'static str`: True WCAG 2.1 linearized sRGB relative luminance picking `#0f172a` or `#ffffff` by higher contrast ratio.
- `url_origin(raw) -> String`: Canonical tuple origin (`scheme://host[:port]`) or `""` for invalid/opaque origins (`javascript:`, `data:`, `file:`).
