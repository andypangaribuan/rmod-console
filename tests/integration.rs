/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! End-to-end HTTP integration tests verifying `rmod::fuse::Fuse` + `rmod-console` middleware,
//! security headers, cookie/redirect helpers, CSRF enforcement, rate limiting, and `/_fw/*` assets.

extern crate rmod as axum;
extern crate rmod as chrono;
extern crate rmod as serde;
extern crate rmod as tokio;

use rmod::{
    axum::http::StatusCode,
    fuse::{self, Fuse, FuseHandler},
    fuse_endpoints, fuse_handler, json,
    tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    },
};
use rmod_console::{
    auth::cookie::build_set_cookie,
    middleware::{
        csrf::validate_same_origin,
        rate_limit::FixedWindowRateLimiter,
        security_headers::{SecurityHeadersConfig, apply_security_headers, html_with_cookies, redirect_with_cookies},
    },
};
use std::{
    collections::HashMap,
    net::TcpListener,
    sync::{Arc, OnceLock},
    time::Duration,
};

#[cfg(feature = "ui-shell")]
use rmod_console::{
    assets::mount_framework_assets,
    ui::{
        BareContext, BrandConfig, DisconnectedPage, ErrorPage, LoginPage, NavItem, NavbarOperator, ShellContext, icons,
        render_disconnected_page, render_error_page, render_login_page, render_shell,
    },
};

static TEST_HEADERS: OnceLock<SecurityHeadersConfig> = OnceLock::new();
static TEST_RL: OnceLock<FixedWindowRateLimiter> = OnceLock::new();

#[fuse_handler]
async fn test_defer(ctx: &mut FuseRContext) -> FuseResult {
    let cfg = TEST_HEADERS.get_or_init(|| SecurityHeadersConfig::default().with_hsts(31_536_000));
    apply_security_headers(ctx, cfg)
}

#[fuse_handler]
async fn page_html_standard(ctx: &mut FuseRContext) -> FuseResult {
    ctx.html(StatusCode::OK, "<!doctype html><html><body>standard</body></html>")
}

#[fuse_handler]
async fn page_html_prebuilt_with_cookie(ctx: &mut FuseRContext) -> FuseResult {
    let ck = build_set_cookie("c_test", "tok123", 300, true);
    html_with_cookies(ctx, StatusCode::OK, "<!doctype html><html><body>prebuilt</body></html>", &[ck])
}

#[fuse_handler]
async fn endpoint_redirect(ctx: &mut FuseRContext) -> FuseResult {
    let ck = build_set_cookie("__Host-c_tok", "abc", 600, false);
    redirect_with_cookies(ctx, "/overview", &[ck])
}

#[fuse_handler]
async fn endpoint_no_content(ctx: &mut FuseRContext) -> FuseResult {
    ctx.ok(StatusCode::NO_CONTENT, ())
}

#[fuse_handler]
async fn endpoint_csrf_and_rl(ctx: &mut FuseRContext) -> FuseResult {
    if !validate_same_origin(ctx.req.headers(), "https://console.example.com", false) {
        return ctx.err(StatusCode::FORBIDDEN, json::json!({ "error": "csrf_rejected" }));
    }
    let rl = TEST_RL.get_or_init(|| FixedWindowRateLimiter::new(100, Duration::from_secs(60)));
    let decision = rl.check("test_api", "127.0.0.1", 2).await;
    if !decision.allowed {
        return ctx.err(StatusCode::TOO_MANY_REQUESTS, json::json!({ "error": "rate_limited" }));
    }
    ctx.ok(StatusCode::OK, json::json!({ "ok": true, "remaining": decision.remaining }))
}

#[cfg(feature = "ui-shell")]
#[fuse_handler]
async fn page_shell(ctx: &mut FuseRContext) -> FuseResult {
    let shell = ShellContext::new(BrandConfig::new("INTEGRATION", "I", "/shell").with_default_theme("light"), "overview", "Shell Test")
        .nav_bg_color("#f8fafc")
        .operator(NavbarOperator::new("ops@example.com", "owner"))
        .nav_items(vec![NavItem::new("overview", "/shell", "Overview", icons::OVERVIEW)]);
    let html = render_shell(&shell, "<div class=\"console-card\">ok</div>").unwrap();
    ctx.html(StatusCode::OK, html)
}

#[cfg(feature = "ui-shell")]
#[fuse_handler]
async fn page_login_2fa(ctx: &mut FuseRContext) -> FuseResult {
    let bare = BareContext::new("Login 2FA Test");
    let page = LoginPage::new("INTEGRATION", "I")
        .success_redirect("/shell")
        .with_2fa("ops@example.com", 6, 1_900_000_000, 1_900_000_000)
        .resend_endpoint("/api/resend");
    ctx.html(StatusCode::OK, render_login_page(&bare, &page).unwrap())
}

#[cfg(feature = "ui-shell")]
#[fuse_handler]
async fn page_disconnected(ctx: &mut FuseRContext) -> FuseResult {
    let shell = ShellContext::new(BrandConfig::new("INTEGRATION", "I", "/shell"), "overview", "Disconnected");
    let page = DisconnectedPage::new("DB Offline", "Retry below").retry("/api/retry", "node_uid", "n1").secondary_link("/shell", "Back");
    ctx.html(StatusCode::OK, render_disconnected_page(&shell, &page).unwrap())
}

#[cfg(feature = "ui-shell")]
#[fuse_handler]
async fn page_404(ctx: &mut FuseRContext) -> FuseResult {
    let bare = BareContext::new("Not Found");
    ctx.html(StatusCode::NOT_FOUND, render_error_page(&bare, &ErrorPage::not_found("Integration", "/shell")).unwrap())
}

fn setup_test_routes(fuse: &mut Fuse) {
    #[cfg(feature = "ui-shell")]
    mount_framework_assets(fuse, test_defer as FuseHandler);

    fuse.endpoints(
        test_defer as FuseHandler,
        vec![],
        fuse_endpoints! {
            "GET: /html-standard" => page_html_standard,
            "GET: /html-prebuilt" => page_html_prebuilt_with_cookie,
            "GET: /redirect" => endpoint_redirect,
            "GET: /no-content" => endpoint_no_content,
            "POS: /api/protected" => endpoint_csrf_and_rl,
        },
    );

    #[cfg(feature = "ui-shell")]
    fuse.endpoints(
        test_defer as FuseHandler,
        vec![],
        fuse_endpoints! {
            "GET: /shell" => page_shell,
            "GET: /login-2fa" => page_login_2fa,
            "GET: /disconnected" => page_disconnected,
            "GET: /err-404" => page_404,
        },
    );
}

struct RawHttpResponse {
    status: u16,
    headers: HashMap<String, Vec<String>>,
    body: Vec<u8>,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).and_then(|v| v.first()).map(|s| s.as_str())
    }

    fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn send_http(port: u16, method: &str, path: &str, extra_headers: &[(&str, &str)], body: &str) -> RawHttpResponse {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port)).await.expect("connect test server");
    let mut req = format!("{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n", method, path, port);
    for (k, v) in extra_headers {
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("valid HTTP response");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let body_bytes = raw[split + 4..].to_vec();

    let mut lines = head.lines();
    let status_line = lines.next().unwrap();
    let status: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.entry(k.trim().to_ascii_lowercase()).or_default().push(v.trim().to_string());
        }
    }
    RawHttpResponse { status, headers, body: body_bytes }
}

async fn spawn_test_server() -> (u16, rmod::tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let ready = Arc::new(rmod::tokio::sync::Notify::new());
    let ready_tx = Arc::clone(&ready);
    let addr = format!("127.0.0.1:{}", port);
    let handle = rmod::tokio::spawn(async move {
        fuse::rest(&addr, setup_test_routes, Some(move || ready_tx.notify_one())).await;
    });
    ready.notified().await;
    // Brief yield to ensure accept loop is polling
    rmod::tokio::time::sleep(Duration::from_millis(20)).await;
    (port, handle)
}

#[rmod::tokio::test(crate = "rmod::tokio")]
async fn end_to_end_http_security_headers_csrf_rate_limit_and_assets() {
    let (port, handle) = spawn_test_server().await;

    // 1. Standard HTML response gets CSP, nosniff, DENY, Referrer-Policy, Cache-Control, and HSTS
    let res = send_http(port, "GET", "/html-standard", &[], "").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.header("x-frame-options"), Some("DENY"));
    assert_eq!(res.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(res.header("referrer-policy"), Some("strict-origin-when-cross-origin"));
    assert_eq!(res.header("cache-control"), Some("no-store, private"));
    assert_eq!(res.header("strict-transport-security"), Some("max-age=31536000; includeSubDomains"));
    assert!(res.header("content-security-policy").unwrap().contains("object-src 'none'"));

    // 2. Regression H1: Pre-built HTML response with Set-Cookie MUST ALSO receive CSP!
    let pre = send_http(port, "GET", "/html-prebuilt", &[], "").await;
    assert_eq!(pre.status, 200);
    assert!(pre.header("set-cookie").unwrap().contains("c_test=tok123"));
    assert!(pre.header("content-security-policy").is_some(), "pre-built HTML response must receive CSP");

    // 3. Redirect helper sets 302, Location, __Host- Secure cookie, and security headers
    let redir = send_http(port, "GET", "/redirect", &[], "").await;
    assert_eq!(redir.status, 302);
    assert_eq!(redir.header("location"), Some("/overview"));
    assert!(redir.header("set-cookie").unwrap().contains("__Host-c_tok=abc"));
    assert!(redir.header("set-cookie").unwrap().contains("; Secure"));
    assert_eq!(redir.header("x-frame-options"), Some("DENY"));

    // 4. Regression L3: 204 No Content with () body returns 204 (not 404!) with security headers
    let nc = send_http(port, "GET", "/no-content", &[], "").await;
    assert_eq!(nc.status, 204);
    assert_eq!(nc.header("x-content-type-options"), Some("nosniff"));

    // 5. Same-Origin CSRF & FixedWindowRateLimiter end-to-end
    let csrf_bad =
        send_http(port, "POST", "/api/protected", &[("Origin", "https://evil.example"), ("Content-Type", "application/json")], "{}").await;
    assert_eq!(csrf_bad.status, 403);

    let csrf_downgrade =
        send_http(port, "POST", "/api/protected", &[("Origin", "http://console.example.com"), ("Content-Type", "application/json")], "{}")
            .await;
    assert_eq!(csrf_downgrade.status, 403);

    let ok1 =
        send_http(port, "POST", "/api/protected", &[("Origin", "https://console.example.com"), ("Content-Type", "application/json")], "{}")
            .await;
    assert_eq!(ok1.status, 200);
    assert!(ok1.body_str().contains("\"remaining\":1"));

    let ok2 =
        send_http(port, "POST", "/api/protected", &[("Origin", "https://console.example.com"), ("Content-Type", "application/json")], "{}")
            .await;
    assert_eq!(ok2.status, 200);
    assert!(ok2.body_str().contains("\"remaining\":0"));

    let rl_hit =
        send_http(port, "POST", "/api/protected", &[("Origin", "https://console.example.com"), ("Content-Type", "application/json")], "{}")
            .await;
    assert_eq!(rl_hit.status, 429);

    // 6. Framework assets & UI shell/pages end-to-end (when ui-shell is enabled)
    #[cfg(feature = "ui-shell")]
    {
        let tw = send_http(port, "GET", "/_fw/tailwind.css", &[], "").await;
        assert_eq!(tw.status, 200);
        assert_eq!(tw.header("cache-control"), Some("public, max-age=86400"));
        assert!(tw.body_str().contains(".p-0{padding:0}"));

        let css = send_http(port, "GET", "/_fw/console.css", &[], "").await;
        assert_eq!(css.status, 200);
        assert!(css.body_str().contains("#console-navbar"));
        assert!(!css.body_str().contains("#bastiq-navbar"));

        let js = send_http(port, "GET", "/_fw/console.js", &[], "").await;
        assert_eq!(js.status, 200);
        assert!(js.body_str().contains("window.consolePost"));

        let shell = send_http(port, "GET", "/shell", &[], "").await;
        assert_eq!(shell.status, 200);
        let shell_body = shell.body_str();
        assert!(shell_body.contains("nav-theme-light"));
        assert!(shell_body.contains("color: #0f172a;"));
        assert!(shell_body.contains("ops@example.com"));

        // Regression C1: 2FA login page has data-* attributes and valid JS (no &#34; in <script>)
        let login = send_http(port, "GET", "/login-2fa", &[], "").await;
        assert_eq!(login.status, 200);
        let login_body = login.body_str();
        assert!(login_body.contains("data-verify-url=\"/api/auth/2fa-verify\""));
        assert!(!login_body.contains("&#34;/api/auth/2fa-verify"));

        let disc = send_http(port, "GET", "/disconnected", &[], "").await;
        assert_eq!(disc.status, 200);
        assert!(disc.body_str().contains("data-retry-endpoint=\"/api/retry\""));

        let err = send_http(port, "GET", "/err-404", &[], "").await;
        assert_eq!(err.status, 404);
        assert!(err.body_str().contains("HTTP 404"));
    }

    // 7. Regression H9: Self-hosted DaisyUI gzip & gzip;q=0 negotiation
    #[cfg(feature = "self-hosted-daisyui")]
    {
        let gz = send_http(port, "GET", "/_fw/daisyui.min.css", &[("Accept-Encoding", "br, gzip")], "").await;
        assert_eq!(gz.status, 200);
        assert_eq!(gz.header("content-encoding"), Some("gzip"));
        assert_eq!(gz.header("vary"), Some("Accept-Encoding"));
        assert_eq!(&gz.body[..2], &[0x1f, 0x8b], "must be valid gzip stream");

        let no_gz = send_http(port, "GET", "/_fw/daisyui.min.css", &[("Accept-Encoding", "gzip;q=0, identity;q=1")], "").await;
        assert_eq!(no_gz.status, 200);
        assert_eq!(no_gz.header("content-encoding"), None, "gzip;q=0 must NOT receive gzipped bytes");
        assert!(no_gz.body_str().contains(".btn"));
    }

    // 8. Optional Datastar bundle + CSP auto-selection (H2)
    #[cfg(feature = "datastar")]
    {
        let ds = send_http(port, "GET", "/_fw/datastar.js", &[("Accept-Encoding", "gzip")], "").await;
        assert_eq!(ds.status, 200);
        assert_eq!(ds.header("content-encoding"), Some("gzip"));
        assert_eq!(&ds.body[..2], &[0x1f, 0x8b]);
        assert!(res.header("content-security-policy").unwrap().contains("'unsafe-eval'"));
    }

    handle.abort();
}
