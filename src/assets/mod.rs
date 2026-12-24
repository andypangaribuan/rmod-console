/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Embedded Console framework CSS & JS assets served under `/_fw/*` (with zero-copy gzip negotiation
//! for vendored DaisyUI and optional Datastar bundles).

#[cfg(any(feature = "self-hosted-daisyui", feature = "datastar"))]
use rmod::{
    axum::http::HeaderMap,
    fuse::{FuseRContext, FuseResult},
};
use rmod::{
    axum::{
        http::{HeaderValue, StatusCode, header},
        response::IntoResponse,
    },
    fuse::{Fuse, FuseHandler},
    fuse_endpoints, fuse_handler,
};

pub const TAILWIND_CSS: &str = include_str!("../../res/css/tailwind.css");
pub const CONSOLE_CSS: &str = include_str!("../../res/css/console.css");
pub const CONSOLE_JS: &str = include_str!("../../res/js/console.js");

#[cfg(feature = "self-hosted-daisyui")]
pub const DAISYUI_CSS_GZ: &[u8] = include_bytes!("../../res/vendor/daisyui.min.css.gz");

#[cfg(feature = "datastar")]
pub const DATASTAR_JS_GZ: &[u8] = include_bytes!("../../res/vendor/datastar.js.gz");

#[cfg(any(feature = "self-hosted-daisyui", feature = "datastar"))]
fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|enc| enc.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("gzip")))
}

#[cfg(any(feature = "self-hosted-daisyui", feature = "datastar"))]
fn serve_gzipped_asset(ctx: &mut FuseRContext, gz_bytes: &'static [u8], content_type: &'static str) -> FuseResult {
    let mut resp = if accepts_gzip(ctx.req.headers()) {
        let mut r = (StatusCode::OK, gz_bytes).into_response();
        r.headers_mut().insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        r
    } else {
        use std::io::Read;
        let mut decoder = flate2::read::GzDecoder::new(gz_bytes);
        let mut plain = Vec::new();
        let _ = decoder.read_to_end(&mut plain);
        (StatusCode::OK, plain).into_response()
    };
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut().insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    ctx.response = Some(resp);
    ctx.ok(StatusCode::OK, ())
}

#[fuse_handler]
pub async fn tailwind_css(ctx: &mut FuseRContext) -> FuseResult {
    let mut resp = (StatusCode::OK, TAILWIND_CSS).into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/css; charset=utf-8"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    ctx.response = Some(resp);
    ctx.ok(StatusCode::OK, ())
}

#[fuse_handler]
pub async fn console_css(ctx: &mut FuseRContext) -> FuseResult {
    let mut resp = (StatusCode::OK, CONSOLE_CSS).into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/css; charset=utf-8"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    ctx.response = Some(resp);
    ctx.ok(StatusCode::OK, ())
}

#[fuse_handler]
pub async fn console_js(ctx: &mut FuseRContext) -> FuseResult {
    let mut resp = (StatusCode::OK, CONSOLE_JS).into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/javascript; charset=utf-8"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    ctx.response = Some(resp);
    ctx.ok(StatusCode::OK, ())
}

#[cfg(feature = "self-hosted-daisyui")]
#[fuse_handler]
pub async fn daisyui_css(ctx: &mut FuseRContext) -> FuseResult {
    serve_gzipped_asset(ctx, DAISYUI_CSS_GZ, "text/css; charset=utf-8")
}

#[cfg(feature = "datastar")]
#[fuse_handler]
pub async fn datastar_js(ctx: &mut FuseRContext) -> FuseResult {
    serve_gzipped_asset(ctx, DATASTAR_JS_GZ, "application/javascript; charset=utf-8")
}

/// Mounts `/_fw/tailwind.css`, `/_fw/console.css`, `/_fw/console.js`, plus
/// `/_fw/daisyui.min.css` (when `self-hosted-daisyui` is enabled) and `/_fw/datastar.js`
/// (when `datastar` is enabled) onto an `rmod::fuse::Fuse` router.
pub fn mount_framework_assets(fuse: &mut Fuse, defer: FuseHandler) {
    fuse.endpoints(
        defer,
        vec![],
        fuse_endpoints! {
            "GET: /_fw/tailwind.css" => tailwind_css,
            "GET: /_fw/console.css" => console_css,
            "GET: /_fw/console.js" => console_js,
        },
    );

    #[cfg(feature = "self-hosted-daisyui")]
    fuse.endpoints(
        defer,
        vec![],
        fuse_endpoints! {
            "GET: /_fw/daisyui.min.css" => daisyui_css,
        },
    );

    #[cfg(feature = "datastar")]
    fuse.endpoints(
        defer,
        vec![],
        fuse_endpoints! {
            "GET: /_fw/datastar.js" => datastar_js,
        },
    );
}

#[cfg(all(test, any(feature = "self-hosted-daisyui", feature = "datastar")))]
mod tests {
    use super::*;

    #[test]
    fn vendored_gzip_assets_decompress_cleanly() {
        use std::io::Read;
        #[cfg(feature = "self-hosted-daisyui")]
        {
            let mut dec = flate2::read::GzDecoder::new(DAISYUI_CSS_GZ);
            let mut out = String::new();
            dec.read_to_string(&mut out).unwrap();
            assert!(out.contains(".btn"));
            assert!(out.contains("data-theme"));
        }
        #[cfg(feature = "datastar")]
        {
            let mut dec = flate2::read::GzDecoder::new(DATASTAR_JS_GZ);
            let mut out = String::new();
            dec.read_to_string(&mut out).unwrap();
            assert!(out.len() > 10_000);
        }
    }
}
