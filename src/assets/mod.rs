/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Embedded Console framework CSS & JS assets served under `/_fw/*` (with RFC 9110 `Accept-Encoding: gzip`
//! quality-value negotiation and one-time cached decompression for vendored DaisyUI and Datastar bundles).

#[cfg(any(feature = "self-hosted-daisyui", feature = "datastar"))]
use rmod::{
    axum::{body::Bytes, http::HeaderMap},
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
#[cfg(any(feature = "self-hosted-daisyui", feature = "datastar"))]
use std::sync::OnceLock;

pub const TAILWIND_CSS: &str = include_str!("../../res/css/tailwind.css");
pub const CONSOLE_CSS: &str = include_str!("../../res/css/console.css");
pub const CONSOLE_JS: &str = include_str!("../../res/js/console.js");

#[cfg(feature = "self-hosted-daisyui")]
pub const DAISYUI_CSS_GZ: &[u8] = include_bytes!("../../res/vendor/daisyui.min.css.gz");

#[cfg(feature = "datastar")]
pub const DATASTAR_JS_GZ: &[u8] = include_bytes!("../../res/vendor/datastar.js.gz");

#[cfg(feature = "self-hosted-daisyui")]
static DAISYUI_CSS_PLAIN: OnceLock<Result<Bytes, &'static str>> = OnceLock::new();

#[cfg(feature = "datastar")]
static DATASTAR_JS_PLAIN: OnceLock<Result<Bytes, &'static str>> = OnceLock::new();

#[cfg(any(feature = "self-hosted-daisyui", feature = "datastar"))]
fn encoding_quality(item: &str) -> Option<(&str, f32)> {
    let mut parts = item.split(';');
    let coding = parts.next()?.trim();
    if coding.is_empty() {
        return None;
    }
    let mut q: f32 = 1.0;
    for param in parts {
        if let Some((k, v)) = param.split_once('=')
            && k.trim().eq_ignore_ascii_case("q")
        {
            match v.trim().parse::<f32>() {
                Ok(parsed) if parsed.is_finite() && (0.0..=1.0).contains(&parsed) => q = parsed,
                _ => return None,
            }
        }
    }
    Some((coding, q))
}

/// RFC 9110 §12.5.3 compliant `Accept-Encoding` check for `gzip` / `x-gzip` (properly rejects `gzip;q=0`).
#[cfg(any(feature = "self-hosted-daisyui", feature = "datastar"))]
pub(crate) fn accepts_gzip(headers: &HeaderMap) -> bool {
    let mut gzip_q: Option<f32> = None;
    for hv in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(raw) = hv.to_str() else { continue };
        for item in raw.split(',') {
            let Some((coding, q)) = encoding_quality(item) else { continue };
            if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
                gzip_q = Some(match gzip_q {
                    Some(prev) => prev.max(q),
                    None => q,
                });
            }
        }
    }
    gzip_q.is_some_and(|q| q > 0.0)
}

#[cfg(any(feature = "self-hosted-daisyui", feature = "datastar"))]
fn decompress_once(cache: &OnceLock<Result<Bytes, &'static str>>, gz_bytes: &'static [u8]) -> Result<Bytes, &'static str> {
    cache
        .get_or_init(|| {
            use std::io::Read;
            let mut decoder = flate2::read::GzDecoder::new(gz_bytes);
            let mut plain = Vec::new();
            decoder.read_to_end(&mut plain).map_err(|_| "failed to decompress embedded gzip asset")?;
            Ok(Bytes::from(plain))
        })
        .clone()
}

#[cfg(any(feature = "self-hosted-daisyui", feature = "datastar"))]
fn serve_gzipped_asset(
    ctx: &mut FuseRContext,
    gz_bytes: &'static [u8],
    plain_cache: &OnceLock<Result<Bytes, &'static str>>,
    content_type: &'static str,
) -> FuseResult {
    let mut resp = if accepts_gzip(ctx.req.headers()) {
        let mut r = (StatusCode::OK, gz_bytes).into_response();
        r.headers_mut().insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        r
    } else {
        match decompress_once(plain_cache, gz_bytes) {
            Ok(plain) => (StatusCode::OK, plain).into_response(),
            Err(msg) => {
                let mut r = (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response();
                r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
                ctx.response = Some(r);
                return ctx.err(StatusCode::INTERNAL_SERVER_ERROR, msg);
            }
        }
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
    serve_gzipped_asset(ctx, DAISYUI_CSS_GZ, &DAISYUI_CSS_PLAIN, "text/css; charset=utf-8")
}

#[cfg(feature = "datastar")]
#[fuse_handler]
pub async fn datastar_js(ctx: &mut FuseRContext) -> FuseResult {
    serve_gzipped_asset(ctx, DATASTAR_JS_GZ, &DATASTAR_JS_PLAIN, "application/javascript; charset=utf-8")
}

/// Mounts `/_fw/tailwind.css`, `/_fw/console.css`, `/_fw/console.js`, plus
/// `/_fw/daisyui.min.css` (when `self-hosted-daisyui` is enabled) and `/_fw/datastar.js`
/// (when `datastar` is enabled) onto an `rmod::fuse::Fuse` router.
///
/// **Operational Note:** Add `"/_fw/"` to your `clog` `exclusion_routes` so `rmod` does not buffer
/// and ship static CSS/JS payloads to ClickHouse.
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
        #[cfg(feature = "self-hosted-daisyui")]
        {
            let plain = decompress_once(&DAISYUI_CSS_PLAIN, DAISYUI_CSS_GZ).unwrap();
            let text = std::str::from_utf8(&plain).unwrap();
            assert!(text.contains(".btn"));
            assert!(text.contains("data-theme"));
        }
        #[cfg(feature = "datastar")]
        {
            let plain = decompress_once(&DATASTAR_JS_PLAIN, DATASTAR_JS_GZ).unwrap();
            let text = std::str::from_utf8(&plain).unwrap();
            assert!(text.starts_with("// Datastar v1.0.5"));
            assert!(plain.len() > 10_000);
        }
    }

    #[test]
    fn accepts_gzip_respects_rfc9110_qvalues() {
        let mut h = HeaderMap::new();
        assert!(!accepts_gzip(&h));

        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("br, gzip, deflate"));
        assert!(accepts_gzip(&h));

        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip;q=0, identity;q=1"));
        assert!(!accepts_gzip(&h));

        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip; q=0.000"));
        assert!(!accepts_gzip(&h));

        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("x-gzip;q=0.5"));
        assert!(accepts_gzip(&h));
    }
}
