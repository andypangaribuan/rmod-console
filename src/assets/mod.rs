/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Embedded Console framework CSS/JS assets served under `/_fw/*`.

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

/// Mounts `/_fw/tailwind.css`, `/_fw/console.css`, and `/_fw/console.js` onto an `rmod::fuse::Fuse` router.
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
}
