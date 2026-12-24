/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! **`rmod-console`** — Shared Rust 2024 web console framework built on top of `rmod`.
//!
//! Provides hardened middleware (`security_headers`, `csrf`, `rate_limit`),
//! authentication helpers (`cookie`, `vault`, `otp`, `oauth_google`, `mattermost`),
//! input/SSRF/CSV/duration guards, and (with feature `ui-shell`) embedded console CSS/JS
//! assets plus the compositional Askama SSR Console UI shell.

extern crate rmod as axum;
extern crate rmod as chrono;
extern crate rmod as serde;
extern crate rmod as tokio;

#[cfg(feature = "ui-shell")]
pub mod assets;
pub mod auth;
pub mod guard;
pub mod middleware;
#[cfg(feature = "ui-shell")]
pub mod ui;

/// Package version baked in at compile time (useful for asset cache-busting `?v=...`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
