/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Reusable Console HTTP middlewares: response security headers, Same-Origin CSRF, and rate limiting.

pub mod csrf;
pub mod rate_limit;
pub mod security_headers;
