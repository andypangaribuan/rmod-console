/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Input validation, SSRF protection, canonical duration parsing, CSV formula escaping,
//! and Open Redirect guards shared across web consoles.

pub mod csv;
pub mod duration;
pub mod redirect;
pub mod ssrf;
pub mod validate;
