/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Console UI/UX primitives: Askama `|js` / `|js_script` filters, inline SVG icons,
//! compositional SSR Console Shell (`render_shell`, `render_bare`), and built-in Console pages.

pub mod filters;
pub mod icons;
pub mod pages;
pub mod shell;

pub use pages::{DisconnectedPage, ErrorPage, LoginPage, render_disconnected_page, render_error_page, render_login_page};
pub use shell::{BareContext, BrandConfig, NavItem, NavbarOperator, ShellContext, render_bare, render_shell};
