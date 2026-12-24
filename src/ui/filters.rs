/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Reusable Askama template filters for Console HTML templates.
//!
//! - Use `|js` **only** inside HTML event attributes (`onclick='fn({{ val|js }})'`) where Askama
//!   HTML-escapes `"` to `&#34;` and the browser decodes attributes before running JavaScript.
//! - Use `|js_script` inside raw `<script>` elements where browsers do **not** decode HTML entities.

use rmod::http::askama;

fn encode_js_literal<T: rmod::Serialize>(val: T) -> String {
    let raw = rmod::json::to_string(&val).unwrap_or_else(|_| "\"\"".to_string());
    raw.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\'', "\\u0027")
        .replace('/', "\\/")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Safely serializes any `Serialize` value into a JS literal for **HTML event attributes**
/// (e.g. `onclick='editRow({{ row.uid|js }})'`).
///
/// Returns `String` so Askama HTML-escapes JSON `"` delimiters into `&#34;`, preventing attribute
/// breakout inside both single-quoted and double-quoted HTML attributes.
///
/// **Do NOT use `|js` inside `<script>` tags** — browsers do not decode `&#34;` inside `<script>`.
/// Use [`js_script`] or HTML `data-*` attributes instead.
#[askama::filter_fn]
pub fn js<T: rmod::Serialize>(val: T, _env: &dyn askama::Values) -> askama::Result<String> {
    Ok(encode_js_literal(val))
}

/// Safely serializes any `Serialize` value into a raw JS literal for **`<script>` blocks**
/// (e.g. `const endpoint = {{ url|js_script }};`).
///
/// Returns `askama::filters::Safe<String>` so JSON `"` quotes are preserved verbatim while
/// `<`, `>`, `&`, `'`, `/`, U+2028, and U+2029 are Unicode/backslash-escaped against `</script>` breakout.
///
/// **Do NOT use `|js_script` inside double-quoted HTML attributes** (`onclick="fn({{ x|js_script }})"`).
#[askama::filter_fn]
pub fn js_script<T: rmod::Serialize>(val: T, _env: &dyn askama::Values) -> askama::Result<askama::filters::Safe<String>> {
    Ok(askama::filters::Safe(encode_js_literal(val)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmod::http::askama::Template;

    mod filters {
        pub use crate::ui::filters::{js, js_script};
    }

    #[derive(Template)]
    #[template(
        source = "<button onclick='go({{ payload|js }})'></button><script>var v = {{ payload|js_script }};</script>",
        ext = "html",
        askama = askama
    )]
    struct DualContextTpl<'a> {
        payload: &'a str,
    }

    #[test]
    fn escapes_both_html_attribute_and_raw_script_contexts_safely() {
        let evil = "</script><img src='x'\"&>";
        let rendered = DualContextTpl { payload: evil }.render().unwrap();

        // Attribute context must HTML-escape JSON quotes as &#34; (no raw " breaking out of attributes)
        let attr_part = rendered.split("<script>").next().unwrap();
        assert!(attr_part.contains("&#34;"));
        assert!(!attr_part.contains("</script>"));

        // Raw <script> context must emit real JS string quotes (NOT &#34;) and neutralize </script>
        let script_part = rendered.split("<script>").nth(1).unwrap();
        assert!(script_part.starts_with("var v = \"\\u003c\\/script\\u003e"));
        assert!(!script_part.contains("&#34;"));
        assert!(!script_part.contains("</script><img"));
    }
}
