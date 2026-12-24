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

use rmod::http::askama;

/// Safely serializes any `Serialize` value into a JS-embeddable literal inside HTML event attributes
/// or `<script>` blocks, neutralizing `<`, `>`, `&`, `'`, and JS line terminators (U+2028/U+2029).
#[askama::filter_fn]
pub fn js<T: rmod::Serialize>(val: T, _env: &dyn askama::Values) -> askama::Result<String> {
    let raw = rmod::json::to_string(&val).unwrap_or_else(|_| "\"\"".to_string());
    Ok(raw
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\'', "\\u0027")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_and_script_breakout_sequences() {
        let escaped = js::default().execute("</script><img src='x'&>", askama::NO_VALUES).unwrap();
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('\''));
        assert!(!escaped.contains('&'));
        assert!(escaped.contains("\\u003c/script\\u003e"));
    }
}
