/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! CSV cell escaping with spreadsheet formula-injection neutralization.

/// Escapes a CSV cell and neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`).
pub fn csv_escape_safe(raw: &str) -> String {
    let mut s = raw.to_string();
    if let Some(first) = s.chars().next()
        && matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r')
    {
        s.insert(0, '\'');
    }
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutralizes_formula_injection_and_quotes_commas() {
        assert_eq!(csv_escape_safe("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
        assert_eq!(csv_escape_safe("+SUM(A1:A2)"), "'+SUM(A1:A2)");
        assert_eq!(csv_escape_safe("-2+3"), "'-2+3");
        assert_eq!(csv_escape_safe("@evil"), "'@evil");
        assert_eq!(csv_escape_safe("hello, \"world\""), "\"hello, \"\"world\"\"\"");
    }
}
