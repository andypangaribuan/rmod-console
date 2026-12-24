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

/// Escapes a CSV cell and neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`, `|`,
/// leading whitespace/newlines followed by formula triggers, and `\t`, `\r`, `\n`).
pub fn csv_escape_safe(raw: &str) -> String {
    let mut s = raw.to_string();
    let starts_with_control = s.chars().next().is_some_and(|c| matches!(c, '\t' | '\r' | '\n'));
    let trimmed_starts_formula = s.trim_start().chars().next().is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '|'));
    if starts_with_control || trimmed_starts_formula {
        s.insert(0, '\'');
    }
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') || s.contains('\t') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutralizes_formula_injection_whitespace_bypasses_and_quotes_delimiters() {
        assert_eq!(csv_escape_safe("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
        assert_eq!(csv_escape_safe("+SUM(A1:A2)"), "'+SUM(A1:A2)");
        assert_eq!(csv_escape_safe("-2+3"), "'-2+3");
        assert_eq!(csv_escape_safe("@evil"), "'@evil");
        assert_eq!(csv_escape_safe("|cmd"), "'|cmd");
        assert_eq!(csv_escape_safe(" =SUM(A1)"), "' =SUM(A1)");
        assert_eq!(csv_escape_safe("\n=HYPERLINK(\"x\")"), "\"'\n=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_escape_safe("\t=1+1"), "\"'\t=1+1\"");
        assert_eq!(csv_escape_safe("hello, \"world\""), "\"hello, \"\"world\"\"\"");
        assert_eq!(csv_escape_safe("safe_value"), "safe_value");
    }
}
