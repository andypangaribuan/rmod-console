/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Canonical human-readable duration parser (`<N><s|m|h|d>`, e.g. `0s`, `30s`, `1m`, `3h`, `7d`).

use rmod::chrono::TimeDelta;
use std::time::Duration;

fn parse_duration_parts(raw: &str) -> Result<(u64, char, Duration), String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || !trimmed.is_ascii() {
        return Err(format!("invalid duration '{}': expected ASCII format <N><s|m|h|d>", raw));
    }
    let (num_part, unit_part) = trimmed.split_at(trimmed.len() - 1);
    if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid duration '{}': numeric prefix must contain digits only", raw));
    }
    let value: u64 = num_part.parse().map_err(|_| format!("invalid duration '{}': overflow", raw))?;
    let (unit, mult): (char, u64) = match unit_part {
        "s" | "S" => ('s', 1),
        "m" | "M" => ('m', 60),
        "h" | "H" => ('h', 3_600),
        "d" | "D" => ('d', 86_400),
        _ => return Err(format!("invalid duration '{}': unsupported unit '{}' (use s, m, h, or d)", raw, unit_part)),
    };
    let secs = value.checked_mul(mult).ok_or_else(|| format!("invalid duration '{}': overflow", raw))?;
    Ok((value, unit, Duration::from_secs(secs)))
}

/// Parses canonical duration strings (`<N><s|m|h|d>`).
pub fn parse_duration(raw: &str) -> Result<Duration, String> {
    parse_duration_parts(raw).map(|(_, _, dur)| dur)
}

/// Validates that `raw` parses as `<N><s|m|h|d>` within `[min_secs, max_secs]` and returns the
/// canonical lowercase representation with leading zeros stripped (e.g. `"0003H"` -> `"3h"`).
pub fn validate_duration_range(raw: &str, min_secs: u64, max_secs: u64) -> Result<String, String> {
    let (value, unit, dur) = parse_duration_parts(raw)?;
    let secs = dur.as_secs();
    if secs < min_secs || secs > max_secs {
        return Err(format!("duration '{}' must be between {}s and {}s", raw.trim(), min_secs, max_secs));
    }
    Ok(format!("{}{}", value, unit))
}

/// Parses `raw` and clamps the result to `[min, max]` (safely swapping bounds if `min > max`).
pub fn parse_duration_clamped(raw: &str, min: Duration, max: Duration, fallback: Duration) -> Duration {
    let (lo, hi) = if min <= max { (min, max) } else { (max, min) };
    match parse_duration(raw) {
        Ok(d) => d.clamp(lo, hi),
        Err(_) => fallback.clamp(lo, hi),
    }
}

/// Converts a `std::time::Duration` to a `chrono::TimeDelta`, saturating to `TimeDelta::MAX` on overflow.
pub fn to_time_delta(duration: Duration) -> TimeDelta {
    TimeDelta::from_std(duration).unwrap_or(TimeDelta::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_canonical_durations_leading_zeros_and_edge_cases() {
        assert_eq!(validate_duration_range("3h", 60, 30 * 86_400).unwrap(), "3h");
        assert_eq!(validate_duration_range("0003H", 60, 30 * 86_400).unwrap(), "3h");
        assert_eq!(validate_duration_range("00s", 0, 60).unwrap(), "0s");
        assert!(validate_duration_range("30s", 60, 3_600).is_err());
        assert!(validate_duration_range("bad", 0, 3_600).is_err());
        assert!(validate_duration_range("1é", 0, 3_600).is_err());

        // Swapped bounds must not panic
        assert_eq!(
            parse_duration_clamped("10m", Duration::from_secs(300), Duration::from_secs(60), Duration::from_secs(120)),
            Duration::from_secs(300)
        );
        // Overflowing duration saturates to TimeDelta::MAX
        assert_eq!(to_time_delta(Duration::from_secs(u64::MAX)), TimeDelta::MAX);
    }
}
