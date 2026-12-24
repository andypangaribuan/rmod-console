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

/// Parses canonical duration strings (`<N><s|m|h|d>`).
pub fn parse_duration(raw: &str) -> Result<Duration, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || !trimmed.is_ascii() {
        return Err(format!("invalid duration '{}': expected ASCII format <N><s|m|h|d>", raw));
    }
    let (num_part, unit_part) = trimmed.split_at(trimmed.len() - 1);
    if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid duration '{}': numeric prefix must contain digits only", raw));
    }
    let value: u64 = num_part.parse().map_err(|_| format!("invalid duration '{}': overflow", raw))?;
    let mult: u64 = match unit_part {
        "s" | "S" => 1,
        "m" | "M" => 60,
        "h" | "H" => 3_600,
        "d" | "D" => 86_400,
        _ => return Err(format!("invalid duration '{}': unsupported unit '{}' (use s, m, h, or d)", raw, unit_part)),
    };
    let secs = value.checked_mul(mult).ok_or_else(|| format!("invalid duration '{}': overflow", raw))?;
    Ok(Duration::from_secs(secs))
}

pub fn validate_duration_range(raw: &str, min_secs: u64, max_secs: u64) -> Result<String, String> {
    let dur = parse_duration(raw)?;
    let secs = dur.as_secs();
    if secs < min_secs || secs > max_secs {
        return Err(format!("duration '{}' must be between {}s and {}s", raw.trim(), min_secs, max_secs));
    }
    Ok(raw.trim().to_ascii_lowercase())
}

pub fn parse_duration_clamped(raw: &str, min: Duration, max: Duration, fallback: Duration) -> Duration {
    match parse_duration(raw) {
        Ok(d) => d.clamp(min, max),
        Err(_) => fallback.clamp(min, max),
    }
}

pub fn to_time_delta(duration: Duration) -> TimeDelta {
    TimeDelta::from_std(duration).unwrap_or_else(|_| TimeDelta::days(7))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_canonical_durations_and_multibyte_safety() {
        assert_eq!(validate_duration_range("3h", 60, 30 * 86_400).unwrap(), "3h");
        assert_eq!(validate_duration_range("0s", 0, 60).unwrap(), "0s");
        assert!(validate_duration_range("30s", 60, 3_600).is_err());
        assert!(validate_duration_range("bad", 0, 3_600).is_err());
        assert!(validate_duration_range("1é", 0, 3_600).is_err());
    }
}
