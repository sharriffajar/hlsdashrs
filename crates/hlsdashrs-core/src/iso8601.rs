//! ISO-8601 duration parser and formatter for DASH MPD timestamps.
//!
//! Supports forms such as `PT1H2M3.5S`, `P0DT0H0M10S`, `P1Y2M3DT4H5M6.25S`.
//! Years are approximated as 365 days and months as 30 days when present.
//! Negative durations, NaN/infinite results, and malformed tokens are rejected.

use crate::error::{Error, ErrorKind, Result};

/// Parses an ISO-8601 duration string into seconds (`f64`).
///
/// Rejects empty strings, leading `-`, unknown designators, duplicate
/// designators within the date or time section, or non-finite results.
pub fn parse_iso8601_duration(input: &str) -> Result<f64> {
    let s = input.trim();
    if s.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidValue,
            "empty ISO-8601 duration",
        ));
    }
    if s.len() > 128 {
        return Err(Error::new(
            ErrorKind::LimitExceeded,
            "ISO-8601 duration exceeds 128 bytes",
        ));
    }

    let bytes = s.as_bytes();
    if bytes[0] != b'P' {
        return Err(Error::new(
            ErrorKind::InvalidValue,
            format!("ISO-8601 duration must start with 'P': {s}"),
        ));
    }

    let mut i = 1usize;
    let mut in_time = false;
    let mut saw_any = false;
    let mut seconds = 0.0f64;

    let mut seen_y = false;
    let mut seen_mo = false;
    let mut seen_w = false;
    let mut seen_d = false;
    let mut seen_h = false;
    let mut seen_mi = false;
    let mut seen_s = false;

    while i < bytes.len() {
        if bytes[i] == b'T' {
            if in_time {
                return Err(Error::new(
                    ErrorKind::InvalidValue,
                    format!("duplicate 'T' in ISO-8601 duration: {s}"),
                ));
            }
            in_time = true;
            i += 1;
            if i >= bytes.len() {
                return Err(Error::new(
                    ErrorKind::InvalidValue,
                    format!("trailing 'T' with no time fields: {s}"),
                ));
            }
            continue;
        }

        let num_start = i;
        let mut saw_dot = false;
        let mut digits = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() {
                digits += 1;
                i += 1;
            } else if (b == b'.' || b == b',') && !saw_dot {
                saw_dot = true;
                i += 1;
            } else {
                break;
            }
        }

        if digits == 0 || i >= bytes.len() {
            return Err(Error::new(
                ErrorKind::InvalidValue,
                format!("malformed component in ISO-8601 duration: {s}"),
            ));
        }

        let num_str = &s[num_start..i];
        let val: f64 = if num_str.contains(',') {
            num_str.replace(',', ".").parse::<f64>()
        } else {
            num_str.parse::<f64>()
        }
        .map_err(|_| {
            Error::new(
                ErrorKind::InvalidValue,
                format!("invalid number '{num_str}' in ISO-8601 duration: {s}"),
            )
        })?;

        if !val.is_finite() || val < 0.0 {
            return Err(Error::new(
                ErrorKind::InvalidValue,
                format!("non-finite or negative value in ISO-8601 duration: {s}"),
            ));
        }

        let unit = bytes[i];
        i += 1;
        saw_any = true;

        match (in_time, unit) {
            (false, b'Y') if !seen_y => {
                seen_y = true;
                seconds += val * 365.0 * 86_400.0;
            }
            (false, b'M') if !seen_mo => {
                seen_mo = true;
                seconds += val * 30.0 * 86_400.0;
            }
            (false, b'W') if !seen_w => {
                seen_w = true;
                seconds += val * 7.0 * 86_400.0;
            }
            (false, b'D') if !seen_d => {
                seen_d = true;
                seconds += val * 86_400.0;
            }
            (true, b'H') if !seen_h => {
                seen_h = true;
                seconds += val * 3_600.0;
            }
            (true, b'M') if !seen_mi => {
                seen_mi = true;
                seconds += val * 60.0;
            }
            (true, b'S') if !seen_s => {
                seen_s = true;
                seconds += val;
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidValue,
                    format!(
                        "invalid or duplicate unit '{}' in ISO-8601 duration: {s}",
                        unit as char
                    ),
                ));
            }
        }

        if !seconds.is_finite() || seconds > 1.0e15 {
            return Err(Error::new(
                ErrorKind::InvalidValue,
                format!("ISO-8601 duration overflow: {s}"),
            ));
        }
    }

    if !saw_any {
        return Err(Error::new(
            ErrorKind::InvalidValue,
            format!("ISO-8601 duration contains no components: {s}"),
        ));
    }

    Ok(seconds)
}

/// Formats a non-negative duration in seconds as an ISO-8601 string (e.g. `PT1H2M3.5S`).
pub fn format_iso8601_duration(seconds: f64) -> String {
    if !seconds.is_finite() || seconds <= 0.0 {
        return "PT0S".to_string();
    }
    let total_ms = (seconds * 1000.0).round() as u64;
    let hours = total_ms / 3_600_000;
    let rem_after_h = total_ms % 3_600_000;
    let minutes = rem_after_h / 60_000;
    let rem_after_m = rem_after_h % 60_000;
    let whole_secs = rem_after_m / 1000;
    let millis = rem_after_m % 1000;

    let mut out = String::from("PT");
    if hours > 0 {
        out.push_str(&hours.to_string());
        out.push('H');
    }
    if minutes > 0 {
        out.push_str(&minutes.to_string());
        out.push('M');
    }
    if whole_secs > 0 || millis > 0 || (hours == 0 && minutes == 0) {
        out.push_str(&whole_secs.to_string());
        if millis > 0 {
            let frac = format!("{millis:03}");
            let trimmed = frac.trim_end_matches('0');
            out.push('.');
            out.push_str(trimmed);
        }
        out.push('S');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_durations() {
        assert!((parse_iso8601_duration("PT0S").unwrap() - 0.0).abs() < 1e-9);
        assert!((parse_iso8601_duration("PT1H2M3.5S").unwrap() - 3723.5).abs() < 1e-9);
        assert!((parse_iso8601_duration("P0DT0H0M10.250S").unwrap() - 10.25).abs() < 1e-9);
        assert!((parse_iso8601_duration("P1DT2H").unwrap() - 93_600.0).abs() < 1e-9);
        assert!((parse_iso8601_duration("PT5M").unwrap() - 300.0).abs() < 1e-9);
        assert!((parse_iso8601_duration("PT2,5S").unwrap() - 2.5).abs() < 1e-9);
        assert!((parse_iso8601_duration("P1DT2H3M4.567S").unwrap() - 93_784.567).abs() < 1e-6);
    }

    #[test]
    fn rejects_invalid_durations() {
        for bad in [
            "",
            "10S",
            "P",
            "PT",
            "-PT5S",
            "PT5S5S",
            "PTT5S",
            "P5H",
            "PT5D",
            "PT5X",
            "PT9999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999S",
        ] {
            assert!(parse_iso8601_duration(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn formats_durations() {
        assert_eq!(format_iso8601_duration(0.0), "PT0S");
        assert_eq!(format_iso8601_duration(-1.0), "PT0S");
        assert_eq!(format_iso8601_duration(3723.5), "PT1H2M3.5S");
        assert_eq!(format_iso8601_duration(60.0), "PT1M");
        assert_eq!(format_iso8601_duration(12.34), "PT12.34S");
    }
}
