//! Minimal, dependency-free UTC timestamp formatting.
//!
//! LayerTrace only needs two textual forms of "now": RFC 3339 for reports and a
//! compact form for case identifiers. Implementing the civil-date conversion
//! directly keeps an unmaintained date dependency out of a security tool.

use std::time::{SystemTime, UNIX_EPOCH};

/// A UTC civil timestamp derived from the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcTimestamp {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

impl UtcTimestamp {
    /// Current wall-clock time in UTC.
    pub fn now() -> Self {
        Self::from_unix_seconds(unix_now())
    }

    /// Convert Unix seconds (UTC) to a civil timestamp.
    pub fn from_unix_seconds(seconds: i64) -> Self {
        let days = seconds.div_euclid(86_400);
        let remainder = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: (remainder / 3600) as u32,
            minute: ((remainder % 3600) / 60) as u32,
            second: (remainder % 60) as u32,
        }
    }

    /// Seconds since the Unix epoch for this timestamp.
    pub fn unix_seconds(self) -> i64 {
        days_from_civil(self.year, self.month, self.day) * 86_400
            + self.hour as i64 * 3600
            + self.minute as i64 * 60
            + self.second as i64
    }

    /// `YYYY-MM-DDTHH:MM:SSZ`
    pub fn rfc3339(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// `YYYYMMDDTHHMMSSZ` (safe in file and case identifiers).
    pub fn compact(self) -> String {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// Current Unix time in seconds. A clock before 1970 is clamped to 0.
pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

/// Civil date to days since 1970-01-01 (inverse of [`civil_from_days`]).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64; // [0, 11]
    let doy = (153 * mp + 2) / 5 + day as u64 - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe as i64 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_and_known_dates() {
        assert_eq!(
            UtcTimestamp::from_unix_seconds(0).rfc3339(),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            UtcTimestamp::from_unix_seconds(951_782_400).rfc3339(),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            UtcTimestamp::from_unix_seconds(1_700_000_000).rfc3339(),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(
            UtcTimestamp::from_unix_seconds(-1).rfc3339(),
            "1969-12-31T23:59:59Z"
        );
    }

    #[test]
    fn compact_form() {
        assert_eq!(
            UtcTimestamp::from_unix_seconds(1_767_225_600).compact(),
            "20260101T000000Z"
        );
    }

    #[test]
    fn roundtrips_over_many_seconds() {
        let mut seconds = 0i64;
        while seconds < 4_102_444_800 {
            // through year 2100
            let stamp = UtcTimestamp::from_unix_seconds(seconds);
            assert_eq!(stamp.unix_seconds(), seconds, "at {seconds}");
            seconds += 86_399;
        }
    }

    #[test]
    fn leap_years() {
        assert_eq!(
            UtcTimestamp::from_unix_seconds(1_709_164_800).rfc3339(),
            "2024-02-29T00:00:00Z"
        );
        let stamp = UtcTimestamp {
            year: 2026,
            month: 12,
            day: 14,
            hour: 17,
            minute: 32,
            second: 27,
        };
        assert_eq!(UtcTimestamp::from_unix_seconds(stamp.unix_seconds()), stamp);
    }
}
