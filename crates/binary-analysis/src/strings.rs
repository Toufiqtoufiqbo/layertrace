//! ASCII and UTF-16LE string extraction with exact counts and bounded storage.

use layertrace_core::AnalysisLimits;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Encoding of an extracted string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

/// One stored string with its file offset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedString {
    pub offset: u64,
    pub encoding: StringEncoding,
    pub value: String,
}

/// Result of a string scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StringsReport {
    /// Exact number of ASCII runs (even when storage is truncated).
    pub ascii_count: u64,
    /// Exact number of UTF-16LE runs.
    pub utf16le_count: u64,
    /// Stored strings, capped by `max_strings_per_artifact`.
    pub stored: Vec<ExtractedString>,
    /// True when at least one string was dropped because of the cap.
    pub truncated: bool,
    /// Exact counts of classified string categories.
    pub categories: BTreeMap<String, u64>,
}

const MIN_STRING_LEN: usize = 4;

/// Extract ASCII and UTF-16LE strings.
///
/// Counts and category tallies cover every run; only storage is capped.
pub fn extract_strings(bytes: &[u8], limits: &AnalysisLimits) -> StringsReport {
    let cap = limits.max_strings_per_artifact as usize;
    let max_len = limits.max_string_length as usize;
    let mut report = StringsReport::default();

    let mut index = 0usize;
    while index < bytes.len() {
        if is_printable_ascii(bytes[index]) {
            let start = index;
            while index < bytes.len() && is_printable_ascii(bytes[index]) {
                index += 1;
            }
            if index - start >= MIN_STRING_LEN {
                record_ascii(&mut report, start, &bytes[start..index], cap, max_len);
            }
        } else {
            index += 1;
        }
    }

    let mut index = 0usize;
    while index + 1 < bytes.len() {
        if bytes[index + 1] == 0 && is_printable_wide(bytes[index]) {
            let start = index;
            let mut units = Vec::new();
            while index + 1 < bytes.len()
                && bytes[index + 1] == 0
                && is_printable_wide(bytes[index])
            {
                if units.len() < max_len {
                    units.push(bytes[index] as u32);
                }
                index += 2;
            }
            if units.len() >= MIN_STRING_LEN {
                record_utf16(&mut report, start, &units, cap);
            }
        } else {
            index += 1;
        }
    }

    report
}

fn is_printable_ascii(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7E | b'\t')
}

fn is_printable_wide(byte: u8) -> bool {
    (0x20..=0xFF).contains(&byte) && byte != 0x7F
}

fn record_ascii(report: &mut StringsReport, offset: usize, raw: &[u8], cap: usize, max_len: usize) {
    report.ascii_count += 1;
    let truncated = &raw[..raw.len().min(max_len)];
    let value: String = truncated.iter().map(|byte| *byte as char).collect();
    classify(&mut report.categories, &value);
    store(report, offset, StringEncoding::Ascii, value, cap);
}

fn record_utf16(report: &mut StringsReport, offset: usize, units: &[u32], cap: usize) {
    report.utf16le_count += 1;
    let value: String = units
        .iter()
        .filter_map(|unit| char::from_u32(*unit))
        .collect();
    classify(&mut report.categories, &value);
    store(report, offset, StringEncoding::Utf16Le, value, cap);
}

fn store(
    report: &mut StringsReport,
    offset: usize,
    encoding: StringEncoding,
    value: String,
    cap: usize,
) {
    if report.stored.len() < cap {
        report.stored.push(ExtractedString {
            offset: offset as u64,
            encoding,
            value,
        });
    } else {
        report.truncated = true;
    }
}

/// Coarse, intentionally over-inclusive indicator categories. A category
/// match is a lead, not a conclusion.
fn classify(categories: &mut BTreeMap<String, u64>, value: &str) {
    let lower = value.to_lowercase();
    let mut bump = |name: &str| {
        *categories.entry(name.to_string()).or_insert(0) += 1;
    };

    if lower.contains("http://") || lower.contains("https://") || lower.contains("ftp://") {
        bump("URL");
    }
    if contains_ipv4(&lower) {
        bump("IP_ADDRESS");
    }
    if looks_like_email(&lower) {
        bump("EMAIL");
    }
    if lower.contains(":\\") || lower.starts_with("\\\\") || lower.contains("\\windows\\") {
        bump("WINDOWS_PATH");
    }
    if lower.contains(".dll") {
        bump("DLL_REFERENCE");
    }
    if lower.contains(".exe") {
        bump("EXECUTABLE_REFERENCE");
    }
    if lower.contains("hkey_") || lower.contains("\\software\\") {
        bump("REGISTRY_KEY");
    }
    if contains_any(
        &lower,
        &[
            "powershell",
            "cmd.exe",
            "wscript",
            "cscript",
            "rundll32",
            "mshta",
            "regsvr32",
        ],
    ) {
        bump("COMMAND_INTERPRETER");
    }
    if contains_any(
        &lower,
        &[
            "virtualalloc",
            "writeprocessmemory",
            "createremotethread",
            "loadlibrary",
            "getprocaddress",
            "ntcreatethreadex",
            "queueuserapc",
            "setthreadcontext",
        ],
    ) {
        bump("PROCESS_INJECTION_API");
    }
    if contains_any(
        &lower,
        &[
            "cryptencrypt",
            "cryptdecrypt",
            "bcrypt",
            "cryptgenkey",
            "cryptderivekey",
        ],
    ) {
        bump("CRYPTO_API");
    }
    if contains_any(
        &lower,
        &[
            "wsastartup",
            "winhttp",
            "internetopen",
            "urldownloadtofile",
            "socket",
        ],
    ) {
        bump("NETWORK_API");
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn looks_like_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.contains(' ')
}

fn contains_ipv4(value: &str) -> bool {
    let mut token = String::new();
    for ch in value.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_digit() || ch == '.' {
            token.push(ch);
        } else {
            if is_ipv4_token(&token) {
                return true;
            }
            token.clear();
        }
    }
    false
}

fn is_ipv4_token(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.chars().all(|ch| ch.is_ascii_digit())
                && part.parse::<u16>().is_ok_and(|value| value <= 255)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> AnalysisLimits {
        AnalysisLimits::default()
    }

    #[test]
    fn extracts_ascii_strings() {
        let report = extract_strings(b"\x00hello world\x00ab\x00tests\x00", &limits());
        assert_eq!(report.ascii_count, 2);
        let values: Vec<&str> = report.stored.iter().map(|s| s.value.as_str()).collect();
        assert_eq!(values, ["hello world", "tests"]);
        assert_eq!(report.stored[0].offset, 1);
        assert_eq!(report.stored[0].encoding, StringEncoding::Ascii);
    }

    #[test]
    fn extracts_utf16le_strings() {
        let data: Vec<u8> = "secret command"
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        let report = extract_strings(&data, &limits());
        assert_eq!(report.utf16le_count, 1);
        assert_eq!(report.stored[0].value, "secret command");
        assert_eq!(report.stored[0].encoding, StringEncoding::Utf16Le);
    }

    #[test]
    fn ignores_short_runs() {
        let report = extract_strings(b"abc\x00xy\x00", &limits());
        assert_eq!(report.ascii_count, 0);
        assert!(report.stored.is_empty());
    }

    #[test]
    fn storage_is_capped_but_counts_are_exact() {
        let limits = AnalysisLimits {
            max_strings_per_artifact: 1,
            ..AnalysisLimits::default()
        };
        let report = extract_strings(b"first\x00second\x00third\x00", &limits);
        assert_eq!(report.ascii_count, 3);
        assert_eq!(report.stored.len(), 1);
        assert!(report.truncated);
    }

    #[test]
    fn categorizes_indicators() {
        let data = b"http://evil.example/x\x00C:\\Windows\\a.dll\x00powershell -enc AAAA\x00";
        let report = extract_strings(data, &limits());
        assert!(report.categories.contains_key("URL"));
        assert!(report.categories.contains_key("WINDOWS_PATH"));
        assert!(report.categories.contains_key("DLL_REFERENCE"));
        assert!(report.categories.contains_key("COMMAND_INTERPRETER"));
    }

    #[test]
    fn ipv4_detection_is_token_based() {
        assert!(contains_ipv4("connect 192.168.1.10:443"));
        assert!(!contains_ipv4("version 1.2.3"));
        assert!(!contains_ipv4("999.1.1.1"));
        assert!(!contains_ipv4("1.2.3.4.5"));
    }

    #[test]
    fn handles_binary_garbage() {
        let data: Vec<u8> = (0..=255u8).cycle().take(10_000).collect();
        let report = extract_strings(&data, &limits());
        assert!(report.stored.len() as u64 <= limits().max_strings_per_artifact);
    }
}
