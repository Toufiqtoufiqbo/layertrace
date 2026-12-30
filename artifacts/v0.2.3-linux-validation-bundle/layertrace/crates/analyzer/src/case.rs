use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use layertrace_core::{UtcTimestamp, sha256_hex};

use crate::error::AnalyzerError;
use crate::model::{CaseReport, REPORT_FILE};
/// Validate a case identifier before it is ever joined to a path.
///
/// Allowed: 1-64 characters from `[A-Za-z0-9._-]`, excluding `.` and `..`.
/// This rejects path separators, drive letters and traversal sequences.
pub fn validate_case_id(case_id: &str) -> Result<(), AnalyzerError> {
    let valid = !case_id.is_empty()
        && case_id.len() <= 64
        && case_id != "."
        && case_id != ".."
        && case_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(AnalyzerError::InvalidCaseId(case_id.to_string()))
    }
}

/// Deterministic-ish case identifier: UTC timestamp plus a path digest.
pub fn generate_case_id(input: &Path) -> String {
    let stamp = UtcTimestamp::now().compact();
    let digest = sha256_hex(input.to_string_lossy().as_bytes());
    format!("case-{stamp}-{}", &digest[..8])
}

/// Create a fresh case directory. Generated identifiers get a numeric suffix
/// on collision; an explicitly requested identifier must not already exist.
pub fn create_case_dir(
    cases_dir: &Path,
    base_id: &str,
    explicit: bool,
) -> Result<(String, PathBuf), AnalyzerError> {
    fs::create_dir_all(cases_dir)?;
    let mut candidate = base_id.to_string();
    let mut counter = 1u32;
    loop {
        validate_case_id(&candidate)?;
        let directory = cases_dir.join(&candidate);
        match fs::create_dir(&directory) {
            Ok(()) => return Ok((candidate, directory)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if explicit || counter >= 1000 {
                    return Err(AnalyzerError::CaseAlreadyExists(base_id.to_string()));
                }
                counter += 1;
                candidate = format!("{base_id}-{counter}");
            }
            Err(error) => return Err(AnalyzerError::Io(error)),
        }
    }
}

/// Resolve an existing case directory.
pub fn existing_case_dir(cases_dir: &Path, case_id: &str) -> Result<PathBuf, AnalyzerError> {
    validate_case_id(case_id)?;
    let directory = cases_dir.join(case_id);
    if !directory.is_dir() {
        return Err(AnalyzerError::CaseNotFound(case_id.to_string()));
    }
    Ok(directory)
}

/// Path of the timeout record for a case.
pub fn timeout_path(case_dir: &Path) -> PathBuf {
    case_dir.join(crate::model::TIMEOUT_FILE)
}

/// Path of the resource-limit failure record for a case.
pub fn failure_path(case_dir: &Path) -> PathBuf {
    case_dir.join(crate::model::FAILURE_FILE)
}

/// Read a timeout record if the case was terminated by the watchdog.
pub fn read_timeout(case_dir: &Path) -> Option<crate::model::TimeoutRecord> {
    let data = fs::read(timeout_path(case_dir)).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Read a resource-limit failure record if present.
pub fn read_failure(case_dir: &Path) -> Option<crate::model::FailureRecord> {
    let data = fs::read(failure_path(case_dir)).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Persist a timeout record (never a report).
pub fn write_timeout(
    case_dir: &Path,
    record: &crate::model::TimeoutRecord,
) -> Result<(), AnalyzerError> {
    layertrace_reporting::write_json_file(&timeout_path(case_dir), record)?;
    Ok(())
}

/// Persist a resource-limit failure record (never a report).
pub fn write_failure(
    case_dir: &Path,
    record: &crate::model::FailureRecord,
) -> Result<(), AnalyzerError> {
    layertrace_reporting::write_json_file(&failure_path(case_dir), record)?;
    Ok(())
}

/// Read and deserialize a stored case report.
///
/// A case carrying a timeout or failure record is refused even if a report
/// file exists: the worker was terminated, so any report is not trustworthy.
pub fn load_case(cases_dir: &Path, case_id: &str) -> Result<CaseReport, AnalyzerError> {
    let directory = existing_case_dir(cases_dir, case_id)?;
    if let Some(record) = read_timeout(&directory) {
        return Err(AnalyzerError::AnalysisTimedOut {
            case_id: case_id.to_string(),
            detail: format!(
                "analysis timed out after {} ms (worker pid {}, {} artifacts preserved): {}",
                record.timeout_ms, record.worker_pid, record.artifacts_preserved, record.message
            ),
        });
    }
    if let Some(record) = read_failure(&directory) {
        return Err(AnalyzerError::AnalysisAborted {
            case_id: case_id.to_string(),
            detail: format!(
                "{} after {} ms (worker pid {}, exit code {:?}, {} artifacts preserved): {}",
                record.reason,
                record.elapsed_ms,
                record.worker_pid,
                record.exit_code,
                record.artifacts_preserved,
                record.message
            ),
        });
    }
    let report_path = directory.join(REPORT_FILE);
    if !report_path.is_file() {
        return Err(AnalyzerError::CaseCorrupt {
            case_id: case_id.to_string(),
            detail: format!("{REPORT_FILE} is missing"),
        });
    }
    layertrace_reporting::read_json_file(&report_path).map_err(|error| AnalyzerError::CaseCorrupt {
        case_id: case_id.to_string(),
        detail: format!("cannot parse {REPORT_FILE}: {error}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_id_validation_rejects_traversal() {
        for good in ["case-1", "A_b.c", "x", &"a".repeat(64)] {
            assert!(validate_case_id(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "C:evil",
            "with space",
            &"a".repeat(65),
        ] {
            assert!(validate_case_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn generated_ids_are_valid_and_unique_enough() {
        let id = generate_case_id(Path::new("sample.bin"));
        assert!(validate_case_id(&id).is_ok());
        assert!(id.starts_with("case-"));
    }

    #[test]
    fn explicit_case_must_not_exist() {
        let directory = tempfile::tempdir().unwrap();
        let (id, path) = create_case_dir(directory.path(), "case-fixed", true).unwrap();
        assert_eq!(id, "case-fixed");
        assert!(path.is_dir());
        assert!(matches!(
            create_case_dir(directory.path(), "case-fixed", true),
            Err(AnalyzerError::CaseAlreadyExists(_))
        ));
        // Generated identifiers get a suffix instead.
        let (id2, _) = create_case_dir(directory.path(), "case-fixed", false).unwrap();
        assert_eq!(id2, "case-fixed-2");
    }

    #[test]
    fn missing_case_is_reported() {
        let directory = tempfile::tempdir().unwrap();
        assert!(matches!(
            load_case(directory.path(), "nope"),
            Err(AnalyzerError::CaseNotFound(_))
        ));
    }

    #[test]
    fn case_without_report_is_corrupt() {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join("broken")).unwrap();
        assert!(matches!(
            load_case(directory.path(), "broken"),
            Err(AnalyzerError::CaseCorrupt { .. })
        ));
    }

    #[test]
    fn timed_out_case_is_reported_as_timeout_not_corruption() {
        let directory = tempfile::tempdir().unwrap();
        let case_dir = directory.path().join("timed-out");
        fs::create_dir(&case_dir).unwrap();
        let record = crate::model::TimeoutRecord {
            code: "ANALYSIS_TIMEOUT".into(),
            message: "analysis timed out".into(),
            case_id: "timed-out".into(),
            timeout_ms: 10,
            elapsed_ms: 12,
            worker_pid: 1234,
            artifacts_preserved: 0,
            worker_stderr_tail: String::new(),
            tool_version: layertrace_core::TOOL_VERSION.into(),
            recorded_at: "2026-01-01T00:00:00Z".into(),
            ..Default::default()
        };
        write_timeout(&case_dir, &record).unwrap();
        assert_eq!(read_timeout(&case_dir).unwrap().timeout_ms, 10);
        assert!(matches!(
            load_case(directory.path(), "timed-out"),
            Err(AnalyzerError::AnalysisTimedOut { .. })
        ));
    }
}
