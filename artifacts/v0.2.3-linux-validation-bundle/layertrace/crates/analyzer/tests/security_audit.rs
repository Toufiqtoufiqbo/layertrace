//! Security-audit regression tests for the case pipeline: resource accounting,
//! integrity vs. authenticity, path-form rejection and exact limit boundaries.

use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use layertrace_analyzer::{
    AnalyzerError, CaseReport, REPORT_FILE, ScanOptions, ScanOutcome, scan, verify_case,
};
use layertrace_core::AnalysisLimits;

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer.start_file(*name, options).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn fake_pe() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x100];
    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    bytes[0x40..0x44].copy_from_slice(b"PE\0\0");
    bytes
}

fn pseudo_random(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

fn run_scan(input: &Path, cases: &Path, case_id: &str, limits: AnalysisLimits) -> ScanOutcome {
    scan(&ScanOptions {
        input: input.to_path_buf(),
        cases_dir: cases.to_path_buf(),
        case_id: Some(case_id.to_string()),
        limits,
    })
    .unwrap()
}

#[test]
fn duplicate_executables_are_analyzed_once() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("dups");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("one.exe"), fake_pe()).unwrap();
    fs::write(input.join("two.exe"), fake_pe()).unwrap();
    let cases = workspace.path().join("cases");

    let outcome = run_scan(&input, &cases, "case-dups", AnalysisLimits::default());
    assert_eq!(outcome.report.files.len(), 2);
    assert_eq!(
        outcome.report.binaries.len(),
        1,
        "identical artifacts must not be re-analyzed"
    );
    assert!(verify_case(&cases, "case-dups").unwrap().valid);
}

#[test]
fn rewritten_and_resealed_case_passes_verification_but_is_not_authenticated() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("notes.txt");
    fs::write(&input, b"authenticity boundary").unwrap();
    let cases = workspace.path().join("cases");
    run_scan(&input, &cases, "case-auth", AnalysisLimits::default());
    let report_path = cases.join("case-auth").join(REPORT_FILE);

    // Sanity: the honest case verifies.
    assert!(verify_case(&cases, "case-auth").unwrap().valid);

    // Rewrite arbitrary summary fields and re-seal with the same algorithm.
    let mut report: CaseReport = serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    report.summary.files_analyzed = 999;
    report.summary.confirmed = 123;
    report.seal().unwrap();
    fs::write(&report_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();

    let verification = verify_case(&cases, "case-auth").unwrap();
    assert!(
        verification.valid,
        "a SHA-256 seal is an integrity check, not an authenticity proof; \
         a rewritten and re-sealed case verifies by design: {:#?}",
        verification.checks
    );

    // Any modification without re-sealing is detected.
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    value["summary"]["files_analyzed"] = serde_json::json!(1);
    fs::write(&report_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    assert!(!verify_case(&cases, "case-auth").unwrap().valid);
}

#[test]
fn case_id_path_forms_are_rejected() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("notes.txt");
    fs::write(&input, b"case id forms").unwrap();
    let cases = workspace.path().join("cases");

    for bad in [
        "../escape",
        "..\\escape",
        "C:\\escape",
        "\\\\server\\share",
        "a/b",
        "a\\b",
        ".",
        "..",
        "",
        "قضية",
        "with space",
        &"a".repeat(65),
    ] {
        let result = scan(&ScanOptions {
            input: input.clone(),
            cases_dir: cases.clone(),
            case_id: Some(bad.to_string()),
            limits: AnalysisLimits::default(),
        });
        assert!(
            matches!(result, Err(AnalyzerError::InvalidCaseId(_))),
            "case id {bad:?} must be rejected"
        );
    }
    assert!(!workspace.path().join("escape").exists());

    // Dots inside a single component are fine.
    for good in ["case..name", "a.b-c_d", &"a".repeat(64)] {
        let result = scan(&ScanOptions {
            input: input.clone(),
            cases_dir: cases.clone(),
            case_id: Some(good.to_string()),
            limits: AnalysisLimits::default(),
        });
        assert!(result.is_ok(), "case id {good:?} must be accepted");
    }
}

#[test]
fn input_size_limit_boundary_is_exact() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("exact.bin");
    fs::write(&input, vec![b'x'; 100]).unwrap();
    let cases = workspace.path().join("cases");

    let at_limit = run_scan(
        &input,
        &cases,
        "case-at",
        AnalysisLimits {
            max_input_file_size: 100,
            ..AnalysisLimits::default()
        },
    );
    assert_eq!(at_limit.report.input.files_analyzed, 1);

    let beyond = run_scan(
        &input,
        &cases,
        "case-beyond",
        AnalysisLimits {
            max_input_file_size: 99,
            ..AnalysisLimits::default()
        },
    );
    assert_eq!(beyond.report.input.files_analyzed, 0);
    assert!(beyond.report.summary.truncated_or_limited);
    assert!(
        beyond
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_INPUT_FILE_SIZE")
    );
}

#[test]
fn single_artifact_limit_boundary_is_exact() {
    let workspace = tempfile::tempdir().unwrap();
    let payload = pseudo_random(1024, 11);
    let input = workspace.path().join("archive.zip");
    fs::write(&input, zip_bytes(&[("entry.bin", &payload)])).unwrap();
    let cases = workspace.path().join("cases");

    let at_limit = run_scan(
        &input,
        &cases,
        "case-at",
        AnalysisLimits {
            max_single_artifact: 1024,
            ..AnalysisLimits::default()
        },
    );
    assert!(at_limit.report.layers.len() >= 2);

    let beyond = run_scan(
        &input,
        &cases,
        "case-beyond",
        AnalysisLimits {
            max_single_artifact: 1023,
            ..AnalysisLimits::default()
        },
    );
    assert_eq!(beyond.report.layers.len(), 1);
    assert!(
        beyond
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_ARTIFACT_SIZE")
    );
}

#[test]
fn archive_entry_limit_boundary_is_exact() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("two.zip");
    fs::write(
        &input,
        zip_bytes(&[("a.txt", b"first entry!"), ("b.txt", b"second entry!")]),
    )
    .unwrap();
    let cases = workspace.path().join("cases");

    let at_limit = run_scan(
        &input,
        &cases,
        "case-at",
        AnalysisLimits {
            max_archive_entries: 2,
            ..AnalysisLimits::default()
        },
    );
    assert!(
        !at_limit
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_ENTRIES")
    );

    let beyond = run_scan(
        &input,
        &cases,
        "case-beyond",
        AnalysisLimits {
            max_archive_entries: 1,
            ..AnalysisLimits::default()
        },
    );
    assert!(
        beyond
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_ENTRIES")
    );
}

#[test]
fn depth_limit_boundary_is_exact() {
    let workspace = tempfile::tempdir().unwrap();
    let mut payload = b"leaf payload text!".to_vec();
    for level in 0..3 {
        payload = zip_bytes(&[(format!("level{level}.zip").as_str(), &payload)]);
    }
    let input = workspace.path().join("deep.zip");
    fs::write(&input, &payload).unwrap();
    let cases = workspace.path().join("cases");

    let expected = |limits: AnalysisLimits, id: &str| -> usize {
        run_scan(&input, &cases, id, limits).report.layers.len()
    };
    assert_eq!(
        expected(
            AnalysisLimits {
                max_depth: 1,
                ..AnalysisLimits::default()
            },
            "case-d1"
        ),
        2
    );
    assert_eq!(
        expected(
            AnalysisLimits {
                max_depth: 2,
                ..AnalysisLimits::default()
            },
            "case-d2"
        ),
        3
    );
    assert_eq!(
        expected(
            AnalysisLimits {
                max_depth: 3,
                ..AnalysisLimits::default()
            },
            "case-d3"
        ),
        4
    );
    assert_eq!(
        expected(
            AnalysisLimits {
                max_depth: 4,
                ..AnalysisLimits::default()
            },
            "case-d4"
        ),
        4
    );
}

#[test]
fn evidence_cap_is_enforced_and_reported() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("archive.zip");
    fs::write(
        &input,
        zip_bytes(&[
            ("a.txt", b"first!"),
            ("b.txt", b"second!"),
            ("c.txt", b"third!"),
        ]),
    )
    .unwrap();
    let cases = workspace.path().join("cases");
    let outcome = run_scan(
        &input,
        &cases,
        "case-evidence-cap",
        AnalysisLimits {
            max_evidence_records: 2,
            ..AnalysisLimits::default()
        },
    );
    assert_eq!(outcome.report.evidence.len(), 2);
    assert!(
        outcome
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_EVIDENCE_RECORDS")
    );
    assert!(verify_case(&cases, "case-evidence-cap").unwrap().valid);
}

#[test]
fn evidence_ids_are_deterministic_across_scans() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.zip");
    fs::write(
        &input,
        zip_bytes(&[("a.txt", b"alpha!"), ("b.txt", b"beta!")]),
    )
    .unwrap();
    let cases = workspace.path().join("cases");
    let first = run_scan(&input, &cases, "case-r1", AnalysisLimits::default());
    let second = run_scan(&input, &cases, "case-r2", AnalysisLimits::default());
    let ids = |outcome: &ScanOutcome| -> Vec<String> {
        let mut ids: Vec<String> = outcome
            .report
            .evidence
            .records
            .iter()
            .map(|record| record.evidence_id.clone())
            .collect();
        ids.sort();
        ids
    };
    assert_eq!(ids(&first), ids(&second));
    assert!(!ids(&first).is_empty());
}

#[test]
fn case_directory_has_no_temporary_leftovers() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.zip");
    fs::write(&input, zip_bytes(&[("a.txt", b"alpha!")])).unwrap();
    let cases = workspace.path().join("cases");
    let outcome = run_scan(&input, &cases, "case-temp", AnalysisLimits::default());

    for entry in fs::read_dir(outcome.case_dir.join("artifacts")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            layertrace_core::is_sha256_hex(&name),
            "unexpected artifact name {name}"
        );
    }
}
