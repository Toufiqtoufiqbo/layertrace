//! End-to-end case pipeline tests: scan -> sealed report -> verification,
//! including tamper detection and reproducibility. All fixtures are synthetic.

use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use layertrace_analyzer::{
    ARTIFACTS_DIR, AnalyzerError, REPORT_FILE, ScanOptions, ScanOutcome, load_case, scan,
    verify_case,
};
use layertrace_core::{AnalysisLimits, Confidence};
use layertrace_file_intelligence::FileKind;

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

fn run_scan(input: &Path, cases: &Path, case_id: &str, limits: AnalysisLimits) -> ScanOutcome {
    scan(&ScanOptions {
        input: input.to_path_buf(),
        cases_dir: cases.to_path_buf(),
        case_id: Some(case_id.to_string()),
        limits,
    })
    .unwrap()
}

fn check<'a>(
    verification: &'a layertrace_analyzer::CaseVerification,
    name: &str,
) -> &'a layertrace_analyzer::VerificationCheck {
    verification
        .checks
        .iter()
        .find(|check| check.name == name)
        .unwrap_or_else(|| panic!("missing check '{name}'"))
}

#[test]
fn scan_file_creates_a_verifiable_case() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("notes.txt");
    fs::write(&input, b"hello layertrace\n").unwrap();
    let cases = workspace.path().join("cases");

    let outcome = run_scan(&input, &cases, "case-file", AnalysisLimits::default());
    assert_eq!(outcome.case_id, "case-file");
    assert!(outcome.case_dir.join(REPORT_FILE).is_file());
    assert_eq!(outcome.report.roots.len(), 1);
    assert_eq!(outcome.report.files.len(), 1);
    assert_eq!(outcome.report.files[0].kind, FileKind::Utf8Text);
    assert!(!outcome.report.evidence.is_empty());
    assert!(outcome.report.integrity_valid().unwrap());

    let verification = verify_case(&cases, "case-file").unwrap();
    assert!(verification.valid, "{:#?}", verification.checks);
    assert_eq!(verification.checks.len(), 8);
    assert!(
        verification
            .checks
            .iter()
            .any(|check| check.name == "evidence-graph" && check.passed)
    );
    let authenticity = verification
        .checks
        .iter()
        .find(|check| check.name == "authenticity")
        .expect("authenticity check");
    assert!(authenticity.passed);
    assert!(authenticity.detail.contains("UNSIGNED"));
    for check in &verification.checks {
        assert!(check.passed, "{}: {}", check.name, check.detail);
    }
}

#[test]
fn scan_directory_with_nested_archive() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("evidence");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("notes.txt"), b"plain notes").unwrap();
    let nested = zip_bytes(&[
        ("inner.txt", b"inner text payload"),
        (
            "second.zip",
            &zip_bytes(&[("deep.bin", &[0u8, 1, 2, 3, 250])]),
        ),
    ]);
    fs::write(input.join("payload.zip"), &nested).unwrap();
    let cases = workspace.path().join("cases");

    let outcome = run_scan(&input, &cases, "case-dir", AnalysisLimits::default());
    assert_eq!(outcome.report.input.files_seen, 2);
    assert_eq!(outcome.report.input.files_analyzed, 2);
    assert!(
        outcome.report.layers.len() >= 5,
        "{:#?}",
        outcome.report.layers
    );
    assert!(outcome.report.binaries.is_empty());
    assert!(verify_case(&cases, "case-dir").unwrap().valid);
}

#[test]
fn evidence_for_layers_is_chained_to_roots() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("archive.zip");
    fs::write(
        &input,
        zip_bytes(&[("a.txt", b"first"), ("b.txt", b"second")]),
    )
    .unwrap();
    let cases = workspace.path().join("cases");
    let outcome = run_scan(&input, &cases, "case-chain", AnalysisLimits::default());
    let report = &outcome.report;

    let root_evidence = &report.roots[0].evidence_id;
    assert!(!root_evidence.is_empty());
    let root_record = report.evidence.get(root_evidence).unwrap();
    assert!(root_record.parent_evidence_id.is_none());

    let child_parents: Vec<&String> = report
        .evidence
        .records
        .iter()
        .filter(|record| record.evidence_id != *root_evidence)
        .filter_map(|record| record.parent_evidence_id.as_ref())
        .collect();
    assert!(!child_parents.is_empty());
    assert!(child_parents.iter().all(|parent| *parent == root_evidence));
    assert!(report.evidence.verify().is_valid());
}

#[test]
fn tampered_report_fails_verification() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("notes.txt");
    fs::write(&input, b"tamper target").unwrap();
    let cases = workspace.path().join("cases");
    run_scan(&input, &cases, "case-tamper", AnalysisLimits::default());

    let report_path = cases.join("case-tamper").join(REPORT_FILE);
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    value["summary"]["files_analyzed"] = serde_json::json!(999);
    fs::write(&report_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();

    let verification = verify_case(&cases, "case-tamper").unwrap();
    assert!(!verification.valid);
    assert!(!check(&verification, "report-integrity").passed);
    // Everything else is internally consistent; only the seal catches it.
    assert!(check(&verification, "artifact-integrity").passed);
    assert!(check(&verification, "evidence-ledger").passed);
}

#[test]
fn tampered_evidence_record_fails_ledger_and_seal() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("notes.txt");
    fs::write(&input, b"tamper evidence").unwrap();
    let cases = workspace.path().join("cases");
    run_scan(&input, &cases, "case-edit", AnalysisLimits::default());

    let report_path = cases.join("case-edit").join(REPORT_FILE);
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    value["evidence"]["records"][0]["description"] = serde_json::json!("invented finding");
    fs::write(&report_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();

    let verification = verify_case(&cases, "case-edit").unwrap();
    assert!(!verification.valid);
    assert!(!check(&verification, "report-integrity").passed);
    assert!(!check(&verification, "evidence-ledger").passed);
}

#[test]
fn tampered_artifact_fails_verification() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("archive.zip");
    fs::write(&input, zip_bytes(&[("a.txt", b"artifact content")])).unwrap();
    let cases = workspace.path().join("cases");
    let outcome = run_scan(&input, &cases, "case-artifact", AnalysisLimits::default());
    assert!(verify_case(&cases, "case-artifact").unwrap().valid);

    let artifacts = outcome.case_dir.join(ARTIFACTS_DIR);
    let victim = fs::read_dir(&artifacts)
        .unwrap()
        .filter_map(Result::ok)
        .find(|entry| entry.file_type().unwrap().is_file())
        .unwrap()
        .path();
    let mut data = fs::read(&victim).unwrap();
    data[0] ^= 0xFF;
    fs::write(&victim, data).unwrap();

    let verification = verify_case(&cases, "case-artifact").unwrap();
    assert!(!verification.valid);
    assert!(!check(&verification, "artifact-integrity").passed);
}

#[test]
fn deleted_or_extra_artifacts_fail_verification() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("archive.zip");
    fs::write(&input, zip_bytes(&[("a.txt", b"artifact content")])).unwrap();
    let cases = workspace.path().join("cases");
    let outcome = run_scan(&input, &cases, "case-extra", AnalysisLimits::default());

    let artifacts = outcome.case_dir.join(ARTIFACTS_DIR);
    let extra_content = b"unreferenced bytes";
    let extra_name = layertrace_core::sha256_hex(extra_content);
    fs::write(artifacts.join(&extra_name), extra_content).unwrap();
    let verification = verify_case(&cases, "case-extra").unwrap();
    assert!(!verification.valid);
    assert!(!check(&verification, "artifact-integrity").passed);
    fs::remove_file(artifacts.join(&extra_name)).unwrap();

    let victim = fs::read_dir(&artifacts)
        .unwrap()
        .filter_map(Result::ok)
        .find(|entry| entry.file_type().unwrap().is_file())
        .unwrap()
        .path();
    fs::remove_file(victim).unwrap();
    let verification = verify_case(&cases, "case-extra").unwrap();
    assert!(!verification.valid);
    assert!(!check(&verification, "artifact-integrity").passed);
}

#[test]
fn path_traversal_entries_never_escape_the_case_directory() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("evil.zip");
    fs::write(
        &input,
        zip_bytes(&[
            ("../../escape.txt", b"nothing to see"),
            ("dir/../ok.txt", b"ok"),
        ]),
    )
    .unwrap();
    let cases = workspace.path().join("cases");
    let outcome = run_scan(&input, &cases, "case-traversal", AnalysisLimits::default());

    assert!(
        outcome
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "PATH_TRAVERSAL_BLOCKED")
    );
    assert!(!workspace.path().join("escape.txt").exists());
    assert!(!cases.join("escape.txt").exists());
    assert!(!outcome.case_dir.join("escape.txt").exists());

    let mut names: Vec<String> = fs::read_dir(&outcome.case_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, [ARTIFACTS_DIR, REPORT_FILE]);
    for artifact in fs::read_dir(outcome.case_dir.join(ARTIFACTS_DIR)).unwrap() {
        let name = artifact.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            layertrace_core::is_sha256_hex(&name),
            "unexpected artifact name {name}"
        );
    }

    assert!(verify_case(&cases, "case-traversal").unwrap().valid);
}

#[test]
fn results_are_reproducible_across_scans() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("sample.zip");
    fs::write(
        &input,
        zip_bytes(&[
            ("a.txt", b"alpha payload"),
            ("nested.zip", &zip_bytes(&[("b.txt", b"beta payload")])),
        ]),
    )
    .unwrap();
    let cases = workspace.path().join("cases");

    let first = run_scan(&input, &cases, "case-r1", AnalysisLimits::default());
    let second = run_scan(&input, &cases, "case-r2", AnalysisLimits::default());
    let (a, b) = (&first.report, &second.report);

    assert_eq!(a.roots, b.roots);
    assert_eq!(a.files, b.files);
    assert_eq!(a.layers, b.layers);
    assert_eq!(a.operations, b.operations);
    assert_eq!(a.evidence.records, b.evidence.records);
    assert_eq!(a.embedded_signatures, b.embedded_signatures);
    assert_eq!(a.binaries.len(), b.binaries.len());
    assert_eq!(a.diagnostics, b.diagnostics);
    assert_eq!(a.summary, b.summary);
    assert_eq!(a.limits, b.limits);
    assert_ne!(a.case_id, b.case_id);
    assert_ne!(a.integrity.value, b.integrity.value);
}

#[test]
fn limits_are_recorded_in_the_report() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("bomb.zip");
    fs::write(&input, zip_bytes(&[("bomb.bin", &vec![0u8; 1024 * 1024])])).unwrap();
    let cases = workspace.path().join("cases");
    let limits = AnalysisLimits {
        max_compression_ratio: 2,
        max_depth: 0,
        ..AnalysisLimits::default()
    };
    let outcome = run_scan(&input, &cases, "case-limits", limits);
    assert!(outcome.report.summary.truncated_or_limited);
    assert!(
        outcome
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "ARCHIVE_BOMB_SUSPECTED"
                || diagnostic.code == "LIMIT_MAX_DEPTH")
    );
    assert_eq!(outcome.report.limits.max_depth, 0);
    assert!(verify_case(&cases, "case-limits").unwrap().valid);
}

#[test]
fn empty_and_unknown_files_are_recorded_without_assumptions() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("mixed");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("empty.bin"), b"").unwrap();
    fs::write(input.join("unknown.bin"), [0u8, 159, 146, 150, 0, 1, 255]).unwrap();
    let cases = workspace.path().join("cases");

    let outcome = run_scan(&input, &cases, "case-mixed", AnalysisLimits::default());
    let kinds: Vec<FileKind> = outcome.report.files.iter().map(|file| file.kind).collect();
    assert!(kinds.contains(&FileKind::Empty));
    assert!(kinds.contains(&FileKind::Unknown));
    let unknown_evidence = outcome
        .report
        .evidence
        .records
        .iter()
        .find(|record| record.evidence_type == layertrace_evidence::EvidenceType::FileTypeUnknown)
        .expect("unknown type evidence");
    assert_eq!(unknown_evidence.confidence, Confidence::Unverified);
    assert!(verify_case(&cases, "case-mixed").unwrap().valid);
}

#[test]
fn extension_mismatch_is_recorded_as_confirmed_evidence() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("disguised.exe");
    fs::write(&input, zip_bytes(&[("a.txt", b"actually a zip")])).unwrap();
    let cases = workspace.path().join("cases");
    let outcome = run_scan(&input, &cases, "case-mismatch", AnalysisLimits::default());
    assert!(outcome.report.files[0].extension_mismatch);
    let mismatch = outcome
        .report
        .evidence
        .records
        .iter()
        .find(|record| record.evidence_type == layertrace_evidence::EvidenceType::ExtensionMismatch)
        .expect("mismatch evidence");
    assert_eq!(mismatch.confidence, Confidence::Confirmed);
}

#[test]
fn case_ids_cannot_escape_the_cases_directory() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("notes.txt");
    fs::write(&input, b"x").unwrap();
    let cases = workspace.path().join("cases");
    let result = scan(&ScanOptions {
        input,
        cases_dir: cases.clone(),
        case_id: Some("../../escape".into()),
        limits: AnalysisLimits::default(),
    });
    assert!(matches!(result, Err(AnalyzerError::InvalidCaseId(_))));
    assert!(!workspace.path().join("escape").exists());
    assert!(!cases.parent().unwrap().join("escape").exists());
}

#[test]
fn duplicate_explicit_case_id_is_rejected() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("notes.txt");
    fs::write(&input, b"x").unwrap();
    let cases = workspace.path().join("cases");
    run_scan(&input, &cases, "case-dup", AnalysisLimits::default());
    let result = scan(&ScanOptions {
        input,
        cases_dir: cases,
        case_id: Some("case-dup".into()),
        limits: AnalysisLimits::default(),
    });
    assert!(matches!(result, Err(AnalyzerError::CaseAlreadyExists(_))));
}

#[test]
fn stored_report_roundtrips_and_stays_sealed() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("notes.txt");
    fs::write(&input, b"roundtrip").unwrap();
    let cases = workspace.path().join("cases");
    let outcome = run_scan(&input, &cases, "case-roundtrip", AnalysisLimits::default());
    let loaded = load_case(&cases, "case-roundtrip").unwrap();
    assert!(loaded.integrity_valid().unwrap());
    assert_eq!(loaded.case_id, outcome.report.case_id);
    assert_eq!(loaded.evidence.records, outcome.report.evidence.records);
    assert_eq!(loaded.layers, outcome.report.layers);
}

#[test]
fn inspect_single_file_is_serializable_and_chained() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("payload.txt");
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(b"inspection payload text");
    fs::write(&input, encoded).unwrap();

    let inspection = layertrace_analyzer::inspect(&input, &AnalysisLimits::default()).unwrap();
    assert_eq!(inspection.path, input.to_string_lossy());
    assert_eq!(inspection.layers.len(), 2);
    assert!(inspection.evidence.verify().is_valid());
    let json = serde_json::to_value(&inspection).unwrap();
    assert_eq!(json["file"]["kind"], "UTF8_TEXT");
    assert!(json["evidence"]["records"].as_array().unwrap().len() >= 2);
}
