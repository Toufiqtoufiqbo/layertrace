//! Aggregate live-memory budget tests: exact boundary, nested parent+child
//! accounting, decode buffers and oversized roots.

use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use layertrace_analyzer::{ScanOptions, ScanOutcome, scan};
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

fn run_scan(input: &Path, cases: &Path, case_id: &str, limits: AnalysisLimits) -> ScanOutcome {
    scan(&ScanOptions {
        input: input.to_path_buf(),
        cases_dir: cases.to_path_buf(),
        case_id: Some(case_id.to_string()),
        limits,
    })
    .unwrap()
}

/// Build three nested ZIPs around a non-decodable binary payload. Returns the
/// root archive and the byte sizes on the deepest path.
fn nested_chain() -> (Vec<u8>, Vec<u64>) {
    let payload = vec![0u8, 159, 146, 150, 255, 1, 2, 3];
    let level1 = zip_bytes(&[("level1.bin", &payload)]);
    let level2 = zip_bytes(&[("level2.zip", &level1)]);
    let root = zip_bytes(&[("level3.zip", &level2)]);
    let sizes = vec![
        root.len() as u64,
        level2.len() as u64,
        level1.len() as u64,
        payload.len() as u64,
    ];
    (root, sizes)
}

#[test]
fn nested_archive_at_the_exact_memory_budget_is_allowed() {
    let workspace = tempfile::tempdir().unwrap();
    let (root, sizes) = nested_chain();
    let input = workspace.path().join("chain.zip");
    fs::write(&input, &root).unwrap();
    let exact: u64 = sizes.iter().sum();
    let cases = workspace.path().join("cases");

    let outcome = run_scan(
        &input,
        &cases,
        "case-mem-exact",
        AnalysisLimits {
            memory_budget_bytes: exact,
            ..AnalysisLimits::default()
        },
    );
    assert!(
        !outcome
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_MEMORY_BUDGET"),
        "{:?}",
        outcome.report.diagnostics
    );
    assert_eq!(
        outcome.report.layers.len(),
        4,
        "all four levels are recorded"
    );
    let memory = outcome.report.memory.as_ref().expect("memory record");
    assert_eq!(memory.limit_bytes, exact);
    assert!(memory.peak_live_bytes <= exact);
    assert!(memory.peak_live_bytes >= sizes[0] + sizes[3]);
}

#[test]
fn nested_archive_beyond_the_memory_budget_is_blocked() {
    let workspace = tempfile::tempdir().unwrap();
    let (root, sizes) = nested_chain();
    let input = workspace.path().join("chain.zip");
    fs::write(&input, &root).unwrap();
    let exact: u64 = sizes.iter().sum();
    let cases = workspace.path().join("cases");

    let outcome = run_scan(
        &input,
        &cases,
        "case-mem-beyond",
        AnalysisLimits {
            memory_budget_bytes: exact - 1,
            ..AnalysisLimits::default()
        },
    );
    assert!(
        outcome
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_MEMORY_BUDGET"),
        "{:?}",
        outcome.report.diagnostics
    );
    assert!(outcome.report.layers.len() <= 3);
    let memory = outcome.report.memory.as_ref().expect("memory record");
    assert!(memory.peak_live_bytes < exact);
}

#[test]
fn extraction_is_blocked_when_the_child_does_not_fit() {
    let workspace = tempfile::tempdir().unwrap();
    let payload = vec![0xABu8; 1024 * 1024];
    let root = zip_bytes(&[("big.bin", &payload)]);
    let input = workspace.path().join("big.zip");
    fs::write(&input, &root).unwrap();
    let cases = workspace.path().join("cases");

    let outcome = run_scan(
        &input,
        &cases,
        "case-mem-child",
        AnalysisLimits {
            memory_budget_bytes: root.len() as u64 + 512 * 1024,
            max_compression_ratio: 5000,
            ..AnalysisLimits::default()
        },
    );
    assert_eq!(outcome.report.layers.len(), 1);
    assert!(
        outcome
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_MEMORY_BUDGET")
    );
}

#[test]
fn decoding_is_blocked_before_allocating_when_memory_is_short() {
    let workspace = tempfile::tempdir().unwrap();
    let text = "QUJD".repeat(256 * 1024); // 1 MiB of base64 -> 768 KiB decoded
    let input = workspace.path().join("encoded.txt");
    fs::write(&input, &text).unwrap();
    let cases = workspace.path().join("cases");

    // Input (1 MiB) + cleaned copy (1 MiB) + decoded (0.75 MiB) does not fit.
    let outcome = run_scan(
        &input,
        &cases,
        "case-mem-decode-blocked",
        AnalysisLimits {
            memory_budget_bytes: text.len() as u64 + 256 * 1024,
            ..AnalysisLimits::default()
        },
    );
    assert_eq!(outcome.report.layers.len(), 1);
    assert!(
        outcome
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_MEMORY_BUDGET")
    );

    // With enough room the same input decodes (the printable result may then
    // be decoded again as hex, so only the first step is asserted).
    let outcome = run_scan(
        &input,
        &cases,
        "case-mem-decode-allowed",
        AnalysisLimits {
            memory_budget_bytes: text.len() as u64 + 2 * 1024 * 1024,
            ..AnalysisLimits::default()
        },
    );
    assert!(outcome.report.layers.len() >= 2);
}

#[test]
fn root_larger_than_the_memory_budget_is_skipped() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("large.bin");
    fs::write(&input, vec![0u8; 2 * 1024 * 1024]).unwrap();
    let cases = workspace.path().join("cases");

    let outcome = run_scan(
        &input,
        &cases,
        "case-mem-root",
        AnalysisLimits {
            memory_budget_bytes: 1024 * 1024,
            ..AnalysisLimits::default()
        },
    );
    assert_eq!(outcome.report.input.files_analyzed, 0);
    assert!(
        outcome
            .report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_MEMORY_BUDGET")
    );
    // A case without analyzed roots is still internally consistent.
    assert!(
        layertrace_analyzer::verify_case(&cases, "case-mem-root")
            .unwrap()
            .valid
    );
}

#[test]
fn memory_record_is_absent_from_legacy_reports_and_present_in_new_ones() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("notes.txt");
    fs::write(&input, b"memory record").unwrap();
    let cases = workspace.path().join("cases");
    let outcome = run_scan(&input, &cases, "case-mem-record", AnalysisLimits::default());
    assert!(outcome.report.memory.is_some());

    // The committed synthetic 0.1.1 case predates the field and must still
    // verify without relying on the git-ignored local audit directory.
    let legacy = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy_v011");
    let old = layertrace_analyzer::load_case(&legacy, "case-011").unwrap();
    assert!(old.memory.is_none());
    assert!(old.integrity_valid().unwrap());
    assert!(
        layertrace_analyzer::verify_case(&legacy, "case-011")
            .unwrap()
            .valid
    );
}
