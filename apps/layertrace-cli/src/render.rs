//! Human-readable rendering for the CLI. The JSON output is the canonical
//! machine format; these summaries are for operators.

use layertrace_analyzer::{CaseReport, CaseVerification, Inspection, ScanOutcome};
use layertrace_core::Confidence;

pub fn print_scan_summary(outcome: &ScanOutcome) {
    let report = &outcome.report;
    println!(
        "LayerTrace {} - case {} created",
        report.tool.version, outcome.case_id
    );
    println!("  input: {} ({:?})", report.input.path, report.input.kind);
    println!(
        "  files: {} seen, {} analyzed, {} skipped",
        report.input.files_seen, report.input.files_analyzed, report.input.files_skipped
    );
    println!(
        "  layers: {} ({} extracted or decoded)",
        report.summary.layers, report.summary.extracted_artifacts
    );
    println!(
        "  evidence: {} records ({} confirmed, {} probable, {} unverified)",
        report.summary.evidence_records,
        report.summary.confirmed,
        report.summary.probable,
        report.summary.unverified
    );
    println!("  diagnostics: {}", report.summary.diagnostics);
    if report.summary.truncated_or_limited {
        println!("  note: analysis hit a limit; see diagnostics in the report");
    }
    println!("  case directory: {}", outcome.case_dir.display());
    println!("  next: layertrace verify {}", outcome.case_id);
}

pub fn print_inspection(inspection: &Inspection) {
    let file = &inspection.file;
    println!("file: {}", inspection.path);
    println!(
        "  type: {} - {} [{:?}]",
        file.kind.label(),
        file.detection_description,
        file.detection_confidence
    );
    println!("  sha256: {}", file.artifact_sha256);
    println!("  size: {} bytes", file.size);
    let extension = file.extension.as_deref().unwrap_or("(none)");
    println!(
        "  extension: {extension} ({})",
        file.extension_note.as_deref().unwrap_or("not assessed")
    );

    println!("layers ({}):", inspection.layers.len());
    for layer in &inspection.layers {
        let via = layer
            .operation
            .as_ref()
            .map(|operation| format!(" via {}", operation.transform.label()))
            .unwrap_or_default();
        println!(
            "  {} depth={} {} {} ({} bytes){}",
            layer.layer_id,
            layer.depth,
            layer.kind.label(),
            layer.display_name,
            layer.size,
            via
        );
    }

    if let Some(binary) = &inspection.binary {
        println!("binary: {}", binary.summary);
        for indicator in &binary.indicators {
            println!(
                "  indicator [{}] {}: {}",
                match indicator.confidence {
                    Confidence::Confirmed => "CONFIRMED",
                    Confidence::Probable => "PROBABLE",
                    Confidence::Unverified => "UNVERIFIED",
                },
                indicator.code,
                indicator.description
            );
        }
    }

    let confirmed = inspection
        .evidence
        .records
        .iter()
        .filter(|record| record.confidence == Confidence::Confirmed)
        .count();
    println!(
        "evidence: {} records ({confirmed} confirmed)",
        inspection.evidence.len()
    );
    for diagnostic in &inspection.diagnostics {
        println!(
            "  diagnostic [{:?}] {}: {}",
            diagnostic.severity, diagnostic.code, diagnostic.message
        );
    }
}

pub fn print_report_summary(report: &CaseReport) {
    let seal = match report.integrity_valid() {
        Ok(true) => "valid",
        Ok(false) => "INVALID",
        Err(_) => "uncheckable",
    };
    println!("case: {}", report.case_id);
    println!("  tool: {} {}", report.tool.name, report.tool.version);
    println!("  schema: {}", report.schema_version);
    println!("  generated: {}", report.generated_at);
    println!("  input: {} ({:?})", report.input.path, report.input.kind);
    println!(
        "  files: {} analyzed of {} seen",
        report.input.files_analyzed, report.input.files_seen
    );
    println!("  layers: {}", report.summary.layers);
    println!("  binaries analyzed: {}", report.binaries.len());
    println!("  evidence: {}", report.summary.evidence_records);
    println!("  diagnostics: {}", report.summary.diagnostics);
    println!("  input bytes: {}", report.summary.input_bytes);
    println!("  stored bytes: {}", report.summary.stored_bytes);
    println!("  integrity seal: {seal} ({})", report.integrity.value);
}

pub fn print_verification(verification: &CaseVerification) {
    println!("case: {}", verification.case_id);
    println!(
        "result: {}",
        if verification.valid {
            "VALID"
        } else {
            "INVALID"
        }
    );
    for check in &verification.checks {
        println!(
            "  [{}] {}: {}",
            if check.passed { "PASS" } else { "FAIL" },
            check.name,
            check.detail
        );
    }
}
