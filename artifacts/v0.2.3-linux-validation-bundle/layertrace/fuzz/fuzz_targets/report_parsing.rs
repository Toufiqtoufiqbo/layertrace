#![no_main]
//! Fuzz report, evidence and signature record parsing plus their verification
//! code paths.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(ledger) = serde_json::from_slice::<layertrace_evidence::EvidenceLedger>(data) {
        let _ = ledger.verify();
        let _ = ledger.artifact_sha256s();
    }
    if let Ok(report) = serde_json::from_slice::<layertrace_analyzer::CaseReport>(data) {
        let _ = report.integrity_valid();
        let _ = report.evidence.verify();
        let _ = report.referenced_artifact_sha256();
    }
    if let Ok(record) =
        serde_json::from_slice::<layertrace_reporting::signing::SignatureRecord>(data)
    {
        let _ = layertrace_reporting::signing::verify_report_signature(b"fuzz-report", &record);
    }
});
