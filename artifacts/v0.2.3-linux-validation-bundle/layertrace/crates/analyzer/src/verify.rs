use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use layertrace_core::{is_sha256_hex, sha256_hex};
use layertrace_reporting::signing::{
    Authenticity, SignatureRecord, TrustStatus, TrustStore, VerifyingKey, verify_authenticity,
};
use serde::{Deserialize, Serialize};

use crate::case::{existing_case_dir, load_case, validate_case_id};
use crate::error::AnalyzerError;
use crate::model::{ARTIFACTS_DIR, REPORT_FILE, SIGNATURE_FILE};

/// One named verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

impl VerificationCheck {
    pub fn new(name: impl Into<String>, passed: bool, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            passed,
            detail: detail.into(),
        }
    }
}

/// Full verification outcome for a case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseVerification {
    pub case_id: String,
    pub valid: bool,
    pub checks: Vec<VerificationCheck>,
}

/// Re-verify a stored case end to end.
///
/// Checks the report's SHA-256 seal, every stored artifact's content address,
/// cross-references between layers/evidence/artifacts, the evidence ledger and
/// the case directory layout.
pub fn verify_case(cases_dir: &Path, case_id: &str) -> Result<CaseVerification, AnalyzerError> {
    verify_case_with_trust_store(cases_dir, case_id, &TrustStore::empty())
}

/// Like [`verify_case`], with an explicit set of trusted Ed25519 public keys.
///
/// An unsigned case still verifies (the authenticity check says so
/// explicitly). A signed case only passes when its signature is valid *and*
/// its key is in `trusted_keys`.
pub fn verify_case_with_trust(
    cases_dir: &Path,
    case_id: &str,
    trusted_keys: &[VerifyingKey],
) -> Result<CaseVerification, AnalyzerError> {
    let store = TrustStore::from_keys(trusted_keys, "");
    verify_case_with_trust_store(cases_dir, case_id, &store)
}

/// Like [`verify_case`], consulting a trust store for revocation as well as
/// membership.
pub fn verify_case_with_trust_store(
    cases_dir: &Path,
    case_id: &str,
    trust: &TrustStore,
) -> Result<CaseVerification, AnalyzerError> {
    validate_case_id(case_id)?;
    let directory = existing_case_dir(cases_dir, case_id)?;
    if let Some(record) = crate::case::read_timeout(&directory) {
        // A watchdog-terminated analysis has no trustworthy report; say so
        // explicitly instead of reporting generic corruption.
        return Ok(CaseVerification {
            case_id: case_id.to_string(),
            valid: false,
            checks: vec![VerificationCheck::new(
                "analysis-timeout",
                false,
                format!(
                    "analysis timed out after {} ms (worker pid {}); {} artifacts were preserved but no report exists: {}",
                    record.timeout_ms,
                    record.worker_pid,
                    record.artifacts_preserved,
                    record.message
                ),
            )],
        });
    }
    if let Some(record) = crate::case::read_failure(&directory) {
        return Ok(CaseVerification {
            case_id: case_id.to_string(),
            valid: false,
            checks: vec![VerificationCheck::new(
                "analysis-failure",
                false,
                format!(
                    "analysis was aborted ({}) after {} ms (worker pid {}, exit code {:?}); {} artifacts were preserved: {}",
                    record.reason,
                    record.elapsed_ms,
                    record.worker_pid,
                    record.exit_code,
                    record.artifacts_preserved,
                    record.message
                ),
            )],
        });
    }
    let report = load_case(cases_dir, case_id)?;
    let mut checks = Vec::new();

    checks.push(VerificationCheck::new(
        "case-identity",
        report.case_id == case_id,
        format!(
            "report declares case '{}', expected '{case_id}'",
            report.case_id
        ),
    ));

    match report.integrity_valid() {
        Ok(true) => checks.push(VerificationCheck::new(
            "report-integrity",
            true,
            format!("SHA-256 seal matches ({})", report.integrity.value),
        )),
        Ok(false) => checks.push(VerificationCheck::new(
            "report-integrity",
            false,
            "report content does not match its stored SHA-256 seal",
        )),
        Err(error) => checks.push(VerificationCheck::new(
            "report-integrity",
            false,
            format!("could not verify report seal: {error}"),
        )),
    }

    // ---------------------------------------------------------- artifacts
    let artifacts_dir = directory.join(ARTIFACTS_DIR);
    let mut artifact_hashes: BTreeSet<String> = BTreeSet::new();
    let mut artifact_problems: Vec<String> = Vec::new();
    match fs::read_dir(&artifacts_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        artifact_problems.push(format!("unreadable artifacts entry: {error}"));
                        continue;
                    }
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                let file_type = match entry.file_type() {
                    Ok(file_type) => file_type,
                    Err(error) => {
                        artifact_problems.push(format!("cannot stat '{name}': {error}"));
                        continue;
                    }
                };
                if file_type.is_symlink() {
                    artifact_problems.push(format!(
                        "symbolic link '{name}' is not allowed in the artifact store"
                    ));
                    continue;
                }
                if !file_type.is_file() {
                    artifact_problems.push(format!("non-file entry '{name}'"));
                    continue;
                }
                if !is_sha256_hex(&name) {
                    artifact_problems.push(format!(
                        "unexpected file '{name}' (name is not a SHA-256 digest)"
                    ));
                    continue;
                }
                match fs::read(entry.path()) {
                    Ok(data) => {
                        let actual = sha256_hex(&data);
                        if actual == name {
                            artifact_hashes.insert(name);
                        } else {
                            artifact_problems
                                .push(format!("artifact '{name}' hashes to '{actual}'"));
                        }
                    }
                    Err(error) => {
                        artifact_problems.push(format!("cannot read artifact '{name}': {error}"));
                    }
                }
            }
        }
        Err(error) => artifact_problems.push(format!("artifacts directory unreadable: {error}")),
    }
    let referenced = report.referenced_artifact_sha256();
    for digest in &referenced {
        if !artifact_hashes.contains(*digest) {
            artifact_problems.push(format!(
                "referenced artifact '{digest}' is missing or corrupt"
            ));
        }
    }
    for digest in &artifact_hashes {
        if !referenced.contains(digest.as_str()) {
            artifact_problems.push(format!(
                "artifact '{digest}' is not referenced by any layer or evidence record"
            ));
        }
    }
    checks.push(VerificationCheck::new(
        "artifact-integrity",
        artifact_problems.is_empty(),
        if artifact_problems.is_empty() {
            format!(
                "{} content-addressed artifacts verified",
                artifact_hashes.len()
            )
        } else {
            artifact_problems.join("; ")
        },
    ));

    // ---------------------------------------------------------- evidence
    let ledger_verification = report.evidence.verify();
    checks.push(VerificationCheck::new(
        "evidence-ledger",
        ledger_verification.is_valid(),
        if ledger_verification.is_valid() {
            format!(
                "{} evidence records verified",
                ledger_verification.records_checked
            )
        } else {
            ledger_verification.errors.join("; ")
        },
    ));

    // ------------------------------------------------------------- layers
    let layer_problems = verify_layer_graph(&report);
    checks.push(VerificationCheck::new(
        "layer-graph",
        layer_problems.is_empty(),
        if layer_problems.is_empty() {
            format!(
                "{} layers and {} operations verified",
                report.layers.len(),
                report.operations.len()
            )
        } else {
            layer_problems.join("; ")
        },
    ));

    // ----------------------------------------------------- evidence graph
    // Legacy reports (before V0.2) have no graph; their checks stay unchanged.
    // A report that carries a graph must have one that validates and matches
    // the report content and artifact store exactly.
    if let Some(graph) = &report.graph {
        let graph_problems = verify_evidence_graph(&report, graph, &artifact_hashes);
        checks.push(VerificationCheck::new(
            "evidence-graph",
            graph_problems.is_empty(),
            if graph_problems.is_empty() {
                format!(
                    "{} nodes and {} edges verified against the sealed report, evidence ledger and artifact store",
                    graph.nodes.len(),
                    graph.edges.len()
                )
            } else {
                graph_problems.join("; ")
            },
        ));
    }

    // -------------------------------------------------------- authenticity
    let signature_path = directory.join(SIGNATURE_FILE);
    let authenticity = if signature_path.is_file() {
        match layertrace_reporting::read_json_file::<SignatureRecord>(&signature_path) {
            Ok(record) => match verify_authenticity(&report, &record, &trust.active_keys()) {
                Authenticity::Trusted { key_id } => VerificationCheck::new(
                    "authenticity",
                    true,
                    format!("Ed25519 signature valid and key '{key_id}' is trusted"),
                ),
                Authenticity::UntrustedKey { key_id } => {
                    let detail = match trust.status(&key_id) {
                        TrustStatus::Revoked => format!(
                            "signature is cryptographically valid for key '{key_id}', but that key is REVOKED in the trust store"
                        ),
                        TrustStatus::Unknown => format!(
                            "signature is cryptographically valid for key '{key_id}', but that key is not trusted (import it into the trust store or pass --trusted-key)"
                        ),
                        TrustStatus::Trusted => format!(
                            "signature is valid for key '{key_id}', which is trusted but was not active during verification"
                        ),
                    };
                    VerificationCheck::new("authenticity", false, detail)
                }
                Authenticity::InvalidSignature => VerificationCheck::new(
                    "authenticity",
                    false,
                    "Ed25519 signature does not match the report (modified content or another key)",
                ),
                Authenticity::KeyIdMismatch { recorded, actual } => VerificationCheck::new(
                    "authenticity",
                    false,
                    format!(
                        "recorded key id '{recorded}' does not match the public key ('{actual}')"
                    ),
                ),
                Authenticity::Malformed(message) => VerificationCheck::new(
                    "authenticity",
                    false,
                    format!("signature record is malformed: {message}"),
                ),
            },
            Err(error) => VerificationCheck::new(
                "authenticity",
                false,
                format!("signature file is unreadable: {error}"),
            ),
        }
    } else {
        VerificationCheck::new(
            "authenticity",
            true,
            "UNSIGNED: no signature present; authenticity is not established",
        )
    };
    checks.push(authenticity);

    // ------------------------------------------------------------- layout
    let mut layout_problems = Vec::new();
    match fs::read_dir(&directory) {
        Ok(entries) => {
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        layout_problems.push(format!("unreadable case entry: {error}"));
                        continue;
                    }
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                let file_type = entry.file_type().ok();
                match name.as_str() {
                    REPORT_FILE if file_type.is_some_and(|t| t.is_file()) => {}
                    ARTIFACTS_DIR if file_type.is_some_and(|t| t.is_dir()) => {}
                    SIGNATURE_FILE if file_type.is_some_and(|t| t.is_file()) => {}
                    _ => layout_problems
                        .push(format!("unexpected entry '{name}' in the case directory")),
                }
            }
        }
        Err(error) => layout_problems.push(format!("case directory unreadable: {error}")),
    }
    checks.push(VerificationCheck::new(
        "case-layout",
        layout_problems.is_empty(),
        if layout_problems.is_empty() {
            format!(
                "case directory contains only '{REPORT_FILE}', '{ARTIFACTS_DIR}/' and an optional '{SIGNATURE_FILE}'"
            )
        } else {
            layout_problems.join("; ")
        },
    ));

    let valid = checks.iter().all(|check| check.passed);
    Ok(CaseVerification {
        case_id: case_id.to_string(),
        valid,
        checks,
    })
}

fn verify_layer_graph(report: &crate::model::CaseReport) -> Vec<String> {
    let mut problems = Vec::new();
    let mut index_by_id: HashMap<&str, usize> = HashMap::new();

    for (index, layer) in report.layers.iter().enumerate() {
        if index_by_id.contains_key(layer.layer_id.as_str()) {
            problems.push(format!("duplicate layer id '{}'", layer.layer_id));
            continue;
        }
        if !is_sha256_hex(&layer.artifact_sha256) {
            problems.push(format!(
                "layer '{}' has an invalid artifact digest",
                layer.layer_id
            ));
        }
        match (&layer.parent_layer_id, &layer.operation) {
            (None, None) => {
                if layer.depth != 0 {
                    problems.push(format!(
                        "root layer '{}' has depth {}",
                        layer.layer_id, layer.depth
                    ));
                }
            }
            (Some(parent_id), Some(operation)) => match index_by_id.get(parent_id.as_str()) {
                Some(parent_index) if *parent_index < index => {
                    let parent = &report.layers[*parent_index];
                    if layer.depth != parent.depth + 1 {
                        problems.push(format!(
                            "layer '{}' has depth {} but its parent has depth {}",
                            layer.layer_id, layer.depth, parent.depth
                        ));
                    }
                    if operation.parent_layer_id != *parent_id {
                        problems.push(format!(
                            "layer '{}' operation names parent '{}' instead of '{}'",
                            layer.layer_id, operation.parent_layer_id, parent_id
                        ));
                    }
                    if operation.layer_id != layer.layer_id {
                        problems.push(format!(
                            "layer '{}' operation names a different output layer '{}'",
                            layer.layer_id, operation.layer_id
                        ));
                    }
                    if operation.input_sha256 != parent.artifact_sha256 {
                        problems.push(format!(
                            "layer '{}' operation input digest does not match its parent",
                            layer.layer_id
                        ));
                    }
                    if operation.output_sha256 != layer.artifact_sha256 {
                        problems.push(format!(
                            "layer '{}' operation output digest does not match the layer",
                            layer.layer_id
                        ));
                    }
                    if operation.input_size != parent.size {
                        problems.push(format!(
                            "layer '{}' operation input size does not match its parent",
                            layer.layer_id
                        ));
                    }
                    if operation.output_size != layer.size {
                        problems.push(format!(
                            "layer '{}' operation output size does not match the layer",
                            layer.layer_id
                        ));
                    }
                }
                Some(_) => problems.push(format!(
                    "layer '{}' references a parent recorded after it",
                    layer.layer_id
                )),
                None => problems.push(format!(
                    "layer '{}' references missing parent '{}'",
                    layer.layer_id, parent_id
                )),
            },
            (Some(_), None) => problems.push(format!(
                "layer '{}' has a parent but no operation record",
                layer.layer_id
            )),
            (None, Some(_)) => problems.push(format!(
                "root layer '{}' has an operation record",
                layer.layer_id
            )),
        }
        index_by_id.insert(layer.layer_id.as_str(), index);
    }

    for root in &report.roots {
        match report
            .layers
            .iter()
            .find(|layer| layer.layer_id == root.layer_id)
        {
            Some(layer)
                if layer.parent_layer_id.is_none()
                    && layer.artifact_sha256 == root.artifact_sha256 => {}
            _ => problems.push(format!(
                "root '{}' does not reference a valid root layer",
                root.path
            )),
        }
    }
    for file in &report.files {
        match report
            .layers
            .iter()
            .find(|layer| layer.layer_id == file.layer_id)
        {
            Some(layer) if layer.artifact_sha256 == file.artifact_sha256 => {}
            _ => problems.push(format!(
                "file record '{}' does not match a layer",
                file.path
            )),
        }
    }

    let expected: Vec<_> = report
        .layers
        .iter()
        .filter_map(|layer| layer.operation.as_ref())
        .collect();
    if expected.len() != report.operations.len() {
        problems.push("operations log does not match the number of layer edges".into());
    } else {
        for (edge, logged) in expected.iter().zip(&report.operations) {
            if *edge != logged {
                problems.push("operations log diverges from layer edges".into());
                break;
            }
        }
    }

    problems
}

/// Validate an embedded graph and prove it matches the sealed report.
///
/// The graph is checked in two independent ways:
/// 1. structural validation under the report-sized limits;
/// 2. byte-for-byte semantic comparison against the graph deterministically
///    derived from the report's own records, plus an artifact-store check for
///    every artifact node.
///
/// A legacy report without a graph skips this check entirely.
fn verify_evidence_graph(
    report: &crate::model::CaseReport,
    graph: &layertrace_investigation_graph::InvestigationGraph,
    artifact_hashes: &BTreeSet<String>,
) -> Vec<String> {
    let mut problems = Vec::new();
    let limits = crate::graph_bridge::graph_limits_for_report(report);
    let validation = graph.validate(&limits);
    if !validation.valid {
        let sample: Vec<String> = validation
            .errors
            .iter()
            .take(6)
            .map(|issue| format!("{} ({})", issue.code, issue.message))
            .collect();
        problems.push(format!(
            "embedded graph failed validation with {} error(s): {}",
            validation.errors.len(),
            sample.join("; ")
        ));
    }

    if graph.case_id != report.case_id {
        problems.push(format!(
            "embedded graph case id '{}' does not match report case id '{}'",
            graph.case_id, report.case_id
        ));
    }
    if graph.report_schema_version != report.schema_version {
        problems.push(format!(
            "embedded graph report schema '{}' does not match report schema '{}'",
            graph.report_schema_version, report.schema_version
        ));
    }
    if graph.tool != report.tool {
        problems.push("embedded graph tool info does not match the report tool info".into());
    }

    let evidence_nodes = graph
        .nodes
        .iter()
        .filter(|node| {
            matches!(
                node.payload,
                layertrace_investigation_graph::NodePayload::Evidence(_)
            )
        })
        .count();
    if evidence_nodes != report.evidence.records.len() {
        problems.push(format!(
            "graph has {evidence_nodes} evidence nodes but the ledger has {} records",
            report.evidence.records.len()
        ));
    }
    for node in &graph.nodes {
        if let layertrace_investigation_graph::NodePayload::Artifact(artifact) = &node.payload {
            if !artifact_hashes.contains(&artifact.artifact_sha256) {
                problems.push(format!(
                    "graph artifact '{}' is not present and intact in the artifact store",
                    artifact.artifact_sha256
                ));
            }
        }
    }

    match crate::graph_bridge::build_case_graph(report) {
        Ok(expected) => {
            if graph != &expected {
                problems.push(
                    "embedded graph does not match the graph derived from the report content"
                        .into(),
                );
            }
        }
        Err(error) => problems.push(format!(
            "could not derive the expected graph from the report: {error}"
        )),
    }

    problems
}
