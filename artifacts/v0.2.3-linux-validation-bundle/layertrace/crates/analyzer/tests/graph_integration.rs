//! Analyzer-level integration tests for the V0.2 evidence graph.
//!
//! Fixtures are synthetic (a minimal PE and a small ZIP); nothing is executed
//! and no real evidence is used.

use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use layertrace_analyzer::{
    ARTIFACTS_DIR, CaseReport, REPORT_FILE, ScanOptions, build_case_graph, graph_limits_for_report,
    load_case, scan, source_from_report, verify_case,
};
use layertrace_core::AnalysisLimits;
use layertrace_investigation_graph::{
    BinaryFindingType, InvestigationGraph, NodePayload, NodeType, RelationshipType,
};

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

/// Minimal but structurally valid PE32 image with one high-entropy section
/// containing a synthetic URL and UTF-16LE marker.
fn synthetic_pe() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x600];
    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
    bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    bytes[0x88..0x8C].copy_from_slice(&0x5F00_0000u32.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes());
    bytes[0x96..0x98].copy_from_slice(&0x0102u16.to_le_bytes());
    let optional = 0x98;
    bytes[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
    bytes[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[optional + 28..optional + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
    bytes[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());
    bytes[optional + 92..optional + 96].copy_from_slice(&16u32.to_le_bytes());
    let section = optional + 0xE0;
    bytes[section..section + 5].copy_from_slice(b".text");
    bytes[section + 8..section + 12].copy_from_slice(&0x400u32.to_le_bytes());
    bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[section + 16..section + 20].copy_from_slice(&0x400u32.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    let mut state = 0x1234_5678u32;
    for byte in &mut bytes[0x200..0x600] {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    let url = b"https://example.test/payload";
    bytes[0x300..0x300 + url.len()].copy_from_slice(url);
    let wide: Vec<u8> = "WIDE_TEST_STRING"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    bytes[0x380..0x380 + wide.len()].copy_from_slice(&wide);
    bytes
}

fn synthetic_directory(root: &Path) {
    fs::create_dir(root).unwrap();
    fs::write(root.join("sample.exe"), synthetic_pe()).unwrap();
    let archive = zip_bytes(&[
        ("notes.txt", b"plain text notes for the graph case"),
        (
            "nested.zip",
            &zip_bytes(&[("deep.bin", &[0u8, 1, 2, 3, 250, 251])]),
        ),
    ]);
    fs::write(root.join("payload.zip"), archive).unwrap();
}

fn run_scan(input: &Path, cases: &Path, case_id: &str) -> layertrace_analyzer::ScanOutcome {
    scan(&ScanOptions {
        input: input.to_path_buf(),
        cases_dir: cases.to_path_buf(),
        case_id: Some(case_id.to_string()),
        limits: AnalysisLimits::default(),
    })
    .unwrap()
}

fn expected_evidence_type(finding: BinaryFindingType) -> &'static str {
    match finding {
        BinaryFindingType::Format => "BINARY_FORMAT",
        BinaryFindingType::Section => "BINARY_SECTION",
        BinaryFindingType::ImportLibrary => "IMPORT_TABLE",
        BinaryFindingType::ExportSymbol => "EXPORT_TABLE",
        BinaryFindingType::Indicator => "PACKING_INDICATOR",
        BinaryFindingType::Strings => "STRINGS_EXTRACTED",
        BinaryFindingType::StringCategory => "STRING_INDICATOR",
    }
}

fn check_graph_against_report(report: &CaseReport, graph: &InvestigationGraph) {
    assert_eq!(graph.case_id, report.case_id);
    assert_eq!(graph.report_schema_version, report.schema_version);
    assert_eq!(graph.tool, report.tool);
    assert_eq!(graph.graph_id, graph.compute_id().unwrap());

    let ledger_ids: std::collections::BTreeSet<&str> = report
        .evidence
        .records
        .iter()
        .map(|record| record.evidence_id.as_str())
        .collect();
    let graph_evidence: Vec<&str> = graph
        .nodes
        .iter()
        .filter_map(|node| match &node.payload {
            NodePayload::Evidence(evidence) => Some(evidence.evidence_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(graph_evidence.len(), report.evidence.records.len());
    for record in &report.evidence.records {
        assert!(
            graph_evidence.contains(&record.evidence_id.as_str()),
            "evidence {} missing from graph",
            record.evidence_id
        );
    }

    // Every evidence node mirrors its ledger record.
    for node in &graph.nodes {
        if let NodePayload::Evidence(evidence) = &node.payload {
            let record = report
                .evidence
                .get(&evidence.evidence_id)
                .expect("evidence node traces to ledger");
            assert_eq!(evidence.evidence_type, record.evidence_type.as_str());
            assert_eq!(evidence.confidence, record.confidence);
            assert_eq!(evidence.description, record.description);
            assert_eq!(evidence.source_artifact_sha256, record.artifact_sha256);
            assert_eq!(evidence.parent_evidence_id, record.parent_evidence_id);
        }
    }

    // Every binary finding either has no evidence or points at a real record
    // of the matching evidence type.
    let mut finding_types = std::collections::BTreeSet::new();
    for node in &graph.nodes {
        if let NodePayload::BinaryFinding(finding) = &node.payload {
            finding_types.insert(finding.finding_type);
            if let Some(evidence_id) = &finding.evidence_id {
                let record = report
                    .evidence
                    .get(evidence_id)
                    .expect("finding evidence traces to ledger");
                assert_eq!(
                    record.evidence_type.as_str(),
                    expected_evidence_type(finding.finding_type)
                );
            }
        }
    }
    for expected in [
        BinaryFindingType::Format,
        BinaryFindingType::Section,
        BinaryFindingType::Indicator,
        BinaryFindingType::Strings,
        BinaryFindingType::StringCategory,
    ] {
        assert!(
            finding_types.contains(&expected),
            "missing {expected:?} finding in {finding_types:?}"
        );
    }

    let counts = graph.node_counts();
    assert_eq!(
        counts.get(&NodeType::Layer).copied(),
        Some(report.layers.len())
    );
    assert_eq!(
        counts.get(&NodeType::Operation).copied(),
        Some(report.operations.len())
    );
    assert_eq!(
        counts.get(&NodeType::Evidence).copied(),
        Some(report.evidence.records.len())
    );
    assert!(counts.get(&NodeType::Artifact).copied().unwrap_or(0) > 0);
    assert!(counts.get(&NodeType::BinaryFinding).copied().unwrap_or(0) >= 5);
    assert!(!report.layers.is_empty());

    // Lineage and provenance edges exist.
    let relationships = graph.relationship_counts();
    assert!(
        relationships
            .get(&RelationshipType::Produced)
            .copied()
            .unwrap_or(0)
            >= report.operations.len()
    );
    assert!(
        relationships
            .get(&RelationshipType::References)
            .copied()
            .unwrap_or(0)
            >= report.evidence.records.len()
    );
    assert!(
        relationships
            .get(&RelationshipType::ExtractedFrom)
            .copied()
            .unwrap_or(0)
            >= 1
    );
    assert!(
        (relationships
            .get(&RelationshipType::AnalyzedBy)
            .copied()
            .unwrap_or(0))
            >= 1
    );
    for binary in &report.binaries {
        assert!(graph.nodes.iter().any(|node| {
            matches!(&node.payload, NodePayload::BinaryFinding(finding)
                if finding.finding_type == BinaryFindingType::Format
                    && finding.artifact_sha256 == binary.artifact_sha256)
        }));
    }

    // All edges resolve, and supporting evidence exists in the ledger.
    for edge in &graph.edges {
        assert!(
            graph.node(&edge.source_node_id).is_some(),
            "{}",
            edge.edge_id
        );
        assert!(
            graph.node(&edge.destination_node_id).is_some(),
            "{}",
            edge.edge_id
        );
        for evidence_id in &edge.supporting_evidence_ids {
            assert!(ledger_ids.contains(evidence_id.as_str()));
        }
    }
}

#[test]
fn scanned_case_embeds_a_valid_deterministic_graph() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("evidence");
    synthetic_directory(&input);
    let cases_a = workspace.path().join("cases-a");
    let cases_b = workspace.path().join("cases-b");

    let outcome = run_scan(&input, &cases_a, "case-graph");
    let report = &outcome.report;
    let graph = report.graph.as_ref().expect("new reports carry a graph");
    let limits = graph_limits_for_report(report);
    let validation = graph.validate(&limits);
    assert!(validation.valid, "{:#?}", validation.errors);
    check_graph_against_report(report, graph);

    // Artifact nodes correspond to real files in the artifact store.
    for node in &graph.nodes {
        if let NodePayload::Artifact(artifact) = &node.payload {
            assert!(
                outcome
                    .case_dir
                    .join(ARTIFACTS_DIR)
                    .join(&artifact.artifact_sha256)
                    .is_file(),
                "artifact {} missing from store",
                artifact.artifact_sha256
            );
        }
    }

    // Rebuilding from the report yields an identical graph.
    let rebuilt = build_case_graph(report).unwrap();
    assert_eq!(&rebuilt, graph);
    assert_eq!(source_from_report(report), source_from_report(report));

    // A second identical scan in a separate case directory produces the same
    // graph (nothing time- or order-dependent enters graph identity).
    let second = run_scan(&input, &cases_b, "case-graph");
    let second_graph = second.report.graph.as_ref().unwrap();
    assert_eq!(graph, second_graph);
    assert_eq!(graph.graph_id, second_graph.graph_id);

    // Verification includes and passes the graph check.
    let verification = verify_case(&cases_a, "case-graph").unwrap();
    assert!(verification.valid, "{:#?}", verification.checks);
    let graph_check = verification
        .checks
        .iter()
        .find(|check| check.name == "evidence-graph")
        .expect("evidence-graph check");
    assert!(graph_check.passed);
    assert!(
        graph_check
            .detail
            .contains("verified against the sealed report")
    );
}

#[test]
fn graph_check_is_scoped_to_reports_that_carry_a_graph() {
    // The committed synthetic 0.1.1 fixture predates the graph field.
    let legacy = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy_v011");
    let old = load_case(&legacy, "case-011").unwrap();
    assert!(old.graph.is_none());
    assert!(old.integrity_valid().unwrap());
    let raw: serde_json::Value =
        serde_json::from_slice(&fs::read(legacy.join("case-011").join(REPORT_FILE)).unwrap())
            .unwrap();
    assert!(raw.get("graph").is_none());
    let verification = verify_case(&legacy, "case-011").unwrap();
    assert!(verification.valid, "{:#?}", verification.checks);
    assert_eq!(verification.checks.len(), 7);
    assert!(
        !verification
            .checks
            .iter()
            .any(|check| check.name == "evidence-graph")
    );
}

#[test]
fn tampering_with_the_embedded_graph_is_detected() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("notes.txt");
    fs::write(&input, b"graph seal test").unwrap();
    let cases = workspace.path().join("cases");
    let outcome = run_scan(&input, &cases, "case-graph-seal");
    let report_path = outcome.case_dir.join(REPORT_FILE);

    // Modify graph content without re-sealing: the report seal detects it.
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    assert!(value.get("graph").is_some());
    value["graph"]["case_id"] = serde_json::json!("case-other");
    fs::write(&report_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    let verification = verify_case(&cases, "case-graph-seal").unwrap();
    assert!(!verification.valid);
    assert!(
        verification
            .checks
            .iter()
            .any(|check| check.name == "report-integrity" && !check.passed)
    );

    // Rewrite the graph and re-seal it: the seal is intact, but the graph no
    // longer matches the report content, so the evidence-graph check fails.
    let mut report: CaseReport = serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    report.graph.as_mut().unwrap().case_id = "case-other".to_string();
    report.graph.as_mut().unwrap().graph_id = report.graph.as_ref().unwrap().compute_id().unwrap();
    report.seal().unwrap();
    fs::write(&report_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    let verification = verify_case(&cases, "case-graph-seal").unwrap();
    assert!(!verification.valid);
    let graph_check = verification
        .checks
        .iter()
        .find(|check| check.name == "evidence-graph")
        .expect("evidence-graph check");
    assert!(!graph_check.passed);

    // Mutating a node and recomputing all derived ids is also rejected: the
    // graph still validates internally but diverges from the report content.
    let mut report = load_case(&cases, "case-graph-seal").unwrap();
    let graph = report.graph.as_mut().unwrap();
    let node = graph
        .nodes
        .iter_mut()
        .find(|node| matches!(node.payload, NodePayload::Evidence(_)))
        .unwrap();
    let old_id = node.node_id.clone();
    if let NodePayload::Evidence(evidence) = &mut node.payload {
        evidence.description.push_str(" (edited)");
    }
    let new_id = node.payload.compute_id();
    node.node_id = new_id.clone();
    for edge in &mut graph.edges {
        if edge.source_node_id == old_id {
            edge.source_node_id = new_id.clone();
        }
        if edge.destination_node_id == old_id {
            edge.destination_node_id = new_id.clone();
        }
        edge.edge_id = edge.compute_id();
    }
    graph.graph_id = graph.compute_id().unwrap();
    report.seal().unwrap();
    let verification = verify_case(&cases, "case-graph-seal").unwrap();
    assert!(
        !verification.valid,
        "a re-sealed graph edited away from the report must fail: {:#?}",
        verification.checks
    );
    let graph_check = verification
        .checks
        .iter()
        .find(|check| check.name == "evidence-graph")
        .unwrap();
    assert!(!graph_check.passed);
    assert!(
        graph_check
            .detail
            .contains("does not match the graph derived from the report"),
        "{}",
        graph_check.detail
    );
}
