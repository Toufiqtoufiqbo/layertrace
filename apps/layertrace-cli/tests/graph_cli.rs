//! CLI integration tests for `layertrace graph`.
//!
//! The input fixtures are synthetic (a minimal PE32 image and a Base64 text
//! file). Nothing is executed and no network is used.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use layertrace_analyzer::REPORT_FILE;
use layertrace_investigation_graph::{GraphExport, GraphLimits};

fn layertrace() -> Command {
    Command::new(env!("CARGO_BIN_EXE_layertrace"))
}

fn run(command: &mut Command) -> Output {
    command.output().expect("failed to run layertrace")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Minimal but structurally valid PE32 image with one section.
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
    bytes
}

fn synthetic_input(root: &Path) {
    fs::create_dir(root).unwrap();
    fs::write(root.join("sample.exe"), synthetic_pe()).unwrap();
    let decoded = b"LayerTrace graph CLI decoded payload: deterministic evidence only.\n";
    let encoded = STANDARD.encode(decoded);
    fs::write(root.join("encoded.txt"), encoded.as_bytes()).unwrap();
}

fn scan_case(input: &Path, cases: &Path, case_id: &str) {
    let output = run(layertrace()
        .arg("scan")
        .arg(input)
        .arg("--cases-dir")
        .arg(cases)
        .arg("--case-id")
        .arg(case_id)
        .arg("--quiet"));
    assert!(output.status.success(), "scan failed: {}", stderr(&output));
}

fn graph_command(cases: &Path, args: &[&str]) -> Output {
    run(layertrace()
        .arg("graph")
        .args(args)
        .arg("--cases-dir")
        .arg(cases))
}

fn json_output(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout was not JSON ({error})\nstdout: {}\nstderr: {}",
            stdout(output),
            stderr(output)
        )
    })
}

fn load_report(cases: &Path, case_id: &str) -> serde_json::Value {
    serde_json::from_slice(&fs::read(cases.join(case_id).join(REPORT_FILE)).unwrap()).unwrap()
}

#[test]
fn graph_subcommands_work_on_a_real_sealed_case() {
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("evidence");
    synthetic_input(&input);
    let cases = workspace.path().join("cases");
    scan_case(&input, &cases, "case-graph-cli");

    let report = load_report(&cases, "case-graph-cli");
    assert_eq!(report["schema_version"], "layertrace.report.v1");
    let embedded_graph = report["graph"].clone();
    assert!(embedded_graph.is_object(), "new report carries a graph");

    // The case has a multi-layer Base64 decode and a PE with binary findings.
    let roots = report["roots"].as_array().unwrap();
    let pe_root = roots
        .iter()
        .find(|root| root["kind"] == "PE")
        .expect("PE root recorded");
    let pe_digest = pe_root["artifact_sha256"].as_str().unwrap().to_string();
    assert!(
        report["layers"].as_array().unwrap().len() > roots.len(),
        "expected at least one derived layer"
    );
    let evidence_count = report["evidence"]["records"].as_array().unwrap().len();
    assert!(evidence_count >= 8, "evidence count {evidence_count}");

    // ---------------------------------------------------------------- build
    let build_a = graph_command(&cases, &["build", "case-graph-cli"]);
    assert!(build_a.status.success(), "stderr: {}", stderr(&build_a));
    let build_b = graph_command(&cases, &["build", "case-graph-cli"]);
    assert!(build_b.status.success());
    assert_eq!(
        build_a.stdout, build_b.stdout,
        "build must be deterministic"
    );
    let graph = json_output(&build_a);
    assert_eq!(graph, embedded_graph, "built graph equals embedded graph");
    assert_eq!(graph["schema_version"], "layertrace.graph.v1");
    assert_eq!(graph["case_id"], "case-graph-cli");
    assert_eq!(graph["report_schema_version"], "layertrace.report.v1");
    assert!(graph["graph_id"].as_str().unwrap().len() == 64);
    assert_eq!(graph["tool"]["name"], "LayerTrace");
    let nodes = graph["nodes"].as_array().unwrap();
    let edges = graph["edges"].as_array().unwrap();
    assert!(!nodes.is_empty() && !edges.is_empty());

    // ------------------------------------------------------------- validate
    let validate_a = graph_command(&cases, &["validate", "case-graph-cli"]);
    assert!(
        validate_a.status.success(),
        "stderr: {}",
        stderr(&validate_a)
    );
    let validate_b = graph_command(&cases, &["validate", "case-graph-cli"]);
    assert_eq!(validate_a.stdout, validate_b.stdout);
    let validation = json_output(&validate_a);
    assert_eq!(validation["valid"], true);
    assert_eq!(validation["embedded_in_report"], true);
    assert_eq!(validation["case_id"], "case-graph-cli");
    assert_eq!(validation["graph_id"], graph["graph_id"]);
    assert_eq!(
        validation["nodes_checked"].as_u64().unwrap() as usize,
        nodes.len()
    );
    assert_eq!(
        validation["edges_checked"].as_u64().unwrap() as usize,
        edges.len()
    );
    assert!(validation["errors"].as_array().unwrap().is_empty());
    assert!(
        validation["warnings"].as_array().unwrap().is_empty(),
        "default graph limits must not warn: {validation}"
    );

    // ----------------------------------------------------------------- show
    let show_json = graph_command(&cases, &["show", "case-graph-cli", "--json"]);
    assert!(show_json.status.success());
    let summary = json_output(&show_json);
    assert_eq!(summary["schema_version"], "layertrace.graph.summary.v1");
    assert_eq!(summary["case_id"], "case-graph-cli");
    assert_eq!(summary["graph_id"], graph["graph_id"]);
    assert_eq!(summary["embedded_in_report"], true);
    assert_eq!(summary["nodes"].as_u64().unwrap() as usize, nodes.len());
    assert_eq!(summary["edges"].as_u64().unwrap() as usize, edges.len());
    assert_eq!(
        summary["node_counts"]["EVIDENCE"].as_u64().unwrap() as usize,
        evidence_count
    );
    assert!(summary["node_counts"]["ARTIFACT"].as_u64().unwrap() >= 3);
    assert!(summary["node_counts"]["BINARY_FINDING"].as_u64().unwrap() >= 3);
    assert!(
        summary["relationship_counts"]["REFERENCES"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(summary["relationship_counts"]["PRODUCED"].as_u64().unwrap() >= 3);

    let show_text = graph_command(&cases, &["show", "case-graph-cli"]);
    assert!(show_text.status.success());
    let text = stdout(&show_text);
    assert!(text.contains("case: case-graph-cli"), "{text}");
    assert!(text.contains("graph: "), "{text}");
    assert!(text.contains("EVIDENCE:"), "{text}");
    assert!(text.contains("BINARY_FINDING:"), "{text}");

    // ---------------------------------------------------------------- trace
    let trace = graph_command(&cases, &["trace", "case-graph-cli", &pe_digest, "--json"]);
    assert!(trace.status.success(), "stderr: {}", stderr(&trace));
    let traced = json_output(&trace);
    assert_eq!(traced["schema_version"], "layertrace.graph.trace.v1");
    assert_eq!(traced["case_id"], "case-graph-cli");
    assert_eq!(traced["graph_id"], graph["graph_id"]);
    assert_eq!(traced["artifact_sha256"], pe_digest);
    let node_id = traced["artifact_node_id"].as_str().unwrap();
    assert!(node_id.starts_with("nd-"), "{node_id}");
    assert_eq!(traced["limits"]["max_traversal_depth"], 64);
    assert_eq!(traced["limits"]["max_query_results"], 1000);

    let trace_evidence = traced["evidence"]["items"].as_array().unwrap();
    assert!(!trace_evidence.is_empty());
    for item in trace_evidence {
        assert_eq!(item["source_artifact_sha256"], pe_digest);
        assert!(item["evidence_id"].as_str().unwrap().starts_with("ev-"));
    }
    let trace_findings = traced["binary_findings"]["items"].as_array().unwrap();
    assert!(!trace_findings.is_empty());
    for finding in trace_findings {
        assert_eq!(finding["artifact_sha256"], pe_digest);
    }
    assert!(
        !traced["ancestors"]["items"].as_array().unwrap().is_empty(),
        "root artifact is referenced by its layer and evidence"
    );
    assert!(
        traced["derived_artifacts"]["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        traced["origin_paths"]["items"].as_array().unwrap().len(),
        1,
        "a root artifact has no parent lineage"
    );

    // Trace a derived artifact: its origin path is [derived, original].
    let derived_digest = nodes
        .iter()
        .find(|node| node["node_type"] == "ARTIFACT" && node["origin"] == "DERIVED")
        .expect("the Base64 layer produced a derived artifact");
    let derived_digest = derived_digest["artifact_sha256"].as_str().unwrap();
    let decoded_trace = graph_command(
        &cases,
        &["trace", "case-graph-cli", derived_digest, "--json"],
    );
    assert!(
        decoded_trace.status.success(),
        "stderr: {}",
        stderr(&decoded_trace)
    );
    let decoded = json_output(&decoded_trace);
    let paths = decoded["origin_paths"]["items"].as_array().unwrap();
    assert_eq!(paths.len(), 1, "{decoded}");
    assert_eq!(paths[0].as_array().unwrap().len(), 2);
    assert_eq!(paths[0][0], derived_digest);
    let parent_digest = paths[0][1].as_str().unwrap();
    assert_eq!(parent_digest.len(), 64);
    let decoded_layers = report["layers"].as_array().unwrap();
    assert!(
        decoded_layers
            .iter()
            .any(|layer| layer["artifact_sha256"] == derived_digest),
        "derived artifact traces back to a recorded layer"
    );
    assert!(
        !decoded["operations"]["items"]
            .as_array()
            .unwrap()
            .is_empty(),
        "the derived artifact was produced by a recorded operation"
    );
    let derived_artifacts = traced["derived_artifacts"]["items"].as_array().unwrap();
    assert!(
        derived_artifacts.is_empty(),
        "root artifact has no derived descendants through lineage"
    );
    let derived_trace = graph_command(
        &cases,
        &["trace", "case-graph-cli", parent_digest, "--json"],
    );
    assert!(derived_trace.status.success());
    let derived_parent = json_output(&derived_trace);
    let children = derived_parent["derived_artifacts"]["items"]
        .as_array()
        .unwrap();
    assert!(
        children
            .iter()
            .any(|artifact| artifact["artifact_sha256"] == derived_digest),
        "the original Base64 input lists its decoded artifact"
    );

    // Bounded trace options are applied and clamped.
    let bounded = graph_command(
        &cases,
        &[
            "trace",
            "case-graph-cli",
            &pe_digest,
            "--json",
            "--max-results",
            "1",
            "--max-depth",
            "1",
        ],
    );
    assert!(bounded.status.success(), "stderr: {}", stderr(&bounded));
    let bounded = json_output(&bounded);
    assert_eq!(bounded["limits"]["max_query_results"], 1);
    assert_eq!(bounded["limits"]["max_traversal_depth"], 1);
    assert_eq!(bounded["evidence"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(bounded["evidence"]["truncated"], true);
    assert!(bounded["descendants"]["items"].as_array().unwrap().len() <= 1);
    assert_eq!(bounded["descendants"]["truncated"], true);

    let clamped = graph_command(
        &cases,
        &[
            "trace",
            "case-graph-cli",
            &pe_digest,
            "--json",
            "--max-results",
            "999999999",
            "--max-depth",
            "99999",
        ],
    );
    assert!(clamped.status.success());
    let clamped = json_output(&clamped);
    assert_eq!(
        clamped["limits"]["max_query_results"],
        GraphLimits::HARD_MAX_QUERY_RESULTS
    );
    assert_eq!(
        clamped["limits"]["max_traversal_depth"],
        GraphLimits::HARD_MAX_DEPTH
    );

    let trace_text = graph_command(&cases, &["trace", "case-graph-cli", &pe_digest]);
    assert!(trace_text.status.success());
    let text = stdout(&trace_text);
    assert!(text.contains("artifact: "), "{text}");
    assert!(text.contains("node: nd-"), "{text}");
    assert!(text.contains("evidence records:"), "{text}");
    assert!(text.contains("binary findings:"), "{text}");

    // Unknown artifact and malformed digest errors.
    let zero = "0".repeat(64);
    let missing = graph_command(&cases, &["trace", "case-graph-cli", &zero]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        stderr(&missing).contains("has no artifact with digest"),
        "{}",
        stderr(&missing)
    );
    let malformed = graph_command(&cases, &["trace", "case-graph-cli", "not-a-digest"]);
    assert_eq!(malformed.status.code(), Some(2));
    assert!(
        stderr(&malformed).contains("expected 64 lowercase hexadecimal"),
        "{}",
        stderr(&malformed)
    );

    // --------------------------------------------------------------- export
    let export_a = graph_command(&cases, &["export", "case-graph-cli"]);
    assert!(export_a.status.success(), "stderr: {}", stderr(&export_a));
    let export_b = graph_command(&cases, &["export", "case-graph-cli"]);
    assert_eq!(export_a.stdout, export_b.stdout, "export is deterministic");
    let export = json_output(&export_a);
    assert_eq!(export["schema_version"], "layertrace.graph.export.v1");
    assert_eq!(export["source"]["case_id"], "case-graph-cli");
    assert_eq!(
        export["source"]["report_schema_version"],
        "layertrace.report.v1"
    );
    assert_eq!(export["source"]["report_sealed"], true);
    assert_eq!(export["source"]["authenticated"], false);
    assert_eq!(
        export["source"]["report_integrity_sha256"],
        report["integrity"]["value"]
    );
    assert_eq!(export["validation"]["valid"], true);
    assert_eq!(export["graph"], embedded_graph);

    // The exported document round-trips through the library and revalidates.
    let text = String::from_utf8(export_a.stdout.clone()).unwrap();
    let parsed = GraphExport::from_json(&text).unwrap();
    let revalidation = parsed.revalidate(&GraphLimits::default());
    assert!(revalidation.valid, "{:?}", revalidation.errors);
    assert_eq!(parsed.graph.case_id, "case-graph-cli");
    assert_eq!(serde_json::to_value(&parsed.graph).unwrap(), embedded_graph);

    // --out writes the same document to a file.
    let out_path = workspace.path().join("export.json");
    let export_file = graph_command(
        &cases,
        &[
            "export",
            "case-graph-cli",
            "--out",
            out_path.to_str().unwrap(),
        ],
    );
    assert!(
        export_file.status.success(),
        "stderr: {}",
        stderr(&export_file)
    );
    assert!(stdout(&export_file).contains("graph export written to"));
    let written = fs::read_to_string(&out_path).unwrap();
    assert_eq!(written, text.trim_end_matches('\n'));
    assert_eq!(written, stdout(&export_b).trim_end_matches('\n'));

    // ------------------------------------------------------------- errors
    let unknown = graph_command(&cases, &["show", "no-such-case", "--json"]);
    assert_eq!(
        unknown.status.code(),
        Some(3),
        "stderr: {}",
        stderr(&unknown)
    );
    let unknown = graph_command(&cases, &["build", "no-such-case"]);
    assert_eq!(unknown.status.code(), Some(3));
}
