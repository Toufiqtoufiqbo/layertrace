//! CLI graph behaviour for legacy (pre-V0.2) and tampered cases.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use layertrace_analyzer::{CaseReport, REPORT_FILE};
use layertrace_investigation_graph::{GraphLimits, GraphNode, InvestigationGraph, NodePayload};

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

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn legacy_cases(workspace: &Path) -> PathBuf {
    let cases = workspace.join("cases");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/analyzer/tests/fixtures/legacy_v011");
    copy_tree(&fixture, &cases);
    cases
}

fn tamper_summary(cases: &Path, case_id: &str) {
    let report_path = cases.join(case_id).join(REPORT_FILE);
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    value["summary"]["files_analyzed"] = serde_json::json!(12345);
    fs::write(&report_path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

fn scan_small_case(cases: &Path, workspace: &Path, case_id: &str) {
    let input = workspace.join(format!("{case_id}.txt"));
    fs::write(&input, b"graph cli tamper input").unwrap();
    let output = run(layertrace()
        .arg("scan")
        .arg(&input)
        .arg("--cases-dir")
        .arg(cases)
        .arg("--case-id")
        .arg(case_id)
        .arg("--quiet"));
    assert!(output.status.success(), "scan failed: {}", stderr(&output));
}

fn snapshot_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(base: &Path, directory: &Path, entries: &mut Vec<(String, Vec<u8>)>) {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                walk(base, &path, entries);
            } else {
                let relative = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                entries.push((relative, fs::read(&path).unwrap()));
            }
        }
    }
    let mut entries = Vec::new();
    walk(root, root, &mut entries);
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    entries
}

#[test]
fn graph_commands_read_legacy_reports_without_modifying_them() {
    let workspace = tempfile::tempdir().unwrap();
    let cases = legacy_cases(workspace.path());
    let report_path = cases.join("case-011").join(REPORT_FILE);
    let original_report = fs::read(&report_path).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&original_report).unwrap();
    assert!(report.get("graph").is_none());
    let expected_evidence = report["evidence"]["records"].as_array().unwrap().len();

    // The legacy report predates embedded graphs, so the CLI derives the
    // graph from the sealed report content on demand.
    let show = graph_command(&cases, &["show", "case-011", "--json"]);
    assert!(show.status.success(), "stderr: {}", stderr(&show));
    let summary = json_output(&show);
    assert_eq!(summary["case_id"], "case-011");
    assert_eq!(summary["embedded_in_report"], false);
    assert_eq!(
        summary["node_counts"]["EVIDENCE"].as_u64().unwrap() as usize,
        expected_evidence
    );
    assert_eq!(
        summary["node_counts"]["LAYER"].as_u64().unwrap() as usize,
        report["layers"].as_array().unwrap().len()
    );
    assert_eq!(
        summary["node_counts"]["OPERATION"].as_u64().unwrap() as usize,
        report["operations"].as_array().unwrap().len()
    );

    let validate = graph_command(&cases, &["validate", "case-011"]);
    assert!(validate.status.success(), "stderr: {}", stderr(&validate));
    let validation = json_output(&validate);
    assert_eq!(validation["valid"], true);
    assert_eq!(validation["embedded_in_report"], false);
    assert!(validation["errors"].as_array().unwrap().is_empty());

    let build = graph_command(&cases, &["build", "case-011"]);
    assert!(build.status.success(), "stderr: {}", stderr(&build));
    let graph: InvestigationGraph = serde_json::from_slice(&build.stdout).unwrap();
    let validation = graph.validate(&GraphLimits::default());
    assert!(validation.valid, "{:?}", validation.errors);

    let export = graph_command(&cases, &["export", "case-011"]);
    assert!(export.status.success(), "stderr: {}", stderr(&export));
    let exported = json_output(&export);
    assert_eq!(exported["schema_version"], "layertrace.graph.export.v1");
    assert_eq!(exported["source"]["case_id"], "case-011");
    assert_eq!(exported["source"]["report_sealed"], true);
    assert_eq!(exported["validation"]["valid"], true);

    // None of the graph commands modify the stored legacy case.
    assert_eq!(fs::read(&report_path).unwrap(), original_report);
}

#[test]
fn graph_commands_refuse_tampered_reports() {
    let workspace = tempfile::tempdir().unwrap();
    let cases = workspace.path().join("cases");
    scan_small_case(&cases, workspace.path(), "case-tampered");
    tamper_summary(&cases, "case-tampered");

    for args in [
        vec!["build", "case-tampered"],
        vec!["validate", "case-tampered"],
        vec!["show", "case-tampered", "--json"],
        vec!["export", "case-tampered"],
    ] {
        let output = graph_command(&cases, &args);
        assert_eq!(
            output.status.code(),
            Some(4),
            "args {args:?}: stdout {} stderr {}",
            stdout(&output),
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("failed report seal verification"),
            "args {args:?}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn graph_commands_detect_a_resealed_graph_that_does_not_match_the_report() {
    let workspace = tempfile::tempdir().unwrap();
    let cases = workspace.path().join("cases");
    scan_small_case(&cases, workspace.path(), "case-resealed");
    let report_path = cases.join("case-resealed").join(REPORT_FILE);

    // Edit one evidence node description in the embedded graph without
    // updating its content-derived identifier, then re-seal the report.
    let mut report: CaseReport = serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    let graph = report.graph.as_mut().expect("embedded graph");
    let node = graph
        .nodes
        .iter_mut()
        .find(|node| matches!(node.payload, NodePayload::Evidence(_)))
        .expect("evidence node");
    let old_id = node.node_id.clone();
    if let NodePayload::Evidence(evidence) = &mut node.payload {
        evidence.description.push_str(" (edited)");
    }
    assert_eq!(node.node_id, old_id, "stored node id was left untouched");
    assert_ne!(node.payload.compute_id(), old_id);
    report.seal().unwrap();
    fs::write(&report_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();

    let validate = graph_command(&cases, &["validate", "case-resealed"]);
    assert_eq!(
        validate.status.code(),
        Some(4),
        "stderr: {}",
        stderr(&validate)
    );
    let validation = json_output(&validate);
    assert_eq!(validation["valid"], false);
    assert_eq!(validation["embedded_in_report"], true);
    let codes: Vec<String> = validation["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|issue| issue["code"].as_str().unwrap().to_string())
        .collect();
    assert!(
        codes.iter().any(|code| code == "EMBEDDED_NODE_ID_MISMATCH"),
        "codes: {codes:?}"
    );
    assert!(
        codes.iter().any(|code| code == "EMBEDDED_GRAPH_MISMATCH"),
        "codes: {codes:?}"
    );

    for args in [
        vec!["build", "case-resealed"],
        vec!["show", "case-resealed", "--json"],
        vec!["export", "case-resealed"],
    ] {
        let output = graph_command(&cases, &args);
        assert_eq!(
            output.status.code(),
            Some(4),
            "args {args:?}: stdout {} stderr {}",
            stdout(&output),
            stderr(&output)
        );
        assert!(
            stderr(&output)
                .contains("embedded graph does not match the graph derived from the report"),
            "args {args:?}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn graph_reads_are_read_only_and_export_claims_are_accurate() {
    let workspace = tempfile::tempdir().unwrap();
    let cases = workspace.path().join("cases");
    scan_small_case(&cases, workspace.path(), "case-readonly");
    let case_dir = cases.join("case-readonly");
    let before = snapshot_tree(&case_dir);
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(case_dir.join(REPORT_FILE)).unwrap()).unwrap();
    let digest = report["roots"][0]["artifact_sha256"]
        .as_str()
        .expect("root digest")
        .to_string();
    assert!(
        report["graph"].is_object(),
        "new case carries an embedded graph"
    );

    for args in [
        vec!["build", "case-readonly"],
        vec!["validate", "case-readonly"],
        vec!["show", "case-readonly", "--json"],
        vec!["trace", "case-readonly", digest.as_str(), "--json"],
    ] {
        let output = graph_command(&cases, &args);
        assert!(
            output.status.success(),
            "args {args:?}: stdout {} stderr {}",
            stdout(&output),
            stderr(&output)
        );
    }

    let validation = json_output(&graph_command(&cases, &["validate", "case-readonly"]));
    assert_eq!(validation["valid"], true);
    assert_eq!(validation["embedded_in_report"], true);

    let bounded = json_output(&graph_command(
        &cases,
        &[
            "trace",
            "case-readonly",
            &digest,
            "--json",
            "--max-results",
            "1",
            "--max-depth",
            "1",
        ],
    ));
    assert_eq!(bounded["limits"]["max_query_results"], 1);
    assert_eq!(bounded["limits"]["max_traversal_depth"], 1);
    for key in [
        "origin_paths",
        "derived_artifacts",
        "evidence",
        "operations",
        "binary_findings",
        "ancestors",
        "descendants",
    ] {
        let items = bounded[key]["items"]
            .as_array()
            .unwrap_or_else(|| panic!("missing {key} in trace: {bounded}"));
        assert!(items.len() <= 1, "{key} was not bounded: {bounded}");
    }

    let out_path = workspace.path().join("export.json");
    let export = graph_command(
        &cases,
        &[
            "export",
            "case-readonly",
            "--out",
            out_path.to_str().unwrap(),
        ],
    );
    assert!(export.status.success(), "stderr: {}", stderr(&export));
    let exported: serde_json::Value =
        serde_json::from_slice(&fs::read(&out_path).unwrap()).unwrap();
    assert_eq!(exported["schema_version"], "layertrace.graph.export.v1");
    assert_eq!(exported["source"]["case_id"], "case-readonly");
    assert_eq!(exported["source"]["report_sealed"], true);
    assert_eq!(exported["source"]["authenticated"], false);
    assert_eq!(
        exported["source"]["report_integrity_sha256"],
        report["integrity"]["value"]
    );
    assert_eq!(
        exported["source"]["report_schema_version"],
        report["schema_version"]
    );
    assert!(
        exported["source"]["note"]
            .as_str()
            .unwrap()
            .contains("unsigned"),
        "{exported}"
    );
    assert_eq!(exported["graph"], report["graph"]);
    assert_eq!(exported["validation"]["valid"], true);
    assert_eq!(
        snapshot_tree(&case_dir),
        before,
        "graph reads and exports must not modify the case directory"
    );
}

#[test]
fn graph_commands_reject_corrupt_cases_traversal_and_io_errors() {
    let workspace = tempfile::tempdir().unwrap();
    let cases = workspace.path().join("cases");

    let missing = graph_command(&cases, &["validate", "no-such-case"]);
    assert_eq!(missing.status.code(), Some(3));

    for bad in ["../escape", "a/b", ".."] {
        let output = graph_command(&cases, &["validate", bad]);
        assert_eq!(
            output.status.code(),
            Some(1),
            "invalid case id {bad}: stderr {}",
            stderr(&output)
        );
        assert!(
            stdout(&output).is_empty(),
            "invalid case id {bad} printed stdout: {}",
            stdout(&output)
        );
    }

    let corrupt_dir = cases.join("case-corrupt");
    fs::create_dir_all(&corrupt_dir).unwrap();
    fs::write(corrupt_dir.join(REPORT_FILE), b"{ this is not a report").unwrap();
    for args in [
        vec!["validate", "case-corrupt"],
        vec!["build", "case-corrupt"],
        vec!["show", "case-corrupt", "--json"],
        vec!["export", "case-corrupt"],
    ] {
        let output = graph_command(&cases, &args);
        assert_eq!(
            output.status.code(),
            Some(1),
            "args {args:?}: stderr {}",
            stderr(&output)
        );
        assert!(
            stdout(&output).is_empty(),
            "args {args:?} printed stdout: {}",
            stdout(&output)
        );
        assert!(
            stderr(&output).contains("case-corrupt"),
            "args {args:?}: {}",
            stderr(&output)
        );
    }

    fs::create_dir_all(cases.join("case-empty")).unwrap();
    let empty = graph_command(&cases, &["validate", "case-empty"]);
    assert_eq!(empty.status.code(), Some(1));
    assert!(
        stderr(&empty).contains("report.json is missing"),
        "{}",
        stderr(&empty)
    );

    scan_small_case(&cases, workspace.path(), "case-out-error");
    let before = snapshot_tree(&cases.join("case-out-error"));
    let bad_out = workspace.path().join("missing-dir").join("out.json");
    let output = graph_command(
        &cases,
        &[
            "export",
            "case-out-error",
            "--out",
            bad_out.to_str().unwrap(),
        ],
    );
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(!bad_out.exists());
    assert_eq!(snapshot_tree(&cases.join("case-out-error")), before);
}

#[test]
fn graph_commands_reject_a_sealed_well_formed_but_mismatched_embedded_graph() {
    let workspace = tempfile::tempdir().unwrap();
    let cases = workspace.path().join("cases");
    scan_small_case(&cases, workspace.path(), "case-valid-mismatch");
    let report_path = cases.join("case-valid-mismatch").join(REPORT_FILE);
    let mut report: CaseReport = serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    let digest = report.roots[0].artifact_sha256.clone();
    let mut graph = report.graph.take().expect("embedded graph");
    let position = graph
        .nodes
        .iter()
        .position(|node| matches!(node.payload, NodePayload::Evidence(_)))
        .expect("evidence node");
    let old_id = graph.nodes[position].node_id.clone();
    let mut payload = graph.nodes[position].payload.clone();
    if let NodePayload::Evidence(evidence) = &mut payload {
        evidence.description.push_str(" (validly recomputed)");
    }
    let new_node = GraphNode::new(payload);
    let new_id = new_node.node_id.clone();
    graph.nodes[position] = new_node;
    for edge in &mut graph.edges {
        if edge.source_node_id == old_id {
            edge.source_node_id = new_id.clone();
        }
        if edge.destination_node_id == old_id {
            edge.destination_node_id = new_id.clone();
        }
        edge.edge_id = edge.compute_id();
    }
    graph
        .nodes
        .sort_by(|left, right| left.node_id.cmp(&right.node_id));
    graph
        .edges
        .sort_by(|left, right| left.edge_id.cmp(&right.edge_id));
    graph.graph_id = graph.compute_id().unwrap();
    assert!(
        graph.validate(&GraphLimits::default()).valid,
        "the tampered embedded graph must remain locally valid"
    );
    report.graph = Some(graph);
    report.seal().unwrap();
    fs::write(&report_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();

    let validate = graph_command(&cases, &["validate", "case-valid-mismatch"]);
    assert_eq!(
        validate.status.code(),
        Some(4),
        "stderr: {}",
        stderr(&validate)
    );
    let validation = json_output(&validate);
    assert_eq!(validation["valid"], false);
    assert_eq!(validation["embedded_in_report"], true);
    let codes: Vec<String> = validation["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|issue| issue["code"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(codes, vec!["EMBEDDED_GRAPH_MISMATCH".to_string()]);

    for args in [
        vec!["build", "case-valid-mismatch"],
        vec!["show", "case-valid-mismatch", "--json"],
        vec!["export", "case-valid-mismatch"],
        vec!["trace", "case-valid-mismatch", digest.as_str()],
    ] {
        let output = graph_command(&cases, &args);
        assert_eq!(
            output.status.code(),
            Some(4),
            "args {args:?}: stdout {} stderr {}",
            stdout(&output),
            stderr(&output)
        );
        assert!(
            stderr(&output)
                .contains("embedded graph does not match the graph derived from the report"),
            "args {args:?}: {}",
            stderr(&output)
        );
    }
}
