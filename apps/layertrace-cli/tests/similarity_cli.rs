//! CLI integration tests for `layertrace similarity`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use layertrace_investigation_graph::{GraphLimits, InvestigationGraph};
use layertrace_similarity::synthetic::elf_baseline;
use layertrace_similarity::{
    CORPUS_SCHEMA_VERSION, CorpusSearchResult, Fingerprint, PairwiseComparison,
    parse_result_document, validate_comparison, validate_corpus_result, validate_fingerprint,
};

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

fn write_fixtures(root: &Path) -> (Vec<u8>, Vec<u8>) {
    let left_spec = layertrace_similarity::synthetic::SyntheticPeSpec::baseline(1);
    let mut right_spec = left_spec.clone();
    right_spec.timestamp = 0x6600_0001;
    right_spec.image_base = Some(0x1_8000_0000);
    let left = layertrace_similarity::synthetic::build_pe(&left_spec);
    let right = layertrace_similarity::synthetic::build_pe(&right_spec);
    fs::write(root.join("left.exe"), &left).expect("write left");
    fs::write(root.join("right.exe"), &right).expect("write right");
    (left, right)
}

#[test]
fn fingerprint_compare_report_and_graph_outputs_work() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let root = workspace.path();
    let (left, right) = write_fixtures(root);
    let left_path = root.join("left.exe");
    let right_path = root.join("right.exe");

    // JSON fingerprint.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("fingerprint")
            .arg(&left_path)
            .arg("--json"),
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let fingerprint: Fingerprint = serde_json::from_str(&stdout(&output)).expect("fingerprint JSON");
    validate_fingerprint(&fingerprint).expect("fingerprint validates");
    assert_eq!(fingerprint.parser.format, "PE");
    assert_eq!(fingerprint.raw.file_metadata.pe_timestamp, Some(0x6500_0000));
    assert_eq!(fs::read(&left_path).expect("left unchanged"), left);

    // Human fingerprint.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("fingerprint")
            .arg(&left_path),
    );
    assert!(output.status.success());
    let human = stdout(&output);
    assert!(human.contains("exact identity: sha256="));
    assert!(human.contains("raw fingerprint sha256:"));
    assert!(human.contains("normalized fingerprint sha256:"));

    // Compare JSON.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("compare")
            .arg(&left_path)
            .arg(&right_path)
            .arg("--json"),
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let comparison: PairwiseComparison =
        serde_json::from_str(&stdout(&output)).expect("comparison JSON");
    validate_comparison(&comparison).expect("comparison validates");
    assert!(!comparison.exact_identity.identical);
    assert_eq!(comparison.overall_score, Some(1.0));
    assert!(comparison
        .raw_field_differences
        .iter()
        .any(|field| field == "raw.file_metadata.pe_timestamp"));
    assert_eq!(fs::read(&left_path).expect("left unchanged"), left);
    assert_eq!(fs::read(&right_path).expect("right unchanged"), right);

    // Human compare.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("compare")
            .arg(&left_path)
            .arg(&right_path),
    );
    assert!(output.status.success());
    let human = stdout(&output);
    assert!(human.contains("LayerTrace structural similarity comparison"));
    assert!(human.contains("overall structural similarity: 1.000000"));
    assert!(human.contains("raw field differences"));
    assert!(human.contains("limitations:"));

    // Compare with saved result and Evidence Graph outputs.
    let result_path = root.join("comparison.json");
    let graph_path = root.join("comparison-graph.json");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("compare")
            .arg(&left_path)
            .arg(&right_path)
            .arg("--json")
            .arg("--out")
            .arg(&result_path)
            .arg("--graph-out")
            .arg(&graph_path),
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(result_path.is_file());
    assert!(graph_path.is_file());
    let saved: PairwiseComparison =
        serde_json::from_slice(&fs::read(&result_path).expect("read result")).expect("saved JSON");
    validate_comparison(&saved).expect("saved comparison validates");
    let graph: InvestigationGraph =
        serde_json::from_slice(&fs::read(&graph_path).expect("read graph")).expect("graph JSON");
    let graph_validation = graph.validate(&GraphLimits::default());
    assert!(graph_validation.valid, "{:?}", graph_validation.errors);

    // Report renders the saved result and can emit the same graph.
    let report_output = run(
        layertrace()
            .arg("similarity")
            .arg("report")
            .arg(&result_path),
    );
    assert!(report_output.status.success(), "stderr: {}", stderr(&report_output));
    let report_text = stdout(&report_output);
    assert!(report_text.contains("LayerTrace structural similarity comparison"));
    assert!(report_text.contains(&comparison.comparison_id));
    assert!(report_text.contains("raw field differences"));

    let graph_from_report = root.join("report-graph.json");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("report")
            .arg(&result_path)
            .arg("--graph-out")
            .arg(&graph_from_report),
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert_eq!(
        fs::read(&graph_path).expect("graph bytes"),
        fs::read(&graph_from_report).expect("report graph bytes")
    );

    let output = run(
        layertrace()
            .arg("similarity")
            .arg("report")
            .arg(&result_path)
            .arg("--json"),
    );
    assert!(output.status.success());
    parse_result_document(&stdout(&output)).expect("normalized report JSON parses");
}

#[test]
fn compare_rejects_overwriting_inputs_and_bad_inputs_with_clear_codes() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let root = workspace.path();
    let (left, _) = write_fixtures(root);
    let left_path = root.join("left.exe");
    let right_path = root.join("right.exe");

    let output = run(
        layertrace()
            .arg("similarity")
            .arg("compare")
            .arg(&left_path)
            .arg(&right_path)
            .arg("--out")
            .arg(&left_path),
    );
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("refusing to overwrite"));
    assert_eq!(fs::read(&left_path).expect("left intact"), left);

    // Unsupported and malformed inputs use exit code 7.
    let text = root.join("notes.txt");
    fs::write(&text, b"plain text").expect("write text");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("fingerprint")
            .arg(&text),
    );
    assert_eq!(output.status.code(), Some(7));
    assert!(stderr(&output).contains("unsupported input"));

    let corrupt = root.join("corrupt.exe");
    fs::write(&corrupt, &left[..0x90]).expect("write corrupt");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("fingerprint")
            .arg(&corrupt),
    );
    assert_eq!(output.status.code(), Some(7));
    assert!(stderr(&output).contains("malformed PE input"));

    // Limit breaches use the resource-limit exit code 6.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("fingerprint")
            .arg(&left_path)
            .arg("--max-file-size")
            .arg("64"),
    );
    assert_eq!(output.status.code(), Some(6));
    assert!(stderr(&output).contains("over the 64 byte limit"));

    // Invalid saved result JSON is a verification failure (exit code 4).
    let invalid_result = root.join("invalid-result.json");
    fs::write(&invalid_result, b"{\"schema_version\":\"unknown\"}").expect("write invalid");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("report")
            .arg(&invalid_result),
    );
    assert_eq!(output.status.code(), Some(4));
    assert!(stderr(&output).contains("invalid similarity result"));

    // Tampered comparison result (score outside range) is rejected.
    let saved_path = root.join("comparison.json");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("compare")
            .arg(&left_path)
            .arg(&right_path)
            .arg("--json")
            .arg("--out")
            .arg(&saved_path),
    );
    assert!(output.status.success());
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&saved_path).expect("read")).expect("json");
    value["overall_score"] = serde_json::json!(7.5);
    fs::write(&saved_path, serde_json::to_vec_pretty(&value).expect("serialize")).expect("write");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("report")
            .arg(&saved_path),
    );
    assert_eq!(output.status.code(), Some(4));

    // Format mismatch is a completed comparison outcome (exit 0, explicit).
    let elf = root.join("sample.elf");
    fs::write(&elf, elf_baseline(2)).expect("write elf");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("compare")
            .arg(&left_path)
            .arg(&elf)
            .arg("--json"),
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let mismatch: PairwiseComparison =
        serde_json::from_str(&stdout(&output)).expect("mismatch JSON");
    assert!(!mismatch.comparable);
    assert_eq!(mismatch.overall_score, None);
    assert_eq!(mismatch.status.as_str(), "FORMAT_MISMATCH");
}

#[test]
fn corpus_cli_json_human_bounds_graph_and_determinism() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    let outputs = workspace.path().join("outputs");
    fs::create_dir_all(&corpus).expect("corpus dir");
    fs::create_dir_all(&outputs).expect("outputs dir");
    let (left, right) = write_fixtures(&corpus);
    fs::write(corpus.join("elf.elf"), elf_baseline(2)).expect("write elf");
    fs::write(corpus.join("note.txt"), b"not an executable").expect("write note");

    let result_path = outputs.join("corpus-result.json");
    let graph_path = outputs.join("corpus-graph.json");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--json")
            .arg("--min-score")
            .arg("0.5")
            .arg("--limit")
            .arg("2")
            .arg("--out")
            .arg(&result_path)
            .arg("--graph-out")
            .arg(&graph_path),
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let result_bytes = fs::read(&result_path).expect("read corpus result");
    let result: CorpusSearchResult =
        serde_json::from_slice(&result_bytes).expect("corpus result JSON");
    assert_eq!(result.schema_version, CORPUS_SCHEMA_VERSION);
    validate_corpus_result(&result).expect("corpus result validates");
    assert_eq!(result.entries.len(), 3);
    assert_eq!(result.skipped_count, 1);
    assert_eq!(result.matches.len(), 1);
    assert_eq!(result.matches[0].rank, 1);
    assert_eq!(
        result.matches[0].comparison.overall_score,
        Some(1.0)
    );
    assert!(!result.matches[0].comparison.exact_identity.identical);
    let graph: InvestigationGraph =
        serde_json::from_slice(&fs::read(&graph_path).expect("read graph")).expect("graph JSON");
    assert!(graph.validate(&GraphLimits::default()).valid);

    // Deterministic across repeated runs: identical JSON bytes and graph bytes.
    let result_path_2 = outputs.join("corpus-result-2.json");
    let graph_path_2 = outputs.join("corpus-graph-2.json");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--json")
            .arg("--min-score")
            .arg("0.5")
            .arg("--limit")
            .arg("2")
            .arg("--out")
            .arg(&result_path_2)
            .arg("--graph-out")
            .arg(&graph_path_2),
    );
    assert!(output.status.success());
    assert_eq!(
        result_bytes,
        fs::read(&result_path_2).expect("read second result")
    );
    assert_eq!(
        fs::read(&graph_path).expect("first graph"),
        fs::read(&graph_path_2).expect("second graph")
    );

    // Corpus result renders through the report command too.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("report")
            .arg(&result_path),
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(stdout(&output).contains("LayerTrace corpus similarity search"));
    assert!(stdout(&output).contains("#1 score="));

    // Human corpus output is bounded to the requested limit and skipped list.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--min-score")
            .arg("0.0")
            .arg("--limit")
            .arg("1"),
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let human = stdout(&output);
    assert!(human.contains("LayerTrace corpus similarity search"));
    assert!(human.contains("#1 score="));
    assert!(!human.contains("#2 score="));
    assert!(human.contains("skipped sample:"));

    // Source files unchanged.
    assert_eq!(fs::read(corpus.join("left.exe")).expect("left"), left);
    assert_eq!(fs::read(corpus.join("right.exe")).expect("right"), right);

    // Writing output inside the scanned corpus is refused.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--out")
            .arg(corpus.join("new-output.json")),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(!corpus.join("new-output.json").exists());

    // Resource limits use exit code 6.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--max-files")
            .arg("1"),
    );
    assert_eq!(output.status.code(), Some(6));
    assert!(stderr(&output).contains("max_files"));
}
