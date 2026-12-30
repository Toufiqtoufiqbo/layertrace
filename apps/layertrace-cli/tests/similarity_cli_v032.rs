//! V0.3.2 CLI tests: mode visibility, pagination cursors, partial-search exit
//! codes, coverage disclosure and historical result reporting.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use layertrace_similarity::synthetic::{
    SyntheticPeSection, SyntheticPeSpec, build_pe, pe_baseline, pseudo_random_bytes,
};
use layertrace_similarity::{
    ComparisonContentCoverage, CorpusSearchResult, PairwiseComparison, parse_result_document,
    validate_comparison, validate_corpus_result,
};

fn layertrace() -> Command {
    Command::new(env!("CARGO_BIN_EXE_layertrace"))
}

fn run(command: &mut Command) -> Output {
    command.output().expect("run layertrace")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_variant_corpus(root: &Path) {
    fs::create_dir_all(root).expect("create corpus");
    for index in 0..5u64 {
        let mut spec = SyntheticPeSpec::baseline(100 + index);
        spec.timestamp = 0x6500_0000 + index as u32;
        if index == 2 {
            spec.sections[0].data = pseudo_random_bytes(700, 1536);
        }
        if index == 3 {
            spec.imports[0].1.push("WriteFile".to_string());
        }
        fs::write(root.join(format!("sample-{index}.exe")), build_pe(&spec)).expect("write");
    }
    fs::write(root.join("notes.txt"), b"not a binary").expect("write text");
    fs::write(root.join("corrupt.exe"), b"MZ\x90\x00short").expect("write corrupt");
}

fn pair_key(result: &CorpusSearchResult) -> Vec<String> {
    result
        .matches
        .iter()
        .map(|matched| {
            let a = matched.comparison.artifact_a.path.clone();
            let b = matched.comparison.artifact_b.path.clone();
            if a <= b { format!("{a}|{b}") } else { format!("{b}|{a}") }
        })
        .collect()
}

#[test]
fn corpus_cli_paginates_with_cursor_and_reports_complete_vs_partial() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus with space & unicode-ملف");
    write_variant_corpus(&corpus);

    // Complete-mode page pagination: display truncation is explicit, search complete.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--json")
            .arg("--mode")
            .arg("complete")
            .arg("--min-score")
            .arg("0.0")
            .arg("--limit")
            .arg("2"),
    );
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let first: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("page json");
    validate_corpus_result(&first).expect("valid page");
    assert_eq!(first.entries.len(), 5);
    assert_eq!(first.skipped_count, 2);
    let env = first.search.as_ref().expect("envelope");
    assert_eq!(env.mode.as_str(), "COMPLETE");
    assert!(env.complete_search);
    assert_eq!(env.possible_comparable_pairs, 10);
    assert_eq!(first.matches.len(), 2);
    assert!(first.matches_truncated);
    assert!(env.display_truncated);
    assert_eq!(env.display_truncation_reason.as_deref(), Some("DISPLAY_PAGE_LIMIT"));
    let mut cursor = env.pagination.next_cursor.clone().expect("next cursor");
    assert_eq!(env.continuation_action, "NEXT_PAGE");

    let mut keys: BTreeSet<String> = pair_key(&first).into_iter().collect();
    let mut pages = 1usize;
    loop {
        let output = run(
            layertrace()
                .arg("similarity")
                .arg("corpus")
                .arg(&corpus)
                .arg("--json")
                .arg("--mode")
                .arg("complete")
                .arg("--min-score")
                .arg("0.0")
                .arg("--limit")
                .arg("2")
                .arg("--cursor")
                .arg(&cursor),
        );
        assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
        let page: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("page json");
        validate_corpus_result(&page).expect("valid page");
        pages += 1;
        for key in pair_key(&page) {
            assert!(keys.insert(key), "duplicate pair across cursor pages");
        }
        let page_env = page.search.as_ref().unwrap();
        assert_eq!(page_env.pagination.page_number, pages);
        match page_env.pagination.next_cursor.clone() {
            Some(next) => cursor = next,
            None => {
                assert!(page_env.complete_search);
                break;
            }
        }
    }
    assert_eq!(keys.len(), 10);
    assert_eq!(pages, 5);

    // Invalid cursor -> verification failure exit code 4.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--mode")
            .arg("complete")
            .arg("--cursor")
            .arg("not-a-valid-cursor"),
    );
    assert_eq!(output.status.code(), Some(4));
    assert!(stderr(&output).contains("invalid similarity cursor"));

    // Bounded/cap partial search: non-zero exit code 2, continuation visible,
    // and resuming the cursor recovers every candidate-basis pair without
    // duplicates. Indexed mode may skip non-candidate pairs by design; the
    // candidate count comes from the accounting envelope.
    let mut capped_cursor: Option<String> = None;
    let mut capped_keys: BTreeSet<String> = BTreeSet::new();
    let mut capped_pages = 0usize;
    let mut candidate_count: Option<usize> = None;
    let mut expected_evaluated = 0usize;
    loop {
        let mut command = layertrace();
        command
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--json")
            .arg("--mode")
            .arg("bounded")
            .arg("--min-score")
            .arg("0.0")
            .arg("--limit")
            .arg("1000")
            .arg("--max-candidate-pairs")
            .arg("2");
        if let Some(cursor) = &capped_cursor {
            command.arg("--cursor").arg(cursor);
        }
        let output = run(&mut command);
        let page: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("bounded page json");
        validate_corpus_result(&page).expect("valid bounded page");
        capped_pages += 1;
        for key in pair_key(&page) {
            assert!(capped_keys.insert(key), "duplicate pair across bounded batches");
        }
        let env = page.search.as_ref().unwrap();
        assert_eq!(env.mode.as_str(), "BOUNDED");
        let count = *candidate_count.get_or_insert(env.candidate_pairs_available);
        assert_eq!(env.candidate_pairs_available, count);
        assert!(count >= 1 && count <= 10);
        assert!(env.candidate_pairs_available <= env.possible_comparable_pairs);
        assert_eq!(
            env.candidate_pairs_available + env.pairs_skipped_by_candidate_filter.unwrap(),
            10
        );
        let expected_page_pairs = 2usize.min(count - expected_evaluated);
        assert_eq!(env.pairs_evaluated_in_batch, expected_page_pairs);
        expected_evaluated += expected_page_pairs;
        assert_eq!(env.pairs_evaluated_in_session, expected_evaluated);
        assert_eq!(env.pairs_unexamined, count - expected_evaluated);
        assert!(env.last_evaluated_pair.is_some());
        if expected_evaluated < count {
            assert_eq!(output.status.code(), Some(2), "partial search must exit 2");
            assert!(!env.complete_search);
            assert_eq!(env.search_status, "PARTIAL");
            assert!(env.continuation_available);
            assert!(env.first_unexamined_pair.is_some());
            assert!(stderr(&output).contains("partial search"));
            capped_cursor = env.pagination.next_cursor.clone();
            assert!(capped_cursor.is_some());
        } else {
            assert_eq!(output.status.code(), Some(0), "final page completes the search");
            assert!(env.complete_search);
            assert_eq!(env.search_status, "COMPLETE");
            assert_eq!(env.first_unexamined_pair, None);
            assert!(!env.continuation_available);
            break;
        }
    }
    let candidate_count = candidate_count.unwrap();
    assert_eq!(capped_keys.len(), candidate_count);
    assert_eq!(capped_pages, candidate_count.div_ceil(2));

    // Save a partial result and report it: report must keep exit code 2.
    let partial_output = workspace.path().join("partial-result.json");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--json")
            .arg("--mode")
            .arg("bounded")
            .arg("--min-score")
            .arg("0.0")
            .arg("--limit")
            .arg("1000")
            .arg("--max-candidate-pairs")
            .arg("2")
            .arg("--out")
            .arg(&partial_output),
    );
    assert_eq!(output.status.code(), Some(2), "stderr: {}", stderr(&output));
    assert!(partial_output.is_file());
    let report = run(
        layertrace()
            .arg("similarity")
            .arg("report")
            .arg(&partial_output),
    );
    assert_eq!(report.status.code(), Some(2));
    let human = stdout(&report);
    assert!(human.contains("search status: PARTIAL"));
    assert!(human.contains("next_cursor:"));
    assert!(human.contains("first_unexamined_pair:"));
    assert!(human.contains("pair_accounting:"));

    // Cursor from this corpus is stale when a file changes between pages.
    let page_one = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--json")
            .arg("--mode")
            .arg("complete")
            .arg("--min-score")
            .arg("0.0")
            .arg("--limit")
            .arg("2"),
    );
    let page_one: CorpusSearchResult = serde_json::from_str(&stdout(&page_one)).unwrap();
    let stale_cursor = page_one.search.unwrap().pagination.next_cursor.unwrap();
    let mut bytes = fs::read(corpus.join("sample-0.exe")).expect("read file");
    bytes.push(0x00);
    fs::write(corpus.join("sample-0.exe"), bytes).expect("modify corpus");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&corpus)
            .arg("--json")
            .arg("--mode")
            .arg("complete")
            .arg("--min-score")
            .arg("0.0")
            .arg("--limit")
            .arg("2")
            .arg("--cursor")
            .arg(&stale_cursor),
    );
    assert_eq!(output.status.code(), Some(4));
    assert!(stderr(&output).contains("stale similarity cursor"));
}

#[test]
fn corpus_cli_empty_indexed_human_and_legacy_report_visibility() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let empty = workspace.path().join("empty corpus");
    fs::create_dir_all(&empty).expect("dir");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&empty)
            .arg("--json"),
    );
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let result: CorpusSearchResult = serde_json::from_str(&stdout(&output)).unwrap();
    validate_corpus_result(&result).unwrap();
    let env = result.search.as_ref().unwrap();
    assert_eq!(env.mode.as_str(), "INDEXED");
    assert!(env.complete_search);
    assert_eq!(env.input_files, 0);
    assert!(result.matches.is_empty());

    let output = run(
        layertrace()
            .arg("similarity")
            .arg("corpus")
            .arg(&empty),
    );
    assert_eq!(output.status.code(), Some(0));
    let human = stdout(&output);
    assert!(human.contains("search: mode=INDEXED"));
    assert!(human.contains("search status: COMPLETE"));

    // Legacy V0.3.0 corpus result remains reportable and verifiable, with an
    // explicit note that completeness is not asserted for legacy documents.
    let legacy = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../artifacts/v0.3.0-similarity-engine/corpus-manifests/corpus-search-result.json");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("report")
            .arg(&legacy),
    );
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let human = stdout(&output);
    assert!(human.contains("LayerTrace corpus similarity search"));
    assert!(human.contains("legacy result: no V0.3.2 search accounting envelope"));
    let graph_out = workspace.path().join("legacy-graph.json");
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("report")
            .arg(&legacy)
            .arg("--graph-out")
            .arg(&graph_out),
    );
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let graph: layertrace_investigation_graph::InvestigationGraph =
        serde_json::from_slice(&fs::read(&graph_out).unwrap()).unwrap();
    assert!(graph.validate(&layertrace_investigation_graph::GraphLimits::default()).valid);
}

#[test]
fn fingerprint_and_compare_cli_disclose_content_coverage_beyond_1mib() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let root = workspace.path().join("space dir ملف");
    fs::create_dir_all(&root).unwrap();
    let data = pseudo_random_bytes(501, 1536 * 1024);
    let build = |payload: &[u8]| {
        let mut spec = SyntheticPeSpec::minimal(true);
        spec.sections = vec![SyntheticPeSection::code(".text", payload.to_vec())];
        spec.imports = Vec::new();
        spec.exports = Vec::new();
        build_pe(&spec)
    };
    let base = build(&data);
    let mut edited = data.clone();
    for byte in edited.iter_mut().skip(1200 * 1024).take(64) {
        *byte ^= 0x5A;
    }
    let tail = build(&edited);
    let base_path = root.join("base file-ملف.exe");
    let tail_path = root.join("tail file-ملف.exe");
    fs::write(&base_path, &base).unwrap();
    fs::write(&tail_path, &tail).unwrap();

    let output = run(
        layertrace()
            .arg("similarity")
            .arg("fingerprint")
            .arg(&base_path),
    );
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let human = stdout(&output);
    assert!(human.contains("fingerprint version: layertrace.fingerprint.v2"));
    assert!(human.contains("content coverage: status=FULL fully_examined=true"));
    assert!(human.contains("unexamined_ranges=0"));

    let output = run(
        layertrace()
            .arg("similarity")
            .arg("compare")
            .arg(&base_path)
            .arg(&tail_path)
            .arg("--json"),
    );
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let comparison: PairwiseComparison = serde_json::from_str(&stdout(&output)).unwrap();
    validate_comparison(&comparison).unwrap();
    let coverage: &ComparisonContentCoverage = comparison.content_coverage.as_ref().unwrap();
    assert_eq!(coverage.status, "FULL");
    assert!(coverage.fully_examined_content);
    let content = comparison
        .components
        .iter()
        .find(|component| component.name == "content")
        .unwrap();
    assert!(content.score.unwrap() < 1.0, "tail edit after 1 MiB must be detected");

    // Human output exposes availability weights and content coverage scope.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("compare")
            .arg(&base_path)
            .arg(&tail_path),
    );
    assert_eq!(output.status.code(), Some(0));
    let human = stdout(&output);
    assert!(human.contains("availability signature:"));
    assert!(human.contains("available=true weight=0.25 effective_weight=0.25"));
    assert!(human.contains("content coverage: status=FULL fully_examined_content=true"));

    // Explicitly limited content budget: partial coverage is disclosed and the
    // 1.0 prefix score is never presented as full-content verification.
    let output = run(
        layertrace()
            .arg("similarity")
            .arg("compare")
            .arg(&base_path)
            .arg(&tail_path)
            .arg("--max-content-bytes")
            .arg("1048576"),
    );
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let human = stdout(&output);
    assert!(human.contains("content coverage: status=PARTIAL fully_examined_content=false"));
    assert!(human.contains("not a full-content identity claim"));
    assert!(human.contains("unexamined_ranges=1"));
}
