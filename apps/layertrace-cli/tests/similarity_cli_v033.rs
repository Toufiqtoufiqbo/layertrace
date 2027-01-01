//! V0.3.3 CLI tests: integrity-verified snapshot/cache lifecycle, corpus-root
//! cursor binding (including legacy cursors), explicit accounted memory
//! budgets, and historical result reporting compatibility.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use layertrace_similarity::synthetic::{SyntheticPeSpec, build_pe, pseudo_random_bytes};
use layertrace_similarity::{
    CURSOR_VERSION, CorpusCursor, CorpusSearchResult, decode_cursor_token, encode_cursor,
    parse_result_document, validate_corpus_result,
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
}

fn snapshot_files(directory: &Path) -> Vec<std::path::PathBuf> {
    if !directory.exists() {
        return Vec::new();
    }
    let mut files: Vec<std::path::PathBuf> = fs::read_dir(directory)
        .expect("read snapshot dir")
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.extension()
                .and_then(|value| value.to_str())
                .is_some_and(|value| value == "ltsnap")
        })
        .collect();
    files.sort();
    files
}

fn corpus_command(corpus: &Path, snapshot_dir: &Path) -> Command {
    let mut command = layertrace();
    command
        .arg("similarity")
        .arg("corpus")
        .arg(corpus)
        .arg("--json")
        .arg("--mode")
        .arg("indexed")
        .arg("--min-score")
        .arg("0.0")
        .arg("--limit")
        .arg("2")
        .arg("--snapshot-dir")
        .arg(snapshot_dir);
    command
}

#[test]
fn snapshot_cli_lifecycle_reuse_stale_refresh_and_corruption() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    let snapshots = workspace.path().join("snapshots");
    write_variant_corpus(&corpus);

    // Create.
    let output = run(&mut corpus_command(&corpus, &snapshots));
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let created: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("json");
    validate_corpus_result(&created).expect("created result validates");
    let execution = created.execution.as_ref().expect("execution metadata");
    assert_eq!(execution.snapshot_status, "CREATED");
    assert_eq!(execution.verification_sha256_files, 0);
    assert!(execution.memory_budget_bytes >= 1);
    assert!(execution.memory_peak_accounted_bytes <= execution.memory_budget_bytes);
    let files = snapshot_files(&snapshots);
    assert_eq!(files.len(), 1);
    let snapshot_path = files[0].clone();
    let bytes = fs::read(&snapshot_path).expect("snapshot bytes");
    assert!(
        bytes.starts_with(b"layertrace.similarity.snapshot-file.v1\t"),
        "snapshot must use the canonical fixed header"
    );

    // Reuse (valid snapshot; all files still verified by SHA-256).
    let output = run(&mut corpus_command(&corpus, &snapshots));
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let reused: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("json");
    validate_corpus_result(&reused).expect("reused result validates");
    let reused_execution = reused.execution.as_ref().expect("execution metadata");
    assert_eq!(reused_execution.snapshot_status, "REUSED");
    // Verification covers every walked regular file recorded in the snapshot:
    // the five indexed samples plus the unsupported notes.txt (hashed so that
    // unsupported-file content changes are also detected).
    assert_eq!(reused_execution.verified_files, 6);
    assert_eq!(reused_execution.verification_sha256_files, 6);
    assert_eq!(reused_execution.reused_indexed_files, 5);
    assert_eq!(reused_execution.fingerprinted_files, 0);
    // Reuse must not change search semantics.
    let created_env = created.search.as_ref().expect("envelope");
    let reused_env = reused.search.as_ref().expect("envelope");
    assert_eq!(created_env.snapshot_id, reused_env.snapshot_id);
    assert_eq!(created_env.query_id, reused_env.query_id);
    assert_eq!(
        created_env.candidate_pairs_available,
        reused_env.candidate_pairs_available
    );
    assert_eq!(created.matches, reused.matches);

    // Same-size content change makes the snapshot stale and is rejected.
    let target = corpus.join("sample-2.exe");
    let mut mutated = fs::read(&target).expect("read sample");
    let last = mutated.len() - 1;
    mutated[last] ^= 0x01;
    fs::write(&target, &mutated).expect("write sample");
    let output = run(&mut corpus_command(&corpus, &snapshots));
    assert_eq!(output.status.code(), Some(4), "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("stale similarity snapshot"),
        "{}",
        stderr(&output)
    );

    // Explicit refresh rebuilds and replaces the validated stale snapshot.
    let mut refresh = corpus_command(&corpus, &snapshots);
    refresh.arg("--snapshot-refresh");
    let output = run(&mut refresh);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let refreshed: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("json");
    validate_corpus_result(&refreshed).expect("refreshed result validates");
    assert_eq!(
        refreshed
            .execution
            .as_ref()
            .expect("execution")
            .snapshot_status,
        "REFRESHED"
    );
    assert_ne!(
        created.search.as_ref().unwrap().snapshot_id,
        refreshed.search.as_ref().unwrap().snapshot_id
    );

    // Corrupt payload (hash mismatch): always rejected and never overwritten,
    // even when --snapshot-refresh is supplied.
    let mut corrupt = fs::read(&snapshot_path).expect("read valid snapshot");
    let corrupt_index = corrupt.len() - 8;
    corrupt[corrupt_index] ^= 0x40;
    fs::write(&snapshot_path, &corrupt).expect("write corrupt snapshot");
    let output = run(&mut corpus_command(&corpus, &snapshots));
    assert_eq!(output.status.code(), Some(4), "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("invalid similarity snapshot"),
        "{}",
        stderr(&output)
    );
    let mut refresh = corpus_command(&corpus, &snapshots);
    refresh.arg("--snapshot-refresh");
    let output = run(&mut refresh);
    assert_eq!(output.status.code(), Some(4), "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("invalid similarity snapshot"),
        "{}",
        stderr(&output)
    );
    assert_eq!(
        fs::read(&snapshot_path).expect("corrupt snapshot bytes"),
        corrupt,
        "corrupt snapshot files must never be overwritten"
    );

    // Removing the corrupt engine-owned file lets a new snapshot be created.
    fs::remove_file(&snapshot_path).expect("remove corrupt snapshot");
    let output = run(&mut corpus_command(&corpus, &snapshots));
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let recreated: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("json");
    assert_eq!(
        recreated
            .execution
            .as_ref()
            .expect("execution")
            .snapshot_status,
        "CREATED"
    );
}

#[test]
fn snapshot_cli_cross_root_cursor_is_stale_but_legacy_cursor_is_bound_by_identity() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus_a = workspace.path().join("corpus-a");
    let corpus_b = workspace.path().join("corpus-b");
    write_variant_corpus(&corpus_a);
    write_variant_corpus(&corpus_b);
    let snapshots_a = workspace.path().join("snapshots-a");
    let snapshots_b = workspace.path().join("snapshots-b");

    // Identical content under two different roots; both create snapshots.
    let output = run(&mut corpus_command(&corpus_a, &snapshots_a));
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let page_a: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("json");
    validate_corpus_result(&page_a).expect("page a validates");
    let env_a = page_a.search.as_ref().expect("envelope a");
    let token_a = env_a
        .pagination
        .next_cursor
        .clone()
        .expect("page 1 of several matches must offer continuation");

    let output = run(&mut corpus_command(&corpus_b, &snapshots_b));
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let page_b: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("json");
    validate_corpus_result(&page_b).expect("page b validates");
    let env_b = page_b.search.as_ref().expect("envelope b");
    // Snapshot and query identities intentionally exclude the corpus root path,
    // so content-identical corpora share them; the cursor's corpus_key carries
    // the root binding.
    assert_eq!(env_a.snapshot_id, env_b.snapshot_id);
    assert_eq!(env_a.query_id, env_b.query_id);

    // New V0.3.3 cursor used against the other root is explicitly rejected.
    let mut cross_root = corpus_command(&corpus_b, &snapshots_b);
    cross_root.arg("--cursor").arg(&token_a);
    let output = run(&mut cross_root);
    assert_eq!(output.status.code(), Some(4), "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("stale similarity cursor"),
        "{}",
        stderr(&output)
    );

    // Legacy V0.3.2 cursor (no corpus_key) remains decodable and is bound by
    // snapshot/query identity; on a content-identical corpus it continues.
    let decoded = decode_cursor_token(&token_a, &env_a.snapshot_id, &env_a.query_id)
        .expect("new cursor decodes");
    let legacy = CorpusCursor {
        cursor_version: CURSOR_VERSION.to_string(),
        snapshot_id: decoded.snapshot_id.clone(),
        query_id: decoded.query_id.clone(),
        corpus_key: None,
        ..decoded.clone()
    };
    let legacy_token = encode_cursor(&legacy).expect("legacy cursor encodes");
    // Hex encoding of the JSON field name "corpus_key" must be absent.
    assert!(!legacy_token.contains("636f727075735f6b6579"));
    let mut continue_b = corpus_command(&corpus_b, &snapshots_b);
    continue_b.arg("--cursor").arg(&legacy_token);
    let output = run(&mut continue_b);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let page2: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("json");
    validate_corpus_result(&page2).expect("page 2 validates");
    let env_page2 = page2.search.as_ref().expect("envelope");
    assert_eq!(env_page2.pagination.page_number, 2);
    assert_eq!(env_page2.pagination.matches_emitted_before_page, 2);
    assert_eq!(env_page2.pagination.match_offset_in_batch, 2);

    // Legacy cursor carrying a malformed corpus_key is not silently accepted.
    let mut bad = legacy.clone();
    bad.corpus_key = Some("not-a-sha256".to_string());
    let bad_token = encode_cursor(&bad).expect("cursor with bad key still encodes");
    let mut bad_run = corpus_command(&corpus_b, &snapshots_b);
    bad_run.arg("--cursor").arg(&bad_token);
    let output = run(&mut bad_run);
    assert_eq!(output.status.code(), Some(4), "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("invalid similarity cursor"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn memory_budget_exhaustion_is_explicit_and_leaves_no_snapshot() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    let snapshots = workspace.path().join("snapshots");
    write_variant_corpus(&corpus);

    let mut command = corpus_command(&corpus, &snapshots);
    command.arg("--memory-budget").arg("1");
    let output = run(&mut command);
    assert_eq!(output.status.code(), Some(6), "stderr: {}", stderr(&output));
    assert!(
        stderr(&output).contains("memory budget exceeded"),
        "{}",
        stderr(&output)
    );
    assert!(
        snapshot_files(&snapshots).is_empty(),
        "a budget-exhausted operation must not leave a snapshot behind"
    );

    // A later run with the default budget succeeds, proving resources were
    // released and the snapshot directory is reusable.
    let output = run(&mut corpus_command(&corpus, &snapshots));
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let result: CorpusSearchResult = serde_json::from_str(&stdout(&output)).expect("json");
    validate_corpus_result(&result).expect("result validates");
    let execution = result.execution.as_ref().expect("execution metadata");
    assert_eq!(execution.snapshot_status, "CREATED");
    assert_eq!(execution.verified_files, 0);
    assert_eq!(execution.verification_sha256_files, 0);
}

#[test]
fn snapshot_flags_require_snapshot_dir_and_historical_results_report() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    write_variant_corpus(&corpus);
    let mut command = layertrace();
    command
        .arg("similarity")
        .arg("corpus")
        .arg(&corpus)
        .arg("--snapshot-refresh");
    let output = run(&mut command);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--snapshot-dir"));

    // Historical V0.3.2 and V0.3.3 result documents must still be readable by
    // the reporting path without changing legacy semantics.
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let legacy = workspace_root.join("fuzz/seeds/similarity/corpus-v032-indexed-page.json");
    let current =
        workspace_root.join("fuzz/seeds/similarity/corpus-v033-indexed-snapshot-page1.json");
    for path in [&legacy, &current] {
        let output = run(layertrace()
            .arg("similarity")
            .arg("report")
            .arg(path)
            .arg("--json"));
        assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
        let document = parse_result_document(&stdout(&output)).expect("report json parses");
        match document {
            layertrace_similarity::ResultDocument::Corpus(result) => {
                validate_corpus_result(&result).expect("reported corpus result validates");
            }
            other => panic!("expected corpus result, got {other:?}"),
        }
    }
    // V0.3.3 snapshot execution metadata is retained in the normalized report.
    let output = run(layertrace()
        .arg("similarity")
        .arg("report")
        .arg(&current)
        .arg("--json"));
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));
    let reported: CorpusSearchResult =
        serde_json::from_str(&stdout(&output)).expect("normalized corpus report parses");
    validate_corpus_result(&reported).expect("normalized report validates");
    let execution = reported
        .execution
        .as_ref()
        .expect("execution metadata retained");
    assert_eq!(execution.snapshot_status, "CREATED");
    assert_eq!(
        execution.accounting_model_version,
        "layertrace.similarity.memory-accounting.v1"
    );
}
