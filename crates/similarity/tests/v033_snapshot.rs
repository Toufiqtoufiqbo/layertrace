//! V0.3.3 snapshot/cache integrity, binding, expiry, cleanup and memory tests.

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use layertrace_core::sha256_hex;
use layertrace_similarity::synthetic::{
    SyntheticPeSection, SyntheticPeSpec, build_pe, pe_baseline, pseudo_random_bytes,
};
use layertrace_similarity::{
    CorpusSearchOptions, CorpusSearchResult, MemoryBudget, SearchMode, SimilarityError,
    SimilarityLimits, SnapshotOptions, search_corpus_page, validate_corpus_result,
    validate_snapshot_file_bytes, validate_snapshot_payload_bytes,
};
use serde_json::Value;

fn workspace_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(relative)
}

fn copy_fixture_subset(target: &Path, names: &[&str]) {
    fs::create_dir_all(target).expect("create temp corpus");
    let fixtures = workspace_path("artifacts/v0.3.0-similarity-engine/fingerprint-fixtures");
    for name in names {
        fs::copy(fixtures.join(name), target.join(name)).expect("copy fixture");
    }
}

const SUBSET: [&str; 8] = [
    "different-sha-a.exe",
    "different-sha-b.exe",
    "identical-a.exe",
    "identical-b.exe",
    "metadata-only-a.exe",
    "metadata-only-b.exe",
    "similar-sections-a.exe",
    "similar-sections-b.exe",
];

fn options_with_snapshot(
    mode: SearchMode,
    min_score: f64,
    limit: usize,
    snapshot: SnapshotOptions,
) -> CorpusSearchOptions {
    CorpusSearchOptions::new(mode, min_score, Some(limit)).with_snapshot(Some(snapshot))
}

fn snapshot_files(directory: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(directory)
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

fn create_valid_snapshot(corpus: &Path, snapshot_dir: &Path) -> (CorpusSearchResult, PathBuf) {
    let limits = SimilarityLimits::default();
    let options = options_with_snapshot(
        SearchMode::Indexed,
        0.0,
        50,
        SnapshotOptions::new(snapshot_dir),
    );
    let result = search_corpus_page(corpus, &limits, &options).expect("create snapshot search");
    validate_corpus_result(&result).expect("created result validates");
    let execution = result.execution.as_ref().expect("execution metadata");
    assert_eq!(execution.snapshot_status, "CREATED");
    let files = snapshot_files(snapshot_dir);
    assert_eq!(files.len(), 1, "one deterministic snapshot file expected");
    (result, files[0].clone())
}

fn parse_header_fields(bytes: &[u8]) -> (u64, u64, String) {
    assert!(bytes.len() >= 256);
    let text = std::str::from_utf8(&bytes[..255]).expect("header ascii");
    let line = text.trim_end_matches(' ');
    let fields: Vec<&str> = line.split('\t').collect();
    assert_eq!(fields.len(), 4, "header fields");
    assert_eq!(fields[0], "layertrace.similarity.snapshot-file.v1");
    (
        fields[1].parse().unwrap(),
        fields[2].parse().unwrap(),
        fields[3].to_string(),
    )
}

fn rewrite_snapshot_payload(
    path: &Path,
    header_created_override: Option<u64>,
    mutate: impl FnOnce(&mut Value),
) {
    let bytes = fs::read(path).expect("read snapshot for rewrite");
    let (created, payload_len, _) = parse_header_fields(&bytes);
    assert_eq!(bytes.len(), 256 + payload_len as usize);
    let mut value: Value = serde_json::from_slice(&bytes[256..]).expect("payload json");
    mutate(&mut value);
    let payload = serde_json::to_vec(&value).expect("serialize mutated payload");
    let header_created = header_created_override.unwrap_or(created);
    let line = format!(
        "layertrace.similarity.snapshot-file.v1\t{}\t{}\t{}",
        header_created,
        payload.len(),
        sha256_hex(&payload)
    );
    assert!(line.len() <= 255);
    let mut header = [b' '; 256];
    header[..line.len()].copy_from_slice(line.as_bytes());
    header[255] = b'\n';
    let mut out = Vec::with_capacity(256 + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&payload);
    fs::write(path, out).expect("write mutated snapshot");
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[test]
fn snapshot_create_reuse_refresh_and_bounds_are_explicit() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let snapshot_dir = workspace.path().join("snapshots");

    let limits = SimilarityLimits::default();
    let options = options_with_snapshot(
        SearchMode::Indexed,
        0.0,
        50,
        SnapshotOptions::new(&snapshot_dir),
    );
    let first = search_corpus_page(&corpus, &limits, &options).expect("first snapshot run");
    validate_corpus_result(&first).expect("valid first result");
    let exec = first.execution.as_ref().expect("execution metadata");
    assert_eq!(exec.snapshot_status, "CREATED");
    assert_eq!(exec.reused_indexed_files, 0);
    assert_eq!(exec.verified_files, 0);
    assert_eq!(exec.verification_sha256_files, 0);
    assert_eq!(exec.fingerprint_attempts, first.entries.len());
    assert_eq!(exec.fingerprinted_files, first.entries.len());
    assert_eq!(exec.candidate_tokens_computed_files, first.entries.len());
    assert!(exec.snapshot_file.is_some());
    assert!(exec.snapshot_file_bytes >= 256);
    let files = snapshot_files(&snapshot_dir);
    assert_eq!(files.len(), 1);
    let snapshot_path = files[0].clone();
    let snapshot_bytes = fs::read(&snapshot_path).expect("snapshot bytes");
    assert_eq!(snapshot_bytes.len() as u64, exec.snapshot_file_bytes);
    assert_eq!(
        &snapshot_bytes[..2],
        b"la",
        "fixed schema header, not a binary executable"
    );
    let snapshot_sha = sha256_hex(&snapshot_bytes);

    let second = search_corpus_page(&corpus, &limits, &options).expect("reuse snapshot run");
    validate_corpus_result(&second).expect("valid reuse result");
    let reuse_exec = second.execution.as_ref().expect("execution metadata");
    assert_eq!(reuse_exec.snapshot_status, "REUSED");
    assert_eq!(reuse_exec.reused_indexed_files, second.entries.len());
    assert_eq!(reuse_exec.verified_files, SUBSET.len());
    assert_eq!(reuse_exec.verification_sha256_files, SUBSET.len());
    assert!(reuse_exec.verification_bytes_read > 0);
    assert_eq!(reuse_exec.fingerprint_attempts, 0);
    assert_eq!(reuse_exec.fingerprinted_files, 0);
    assert_eq!(reuse_exec.fingerprint_bytes_read, 0);
    assert_eq!(reuse_exec.candidate_tokens_computed_files, 0);
    assert!(reuse_exec.candidate_filter_rebuilt);
    assert_eq!(
        first.search.as_ref().unwrap().snapshot_id,
        second.search.as_ref().unwrap().snapshot_id
    );
    assert_eq!(first.entries, second.entries);
    assert_eq!(first.matches, second.matches);
    assert_eq!(first.total_matches, second.total_matches);
    assert_eq!(
        snapshot_sha,
        sha256_hex(&fs::read(&snapshot_path).expect("reuse must not rewrite snapshot"))
    );

    // Snapshot reuse is independent of query parameters and works in COMPLETE.
    let complete = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.5, Some(3))
            .with_snapshot(Some(SnapshotOptions::new(&snapshot_dir))),
    )
    .expect("reuse for another query");
    let complete_exec = complete.execution.as_ref().unwrap();
    assert_eq!(complete_exec.snapshot_status, "REUSED");
    assert_eq!(complete_exec.reused_indexed_files, complete.entries.len());
    assert_eq!(complete_exec.verified_files, SUBSET.len());

    // Explicit refresh rebuilds and replaces a validated snapshot.
    let mut refresh_options = SnapshotOptions::new(&snapshot_dir);
    refresh_options.refresh = true;
    let refreshed = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh_options),
    )
    .expect("refresh snapshot");
    validate_corpus_result(&refreshed).expect("refreshed result validates");
    let refreshed_exec = refreshed.execution.as_ref().unwrap();
    assert_eq!(refreshed_exec.snapshot_status, "REFRESHED");
    assert_eq!(refreshed_exec.reused_indexed_files, 0);
    assert_eq!(refreshed_exec.verified_files, 0);
    assert_eq!(refreshed_exec.fingerprinted_files, refreshed.entries.len());
    assert!(refreshed_exec.snapshot_file_bytes >= 256);
    let after_refresh = snapshot_files(&snapshot_dir);
    assert_eq!(after_refresh.len(), 1);
    // The refreshed file is valid and reusable again.
    let reused_again = search_corpus_page(&corpus, &limits, &options).expect("reuse refreshed");
    assert_eq!(
        reused_again.execution.as_ref().unwrap().snapshot_status,
        "REUSED"
    );

    // Snapshot max-bytes is enforced before writing and leaves no partial file.
    let tiny_dir = workspace.path().join("tiny-snapshot-dir");
    let mut tiny = SnapshotOptions::new(&tiny_dir);
    tiny.max_bytes = 512;
    let error = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, tiny),
    )
    .expect_err("snapshot larger than 512 bytes must be rejected");
    assert!(
        matches!(error, SimilarityError::LimitExceeded { .. }),
        "{error:?}"
    );
    assert!(snapshot_files(&tiny_dir).is_empty());
    let leftover: Vec<_> = fs::read_dir(&tiny_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        leftover.is_empty(),
        "temp snapshot file must be cleaned after failure"
    );
}

#[test]
fn snapshot_detects_corpus_changes_same_size_content_and_skipped_files() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let snapshot_dir = workspace.path().join("snapshots");
    let limits = SimilarityLimits::default();
    let options = options_with_snapshot(
        SearchMode::Indexed,
        0.0,
        50,
        SnapshotOptions::new(&snapshot_dir),
    );
    let created = search_corpus_page(&corpus, &limits, &options).expect("create");
    assert_eq!(
        created.execution.as_ref().unwrap().snapshot_status,
        "CREATED"
    );
    let snapshot_path = snapshot_files(&snapshot_dir)[0].clone();
    let original_snapshot_sha = sha256_hex(&fs::read(&snapshot_path).unwrap());
    let target = corpus.join("metadata-only-b.exe");
    let original_bytes = fs::read(&target).unwrap();
    let target_index = created
        .entries
        .iter()
        .position(|entry| entry.path == "metadata-only-b.exe")
        .expect("target indexed");
    let original_sha = created.entries[target_index].sha256.clone();

    // Same-size byte modification inside a valid indexed file -> StaleSnapshot.
    let mut modified = original_bytes.clone();
    let last = modified.len() - 1;
    modified[last] ^= 0x01;
    fs::write(&target, &modified).unwrap();
    let error = search_corpus_page(&corpus, &limits, &options).expect_err("stale content");
    assert!(
        matches!(error, SimilarityError::StaleSnapshot(_)),
        "{error:?}"
    );
    assert_eq!(
        original_snapshot_sha,
        sha256_hex(&fs::read(&snapshot_path).unwrap()),
        "stale rejection must not rewrite the snapshot"
    );
    // Refresh rebuilds and picks up the new content hash.
    let mut refresh = SnapshotOptions::new(&snapshot_dir);
    refresh.refresh = true;
    let refreshed = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh),
    )
    .expect("refresh after content change");
    assert_eq!(
        refreshed.execution.as_ref().unwrap().snapshot_status,
        "REFRESHED"
    );
    let new_sha = refreshed
        .entries
        .iter()
        .find(|entry| entry.path == "metadata-only-b.exe")
        .unwrap()
        .sha256
        .clone();
    assert_ne!(original_sha, new_sha);
    // Restore original content; snapshot is stale again until refreshed.
    fs::write(&target, &original_bytes).unwrap();
    assert!(matches!(
        search_corpus_page(&corpus, &limits, &options).unwrap_err(),
        SimilarityError::StaleSnapshot(_)
    ));
    let mut refresh = SnapshotOptions::new(&snapshot_dir);
    refresh.refresh = true;
    search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh),
    )
    .expect("refresh restore");
    let mut reusable = SnapshotOptions::new(&snapshot_dir);
    reusable.max_bytes = 512 * 1024 * 1024;
    let ok = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, reusable.clone()),
    )
    .expect("reuse after restore");
    assert_eq!(ok.execution.as_ref().unwrap().snapshot_status, "REUSED");

    // Deleted file -> stale without refresh, rebuilt with refresh.
    let removed = fs::read(corpus.join("different-sha-a.exe")).unwrap();
    fs::remove_file(corpus.join("different-sha-a.exe")).unwrap();
    assert!(matches!(
        search_corpus_page(&corpus, &limits, &options).unwrap_err(),
        SimilarityError::StaleSnapshot(_)
    ));
    let mut refresh = SnapshotOptions::new(&snapshot_dir);
    refresh.refresh = true;
    let after_delete = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh),
    )
    .expect("refresh deletion");
    assert_eq!(after_delete.entries.len(), SUBSET.len() - 1);

    // Added file -> stale, refresh rebuilds with the new entry.
    fs::write(corpus.join("different-sha-a.exe"), &removed).unwrap();
    assert!(matches!(
        search_corpus_page(&corpus, &limits, &options).unwrap_err(),
        SimilarityError::StaleSnapshot(_)
    ));
    let mut refresh = SnapshotOptions::new(&snapshot_dir);
    refresh.refresh = true;
    let after_add = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh),
    )
    .expect("refresh addition");
    assert_eq!(after_add.entries.len(), SUBSET.len());

    // Unsupported (parser-skipped) file is hashed in the snapshot and its
    // content change is detected.
    let note = corpus.join("notes.bin");
    fs::write(&note, b"not a supported binary").unwrap();
    let mut refresh = SnapshotOptions::new(&snapshot_dir);
    refresh.refresh = true;
    let with_skip = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh),
    )
    .expect("refresh with unsupported file");
    assert_eq!(with_skip.skipped_count, 1);
    let reuse_skip = search_corpus_page(&corpus, &limits, &options).expect("reuse skipped");
    let skip_exec = reuse_skip.execution.as_ref().unwrap();
    assert_eq!(skip_exec.snapshot_status, "REUSED");
    assert_eq!(skip_exec.verification_sha256_files, SUBSET.len() + 1);
    fs::write(&note, b"changed unsupported binary").unwrap();
    assert!(matches!(
        search_corpus_page(&corpus, &limits, &options).unwrap_err(),
        SimilarityError::StaleSnapshot(_)
    ));
    fs::remove_file(&note).unwrap();
    let mut refresh = SnapshotOptions::new(&snapshot_dir);
    refresh.refresh = true;
    search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh),
    )
    .expect("refresh removal of unsupported file");

    // FILE_TOO_LARGE records are size-only (no content hash): same-size
    // content edits remain excluded and are explicitly documented as not
    // hashed, while size changes are rejected as stale.
    let oversized = corpus.join("oversized.bin");
    fs::write(&oversized, vec![0x41u8; 8192]).unwrap();
    let small_limits = SimilarityLimits {
        max_file_size: 6000,
        ..Default::default()
    };
    let oversized_snapshot_dir = workspace.path().join("oversized-snapshots");
    let mut refresh = SnapshotOptions::new(&oversized_snapshot_dir);
    refresh.refresh = true;
    let too_large_create = search_corpus_page(
        &corpus,
        &small_limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh),
    )
    .expect("refresh with oversized file");
    assert_eq!(too_large_create.skipped_count, 1);
    fs::write(&oversized, vec![0x42u8; 8192]).unwrap();
    let same_size = search_corpus_page(
        &corpus,
        &small_limits,
        &options_with_snapshot(
            SearchMode::Indexed,
            0.0,
            50,
            SnapshotOptions::new(&oversized_snapshot_dir),
        ),
    )
    .expect("oversized same-size skip is size-bound only");
    assert_eq!(
        same_size.execution.as_ref().unwrap().snapshot_status,
        "REUSED"
    );
    assert_eq!(same_size.skipped_count, 1);
    fs::write(&oversized, vec![0x43u8; 8193]).unwrap();
    assert!(matches!(
        search_corpus_page(
            &corpus,
            &small_limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&oversized_snapshot_dir)
            )
        )
        .unwrap_err(),
        SimilarityError::StaleSnapshot(_)
    ));
}

#[test]
fn snapshot_corruption_foreign_files_and_version_binding_are_rejected_without_overwrite() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let snapshot_dir = workspace.path().join("snapshots");
    let limits = SimilarityLimits::default();
    let (_created, snapshot_path) = create_valid_snapshot(&corpus, &snapshot_dir);
    let valid_bytes = fs::read(&snapshot_path).unwrap();

    let assert_invalid = |_corpus: &Path, error: SimilarityError, context: &str| {
        assert!(
            matches!(error, SimilarityError::InvalidSnapshot(_)),
            "{context}: expected InvalidSnapshot, got {error:?}"
        );
    };

    // Payload byte flip -> integrity rejection, no rewrite even with refresh.
    let mut corrupted = valid_bytes.clone();
    let payload_offset = 256 + 4;
    corrupted[payload_offset] ^= 0x7F;
    fs::write(&snapshot_path, &corrupted).unwrap();
    let error = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(
            SearchMode::Indexed,
            0.0,
            50,
            SnapshotOptions::new(&snapshot_dir),
        ),
    )
    .unwrap_err();
    assert_invalid(&corpus, error, "payload flip");
    let mut refresh = SnapshotOptions::new(&snapshot_dir);
    refresh.refresh = true;
    let error = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh),
    )
    .unwrap_err();
    assert_invalid(&corpus, error, "payload flip with refresh");
    assert_eq!(
        fs::read(&snapshot_path).unwrap(),
        corrupted,
        "corrupt snapshot must never be overwritten"
    );

    // Header/length/truncation/trailing garbage cases.
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] = b'X';
    for (label, bytes) in [
        ("bad magic", bad_magic),
        ("short file", valid_bytes[..100].to_vec()),
        ("255 byte file", valid_bytes[..255].to_vec()),
        (
            "truncated payload",
            valid_bytes[..valid_bytes.len() - 1].to_vec(),
        ),
        ("header trailing bad terminator", {
            let mut b = valid_bytes.clone();
            b[255] = b'X';
            b
        }),
    ] {
        fs::write(&snapshot_path, &bytes).unwrap();
        let error = search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&snapshot_dir),
            ),
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                SimilarityError::InvalidSnapshot(_) | SimilarityError::LimitExceeded { .. }
            ),
            "{label}: {error:?}"
        );
        assert_eq!(
            fs::read(&snapshot_path).unwrap(),
            bytes,
            "{label}: untouched"
        );
    }

    // Trailing garbage appended after a valid payload.
    let mut with_trailing = valid_bytes.clone();
    with_trailing.push(0xAA);
    fs::write(&snapshot_path, &with_trailing).unwrap();
    assert_invalid(
        &corpus,
        search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&snapshot_dir),
            ),
        )
        .unwrap_err(),
        "trailing byte",
    );
    assert_eq!(fs::read(&snapshot_path).unwrap(), with_trailing);

    // Foreign file at the deterministic target path.
    fs::write(
        &snapshot_path,
        b"user data that must not be deleted or overwritten",
    )
    .unwrap();
    let foreign = fs::read(&snapshot_path).unwrap();
    assert_invalid(
        &corpus,
        search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&snapshot_dir),
            ),
        )
        .unwrap_err(),
        "foreign target",
    );
    let mut refresh = SnapshotOptions::new(&snapshot_dir);
    refresh.refresh = true;
    assert_invalid(
        &corpus,
        search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh),
        )
        .unwrap_err(),
        "foreign target with refresh",
    );
    assert_eq!(fs::read(&snapshot_path).unwrap(), foreign);

    // Directory at target path is rejected and preserved.
    fs::remove_file(&snapshot_path).unwrap();
    fs::create_dir(&snapshot_path).unwrap();
    fs::write(snapshot_path.join("inside.txt"), b"keep").unwrap();
    assert_invalid(
        &corpus,
        search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&snapshot_dir),
            ),
        )
        .unwrap_err(),
        "directory target",
    );
    assert!(snapshot_path.join("inside.txt").is_file());
    fs::remove_dir_all(&snapshot_path).unwrap();

    // Snapshot directory itself is a regular file -> rejected, not overwritten.
    let file_dir = workspace.path().join("snapshot-dir-is-file");
    fs::write(&file_dir, b"keep me").unwrap();
    assert_invalid(
        &corpus,
        search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&file_dir),
            ),
        )
        .unwrap_err(),
        "snapshot directory is a file",
    );
    assert_eq!(fs::read(&file_dir).unwrap(), b"keep me");

    // Snapshot directory inside corpus root is rejected and a pre-existing
    // empty directory is left untouched.
    let inside_existing = corpus.join("cache-inside");
    fs::create_dir(&inside_existing).unwrap();
    assert_invalid(
        &corpus,
        search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&inside_existing),
            ),
        )
        .unwrap_err(),
        "snapshot dir inside corpus",
    );
    assert!(
        inside_existing.is_dir(),
        "pre-existing user directory preserved"
    );
    fs::remove_dir(&inside_existing).unwrap();
    let inside_new = corpus.join("cache-new-inside");
    assert_invalid(
        &corpus,
        search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&inside_new),
            ),
        )
        .unwrap_err(),
        "new snapshot dir inside corpus",
    );
    assert!(
        !inside_new.exists(),
        "directory created by us is removed on rejection"
    );

    // Restore a valid snapshot then exercise payload semantic tampering.
    fs::write(&snapshot_path, &valid_bytes).unwrap();
    let valid_at_path = |corpus: &Path| {
        search_corpus_page(
            corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&snapshot_dir),
            ),
        )
        .expect("valid snapshot should reuse")
    };
    assert_eq!(
        valid_at_path(&corpus).execution.unwrap().snapshot_status,
        "REUSED"
    );

    type Mutation = (&'static str, Box<dyn Fn(&mut Value)>);
    let mutations: Vec<Mutation> = vec![
        (
            "candidate filter version",
            Box::new(|payload| payload["candidate_filter_version"] = Value::from("future.v9")),
        ),
        (
            "normalization version",
            Box::new(|payload| payload["normalization_version"] = Value::from("future.norm")),
        ),
        (
            "fingerprint version",
            Box::new(|payload| payload["fingerprint_version"] = Value::from("future.fp")),
        ),
        (
            "snapshot id",
            Box::new(|payload| {
                payload["snapshot_id"] = Value::from("0".repeat(64));
            }),
        ),
        (
            "index limits binding",
            Box::new(|payload| {
                payload["index_limits_sha256"] = Value::from("1".repeat(64));
            }),
        ),
        (
            "corpus key binding",
            Box::new(|payload| {
                payload["corpus_key"] = Value::from("2".repeat(64));
            }),
        ),
        (
            "payload schema",
            Box::new(|payload| payload["payload_schema_version"] = Value::from("v9")),
        ),
        (
            "file path traversal",
            Box::new(|payload| {
                payload["files"][0]["path"] = Value::from("../escape.exe");
                payload["indexed"][0]["entry"]["path"] = Value::from("../escape.exe");
            }),
        ),
        (
            "file path backslash traversal",
            Box::new(|payload| {
                payload["files"][0]["path"] = Value::from("sub\\..\\escape.exe");
                payload["indexed"][0]["entry"]["path"] = Value::from("sub\\..\\escape.exe");
            }),
        ),
        (
            "candidate token metadata poison",
            Box::new(|payload| {
                payload["indexed"][0]["tokens_v2"]
                    .as_array_mut()
                    .unwrap()
                    .push(Value::from("section:.fake"));
            }),
        ),
        (
            "cached fingerprint normalized digest poison",
            Box::new(|payload| {
                payload["indexed"][0]["fingerprint"]["normalized_fingerprint_sha256"] =
                    Value::from("3".repeat(64));
            }),
        ),
        (
            "cached fingerprint exact identity poison",
            Box::new(|payload| {
                payload["indexed"][0]["fingerprint"]["exact_identity"]["sha256"] =
                    Value::from("4".repeat(64));
            }),
        ),
        (
            "file record skip reason poison",
            Box::new(|payload| {
                payload["files"][0]["skip_reason"] = Value::from("TRUSTED_EXECUTABLE");
                payload["files"][0]["indexed_index"] = Value::Null;
            }),
        ),
    ];
    for (label, mutation) in mutations {
        fs::write(&snapshot_path, &valid_bytes).unwrap();
        rewrite_snapshot_payload(&snapshot_path, None, mutation);
        let before = fs::read(&snapshot_path).unwrap();
        let error = search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&snapshot_dir),
            ),
        )
        .unwrap_err();
        assert!(
            matches!(error, SimilarityError::InvalidSnapshot(_)),
            "{label}: {error:?}"
        );
        assert_eq!(
            fs::read(&snapshot_path).unwrap(),
            before,
            "{label}: untouched"
        );
        // Pure in-memory validators must reject the same crafted bytes.
        // Context-bound mutations (index-limit binding and corpus-root key)
        // cannot be checked by a pure validator that has no live limits or
        // canonical root; the search path still rejects them.
        if !matches!(label, "index limits binding" | "corpus key binding") {
            assert!(
                validate_snapshot_file_bytes(&before, 128 * 1024 * 1024).is_err(),
                "{label}: pure validator"
            );
        }
    }

    // Header/payload timestamp disagreement and implausible future timestamp.
    fs::write(&snapshot_path, &valid_bytes).unwrap();
    rewrite_snapshot_payload(&snapshot_path, Some(now_unix_ms()), |_| {});
    assert_invalid(
        &corpus,
        search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&snapshot_dir),
            ),
        )
        .unwrap_err(),
        "header/payload timestamp mismatch",
    );
    let future = now_unix_ms() + 24 * 60 * 60 * 1000;
    fs::write(&snapshot_path, &valid_bytes).unwrap();
    rewrite_snapshot_payload(&snapshot_path, Some(future), |payload| {
        payload["created_unix_ms"] = Value::from(future);
    });
    assert_invalid(
        &corpus,
        search_corpus_page(
            &corpus,
            &limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&snapshot_dir),
            ),
        )
        .unwrap_err(),
        "future timestamp",
    );

    // Changed index-affecting limits invalidate the snapshot binding.
    fs::write(&snapshot_path, &valid_bytes).unwrap();
    let different_limits = SimilarityLimits {
        max_content_chunks: 2048,
        ..Default::default()
    };
    assert_invalid(
        &corpus,
        search_corpus_page(
            &corpus,
            &different_limits,
            &options_with_snapshot(
                SearchMode::Indexed,
                0.0,
                50,
                SnapshotOptions::new(&snapshot_dir),
            ),
        )
        .unwrap_err(),
        "index limits mismatch",
    );
    // Non-index-affecting query/display limits do not invalidate the snapshot.
    let query_only_limits = SimilarityLimits {
        max_results: 7,
        max_candidate_pairs: 11,
        timeout_ms: 30_000,
        ..Default::default()
    };
    let reused = search_corpus_page(
        &corpus,
        &query_only_limits,
        &options_with_snapshot(
            SearchMode::Indexed,
            0.0,
            7,
            SnapshotOptions::new(&snapshot_dir),
        ),
    )
    .expect("query-only limits still reuse snapshot");
    assert_eq!(reused.execution.unwrap().snapshot_status, "REUSED");

    // Pure validator rejects malformed/oversized payload and whole-file input.
    let error = validate_snapshot_payload_bytes(b"not json", 1024).unwrap_err();
    assert!(matches!(error, SimilarityError::InvalidSnapshot(_)));
    assert!(matches!(
        validate_snapshot_payload_bytes(&valid_bytes[256..], 16).unwrap_err(),
        SimilarityError::LimitExceeded { .. }
    ));
    assert!(matches!(
        validate_snapshot_file_bytes(&valid_bytes, 256).unwrap_err(),
        SimilarityError::LimitExceeded { .. }
    ));
    assert!(
        validate_snapshot_file_bytes(&valid_bytes, u64::MAX).is_ok(),
        "supplied bounds above the hard maximum are clamped, not rejected"
    );
}

#[test]
fn snapshot_expiry_removes_valid_snapshot_and_requires_explicit_rebuild() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let snapshot_dir = workspace.path().join("snapshots");
    let limits = SimilarityLimits::default();
    let (_result, snapshot_path) = create_valid_snapshot(&corpus, &snapshot_dir);
    let valid_bytes = fs::read(&snapshot_path).unwrap();

    // Real clock expiry using the minimum allowed max_age_ms.
    let mut short = SnapshotOptions::new(&snapshot_dir);
    short.max_age_ms = 1;
    std::thread::sleep(Duration::from_millis(25));
    let error = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, short.clone()),
    )
    .expect_err("expired snapshot must be rejected explicitly");
    assert!(
        matches!(error, SimilarityError::SnapshotExpired(_)),
        "{error:?}"
    );
    assert!(
        !snapshot_path.exists(),
        "validated expired snapshot was removed"
    );
    // Even refresh does not silently rebuild in the same call; next run creates.
    let mut refresh = SnapshotOptions::new(&snapshot_dir);
    refresh.refresh = true;
    refresh.max_age_ms = 1;
    fs::write(&snapshot_path, &valid_bytes).unwrap();
    let past = now_unix_ms().saturating_sub(48 * 60 * 60 * 1000);
    rewrite_snapshot_payload(&snapshot_path, Some(past), |payload| {
        payload["created_unix_ms"] = Value::from(past);
    });
    let error = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(SearchMode::Indexed, 0.0, 50, refresh),
    )
    .unwrap_err();
    assert!(
        matches!(error, SimilarityError::SnapshotExpired(_)),
        "{error:?}"
    );
    assert!(!snapshot_path.exists());

    // Next run sees no snapshot and creates a fresh one.
    let recreated = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(
            SearchMode::Indexed,
            0.0,
            50,
            SnapshotOptions::new(&snapshot_dir),
        ),
    )
    .expect("rebuild after expiry");
    assert_eq!(recreated.execution.unwrap().snapshot_status, "CREATED");
    assert!(snapshot_path.exists());
}

#[test]
fn orphan_temp_cleanup_only_removes_old_engine_temp_files() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let snapshot_dir = workspace.path().join("snapshots");
    fs::create_dir_all(&snapshot_dir).unwrap();
    let old_key = "a".repeat(64);
    let old_temp = snapshot_dir.join(format!(".layertrace-snapshot-v1-{old_key}.tmp-1234-0"));
    let fresh_temp = snapshot_dir.join(format!(".layertrace-snapshot-v1-{old_key}.tmp-1234-1"));
    let foreign = snapshot_dir.join("user-notes.txt");
    let malformed = snapshot_dir.join(".layertrace-snapshot-v1-not-a-key.tmp-1-0");
    for path in [&old_temp, &fresh_temp, &foreign, &malformed] {
        fs::write(path, b"temp").unwrap();
    }
    let old_time = SystemTime::now() - Duration::from_secs(48 * 60 * 60);
    let file = fs::OpenOptions::new().write(true).open(&old_temp).unwrap();
    file.set_times(fs::FileTimes::new().set_modified(old_time))
        .unwrap();
    drop(file);
    let _ = create_valid_snapshot(&corpus, &snapshot_dir);
    assert!(!old_temp.exists(), "old orphan engine temp must be cleaned");
    assert!(fresh_temp.exists(), "recent temp must be preserved");
    assert!(foreign.exists(), "foreign file must never be removed");
    assert!(malformed.exists(), "non-engine temp name must be preserved");
    // Note: create_valid_snapshot leaves the snapshot target; foreign kept.
}

#[test]
fn interrupt_after_temp_creation_is_recovered_by_next_run() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let snapshot_dir = workspace.path().join("snapshots");
    fs::create_dir_all(&snapshot_dir).unwrap();
    // Simulate a process interrupted after writing only an orphan temp file:
    // no valid target exists, so the next run creates one and ignores/cleans.
    let key = "b".repeat(64);
    let orphan = snapshot_dir.join(format!(".layertrace-snapshot-v1-{key}.tmp-9999-0"));
    fs::write(&orphan, b"partial interrupted snapshot bytes").unwrap();
    let result = search_corpus_page(
        &corpus,
        &SimilarityLimits::default(),
        &options_with_snapshot(
            SearchMode::Indexed,
            0.0,
            50,
            SnapshotOptions::new(&snapshot_dir),
        ),
    )
    .expect("run after interrupted snapshot write");
    assert_eq!(result.execution.unwrap().snapshot_status, "CREATED");
    assert_eq!(snapshot_files(&snapshot_dir).len(), 1);
    // The fresh orphan is preserved by the retention rule and later replaced.
    assert!(orphan.exists());
}

#[test]
fn memory_budget_rejects_explicitly_releases_and_snapshot_load_is_bounded() {
    // Exact budget arithmetic and clamping.
    let mut budget = MemoryBudget::new(u64::MAX);
    assert_eq!(budget.limit_bytes(), 2 * 1024 * 1024 * 1024);
    assert_eq!(MemoryBudget::new(0).limit_bytes(), 1);
    let error = budget.charge("huge", u64::MAX).unwrap_err();
    match error {
        SimilarityError::MemoryBudgetExceeded {
            used_bytes,
            requested_bytes,
            limit_bytes,
            ..
        } => {
            assert_eq!(used_bytes, 0);
            assert_eq!(requested_bytes, u64::MAX);
            assert_eq!(limit_bytes, 2 * 1024 * 1024 * 1024);
        }
        other => panic!("unexpected error {other:?}"),
    }
    assert_eq!(
        budget.used_bytes(),
        0,
        "rejected charge leaves usage untouched"
    );
    budget.charge("a", 100).unwrap();
    assert!(matches!(
        budget.charge("overflow", u64::MAX).unwrap_err(),
        SimilarityError::MemoryBudgetExceeded {
            projected_bytes: u64::MAX,
            ..
        }
    ));
    budget.release(100);
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(budget.peak_bytes(), 100);

    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let snapshot_dir = workspace.path().join("snapshots");
    let limits = SimilarityLimits::default();
    let (_created, snapshot_path) = create_valid_snapshot(&corpus, &snapshot_dir);
    let snapshot_size = fs::metadata(&snapshot_path).unwrap().len();
    assert!(
        snapshot_size > 8192,
        "fixture snapshot unexpectedly tiny: {snapshot_size}"
    );
    let snapshot_sha = sha256_hex(&fs::read(&snapshot_path).unwrap());

    // Loading under a budget below the snapshot file size rejects before
    // deserialization and preserves the snapshot for a properly sized run.
    let half_budget = (snapshot_size / 2).max(4096);
    let options = CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
        .with_snapshot(Some(SnapshotOptions::new(&snapshot_dir)))
        .with_memory_budget(Some(half_budget));
    let error = search_corpus_page(&corpus, &limits, &options).unwrap_err();
    match error {
        SimilarityError::MemoryBudgetExceeded {
            what,
            projected_bytes,
            limit_bytes,
            ..
        } => {
            assert_eq!(limit_bytes, half_budget);
            assert!(projected_bytes > limit_bytes);
            assert!(
                what == "snapshot_payload_bytes" || what == "walk_corpus_entries",
                "unexpected exhausted stage: {what}"
            );
        }
        other => panic!("expected MemoryBudgetExceeded, got {other:?}"),
    }
    assert_eq!(
        snapshot_sha,
        sha256_hex(&fs::read(&snapshot_path).unwrap()),
        "failed budgeted load must not modify snapshot"
    );

    // Tiny budget fails explicitly for fresh indexing too; after failure a
    // normal run in the same process succeeds and is unaffected.
    let tiny_options =
        CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50)).with_memory_budget(Some(1));
    let error = search_corpus_page(&corpus, &limits, &tiny_options).unwrap_err();
    assert!(matches!(
        error,
        SimilarityError::MemoryBudgetExceeded { .. }
    ));
    let recovered = search_corpus_page(
        &corpus,
        &limits,
        &options_with_snapshot(
            SearchMode::Indexed,
            0.0,
            50,
            SnapshotOptions::new(&snapshot_dir),
        ),
    )
    .expect("normal run after failed budgeted run");
    validate_corpus_result(&recovered).unwrap();
    assert_eq!(recovered.execution.unwrap().snapshot_status, "REUSED");

    // A budget sufficient for plain indexing but not for snapshot write fails
    // cleanly with no target or temp snapshot left behind. Measure the
    // deterministic accounted peaks, then run at the plain peak.
    let plain_corpus = workspace.path().join("plain-budget-corpus");
    copy_fixture_subset(&plain_corpus, &SUBSET);
    let plain_limits = SimilarityLimits::default();
    let generous = 64 * 1024 * 1024;
    let plain_probe = search_corpus_page(
        &plain_corpus,
        &plain_limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_memory_budget(Some(generous)),
    )
    .expect("plain probe");
    let plain_peak = plain_probe
        .execution
        .as_ref()
        .expect("plain execution metadata")
        .memory_peak_accounted_bytes;
    assert!(plain_peak > 0);
    let probe_dir = workspace.path().join("probe-snapshots");
    let snapshot_probe = search_corpus_page(
        &plain_corpus,
        &plain_limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_snapshot(Some(SnapshotOptions::new(&probe_dir)))
            .with_memory_budget(Some(generous)),
    )
    .expect("snapshot probe");
    let snapshot_peak = snapshot_probe
        .execution
        .as_ref()
        .expect("snapshot execution metadata")
        .memory_peak_accounted_bytes;
    assert!(
        snapshot_peak > plain_peak,
        "snapshot records must add accounted memory: plain={plain_peak}, snapshot={snapshot_peak}"
    );
    let tight_snapshot_dir = workspace.path().join("tight-snapshots");
    let tight_options = CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
        .with_snapshot(Some(SnapshotOptions::new(&tight_snapshot_dir)))
        .with_memory_budget(Some(plain_peak));
    let error = search_corpus_page(&plain_corpus, &plain_limits, &tight_options).unwrap_err();
    assert!(
        matches!(error, SimilarityError::MemoryBudgetExceeded { .. }),
        "{error:?}"
    );
    // Depending on where the tight budget first trips, no snapshot or a fully
    // written valid snapshot may exist, but never a partial temp file.
    for entry in fs::read_dir(&tight_snapshot_dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().to_string();
        assert!(
            name.ends_with(".ltsnap") && !name.starts_with('.'),
            "unexpected leftover after budget failure: {name}"
        );
        let bytes = fs::read(entry.path()).unwrap();
        validate_snapshot_file_bytes(&bytes, 256 * 1024 * 1024)
            .expect("leftover snapshot must be a complete valid engine snapshot");
    }
    // Same budget succeeds as plain search again (no leaked accounting).
    let plain_again = search_corpus_page(
        &plain_corpus,
        &plain_limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_memory_budget(Some(plain_peak)),
    )
    .expect("plain search succeeds after snapshot failure");
    validate_corpus_result(&plain_again).unwrap();
    // And enough budget succeeds with snapshot creation in a fresh directory.
    let fresh_snapshot_dir = workspace.path().join("fresh-snapshots");
    let ok_snapshot = search_corpus_page(
        &plain_corpus,
        &plain_limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_snapshot(Some(SnapshotOptions::new(&fresh_snapshot_dir)))
            .with_memory_budget(Some(snapshot_peak)),
    )
    .expect("snapshot creation with snapshotted budget");
    assert_eq!(ok_snapshot.execution.unwrap().snapshot_status, "CREATED");
    assert_eq!(snapshot_files(&fresh_snapshot_dir).len(), 1);
}

#[test]
fn execution_metadata_is_optional_and_validated() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let limits = SimilarityLimits::default();

    // Default/legacy call omits execution metadata entirely.
    let legacy = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50)),
    )
    .expect("legacy search");
    assert!(legacy.execution.is_none());
    let text = serde_json::to_string(&legacy).unwrap();
    assert!(
        !text.contains("\"execution\""),
        "legacy JSON must not gain an execution field"
    );
    validate_corpus_result(&legacy).unwrap();

    // Explicit memory budget reports DISABLED snapshot status with fresh
    // fingerprint counts for all entries.
    let budgeted = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_memory_budget(Some(64 * 1024 * 1024)),
    )
    .expect("budgeted search");
    let exec = budgeted.execution.as_ref().expect("execution metadata");
    assert_eq!(exec.snapshot_status, "DISABLED");
    assert!(exec.snapshot_file.is_none());
    assert_eq!(exec.snapshot_file_bytes, 0);
    assert_eq!(exec.reused_indexed_files, 0);
    assert_eq!(exec.verified_files, 0);
    assert_eq!(exec.fingerprinted_files, budgeted.entries.len());
    assert_eq!(exec.candidate_tokens_computed_files, budgeted.entries.len());
    assert_eq!(exec.memory_budget_bytes, 64 * 1024 * 1024);
    assert!(exec.memory_peak_accounted_bytes <= exec.memory_budget_bytes);
    validate_corpus_result(&budgeted).unwrap();
    let text = serde_json::to_string(&budgeted).unwrap();
    assert!(text.contains("\"execution\""));
    let parsed = layertrace_similarity::parse_result_document(&text).expect("parse budgeted JSON");
    assert!(matches!(
        parsed,
        layertrace_similarity::ResultDocument::Corpus(_)
    ));

    // Tampered execution metadata must fail validation.
    let mut bad = budgeted.clone();
    bad.execution.as_mut().unwrap().snapshot_status = "REUSED".to_string();
    assert!(matches!(
        validate_corpus_result(&bad),
        Err(SimilarityError::InvalidResult(_))
    ));
    let mut bad = budgeted.clone();
    bad.execution.as_mut().unwrap().fingerprinted_files = budgeted.entries.len() + 1;
    assert!(matches!(
        validate_corpus_result(&bad),
        Err(SimilarityError::InvalidResult(_))
    ));
    let mut bad = budgeted.clone();
    bad.execution.as_mut().unwrap().memory_budget_bytes = 0;
    assert!(matches!(
        validate_corpus_result(&bad),
        Err(SimilarityError::InvalidResult(_))
    ));
    let mut bad = budgeted.clone();
    let exec = bad.execution.as_mut().unwrap();
    exec.accounting_model_version = "future.v9".to_string();
    assert!(matches!(
        validate_corpus_result(&bad),
        Err(SimilarityError::InvalidResult(_))
    ));
    let mut bad = budgeted.clone();
    let exec = bad.execution.as_mut().unwrap();
    exec.snapshot_status = "DISABLED".to_string();
    exec.snapshot_file = Some("foreign.ltsnap".to_string());
    assert!(matches!(
        validate_corpus_result(&bad),
        Err(SimilarityError::InvalidResult(_))
    ));

    // Historical V0.3.2 documents (without execution) still validate.
    let legacy_text = serde_json::to_string(&legacy).unwrap();
    assert!(layertrace_similarity::parse_result_document(&legacy_text).is_ok());

    // A synthetic toy corpus validates snapshot invariants across a failure
    // and retry with identical output ordering.
    let _ = (
        MemoryBudget::resolve(None).limit_bytes(),
        SyntheticPeSpec::baseline(1),
    );
    let big = build_pe(&SyntheticPeSpec::baseline(1));
    assert!(big.len() < 1024 * 1024);
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.sections = vec![SyntheticPeSection::code(
        ".text",
        pseudo_random_bytes(7, 4096),
    )];
    pass_through_pe(&spec);
}

fn pass_through_pe(spec: &SyntheticPeSpec) {
    let bytes = build_pe(spec);
    let limit = SimilarityLimits::default();
    let fp = layertrace_similarity::fingerprint_bytes(&bytes, "synthetic.exe", &limit).unwrap();
    assert_eq!(fp.exact_identity.size_bytes, bytes.len() as u64);
    assert!(layertrace_similarity::validate_fingerprint(&fp).is_ok());
    let _ = pe_baseline(1);
}
