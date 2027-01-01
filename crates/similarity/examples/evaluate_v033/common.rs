//! Shared helpers for the V0.3.3 evaluation harness (examples only).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use layertrace_core::sha256_hex;
use layertrace_similarity::similarity::feature_tokens;
use layertrace_similarity::{
    CorpusMatch, Fingerprint, SearchMode, SimilarityLimits, compare_fingerprints,
    fingerprint_bytes, validate_comparison,
};
use serde::Serialize;

pub fn ms(elapsed: Duration) -> f64 {
    (elapsed.as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn walk_files(root: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    fn recurse(
        root: &Path,
        current: &Path,
        out: &mut Vec<(String, PathBuf)>,
    ) -> Result<(), String> {
        let mut entries: Vec<_> = fs::read_dir(current)
            .map_err(|e| format!("read_dir {}: {e}", current.display()))?
            .filter_map(|entry| entry.ok())
            .collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let ty = entry
                .file_type()
                .map_err(|e| format!("file_type {}: {e}", entry.path().display()))?;
            if ty.is_dir() {
                recurse(root, &entry.path(), out)?;
            } else if ty.is_file() {
                let path = entry.path();
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, path));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    recurse(root, root, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(out)
}

#[derive(Clone)]
pub struct LoadedFile {
    pub rel: String,
    pub size_bytes: u64,
    pub format: String,
    pub fingerprint: Fingerprint,
    pub tokens_v2: BTreeSet<String>,
    pub profile_key: String,
    pub incomplete_surface: bool,
}

pub fn incomplete_surface(fingerprint: &Fingerprint) -> bool {
    let unavailable_note = fingerprint.parser.notes.iter().any(|note| {
        note == "sections_truncated"
            || note == "imports_truncated"
            || note == "symbols_truncated"
            || note == "mach_o_import_functions_not_parsed"
            || note == "mach_o_exports_not_parsed"
    });
    let incomplete_cov = fingerprint
        .normalized
        .content_coverage
        .as_ref()
        .is_some_and(|c| c.status == "SAMPLED" || c.status == "PARTIAL");
    unavailable_note || incomplete_cov
}

pub fn load_corpus(root: &Path, limits: &SimilarityLimits) -> Result<Vec<LoadedFile>, String> {
    let files = walk_files(root)?;
    let mut out = Vec::with_capacity(files.len());
    for (rel, path) in files {
        let bytes = fs::read(&path).map_err(|e| format!("read {rel}: {e}"))?;
        let meta = fs::metadata(&path).map_err(|e| format!("metadata {rel}: {e}"))?;
        let fingerprint = fingerprint_bytes(&bytes, &rel, limits)
            .map_err(|e| format!("fingerprint {rel}: {e}"))?;
        let tokens = feature_tokens(&fingerprint.normalized);
        let tokens_v2 = tokens.candidate_tokens_v2();
        let profile_key = tokens.candidate_profile_key();
        let incomplete = incomplete_surface(&fingerprint);
        out.push(LoadedFile {
            rel,
            size_bytes: meta.len(),
            format: fingerprint.parser.format.clone(),
            fingerprint,
            tokens_v2,
            profile_key,
            incomplete_surface: incomplete,
        });
    }
    Ok(out)
}

pub fn same_format_pairs(files: &[LoadedFile]) -> Vec<(usize, usize)> {
    let mut pairs = Vec::new();
    for i in 0..files.len() {
        for j in (i + 1)..files.len() {
            if files[i].format == files[j].format {
                pairs.push((i, j));
            }
        }
    }
    pairs
}

#[derive(Clone)]
pub struct DirectPair {
    pub ordinal: usize,
    pub i: usize,
    pub j: usize,
    pub path_a: String,
    pub path_b: String,
    pub format: String,
    pub comparison_id: String,
    pub score: Option<f64>,
    pub score_micros: i64,
    pub exact_identical: bool,
    pub comparison: layertrace_similarity::PairwiseComparison,
}

pub fn score_micros(score: Option<f64>) -> i64 {
    (score.unwrap_or(0.0) * 1_000_000.0).round() as i64
}

pub fn direct_compare(
    files: &[LoadedFile],
    limits: &SimilarityLimits,
) -> Result<Vec<DirectPair>, String> {
    let mut out = Vec::new();
    let mut ordinal = 0usize;
    for i in 0..files.len() {
        for j in (i + 1)..files.len() {
            if files[i].format != files[j].format {
                continue;
            }
            let comparison =
                compare_fingerprints(&files[i].fingerprint, &files[j].fingerprint, limits);
            validate_comparison(&comparison)
                .map_err(|e| format!("invalid direct comparison: {e}"))?;
            out.push(DirectPair {
                ordinal,
                i,
                j,
                path_a: files[i].rel.clone(),
                path_b: files[j].rel.clone(),
                format: files[i].format.clone(),
                comparison_id: comparison.comparison_id.clone(),
                score: comparison.overall_score,
                score_micros: score_micros(comparison.overall_score),
                exact_identical: comparison.exact_identity.identical,
                comparison,
            });
            ordinal += 1;
        }
    }
    Ok(out)
}

pub fn pair_label(a: &str, b: &str) -> String {
    if a <= b {
        format!("{a}\u{1f}{b}")
    } else {
        format!("{b}\u{1f}{a}")
    }
}

/// Mirrors the corpus engine's deterministic match ordering (score desc,
/// exact-identical first, canonical SHA-256 asc, path asc).
pub fn compare_direct_order(left: &DirectPair, right: &DirectPair) -> Ordering {
    right
        .score_micros
        .cmp(&left.score_micros)
        .then_with(|| right.exact_identical.cmp(&left.exact_identical))
        .then_with(|| {
            left.comparison
                .artifact_a
                .sha256
                .cmp(&right.comparison.artifact_a.sha256)
        })
        .then_with(|| {
            left.comparison
                .artifact_b
                .sha256
                .cmp(&right.comparison.artifact_b.sha256)
        })
        .then_with(|| {
            left.comparison
                .artifact_a
                .path
                .cmp(&right.comparison.artifact_a.path)
        })
        .then_with(|| {
            left.comparison
                .artifact_b
                .path
                .cmp(&right.comparison.artifact_b.path)
        })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MatchSig {
    pub path_a: String,
    pub path_b: String,
    pub comparison_id: String,
    pub score_micros: i64,
    pub exact_identical: bool,
}

impl MatchSig {
    pub fn from_match(matched: &CorpusMatch) -> Self {
        let (path_a, path_b) =
            if matched.comparison.artifact_a.path <= matched.comparison.artifact_b.path {
                (
                    matched.comparison.artifact_a.path.clone(),
                    matched.comparison.artifact_b.path.clone(),
                )
            } else {
                (
                    matched.comparison.artifact_b.path.clone(),
                    matched.comparison.artifact_a.path.clone(),
                )
            };
        Self {
            path_a,
            path_b,
            comparison_id: matched.comparison.comparison_id.clone(),
            score_micros: score_micros(matched.comparison.overall_score),
            exact_identical: matched.comparison.exact_identity.identical,
        }
    }

    pub fn key(&self) -> String {
        format!("{}\u{1f}{}", self.path_a, self.path_b)
    }

    pub fn line(&self) -> String {
        format!(
            "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
            self.path_a, self.path_b, self.comparison_id, self.score_micros, self.exact_identical
        )
    }
}

pub fn sequence_sha256(sequence: &[MatchSig]) -> String {
    let material = sequence
        .iter()
        .map(MatchSig::line)
        .collect::<Vec<_>>()
        .join("\n");
    sha256_hex(material.as_bytes())
}

pub fn mode_str(mode: SearchMode) -> &'static str {
    match mode {
        SearchMode::Complete => "complete",
        SearchMode::Indexed => "indexed",
        SearchMode::Bounded => "bounded",
    }
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

pub fn format_counts(files: &[LoadedFile]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for file in files {
        *counts.entry(file.format.clone()).or_insert(0) += 1;
    }
    counts
}

pub fn load_pair_relations(workspace_root: &Path) -> Result<BTreeMap<String, String>, String> {
    let manifest_path =
        workspace_root.join("artifacts/v0.3.1-similarity-evaluation/dataset/dataset-manifest.json");
    let gt_path = workspace_root
        .join("artifacts/v0.3.1-similarity-evaluation/ground-truth/ground-truth.json");
    let manifest_text =
        fs::read_to_string(&manifest_path).map_err(|e| format!("read manifest: {e}"))?;
    let manifest: serde_json::Value =
        serde_json::from_str(manifest_text.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("parse manifest: {e}"))?;
    let mut sample_paths: BTreeMap<String, String> = BTreeMap::new();
    for sample in manifest["samples"]
        .as_array()
        .ok_or("manifest samples array")?
    {
        let id = sample["sample_id"].as_str().ok_or("sample_id")?;
        let rel = sample["storage_relative_path"]
            .as_str()
            .ok_or("storage_relative_path")?;
        let rel = rel.strip_prefix("samples/").unwrap_or(rel);
        sample_paths.insert(id.to_string(), rel.to_string());
    }
    let gt_text = fs::read_to_string(&gt_path).map_err(|e| format!("read ground truth: {e}"))?;
    let gt: serde_json::Value = serde_json::from_str(gt_text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("parse ground truth: {e}"))?;
    let mut relations = BTreeMap::new();
    for pair in gt["pairs"].as_array().ok_or("ground truth pairs array")? {
        let a = pair["sample_a"].as_str().ok_or("sample_a")?;
        let b = pair["sample_b"].as_str().ok_or("sample_b")?;
        let relation = pair["relation"].as_str().ok_or("relation")?;
        let path_a = sample_paths
            .get(a)
            .ok_or_else(|| format!("missing manifest sample '{a}'"))?;
        let path_b = sample_paths
            .get(b)
            .ok_or_else(|| format!("missing manifest sample '{b}'"))?;
        relations.insert(pair_label(path_a, path_b), relation.to_string());
    }
    Ok(relations)
}

pub fn time_it<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let started = Instant::now();
    let value = f();
    (value, ms(started.elapsed()))
}

/// Semantic snapshot digest: the validated payload with only the wall-clock
/// `created_unix_ms` binding removed, serialized canonically via serde_json.
/// Used to show that independent rebuilds produce the same snapshot identity
/// and index contents while timestamp fields naturally differ.
pub fn snapshot_semantics(path: &Path) -> Result<SnapshotSemantics, String> {
    let bytes = fs::read(path).map_err(|e| format!("read snapshot {}: {e}", path.display()))?;
    layertrace_similarity::validate_snapshot_file_bytes(
        &bytes,
        layertrace_similarity::HARD_MAX_SNAPSHOT_BYTES,
    )
    .map_err(|e| format!("validate snapshot file: {e}"))?;
    let header_len = layertrace_similarity::SNAPSHOT_HEADER_BYTES;
    let payload_bytes = &bytes[header_len..];
    layertrace_similarity::validate_snapshot_payload_bytes(
        payload_bytes,
        layertrace_similarity::HARD_MAX_SNAPSHOT_BYTES,
    )
    .map_err(|e| format!("validate snapshot payload: {e}"))?;
    let mut payload: serde_json::Value = serde_json::from_slice(payload_bytes)
        .map_err(|e| format!("parse snapshot payload json: {e}"))?;
    let object = payload
        .as_object_mut()
        .ok_or("snapshot payload is not a JSON object")?;
    let created_unix_ms = object
        .remove("created_unix_ms")
        .and_then(|value| value.as_u64())
        .ok_or("snapshot payload missing created_unix_ms")?;
    let snapshot_id = object
        .get("snapshot_id")
        .and_then(|value| value.as_str())
        .ok_or("snapshot payload missing snapshot_id")?
        .to_string();
    let canonical = serde_json::to_vec(&payload).map_err(|e| format!("canonical payload: {e}"))?;
    Ok(SnapshotSemantics {
        file_bytes: bytes.len() as u64,
        file_sha256: sha256_hex(&bytes),
        payload_sha256: sha256_hex(payload_bytes),
        semantic_payload_sha256: sha256_hex(&canonical),
        snapshot_id,
        created_unix_ms,
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct SnapshotSemantics {
    pub file_bytes: u64,
    pub file_sha256: String,
    pub payload_sha256: String,
    pub semantic_payload_sha256: String,
    pub snapshot_id: String,
    pub created_unix_ms: u64,
}
