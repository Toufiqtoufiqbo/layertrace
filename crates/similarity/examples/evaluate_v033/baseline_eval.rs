//! Baseline measurements on the unmodified V0.3.2 engine (before V0.3.3
//! production edits). Uses only existing public APIs.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use layertrace_similarity::similarity::feature_tokens;
use layertrace_similarity::{
    CorpusSearchOptions, Fingerprint, SearchMode, SimilarityLimits, compare_fingerprints,
    fingerprint_bytes, search_corpus_page, select_candidate_pairs_v2,
};
use serde_json::json;

fn walk(root: &Path, current: &Path, out: &mut Vec<(String, PathBuf)>) -> std::io::Result<()> {
    let mut children: Vec<_> = fs::read_dir(current)?.filter_map(|e| e.ok()).collect();
    children.sort_by_key(|e| e.file_name());
    for child in children {
        let ty = child.file_type()?;
        if ty.is_dir() {
            walk(root, &child.path(), out)?;
        } else if ty.is_file() {
            let path = child.path();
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

fn ms(elapsed: std::time::Duration) -> f64 {
    elapsed.as_secs_f64() * 1000.0
}

pub fn run(samples: &str, out_file: &str) -> Result<(), String> {
    let root = Path::new(samples);
    let limits = SimilarityLimits::default().sanitized();
    let walk_started = Instant::now();
    let mut files = Vec::new();
    walk(root, root, &mut files).map_err(|e| format!("walk: {e}"))?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let walk_ms = ms(walk_started.elapsed());

    let mut read_ms = 0.0f64;
    let mut sha_ms = 0.0f64;
    let mut fp_ms = 0.0f64;
    let mut token_ms = 0.0f64;
    let mut candidate_token_ms = 0.0f64;
    let mut total_bytes = 0u64;
    let mut formats: Vec<String> = Vec::new();
    let mut fingerprints: Vec<Fingerprint> = Vec::new();
    let mut tokens_v2: Vec<std::collections::BTreeSet<String>> = Vec::new();
    let mut profiles: Vec<String> = Vec::new();
    let mut incomplete: Vec<bool> = Vec::new();
    let mut per_file = Vec::new();
    let mut stat_ms = 0.0f64;

    for (rel, path) in &files {
        let t = Instant::now();
        let meta = fs::metadata(path).map_err(|e| format!("metadata {rel}: {e}"))?;
        stat_ms += ms(t.elapsed());
        if meta.len() > limits.max_file_size {
            continue;
        }
        let t = Instant::now();
        let bytes = fs::read(path).map_err(|e| format!("read {rel}: {e}"))?;
        let file_read_ms = ms(t.elapsed());
        read_ms += file_read_ms;
        let t = Instant::now();
        let sha = layertrace_core::sha256_hex(&bytes);
        let file_sha_ms = ms(t.elapsed());
        sha_ms += file_sha_ms;
        let t = Instant::now();
        let fingerprint =
            fingerprint_bytes(&bytes, rel, &limits).map_err(|e| format!("fp {rel}: {e}"))?;
        let file_fp_ms = ms(t.elapsed());
        fp_ms += file_fp_ms;
        assert_eq!(fingerprint.exact_identity.sha256, sha);
        let t = Instant::now();
        let tokens = feature_tokens(&fingerprint.normalized);
        let file_token_ms = ms(t.elapsed());
        token_ms += file_token_ms;
        let t = Instant::now();
        let tv2 = tokens.candidate_tokens_v2();
        let profile = tokens.candidate_profile_key();
        let file_candidate_token_ms = ms(t.elapsed());
        candidate_token_ms += file_candidate_token_ms;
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
        let incomplete_surface = unavailable_note || incomplete_cov;
        formats.push(fingerprint.parser.format.clone());
        total_bytes += bytes.len() as u64;
        per_file.push(json!({
            "path": rel,
            "size_bytes": bytes.len(),
            "format": fingerprint.parser.format,
            "coverage_status": fingerprint.normalized.content_coverage.as_ref().map(|c| c.status.clone()),
            "sections": fingerprint.raw.sections.len(),
            "content_chunks": fingerprint.normalized.content_chunks.len(),
            "tokens_v2": tv2.len(),
            "profile_key": profile,
            "incomplete_surface": incomplete_surface,
            "read_ms": file_read_ms,
            "sha256_ms": file_sha_ms,
            "fingerprint_ms": file_fp_ms,
            "feature_tokens_ms": file_token_ms,
            "candidate_tokens_ms": file_candidate_token_ms,
        }));
        tokens_v2.push(tv2);
        profiles.push(profile);
        incomplete.push(incomplete_surface);
        fingerprints.push(fingerprint);
    }

    let t = Instant::now();
    let (candidate_pairs, truncated) = select_candidate_pairs_v2(
        &formats,
        &tokens_v2,
        &profiles,
        &incomplete,
        SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS,
    );
    let candidate_filter_ms = ms(t.elapsed());
    let n = formats.len();
    let mut complete_pairs: Vec<(usize, usize)> = Vec::new();
    let mut possible_comparable = 0usize;
    for i in 0..n {
        for j in (i + 1)..n {
            if formats[i] == formats[j] {
                complete_pairs.push((i, j));
                possible_comparable += 1;
            }
        }
    }
    assert_eq!(complete_pairs.len(), possible_comparable);

    let t = Instant::now();
    let mut complete_matches = 0usize;
    for &(i, j) in &complete_pairs {
        let c = compare_fingerprints(&fingerprints[i], &fingerprints[j], &limits);
        if c.overall_score.unwrap_or(0.0) >= 0.0 {
            complete_matches += 1;
        }
    }
    let complete_compare_ms = ms(t.elapsed());

    let t = Instant::now();
    let mut indexed_matches = 0usize;
    for &(i, j) in &candidate_pairs {
        let c = compare_fingerprints(&fingerprints[i], &fingerprints[j], &limits);
        if c.overall_score.unwrap_or(0.0) >= 0.0 {
            indexed_matches += 1;
        }
    }
    let indexed_compare_ms = ms(t.elapsed());

    let mut format_counts: BTreeMap<String, usize> = BTreeMap::new();
    for f in &formats {
        *format_counts.entry(f.clone()).or_insert(0) += 1;
    }

    // Existing engine wall-clock page baselines (each page re-walks/re-indexes).
    let run_page = |mode: SearchMode, limit: usize| -> Result<f64, String> {
        let started = Instant::now();
        let options = CorpusSearchOptions::new(mode, 0.0, Some(limit));
        let result =
            search_corpus_page(root, &limits, &options).map_err(|e| format!("search page: {e}"))?;
        assert_eq!(result.entries.len(), n);
        Ok(ms(started.elapsed()))
    };
    let baseline_indexed_full_ms = run_page(SearchMode::Indexed, 1000)?;
    let baseline_complete_full_ms = run_page(SearchMode::Complete, 1000)?;

    let report = json!({
        "schema_version": "layertrace.v033.baseline.v1",
        "engine_state": "unmodified V0.3.2 engine before V0.3.3 production edits",
        "samples_root": samples,
        "files": files.len(),
        "indexed_files": n,
        "total_bytes": total_bytes,
        "format_counts": format_counts,
        "possible_comparable_pairs": possible_comparable,
        "candidate_pairs_v2": candidate_pairs.len(),
        "candidate_enumeration_truncated": truncated,
        "candidate_filter_reduction": if possible_comparable == 0 { 0.0 } else { 1.0 - candidate_pairs.len() as f64 / possible_comparable as f64 },
        "timings_ms": {
            "walk": walk_ms,
            "stat": stat_ms,
            "read_file_bytes": read_ms,
            "sha256_standalone": sha_ms,
            "fingerprint_bytes_total_including_internal_sha256": fp_ms,
            "feature_tokens": token_ms,
            "candidate_tokens_v2_profile": candidate_token_ms,
            "candidate_filter_v2_pure": candidate_filter_ms,
            "complete_compare_1291_like": complete_compare_ms,
            "indexed_compare_candidates": indexed_compare_ms,
            "complete_compare_per_pair": complete_compare_ms / possible_comparable.max(1) as f64,
            "indexed_compare_per_candidate": indexed_compare_ms / candidate_pairs.len().max(1) as f64,
            "existing_engine_indexed_full_page": baseline_indexed_full_ms,
            "existing_engine_complete_full_page": baseline_complete_full_ms
        },
        "pair_counts": {
            "complete_matches_at_min0": complete_matches,
            "indexed_matches_at_min0": indexed_matches
        },
        "per_file": per_file,
        "notes": [
            "Baseline measured before any V0.3.3 production code change.",
            "fingerprint_bytes_total includes its internal SHA-256 recomputation; standalone SHA-256 reported separately for cost separation.",
            "Existing engine full-page timings include walk, read, SHA-256, fingerprinting, candidate tokens/filter, and pair comparisons for the displayed batch."
        ]
    });
    let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    fs::write(out_file, text).map_err(|e| format!("write {out_file}: {e}"))?;
    println!("baseline written to {out_file}");
    Ok(())
}
