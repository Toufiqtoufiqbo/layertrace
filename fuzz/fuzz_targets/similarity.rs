#![no_main]
//! Fuzz fingerprint generation, normalization, pairwise comparison,
//! serialization/deserialization, Evidence Graph assembly and resource limits
//! for the similarity engine. Inputs are synthetic bytes only; no file,
//! network or subprocess access is performed.

use std::collections::BTreeSet;

use layertrace_core::sha256_hex;
use layertrace_investigation_graph::GraphLimits;
use layertrace_similarity::similarity::feature_tokens;
use layertrace_similarity::{
    CURSOR_VERSION, CorpusCursor, CorpusSearchResult, DEFAULT_CANDIDATE_WORK_BUDGET,
    FINGERPRINT_VERSION, Fingerprint, HARD_MAX_CORPUS_MEMORY_BUDGET_BYTES,
    HARD_MAX_SNAPSHOT_BYTES, MemoryBudget, PairwiseComparison, SNAPSHOT_FILE_SCHEMA_VERSION,
    SNAPSHOT_HEADER_BYTES, SimilarityError, SimilarityLimits, build_comparison_graph,
    compare_fingerprints, decode_cursor_token, encode_cursor, fingerprint_bytes,
    parse_result_document, select_candidate_pairs, select_candidate_pairs_v2,
    select_candidate_pairs_v4, select_candidate_pairs_v4_with_work_budget, to_json_pretty,
    validate_comparison, validate_corpus_result, validate_fingerprint,
    validate_snapshot_file_bytes, validate_snapshot_payload_bytes,
};
use libfuzzer_sys::fuzz_target;

const MAX_FUZZ_INPUT: usize = 128 * 1024;

fn limits_for(data: &[u8]) -> SimilarityLimits {
    let at = |index: usize| data.get(index).copied().unwrap_or(0);
    let len = data.len().max(1) as u64;
    let mut limits = SimilarityLimits::fuzz_small();
    limits.max_file_size = len;
    limits.max_total_bytes = len.saturating_mul(2).max(len);
    limits.max_content_bytes_per_file = 1 + (at(0) as u64) * 255;
    limits.max_content_chunks = 1 + (at(1) as usize % 64);
    limits.max_sections = 1 + (at(2) as usize % 32);
    limits.max_symbols = 1 + (at(3) as usize % 128);
    limits.max_string_bytes = 16 + (at(4) as usize % 49);
    limits.max_explanation_features = 1 + (at(5) as usize % 8);
    limits.max_results = 1 + (at(6) as usize % 8);
    limits.max_candidate_pairs = 1 + (at(7) as usize % 16);
    limits.walk_depth = 1 + (at(8) as u32 % 4);
    limits.timeout_ms = 1000 + (at(9) as u64) * 10;
    limits.sanitized()
}

fn check_fingerprint_invariants(
    fingerprint: &Fingerprint,
    limits: &SimilarityLimits,
) {
    validate_fingerprint(fingerprint).expect("engine-produced fingerprint must validate");
    assert!(!fingerprint.normalizations.is_empty());
    assert!(fingerprint.raw.sections.len() <= limits.max_sections);
    assert!(fingerprint.normalized.content_chunks.len() <= limits.max_content_chunks);
    assert!(
        fingerprint.raw.file_metadata.file_size == fingerprint.exact_identity.size_bytes
    );
    // V0.3.2 full-file content coverage invariants (streaming/bounded chunks).
    if fingerprint.fingerprint_version == FINGERPRINT_VERSION {
        let coverage = fingerprint
            .normalized
            .content_coverage
            .as_ref()
            .expect("v2 fingerprint must carry content coverage");
        assert_eq!(fingerprint.raw.content_coverage.as_ref(), Some(coverage));
        assert!(matches!(coverage.status.as_str(), "FULL" | "SAMPLED" | "PARTIAL" | "NONE"));
        assert!(coverage.bytes_examined <= coverage.bytes_available);
        assert_eq!(coverage.bytes_unexamined, coverage.bytes_available - coverage.bytes_examined);
        assert_eq!(coverage.bytes_examined, fingerprint.normalized.content_bytes_sampled);
        assert_eq!(coverage.chunk_occurrences_total, fingerprint.normalized.content_chunks_total);
        assert_eq!(coverage.chunk_hashes_retained, fingerprint.normalized.content_chunks.len());
        assert_eq!(
            fingerprint.normalized.content_truncated,
            coverage.status == "PARTIAL" || coverage.status == "SAMPLED"
        );
        assert!(coverage.unexamined_ranges.len() <= layertrace_similarity::MAX_UNEXAMINED_RANGES_RETAINED);
        if coverage.status == "FULL" {
            assert_eq!(coverage.bytes_examined, coverage.bytes_available);
            assert_eq!(coverage.chunk_retention_status, "FULL");
            assert!(!fingerprint.normalized.content_chunks.is_empty());
        }
        if coverage.status == "PARTIAL" {
            assert!(coverage.bytes_examined < coverage.bytes_available);
            assert!(coverage.unexamined_ranges_count > 0);
        }
        if coverage.status == "NONE" {
            assert!(fingerprint.normalized.content_chunks.is_empty());
            assert_eq!(coverage.bytes_available, 0);
        }
    }
    let surface_tokens = feature_tokens(&fingerprint.normalized).candidate_tokens();
    assert!(
        !surface_tokens.is_empty(),
        "candidate tokens must never be empty after the empty-surface fallback fix"
    );
    assert!(surface_tokens.len() <= 4096, "candidate tokens must stay bounded");
    let text = to_json_pretty(fingerprint).expect("fingerprint serializes");
    let parsed: Fingerprint = serde_json::from_str(&text).expect("fingerprint roundtrip");
    assert_eq!(&parsed, fingerprint);
    validate_fingerprint(&parsed).expect("roundtripped fingerprint validates");
}

fn check_comparison_invariants(
    comparison: &PairwiseComparison,
    limits: &SimilarityLimits,
) {
    validate_comparison(comparison).expect("engine-produced comparison must validate");
    assert!(comparison.shared_features.len() <= limits.max_explanation_features);
    assert!(comparison.different_features.len() <= limits.max_explanation_features);
    assert!(comparison.raw_field_differences.len() <= limits.max_explanation_features);
    for component in &comparison.components {
        assert!(component.shared_features.len() <= limits.max_explanation_features);
        assert!(component.different_features.len() <= limits.max_explanation_features);
        if let Some(score) = component.score {
            assert!((0.0..=1.0).contains(&score));
        }
    }
    if let Some(score) = comparison.overall_score {
        assert!((0.0..=1.0).contains(&score));
    }
    let text = to_json_pretty(comparison).expect("comparison serializes");
    let parsed: PairwiseComparison =
        serde_json::from_str(&text).expect("comparison roundtrip");
    assert_eq!(&parsed, comparison);
    validate_comparison(&parsed).expect("roundtripped comparison validates");
    let document = parse_result_document(&text).expect("comparison parses as result document");
    match document {
        layertrace_similarity::ResultDocument::Comparison(inner) => assert_eq!(&inner, comparison),
        _ => panic!("comparison must parse as comparison document"),
    }
    let graph_limits = GraphLimits::default();
    let graph = build_comparison_graph(comparison, &graph_limits)
        .expect("comparison graph must build for engine-produced comparison");
    let validation = graph.validate(&graph_limits);
    assert!(validation.valid, "graph validation errors: {:?}", validation.errors);
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_FUZZ_INPUT {
        return;
    }
    let limits = limits_for(data);

    // 1. Direct fingerprint generation, normalization, serialization, self
    // comparison, graph assembly and resource-limit enforcement.
    if let Ok(fingerprint) = fingerprint_bytes(data, "fuzz-input", &limits) {
        check_fingerprint_invariants(&fingerprint, &limits);
        // Streaming/content-coverage determinism: repeating the same bounded
        // input/limits must produce the exact same fingerprint and coverage.
        let repeated = fingerprint_bytes(data, "fuzz-input", &limits)
            .expect("deterministic fingerprint must succeed twice");
        assert_eq!(repeated, fingerprint, "fingerprint must be deterministic");
        let self_comparison = compare_fingerprints(&fingerprint, &fingerprint, &limits);
        check_comparison_invariants(&self_comparison, &limits);
        assert!(self_comparison.exact_identity.identical);
        assert_eq!(self_comparison.overall_score, Some(1.0));
        assert_eq!(self_comparison.artifact_a.sha256, self_comparison.artifact_b.sha256);
    }

    // 2. Split input into two halves for pairwise comparison, symmetry and
    // explanation bounds.
    if data.len() >= 2 {
        let middle = data.len() / 2;
        let left = &data[..middle];
        let right = &data[middle..];
        if let (Ok(left_fp), Ok(right_fp)) = (
            fingerprint_bytes(left, "fuzz-left", &limits),
            fingerprint_bytes(right, "fuzz-right", &limits),
        ) {
            check_fingerprint_invariants(&left_fp, &limits);
            check_fingerprint_invariants(&right_fp, &limits);
            let forward = compare_fingerprints(&left_fp, &right_fp, &limits);
            check_comparison_invariants(&forward, &limits);
            let backward = compare_fingerprints(&right_fp, &left_fp, &limits);
            assert_eq!(forward.overall_score, backward.overall_score);
            assert_eq!(forward.components, backward.components);
            assert_eq!(forward.comparison_id, backward.comparison_id);
            assert_eq!(forward.shared_features, backward.shared_features);
            assert_eq!(forward.different_features, backward.different_features);
            assert_eq!(forward.unavailable_features, backward.unavailable_features);
            assert_eq!(forward.raw_field_differences, backward.raw_field_differences);
            assert_eq!(forward.status, backward.status);
        }
    }

    // 2b. Pure candidate-filtering fuzzing: same-format restriction, cap
    // truncation, deterministic ordering and bounded candidate lists.
    {
        let count = (data.first().copied().unwrap_or(0) as usize) % 7;
        let mut formats = Vec::with_capacity(count);
        for index in 0..count {
            let byte = data.get(16 + index).copied().unwrap_or(0);
            formats.push(match byte % 3 {
                0 => "PE".to_string(),
                1 => "ELF".to_string(),
                _ => "MACH_O".to_string(),
            });
        }
        let mut token_sets: Vec<BTreeSet<String>> = Vec::with_capacity(count);
        for index in 0..count {
            let mut set = BTreeSet::new();
            let token_count = (data.get(32 + index).copied().unwrap_or(0) as usize) % 6;
            for token_index in 0..token_count {
                let value = data.get(48 + index * 8 + token_index).copied().unwrap_or(0);
                set.insert(format!("tok{}", value % 4));
            }
            token_sets.push(set);
        }
        let cap = 1 + (data.get(80).copied().unwrap_or(0) as usize) % 12;
        let (pairs_a, truncated_a) = select_candidate_pairs(&formats, &token_sets, cap);
        let (pairs_b, truncated_b) = select_candidate_pairs(&formats, &token_sets, cap);
        assert_eq!(pairs_a, pairs_b);
        assert_eq!(truncated_a, truncated_b);
        assert!(pairs_a.len() <= cap);
        for &(i, j) in &pairs_a {
            assert!(i < j && j < formats.len());
            assert_eq!(formats[i], formats[j], "candidate filter must stay same-format");
        }
        assert!(pairs_a.windows(2).all(|pair| pair[0] < pair[1]));
        let (full_pairs, full_truncated) = select_candidate_pairs(&formats, &token_sets, usize::MAX / 2);
        assert!(!full_truncated);
        assert!(pairs_a.iter().all(|pair| full_pairs.contains(pair)));
        assert!(full_pairs.len() >= pairs_a.len());
        if truncated_a {
            assert_eq!(pairs_a.len(), cap);
        } else {
            assert_eq!(pairs_a, full_pairs);
        }
        // Mismatched slice lengths must be rejected without panic.
        if formats.len() >= 2 {
            let (empty, trunc) = select_candidate_pairs(&formats[..1], &token_sets, cap);
            assert!(empty.is_empty());
            assert!(!trunc);
        }
    }

    // 2c. Pure V0.3.2 indexed candidate-filter fuzzing: rarity threshold,
    // structural-profile bucket, incomplete-surface safety bucket, cap,
    // same-format restriction and determinism.
    {
        let count = (data.first().copied().unwrap_or(0) as usize) % 7;
        let mut formats = Vec::with_capacity(count);
        let mut tokens_v2: Vec<BTreeSet<String>> = Vec::with_capacity(count);
        let mut profiles: Vec<String> = Vec::with_capacity(count);
        let mut incomplete: Vec<bool> = Vec::with_capacity(count);
        for index in 0..count {
            let byte = data.get(24 + index).copied().unwrap_or(0);
            formats.push(match byte % 3 {
                0 => "PE".to_string(),
                1 => "ELF".to_string(),
                _ => "MACH_O".to_string(),
            });
            let mut set = BTreeSet::new();
            let token_count = (data.get(40 + index).copied().unwrap_or(0) as usize) % 7;
            for token_index in 0..token_count {
                let value = data.get(56 + index * 9 + token_index).copied().unwrap_or(0);
                let prefix = match value % 5 {
                    0 => "api:",
                    1 => "chunk:",
                    2 => "desc:",
                    3 => "lib:",
                    _ => "exp:",
                };
                set.insert(format!("{prefix}tok{}", value % 4));
            }
            tokens_v2.push(set);
            profiles.push(format!("profile{}", data.get(120 + index).copied().unwrap_or(0) % 4));
            incomplete.push(data.get(130 + index).copied().unwrap_or(0) % 5 == 0);
        }
        let cap = 1 + (data.get(140).copied().unwrap_or(0) as usize) % 14;
        let (pairs_a, trunc_a) =
            select_candidate_pairs_v2(&formats, &tokens_v2, &profiles, &incomplete, cap);
        let (pairs_b, trunc_b) =
            select_candidate_pairs_v2(&formats, &tokens_v2, &profiles, &incomplete, cap);
        assert_eq!(pairs_a, pairs_b);
        assert_eq!(trunc_a, trunc_b);
        assert!(pairs_a.len() <= cap);
        for &(i, j) in &pairs_a {
            assert!(i < j && j < formats.len());
            assert_eq!(formats[i], formats[j], "v2 candidate filter must stay same-format");
        }
        assert!(pairs_a.windows(2).all(|pair| pair[0] < pair[1]));
        let (full_pairs, full_trunc) = select_candidate_pairs_v2(
            &formats,
            &tokens_v2,
            &profiles,
            &incomplete,
            usize::MAX / 2,
        );
        assert!(!full_trunc);
        assert!(full_pairs.len() >= pairs_a.len());
        assert!(pairs_a.iter().all(|pair| full_pairs.contains(pair)));
        if trunc_a {
            assert_eq!(pairs_a.len(), cap);
        } else {
            assert_eq!(pairs_a, full_pairs);
        }
        if formats.len() >= 2 {
            let (empty, trunc) = select_candidate_pairs_v2(
                &formats[..1],
                &tokens_v2,
                &profiles,
                &incomplete,
                cap,
            );
            assert!(empty.is_empty());
            assert!(!trunc);
        }

        // V0.3.4.1 corrected candidate filter v4: deterministic, bounded,
        // same-format, candidate cap only counts eligible pairs, work budget
        // and deadline stops are explicit and separate, and the v2 candidate
        // set is contained in the unbounded v4 basis.
        let outcome = select_candidate_pairs_v4(
            &formats,
            &tokens_v2,
            &profiles,
            &incomplete,
            cap,
        );
        let repeat = select_candidate_pairs_v4(
            &formats,
            &tokens_v2,
            &profiles,
            &incomplete,
            cap,
        );
        assert_eq!(outcome, repeat);
        assert!(!outcome.deadline_exceeded);
        assert!(outcome.work_units <= DEFAULT_CANDIDATE_WORK_BUDGET);
        assert!(outcome.pairs.len() <= cap);
        for &(i, j) in &outcome.pairs {
            assert!(i < j && j < formats.len());
            assert_eq!(formats[i], formats[j], "v4 candidate filter must stay same-format");
        }
        assert!(outcome.pairs.windows(2).all(|pair| pair[0] < pair[1]));
        if outcome.candidate_cap_truncated {
            assert_eq!(outcome.pairs.len(), cap);
        }
        if outcome.work_budget_exhausted {
            assert!(outcome.work_units <= DEFAULT_CANDIDATE_WORK_BUDGET);
        }
        let full_v4 = select_candidate_pairs_v4(
            &formats,
            &tokens_v2,
            &profiles,
            &incomplete,
            usize::MAX / 2,
        );
        assert!(!full_v4.candidate_cap_truncated);
        assert!(!full_v4.deadline_exceeded);
        if !full_v4.work_budget_exhausted {
            assert!(outcome.pairs.iter().all(|pair| full_v4.pairs.contains(pair)));
            if !outcome.candidate_cap_truncated && !outcome.work_budget_exhausted {
                assert_eq!(outcome.pairs, full_v4.pairs);
            }
        }
        let (full_v2, _) = select_candidate_pairs_v2(
            &formats,
            &tokens_v2,
            &profiles,
            &incomplete,
            usize::MAX / 2,
        );
        assert!(
            full_v2.iter().all(|pair| full_v4.pairs.contains(pair)),
            "v4 unbounded candidate set must contain every v2 candidate"
        );
        // A deliberately tiny deterministic work budget must stop explicitly
        // without claiming candidate-cap truncation.
        if formats.len() >= 2 {
            let tiny = select_candidate_pairs_v4_with_work_budget(
                &formats,
                &tokens_v2,
                &profiles,
                &incomplete,
                cap,
                1,
            );
            assert!(tiny.work_budget_exhausted);
            assert!(!tiny.candidate_cap_truncated);
            assert!(!tiny.deadline_exceeded);
            assert!(tiny.work_units <= 1);
            let empty_v4 = select_candidate_pairs_v4(
                &formats[..1],
                &tokens_v2[..1],
                &profiles[..1],
                &incomplete[..1],
                cap,
            );
            assert!(empty_v4.pairs.is_empty());
            assert!(!empty_v4.candidate_cap_truncated);
            assert!(!empty_v4.work_budget_exhausted);
            assert!(!empty_v4.deadline_exceeded);
        }
    }

    // 2d. Pagination cursor encode/decode/validation and tamper rejection.
    {
        let snapshot = "a".repeat(64);
        let query = "b".repeat(64);
        let candidate_count = 1 + (data.get(150).copied().unwrap_or(0) as usize) % 64;
        let batch_start = (data.get(151).copied().unwrap_or(0) as usize) % candidate_count;
        let batch_end = batch_start
            + ((data.get(152).copied().unwrap_or(0) as usize)
                % (candidate_count - batch_start + 1));
        let match_offset = if batch_start == batch_end {
            0
        } else {
            (data.get(153).copied().unwrap_or(0) as usize) % candidate_count
        };
        let cursor = CorpusCursor {
            cursor_version: CURSOR_VERSION.to_string(),
            snapshot_id: snapshot.clone(),
            query_id: query.clone(),
            corpus_key: match data.get(158).copied().unwrap_or(0) % 3 {
                0 => None,
                1 => Some("d".repeat(64)),
                _ => Some(format!("{:064x}", data.get(159).copied().unwrap_or(0))),
            },
            candidate_count,
            candidate_enumeration_truncated: data.get(154).copied().unwrap_or(0) % 2 == 0,
            batch_start,
            batch_end,
            match_offset,
            pages_emitted: (data.get(155).copied().unwrap_or(0) as usize) % 1000,
            matches_emitted: (data.get(156).copied().unwrap_or(0) as usize) % 1000,
        };
        let encoded = encode_cursor(&cursor).expect("bounded cursor encodes");
        let decoded = decode_cursor_token(&encoded, &snapshot, &query)
            .expect("engine-encoded cursor must decode");
        assert_eq!(decoded, cursor);
        // Legacy V0.3.2 cursors omit corpus_key and must still round-trip; a
        // non-canonical corpus_key must be rejected on decode, never silently
        // accepted as a trusted binding.
        let mut legacy_cursor = cursor.clone();
        legacy_cursor.corpus_key = None;
        let legacy_encoded = encode_cursor(&legacy_cursor).expect("legacy-shaped cursor encodes");
        assert!(legacy_encoded.find("corpus_key").is_none());
        assert_eq!(
            decode_cursor_token(&legacy_encoded, &snapshot, &query)
                .expect("legacy cursor remains decodable"),
            legacy_cursor
        );
        let mut bad_key_cursor = cursor.clone();
        bad_key_cursor.corpus_key = Some("not-a-sha256".to_string());
        if let Ok(bad_encoded) = encode_cursor(&bad_key_cursor) {
            assert!(decode_cursor_token(&bad_encoded, &snapshot, &query).is_err());
        }
        // Pagination boundary: a cursor claiming more than the candidate count
        // is satisfied must be rejected.
        let mut overflow_cursor = cursor.clone();
        overflow_cursor.batch_end = overflow_cursor.candidate_count.saturating_add(1);
        if let Ok(bad_encoded) = encode_cursor(&overflow_cursor) {
            assert!(decode_cursor_token(&bad_encoded, &snapshot, &query).is_err());
        }
        // Wrong snapshot must be rejected as stale (never silently accepted).
        let other_snapshot = "c".repeat(64);
        if cursor.candidate_count > 0 && cursor.batch_start < cursor.candidate_count {
            match decode_cursor_token(&encoded, &other_snapshot, &query) {
                Err(layertrace_similarity::SimilarityError::StaleCursor(_)) => {}
                other => panic!("wrong-snapshot cursor must be stale, got {other:?}"),
            }
        }
        // Any single-character mutation of the encoded token must fail checksum
        // or JSON validation without panicking.
        if let Some(position) = data.get(157).map(|value| *value as usize % encoded.len()) {
            let mut bytes = encoded.clone().into_bytes();
            bytes[position] = if bytes[position] == b'0' { b'1' } else { b'0' };
            if let Ok(text) = String::from_utf8(bytes) {
                assert!(decode_cursor_token(&text, &snapshot, &query).is_err());
            }
        }
        if let Ok(text) = std::str::from_utf8(data) {
            let _ = decode_cursor_token(text, &snapshot, &query);
            if text.len() > 256 {
                let prefix_end = text
                    .char_indices()
                    .map(|(index, _)| index)
                    .take_while(|index| *index <= 256)
                    .last()
                    .unwrap_or(0);
                let _ = decode_cursor_token(&text[..prefix_end], &snapshot, &query);
            }
        }
    }

    // 2e. Snapshot validation pure fuzzing: arbitrary payload bytes and crafted
    // fixed-header files must validate/reject without panic, unbounded
    // allocation or trust in declared length/digest fields.
    {
        let max_bytes = (data.get(180).copied().unwrap_or(0) as u64).saturating_mul(2048);
        let _ = validate_snapshot_payload_bytes(data, max_bytes);
        let _ = validate_snapshot_payload_bytes(data, u64::MAX);
        let _ = validate_snapshot_payload_bytes(data, 0);
        let _ = validate_snapshot_payload_bytes(&data[..data.len().min(1)], max_bytes);

        let created = 1 + (data.get(181).copied().unwrap_or(0) as u64) * 17;
        let payload = data;
        let payload_len = match data.get(182).copied().unwrap_or(0) % 4 {
            0 => payload.len() as u64,
            1 => (payload.len() as u64).saturating_add(1),
            2 => 0,
            _ => (data.get(183).copied().unwrap_or(0) as u64) * 1_000_003,
        };
        let digest = match data.get(184).copied().unwrap_or(0) % 3 {
            0 => sha256_hex(payload),
            1 => "0".repeat(64),
            _ => "Z".repeat(64),
        };
        let header_line = format!(
            "{}\t{}\t{}\t{}\n",
            SNAPSHOT_FILE_SCHEMA_VERSION, created, payload_len, digest
        );
        let mut crafted = vec![b' '; SNAPSHOT_HEADER_BYTES];
        let copy_len = header_line.len().min(SNAPSHOT_HEADER_BYTES);
        crafted[..copy_len].copy_from_slice(&header_line.as_bytes()[..copy_len]);
        if data.get(185).copied().unwrap_or(0) % 2 == 0 {
            crafted.extend_from_slice(payload);
        } else {
            let truncated = data.len().min(64);
            crafted.extend_from_slice(&data[..truncated]);
        }
        let _ = validate_snapshot_file_bytes(&crafted, HARD_MAX_SNAPSHOT_BYTES);
        // A seed or mutated input may itself be a complete snapshot file
        // (fixed header + payload), exercising the real header/size/hash/
        // semantic pipeline without filesystem access.
        let _ = validate_snapshot_file_bytes(data, HARD_MAX_SNAPSHOT_BYTES);
        let crafted_bound = (data.get(186).copied().unwrap_or(0) as u64).saturating_mul(1024);
        let _ = validate_snapshot_file_bytes(&crafted, crafted_bound);
        let short_len = data.len().min(SNAPSHOT_HEADER_BYTES + 32);
        let _ = validate_snapshot_file_bytes(&data[..short_len], HARD_MAX_SNAPSHOT_BYTES);
        let _ = validate_snapshot_file_bytes(b"", HARD_MAX_SNAPSHOT_BYTES);
        // If an input happens to be a valid snapshot payload, reserializing
        // through JSON must not crash or accept a mismatched file header.
        if validate_snapshot_payload_bytes(data, HARD_MAX_SNAPSHOT_BYTES).is_ok() {
            let _ = validate_snapshot_file_bytes(data, HARD_MAX_SNAPSHOT_BYTES);
        }
    }

    // 2f. Accounted memory budget exhaustion, exact release and overflow
    // rejection must never panic or leave partial reservations behind.
    {
        let limit = (data.get(190).copied().unwrap_or(0) as u64) * 1024
            + (data.get(191).copied().unwrap_or(0) as u64);
        let mut budget = MemoryBudget::new(limit);
        assert!(budget.limit_bytes() >= 1);
        assert!(budget.limit_bytes() <= HARD_MAX_CORPUS_MEMORY_BUDGET_BYTES);
        let mut requests = [0u64; 6];
        for (index, request) in requests.iter_mut().enumerate() {
            let mut value = 0u64;
            for offset in 0..4 {
                value = (value << 8)
                    | data.get(192 + index * 4 + offset).copied().unwrap_or(0) as u64;
            }
            // Include edge magnitudes: zero, exact boundary and u64::MAX.
            if index == 4 && data.get(192).copied().unwrap_or(0) % 2 == 0 {
                value = budget.limit_bytes();
            }
            if index == 5 && data.get(193).copied().unwrap_or(0) % 2 == 0 {
                value = u64::MAX;
            }
            *request = value;
        }
        for request in requests {
            let before = budget.used_bytes();
            let peak_before = budget.peak_bytes();
            let rejected_before = budget.rejected_charges();
            match budget.charge("fuzz-memory", request) {
                Ok(()) => {
                    assert_eq!(budget.used_bytes(), before.saturating_add(request));
                    assert!(budget.used_bytes() <= budget.limit_bytes());
                    assert!(budget.peak_bytes() >= peak_before);
                    assert!(budget.peak_bytes() >= budget.used_bytes());
                    assert_eq!(budget.rejected_charges(), rejected_before);
                }
                Err(SimilarityError::MemoryBudgetExceeded {
                    used_bytes,
                    requested_bytes,
                    limit_bytes,
                    projected_bytes,
                    ..
                }) => {
                    assert_eq!(budget.used_bytes(), before);
                    assert_eq!(used_bytes, before);
                    assert_eq!(requested_bytes, request);
                    assert_eq!(limit_bytes, budget.limit_bytes());
                    assert!(projected_bytes > budget.limit_bytes());
                    assert_eq!(budget.rejected_charges(), rejected_before + 1);
                }
                Err(other) => panic!("unexpected memory budget error: {other:?}"),
            }
        }
        let held = budget.used_bytes();
        budget.release(held);
        assert_eq!(budget.used_bytes(), 0);
        budget.release(u64::MAX);
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(budget.remaining_bytes(), budget.limit_bytes());
    }

    // 2g. Large-corpus metadata and partial search/accounting: mutate an
    // embedded valid V0.3.2 corpus result envelope with arbitrary large counts,
    // status flags and pagination boundaries, then revalidate. Validation must
    // never panic on internally inconsistent or hostile accounting metadata.
    {
        const V032_CORPUS_TEMPLATE: &str =
            include_str!("../seeds/similarity/corpus-v032-indexed-page.json");
        let base: serde_json::Value =
            serde_json::from_str(V032_CORPUS_TEMPLATE).expect("embedded template parses");
        let baseline: CorpusSearchResult =
            serde_json::from_value(base.clone()).expect("embedded template deserializes");
        validate_corpus_result(&baseline).expect("embedded valid corpus result validates");
        let word = |offset: usize| -> u64 {
            let mut value = 0u64;
            for index in 0..4 {
                value = (value << 8)
                    | data.get(offset + index).copied().unwrap_or(0) as u64;
            }
            value
        };
        let mut mutated = base;
        if let Some(top) = mutated.as_object_mut() {
            top.insert("candidate_pairs".into(), serde_json::json!(word(210)));
            top.insert("pairs_evaluated".into(), serde_json::json!(word(214)));
            top.insert(
                "pairs_truncated".into(),
                serde_json::json!(data.get(218).copied().unwrap_or(0) % 2 == 0),
            );
            top.insert("total_matches".into(), serde_json::json!(word(220) as usize));
            top.insert(
                "matches_truncated".into(),
                serde_json::json!(data.get(224).copied().unwrap_or(0) % 2 == 0),
            );
        }
        if let Some(search) = mutated.get_mut("search").and_then(|value| value.as_object_mut()) {
            let complete = data.get(225).copied().unwrap_or(0) % 2 == 0;
            let status = if complete { "COMPLETE" } else { "PARTIAL" };
            search.insert("search_status".into(), serde_json::json!(status));
            search.insert("complete_search".into(), serde_json::json!(complete));
            search.insert("input_files".into(), serde_json::json!(word(226) as usize));
            search.insert("indexed_files".into(), serde_json::json!(word(230) as usize));
            search.insert("excluded_files".into(), serde_json::json!(word(234) as usize));
            search.insert(
                "total_pairs_all_input_files".into(),
                serde_json::json!(word(238) as usize),
            );
            search.insert(
                "indexed_unordered_pairs".into(),
                serde_json::json!(word(242) as usize),
            );
            search.insert(
                "possible_comparable_pairs".into(),
                serde_json::json!(word(246) as usize),
            );
            search.insert(
                "candidate_pairs_available".into(),
                serde_json::json!(word(250) as usize),
            );
            search.insert(
                "candidate_enumeration_truncated".into(),
                serde_json::json!(data.get(254).copied().unwrap_or(0) % 2 == 0),
            );
            search.insert(
                "batch_start_candidate".into(),
                serde_json::json!(word(256) as usize),
            );
            search.insert(
                "batch_planned_end_candidate".into(),
                serde_json::json!(word(260) as usize),
            );
            search.insert(
                "batch_end_candidate_exclusive".into(),
                serde_json::json!(word(264) as usize),
            );
            search.insert(
                "pairs_evaluated_in_batch".into(),
                serde_json::json!(word(268) as usize),
            );
            search.insert(
                "pairs_evaluated_in_session".into(),
                serde_json::json!(word(272) as usize),
            );
            search.insert("pairs_unexamined".into(), serde_json::json!(word(276) as usize));
            search.insert(
                "remaining_matching_pairs_in_batch".into(),
                serde_json::json!(word(280) as usize),
            );
            if let Some(pagination) = search
                .get_mut("pagination")
                .and_then(|value| value.as_object_mut())
            {
                let page_size = 1 + (word(284) as usize % 1000);
                pagination.insert("page_number".into(), serde_json::json!(word(288) as usize));
                pagination.insert("page_size".into(), serde_json::json!(page_size));
                pagination.insert(
                    "matches_emitted_before_page".into(),
                    serde_json::json!(word(292) as usize),
                );
                pagination.insert(
                    "match_offset_in_batch".into(),
                    serde_json::json!(word(296) as usize),
                );
                pagination.insert(
                    "batch_matches_total".into(),
                    serde_json::json!(word(300) as usize),
                );
                pagination.insert(
                    "returned_matches".into(),
                    serde_json::json!(word(304) as usize),
                );
                pagination.insert(
                    "remaining_matches_in_batch".into(),
                    serde_json::json!(word(308) as usize),
                );
                pagination.insert(
                    "batch_rank_start".into(),
                    serde_json::json!(word(312) as usize),
                );
            }
        }
        if let Ok(result) = serde_json::from_value::<CorpusSearchResult>(mutated) {
            let validation = validate_corpus_result(&result);
            // A complete_search=true envelope with unexamined pairs or
            // impossible counts must not validate as complete.
            if let Some(search) = result.search.as_ref() {
                if search.complete_search && search.pairs_unexamined > 0 {
                    assert!(validation.is_err());
                }
            }
        }
    }

    // 3. Arbitrary text parsed as fingerprint/result documents: validation and
    // reserialization must never panic on hostile or inconsistent metadata.
    // Valid cached fingerprints must round-trip and yield bounded candidate
    // metadata (exercises cached fingerprint validation paths).
    if data.len() <= 64 * 1024 {
        if let Ok(text) = std::str::from_utf8(data) {
            if let Ok(fingerprint) = serde_json::from_str::<Fingerprint>(text) {
                if validate_fingerprint(&fingerprint).is_ok() {
                    let surface = feature_tokens(&fingerprint.normalized);
                    let _ = surface.candidate_tokens();
                    let _ = surface.candidate_tokens_v2();
                    let _ = surface.candidate_profile_key();
                    let pretty = to_json_pretty(&fingerprint)
                        .expect("valid cached fingerprint must serialize");
                    let reparsed: Fingerprint = serde_json::from_str(&pretty)
                        .expect("valid cached fingerprint must round-trip");
                    assert_eq!(reparsed, fingerprint);
                    assert!(validate_fingerprint(&reparsed).is_ok());
                } else {
                    let _ = validate_fingerprint(&fingerprint);
                }
            }
            if let Ok(corpus) = serde_json::from_str::<CorpusSearchResult>(text) {
                let _ = validate_corpus_result(&corpus);
            }
            if let Ok(document) = parse_result_document(text) {
                let pretty = match &document {
                    layertrace_similarity::ResultDocument::Comparison(comparison) => {
                        if let Ok(graph) =
                            build_comparison_graph(comparison, &GraphLimits::tiny())
                        {
                            let _ = graph.validate(&GraphLimits::tiny());
                        }
                        to_json_pretty(comparison)
                    }
                    layertrace_similarity::ResultDocument::Corpus(corpus) => {
                        to_json_pretty(corpus)
                    }
                };
                let pretty = pretty.expect("validated result reserializes");
                assert!(parse_result_document(&pretty).is_ok());
            }
        }
    }
});
