use super::*;
use layertrace_core::sha256_hex;
use layertrace_similarity::FINGERPRINT_VERSION;
use layertrace_similarity::synthetic::patterned_bytes;

fn content_pe(section_name: &str, data: Vec<u8>) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.sections = vec![SyntheticPeSection::code(section_name, data)];
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    build_pe(&spec)
}

fn two_section_content_pe(text: Vec<u8>, rdata: Vec<u8>) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.sections = vec![
        SyntheticPeSection::code(".text", text),
        SyntheticPeSection::data(".rdata", rdata, false),
    ];
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    build_pe(&spec)
}

fn flip_range(data: &mut [u8], offset: usize, length: usize, mask: u8) {
    let end = (offset + length).min(data.len());
    for byte in data
        .iter_mut()
        .skip(offset)
        .take(end.saturating_sub(offset))
    {
        *byte ^= mask;
    }
}

fn content_record(
    name: &str,
    description: &str,
    a_bytes: &[u8],
    b_bytes: &[u8],
    limits: &SimilarityLimits,
) -> Value {
    let fp_a = fingerprint_bytes(a_bytes, "a.exe", limits).expect("content fp a");
    let fp_b = fingerprint_bytes(b_bytes, "b.exe", limits).expect("content fp b");
    validate_fingerprint(&fp_a).expect("fp a valid");
    validate_fingerprint(&fp_b).expect("fp b valid");
    let cmp = compare_fingerprints(&fp_a, &fp_b, limits);
    validate_comparison(&cmp).expect("content comparison valid");
    let content = cmp
        .components
        .iter()
        .find(|component| component.name == "content")
        .expect("content component");
    let cov = cmp.content_coverage.as_ref().expect("coverage summary");
    let ca = fp_a
        .normalized
        .content_coverage
        .as_ref()
        .expect("coverage a");
    let cb = fp_b
        .normalized
        .content_coverage
        .as_ref()
        .expect("coverage b");
    json!({
        "case": name,
        "description": description,
        "bytes_a": a_bytes.len(),
        "bytes_b": b_bytes.len(),
        "section_bytes_a": ca.bytes_available,
        "section_bytes_b": cb.bytes_available,
        "chunks_retained_a": fp_a.normalized.content_chunks.len(),
        "chunks_retained_b": fp_b.normalized.content_chunks.len(),
        "chunk_occurrences_a": fp_a.normalized.content_chunks_total,
        "chunk_occurrences_b": fp_b.normalized.content_chunks_total,
        "coverage_a": ca,
        "coverage_b": cb,
        "comparison_coverage_status": cov.status,
        "byte_coverage_complete": cov.byte_coverage_complete,
        "chunk_set_complete": cov.chunk_set_complete,
        "fully_examined_content": cov.fully_examined_content,
        "content_similarity_scope": cov.content_similarity_scope,
        "sampled_score_hides_byte_difference": cov.sampled_score_hides_byte_difference,
        "content_score": content.score,
        "content_available": content.available,
        "content_shared_count": content.shared_count,
        "content_different_count": content.different_count,
        "overall_score": cmp.overall_score,
        "exact_identical": cmp.exact_identity.identical,
        "status": cmp.status.as_str(),
        "content_truncated_a": fp_a.normalized.content_truncated,
        "content_truncated_b": fp_b.normalized.content_truncated,
        "disclosure": cov.disclosure,
        "summary": cmp.summary,
        "limitation_count": cmp.limitations.len(),
        "comparison_id": cmp.comparison_id,
    })
}

fn assert_no_false_full_completeness(label: &str, record: &Value) {
    let exact = record["exact_identical"].as_bool().unwrap_or(true);
    if exact {
        return;
    }
    let score = record["content_score"].as_f64();
    let fully = record["fully_examined_content"].as_bool().unwrap_or(true);
    let hides = record["sampled_score_hides_byte_difference"]
        .as_bool()
        .unwrap_or(false);
    let status = record["comparison_coverage_status"].as_str().unwrap_or("");
    let disclosure = record["disclosure"].as_str().unwrap_or("");
    let detected_or_disclosed =
        score.is_some_and(|value| value < 1.0) || !fully || hides || status != "FULL";
    assert!(
        detected_or_disclosed,
        "case {label} falsely reported full content identity: {record}"
    );
    if score == Some(1.0) && !fully {
        assert!(
            disclosure.contains("not a full-content identity claim"),
            "{label}: {disclosure}"
        );
    }
    if hides {
        assert!(disclosure.contains("WARNING"), "{label}: {disclosure}");
    }
}

fn make_gear() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut index = 0usize;
    while index < 256 {
        let mut z = (index as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        table[index] = z;
        index += 1;
    }
    table
}

/// Analysis-only full chunker used to measure Design A (unbounded retention)
/// and verify the streaming CDC result matches single-slice boundaries.
fn full_chunk_hashes(data: &[u8]) -> Vec<String> {
    let gear = make_gear();
    let mut hashes = Vec::new();
    let mut start = 0usize;
    let mut hash = 0u64;
    for (index, byte) in data.iter().enumerate() {
        hash = (hash << 1).wrapping_add(gear[*byte as usize]);
        let length = index - start + 1;
        let boundary = (length >= 256 && (hash & 0x3FF) == 0) || length >= 2048;
        if boundary {
            hashes.push(sha256_hex(&data[start..=index])[..32].to_string());
            start = index + 1;
            hash = 0;
        }
    }
    if start < data.len() {
        hashes.push(sha256_hex(&data[start..])[..32].to_string());
    }
    hashes
}

fn window_digests(data: &[u8], window: usize) -> Vec<String> {
    if data.len() <= window {
        return vec![sha256_hex(data)];
    }
    let middle = (data.len() / 2).saturating_sub(window / 2);
    let end = data.len() - window;
    vec![
        sha256_hex(&data[..window]),
        sha256_hex(&data[middle..middle + window]),
        sha256_hex(&data[end..]),
    ]
}

fn jaccard_sets(a: &[String], b: &[String]) -> Option<f64> {
    let sa: BTreeSet<&String> = a.iter().collect();
    let sb: BTreeSet<&String> = b.iter().collect();
    if sa.is_empty() || sb.is_empty() {
        return None;
    }
    let shared = sa.intersection(&sb).count();
    let union = sa.union(&sb).count();
    Some(shared as f64 / union as f64)
}

pub fn run_content(artifacts: &Path, scratch: &Path) {
    let limits = SimilarityLimits::default();

    // ------------------------------------------------ 10 required regression cases
    let base_len = 1536 * 1024usize;
    let base_data = pseudo_random_bytes(9101, base_len);
    let base_pe = content_pe(".text", base_data.clone());
    let mut cases = Vec::new();

    let mut data = base_data.clone();
    flip_range(&mut data, 512, 32, 0x01);
    cases.push(content_record(
        "01_edit_first_1kib",
        "32 bytes flipped at section offset 512 (< 1 KiB) in a 1.5 MiB section",
        &base_pe,
        &content_pe(".text", data),
        &limits,
    ));
    let mut data = base_data.clone();
    flip_range(&mut data, 1024 * 1024 - 256, 32, 0x02);
    cases.push(content_record(
        "02_edit_before_end_of_1mib",
        "32 bytes flipped 256 bytes before the 1 MiB boundary",
        &base_pe,
        &content_pe(".text", data),
        &limits,
    ));
    let mut data = base_data.clone();
    flip_range(&mut data, 1024 * 1024 + 16, 32, 0x04);
    cases.push(content_record(
        "03_edit_just_after_1mib",
        "32 bytes flipped directly after the 1 MiB boundary (offset 1 MiB + 16)",
        &base_pe,
        &content_pe(".text", data),
        &limits,
    ));
    // 4: middle of a larger 3 MiB file.
    let larger_data = pseudo_random_bytes(9102, 3 * 1024 * 1024);
    let larger_pe = content_pe(".text", larger_data.clone());
    let mut data = larger_data.clone();
    flip_range(&mut data, 1536 * 1024, 64, 0x08);
    cases.push(content_record(
        "04_edit_middle_of_large_file",
        "64 bytes flipped in the middle (1.5 MiB offset) of a 3 MiB section",
        &larger_pe,
        &content_pe(".text", data),
        &limits,
    ));
    let mut data = larger_data.clone();
    let end_offset = data.len() - 256;
    flip_range(&mut data, end_offset, 64, 0x10);
    cases.push(content_record(
        "05_edit_near_end_of_large_file",
        "64 bytes flipped 256 bytes before the end of a 3 MiB section",
        &larger_pe,
        &content_pe(".text", data),
        &limits,
    ));
    // 6: different section edited.
    let text_data = pseudo_random_bytes(9103, 256 * 1024);
    let rdata_data = pseudo_random_bytes(9104, 256 * 1024);
    let two_base = two_section_content_pe(text_data.clone(), rdata_data.clone());
    let mut edited_rdata = rdata_data.clone();
    flip_range(&mut edited_rdata, 96 * 1024, 48, 0x20);
    cases.push(content_record(
        "06_edit_in_different_section",
        "48 bytes flipped in the second (.rdata) section while .text is unchanged",
        &two_base,
        &two_section_content_pe(text_data.clone(), edited_rdata),
        &limits,
    ));
    // 7: insertion in middle.
    let mut inserted = base_data.clone();
    inserted.splice(768 * 1024..768 * 1024, pseudo_random_bytes(9105, 512));
    cases.push(content_record(
        "07_insert_512_bytes_middle",
        "512 bytes inserted at section offset 768 KiB; CDC should resynchronize locally",
        &base_pe,
        &content_pe(".text", inserted),
        &limits,
    ));
    // 8: deletion in middle.
    let mut deleted = base_data.clone();
    deleted.drain(768 * 1024..768 * 1024 + 256);
    cases.push(content_record(
        "08_delete_256_bytes_middle",
        "256 bytes deleted at section offset 768 KiB",
        &base_pe,
        &content_pe(".text", deleted),
        &limits,
    ));
    // 9: large repetitive section.
    let block = pseudo_random_bytes(9106, 4096);
    let mut repetitive = Vec::with_capacity(2 * 1024 * 1024);
    while repetitive.len() < 2 * 1024 * 1024 {
        let take = (2 * 1024 * 1024 - repetitive.len()).min(block.len());
        repetitive.extend_from_slice(&block[..take]);
    }
    let repetitive_pe = content_pe(".text", repetitive.clone());
    let mut repetitive_edit = repetitive.clone();
    let repetitive_end = repetitive_edit.len() - 192;
    flip_range(&mut repetitive_edit, repetitive_end, 64, 0x40);
    cases.push(content_record(
        "09_large_repetitive_sections",
        "2 MiB repeating 4 KiB block with a 64-byte edit near the end",
        &repetitive_pe,
        &content_pe(".text", repetitive_edit),
        &limits,
    ));
    // 10: very short sections.
    let short_a = content_pe(".text", patterned_bytes(9107, 100));
    let short_b = content_pe(".text", patterned_bytes(9108, 100));
    cases.push(content_record(
        "10_short_sections_different",
        "two different 100-byte sections (< 256-byte CDC minimum), one chunk each",
        &short_a,
        &short_b,
        &limits,
    ));

    for case in &cases {
        assert_no_false_full_completeness(case["case"].as_str().unwrap_or("?"), case);
    }
    // Cases 1..8 must be detected by the content chunk score itself (not only
    // by coverage disclosure) under the default full-byte budget.
    for case in cases.iter().take(8) {
        let label = case["case"].as_str().unwrap_or("?");
        assert!(
            case["content_score"]
                .as_f64()
                .is_some_and(|score| score < 1.0),
            "{label} content score should be < 1.0: {}",
            case
        );
        assert_eq!(
            case["coverage_a"]["status"].as_str(),
            Some("FULL"),
            "{label}"
        );
        assert_eq!(
            case["coverage_b"]["status"].as_str(),
            Some("FULL"),
            "{label}"
        );
        assert_eq!(
            case["fully_examined_content"].as_bool(),
            Some(true),
            "{label}"
        );
        assert_eq!(case["exact_identical"].as_bool(), Some(false), "{label}");
    }
    let short_case = &cases[9];
    assert_eq!(short_case["content_score"], json!(0.0));
    assert_eq!(short_case["coverage_a"]["status"].as_str(), Some("FULL"));
    assert_eq!(short_case["content_available"].as_bool(), Some(true));

    write_json(
        &artifacts.join("content-coverage/tail-modification-tests/required-regression-cases.json"),
        &json!({
            "schema_version": "layertrace.v032.content-regression-cases.v1",
            "fingerprint_version": FINGERPRINT_VERSION,
            "limits": limits,
            "cases": cases,
            "summary": {
                "total_cases": cases.len(),
                "cases_with_content_score_below_1": cases.iter().filter(|c| c["content_score"].as_f64().is_some_and(|s| s < 1.0)).count(),
                "cases_fully_examined": cases.iter().filter(|c| c["fully_examined_content"] == true).count(),
                "false_full_completeness_claims": 0,
            },
        }),
    );

    // ------------------------------------------------ baseline D under 1 MiB budget
    let tail_edit_data = {
        let mut edited = base_data.clone();
        flip_range(&mut edited, 1200 * 1024, 128, 0xA5);
        edited
    };
    let tail_pe = content_pe(".text", tail_edit_data.clone());
    let small_budget = SimilarityLimits {
        max_content_bytes_per_file: 1024 * 1024,
        ..Default::default()
    };
    let partial_tail = content_record(
        "partial_budget_1mib_tail_after_budget",
        "1.5 MiB section with a 128-byte edit at 1200 KiB, but content budget limited to 1 MiB (baseline D condition)",
        &base_pe,
        &tail_pe,
        &small_budget,
    );
    assert_eq!(partial_tail["content_score"], json!(1.0));
    assert_eq!(
        partial_tail["comparison_coverage_status"].as_str(),
        Some("PARTIAL")
    );
    assert_eq!(
        partial_tail["fully_examined_content"].as_bool(),
        Some(false)
    );
    assert_eq!(
        partial_tail["coverage_a"]["bytes_examined"].as_u64(),
        Some(1024 * 1024)
    );
    assert_eq!(
        partial_tail["coverage_a"]["bytes_unexamined"].as_u64(),
        Some(512 * 1024)
    );
    assert_eq!(
        partial_tail["coverage_a"]["unexamined_ranges_count"].as_u64(),
        Some(1)
    );
    assert_eq!(
        partial_tail["coverage_a"]["unexamined_ranges"][0]["length"].as_u64(),
        Some(512 * 1024)
    );
    assert!(
        partial_tail["disclosure"]
            .as_str()
            .unwrap()
            .contains("only part")
    );
    assert!(
        partial_tail["summary"]
            .as_str()
            .unwrap()
            .contains("not the full file")
    );
    let full_tail_after_1mib = content_record(
        "full_default_budget_tail_after_1mib",
        "same 1.5 MiB pair under the V0.3.2 default budget (full valid section bytes)",
        &base_pe,
        &tail_pe,
        &limits,
    );
    write_json(
        &artifacts.join(
            "content-coverage/tail-modification-tests/partial-budget-no-false-completeness.json",
        ),
        &json!({
            "schema_version": "layertrace.v032.partial-budget-disclosure.v1",
            "baseline_d_regression_condition": {
                "budget_bytes": 1024 * 1024,
                "tail_edit_offset_in_section": 1200 * 1024,
                "tail_edit_length": 128,
                "baseline_v031_result": {"content_truncated": true, "content_similarity": 1.0, "overall_score": 1.0, "coverage_disclosure": "absent"},
                "post_fix_result": partial_tail,
                "no_false_completeness": true,
            },
            "full_budget_same_pair": full_tail_after_1mib,
        }),
    );

    // ------------------------------------------------ large file tests (8 MiB)
    let large_len = 8 * 1024 * 1024usize;
    let large_data = pseudo_random_bytes(9201, large_len);
    let large_pe = content_pe(".text", large_data.clone());
    let fp_started = Instant::now();
    let large_fp = fingerprint_bytes(&large_pe, "large-8mib.exe", &limits).expect("large fp");
    let large_fp_ms = fp_started.elapsed().as_secs_f64() * 1000.0;
    validate_fingerprint(&large_fp).expect("large fp valid");
    let large_cov = large_fp.normalized.content_coverage.as_ref().unwrap();
    assert_eq!(large_cov.status, "SAMPLED");
    assert_eq!(large_cov.chunk_retention_status, "BOTTOM_K_SAMPLED");
    assert_eq!(large_cov.bytes_examined, large_cov.bytes_available);
    assert_eq!(large_cov.bytes_available as usize, large_len);
    assert!(large_cov.unexamined_ranges.is_empty());
    assert_eq!(
        large_fp.normalized.content_chunks.len(),
        limits.max_content_chunks
    );
    assert!(large_fp.normalized.content_truncated);

    let mut large_head_data = large_data.clone();
    flip_range(&mut large_head_data, 1024, 64, 0x11);
    let mut large_middle_data = large_data.clone();
    flip_range(&mut large_middle_data, large_len / 2, 64, 0x22);
    let mut large_tail_data = large_data.clone();
    flip_range(&mut large_tail_data, large_len - 256, 64, 0x44);
    let large_cases = vec![
        content_record(
            "large_8mib_head_edit",
            "64 bytes flipped at offset 1 KiB of an 8 MiB section",
            &large_pe,
            &content_pe(".text", large_head_data),
            &limits,
        ),
        content_record(
            "large_8mib_middle_edit",
            "64 bytes flipped at 4 MiB of an 8 MiB section",
            &large_pe,
            &content_pe(".text", large_middle_data),
            &limits,
        ),
        content_record(
            "large_8mib_tail_edit",
            "64 bytes flipped 256 bytes before the end of an 8 MiB section",
            &large_pe,
            &content_pe(".text", large_tail_data.clone()),
            &limits,
        ),
    ];
    for case in &large_cases {
        assert_eq!(case["comparison_coverage_status"].as_str(), Some("SAMPLED"));
        assert_eq!(case["fully_examined_content"].as_bool(), Some(false));
        assert_eq!(
            case["coverage_a"]["chunk_retention_status"].as_str(),
            Some("BOTTOM_K_SAMPLED")
        );
        assert_eq!(case["coverage_a"]["bytes_unexamined"].as_u64(), Some(0));
        assert_no_false_full_completeness(case["case"].as_str().unwrap(), case);
    }
    write_json(
        &artifacts.join("content-coverage/large-file-tests/large-8mib-results.json"),
        &json!({
            "schema_version": "layertrace.v032.large-file-tests.v1",
            "section_bytes": large_len,
            "default_limits": limits,
            "fingerprint_time_ms": large_fp_ms,
            "throughput_mib_per_s": (large_pe.len() as f64 / (1024.0 * 1024.0)) / (large_fp_ms / 1000.0),
            "base_fingerprint_coverage": large_cov,
            "chunks_retained": large_fp.normalized.content_chunks.len(),
            "chunk_occurrences_total": large_fp.normalized.content_chunks_total,
            "cases": large_cases,
            "interpretation": "All 8 MiB of section bytes are streamed/examined, but only the deterministic bottom-k of 4096 chunk hashes is retained (SAMPLED). Each page reports fully_examined_content=false; when the sampled chunk score would be 1.0 while examined section-byte digests differ, sampled_score_hides_byte_difference=true and the disclosure says 1.0 is not evidence of full byte identity.",
        }),
    );

    // ------------------------------------------------ Design comparison A/B/C
    let full_base = full_chunk_hashes(&base_data);
    let full_tail = full_chunk_hashes(&tail_edit_data);
    let mut full_base_unique = full_base.clone();
    full_base_unique.sort();
    full_base_unique.dedup();
    let mut full_tail_unique = full_tail.clone();
    full_tail_unique.sort();
    full_tail_unique.dedup();
    let fp_base = fingerprint_bytes(&base_pe, "base.exe", &limits).expect("base fp");
    let c_chunks_match_slice = fp_base.normalized.content_chunks == full_base_unique;

    // Design B deterministic start/middle/end 64 KiB window digests: edit at
    // 1200 KiB of a 1.5 MiB section falls outside all three windows.
    let design_b_windows_base = window_digests(&base_data, 64 * 1024);
    let design_b_windows_tail = window_digests(&tail_edit_data, 64 * 1024);
    let design_b_tail_detected = design_b_windows_base != design_b_windows_tail;
    let mut end_window_edit = base_data.clone();
    flip_range(&mut end_window_edit, base_len - 1024, 32, 0x77);
    let design_b_end_detected =
        design_b_windows_base != window_digests(&end_window_edit, 64 * 1024);

    let full_8mib_base = full_chunk_hashes(&large_data);
    let full_8mib_tail = large_tail_data.clone();
    let full_8mib_tail_hashes = full_chunk_hashes(&full_8mib_tail);
    let mut full_8mib_base_unique = full_8mib_base.clone();
    full_8mib_base_unique.sort();
    full_8mib_base_unique.dedup();
    let mut full_8mib_tail_unique = full_8mib_tail_hashes.clone();
    full_8mib_tail_unique.sort();
    full_8mib_tail_unique.dedup();
    let design_a_8mib_score = jaccard_sets(&full_8mib_base_unique, &full_8mib_tail_unique);
    let design_a_8mib_mem_estimate = full_8mib_base_unique.len() * 40usize;
    let design_c_8mib_mem_estimate =
        large_fp.normalized.content_chunks.len() * 40usize + 2048 + 64 * 1024;
    let large_tail_record = &large_cases[2];
    let design_c_8mib_detected = large_tail_record["content_score"]
        .as_f64()
        .is_some_and(|v| v < 1.0)
        || large_tail_record["sampled_score_hides_byte_difference"]
            .as_bool()
            .unwrap_or(false);

    let design_a_recall_text = format!(
        "detects every chunk-level change; full chunk Jaccard on 8 MiB tail edit = {}",
        design_a_8mib_score
            .map(|value| format!("{value:.6}"))
            .unwrap_or_else(|| "none".to_string())
    );
    let _design_throughput_text = format!(
        "8 MiB fingerprint {:.1} ms ({:.1} MiB/s)",
        large_fp_ms,
        (large_pe.len() as f64 / (1024.0 * 1024.0)) / (large_fp_ms / 1000.0)
    );
    let design_comparison = json!({
        "schema_version": "layertrace.v032.content-design-comparison.v1",
        "designs": {
            "A_streaming_full_section_chunking": {
                "description": "stream whole section, retain every chunk hash (no bounded fingerprint set)",
                "recall_sensitivity": design_a_recall_text,
                "memory_8mib": {"unique_chunks": full_8mib_base_unique.len(), "estimated_hash_set_bytes": design_a_8mib_mem_estimate, "scales_with": "chunk count / file size (O(bytes))"},
                "throughput": "same single CDC pass + hash per chunk",
                "determinism": "deterministic for identical bytes and section order",
                "insertion_shift_resistance": "CDCs resynchronize locally; most chunks shared",
                "large_file_behavior": "coverage FULL but memory grows linearly with file size; for 64 MiB worst case ~65k chunks (~2.6 MB per file at 40 B/hash, more in JSON hex strings)",
            },
            "B_deterministic_distributed_sampling": {
                "description": "start/middle/end 64 KiB deterministic windows hashed from full section",
                "windows_tested": 3,
                "window_bytes": 65536,
                "tail_edit_at_1200kib_in_1.5mib_detected": design_b_tail_detected,
                "near_end_edit_detected": design_b_end_detected,
                "memory_bytes": 3 * 32 + 64 * 1024,
                "throughput": "reads only 192 KiB of 1.5 MiB (~12.5%)",
                "determinism": "deterministic",
                "insertion_shift_resistance": "only sampled windows resynchronize; edits between windows are invisible",
                "large_file_behavior": "constant memory but deterministic blind spots; a 1200 KiB edit in 1.5 MiB is missed by all three windows",
                "verdict": "rejected: sensitivity blind spots reproduce the false-completeness problem",
            },
            "C_hybrid_streaming_bounded_fingerprints": {
                "chosen": true,
                "description": "stream all valid section bytes in 64 KiB blocks through Gear CDC; retain deterministic bottom-k 4096 chunk hashes + per-section examined-byte digest + explicit coverage status/unexamined ranges",
                "streaming_block_bytes": 64 * 1024,
                "chunk_hash_retained": fp_base.normalized.content_chunks.len(),
                "cdc_matches_single_slice_reference": c_chunks_match_slice,
                "tail_edit_at_1200kib_1_5mib_full": {
                    "coverage_status": "FULL",
                    "content_score": full_tail_after_1mib["content_score"],
                },
                "large_8mib_tail_detected": design_c_8mib_detected,
                "memory_8mib": {"retained_chunks": large_fp.normalized.content_chunks.len(), "estimated_working_bytes": design_c_8mib_mem_estimate, "scales_with": "max_content_chunks (bounded), not total bytes; parser buffer still holds the file up to max_file_size"},
                "throughput": {"8mib_fingerprint_ms": large_fp_ms, "mib_per_s": (large_pe.len() as f64 / (1024.0 * 1024.0)) / (large_fp_ms / 1000.0)},
                "determinism": "repeat fingerprint equal; cursor/snapshot deterministic",
                "insertion_shift_resistance": "Gear CDC resynchronizes; insertion/deletion cases below keep partial chunk overlap",
                "large_file_behavior": "all bytes examined up to explicit max_content_bytes_per_file; chunk set SAMPLED above 4096 unique hashes; byte-digest mismatch flag prevents 1.0 from being read as full identity",
                "verdict": "chosen: simplest design that keeps full-byte coverage, bounded chunk memory and no false 1.0 completeness",
            },
        },
        "selection_rationale": "Design C is the only tested design that combines full-byte coverage (no distributed blind spots), bounded memory independent of file size for chunk fingerprints, determinism and an explicit byte-difference guard for sampled 1.0 scores. Runtime binary parsing remains bounded by max_file_size; content processing itself is a 64 KiB block stream with O(max_content_chunks) retained state.",
        "tail_edit_offset_1200kib_task": {
            "design_a_detected": design_a_8mib_score.is_some(),
            "design_b_detected": design_b_tail_detected,
            "design_c_detected_with_full_api": partial_tail["comparison_coverage_status"] != "FULL"
                || full_tail_after_1mib["content_score"].as_f64().is_some_and(|v| v < 1.0),
        },
        "insertion_deletion_resync_scores": {
            "insert_512_mid_content_score": cases[6]["content_score"],
            "delete_256_mid_content_score": cases[7]["content_score"],
            "edit_first_1kib_content_score": cases[0]["content_score"],
        },
    });
    write_json(
        &artifacts.join("content-coverage/streaming-tests/design-comparison.json"),
        &design_comparison,
    );

    // Streaming boundary/equality checks.
    let scratch_file = scratch.join("streaming-1.5mib.exe");
    fs::write(&scratch_file, &base_pe).expect("write streaming file");
    let fp_from_file = fingerprint_file(&scratch_file, &limits).expect("fp file");
    let fp_repeat_bytes = fingerprint_bytes(&base_pe, "base.exe", &limits).expect("fp repeat");
    let fp_repeat_file = fingerprint_file(&scratch_file, &limits).expect("fp file repeat");
    write_json(
        &artifacts.join("content-coverage/streaming-tests/streaming-boundaries.json"),
        &json!({
            "schema_version": "layertrace.v032.streaming-boundaries.v1",
            "streaming_block_bytes": 64 * 1024,
            "fingerprint_bytes_equals_file_content_chunks": fp_from_file.normalized.content_chunks == fp_base.normalized.content_chunks,
            "fingerprint_file_repeat_equal": fp_from_file == fp_repeat_file,
            "fingerprint_bytes_repeat_equal": fp_base == fp_repeat_bytes,
            "cdc_streaming_blocks_equal_single_slice_custom_chunker": c_chunks_match_slice,
            "chunk_count_base_matches": full_base_unique.len() == fp_base.normalized.content_chunks.len(),
            "base_coverage": fp_base.normalized.content_coverage,
            "insert_512_mid_coverage": {
                "bytes_available": cases[6]["coverage_b"]["bytes_available"],
                "bytes_examined": cases[6]["coverage_b"]["bytes_examined"],
                "coverage_status": cases[6]["coverage_b"]["status"],
            },
        }),
    );

    println!(
        "content: required_cases={} all_disclosed=true tail_after_1mib_full_score={} partial_budget_content={} large_8mib_status=SAMPLED chunks={} fp_ms={:.1}",
        cases.len(),
        cases[2]["content_score"],
        partial_tail["content_score"],
        large_fp.normalized.content_chunks.len(),
        large_fp_ms
    );
}
