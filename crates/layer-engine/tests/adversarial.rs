//! Adversarial layer-engine tests: malformed archives, lying headers,
//! truncations, encoding ambiguity and boundedness. All inputs are synthetic
//! byte buffers and are never executed.

use std::io::{Cursor, Write};

use layertrace_core::{AnalysisLimits, Confidence};
use layertrace_file_intelligence::detect;
use layertrace_layer_engine::{
    ArtifactSink, LayerAnalyzer, LayerGraph, MemoryArtifactSink, TransformKind,
};

fn analyze(name: &str, bytes: &[u8], limits: AnalysisLimits) -> (LayerGraph, MemoryArtifactSink) {
    let mut sink = MemoryArtifactSink::new(
        limits.max_total_extracted.max(bytes.len() as u64),
        limits.max_input_file_size.max(bytes.len() as u64),
    );
    let stored = sink.store(bytes).expect("root artifact must be storable");
    let kind = detect(bytes).kind;
    let mut engine = LayerAnalyzer::new(&mut sink, limits);
    engine.add_root(stored, bytes, name, kind);
    let graph = engine.finish();
    (graph, sink)
}

fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer.start_file(*name, options).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append_data(&mut header, name, *data).unwrap();
    }
    builder.into_inner().unwrap()
}

fn fake_pe() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x100];
    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    bytes[0x40..0x44].copy_from_slice(b"PE\0\0");
    bytes
}

fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("marker not found")
}

#[test]
fn zip_every_truncation_is_handled() {
    let archive = zip_bytes(&[("a.txt", b"alpha payload"), ("b.txt", b"beta payload")]);
    for len in 0..archive.len() {
        let (graph, _sink) = analyze("truncated.zip", &archive[..len], AnalysisLimits::default());
        assert!(
            !graph.layers.is_empty(),
            "root must always be recorded (len {len})"
        );
    }
    // The complete archive still parses.
    let (graph, _sink) = analyze("complete.zip", &archive, AnalysisLimits::default());
    assert!(graph.layers.len() >= 3);
}

#[test]
fn corrupt_central_directory_is_diagnosed() {
    let mut archive = zip_bytes(&[("a.txt", b"alpha payload")]);
    let central = find(&archive, b"PK\x01\x02");
    for byte in &mut archive[central + 8..central + 16] {
        *byte = 0xFF;
    }
    let (graph, _sink) = analyze("corrupt.zip", &archive, AnalysisLimits::default());
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "ENTRY_ERROR"
                || diagnostic.code == "PARSE_ERROR"
                || diagnostic.code == "ENTRY_READ_ERROR")
    );
}

#[test]
fn lying_entry_sizes_are_bounded_by_the_artifact_limit() {
    let mut archive = zip_bytes(&[("a.txt", b"alpha payload")]);
    // Patch uncompressed size in the local header (offset 22) and central
    // directory (offset 24) to a huge value.
    let local = find(&archive, b"PK\x03\x04");
    archive[local + 22..local + 26].copy_from_slice(&u32::MAX.to_le_bytes());
    let central = find(&archive, b"PK\x01\x02");
    archive[central + 24..central + 28].copy_from_slice(&u32::MAX.to_le_bytes());

    let limits = AnalysisLimits {
        max_single_artifact: 1024 * 1024,
        ..AnalysisLimits::default()
    };
    let (graph, _sink) = analyze("liar.zip", &archive, limits);
    assert_eq!(graph.layers.len(), 1, "the lying entry must not be stored");
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_ARTIFACT_SIZE")
    );
}

#[test]
fn tar_truncations_and_garbage_are_handled() {
    let archive = tar_bytes(&[("a.txt", b"alpha payload"), ("b.txt", b"beta payload")]);
    let step = (archive.len() / 40).max(1);
    for len in (0..archive.len()).step_by(step) {
        let (_graph, _sink) = analyze("truncated.tar", &archive[..len], AnalysisLimits::default());
    }
    let mut garbage = archive;
    garbage[512..600].fill(0xFF);
    let (_graph, _sink) = analyze("garbage.tar", &garbage, AnalysisLimits::default());
}

#[test]
fn tar_symlink_entries_are_not_extracted() {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_link_name("../../outside").unwrap();
    header.set_size(0);
    header.set_cksum();
    builder
        .append_data(&mut header, "escape-link", &[][..])
        .unwrap();
    let archive = builder.into_inner().unwrap();

    let (graph, _sink) = analyze("links.tar", &archive, AnalysisLimits::default());
    assert_eq!(graph.layers.len(), 1);
    assert!(
        graph
            .layers
            .iter()
            .all(|layer| layer.display_name != "escape-link")
    );
}

#[test]
fn gzip_truncation_concatenation_and_empty_members() {
    let data = gzip_bytes(b"first: payload!");
    for len in (0..data.len()).step_by(3) {
        let (_graph, _sink) = analyze("truncated.gz", &data[..len], AnalysisLimits::default());
    }

    let mut concatenated = gzip_bytes(b"first: payload!");
    concatenated.extend_from_slice(&gzip_bytes(b"second: payload!"));
    let (graph, sink) = analyze("multi.gz", &concatenated, AnalysisLimits::default());
    assert_eq!(graph.layers.len(), 2);
    let decoded = sink
        .get(&graph.layers[1].artifact_sha256)
        .expect("decoded artifact stored");
    assert_eq!(decoded, b"first: payload!second: payload!");

    let empty = gzip_bytes(b"");
    let (graph, _sink) = analyze("empty.gz", &empty, AnalysisLimits::default());
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "EMPTY_DECODE")
    );
}

#[test]
fn embedded_scan_many_candidates_is_bounded() {
    let mut bytes = Vec::new();
    for _ in 0..100 {
        bytes.extend_from_slice(&fake_pe());
        bytes.extend_from_slice(&[0u8; 32]);
    }
    let limits = AnalysisLimits {
        max_embedded_candidates: 4,
        ..AnalysisLimits::default()
    };
    let (graph, _sink) = analyze("many-mz.bin", &bytes, limits);
    assert!(graph.embedded_signatures.len() <= 4);
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_EMBEDDED_CANDIDATES")
    );
}

#[test]
fn hex_digest_like_payload_is_marked_unverified() {
    let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let (graph, _sink) = analyze("digest.txt", digest.as_bytes(), AnalysisLimits::default());
    assert_eq!(graph.layers.len(), 2);
    let operation = graph.layers[1].operation.as_ref().unwrap();
    assert_eq!(operation.transform, TransformKind::HexDecode);
    assert_eq!(
        operation.confidence,
        Confidence::Unverified,
        "arbitrary decoded bytes must not be claimed as a probable payload"
    );
}

#[test]
fn unicode_entry_names_are_display_only_and_bidi_is_stripped() {
    let entries = [
        ("invoice\u{202E}fdp.exe", b"payload one".as_slice()),
        ("cafe\u{301}.txt", b"payload two".as_slice()),
        ("\u{202A}wrapped\u{202C}.bin", b"payload three".as_slice()),
    ];
    let archive = zip_bytes(&entries);
    let (graph, _sink) = analyze("unicode.zip", &archive, AnalysisLimits::default());
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "PATH_TRAVERSAL_BLOCKED")
    );
    for layer in &graph.layers {
        assert!(!layer.display_name.contains('\u{202E}'));
        assert!(!layer.display_name.contains('\u{202A}'));
    }
    assert!(
        graph
            .layers
            .iter()
            .any(|layer| layer.display_name == "invoicefdp.exe")
    );
    assert!(
        graph
            .layers
            .iter()
            .any(|layer| layer.display_name == "cafe\u{301}.txt")
    );
}

#[test]
fn duplicate_entries_are_work_budgeted() {
    let entry = vec![0u8; 512 * 1024];
    let names: Vec<String> = (0..8).map(|index| format!("copy{index}.bin")).collect();
    let refs: Vec<(&str, &[u8])> = names
        .iter()
        .map(|name| (name.as_str(), entry.as_slice()))
        .collect();
    let archive = zip_bytes(&refs);
    let limits = AnalysisLimits {
        max_compression_ratio: 5000,
        max_single_artifact: 1024 * 1024,
        max_total_extracted: archive.len() as u64 + 2 * 512 * 1024,
        ..AnalysisLimits::default()
    };
    let (graph, _sink) = analyze("duplicates.zip", &archive, limits);
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_WORK_BUDGET"),
        "duplicate content must still consume the work budget: {:?}",
        graph.diagnostics
    );
    let worked: u64 = graph
        .layers
        .iter()
        .filter_map(|layer| layer.operation.as_ref())
        .map(|operation| operation.output_size)
        .sum();
    assert!(worked <= 2 * 512 * 1024 + 512 * 1024);
}

#[test]
fn results_are_deterministic_for_hostile_input() {
    let archive = zip_bytes(&[
        ("../evil.txt", b"payload"),
        (
            "nested.zip",
            &zip_bytes(&[("inner.txt", b"inner payload text!")]),
        ),
        ("unicode\u{202E}.bin", b"unicode payload!"),
    ]);
    let (first, _) = analyze("hostile.zip", &archive, AnalysisLimits::default());
    let (second, _) = analyze("hostile.zip", &archive, AnalysisLimits::default());
    assert_eq!(first.layers, second.layers);
    assert_eq!(first.diagnostics, second.diagnostics);
    assert_eq!(first.stats, second.stats);
    assert_eq!(first.embedded_signatures, second.embedded_signatures);
}

#[test]
fn consistent_zip_has_no_local_header_mismatches() {
    let archive = zip_bytes(&[("a.txt", b"payload"), ("dir/b.txt", b"more")]);
    let (graph, _sink) = analyze("clean.zip", &archive, AnalysisLimits::default());
    assert!(
        !graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "ZIP_LOCAL_HEADER_MISMATCH"),
        "{:?}",
        graph.diagnostics
    );
}

#[test]
fn local_header_name_mismatch_is_detected() {
    let mut archive = zip_bytes(&[("a.txt", b"payload")]);
    let local = find(&archive, b"PK\x03\x04");
    archive[local + 30..local + 35].copy_from_slice(b"b.txt");
    let (graph, _sink) = analyze("mismatch.zip", &archive, AnalysisLimits::default());
    assert!(
        graph.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "ZIP_LOCAL_HEADER_MISMATCH" && diagnostic.message.contains("'name'")
        }),
        "{:?}",
        graph.diagnostics
    );
}

#[test]
fn local_header_crc_size_and_method_mismatches_are_detected() {
    for (field_offset, value, field_name) in [
        (8usize, vec![0u8, 0u8], "compression_method"),
        (14, vec![0xDE, 0xAD, 0xBE, 0xEF], "crc32"),
        (18, vec![0x11, 0, 0, 0], "compressed_size"),
        (22, vec![0x22, 0, 0, 0], "uncompressed_size"),
    ] {
        let mut archive = zip_bytes(&[("a.txt", b"payload")]);
        let local = find(&archive, b"PK\x03\x04");
        archive[local + field_offset..local + field_offset + value.len()].copy_from_slice(&value);
        let (graph, _sink) = analyze("patched.zip", &archive, AnalysisLimits::default());
        assert!(
            graph.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == "ZIP_LOCAL_HEADER_MISMATCH"
                    && diagnostic.message.contains(field_name)
            }),
            "field {field_name} was not detected: {:?}",
            graph.diagnostics
        );
    }
}

fn streaming_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new_stream(Vec::new());
    for (name, data) in entries {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer.start_file(*name, options).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn streaming_zip_data_descriptor_is_validated_cleanly() {
    let archive = streaming_zip_bytes(&[("a.txt", b"streamed payload"), ("b.txt", b"second!")]);
    let (graph, _sink) = analyze("stream.zip", &archive, AnalysisLimits::default());
    assert!(
        !graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "ZIP_LOCAL_HEADER_MISMATCH"
                || diagnostic.code == "ZIP_STRUCTURE_ISSUE"
                || diagnostic.code == "ZIP_ENTRY_VIEW_MISMATCH"),
        "{:?}",
        graph.diagnostics
    );
    assert!(graph.layers.len() >= 3);
}

#[test]
fn patched_data_descriptor_is_detected() {
    let mut archive = streaming_zip_bytes(&[("a.txt", b"streamed payload")]);
    let signature = 0x0807_4b50u32.to_le_bytes();
    let descriptor = find(&archive, &signature);
    archive[descriptor + 4] ^= 0xFF; // corrupt the CRC field
    let (graph, _sink) = analyze(
        "patched-descriptor.zip",
        &archive,
        AnalysisLimits::default(),
    );
    assert!(
        graph.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "ZIP_LOCAL_HEADER_MISMATCH"
                && diagnostic.message.contains("data_descriptor_crc32")
        }),
        "{:?}",
        graph.diagnostics
    );
}

#[test]
fn data_descriptor_flag_only_in_local_header_is_reported() {
    let mut archive = zip_bytes(&[("a.txt", b"payload")]);
    let local = find(&archive, b"PK\x03\x04");
    archive[local + 6] |= 0x08; // data descriptor flag
    archive[local + 14..local + 26].fill(0); // crc + sizes unknown by design
    let (graph, _sink) = analyze("descriptor.zip", &archive, AnalysisLimits::default());
    assert!(
        graph.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "ZIP_LOCAL_HEADER_MISMATCH"
                && (diagnostic.message.contains("data_descriptor_flag")
                    || diagnostic.message.contains("'flags'"))
        }),
        "{:?}",
        graph.diagnostics
    );
}

#[test]
fn work_budget_present_in_limits_and_reported() {
    // The work budget reuses max_total_extracted; the report of the layer engine
    // only exposes it through the LIMIT_WORK_BUDGET diagnostic. This test pins
    // the diagnostic code so it cannot silently disappear.
    let archive = zip_bytes(&[
        ("a.bin", &[1u8; 4096]),
        ("b.bin", &[2u8; 4096]),
        ("c.bin", &[3u8; 4096]),
    ]);
    let limits = AnalysisLimits {
        max_total_extracted: archive.len() as u64 + 4096,
        ..AnalysisLimits::default()
    };
    let (graph, _sink) = analyze("work.zip", &archive, limits);
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_WORK_BUDGET")
    );
    assert!(!graph.layers.is_empty());
    assert!(graph.stats.archives_opened >= 1);
}
