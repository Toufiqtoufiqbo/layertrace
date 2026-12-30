//! ZIP64 and data-descriptor regression corpus.
//!
//! Each case is either accepted (no structural mismatch) or rejected with a
//! specific diagnostic. Archives are synthetic and built in-process.

use std::io::{Cursor, Write};

use layertrace_core::AnalysisLimits;
use layertrace_file_intelligence::detect;
use layertrace_layer_engine::{ArtifactSink, LayerAnalyzer, LayerGraph, MemoryArtifactSink};

fn analyze(bytes: &[u8], limits: AnalysisLimits) -> LayerGraph {
    let mut sink = MemoryArtifactSink::new(
        limits.max_total_extracted.max(bytes.len() as u64),
        limits.max_input_file_size.max(bytes.len() as u64),
    );
    let stored = sink.store(bytes).expect("root artifact must be storable");
    let kind = detect(bytes).kind;
    let mut engine = LayerAnalyzer::new(&mut sink, limits);
    engine.add_root(stored, bytes, "corpus.zip", kind);
    engine.finish()
}

fn codes(graph: &LayerGraph) -> Vec<String> {
    graph
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect()
}

fn issues(graph: &LayerGraph) -> Vec<String> {
    graph
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            matches!(
                diagnostic.code.as_str(),
                "ZIP_LOCAL_HEADER_MISMATCH" | "ZIP_STRUCTURE_ISSUE" | "ZIP_ENTRY_VIEW_MISMATCH"
            )
        })
        .map(|diagnostic| format!("{}: {}", diagnostic.code, diagnostic.message))
        .collect()
}

fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("marker not found")
}

fn zip_bytes(entries: &[(&str, &[u8])], large_file: bool) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .large_file(large_file);
        writer.start_file(*name, options).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn streaming_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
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
fn zip64_large_file_archive_is_consistent() {
    let archive = zip_bytes(&[("a.txt", b"zip64 payload"), ("b.txt", b"second")], true);
    let graph = analyze(&archive, AnalysisLimits::default());
    assert!(
        issues(&graph).is_empty(),
        "ZIP64 archive reported issues: {:#?}",
        issues(&graph)
    );
    assert!(graph.layers.len() >= 3);
}

#[test]
fn zip64_local_extra_missing_is_reported() {
    let mut archive = zip_bytes(&[("a.txt", b"zip64 payload")], true);
    let local = find(&archive, b"PK\x03\x04");
    let name_len = u16::from_le_bytes([archive[local + 26], archive[local + 27]]) as usize;
    let extra_start = local + 30 + name_len;
    // Rename the ZIP64 extra field so the 0xFFFFFFFF sentinels have no values.
    archive[extra_start..extra_start + 2].copy_from_slice(&0x9999u16.to_le_bytes());
    let graph = analyze(&archive, AnalysisLimits::default());
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("zip64_extra_missing")),
        "{:#?}",
        graph.diagnostics
    );
}

#[test]
fn zip64_central_value_tamper_is_detected() {
    let mut archive = zip_bytes(&[("a.txt", b"zip64 payload")], true);
    let central = find(&archive, b"PK\x01\x02");
    let name_len = u16::from_le_bytes([archive[central + 28], archive[central + 29]]) as usize;
    let extra_start = central + 46 + name_len;
    // The first ZIP64 central value is the uncompressed size.
    archive[extra_start + 4] ^= 0xFF;
    let graph = analyze(&archive, AnalysisLimits::default());
    assert!(
        graph.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "ZIP_LOCAL_HEADER_MISMATCH"
                && diagnostic.message.contains("uncompressed_size")
        }),
        "{:#?}",
        graph.diagnostics
    );
}

#[test]
fn duplicate_entry_names_are_reported() {
    let mut archive = zip_bytes(&[("a.txt", b"first"), ("b.txt", b"second")], false);
    // Rename the second central entry and its local header to "a.txt".
    let central_first = find(&archive, b"PK\x01\x02");
    let central_second = central_first + find(&archive[central_first + 4..], b"PK\x01\x02") + 4;
    archive[central_second + 46..central_second + 51].copy_from_slice(b"a.txt");

    let local_first = find(&archive, b"PK\x03\x04");
    let local_second = local_first + find(&archive[local_first + 4..], b"PK\x03\x04") + 4;
    archive[local_second + 30..local_second + 35].copy_from_slice(b"a.txt");

    let graph = analyze(&archive, AnalysisLimits::default());
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("duplicate_entry_name")),
        "{:#?}",
        graph.diagnostics
    );
}

#[test]
fn data_descriptor_without_signature_is_accepted() {
    // Find a payload whose CRC is not the descriptor magic.
    let mut payload = b"descriptor payload".to_vec();
    loop {
        let archive = streaming_zip(&[("a.txt", &payload)]);
        let signature = 0x0807_4b50u32.to_le_bytes();
        let descriptor = find(&archive, &signature);
        let crc = u32::from_le_bytes([
            archive[descriptor + 4],
            archive[descriptor + 5],
            archive[descriptor + 6],
            archive[descriptor + 7],
        ]);
        if crc == 0x0807_4b50 {
            payload.push(b'x');
            continue;
        }
        // Shift the descriptor body left over the signature, leaving the
        // trailing word as junk: this is a valid signature-less descriptor.
        let width = 4;
        let body = 4 + width * 2;
        let mut patched = archive.clone();
        let moved: Vec<u8> = patched[descriptor + 4..descriptor + 4 + body].to_vec();
        patched[descriptor..descriptor + body].copy_from_slice(&moved);
        let graph = analyze(&patched, AnalysisLimits::default());
        assert!(
            !graph.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == "ZIP_LOCAL_HEADER_MISMATCH"
                    && diagnostic.message.contains("data_descriptor")
            }),
            "{:#?}",
            graph.diagnostics
        );
        break;
    }
}

#[test]
fn zip64_and_descriptor_limits_do_not_allocate_on_declared_sizes() {
    // A tiny file that declares a huge ZIP64 entry must be rejected by size
    // checks without allocating the declared size.
    let mut archive = zip_bytes(&[("a.txt", b"zip64 payload")], true);
    let central = find(&archive, b"PK\x01\x02");
    let name_len = u16::from_le_bytes([archive[central + 28], archive[central + 29]]) as usize;
    let extra_start = central + 46 + name_len;
    archive[extra_start + 4..extra_start + 12].copy_from_slice(&u64::MAX.to_le_bytes());

    let limits = AnalysisLimits {
        max_single_artifact: 1024,
        ..AnalysisLimits::default()
    };
    let graph = analyze(&archive, limits);
    assert!(!graph.layers.is_empty());
    assert!(
        !codes(&graph).is_empty(),
        "a lying ZIP64 size must produce a diagnostic"
    );
}
