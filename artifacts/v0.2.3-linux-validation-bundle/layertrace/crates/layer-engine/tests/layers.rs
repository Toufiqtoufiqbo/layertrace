//! End-to-end layer engine tests built from synthetic, non-malicious fixtures.
//! No sample is ever executed: they are plain byte buffers.

use std::io::{Cursor, Write};

use layertrace_core::{AnalysisLimits, Confidence, sha256_hex};
use layertrace_file_intelligence::{FileKind, detect};
use layertrace_layer_engine::{
    ArtifactSink, LayerAnalyzer, LayerGraph, MemoryArtifactSink, TransformKind, sanitize_entry_name,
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

fn pseudo_random(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

#[test]
fn zip_entries_and_nested_archives_become_layers() {
    let inner = zip_bytes(&[("b.txt", b"inner text payload!")]);
    let outer = zip_bytes(&[("a.txt", b"outer text payload!"), ("nested.zip", &inner)]);
    let (graph, sink) = analyze("outer.zip", &outer, AnalysisLimits::default());

    assert!(graph.layers.len() >= 4, "layers: {:#?}", graph.layers);
    assert_eq!(graph.layers[0].kind, FileKind::Zip);
    assert_eq!(graph.layers[0].depth, 0);
    assert!(
        graph
            .layers
            .iter()
            .any(|layer| layer.display_name == "a.txt")
    );
    assert!(
        graph
            .layers
            .iter()
            .any(|layer| layer.display_name == "b.txt")
    );
    assert!(
        graph
            .layers
            .iter()
            .any(|layer| layer.display_name == "nested.zip")
    );

    let transforms: Vec<TransformKind> = graph
        .layers
        .iter()
        .filter_map(|layer| layer.operation.as_ref().map(|op| op.transform))
        .collect();
    assert!(transforms.contains(&TransformKind::ZipEntry));

    // Every layer's artifact is stored, every edge is consistent.
    for layer in &graph.layers {
        assert!(sink.contains(&layer.artifact_sha256));
        if let Some(operation) = &layer.operation {
            assert_eq!(operation.output_sha256, layer.artifact_sha256);
            assert_eq!(operation.output_size, layer.size);
            let parent = graph
                .layers
                .iter()
                .find(|candidate| candidate.layer_id == operation.parent_layer_id)
                .expect("parent layer exists");
            assert_eq!(parent.artifact_sha256, operation.input_sha256);
            assert_eq!(parent.size, operation.input_size);
            assert_eq!(layer.depth, parent.depth + 1);
        }
    }
    assert!(graph.diagnostics.is_empty(), "{:?}", graph.diagnostics);
}

#[test]
fn path_traversal_entry_names_are_blocked_and_sanitized() {
    let bytes = zip_bytes(&[("../../evil.txt", b"payload"), ("dir/../ok.txt", b"ok")]);
    let (graph, _sink) = analyze("evil.zip", &bytes, AnalysisLimits::default());

    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "PATH_TRAVERSAL_BLOCKED")
    );
    assert!(
        graph
            .layers
            .iter()
            .all(|layer| !layer.display_name.contains("..") && !layer.virtual_path.contains(".."))
    );
    assert!(
        graph
            .layers
            .iter()
            .any(|layer| layer.display_name == "evil.txt")
    );
    assert!(
        graph
            .layers
            .iter()
            .any(|layer| layer.display_name == "dir/ok.txt")
    );
}

#[test]
fn base64_payload_is_decoded_with_honest_confidence() {
    use base64::Engine;
    let payload = b"Hello, LayerTrace! This is a decoded payload.";
    let encoded = base64::engine::general_purpose::STANDARD.encode(payload);
    let (graph, _sink) = analyze("payload.txt", encoded.as_bytes(), AnalysisLimits::default());

    assert_eq!(graph.layers.len(), 2, "{:#?}", graph.layers);
    let operation = graph.layers[1].operation.as_ref().unwrap();
    assert_eq!(operation.transform, TransformKind::Base64Decode);
    assert_eq!(operation.confidence, Confidence::Probable);
    assert_eq!(operation.output_size, payload.len() as u64);
}

#[test]
fn base64_of_executable_is_confirmed_by_signature() {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(fake_pe());
    let (graph, _sink) = analyze("encoded.txt", encoded.as_bytes(), AnalysisLimits::default());
    assert_eq!(graph.layers.len(), 2);
    assert_eq!(
        graph.layers[1].operation.as_ref().unwrap().confidence,
        Confidence::Confirmed
    );
    assert_eq!(graph.layers[1].kind, FileKind::Pe);
}

#[test]
fn invalid_base64_is_not_decoded() {
    let (graph, _sink) = analyze(
        "not-base64.txt",
        b"<html>not base64!!! & definitely not</html>",
        AnalysisLimits::default(),
    );
    assert_eq!(graph.layers.len(), 1);
}

#[test]
fn hex_payload_is_decoded_and_odd_hex_is_rejected() {
    let payload = b"LayerTrace hex fixture payload";
    let encoded = layertrace_core::to_hex(payload);
    let (graph, _sink) = analyze("hex.txt", encoded.as_bytes(), AnalysisLimits::default());
    assert_eq!(graph.layers.len(), 2);
    assert_eq!(
        graph.layers[1].operation.as_ref().unwrap().transform,
        TransformKind::HexDecode
    );

    let mut odd = encoded;
    odd.push('a');
    let (graph, _sink) = analyze("odd-hex.txt", odd.as_bytes(), AnalysisLimits::default());
    assert_eq!(graph.layers.len(), 1);
}

#[test]
fn corrupt_zip_is_diagnosed_without_panicking() {
    let (graph, _sink) = analyze(
        "broken.zip",
        b"PK\x03\x04this is not a real zip archive, just a lying header",
        AnalysisLimits::default(),
    );
    assert_eq!(graph.layers.len(), 1);
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "PARSE_ERROR")
    );
}

#[test]
fn empty_zip_is_diagnosed() {
    let bytes = zip_bytes(&[]);
    let (graph, _sink) = analyze("empty.zip", &bytes, AnalysisLimits::default());
    assert_eq!(graph.layers.len(), 1);
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "EMPTY_ARCHIVE")
    );
}

#[test]
fn nested_depth_is_limited() {
    let mut payload = b"leaf payload text!".to_vec();
    for level in 0..5 {
        payload = zip_bytes(&[(format!("level{level}.zip").as_str(), &payload)]);
    }
    let limits = AnalysisLimits {
        max_depth: 2,
        ..AnalysisLimits::default()
    };
    let (graph, _sink) = analyze("deep.zip", &payload, limits);
    assert!(graph.layers.len() <= 4, "layers: {}", graph.layers.len());
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_MAX_DEPTH")
    );
    assert!(graph.stats.max_depth_reached <= 2);
}

#[test]
fn total_budget_is_enforced() {
    let entry = pseudo_random(4096, 7);
    let root = zip_bytes(&[("big.bin", &entry)]);
    let limits = AnalysisLimits {
        max_total_extracted: root.len() as u64 + 16,
        ..AnalysisLimits::default()
    };
    let (graph, _sink) = analyze("budget.zip", &root, limits);
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_TOTAL_SIZE")
    );
    assert!(graph.layers.len() <= 2);
}

#[test]
fn archive_bomb_ratio_is_blocked() {
    let bomb = vec![0u8; 1024 * 1024];
    let root = zip_bytes(&[("bomb.bin", &bomb)]);
    let limits = AnalysisLimits {
        max_compression_ratio: 2,
        ..AnalysisLimits::default()
    };
    let (graph, _sink) = analyze("bomb.zip", &root, limits);
    assert_eq!(graph.layers.len(), 1);
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "ARCHIVE_BOMB_SUSPECTED")
    );
}

#[test]
fn entry_count_and_layer_count_are_limited() {
    let bytes = zip_bytes(&[
        ("a.txt", b"first entry"),
        ("b.txt", b"second entry"),
        ("c.txt", b"third entry"),
    ]);
    let limits = AnalysisLimits {
        max_archive_entries: 1,
        ..AnalysisLimits::default()
    };
    let (graph, _sink) = analyze("many.zip", &bytes, limits);
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_ENTRIES")
    );

    let limits = AnalysisLimits {
        max_layers_total: 2,
        ..AnalysisLimits::default()
    };
    let (graph, _sink) = analyze("many.zip", &bytes, limits);
    assert_eq!(graph.layers.len(), 2);
    assert!(
        graph
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "LIMIT_LAYERS_TOTAL")
    );
}

#[test]
fn gzip_and_tar_are_expanded() {
    let gz = gzip_bytes(b"gzip payload: hello/world!");
    let (graph, _sink) = analyze("data.gz", &gz, AnalysisLimits::default());
    assert_eq!(graph.layers.len(), 2);
    assert_eq!(
        graph.layers[1].operation.as_ref().unwrap().transform,
        TransformKind::GzipDecompress
    );

    let tar = tar_bytes(&[("readme.txt", b"tar payload: hello!")]);
    let (graph, _sink) = analyze("archive.tar", &tar, AnalysisLimits::default());
    assert!(
        graph.layers.iter().any(|layer| layer
            .operation
            .as_ref()
            .is_some_and(|op| op.transform == TransformKind::TarEntry)),
        "layers={:#?} diagnostics={:#?}",
        graph.layers,
        graph.diagnostics
    );
}

#[test]
fn embedded_executable_signature_is_recorded_not_extracted() {
    let mut bytes = b"stub text ".to_vec();
    bytes.extend_from_slice(&fake_pe());
    let (graph, _sink) = analyze("dropper.bin", &bytes, AnalysisLimits::default());
    let embedded = graph
        .embedded_signatures
        .iter()
        .find(|candidate| candidate.kind == FileKind::Pe)
        .expect("embedded PE signature");
    assert_eq!(embedded.source_offset, 10);
    assert!(embedded.validated);
    assert_eq!(embedded.layer_id, graph.layers[0].layer_id);
}

#[test]
fn embedded_zip_is_extracted_recursively() {
    let inner = zip_bytes(&[("inside.txt", b"inside the embedded zip payload!")]);
    let mut bytes = b"prefix junk data".to_vec();
    bytes.extend_from_slice(&inner);
    let (graph, _sink) = analyze("carrier.bin", &bytes, AnalysisLimits::default());
    assert!(
        graph.layers.iter().any(|layer| layer
            .operation
            .as_ref()
            .is_some_and(|op| op.transform == TransformKind::EmbeddedContainer)),
        "{:#?}",
        graph.layers
    );
    assert!(
        graph
            .layers
            .iter()
            .any(|layer| layer.display_name == "inside.txt")
    );
}

#[test]
fn analysis_is_deterministic() {
    let bytes = zip_bytes(&[
        ("a.txt", b"alpha payload!"),
        ("b.bin", &pseudo_random(300, 42)),
        ("nested.zip", &zip_bytes(&[("c.txt", b"gamma payload!")])),
    ]);
    let (first, _) = analyze("same.zip", &bytes, AnalysisLimits::default());
    let (second, _) = analyze("same.zip", &bytes, AnalysisLimits::default());
    assert_eq!(first.layers, second.layers);
    assert_eq!(first.diagnostics, second.diagnostics);
    assert_eq!(first.embedded_signatures, second.embedded_signatures);
    assert_eq!(first.stats, second.stats);
}

#[test]
fn empty_and_unknown_inputs_yield_only_the_root() {
    let (graph, sink) = analyze("empty.bin", b"", AnalysisLimits::default());
    assert_eq!(graph.layers.len(), 1);
    assert_eq!(graph.layers[0].kind, FileKind::Empty);
    assert_eq!(sink.len(), 1);

    let (graph, _) = analyze(
        "unknown.bin",
        &[0u8, 159, 146, 150, 0, 1, 255],
        AnalysisLimits::default(),
    );
    assert_eq!(graph.layers.len(), 1);
    assert_eq!(graph.layers[0].kind, FileKind::Unknown);
}

#[test]
fn root_digest_matches_content() {
    let bytes = b"root identity check";
    let (graph, _sink) = analyze("root.txt", bytes, AnalysisLimits::default());
    assert_eq!(graph.layers[0].artifact_sha256, sha256_hex(bytes));
}

proptest::proptest! {
    #[test]
    fn safe_entry_names_never_contain_traversal(raw in ".{0,200}") {
        let check = sanitize_entry_name(&raw);
        if check.safe {
            proptest::prop_assert!(!check.sanitized.starts_with('/'));
            proptest::prop_assert!(!check.sanitized.split('/').any(|component| component == ".." || component.is_empty()));
            proptest::prop_assert!(!check.sanitized.contains('\0'));
            proptest::prop_assert!(check.reason.is_none());
        }
    }
}
