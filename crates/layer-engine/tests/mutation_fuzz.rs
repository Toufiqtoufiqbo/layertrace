//! Deterministic mutation fuzzing for the layer engine.
//!
//! `LAYERTRACE_FUZZ_ITERS=20000 cargo test -p layertrace-layer-engine --test mutation_fuzz -- --nocapture`

use std::io::{Cursor, Write};

use layertrace_core::AnalysisLimits;
use layertrace_file_intelligence::detect;
use layertrace_layer_engine::{ArtifactSink, LayerAnalyzer, MemoryArtifactSink};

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

fn seeds() -> Vec<Vec<u8>> {
    use base64::Engine;
    let nested = zip_bytes(&[
        ("inner.txt", b"inner payload text"),
        ("b64.txt", b"SGVsbG8sIExheWVyVHJhY2Uh"),
    ]);
    vec![
        zip_bytes(&[
            ("a.txt", b"alpha payload"),
            ("dir/b.bin", &[0u8, 1, 2, 3, 250]),
        ]),
        nested,
        tar_bytes(&[("readme.txt", b"tar payload: hello!")]),
        gzip_bytes(b"gzip payload: hello/world!"),
        base64::engine::general_purpose::STANDARD
            .encode(b"base64 payload text!")
            .into_bytes(),
        layertrace_core::to_hex(b"hex payload text!").into_bytes(),
        b"plain text without layers".to_vec(),
        Vec::new(),
    ]
}

fn next(rng: &mut u64) -> u64 {
    let mut state = *rng;
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    *rng = state;
    state.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

fn mutate(seed: &[u8], rng: &mut u64) -> Vec<u8> {
    let mut data = seed.to_vec();
    let rounds = 1 + (next(rng) % 6) as usize;
    for _ in 0..rounds {
        if data.is_empty() {
            data.push(next(rng) as u8);
            continue;
        }
        let len = data.len();
        match next(rng) % 5 {
            0 => {
                let index = (next(rng) as usize) % len;
                data[index] ^= 1 << ((next(rng) as usize) % 8);
            }
            1 => {
                let index = (next(rng) as usize) % len;
                data[index] = next(rng) as u8;
            }
            2 => {
                let index = (next(rng) as usize) % len;
                data.truncate(index);
            }
            3 => {
                let index = (next(rng) as usize) % len;
                data.insert(index, next(rng) as u8);
            }
            _ => {
                let index = (next(rng) as usize) % len;
                let end = (index + (next(rng) as usize % 12)).min(len);
                data.drain(index..end);
            }
        }
    }
    data
}

#[test]
fn mutation_fuzzing_never_panics() {
    let iterations: u64 = std::env::var("LAYERTRACE_FUZZ_ITERS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(2_000);
    let limits = AnalysisLimits {
        max_depth: 4,
        max_total_extracted: 1 << 20,
        max_single_artifact: 1 << 18,
        max_archive_entries: 64,
        max_embedded_candidates: 8,
        max_layers_total: 256,
        ..AnalysisLimits::default()
    };
    let corpus = seeds();
    let mut rng = 0xDEAD_BEEF_0BAD_F00Du64;
    let started = std::time::Instant::now();
    for _ in 0..iterations {
        let seed = &corpus[(next(&mut rng) as usize) % corpus.len()];
        let data = mutate(seed, &mut rng);
        let mut sink =
            MemoryArtifactSink::new(limits.max_total_extracted, limits.max_input_file_size);
        let Ok(stored) = sink.store(&data) else {
            continue;
        };
        let kind = detect(&data).kind;
        let mut engine = LayerAnalyzer::new(&mut sink, limits.clone());
        engine.add_root(stored, &data, "fuzz", kind);
        let _ = engine.finish();
    }
    println!(
        "layer-engine mutation fuzz: {iterations} executions in {:.3}s",
        started.elapsed().as_secs_f64()
    );
}
