//! Deterministic mutation fuzzing for the binary parsers.
//!
//! Runs bounded, reproducible mutations over a seed corpus and asserts that no
//! input panics. The iteration count can be raised for a longer audit session:
//! `LAYERTRACE_FUZZ_ITERS=100000 cargo test -p layertrace-binary-analysis --test mutation_fuzz -- --nocapture`

use layertrace_binary_analysis::analyze;
use layertrace_core::AnalysisLimits;

fn seeds() -> Vec<Vec<u8>> {
    let mut pe = vec![0u8; 0x300];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&0x014Cu16.to_le_bytes());
    pe[0x46..0x48].copy_from_slice(&2u16.to_le_bytes());
    pe[0x58..0x5A].copy_from_slice(&0xE0u16.to_le_bytes());
    pe[0x98..0x9A].copy_from_slice(&0x10Bu16.to_le_bytes());
    pe[0x98 + 92..0x98 + 96].copy_from_slice(&16u32.to_le_bytes());

    let mut elf = vec![0u8; 0x200];
    elf[0..4].copy_from_slice(b"\x7FELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[40..48].copy_from_slice(&64u64.to_le_bytes());

    let mut macho = vec![0u8; 0x200];
    macho[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
    macho[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    macho[12..16].copy_from_slice(&2u32.to_le_bytes());
    macho[16..20].copy_from_slice(&4u32.to_le_bytes());
    macho[20..24].copy_from_slice(&0x80u32.to_le_bytes());

    let mut fat = Vec::new();
    fat.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    fat.extend_from_slice(&1u32.to_be_bytes());
    fat.extend_from_slice(&7u32.to_be_bytes());
    fat.extend_from_slice(&3u32.to_be_bytes());
    fat.extend_from_slice(&28u32.to_be_bytes());
    fat.extend_from_slice(&32u32.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes());
    fat.extend_from_slice(&macho[..32]);

    vec![
        pe,
        elf,
        macho,
        fat,
        b"plain text: not an executable".to_vec(),
        b"\x00asm\x01\x00\x00\x00".to_vec(),
        vec![0xFF; 256],
        Vec::new(),
    ]
}

fn next(rng: &mut u64) -> u64 {
    // xorshift64*
    let mut state = *rng;
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    *rng = state;
    state.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

fn mutate(seed: &[u8], rng: &mut u64) -> Vec<u8> {
    let mut data = seed.to_vec();
    let rounds = 1 + (next(rng) % 8) as usize;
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
                let end = (index + (next(rng) as usize % 16)).min(len);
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
        max_strings_per_artifact: 16,
        max_string_length: 32,
        ..AnalysisLimits::default()
    };
    let corpus = seeds();
    let mut rng = 0x0123_4567_89AB_CDEFu64;
    let started = std::time::Instant::now();
    for iteration in 0..iterations {
        let seed = &corpus[(next(&mut rng) as usize) % corpus.len()];
        let data = mutate(seed, &mut rng);
        let sha = format!("{iteration:064x}");
        let _ = analyze(&data, &sha, &limits);
    }
    println!(
        "binary-analysis mutation fuzz: {iterations} executions in {:.3}s",
        started.elapsed().as_secs_f64()
    );
}
