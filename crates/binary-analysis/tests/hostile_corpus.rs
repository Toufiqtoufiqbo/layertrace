//! Hostile-input corpus for the binary parsers: absurd offsets, counts and
//! truncations. The contract is no panic, bounded work and deterministic output.

use layertrace_binary_analysis::analyze;
use layertrace_core::AnalysisLimits;

fn hostile_corpus() -> Vec<Vec<u8>> {
    let mut items: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0],
        vec![0u8; 1024],
        vec![0xFFu8; 1024],
        b"MZ".to_vec(),
        b"\x7FELF".to_vec(),
        b"\xCA\xFE\xBA\xBE".to_vec(),
        b"\xCF\xFA\xED\xFE".to_vec(),
    ];

    // MZ with an absurd e_lfanew.
    let mut mz = vec![0u8; 0x200];
    mz[0..2].copy_from_slice(b"MZ");
    mz[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
    items.push(mz);

    // Valid PE signature followed by 0xFF bytes (absurd header fields).
    let mut pe = vec![0u8; 0x200];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..].fill(0xFF);
    items.push(pe);

    // ELF64 magic over 0xFF bytes (absurd counts and offsets).
    let mut elf = vec![0xFFu8; 0x200];
    elf[0..4].copy_from_slice(b"\x7FELF");
    elf[4] = 2;
    elf[5] = 1;
    items.push(elf);

    // Mach-O 64-bit LE magic over 0xFF bytes (absurd load commands).
    let mut macho = vec![0xFFu8; 0x200];
    macho[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
    items.push(macho);

    // Pseudo-random inputs of assorted lengths.
    let mut state = 0xDEAD_BEEFu32;
    for len in [
        1usize, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 100, 257, 512, 1024, 4096,
    ] {
        let data: Vec<u8> = (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        items.push(data);
    }
    items
}

#[test]
fn hostile_corpus_never_panics_and_is_deterministic() {
    let limits = AnalysisLimits {
        max_strings_per_artifact: 32,
        max_string_length: 64,
        ..AnalysisLimits::default()
    };
    let sha = "0".repeat(64);
    for (index, data) in hostile_corpus().iter().enumerate() {
        let first = analyze(data, &sha, &limits);
        let second = analyze(data, &sha, &limits);
        assert_eq!(
            serde_json::to_vec(&first).unwrap(),
            serde_json::to_vec(&second).unwrap(),
            "corpus item {index} is not deterministic"
        );
    }
}

#[test]
fn strings_are_capped_but_counted() {
    let data = b"first\x00second\x00third\x00fourth\x00fifth\x00";
    let limits = AnalysisLimits {
        max_strings_per_artifact: 2,
        ..AnalysisLimits::default()
    };
    let analysis = analyze(data, &"0".repeat(64), &limits);
    assert_eq!(analysis.strings.ascii_count, 5);
    assert_eq!(analysis.strings.stored.len(), 2);
    assert!(analysis.strings.truncated);
}
