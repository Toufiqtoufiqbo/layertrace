# LayerTrace V0.1.1 - Independent Adversarial Security Audit

Date: 2026-12-14
Auditor role: independent Rust security auditor
Scope: LayerTrace V0.1 (audited before changes), repository at
`C:\Users\Rahim\Documents\Default Project\layertrace`
Verdict: **not production-ready**; safe for bounded forensic triage with the
documented limits, after the fixes below.

## 0. Baseline

- No Git repository exists in this environment. Baseline source-tree hash:
  `f2ae7bb5fa85279b6b0ee34de594a900b0b01f1ad41d6384a13c70b0fb3aa797` (68 files).
  Final: `0c923247880806cd81b7fe45ebf51cdce8d7d2123ebcfef39643149d4dac4be6` (81 files).
- Workspace: **8 Cargo packages** (7 libraries + `layertrace` binary). The
  previous narrative claimed 9; that was wrong. See `audit/BASELINE.md`.
- `arduino-cli`: zero occurrences in the repository. It was an erroneous token
  in the previous narrative, not a dependency or file. Corrected.
- Baseline commands: test 147/147, clippy clean, fmt clean, release build OK.
  Raw logs are in `audit/logs/`.

## 1. Confirmed vulnerabilities and defects

| # | Severity | Finding | Status |
|---|----------|---------|--------|
| 1 | High (resource) | **Work amplification via duplicate content.** Stored bytes were budgeted, decompressed work was not. Probe: root 9,038 B, 8 MiB decompressed, only 1,057,614 B stored; compression ratio and depth limits could not stop it. | Fixed: case-wide work budget (`LIMIT_WORK_BUDGET`) |
| 2 | Medium (memory) | **Decode before size check.** `base64_candidate`/`hex_candidate` allocated the full cleaned input and decoded output before `max_single_artifact` was enforced. Measured: 128 MiB input → **356 MiB** peak working set. | Fixed: size estimate checked before allocation; same input now peaks at **132.1 MiB** |
| 3 | Low (CPU) | **Duplicate root analysis.** Two identical executables were parsed twice (`files=2 binaries=2`). | Fixed: analyzed once per unique digest (`binaries=1`) |
| 4 | Low (logic) | **Embedded candidate limit off-by-one.** Offset 0 consumed the candidate quota, so a file with exactly `limit` valid embedded signatures reported no truncation. Found by the new adversarial test. | Fixed: search one extra raw occurrence, skip offset 0 |
| 5 | Low (display) | **Entry-name display gaps.** Names with a colon (`file.txt:stream`), bidi override characters (`U+202E`) and reserved names with trailing spaces (`CON .txt`) were considered safe; bidi controls could spoof report/terminal output. | Fixed: flagged and stripped; regression tests |
| 6 | Low (heuristic) | **Hex false positive.** A file containing just a SHA-256 digest was decoded into a layer and labelled `PROBABLE`. | Confidence corrected to `UNVERIFIED` for non-printable, unsigned outputs; behavior documented |
| 7 | Supply chain | **`zip 2.6.1` advisories** (RUSTSEC-2026-0367/0368/0369/0429/0545/0548; extract/AES/streaming APIs) and **unmaintained `chrono`** (RUSTSEC-2026-0543). None of the vulnerable zip APIs are called or compiled (no `extract`, no `ZipStreamReader`, no AES feature), but they were real advisories. | Fixed: `zip` upgraded to 9.9.0; `chrono` replaced by a tested UTC formatter in `core`; `cargo audit` now exits 0 |
| 8 | Documentation | Package count (9 vs 8) and the `arduino-cli` token in the prior narrative. | Corrected in `audit/BASELINE.md` and this report |

## 2. Reproducible failures observed

- Adversarial test `embedded_scan_many_candidates_is_bounded` failed before fix
  #4 (no `LIMIT_EMBEDDED_CANDIDATES` diagnostic with 100 repeated PEs and
  `max_embedded_candidates = 4`); passes after.
- Resource probe before fixes (recorded in `audit/logs/`): duplicate-entry work
  8,388,608 B vs 1,057,614 B stored; peak working set 356 MiB for a 128 MiB
  Base64-like input.
- After fixes: work capped at 2,097,152 B; peak working set 132.1 MiB; all 181
  tests pass.

No crash, panic or hang was reproduced on any malformed input: every ZIP/TAR/
GZIP truncation, corrupted directory, lying size field and hostile PE/ELF/Mach-O
header was handled with diagnostics.

## 3. Resource exhaustion findings

Enforced and tested at the boundary: input size, single artifact, total
storage + work, archive entries, nesting depth, compression ratio, files per
scan, embedded candidates, strings per artifact, layers per case, evidence per
case.

- **Missing control (not fixed): no wall-clock/time budget.** Work is bounded
  in bytes, not seconds. A large directory or slow volume can still take long.
  Recommendation: run under an external timeout/job object.
- **Bounded but non-trivial memory:** recursion holds up to
  `depth × max_single_artifact` (defaults 6 × 32 MiB worst case) plus the
  current input. Measured single-path peak: 132.1 MiB for a 128 MiB input.
- **Duplicate root files** are still read and hashed once per file (I/O), even
  though binary analysis is now deduplicated.
- 100,000 mutation-fuzz executions completed in 0.96 s (binary parsers) and
  7.389 s (layer engine) with no hangs.

## 4. False positives and false negatives

False positives:
- Hex-looking text that is really a digest or key material: now `UNVERIFIED`,
  still recorded as a layer.
- Any text that is both a plausible encoding and a real payload is inherently
  ambiguous; LayerTrace never upgrades this to a fact.

False negatives (documented, by design):
- Base64 of binary data without a known signature and not printable is not
  decoded.
- Only whole-file encodings are considered; mixed text with an embedded
  Base64/hex blob is not decoded.
- Embedded executables are recorded, not carved.
- 7z/RAR/XZ/Zstd/Bzip2 are detected but not opened.
- Encrypted ZIP entries are diagnosed, not decrypted.
- Mach-O symbol tables and code signing are not analyzed.

## 5. Missing security controls

- No wall-clock budget (see above).
- No authenticity: SHA-256 proves integrity only. A fully rewritten and
  re-sealed case passes `verify` (demonstrated by
  `rewritten_and_resealed_case_passes_verification_but_is_not_authenticated`).
  Signatures are V0.2.
- No OS sandbox: safety rests on Rust memory safety and bounded parsing, not
  isolation.
- CI does not run `cargo audit`; advisories were reviewed manually in this
  audit. Adding an advisory gate is recommended.
- cargo-fuzz targets exist but cannot run on this Windows/MinGW toolchain.

## 6. Fixes implemented

1. Case-wide extraction work budget (duplicates included) → `LIMIT_WORK_BUDGET`.
2. Pre-allocation decoded-size checks for Base64 and hex.
3. Binary analysis deduplicated per unique artifact digest.
4. Exclusive random temporary files (`tempfile`) for artifact writes and the
   inspect workspace.
5. Entry-name hardening: colon/ADS, bidi controls, reserved-name stems; display
   names stripped of control/bidi characters.
6. Hex decode confidence downgraded to `UNVERIFIED` when the output is neither
   a known signature nor printable text.
7. `zip` 9.9.0; `chrono` removed (new `core::time` UTC formatter with tests).
8. Embedded candidate limit accounting.

All fixes are covered by regression tests; none was made to force a test to
pass - the tests encode the fixed behavior and the before/after evidence is
recorded above.

## 7. Exact test and fuzzing evidence

- `cargo test --workspace`: **181 passed, 0 failed** (final). Baseline: 147.
  Logs: `audit/logs/final-cargo-test.log`, `baseline-cargo-test.log`.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo fmt --all -- --check`: exit 0.
- `cargo build --release`: exit 0; `layertrace 0.1.1`, 2,349,229-byte binary.
- `cargo audit`: before → 6 zip vulnerabilities + 1 chrono unmaintained warning;
  after upgrades → **exit 0, no findings**.
- cargo-fuzz: targets added (`fuzz/fuzz_targets/{pe,elf,macho,layer_engine}.rs`).
  A bounded run was attempted with nightly `x86_64-pc-windows-gnu`; it failed to
  build `libfuzzer-sys` because its Windows C++ runtime does not compile with
  MinGW g++ (`__msan_unpoison` and related symbols undeclared). No fuzzing
  result is claimed for cargo-fuzz.
- Mutation fuzzing actually executed: 100,000 binary-parser executions
  (0.960 s) and 100,000 layer-engine executions (7.389 s), zero crashes.
  Logs: `audit/logs/mutation-fuzz-*.log`.
- Backward compatibility: a case created by 0.1.0 verifies with the 0.1.1
  binary (all six checks pass).

## 8. Remaining limitations

- No time budget; byte budgets only.
- Memory is bounded by depth × single-artifact size, not by a single flat cap.
- Integrity without authenticity.
- Heuristic layer detection has inherent false positives and negatives.
- Fuzzing was not coverage-guided here; fuzz targets need a supported platform
  (Linux or MSVC + clang).
- Only Windows 10 x64 is verified; the Linux CI job is experimental.
- Dependency parsers (zip/tar/flate2) are trusted third-party code; `cargo
  audit` is clean at the recorded lockfile, but this is a snapshot.

Conclusion: with the documented limits and the fixes above, LayerTrace can
process hostile files without executing them, without unbounded extraction and
without panic in all tested cases. It is not suitable for high-assurance
forensic conclusions without signed cases, a time budget and coverage-guided
fuzzing.
