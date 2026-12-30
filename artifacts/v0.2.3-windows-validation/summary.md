# V0.2.3 Native Windows Validation - Evidence Summary

- Date: 2026-12-17 (PST, UTC-08:00)
- Host: Windows 10 Pro x64 (10.0.19045), Intel i5-6500 4C/4T, ~11.4 GiB RAM
- Repository: `layertrace`, branch `feature/v0.2-evidence-graph`, HEAD `fc97d1e32ee88b0691fb2b3da16050f8213c58a2`, main `ce6d0ca0d593e33cbc561d96863e040db0e3f8f2`
- State preservation: all 12 critical SHA-256 hashes in `state-before.sha256` still match; all 22 seed hashes preserved in `seed-hashes.sha256`; no source/test/production change, no commit/push/merge/reset/clean.
- Overall verdict: **WINDOWS VALIDATION PASSED WITH LIMITATIONS**

## Core gates (stable rustc/cargo 1.100.1, x86_64-pc-windows-gnu)

| Gate | Exit | Duration | Result | Log |
|------|------|----------|--------|-----|
| `cargo fmt --all -- --check` | 0 | 2.49 s | pass | `fmt.log` |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | 0 | 6.78 s | pass, no warnings | `clippy.log` |
| `cargo test --workspace` | 0 | 85.48 s | 329 passed, 0 failed, 3 ignored | `workspace-tests.log` |
| `cargo test -p layertrace-investigation-graph --release` | 0 | 5.54 s | 66 passed, 0 failed, 0 ignored | `release-tests.log` |
| `cargo build --workspace --release` | 0 | 1.87 s | pass | `release-build.log` |
| `cargo audit` | 0 | 8.45 s | 1654 advisories, 130 deps scanned, no vulnerabilities reported | `cargo-audit.log` |
| Security suites (`security_audit_v021`, `independent_reproof_v022`, `properties`) | 0 | 85.59 s | 12 + 11 + 12 = 35 passed, 0 failed/ignored | `security-tests.log` |

All core and security gates: **EXECUTED AND PASSED**.

## Coverage-guided fuzzing (real libFuzzer, `-s none`, Windows GNU nightly 1.102.0-nightly 2026-12-13)

All 7 targets built with `cargo +nightly-x86_64-pc-windows-gnu fuzz build -s none` (exit 0) using a locally built libFuzzer archive under `tools/libfuzzer/` (see `tools/patches/`). Each final run used `-max_total_time=60 -print_final_stats=1 -rss_limit_mb=2048 -timeout=25`.

| Target | Duration | Executions | Exec/s | Final cov / ft | Counters / PCs | Corpus before -> after (files) | Crashes / Timeouts / OOM | Exit | Status |
|--------|----------|------------|--------|----------------|----------------|-------------------------------|--------------------------|------|--------|
| pe | 61.11 s | 337,714 | 5,536 | 749 / 3,299 | 3,112 / 3,109 | 682 -> 2,026 (+1,344) | 0 / 0 / 0 | 0 | EXECUTED AND PASSED |
| elf | 61.91 s | 225,102 | 3,690 | 614 / 2,716 | 3,124 / 3,121 | 573 -> 1,712 (+1,139) | 0 / 0 / 0 | 0 | EXECUTED AND PASSED |
| macho | 63.72 s | 388,104 | 6,362 | 447 / 1,770 | 3,124 / 3,121 | 371 -> 1,563 (+1,192) | 0 / 0 / 0 | 0 | EXECUTED AND PASSED |
| layer-engine | 64.09 s | 215,803 | 3,537 | 1,978 / 7,865 | 30,252 / 30,252 | 898 -> 1,775 (+877) | 0 / 0 / 0 | 0 | EXECUTED AND PASSED |
| zip_consistency | 67.55 s | 425,074 | 6,968 | 416 / 1,815 | 7,796 / 7,793 | 354 -> 534 (+180) | 0 / 0 / 0 | 0 | EXECUTED AND PASSED |
| report_parsing | 62.91 s | 69,295 | 1,117 | 2,894 / 4,893 | 99,360 / 99,359 | 817 -> 1,911 (+1,094) | 0 / 0 / 0 | 0 | EXECUTED AND PASSED |
| graph | 64.20 s | 34,065 | 558 | 5,635 / 15,893 | 27,268 / 27,265 | 1,208 -> 1,969 (+761) | 0 / 0 / 0 | 0 | EXECUTED AND PASSED |

- Total final-pass executions: **1,695,157**.
- Peak RSS during fuzzing: 30-50 MB (cap 2,048 MB).
- `crashes/` is empty; no target logged a crash, timeout, OOM, or libFuzzer error.
- A first pass (initial seeds) is preserved under `fuzz/attempt1/`; its PowerShell harness failed to capture exit codes (blank field, falsely marked FAILED), so the harness was fixed to use `ProcessStartInfo` and all seven targets were rerun; the final logs in `fuzz/*.log` have measured exit code 0. The first pass also had zero crashes/timeouts.
- Missing `__sanitizer_*` warnings (3 per target) are expected because ASan was unavailable and fuzzing ran with `-s none`.
- ASan: **BLOCKED** (`error: address sanitizer is not supported for this target` on `x86_64-pc-windows-gnu`; MSVC linker/SDK/LLVM absent, no admin installs).
- MSVC / LLVM native build: **BLOCKED** (`linker 'link.exe' not found`; no `cl.exe`, `clang`, VS/Build Tools, Windows SDK, LLVM, or `vswhere`).
- Pinned nightly deviation: `nightly-2026-12-13` is not installed under that date name; installed `nightly-x86_64-pc-windows-gnu` reports `rustc 1.102.0-nightly (a27f10be2 2026-12-13)`, commit-date 2026-12-13, LLVM 23.1.7.

## Resource probe

- 35 matrix runs (7 ops x nodes 1k, 10k, 50k, 100k, 200k) sequential with 2.56 GB sampled cap and 180 s timeout: all exit 0, `valid:true`, none killed.
- Peak sampled working set: 8.2 MB (1k), 58.7 MB (10k), 282.1 MB (50k), 572.9 MB (100k), **1,165.1 MB** (200k, export).
- Wall time max at 200k: 49,951.5 ms (export); build 22,709.9 ms base build + 20,771.2 ms build op; validate 11,170.6 ms; serialize 308,235,707 B (1,069.0 ms); export 321,996,133 B (10,810.4 ms).
- Traversal cap enforced: at >=10k nodes, traverse reports `query_items=1001`, `visited` = all reachable, `truncated=true`; trace reports 1 item / 2 visited, not truncated.
- Default-envelope boundary: 50,000 build exit 0; 60,000 build rejected (exit 2, serialized 76,412,436 > 67,108,864); 100,000 rejected (127,356,436 > 67,108,864); 200,005 rejected (nodes 200,001 > 200,000). Production limits unchanged.
- Accounting note: `resource-tests.log` has an appended correction; the clean `resource-summary.json` contains 39 actual run objects (35 matrix + 4 boundary).

Resource tests: **EXECUTED AND PASSED**.

## Historical compatibility

| Case | Report SHA-256 | verify --json | graph validate | Bytes unchanged |
|------|----------------|---------------|----------------|-----------------|
| V0.1.1 committed `legacy_v011/case-011` (6,329 B) | `fcd87fe3fe7757adc42434084f9258d75093d34a96449bfa1cdb47fc87190516` | exit 0, valid, 7 checks | exit 0, valid, 10 nodes / 10 edges | yes (`changed_files=0`) |
| V0.1.1 audit-local `case-011` (28,187 B) | `91990d69662a9adfdb52ee19f25d6810d9285b5c861117540010645aab16d04a` | exit 0, valid, 7 checks | exit 0, valid, 47 nodes / 72 edges | yes (`0/14` changed) |
| V0.1.2 audit-local `case-012` (28,387 B) | `3787dfec1bc59823226d3df662516fb72ea4e8b0defee12a423a2d67c2186dca` | exit 0, valid, 7 checks | exit 0, valid, 47 nodes / 72 edges | yes (`0/14` changed) |

No V0.1.0 or V0.1.3 fixture exists; not claimed. Sample files were not opened/executed directly.

Historical compatibility: **EXECUTED AND PASSED**.

## Not executed / limitations

- ASan / UBSan / TSan / MSan / Miri: **BLOCKED** / **NOT EXECUTED** (unsupported GNU target; MSVC toolchain missing; no Linux runtime).
- MSVC native fuzzing build: **BLOCKED** (no link.exe / VS / Windows SDK / LLVM).
- Linux runtime validation and Linux fuzzing: **NOT EXECUTED** in this phase (prior V0.2.3 Linux verdict remains `VALIDATION INCOMPLETE`). Windows validation is not a substitute for Linux runtime/fuzzing validation.
- Optional 5-minute extension of coverage-growing targets was not run; all targets ran 60 s and were still adding coverage/corpus.
- No crash reproduction was possible/needed because no target crashed; local runtime startup crash was diagnosed and fixed in the local libFuzzer tooling only.

## Required evidence inventory

- `environment.txt`, `toolchain-check.log`, `fmt.log`, `clippy.log`, `workspace-tests.log`, `release-tests.log`, `cargo-audit.log`, `security-tests.log`, `resource-tests.log`, `compatibility-tests.log`, `summary.md`
- `fuzz/{pe,elf,macho,layer-engine,zip_consistency,report_parsing,graph}.log` (final pass), `fuzz/attempt1/` (preserved first pass)
- `crashes/` (empty, preserved)
- Supporting evidence: `release-build.log`, `fuzz-build-final-graph.log`, `fuzz-build-all.log`, `state-before.sha256`, `seed-hashes.sha256`, `resource-summary.json`, `compatibility-summary.json`, `tools/run-resource-matrix.ps1`, `tools/run-fuzz-campaign.ps1`, `tools/libfuzzer/`, `tools/patches/`, `tools/libfuzzer-build.log`, `msvc-link-probe/`, `sancov-section-test/`, `smoke-graph.log`.
- Full report: `docs/V0.2.3_WINDOWS_VALIDATION.md`.
