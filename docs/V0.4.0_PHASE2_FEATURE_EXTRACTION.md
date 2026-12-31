# LayerTrace V0.4.0 Phase 2 — Deterministic Feature Extraction

**Status: feature extraction implemented and activation-tested. The five official rules remain `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW` (active count 0). No rule is activated, no malware/safe verdict is produced, and no evidence/report/graph/CLI integration is added in this phase.**

Phase 2 builds the bridge between the static parsers in `layertrace-binary-analysis` and the detection evaluator: a deterministic extractor that turns an existing `BinaryAnalysis` into a bounded `FeatureContext` following the frozen `V040_FEATURE_CONTRACT.csv`, plus activation tests for the five approved MVP rules.

## 1. Scope and non-goals

**In scope (completed):**
- `crates/detection/src/extract.rs` — `extract_feature_context(&BinaryAnalysis) -> Result<FeatureContext, DetectionError>`.
- Public export `layertrace_detection::extract_feature_context`.
- `crates/detection/tests/phase2_feature_extraction.rs` — 13 activation/availability tests.

**Explicitly excluded and not started:** rule activation (the `rule.rs` status change is a later gate); evidence-ledger/report/graph/CLI integration (Phase 3+); new dependencies; parser changes; similarity/evidence-graph/report-schema changes; historical evidence modification; any malware/safe verdict.

## 2. What the extractor does

For the artifact's format, the extractor inserts only the applicable frozen MVP features with conservative availability and provenance:

- `artifact.format` (`PE`/`ELF`/`MACH_O`; `UNKNOWN(UnsupportedFormat)` for an unrecognized artifact) and `artifact.sha256`.
- PE/ELF: `binary.parser_diagnostic_codes` (unique parser diagnostic codes), `binary.sections.parse_complete` (BoolProof), `binary.sections.rwx_descriptors` (canonical writable+executable section descriptors).
- PE: `pe.section_alignment`, `pe.file_alignment`, `pe.alignment_relation_inconsistent` (derived, `pe_alignment_relation_v1`), `pe.entry_point_rva`, `pe.sections.parsed_complete` (BoolProof), `pe.entry_point_in_parsed_sections` (derived `INSIDE`/`OUTSIDE`/`NO_ENTRY_POINT`, `pe_entry_point_section_status_v1`).
- Mach-O: `macho.load_commands_complete` (BoolProof), `macho.encrypted` (derived, `macho_encryption_flag_v1`).

**Conservative availability.** Missing, truncated, limited, zero-defaulted, or fat-slice-ambiguous parser data always yields `UNKNOWN` with a reason — never a definite `FALSE`. A positive observation (e.g. `cryptid != 0`, an out-of-bounds section diagnostic) is confirmed even when a later scan was truncated; a negative observation requires a complete scan. BoolProof completeness features are never `PRESENT(false)`.

**Availability-reason mapping.** The contract names feature-specific reasons; the detection crate exposes a closed nine-reason enum, so extraction maps each conservatively:

| Contract reason | Closed-enum reason |
|---|---|
| `FORMAT_HEADER_UNPARSED` / `MACHO_BAD_MAGIC` | `HeaderUnparsed` |
| `PARSER_LIMIT_REACHED` / `MACHO_LOAD_COMMAND_LIMIT` | `ParserLimitReached` |
| `PARSER_TRUNCATED` / `SECTION_DATA_INCOMPLETE` / `MACHO_LOAD_COMMANDS_INCOMPLETE` / `MACHO_BAD_LOAD_COMMAND` | `ParserTruncated` |
| `PE_ALIGNMENT_ZERO_OR_DEFAULT` / `MACHO_FAT_SLICE_SCOPE` | `SilentPartialCap` |
| non-applicable artifact format | `UnsupportedFormat` |

**Provenance.** Every recognized-format observation carries `FeatureProvenance` with `source_component = layertrace-binary-analysis`, `parser` matching the format (`pe`/`elf`/`macho`), `parser_version = None` (`NotIndependentlyVersioned`), the frozen feature-model version, `source_layer = RootBinaryAnalysis`, `raw_or_derived` (`Parsed` for direct parser fields/diagnostics, `Derived` with a transformation label for computed features), and `reproducible = true`. No parser version is fabricated.

## 3. Activation tests

The five official rule IDs are **reserved** and cannot be used in a custom registry (`OfficialRuleIdReserved`); activating them requires the gated `rule.rs` change. The activation tests therefore verify the extraction → evaluation pipeline with **mirror rules** that carry identical conditions, required features, categories, severities and finding classes but test-only IDs (`LT-INTEGRITY-9001/9002`, `LT-STRUCT-9001/9002/9003`). The official registry (`RuleRegistry::approved`) is asserted unchanged (5 pending, 0 active, `FAILED`/`NO_VALID_RULES`) inside the test suite.

Coverage per rule (positive / negative / unknown-data / boundary / unsupported-format):

| Rule | Mirror | MATCH | NO_MATCH | INDETERMINATE | NOT_APPLICABLE |
|---|---|---|---|---|---|
| LT-INTEGRITY-0001 (parser OOB diagnostic) | LT-INTEGRITY-9001 | PE with `PE_SECTION_OUT_OF_BOUNDS` | PE parsed, no OOB code | header-unparsed codes UNKNOWN | Mach-O |
| LT-INTEGRITY-0002 (alignment relation) | LT-INTEGRITY-9002 | `file > section` | equal / `section >= 0x1000 && file <= section` | zero alignment → UNKNOWN | ELF |
| LT-STRUCT-0001 (entry outside sections) | LT-STRUCT-9001 | entry OUTSIDE, complete sections | entry INSIDE | incomplete sections → UNKNOWN | (PE-only rule) |
| LT-STRUCT-0002 (RWX section) | LT-STRUCT-9002 | PE/ELF with RWX section | complete, no RWX | incomplete sections → UNKNOWN | Mach-O |
| LT-STRUCT-0003 (Mach-O encrypted) | LT-STRUCT-9003 | `cryptid != 0` | complete thin, no encryption | incomplete scan / multi-slice fat → UNKNOWN | PE |

Plus extractor unit tests for each feature's `Present`/`Unknown` branches and reasons, an extraction-determinism test, and an end-to-end test that runs a real minimal PE through `analyze()` → `extract_feature_context` → `evaluate`.

## 4. Benign false-positive considerations (pre-activation review)

Recorded for the later activation gate; no rule is activated here:
- **LT-STRUCT-0002 (RWX):** legitimate JIT/packed/older binaries can have writable+executable sections. The rule is a `LOW`-severity `SECURITY_OBSERVATION`, explicitly **not** a `SUSPICIOUS_INDICATOR`, and benign review must confirm no unexplained legitimate matches before activation.
- **LT-INTEGRITY-0002 (alignment):** equal low alignments (e.g. `0x200/0x200`) are explicitly not matched; `0x1000` is the PE specification page-size constant, not a statistical threshold; zero/truncated alignments yield `UNKNOWN`, never a match.
- **LT-STRUCT-0001 (entry outside):** legitimate unusual/protected binaries can match; complete section parsing is required, else `UNKNOWN`.
- **LT-STRUCT-0003 (Mach-O encrypted):** encrypted/DRM/protected software is not automatically malware; only the first fat slice is analyzed and the wording/evidence must state that scope.
- **LT-INTEGRITY-0001 (parser OOB):** a code being absent means only "not observed", not proof of in-bounds; the rule matches only an observed diagnostic code.

## 5. Verification

Toolchain: `rustc 1.100.1`, `cargo 1.100.1`, Windows x86-64 GNU, offline (`CARGO_NET_OFFLINE=true`), existing target cache (not cleaned). Full verbatim logs in `artifacts/v0.4.0-phase2-feature-extraction/`.

| Command | Exit | Result |
|---|---:|---|
| `cargo test -p layertrace-detection --locked` | 0 | **129 passed, 0 failed, 0 ignored** (116 prior + 13 new `phase2_feature_extraction`) |
| `cargo test --workspace --locked` | 0 | **552 passed, 0 failed, 3 ignored** (63 suites; 3 ignored pre-existing/unrelated) |
| `cargo clippy -p layertrace-detection --all-targets --locked` | 0 | exit 0; no warnings from `extract.rs` or `phase2_feature_extraction.rs` (pre-existing style warnings unchanged) |

## 6. Known limitations (carried forward)

- The extractor reads only the fields the frozen contract specifies; it does not invent parser capabilities, and unused parser fields (imports/exports/entropy/derived layers) remain out of MVP scope.
- ELF/Mach-O activation tests construct `BinaryAnalysis` values directly (precise control of edge branches); PE additionally has a real `analyze()` end-to-end test. Adding real ELF/Mach-O byte fixtures is future work.
- Feature provenance carries `parser_version = None` (`NotIndependentlyVersioned`); the current parser-version gap note is preserved, not fabricated.
- Evidence-ledger binding of these features (DETECTION_FEATURE records) is Phase 3; this phase produces no evidence records.
- R-11/R-12/R-15 limitations from Phase 1/1.2 still apply.

## 7. Next stage

Phase 2 feature extraction is complete and activation-tested. **Rule activation remains gated**: the five official rules stay non-active until the activation gate (benign FP review + independent rule review) approves the `rule.rs` status change. **Phase 3 (evidence/graph integration)** is the next implementation stage after that gate; it is not started here. Do not activate rules or start Phase 3 automatically.