# V0.2.4 Fuzz Target Quality Review

All seven targets were reviewed before the extended campaign. Source files
under `fuzz/fuzz_targets/` were not modified; their behavior is identical to
V0.2.3. Each target uses `libfuzzer_sys::fuzz_target!`, which exports
`LLVMFuzzerTestOneInput` (and `#![no_main]`, linked with the local libFuzzer
main). No target merely decodes bytes or calls a shallow wrapper: each calls
the real parser/validator/engine functions listed below.

| Target | Entry point / input transformation | Real LayerTrace functions reached | Intentionally accepted errors / limits | Skip risk / mutation quality |
|--------|------------------------------------|-----------------------------------|----------------------------------------|------------------------------|
| `pe` | `LLVMFuzzerTestOneInput` from `fuzz_targets/pe.rs`. Prepends a 0x44-byte DOS/PE stub: `MZ` at 0, `e_lfanew=0x40` at 0x3C, `PE\0\0` at 0x40; appends fuzz bytes starting at COFF header offset 0x44. | `layertrace_binary_analysis::analyze` -> `strings::extract_strings`, `is_pe`, `pe::parse` (COFF/optional headers, sections, imports/exports, data directories, overlays, strings, indicators). | `analyze` never panics; malformed/truncated headers become diagnostics. `AnalysisLimits`: max_strings_per_artifact=64, max_string_length=64, other defaults. Fixed DOS/PE prefix forces PE dispatch; fuzz bytes directly control COFF/optional header, section table and body. | No skip in target. Mutates parser structure meaningfully; DOS stub/e_lfanew not fuzzed because prefix is fixed by design (header starts at 0x44). |
| `elf` | Prefixes 16-byte ELF64 LE ident (`7F 45 4C 46 02 01 01 00 00...`), appends fuzz bytes from ELF header field offset 16 onward. | `analyze` -> `strings::extract_strings`, ELF magic dispatch, `elf::parse` (class/endianness/type/machine, program headers, section headers, dynamic symbols, section bounds, entropy, strings, indicators). | Malformed headers/sections yield diagnostics, no panic. Same string limits 64/64. | No skip. Mutates ELF64 header fields, program/section tables, symbol tables and bodies. ELF32/big-endian magic variants are not reachable because ident prefix is fixed. |
| `macho` | Prefixes 4-byte Mach-O 64-bit LE magic `CF FA ED FE`, appends fuzz bytes from header fields onward. | `analyze` -> Mach-O dispatch `is_macho`, `macho::parse` (header, load commands, segments/sections, dylibs, fat metadata, strings, indicators). | Malformed commands/offsets yield diagnostics, no panic. String limits 64/64. | No skip. Load command count/size/offsets and payload are mutated. Other Mach-O magics/fat binaries are not reachable because magic prefix is fixed. |
| `layer-engine` | Passes raw input bytes to `MemoryArtifactSink::store`, `detect(data).kind`, `LayerAnalyzer::add_root`, `finish`. | `layertrace_file_intelligence::detect`; `LayerAnalyzer` engine (layer recursion, archive/ZIP handling, Base64/hex decoding, embedded-signature scanning, depth/entry/size budgets). | Oversized input fails `store` early; engine limits: max_depth=4, max_total_extracted=1 MiB, max_single_artifact=256 KiB, max_archive_entries=64, max_embedded_candidates=8, max_strings=32/64, max_layers_total=256; errors/limit results returned. | No skip except sink rejection of over-limit input. Mutations directly change media type, archive/ZIP structures, encodings and nested payloads; archive/recursion limits are genuine parser/engine paths. |
| `zip_consistency` | Passes raw bytes directly to the independent ZIP structure validator. | `layertrace_layer_engine::zip_consistency::{parse_central_directory, read_local_header, validate_entry, parse_data_descriptor}`. | Malformed structure returns empty/partial `ArchiveStructure` or `None`; bounded at max 64 central entries; descriptor widths 4/8. All errors are modeled results, not panics. | No skip. Mutates EOCD/ZIP64 EOCD, central directory, local headers, ZIP64 extras, names, sizes/offsets, data descriptors; per-entry validation and descriptor probing are reached. |
| `report_parsing` | Raw bytes parsed three ways with `serde_json::from_slice`: `EvidenceLedger`, `CaseReport`, `SignatureRecord`. | `EvidenceLedger::verify` and `artifact_sha256s`; `CaseReport::integrity_valid`, `report.evidence.verify`, `referenced_artifact_sha256`; `verify_report_signature(b"fuzz-report", &record)` (schema/algorithm/key-id/hex/Ed25519 verification). | All parse failures ignored; verification results/errors returned and discarded; no asserts. JSON recursion/serde_json limits apply; signature verification is bounded Ed25519. | No skip; real parse + semantic verification executed for every input that matches a schema. Seeds are valid JSON shapes; mutations exercise field values, invalid digests, signature/key parsing and verification branches. |
| `graph` | Raw bytes (<=1 MiB) drive synthetic fact generation (`derived_limits`, `synthetic_source`) and are also parsed as InvestigationGraph JSON / UTF-8 GraphExport JSON. | `GraphBuilder::build`; `validate_graph`/`InvestigationGraph::validate`; `compute_id`; `InvestigationGraph::query` with ancestors, descendants, evidence_for_finding, evidence_for_artifact, derived_artifacts, operations_for_artifact, binary_findings_for_artifact, trace_artifact_origin, disconnected_components, invalid_or_unreferenced_nodes; `to_json_pretty`; `GraphExport::{from_case,new,revalidate,to_json_pretty,from_json}`; full `build.rs`/`validate.rs`/`query.rs`/`export.rs` paths. | Inputs >1 MiB return early. Synthetic limits clamp to small values (nodes 2..48, edges 2..96, depth 1..12, results 1..16, serialized 32 B..64 KiB, provenance 1..16, metadata 1..16, string 16..512). Default `GraphLimits` also exercised. Builder/parse/validation errors ignored or checked; query results asserted bounded. | No skip below 1 MiB. Critical paths verified below. |

## Graph target path coverage (source-level)

- **Graph construction:** `GraphBuilder::new(limits).build(&source)` runs on
  byte-derived synthetic facts (`synthetic_source`), plus
  `GraphBuilder::new(GraphLimits::default()).build(&source)`.
- **Graph validation:** on every successfully built graph, `validate_graph`
  must report `valid` (assert); arbitrary JSON graphs run `graph.validate`
  under derived and (<=256 KiB) default limits; exports run `revalidate` with
  `assert_eq!(valid, errors.is_empty())`.
- **Provenance checks:** `synthetic_source` includes provenance strand fields,
  evidence parent links (including deliberate adjacent cycles via `flag & 0x01`),
  layer parent chains/dangling parents (`flag & 0x40`), mismatched operation
  input digests/evidence artifact digests (`flag & 0x20`), oversized descriptions
  (`flag & 0x40`), and supporting evidence IDs; builder/validator exercise
  `validate_cross_references`, `detect_provenance_cycles`, `validate_edge`
  provenance consistency and chain-length limits.
- **Reference validation:** `REFERENCES` edges are constructed for evidence ->
  artifact, supporting-evidence references and mistmatched-backing rejection;
  `validate_edge` relationship-specific checks and arbitrary parsed graphs
  (including tampered `graph-export-tampered-source.json` seed) reach
  invalid/missing reference diagnostics.
- **Traversal:** `exercise_queries` calls all query APIs above, including
  `trace_artifact_origin` with visited-state budget assertion and bounded
  result length assertions for every query; `graph` seed corpus exercises wide
  graphs and query truncation.
- **Serialization/deserialization:** `serde_json::from_slice::<InvestigationGraph>`,
  `to_json_pretty`, `GraphExport::from_json`, `to_json_pretty` and reparse
  round-trips are executed on synthetic/JSON inputs.
- **Resource-limit rejection:** `derived_limits` varies all eight `GraphLimits`
  fields from input bytes; builder rejects over-limit sources, validates
  default-envelope rejections, and `query` asserts `items.len() <=
  max_query_results` and `origins.visited <= max_work`. Seeds include invalid
  endpoint/graph and tampered-source JSON to reach rejection paths on parsed
  documents.

## Adequacy conclusions

- No target skips its intended parser/validator on ordinary inputs; no target
  was found inadequate for its stated purpose. No proposed target correction
  is required for V0.2.4.
- Known scope limits (documented, not defects): fixed format magic prefixes
  for PE/ELF64 LE/Mach-O64 LE prevent testing alternate architectures/magics;
  `pe`/`elf`/`macho` do not fuzz `strings` parser variants beyond bodies;
  `report_parsing` only explores full verification when inputs deserialize into
  the exact schema; `graph` primarily consumes structured JSON/byte-derived
  synthetic facts rather than arbitrary valid graph documents.
- V0.2.3/V0.2.4 coverage growth and feature counts per target are reported in
  section 8/10 of the main report and the extended campaign logs.
