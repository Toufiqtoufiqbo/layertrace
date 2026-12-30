# V0.2.5 Fuzz Target Quality Re-Review

Source files reviewed (unchanged; no target was modified):

- `fuzz/fuzz_targets/pe.rs`
- `fuzz/fuzz_targets/elf.rs`
- `fuzz/fuzz_targets/macho.rs`
- `fuzz/fuzz_targets/layer_engine.rs`
- `fuzz/fuzz_targets/zip_consistency.rs`
- `fuzz/fuzz_targets/report_parsing.rs`
- `fuzz/fuzz_targets/graph.rs`

All seven targets use `libfuzzer_sys::fuzz_target!` (exports
`LLVMFuzzerTestOneInput`, `#![no_main]`) and call real LayerTrace library
code. No target is a decoder-only wrapper, mock, or no-op. The review below
records real parser reach, byte variation, shortcutting, error paths,
fixed-only input risk, magic-prefix justification, resource bounds, and
proposed improvements (none applied).

## Per-target review

### `pe`

- **Entry / real reach:** prepends a 0x44-byte stub (`MZ` at 0x00, `e_lfanew =
  0x40` at 0x3C, `PE\0\0` at 0x40) then appends fuzz bytes from COFF header
  offset 0x44; calls `layertrace_binary_analysis::analyze`, which runs
  `strings::extract_strings`, `is_pe`, and `pe::parse` (COFF/optional headers,
  sections, imports/exports, data directories, overlays, indicators).
- **Byte variation:** all bytes from 0x44 onward are fuzzer-controlled:
  Machine, NumberOfSections, TimeDateStamp, symbol table pointers, optional
  header magic (PE32/PE32+), section table, RVA/raw data, import/export
  tables, string/body/overlay bytes. Fixed bytes: DOS stub body and
  `e_lfanew`/PE signature in the prefix.
- **Shortcutting / fixed-only risk:** no early return or skip in the target.
  Very short inputs (`data.len() < header sizes`) exercise truncation
  diagnostics; they do not reach section/import parsing, but corpus seeds
  (1404 B, 512 B, 352 B) and mutations provide longer inputs. The fixed prefix
  means the DOS stub and `e_lfanew` value are not mutated.
- **Error paths:** truncated/invalid headers, out-of-range section/table
  offsets, malformed imports/exports become diagnostics in the returned
  analysis; no panic/unwrap in the target.
- **Magic-prefix justification:** `is_pe` requires `MZ` and a valid
  `e_lfanew` pointing at `PE\0\0`; the prefix is the minimum dispatch stub so
  every input reaches the PE parser. It is justified for COFF/optional/section
  fuzzing, with the documented scope limit that DOS-stub and `e_lfanew`
  handling are not fuzzed.
- **Resource bounds:** `AnalysisLimits` strings capped at 64 strings / 64
  chars; other limits at defaults (`max_input_file_size` 256 MiB, single
  artifact 32 MiB, depth 6, etc.); actual input size is bounded by libFuzzer.
- **Limit / proposal (not applied):** add a sibling target (or optional
  prefix variants) that fuzzes DOS stub bytes and `e_lfanew` values, and
  malformed-MZ/PE-location cases, if that header dispatch is in scope.

### `elf`

- **Entry / real reach:** prefixes the 16-byte ELF64 little-endian
  identification (`7F 45 4C 46 02 01 01 00 ...`) and appends fuzz bytes from
  the ELF header fields at offset 16; calls `analyze` -> ELF dispatch ->
  `elf::parse` (class/type/machine, program headers, section headers, dynamic
  symbols, section bounds, entropy, strings, indicators).
- **Byte variation:** all bytes from offset 16 are mutable: e_type, e_machine,
  e_version, e_entry, e_phoff, e_shoff, flags, header sizes/counts,
  program/section header tables, symbol/string data and body.
- **Shortcutting / fixed-only risk:** no skip. Inputs shorter than a full ELF
  header exercise truncation diagnostics only; corpus seeds include 273 B,
  512 B and 359 B structured bodies.
- **Error paths:** malformed class/type, out-of-range offsets/counts, table
  overflows and bad sections produce diagnostics without panicking.
- **Magic-prefix justification:** ELF dispatch needs the 16-byte ident; the
  prefix is minimal for ELF64 LE. Scope limit: ELF32 and big-endian variants
  and mutable EI_CLASS/EI_DATA/EI_VERSION/OSABI bytes are unreachable.
- **Resource bounds:** same string limits 64/64 and default `AnalysisLimits`.
- **Limit / proposal (not applied):** add ELF32 and big-endian variant targets
  (or prefix selection by an input byte) to cover alternate ident/endian
  parser branches.

### `macho`

- **Entry / real reach:** prefixes 4-byte Mach-O 64-bit LE magic
  `CF FA ED FE`; calls `analyze` -> `is_macho` -> `macho::parse` (header, load
  commands, segments/sections, dylibs, fat metadata, strings, indicators).
- **Byte variation:** all bytes from offset 4 onward: cputype/cpusubtype,
  filetype, ncmds, sizeofcmds, flags, load commands, segment/section data,
  dylib commands and payload.
- **Shortcutting / fixed-only risk:** no skip. Short inputs hit truncated
  header/load-command diagnostics; seeds are 180 B and 256 B structured
  Mach-O bodies.
- **Error paths:** invalid command counts/sizes/offsets and malformed load
  commands return diagnostics without panic.
- **Magic-prefix justification:** 4-byte magic is the minimum needed for
  Mach-O dispatch. Scope limit: 32-bit, big-endian, fat/universal and other
  Mach-O magics are unreachable.
- **Resource bounds:** same string limits 64/64 and default `AnalysisLimits`.
- **Limit / proposal (not applied):** add prefix variants for 32-bit/fat and
  alternate-endian Mach-O magics.

### `layer-engine`

- **Entry / real reach:** raw input bytes are passed to
  `MemoryArtifactSink::store`, `detect(data).kind`, `LayerAnalyzer::add_root`,
  and `finish`. This exercises file-intelligence detection, ZIP/archive
  handling, Base64/hex decoding, embedded-signature scanning, recursion and
  limit accounting.
- **Byte variation:** every input byte is fuzzer-controlled; no prefix.
  Detected media type (ZIP, archive, encoded text, embedded signatures, etc.)
  depends on the bytes, and nested payloads are decoded and analyzed.
- **Shortcutting / fixed-only risk:** none except the sink's size rejection
  (`store` fails for input over `max_input_file_size`, default 256 MiB, far
  above fuzzer inputs). Limit-driven early exits inside the engine are real
  resource-bound paths, not target shortcuts.
- **Error paths:** malformed archives/encodings, limit exceeded, and engine
  error results are returned by `finish()` and discarded by the target; no
  panics/asserts in the target.
- **Magic-prefix justification:** none needed; raw input is appropriate
  because the engine itself performs detection.
- **Resource bounds:** explicit limits: `max_depth=4`,
  `max_total_extracted=1 MiB`, `max_single_artifact=256 KiB`,
  `max_archive_entries=64`, `max_embedded_candidates=8`,
  `max_strings_per_artifact=32`, `max_string_length=64`,
  `max_layers_total=256`; defaults retained for compression ratio (200),
  evidence records (100,000), memory budget (512 MiB), etc.
- **Limit / proposal (not applied):** adequate for the current engine. If
  deeper archive-format coverage is desired, a structured archive-generator
  seed corpus could complement raw mutation; no defect found.

### `zip_consistency`

- **Entry / real reach:** raw bytes go directly to
  `parse_central_directory(data, 64)`; for each entry,
  `read_local_header(data, central.local_header_offset)`,
  `validate_entry(data, central, &local)`, and a data-descriptor probe at
  `central.local_header_offset + central.compressed_size` (checked add) with
  4- or 8-byte width based on `central.zip64`.
- **Byte variation:** full input, no prefix. Mutations affect EOCD/ZIP64 EOCD,
  central directory records, names/extras, local headers, sizes/offsets,
  compressed data and descriptors.
- **Shortcutting / fixed-only risk:** none. Empty/malformed inputs simply
  produce an empty/partial structure (the parser's modeled result).
- **Error paths:** malformed signatures, out-of-range offsets, truncated
  records, ZIP64 extra parsing and entry validation return partial/None/error
  results; no unwrap/panic. The 64-entry cap bounds entry processing.
- **Magic-prefix justification:** none needed; raw ZIP bytes are the parser's
  native input.
- **Resource bounds:** max 64 central entries; offset arithmetic uses
  `checked_add`; per-entry parsing is bounded by input length.
- **Limit / proposal (not applied):** adequate. Could add seeds for ZIP64
  EOCD and multi-disk edge cases if desired; existing seeds cover stored,
  streaming-descriptor and truncated-local-header paths.

### `report_parsing`

- **Entry / real reach:** raw bytes are parsed three ways with
  `serde_json::from_slice`: `EvidenceLedger`, `CaseReport`, `SignatureRecord`.
  Successful parses run `EvidenceLedger::verify`/`artifact_sha256s`,
  `CaseReport::integrity_valid`/`evidence.verify`/`referenced_artifact_sha256`,
  and `verify_report_signature(b"fuzz-report", &record)`.
- **Byte variation:** full input, no prefix. Valid schema-matching JSON mutates
  every field; invalid JSON exercises the serde_json parser and error paths.
- **Shortcutting / fixed-only risk:** no explicit skip. Only inputs that
  deserialize into the exact schema reach semantic verification; invalid JSON
  returns early from each `if let Ok(...)` branch. Seeds are valid JSON shapes
  for all three types, so mutation starts from productive structures.
- **Error paths:** parse failures are ignored (returned `Err` discarded);
  verification failures are returned and discarded. No panics/asserts.
- **Magic-prefix justification:** none needed.
- **Resource bounds:** bounded by input size and serde_json's recursion limit;
  Ed25519 verification is bounded; no explicit size cap in the target.
- **Limit / proposal (not applied):** consider adding seeds for
  duplicate/missing fields, large arrays and signature hex edge cases; current
  target is adequate for parse+verify coverage.

### `graph`

- **Entry / real reach:** inputs up to 1 MiB drive `derived_limits` (bytes
  0..7) and `synthetic_source` (bytes 0..~161 across up to 12 layers), plus
  two JSON paths: `serde_json::from_slice::<InvestigationGraph>` and UTF-8
  `GraphExport::from_json`. Successful paths run `GraphBuilder::build`,
  `validate_graph`/`InvestigationGraph::validate`, `compute_id`, all query
  APIs (`ancestors`, `descendants`, `evidence_for_finding`,
  `evidence_for_artifact`, `derived_artifacts`, `operations_for_artifact`,
  `binary_findings_for_artifact`, `trace_artifact_origin`,
  `disconnected_components`, `invalid_or_unreferenced_nodes`),
  `to_json_pretty`, and `GraphExport::{from_case,new,revalidate,to_json_pretty,
  from_json}`.
- **Byte variation:** full bytes affect JSON parse paths. The synthetic-fact
  path only reads offsets up to ~161 (limit bytes 0..7, count byte 0,
  per-layer bytes at offsets 2..13, 20..31, 40..51, 60..71, 80..91, 90..101,
  100..111, 110..121, 120..131, 130..141, 150..161); bytes beyond that do not
  alter synthetic facts, although they still affect JSON parsing.
- **Shortcutting / fixed-only risk:** inputs >1 MiB return immediately (explicit
  work bound; far above typical fuzz inputs). `derived_limits` clamps to small
  values; builder/parse errors are ignored; successful builds assert validation
  and graph-id consistency; query results and origin-trace visited states are
  asserted bounded. Synthetic construction covers both derived and default
  `GraphLimits`.
- **Error paths:** builder rejects over-limit sources; arbitrary JSON graphs
  run validation under derived and (<=256 KiB) default limits; sealed exports
  must revalidate; tampered/invalid-endpoint seeds reach rejection paths.
- **Magic-prefix justification:** none needed.
- **Resource bounds:** 1 MiB input cap; derived limits (nodes 2..48, edges
  2..96, depth 1..12, results 1..16, serialized 32 B..64 KiB, provenance 1..16,
  metadata 1..16, string 16..512); default limits path; query/traversal
  assertions.
- **Limit / proposal (not applied):** synthetic facts only consume the first
  ~161 bytes; a future target could hash/consume additional bytes for wider
  synthetic variation, or split a JSON-only target. Current target is
  adequate for construction/validation/query/export coverage.

## Cross-target conclusions

- **No inadequate target found.** Every target reaches its intended real
  parser/validator/engine; no target ignores its input; no target is
  fixed-only.
- **Fixed bytes are justified dispatch prefixes only:** PE 0x44-byte DOS/PE
  stub, ELF 16-byte ELF64 LE ident, Mach-O 4-byte 64-bit LE magic. All other
  bytes are mutable. The documented scope limits are alternate
  architectures/endianness/DOS-stub fields.
- **Error paths are real code paths:** PE/ELF/Mach-O diagnostics; ZIP partial
  results; engine limit/error results; JSON parse/verify failures; graph
  builder/validation rejections. Only parse-error branches are ignored by
  design, and seeds ensure valid-schema paths are exercised.
- **Resource bounds:** all targets bound work through explicit limits, input
  caps, or parser caps; graph adds assertions on query/traversal budgets.
- **No target modifications were made.** Proposals above are optional
  coverage extensions, not blocking defects.
