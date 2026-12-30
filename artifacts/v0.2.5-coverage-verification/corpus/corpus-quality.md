# V0.2.5 Corpus Quality and Management

All operations read the preserved original V0.2.3 corpus and the V0.2.4 extended corpus; V0.2.5 analysis runs on the deep-fuzz working copies under `deep-fuzz/<target>/corpus/`. No original or V0.2.4 corpus was modified or replaced.

## Corpus inventory (counts, bytes, SHA-256, duplicates, small files)

| Target | Corpus | Files | Bytes | Unique SHA-256 | Duplicate groups (extra files) | Zero-len | <4 B | Min / Max bytes | Seeds present |
|---|---|---:|---:|---:|---|---:|---:|---|---|
| pe | original V0.2.3 | 2026 | 1094716 | 2026 | 0 (0) | 0 | 4 | 1 / 1468 | - |
| pe | extended V0.2.4 | 4158 | 2120155 | 4158 | 0 (0) | 0 | 6 | 1 / 4093 | - |
| pe | deep V0.2.5 | 5717 | 2964995 | 5717 | 0 (0) | 0 | 10 | 1 / 4093 | 3/3 |
| elf | original V0.2.3 | 1712 | 346989 | 1712 | 0 (0) | 0 | 7 | 1 / 523 | - |
| elf | extended V0.2.4 | 4136 | 857542 | 4136 | 0 (0) | 0 | 11 | 1 / 3271 | - |
| elf | deep V0.2.5 | 5804 | 1269165 | 5804 | 0 (0) | 0 | 11 | 1 / 4054 | 3/3 |
| macho | original V0.2.3 | 1563 | 169211 | 1563 | 0 (0) | 0 | 10 | 1 / 789 | - |
| macho | extended V0.2.4 | 3588 | 527090 | 3588 | 0 (0) | 0 | 14 | 1 / 3735 | - |
| macho | deep V0.2.5 | 4916 | 948333 | 4916 | 0 (0) | 0 | 16 | 1 / 3752 | 2/2 |
| layer-engine | original V0.2.3 | 1775 | 206240 | 1775 | 0 (0) | 0 | 16 | 1 / 313 | - |
| layer-engine | extended V0.2.4 | 4236 | 784207 | 4236 | 0 (0) | 0 | 20 | 1 / 1786 | - |
| layer-engine | deep V0.2.5 | 8938 | 2161536 | 8938 | 0 (0) | 0 | 21 | 1 / 3795 | 3/3 |
| zip_consistency | original V0.2.3 | 534 | 400664 | 534 | 0 (0) | 0 | 3 | 1 / 3956 | - |
| zip_consistency | extended V0.2.4 | 1107 | 1027971 | 1107 | 0 (0) | 0 | 3 | 1 / 3956 | - |
| zip_consistency | deep V0.2.5 | 1519 | 1465214 | 1519 | 0 (0) | 0 | 3 | 1 / 3956 | 3/3 |
| report_parsing | original V0.2.3 | 1911 | 1508892 | 1911 | 0 (0) | 0 | 12 | 1 / 3211 | - |
| report_parsing | extended V0.2.4 | 6003 | 3287847 | 6003 | 0 (0) | 0 | 53 | 1 / 3228 | - |
| report_parsing | deep V0.2.5 | 15102 | 6537910 | 15102 | 0 (0) | 0 | 73 | 1 / 3834 | 3/3 |
| graph | original V0.2.3 | 1969 | 16708303 | 1969 | 0 (0) | 0 | 18 | 1 / 20920 | - |
| graph | extended V0.2.4 | 5541 | 32209086 | 5541 | 0 (0) | 0 | 65 | 1 / 20920 | - |
| graph | deep V0.2.5 | 12464 | 51130166 | 12464 | 0 (0) | 0 | 87 | 1 / 20920 | 5/5 |

Curated seeds present in deep-fuzz copies: **22 / 22** (content SHA-256 match; filenames preserved from original corpus).

## Original / V0.2.4 preservation checks

| Target | Original hashes missing from V0.2.4 | Original names missing from V0.2.4 | Name-to-different-hash in V0.2.4 | V0.2.4 names missing from V0.2.5 copy | V0.2.4 hashes missing from V0.2.5 copy |
|---|---:|---:|---:|---:|---:|
| pe | 0 | 0 | 0 | 0 | 0 |
| elf | 0 | 0 | 0 | 0 | 0 |
| macho | 0 | 0 | 0 | 0 | 0 |
| layer-engine | 0 | 0 | 0 | 0 | 0 |
| zip_consistency | 0 | 0 | 0 | 0 | 0 |
| report_parsing | 0 | 0 | 0 | 0 | 0 |
| graph | 0 | 0 | 0 | 0 | 0 |

## New-coverage and important-path inputs

| Target | V0.2.5 new entries | New bytes | Deep summary new_units_added | Marker-bearing counts (deep corpus) |
|---|---:|---:|---:|---|
| pe | 1559 | 844840 | 1595 | (no marker scan for this target; body inputs) |
| elf | 1668 | 411623 | 1699 | ident_le64=0 |
| macho | 1328 | 421243 | 1354 | magic64le=0 |
| layer-engine | 4702 | 1377329 | 6311 | zip_local=7442, zip_eocd=7270, gzip=15, tar_ustar=0 |
| zip_consistency | 412 | 437243 | 444 | zip_local=1208, zip_central=1423, zip_eocd=1503, zip64_eocd=0, zip64_locator=0, zip_descriptor=749 |
| report_parsing | 9099 | 3250063 | 15705 | json_records=3231, json_evidence_id=2501, json_schema_version=6475, json_signature=453, json_public_key=527 |
| graph | 6923 | 18921080 | 11421 | graph_nodes=6826, graph_edges=2978, graph_id=6749, schema_version=8939, export_source=5055, graph_build_keys=8332 |

### Marker definitions

- `pe`/`elf`/`macho`: the targets prepend fixed magic prefixes at runtime, so corpus files are stored bodies; for `pe` no body-level marker scan is meaningful (all inputs are appended after the fixed 0x44-byte stub), and ELF64-ident / Mach-O magic markers in corpus bodies are counted where present. Important-path coverage for these targets is represented by the curated seeds (`minimal-*`, `hostile-*`, `crash-*`).
- `zip_consistency`: ZIP signatures `PK\x03\x04` local, `PK\x01\x02` central, `PK\x05\x06` EOCD, `PK\x06\x06` ZIP64 EOCD, `PK\x06\x07` ZIP64 locator, `PK\x07\x08` data descriptor.
- `layer-engine`: ZIP local/EOCD, gzip `1F 8B`, tar `ustar` markers, plus curated plain/base64/ZIP seeds.
- `report_parsing`: JSON schema keys `"records"`, `"evidence_id"`, `"schema_version"`, `"signature"`, `"public_key"`, plus the 3 curated seeds (ledger, case report, signature record).
- `graph`: graph/export JSON keys `"nodes"`, `"edges"`, `"graph_id"`, `"schema_version"`, `"source"`, `"case_id"`, plus the 5 curated seeds (valid build, valid export, invalid endpoint, tampered source, empty metadata).

New entries are files written by libFuzzer during the V0.2.5 deep runs; libFuzzer writes a corpus unit only when it adds a new feature/coverage at discovery time (new-coverage files by construction). They were retained; no minimization replaced any corpus.

## Per-target seed detail

| Target | Seed | Size | SHA-256 | In original | In V0.2.4 | In V0.2.5 |
|---|---|---:|---|---|---|---|
| pe | crash-export-ordinal-overflow.bin | 352 | 4b5c82f9fb6e2126... | True | True | True |
| pe | hostile-coff-body.bin | 512 | 9f56cda75fefeab9... | True | True | True |
| pe | minimal-pe-body.bin | 1404 | 722dd0198c4397b8... | True | True | True |
| elf | crash-dynamic-entry-overflow.bin | 359 | c654b965a9dc33be... | True | True | True |
| elf | hostile-elf64-body.bin | 512 | 9f56cda75fefeab9... | True | True | True |
| elf | minimal-elf64-body.bin | 273 | 4e5271f57821b219... | True | True | True |
| macho | hostile-load-commands.bin | 256 | 3d6876a0146de857... | True | True | True |
| macho | minimal-macho64-body.bin | 180 | 192b28f6ac714688... | True | True | True |
| layer-engine | base64-text.txt | 53 | d264157408d6f352... | True | True | True |
| layer-engine | plain-utf8.txt | 39 | f70e58ceda2542ad... | True | True | True |
| layer-engine | small-stored.zip | 145 | 5d71421193d48e19... | True | True | True |
| zip_consistency | stored-basic.zip | 145 | 5d71421193d48e19... | True | True | True |
| zip_consistency | streaming-descriptor.zip | 173 | f1b9bf64a5fbb056... | True | True | True |
| zip_consistency | truncated-local-header.bin | 12 | 5db2a3a9cb0b75dc... | True | True | True |
| report_parsing | case-report.json | 3211 | 9dac46012a4487c3... | True | True | True |
| report_parsing | evidence-ledger.json | 633 | 9658d6b99a05316e... | True | True | True |
| report_parsing | signature-record.json | 539 | ee303ef160c73198... | True | True | True |
| graph | graph-build.json | 19445 | db3a694146d46b2a... | True | True | True |
| graph | graph-empty-metadata.json | 148 | 0d6dd7ddc277702b... | True | True | True |
| graph | graph-export-tampered-source.json | 17060 | c08cc94521f18309... | True | True | True |
| graph | graph-export.json | 20920 | 20f9a59306063461... | True | True | True |
| graph | graph-invalid-endpoint.json | 16658 | fd0c48a3f6f4d8c2... | True | True | True |
