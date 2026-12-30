# ADR-012 — MVP Rule Approval and Activation Gate

**Status:** Accepted for V0.4.0 MVP specification freeze (documentation only; no code rules added).
**Decision area:** approval of the initial five rules, IDs, finding classes, severities, and activation conditions.

## Context

V0.4.0.0 proposed 5 exact structural/security observation rules. This closure phase approves them provisionally, subject to actual feature support and rule testing. Rule IDs/severities/classes must be stable and rules must not be considered active merely because defined in documentation. If a predicate is not reliably supported by existing `BinaryAnalysis`, the rule must be deferred instead of adding parser features.

## Decision

Approve the following five rules at version 1 in rule set `layertrace.ruleset.v040.1`, with approval status `APPROVED_PENDING_PHASE2_TESTS_AND_BENIGN_REVIEW` (not runtime `ACTIVE` until gate passes):

| Rule ID | Description | Finding Class | Severity | Supported Formats | Direct Condition Summary |
|---|---|---|---|---|---|
| `LT-INTEGRITY-0001` | PE/ELF Section Raw-Range Out-of-Bounds Diagnostic | StructuralObservation | INFO | PE, ELF | `Any(All(Eq(format,PE), SetContains(parser_diagnostic_codes,"PE_SECTION_OUT_OF_BOUNDS")), All(Eq(format,ELF), SetContains(parser_diagnostic_codes,"ELF_SECTION_OUT_OF_BOUNDS")))` |
| `LT-INTEGRITY-0002` | PE Alignment Relationship Inconsistency | StructuralObservation | INFO | PE | `All(Eq(format,PE), Eq(pe.alignment_relation_inconsistent,true))` with derived semantics in `V040_FEATURE_CONTRACT.csv` |
| `LT-STRUCT-0001` | Non-zero PE Entry RVA Outside Fully Parsed Sections | StructuralObservation | INFO | PE | `All(Eq(format,PE), Eq(pe.entry_point_in_parsed_sections, OUTSIDE))` with complete-section availability |
| `LT-STRUCT-0002` | PE/ELF Section with Writable + Executable Permissions | SecurityObservation | LOW | PE, ELF | `All(InSet(format,[PE,ELF]), CountAtLeast(binary.sections.rwx_descriptors,1))` |
| `LT-STRUCT-0003` | Mach-O Encryption Metadata Present | StructuralObservation | INFO | MACH_O | `All(Eq(format,MACH_O), Eq(macho.encrypted,true))` |

No `SUSPICIOUS_INDICATOR` is active in MVP. Severity is triage priority, not probability. All rules are observations, not malware verdicts.

Key predicate constraints:
- **Rule 1** uses only existing stable parser diagnostic codes (`PE_SECTION_OUT_OF_BOUNDS`, `ELF_SECTION_OUT_OF_BOUNDS`); no invented diagnostic or inference from raw fields. If PE/ELF header parsing failed (`pe/elf=None`), diagnostic-codes feature is UNKNOWN → INDETERMINATE; no MATCH without code evidence.
- **Rule 2** derived relationship follows PE semantics: mismatch if `file_alignment > section_alignment`, or (`section_alignment < 0x1000` and `file_alignment != section_alignment`); equal small alignment (legitimate) is not flagged; zeros/truncated ambiguity (`unwrap_or(0)` no presence bit) produce UNKNOWN, never MATCH; `pe` missing → UNKNOWN/NOT_APPLICABLE. Constant 0x1000 is PE spec page size, not guessed threshold. Benign FP review may downgrade/disable if legitimate layouts produce unexplained matches.
- **Rule 3** exact section span rule same as `pe.rs` `entry_inside_section` (`rva >= virtual_address && rva < virtual_address + max(virtual_size,file_size)`), requires complete section parsing (`declared>0`, `parsed==declared`, no `PE_SECTION_LIMIT`/`PE_TRUNCATED`/`PE_NO_SECTIONS`), entry zero → NO_ENTRY_POINT/NO_MATCH, incomplete section data → feature UNKNOWN → INDETERMINATE even if entry zero; non-zero outside complete sections → MATCH. No new parser diagnostic/indicator required.
- **Rule 4** PE/ELF complete section parse yields deterministic bounded canonical descriptors for all `writable && executable` sections (name/offsets/sizes/permissions); empty complete set → NO_MATCH; incomplete/no section headers → UNKNOWN; Mach-O excluded because parser mixes segment `init_protection` and section flags; descriptors expose affected sections in condition actual value/evidence.
- **Rule 5** uses existing `MachOInfo.encrypted` (LC_ENCRYPTION_INFO/64 `cryptid != 0`); positive observation matches even if later scan truncated; false/NO_MATCH only when load-command scan complete and fat_architectures <=1; incomplete load commands or multi-slice fat without observed encryption → UNKNOWN; wording/evidence must state analyzed slice scope; no malware/packing inference.

## Rejected alternatives

- Activating rules immediately on documentation approval: rejected; positive/negative/unknown/boundary/unsupported/evidence/benign FP tests required.
- Adding parser features/new diagnostics to support Rule1/2/3/5: rejected in this design phase; all predicates use existing fields/diagnostics via conservative derived availability; unsupported cases if found become `DEFERRED — INSUFFICIENT FEATURE SUPPORT`.
- Severity inflation/suspicious class for Rule4/5: rejected (SecurityObservation LOW for RWX; StructuralObservation INFO for Mach-O encryption).

## Consequences

- Five rule IDs/versions/classes/severities are frozen; any later semantic change increments `rule_version` and finding ID changes.
- Rule2/3/4/5 derived features must be implemented/tested exactly per `V040_FEATURE_CONTRACT.csv`; missing/zero/truncated/multi-slice semantics must yield UNKNOWN not false/no-match/match as specified.
- Phase 2 rule test/benign FP gates determine runtime ACTIVE status; failing rules stay DISABLED/DEFERRED; no malware accuracy claims.
- Existing parsers/similarity/filter/fingerprints untouched; no source code/rules added in this closure phase.

## Risks / revisit conditions

- Legitimate unusual PE layouts may cause Rule2/Rule3 FP; benign review must evaluate and may downgrade/disable rule or introduce a future explicitly justified rule version. Any need for new parser presence bits or fields requires separate approved phase/ADR.
- Diagnostic code renames or Mach-O parser changes require rule version/test updates; Rule IDs remain stable.
- No new rule additions in V0.4.0 MVP; revisit only with new approval/ADR and calibration where thresholds involved.
