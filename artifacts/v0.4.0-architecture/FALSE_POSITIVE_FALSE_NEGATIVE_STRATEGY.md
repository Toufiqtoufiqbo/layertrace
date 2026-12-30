# LayerTrace V0.4.0 — False Positive / False Negative Strategy

This is an evaluation and design-control document, not a claim of detection accuracy. No performance or accuracy numbers are reported here because no detection rules have been implemented or measured.

## 1. Non-negotiable framing

- No single static property is proof of malware: high entropy may be compression/encryption/legitimate resources; unusual imports may be drivers/tooling/protectors; writable+executable sections may be JIT/self-modifying legitimate software; out-of-bounds section ranges may be malformed/truncated rather than malicious; overlay may be a certificate/installer.
- `Severity` = investigative priority, not probability. `evidence_strength` (existing `Confidence` enum) = support level, not a statistical probability. `NO_MATCH` never means safe; `INDETERMINATE` never means malicious; `NOT_APPLICABLE` never means benign.
- No malware family/actor attribution; no automatic verdict; no ML/AI/LLM; no sandbox/execution.
- Every threshold rule must be calibrated on independent data with independent ground truth; **no guessed thresholds in production**.
- MVP is restricted to exact structural/security observations derivable from existing parser data; no `SUSPICIOUS_INDICATOR` rules are active until ground truth and evaluation exist.

## 2. False-positive (FP) sources and mitigations

### 2.1 Legitimate software categories and expected interactions

| Category | Why it may look anomalous | Relevant MVP/observation risk | Mitigation |
|---|---|---|---|
| Packed/commercial software, protectors | high entropy, writable/executable sections, sparse imports, unusual entry sections | RWX section observation; entry point outside parsed sections; future entropy/import rules | finding_class `SECURITY_OBSERVATION`/`STRUCTURAL_OBSERVATION`; conservative severity; no malware verdict; benign corpus of packed/protected legitimate apps; rule description names legitimate alternatives |
| Installers/self-extracting archives | overlay, embedded archives, multiple sections, high entropy payload | overlay observation if added later; entry point/out-of-bounds if malformed container | exclude overlay alone from active MVP; require multi-evidence and calibration if added; label archive/extraction context |
| Compilers/linkers (PE/ELF/Mach-O) | alignment/custom section layouts, unusual entry sections, symbol/stripping variations | PE alignment relationship; derived count completeness; ELF section-0 handling; Mach-O first-fat-slice | format-specific feature semantics; format-specific rules only; compiler-diverse benign corpus; no cross-format rule without semantic proof |
| Updaters/security tools/drivers | unusual imports, privileges, packed components, certificate overlays | import/entropy rules deferred; overlay not active | defer import/entropy verdict rules; treat as context; benign corpus includes drivers/security/updaters if legally available |
| Compressed/encrypted resources / content | high entropy sections | future entropy rule | require format/size/context and calibrated threshold; keep entropy as evidence only in MVP; report as observation not malware |
| Unusual but legitimate layouts | non-standard alignment, custom sections, truncated distributions | PE alignment mismatch, section out-of-bounds diagnostic | wording must say malformed/truncated/structural observation; low/info severity; benign negative tests include unusual custom layouts |
| Resource-only DLLs / object files / zero entry | entry point 0 or unusual | PE entry-point rule excludes entry_point_rva=0; rule scope states executable sections required | tests for zero entry point and sections absent produce NO_MATCH/NOT_APPLICABLE/UNKNOWN not MATCH |
| Malformed/corrupt files | parser diagnostics out-of-bounds/truncated | `LT-INTEGRITY` out-of-bounds observation | explicitly classified as structural/integrity observation, not malicious; `Malformed` is not `Suspicious`; report parser diagnostic source |

### 2.2 Rule authoring controls

1. **No malware naming/verdict in rule text.** Description states observation + non-claims.
2. **Explicit finding_class** (`STRUCTURAL_OBSERVATION`, `SECURITY_OBSERVATION`, `SUSPICIOUS_INDICATOR`) and conservative severity default; elevation needs documented approval.
3. **Feature availability discipline:** `UNKNOWN` is never FALSE; incomplete/truncated parser data cannot create a negative or false MATCH; derived features must document completeness semantics.
4. **Format-specific semantics:** PE/ELF/Mach-O features are not treated as interchangeable. Shared features are only those whose meaning is identical (e.g., artifact format/digest; parsed section flags with documented caveats). A rule declares supported formats and validation enforces it.
5. **Evidence requirement:** every evaluated observation condition has a ledger evidence reference; no MATCH/NO_MATCH without evidence.
6. **Exact predicates first:** MVP rules use exact structural relations/diagnostic codes, not arbitrary thresholds. Numeric alignment relation uses exact zero/ordering semantics, not a tuned magic value.
7. **Bounded rules:** max rule count, condition count, AST depth, findings, work/memory/deadline; partial results explicitly marked; no rule runs unbounded loops or external code.
8. **Rule review and provenance:** rationale/review_basis required; rule ID/version frozen; changes require new version and re-evaluation; Deprecated rules retained for historical meaning.
9. **Threshold quarantine:** any rule with a statistical/magic threshold is `EXPERIMENTAL`/disabled by default until calibration/evaluation evidence exists and an independent reviewer approves it.

### 2.3 Data split and independence for any future threshold rule

For each rule (especially any with numeric threshold):

- **Rule development data** — used to design/understand the feature; kept separate and versioned.
- **Validation data** — used to choose/tune thresholds; must include legitimate software categories and synthetic boundary cases; never the same samples as held-out evaluation.
- **Held-out evaluation data** — frozen before final rule version; used once; no tuning on it without publishing a new rule version and acquiring a new held-out set.
- **Ground truth independence:** labels come from proven source/build provenance (compiler/linker flags, packer/product identity, documented synthetic construction, trusted local samples) — not from the rule itself or the same static parser output used to design the rule. Existing project samples/corpora (`D:\v031-corpus`, similarity fuzz corpus, synthetic fixtures) have **not** been verified as malware/benign ground truth for detection rules; treating them as labeled malware/benign ground truth is forbidden. Malicious ground truth is currently `NOT AVAILABLE` locally; do not download malware.
- **Leakage controls:** no sample path/name or artifact hash in predicates; no rule may reference case IDs/timestamps; evaluate on content-only features; document dataset version/hash and split membership; prevent duplicate/near-duplicate content across splits (SHA-256 exact duplicates at minimum; similarity/structural duplicates should be reviewed).
- **Evaluation data categories required:** benign PE/ELF/Mach-O (system/toolchain/compiler output, installers/updaters/protectors/drivers/security tools as legally available), synthetic benign variants (compiler/flag/build permutations), known anomalous structural samples (synthetic malformed/truncated/odd alignment/entry point), known malicious samples only if locally/legally available with trusted labels, unsupported inputs (text/containers/unknown), malformed samples (truncated/absurd offsets/section out-of-bounds), archive-derived binary samples only once derived-layer feature pipeline exists.

## 3. False-negative (FN) sources and mitigations

| FN source | Example | Mitigation / limitation disclosure |
|---|---|---|
| Feature thresholds/conditions | file changes entropy/section counts/imports slightly | no verdict from single threshold; calibrated multi-evidence rules later; held-out variant tests; document rule scope |
| Compiler/build differences | alignment/section names/order differ across linkers/compilers | compiler-diverse benign data; format-specific semantics; normalization-aware feature definitions; held-out evaluation; avoid rules tied to one compiler's quirks |
| Packing/obfuscation/protectors | high entropy, encrypted sections, altered entry point | evidence remains observation; detection can report structural/security properties but does not claim unpacking; future multi-evidence rules require calibration; no guarantee of detecting all malware |
| Missing features | Mach-O imports/exports not parsed; derived archive children not analyzed; PE resources/TLS etc absent | explicit `UNKNOWN`/`NOT_APPLICABLE`/`UNAVAILABLE`; rule declarations restricted to available features; roadmap extractors; no simulated features |
| Parser limits/truncation/silent caps | > caps section/symbol/dylib/fat slice; malformed headers | feature extractor marks unknown/partial; parser diagnostics evidence; no false NO_MATCH; future parser improvements; fuzz/regression tests |
| Unsupported formats/containers | non-PE/ELF/Mach-O; Bzip2/Xz/Zstd/7z/RAR extraction unsupported | `NOT_APPLICABLE`/unsupported input status; no safe verdict; document coverage; future extractors |
| INDEXED similarity miss | candidate filter v4 is approximate/heuristic | similarity is never used for MVP verdict; if later used as context, explicitly mark `INDEXED`/`approximate`/`complete_search=false`; absence of INDEXED result is never evidence of absence; only `COMPLETE`/explicit corpus scope may be described as exhaustive for the declared basis |
| Undocumented/behavioral threats | static features alone cannot establish runtime intent | document static-only scope; no sandbox/runtime in V0.4.0; no claim of complete detection; future work outside scope |

## 4. Metrics and evaluation design

Metrics must be computed per rule, per format, and with counts (not only ratios); ratios with zero denominators are reported as `N/A`, never as 0 or 100%.

| Metric | Definition | Prerequisite |
|---|---|---|
| FP count/rate | `FP / (FP + TN)` on benign-labeled artifacts (rule MATCH where ground truth benign) | trusted benign labels |
| FN count/rate | `FN / (FN + TP)` on positive-labeled artifacts (rule NO_MATCH/NOT_APPLICABLE where positive label requires rule; INDETERMINATE reported separately not silently FN/TP) | trusted positive labels |
| Precision | `TP / (TP + FP)` for rule MATCH | trusted positive + benign labels and meaningful positives; otherwise report counts only |
| Recall | `TP / (TP + FN)` with unknown/not-applicable disclosed separately | trusted positive labels |
| Rule coverage | applicable evaluated artifacts / applicable artifacts; also count NOT_APPLICABLE/UNSUPPORTED | feature/format availability map |
| Unknown rate | INDETERMINATE / applicable evaluated artifacts; breakdown by availability reason | feature extraction |
| Incomplete analysis rate | evaluations/reports with `PARTIAL`/`FAILED`/budget/deadline stop / total | detection limits telemetry |
| Evaluation failure rate | EVALUATION_FAILED / attempted evaluations | error telemetry |
| Processing cost | detection work units, accounted memory peak, wall time (observational), evidence record count, report bytes | benchmarks in Phase 6 |

For MVP structural/security rules, labels are about whether the **structural property is present/absent** (e.g., malformed sample with out-of-bounds section) and whether legitimate software categories produce unwanted MATCHes. They are **not** malware labels; do not report malware precision/recall until labeled malicious/benign detection data exists. Report “NOT AVAILABLE” for any metric lacking trusted ground truth.

### 4.1 Evaluation stages

1. **Unit/rule-level fixture tests:** deterministic positive/negative/unknown/boundary/contradictory cases; truth tables; evidence links; partial stops.
2. **Benign FP audit:** run every active rule over benign corpus (synthetic + legally available real binaries across PE/ELF/Mach-O and categories); inspect each MATCH and classify legitimate cause; adjust rule version/description/severity or disable if FP is unexplained; record counts.
3. **Anomaly/negative control audit:** malformed/truncated/unsupported samples; verify status distinctions (malformed observation vs unsupported vs unknown) and no crashes/panics.
4. **Threshold calibration (only if threshold rule proposed):** build separate validation set; calibrate; freeze; validate on held-out; document threshold rationale and uncertainty; otherwise keep rule experimental/disabled.
5. **Reproducibility/fuzz/regression:** repeated runs identical; deterministic IDs/order; fuzz evaluator/serializer; historical report compatibility; budget/deadline partial tests; Windows x86-64 GNU scope stated.

## 5. Acceptance / stop criteria for a rule

A rule may be `ACTIVE` only when:
- rule ID/version/provenance/compatibility/status are set; condition AST valid; supported formats/features available;
- it has positive, negative, unknown-data, boundary, and contradictory-input tests all passing;
- every condition records evidence references with provenance;
- it has benign FP analysis with documented legitimate alternatives and acceptable, explicitly reviewed results (no unexplained MATCHes);
- any threshold has independent calibration + held-out evaluation; no guessed production threshold;
- it has deterministic order/ID/dedup tests and resource-budget/partial-stop tests;
- its finding wording/class/severity do not imply malware or safety.

If a rule fails these, it stays `EXPERIMENTAL`/`DISABLED` and is excluded from default evaluation; invalid rules are reported in `rule_diagnostics`, not silently ignored.
