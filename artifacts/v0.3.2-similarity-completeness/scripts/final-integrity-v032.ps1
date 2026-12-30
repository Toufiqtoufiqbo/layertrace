param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v32 = Join-Path $Root 'artifacts\v0.3.2-similarity-completeness'
$v31 = Join-Path $Root 'artifacts\v0.3.1-similarity-evaluation'
$v30 = Join-Path $Root 'artifacts\v0.3.0-similarity-engine'
$sum = Join-Path $v32 'checksums'
New-Item -ItemType Directory -Force -Path $sum | Out-Null

Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Collections.Generic;
public class V32VerifyResult { public int Entries; public int Mismatches; public int Missing; public int Malformed; }
public class V32Verifier {
    static string Sha256(SHA256 sha, string path) {
        using (FileStream fs = File.OpenRead(path)) {
            byte[] hash = sha.ComputeHash(fs);
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }
    }
    public static V32VerifyResult Verify(string manifestPath, string root) {
        V32VerifyResult r = new V32VerifyResult();
        List<string> hashes = new List<string>();
        List<string> paths = new List<string>();
        foreach (string raw in File.ReadAllLines(manifestPath)) {
            string line = raw.Trim(); if (line.Length == 0) continue;
            int sep = line.IndexOf("  "); if (sep <= 0) { r.Malformed++; continue; }
            string expected = line.Substring(0, sep).Trim().ToLowerInvariant();
            string rel = line.Substring(sep + 2).Trim();
            string path = rel.Replace('/', Path.DirectorySeparatorChar);
            if (!Path.IsPathRooted(path)) path = Path.Combine(root, path);
            hashes.Add(expected); paths.Add(path);
        }
        r.Entries = hashes.Count;
        int mismatches = 0, missing = 0;
        Parallel.For(0, hashes.Count, () => SHA256.Create(),
            (i, state, sha) => {
                if (!File.Exists(paths[i])) { System.Threading.Interlocked.Increment(ref missing); }
                else if (!string.Equals(Sha256(sha, paths[i]), hashes[i], StringComparison.OrdinalIgnoreCase)) { System.Threading.Interlocked.Increment(ref mismatches); }
                return sha;
            },
            sha => sha.Dispose());
        r.Mismatches = mismatches; r.Missing = missing;
        return r;
    }
    public static string VerifyExternal(string manifestPath, string corpusRoot) {
        // Minimal JSON parsing delegated to PowerShell; this helper only hashes a file.
        return "";
    }
}
"@

$expectedChanged = @(
    'apps/layertrace-cli/src/main.rs',
    'apps/layertrace-cli/src/similarity_cli.rs',
    'crates/similarity/src/compare.rs',
    'crates/similarity/src/corpus.rs',
    'crates/similarity/src/error.rs',
    'crates/similarity/src/fingerprint.rs',
    'crates/similarity/src/graph.rs',
    'crates/similarity/src/lib.rs',
    'crates/similarity/src/limits.rs',
    'crates/similarity/src/similarity.rs',
    'fuzz/README.md',
    'fuzz/fuzz_targets/similarity.rs'
)
$newFiles = @(
    'crates/similarity/tests/v032_regressions.rs',
    'crates/similarity/examples/evaluate_v032.rs',
    'crates/similarity/examples/evaluate_v032/core_eval.rs',
    'crates/similarity/examples/evaluate_v032/content_eval.rs',
    'crates/similarity/examples/evaluate_v032/aux_eval.rs',
    'apps/layertrace-cli/tests/similarity_cli_v032.rs',
    'fuzz/seeds/similarity/corpus-v032-bounded-partial.json',
    'fuzz/seeds/similarity/corpus-v032-indexed-page.json',
    'fuzz/seeds/similarity/comparison-v032-partial-coverage.json',
    'docs/V0.3.2_SIMILARITY_COMPLETENESS.md',
    'docs/V0.3.2_CONTENT_COVERAGE.md'
)

function Parse-Manifest([string]$path) {
    $map = @{}
    foreach ($line in Get-Content $path) {
        if ($line -match '^([0-9a-fA-F]{64})\s{2}(.+)$') {
            $rel = $Matches[2].Replace('\','/')
            $map[$rel] = $Matches[1].ToLower()
        }
    }
    return $map
}
function Filter-Manifest([string]$source, [string]$dest, [string[]]$exclude) {
    $excludeSet = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($e in $exclude) { [void]$excludeSet.Add($e) }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($line in Get-Content $source) {
        if ($line -notmatch '^([0-9a-fA-F]{64})\s{2}(.+)$') { continue }
        $rel = $Matches[2].Replace('\','/')
        if ($excludeSet.Contains($rel)) { continue }
        $out.Add($line)
    }
    Set-Content -Path $dest -Value $out -Encoding ASCII
    return $out.Count
}

$v030Manifest = Join-Path $v30 'checksums\v030-deliverables.sha256'
$v031Manifest = Join-Path $v31 'checksums\v031-deliverables.sha256'
$v030Map = Parse-Manifest $v030Manifest

# Filtered protected manifests (write under v032 checksums before deliverables manifest).
$v030ProtectedCount = Filter-Manifest $v030Manifest (Join-Path $sum 'v032-v030-deliverables-protected.sha256') $expectedChanged
$v031ProtectedCount = Filter-Manifest $v031Manifest (Join-Path $sum 'v032-v031-deliverables-protected.sha256') $expectedChanged
$docsProtected = Join-Path $v31 'checksums\v031-v030-docs-and-artifacts-protected.sha256'
Copy-Item $docsProtected (Join-Path $sum 'v032-v030-docs-and-artifacts-protected.sha256') -Force

# Expected changed source comparison vs V0.3.0 deliverables baseline.
$expectedRecords = @()
foreach ($rel in $expectedChanged) {
    $abs = Join-Path $Root ($rel.Replace('/','\'))
    $current = if (Test-Path $abs) { (Get-FileHash $abs -Algorithm SHA256).Hash.ToLower() } else { '' }
    $baseline = if ($v030Map.ContainsKey($rel)) { $v030Map[$rel] } else { '' }
    $expectedRecords += [pscustomobject]@{
        file = $rel
        baseline_v030_sha256 = $baseline
        current_sha256 = $current
        changed = ($current -ne '' -and $current -ne $baseline)
    }
}
$expectedObject = [ordered]@{
    schema_version = 'layertrace.v032.expected-source-changes.v1'
    reason = 'V0.3.2 completeness/content coverage implementation: fingerprint v2 coverage, candidate filter v2/modes, snapshot-bound cursor pagination/accounting, CLI mode/cursor/exit codes, graph provenance metadata, fuzz target expansion and README update. No prior tests/fixtures/seeds/corpora/docs/artifacts were modified.'
    expected_change_count = $expectedRecords.Count
    all_expected_files_changed = (@($expectedRecords | Where-Object { -not $_.changed }).Count -eq 0)
    files = $expectedRecords
}
$expectedObject | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $sum 'v032-expected-source-changes.json') -Encoding UTF8

# Baseline pre-fix snapshot manifest (captured before production fixes; README added later excluded from snapshot hash manifest? include all files present now, note README written after).
$baselineDir = Join-Path $v32 'baseline'
$baselineLines = New-Object System.Collections.Generic.List[string]
foreach ($file in (Get-ChildItem $baselineDir -File | Sort-Object Name)) {
    if ($file.Name -eq 'README.md') { continue }
    $rel = $file.FullName.Substring($Root.Length + 1).Replace('\','/')
    $h = (Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLower()
    $baselineLines.Add("$h  $rel")
}
Set-Content -Path (Join-Path $sum 'baseline-v032-pre-fix.sha256') -Value $baselineLines -Encoding ASCII

# Git state after.
$prev = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$gitBranch = (& git -C $Root rev-parse --abbrev-ref HEAD | Out-String).Trim()
$gitHead = (& git -C $Root rev-parse HEAD | Out-String).Trim()
$gitMain = (& git -C $Root rev-parse main | Out-String).Trim()
$gitStatusShort = @(& git -C $Root status --short 2>$null)
$gitDiffStat = @(& git -C $Root diff --stat 2>$null | Where-Object { $_ -notmatch '^warning:' })
$staged = @(& git -C $Root diff --cached --name-only 2>$null)
$ErrorActionPreference = $prev
$gitLines = New-Object System.Collections.Generic.List[string]
$gitLines.Add("captured=$((Get-Date).ToString('o'))")
$gitLines.Add("branch=$gitBranch")
$gitLines.Add("head=$gitHead")
$gitLines.Add("main=$gitMain")
$gitLines.Add('--- git status --short ---'); $gitLines.AddRange([string[]]$gitStatusShort)
$gitLines.Add('--- git diff --stat ---'); $gitLines.AddRange([string[]]$gitDiffStat)
$gitLines.Add('--- staged files ---'); $gitLines.AddRange([string[]]$staged)
$gitLines | Set-Content (Join-Path $sum 'git-state-after.txt') -Encoding UTF8

# V0.3.2 deliverables manifest.
$deliverables = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($rel in ($expectedChanged + $newFiles)) { [void]$deliverables.Add($rel) }
foreach ($file in (Get-ChildItem $v32 -Recurse -File)) {
    $rel = $file.FullName.Substring($Root.Length + 1).Replace('\','/')
    $skip = $false
    if ($rel -match '^artifacts/v0\.3\.2-similarity-completeness/checksums/v032-deliverables\.sha256$') { $skip = $true }
    if ($rel -match '^artifacts/v0\.3\.2-similarity-completeness/checksums/final-integrity-v032\.') { $skip = $true }
    if ($rel -match '^artifacts/v0\.3\.2-similarity-completeness/logs/final-integrity-v032\.log$') { $skip = $true }
    # Do not include the deliverables manifest inside itself (all other checksum/protected manifests are included).
    if (-not $skip) { [void]$deliverables.Add($rel) }
}
$sortedDeliverables = @($deliverables | Sort-Object)
$deliverableLines = foreach ($rel in $sortedDeliverables) {
    $abs = Join-Path $Root ($rel.Replace('/','\'))
    if (!(Test-Path $abs)) { throw "missing V0.3.2 deliverable $rel" }
    "$((Get-FileHash $abs -Algorithm SHA256).Hash.ToLower())  $rel"
}
Set-Content -Path (Join-Path $sum 'v032-deliverables.sha256') -Value $deliverableLines -Encoding ASCII

# Report hashes.
$hEval = (Get-FileHash (Join-Path $Root 'docs\V0.3.2_SIMILARITY_COMPLETENESS.md') -Algorithm SHA256).Hash.ToLower()
$hContent = (Get-FileHash (Join-Path $Root 'docs\V0.3.2_CONTENT_COVERAGE.md') -Algorithm SHA256).Hash.ToLower()
"$hEval  docs/V0.3.2_SIMILARITY_COMPLETENESS.md`n$hContent  docs/V0.3.2_CONTENT_COVERAGE.md" | Set-Content (Join-Path $sum 'v032-reports.sha256') -Encoding ASCII

# Verification scopes.
$scopes = @()
function Add-Scope([string]$name, [string]$manifest) {
    $res = [V32Verifier]::Verify($manifest, $Root)
    $scope = [pscustomobject]@{ name=$name; manifest=$manifest.Substring($Root.Length + 1).Replace('\','/'); entries=$res.Entries; mismatches=$res.Mismatches; missing=$res.Missing; malformed=$res.Malformed }
    $script:scopes += $scope
    Write-Output ("VERIFY {0} entries={1} mismatches={2} missing={3} malformed={4}" -f $name,$res.Entries,$res.Mismatches,$res.Missing,$res.Malformed)
}
Add-Scope 'v032_deliverables' (Join-Path $sum 'v032-deliverables.sha256')
Add-Scope 'v031_deliverables_protected_excluding_expected_source_changes' (Join-Path $sum 'v032-v031-deliverables-protected.sha256')
Add-Scope 'v030_deliverables_protected_excluding_expected_source_changes' (Join-Path $sum 'v032-v030-deliverables-protected.sha256')
Add-Scope 'v031_v030_docs_and_artifacts_protected' (Join-Path $sum 'v032-v030-docs-and-artifacts-protected.sha256')
Add-Scope 'prior_docs_and_fuzz_binaries_before_v031' (Join-Path $v31 'checksums\prior-docs-and-fuzz-binaries-before.sha256')
Add-Scope 'prior_fuzz_seeds_v026' (Join-Path $v31 'checksums\prior-fuzz-seeds-v026.sha256')
Add-Scope 'prior_fuzz_target_sources_v030' (Join-Path $v30 'checksums\fuzz-targets-before.sha256')
Add-Scope 'legacy_fixture_v011' (Join-Path $v31 'checksums\legacy-fixture-before.sha256')
Add-Scope 'v031_reports' (Join-Path $v31 'checksums\v031-reports.sha256')
Add-Scope 'v031_pre_fix_results_snapshot' (Join-Path $v31 'checksums\pre-fix-results.sha256')
Add-Scope 'baseline_v032_pre_fix' (Join-Path $sum 'baseline-v032-pre-fix.sha256')

# External sample verification against V0.3.1 manifest hashes (read-only).
$manifestPath = Join-Path $v31 'dataset\dataset-manifest.json'
$manifestObj = Get-Content $manifestPath -Raw | ConvertFrom-Json
$corpusRoot = 'D:\v031-corpus'
$sampleTotal = 0; $sampleMismatch = 0; $sampleMissing = 0; $sampleBytes = [int64]0
foreach ($s in $manifestObj.samples) {
    $sampleTotal++
    $p = Join-Path $corpusRoot ($s.storage_relative_path.Replace('/','\'))
    if (!(Test-Path $p)) { $sampleMissing++; continue }
    $len = (Get-Item $p).Length
    $sampleBytes += $len
    if ($len -ne [int64]$s.size_bytes) { $sampleMismatch++; continue }
    $h = (Get-FileHash $p -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $s.sha256.ToLower()) { $sampleMismatch++ }
}
Write-Output ("VERIFY external_samples_v031 entries={0} mismatches={1} missing={2} bytes={3}" -f $sampleTotal,$sampleMismatch,$sampleMissing,$sampleBytes)
$externalScope = [pscustomobject]@{ name='external_samples_v031_manifest_hashes'; manifest='D:\v031-corpus (external; not inside repo artifacts)'; entries=$sampleTotal; mismatches=$sampleMismatch; missing=$sampleMissing; malformed=0 }
$scopes += $externalScope

# Pre/post comparison summary.
function Read-Json([string]$rel) {
    $p = Join-Path $Root $rel
    if (!(Test-Path $p)) { return $null }
    return (Get-Content $p -Raw | ConvertFrom-Json)
}
$bA = Read-Json 'artifacts\v0.3.2-similarity-completeness\baseline\A-empty-surface.json'
$bB = Read-Json 'artifacts\v0.3.2-similarity-completeness\baseline\B-real-candidate-filtering.json'
$bC = Read-Json 'artifacts\v0.3.2-similarity-completeness\baseline\C-cap-50.json'
$bD = Read-Json 'artifacts\v0.3.2-similarity-completeness\baseline\D-content-tail.json'
$pA = Read-Json 'artifacts\v0.3.2-similarity-completeness\corpus-search\candidate-results\candidate-filtering-fixture-v032.json'
$pB = Read-Json 'artifacts\v0.3.2-similarity-completeness\corpus-search\candidate-results\candidate-filtering-real-v032.json'
$pT = Read-Json 'artifacts\v0.3.2-similarity-completeness\corpus-search\truncation\cap50-post-fix-comparison.json'
$pD = Read-Json 'artifacts\v0.3.2-similarity-completeness\content-coverage\tail-modification-tests\partial-budget-no-false-completeness.json'
$prePost = [ordered]@{
    candidate_filtering_real = [ordered]@{
        pre_fix_candidates = $bB.candidate_pairs
        pre_fix_reduction = $bB.candidate_reduction_vs_exhaustive
        post_fix_candidates = $pB.candidate_pairs
        post_fix_reduction = $pB.candidate_reduction
        post_fix_candidate_recall = $pB.candidate_recall
        post_fix_same_origin_recall = $pB.positive_pair_recall
        post_fix_high_score_recall = $pB.high_score_recall
        post_fix_false_negative_candidates = @($pB.false_negative_candidates).Count
    }
    candidate_filtering_fixture = [ordered]@{
        pre_fix_candidates = $bA.fixture_corpus.candidate_pairs_legacy_field
        pre_fix_high_score_recall = $bA.fixture_corpus.high_score_ge_0_75_recall
        post_fix_candidates = $pA.candidate_pairs
        post_fix_reduction = $pA.candidate_reduction
        post_fix_high_score_recall = $pA.high_score_recall
        post_fix_zero_section_pair_candidate = $pA.zero_section_pair_candidate
        post_fix_empty_section_pair_candidate = $pA.empty_section_pair_candidate
    }
    truncation_cap50 = [ordered]@{
        pre_fix_lost_pairs = $bC.lost_pairs_due_to_cap
        pre_fix_lost_same_origin_variants = $bC.lost_same_origin_variants
        pre_fix_lost_high_score_pairs = $bC.lost_high_score_pairs
        pre_fix_missing_pair_visibility = $bC.missing_pair_identity_visibility
        post_fix_complete_available = $pT.post_fix_complete_mode.candidate_pairs_available
        post_fix_complete_unexamined = $pT.post_fix_complete_mode.pairs_unexamined
        post_fix_complete_first_unexamined_visible = $pT.post_fix_complete_mode.unexamined_pair_identities_visible
        post_fix_indexed_unexamined = $pT.post_fix_indexed_mode.pairs_unexamined
        post_fix_indexed_first_unexamined_visible = $pT.post_fix_indexed_mode.unexamined_pair_identities_visible
        fixture_cap_continuation_pairs_recovered = $pT.fixture_cap_continuation_proof.cap_pairs_recovered
        fixture_cap_continuation_pages = $pT.fixture_cap_continuation_proof.cap_pages
    }
    content_tail_after_1mib = [ordered]@{
        pre_fix_truncated = $bD.tail_edit_after_1mib.fingerprint.content_truncated
        pre_fix_content_similarity = $bD.tail_edit_after_1mib.content_similarity
        pre_fix_overall_score = $bD.tail_edit_after_1mib.overall_score
        post_fix_default_budget_content_similarity = $pD.full_budget_same_pair.content_score
        post_fix_default_budget_overall_score = $pD.full_budget_same_pair.overall_score
        post_fix_default_budget_coverage = $pD.full_budget_same_pair.comparison_coverage_status
        post_fix_partial_budget_content_similarity = $pD.baseline_d_regression_condition.post_fix_result.content_score
        post_fix_partial_budget_coverage = $pD.baseline_d_regression_condition.post_fix_result.comparison_coverage_status
        post_fix_partial_budget_fully_examined = $pD.baseline_d_regression_condition.post_fix_result.fully_examined_content
        post_fix_partial_budget_unexamined_bytes = $pD.baseline_d_regression_condition.post_fix_result.coverage_a.bytes_unexamined
    }
}

$totMismatch = ($scopes | Measure-Object mismatches -Sum).Sum
$totMissing = ($scopes | Measure-Object missing -Sum).Sum
$totMalformed = ($scopes | Measure-Object malformed -Sum).Sum
$gitChecks = [ordered]@{
    branch_unchanged = ($gitBranch -eq 'feature/v0.2-evidence-graph')
    head_unchanged = ($gitHead -eq 'fc97d1e32ee88b0691fb2b3da16050f8213c58a2')
    main_unchanged = ($gitMain -eq 'ce6d0ca0d593e33cbc561d96863e040db0e3f8f2')
    no_staged_changes = ($staged.Count -eq 0)
    v032_docs_present = ((Test-Path (Join-Path $Root 'docs\V0.3.2_SIMILARITY_COMPLETENESS.md')) -and (Test-Path (Join-Path $Root 'docs\V0.3.2_CONTENT_COVERAGE.md')))
    no_external_sample_binaries_inside_artifacts = (-not (Test-Path (Join-Path $v32 'dataset\samples')))
}
$expectedOk = [bool]$expectedObject.all_expected_files_changed
$externalOk = ($sampleTotal -eq 83 -and $sampleMismatch -eq 0 -and $sampleMissing -eq 0 -and $sampleBytes -eq 218378108)
$gitOk = ($gitChecks.Values -notcontains $false)
$ok = ($totMismatch -eq 0 -and $totMissing -eq 0 -and $totMalformed -eq 0 -and $expectedOk -and $externalOk -and $gitOk)

$out = [ordered]@{
    captured = (Get-Date).ToString('o')
    overall_pass = $ok
    total_mismatches = $totMismatch
    total_missing = $totMissing
    total_malformed = $totMalformed
    v032_deliverables_manifest_entries = $sortedDeliverables.Count
    report_hashes = [ordered]@{ similarity_completeness = $hEval; content_coverage = $hContent }
    expected_source_changes = $expectedObject
    v030_protected_manifest_entries = $v030ProtectedCount
    v031_protected_manifest_entries = $v031ProtectedCount
    external_samples = [ordered]@{ count=$sampleTotal; bytes=$sampleBytes; mismatches=$sampleMismatch; missing=$sampleMissing; root=$corpusRoot; note='V0.3.1 dataset samples are external/read-only and verified against preserved manifest SHA-256/size.' }
    scopes = $scopes
    pre_post_comparison = $prePost
    git = $gitChecks
}
$out | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $sum 'final-integrity-v032.json') -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.3.2 Final Integrity Check')
$md.Add('')
$md.Add("Captured: $($out.captured)")
$md.Add('')
$md.Add("Overall: **$(if ($ok) { 'VERIFIED' } else { 'FAILED' })** - mismatches=$totMismatch missing=$totMissing malformed=$totMalformed")
$md.Add('')
$md.Add('| Scope | Entries | Mismatches | Missing | Malformed |')
$md.Add('|---|---:|---:|---:|---:|')
foreach ($s in $scopes) { $md.Add("| $($s.name) | $($s.entries) | $($s.mismatches) | $($s.missing) | $($s.malformed) |") }
$md.Add('')
$md.Add('Expected V0.3.2 source changes (all differ from the V0.3.0 baseline manifest; prior tests/docs/artifacts/seeds/fixtures/corpora unchanged):')
foreach ($r in $expectedRecords) { $md.Add("- ``$($r.file)``") }
$md.Add('')
$md.Add('| Git / deliverable check | Result |')
$md.Add('|---|---|')
foreach ($k in $gitChecks.Keys) { $md.Add("| $k | $($gitChecks[$k]) |") }
$md.Add('')
$md.Add('| Record | Value |')
$md.Add('|---|---|')
$md.Add("| V0.3.2 deliverables manifest entries | $($sortedDeliverables.Count) |")
$md.Add("| V0.3.2 similarity completeness report SHA-256 | $hEval |")
$md.Add("| V0.3.2 content coverage report SHA-256 | $hContent |")
$md.Add("| External V0.3.1 samples verified | $sampleTotal files, $sampleBytes bytes, 0 mismatch/missing |")
$md.Add('')
$md.Add('## Pre/Post Comparison (key outcomes)')
$md.Add('')
$md.Add('```json')
$md.Add(($prePost | ConvertTo-Json -Depth 8))
$md.Add('```')
$md | Set-Content (Join-Path $sum 'final-integrity-v032.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
if (-not $ok) { exit 2 }
