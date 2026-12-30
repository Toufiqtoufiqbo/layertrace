param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v31 = Join-Path $Root 'artifacts\v0.3.1-similarity-evaluation'
$v30 = Join-Path $Root 'artifacts\v0.3.0-similarity-engine'
$sum = Join-Path $v31 'checksums'

Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
public class V31FinalResult { public string Manifest; public int Entries; public int Mismatches; public int Missing; public int Malformed; }
public class V31FinalVerifier {
    static string Sha256(SHA256 sha, string path) {
        using (FileStream fs = File.OpenRead(path)) {
            byte[] hash = sha.ComputeHash(fs);
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }
    }
    public static V31FinalResult Verify(string manifestPath, string root, bool sizeColumn, string stripPrefix) {
        V31FinalResult r = new V31FinalResult(); r.Manifest = manifestPath;
        List<string> hashes = new List<string>();
        List<string> paths = new List<string>();
        foreach (string raw in File.ReadAllLines(manifestPath)) {
            string line = raw.Trim(); if (line.Length == 0) continue;
            int sep = line.IndexOf("  "); if (sep <= 0) { r.Malformed++; continue; }
            string expected = line.Substring(0, sep).Trim().ToLowerInvariant();
            string rest = line.Substring(sep + 2).Trim();
            string rel = rest;
            if (sizeColumn) { int s2 = rest.IndexOf("  "); if (s2 <= 0) { r.Malformed++; continue; } rel = rest.Substring(s2 + 2).Trim(); }
            if (!string.IsNullOrEmpty(stripPrefix) && rel.StartsWith(stripPrefix)) rel = rel.Substring(stripPrefix.Length);
            string path = rel.Replace('/', Path.DirectorySeparatorChar);
            if (!Path.IsPathRooted(path)) path = Path.Combine(root, path);
            hashes.Add(expected); paths.Add(path);
        }
        r.Entries = hashes.Count;
        int mismatches = 0, missing = 0;
        Parallel.For(0, hashes.Count, () => SHA256.Create(),
            (i, state, sha) => {
                if (!File.Exists(paths[i])) { Interlocked.Increment(ref missing); }
                else if (!string.Equals(Sha256(sha, paths[i]), hashes[i], StringComparison.OrdinalIgnoreCase)) { Interlocked.Increment(ref mismatches); }
                return sha;
            },
            sha => sha.Dispose());
        r.Mismatches = mismatches; r.Missing = missing;
        return r;
    }
    public static V31FinalResult Verify(string manifestPath, string root, bool sizeColumn) { return Verify(manifestPath, root, sizeColumn, null); }
}
"@

$expectedChanged = @(
    'crates/similarity/src/corpus.rs',
    'crates/similarity/src/lib.rs',
    'crates/similarity/src/similarity.rs',
    'fuzz/README.md',
    'fuzz/fuzz_targets/similarity.rs'
)

# --------------------------------------------- split baseline manifests into protected + expected changes
$baselineLines = Get-Content (Join-Path $sum 'baseline-working-tree.sha256')
$baselineProtected = New-Object System.Collections.Generic.List[string]
$baselineDocsArtifacts = New-Object System.Collections.Generic.List[string]
$expectedRecords = @()
foreach ($line in $baselineLines) {
    if ($line -notmatch '^([0-9a-f]{64})\s{2}(.+)$') { continue }
    $expected = $Matches[1].ToLower()
    $rel = $Matches[2].Replace('\','/')
    if ($expectedChanged -contains $rel) {
        $abs = Join-Path $Root ($rel.Replace('/','\'))
        $current = if (Test-Path $abs) { (Get-FileHash $abs -Algorithm SHA256).Hash.ToLower() } else { '' }
        $expectedRecords += [pscustomobject]@{ file=$rel; baseline_sha256=$expected; current_sha256=$current; changed=($current -ne '' -and $current -ne $expected) }
    } else {
        $baselineProtected.Add($line)
        if ($rel.StartsWith('docs/') -or $rel.StartsWith('artifacts/v0.3.0-similarity-engine/')) { $baselineDocsArtifacts.Add($line) }
    }
}
Set-Content -Path (Join-Path $sum 'v031-baseline-protected.sha256') -Value $baselineProtected -Encoding ASCII
Set-Content -Path (Join-Path $sum 'v031-v030-docs-and-artifacts-protected.sha256') -Value $baselineDocsArtifacts -Encoding ASCII
$expectedObject = [ordered]@{
    schema_version = 'layertrace.v031.expected-source-changes.v1'
    reason = 'V0.3.1 evaluation fixes: empty-surface candidate-token fallback, pure candidate selection helper, fuzz candidate coverage and seed docs. No V0.3.0 artifacts/docs/tests/fixtures were changed.'
    expected_change_count = $expectedRecords.Count
    all_expected_files_changed = (@($expectedRecords | Where-Object { -not $_.changed }).Count -eq 0)
    files = $expectedRecords
}
$expectedObject | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $sum 'v031-expected-source-changes.json') -Encoding UTF8

$v30Lines = Get-Content (Join-Path $v30 'checksums\v030-deliverables.sha256')
$v30Protected = New-Object System.Collections.Generic.List[string]
$v30Changed = @()
foreach ($line in $v30Lines) {
    if ($line -notmatch '^([0-9a-f]{64})\s{2}(.+)$') { continue }
    $rel = $Matches[2].Replace('\','/')
    if ($expectedChanged -contains $rel) { $v30Changed += $rel } else { $v30Protected.Add($line) }
}
Set-Content -Path (Join-Path $sum 'v031-v030-deliverables-protected.sha256') -Value $v30Protected -Encoding ASCII

# --------------------------------------------- new V0.3.1 deliverables manifest
$deliverables = New-Object System.Collections.Generic.List[string]
foreach ($rel in @(
    'docs/V0.3.1_SIMILARITY_EVALUATION.md',
    'docs/V0.3.1_SIMILARITY_ROBUSTNESS.md',
    'crates/similarity/src/corpus.rs',
    'crates/similarity/src/lib.rs',
    'crates/similarity/src/similarity.rs',
    'crates/similarity/tests/v031_regressions.rs',
    'crates/similarity/examples/evaluate_v031.rs',
    'fuzz/fuzz_targets/similarity.rs',
    'fuzz/README.md',
    'fuzz/seeds/similarity/pe-zero-sections.bin'
)) {
    if (!(Test-Path (Join-Path $Root $rel))) { throw "missing deliverable $rel" }
    $deliverables.Add($rel)
}
foreach ($file in (Get-ChildItem $v31 -Recurse -File)) {
    $rel = $file.FullName.Substring($Root.Length + 1).Replace('\','/')
    $skip = $false
    if ($rel -match '^artifacts/v0\.3\.1-similarity-evaluation/checksums/v031-') { $skip = $true }
    if ($rel -match '^artifacts/v0\.3\.1-similarity-evaluation/checksums/final-integrity-v031\.') { $skip = $true }
    if ($rel -eq 'artifacts/v0.3.1-similarity-evaluation/checksums/git-state-after.txt') { $skip = $true }
    if ($rel -eq 'artifacts/v0.3.1-similarity-evaluation/logs/final-integrity-v031.log') { $skip = $true }
    if (-not $skip) { $deliverables.Add($rel) }
}
$unique = $deliverables | Sort-Object -Unique
$lines = foreach ($rel in $unique) {
    $abs = Join-Path $Root ($rel.Replace('/','\'))
    "$((Get-FileHash $abs -Algorithm SHA256).Hash.ToLower())  $rel"
}
Set-Content -Path (Join-Path $sum 'v031-deliverables.sha256') -Value $lines -Encoding ASCII

# --------------------------------------------- verification scopes
$results = @()
function Add-Verify([string]$name, [string]$manifest, [string]$verifyRoot, [bool]$size, [string]$strip = '') {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $res = if ($strip) { [V31FinalVerifier]::Verify($manifest, $verifyRoot, $size, $strip) } else { [V31FinalVerifier]::Verify($manifest, $verifyRoot, $size) }
    $sw.Stop()
    Write-Output ("VERIFY {0} entries={1} mismatches={2} missing={3} malformed={4} ms={5}" -f $name,$res.Entries,$res.Mismatches,$res.Missing,$res.Malformed,[math]::Round($sw.Elapsed.TotalMilliseconds,0))
    $script:results += [pscustomobject]@{ name=$name; manifest=$manifest; entries=$res.Entries; mismatches=$res.Mismatches; missing=$res.Missing; malformed=$res.Malformed }
}

Add-Verify 'v031_deliverables' (Join-Path $sum 'v031-deliverables.sha256') $Root $false
Add-Verify 'baseline_protected_excluding_expected_source_fixes' (Join-Path $sum 'v031-baseline-protected.sha256') $Root $false
Add-Verify 'v030_docs_and_artifacts_protected' (Join-Path $sum 'v031-v030-docs-and-artifacts-protected.sha256') $Root $false
Add-Verify 'v030_deliverables_protected_excluding_expected_source_fixes' (Join-Path $sum 'v031-v030-deliverables-protected.sha256') $Root $false
Add-Verify 'prior_docs_and_fuzz_binaries_v030' (Join-Path $sum 'prior-docs-and-fuzz-binaries-before.sha256') $Root $false
Add-Verify 'prior_fuzz_seeds_v026' (Join-Path $sum 'prior-fuzz-seeds-v026.sha256') $Root $false
Add-Verify 'prior_fuzz_target_sources' (Join-Path $v30 'checksums\fuzz-targets-before.sha256') $Root $false
Add-Verify 'legacy_fixture_v011' (Join-Path $sum 'legacy-fixture-before.sha256') $Root $false
Add-Verify 'pre_fix_results_snapshot' (Join-Path $sum 'pre-fix-results.sha256') $Root $false

# --------------------------------------------- git after + report record
$prevErrorAction = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$gitBranch = (& git -C $Root rev-parse --abbrev-ref HEAD | Out-String).Trim()
$gitHead = (& git -C $Root rev-parse HEAD | Out-String).Trim()
$gitMain = (& git -C $Root rev-parse main | Out-String).Trim()
$gitStatusShort = @(& git -C $Root status --short 2>$null)
$gitDiffStat = @(& git -C $Root diff --stat 2>$null)
$staged = @(& git -C $Root diff --cached --name-only 2>$null)
$ErrorActionPreference = $prevErrorAction
$git = New-Object System.Collections.Generic.List[string]
$git.Add("captured=$(Get-Date -Format o)")
$git.Add("branch=$gitBranch")
$git.Add("head=$gitHead")
$git.Add("main=$gitMain")
$git.Add('--- git status --short ---'); $git.AddRange([string[]]$gitStatusShort)
$git.Add('--- git diff --stat ---'); $git.AddRange([string[]]$gitDiffStat)
$git.Add('--- staged files ---'); $git.AddRange([string[]]$staged)
$git | Set-Content (Join-Path $sum 'git-state-after.txt') -Encoding UTF8

$gitChecks = [pscustomobject]@{
    branch_unchanged = ($gitBranch -eq 'feature/v0.2-evidence-graph')
    head_unchanged = ($gitHead -eq 'fc97d1e32ee88b0691fb2b3da16050f8213c58a2')
    main_unchanged = ($gitMain -eq 'ce6d0ca0d593e33cbc561d96863e040db0e3f8f2')
    no_staged_changes = ($staged.Count -eq 0)
    v031_evaluation_present = (Test-Path (Join-Path $Root 'docs\V0.3.1_SIMILARITY_EVALUATION.md'))
    v031_robustness_present = (Test-Path (Join-Path $Root 'docs\V0.3.1_SIMILARITY_ROBUSTNESS.md'))
    baseline_manifest_present = (Test-Path (Join-Path $sum 'baseline-working-tree.sha256'))
    no_external_sample_binaries_in_artifacts = (-not (Test-Path (Join-Path $Root 'artifacts\v0.3.1-similarity-evaluation\dataset\samples')))
}
$reportHashEval = (Get-FileHash (Join-Path $Root 'docs\V0.3.1_SIMILARITY_EVALUATION.md') -Algorithm SHA256).Hash.ToLower()
$reportHashRobust = (Get-FileHash (Join-Path $Root 'docs\V0.3.1_SIMILARITY_ROBUSTNESS.md') -Algorithm SHA256).Hash.ToLower()
"$reportHashEval  docs/V0.3.1_SIMILARITY_EVALUATION.md`n$reportHashRobust  docs/V0.3.1_SIMILARITY_ROBUSTNESS.md" | Set-Content (Join-Path $sum 'v031-reports.sha256') -Encoding ASCII

$totMismatch = ($results | Measure-Object mismatches -Sum).Sum
$totMissing = ($results | Measure-Object missing -Sum).Sum
$totMalformed = ($results | Measure-Object malformed -Sum).Sum
$gitOk = ($gitChecks.branch_unchanged -and $gitChecks.head_unchanged -and $gitChecks.main_unchanged -and $gitChecks.no_staged_changes -and $gitChecks.v031_evaluation_present -and $gitChecks.v031_robustness_present -and $gitChecks.baseline_manifest_present -and $gitChecks.no_external_sample_binaries_in_artifacts)
$expectedOk = ($expectedObject.all_expected_files_changed -and $v30Changed.Count -eq 5 -and $expectedRecords.Count -eq 5)
$ok = ($totMismatch -eq 0 -and $totMissing -eq 0 -and $totMalformed -eq 0 -and $gitOk -and $expectedOk)
$out = [pscustomobject]@{
    captured=(Get-Date -Format o)
    overall_pass=$ok
    total_mismatches=$totMismatch
    total_missing=$totMissing
    total_malformed=$totMalformed
    v031_deliverables_manifest_entries=$lines.Count
    report_hashes=@{ evaluation=$reportHashEval; robustness=$reportHashRobust }
    expected_source_changes=$expectedObject
    v030_manifest_changed_entries=$v30Changed
    manifests=$results
    git=$gitChecks
}
$out | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $sum 'final-integrity-v031.json') -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.3.1 Final Integrity Check')
$md.Add('')
$md.Add("Captured: $($out.captured)")
$md.Add('')
$md.Add("Overall: **$(if ($ok) { 'VERIFIED' } else { 'FAILED' })** - mismatches=$totMismatch missing=$totMissing malformed=$totMalformed")
$md.Add('')
$md.Add('| Scope | Entries | Mismatches | Missing | Malformed |')
$md.Add('|---|---:|---:|---:|---:|')
foreach ($r in $results) { $md.Add("| $($r.name) | $($r.entries) | $($r.mismatches) | $($r.missing) | $($r.malformed) |") }
$md.Add('')
$md.Add('Expected V0.3.1 source changes (baseline hash differs; all other baseline entries matched): ' + (($expectedRecords | ForEach-Object { $_.file }) -join ', '))
$md.Add('')
$md.Add('| Git / deliverable check | Result |')
$md.Add('|---|---|')
$md.Add("| Branch unchanged (feature/v0.2-evidence-graph) | $($gitChecks.branch_unchanged) |")
$md.Add("| HEAD unchanged (fc97d1e32ee88b0691fb2b3da16050f8213c58a2) | $($gitChecks.head_unchanged) |")
$md.Add("| main unchanged (ce6d0ca0d593e33cbc561d96863e040db0e3f8f2) | $($gitChecks.main_unchanged) |")
$md.Add("| No staged changes | $($gitChecks.no_staged_changes) |")
$md.Add("| V0.3.1 evaluation & robustness docs present | $($gitChecks.v031_evaluation_present -and $gitChecks.v031_robustness_present) |")
$md.Add("| Baseline manifest present | $($gitChecks.baseline_manifest_present) |")
$md.Add("| No external sample binaries inside artifacts | $($gitChecks.no_external_sample_binaries_in_artifacts) |")
$md.Add('')
$md.Add('| Record | Value |')
$md.Add('|---|---|')
$md.Add("| V0.3.1 deliverables manifest entries | $($lines.Count) |")
$md.Add("| V0.3.1 evaluation report SHA-256 (record only) | $reportHashEval |")
$md.Add("| V0.3.1 robustness report SHA-256 (record only) | $reportHashRobust |")
$md | Set-Content (Join-Path $sum 'final-integrity-v031.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
if (-not $ok) { exit 2 }
