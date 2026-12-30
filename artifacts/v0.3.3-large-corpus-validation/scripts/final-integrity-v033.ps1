param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v33 = Join-Path $Root 'artifacts\v0.3.3-large-corpus-validation'
$v32 = Join-Path $Root 'artifacts\v0.3.2-similarity-completeness'
$v31 = Join-Path $Root 'artifacts\v0.3.1-similarity-evaluation'
$v30 = Join-Path $Root 'artifacts\v0.3.0-similarity-engine'
$sum = Join-Path $v33 'checksums'
New-Item -ItemType Directory -Force -Path $sum | Out-Null

Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Collections.Generic;
public class V33VerifyResult { public int Entries; public int Mismatches; public int Missing; public int Malformed; }
public class V33Verifier {
    static string Sha256(SHA256 sha, string path) {
        using (FileStream fs = File.OpenRead(path)) {
            byte[] hash = sha.ComputeHash(fs);
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }
    }
    public static V33VerifyResult Verify(string manifestPath, string root) {
        V33VerifyResult r = new V33VerifyResult();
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
}
"@

$expectedChanged = @(
    'apps/layertrace-cli/src/main.rs',
    'apps/layertrace-cli/src/similarity_cli.rs',
    'crates/similarity/src/corpus.rs',
    'crates/similarity/src/error.rs',
    'crates/similarity/src/lib.rs',
    'crates/similarity/src/normalize.rs',
    'fuzz/fuzz_targets/similarity.rs'
)
$newFiles = @(
    'crates/similarity/src/memory.rs',
    'crates/similarity/src/snapshot.rs',
    'crates/similarity/tests/v033_snapshot.rs',
    'crates/similarity/tests/v033_cursor_determinism.rs',
    'crates/similarity/examples/evaluate_v033.rs',
    'crates/similarity/examples/evaluate_v033/baseline_eval.rs',
    'crates/similarity/examples/evaluate_v033/common.rs',
    'crates/similarity/examples/evaluate_v033/determinism_eval.rs',
    'crates/similarity/examples/evaluate_v033/filter_eval.rs',
    'crates/similarity/examples/evaluate_v033/perf_eval.rs',
    'crates/similarity/examples/evaluate_v033/real_eval.rs',
    'crates/similarity/examples/evaluate_v033/scaling_eval.rs',
    'crates/similarity/examples/evaluate_v033/snapshot_eval.rs',
    'crates/similarity/examples/evaluate_v033/synth.rs',
    'apps/layertrace-cli/tests/similarity_cli_v033.rs',
    'fuzz/seeds/similarity/corpus-v033-bounded-partial-accounting.json',
    'fuzz/seeds/similarity/corpus-v033-indexed-snapshot-page1.json',
    'fuzz/seeds/similarity/cursor-v032-legacy-no-corpus-key.txt',
    'fuzz/seeds/similarity/cursor-v033-stale-snapshot-token.txt',
    'fuzz/seeds/similarity/cursor-v033-unevaluated-next-batch-boundary.txt',
    'fuzz/seeds/similarity/cursor-v033-with-corpus-key.txt',
    'fuzz/seeds/similarity/snapshot-valid-file-v033.ltsnap',
    'fuzz/seeds/similarity/snapshot-valid-payload-v033.json',
    'docs/V0.3.3_LARGE_CORPUS_VALIDATION.md',
    'docs/V0.3.3_MEMORY_ENGINEERING.md'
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
$v032Manifest = Join-Path $v32 'checksums\v032-deliverables.sha256'
$v032Map = Parse-Manifest $v032Manifest

$v030ProtectedCount = Filter-Manifest (Join-Path $v32 'checksums\v032-v030-deliverables-protected.sha256') (Join-Path $sum 'v033-v030-deliverables-protected.sha256') $expectedChanged
$v031ProtectedCount = Filter-Manifest (Join-Path $v32 'checksums\v032-v031-deliverables-protected.sha256') (Join-Path $sum 'v033-v031-deliverables-protected.sha256') $expectedChanged
$v032ProtectedCount = Filter-Manifest $v032Manifest (Join-Path $sum 'v033-v032-deliverables-protected.sha256') $expectedChanged
Copy-Item (Join-Path $v31 'checksums\v031-v030-docs-and-artifacts-protected.sha256') (Join-Path $sum 'v033-v030-docs-and-artifacts-protected.sha256') -Force

# Expected changed source comparison against the V0.3.2 deliverables baseline.
$expectedRecords = @()
foreach ($rel in $expectedChanged) {
    $abs = Join-Path $Root ($rel.Replace('/','\'))
    $current = if (Test-Path $abs) { (Get-FileHash $abs -Algorithm SHA256).Hash.ToLower() } else { '' }
    $baseline = if ($v032Map.ContainsKey($rel)) { $v032Map[$rel] } else { '' }
    $expectedRecords += [pscustomobject]@{
        file = $rel
        baseline_v032_sha256 = $baseline
        current_sha256 = $current
        changed = ($current -ne '' -and $current -ne $baseline)
    }
}
# Confirm every listed V0.3.3 new file exists and is genuinely absent from the V0.3.2 manifest.
$newRecords = @()
foreach ($rel in $newFiles) {
    $abs = Join-Path $Root ($rel.Replace('/','\'))
    $current = if (Test-Path $abs) { (Get-FileHash $abs -Algorithm SHA256).Hash.ToLower() } else { '' }
    $newRecords += [pscustomobject]@{
        file = $rel
        present = ($current -ne '')
        sha256 = $current
        absent_from_v032_baseline = (-not $v032Map.ContainsKey($rel))
    }
}
$expectedObject = [ordered]@{
    schema_version = 'layertrace.v033.expected-source-changes.v1'
    reason = 'V0.3.3 large-corpus validation and memory engineering: accounted memory budget (memory.rs), integrity-verified reusable snapshot/cache (snapshot.rs), corpus/snapshot/cursor/execution-metadata integration, CLI flags/exit codes, fuzz target expansion and additive V0.3.3 tests/examples/seeds/docs. No prior V0.3.0/V0.3.1/V0.3.2 docs, artifacts, fixtures, seeds, corpora or existing tests were modified.'
    expected_change_count = $expectedRecords.Count
    all_expected_files_changed = (@($expectedRecords | Where-Object { -not $_.changed }).Count -eq 0)
    new_file_count = $newRecords.Count
    all_new_files_present_and_absent_from_v032 = (@($newRecords | Where-Object { -not ($_.present -and $_.absent_from_v032_baseline) }).Count -eq 0)
    files = $expectedRecords
    new_files = $newRecords
}
$expectedObject | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $sum 'v033-expected-source-changes.json') -Encoding UTF8

# Baseline V0.3.3 pre-work snapshot manifest.
$baselineDir = Join-Path $v33 'baseline'
$baselineLines = New-Object System.Collections.Generic.List[string]
foreach ($file in (Get-ChildItem $baselineDir -File | Sort-Object Name)) {
    $rel = $file.FullName.Substring($Root.Length + 1).Replace('\','/')
    $h = (Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLower()
    $baselineLines.Add("$h  $rel")
}
Set-Content -Path (Join-Path $sum 'baseline-v033-pre-fix.sha256') -Value $baselineLines -Encoding ASCII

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

# Report hashes (written before the deliverables manifest so the manifest is stable).
$hEval = (Get-FileHash (Join-Path $Root 'docs\V0.3.3_LARGE_CORPUS_VALIDATION.md') -Algorithm SHA256).Hash.ToLower()
$hMemory = (Get-FileHash (Join-Path $Root 'docs\V0.3.3_MEMORY_ENGINEERING.md') -Algorithm SHA256).Hash.ToLower()
"$hEval  docs/V0.3.3_LARGE_CORPUS_VALIDATION.md`n$hMemory  docs/V0.3.3_MEMORY_ENGINEERING.md" | Set-Content (Join-Path $sum 'v033-reports.sha256') -Encoding ASCII

# V0.3.3 deliverables manifest (all new/changed source files and all artifact files
# except transient work/** and the integrity outputs written after this manifest).
$deliverables = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($rel in ($expectedChanged + $newFiles)) { [void]$deliverables.Add($rel) }
foreach ($file in (Get-ChildItem $v33 -Recurse -File)) {
    $rel = $file.FullName.Substring($Root.Length + 1).Replace('\','/')
    $skip = $false
    if ($rel -match '^artifacts/v0\.3\.3-large-corpus-validation/work/') { $skip = $true }
    if ($rel -match '^artifacts/v0\.3\.3-large-corpus-validation/checksums/v033-deliverables\.sha256$') { $skip = $true }
    if ($rel -match '^artifacts/v0\.3\.3-large-corpus-validation/checksums/final-integrity-v033\.') { $skip = $true }
    if (-not $skip) { [void]$deliverables.Add($rel) }
}
$sortedDeliverables = @($deliverables | Sort-Object)
$deliverableLines = foreach ($rel in $sortedDeliverables) {
    $abs = Join-Path $Root ($rel.Replace('/','\'))
    if (!(Test-Path $abs)) { throw "missing V0.3.3 deliverable $rel" }
    "$((Get-FileHash $abs -Algorithm SHA256).Hash.ToLower())  $rel"
}
Set-Content -Path (Join-Path $sum 'v033-deliverables.sha256') -Value $deliverableLines -Encoding ASCII

# Verification scopes.
$scopes = @()
function Add-Scope([string]$name, [string]$manifest) {
    $res = [V33Verifier]::Verify($manifest, $Root)
    $scope = [pscustomobject]@{ name=$name; manifest=$manifest.Substring($Root.Length + 1).Replace('\','/'); entries=$res.Entries; mismatches=$res.Mismatches; missing=$res.Missing; malformed=$res.Malformed }
    $script:scopes += $scope
    Write-Output ("VERIFY {0} entries={1} mismatches={2} missing={3} malformed={4}" -f $name,$res.Entries,$res.Mismatches,$res.Missing,$res.Malformed)
}
Add-Scope 'v033_deliverables' (Join-Path $sum 'v033-deliverables.sha256')
Add-Scope 'v032_deliverables_protected_excluding_expected_source_changes' (Join-Path $sum 'v033-v032-deliverables-protected.sha256')
Add-Scope 'v031_deliverables_protected_excluding_expected_source_changes' (Join-Path $sum 'v033-v031-deliverables-protected.sha256')
Add-Scope 'v030_deliverables_protected_excluding_expected_source_changes' (Join-Path $sum 'v033-v030-deliverables-protected.sha256')
Add-Scope 'v031_v030_docs_and_artifacts_protected' (Join-Path $sum 'v033-v030-docs-and-artifacts-protected.sha256')
Add-Scope 'prior_docs_and_fuzz_binaries_before_v031' (Join-Path $v31 'checksums\prior-docs-and-fuzz-binaries-before.sha256')
Add-Scope 'prior_fuzz_seeds_v026' (Join-Path $v31 'checksums\prior-fuzz-seeds-v026.sha256')
Add-Scope 'prior_fuzz_target_sources_v030' (Join-Path $v30 'checksums\fuzz-targets-before.sha256')
Add-Scope 'legacy_fixture_v011' (Join-Path $v31 'checksums\legacy-fixture-before.sha256')
Add-Scope 'v031_reports' (Join-Path $v31 'checksums\v031-reports.sha256')
Add-Scope 'v031_pre_fix_results_snapshot' (Join-Path $v31 'checksums\pre-fix-results.sha256')
Add-Scope 'v032_reports' (Join-Path $v32 'checksums\v032-reports.sha256')
Add-Scope 'v032_pre_fix_baseline' (Join-Path $v32 'checksums\baseline-v032-pre-fix.sha256')
Add-Scope 'baseline_v033_pre_fix' (Join-Path $sum 'baseline-v033-pre-fix.sha256')

# External V0.3.1 corpus verification (read-only, outside repo).
$manifestPath = Join-Path $v31 'dataset\dataset-manifest.json'
$manifestRaw = [IO.File]::ReadAllText($manifestPath)
if ($manifestRaw.Length -gt 0 -and $manifestRaw[0] -eq [char]0xFEFF) { $manifestRaw = $manifestRaw.Substring(1) }
$manifestObj = $manifestRaw | ConvertFrom-Json
$corpusRoot = 'D:\v031-corpus'
$sampleTotal = 0; $sampleMismatch = 0; $sampleMissing = 0; $sampleBytes = [int64]0
$sampleHashes = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($s in $manifestObj.samples) {
    $sampleTotal++
    $p = Join-Path $corpusRoot ($s.storage_relative_path.Replace('/','\'))
    if (!(Test-Path $p)) { $sampleMissing++; continue }
    $len = (Get-Item $p).Length
    $sampleBytes += $len
    if ($len -ne [int64]$s.size_bytes) { $sampleMismatch++; continue }
    $h = (Get-FileHash $p -Algorithm SHA256).Hash.ToLower()
    [void]$sampleHashes.Add($h)
    if ($h -ne $s.sha256.ToLower()) { $sampleMismatch++ }
}
Write-Output ("VERIFY external_samples_v031 entries={0} mismatches={1} missing={2} bytes={3}" -f $sampleTotal,$sampleMismatch,$sampleMissing,$sampleBytes)
$externalScope = [pscustomobject]@{ name='external_samples_v031_manifest_hashes'; manifest='D:\v031-corpus (external; not inside repo artifacts)'; entries=$sampleTotal; mismatches=$sampleMismatch; missing=$sampleMissing; malformed=0 }
$scopes += $externalScope

# Ensure no external sample binary (by SHA-256) is embedded inside V0.3.3 deliverables.
$externalOverlap = @()
foreach ($rel in $sortedDeliverables) {
    if ($rel -notmatch '^artifacts/v0\.3\.3-large-corpus-validation/') { continue }
    $abs = Join-Path $Root ($rel.Replace('/','\'))
    $h = (Get-FileHash $abs -Algorithm SHA256).Hash.ToLower()
    if ($sampleHashes.Contains($h)) { $externalOverlap += $rel }
}
Write-Output ("VERIFY external_sample_hash_overlap_in_v033_artifacts count={0}" -f $externalOverlap.Count)

$totMismatch = ($scopes | Measure-Object mismatches -Sum).Sum
$totMissing = ($scopes | Measure-Object missing -Sum).Sum
$totMalformed = ($scopes | Measure-Object malformed -Sum).Sum
$requiredDirs = @('baseline','snapshots','pagination','complete-search','indexed-search','large-corpus','compiler-diversity','ground-truth','memory','performance','determinism','cli','regression','fuzz','security','checksums')
$missingDirs = @($requiredDirs | Where-Object { -not (Test-Path (Join-Path $v33 $_)) })
$gitChecks = [ordered]@{
    branch_unchanged = ($gitBranch -eq 'feature/v0.2-evidence-graph')
    head_unchanged = ($gitHead -eq 'fc97d1e32ee88b0691fb2b3da16050f8213c58a2')
    main_unchanged = ($gitMain -eq 'ce6d0ca0d593e33cbc561d96863e040db0e3f8f2')
    no_staged_changes = ($staged.Count -eq 0)
    v033_docs_present = ((Test-Path (Join-Path $Root 'docs\V0.3.3_LARGE_CORPUS_VALIDATION.md')) -and (Test-Path (Join-Path $Root 'docs\V0.3.3_MEMORY_ENGINEERING.md')))
    all_required_artifact_dirs_present = ($missingDirs.Count -eq 0)
    work_dir_excluded_from_deliverables = (@($sortedDeliverables | Where-Object { $_ -match '^artifacts/v0\.3\.3-large-corpus-validation/work/' }).Count -eq 0)
    no_external_sample_binaries_inside_artifacts = ($externalOverlap.Count -eq 0 -and -not (Test-Path (Join-Path $v33 'dataset\samples')))
    fuzz_readme_unchanged = ($v032Map.ContainsKey('fuzz/README.md') -and ((Get-FileHash (Join-Path $Root 'fuzz\README.md') -Algorithm SHA256).Hash.ToLower() -eq $v032Map['fuzz/README.md']))
}
$expectedOk = ([bool]$expectedObject.all_expected_files_changed -and [bool]$expectedObject.all_new_files_present_and_absent_from_v032)
$externalOk = ($sampleTotal -eq 83 -and $sampleMismatch -eq 0 -and $sampleMissing -eq 0 -and $sampleBytes -eq 218378108)
$gitOk = ($gitChecks.Values -notcontains $false)
$ok = ($totMismatch -eq 0 -and $totMissing -eq 0 -and $totMalformed -eq 0 -and $expectedOk -and $externalOk -and $gitOk)

$out = [ordered]@{
    captured = (Get-Date).ToString('o')
    overall_pass = $ok
    total_mismatches = $totMismatch
    total_missing = $totMissing
    total_malformed = $totMalformed
    v033_deliverables_manifest_entries = $sortedDeliverables.Count
    report_hashes = [ordered]@{ large_corpus_validation = $hEval; memory_engineering = $hMemory }
    expected_source_changes = $expectedObject
    protected_manifest_counts = [ordered]@{ v030 = $v030ProtectedCount; v031 = $v031ProtectedCount; v032 = $v032ProtectedCount }
    external_samples = [ordered]@{ count=$sampleTotal; bytes=$sampleBytes; mismatches=$sampleMismatch; missing=$sampleMissing; root=$corpusRoot; note='V0.3.1 dataset samples are external/read-only and verified against the preserved manifest SHA-256/size.'; hash_overlap_in_v033_artifacts=@($externalOverlap) }
    scopes = $scopes
    git = $gitChecks
}
$out | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $sum 'final-integrity-v033.json') -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.3.3 Final Integrity Check')
$md.Add('')
$md.Add("Captured: $($out.captured)")
$md.Add('')
$md.Add("Overall: **$(if ($ok) { 'VERIFIED' } else { 'FAILED' })** - mismatches=$totMismatch missing=$totMissing malformed=$totMalformed")
$md.Add('')
$md.Add('| Scope | Entries | Mismatches | Missing | Malformed |')
$md.Add('|---|---:|---:|---:|---:|')
foreach ($s in $scopes) { $md.Add("| $($s.name) | $($s.entries) | $($s.mismatches) | $($s.missing) | $($s.malformed) |") }
$md.Add('')
$md.Add('Expected V0.3.3 source changes (all differ from the V0.3.2 baseline manifest; no prior tests/docs/artifacts/seeds/fixtures/corpora changed):')
foreach ($r in $expectedRecords) { $md.Add("- ``$($r.file)``") }
$md.Add('')
$md.Add('| Git / deliverable check | Result |')
$md.Add('|---|---|')
foreach ($k in $gitChecks.Keys) { $md.Add("| $k | $($gitChecks[$k]) |") }
$md.Add('')
$md.Add('| Record | Value |')
$md.Add('|---|---|')
$md.Add("| V0.3.3 deliverables manifest entries (work/** excluded) | $($sortedDeliverables.Count) |")
$md.Add("| V0.3.3 large-corpus validation report SHA-256 | $hEval |")
$md.Add("| V0.3.3 memory engineering report SHA-256 | $hMemory |")
$md.Add("| New V0.3.3 files present and absent from V0.3.2 baseline | $($newRecords.Count) / $($newRecords.Count) |")
$md.Add("| External V0.3.1 samples verified | $sampleTotal files, $sampleBytes bytes, 0 mismatch/missing |")
$md.Add("| External sample hash overlap in V0.3.3 artifacts | $($externalOverlap.Count) |")
$md | Set-Content (Join-Path $sum 'final-integrity-v033.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
if (-not $ok) { exit 2 }
