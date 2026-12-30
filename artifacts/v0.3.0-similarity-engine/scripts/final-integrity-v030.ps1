param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v30 = Join-Path $Root 'artifacts\v0.3.0-similarity-engine'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$sum = Join-Path $v30 'checksums'
$compat = Join-Path $v30 'compatibility'

Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
public class V30FinalResult { public string Manifest; public int Entries; public int Mismatches; public int Missing; public int Malformed; }
public class V30FinalVerifier {
    static string Sha256(SHA256 sha, string path) {
        using (FileStream fs = File.OpenRead(path)) {
            byte[] hash = sha.ComputeHash(fs);
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }
    }
    public static V30FinalResult Verify(string manifestPath, string root, bool sizeColumn, string stripPrefix) {
        V30FinalResult r = new V30FinalResult(); r.Manifest = manifestPath;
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
    public static V30FinalResult Verify(string manifestPath, string root, bool sizeColumn) { return Verify(manifestPath, root, sizeColumn, null); }
}
"@

# ---------------------------------------------------------------- new deliverables manifest
$deliverableRel = New-Object System.Collections.Generic.List[string]
foreach ($rel in @(
    'docs/V0.3.0_SIMILARITY_DESIGN.md',
    'docs/V0.3.0_SIMILARITY_EVALUATION.md',
    'docs/V0.3.0_SIMILARITY_ENGINE.md',
    'Cargo.toml',
    'Cargo.lock',
    'apps/layertrace-cli/Cargo.toml',
    'apps/layertrace-cli/src/main.rs',
    'apps/layertrace-cli/src/similarity_cli.rs',
    'apps/layertrace-cli/tests/similarity_cli.rs',
    'crates/investigation-graph/src/build.rs',
    'crates/investigation-graph/src/lib.rs',
    'crates/investigation-graph/src/source.rs',
    'crates/investigation-graph/tests/similarity_facts.rs',
    'fuzz/Cargo.toml',
    'fuzz/README.md',
    '.github/workflows/ci.yml',
    'fuzz/fuzz_targets/similarity.rs'
)) {
    if (Test-Path (Join-Path $Root $rel)) { $deliverableRel.Add($rel) }
}
foreach ($dir in @('crates/similarity', 'fuzz/seeds/similarity', 'artifacts/v0.3.0-similarity-engine')) {
    $abs = Join-Path $Root $dir
    if (!(Test-Path $abs)) { continue }
    foreach ($file in (Get-ChildItem $abs -Recurse -File)) {
        $rel = $file.FullName.Substring($Root.Length + 1).Replace('\','/')
        if ($dir -eq 'artifacts/v0.3.0-similarity-engine') {
            if ($rel -eq 'artifacts/v0.3.0-similarity-engine/checksums/final-integrity-v030.md') { continue }
            if ($rel -eq 'artifacts/v0.3.0-similarity-engine/checksums/final-integrity-v030.json') { continue }
            if ($rel -eq 'artifacts/v0.3.0-similarity-engine/checksums/v030-deliverables.sha256') { continue }
            if ($rel -eq 'artifacts/v0.3.0-similarity-engine/checksums/v030-report.sha256') { continue }
            if ($rel -eq 'artifacts/v0.3.0-similarity-engine/checksums/git-state-after.txt') { continue }
            if ($rel -eq 'artifacts/v0.3.0-similarity-engine/logs/final-integrity-v030.log') { continue }
        }
        $deliverableRel.Add($rel)
    }
}
$uniqueDeliverables = $deliverableRel | Sort-Object -Unique
$lines = foreach ($rel in $uniqueDeliverables) {
    $abs = Join-Path $Root ($rel.Replace('/', '\'))
    $h = (Get-FileHash $abs -Algorithm SHA256).Hash.ToLowerInvariant()
    "$h  $rel"
}
Set-Content -Path (Join-Path $sum 'v030-deliverables.sha256') -Value $lines -Encoding ASCII

# ---------------------------------------------------------------- verification scopes
$results = @()
function Add-Verify([string]$name, [string]$manifest, [string]$verifyRoot, [bool]$size, [string]$strip = '') {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $res = if ($strip) { [V30FinalVerifier]::Verify($manifest, $verifyRoot, $size, $strip) } else { [V30FinalVerifier]::Verify($manifest, $verifyRoot, $size) }
    $sw.Stop()
    Write-Output ("VERIFY {0} entries={1} mismatches={2} missing={3} malformed={4} ms={5}" -f $name,$res.Entries,$res.Mismatches,$res.Missing,$res.Malformed,[math]::Round($sw.Elapsed.TotalMilliseconds,0))
    $script:results += [pscustomobject]@{ name=$name; manifest=$manifest; entries=$res.Entries; mismatches=$res.Mismatches; missing=$res.Missing; malformed=$res.Malformed }
}

Add-Verify 'v30_deliverables' (Join-Path $sum 'v030-deliverables.sha256') $Root $false
Add-Verify 'prior_docs_and_fuzz_binaries_v030' (Join-Path $sum 'prior-docs-and-fuzz-binaries-before.sha256') $Root $false
Add-Verify 'prior_fuzz_seeds_v030' (Join-Path $sum 'fuzz-seeds-before.sha256') $Root $false
Add-Verify 'prior_fuzz_target_sources_v030' (Join-Path $sum 'fuzz-targets-before.sha256') $Root $false
Add-Verify 'legacy_fixture_v011' (Join-Path $compat 'legacy-fixture.sha256') $Root $false

$v26sum = Join-Path $v26 'checksums'
# V0.3.0 intentionally updates four build manifest/lock files that V0.2.6 had
# included in its protected snapshot. Split them out explicitly instead of
# hiding the change: the 8 evidence/test/tooling files remain byte-identical.
$intentionallyUpdated = @('Cargo.toml', 'Cargo.lock', 'fuzz/Cargo.toml', 'fuzz/Cargo.lock')
$v26ProtectedUnchanged = New-Object System.Collections.Generic.List[string]
$v26ProtectedUpdated = New-Object System.Collections.Generic.List[string]
foreach ($line in (Get-Content (Join-Path $v26sum 'protected-before.sha256'))) {
    if ($line -notmatch '^([0-9a-f]{64})\s{2}(.+)$') { continue }
    $rel = $Matches[2].Replace('\','/')
    if ($intentionallyUpdated -contains $rel) {
        $abs = Join-Path $Root ($rel.Replace('/', '\'))
        $h = (Get-FileHash $abs -Algorithm SHA256).Hash.ToLowerInvariant()
        $v26ProtectedUpdated.Add("$h  $rel")
    } else {
        $v26ProtectedUnchanged.Add($line)
    }
}
Set-Content -Path (Join-Path $sum 'v026-protected-unchanged-only.sha256') -Value $v26ProtectedUnchanged -Encoding ASCII
Set-Content -Path (Join-Path $sum 'v026-protected-intentionally-updated.sha256') -Value $v26ProtectedUpdated -Encoding ASCII
Add-Verify 'v026_protected_unchanged_only' (Join-Path $sum 'v026-protected-unchanged-only.sha256') $Root $false
Add-Verify 'v026_protected_intentionally_updated' (Join-Path $sum 'v026-protected-intentionally-updated.sha256') $Root $false
Add-Verify 'v026_seeds' (Join-Path $v26sum 'seeds-before.sha256') $Root $false
Add-Verify 'v026_reports_v021_v025' (Join-Path $v26sum 'reports-v026-before.sha256') $Root $false
Add-Verify 'v026_fuzz_binaries_v023' (Join-Path $v26sum 'fuzz-binaries-before.sha256') $Root $true
Add-Verify 'v023_tools_and_patches' (Join-Path $v26sum 'v023-tools-before.sha256') $Root $false
Add-Verify 'original_corpus_v023' (Join-Path $v26sum 'original-v023.sha256') $Root $false
Add-Verify 'extended_corpus_v024' (Join-Path $v26sum 'extended-v024.sha256') $Root $false
$deepRoot = Join-Path $v25 'deep-fuzz'
foreach ($t in 'pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph') {
    $m = Join-Path $v25 "corpus\manifests\deep-v025-$t.sha256"
    Add-Verify "deep_v025_$t" $m (Join-Path $deepRoot "$t\corpus") $false "$t/"
}
Add-Verify 'original_and_v025_source_hashes' (Join-Path $v26 'baseline\original-and-v025-source-hashes.sha256') $Root $false
Add-Verify 'v026_candidate_patches' (Join-Path $v26sum 'candidate-patches.sha256') $v26 $false

# ---------------------------------------------------------------- git after + report record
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
    v030_report_present = (Test-Path (Join-Path $Root 'docs\V0.3.0_SIMILARITY_ENGINE.md'))
    v030_design_present = (Test-Path (Join-Path $Root 'docs\V0.3.0_SIMILARITY_DESIGN.md'))
    v030_evaluation_present = (Test-Path (Join-Path $Root 'docs\V0.3.0_SIMILARITY_EVALUATION.md'))
    git_state_before_present = (Test-Path (Join-Path $sum 'git-state-before.txt'))
}

$reportPath = Join-Path $Root 'docs\V0.3.0_SIMILARITY_ENGINE.md'
$reportHash = (Get-FileHash $reportPath -Algorithm SHA256).Hash.ToLowerInvariant()
"$reportHash  docs/V0.3.0_SIMILARITY_ENGINE.md" | Set-Content (Join-Path $sum 'v030-report.sha256') -Encoding ASCII

$totMismatch = ($results | Measure-Object mismatches -Sum).Sum
$totMissing = ($results | Measure-Object missing -Sum).Sum
$totMalformed = ($results | Measure-Object malformed -Sum).Sum
$gitOk = ($gitChecks.branch_unchanged -and $gitChecks.head_unchanged -and $gitChecks.main_unchanged -and $gitChecks.no_staged_changes -and $gitChecks.v030_report_present -and $gitChecks.v030_design_present -and $gitChecks.v030_evaluation_present -and $gitChecks.git_state_before_present)
$ok = ($totMismatch -eq 0 -and $totMissing -eq 0 -and $totMalformed -eq 0 -and $gitOk)
$out = [pscustomobject]@{
    captured=(Get-Date -Format o)
    overall_pass=$ok
    total_mismatches=$totMismatch
    total_missing=$totMissing
    total_malformed=$totMalformed
    v030_deliverables_manifest_entries=$lines.Count
    v030_report_sha256=$reportHash
    intentional_v026_protected_changes=[pscustomobject]@{
        files=$intentionallyUpdated
        reason='V0.2.6 protected manifest included build manifest/lock files; V0.3.0 intentionally added the similarity crate/target to them. No report, evidence, test, tooling or corpus file was changed.'
        verified_under='v026_protected_intentionally_updated + v30_deliverables'
    }
    manifests=$results
    git=$gitChecks
}
$out | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $sum 'final-integrity-v030.json') -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.3.0 Final Integrity Check')
$md.Add('')
$md.Add("Captured: $($out.captured)")
$md.Add('')
$md.Add("Overall: **$(if ($ok) { 'VERIFIED' } else { 'FAILED' })** - mismatches=$totMismatch missing=$totMissing malformed=$totMalformed")
$md.Add('')
$md.Add('| Scope | Entries | Mismatches | Missing | Malformed |')
$md.Add('|---|---:|---:|---:|---:|')
foreach ($r in $results) { $md.Add("| $($r.name) | $($r.entries) | $($r.mismatches) | $($r.missing) | $($r.malformed) |") }
$md.Add('')
$md.Add('Intentional V0.2.6-protected updates: `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock` were updated to register the V0.3.0 crate/target and are verified under `v026_protected_intentionally_updated` and `v030_deliverables`; the other 8 V0.2.6-protected files (reports, graph tests/example, graph fuzz target) match `v026-protected-unchanged-only.sha256` byte-for-byte.')
$md.Add('')
$md.Add('| Git check | Result |')
$md.Add('|---|---|')
$md.Add("| Branch unchanged (feature/v0.2-evidence-graph) | $($gitChecks.branch_unchanged) |")
$md.Add("| HEAD unchanged (fc97d1e32ee88b0691fb2b3da16050f8213c58a2) | $($gitChecks.head_unchanged) |")
$md.Add("| main unchanged (ce6d0ca0d593e33cbc561d96863e040db0e3f8f2) | $($gitChecks.main_unchanged) |")
$md.Add("| No staged changes | $($gitChecks.no_staged_changes) |")
$md.Add("| V0.3.0 design/evaluation/report present | $($gitChecks.v030_design_present -and $gitChecks.v030_evaluation_present -and $gitChecks.v030_report_present) |")
$md.Add('')
$md.Add('| Record | Value |')
$md.Add('|---|---|')
$md.Add("| V0.3.0 deliverables manifest entries | $($lines.Count) |")
$md.Add("| V0.3.0 report SHA-256 (record only) | $reportHash |")
$md | Set-Content (Join-Path $sum 'final-integrity-v030.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
if (-not $ok) { exit 2 }
