param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$sumDir = Join-Path $v25 'checksums'
New-Item -ItemType Directory -Force -Path $sumDir | Out-Null

Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;

public class ManifestVerifyResult {
    public string Manifest;
    public int Entries;
    public int Mismatches;
    public int Missing;
    public int Malformed;
}
public class ManifestVerifier {
    static string Sha256(string path) {
        using (SHA256 sha = SHA256.Create())
        using (FileStream fs = File.OpenRead(path)) {
            byte[] hash = sha.ComputeHash(fs);
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }
    }
    public static ManifestVerifyResult Verify(string manifestPath, string root, bool sizeColumn) {
        ManifestVerifyResult r = new ManifestVerifyResult();
        r.Manifest = manifestPath;
        string[] lines = File.ReadAllLines(manifestPath);
        foreach (string raw in lines) {
            string line = raw.Trim();
            if (line.Length == 0) continue;
            string[] parts = line.Split(new string[] { "  " }, StringSplitOptions.None);
            string expectedHash = parts[0].Trim().ToLowerInvariant();
            string rel;
            if (sizeColumn) {
                if (parts.Length < 3) { r.Malformed++; continue; }
                rel = parts[2].Trim();
            } else {
                if (parts.Length < 2) { r.Malformed++; continue; }
                rel = line.Substring(parts[0].Length).Trim();
            }
            r.Entries++;
            string path = rel.Replace('/', Path.DirectorySeparatorChar);
            if (!Path.IsPathRooted(path)) path = Path.Combine(root, path);
            if (!File.Exists(path)) { r.Missing++; continue; }
            string actual = Sha256(path);
            if (!string.Equals(actual, expectedHash, StringComparison.OrdinalIgnoreCase)) r.Mismatches++;
        }
        return r;
    }
}
"@

function Invoke-Verify {
    param([string]$Name, [string]$ManifestPath, [bool]$SizeColumn)
    $res = [ManifestVerifier]::Verify($ManifestPath, $Root, $SizeColumn)
    return [pscustomobject]@{ name=$Name; manifest=$ManifestPath; entries=$res.Entries; mismatches=$res.Mismatches; missing=$res.Missing; malformed=$res.Malformed }
}

$results = @()
$results += Invoke-Verify 'protected' (Join-Path $sumDir 'protected-before.sha256') $false
$results += Invoke-Verify 'seeds' (Join-Path $sumDir 'seeds-before.sha256') $false
$results += Invoke-Verify 'reports_v021_v024' (Join-Path $sumDir 'reports-before.sha256') $false
$results += Invoke-Verify 'fuzz_binaries' (Join-Path $sumDir 'fuzz-binaries-before.sha256') $true
$results += Invoke-Verify 'v023_tools_and_patches' (Join-Path $sumDir 'v023-tools-before.sha256') $false
$results += Invoke-Verify 'original_corpus_v023' (Join-Path $v25 'corpus\manifests\original-v023.sha256') $false
$results += Invoke-Verify 'extended_corpus_v024' (Join-Path $v25 'corpus\manifests\extended-v024.sha256') $false

# Directory counts for the two corpora (no unexpected extra files injected)
$origDirs = @('pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph')
$origCount = 0; $extCount = 0
foreach ($t in $origDirs) {
    $origCount += @(Get-ChildItem (Join-Path $Root "fuzz\corpus\$t") -File -ErrorAction SilentlyContinue).Count
    $extCount += @(Get-ChildItem (Join-Path $Root "artifacts\v0.2.4-fuzzing-integrity\fuzz\$t\corpus") -File -ErrorAction SilentlyContinue).Count
}

# Git state after
$gitState = New-Object System.Collections.Generic.List[string]
$gitState.Add("captured=$(Get-Date -Format o)")
$gitState.Add("cwd=$Root")
$branch = (& git -C $Root rev-parse --abbrev-ref HEAD).Trim()
$head = (& git -C $Root rev-parse HEAD).Trim()
$mainHash = (& git -C $Root rev-parse main).Trim()
$gitState.Add("branch=$branch")
$gitState.Add("head=$head")
$gitState.Add("main=$mainHash")
$gitState.Add('--- git status --short ---')
$gitState.AddRange([string[]](& git -C $Root status --short))
$gitState.Add('--- git diff --stat ---')
$gitState.AddRange([string[]](& git -C $Root diff --stat))
$gitState | Set-Content (Join-Path $sumDir 'git-state-after.txt') -Encoding UTF8

$before = Get-Content (Join-Path $sumDir 'git-state-before.txt')
$beforeBranch = ($before | Where-Object { $_ -like 'branch=*' } | Select-Object -First 1)
$beforeHead = ($before | Where-Object { $_ -like 'head=*' } | Select-Object -First 1)
$beforeMain = ($before | Where-Object { $_ -like 'main=*' } | Select-Object -First 1)
$beforeDiffIdx = [Array]::IndexOf($before, '--- git diff --stat ---')
$afterDiffIdx = $gitState.IndexOf('--- git diff --stat ---')
$beforeDiff = if ($beforeDiffIdx -ge 0) { ($before[($beforeDiffIdx+1)..($before.Length-1)]) -join "`n" } else { '' }
$afterDiff = if ($afterDiffIdx -ge 0) { ($gitState[($afterDiffIdx+1)..($gitState.Count-1)]) -join "`n" } else { '' }
$gitChecks = [pscustomobject]@{
    branch_unchanged = ($branch -eq 'feature/v0.2-evidence-graph' -and $beforeBranch -eq 'branch=feature/v0.2-evidence-graph')
    head_unchanged = ($head -eq 'fc97d1e32ee88b0691fb2b3da16050f8213c58a2' -and $beforeHead -eq "head=$head")
    main_unchanged = ($mainHash -eq 'ce6d0ca0d593e33cbc561d96863e040db0e3f8f2' -and $beforeMain -eq "main=$mainHash")
    tracked_diff_stat_unchanged = ($beforeDiff.Trim() -eq $afterDiff.Trim())
    new_report_present = (Test-Path (Join-Path $Root 'docs\V0.2.5_INDEPENDENT_COVERAGE_AND_DEEP_FUZZING.md'))
    original_corpus_disk_files = $origCount
    extended_corpus_disk_files = $extCount
    original_corpus_manifest_entries = ($results | Where-Object { $_.name -eq 'original_corpus_v023' }).entries
    extended_corpus_manifest_entries = ($results | Where-Object { $_.name -eq 'extended_corpus_v024' }).entries
}

$totalMismatch = ($results | Measure-Object mismatches -Sum).Sum
$totalMissing = ($results | Measure-Object missing -Sum).Sum
$totalMalformed = ($results | Measure-Object malformed -Sum).Sum
$ok = ($totalMismatch -eq 0 -and $totalMissing -eq 0 -and $totalMalformed -eq 0 -and $gitChecks.branch_unchanged -and $gitChecks.head_unchanged -and $gitChecks.main_unchanged -and $gitChecks.tracked_diff_stat_unchanged -and $origCount -eq $gitChecks.original_corpus_manifest_entries -and $extCount -eq $gitChecks.extended_corpus_manifest_entries)
$out = [pscustomobject]@{ captured=(Get-Date -Format o); overall_pass=$ok; total_mismatches=$totalMismatch; total_missing=$totalMissing; total_malformed=$totalMalformed; manifests=$results; git=$gitChecks }
$out | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $sumDir 'final-integrity-check.json') -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.5 Final Integrity Check')
$md.Add('')
$md.Add("Captured: $($out.captured)")
$md.Add('')
$md.Add("Overall: **$(if ($ok) { 'VERIFIED' } else { 'FAILED' })** - mismatches=$totalMismatch missing=$totalMissing malformed=$totalMalformed")
$md.Add('')
$md.Add('| Scope | Manifest | Entries | Mismatches | Missing | Malformed |')
$md.Add('|---|---|---:|---:|---:|---:|')
foreach ($r in $results) {
    $md.Add("| $($r.name) | $($r.manifest.Substring($Root.Length).TrimStart('\')) | $($r.entries) | $($r.mismatches) | $($r.missing) | $($r.malformed) |")
}
$md.Add('')
$md.Add('| Git / staging check | Result |')
$md.Add('|---|---|')
$md.Add("| Branch unchanged (feature/v0.2-evidence-graph) | $($gitChecks.branch_unchanged) |")
$md.Add("| HEAD unchanged (fc97d1e32ee88b0691fb2b3da16050f8213c58a2) | $($gitChecks.head_unchanged) |")
$md.Add("| main unchanged (ce6d0ca0d593e33cbc561d96863e040db0e3f8f2) | $($gitChecks.main_unchanged) |")
$md.Add("| Tracked diff --stat unchanged from pre-state | $($gitChecks.tracked_diff_stat_unchanged) |")
$md.Add("| New V0.2.5 report present | $($gitChecks.new_report_present) |")
$md.Add("| Original corpus disk files ($origCount) == manifest entries ($($gitChecks.original_corpus_manifest_entries)) | $($origCount -eq $gitChecks.original_corpus_manifest_entries) |")
$md.Add("| Extended corpus disk files ($extCount) == manifest entries ($($gitChecks.extended_corpus_manifest_entries)) | $($extCount -eq $gitChecks.extended_corpus_manifest_entries) |")
$md.Add('')
$md.Add('Pre-state artifacts: `git-state-before.txt`, `protected-before.sha256`, `seeds-before.sha256`, `reports-before.sha256`, `fuzz-binaries-before.sha256`, `v023-tools-before.sha256`, and the original/extended corpus manifests under `corpus/manifests/`.')
$md | Set-Content (Join-Path $sumDir 'final-integrity-check.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
if (-not $ok) { Write-Output 'INTEGRITY_CHECK_FAILED'; exit 2 }
