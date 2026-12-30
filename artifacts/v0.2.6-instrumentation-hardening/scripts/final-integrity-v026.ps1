param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$sum = Join-Path $v26 'checksums'

Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
public class V26FinalResult { public string Manifest; public int Entries; public int Mismatches; public int Missing; public int Malformed; }
public class V26FinalVerifier {
    static string Sha256(SHA256 sha, string path) {
        using (FileStream fs = File.OpenRead(path)) {
            byte[] hash = sha.ComputeHash(fs);
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }
    }
    public static V26FinalResult Verify(string manifestPath, string root, bool sizeColumn, string stripPrefix) {
        V26FinalResult r = new V26FinalResult(); r.Manifest = manifestPath;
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
    public static V26FinalResult Verify(string manifestPath, string root, bool sizeColumn) { return Verify(manifestPath, root, sizeColumn, null); }
}
"@

$results = @()
function Add-Verify([string]$name, [string]$manifest, [string]$root, [bool]$size, [string]$strip = '') {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $res = if ($strip) { [V26FinalVerifier]::Verify($manifest, $root, $size, $strip) } else { [V26FinalVerifier]::Verify($manifest, $root, $size) }
    $sw.Stop()
    Write-Output ("VERIFY {0} entries={1} mismatches={2} missing={3} malformed={4} ms={5}" -f $name,$res.Entries,$res.Mismatches,$res.Missing,$res.Malformed,[math]::Round($sw.Elapsed.TotalMilliseconds,0))
    $script:results += [pscustomobject]@{ name=$name; manifest=$manifest; entries=$res.Entries; mismatches=$res.Mismatches; missing=$res.Missing; malformed=$res.Malformed }
}

Add-Verify 'protected' (Join-Path $sum 'protected-before.sha256') $Root $false
Add-Verify 'seeds' (Join-Path $sum 'seeds-before.sha256') $Root $false
Add-Verify 'reports_v021_v025' (Join-Path $sum 'reports-v026-before.sha256') $Root $false
Add-Verify 'fuzz_binaries_v023' (Join-Path $sum 'fuzz-binaries-before.sha256') $Root $true
Add-Verify 'v023_tools_and_patches' (Join-Path $sum 'v023-tools-before.sha256') $Root $false
Add-Verify 'original_corpus_v023' (Join-Path $sum 'original-v023.sha256') $Root $false
Add-Verify 'extended_corpus_v024' (Join-Path $sum 'extended-v024.sha256') $Root $false
$deepRoot = Join-Path $v25 'deep-fuzz'
foreach ($t in 'pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph') {
    $m = Join-Path $v25 "corpus\manifests\deep-v025-$t.sha256"
    Add-Verify "deep_v025_$t" $m (Join-Path $deepRoot "$t\corpus") $false "$t/"
}
Add-Verify 'original_and_v025_source_hashes' (Join-Path $v26 'baseline\original-and-v025-source-hashes.sha256') $Root $false

# Also verify previously generated V0.2.6 baseline extended-copy? no; check candidate snapshot files
Add-Verify 'candidate_patches' (Join-Path $sum 'candidate-patches.sha256') $v26 $false

$report = Join-Path $Root 'docs\V0.2.6_INSTRUMENTATION_HARDENING.md'
$reportHash = ''
if (Test-Path $report) {
    $reportHash = (Get-FileHash $report -Algorithm SHA256).Hash.ToLowerInvariant()
    "$reportHash  docs/V0.2.6_INSTRUMENTATION_HARDENING.md" | Set-Content (Join-Path $sum 'v026-report.sha256') -Encoding ASCII
}

$git = New-Object System.Collections.Generic.List[string]
$git.Add("captured=$(Get-Date -Format o)")
$git.Add("branch=$((& git -C $Root rev-parse --abbrev-ref HEAD).Trim())")
$git.Add("head=$((& git -C $Root rev-parse HEAD).Trim())")
$git.Add("main=$((& git -C $Root rev-parse main).Trim())")
$git.Add('--- git status --short ---'); $git.AddRange([string[]](& git -C $Root status --short))
$git.Add('--- git diff --stat ---'); $git.AddRange([string[]](& git -C $Root diff --stat))
$git | Set-Content (Join-Path $sum 'git-state-after.txt') -Encoding UTF8
$before = Get-Content (Join-Path $sum 'git-state-before.txt')
$beforeDiffIdx = [Array]::IndexOf($before, '--- git diff --stat ---')
$afterDiffIdx = $git.IndexOf('--- git diff --stat ---')
$bd = if ($beforeDiffIdx -ge 0) { ($before[($beforeDiffIdx+1)..($before.Length-1)]) -join "`n" } else { '' }
$ad = if ($afterDiffIdx -ge 0) { ($git[($afterDiffIdx+1)..($git.Count-1)]) -join "`n" } else { '' }
$gitChecks = [pscustomobject]@{
    branch_unchanged = ((& git -C $Root rev-parse --abbrev-ref HEAD).Trim() -eq 'feature/v0.2-evidence-graph')
    head_unchanged = ((& git -C $Root rev-parse HEAD).Trim() -eq 'fc97d1e32ee88b0691fb2b3da16050f8213c58a2')
    main_unchanged = ((& git -C $Root rev-parse main).Trim() -eq 'ce6d0ca0d593e33cbc561d96863e040db0e3f8f2')
    tracked_diff_stat_unchanged = ($bd.Trim() -eq $ad.Trim())
    report_present = (Test-Path $report)
}
$totMismatch = ($results | Measure-Object mismatches -Sum).Sum
$totMissing = ($results | Measure-Object missing -Sum).Sum
$totMalformed = ($results | Measure-Object malformed -Sum).Sum
$ok = ($totMismatch -eq 0 -and $totMissing -eq 0 -and $totMalformed -eq 0 -and $gitChecks.branch_unchanged -and $gitChecks.head_unchanged -and $gitChecks.main_unchanged -and $gitChecks.tracked_diff_stat_unchanged -and $gitChecks.report_present)
$out = [pscustomobject]@{ captured=(Get-Date -Format o); overall_pass=$ok; total_mismatches=$totMismatch; total_missing=$totMissing; total_malformed=$totMalformed; report_sha256=$reportHash; manifests=$results; git=$gitChecks }
$out | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $sum 'final-integrity-v026.json') -Encoding UTF8
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.6 Final Integrity Check')
$md.Add('')
$md.Add("Captured: $($out.captured)")
$md.Add('')
$md.Add("Overall: **$(if ($ok) { 'VERIFIED' } else { 'FAILED' })** - mismatches=$totMismatch missing=$totMissing malformed=$totMalformed")
$md.Add('')
$md.Add('| Scope | Entries | Mismatches | Missing | Malformed |')
$md.Add('|---|---:|---:|---:|---:|')
foreach ($r in $results) { $md.Add("| $($r.name) | $($r.entries) | $($r.mismatches) | $($r.missing) | $($r.malformed) |") }
$md.Add('')
$md.Add('| Git check | Result |')
$md.Add('|---|---|')
$md.Add("| Branch unchanged (feature/v0.2-evidence-graph) | $($gitChecks.branch_unchanged) |")
$md.Add("| HEAD unchanged (fc97d1e32ee88b0691fb2b3da16050f8213c58a2) | $($gitChecks.head_unchanged) |")
$md.Add("| main unchanged (ce6d0ca0d593e33cbc561d96863e040db0e3f8f2) | $($gitChecks.main_unchanged) |")
$md.Add("| Tracked diff --stat unchanged from pre-state | $($gitChecks.tracked_diff_stat_unchanged) |")
$md.Add("| V0.2.6 report present | $($gitChecks.report_present) |")
$md.Add("| V0.2.6 report SHA-256 (record only) | $reportHash |")
$md | Set-Content (Join-Path $sum 'final-integrity-v026.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
if (-not $ok) { exit 2 }
