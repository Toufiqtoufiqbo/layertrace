param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$sum = Join-Path $v26 'checksums'
New-Item -ItemType Directory -Force -Path $sum, (Join-Path $v26 'baseline') | Out-Null

Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Security.Cryptography;
public class V26ManifestResult {
    public string Manifest;
    public int Entries;
    public int Mismatches;
    public int Missing;
    public int Malformed;
}
public class V26ManifestVerifier {
    static string Sha256(string path) {
        using (SHA256 sha = SHA256.Create())
        using (FileStream fs = File.OpenRead(path)) {
            byte[] hash = sha.ComputeHash(fs);
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }
    }
    public static V26ManifestResult Verify(string manifestPath, string root, bool sizeColumn, string stripPrefix) {
        V26ManifestResult r = new V26ManifestResult();
        r.Manifest = manifestPath;
        string[] lines = File.ReadAllLines(manifestPath);
        foreach (string raw in lines) {
            string line = raw.Trim();
            if (line.Length == 0) continue;
            int firstSep = line.IndexOf("  ");
            if (firstSep <= 0) { r.Malformed++; continue; }
            string expectedHash = line.Substring(0, firstSep).Trim().ToLowerInvariant();
            string rest = line.Substring(firstSep + 2).Trim();
            string rel;
            if (sizeColumn) {
                int secondSep = rest.IndexOf("  ");
                if (secondSep <= 0) { r.Malformed++; continue; }
                rel = rest.Substring(secondSep + 2).Trim();
            } else {
                rel = rest;
            }
            r.Entries++;
            if (!string.IsNullOrEmpty(stripPrefix) && rel.StartsWith(stripPrefix)) rel = rel.Substring(stripPrefix.Length);
            string path = rel.Replace('/', Path.DirectorySeparatorChar);
            if (!Path.IsPathRooted(path)) path = Path.Combine(root, path);
            if (!File.Exists(path)) { r.Missing++; continue; }
            string actual = Sha256(path);
            if (!string.Equals(actual, expectedHash, StringComparison.OrdinalIgnoreCase)) r.Mismatches++;
        }
        return r;
    }
    public static V26ManifestResult Verify(string manifestPath, string root, bool sizeColumn) {
        return Verify(manifestPath, root, sizeColumn, null);
    }
}
"@

# Build six-report manifest (V0.2.5 report included) for future V0.2.6 final checks.
$reportNames = @(
    'docs/V0.2.1_SECURITY_VALIDATION.md',
    'docs/V0.2.2_VALIDATION_CLOSURE.md',
    'docs/V0.2.3_LINUX_FUZZ_VALIDATION.md',
    'docs/V0.2.3_WINDOWS_VALIDATION.md',
    'docs/V0.2.4_FUZZING_INTEGRITY_AND_EXTENDED_CAMPAIGN.md',
    'docs/V0.2.5_INDEPENDENT_COVERAGE_AND_DEEP_FUZZING.md'
)
$reportLines = foreach ($r in $reportNames) {
    $p = Join-Path $Root ($r.Replace('/', '\'))
    $h = (Get-FileHash $p -Algorithm SHA256).Hash.ToLowerInvariant()
    "$h  $r"
}
$reportLines | Set-Content (Join-Path $sum 'reports-v026-before.sha256') -Encoding ASCII
# Copy prior manifests into V0.2.6 baseline (evidence copy; originals untouched).
foreach ($name in 'protected-before.sha256','seeds-before.sha256','fuzz-binaries-before.sha256','v023-tools-before.sha256') {
    Copy-Item (Join-Path $v25 "checksums\$name") (Join-Path $sum $name) -Force
}
Copy-Item (Join-Path $v25 'corpus\manifests\original-v023.sha256') (Join-Path $sum 'original-v023.sha256') -Force
Copy-Item (Join-Path $v25 'corpus\manifests\extended-v024.sha256') (Join-Path $sum 'extended-v024.sha256') -Force

$results = @()
$results += [pscustomobject]@{ name='protected'; manifest=(Join-Path $sum 'protected-before.sha256'); root=$Root; size=$false; result=[V26ManifestVerifier]::Verify((Join-Path $sum 'protected-before.sha256'), $Root, $false) }
$results += [pscustomobject]@{ name='seeds'; manifest=(Join-Path $sum 'seeds-before.sha256'); root=$Root; size=$false; result=[V26ManifestVerifier]::Verify((Join-Path $sum 'seeds-before.sha256'), $Root, $false) }
$results += [pscustomobject]@{ name='reports_v021_v025'; manifest=(Join-Path $sum 'reports-v026-before.sha256'); root=$Root; size=$false; result=[V26ManifestVerifier]::Verify((Join-Path $sum 'reports-v026-before.sha256'), $Root, $false) }
$results += [pscustomobject]@{ name='fuzz_binaries'; manifest=(Join-Path $sum 'fuzz-binaries-before.sha256'); root=$Root; size=$true; result=[V26ManifestVerifier]::Verify((Join-Path $sum 'fuzz-binaries-before.sha256'), $Root, $true) }
$results += [pscustomobject]@{ name='v023_tools_and_patches'; manifest=(Join-Path $sum 'v023-tools-before.sha256'); root=$Root; size=$false; result=[V26ManifestVerifier]::Verify((Join-Path $sum 'v023-tools-before.sha256'), $Root, $false) }
$results += [pscustomobject]@{ name='original_corpus_v023'; manifest=(Join-Path $sum 'original-v023.sha256'); root=$Root; size=$false; result=[V26ManifestVerifier]::Verify((Join-Path $sum 'original-v023.sha256'), $Root, $false) }
$results += [pscustomobject]@{ name='extended_corpus_v024'; manifest=(Join-Path $sum 'extended-v024.sha256'); root=$Root; size=$false; result=[V26ManifestVerifier]::Verify((Join-Path $sum 'extended-v024.sha256'), $Root, $false) }
$deepRoot = Join-Path $v25 'deep-fuzz'
foreach ($t in 'pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph') {
    $m = Join-Path $v25 "corpus\manifests\deep-v025-$t.sha256"
    $deepTargetRoot = Join-Path $deepRoot "$t\corpus"
    $results += [pscustomobject]@{ name="deep_v025_$t"; manifest=$m; root=$deepTargetRoot; size=$false; result=[V26ManifestVerifier]::Verify($m, $deepTargetRoot, $false, "$t/") }
}

$out = @()
foreach ($r in $results) {
    $out += [pscustomobject]@{ name=$r.name; manifest=$r.manifest; entries=$r.result.Entries; mismatches=$r.result.Mismatches; missing=$r.result.Missing; malformed=$r.result.Malformed }
}
$totMismatch = ($out | Measure-Object mismatches -Sum).Sum
$totMissing = ($out | Measure-Object missing -Sum).Sum
$totMalformed = ($out | Measure-Object malformed -Sum).Sum
$ok = ($totMismatch -eq 0 -and $totMissing -eq 0 -and $totMalformed -eq 0)
$summary = [pscustomobject]@{ captured=(Get-Date -Format o); overall_pass=$ok; total_mismatches=$totMismatch; total_missing=$totMissing; total_malformed=$totMalformed; manifests=$out }
$summary | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $v26 'baseline\baseline-verification.json') -Encoding UTF8
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.6 Baseline Verification')
$md.Add('')
$md.Add("Captured: $($summary.captured)")
$md.Add('')
$md.Add("Overall: **$(if ($ok) { 'VERIFIED' } else { 'FAILED' })** - mismatches=$totMismatch missing=$totMissing malformed=$totMalformed")
$md.Add('')
$md.Add('| Scope | Entries | Mismatches | Missing | Malformed |')
$md.Add('|---|---:|---:|---:|---:|')
foreach ($o in $out) { $md.Add("| $($o.name) | $($o.entries) | $($o.mismatches) | $($o.missing) | $($o.malformed) |") }
$md | Set-Content (Join-Path $v26 'baseline\baseline-verification.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
if (-not $ok) { exit 2 }
