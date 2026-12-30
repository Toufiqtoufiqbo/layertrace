param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
Set-Location $Root
$rep = 'artifacts\v0.3.4-similarity-correctness-closure\v0341-repair'
$scriptVersion = 'layertrace.v0341.integrity-verifier.v1'

$v034ExpectedChanges = [ordered]@{
    'apps/layertrace-cli/src/similarity_cli.rs' = 'V0.3.4 expected source change: CLI mode v3 help text; V0.3.4.1 updated to v4 help and output fields'
    'crates/similarity/src/corpus.rs' = 'V0.3.4 expected source change: candidate filter v3/v4 implementation, accounting, envelope metadata'
    'crates/similarity/src/lib.rs' = 'V0.3.4 expected source change: public re-exports for candidate filters and outcomes'
    'crates/similarity/tests/v032_regressions.rs' = 'V0.3.4 expected source change: version/basis assertions updated for new filter and metadata'
    'fuzz/fuzz_targets/similarity.rs' = 'V0.3.4 expected source change: fuzz coverage for v3; V0.3.4.1 corrected to v4 assertions'
}
$legacySkip = @('crates/similarity/src/corpus.rs','crates/similarity/src/lib.rs','crates/similarity/tests/v032_regressions.rs','fuzz/fuzz_targets/similarity.rs')

function Read-Manifest([string]$path) {
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($line in Get-Content $path) {
        if ($line -match '^([0-9a-fA-F]{64})\s{2}(.+)$') {
            $items.Add([pscustomobject]@{ expected = $Matches[1].ToLower(); path = $Matches[2].Replace('\','/') })
        }
    }
    return $items
}

function Verify-Manifest([string]$manifestPath, [hashtable]$excluded, [switch]$IncludeEntries) {
    $entries = New-Object System.Collections.Generic.List[object]
    $checked = 0; $mismatch = 0; $missing = 0; $unreadable = 0; $excludedList = New-Object System.Collections.Generic.List[object]
    foreach ($entry in (Read-Manifest $manifestPath)) {
        if ($excluded.ContainsKey($entry.path)) {
            $excludedList.Add([pscustomobject]@{ path = $entry.path; reason = $excluded[$entry.path] })
            continue
        }
        $checked++
        $abs = Join-Path $Root ($entry.path.Replace('/','\'))
        $actual = ''; $status = 'ok'
        if (-not (Test-Path -LiteralPath $abs -PathType Leaf)) {
            $missing++; $status = 'missing'
        } else {
            try { $actual = (Get-FileHash -LiteralPath $abs -Algorithm SHA256).Hash.ToLower() }
            catch { $unreadable++; $status = 'unreadable' }
            if ($status -eq 'ok' -and $actual -ne $entry.expected) { $mismatch++; $status = 'mismatch' }
        }
        if ($IncludeEntries) {
            $entries.Add([pscustomobject]@{ path = $entry.path; expected_sha256 = $entry.expected; actual_sha256 = $actual; status = $status })
        }
    }
    return [ordered]@{
        manifest = $manifestPath.Replace('\','/')
        checked = $checked; mismatches = $mismatch; missing = $missing; unreadable = $unreadable
        excluded = $excludedList
        entries = $(if ($IncludeEntries) { $entries } else { $null })
    }
}

# 1. Reproduce the old review finding: 4-file exclusion on V0.3.3 manifest.
$oldSkipMap = @{}
foreach ($f in $legacySkip) { $oldSkipMap[$f] = 'Recorded V0.3.4 Revision 2 exclusion list (4 files; omits CLI file)' }
$oldClaim = Verify-Manifest (Join-Path $Root 'artifacts\v0.3.3-large-corpus-validation\checksums\v033-deliverables.sha256') $oldSkipMap

# 2. Correct V0.3.3 verification with all five V0.3.4 expected source changes excluded.
$newSkipMap = @{}
foreach ($key in $v034ExpectedChanges.Keys) { $newSkipMap[$key] = $v034ExpectedChanges[$key] }
$v033 = Verify-Manifest (Join-Path $Root 'artifacts\v0.3.3-large-corpus-validation\checksums\v033-deliverables.sha256') $newSkipMap -IncludeEntries

# 3. Preserved independent-review-r1 manifest must remain untouched (34 entries).
$reviewSkip = @{}
$review = Verify-Manifest (Join-Path $Root 'artifacts\v0.3.4-similarity-correctness-closure\independent-review-r1\manifest.sha256') $reviewSkip
$review.manifest = 'artifacts/v0.3.4-similarity-correctness-closure/independent-review-r1/manifest.sha256'

# 4. Revision 2 manifest: evidence/artifacts/docs must remain intact; only expected
#    V0.3.4.1 source/test files may differ.
$r2Skip = @{
    'apps/layertrace-cli/src/similarity_cli.rs' = 'V0.3.4.1 repair source change: v4 CLI help/output'
    'crates/similarity/src/corpus.rs' = 'V0.3.4.1 repair source change: v4 candidate algorithm/work budget/cap/accounting'
    'crates/similarity/src/lib.rs' = 'V0.3.4.1 repair source change: exports for v4'
    'crates/similarity/tests/v032_regressions.rs' = 'V0.3.4.1 repair source change: updated version/basis assertions'
    'crates/similarity/tests/v034_filter_v3.rs' = 'V0.3.4.1 repair source change: version constants assertions updated'
    'fuzz/fuzz_targets/similarity.rs' = 'V0.3.4.1 repair source change: v4 fuzz assertions'
}
$r2 = Verify-Manifest (Join-Path $Root 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation\manifest.sha256') $r2Skip
# Also record the expected mismatches in the skipped source files without treating them as failures.
$r2ExpectedMismatch = New-Object System.Collections.Generic.List[object]
foreach ($entry in (Read-Manifest (Join-Path $Root 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation\manifest.sha256'))) {
    if ($r2Skip.ContainsKey($entry.path)) {
        $abs = Join-Path $Root ($entry.path.Replace('/','\'))
        $actual = if (Test-Path -LiteralPath $abs) { (Get-FileHash -LiteralPath $abs -Algorithm SHA256).Hash.ToLower() } else { '' }
        $r2ExpectedMismatch.Add([pscustomobject]@{ path = $entry.path; expected_revision2 = $entry.expected; actual_v0341 = $actual; reason = $r2Skip[$entry.path] })
    }
}

# 5. External corpus manifest verification.
$datasetManifest = Get-Content 'artifacts\v0.3.1-similarity-evaluation\dataset\dataset-manifest.json' -Raw | ConvertFrom-Json
$sampleCount = 0; $sampleBytes = [int64]0; $sampleMismatch = 0; $sampleMissing = 0
foreach ($sample in $datasetManifest.samples) {
    $sampleCount++
    $abs = Join-Path 'D:\v031-corpus' ($sample.storage_relative_path.Replace('/','\'))
    if (-not (Test-Path -LiteralPath $abs -PathType Leaf)) { $sampleMissing++; continue }
    $length = (Get-Item -LiteralPath $abs).Length
    $sampleBytes += $length
    if ($length -ne [int64]$sample.size_bytes) { $sampleMismatch++; continue }
    $hash = (Get-FileHash -LiteralPath $abs -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $sample.sha256.ToLower()) { $sampleMismatch++ }
}

$result = [ordered]@{
    schema_version = 'layertrace.v0341.integrity-correction.v1'
    verifier_script = $scriptVersion
    captured = (Get-Date).ToString('o')
    command = 'powershell -NoProfile -ExecutionPolicy Bypass -File artifacts/v0.3.4-similarity-correctness-closure/v0341-repair/verify-integrity-v0341.ps1'
    method = 'SHA-256 per-file hash verification against preserved manifests; exclusions recorded with reasons; no historical manifest was modified.'
    previous_claim = [ordered]@{
        recorded_in = 'artifacts/v0.3.4-similarity-correctness-closure/revision2-investigation/integrity-v034.json and docs/V0.3.4_SIMILARITY_CORRECTNESS_CLOSURE.md section 3'
        claim = '3463 checked / 0 mismatches / 0 missing with 4-file exclusion list'
        reproduced_with_4_file_exclusion = $oldClaim
        error = 'apps/layertrace-cli/src/similarity_cli.rs was modified after the Revision 2 integrity capture and listed in changed_source_files but omitted from v033_skipped_expected_v034_source_changes; reproducing the recorded 4-file exclusion yields 1 mismatch.'
    }
    corrected_v033_verification = $v033
    revision2_preserved_verification = $r2
    revision2_expected_changed_source_files = $r2ExpectedMismatch
    independent_review_r1_manifest = $review
    external_corpus = [ordered]@{ count = $sampleCount; bytes = $sampleBytes; mismatches = $sampleMismatch; missing = $sampleMissing }
    conclusion = if ($v033.mismatches -eq 0 -and $v033.missing -eq 0 -and $v033.unreadable -eq 0 -and $r2.mismatches -eq 0 -and $r2.missing -eq 0 -and $review.mismatches -eq 0 -and $sampleMismatch -eq 0 -and $sampleMissing -eq 0) { 'PASS' } else { 'FAIL' }
}
$result | ConvertTo-Json -Depth 9 | Set-Content (Join-Path $rep 'f04-integrity-correction.json') -Encoding UTF8
Write-Output ("v033 checked={0} mismatches={1} missing={2} unreadable={3}" -f $v033.checked,$v033.mismatches,$v033.missing,$v033.unreadable)
Write-Output ("old_claim checked={0} mismatches={1}" -f $oldClaim.checked,$oldClaim.mismatches)
Write-Output ("revision2 checked={0} mismatches={1} missing={2}" -f $r2.checked,$r2.mismatches,$r2.missing)
Write-Output ("review_r1 checked={0} mismatches={1} missing={2}" -f $review.checked,$review.mismatches,$review.missing)
Write-Output ("samples count={0} bytes={1} mismatches={2} missing={3}" -f $sampleCount,$sampleBytes,$sampleMismatch,$sampleMissing)
Write-Output ("overall={0}" -f $result.conclusion)
