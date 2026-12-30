param(
    [string]$Root = 'D:\layertrace'
)
$ErrorActionPreference = 'Stop'
Set-Location $Root
$review = 'artifacts\v0.3.4-similarity-correctness-closure\independent-review-v0341-r1'

function Read-Manifest([string]$path) {
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($line in Get-Content $path) {
        if ($line -match '^([0-9a-fA-F]{64})\s{2}(.+)$') {
            $items.Add([pscustomobject]@{ expected = $Matches[1].ToLower(); path = $Matches[2].Replace('\','/') })
        }
    }
    return $items
}
function Verify-Manifest([string]$manifestPath, [hashtable]$excluded) {
    $checked = 0; $mismatch = 0; $missing = 0; $unreadable = 0
    $mismatchFiles = New-Object System.Collections.Generic.List[object]
    $excludedSeen = New-Object System.Collections.Generic.List[object]
    $all = Read-Manifest $manifestPath
    foreach ($entry in $all) {
        if ($excluded.ContainsKey($entry.path)) {
            $excludedSeen.Add([pscustomobject]@{ path = $entry.path; reason = $excluded[$entry.path] })
            continue
        }
        $checked++
        $abs = Join-Path $Root ($entry.path.Replace('/','\'))
        if (-not (Test-Path -LiteralPath $abs -PathType Leaf)) { $missing++; $mismatchFiles.Add([pscustomobject]@{path=$entry.path;status='missing'}); continue }
        try { $actual = (Get-FileHash -LiteralPath $abs -Algorithm SHA256).Hash.ToLower() } catch { $unreadable++; $mismatchFiles.Add([pscustomobject]@{path=$entry.path;status='unreadable'}); continue }
        if ($actual -ne $entry.expected) { $mismatch++; $mismatchFiles.Add([pscustomobject]@{path=$entry.path;status='mismatch';expected=$entry.expected;actual=$actual}) }
    }
    return [ordered]@{
        manifest = $manifestPath.Replace('\','/')
        total_manifest_entries = $all.Count
        checked = $checked; mismatches = $mismatch; missing = $missing; unreadable = $unreadable
        excluded_in_manifest = $excludedSeen
        mismatch_details = $mismatchFiles
    }
}

$v034Changes = @{
    'apps/layertrace-cli/src/similarity_cli.rs' = 'V0.3.4/V0.3.4.1 expected source change (CLI help/output v4)'
    'crates/similarity/src/corpus.rs' = 'V0.3.4/V0.3.4.1 expected source change (candidate filter v3/v4, resource control, metadata)'
    'crates/similarity/src/lib.rs' = 'V0.3.4/V0.3.4.1 expected source change (exports)'
    'crates/similarity/tests/v032_regressions.rs' = 'V0.3.4/V0.3.4.1 expected source change (version/basis assertions); not present in V0.3.3 deliverables manifest'
    'crates/similarity/tests/v034_filter_v3.rs' = 'V0.3.4.1 test assertion change; new in V0.3.4, not in V0.3.3 manifest'
    'fuzz/fuzz_targets/similarity.rs' = 'V0.3.4/V0.3.4.1 expected source change (fuzz target v4)'
}
$v033 = Verify-Manifest 'artifacts\v0.3.3-large-corpus-validation\checksums\v033-deliverables.sha256' $v034Changes

$rev2Changes = @{
    'apps/layertrace-cli/src/similarity_cli.rs' = 'V0.3.4.1 expected source change'
    'crates/similarity/src/corpus.rs' = 'V0.3.4.1 expected source change'
    'crates/similarity/src/lib.rs' = 'V0.3.4.1 expected source change'
    'crates/similarity/tests/v032_regressions.rs' = 'V0.3.4.1 expected source change'
    'crates/similarity/tests/v034_filter_v3.rs' = 'V0.3.4.1 expected source change'
    'fuzz/fuzz_targets/similarity.rs' = 'V0.3.4.1 expected source change'
}
$rev2 = Verify-Manifest 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation\manifest.sha256' $rev2Changes
$rev1 = Verify-Manifest 'artifacts\v0.3.4-similarity-correctness-closure\independent-review-r1\manifest.sha256' @{}
$repair = Verify-Manifest 'artifacts\v0.3.4-similarity-correctness-closure\v0341-repair\manifest.sha256' @{}

$samples = Get-Content 'artifacts\v0.3.1-similarity-evaluation\dataset\dataset-manifest.json' -Raw | ConvertFrom-Json
$sampleCount = 0; $sampleBytes = [int64]0; $sampleMismatch = 0; $sampleMissing = 0
foreach ($s in $samples.samples) {
    $sampleCount++
    $abs = Join-Path 'D:\v031-corpus' ($s.storage_relative_path.Replace('/','\'))
    if (-not (Test-Path -LiteralPath $abs -PathType Leaf)) { $sampleMissing++; continue }
    $len = (Get-Item -LiteralPath $abs).Length; $sampleBytes += $len
    if ($len -ne [int64]$s.size_bytes) { $sampleMismatch++; continue }
    if ((Get-FileHash -LiteralPath $abs -Algorithm SHA256).Hash.ToLower() -ne $s.sha256.ToLower()) { $sampleMismatch++ }
}

# Cross-check repair f04 output against independent recomputation.
$repairF04 = Get-Content 'artifacts\v0.3.4-similarity-correctness-closure\v0341-repair\f04-integrity-correction.json' -Raw | ConvertFrom-Json
$f04Consistent = ($repairF04.corrected_v033_verification.checked -eq $v033.checked) -and ($repairF04.corrected_v033_verification.mismatches -eq $v033.mismatches) -and ($repairF04.corrected_v033_verification.missing -eq $v033.missing) -and ($repairF04.revision2_preserved_verification.checked -eq $rev2.checked) -and ($repairF04.revision2_preserved_verification.mismatches -eq $rev2.mismatches) -and ($repairF04.independent_review_r1_manifest.checked -eq $rev1.checked) -and ($repairF04.independent_review_r1_manifest.mismatches -eq $rev1.mismatches)

$result = [ordered]@{
    schema_version = 'layertrace.v0341.review.integrity-reverification.v1'
    captured = (Get-Date).ToString('o')
    root = $Root
    method = 'Independent PowerShell SHA-256 verification of preserved manifests; reads only, writes only review artifact; no historical manifest modified.'
    exclusions = [ordered]@{
        v033_expected_v034_changes = @($v034Changes.Keys | Sort-Object)
        v033_note = 'V0.3.3 manifest has 3466 entries; 4 of the expected changed files are present in it (CLI, corpus.rs, lib.rs, fuzz target) leaving 3462 checked; v032_regressions.rs and v034_filter_v3.rs are not in the V0.3.3 deliverables manifest.'
        revision2_expected_v0341_changes = @($rev2Changes.Keys | Sort-Object)
    }
    v033_verification = $v033
    revision2_preserved = $rev2
    independent_review_r1_preserved = $rev1
    v0341_repair_manifest = $repair
    external_corpus = [ordered]@{ count=$sampleCount; bytes=$sampleBytes; mismatches=$sampleMismatch; missing=$sampleMissing }
    repair_f04_consistent_with_independent_recompute = $f04Consistent
    overall = if ($v033.mismatches -eq 0 -and $v033.missing -eq 0 -and $v033.unreadable -eq 0 -and $rev2.mismatches -eq 0 -and $rev2.missing -eq 0 -and $rev1.mismatches -eq 0 -and $repair.mismatches -eq 0 -and $sampleMismatch -eq 0 -and $sampleMissing -eq 0) { 'PASS' } else { 'FAIL' }
}
$result | ConvertTo-Json -Depth 9 | Set-Content (Join-Path $review 'f04-integrity-reverification.json') -Encoding UTF8
Write-Output "v033 checked=$($v033.checked) mism=$($v033.mismatches) miss=$($v033.missing) unread=$($v033.unreadable) excluded_seen=$($v033.excluded_in_manifest.Count)"
Write-Output "rev2 checked=$($rev2.checked) mism=$($rev2.mismatches) miss=$($rev2.missing)"
Write-Output "rev1 checked=$($rev1.checked) mism=$($rev1.mismatches)"
Write-Output "v0341_repair checked=$($repair.checked) mism=$($repair.mismatches)"
Write-Output "samples=$sampleCount bytes=$sampleBytes mism=$sampleMismatch miss=$sampleMissing"
Write-Output "f04_consistent=$f04Consistent overall=$($result.overall)"
