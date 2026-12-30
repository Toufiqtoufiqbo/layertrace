$ErrorActionPreference = 'Stop'
Set-Location 'C:\Users\Rahim\Documents\Default Project\layertrace'
$art = 'artifacts\v0.3.1-similarity-evaluation'
$manifestPath = Join-Path $art 'dataset\dataset-manifest.json'
$fpPath = Join-Path $art 'dataset\dataset-fingerprints.json'
$manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
$fps = Get-Content $fpPath -Raw | ConvertFrom-Json
$fpMap = @{}
foreach ($f in $fps.samples) { $fpMap[$f.sample_id] = $f }
foreach ($s in $manifest.samples) {
    $f = $fpMap[$s.sample_id]
    if (-not $f) { throw "missing fingerprint for $($s.sample_id)" }
    $s | Add-Member -NotePropertyName parser_support_status -NotePropertyValue 'supported' -Force
    $s | Add-Member -NotePropertyName detected_format -NotePropertyValue $f.detected_format -Force
    $s | Add-Member -NotePropertyName architecture -NotePropertyValue $f.architecture -Force
    $s | Add-Member -NotePropertyName machine_type -NotePropertyValue $f.machine_type -Force
    $s | Add-Member -NotePropertyName bits -NotePropertyValue $f.bits -Force
    $s | Add-Member -NotePropertyName endianness -NotePropertyValue $f.endianness -Force
    $s | Add-Member -NotePropertyName parser_notes -NotePropertyValue $f.parser_notes -Force
    $s | Add-Member -NotePropertyName diagnostic_codes -NotePropertyValue $f.diagnostic_codes -Force
    $s | Add-Member -NotePropertyName raw_fingerprint_sha256 -NotePropertyValue $f.raw_fingerprint_sha256 -Force
    $s | Add-Member -NotePropertyName normalized_fingerprint_sha256 -NotePropertyValue $f.normalized_fingerprint_sha256 -Force
    $s | Add-Member -NotePropertyName content_chunk_count -NotePropertyValue $f.content_chunk_count -Force
}
$manifest | ConvertTo-Json -Depth 12 | Set-Content -Path $manifestPath -Encoding UTF8

# Split leakage audit: project/origin group must be confined to one split; hashes unique.
$projects = $manifest.samples | Group-Object project
$leaks = @()
foreach ($p in $projects) {
    $splits = @($p.Group | Select-Object -ExpandProperty split -Unique)
    if ($splits.Count -gt 1) { $leaks += [pscustomobject]@{ project=$p.Name; splits=$splits } }
}
$hashes = $manifest.samples | Group-Object sha256
$dups = @($hashes | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
$splitStats = @($manifest.samples | Group-Object split | Sort-Object Name | ForEach-Object {
    [ordered]@{
        split = $_.Name
        files = $_.Count
        projects = @($_.Group | Select-Object -ExpandProperty project -Unique | Sort-Object)
        formats = @($_.Group | Group-Object format_expected | Sort-Object Name | ForEach-Object { [ordered]@{ format=$_.Name; count=$_.Count } })
        bytes = [int64](($_.Group | Measure-Object size_bytes -Sum).Sum)
    }
})
$audit = [ordered]@{
    schema_version = 'layertrace.v031.split-leakage-audit.v1'
    total_files = $manifest.samples.Count
    total_bytes = [int64](($manifest.samples | Measure-Object size_bytes -Sum).Sum)
    unique_sha256_hashes = @($hashes | Where-Object { $_.Count -eq 1 }).Count
    duplicate_hashes = $dups
    origin_groups_crossing_splits = $leaks
    split_assignment_rule = 'Every sample inherits its split from its upstream project; pairs are evaluated only within a split; no project appears in more than one split.'
    all_projects_confined_to_one_split = ($leaks.Count -eq 0)
    no_duplicate_sample_hashes = ($dups.Count -eq 0)
    splits = $splitStats
    pair_policy = [ordered]@{
        ground_truth_pairs = 'same-format pairs within one split only; cross-split pairs never scored in evaluation'
        development_use = 'normalization/content diagnostics and weight sensitivity'
        calibration_use = 'weight sensitivity and threshold sweep diagnostics; no test tuning'
        test_use = 'held-out per-format metrics only; weights remain fixed from V0.3.0 declaration'
    }
    status = if ($leaks.Count -eq 0 -and $dups.Count -eq 0) { 'VERIFIED' } else { 'FAILED' }
}
$audit | ConvertTo-Json -Depth 10 | Set-Content -Path (Join-Path $art 'ground-truth\split-leakage-audit.json') -Encoding UTF8
Write-Output ("split_audit status={0} files={1} projects={2} leaks={3} dups={4}" -f $audit.status,$audit.total_files,$projects.Count,$leaks.Count,$dups.Count)
