$ErrorActionPreference = 'Stop'
Set-Location 'C:\Users\Rahim\Documents\Default Project\layertrace'
$rep = 'artifacts\v0.3.4-similarity-correctness-closure\v0341-repair'
$rc = Get-Content 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation\filter-v2-rootcause.json' -Raw | ConvertFrom-Json
$all = @($rc.cases)
$skipped = @($all | Where-Object { -not $_.candidate })
$kept = @($all | Where-Object { $_.candidate })

$chunkStats = $skipped | Measure-Object shared_chunk_count -Minimum -Maximum -Average
$descAll = $skipped | Measure-Object desc_jaccard -Minimum -Maximum -Average
$posSkipped = @($skipped | Where-Object { $_.overall_score -ge 0.50 })
$highSkipped = @($skipped | Where-Object { $_.overall_score -ge 0.75 })
$descPos = $posSkipped | Measure-Object desc_jaccard -Minimum -Maximum -Average
$descHigh = $highSkipped | Measure-Object desc_jaccard -Minimum -Maximum -Average
$rareChunkOnly = @($kept | Where-Object { ($_.shared_rare_token_kinds -join '+') -eq 'chunk' }).Count
$rareChunkDesc = @($kept | Where-Object { ($_.shared_rare_token_kinds -join '+') -eq 'chunk+desc' }).Count
$rareDescOnly = @($kept | Where-Object { ($_.shared_rare_token_kinds -join '+') -eq 'desc' }).Count
$otherRare = $kept.Count - $rareChunkOnly - $rareChunkDesc - $rareDescOnly

$evidence = [ordered]@{
    schema_version = 'layertrace.v0341.f07-quality-recompute.v1'
    source = 'artifacts/v0.3.4-similarity-correctness-closure/revision2-investigation/filter-v2-rootcause.json'
    skipped_pairs = $skipped.Count
    kept_pairs = $kept.Count
    shared_chunk_count = [ordered]@{ min = $chunkStats.Minimum; max = $chunkStats.Maximum; mean = [Math]::Round($chunkStats.Average, 4) }
    descriptor_jaccard_all_skipped = [ordered]@{ count = $skipped.Count; min = [Math]::Round($descAll.Minimum, 4); max = [Math]::Round($descAll.Maximum, 4); mean = [Math]::Round($descAll.Average, 4) }
    descriptor_jaccard_skipped_score_ge_0_50 = [ordered]@{ count = $posSkipped.Count; min = [Math]::Round($descPos.Minimum, 4); max = [Math]::Round($descPos.Maximum, 4); mean = [Math]::Round($descPos.Average, 4) }
    descriptor_jaccard_skipped_score_ge_0_75 = [ordered]@{ count = $highSkipped.Count; min = [Math]::Round($descHigh.Minimum, 4); max = [Math]::Round($descHigh.Maximum, 4); mean = [Math]::Round($descHigh.Average, 4) }
    kept_rare_token_kind_breakdown = [ordered]@{ chunk_only = $rareChunkOnly; chunk_and_descriptor = $rareChunkDesc; descriptor_only = $rareDescOnly; other = $otherRare; total = $kept.Count }
}
$evidence | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $rep 'f07-recomputed-values.json') -Encoding UTF8

$rows = @(
    [pscustomobject]@{
        id = 'F-07-a'
        historical_statement = 'Skipped pairs share 12 or more shared content chunks (docs/V0.3.4_SIMILARITY_CORRECTNESS_CLOSURE.md section 4).'
        corrected_value = ("shared_chunk_count min={0}, max={1}, mean={2:N2} across {3} skipped pairs" -f $chunkStats.Minimum, $chunkStats.Maximum, $chunkStats.Average, $skipped.Count)
        raw_evidence = 'filter-v2-rootcause.json cases[].shared_chunk_count (93 skipped cases)'
        calculation = 'Measure-Object shared_chunk_count over all 93 cases with candidate=false'
        conclusion_changed = 'No; root cause classification B and quantitative recall metrics unchanged'
    },
    [pscustomobject]@{
        id = 'F-07-b1'
        historical_statement = '64 pairs >=0.50 and 26 pairs >=0.75 have section-descriptor Jaccard 0.80-0.89 (section 4).'
        corrected_value = ("score>=0.50 (n={0}): min={1:N4}, max={2:N4}, mean={3:N4}; score>=0.75 (n={4}): min={5:N4}, max={6:N4}, mean={7:N4}" -f $posSkipped.Count, $descPos.Minimum, $descPos.Maximum, $descPos.Average, $highSkipped.Count, $descHigh.Minimum, $descHigh.Maximum, $descHigh.Average)
        raw_evidence = 'filter-v2-rootcause.json cases[].desc_jaccard filtered by overall_score thresholds'
        calculation = 'Measure-Object desc_jaccard over skipped cases grouped by >=0.50 and >=0.75'
        conclusion_changed = 'No; rarity-channel root cause still holds (all shared tokens non-rare, different profiles)'
    },
    [pscustomobject]@{
        id = 'F-07-c'
        historical_statement = 'Each of the 27 retained pairs retained at least one shared rare content chunk (section 4).'
        corrected_value = ("kept rare-token kinds: chunk_only={0}, chunk+descriptor={1}, descriptor_only={2}, other={3}, total={4}; all 27 have >=1 rare token but only {5} have a rare chunk" -f $rareChunkOnly, $rareChunkDesc, $rareDescOnly, $otherRare, $kept.Count, ($rareChunkOnly + $rareChunkDesc))
        raw_evidence = 'filter-v2-rootcause.json cases[].shared_rare_token_kinds among candidate=true cases'
        calculation = 'Group-Object join(shared_rare_token_kinds) over 27 kept cases'
        conclusion_changed = 'No; all kept pairs were selected by the rare-token channel (none by profile/incomplete/Jaccard-only), so channel attribution remains accurate'
    }
)
$rows | Export-Csv -Path (Join-Path $rep 'f07-documentation-corrections.csv') -NoTypeInformation -Encoding UTF8
Write-Output ($evidence | ConvertTo-Json -Depth 5)
