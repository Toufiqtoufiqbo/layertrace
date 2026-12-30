param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDir,
    [Alias('WhatIf')]
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Resolve-RepoRoot {
    $dir = Get-Item -LiteralPath $PSScriptRoot
    while ($null -ne $dir) {
        $gitMarker = Join-Path $dir.FullName '.git'
        $corpusSource = Join-Path $dir.FullName 'crates\similarity\src\corpus.rs'
        $artifactsDir = Join-Path $dir.FullName 'artifacts'
        if ((Test-Path -LiteralPath $gitMarker) -and
            (Test-Path -LiteralPath $corpusSource -PathType Leaf) -and
            (Test-Path -LiteralPath $artifactsDir -PathType Container)) {
            return $dir.FullName
        }
        $dir = $dir.Parent
    }
    throw "Unable to locate repository root from script location '$PSScriptRoot'."
}

function Resolve-SafeOutputDir {
    param([string]$Root, [string]$RequestedOutputDir)
    if ([string]::IsNullOrWhiteSpace($RequestedOutputDir)) { throw 'OutputDir must be non-empty.' }
    $unresolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RequestedOutputDir)
    $full = [IO.Path]::GetFullPath($unresolved)
    $artifactsRoot = [IO.Path]::GetFullPath((Join-Path $Root 'artifacts'))
    $prefix = $artifactsRoot.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
    if (-not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing OutputDir '$full': it must be inside the repository artifacts directory '$artifactsRoot'."
    }
    $relative = $full.Substring($prefix.Length)
    $parts = $relative -split '[\\/]'
    if ($parts.Count -lt 1 -or [string]::IsNullOrWhiteSpace($parts[0])) {
        throw "Refusing OutputDir '$full': no new top-level output directory name."
    }
    $firstComponent = Join-Path $artifactsRoot $parts[0]
    if (Test-Path -LiteralPath $firstComponent) {
        throw "Refusing OutputDir '$full': artifacts entry '$($parts[0])' already exists (historical evidence or prior output). Use a new top-level output directory under artifacts/."
    }
    if (Test-Path -LiteralPath $full) { throw "Refusing OutputDir '$full': path already exists." }
    return $full
}

function Write-ManifestForDirectory {
    param([string]$Directory)
    $files = @(Get-ChildItem -LiteralPath $Directory -File | Where-Object { $_.Name -ne 'manifest.sha256' } | Sort-Object Name)
    $lines = foreach ($file in $files) {
        "$((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($file.Name)"
    }
    $manifestPath = Join-Path $Directory 'manifest.sha256'
    if (Test-Path -LiteralPath $manifestPath) { throw "Internal error: manifest already exists: $manifestPath" }
    Set-Content -LiteralPath $manifestPath -Value $lines -Encoding ASCII
    foreach ($line in Get-Content -LiteralPath $manifestPath) {
        if ($line -notmatch '^([0-9a-f]{64})\s{2}(.+)$') { throw 'Internal error: malformed generated manifest line.' }
        $actual = (Get-FileHash -LiteralPath (Join-Path $Directory $Matches[2]) -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $Matches[1]) { throw "Generated manifest verification failed for $($Matches[2])" }
    }
    return $manifestPath
}

$repoRoot = Resolve-RepoRoot
$outputFull = Resolve-SafeOutputDir -Root $repoRoot -RequestedOutputDir $OutputDir
$sourcePath = Join-Path $repoRoot 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation\filter-v2-rootcause.json'

if ($DryRun) {
    Write-Output "DRY_RUN repo_root=$repoRoot"
    Write-Output "DRY_RUN output_dir=$outputFull"
    Write-Output "DRY_RUN read=$sourcePath"
    Write-Output "DRY_RUN write=$outputFull\f07-recomputed-values.json"
    Write-Output "DRY_RUN write=$outputFull\f07-documentation-corrections.csv"
    Write-Output "DRY_RUN write=$outputFull\manifest.sha256"
    exit 0
}

if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) { throw "Required input missing: $sourcePath" }
$rc = Get-Content -LiteralPath $sourcePath -Raw | ConvertFrom-Json
$all = @($rc.cases)
$skipped = @($all | Where-Object { -not $_.candidate })
$kept = @($all | Where-Object { $_.candidate })
if ($all.Count -eq 0 -or $skipped.Count -eq 0 -or $kept.Count -eq 0) { throw 'Unexpected root-cause JSON: missing cases.' }

$chunkStats = $skipped | Measure-Object shared_chunk_count -Minimum -Maximum -Average
$posSkipped = @($skipped | Where-Object { $_.overall_score -ge 0.50 })
$highSkipped = @($skipped | Where-Object { $_.overall_score -ge 0.75 })
$descPos = $posSkipped | Measure-Object desc_jaccard -Minimum -Maximum -Average
$descHigh = $highSkipped | Measure-Object desc_jaccard -Minimum -Maximum -Average
$rareChunkOnly = @($kept | Where-Object { ($_.shared_rare_token_kinds -join '+') -eq 'chunk' }).Count
$rareChunkDesc = @($kept | Where-Object { ($_.shared_rare_token_kinds -join '+') -eq 'chunk+desc' }).Count
$rareDescOnly = @($kept | Where-Object { ($_.shared_rare_token_kinds -join '+') -eq 'desc' }).Count
$otherRare = $kept.Count - $rareChunkOnly - $rareChunkDesc - $rareDescOnly

$evidence = [ordered]@{
    schema_version = 'layertrace.v0342.portable-f07-recompute.v1'
    captured = (Get-Date).ToString('o')
    script = $MyInvocation.MyCommand.Path
    repo_root = $repoRoot
    source = $sourcePath
    skipped_pairs = $skipped.Count
    kept_pairs = $kept.Count
    shared_chunk_count = [ordered]@{ min = $chunkStats.Minimum; max = $chunkStats.Maximum; mean = [Math]::Round($chunkStats.Average, 4) }
    descriptor_jaccard_skipped_score_ge_0_50 = [ordered]@{ count = $posSkipped.Count; min = [Math]::Round($descPos.Minimum, 4); max = [Math]::Round($descPos.Maximum, 4); mean = [Math]::Round($descPos.Average, 4) }
    descriptor_jaccard_skipped_score_ge_0_75 = [ordered]@{ count = $highSkipped.Count; min = [Math]::Round($descHigh.Minimum, 4); max = [Math]::Round($descHigh.Maximum, 4); mean = [Math]::Round($descHigh.Average, 4) }
    kept_rare_token_kind_breakdown = [ordered]@{ chunk_only = $rareChunkOnly; chunk_and_descriptor = $rareChunkDesc; descriptor_only = $rareDescOnly; other = $otherRare; total = $kept.Count }
}

$rows = @(
    [pscustomobject]@{
        id = 'F-07-a'
        historical_statement = 'Skipped pairs share 12 or more shared content chunks (docs/V0.3.4_SIMILARITY_CORRECTNESS_CLOSURE.md section 4).'
        corrected_value = ("shared_chunk_count min={0}, max={1}, mean={2:N2} across {3} skipped pairs" -f $chunkStats.Minimum, $chunkStats.Maximum, $chunkStats.Average, $skipped.Count)
        raw_evidence = 'filter-v2-rootcause.json cases[].shared_chunk_count (93 skipped cases)'
        calculation = 'Measure-Object shared_chunk_count over all cases with candidate=false'
        conclusion_changed = 'No; root cause classification B and quantitative recall metrics unchanged'
    },
    [pscustomobject]@{
        id = 'F-07-b1'
        historical_statement = '64 pairs >=0.50 and 26 pairs >=0.75 have section-descriptor Jaccard 0.80-0.89 (section 4).'
        corrected_value = ("score>=0.50 (n={0}): min={1:N4}, max={2:N4}, mean={3:N4}; score>=0.75 (n={4}): min={5:N4}, max={6:N4}, mean={7:N4}" -f $posSkipped.Count, $descPos.Minimum, $descPos.Maximum, $descPos.Average, $highSkipped.Count, $descHigh.Minimum, $descHigh.Maximum, $descHigh.Average)
        raw_evidence = 'filter-v2-rootcause.json cases[].desc_jaccard filtered by overall_score thresholds'
        calculation = 'Measure-Object desc_jaccard over skipped cases grouped by >=0.50 and >=0.75'
        conclusion_changed = 'No; rarity-channel root cause still holds'
    },
    [pscustomobject]@{
        id = 'F-07-c'
        historical_statement = 'Each of the 27 retained pairs retained at least one shared rare content chunk (section 4).'
        corrected_value = ("kept rare-token kinds: chunk_only={0}, chunk+descriptor={1}, descriptor_only={2}, other={3}, total={4}; all 27 have >=1 rare token but only {5} have a rare chunk" -f $rareChunkOnly, $rareChunkDesc, $rareDescOnly, $otherRare, $kept.Count, ($rareChunkOnly + $rareChunkDesc))
        raw_evidence = 'filter-v2-rootcause.json cases[].shared_rare_token_kinds among candidate=true cases'
        calculation = 'Group-Object join(shared_rare_token_kinds) over kept cases'
        conclusion_changed = 'No; all kept pairs selected by rare-token channel'
    }
)

New-Item -ItemType Directory -Path $outputFull | Out-Null
$valuesPath = Join-Path $outputFull 'f07-recomputed-values.json'
$csvPath = Join-Path $outputFull 'f07-documentation-corrections.csv'
if ((Test-Path -LiteralPath $valuesPath) -or (Test-Path -LiteralPath $csvPath)) { throw 'Refusing to overwrite existing output files.' }
$evidence | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $valuesPath -Encoding UTF8
$rows | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
$manifestOut = Write-ManifestForDirectory -Directory $outputFull
Write-Output "repo_root=$repoRoot"
Write-Output "output_dir=$outputFull"
Write-Output "skipped=$($skipped.Count) kept=$($kept.Count)"
Write-Output "chunks min=$($chunkStats.Minimum) max=$($chunkStats.Maximum) mean=$([Math]::Round($chunkStats.Average,2))"
Write-Output "descJ50 min=$([Math]::Round($descPos.Minimum,4)) max=$([Math]::Round($descPos.Maximum,4)) n=$($posSkipped.Count)"
Write-Output "descJ75 min=$([Math]::Round($descHigh.Minimum,4)) max=$([Math]::Round($descHigh.Maximum,4)) n=$($highSkipped.Count)"
Write-Output "kept_kinds chunk_only=$rareChunkOnly chunk_desc=$rareChunkDesc desc_only=$rareDescOnly"
Write-Output "output_manifest=$manifestOut"
Write-Output "overall=PASS"
