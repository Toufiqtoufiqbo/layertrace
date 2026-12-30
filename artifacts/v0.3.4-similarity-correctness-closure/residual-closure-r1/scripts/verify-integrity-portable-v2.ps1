param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDir,
    [Alias('WhatIf')]
    [switch]$DryRun,
    [string]$ExternalCorpusRoot = ''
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
    throw "Unable to locate repository root from script location '$PSScriptRoot': expected .git, crates/similarity/src/corpus.rs and artifacts/ in an ancestor."
}

function Resolve-SafeOutputDir {
    param([string]$Root, [string]$RequestedOutputDir)
    if ([string]::IsNullOrWhiteSpace($RequestedOutputDir)) {
        throw 'OutputDir must be a non-empty explicit path.'
    }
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
    if (Test-Path -LiteralPath $full) {
        throw "Refusing OutputDir '$full': path already exists. Use a new output directory."
    }
    return $full
}

function Verify-Manifest {
    param([string]$Root, [string]$ManifestPath, [hashtable]$Excluded)
    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
        throw "Required manifest not found: $ManifestPath"
    }
    $checked = 0; $mismatches = 0; $missing = 0; $unreadable = 0
    $mismatchFiles = New-Object System.Collections.Generic.List[object]
    $excludedInManifest = New-Object System.Collections.Generic.List[object]
    $expectedAbsent = New-Object System.Collections.Generic.List[object]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($line in Get-Content -LiteralPath $ManifestPath) {
        if ($line -notmatch '^([0-9a-fA-F]{64})\s{2}(.+)$') { continue }
        $expected = $Matches[1].ToLowerInvariant()
        $rel = $Matches[2].Replace('\', '/')
        if ($Excluded.ContainsKey($rel)) {
            [void]$seen.Add($rel)
            $excludedInManifest.Add([pscustomobject]@{ path = $rel; reason = $Excluded[$rel] })
            continue
        }
        $checked++
        $abs = Join-Path $Root ($rel.Replace('/', '\'))
        if (-not (Test-Path -LiteralPath $abs -PathType Leaf)) {
            $missing++
            $mismatchFiles.Add([pscustomobject]@{ path = $rel; status = 'missing' })
            continue
        }
        try {
            $actual = (Get-FileHash -LiteralPath $abs -Algorithm SHA256).Hash.ToLowerInvariant()
        } catch {
            $unreadable++
            $mismatchFiles.Add([pscustomobject]@{ path = $rel; status = 'unreadable'; error = $_.Exception.Message })
            continue
        }
        if ($actual -ne $expected) {
            $mismatches++
            $mismatchFiles.Add([pscustomobject]@{ path = $rel; status = 'mismatch'; expected = $expected; actual = $actual })
        }
    }
    foreach ($key in $Excluded.Keys) {
        if (-not $seen.Contains($key)) {
            $expectedAbsent.Add([pscustomobject]@{ path = $key; reason = $Excluded[$key]; present_in_manifest = $false })
        }
    }
    return [ordered]@{
        manifest = $ManifestPath
        checked = $checked
        mismatches = $mismatches
        missing = $missing
        unreadable = $unreadable
        excluded_in_manifest = $excludedInManifest.ToArray()
        expected_changes_absent_from_manifest = $expectedAbsent.ToArray()
        mismatch_details = $mismatchFiles.ToArray()
    }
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
    # Verify the just-written manifest by rereading hashes.
    foreach ($line in Get-Content -LiteralPath $manifestPath) {
        if ($line -notmatch '^([0-9a-f]{64})\s{2}(.+)$') { throw 'Internal error: malformed generated manifest line.' }
        $actual = (Get-FileHash -LiteralPath (Join-Path $Directory $Matches[2]) -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $Matches[1]) { throw "Generated manifest verification failed for $($Matches[2])" }
    }
    return $manifestPath
}

$repoRoot = Resolve-RepoRoot
$outputFull = Resolve-SafeOutputDir -Root $repoRoot -RequestedOutputDir $OutputDir
$v033Manifest = Join-Path $repoRoot 'artifacts\v0.3.3-large-corpus-validation\checksums\v033-deliverables.sha256'
$rev2Manifest = Join-Path $repoRoot 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation\manifest.sha256'
$rev1Manifest = Join-Path $repoRoot 'artifacts\v0.3.4-similarity-correctness-closure\independent-review-r1\manifest.sha256'
$repairManifest = Join-Path $repoRoot 'artifacts\v0.3.4-similarity-correctness-closure\v0341-repair\manifest.sha256'
$datasetIdManifest = Join-Path $repoRoot 'artifacts\v0.3.1-similarity-evaluation\dataset\dataset-manifest.json'

if ($DryRun) {
    Write-Output "DRY_RUN repo_root=$repoRoot"
    Write-Output "DRY_RUN output_dir=$outputFull"
    Write-Output "DRY_RUN read=$v033Manifest"
    Write-Output "DRY_RUN read=$rev2Manifest"
    Write-Output "DRY_RUN read=$rev1Manifest"
    Write-Output "DRY_RUN read=$repairManifest"
    Write-Output "DRY_RUN read=$datasetIdManifest"
    Write-Output "DRY_RUN write=$outputFull\integrity-verification.json"
    Write-Output "DRY_RUN write=$outputFull\manifest.sha256"
    exit 0
}

foreach ($required in @($v033Manifest, $rev2Manifest, $rev1Manifest, $repairManifest, $datasetIdManifest)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { throw "Required input missing: $required" }
}

$v034Changes = [ordered]@{
    'apps/layertrace-cli/src/similarity_cli.rs' = 'V0.3.4/V0.3.4.1 expected source change: v4 CLI help/output'
    'crates/similarity/src/corpus.rs' = 'V0.3.4/V0.3.4.1 expected source change: candidate filter v3/v4, resource control, metadata'
    'crates/similarity/src/lib.rs' = 'V0.3.4/V0.3.4.1 expected source change: public exports'
    'crates/similarity/tests/v032_regressions.rs' = 'V0.3.4/V0.3.4.1 expected source change (not present in V0.3.3 manifest)'
    'fuzz/fuzz_targets/similarity.rs' = 'V0.3.4/V0.3.4.1 expected source change: fuzz target v4'
}
$v033Skip = @{}
foreach ($key in $v034Changes.Keys) { $v033Skip[$key] = $v034Changes[$key] }
$v033 = Verify-Manifest -Root $repoRoot -ManifestPath $v033Manifest -Excluded $v033Skip

$rev2Skip = @{
    'apps/layertrace-cli/src/similarity_cli.rs' = 'V0.3.4.1 expected source change'
    'crates/similarity/src/corpus.rs' = 'V0.3.4.1 expected source change'
    'crates/similarity/src/lib.rs' = 'V0.3.4.1 expected source change'
    'crates/similarity/tests/v032_regressions.rs' = 'V0.3.4.1 expected source change'
    'crates/similarity/tests/v034_filter_v3.rs' = 'V0.3.4.1 expected source change'
    'fuzz/fuzz_targets/similarity.rs' = 'V0.3.4.1 expected source change'
}
$rev2 = Verify-Manifest -Root $repoRoot -ManifestPath $rev2Manifest -Excluded $rev2Skip
$rev1 = Verify-Manifest -Root $repoRoot -ManifestPath $rev1Manifest -Excluded @{}
$repair = Verify-Manifest -Root $repoRoot -ManifestPath $repairManifest -Excluded @{}

$datasetManifest = Get-Content -LiteralPath $datasetIdManifest -Raw | ConvertFrom-Json
$corpusRoot = $ExternalCorpusRoot
if ([string]::IsNullOrWhiteSpace($corpusRoot)) { $corpusRoot = [string]$datasetManifest.corpus_root_local }
if ([string]::IsNullOrWhiteSpace($corpusRoot) -or -not (Test-Path -LiteralPath $corpusRoot -PathType Container)) {
    throw "External corpus root not found '$corpusRoot'. Pass -ExternalCorpusRoot explicitly."
}
$sampleCount = 0; $sampleBytes = [int64]0; $sampleMismatches = 0; $sampleMissing = 0
foreach ($sample in $datasetManifest.samples) {
    $sampleCount++
    $abs = Join-Path $corpusRoot ($sample.storage_relative_path.Replace('/', '\'))
    if (-not (Test-Path -LiteralPath $abs -PathType Leaf)) { $sampleMissing++; continue }
    $len = (Get-Item -LiteralPath $abs).Length
    $sampleBytes += $len
    if ($len -ne [int64]$sample.size_bytes) { $sampleMismatches++; continue }
    if ((Get-FileHash -LiteralPath $abs -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sample.sha256.ToLowerInvariant()) { $sampleMismatches++ }
}

$overall = ($v033.mismatches -eq 0 -and $v033.missing -eq 0 -and $v033.unreadable -eq 0 -and
    $rev2.mismatches -eq 0 -and $rev2.missing -eq 0 -and $rev2.unreadable -eq 0 -and
    $rev1.mismatches -eq 0 -and $rev1.missing -eq 0 -and $rev1.unreadable -eq 0 -and
    $repair.mismatches -eq 0 -and $repair.missing -eq 0 -and $repair.unreadable -eq 0 -and
    $sampleMissing -eq 0 -and $sampleMismatches -eq 0)
$report = [ordered]@{
    schema_version = 'layertrace.v0342.portable-integrity-verification.v1'
    captured = (Get-Date).ToString('o')
    script = $MyInvocation.MyCommand.Path
    repo_root = $repoRoot
    method = 'Independent SHA-256 file verification against preserved manifests; read-only for all inputs; writes only to a new safe OutputDir.'
    note_v033 = 'V0.3.3 manifest has 3466 entries; expected V0.3.4 source change list has 5 paths, but only 4 are present in the manifest (v032_regressions.rs is absent), so 3462 entries are checked. excluded_in_manifest lists the 4 present exclusions; expected_changes_absent_from_manifest lists the absent path.'
    v033_deliverables = $v033
    revision2_preserved = $rev2
    independent_review_r1_preserved = $rev1
    v0341_repair_manifest = $repair
    external_corpus = [ordered]@{ root = $corpusRoot; count = $sampleCount; bytes = $sampleBytes; mismatches = $sampleMismatches; missing = $sampleMissing }
    overall = if ($overall) { 'PASS' } else { 'FAIL' }
}

New-Item -ItemType Directory -Path $outputFull | Out-Null
$reportPath = Join-Path $outputFull 'integrity-verification.json'
if (Test-Path -LiteralPath $reportPath) { throw "Refusing to overwrite existing report: $reportPath" }
$report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $reportPath -Encoding UTF8
$manifestOut = Write-ManifestForDirectory -Directory $outputFull
Write-Output "repo_root=$repoRoot"
Write-Output "output_dir=$outputFull"
Write-Output "v033 checked=$($v033.checked) mismatches=$($v033.mismatches) missing=$($v033.missing) unreadable=$($v033.unreadable) excluded_in_manifest=$($v033.excluded_in_manifest.Count) absent_expected=$($v033.expected_changes_absent_from_manifest.Count)"
Write-Output "revision2 checked=$($rev2.checked) mismatches=$($rev2.mismatches) missing=$($rev2.missing)"
Write-Output "review_r1 checked=$($rev1.checked) mismatches=$($rev1.mismatches)"
Write-Output "repair checked=$($repair.checked) mismatches=$($repair.mismatches)"
Write-Output "external samples=$sampleCount bytes=$sampleBytes mismatches=$sampleMismatches missing=$sampleMissing"
Write-Output "output_manifest=$manifestOut"
Write-Output "overall=$($report.overall)"
if (-not $overall) { exit 2 }
