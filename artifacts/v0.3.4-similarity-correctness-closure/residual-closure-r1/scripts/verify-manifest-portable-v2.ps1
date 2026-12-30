param(
    [Parameter(Mandatory = $true)]
    [string]$Manifest,
    [Parameter(Mandatory = $true)]
    [string]$OutputDir,
    [Alias('WhatIf')]
    [switch]$DryRun,
    [string]$BaseRoot = ''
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
$baseRootPath = if ([string]::IsNullOrWhiteSpace($BaseRoot)) { $repoRoot } else { [IO.Path]::GetFullPath($BaseRoot) }
$manifestPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Manifest)
$manifestPath = [IO.Path]::GetFullPath($manifestPath)

if ($DryRun) {
    Write-Output "DRY_RUN repo_root=$repoRoot"
    Write-Output "DRY_RUN base_root=$baseRootPath"
    Write-Output "DRY_RUN read=$manifestPath"
    Write-Output "DRY_RUN output_dir=$outputFull"
    Write-Output "DRY_RUN write=$outputFull\manifest-verification.json"
    Write-Output "DRY_RUN write=$outputFull\manifest.sha256"
    exit 0
}

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw "Manifest not found: $manifestPath" }
if (-not (Test-Path -LiteralPath $baseRootPath -PathType Container)) { throw "Base root not found: $baseRootPath" }
$checked = 0; $mismatches = 0; $missing = 0; $unreadable = 0; $malformed = 0
$details = New-Object System.Collections.Generic.List[object]
foreach ($line in Get-Content -LiteralPath $manifestPath) {
    if ($line -notmatch '^([0-9a-fA-F]{64})\s{2}(.+)$') { $malformed++; continue }
    $expected = $Matches[1].ToLowerInvariant()
    $rel = $Matches[2].Replace('\', '/')
    $checked++
    $abs = Join-Path $baseRootPath ($rel.Replace('/', '\'))
    if (-not (Test-Path -LiteralPath $abs -PathType Leaf)) {
        $missing++; $details.Add([pscustomobject]@{ path = $rel; status = 'missing' }); continue
    }
    try { $actual = (Get-FileHash -LiteralPath $abs -Algorithm SHA256).Hash.ToLowerInvariant() }
    catch { $unreadable++; $details.Add([pscustomobject]@{ path = $rel; status = 'unreadable'; error = $_.Exception.Message }); continue }
    if ($actual -ne $expected) {
        $mismatches++; $details.Add([pscustomobject]@{ path = $rel; status = 'mismatch'; expected = $expected; actual = $actual })
    }
}
$ok = ($checked -gt 0 -and $mismatches -eq 0 -and $missing -eq 0 -and $unreadable -eq 0 -and $malformed -eq 0)
$report = [ordered]@{
    schema_version = 'layertrace.v0342.portable-manifest-verification.v1'
    captured = (Get-Date).ToString('o')
    script = $MyInvocation.MyCommand.Path
    repo_root = $repoRoot
    manifest = $manifestPath
    base_root = $baseRootPath
    entries_checked = $checked
    malformed_lines = $malformed
    mismatches = $mismatches
    missing = $missing
    unreadable = $unreadable
    details = $details.ToArray()
    overall = if ($ok) { 'PASS' } else { 'FAIL' }
}
New-Item -ItemType Directory -Path $outputFull | Out-Null
$reportPath = Join-Path $outputFull 'manifest-verification.json'
if (Test-Path -LiteralPath $reportPath) { throw 'Refusing to overwrite existing report.' }
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportPath -Encoding UTF8
$manifestOut = Write-ManifestForDirectory -Directory $outputFull
Write-Output "repo_root=$repoRoot"
Write-Output "manifest=$manifestPath"
Write-Output "checked=$checked mismatches=$mismatches missing=$missing unreadable=$unreadable malformed=$malformed"
Write-Output "output_dir=$outputFull"
Write-Output "output_manifest=$manifestOut"
Write-Output "overall=$($report.overall)"
if (-not $ok) { exit 2 }
