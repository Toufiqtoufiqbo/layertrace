param(
    [Parameter(Mandatory = $true)]
    [string]$SpacePathRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Resolve-RepoRoot {
    $dir = Get-Item -LiteralPath $PSScriptRoot
    while ($null -ne $dir) {
        if ((Test-Path -LiteralPath (Join-Path $dir.FullName '.git')) -and
            (Test-Path -LiteralPath (Join-Path $dir.FullName 'crates\similarity\src\corpus.rs') -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $dir.FullName 'artifacts') -PathType Container)) {
            return $dir.FullName
        }
        $dir = $dir.Parent
    }
    throw "Unable to locate repository root from '$PSScriptRoot'."
}

function Get-DirectoryFileHashes {
    param([string]$Directory)
    $result = [ordered]@{}
    foreach ($file in @(Get-ChildItem -LiteralPath $Directory -File | Sort-Object Name)) {
        $result[$file.Name] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    return $result
}

$repoRoot = Resolve-RepoRoot
$here = $PSScriptRoot
$scriptsDir = Join-Path $here 'scripts'
$verifyIntegrity = Join-Path $scriptsDir 'verify-integrity-portable-v2.ps1'
$recomputeF07 = Join-Path $scriptsDir 'recompute-f07-portable-v2.ps1'
$verifyManifest = Join-Path $scriptsDir 'verify-manifest-portable-v2.ps1'
$logPath = Join-Path $here 'r03-portable-script-tests.log'
$jsonPath = Join-Path $here 'r03-script-safety-validation.json'
if ((Test-Path -LiteralPath $logPath) -or (Test-Path -LiteralPath $jsonPath)) {
    throw 'Refusing to overwrite existing r03 evidence output.'
}
if (-not (Test-Path -LiteralPath $SpacePathRoot -PathType Container)) {
    throw "SpacePathRoot not found: $SpacePathRoot"
}
$spaceRepo = $SpacePathRoot
$spaceVerifyIntegrity = Join-Path $spaceRepo 'artifacts\v0.3.4-similarity-correctness-closure\residual-closure-r1\scripts\verify-integrity-portable-v2.ps1'
$spaceRecomputeF07 = Join-Path $spaceRepo 'artifacts\v0.3.4-similarity-correctness-closure\residual-closure-r1\scripts\recompute-f07-portable-v2.ps1'
$spaceVerifyManifest = Join-Path $spaceRepo 'artifacts\v0.3.4-similarity-correctness-closure\residual-closure-r1\scripts\verify-manifest-portable-v2.ps1'

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$prefix = "v0342-r03-autotest-$stamp"
$relIntegrityOut = "artifacts\$prefix-integrity-inside"
$relF07Out = "artifacts\$prefix-f07-external-junction"
$relManifestOut = "artifacts\$prefix-manifest-external-junction"
$absIntegrityOut = Join-Path $repoRoot $relIntegrityOut
$absF07Out = Join-Path $spaceRepo $relF07Out
$absManifestOut = Join-Path $spaceRepo $relManifestOut
foreach ($path in @($absIntegrityOut, $absF07Out, $absManifestOut)) {
    if (Test-Path -LiteralPath $path) { throw "Test output path already exists: $path" }
}

$historicalManifests = @(
    (Join-Path $repoRoot 'artifacts\v0.3.3-large-corpus-validation\checksums\v033-deliverables.sha256'),
    (Join-Path $repoRoot 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation\manifest.sha256'),
    (Join-Path $repoRoot 'artifacts\v0.3.4-similarity-correctness-closure\independent-review-r1\manifest.sha256'),
    (Join-Path $repoRoot 'artifacts\v0.3.4-similarity-correctness-closure\v0341-repair\manifest.sha256')
)
$historicalBefore = [ordered]@{}
foreach ($manifest in $historicalManifests) {
    $historicalBefore[$manifest] = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
}

$logLines = New-Object System.Collections.Generic.List[string]
$cases = New-Object System.Collections.Generic.List[object]
$tempWorkingDir = [IO.Path]::GetTempPath()

function Add-Log {
    param([string]$Line)
    $logLines.Add($Line)
    Write-Host $Line
}

function Invoke-PortableScript {
    param(
        [string]$Label,
        [string]$ScriptPath,
        [string[]]$Arguments,
        [string]$WorkingDirectory
    )
    Add-Log "=== CASE $Label ==="
    Add-Log "script=$ScriptPath"
    Add-Log "cwd=$WorkingDirectory"
    Add-Log ("args=" + ($Arguments -join ' '))
    Push-Location -LiteralPath $WorkingDirectory
    $previousErrorAction = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $ScriptPath @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorAction
        Pop-Location
    }
    foreach ($line in @($output)) { Add-Log ([string]$line) }
    Add-Log "exit_code=$code"
    return [pscustomobject]@{
        label = $Label
        exit_code = [int]$code
        output = (@($output) | ForEach-Object { [string]$_ }) -join "`n"
    }
}

function Add-CaseResult {
    param(
        [string]$Id,
        [string]$Description,
        $Run,
        [bool]$Passed,
        [string]$Assertion
    )
    $cases.Add([pscustomobject]@{
        id = $Id
        description = $Description
        exit_code = $Run.exit_code
        passed = $Passed
        assertion = $Assertion
        output = $Run.output
    })
}

$overall = $true
$failure = $null
$historicalAfter = [ordered]@{}
try {
    Add-Log "schema=layertrace.v0342.r03-portable-script-tests.v1"
    Add-Log "captured=$((Get-Date).ToString('o'))"
    Add-Log "repo_root=$repoRoot"
    Add-Log "space_path_root=$spaceRepo"
    Add-Log "temp_working_dir=$tempWorkingDir"
    Add-Log "integrity_output=$absIntegrityOut"
    Add-Log "f07_output=$absF07Out"
    Add-Log "manifest_output=$absManifestOut"

    # 1. DryRun inside repository, no writes.
    $dryIntegrityOut = "artifacts\$prefix-dryrun-should-not-exist"
    $r = Invoke-PortableScript -Label 'integrity_dryrun_inside_repo' -ScriptPath $verifyIntegrity -Arguments @('-DryRun', '-OutputDir', $dryIntegrityOut) -WorkingDirectory $repoRoot
    $dryOk = ($r.exit_code -eq 0) -and ($r.output -match 'DRY_RUN repo_root=') -and (-not (Test-Path -LiteralPath (Join-Path $repoRoot $dryIntegrityOut)))
    Add-CaseResult -Id 'C01' -Description 'Integrity DryRun inside repository creates no output' -Run $r -Passed $dryOk -Assertion 'exit 0, DRY_RUN printed, output dir absent'
    if (-not $dryOk) { $overall = $false }

    # 2. WhatIf alias outside repository through path with spaces, no writes.
    $whatIfOut = "$spaceRepo\artifacts\$prefix-whatif-should-not-exist"
    $r = Invoke-PortableScript -Label 'f07_whatif_outside_repo_space_path' -ScriptPath $spaceRecomputeF07 -Arguments @('-WhatIf', '-OutputDir', $whatIfOut) -WorkingDirectory $tempWorkingDir
    $whatIfOk = ($r.exit_code -eq 0) -and ($r.output -match 'DRY_RUN repo_root=') -and (-not (Test-Path -LiteralPath $whatIfOut))
    Add-CaseResult -Id 'C02' -Description 'F-07 -WhatIf alias outside repository via space path creates no output' -Run $r -Passed $whatIfOk -Assertion 'exit 0, DRY_RUN printed, output dir absent'
    if (-not $whatIfOk) { $overall = $false }

    # 3. Actual integrity run inside repository.
    $r = Invoke-PortableScript -Label 'integrity_actual_inside_repo' -ScriptPath $verifyIntegrity -Arguments @('-OutputDir', $relIntegrityOut) -WorkingDirectory $repoRoot
    $intOk = ($r.exit_code -eq 0) -and
        ($r.output -match 'v033 checked=3462 mismatches=0 missing=0 unreadable=0 excluded_in_manifest=4 absent_expected=1') -and
        ($r.output -match 'revision2 checked=85 mismatches=0 missing=0') -and
        ($r.output -match 'review_r1 checked=34 mismatches=0') -and
        ($r.output -match 'repair checked=66 mismatches=0') -and
        ($r.output -match 'external samples=83 bytes=218378108 mismatches=0 missing=0') -and
        ($r.output -match 'overall=PASS') -and
        (Test-Path -LiteralPath (Join-Path $absIntegrityOut 'integrity-verification.json') -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $absIntegrityOut 'manifest.sha256') -PathType Leaf)
    Add-CaseResult -Id 'C03' -Description 'Integrity actual run inside repository with explicit new OutputDir' -Run $r -Passed $intOk -Assertion 'exit 0, expected counts, PASS, report and manifest written'
    if (-not $intOk) { $overall = $false }
    $integrityHashesBefore = Get-DirectoryFileHashes -Directory $absIntegrityOut

    # 4. Actual F-07 recomputation outside repository through relocated space path.
    $r = Invoke-PortableScript -Label 'f07_actual_outside_repo_space_path' -ScriptPath $spaceRecomputeF07 -Arguments @('-OutputDir', $absF07Out) -WorkingDirectory $tempWorkingDir
    $f07Ok = ($r.exit_code -eq 0) -and
        ($r.output -match ("repo_root=" + [regex]::Escape($spaceRepo))) -and
        ($r.output -match 'skipped=93 kept=27') -and
        ($r.output -match 'chunks min=6 max=23') -and
        ($r.output -match 'descJ50 min=0.16 max=0.8947 n=64') -and
        ($r.output -match 'descJ75 min=0.7143 max=0.8947 n=26') -and
        ($r.output -match 'kept_kinds chunk_only=13 chunk_desc=8 desc_only=6') -and
        ($r.output -match 'overall=PASS') -and
        (Test-Path -LiteralPath (Join-Path $absF07Out 'manifest.sha256') -PathType Leaf)
    Add-CaseResult -Id 'C04' -Description 'F-07 actual recomputation from outside repository through path with spaces' -Run $r -Passed $f07Ok -Assertion 'exit 0, expected recomputed values, PASS, report and manifest written'
    if (-not $f07Ok) { $overall = $false }

    # 5. Actual manifest verification outside repository through space path.
    $f07Manifest = Join-Path $absF07Out 'manifest.sha256'
    $r = Invoke-PortableScript -Label 'manifest_actual_outside_repo_space_path' -ScriptPath $spaceVerifyManifest -Arguments @('-Manifest', $f07Manifest, '-BaseRoot', $absF07Out, '-OutputDir', $absManifestOut) -WorkingDirectory $tempWorkingDir
    $manifestOk = ($r.exit_code -eq 0) -and
        ($r.output -match 'checked=2 mismatches=0 missing=0 unreadable=0 malformed=0') -and
        ($r.output -match 'overall=PASS') -and
        (Test-Path -LiteralPath (Join-Path $absManifestOut 'manifest-verification.json') -PathType Leaf)
    Add-CaseResult -Id 'C05' -Description 'Manifest generation and hash verification outside repository through path with spaces' -Run $r -Passed $manifestOk -Assertion 'exit 0, 2 entries checked, 0 mismatches, PASS, report/manifest written'
    if (-not $manifestOk) { $overall = $false }
    $manifestHashesBefore = Get-DirectoryFileHashes -Directory $absManifestOut

    # 6. Existing output dir rejected; content unchanged.
    $r = Invoke-PortableScript -Label 'reject_existing_output_dir' -ScriptPath $verifyIntegrity -Arguments @('-OutputDir', $relIntegrityOut) -WorkingDirectory $repoRoot
    $integrityHashesAfter = Get-DirectoryFileHashes -Directory $absIntegrityOut
    $sameIntegrity = (($integrityHashesBefore | ConvertTo-Json -Compress) -eq ($integrityHashesAfter | ConvertTo-Json -Compress))
    $existingOk = ($r.exit_code -ne 0) -and ($r.output -match 'already exists') -and $sameIntegrity
    Add-CaseResult -Id 'C06' -Description 'Existing OutputDir rejected without modification' -Run $r -Passed $existingOk -Assertion 'nonzero exit, already exists message, output hashes unchanged'
    if (-not $existingOk) { $overall = $false }

    # 7. Historical evidence path rejected.
    $r = Invoke-PortableScript -Label 'reject_historical_residual_dir' -ScriptPath $verifyIntegrity -Arguments @('-OutputDir', 'artifacts\v0.3.4-similarity-correctness-closure\residual-closure-r1') -WorkingDirectory $repoRoot
    $histOk = ($r.exit_code -ne 0) -and ($r.output -match 'already exists')
    Add-CaseResult -Id 'C07' -Description 'Historical residual evidence directory rejected' -Run $r -Passed $histOk -Assertion 'nonzero exit, already exists message'
    if (-not $histOk) { $overall = $false }

    # 8. Historical repair directory rejected by F-07 script.
    $r = Invoke-PortableScript -Label 'reject_historical_repair_dir_f07' -ScriptPath $recomputeF07 -Arguments @('-OutputDir', 'artifacts\v0.3.4-similarity-correctness-closure\v0341-repair') -WorkingDirectory $repoRoot
    $histF07Ok = ($r.exit_code -ne 0) -and ($r.output -match 'already exists')
    Add-CaseResult -Id 'C08' -Description 'Historical repair evidence directory rejected by F-07 script' -Run $r -Passed $histF07Ok -Assertion 'nonzero exit, already exists message'
    if (-not $histF07Ok) { $overall = $false }

    # 9. Existing manifest output dir rejected; content unchanged.
    $r = Invoke-PortableScript -Label 'reject_existing_manifest_output_dir' -ScriptPath $spaceVerifyManifest -Arguments @('-Manifest', $f07Manifest, '-BaseRoot', $absF07Out, '-OutputDir', $absManifestOut) -WorkingDirectory $tempWorkingDir
    $manifestHashesAfter = Get-DirectoryFileHashes -Directory $absManifestOut
    $sameManifest = (($manifestHashesBefore | ConvertTo-Json -Compress) -eq ($manifestHashesAfter | ConvertTo-Json -Compress))
    $existingManifestOk = ($r.exit_code -ne 0) -and ($r.output -match 'already exists') -and $sameManifest
    Add-CaseResult -Id 'C09' -Description 'Existing manifest OutputDir rejected without modification' -Run $r -Passed $existingManifestOk -Assertion 'nonzero exit, already exists message, hashes unchanged'
    if (-not $existingManifestOk) { $overall = $false }

    # 10. Outside artifacts and traversal rejected.
    $outsideOut = Join-Path $repoRoot "docs\$prefix-outside"
    $r = Invoke-PortableScript -Label 'reject_outside_artifacts' -ScriptPath $verifyIntegrity -Arguments @('-OutputDir', $outsideOut) -WorkingDirectory $repoRoot
    $outsideOk = ($r.exit_code -ne 0) -and ($r.output -match 'must be inside') -and (-not (Test-Path -LiteralPath $outsideOut))
    Add-CaseResult -Id 'C10' -Description 'OutputDir outside artifacts rejected before write' -Run $r -Passed $outsideOk -Assertion 'nonzero exit, must be inside message, path absent'
    if (-not $outsideOk) { $overall = $false }

    $traversalOut = "artifacts\..\$prefix-traversal"
    $r = Invoke-PortableScript -Label 'reject_traversal_output' -ScriptPath $verifyIntegrity -Arguments @('-OutputDir', $traversalOut) -WorkingDirectory $repoRoot
    $traversalOk = ($r.exit_code -ne 0) -and ($r.output -match 'must be inside') -and (-not (Test-Path -LiteralPath (Join-Path $repoRoot "$prefix-traversal")))
    Add-CaseResult -Id 'C11' -Description 'Path traversal output rejected before write' -Run $r -Passed $traversalOk -Assertion 'nonzero exit, must be inside message, escaped path absent'
    if (-not $traversalOk) { $overall = $false }

    # 11. Empty/whitespace OutputDir rejected.
    $r = Invoke-PortableScript -Label 'reject_blank_output_dir' -ScriptPath $verifyIntegrity -Arguments @('-DryRun', '-OutputDir', '   ') -WorkingDirectory $repoRoot
    $blankOk = ($r.exit_code -ne 0) -and ($r.output -match 'must be a non-empty explicit path')
    Add-CaseResult -Id 'C12' -Description 'Blank OutputDir rejected' -Run $r -Passed $blankOk -Assertion 'nonzero exit, explicit non-empty message'
    if (-not $blankOk) { $overall = $false }

    # 12. Missing manifest input rejected before creating output.
    $missingManifestOut = "artifacts\$prefix-missing-manifest-should-not-exist"
    $missingManifestPath = Join-Path $repoRoot "artifacts\$prefix-does-not-exist.sha256"
    $r = Invoke-PortableScript -Label 'reject_missing_manifest_input' -ScriptPath $verifyManifest -Arguments @('-Manifest', $missingManifestPath, '-OutputDir', $missingManifestOut) -WorkingDirectory $repoRoot
    $missingManifestOk = ($r.exit_code -ne 0) -and ($r.output -match 'Manifest not found') -and (-not (Test-Path -LiteralPath (Join-Path $repoRoot $missingManifestOut)))
    Add-CaseResult -Id 'C13' -Description 'Missing manifest input fails before output creation' -Run $r -Passed $missingManifestOk -Assertion 'nonzero exit, Manifest not found, output dir absent'
    if (-not $missingManifestOk) { $overall = $false }

    # 13. Missing external corpus root fails after read-only verification before output creation.
    $missingCorpusOut = "artifacts\$prefix-missing-corpus-should-not-exist"
    $missingCorpusPath = Join-Path $repoRoot "artifacts\$prefix-no-such-corpus"
    $r = Invoke-PortableScript -Label 'reject_missing_external_corpus' -ScriptPath $verifyIntegrity -Arguments @('-OutputDir', $missingCorpusOut, '-ExternalCorpusRoot', $missingCorpusPath) -WorkingDirectory $repoRoot
    $missingCorpusOk = ($r.exit_code -ne 0) -and ($r.output -match 'External corpus root not found') -and (-not (Test-Path -LiteralPath (Join-Path $repoRoot $missingCorpusOut)))
    Add-CaseResult -Id 'C14' -Description 'Missing external corpus fails before output creation' -Run $r -Passed $missingCorpusOk -Assertion 'nonzero exit, External corpus root not found, output dir absent'
    if (-not $missingCorpusOk) { $overall = $false }

    # 14. Repository root detection failure outside a repository.
    $outsideRepoDir = Join-Path $tempWorkingDir "layertrace-portable-outside-$stamp"
    New-Item -ItemType Directory -Path $outsideRepoDir | Out-Null
    $copiedScript = Join-Path $outsideRepoDir 'recompute-f07-portable-v2.ps1'
    Copy-Item -LiteralPath $recomputeF07 -Destination $copiedScript
    $r = Invoke-PortableScript -Label 'reject_unresolved_repo_root' -ScriptPath $copiedScript -Arguments @('-DryRun', '-OutputDir', 'artifacts\should-not-exist') -WorkingDirectory $outsideRepoDir
    $rootOk = ($r.exit_code -ne 0) -and ($r.output -match 'Unable to locate repository root') -and (-not (Test-Path -LiteralPath (Join-Path $outsideRepoDir 'artifacts')))
    Add-CaseResult -Id 'C15' -Description 'Unresolved repository root fails clearly without writing' -Run $r -Passed $rootOk -Assertion 'nonzero exit, Unable to locate repository root, no artifacts dir created'
    if (-not $rootOk) { $overall = $false }

    # Historical manifests unchanged after all tests.
    $historicalUnchanged = $true
    foreach ($manifest in $historicalManifests) {
        $after = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
        $historicalAfter[$manifest] = $after
        if ($after -ne $historicalBefore[$manifest]) { $historicalUnchanged = $false }
    }
    if (-not $historicalUnchanged) { $overall = $false }

    Add-Log "=== SUMMARY ==="
    Add-Log "cases=$($cases.Count) all_passed=$overall historical_manifests_unchanged=$historicalUnchanged"
} catch {
    $overall = $false
    $failure = $_.Exception.Message
    Add-Log "=== DRIVER FAILURE ==="
    Add-Log $failure
}

$logLines.Add("overall=" + $(if ($overall) { 'PASS' } else { 'FAIL' }))
$logLines | Set-Content -LiteralPath $logPath -Encoding ASCII
$summary = [ordered]@{
    schema_version = 'layertrace.v0342.r03-script-safety-validation.v1'
    captured = (Get-Date).ToString('o')
    repo_root = $repoRoot
    space_path_root = $spaceRepo
    temp_working_dir = $tempWorkingDir
    outputs = [ordered]@{
        integrity = $absIntegrityOut
        f07 = $absF07Out
        manifest = $absManifestOut
    }
    historical_manifests_before = $historicalBefore
    historical_manifests_after = $historicalAfter
    cases = $cases.ToArray()
    driver_failure = $failure
    overall = if ($overall) { 'PASS' } else { 'FAIL' }
}
$summary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
if (-not $overall) { exit 2 }
