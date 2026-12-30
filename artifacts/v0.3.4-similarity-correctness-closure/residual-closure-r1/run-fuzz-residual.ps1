param(
    [Parameter(Mandatory = $true)]
    [string]$WorkRoot,
    [Parameter(Mandatory = $true)]
    [string]$BuiltFuzzer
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

$repoRoot = Resolve-RepoRoot
$evidenceRoot = $PSScriptRoot
$fuzzLogs = Join-Path $evidenceRoot 'fuzz'
$resultPath = Join-Path $evidenceRoot 'fuzz-results.json'
if ((Test-Path -LiteralPath $fuzzLogs) -or (Test-Path -LiteralPath $resultPath)) {
    throw 'Refusing to overwrite existing residual-closure fuzz evidence.'
}
if (Test-Path -LiteralPath $WorkRoot) {
    throw "WorkRoot already exists: $WorkRoot (refusing to delete or reuse it). Pass a new path."
}
if (-not (Test-Path -LiteralPath $BuiltFuzzer -PathType Leaf)) {
    throw "Built fuzzer not found: $BuiltFuzzer"
}
New-Item -ItemType Directory -Path $fuzzLogs | Out-Null

$archive = Join-Path $repoRoot 'artifacts\v0.2.6-instrumentation-hardening\candidate-patches\libfuzzer\libfuzzer-hardened.a'
$expectedArchiveHash = 'b9b23edfc2ab8dbcb240b7aa863bf863a1869a65a5390471c5d386a8d7e3c72b'
$archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($archiveHash -ne $expectedArchiveHash) { throw "hardened libFuzzer archive hash mismatch: $archiveHash" }

$exe = Join-Path $fuzzLogs 'similarity-v0342.exe'
Copy-Item -LiteralPath $BuiltFuzzer -Destination $exe
$exeHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
if ($exeHash -ne (Get-FileHash -LiteralPath $BuiltFuzzer -Algorithm SHA256).Hash.ToLowerInvariant()) {
    throw 'Copied fuzzer hash does not match source binary.'
}
$trackedSeeds = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'fuzz\seeds\similarity') -File | Sort-Object Name)
$seedName = 'candidate-v041-6files-cap14.bin'

function Invoke-FuzzRun {
    param([string]$RunDir, [string]$ArgString, [string]$Prefix, [int]$PollMs = 500)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.WorkingDirectory = $RunDir
    $psi.Arguments = $ArgString
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $started = Get-Date
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $peakWs = [int64]0
    $pollErrors = 0
    while (-not $proc.HasExited) {
        try {
            $proc.Refresh()
            $ws = [int64]$proc.WorkingSet64
            if ($ws -gt $peakWs) { $peakWs = $ws }
        } catch {
            $pollErrors++
        }
        Start-Sleep -Milliseconds $PollMs
    }
    $proc.WaitForExit()
    $exitCode = $proc.ExitCode
    $stdoutText = $stdoutTask.Result
    $stderrText = $stderrTask.Result
    $elapsed = ((Get-Date) - $started).TotalSeconds
    $combined = $stdoutText + "`n" + $stderrText
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText((Join-Path $fuzzLogs "$Prefix.stdout.log"), $stdoutText, $utf8)
    [IO.File]::WriteAllText((Join-Path $fuzzLogs "$Prefix.stderr.log"), $stderrText, $utf8)
    [IO.File]::WriteAllText((Join-Path $fuzzLogs "$Prefix.log"), $combined, $utf8)
    return [pscustomobject]@{ exit_code = $exitCode; duration_s = $elapsed; combined = $combined; peak_ws = $peakWs; poll_errors = $pollErrors }
}

function Get-Stat([string]$pattern, [string]$text) {
    $m = [regex]::Match($text, $pattern)
    if ($m.Success) { return $m.Groups[1].Value } else { return $null }
}

New-Item -ItemType Directory -Path $WorkRoot | Out-Null
$smokeCorpus = Join-Path $WorkRoot 'smoke-corpus'
$smokeRun = Join-Path $WorkRoot 'smoke-run'
$smokeArtifacts = Join-Path $WorkRoot 'smoke-artifacts'
New-Item -ItemType Directory -Path $smokeCorpus,$smokeRun,$smokeArtifacts | Out-Null
Copy-Item -Path (Join-Path $repoRoot 'fuzz\seeds\similarity\*') -Destination $smokeCorpus
$smokePrefix = ($smokeArtifacts -replace '\\','/') + '/'
$smokeArgs = "-runs=500 -rss_limit_mb=2048 -timeout=25 -seed=1 -artifact_prefix=$smokePrefix `"$smokeCorpus`""
$smoke = Invoke-FuzzRun -RunDir $smokeRun -ArgString $smokeArgs -Prefix 'smoke-500-runs' -PollMs 100
$smokeArtifactFiles = @(Get-ChildItem -LiteralPath $smokeArtifacts -File)
Write-Output ("SMOKE: exit={0} duration_s={1:N2} artifacts={2}" -f $smoke.exit_code, $smoke.duration_s, $smokeArtifactFiles.Count)
if ($smoke.exit_code -ne 0) { throw "seed smoke run failed with exit $($smoke.exit_code)" }

$corpus = Join-Path $WorkRoot 'corpus-similarity'
$runDir = Join-Path $WorkRoot 'run'
$artifactDir = Join-Path $WorkRoot 'artifacts'
New-Item -ItemType Directory -Path $corpus,$runDir,$artifactDir | Out-Null
Copy-Item -Path (Join-Path $repoRoot 'artifacts\v0.3.1-similarity-evaluation\fuzz\corpus-similarity\*') -Destination $corpus
$priorFiles = @(Get-ChildItem -LiteralPath $corpus -File).Count
Copy-Item -Path (Join-Path $repoRoot 'fuzz\seeds\similarity\*') -Destination $corpus
$combinedFiles = @(Get-ChildItem -LiteralPath $corpus -File).Count
$artifactPrefix = ($artifactDir -replace '\\','/') + '/'
$argString = "-max_total_time=120 -rss_limit_mb=2048 -timeout=25 -seed=1 -print_final_stats=1 -artifact_prefix=$artifactPrefix `"$corpus`""
$full = Invoke-FuzzRun -RunDir $runDir -ArgString $argString -Prefix 'similarity-120s' -PollMs 500
$combined = $full.combined
$executions = Get-Stat 'stat::number_of_executed_units:\s*(\d+)' $combined
$execPerSec = Get-Stat 'stat::average_exec_per_sec:\s*(\d+)' $combined
$newUnits = Get-Stat 'stat::new_units_added:\s*(\d+)' $combined
$pcs = Get-Stat 'PC tables \((\d+) PCs\)' $combined
$rss = Get-Stat 'stat::peak_rss_mb:\s*(\d+)' $combined
$covFt = [regex]::Match($combined, 'cov:\s*(\d+)\s+ft:\s*(\d+)')
$artifactFiles = @(Get-ChildItem -LiteralPath $artifactDir -File)
$crash = @($artifactFiles | Where-Object { $_.Name -like 'crash-*' -or $_.Name -like 'leak-*' }).Count
$timeout = @($artifactFiles | Where-Object { $_.Name -like 'timeout-*' }).Count
$oom = @($artifactFiles | Where-Object { $_.Name -like 'oom-*' }).Count
$summary = [ordered]@{
    schema_version = 'layertrace.v0342.residual.fuzz-results.v1'
    platform_note = 'Windows x86-64 GNU/libFuzzer with the verified V0.2.6 hardened local archive; no Linux/ASan/MSVC validation is claimed.'
    binary = 'residual-closure-r1/fuzz/similarity-v0342.exe'
    binary_sha256 = $exeHash
    binary_bytes = (Get-Item -LiteralPath $exe).Length
    libfuzzer_archive_sha256 = $archiveHash
    work_root = $WorkRoot
    build_note = 'Rebuilt from current working tree (including residual-closure corpus.rs changes) with cargo +nightly-x86_64-pc-windows-gnu fuzz build similarity; build log in fuzz/build.log.'
    smoke = [ordered]@{
        command = $smokeArgs
        exit_code = $smoke.exit_code
        duration_s = [math]::Round($smoke.duration_s, 2)
        seed_files = $trackedSeeds.Count
        corpus_files_after = @(Get-ChildItem -LiteralPath $smokeCorpus -File).Count
        artifact_files = $smokeArtifactFiles.Count
        directed_seed_present = (Test-Path -LiteralPath (Join-Path $smokeCorpus $seedName))
        poll_errors = $smoke.poll_errors
    }
    campaign = [ordered]@{
        command = $argString
        exit_code = $full.exit_code
        duration_s = [math]::Round($full.duration_s, 2)
        executions = if ($executions) { [int64]$executions } else { 0 }
        average_exec_per_sec = if ($execPerSec) { [int64]$execPerSec } else { 0 }
        new_units_added = if ($newUnits) { [int64]$newUnits } else { 0 }
        number_of_pcs = if ($pcs) { [int64]$pcs } else { 0 }
        coverage_cov = if ($covFt.Success) { [int64]$covFt.Groups[1].Value } else { 0 }
        coverage_ft = if ($covFt.Success) { [int64]$covFt.Groups[2].Value } else { 0 }
        peak_rss_mb = if ($rss) { [int64]$rss } else { 0 }
        external_peak_working_set_mb = [math]::Round($full.peak_ws / 1MB, 3)
        prior_v031_corpus_files = $priorFiles
        seed_files_after_copy = $combinedFiles
        corpus_files_after = @(Get-ChildItem -LiteralPath $corpus -File).Count
        directed_seed_present = (Test-Path -LiteralPath (Join-Path $corpus $seedName))
        crashes = $crash
        timeouts = $timeout
        oom = $oom
        artifact_files = $artifactFiles.Count
        poll_errors = $full.poll_errors
        status = if ($full.exit_code -eq 0 -and $crash -eq 0 -and $timeout -eq 0 -and $oom -eq 0 -and $artifactFiles.Count -eq 0) { 'PASSED' } else { 'FAILED' }
    }
}
$summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $resultPath -Encoding UTF8
Write-Output ("CAMPAIGN: exit={0} dur={1:N2}s execs={2} eps={3} crash={4} timeout={5} oom={6} artifacts={7} status={8}" -f $full.exit_code, $full.duration_s, $executions, $execPerSec, $crash, $timeout, $oom, $artifactFiles.Count, $summary.campaign.status)
if ($full.exit_code -ne 0 -or $crash -ne 0 -or $timeout -ne 0 -or $oom -ne 0 -or $artifactFiles.Count -ne 0) { exit 2 }
