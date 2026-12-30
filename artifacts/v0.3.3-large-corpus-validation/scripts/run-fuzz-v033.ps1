$ErrorActionPreference = 'Stop'
Set-Location 'C:\Users\Rahim\Documents\Default Project\layertrace'
$root = 'artifacts\v0.3.3-large-corpus-validation'
$fuzzLogs = Join-Path $root 'fuzz'
New-Item -ItemType Directory -Force -Path $fuzzLogs | Out-Null
$built = 'D:\v30fuzz-v033\x86_64-pc-windows-gnu\release\similarity.exe'
if (!(Test-Path $built)) { throw "missing built fuzzer $built" }
$archive = 'artifacts\v0.2.6-instrumentation-hardening\candidate-patches\libfuzzer\libfuzzer-hardened.a'
$archiveHash = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLower()
$expectedArchiveHash = 'b9b23edfc2ab8dbcb240b7aa863bf863a1869a65a5390471c5d386a8d7e3c72b'
if ($archiveHash -ne $expectedArchiveHash) { throw "hardened libFuzzer archive hash mismatch: $archiveHash" }
$exe = Join-Path $fuzzLogs 'similarity-v033.exe'
Copy-Item $built $exe -Force
$exeHash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
$trackedSeeds = @(Get-ChildItem 'fuzz\seeds\similarity' -File | Sort-Object Name)
$newV033Seeds = @($trackedSeeds | Where-Object { $_.Name -match '^(corpus-v033-|cursor-v03[23]-|snapshot-valid-)' })

function Invoke-FuzzRun {
    param(
        [string]$Corpus,
        [string]$RunDir,
        [string]$ArtifactDir,
        [string]$ArgString,
        [string]$Prefix,
        [int]$PollMs = 500
    )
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
    $samples = 0
    while (-not $proc.HasExited) {
        try {
            $proc.Refresh()
            $ws = [int64]$proc.WorkingSet64
            if ($ws -gt $peakWs) { $peakWs = $ws }
            $samples++
        } catch { }
        Start-Sleep -Milliseconds $PollMs
    }
    $proc.WaitForExit()
    $exitCode = $proc.ExitCode
    $stdoutText = $stdoutTask.Result
    $stderrText = $stderrTask.Result
    $elapsed = ((Get-Date) - $started).TotalSeconds
    $combined = $stdoutText + "`n" + $stderrText
    [IO.File]::WriteAllText((Join-Path $fuzzLogs "$Prefix.stdout.log"), $stdoutText, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $fuzzLogs "$Prefix.stderr.log"), $stderrText, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $fuzzLogs "$Prefix.log"), $combined, (New-Object System.Text.UTF8Encoding($false)))
    return [pscustomobject]@{ exit_code = $exitCode; duration_s = $elapsed; stdout = $stdoutText; stderr = $stderrText; combined = $combined; peak_ws = $peakWs; samples = $samples }
}

function Get-Stat([string]$pattern, [string]$text) {
    $m = [regex]::Match($text, $pattern)
    if ($m.Success) { return $m.Groups[1].Value } else { return $null }
}

# 1. Seed smoke test: only tracked seeds, 500 runs, isolated work directory.
$smokeRoot = 'D:\v033-fuzz-run'
if (Test-Path $smokeRoot) { Remove-Item -Recurse -Force $smokeRoot }
$smokeCorpus = Join-Path $smokeRoot 'smoke-corpus'
$smokeRun = Join-Path $smokeRoot 'smoke-run'
$smokeArtifacts = Join-Path $smokeRoot 'smoke-artifacts'
New-Item -ItemType Directory -Force -Path $smokeCorpus, $smokeRun, $smokeArtifacts | Out-Null
Copy-Item 'fuzz\seeds\similarity\*' $smokeCorpus -Force
$smokePrefix = ($smokeArtifacts -replace '\\','/') + '/'
$smokeArgs = "-runs=500 -rss_limit_mb=2048 -timeout=25 -seed=1 -artifact_prefix=$smokePrefix `"$smokeCorpus`""
$smoke = Invoke-FuzzRun -Corpus $smokeCorpus -RunDir $smokeRun -ArtifactDir $smokeArtifacts -ArgString $smokeArgs -Prefix 'smoke-500-runs' -PollMs 100
Write-Output ("SMOKE: exit={0} duration_s={1:N2} artifacts={2}" -f $smoke.exit_code, $smoke.duration_s, @(Get-ChildItem $smokeArtifacts -File -ErrorAction SilentlyContinue).Count)
if ($smoke.exit_code -ne 0) { throw "seed smoke run failed with exit $($smoke.exit_code)" }

# 2. Full 300s campaign from the preserved V0.3.1 corpus + all tracked seeds (including V0.3.3 seeds).
$corpus = Join-Path $smokeRoot 'corpus-similarity'
$runDir = Join-Path $smokeRoot 'run'
$artifactDir = Join-Path $smokeRoot 'artifacts'
New-Item -ItemType Directory -Force -Path $corpus, $runDir, $artifactDir | Out-Null
$priorCorpus = 'artifacts\v0.3.1-similarity-evaluation\fuzz\corpus-similarity'
Copy-Item (Join-Path $priorCorpus '*') $corpus -Force
$priorFiles = @(Get-ChildItem $corpus -File).Count
Copy-Item 'fuzz\seeds\similarity\*' $corpus -Force
$combinedFiles = @(Get-ChildItem $corpus -File).Count
$artifactPrefix = ($artifactDir -replace '\\','/') + '/'
$argString = "-max_total_time=300 -rss_limit_mb=2048 -timeout=25 -seed=1 -print_final_stats=1 -artifact_prefix=$artifactPrefix `"$corpus`""
$full = Invoke-FuzzRun -Corpus $corpus -RunDir $runDir -ArtifactDir $artifactDir -ArgString $argString -Prefix 'similarity-300s' -PollMs 500
$combined = $full.combined
$executions = Get-Stat 'stat::number_of_executed_units:\s*(\d+)' $combined
$execPerSec = Get-Stat 'stat::average_exec_per_sec:\s*(\d+)' $combined
$newUnits = Get-Stat 'stat::new_units_added:\s*(\d+)' $combined
$pcs = Get-Stat 'PC tables \((\d+) PCs\)' $combined
$rss = Get-Stat 'stat::peak_rss_mb:\s*(\d+)' $combined
$covFt = [regex]::Match($combined, 'cov:\s*(\d+)\s+ft:\s*(\d+)')
$artifactFiles = @(Get-ChildItem $artifactDir -File -ErrorAction SilentlyContinue)
$crashArtifacts = @($artifactFiles | Where-Object { $_.Name -like 'crash-*' -or $_.Name -like 'leak-*' })
$timeoutArtifacts = @($artifactFiles | Where-Object { $_.Name -like 'timeout-*' })
$oomArtifacts = @($artifactFiles | Where-Object { $_.Name -like 'oom-*' })
if ($artifactFiles.Count -gt 0) {
    foreach ($f in $artifactFiles) { Copy-Item $f.FullName (Join-Path $fuzzLogs $f.Name) -Force }
}
$afterFiles = @(Get-ChildItem $corpus -File).Count
$afterBytes = (Get-ChildItem $corpus -File | Measure-Object Length -Sum).Sum
$corpusOut = Join-Path $fuzzLogs 'corpus-similarity'
if (Test-Path $corpusOut) { Remove-Item -Recurse -Force $corpusOut }
New-Item -ItemType Directory -Force -Path $corpusOut | Out-Null
Copy-Item (Join-Path $corpus '*') $corpusOut -Force
$manifest = foreach ($f in (Get-ChildItem $corpusOut -File | Sort-Object Name)) {
    $h = (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLower()
    "$h  $($f.Name)"
}
Set-Content -Path (Join-Path $fuzzLogs 'corpus-similarity.sha256') -Value $manifest -Encoding ASCII
$smokeAfterFiles = @(Get-ChildItem $smokeCorpus -File).Count
$passed = ($full.exit_code -eq 0 -and $crashArtifacts.Count -eq 0 -and $timeoutArtifacts.Count -eq 0 -and $oomArtifacts.Count -eq 0)
$summary = [ordered]@{
    target = 'similarity'
    platform_note = 'Windows x86-64 GNU/libFuzzer with the verified V0.2.6 hardened local archive; no Linux/sanitizer/ASan/MSVC validation is claimed.'
    campaign_seconds = 300
    libfuzzer_archive = $archive
    libfuzzer_archive_sha256 = $archiveHash
    libfuzzer_archive_expected_sha256 = $expectedArchiveHash
    binary = 'fuzz/similarity-v033.exe'
    binary_sha256 = $exeHash
    binary_bytes = (Get-Item $exe).Length
    build_log = 'fuzz/build.log'
    command = $argString
    rss_limit_mb = 2048
    timeout_s = 25
    seed = 1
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
    external_samples = $full.samples
    prior_v031_corpus_files = $priorFiles
    tracked_seeds_applied = $trackedSeeds.Count
    new_v033_seeds_applied = $newV033Seeds.Count
    new_v033_seed_names = @($newV033Seeds | ForEach-Object { $_.Name })
    corpus_seed_files_after_copy = $combinedFiles
    corpus_files_after = $afterFiles
    corpus_bytes_after = if ($afterBytes) { [int64]$afterBytes } else { 0 }
    new_corpus_entries = $afterFiles - $combinedFiles
    artifact_files = $artifactFiles.Count
    crashes = $crashArtifacts.Count
    timeouts = $timeoutArtifacts.Count
    oom = $oomArtifacts.Count
    smoke = [ordered]@{
        command = $smokeArgs
        exit_code = $smoke.exit_code
        duration_s = [math]::Round($smoke.duration_s, 2)
        corpus_seed_files = $trackedSeeds.Count
        corpus_files_after = $smokeAfterFiles
        log = 'fuzz/smoke-500-runs.log'
        status = if ($smoke.exit_code -eq 0) { 'PASSED' } else { 'FAILED' }
    }
    status = if ($passed) { 'PASSED' } else { 'FAILED' }
    log = 'fuzz/similarity-300s.log'
}
$summary | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $fuzzLogs 'similarity-fuzz-results.json') -Encoding UTF8
Write-Output ($summary | ConvertTo-Json -Depth 8)
if (-not $passed) { exit 2 }
