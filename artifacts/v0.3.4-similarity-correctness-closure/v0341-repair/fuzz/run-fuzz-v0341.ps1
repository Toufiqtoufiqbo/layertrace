$ErrorActionPreference = 'Stop'
Set-Location 'C:\Users\Rahim\Documents\Default Project\layertrace'
$rep = 'artifacts\v0.3.4-similarity-correctness-closure\v0341-repair'
$fuzzLogs = Join-Path $rep 'fuzz'
New-Item -ItemType Directory -Force -Path $fuzzLogs | Out-Null
$built = 'D:\v30fuzz-v033\x86_64-pc-windows-gnu\release\similarity.exe'
if (!(Test-Path $built)) { throw "missing built fuzzer $built" }
$archive = 'artifacts\v0.2.6-instrumentation-hardening\candidate-patches\libfuzzer\libfuzzer-hardened.a'
$archiveHash = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLower()
$expectedArchiveHash = 'b9b23edfc2ab8dbcb240b7aa863bf863a1869a65a5390471c5d386a8d7e3c72b'
if ($archiveHash -ne $expectedArchiveHash) { throw "hardened libFuzzer archive hash mismatch: $archiveHash" }
$exe = Join-Path $fuzzLogs 'similarity-v0341.exe'
Copy-Item $built $exe -Force
$exeHash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
$trackedSeeds = @(Get-ChildItem 'fuzz\seeds\similarity' -File | Sort-Object Name)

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
    return [pscustomobject]@{ exit_code = $exitCode; duration_s = $elapsed; combined = $combined; peak_ws = $peakWs; samples = $samples }
}
function Get-Stat([string]$pattern, [string]$text) {
    $m = [regex]::Match($text, $pattern)
    if ($m.Success) { return $m.Groups[1].Value } else { return $null }
}

$workRoot = 'D:\v0341-fuzz-run'
if (Test-Path $workRoot) { Remove-Item -Recurse -Force $workRoot }
$smokeCorpus = Join-Path $workRoot 'smoke-corpus'
$smokeRun = Join-Path $workRoot 'smoke-run'
$smokeArtifacts = Join-Path $workRoot 'smoke-artifacts'
New-Item -ItemType Directory -Force -Path $smokeCorpus,$smokeRun,$smokeArtifacts | Out-Null
Copy-Item 'fuzz\seeds\similarity\*' $smokeCorpus -Force
$smokePrefix = ($smokeArtifacts -replace '\\','/') + '/'
$smokeArgs = "-runs=500 -rss_limit_mb=2048 -timeout=25 -seed=1 -artifact_prefix=$smokePrefix `"$smokeCorpus`""
$smoke = Invoke-FuzzRun -RunDir $smokeRun -ArgString $smokeArgs -Prefix 'smoke-500-runs' -PollMs 100
$smokeArtifactFiles = @(Get-ChildItem $smokeArtifacts -File -ErrorAction SilentlyContinue)
Write-Output ("SMOKE: exit={0} duration_s={1:N2} artifacts={2}" -f $smoke.exit_code, $smoke.duration_s, $smokeArtifactFiles.Count)
if ($smoke.exit_code -ne 0) { throw "seed smoke run failed with exit $($smoke.exit_code)" }

$corpus = Join-Path $workRoot 'corpus-similarity'
$runDir = Join-Path $workRoot 'run'
$artifactDir = Join-Path $workRoot 'artifacts'
New-Item -ItemType Directory -Force -Path $corpus,$runDir,$artifactDir | Out-Null
Copy-Item 'artifacts\v0.3.1-similarity-evaluation\fuzz\corpus-similarity\*' $corpus -Force
$priorFiles = @(Get-ChildItem $corpus -File).Count
Copy-Item 'fuzz\seeds\similarity\*' $corpus -Force
$combinedFiles = @(Get-ChildItem $corpus -File).Count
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
$artifactFiles = @(Get-ChildItem $artifactDir -File -ErrorAction SilentlyContinue)
$crashArtifacts = @($artifactFiles | Where-Object { $_.Name -like 'crash-*' -or $_.Name -like 'leak-*' })
$timeoutArtifacts = @($artifactFiles | Where-Object { $_.Name -like 'timeout-*' })
$oomArtifacts = @($artifactFiles | Where-Object { $_.Name -like 'oom-*' })
foreach ($f in $artifactFiles) { Copy-Item $f.FullName (Join-Path $fuzzLogs $f.Name) -Force }
$afterFiles = @(Get-ChildItem $corpus -File).Count
$afterBytes = (Get-ChildItem $corpus -File | Measure-Object Length -Sum).Sum
$candidateSeed = 'candidate-v041-6files-cap14.bin'
$candidateSeedPresent = Test-Path (Join-Path $smokeCorpus $candidateSeed)
$candidateSeedInCorpus = Test-Path (Join-Path $corpus $candidateSeed)
$passed = ($full.exit_code -eq 0 -and $crashArtifacts.Count -eq 0 -and $timeoutArtifacts.Count -eq 0 -and $oomArtifacts.Count -eq 0)
$summary = [ordered]@{
    target = 'similarity'
    platform_note = 'Windows x86-64 GNU/libFuzzer with the verified V0.2.6 hardened local archive; no Linux/sanitizer/ASan/MSVC validation is claimed.'
    campaign_seconds = 120
    libfuzzer_archive = $archive
    libfuzzer_archive_sha256 = $archiveHash
    libfuzzer_archive_expected_sha256 = $expectedArchiveHash
    binary = 'v0341-repair/fuzz/similarity-v0341.exe'
    binary_sha256 = $exeHash
    binary_bytes = (Get-Item $exe).Length
    build_log = 'v0341-repair/fuzz/build.log'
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
    new_directed_seed = $candidateSeed
    new_directed_seed_in_smoke = $candidateSeedPresent
    new_directed_seed_in_corpus = $candidateSeedInCorpus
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
        corpus_files_after = @(Get-ChildItem $smokeCorpus -File).Count
        artifact_files = $smokeArtifactFiles.Count
        log = 'v0341-repair/fuzz/smoke-500-runs.log'
        status = 'PASSED'
    }
    coverage_scope = 'Fuzz target directly invokes corrected select_candidate_pairs_v4 (determinism, candidate cap invariant, work budget exhaustion, no false cap truncation, same-format, v2 containment) plus production search_corpus_page paths. Directed seed exercises 6 files/profiles p0,p1,p2,p3,p0,p1/cap14 with non-qualifying Jaccard overlap.'
    status = if ($passed) { 'PASSED' } else { 'FAILED' }
    log = 'v0341-repair/fuzz/similarity-120s.log'
}
$summary | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $rep 'fuzz-results.json') -Encoding UTF8
Write-Output ("CAMPAIGN: exit={0} duration_s={1:N2} execs={2} eps={3} crash={4} timeout={5} oom={6} artifacts={7} status={8}" -f $full.exit_code, $full.duration_s, $executions, $execPerSec, $crashArtifacts.Count, $timeoutArtifacts.Count, $oomArtifacts.Count, $artifactFiles.Count, $summary.status)
if (-not $passed) { exit 2 }
