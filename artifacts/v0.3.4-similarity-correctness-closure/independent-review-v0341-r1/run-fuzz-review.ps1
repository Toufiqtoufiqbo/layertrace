$ErrorActionPreference = 'Stop'
Set-Location 'D:\layertrace'
$r = 'artifacts\v0.3.4-similarity-correctness-closure\independent-review-v0341-r1'
$fuzzLogs = Join-Path $r 'fuzz'
New-Item -ItemType Directory -Force -Path $fuzzLogs | Out-Null
$srcExe = 'D:\v30fuzz-v033\x86_64-pc-windows-gnu\release\similarity.exe'
if (!(Test-Path $srcExe)) { throw "missing built fuzzer $srcExe" }
$archive = 'artifacts\v0.2.6-instrumentation-hardening\candidate-patches\libfuzzer\libfuzzer-hardened.a'
$archiveHash = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLower()
$expectedArchiveHash = 'b9b23edfc2ab8dbcb240b7aa863bf863a1869a65a5390471c5d386a8d7e3c72b'
if ($archiveHash -ne $expectedArchiveHash) { throw "hardened libFuzzer archive hash mismatch: $archiveHash" }
$exe = Join-Path $fuzzLogs 'similarity-v0341-review.exe'
Copy-Item $srcExe $exe -Force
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
        try { $proc.Refresh(); $ws = [int64]$proc.WorkingSet64; if ($ws -gt $peakWs) { $peakWs = $ws }; $samples++ } catch { }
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

$workRoot = 'D:\v0341-review-fuzz-run'
if (Test-Path $workRoot) { Remove-Item -Recurse -Force $workRoot }
$smokeCorpus = Join-Path $workRoot 'smoke-corpus'; $smokeRun = Join-Path $workRoot 'smoke-run'; $smokeArtifacts = Join-Path $workRoot 'smoke-artifacts'
New-Item -ItemType Directory -Force -Path $smokeCorpus,$smokeRun,$smokeArtifacts | Out-Null
Copy-Item 'fuzz\seeds\similarity\*' $smokeCorpus -Force
$smokePrefix = ($smokeArtifacts -replace '\\','/') + '/'
$smokeArgs = "-runs=500 -rss_limit_mb=2048 -timeout=25 -seed=1 -artifact_prefix=$smokePrefix `"$smokeCorpus`""
$smoke = Invoke-FuzzRun -RunDir $smokeRun -ArgString $smokeArgs -Prefix 'smoke-500-runs' -PollMs 100
$smokeArtifactFiles = @(Get-ChildItem $smokeArtifacts -File -ErrorAction SilentlyContinue)
Write-Output ("SMOKE: exit={0} duration_s={1:N2} artifacts={2}" -f $smoke.exit_code, $smoke.duration_s, $smokeArtifactFiles.Count)
if ($smoke.exit_code -ne 0) { throw "seed smoke run failed" }

$corpus = Join-Path $workRoot 'corpus-similarity'; $runDir = Join-Path $workRoot 'run'; $artifactDir = Join-Path $workRoot 'artifacts'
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
$crash = @($artifactFiles | Where-Object { $_.Name -like 'crash-*' -or $_.Name -like 'leak-*' }).Count
$timeout = @($artifactFiles | Where-Object { $_.Name -like 'timeout-*' }).Count
$oom = @($artifactFiles | Where-Object { $_.Name -like 'oom-*' }).Count
$seedName = 'candidate-v041-6files-cap14.bin'
$summary = [ordered]@{
    schema_version = 'layertrace.v0341.review.fuzz-results.v1'
    platform_note = 'Windows x86-64 GNU/libFuzzer; no Linux/ASan/MSVC claim'
    binary = 'independent-review-v0341-r1/fuzz/similarity-v0341-review.exe'
    binary_sha256 = $exeHash
    binary_bytes = (Get-Item $exe).Length
    libfuzzer_archive_sha256 = $archiveHash
    smoke = [ordered]@{ command = $smokeArgs; exit_code = $smoke.exit_code; duration_s = [math]::Round($smoke.duration_s, 2); seed_files = $trackedSeeds.Count; corpus_files_after = @(Get-ChildItem $smokeCorpus -File).Count; artifact_files = $smokeArtifactFiles.Count; directed_seed_present = (Test-Path (Join-Path $smokeCorpus $seedName)) }
    campaign = [ordered]@{ command = $argString; exit_code = $full.exit_code; duration_s = [math]::Round($full.duration_s, 2); executions = if ($executions) { [int64]$executions } else { 0 }; average_exec_per_sec = if ($execPerSec) { [int64]$execPerSec } else { 0 }; new_units_added = if ($newUnits) { [int64]$newUnits } else { 0 }; number_of_pcs = if ($pcs) { [int64]$pcs } else { 0 }; coverage_cov = if ($covFt.Success) { [int64]$covFt.Groups[1].Value } else { 0 }; coverage_ft = if ($covFt.Success) { [int64]$covFt.Groups[2].Value } else { 0 }; peak_rss_mb = if ($rss) { [int64]$rss } else { 0 }; external_peak_working_set_mb = [math]::Round($full.peak_ws / 1MB, 3); prior_v031_corpus_files = $priorFiles; seed_files_after_copy = $combinedFiles; corpus_files_after = @(Get-ChildItem $corpus -File).Count; directed_seed_present = (Test-Path (Join-Path $corpus $seedName)); crashes = $crash; timeouts = $timeout; oom = $oom; artifact_files = $artifactFiles.Count; status = if ($full.exit_code -eq 0 -and $crash -eq 0 -and $timeout -eq 0 -and $oom -eq 0 -and $artifactFiles.Count -eq 0) { 'PASSED' } else { 'FAILED' } }
}
$summary | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $r 'fuzz-results-independent.json') -Encoding UTF8
Write-Output ("CAMPAIGN: exit={0} dur={1:N2}s execs={2} eps={3} crash={4} timeout={5} oom={6} artifacts={7} status={8}" -f $full.exit_code, $full.duration_s, $executions, $execPerSec, $crash, $timeout, $oom, $artifactFiles.Count, $summary.campaign.status)
