$ErrorActionPreference = 'Stop'
Set-Location 'C:\Users\Rahim\Documents\Default Project\layertrace'
$root = 'artifacts\v0.3.1-similarity-evaluation'
$fuzzLogs = Join-Path $root 'fuzz'
New-Item -ItemType Directory -Force -Path $fuzzLogs | Out-Null
$work = 'D:\v031-corpus\fuzz-run'
$corpus = Join-Path $work 'corpus-similarity'
$runDir = Join-Path $work 'run'
$artifactDir = Join-Path $work 'artifacts'
if (Test-Path $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Force -Path $corpus,$runDir,$artifactDir | Out-Null
Copy-Item 'fuzz\seeds\similarity\*' $corpus -Force
$beforeFiles = (Get-ChildItem $corpus -File).Count
$built = 'D:\v30fuzz-v031\x86_64-pc-windows-gnu\release\similarity.exe'
if (!(Test-Path $built)) { throw "missing built fuzzer $built" }
$exe = Join-Path $fuzzLogs 'similarity-v031.exe'
Copy-Item $built $exe -Force
$exeHash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
$archive = 'artifacts\v0.2.6-instrumentation-hardening\candidate-patches\libfuzzer\libfuzzer-hardened.a'
$archiveHash = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLower()
$artifactPrefix = ($artifactDir -replace '\\','/') + '/'
$argString = "-max_total_time=300 -rss_limit_mb=2048 -timeout=25 -seed=1 -print_final_stats=1 -artifact_prefix=$artifactPrefix `"$corpus`""
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $exe
$psi.WorkingDirectory = $runDir
$psi.Arguments = $argString
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true
$started = Get-Date
$proc = [System.Diagnostics.Process]::Start($psi)
$stdoutTask = $proc.StandardOutput.ReadToEndAsync()
$stderrTask = $proc.StandardError.ReadToEndAsync()
$peakWs = [int64]0
$peakCpu = 0.0
$samples = 0
$lastCpu = [int64]0
while (-not $proc.HasExited) {
    try {
        $proc.Refresh()
        $ws = [int64]$proc.WorkingSet64
        if ($ws -gt $peakWs) { $peakWs = $ws }
        $cpu = [int64]$proc.TotalProcessorTime.Ticks
        $lastCpu = $cpu
        $samples++
    } catch { }
    Start-Sleep -Milliseconds 500
}
$proc.WaitForExit()
$exitCode = $proc.ExitCode
$stdoutText = $stdoutTask.Result
$stderrText = $stderrTask.Result
$elapsed = ((Get-Date) - $started).TotalSeconds
$combined = $stdoutText + "`n" + $stderrText
Set-Content -Path (Join-Path $fuzzLogs 'similarity-300s.stdout.log') -Value $stdoutText -Encoding UTF8
Set-Content -Path (Join-Path $fuzzLogs 'similarity-300s.stderr.log') -Value $stderrText -Encoding UTF8
Set-Content -Path (Join-Path $fuzzLogs 'similarity-300s.log') -Value $combined -Encoding UTF8
function Get-Stat([string]$pattern, [string]$text) {
    $m = [regex]::Match($text, $pattern)
    if ($m.Success) { return $m.Groups[1].Value } else { return $null }
}
$executions = Get-Stat 'stat::number_of_executed_units:\s*(\d+)' $combined
$execPerSec = Get-Stat 'stat::average_exec_per_sec:\s*(\d+)' $combined
$newUnits = Get-Stat 'stat::new_units_added:\s*(\d+)' $combined
$pcs = Get-Stat 'PC tables \((\d+) PCs\)' $combined
$rss = Get-Stat 'stat::peak_rss_mb:\s*(\d+)' $combined
$covFt = [regex]::Match($combined, 'cov:\s*(\d+)\s+ft:\s*(\d+)')
$artifactFiles = @(Get-ChildItem $artifactDir -File -ErrorAction SilentlyContinue)
$crashCount = @($artifactFiles | Where-Object { $_.Name -like 'crash-*' }).Count
$timeoutCount = @($artifactFiles | Where-Object { $_.Name -like 'timeout-*' }).Count
$oomCount = @($artifactFiles | Where-Object { $_.Name -like 'oom-*' }).Count
$afterFiles = (Get-ChildItem $corpus -File).Count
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
$passed = ($exitCode -eq 0 -and $crashCount -eq 0 -and $timeoutCount -eq 0 -and $oomCount -eq 0)
$summary = [ordered]@{
    target = 'similarity'
    campaign_seconds = 300
    libfuzzer_archive_sha256 = $archiveHash
    binary_sha256 = $exeHash
    binary_bytes = (Get-Item $exe).Length
    command = $argString
    rss_limit_mb = 2048
    timeout_s = 25
    seed = 1
    exit_code = $exitCode
    duration_s = [math]::Round($elapsed, 2)
    executions = if ($executions) { [int64]$executions } else { 0 }
    average_exec_per_sec = if ($execPerSec) { [int64]$execPerSec } else { 0 }
    new_units_added = if ($newUnits) { [int64]$newUnits } else { 0 }
    number_of_pcs = if ($pcs) { [int64]$pcs } else { 0 }
    coverage_cov = if ($covFt.Success) { [int64]$covFt.Groups[1].Value } else { 0 }
    coverage_ft = if ($covFt.Success) { [int64]$covFt.Groups[2].Value } else { 0 }
    peak_rss_mb = if ($rss) { [int64]$rss } else { 0 }
    external_peak_working_set_mb = [math]::Round($peakWs / 1MB, 3)
    external_samples = $samples
    corpus_seed_files = $beforeFiles
    corpus_files_after = $afterFiles
    corpus_bytes_after = if ($afterBytes) { [int64]$afterBytes } else { 0 }
    new_corpus_entries = $afterFiles - $beforeFiles
    artifact_files = $artifactFiles.Count
    crashes = $crashCount
    timeouts = $timeoutCount
    oom = $oomCount
    status = if ($passed) { 'PASSED' } else { 'FAILED' }
    log = 'fuzz/similarity-300s.log'
}
$summary | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $fuzzLogs 'similarity-fuzz-results.json') -Encoding UTF8
Write-Output ($summary | ConvertTo-Json -Depth 6)
