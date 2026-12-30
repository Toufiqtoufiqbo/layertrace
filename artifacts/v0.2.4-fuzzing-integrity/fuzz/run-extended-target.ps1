param(
    [Parameter(Mandatory=$true)][string]$Target,
    [int]$DurationSeconds = 300,
    [int]$RssLimitMb = 2048,
    [int]$MonitorMemoryCeilingMb = 1536,
    [int]$MonitorMaxSeconds = 420,
    [int]$PerRunTimeoutSeconds = 25,
    [string]$Root = (Get-Location).Path
)

$ErrorActionPreference = 'Stop'
$v24 = Join-Path $Root 'artifacts\v0.2.4-fuzzing-integrity'
$targetDir = Join-Path $v24 "fuzz\$Target"
$workingCorpus = Join-Path $targetDir 'corpus'
$originalCorpus = Join-Path $Root "fuzz\corpus\$Target"
$crashesDir = Join-Path $v24 'crashes'
$exe = Join-Path $Root "fuzz\target\x86_64-pc-windows-gnu\release\$Target.exe"
$rawOut = Join-Path $targetDir 'raw-stdout.log'
$rawErr = Join-Path $targetDir 'raw-stderr.log'
$logPath = Join-Path $targetDir 'run.log'
$summaryPath = Join-Path $targetDir 'summary.json'
$samplesPath = Join-Path $targetDir 'resource-samples.csv'
$manifestPath = Join-Path $targetDir 'corpus-manifest.sha256'

if (-not (Test-Path $exe)) { throw "Missing fuzz binary: $exe" }
if (-not (Test-Path $originalCorpus)) { throw "Missing original corpus: $originalCorpus" }
if (Test-Path $workingCorpus) { throw "Working corpus already exists (refusing to overwrite): $workingCorpus" }
New-Item -ItemType Directory -Force -Path $targetDir, $crashesDir | Out-Null

function Get-DirStats {
    param([string]$Dir)
    $files = @(Get-ChildItem $Dir -File -ErrorAction SilentlyContinue)
    $bytes = ($files | Measure-Object Length -Sum).Sum
    if ($null -eq $bytes) { $bytes = 0 }
    return [pscustomobject]@{ files = $files.Count; bytes = [long]$bytes }
}

# Preserve original V0.2.3 corpus by copying it into the separate V0.2.4 output dir.
$null = & robocopy.exe $originalCorpus $workingCorpus /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
$rcCode = $LASTEXITCODE
if ($rcCode -ge 8) { throw "robocopy failed with exit code $rcCode" }
$before = Get-DirStats $workingCorpus
$originalBefore = Get-DirStats $originalCorpus
if ($before.files -ne $originalBefore.files -or $before.bytes -ne $originalBefore.bytes) { throw "Corpus copy mismatch original=$($originalBefore.files)/$($originalBefore.bytes) copy=$($before.files)/$($before.bytes)" }

$crashesBefore = @(Get-ChildItem $crashesDir -File -ErrorAction SilentlyContinue).Count
$artifactPrefix = Join-Path $crashesDir "$Target-"
$argString = "-max_total_time=$DurationSeconds -print_final_stats=1 -rss_limit_mb=$RssLimitMb -timeout=$PerRunTimeoutSeconds -artifact_prefix=`"$artifactPrefix`" `"$workingCorpus`""
$binaryHash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
$binarySize = (Get-Item $exe).Length
$startedUtc = (Get-Date).ToUniversalTime().ToString('o')
$sw = [System.Diagnostics.Stopwatch]::StartNew()

$p = Start-Process -FilePath $exe -ArgumentList $argString -WorkingDirectory $Root -NoNewWindow -PassThru -RedirectStandardOutput $rawOut -RedirectStandardError $rawErr
$procHandle = $p.Handle
$samples = New-Object System.Collections.Generic.List[object]
$peakWs = 0L
$peakCpuPctSystem = 0.0
$peakCorpusFiles = $before.files
$peakLogBytes = 0L
$killReason = ''
$lastCpuSeconds = 0.0
$lastSampleAt = 0.0
$lastCorpusCheck = -10.0
$corpusFiles = $before.files
$corpusBytes = $before.bytes
$nextSampleAt = 0.0
$nextCorpusAt = 0.0

while (-not $p.HasExited) {
    $elapsed = $sw.Elapsed.TotalSeconds
    $ws = 0L; $priv = 0L; $cpu = 0.0
    try {
        $p.Refresh()
        $ws = $p.WorkingSet64
        $priv = $p.PrivateMemorySize64
        $cpu = $p.TotalProcessorTime.TotalSeconds
    } catch {}
    if ($ws -gt $peakWs) { $peakWs = $ws }
    if ($elapsed -ge $nextCorpusAt) {
        $cs = Get-DirStats $workingCorpus
        $corpusFiles = $cs.files; $corpusBytes = $cs.bytes
        if ($corpusFiles -gt $peakCorpusFiles) { $peakCorpusFiles = $corpusFiles }
        $nextCorpusAt = $elapsed + 5.0
    }
    $outLen = 0L; $errLen = 0L
    try { if (Test-Path $rawOut) { $outLen = (Get-Item $rawOut).Length } } catch {}
    try { if (Test-Path $rawErr) { $errLen = (Get-Item $rawErr).Length } } catch {}
    $logLen = $outLen + $errLen
    if ($logLen -gt $peakLogBytes) { $peakLogBytes = $logLen }

    if ($elapsed -ge $nextSampleAt) {
        $dCpu = $cpu - $lastCpuSeconds
        $dWall = $elapsed - $lastSampleAt
        $cpuPctSystem = if ($dWall -gt 0) { ($dCpu / $dWall) * 100.0 / [Environment]::ProcessorCount } else { 0.0 }
        if ($cpuPctSystem -gt $peakCpuPctSystem) { $peakCpuPctSystem = $cpuPctSystem }
        $samples.Add([pscustomobject]@{
            elapsed_s = [math]::Round($elapsed, 1)
            working_set_mb = [math]::Round($ws / 1MB, 1)
            private_mb = [math]::Round($priv / 1MB, 1)
            cpu_seconds = [math]::Round($cpu, 2)
            cpu_pct_system = [math]::Round($cpuPctSystem, 1)
            corpus_files = $corpusFiles
            corpus_bytes = $corpusBytes
            raw_log_bytes = $logLen
        })
        $lastCpuSeconds = $cpu
        $lastSampleAt = $elapsed
        $nextSampleAt = $elapsed + 2.0
    }

    if (($ws / 1MB) -gt $MonitorMemoryCeilingMb) {
        $killReason = "memory-ceiling-exceeded:$([math]::Round($ws / 1MB,1))MB>$($MonitorMemoryCeilingMb)MB"
        try { Stop-Process -Id $p.Id -Force } catch {}
        break
    }
    if ($elapsed -gt $MonitorMaxSeconds) {
        $killReason = "watchdog-timeout:$([math]::Round($elapsed,1))s>$($MonitorMaxSeconds)s"
        try { Stop-Process -Id $p.Id -Force } catch {}
        break
    }
    Start-Sleep -Milliseconds 200
}

try { $p.WaitForExit(30000) | Out-Null } catch {}
$sw.Stop()
$p.Refresh()
$exitCode = if ($p.HasExited) { [int]$p.ExitCode } else { -999 }
$duration = [math]::Round($sw.Elapsed.TotalSeconds, 2)
$finishedUtc = (Get-Date).ToUniversalTime().ToString('o')
$stdout = if (Test-Path $rawOut) { Get-Content $rawOut -Raw } else { '' }
$stderr = if (Test-Path $rawErr) { Get-Content $rawErr -Raw } else { '' }
if ($null -eq $stdout) { $stdout = '' }
if ($null -eq $stderr) { $stderr = '' }
$combined = "$stdout`n$stderr"
$after = Get-DirStats $workingCorpus
$newCorpus = $after.files - $before.files

# Corpus manifest after run (working copy only)
Get-ChildItem $workingCorpus -File | Sort-Object FullName | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
} | Set-Content $manifestPath -Encoding ASCII

$newCrashFiles = @(Get-ChildItem $crashesDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$Target-*" })
$crashArtifacts = @($newCrashFiles | Where-Object { $_.Name -match 'crash-' })
$timeoutArtifacts = @($newCrashFiles | Where-Object { $_.Name -match 'timeout-|slow-unit-' })
$oomArtifacts = @($newCrashFiles | Where-Object { $_.Name -match 'oom-|out-of-memory' })
$timeoutMarkers = ([regex]::Matches($combined, 'ERROR: libFuzzer: timeout')).Count
$oomMarkers = ([regex]::Matches($combined, 'ERROR: libFuzzer: out-of-memory')).Count
$crashMarkers = ([regex]::Matches($combined, 'ERROR: libFuzzer: deadly signal|ERROR: libFuzzer: fuzz target exited|ERROR: libFuzzer: libFuzzer encountered a fatal error')).Count
$crashCount = $crashArtifacts.Count + $crashMarkers
$timeoutCount = $timeoutArtifacts.Count + $timeoutMarkers
$oomCount = $oomArtifacts.Count + $oomMarkers
$allCrashesAfter = @(Get-ChildItem $crashesDir -File -ErrorAction SilentlyContinue).Count

function Get-FirstMatch {
    param([string]$Text, [string]$Pattern, [string]$Default = 'NOT_REPORTED')
    $m = [regex]::Match($Text, $Pattern)
    if ($m.Success) { return $m.Groups[1].Value }
    return $Default
}
$doneMatches = [regex]::Matches($combined, 'cov:\s*(\d+)\s+ft:\s*(\d+)\s+corp:\s*(\d+)/(\d+)')
$finalCov = 'NOT_REPORTED'; $finalFt = 'NOT_REPORTED'; $finalCorp = 'NOT_REPORTED'
if ($doneMatches.Count -gt 0) {
    $last = $doneMatches[$doneMatches.Count - 1]
    $finalCov = $last.Groups[1].Value; $finalFt = $last.Groups[2].Value; $finalCorp = $last.Groups[3].Value + '/' + $last.Groups[4].Value
}
$inlineCounters = Get-FirstMatch -Text $combined -Pattern '\((\d+) inline 8-bit counters\)'
$pcTablePcs = Get-FirstMatch -Text $combined -Pattern '\((\d+) PCs\)'
$executions = Get-FirstMatch -Text $combined -Pattern 'stat::number_of_executed_units:\s+(\d+)'
$avgExec = Get-FirstMatch -Text $combined -Pattern 'stat::average_exec_per_sec:\s+(\d+)'
$newUnits = Get-FirstMatch -Text $combined -Pattern 'stat::new_units_added:\s+(\d+)'
$peakRss = Get-FirstMatch -Text $combined -Pattern 'stat::peak_rss_mb:\s+(\d+)'
$doneLineMatch = [regex]::Match($combined, 'Done\s+(\d+)\s+runs\s+in\s+(\d+)\s+second')
$doneRuns = if ($doneLineMatch.Success) { $doneLineMatch.Groups[1].Value } else { 'NOT_REPORTED' }
$doneSeconds = if ($doneLineMatch.Success) { $doneLineMatch.Groups[2].Value } else { 'NOT_REPORTED' }

if ($exitCode -eq 0 -and $crashCount -eq 0 -and $timeoutCount -eq 0 -and $oomCount -eq 0 -and [string]::IsNullOrEmpty($killReason)) {
    $status = 'EXECUTED AND PASSED'
} else {
    $status = 'EXECUTED AND FAILED'
}

$record = [pscustomobject]@{
    target = $Target
    binary = $exe
    binary_sha256 = $binaryHash
    binary_bytes = $binarySize
    build_result = 'cargo +nightly-x86_64-pc-windows-gnu fuzz build -s none (build-check.log exit 0); existing V0.2.3 GNU/libFuzzer binary used'
    started_utc = $startedUtc
    finished_utc = $finishedUtc
    duration_s = $duration
    max_total_time_s = $DurationSeconds
    per_run_timeout_s = $PerRunTimeoutSeconds
    libfuzzer_rss_limit_mb = $RssLimitMb
    monitor_memory_ceiling_mb = $MonitorMemoryCeilingMb
    monitor_max_seconds = $MonitorMaxSeconds
    command = "`"$exe`" $argString"
    original_corpus = $originalCorpus
    working_corpus = $workingCorpus
    corpus_before_files = $before.files
    corpus_before_bytes = $before.bytes
    corpus_after_files = $after.files
    corpus_after_bytes = $after.bytes
    new_corpus_entries = $newCorpus
    peak_corpus_files_sampled = $peakCorpusFiles
    raw_stdout_bytes = $stdout.Length
    raw_stderr_bytes = $stderr.Length
    peak_raw_log_bytes = $peakLogBytes
    exit_code = $exitCode
    kill_reason = $killReason
    peak_working_set_mb = [math]::Round($peakWs / 1MB, 1)
    peak_cpu_pct_system = [math]::Round($peakCpuPctSystem, 1)
    executions = $executions
    average_exec_per_sec = $avgExec
    new_units_added = $newUnits
    libfuzzer_peak_rss_mb = $peakRss
    done_runs = $doneRuns
    done_seconds = $doneSeconds
    coverage_final_cov = $finalCov
    coverage_final_ft = $finalFt
    coverage_final_corp = $finalCorp
    inline_8bit_counters = $inlineCounters
    pc_table_pcs = $pcTablePcs
    crashes = $crashCount
    timeout_count = $timeoutCount
    oom_count = $oomCount
    crashes_dir_files_before = $crashesBefore
    crashes_dir_files_after = $allCrashesAfter
    status = $status
    samples = $samples.Count
}
$record | ConvertTo-Json -Depth 5 | Set-Content $summaryPath -Encoding UTF8
$samples | Export-Csv -Path $samplesPath -NoTypeInformation -Encoding UTF8

$header = @(
    '=== V0.2.4 Extended Native Windows Fuzzing ===',
    "target=$Target",
    "binary=$exe",
    "binary_sha256=$binaryHash binary_bytes=$binarySize",
    "build_status=EXECUTED AND PASSED (cargo-fuzz build check exit 0; existing V0.2.3 GNU/libFuzzer binary with local patched runtime)",
    'sanitizer=ASan NOT AVAILABLE on x86_64-pc-windows-gnu (built with -s none)',
    "started_utc=$startedUtc",
    "command=`"$exe`" $argString",
    "original_corpus=fuzz\corpus\$Target (preserved read-only; not passed to fuzzer)",
    "working_corpus=artifacts\v0.2.4-fuzzing-integrity\fuzz\$Target\corpus (separate V0.2.4 output copy)",
    "corpus_before_files=$($before.files) corpus_before_bytes=$($before.bytes)",
    "limits=max_total_time=${DurationSeconds}s timeout_per_run=${PerRunTimeoutSeconds}s libfuzzer_rss_limit=${RssLimitMb}MB monitor_memory_ceiling=${MonitorMemoryCeilingMb}MB monitor_max_wall=${MonitorMaxSeconds}s",
    '--- begin libFuzzer stdout ---'
) -join "`n"
$trailer = @(
    '--- end libFuzzer stdout ---',
    '--- begin libFuzzer stderr ---',
    $stderr.TrimEnd(),
    '--- end libFuzzer stderr ---',
    "finished_utc=$finishedUtc",
    "duration_s=$duration",
    "exit_code=$exitCode",
    "kill_reason=$killReason",
    "peak_working_set_mb=$([math]::Round($peakWs / 1MB, 1))",
    "peak_cpu_pct_system=$([math]::Round($peakCpuPctSystem, 1)) peak_cpu_pct_single_core=$([math]::Round($peakCpuPctSystem * [Environment]::ProcessorCount, 1))",
    "corpus_after_files=$($after.files) corpus_after_bytes=$($after.bytes) new_corpus_entries=$newCorpus",
    "raw_stdout_bytes=$($stdout.Length) raw_stderr_bytes=$($stderr.Length) peak_raw_log_bytes=$peakLogBytes",
    "coverage_final_cov=$finalCov coverage_final_ft=$finalFt coverage_final_corp=$finalCorp",
    "inline_8bit_counters=$inlineCounters pc_table_pcs=$pcTablePcs",
    "executions=$executions average_exec_per_sec=$avgExec new_units_added=$newUnits libfuzzer_peak_rss_mb=$peakRss",
    "crashes=$crashCount timeout_count=$timeoutCount oom_count=$oomCount crashes_dir_files_after=$allCrashesAfter",
    "status=$status"
) -join "`n"
Set-Content -Path $logPath -Value ($header + "`n" + $stdout + "`n" + $trailer) -Encoding UTF8

Write-Output ("{0} exit={1} duration={2}s kill='{3}' exec={4} exec/s={5} cov={6} ft={7} corp={8} files={9}->{10} (+{11}) peak_ws={12}MB peak_cpu_sys={13}% crashes={14} timeouts={15} oom={16} status={17}" -f $Target, $exitCode, $duration, $killReason, $executions, $avgExec, $finalCov, $finalFt, $finalCorp, $before.files, $after.files, $newCorpus, $record.peak_working_set_mb, $record.peak_cpu_pct_system, $crashCount, $timeoutCount, $oomCount, $status)
if ($exitCode -ne 0 -or $status -ne 'EXECUTED AND PASSED') { exit 1 }