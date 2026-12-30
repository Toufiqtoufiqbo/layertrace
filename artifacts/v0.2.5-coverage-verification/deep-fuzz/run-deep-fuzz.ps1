param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string[]]$Targets = @('pe','elf','macho','zip_consistency','layer-engine','report_parsing','graph'),
    [int]$RssLimitMb = 2048,
    [int]$MonitorMemoryCeilingMb = 1536,
    [int]$PerRunTimeoutSeconds = 25
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$v24 = Join-Path $Root 'artifacts\v0.2.4-fuzzing-integrity'
$baselineRoot = Join-Path $v24 'fuzz'
$crashesDir = Join-Path $here 'crashes'
$progressLog = Join-Path $here 'deep-fuzz-progress.log'
New-Item -ItemType Directory -Force -Path $crashesDir | Out-Null
function Write-ProgressLine([string]$Line) {
    $stamp = (Get-Date -Format o)
    Add-Content -Path $progressLog -Value "[$stamp] $Line" -Encoding UTF8
    Write-Output "[$stamp] $Line"
}
$durations = @{
    'pe'=300; 'elf'=300; 'macho'=300; 'zip_consistency'=300
    'layer-engine'=900; 'report_parsing'=900; 'graph'=900
}
function Get-DirStats {
    param([string]$Dir)
    $files = @(Get-ChildItem $Dir -File -ErrorAction SilentlyContinue)
    $bytes = ($files | Measure-Object Length -Sum).Sum
    if ($null -eq $bytes) { $bytes = 0 }
    return [pscustomobject]@{ files = $files.Count; bytes = [long]$bytes }
}
function Get-FirstMatch { param([string]$Text,[string]$Pattern,[string]$Default='NOT_REPORTED') $m=[regex]::Match($Text,$Pattern); if($m.Success){return $m.Groups[1].Value}; return $Default }

if (Test-Path $progressLog) { Remove-Item $progressLog -Force }
Write-ProgressLine "START deep-fuzz targets=$($Targets -join ',')"
$allResults = @()
foreach ($t in $Targets) {
    $duration = [int]$durations[$t]
    if ($duration -le 0) { throw "Unknown target/duration: $t" }
    $targetDir = Join-Path $here $t
    $workingCorpus = Join-Path $targetDir 'corpus'
    $srcCorpus = Join-Path $baselineRoot "$t\corpus"
    $baselineSummary = Get-Content (Join-Path $baselineRoot "$t\summary.json") -Raw | ConvertFrom-Json
    $expectedFiles = [int]$baselineSummary.corpus_after_files
    $expectedBytes = [long]$baselineSummary.corpus_after_bytes
    $exe = Join-Path $Root "fuzz\target\x86_64-pc-windows-gnu\release\$t.exe"
    if (-not (Test-Path $exe)) { throw "Missing fuzz binary: $exe" }
    if (Test-Path $workingCorpus) { throw "Working corpus already exists (refusing to overwrite): $workingCorpus" }
    New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
    $srcBefore = Get-DirStats $srcCorpus
    if ($srcBefore.files -ne $expectedFiles -or $srcBefore.bytes -ne $expectedBytes) {
        throw "Baseline corpus mismatch for ${t}: actual=$($srcBefore.files)/$($srcBefore.bytes) expected=$expectedFiles/$expectedBytes"
    }
    $null = & robocopy.exe $srcCorpus $workingCorpus /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
    if ($LASTEXITCODE -ge 8) { throw "robocopy failed target=$t exit=$LASTEXITCODE" }
    $before = Get-DirStats $workingCorpus
    if ($before.files -ne $expectedFiles -or $before.bytes -ne $expectedBytes) {
        throw "Corpus copy mismatch target=$t copy=$($before.files)/$($before.bytes) expected=$expectedFiles/$expectedBytes"
    }
    $rawOut = Join-Path $targetDir 'raw-stdout.log'
    $rawErr = Join-Path $targetDir 'raw-stderr.log'
    $samplesCsv = Join-Path $targetDir 'resource-samples.csv'
    $artifactPrefix = Join-Path $crashesDir "$t-"
    $argString = "-max_total_time=$duration -print_final_stats=1 -rss_limit_mb=$RssLimitMb -timeout=$PerRunTimeoutSeconds -artifact_prefix=`"$artifactPrefix`" `"$workingCorpus`""
    $binaryHash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
    $binarySize = (Get-Item $exe).Length
    $startedUtc = (Get-Date).ToUniversalTime().ToString('o')
    $monitorMax = $duration + 180
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $exe -ArgumentList $argString -WorkingDirectory $Root -NoNewWindow -PassThru -RedirectStandardOutput $rawOut -RedirectStandardError $rawErr
    $procHandle = $p.Handle
    $samples = New-Object System.Collections.Generic.List[object]
    $peakWs = 0L; $peakCpuPctSystem = 0.0; $peakCorpusFiles = $before.files; $peakLogBytes = 0L; $killReason = ''
    $lastCpuSeconds = 0.0; $lastSampleAt = 0.0; $nextSampleAt = 0.0
    $corpusFiles = $before.files; $corpusBytes = $before.bytes; $nextCorpusAt = 0.0
    while (-not $p.HasExited) {
        $elapsed = $sw.Elapsed.TotalSeconds
        $ws = 0L; $priv = 0L; $cpu = 0.0
        try { $p.Refresh(); $ws = $p.WorkingSet64; $priv = $p.PrivateMemorySize64; $cpu = $p.TotalProcessorTime.TotalSeconds } catch {}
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
            $dCpu = $cpu - $lastCpuSeconds; $dWall = $elapsed - $lastSampleAt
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
            $lastCpuSeconds = $cpu; $lastSampleAt = $elapsed; $nextSampleAt = $elapsed + 2.0
        }
        if (($ws / 1MB) -gt $MonitorMemoryCeilingMb) {
            $killReason = "memory-ceiling-exceeded:$([math]::Round($ws/1MB,1))MB>$($MonitorMemoryCeilingMb)MB"
            try { Stop-Process -Id $p.Id -Force } catch {}
            break
        }
        if ($elapsed -gt $monitorMax) {
            $killReason = "watchdog-timeout:$([math]::Round($elapsed,1))s>$($monitorMax)s"
            try { Stop-Process -Id $p.Id -Force } catch {}
            break
        }
        Start-Sleep -Milliseconds 200
    }
    try { $p.WaitForExit(30000) | Out-Null } catch {}
    $sw.Stop(); $p.Refresh()
    $exitCode = if ($p.HasExited) { [int]$p.ExitCode } else { -999 }
    $finishedUtc = (Get-Date).ToUniversalTime().ToString('o')
    $stdout = if (Test-Path $rawOut) { Get-Content $rawOut -Raw } else { '' }
    $stderr = if (Test-Path $rawErr) { Get-Content $rawErr -Raw } else { '' }
    if ($null -eq $stdout) { $stdout = '' }
    if ($null -eq $stderr) { $stderr = '' }
    $combined = $stdout + "`n" + $stderr
    $after = Get-DirStats $workingCorpus
    $newCorpus = $after.files - $before.files
    Get-ChildItem $workingCorpus -File | Sort-Object FullName | ForEach-Object {
        "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
    } | Set-Content (Join-Path $targetDir 'corpus-manifest.sha256') -Encoding ASCII
    $artifactFiles = @(Get-ChildItem $crashesDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$t-*" })
    $crashArtifacts = @($artifactFiles | Where-Object { $_.Name -match 'crash-' })
    $timeoutArtifacts = @($artifactFiles | Where-Object { $_.Name -match 'timeout-|slow-unit-' })
    $oomArtifacts = @($artifactFiles | Where-Object { $_.Name -match 'oom-|out-of-memory' })
    $timeoutMarkers = ([regex]::Matches($combined, 'ERROR: libFuzzer: timeout')).Count
    $oomMarkers = ([regex]::Matches($combined, 'ERROR: libFuzzer: out-of-memory')).Count
    $crashMarkers = ([regex]::Matches($combined, 'ERROR: libFuzzer: deadly signal|ERROR: libFuzzer: fuzz target exited|ERROR: libFuzzer: libFuzzer encountered a fatal error')).Count
    $crashCount = $crashArtifacts.Count + $crashMarkers
    $timeoutCount = $timeoutArtifacts.Count + $timeoutMarkers
    $oomCount = $oomArtifacts.Count + $oomMarkers
    $doneMatches = [regex]::Matches($combined, 'cov:\s*(\d+)\s+ft:\s*(\d+)\s+corp:\s*(\d+)/(\d+)')
    $finalCov='NOT_REPORTED'; $finalFt='NOT_REPORTED'; $finalCorp='NOT_REPORTED'
    if ($doneMatches.Count -gt 0) { $last=$doneMatches[$doneMatches.Count-1]; $finalCov=$last.Groups[1].Value; $finalFt=$last.Groups[2].Value; $finalCorp=$last.Groups[3].Value + '/' + $last.Groups[4].Value }
    $executions = Get-FirstMatch -Text $combined -Pattern 'stat::number_of_executed_units:\s+(\d+)'
    $avgExec = Get-FirstMatch -Text $combined -Pattern 'stat::average_exec_per_sec:\s+(\d+)'
    $newUnits = Get-FirstMatch -Text $combined -Pattern 'stat::new_units_added:\s+(\d+)'
    $peakRss = Get-FirstMatch -Text $combined -Pattern 'stat::peak_rss_mb:\s+(\d+)'
    $seed = Get-FirstMatch -Text $combined -Pattern 'INFO: Seed:\s+(\d+)'
    $inlineCounters = Get-FirstMatch -Text $combined -Pattern '\((\d+) inline 8-bit counters\)'
    $pcTablePcs = Get-FirstMatch -Text $combined -Pattern '\((\d+) PCs\)'
    $doneLineMatch = [regex]::Match($combined, 'Done\s+(\d+)\s+runs\s+in\s+(\d+)\s+second')
    $doneRuns = if ($doneLineMatch.Success) { $doneLineMatch.Groups[1].Value } else { 'NOT_REPORTED' }
    $doneSeconds = if ($doneLineMatch.Success) { $doneLineMatch.Groups[2].Value } else { 'NOT_REPORTED' }
    $rawOutBytes = if (Test-Path $rawOut) { (Get-Item $rawOut).Length } else { 0 }
    $rawErrBytes = if (Test-Path $rawErr) { (Get-Item $rawErr).Length } else { 0 }
    $status = if ($exitCode -eq 0 -and $crashCount -eq 0 -and $timeoutCount -eq 0 -and $oomCount -eq 0 -and [string]::IsNullOrEmpty($killReason)) { 'EXECUTED AND PASSED' } else { 'EXECUTED AND FAILED' }
    $record = [pscustomobject]@{
        target=$t; binary=$exe; binary_sha256=$binaryHash; binary_bytes=$binarySize
        started_utc=$startedUtc; finished_utc=$finishedUtc; duration_s=[math]::Round($sw.Elapsed.TotalSeconds,2)
        max_total_time_s=$duration; per_run_timeout_s=$PerRunTimeoutSeconds; libfuzzer_rss_limit_mb=$RssLimitMb
        monitor_memory_ceiling_mb=$MonitorMemoryCeilingMb; monitor_max_seconds=$monitorMax
        command="`"$exe`" $argString"
        baseline_corpus_source=$srcCorpus; working_corpus=$workingCorpus
        corpus_before_files=$before.files; corpus_before_bytes=$before.bytes
        corpus_after_files=$after.files; corpus_after_bytes=$after.bytes; new_corpus_entries=$newCorpus
        peak_corpus_files_sampled=$peakCorpusFiles
        raw_stdout_bytes=$rawOutBytes; raw_stderr_bytes=$rawErrBytes; peak_raw_log_bytes=$peakLogBytes
        exit_code=$exitCode; kill_reason=$killReason; peak_working_set_mb=[math]::Round($peakWs/1MB,1)
        peak_cpu_pct_system=[math]::Round($peakCpuPctSystem,1); samples=$samples.Count
        executions=$executions; average_exec_per_sec=$avgExec; new_units_added=$newUnits
        libfuzzer_peak_rss_mb=$peakRss; done_runs=$doneRuns; done_seconds=$doneSeconds; seed=$seed
        coverage_final_cov=$finalCov; coverage_final_ft=$finalFt; coverage_final_corp=$finalCorp
        inline_8bit_counters=$inlineCounters; pc_table_pcs=$pcTablePcs
        crashes=$crashCount; timeout_count=$timeoutCount; oom_count=$oomCount
        crash_artifacts=$crashArtifacts.Count; timeout_artifacts=$timeoutArtifacts.Count; oom_artifacts=$oomArtifacts.Count
        status=$status
    }
    $record | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $targetDir 'summary.json') -Encoding UTF8
    $samples | Export-Csv -Path $samplesCsv -NoTypeInformation -Encoding UTF8
    $header = @(
        '=== V0.2.5 Deep Native Windows Fuzzing ===',
        "target=$t", "binary=$exe", "binary_sha256=$binaryHash binary_bytes=$binarySize",
        'sanitizer=ASan NOT AVAILABLE on x86_64-pc-windows-gnu (cargo-fuzz -s none)',
        "started_utc=$startedUtc", "command=`"$exe`" $argString",
        "baseline_corpus=$srcCorpus (read-only V0.2.4 extended corpus; copied to $workingCorpus)",
        "corpus_before_files=$($before.files) corpus_before_bytes=$($before.bytes)",
        "limits=max_total_time=${duration}s timeout_per_run=${PerRunTimeoutSeconds}s libfuzzer_rss_limit=${RssLimitMb}MB monitor_memory_ceiling=${MonitorMemoryCeilingMb}MB monitor_max_wall=${monitorMax}s",
        '--- begin libFuzzer output ---'
    ) -join "`n"
    $trailer = @(
        '--- end libFuzzer output ---',
        "finished_utc=$finishedUtc", "duration_s=$($record.duration_s)", "exit_code=$exitCode", "kill_reason=$killReason",
        "peak_working_set_mb=$($record.peak_working_set_mb)", "peak_cpu_pct_system=$($record.peak_cpu_pct_system)",
        "corpus_after_files=$($after.files) corpus_after_bytes=$($after.bytes) new_corpus_entries=$newCorpus",
        "coverage_final_cov=$finalCov coverage_final_ft=$finalFt coverage_final_corp=$finalCorp",
        "executions=$executions average_exec_per_sec=$avgExec new_units_added=$newUnits libfuzzer_peak_rss_mb=$peakRss seed=$seed",
        "crashes=$crashCount timeout_count=$timeoutCount oom_count=$oomCount status=$status"
    ) -join "`n"
    Set-Content -Path (Join-Path $targetDir 'run.log') -Value ($header + "`n--- stdout ---`n" + $stdout + "`n--- stderr ---`n" + $stderr + "`n" + $trailer) -Encoding UTF8
    $srcAfter = Get-DirStats $srcCorpus
    if ($srcAfter.files -ne $srcBefore.files -or $srcAfter.bytes -ne $srcBefore.bytes) { throw "Read-only baseline corpus changed for $t!" }
    $allResults += $record
    Write-ProgressLine ("DONE target={0} exit={1} dur={2}s cov={3} ft={4} exec={5} exec/s={6} new={7} files={8}->{9} bytes={10}->{11} peakWS={12}MB crashes={13} timeouts={14} oom={15} status={16}" -f $t,$exitCode,$record.duration_s,$finalCov,$finalFt,$executions,$avgExec,$newCorpus,$before.files,$after.files,$before.bytes,$after.bytes,$record.peak_working_set_mb,$crashCount,$timeoutCount,$oomCount,$status)
}
$allResults | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $here 'deep-fuzz-results.json') -Encoding UTF8
Write-ProgressLine "ALL DONE targets=$($allResults.Count)"
