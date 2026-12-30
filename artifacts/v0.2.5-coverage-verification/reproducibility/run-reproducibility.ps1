param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string[]]$Targets = @('pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph'),
    [int]$DurationSeconds = 60,
    [int]$Repetitions = 3,
    [int]$RssLimitMb = 2048,
    [int]$MonitorMemoryCeilingMb = 1536,
    [int]$PerRunTimeoutSeconds = 25
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$baselineRoot = Join-Path $Root 'artifacts\v0.2.4-fuzzing-integrity\fuzz'
$progressLog = Join-Path $here 'reproducibility-progress.log'
function Write-ProgressLine([string]$Line) {
    $stamp = (Get-Date -Format o)
    Add-Content -Path $progressLog -Value "[$stamp] $Line" -Encoding UTF8
    Write-Output "[$stamp] $Line"
}

function Get-DirStats {
    param([string]$Dir)
    $files = @(Get-ChildItem $Dir -File -ErrorAction SilentlyContinue)
    $bytes = ($files | Measure-Object Length -Sum).Sum
    if ($null -eq $bytes) { $bytes = 0 }
    return [pscustomobject]@{ files = $files.Count; bytes = [long]$bytes }
}

function Invoke-FuzzerRun {
    param(
        [string]$Exe, [string]$Arguments, [string]$WorkingDir,
        [string]$RawOut, [string]$RawErr, [string]$SamplesCsv,
        [int]$MonitorMaxSeconds
    )
    $startedUtc = (Get-Date).ToUniversalTime().ToString('o')
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -WorkingDirectory $WorkingDir -NoNewWindow -PassThru -RedirectStandardOutput $RawOut -RedirectStandardError $RawErr
    $procHandle = $p.Handle
    $samples = New-Object System.Collections.Generic.List[object]
    $peakWs = 0L
    $killReason = ''
    $lastCpu = 0.0; $lastSampleAt = 0.0; $nextSampleAt = 0.0
    while (-not $p.HasExited) {
        $elapsed = $sw.Elapsed.TotalSeconds
        $ws = 0L; $priv = 0L; $cpu = 0.0
        try { $p.Refresh(); $ws = $p.WorkingSet64; $priv = $p.PrivateMemorySize64; $cpu = $p.TotalProcessorTime.TotalSeconds } catch {}
        if ($ws -gt $peakWs) { $peakWs = $ws }
        if ($elapsed -ge $nextSampleAt) {
            $samples.Add([pscustomobject]@{
                elapsed_s = [math]::Round($elapsed, 2)
                working_set_mb = [math]::Round($ws / 1MB, 1)
                private_mb = [math]::Round($priv / 1MB, 1)
                cpu_seconds = [math]::Round($cpu, 2)
            })
            $nextSampleAt = $elapsed + 2.0
        }
        if (($ws / 1MB) -gt $MonitorMemoryCeilingMb) {
            $killReason = "memory-ceiling-exceeded:$([math]::Round($ws/1MB,1))MB>$($MonitorMemoryCeilingMb)MB"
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
    $sw.Stop(); $p.Refresh()
    $exitCode = if ($p.HasExited) { [int]$p.ExitCode } else { -999 }
    $finishedUtc = (Get-Date).ToUniversalTime().ToString('o')
    $stdout = if (Test-Path $RawOut) { Get-Content $RawOut -Raw } else { '' }
    $stderr = if (Test-Path $RawErr) { Get-Content $RawErr -Raw } else { '' }
    if ($null -eq $stdout) { $stdout = '' }
    if ($null -eq $stderr) { $stderr = '' }
    if ($samplesCsv) { $samples | Export-Csv -Path $SamplesCsv -NoTypeInformation -Encoding UTF8 }
    return [pscustomobject]@{
        started_utc=$startedUtc; finished_utc=$finishedUtc; duration_s=[math]::Round($sw.Elapsed.TotalSeconds,2)
        exit_code=$exitCode; kill_reason=$killReason; peak_working_set_mb=[math]::Round($peakWs/1MB,1)
        stdout=$stdout; stderr=$stderr; combined=($stdout + "`n" + $stderr); samples=$samples.Count
    }
}

function Get-FirstMatch { param([string]$Text,[string]$Pattern,[string]$Default='NOT_REPORTED') $m=[regex]::Match($Text,$Pattern); if($m.Success){return $m.Groups[1].Value}; return $Default }

function Parse-FuzzerOutput {
    param([string]$Combined, [string]$CorpusDir, [int]$ExitCode, [string]$KillReason)
    $doneMatches = [regex]::Matches($Combined, 'cov:\s*(\d+)\s+ft:\s*(\d+)\s+corp:\s*(\d+)/(\d+)')
    $finalCov='NOT_REPORTED'; $finalFt='NOT_REPORTED'; $finalCorp='NOT_REPORTED'
    if ($doneMatches.Count -gt 0) { $last=$doneMatches[$doneMatches.Count-1]; $finalCov=$last.Groups[1].Value; $finalFt=$last.Groups[2].Value; $finalCorp=$last.Groups[3].Value + '/' + $last.Groups[4].Value }
    $initMatch = [regex]::Match($Combined, '#\d+\s+INITED cov: (\d+) ft: (\d+) corp: (\d+)/(\d+)')
    $initCov='NOT_REPORTED'; $initFt='NOT_REPORTED'
    if ($initMatch.Success) { $initCov=$initMatch.Groups[1].Value; $initFt=$initMatch.Groups[2].Value }
    $exec = Get-FirstMatch -Text $Combined -Pattern 'stat::number_of_executed_units:\s+(\d+)'
    $avgExec = Get-FirstMatch -Text $Combined -Pattern 'stat::average_exec_per_sec:\s+(\d+)'
    $newUnits = Get-FirstMatch -Text $Combined -Pattern 'stat::new_units_added:\s+(\d+)'
    $peakRss = Get-FirstMatch -Text $Combined -Pattern 'stat::peak_rss_mb:\s+(\d+)'
    $seed = Get-FirstMatch -Text $Combined -Pattern 'INFO: Seed:\s+(\d+)'
    $stats = Get-DirStats $CorpusDir
    $crashMarkers = ([regex]::Matches($Combined, 'ERROR: libFuzzer: deadly signal|ERROR: libFuzzer: fuzz target exited|ERROR: libFuzzer: libFuzzer encountered a fatal error')).Count
    $timeoutMarkers = ([regex]::Matches($Combined, 'ERROR: libFuzzer: timeout')).Count
    $oomMarkers = ([regex]::Matches($Combined, 'ERROR: libFuzzer: out-of-memory')).Count
    $status = if ($ExitCode -eq 0 -and $crashMarkers -eq 0 -and $timeoutMarkers -eq 0 -and $oomMarkers -eq 0 -and [string]::IsNullOrEmpty($KillReason)) { 'EXECUTED AND PASSED' } else { 'EXECUTED AND FAILED' }
    return [pscustomobject]@{
        init_cov=$initCov; init_ft=$initFt; coverage_final_cov=$finalCov; coverage_final_ft=$finalFt; coverage_final_corp=$finalCorp
        executions=$exec; average_exec_per_sec=$avgExec; new_units_added=$newUnits; libfuzzer_peak_rss_mb=$peakRss; seed=$seed
        corpus_file_count=$stats.files; corpus_bytes=$stats.bytes
        crash_markers=$crashMarkers; timeout_markers=$timeoutMarkers; oom_markers=$oomMarkers; status=$status
    }
}

if (Test-Path $progressLog) { Remove-Item $progressLog -Force }
Write-ProgressLine "START reproducibility duration=${DurationSeconds}s reps=$Repetitions targets=$($Targets -join ',')"
$allSummaries = @()

foreach ($t in $Targets) {
    $srcCorpus = Join-Path $baselineRoot "$t\corpus"
    $baselineSummary = Get-Content (Join-Path $baselineRoot "$t\summary.json") -Raw | ConvertFrom-Json
    $expectedFiles = [int]$baselineSummary.corpus_after_files
    $expectedBytes = [long]$baselineSummary.corpus_after_bytes
    $exe = Join-Path $Root "fuzz\target\x86_64-pc-windows-gnu\release\$t.exe"
    $binaryHash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
    $targetDir = Join-Path $here $t
    New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
    $sourceStatsBefore = Get-DirStats $srcCorpus
    if ($sourceStatsBefore.files -ne $expectedFiles -or $sourceStatsBefore.bytes -ne $expectedBytes) {
        throw "Baseline corpus mismatch for ${t}: actual=$($sourceStatsBefore.files)/$($sourceStatsBefore.bytes) expected=$expectedFiles/$expectedBytes"
    }
    Write-ProgressLine "TARGET $t baseline_corpus=$expectedFiles files/$expectedBytes bytes binary_sha256=$binaryHash"
    $runs = @()
    for ($rep = 1; $rep -le $Repetitions; $rep++) {
        $runDir = Join-Path $targetDir ("run-$rep")
        if (Test-Path $runDir) { throw "Refusing to reuse existing run dir: $runDir" }
        $corpusDir = Join-Path $runDir 'corpus'
        $artifactDir = Join-Path $runDir 'artifacts'
        New-Item -ItemType Directory -Force -Path $corpusDir, $artifactDir | Out-Null
        $null = & robocopy.exe $srcCorpus $corpusDir /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
        $rc = $LASTEXITCODE
        if ($rc -ge 8) { throw "robocopy failed target=$t rep=$rep exit=$rc" }
        $copyStats = Get-DirStats $corpusDir
        if ($copyStats.files -ne $expectedFiles -or $copyStats.bytes -ne $expectedBytes) {
            throw "Initial copy mismatch target=$t rep=$rep copy=$($copyStats.files)/$($copyStats.bytes) expected=$expectedFiles/$expectedBytes"
        }
        $rawOut = Join-Path $runDir 'raw-stdout.log'
        $rawErr = Join-Path $runDir 'raw-stderr.log'
        $samplesCsv = Join-Path $runDir 'resource-samples.csv'
        $artifactPrefix = Join-Path $artifactDir "$t-"
        $argString = "-max_total_time=$DurationSeconds -print_final_stats=1 -rss_limit_mb=$RssLimitMb -timeout=$PerRunTimeoutSeconds -seed=1 -shuffle=0 -artifact_prefix=`"$artifactPrefix`" `"$corpusDir`""
        $monitorMax = $DurationSeconds + 180
        Write-ProgressLine "RUN start target=$t rep=$rep duration=${DurationSeconds}s"
        $run = Invoke-FuzzerRun -Exe $exe -Arguments $argString -WorkingDir $Root -RawOut $rawOut -RawErr $rawErr -SamplesCsv $samplesCsv -MonitorMaxSeconds $monitorMax
        $parsed = Parse-FuzzerOutput -Combined $run.combined -CorpusDir $corpusDir -ExitCode $run.exit_code -KillReason $run.kill_reason
        $artifactFiles = @(Get-ChildItem $artifactDir -File -ErrorAction SilentlyContinue)
        $crashArtifacts = @($artifactFiles | Where-Object { $_.Name -match 'crash-' }).Count
        $timeoutArtifacts = @($artifactFiles | Where-Object { $_.Name -match 'timeout-|slow-unit-' }).Count
        $oomArtifacts = @($artifactFiles | Where-Object { $_.Name -match 'oom-|out-of-memory' }).Count
        $rec = [pscustomobject]@{
            target=$t; rep=$rep; binary=$exe; binary_sha256=$binaryHash
            command="`"$exe`" $argString"
            initial_corpus_source=$srcCorpus; working_corpus=$corpusDir
            initial_corpus_files=$copyStats.files; initial_corpus_bytes=$copyStats.bytes
            started_utc=$run.started_utc; finished_utc=$run.finished_utc; duration_s=$run.duration_s
            max_total_time_s=$DurationSeconds; per_run_timeout_s=$PerRunTimeoutSeconds; rss_limit_mb=$RssLimitMb; monitor_memory_ceiling_mb=$MonitorMemoryCeilingMb
            exit_code=$run.exit_code; kill_reason=$run.kill_reason; peak_working_set_mb=$run.peak_working_set_mb; samples=$run.samples
            init_cov=$parsed.init_cov; init_ft=$parsed.init_ft
            coverage_final_cov=$parsed.coverage_final_cov; coverage_final_ft=$parsed.coverage_final_ft; coverage_final_corp=$parsed.coverage_final_corp
            executions=$parsed.executions; average_exec_per_sec=$parsed.average_exec_per_sec; new_units_added=$parsed.new_units_added
            libfuzzer_peak_rss_mb=$parsed.libfuzzer_peak_rss_mb; seed=$parsed.seed
            corpus_file_count=$parsed.corpus_file_count; corpus_bytes=$parsed.corpus_bytes
            crash_markers=$parsed.crash_markers; timeout_markers=$parsed.timeout_markers; oom_markers=$parsed.oom_markers
            crash_artifacts=$crashArtifacts; timeout_artifacts=$timeoutArtifacts; oom_artifacts=$oomArtifacts
            status=$parsed.status
        }
        $rec | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $runDir 'summary.json') -Encoding UTF8
        $logHeader = @(
            '=== V0.2.5 Reproducibility Run ===',
            "target=$t rep=$rep binary_sha256=$binaryHash",
            "command=$($rec.command)",
            "initial_corpus=$srcCorpus (read-only baseline; copied to $corpusDir)",
            "initial_corpus_files=$($copyStats.files) initial_corpus_bytes=$($copyStats.bytes)",
            '--- begin libFuzzer output ---'
        ) -join "`n"
        Set-Content -Path (Join-Path $runDir 'run.log') -Value ($logHeader + "`n" + $run.combined + "`n--- end libFuzzer output ---`n") -Encoding UTF8
        $runs += $rec
        Write-ProgressLine ("RUN done target={0} rep={1} exit={2} dur={3}s cov={4} ft={5} exec={6} exec/s={7} files={8} bytes={9} peakWS={10}MB status={11}" -f $t,$rep,$run.exit_code,$run.duration_s,$rec.coverage_final_cov,$rec.coverage_final_ft,$rec.executions,$rec.average_exec_per_sec,$rec.corpus_file_count,$rec.corpus_bytes,$rec.peak_working_set_mb,$rec.status)
    }
    # Deterministic replay probes of the unchanged initial corpus (2 reps) to isolate corpus-load/order determinism.
    $replays = @()
    for ($probe = 1; $probe -le 2; $probe++) {
        $probeDir = Join-Path $targetDir ("replay-$probe")
        if (Test-Path $probeDir) { throw "Refusing to reuse existing replay dir: $probeDir" }
        $corpusDir = Join-Path $probeDir 'corpus'
        $artifactDir = Join-Path $probeDir 'artifacts'
        New-Item -ItemType Directory -Force -Path $corpusDir, $artifactDir | Out-Null
        $null = & robocopy.exe $srcCorpus $corpusDir /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
        if ($LASTEXITCODE -ge 8) { throw "robocopy replay failed target=$t probe=$probe" }
        $copyStats = Get-DirStats $corpusDir
        $rawOut = Join-Path $probeDir 'raw-stdout.log'; $rawErr = Join-Path $probeDir 'raw-stderr.log'
        $argString = "-runs=0 -seed=1 -shuffle=0 -print_final_stats=1 -rss_limit_mb=$RssLimitMb -timeout=$PerRunTimeoutSeconds -artifact_prefix=`"$(Join-Path $artifactDir "$t-")`" `"$corpusDir`""
        $run = Invoke-FuzzerRun -Exe $exe -Arguments $argString -WorkingDir $Root -RawOut $rawOut -RawErr $rawErr -SamplesCsv '' -MonitorMaxSeconds 300
        $parsed = Parse-FuzzerOutput -Combined $run.combined -CorpusDir $corpusDir -ExitCode $run.exit_code -KillReason $run.kill_reason
        $rec = [pscustomobject]@{
            target=$t; probe=$probe; kind='initial_corpus_replay_runs0'; binary_sha256=$binaryHash; command="`"$exe`" $argString"
            initial_corpus_files=$copyStats.files; initial_corpus_bytes=$copyStats.bytes
            duration_s=$run.duration_s; exit_code=$run.exit_code; kill_reason=$run.kill_reason
            init_cov=$parsed.init_cov; init_ft=$parsed.init_ft; coverage_final_cov=$parsed.coverage_final_cov; coverage_final_ft=$parsed.coverage_final_ft
            executions=$parsed.executions; corpus_file_count=$parsed.corpus_file_count; corpus_bytes=$parsed.corpus_bytes; status=$parsed.status
        }
        $rec | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $probeDir 'summary.json') -Encoding UTF8
        Set-Content -Path (Join-Path $probeDir 'run.log') -Value ("=== V0.2.5 Initial Corpus Replay Probe ===`ntarget=$t probe=$probe`ncommand=$($rec.command)`n--- begin libFuzzer output ---`n" + $run.combined + "`n--- end libFuzzer output ---`n") -Encoding UTF8
        $replays += $rec
        Write-ProgressLine "REPLAY target=$t probe=$probe exit=$($run.exit_code) cov=$($parsed.coverage_final_cov) ft=$($parsed.coverage_final_ft) init_cov=$($parsed.init_cov) init_ft=$($parsed.init_ft)"
    }
    function Range-Of([object[]]$vals) { $nums = @($vals | Where-Object { $_ -ne 'NOT_REPORTED' -and $_ -ne $null } | ForEach-Object { [double]$_ }); if ($nums.Count -eq 0) { return $null }; return [pscustomobject]@{ min=($nums | Measure-Object -Minimum).Minimum; max=($nums | Measure-Object -Maximum).Maximum; range=(($nums | Measure-Object -Maximum).Maximum - ($nums | Measure-Object -Minimum).Minimum) } }
    $summary = [pscustomobject]@{
        target=$t; binary_sha256=$binaryHash; initial_corpus=$srcCorpus; initial_files=$expectedFiles; initial_bytes=$expectedBytes
        repetitions=$Repetitions; duration_each_s=$DurationSeconds; args="-max_total_time=$DurationSeconds -print_final_stats=1 -rss_limit_mb=$RssLimitMb -timeout=$PerRunTimeoutSeconds -seed=1 -shuffle=0"
        runs=$runs; replays=$replays
        variability=[pscustomobject]@{
            coverage_final_cov=(Range-Of ($runs | ForEach-Object { $_.coverage_final_cov }))
            coverage_final_ft=(Range-Of ($runs | ForEach-Object { $_.coverage_final_ft }))
            executions=(Range-Of ($runs | ForEach-Object { $_.executions }))
            average_exec_per_sec=(Range-Of ($runs | ForEach-Object { $_.average_exec_per_sec }))
            corpus_file_count=(Range-Of ($runs | ForEach-Object { $_.corpus_file_count }))
            corpus_bytes=(Range-Of ($runs | ForEach-Object { $_.corpus_bytes }))
        }
        replay_cov_identical=(@($replays | ForEach-Object { $_.coverage_final_cov } | Select-Object -Unique).Count -eq 1)
        replay_ft_identical=(@($replays | ForEach-Object { $_.coverage_final_ft } | Select-Object -Unique).Count -eq 1)
    }
    $summary | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $targetDir 'reproducibility-summary.json') -Encoding UTF8
    $allSummaries += $summary
    $sourceStatsAfter = Get-DirStats $srcCorpus
    if ($sourceStatsAfter.files -ne $sourceStatsBefore.files -or $sourceStatsAfter.bytes -ne $sourceStatsBefore.bytes) {
        throw "Read-only baseline corpus changed for $t during reproducibility runs!"
    }
    Write-ProgressLine ("TARGET done {0} cov=[{1}..{2}] ft=[{3}..{4}] exec=[{5}..{6}] exec/s=[{7}..{8}] files=[{9}..{10}] replay_cov_same={11} replay_ft_same={12}" -f $t,$summary.variability.coverage_final_cov.min,$summary.variability.coverage_final_cov.max,$summary.variability.coverage_final_ft.min,$summary.variability.coverage_final_ft.max,$summary.variability.executions.min,$summary.variability.executions.max,$summary.variability.average_exec_per_sec.min,$summary.variability.average_exec_per_sec.max,$summary.variability.corpus_file_count.min,$summary.variability.corpus_file_count.max,$summary.replay_cov_identical,$summary.replay_ft_identical)
}
$allSummaries | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $here 'reproducibility-results.json') -Encoding UTF8
Write-ProgressLine "ALL DONE targets=$($allSummaries.Count)"




