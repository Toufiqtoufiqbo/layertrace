param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [ValidateSet('smoke','extended')]
    [string]$Mode = 'smoke',
    [string[]]$Targets = @('pe','elf','macho','zip_consistency','layer-engine','report_parsing','graph'),
    [int]$RssLimitMb = 2048,
    [int]$MonitorMemoryCeilingMb = 1536,
    [int]$PerRunTimeoutSeconds = 25
)
$ErrorActionPreference = 'Stop'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$binDir = Join-Path $v26 'fuzz-regression\build-target\x86_64-pc-windows-gnu\release'
$crashDir = Join-Path $v26 'fuzz-regression\crashes'
$progressLog = Join-Path $v26 "logs\fuzz-regression-$Mode-progress.log"
New-Item -ItemType Directory -Force -Path $crashDir | Out-Null
$durations = @{
  'pe'=60; 'elf'=60; 'macho'=60; 'zip_consistency'=60; 'layer-engine'=60; 'report_parsing'=60; 'graph'=60
}
if ($Mode -eq 'extended') {
  $durations = @{ 'pe'=0; 'elf'=0; 'macho'=0; 'zip_consistency'=0; 'layer-engine'=300; 'report_parsing'=300; 'graph'=300 }
}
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
  return [pscustomobject]@{ files=$files.Count; bytes=[long]$bytes }
}
function Get-FirstMatch { param([string]$Text,[string]$Pattern,[string]$Default='NOT_REPORTED') $m=[regex]::Match($Text,$Pattern); if($m.Success){return $m.Groups[1].Value}; return $Default }

if (Test-Path $progressLog) { Remove-Item $progressLog -Force }
Write-ProgressLine "START mode=$Mode targets=$($Targets -join ',')"
$allResults = @()
foreach ($t in $Targets) {
  $duration = [int]$durations[$t]
  if ($duration -le 0) { continue }
  $srcCorpus = Join-Path $v25 "deep-fuzz\$t\corpus"
  $v25Summary = Get-Content (Join-Path $v25 "deep-fuzz\$t\summary.json") -Raw | ConvertFrom-Json
  $expectedFiles = [int]$v25Summary.corpus_after_files
  $expectedBytes = [long]$v25Summary.corpus_after_bytes
  $exe = Join-Path $binDir "$t.exe"
  if (-not (Test-Path $exe)) { throw "Missing hardened binary: $exe" }
  $exeHash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
  $targetDir = Join-Path $v26 "fuzz-regression\$t\$Mode"
  if (Test-Path $targetDir) { throw "Refusing to reuse existing output dir: $targetDir" }
  $corpusDir = Join-Path $targetDir 'corpus'
  New-Item -ItemType Directory -Force -Path $corpusDir | Out-Null
  $srcBefore = Get-DirStats $srcCorpus
  if ($srcBefore.files -ne $expectedFiles -or $srcBefore.bytes -ne $expectedBytes) {
    throw "V0.2.5 corpus baseline mismatch for ${t}: actual=$($srcBefore.files)/$($srcBefore.bytes) expected=$expectedFiles/$expectedBytes"
  }
  $null = & robocopy.exe $srcCorpus $corpusDir /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
  if ($LASTEXITCODE -ge 8) { throw "robocopy failed for $t exit=$LASTEXITCODE" }
  $before = Get-DirStats $corpusDir
  if ($before.files -ne $expectedFiles -or $before.bytes -ne $expectedBytes) {
    throw "Corpus copy mismatch for ${t}: copy=$($before.files)/$($before.bytes) expected=$expectedFiles/$expectedBytes"
  }
  $rawOut = Join-Path $targetDir 'raw-stdout.log'
  $rawErr = Join-Path $targetDir 'raw-stderr.log'
  $samplesCsv = Join-Path $targetDir 'resource-samples.csv'
  $artifactPrefix = Join-Path $crashDir "$t-"
  $argString = "-max_total_time=$duration -print_final_stats=1 -rss_limit_mb=$RssLimitMb -timeout=$PerRunTimeoutSeconds -artifact_prefix=`"$artifactPrefix`" `"$corpusDir`""
  $startedUtc = (Get-Date).ToUniversalTime().ToString('o')
  $monitorMax = $duration + 180
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $p = Start-Process -FilePath $exe -ArgumentList $argString -WorkingDirectory $Root -NoNewWindow -PassThru -RedirectStandardOutput $rawOut -RedirectStandardError $rawErr
  $procHandle = $p.Handle
  $samples = New-Object System.Collections.Generic.List[object]
  $peakWs = 0L; $peakCpuPct = 0.0; $peakLog = 0L; $killReason = ''
  $lastCpu = 0.0; $lastSampleAt = 0.0; $nextSampleAt = 0.0; $nextCorpusAt = 0.0
  $corpusFiles = $before.files; $corpusBytes = $before.bytes; $peakCorpusFiles = $before.files
  while (-not $p.HasExited) {
    $elapsed = $sw.Elapsed.TotalSeconds
    $ws = 0L; $priv = 0L; $cpu = 0.0
    try { $p.Refresh(); $ws = $p.WorkingSet64; $priv = $p.PrivateMemorySize64; $cpu = $p.TotalProcessorTime.TotalSeconds } catch {}
    if ($ws -gt $peakWs) { $peakWs = $ws }
    if ($elapsed -ge $nextCorpusAt) {
      $cs = Get-DirStats $corpusDir
      $corpusFiles = $cs.files; $corpusBytes = $cs.bytes
      if ($corpusFiles -gt $peakCorpusFiles) { $peakCorpusFiles = $corpusFiles }
      $nextCorpusAt = $elapsed + 5.0
    }
    $outLen = 0L; $errLen = 0L
    try { if (Test-Path $rawOut) { $outLen = (Get-Item $rawOut).Length } } catch {}
    try { if (Test-Path $rawErr) { $errLen = (Get-Item $rawErr).Length } } catch {}
    $logLen = $outLen + $errLen
    if ($logLen -gt $peakLog) { $peakLog = $logLen }
    if ($elapsed -ge $nextSampleAt) {
      $dCpu = $cpu - $lastCpu; $dWall = $elapsed - $lastSampleAt
      $cpuPct = if ($dWall -gt 0) { ($dCpu / $dWall) * 100.0 / [Environment]::ProcessorCount } else { 0.0 }
      if ($cpuPct -gt $peakCpuPct) { $peakCpuPct = $cpuPct }
      $samples.Add([pscustomobject]@{
        elapsed_s=[math]::Round($elapsed,1); working_set_mb=[math]::Round($ws/1MB,1); private_mb=[math]::Round($priv/1MB,1)
        cpu_seconds=[math]::Round($cpu,2); cpu_pct_system=[math]::Round($cpuPct,1); corpus_files=$corpusFiles; corpus_bytes=$corpusBytes; raw_log_bytes=$logLen
      })
      $lastCpu = $cpu; $lastSampleAt = $elapsed; $nextSampleAt = $elapsed + 2.0
    }
    if (($ws / 1MB) -gt $MonitorMemoryCeilingMb) {
      $killReason = "memory-ceiling-exceeded:$([math]::Round($ws/1MB,1))MB>${MonitorMemoryCeilingMb}MB"
      try { Stop-Process -Id $p.Id -Force } catch {}
      break
    }
    if ($elapsed -gt $monitorMax) {
      $killReason = "watchdog-timeout:$([math]::Round($elapsed,1))s>$monitorMax"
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
  $after = Get-DirStats $corpusDir
  $newCorpus = $after.files - $before.files
  $samples | Export-Csv -Path $samplesCsv -NoTypeInformation -Encoding UTF8
  Get-ChildItem $corpusDir -File | Sort-Object Name | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
  } | Set-Content (Join-Path $targetDir 'corpus-manifest.sha256') -Encoding ASCII
  $artifactFiles = @(Get-ChildItem $crashDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$t-*" })
  $crashArtifacts = @($artifactFiles | Where-Object { $_.Name -match 'crash-' }).Count
  $timeoutArtifacts = @($artifactFiles | Where-Object { $_.Name -match 'timeout-|slow-unit-' }).Count
  $oomArtifacts = @($artifactFiles | Where-Object { $_.Name -match 'oom-|out-of-memory' }).Count
  $crashMarkers = ([regex]::Matches($combined, 'ERROR: libFuzzer: deadly signal|ERROR: libFuzzer: fuzz target exited|ERROR: libFuzzer: libFuzzer encountered a fatal error')).Count
  $timeoutMarkers = ([regex]::Matches($combined, 'ERROR: libFuzzer: timeout')).Count
  $oomMarkers = ([regex]::Matches($combined, 'ERROR: libFuzzer: out-of-memory')).Count
  $crashCount = $crashArtifacts + $crashMarkers
  $timeoutCount = $timeoutArtifacts + $timeoutMarkers
  $oomCount = $oomArtifacts + $oomMarkers
  $doneMatches = [regex]::Matches($combined, 'cov:\s*(\d+)\s+ft:\s*(\d+)\s+corp:\s*(\d+)/(\d+)')
  $finalCov='NOT_REPORTED'; $finalFt='NOT_REPORTED'; $finalCorp='NOT_REPORTED'
  if ($doneMatches.Count -gt 0) { $last=$doneMatches[$doneMatches.Count-1]; $finalCov=$last.Groups[1].Value; $finalFt=$last.Groups[2].Value; $finalCorp=$last.Groups[3].Value + '/' + $last.Groups[4].Value }
  $initMatch = [regex]::Match($combined, '#\d+\s+INITED cov: (\d+) ft: (\d+)')
  $initCov = if ($initMatch.Success) { $initMatch.Groups[1].Value } else { 'NOT_REPORTED' }
  $initFt = if ($initMatch.Success) { $initMatch.Groups[2].Value } else { 'NOT_REPORTED' }
  $executions = Get-FirstMatch -Text $combined -Pattern 'stat::number_of_executed_units:\s+(\d+)'
  $avgExec = Get-FirstMatch -Text $combined -Pattern 'stat::average_exec_per_sec:\s+(\d+)'
  $newUnits = Get-FirstMatch -Text $combined -Pattern 'stat::new_units_added:\s+(\d+)'
  $peakRss = Get-FirstMatch -Text $combined -Pattern 'stat::peak_rss_mb:\s+(\d+)'
  $seed = Get-FirstMatch -Text $combined -Pattern 'INFO: Seed:\s+(\d+)'
  $inlineCounters = Get-FirstMatch -Text $combined -Pattern '\((\d+) inline 8-bit counters\)'
  $pcTablePcs = Get-FirstMatch -Text $combined -Pattern '\((\d+) PCs\)'
  $extraCounters = Get-FirstMatch -Text $combined -Pattern 'INFO:\s+(\d+) Extra Counters' '0'
  $status = if ($exitCode -eq 0 -and $crashCount -eq 0 -and $timeoutCount -eq 0 -and $oomCount -eq 0 -and [string]::IsNullOrEmpty($killReason)) { 'EXECUTED AND PASSED' } else { 'EXECUTED AND FAILED' }
  $rawOutBytes = 0; $rawErrBytes = 0
  if (Test-Path $rawOut) { $rawOutBytes = (Get-Item $rawOut).Length }
  if (Test-Path $rawErr) { $rawErrBytes = (Get-Item $rawErr).Length }
  $record = [pscustomobject]@{
    mode=$Mode; target=$t; binary=$exe; binary_sha256=$exeHash; binary_bytes=(Get-Item $exe).Length
    libfuzzer_archive_sha256=(Get-FileHash (Join-Path $v26 'candidate-patches\libfuzzer\libfuzzer-hardened.a') -Algorithm SHA256).Hash.ToLowerInvariant()
    started_utc=$startedUtc; finished_utc=$finishedUtc; duration_s=[math]::Round($sw.Elapsed.TotalSeconds,2)
    max_total_time_s=$duration; per_run_timeout_s=$PerRunTimeoutSeconds; libfuzzer_rss_limit_mb=$RssLimitMb
    monitor_memory_ceiling_mb=$MonitorMemoryCeilingMb; command="`"$exe`" $argString"
    corpus_source=$srcCorpus; working_corpus=$corpusDir
    corpus_before_files=$before.files; corpus_before_bytes=$before.bytes; corpus_after_files=$after.files; corpus_after_bytes=$after.bytes; new_corpus_entries=$newCorpus
    peak_corpus_files_sampled=$peakCorpusFiles; samples=$samples.Count
    exit_code=$exitCode; kill_reason=$killReason; peak_working_set_mb=[math]::Round($peakWs/1MB,1); peak_cpu_pct_system=[math]::Round($peakCpuPct,1)
    executions=$executions; average_exec_per_sec=$avgExec; new_units_added=$newUnits; libfuzzer_peak_rss_mb=$peakRss; seed=$seed
    init_cov=$initCov; init_ft=$initFt; coverage_final_cov=$finalCov; coverage_final_ft=$finalFt; coverage_final_corp=$finalCorp
    inline_8bit_counters=$inlineCounters; pc_table_pcs=$pcTablePcs; extra_counters=$extraCounters
    peak_raw_log_bytes=$peakLog; raw_stdout_bytes=$rawOutBytes; raw_stderr_bytes=$rawErrBytes
    crashes=$crashCount; timeout_count=$timeoutCount; oom_count=$oomCount; status=$status
  }
  $record | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $targetDir 'summary.json') -Encoding UTF8
  $header = @(
    "=== V0.2.6 Hardened Instrumentation $Mode Campaign ===",
    "target=$t", "binary=$exe", "binary_sha256=$exeHash", "libfuzzer_hardened_sha256=$($record.libfuzzer_archive_sha256)",
    "command=$($record.command)", "started_utc=$startedUtc",
    "limits=max_total_time=${duration}s timeout=${PerRunTimeoutSeconds}s rss_limit=${RssLimitMb}MB monitor_ceiling=${MonitorMemoryCeilingMb}MB"
  ) -join "`n"
  $trailer = @(
    "finished_utc=$finishedUtc", "duration_s=$($record.duration_s)", "exit_code=$exitCode", "kill_reason=$killReason",
    "peak_working_set_mb=$($record.peak_working_set_mb)", "peak_cpu_pct_system=$($record.peak_cpu_pct_system)",
    "corpus_after_files=$($after.files) corpus_after_bytes=$($after.bytes) new_entries=$newCorpus",
    "cov=$finalCov ft=$finalFt init_cov=$initCov init_ft=$initFt counters=$inlineCounters pcs=$pcTablePcs extra=$extraCounters",
    "executions=$executions exec/s=$avgExec new_units=$newUnits libfuzzer_peak_rss_mb=$peakRss seed=$seed",
    "crashes=$crashCount timeouts=$timeoutCount oom=$oomCount status=$status"
  ) -join "`n"
  Set-Content -Path (Join-Path $targetDir 'run.log') -Value ($header + "`n--- stdout ---`n" + $stdout + "`n--- stderr ---`n" + $stderr + "`n" + $trailer) -Encoding UTF8
  $srcAfter = Get-DirStats $srcCorpus
  if ($srcAfter.files -ne $srcBefore.files -or $srcAfter.bytes -ne $srcBefore.bytes) { throw "Read-only V0.2.5 source corpus changed for $t!" }
  $allResults += $record
  Write-ProgressLine ("DONE mode={0} target={1} exit={2} dur={3}s cov={4} ft={5} init_cov={6} init_ft={7} counters={8} pcs={9} extra={10} exec={11} exec/s={12} new={13} files={14}->{15} bytes={16}->{17} peakWS={18}MB crashes={19} timeouts={20} oom={21} status={22}" -f $Mode,$t,$exitCode,$record.duration_s,$finalCov,$finalFt,$initCov,$initFt,$inlineCounters,$pcTablePcs,$extraCounters,$executions,$avgExec,$newCorpus,$before.files,$after.files,$before.bytes,$after.bytes,$record.peak_working_set_mb,$crashCount,$timeoutCount,$oomCount,$status)
}
$allResults | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $v26 "fuzz-regression\$Mode-results.json") -Encoding UTF8
Write-ProgressLine "ALL DONE mode=$Mode targets=$($allResults.Count)"

