param(
    [string]$Root = (Get-Location).Path,
    [int]$MaxTotalTime = 60,
    [int]$TimeoutSeconds = 25,
    [int]$RssLimitMb = 2048,
    [string]$TargetList = 'pe,elf,macho,layer-engine,zip_consistency,report_parsing,graph'
)

$ErrorActionPreference = 'Stop'
$artifactDir = Join-Path $Root 'artifacts\v0.2.3-windows-validation'
$fuzzLogDir = Join-Path $artifactDir 'fuzz'
$crashesDir = Join-Path $artifactDir 'crashes'
$corpusRoot = Join-Path $Root 'fuzz\corpus'
$seedsRoot = Join-Path $Root 'fuzz\seeds'
$binRoot = Join-Path $Root 'fuzz\target\x86_64-pc-windows-gnu\release'
$buildLog = Join-Path $artifactDir 'fuzz-build-all.log'
New-Item -ItemType Directory -Force -Path $fuzzLogDir, $crashesDir | Out-Null

function Get-CorpusStats {
    param([string]$Dir)
    $files = @(Get-ChildItem $Dir -File -ErrorAction SilentlyContinue)
    $bytes = ($files | Measure-Object Length -Sum).Sum
    if ($null -eq $bytes) { $bytes = 0 }
    return [pscustomobject]@{ files = $files.Count; bytes = [long]$bytes }
}

function Get-FirstMatch {
    param([string]$Text, [string]$Pattern, [string]$Default = 'NOT_REPORTED')
    $m = [regex]::Match($Text, $Pattern)
    if ($m.Success) { return $m.Groups[1].Value }
    return $Default
}

foreach ($targetRaw in $TargetList.Split(',')) {
    $target = $targetRaw.Trim()
    if ([string]::IsNullOrEmpty($target)) { continue }
    $seedDir = Join-Path $seedsRoot $target
    $corpusDir = Join-Path $corpusRoot $target
    New-Item -ItemType Directory -Force -Path $corpusDir | Out-Null
    foreach ($seed in Get-ChildItem $seedDir -File -ErrorAction SilentlyContinue) {
        $dest = Join-Path $corpusDir $seed.Name
        if (-not (Test-Path $dest)) { Copy-Item $seed.FullName $dest }
    }
    $before = Get-CorpusStats $corpusDir
    $exe = Join-Path $binRoot "$target.exe"
    if (-not (Test-Path $exe)) { throw "Missing fuzz binary: $exe" }
    $crashesBefore = @(Get-ChildItem $crashesDir -File -ErrorAction SilentlyContinue).Count
    $artifactPrefix = (Join-Path $crashesDir "$target-")
    $argList = @(
        "-max_total_time=$MaxTotalTime",
        '-print_final_stats=1',
        "-rss_limit_mb=$RssLimitMb",
        "-timeout=$TimeoutSeconds",
        "-artifact_prefix=$artifactPrefix",
        $corpusDir
    )
    $quotedArgs = ($argList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $started = (Get-Date).ToUniversalTime().ToString('o')
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = $quotedArgs
    $psi.WorkingDirectory = $Root
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$p.Start()
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    $p.WaitForExit()
    $stdout = $outTask.Result
    $stderr = $errTask.Result
    $sw.Stop()
    $exitCode = [int]$p.ExitCode
    $duration = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    $finished = (Get-Date).ToUniversalTime().ToString('o')
    $combined = "$stdout`n$stderr"
    $after = Get-CorpusStats $corpusDir
    $newCorpus = $after.files - $before.files
    $newCrashFiles = @(Get-ChildItem $crashesDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "$target-*" })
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

    $doneMatches = [regex]::Matches($combined, 'cov:\s*(\d+)\s+ft:\s*(\d+)\s+corp:\s*(\d+)/(\d+)')
    $finalCov = 'NOT_REPORTED'; $finalFt = 'NOT_REPORTED'; $finalCorp = 'NOT_REPORTED'; $finalCorpusBytes = 'NOT_REPORTED'
    if ($doneMatches.Count -gt 0) {
        $last = $doneMatches[$doneMatches.Count - 1]
        $finalCov = $last.Groups[1].Value
        $finalFt = $last.Groups[2].Value
        $finalCorp = $last.Groups[3].Value + '/' + $last.Groups[4].Value
        $finalCorpusBytes = $last.Groups[4].Value
    }
    $inlineCounters = Get-FirstMatch -Text $combined -Pattern '\((\d+) inline 8-bit counters\)'
    $pcTablePcs = Get-FirstMatch -Text $combined -Pattern '\((\d+) PCs\)'
    $executions = Get-FirstMatch -Text $combined -Pattern 'stat::number_of_executed_units:\s+(\d+)'
    $avgExec = Get-FirstMatch -Text $combined -Pattern 'stat::average_exec_per_sec:\s+(\d+)'
    $newUnits = Get-FirstMatch -Text $combined -Pattern 'stat::new_units_added:\s+(\d+)'
    $peakRss = Get-FirstMatch -Text $combined -Pattern 'stat::peak_rss_mb:\s+(\d+)'

    if ($exitCode -eq 0 -and $crashCount -eq 0 -and $timeoutCount -eq 0 -and $oomCount -eq 0) {
        $status = 'EXECUTED AND PASSED'
    } else {
        $status = 'EXECUTED AND FAILED'
    }

    $logPath = Join-Path $fuzzLogDir "$target.log"
    $header = @(
        '=== V0.2.3 Native Windows fuzzing (x86_64-pc-windows-gnu) ===',
        "target=$target",
        "binary=fuzz\target\x86_64-pc-windows-gnu\release\$target.exe",
        "build_log=artifacts\v0.2.3-windows-validation\fuzz-build-all.log",
        "build_status=EXECUTED AND PASSED (cargo +nightly-x86_64-pc-windows-gnu fuzz build -s none, exit 0)",
        "sanitizer=ASan NOT AVAILABLE on x86_64-pc-windows-gnu (built with -s none)",
        "started_utc=$started",
        "command=`"$exe`" $quotedArgs",
        "corpus_dir=fuzz\corpus\$target",
        "corpus_before_files=$($before.files) corpus_before_bytes=$($before.bytes)",
        "crashes_dir=artifacts\v0.2.3-windows-validation\crashes crashes_dir_files_before=$crashesBefore",
        '--- begin libFuzzer stdout+stderr ---'
    ) -join "`n"
    $trailer = @(
        '--- end libFuzzer stdout+stderr ---',
        "finished_utc=$finished",
        "duration_s=$duration",
        "exit_code=$exitCode",
        "corpus_after_files=$($after.files) corpus_after_bytes=$($after.bytes) new_corpus_files=$newCorpus",
        "coverage_final_cov=$finalCov coverage_final_ft=$finalFt coverage_final_corp=$finalCorp",
        "inline_8bit_counters=$inlineCounters pc_table_pcs=$pcTablePcs",
        "executions=$executions average_exec_per_sec=$avgExec new_units_added=$newUnits peak_rss_mb=$peakRss",
        "crashes=$crashCount timeout_count=$timeoutCount oom_count=$oomCount crashes_dir_files_after=$allCrashesAfter",
        "status=$status"
    ) -join "`n"
    Set-Content -Path $logPath -Value ($header + "`n" + $stdout + $(if ($stderr) { "`n--- stderr ---`n" + $stderr } else { '' }) + "`n" + $trailer) -Encoding UTF8

    Write-Output ("{0,-16} exit={1} dur={2}s exec={3} exec/s={4} cov={5} ft={6} corp={7} new_corpus={8} crashes={9} timeouts={10} oom={11} peak_rss={12}MB status={13}" -f $target, $exitCode, $duration, $executions, $avgExec, $finalCov, $finalFt, $finalCorp, $newCorpus, $crashCount, $timeoutCount, $oomCount, $peakRss, $status)
}
