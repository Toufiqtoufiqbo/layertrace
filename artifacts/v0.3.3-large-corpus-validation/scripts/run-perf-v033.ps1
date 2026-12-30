param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string]$Exe = 'D:\v30target\release\layertrace.exe',
    [string]$Samples = 'D:\v031-corpus\samples'
)
$ErrorActionPreference = 'Continue'
Set-Location $Root
$v33 = Join-Path $Root 'artifacts\v0.3.3-large-corpus-validation'
$outDir = Join-Path $v33 'performance'
$logDir = Join-Path $outDir 'logs'
$workDir = Join-Path $v33 'work\v033-perf'
foreach ($d in $outDir, $logDir, $workDir) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
$stopLimitBytes = [int64]1073741824 # 1 GiB external stop limit

function Quote-Arg([string]$arg) {
    if ($arg -eq '') { return '""' }
    if ($arg -match '[\s"]') { return '"' + ($arg -replace '"','\"') + '"' }
    return $arg
}

function Invoke-Polled {
    param([string]$FileName, [string[]]$CliArgs, [string]$LogName, [int]$TimeoutMs = 600000, [string]$OutFile = $null)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FileName
    $psi.Arguments = (($CliArgs | ForEach-Object { Quote-Arg $_ }) -join ' ')
    $psi.WorkingDirectory = $Root
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = [System.Diagnostics.Process]::Start($psi)
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $peakWs = [int64]0
    $peakPrivate = [int64]0
    $samples = 0
    $limitExceeded = $false
    $timedOut = $false
    while (-not $proc.HasExited) {
        try {
            $proc.Refresh()
            if (-not $proc.HasExited) {
                $ws = [int64]$proc.WorkingSet64
                if ($ws -gt $peakWs) { $peakWs = $ws }
                $priv = [int64]0
                try { $priv = [int64]$proc.PrivateMemorySize64 } catch {}
                if ($priv -gt $peakPrivate) { $peakPrivate = $priv }
                $samples++
                if ($ws -gt $stopLimitBytes -or $priv -gt $stopLimitBytes) {
                    $limitExceeded = $true
                    try { $proc.Kill() } catch {}
                    break
                }
                if ($sw.ElapsedMilliseconds -gt $TimeoutMs) {
                    $timedOut = $true
                    try { $proc.Kill() } catch {}
                    break
                }
            }
        } catch { }
        Start-Sleep -Milliseconds 50
    }
    $proc.WaitForExit()
    $sw.Stop()
    $exitCode = $proc.ExitCode
    $stdout = $outTask.Result
    $stderr = $errTask.Result
    [IO.File]::WriteAllText((Join-Path $logDir "$LogName.stderr.txt"), $stderr, (New-Object System.Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $logDir "$LogName.stdout.txt"), $stdout, (New-Object System.Text.UTF8Encoding($false)))
    $outBytes = $null; $outSha = $null
    if ($OutFile -and (Test-Path $OutFile)) {
        $outBytes = (Get-Item $OutFile).Length
        $outSha = (Get-FileHash $OutFile -Algorithm SHA256).Hash.ToLower()
    }
    return [pscustomobject]@{
        log_name = $LogName
        exit_code = $exitCode
        elapsed_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 3)
        peak_working_set_bytes = $peakWs
        peak_working_set_mib = [math]::Round($peakWs / 1MB, 3)
        peak_private_bytes = $peakPrivate
        peak_private_mib = [math]::Round($peakPrivate / 1MB, 3)
        memory_samples = $samples
        external_stop_limit_exceeded = $limitExceeded
        timed_out_or_killed = $timedOut
        stdout_bytes = [Text.Encoding]::UTF8.GetByteCount($stdout)
        stdout_sha256 = if ($stdout.Length -gt 0) { $sha = [System.Security.Cryptography.SHA256]::Create(); $h = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($stdout))) -replace '-', '').ToLower(); $sha.Dispose(); $h } else { $null }
        out_file = $OutFile
        out_file_bytes = $outBytes
        out_file_sha256 = $outSha
        command = "$FileName $($psi.Arguments)"
        stderr_excerpt = (($stderr -split "`r?`n" | Where-Object { $_.Trim() -ne '' } | Select-Object -First 2) -join ' | ')
    }
}

# 1. In-process stage-level decomposition from release harness.
$example = Join-Path (Split-Path $Exe -Parent) 'examples\evaluate_v033.exe'
$harnessLog = Join-Path $logDir 'stage-harness.log'
if (Test-Path $example) {
    $hres = Invoke-Polled -FileName $example -CliArgs @('perf', $Samples, $v33, (Join-Path $workDir 'stage-work')) -LogName 'stage-harness' -TimeoutMs 600000
    Write-Output ("perf harness: exit={0} elapsed_ms={1} peak_ws_mib={2} out={3}" -f $hres.exit_code, $hres.elapsed_ms, $hres.peak_working_set_mib, $hres.stderr_excerpt)
} else {
    Write-Output "WARNING: perf harness example not found at $example"
}

function Add-Run([System.Collections.Generic.List[object]]$List, [string]$Scenario, [string]$Role, [string[]]$CliArgs, [string]$LogName, [string]$OutFile) {
    if ($OutFile -and (Test-Path $OutFile)) { Remove-Item -Force $OutFile }
    $m = Invoke-Polled -FileName $Exe -CliArgs $CliArgs -LogName $LogName -TimeoutMs 600000 -OutFile $OutFile
    $m | Add-Member -NotePropertyName scenario -NotePropertyValue $Scenario
    $m | Add-Member -NotePropertyName role -NotePropertyValue $Role
    $List.Add($m) | Out-Null
    Write-Output ("{0}/{1}: exit={2} elapsed_ms={3} ws_mib={4} priv_mib={5} out_bytes={6}" -f $Scenario, $Role, $m.exit_code, $m.elapsed_ms, $m.peak_working_set_mib, $m.peak_private_mib, $m.out_file_bytes)
    return $m
}

$rows = New-Object System.Collections.Generic.List[object]
$scenarios = [ordered]@{}

# 2. Indexed search, no snapshot: cold, warm, 3 repeats.
$runs = New-Object System.Collections.Generic.List[object]
$roles = @('cold','warm','repeat_1','repeat_2','repeat_3')
for ($i = 0; $i -lt $roles.Count; $i++) {
    $out = Join-Path $workDir ("indexed_nosnap_{0}.json" -f $roles[$i])
    $m = Add-Run $runs 'indexed_no_snapshot_page1_limit20' $roles[$i] @('similarity','corpus',$Samples,'--json','--mode','indexed','--min-score','0.0','--limit','20','--out',$out) ("indexed_nosnap_{0}" -f $roles[$i]) $out
    $rows.Add($m) | Out-Null
    $j = Get-Content $out -Raw | ConvertFrom-Json
    $m | Add-Member -NotePropertyName result_matches -NotePropertyValue @($j.matches).Count
    $m | Add-Member -NotePropertyName result_type -NotePropertyValue 'corpus'
}
$scenarios['indexed_no_snapshot_page1_limit20'] = [ordered]@{ runs = $runs; result_matches = @($runs | Select-Object -First 1 | ForEach-Object { $_.result_matches }) }

# 3. COMPLETE search, no snapshot: cold, warm, 3 repeats.
$runs = New-Object System.Collections.Generic.List[object]
for ($i = 0; $i -lt $roles.Count; $i++) {
    $out = Join-Path $workDir ("complete_nosnap_{0}.json" -f $roles[$i])
    $m = Add-Run $runs 'complete_no_snapshot_page1_limit1000' $roles[$i] @('similarity','corpus',$Samples,'--json','--mode','complete','--min-score','0.0','--limit','1000','--out',$out) ("complete_nosnap_{0}" -f $roles[$i]) $out
    $rows.Add($m) | Out-Null
    $j = Get-Content $out -Raw | ConvertFrom-Json
    $m | Add-Member -NotePropertyName result_matches -NotePropertyValue @($j.matches).Count
    $m | Add-Member -NotePropertyName result_total_matches -NotePropertyValue $j.total_matches
    $m | Add-Member -NotePropertyName result_type -NotePropertyValue 'corpus'
}
$scenarios['complete_no_snapshot_page1_limit1000'] = [ordered]@{ runs = $runs }

# 4. Snapshot creation + reuse warm-up + 3 repeated runs.
$snapshotDir = Join-Path $workDir 'perf-snapshot-cli'
if (Test-Path $snapshotDir) { Remove-Item -Recurse -Force $snapshotDir }
$runs = New-Object System.Collections.Generic.List[object]
$snapRoles = @('create','warm_reuse','repeat_1','repeat_2','repeat_3')
for ($i = 0; $i -lt $snapRoles.Count; $i++) {
    $role = $snapRoles[$i]
    $out = Join-Path $workDir ("snapshot_{0}.json" -f $role)
    $m = Add-Run $runs 'snapshot_create_and_reuse_page1_limit20' $role @('similarity','corpus',$Samples,'--json','--mode','indexed','--min-score','0.0','--limit','20','--snapshot-dir',$snapshotDir,'--out',$out) ("snapshot_{0}" -f $role) $out
    $rows.Add($m) | Out-Null
    $j = Get-Content $out -Raw | ConvertFrom-Json
    $m | Add-Member -NotePropertyName snapshot_status -NotePropertyValue $j.execution.snapshot_status
    $m | Add-Member -NotePropertyName result_matches -NotePropertyValue @($j.matches).Count
    $m | Add-Member -NotePropertyName memory_budget_bytes -NotePropertyValue $j.execution.memory_budget_bytes
    $m | Add-Member -NotePropertyName memory_peak_accounted_bytes -NotePropertyValue $j.execution.memory_peak_accounted_bytes
    $m | Add-Member -NotePropertyName verified_files -NotePropertyValue $j.execution.verified_files
    $m | Add-Member -NotePropertyName verification_sha256_files -NotePropertyValue $j.execution.verification_sha256_files
    $m | Add-Member -NotePropertyName verification_bytes_read -NotePropertyValue $j.execution.verification_bytes_read
    $m | Add-Member -NotePropertyName fingerprinted_files -NotePropertyValue $j.execution.fingerprinted_files
    $m | Add-Member -NotePropertyName candidate_tokens_computed_files -NotePropertyValue $j.execution.candidate_tokens_computed_files
    $m | Add-Member -NotePropertyName result_type -NotePropertyValue 'corpus'
}
$scenarios['snapshot_create_and_reuse_page1_limit20'] = [ordered]@{ snapshot_directory = $snapshotDir; runs = $runs }

# 5. Single-file fingerprinting cold/warm/3 repeats (real sample, read-only).
$fpSample = Join-Path $Samples 'PE\github_delta_0_25_0_pe.exe'
if (-not (Test-Path $fpSample)) { $fpSample = Join-Path $Samples 'PE\controlled_o2.exe' }
$runs = New-Object System.Collections.Generic.List[object]
for ($i = 0; $i -lt $roles.Count; $i++) {
    $out = Join-Path $workDir ("fingerprint_{0}.json" -f $roles[$i])
    $m = Add-Run $runs 'fingerprint_real_sample' $roles[$i] @('similarity','fingerprint',$fpSample,'--json','--out',$out) ("fingerprint_{0}" -f $roles[$i]) $out
    $rows.Add($m) | Out-Null
    $m | Add-Member -NotePropertyName result_type -NotePropertyValue 'fingerprint'
}
$scenarios['fingerprint_real_sample'] = [ordered]@{ sample = $fpSample; runs = $runs }

# 6. Pair comparison cold/warm/3 repeats (controlled real-corpus PE variants, read-only).
$cmpA = Join-Path $Samples 'PE\controlled_o0.exe'
$cmpB = Join-Path $Samples 'PE\controlled_o2.exe'
$runs = New-Object System.Collections.Generic.List[object]
for ($i = 0; $i -lt $roles.Count; $i++) {
    $out = Join-Path $workDir ("compare_{0}.json" -f $roles[$i])
    $argsCmp = @('similarity','compare',$cmpA,$cmpB,'--json','--out',$out)
    $m = Add-Run $runs 'compare_real_pe_pair' $roles[$i] $argsCmp ("compare_{0}" -f $roles[$i]) $out
    $rows.Add($m) | Out-Null
    $j = Get-Content $out -Raw | ConvertFrom-Json
    $m | Add-Member -NotePropertyName overall_score -NotePropertyValue $j.overall_score
    $m | Add-Member -NotePropertyName result_type -NotePropertyValue 'comparison'
}
$scenarios['compare_real_pe_pair'] = [ordered]@{ pair = @($cmpA, $cmpB); runs = $runs }

# 7. Pagination on reused snapshot: 5 pages, page size 10, cursor continuation.
$cursor = $null
$pageRuns = New-Object System.Collections.Generic.List[object]
for ($page = 1; $page -le 5; $page++) {
    $out = Join-Path $workDir ("pagination_page_{0}.json" -f $page)
    $argsPage = @('similarity','corpus',$Samples,'--json','--mode','indexed','--min-score','0.0','--limit','10','--snapshot-dir',$snapshotDir,'--out',$out)
    if ($cursor) { $argsPage += @('--cursor', $cursor) }
    $m = Add-Run $pageRuns ("pagination_snapshot_reuse_limit10") ("page_{0}" -f $page) $argsPage ("pagination_page_{0}" -f $page) $out
    $rows.Add($m) | Out-Null
    $j = Get-Content $out -Raw | ConvertFrom-Json
    $m | Add-Member -NotePropertyName page_number -NotePropertyValue $j.search.pagination.page_number
    $m | Add-Member -NotePropertyName result_matches -NotePropertyValue @($j.matches).Count
    $m | Add-Member -NotePropertyName matches_emitted_before_page -NotePropertyValue $j.search.pagination.matches_emitted_before_page
    $m | Add-Member -NotePropertyName snapshot_status -NotePropertyValue $j.execution.snapshot_status
    $m | Add-Member -NotePropertyName next_cursor_present -NotePropertyValue ($null -ne $j.search.pagination.next_cursor)
    $m | Add-Member -NotePropertyName result_type -NotePropertyValue 'corpus'
    $cursor = $j.search.pagination.next_cursor
    if (-not $cursor) { break }
}
$scenarios['pagination_snapshot_reuse_limit10'] = [ordered]@{ runs = $pageRuns }

# 8. Full indexed result (820 matches) with reused snapshot: warm + 3 repeats, serialization output.
$fullRoles = @('warm','repeat_1','repeat_2','repeat_3')
$fullRuns = New-Object System.Collections.Generic.List[object]
for ($i = 0; $i -lt $fullRoles.Count; $i++) {
    $role = $fullRoles[$i]
    $out = Join-Path $workDir ("full_reuse_{0}.json" -f $role)
    $m = Add-Run $fullRuns 'full_indexed_snapshot_reuse_limit1000' $role @('similarity','corpus',$Samples,'--json','--mode','indexed','--min-score','0.0','--limit','1000','--snapshot-dir',$snapshotDir,'--out',$out) ("full_reuse_{0}" -f $role) $out
    $rows.Add($m) | Out-Null
    $j = Get-Content $out -Raw | ConvertFrom-Json
    $m | Add-Member -NotePropertyName result_matches -NotePropertyValue @($j.matches).Count
    $m | Add-Member -NotePropertyName snapshot_status -NotePropertyValue $j.execution.snapshot_status
    $m | Add-Member -NotePropertyName result_type -NotePropertyValue 'corpus'
}
$scenarios['full_indexed_snapshot_reuse_limit1000'] = [ordered]@{ runs = $fullRuns }

# Read stage timings if present.
$stagePath = Join-Path $outDir 'stage-timings-v033.json'
$stageTimings = $null
if (Test-Path $stagePath) { try { $stageTimings = Get-Content $stagePath -Raw | ConvertFrom-Json } catch {} }

$anyLimitExceeded = @($rows | Where-Object { $_.external_stop_limit_exceeded -or $_.timed_out_or_killed }).Count -gt 0
$anyFailure = @($rows | Where-Object { $_.exit_code -ne 0 }).Count -gt 0

$report = [ordered]@{
    schema_version = 'layertrace.v033.performance.v1'
    captured = (Get-Date).ToString('o')
    method = 'Release CLI invoked sequentially as fresh processes; WorkingSet64/PrivateMemorySize64 sampled externally every 50 ms; 1 GiB external stop limit enforced by polling and killing the process if either peak exceeds it. Cold = first invocation of a scenario / snapshot creation; warm = second invocation (or first reuse after creation); three subsequent repeated runs recorded separately. OS filesystem cache is warm from earlier validation on this host and is NOT flushed; these are descriptive single-host measurements, not guarantees.'
    definitions = [ordered]@{
        cold = 'first invocation of the scenario in this script (no prior snapshot reuse in this process)'
        warm = 'second invocation of the scenario (or warm-up reuse immediately after snapshot creation)'
        repeated = 'three further identical invocations, reported separately as repeat_1..repeat_3'
        rss_note = 'Windows process WorkingSet64 (RSS-equivalent) and PrivateMemorySize64 are sampled externally every 50 ms; sampled peaks can miss short spikes. The engine-reported accounted memory budget is separate and recorded in execution metadata/stage timings.'
    }
    host = [ordered]@{
        computer = $env:COMPUTERNAME
        os = [System.Environment]::OSVersion.VersionString
        processor_count = [System.Environment]::ProcessorCount
        powershell = $PSVersionTable.PSVersion.ToString()
    }
    executable = $Exe
    executable_sha256 = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLower()
    external_stop_limit_bytes = $stopLimitBytes
    external_stop_limit_mib = 1024
    external_stop_limit_exceeded_any = $anyLimitExceeded
    any_nonzero_exit = $anyFailure
    corpus_root = $Samples
    corpus_files = 83
    corpus_bytes = [int64]218378108
    scenarios = $scenarios
    stage_timings_file = 'performance/stage-timings-v033.json'
    stage_timings_available = ($null -ne $stageTimings)
    snapshot_file_size_bytes = if (Test-Path $snapshotDir) { $f = Get-ChildItem $snapshotDir -Filter '*.ltsnap' -File | Select-Object -First 1; if ($f) { $f.Length } else { $null } } else { $null }
    notes = @(
        'External memory peaks are process-level observations, not allocator measurements; the engine accounted memory budget is a separate accounted-operation layer.',
        'Snapshot reuse re-walks and re-SHA-256-verifies all 83 files on every page; reuse time is verification-dominated and improvements are reported accordingly.',
        'Cold/warm process repeats do not flush the OS page cache; D: drive sample files are read-only and were never modified.',
        'All scenarios ran sequentially; no heavy parallel workloads were launched during measurement.'
    )
}
$report | ConvertTo-Json -Depth 14 | Set-Content -Path (Join-Path $outDir 'performance-v033.json') -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.3.3 Performance Evidence')
$md.Add('')
$md.Add("Executable SHA-256: ``$($report.executable_sha256)``")
$md.Add('')
$md.Add('External stop limit: 1024 MiB; exceeded any: **' + $anyLimitExceeded + '**; any nonzero exit: **' + $anyFailure + '**')
$md.Add('')
$md.Add('| Scenario | Role | Exit | Wall ms | Peak WS MiB | Peak Private MiB | Out bytes | Result |')
$md.Add('|---|---|---:|---:|---:|---:|---:|---|')
foreach ($row in $rows) {
    $extra = ''
    if ($row.PSObject.Properties.Name -contains 'snapshot_status' -and $row.snapshot_status) { $extra += "status=$($row.snapshot_status) " }
    if ($row.PSObject.Properties.Name -contains 'result_matches' -and $row.result_matches -ne $null) { $extra += "matches=$($row.result_matches) " }
    if ($row.PSObject.Properties.Name -contains 'overall_score' -and $row.overall_score -ne $null) { $extra += "score=$($row.overall_score) " }
    $md.Add("| $($row.scenario) | $($row.role) | $($row.exit_code) | $($row.elapsed_ms) | $($row.peak_working_set_mib) | $($row.peak_private_mib) | $($row.out_file_bytes) | $extra |")
}
$md.Add('')
$md.Add('Stage-level timings (in-process, sequential) are in `performance/stage-timings-v033.json`.')
$md.Add('')
$md.Add('## Definitions and Limitations')
$md.Add('')
foreach ($k in $report.definitions.Keys) { $md.Add("- **$k**: $($report.definitions[$k])") }
foreach ($n in $report.notes) { $md.Add("- $n") }
$md | Set-Content -Path (Join-Path $outDir 'performance-v033.md') -Encoding UTF8
Write-Output ("PERF SUMMARY: rows={0} limit_exceeded={1} nonzero_exit={2}" -f $rows.Count, $anyLimitExceeded, $anyFailure)
if ($anyLimitExceeded -or $anyFailure) { exit 2 }
