$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = (Resolve-Path (Join-Path $here '..\..\..')).Path
Set-Location $root

$targets = @('pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph')
$reportPath = 'docs\V0.2.4_FUZZING_INTEGRITY_AND_EXTENDED_CAMPAIGN.md'
$reportLines = Get-Content $reportPath

function Parse-TableCells([string]$line) {
    $cells = $line -split '\|'
    # drop leading/trailing empty cells and trim
    $out = @()
    for ($i = 1; $i -lt $cells.Count - 1; $i++) { $out += $cells[$i].Trim() }
    return $out
}
function To-Long([string]$s) { return [long]($s -replace ',','') }
function To-Double([string]$s) { return [double]($s -replace ',','') }

# Parse extended-campaign markdown table rows.
$reportRows = @{}
foreach ($line in $reportLines) {
    if ($line -match '^\|\s*(pe|elf|macho|layer-engine|zip_consistency|report_parsing|graph)\s*\|\s*V0\.2\.3 GNU binary') {
        $c = Parse-TableCells $line
        # 0 target,1 build,2 duration,3 exec,4 exec/s,5 cov/ft,6 corpus,7 crashes,8 timeouts,9 oom,10 exit,11 status
        $covft = $c[5] -split '/'
        $corp = [regex]::Match($c[6], '^([\d,]+)\s*->\s*([\d,]+)\s*\(\+([\d,]+)\)$')
        $reportRows[$c[0]] = [pscustomobject]@{
            duration_s = To-Double ($c[2] -replace 's$','')
            executions = To-Long $c[3]
            exec_s = To-Long $c[4]
            cov = [int]$covft[0].Trim()
            ft = [int]$covft[1].Trim()
            files_before = To-Long $corp.Groups[1].Value
            files_after = To-Long $corp.Groups[2].Value
            new_files = To-Long $corp.Groups[3].Value
            crashes = [int]$c[7]
            timeouts = [int]$c[8]
            oom = [int]$c[9]
            exit_code = [int]$c[10]
            status = $c[11]
        }
    }
}

# Parse resource table from report section 13.
$resourceRows = @{}
foreach ($line in $reportLines) {
    if ($line -match '^\|\s*(pe|elf|macho|layer-engine|zip_consistency|report_parsing|graph)\s*\|\s*[\d.]+\s*s\s*\|\s*[\d.]+\s*MB\s*\|\s*1,536\s*MB\s*\|') {
        $c = Parse-TableCells $line
        # 0 target,1 duration,2 peak ws,3 ceiling,4 libfuzzer rss,5 peak cpu sys,6 peak single core,7 mean cpu,8 raw log bytes
        $resourceRows[$c[0]] = [pscustomobject]@{
            duration_s = To-Double ($c[1] -replace 's$','')
            peak_working_set_mb = To-Double ($c[2] -replace 'MB$','')
            libfuzzer_peak_rss_mb = [int]($c[4] -replace 'MB$','')
            peak_cpu_pct_system = To-Double ($c[5] -replace '%$','')
            peak_cpu_pct_single_core = To-Double ($c[6] -replace '%$','')
            mean_sampled_cpu_pct_system = To-Double ($c[7] -replace '%$','')
            raw_log_bytes = To-Long $c[8]
        }
    }
}

$resourceSummary = Get-Content 'artifacts\v0.2.4-fuzzing-integrity\resources\resource-summary.json' -Raw | ConvertFrom-Json
if ($resourceSummary -isnot [array]) { $resourceSummary = @($resourceSummary) }

$rows = @()
$mismatches = @()
function Add-Mismatch([string]$Target, [string]$Field, [string]$Report, [string]$Actual) {
    $script:mismatches += [pscustomobject]@{ target = $Target; field = $Field; report = $Report; actual = $Actual }
}
function Compare-Field([string]$Target, [string]$Field, $Report, $Actual) {
    if ("$Report" -ne "$Actual") { Add-Mismatch $Target $Field "$Report" "$Actual" }
}

foreach ($t in $targets) {
    $s = Get-Content "artifacts\v0.2.4-fuzzing-integrity\fuzz\$t\summary.json" -Raw | ConvertFrom-Json
    $r = $reportRows[$t]
    $res = $resourceRows[$t]
    $rs = $resourceSummary | Where-Object { $_.target -eq $t } | Select-Object -First 1
    $raw = Get-Content "artifacts\v0.2.4-fuzzing-integrity\fuzz\$t\raw-stderr.log" -Raw
    $runLog = Get-Content "artifacts\v0.2.4-fuzzing-integrity\fuzz\$t\run.log" -Raw
    $doneMatches = [regex]::Matches($raw, '#\d+\s+DONE\s+cov:\s+(\d+)\s+ft:\s+(\d+)\s+corp:\s+(\d+)/(\d+)Kb\s+lim:\s+\d+\s+exec/s:\s+(\d+)\s+rss:\s+(\d+)Mb')
    $done = $doneMatches[$doneMatches.Count - 1]
    $doneRuns = [regex]::Match($raw, 'Done (\d+) runs in (\d+) second')
    $statExec = [regex]::Match($raw, 'stat::number_of_executed_units:\s+(\d+)')
    $statAvg = [regex]::Match($raw, 'stat::average_exec_per_sec:\s+(\d+)')
    $statRss = [regex]::Match($raw, 'stat::peak_rss_mb:\s+(\d+)')
    $cntMatch = [regex]::Match($raw, 'Loaded 1 modules\s+\((\d+) inline 8-bit counters\)')
    $pcMatch = [regex]::Match($raw, 'Loaded 1 PC tables \((\d+) PCs\)')
    $corpusDir = "artifacts\v0.2.4-fuzzing-integrity\fuzz\$t\corpus"
    $files = @(Get-ChildItem $corpusDir -File)
    $diskFiles = $files.Count
    $diskBytes = [long](($files | Measure-Object Length -Sum).Sum)
    $manifestLines = @(Get-Content "artifacts\v0.2.4-fuzzing-integrity\fuzz\$t\corpus-manifest.sha256" | Where-Object { $_ -match '^[0-9a-fA-F]{64}\s+' }).Count
    $samples = @(Import-Csv "artifacts\v0.2.4-fuzzing-integrity\fuzz\$t\resource-samples.csv")
    $sampleMaxWs = ($samples | ForEach-Object { [double]$_.working_set_mb } | Measure-Object -Maximum).Maximum
    $sampleMaxFiles = ($samples | ForEach-Object { [long]$_.corpus_files } | Measure-Object -Maximum).Maximum

    if ($null -eq $r) { Add-Mismatch $t 'report_row' 'missing' 'not parsed'; continue }
    if ($null -eq $res) { Add-Mismatch $t 'resource_row' 'missing' 'not parsed'; continue }
    if ($null -eq $rs) { Add-Mismatch $t 'resource_summary_entry' 'missing' 'not found'; continue }

    Compare-Field $t 'duration_s' $r.duration_s $s.duration_s
    Compare-Field $t 'executions' $r.executions ([long]$s.executions)
    Compare-Field $t 'exec_s' $r.exec_s ([long]$s.average_exec_per_sec)
    Compare-Field $t 'cov' $r.cov ([int]$s.coverage_final_cov)
    Compare-Field $t 'ft' $r.ft ([int]$s.coverage_final_ft)
    Compare-Field $t 'files_before' $r.files_before ([long]$s.corpus_before_files)
    Compare-Field $t 'files_after' $r.files_after ([long]$s.corpus_after_files)
    Compare-Field $t 'new_files' $r.new_files ([long]$s.new_corpus_entries)
    Compare-Field $t 'crashes' $r.crashes ([int]$s.crashes)
    Compare-Field $t 'timeouts' $r.timeouts ([int]$s.timeout_count)
    Compare-Field $t 'oom' $r.oom ([int]$s.oom_count)
    Compare-Field $t 'exit_code' $r.exit_code ([int]$s.exit_code)
    Compare-Field $t 'status' $r.status $s.status

    # Report table vs raw log/disk/JSON
    Compare-Field $t 'json_vs_done_runs_executions' ([long]$s.executions) ([long]$doneRuns.Groups[1].Value)
    Compare-Field $t 'json_vs_done_cov' ([int]$s.coverage_final_cov) ([int]$done.Groups[1].Value)
    Compare-Field $t 'json_vs_done_ft' ([int]$s.coverage_final_ft) ([int]$done.Groups[2].Value)
    Compare-Field $t 'json_vs_stat_exec' ([long]$s.executions) ([long]$statExec.Groups[1].Value)
    Compare-Field $t 'json_vs_stat_avg' ([long]$s.average_exec_per_sec) ([long]$statAvg.Groups[1].Value)
    Compare-Field $t 'json_vs_stat_rss' ([string]$s.libfuzzer_peak_rss_mb) ([string]$statRss.Groups[1].Value)
    Compare-Field $t 'json_vs_disk_files' ([long]$s.corpus_after_files) ([long]$diskFiles)
    Compare-Field $t 'json_vs_disk_bytes' ([long]$s.corpus_after_bytes) ([long]$diskBytes)
    Compare-Field $t 'json_vs_manifest_lines' ([long]$s.corpus_after_files) ([long]$manifestLines)
    Compare-Field $t 'json_vs_counters' ([string]$s.inline_8bit_counters) ([string]$cntMatch.Groups[1].Value)
    Compare-Field $t 'json_vs_pcs' ([string]$s.pc_table_pcs) ([string]$pcMatch.Groups[1].Value)

    Compare-Field $t 'resource_duration' $res.duration_s $s.duration_s
    Compare-Field $t 'resource_peak_ws' $res.peak_working_set_mb $s.peak_working_set_mb
    Compare-Field $t 'resource_libfuzzer_rss' $res.libfuzzer_peak_rss_mb ([int]$s.libfuzzer_peak_rss_mb)
    Compare-Field $t 'resource_peak_cpu' $res.peak_cpu_pct_system $s.peak_cpu_pct_system
    Compare-Field $t 'resource_peak_single_core' $res.peak_cpu_pct_single_core $rs.peak_cpu_pct_single_core
    Compare-Field $t 'resource_mean_cpu' $res.mean_sampled_cpu_pct_system $rs.mean_sampled_cpu_pct_system
    Compare-Field $t 'resource_raw_log_bytes' $res.raw_log_bytes $s.raw_stderr_bytes

    # Cross-check summary vs resource-summary JSON
    Compare-Field $t 'summary_vs_resource_executions' ([long]$s.executions) ([long]$rs.executions)
    Compare-Field $t 'summary_vs_resource_cov' ([int]$s.coverage_final_cov) ([int]$rs.coverage_final_cov)
    Compare-Field $t 'summary_vs_resource_ft' ([int]$s.coverage_final_ft) ([int]$rs.coverage_final_ft)
    Compare-Field $t 'summary_vs_resource_peak_ws' ([double]$s.peak_working_set_mb) ([double]$rs.peak_working_set_mb)
    Compare-Field $t 'summary_vs_resource_files' ([long]$s.corpus_after_files) ([long]$rs.corpus_after_files)
    Compare-Field $t 'resource_summary_sample_max_ws' ([double]$rs.sample_max_working_set_mb) ([double]$sampleMaxWs)

    $rows += [pscustomobject]@{
        target = $t
        report = $r
        summary = $s
        resource_report = $res
        resource_summary = $rs
        done_line = $done.Value
        done_line_executions = [long]$doneRuns.Groups[1].Value
        done_line_seconds = [int]$doneRuns.Groups[2].Value
        done_line_cov = [int]$done.Groups[1].Value
        done_line_ft = [int]$done.Groups[2].Value
        done_line_exec_s = [int]$done.Groups[5].Value
        done_line_rss_mb = [int]$done.Groups[6].Value
        disk_files = $diskFiles
        disk_bytes = $diskBytes
        manifest_lines = $manifestLines
        counters = [int]$cntMatch.Groups[1].Value
        pcs = [int]$pcMatch.Groups[1].Value
        sample_max_ws_mb = [double]$sampleMaxWs
        sample_max_files = [long]$sampleMaxFiles
    }
}

$totExec = ($rows | ForEach-Object { [long]$_.summary.executions } | Measure-Object -Sum).Sum
$totDur = ($rows | ForEach-Object { [double]$_.summary.duration_s } | Measure-Object -Sum).Sum
$totNew = ($rows | ForEach-Object { [long]$_.summary.new_corpus_entries } | Measure-Object -Sum).Sum
$totalCheck = [pscustomobject]@{
    executions_sum = $totExec
    report_executions_total = 14986114
    duration_sum_s = [math]::Round($totDur, 2)
    report_duration_total_s = 2120.47
    new_entries_sum = $totNew
    report_new_entries_total = 17279
}
if ($totExec -ne 14986114) { Add-Mismatch 'TOTAL' 'executions' '14986114' "$totExec" }
if ([math]::Round($totDur,2) -ne 2120.47) { Add-Mismatch 'TOTAL' 'duration_s' '2120.47' "$([math]::Round($totDur,2))" }
if ($totNew -ne 17279) { Add-Mismatch 'TOTAL' 'new_entries' '17279' "$totNew" }

$result = [pscustomobject]@{
    captured = (Get-Date -Format o)
    report = $reportPath
    report_sha256 = (Get-FileHash $reportPath -Algorithm SHA256).Hash.ToLower()
    report_rows_found = $reportRows.Count
    resource_rows_found = $resourceRows.Count
    targets = $rows
    totals = $totalCheck
    mismatch_count = $mismatches.Count
    mismatches = $mismatches
}
$result | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $here 'reconciliation.json') -Encoding UTF8

$log = @()
$log += '=== V0.2.5 Baseline Reconciliation (V0.2.4) ==='
$log += "captured=$($result.captured)"
$log += "report=$reportPath sha256=$($result.report_sha256)"
$log += "report_rows_found=$($reportRows.Count) resource_rows_found=$($resourceRows.Count)"
$log += ''
$log += 'target | report_exec | json_exec | log_DONE_exec | report_cov/ft | json_cov/ft | log_DONE_cov/ft | report_exec/s | json_avg | log_DONE_exec/s | report_dur | json_dur | report_corpus | disk_corpus | manifest | report_peakWS | json_peakWS | csv_maxWS | report_rss | json_rss | log_rss'
foreach ($row in $rows) {
    $r=$row.report; $s=$row.summary; $res=$row.resource_report
    $log += ("{0} | {1} | {2} | {3} | {4}/{5} | {6}/{7} | {8}/{9} | {10} | {11} | {12} | {13} | {14} | {15}->{16} (+{17}) | {18}/{19} | {20} | {21} | {22} | {23} | {24} | {25} | {26}" -f `
        $row.target, $r.executions, $s.executions, $row.done_line_executions, $r.cov, $r.ft, $s.coverage_final_cov, $s.coverage_final_ft, $row.done_line_cov, $row.done_line_ft, `
        $r.exec_s, $s.average_exec_per_sec, $row.done_line_exec_s, $r.duration_s, $s.duration_s, $r.files_before, $r.files_after, $r.new_files, $row.disk_files, $row.disk_bytes, $row.manifest_lines, `
        $res.peak_working_set_mb, $s.peak_working_set_mb, $row.sample_max_ws_mb, $res.libfuzzer_peak_rss_mb, $s.libfuzzer_peak_rss_mb, $row.done_line_rss_mb)
}
$log += ''
$log += ("totals: executions=$($totExec) (report 14986114) duration_sum=$([math]::Round($totDur,2))s (report 2120.47) new_entries=$totNew (report 17279)")
$log += "mismatch_count=$($mismatches.Count)"
foreach ($mm in $mismatches) { $log += ("MISMATCH {0} {1}: report={2} actual={3}" -f $mm.target, $mm.field, $mm.report, $mm.actual) }
$log | Set-Content (Join-Path $here 'reconciliation.log') -Encoding UTF8
$log | ForEach-Object { Write-Output $_ }


