param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$deepRoot = Join-Path $v25 'deep-fuzz'
$outDir = Join-Path $v25 'resources'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$targets = @('pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph')
$rows = @()
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.5 Resource Measurements (Deep Fuzzing)')
$md.Add('')
$md.Add('External monitor in `deep-fuzz/run-deep-fuzz.ps1`: samples process working set, private bytes, CPU time, corpus file count/bytes and raw log bytes every 2 s (corpus stats every 5 s); max wall watchdog = duration + 180 s; memory ceiling = 1536 MB working set (kill if exceeded). libFuzzer itself was run with `-rss_limit_mb=2048 -timeout=25` and `-max_total_time=<duration>`. No large resource probes were run during fuzzing; corpus manifests and SHA-256 hashing were computed after each target run completed. Runs were strictly sequential.')
$md.Add('')
$md.Add('| Target | Duration (s) | Executions | Exec/s | Peak WS external (MB) | Peak Private (MB) | Peak CPU % (system) | libFuzzer peak RSS (MB) | Samples | Kill reason | Exit | Corpus before -> after (files / bytes) | Peak sampled corpus files | Raw log peak (bytes) |')
$md.Add('|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---:|')
foreach ($t in $targets) {
    $sp = Join-Path $deepRoot "$t\summary.json"
    $cp = Join-Path $deepRoot "$t\resource-samples.csv"
    if (-not (Test-Path $sp)) { throw "Missing deep-fuzz summary: $sp" }
    $s = Get-Content $sp -Raw | ConvertFrom-Json
    $samples = @()
    if (Test-Path $cp) { $samples = @(Import-Csv $cp) }
    $maxWs = 0.0; $maxPriv = 0.0; $maxCpu = 0.0; $maxCorpus = 0; $maxLog = 0; $sumCpu = 0.0
    foreach ($x in $samples) {
        if ([double]$x.working_set_mb -gt $maxWs) { $maxWs = [double]$x.working_set_mb }
        if ([double]$x.private_mb -gt $maxPriv) { $maxPriv = [double]$x.private_mb }
        if ([double]$x.cpu_pct_system -gt $maxCpu) { $maxCpu = [double]$x.cpu_pct_system }
        if ([int]$x.corpus_files -gt $maxCorpus) { $maxCorpus = [int]$x.corpus_files }
        if ([long]$x.raw_log_bytes -gt $maxLog) { $maxLog = [long]$x.raw_log_bytes }
        if ($x.cpu_pct_system -ne $null -and $x.cpu_pct_system -ne '') { $sumCpu += [double]$x.cpu_pct_system }
    }
    $avgCpu = if ($samples.Count -gt 0) { [math]::Round($sumCpu / $samples.Count, 1) } else { 0 }
    $withinCeiling = ($s.peak_working_set_mb -le 1536 -and [string]::IsNullOrEmpty($s.kill_reason))
    $row = [pscustomobject]@{
        target=$t; duration_s=$s.duration_s; max_total_time_s=$s.max_total_time_s; executions=$s.executions; average_exec_per_sec=$s.average_exec_per_sec
        peak_working_set_mb=$s.peak_working_set_mb; peak_working_set_samples_mb=$maxWs; peak_private_mb=$maxPriv
        peak_cpu_pct_system=$s.peak_cpu_pct_system; avg_cpu_pct_system=$avgCpu; libfuzzer_peak_rss_mb=$s.libfuzzer_peak_rss_mb
        samples=$samples.Count; kill_reason=$s.kill_reason; exit_code=$s.exit_code
        corpus_before_files=$s.corpus_before_files; corpus_before_bytes=$s.corpus_before_bytes; corpus_after_files=$s.corpus_after_files; corpus_after_bytes=$s.corpus_after_bytes
        peak_corpus_files_sampled=$maxCorpus; raw_stdout_bytes=$s.raw_stdout_bytes; raw_stderr_bytes=$s.raw_stderr_bytes; peak_raw_log_bytes=$s.peak_raw_log_bytes; peak_raw_log_bytes_sampled=$maxLog
        libfuzzer_rss_limit_mb=2048; monitor_memory_ceiling_mb=1536; per_run_timeout_s=25
        within_memory_ceiling=$withinCeiling; crashes=$s.crashes; timeout_count=$s.timeout_count; oom_count=$s.oom_count
    }
    $rows += $row
    $md.Add("| $t | $($s.duration_s) | $($s.executions) | $($s.average_exec_per_sec) | $($s.peak_working_set_mb) | $maxPriv | $($s.peak_cpu_pct_system) | $($s.libfuzzer_peak_rss_mb) | $($samples.Count) | $($s.kill_reason) | $($s.exit_code) | $($s.corpus_before_files)/$($s.corpus_before_bytes) -> $($s.corpus_after_files)/$($s.corpus_after_bytes) | $maxCorpus | $($s.peak_raw_log_bytes) |")
}
$totalDuration = [math]::Round((($rows | Measure-Object duration_s -Sum).Sum), 2)
$totalExec = ($rows | Measure-Object executions -Sum).Sum
$maxPeakWs = ($rows | Measure-Object peak_working_set_mb -Maximum).Maximum
$md.Add('')
$md.Add("Totals: duration=$totalDuration s, executions=$totalExec, maximum external peak working set=$maxPeakWs MB (ceiling 1536 MB), all kill reasons empty=$(@($rows | Where-Object { -not [string]::IsNullOrEmpty($_.kill_reason) }).Count -eq 0), all within memory ceiling=$(@($rows | Where-Object { -not $_.within_memory_ceiling }).Count -eq 0).")
$rows | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $outDir 'resource-summary.json') -Encoding UTF8
$md | Set-Content (Join-Path $outDir 'resource-summary.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
