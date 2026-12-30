param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$outDir = Join-Path $v26 'resources'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$rows = @()
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.6 Resource Measurements (Hardened Runtime)')
$md.Add('')
$md.Add('Monitor: per-target external process loop sampling working set/private bytes/CPU every 2 s (corpus stats every 5 s) with 1536 MB working-set ceiling, libFuzzer `-rss_limit_mb=2048`, per-input timeout 25 s, max_total_time 60 s (smoke) / 300 s (extended). Runs sequential on final hardened binaries. Corpus manifest hashing occurred after each run (not during fuzzing).')
$md.Add('')
$md.Add('| Mode | Target | Duration (s) | Executions | Exec/s | Peak WS external (MB) | Peak CPU % system | libFuzzer peak RSS (MB) | Samples | Kill reason | Exit | Corpus files before -> after | New entries | Peak raw log bytes | Crashes/Timeouts/OOM |')
$md.Add('|---|---|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---:|---|')
foreach ($mode in 'smoke','extended') {
  $p = Join-Path $v26 "fuzz-regression\$mode-results.json"
  if (-not (Test-Path $p)) { continue }
  $data = Get-Content $p -Raw | ConvertFrom-Json
  foreach ($r in $data) {
    $rows += [pscustomobject]@{ mode=$mode; target=$r.target; duration_s=$r.duration_s; executions=$r.executions; exec_per_sec=$r.average_exec_per_sec; peak_working_set_mb=$r.peak_working_set_mb; peak_cpu_pct_system=$r.peak_cpu_pct_system; libfuzzer_peak_rss_mb=$r.libfuzzer_peak_rss_mb; samples=$r.samples; kill_reason=$r.kill_reason; exit_code=$r.exit_code; corpus_before_files=$r.corpus_before_files; corpus_after_files=$r.corpus_after_files; new_entries=$r.new_corpus_entries; peak_raw_log_bytes=$r.peak_raw_log_bytes; crashes=$r.crashes; timeouts=$r.timeout_count; oom=$r.oom_count; status=$r.status }
    $md.Add("| $mode | $($r.target) | $($r.duration_s) | $($r.executions) | $($r.average_exec_per_sec) | $($r.peak_working_set_mb) | $($r.peak_cpu_pct_system) | $($r.libfuzzer_peak_rss_mb) | $($r.samples) | $($r.kill_reason) | $($r.exit_code) | $($r.corpus_before_files) -> $($r.corpus_after_files) | $($r.new_corpus_entries) | $($r.peak_raw_log_bytes) | $($r.crashes)/$($r.timeout_count)/$($r.oom_count) |")
  }
}
$maxWs = ($rows | Measure-Object peak_working_set_mb -Maximum).Maximum
$maxRss = ($rows | Measure-Object libfuzzer_peak_rss_mb -Maximum).Maximum
$maxCpu = ($rows | Measure-Object peak_cpu_pct_system -Maximum).Maximum
$md.Add('')
$md.Add("Totals: runs=$($rows.Count), maximum external working set=$maxWs MB (ceiling 1536 MB), maximum libFuzzer peak RSS=$maxRss MB (limit 2048 MB), maximum CPU=$maxCpu% of system; any kill reasons=$(($rows | Where-Object { $_.kill_reason }).Count); all exits 0=$(@($rows | Where-Object { $_.exit_code -ne 0 }).Count -eq 0).")
$rows | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $outDir 'resource-summary-v026.json') -Encoding UTF8
$md | Set-Content (Join-Path $outDir 'resource-summary-v026.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
