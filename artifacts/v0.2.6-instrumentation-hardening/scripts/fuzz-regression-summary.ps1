param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Continue'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$log = New-Object System.Collections.Generic.List[string]
$rows = @()
$log.Add('=== V0.2.6 Fuzz Regression Campaign Summary (Hardened Runtime) ===')
$log.Add("captured=$(Get-Date -Format o)")
foreach ($mode in 'smoke','extended') {
  $p = Join-Path $v26 "fuzz-regression\$mode-results.json"
  if (-not (Test-Path $p)) { continue }
  $data = Get-Content $p -Raw | ConvertFrom-Json
  $log.Add('')
  $log.Add("## $mode")
  $log.Add('| Target | Exit | Duration (s) | Executions | Exec/s | Init cov/ft | Final cov/ft | Counters/PCs/Extra | New entries | Corpus files before -> after | Peak WS MB | Crashes/Timeouts/OOM | Status |')
  $log.Add('|---|---:|---:|---:|---:|---|---|---|---:|---|---:|---|---|')
  foreach ($r in $data) {
    $log.Add("| $($r.target) | $($r.exit_code) | $($r.duration_s) | $($r.executions) | $($r.average_exec_per_sec) | $($r.init_cov) / $($r.init_ft) | $($r.coverage_final_cov) / $($r.coverage_final_ft) | $($r.inline_8bit_counters) / $($r.pc_table_pcs) / $($r.extra_counters) | $($r.new_corpus_entries) | $($r.corpus_before_files) -> $($r.corpus_after_files) | $($r.peak_working_set_mb) | $($r.crashes) / $($r.timeout_count) / $($r.oom_count) | $($r.status) |")
    $rows += [pscustomobject]@{ mode=$mode; target=$r.target; exit_code=$r.exit_code; duration_s=$r.duration_s; executions=$r.executions; exec_per_sec=$r.average_exec_per_sec; init_cov=$r.init_cov; init_ft=$r.init_ft; final_cov=$r.coverage_final_cov; final_ft=$r.coverage_final_ft; counters=$r.inline_8bit_counters; pcs=$r.pc_table_pcs; extra=$r.extra_counters; new_entries=$r.new_corpus_entries; files_before=$r.corpus_before_files; files_after=$r.corpus_after_files; bytes_before=$r.corpus_before_bytes; bytes_after=$r.corpus_after_bytes; peak_ws_mb=$r.peak_working_set_mb; peak_cpu_pct=$r.peak_cpu_pct_system; libfuzzer_peak_rss_mb=$r.libfuzzer_peak_rss_mb; samples=$r.samples; crashes=$r.crashes; timeouts=$r.timeout_count; oom=$r.oom_count; status=$r.status; binary_sha256=$r.binary_sha256; libfuzzer_archive_sha256=$r.libfuzzer_archive_sha256 }
  }
}
$rows | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $v26 'fuzz-regression\fuzz-regression-summary.json') -Encoding UTF8
$log | Set-Content (Join-Path $v26 'fuzz-regression\fuzz-regression-summary.md') -Encoding UTF8
$log | ForEach-Object { Write-Output $_ }
