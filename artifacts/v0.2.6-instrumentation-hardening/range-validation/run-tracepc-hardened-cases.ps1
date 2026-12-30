param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$here = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening\range-validation'
$exe = Join-Path $here 'tracepc_hardened_harness.exe'
$cases = @(
  @{ name='valid_exact_4'; expect_exit=0; expect_cov='4/4' },
  @{ name='valid_exact_1'; expect_exit=0; expect_cov='1/1' },
  @{ name='valid_pad1'; expect_exit=0; expect_cov='3/3' },
  @{ name='valid_pad2'; expect_exit=0; expect_cov='2/2' },
  @{ name='valid_pad3'; expect_exit=0; expect_cov='1/1' },
  @{ name='valid_pad_unaligned_start'; expect_exit=0; expect_cov='2/2' },
  @{ name='valid_tail_padding_active'; expect_exit=0; expect_cov='3/3' },
  @{ name='valid_pagesplit_cross'; expect_exit=0; expect_cov='10/10' },
  @{ name='valid_one_full_page'; expect_exit=0; expect_cov='4096/4096' },
  @{ name='valid_multi_module_exact'; expect_exit=0; expect_cov='6/6' },
  @{ name='valid_empty_both'; expect_exit=0; expect_cov='' },
  @{ name='invalid_reversed_range'; expect_exit=1; expect_err='ERR_REVERSED_RANGE' },
  @{ name='invalid_diff1_unaligned'; expect_exit=1; expect_err='ERR_PADDING_NOT_PROVEN' },
  @{ name='invalid_diff4'; expect_exit=1; expect_err='ERR_PADDING_TOO_LARGE' },
  @{ name='invalid_deficit'; expect_exit=1; expect_err='ERR_COUNTER_PC_DEFICIT' },
  @{ name='invalid_page_split_underflow'; expect_exit=1; expect_err='ERR_PADDING_NOT_PROVEN' },
  @{ name='invalid_pc_unaligned'; expect_exit=1; expect_err='ERR_PC_UNALIGNED' },
  @{ name='invalid_pc_nonmultiple'; expect_exit=1; expect_err='ERR_PC_NOT_MULTIPLE' },
  @{ name='invalid_counters_only'; expect_exit=1; expect_err='ERR_MODULE_TABLE_MISMATCH' },
  @{ name='invalid_pcs_only'; expect_exit=1; expect_err='ERR_MODULE_TABLE_MISMATCH' },
  @{ name='invalid_empty_counters_nonempty_pcs'; expect_exit=1; expect_err='ERR_MODULE_TABLE_MISMATCH' },
  @{ name='invalid_nonempty_counters_empty_pcs'; expect_exit=1; expect_err='ERR_MODULE_TABLE_MISMATCH' },
  @{ name='invalid_two_modules_one_table'; expect_exit=1; expect_err='ERR_MODULE_TABLE_MISMATCH' },
  @{ name='invalid_one_module_two_tables'; expect_exit=1; expect_err='ERR_MODULE_TABLE_MISMATCH' },
  @{ name='invalid_multi_module_excess'; expect_exit=1; expect_err='ERR_PADDING_NOT_PROVEN' },
  @{ name='invalid_unmapped_address'; expect_exit=1; expect_err='ERR_UNMAPPED_RANGE' },
  @{ name='invalid_huge_length'; expect_exit=1; expect_err='ERR_RANGE_TOO_LARGE' },
  @{ name='invalid_null_range'; expect_exit=1; expect_err='ERR_NULL_ADDRESS' }
)
$results = @()
$log = New-Object System.Collections.Generic.List[string]
$log.Add('=== V0.2.6 hardened TracePC boundary/memory-safety tests ===')
$log.Add("captured=$(Get-Date -Format o)")
$log.Add("exe=$exe sha256=$((Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())")
$log.Add('method=child process per case; VirtualAlloc canaries/guard pages; -runs=1 -seed=1 -rss_limit_mb=2048')
$log.Add('')
$fail = 0
foreach ($c in $cases) {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $exe
  $psi.Arguments = '-runs=1 -seed=1 -rss_limit_mb=2048'
  $psi.WorkingDirectory = $here
  $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
  $psi.EnvironmentVariables['V26_CASE'] = $c.name
  $p = New-Object System.Diagnostics.Process; $p.StartInfo = $psi
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  [void]$p.Start(); $oTask=$p.StandardOutput.ReadToEndAsync(); $eTask=$p.StandardError.ReadToEndAsync()
  $timedOut = -not $p.WaitForExit(15000)
  if ($timedOut) { try { $p.Kill() } catch {} }
  $o=$oTask.Result; $e=$eTask.Result; $sw.Stop()
  $ec = if ($timedOut) { -999 } else { [int]$p.ExitCode }
  $combined = $o + "`n" + $e
  $cov = ''; if ($combined -match 'INITED cov: (\d+) ft: (\d+)') { $cov = "$($Matches[1])/$($Matches[2])" }
  $err = ''; if ($combined -match 'rejected: ([A-Z_]+)') { $err = $Matches[1] }
  $corrupt = ($combined -match 'CANARY_CORRUPTED|PADDING_CORRUPTED')
  $deadly = ($combined -match 'ERROR: libFuzzer: deadly signal|ERROR: libFuzzer: fuzz target exited')
  $ok = ($ec -eq $c.expect_exit -and -not $timedOut -and -not $corrupt -and -not $deadly)
  if ($c.ContainsKey('expect_cov') -and $cov -ne $c.expect_cov) { $ok = $false }
  if ($c.ContainsKey('expect_err') -and $err -ne $c.expect_err) { $ok = $false }
  if (-not $ok) { $fail++ }
  $results += [pscustomobject]@{ case=$c.name; exit_code=$ec; timed_out=$timedOut; cov_ft=$cov; error=$err; canary_or_padding_corrupt=$corrupt; deadly_signal=$deadly; pass=$ok; expected_exit=$c.expect_exit; expected_cov=$(if ($c.ContainsKey('expect_cov')) { $c.expect_cov } else { '' }); expected_error=$(if ($c.ContainsKey('expect_err')) { $c.expect_err } else { '' }) }
  $log.Add(("CASE {0,-40} exit={1,4} pass={2} cov={3,-9} err={4,-24} corrupt={5} deadly={6}" -f $c.name,$ec,$ok,$cov,$err,$corrupt,$deadly))
}
$log.Add('')
$log.Add("SUMMARY cases=$($results.Count) fail=$fail")
$results | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $here 'tracepc-hardened-results.json') -Encoding UTF8
$log | Set-Content (Join-Path $here 'tracepc-hardened-results.log') -Encoding UTF8
Get-ChildItem $here -File -Filter 'crash-*' | ForEach-Object { Move-Item $_.FullName (Join-Path $here ("test-artifacts\" + $_.Name)) -Force -ErrorAction SilentlyContinue }
$log | ForEach-Object { Write-Output $_ }
if ($fail -ne 0) { exit 1 }
