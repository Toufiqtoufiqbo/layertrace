$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here
$exe = Join-Path $here 'tracepc_boundary_test.exe'

function Invoke-Case {
    param([string]$Name, [string]$Case, [string]$Mode = 'none', [int]$TimeoutMs = 15000)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = '-runs=1 -seed=1 -rss_limit_mb=2048'
    $psi.WorkingDirectory = $here
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.EnvironmentVariables['V25_TRACEPC_CASE'] = $Case
    $psi.EnvironmentVariables['V25_SET_MODE'] = $Mode
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$p.Start()
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutMs)) {
        try { $p.Kill() } catch {}
        $timedOut = $true
    } else { $timedOut = $false }
    $stdout = $outTask.Result
    $stderr = $errTask.Result
    $sw.Stop()
    $combined = $stdout + "`n" + $stderr
    $exitCode = if ($timedOut) { -999 } else { [int]$p.ExitCode }
    $loadedModules = ''
    $m = [regex]::Match($combined, 'INFO: Loaded (\d+) modules\s+\((\d+) inline 8-bit counters\): ([^\r\n]*)')
    if ($m.Success) { $loadedModules = "modules=$($m.Groups[1].Value) counters=$($m.Groups[2].Value) ranges=$($m.Groups[3].Value.Trim())" }
    $loadedPcs = ''
    $m2 = [regex]::Match($combined, 'INFO: Loaded (\d+) PC tables \((\d+) PCs\): ([^\r\n]*)')
    if ($m2.Success) { $loadedPcs = "tables=$($m2.Groups[1].Value) pcs=$($m2.Groups[2].Value) ranges=$($m2.Groups[3].Value.Trim())" }
    $extra = ''
    $m3 = [regex]::Match($combined, 'INFO: (\d+) Extra Counters')
    if ($m3.Success) { $extra = $m3.Groups[1].Value }
    $cov = ''; $ft = ''
    $m4 = [regex]::Match($combined, 'INITED cov: (\d+) ft: (\d+)')
    if ($m4.Success) { $cov = $m4.Groups[1].Value; $ft = $m4.Groups[2].Value }
    $errorLine = ''
    $m5 = [regex]::Match($combined, 'ERROR: The size of coverage PC tables does not match[^\r\n]*')
    if ($m5.Success) { $errorLine = 'PC_TABLE_SIZE_MISMATCH' }
    if ($combined -match 'GUARD_CORRUPTED') { $errorLine += ' GUARD_CORRUPTED' }
    if ($combined -match 'Assertion failed|assert') { $errorLine += ' ASSERT' }
    $errText = ($stderr -split "`r?`n" | Where-Object { $_ -notmatch 'Failed to find function' -and $_ -notmatch '^$' }) -join ' | '
    return [pscustomobject]@{
        name = $Name; case = $Case; mode = $Mode; exit_code = $exitCode; timed_out = $timedOut
        duration_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        loaded_modules = $loadedModules; loaded_pcs = $loadedPcs; extra_counters = $extra
        cov = $cov; ft = $ft; error = $errorLine.Trim()
        stderr_summary = $errText
        stdout_tail = (($stdout -split "`r?`n" | Select-Object -Last 5) -join ' | ')
    }
}

$cases = @(
    @{ name='diff0_all'; case='diff0'; mode='all' },
    @{ name='diff0_none'; case='diff0'; mode='none' },
    @{ name='diff1_first'; case='diff1'; mode='first' },
    @{ name='diff1_tail'; case='diff1'; mode='tail' },
    @{ name='diff1_all'; case='diff1'; mode='all' },
    @{ name='diff2_first'; case='diff2'; mode='first' },
    @{ name='diff2_tail'; case='diff2'; mode='tail' },
    @{ name='diff3_first'; case='diff3'; mode='first' },
    @{ name='diff3_tail'; case='diff3'; mode='tail' },
    @{ name='diff4_all'; case='diff4'; mode='all' },
    @{ name='deficit1_all'; case='deficit1'; mode='all' },
    @{ name='two_modules_exact_all'; case='two_modules_exact'; mode='all' },
    @{ name='two_modules_excess1_all'; case='two_modules_excess1'; mode='all' },
    @{ name='two_modules_one_table_all'; case='two_modules_one_table'; mode='all' },
    @{ name='two_tables_one_module_all'; case='two_tables_one_module'; mode='all' },
    @{ name='pcs_only'; case='pcs_only'; mode='none' },
    @{ name='counters_only_all'; case='counters_only'; mode='all' },
    @{ name='unaligned_all'; case='unaligned'; mode='all' },
    @{ name='page_split_all'; case='page_split'; mode='all' },
    @{ name='page_split_excess3_safe_all'; case='page_split_excess_safe'; mode='all' },
    @{ name='page_split_excess3_underflow_first'; case='page_split_excess_underflow'; mode='first' },
    @{ name='invalid_range'; case='invalid_range'; mode='none' },
    @{ name='empty_both'; case='empty_both'; mode='none' },
    @{ name='empty_counters'; case='empty_counters'; mode='none' },
    @{ name='empty_pcs'; case='empty_pcs'; mode='all' }
)
$results = @()
$log = @()
$log += '=== V0.2.5 TracePC Boundary Tests ==='
$log += "captured=$(Get-Date -Format o)"
$log += "exe=$exe sha256=$((Get-FileHash $exe -Algorithm SHA256).Hash.ToLower())"
$log += 'runtime=V0.2.3 patched libFuzzer archive (FuzzerTracePC.cpp with 1-3 byte tail trim)'
$log += 'method=direct __sanitizer_cov_8bit_counters_init / __sanitizer_cov_pcs_init registration in isolated C++ harness; -runs=1 -seed=1'
$log += ''
foreach ($c in $cases) {
    $r = Invoke-Case -Name $c.name -Case $c.case -Mode $c.mode
    $results += $r
    $log += ("CASE {0,-28} exit={1,4} timeout={2} cov={3,3} ft={4,3} | {5} | {6} | extra={7} | err={8}" -f $r.name, $r.exit_code, $r.timed_out, $r.cov, $r.ft, $r.loaded_modules, $r.loaded_pcs, $r.extra_counters, $r.error)
    if ($r.stderr_summary) { $log += ("  stderr: " + $r.stderr_summary) }
    if ($r.stdout_tail) { $log += ("  stdout_tail: " + $r.stdout_tail) }
}
$results | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $here 'tracepc-results.json') -Encoding UTF8
$log | Set-Content (Join-Path $here 'tracepc-results.log') -Encoding UTF8
$log | ForEach-Object { Write-Output $_ }
