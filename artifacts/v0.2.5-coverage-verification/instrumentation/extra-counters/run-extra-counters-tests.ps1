$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

function Invoke-Exe {
    param([string]$Exe, [string]$Arguments = '', [hashtable]$Env = @{}, [int]$TimeoutMs = 15000)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = (Resolve-Path $Exe).Path
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $here
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    foreach ($k in $Env.Keys) { $psi.EnvironmentVariables[$k] = [string]$Env[$k] }
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$p.Start()
    $outTask = $p.StandardOutput.ReadToEndAsync(); $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutMs)) { try { $p.Kill() } catch {}; $timedOut = $true } else { $timedOut = $false }
    $stdout = $outTask.Result; $stderr = $errTask.Result; $sw.Stop()
    $exitCode = if ($timedOut) { -999 } else { [int]$p.ExitCode }
    return [pscustomobject]@{ exit_code=$exitCode; timed_out=$timedOut; duration_ms=[math]::Round($sw.Elapsed.TotalMilliseconds,1); stdout=$stdout.Trim(); stderr=$stderr.Trim() }
}

$variants = @(
    @{ name='zero_counters'; exe='build\extra_zero.exe'; variant=0 },
    @{ name='one_counter'; exe='build\extra_one.exe'; variant=1 },
    @{ name='minimum_region_one_counter'; exe='build\extra_one.exe'; variant=1 },
    @{ name='maximum_allowed_64k'; exe='build\extra_max64k.exe'; variant=2 },
    @{ name='full_buffer_32k_all_ones'; exe='build\extra_full32k.exe'; variant=3 },
    @{ name='unaligned_user_counters'; exe='build\extra_unaligned.exe'; variant=4 },
    @{ name='multiple_regions'; exe='build\extra_multiple.exe'; variant=5 }
)
$results = @()
$log = @()
$log += '=== V0.2.5 Extra Counters Boundary Tests ==='
$log += "captured=$(Get-Date -Format o)"
$log += 'runtime=FuzzerExtraCountersWindows.cpp patched (GNU section attributes); source hash=' + (Get-FileHash '..\..\..\v0.2.3-windows-validation\tools\libfuzzer\FuzzerExtraCountersWindows.cpp' -Algorithm SHA256).Hash.ToLower()
$log += ''

$seen = @{}
foreach ($v in $variants) {
    if ($seen.ContainsKey($v.name)) { continue }
    $seen[$v.name] = $true
    $r = Invoke-Exe -Exe $v.exe
    $dist = ''
    $m = [regex]::Match($r.stdout, 'distance=(\d+)')
    if ($m.Success) { $dist = $m.Groups[1].Value }
    $mod = ''
    $m2 = [regex]::Match($r.stdout, 'begin_mod16=(\d+) end_mod16=(\d+)')
    if ($m2.Success) { $mod = "begin_mod16=$($m2.Groups[1].Value) end_mod16=$($m2.Groups[2].Value)" }
    $sentBefore = ($r.stdout -match 'sentinels_before=INTACT')
    $sentAfter = ($r.stdout -match 'sentinels_after=INTACT')
    $afterClear = ($r.stdout -match 'sentinels_after_clear before=INTACT after=INTACT')
    $zeroed = ($r.stdout -match 'nonzero_after_clear=0')
    $results += [pscustomobject]@{
        name=$v.name; variant=$v.variant; exe=$v.exe; exit_code=$r.exit_code; timed_out=$r.timed_out
        distance_bytes=$dist; alignment=$mod; sentinels_before_intact=$sentBefore; sentinels_after_intact=$sentAfter
        sentinels_after_clear_intact=$afterClear; cleared_to_zero=$zeroed; stdout=$r.stdout; stderr=$r.stderr
    }
    $log += "--- $($v.name) exit=$($r.exit_code) distance=$dist $mod sentinels=$sentBefore/$sentAfter/$afterClear zeroed=$zeroed ---"
    $log += $r.stdout
    if ($r.stderr) { $log += "stderr: $($r.stderr)" }
    $log += ''
}

# Wrong order: inspect without clear (safe read) then call ClearExtraCounters in a subprocess.
$inspect = Invoke-Exe -Exe 'build\extra_wrong_order.exe' -Env @{ V25_CALL_CLEAR='0' }
$clearRun = Invoke-Exe -Exe 'build\extra_wrong_order.exe' -Env @{ V25_CALL_CLEAR='1' } -TimeoutMs 10000
$wrong = [pscustomobject]@{
    name='wrong_order'; exit_code_inspect=$inspect.exit_code; exit_code_clear=$clearRun.exit_code
    timed_out_clear=$clearRun.timed_out; inspect_stdout=$inspect.stdout; clear_stdout=$clearRun.stdout; clear_stderr=$clearRun.stderr
    reversed_range_detected=($inspect.stdout -match 'WRONG_ORDER end<begin')
    clear_crashed=($clearRun.exit_code -ne 0)
}
$results += $wrong
$log += "--- wrong_order inspect_exit=$($inspect.exit_code) clear_exit=$($clearRun.exit_code) timeout=$($clearRun.timed_out) ---"
$log += $inspect.stdout
$log += $clearRun.stdout
if ($clearRun.stderr) { $log += "stderr: $($clearRun.stderr)" }
$log += ''

# Missing markers: link logs show undefined symbol failures.
$missingStartLog = Get-Content 'build\link-missing_start.log' -Raw
$missingEndLog = Get-Content 'build\link-missing_end.log' -Raw
$missingStart = [pscustomobject]@{
    name='missing_start_marker'; compile_exit=0; link_exit=1
    link_failed=($missingStartLog -match 'undefined reference to' -and $missingStartLog -match '__start___libfuzzer_extra_counters')
    log_tail=(($missingStartLog -split "`r?`n" | Where-Object { $_ -match 'undefined reference|link_missing|collect2' } | Select-Object -First 6) -join ' | ')
}
$missingEnd = [pscustomobject]@{
    name='missing_end_marker'; compile_exit=0; link_exit=1
    link_failed=($missingEndLog -match 'undefined reference to' -and $missingEndLog -match '__stop___libfuzzer_extra_counters')
    log_tail=(($missingEndLog -split "`r?`n" | Where-Object { $_ -match 'undefined reference|link_missing|collect2' } | Select-Object -First 6) -join ' | ')
}
$results += $missingStart
$results += $missingEnd
$log += "--- missing_start_marker compile_exit=0 link_exit=1 failed=$($missingStart.link_failed) ---"
$log += $missingStart.log_tail
$log += "--- missing_end_marker compile_exit=0 link_exit=1 failed=$($missingEnd.link_failed) ---"
$log += $missingEnd.log_tail
$log += ''

# Marker / sentinel symbol layout for representative variants.
$log += '--- symbol layout (representative) ---'
foreach ($exe in 'build\extra_zero.exe','build\extra_one.exe','build\extra_unaligned.exe','build\extra_multiple.exe') {
    $log += "exe=$exe"
    $nmLines = @(& nm $exe 2>&1 | Select-String -Pattern 'extra_counters|SENTINEL|USER_|USER_REGION' | ForEach-Object { $_.Line.Trim() })
    $log += ($nmLines -join "`n")
}
$log += ''

$results | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $here 'extra-counters-results.json') -Encoding UTF8
$log | Set-Content (Join-Path $here 'extra-counters-results.log') -Encoding UTF8
$log | ForEach-Object { Write-Output $_ }

