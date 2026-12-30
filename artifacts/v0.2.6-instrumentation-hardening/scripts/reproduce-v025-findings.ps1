param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Continue'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$outDir = Join-Path $v26 'baseline\v025-reproduction'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$v25instr = Join-Path $Root 'artifacts\v0.2.5-coverage-verification\instrumentation'
function Run-Child {
    param([string]$Exe, [string]$ArgumentString, [hashtable]$Env = @{}, [int]$TimeoutMs = 20000)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $ArgumentString
    $psi.WorkingDirectory = $outDir
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    foreach ($k in $Env.Keys) { $psi.EnvironmentVariables[$k] = [string]$Env[$k] }
    $p = New-Object System.Diagnostics.Process; $p.StartInfo = $psi
    [void]$p.Start()
    $oTask = $p.StandardOutput.ReadToEndAsync(); $eTask = $p.StandardError.ReadToEndAsync()
    $timedOut = -not $p.WaitForExit($TimeoutMs)
    if ($timedOut) { try { $p.Kill() } catch {} }
    return [pscustomobject]@{ exit=if($timedOut){-999}else{[int]$p.ExitCode}; timed_out=$timedOut; out=$oTask.Result; err=$eTask.Result; combined=($oTask.Result + "`n" + $eTask.Result) }
}
$log = New-Object System.Collections.Generic.List[string]
$log.Add('=== V0.2.5 archived runtime finding reproductions (V0.2.6 baseline) ===')
$log.Add("captured=$(Get-Date -Format o)")
$tracepc = Join-Path $v25instr 'tracepc\tracepc_boundary_test.exe'
$log.Add("tracepc_exe=$tracepc sha256=$((Get-FileHash $tracepc -Algorithm SHA256).Hash.ToLower())")
$cases = @(
    @{ name='diff0_all'; case='diff0'; mode='all' },
    @{ name='diff1_tail'; case='diff1'; mode='tail' },
    @{ name='page_split_excess3_underflow_first'; case='page_split_excess_underflow'; mode='none' },
    @{ name='page_split_excess3_underflow_first'; case='page_split_excess_underflow'; mode='first' },
    @{ name='invalid_range'; case='invalid_range'; mode='none' }
)
foreach ($c in $cases) {
    $r = Run-Child -Exe $tracepc -ArgumentString '-runs=1 -seed=1 -rss_limit_mb=2048' -Env @{ V25_TRACEPC_CASE=$c.case; V25_SET_MODE=$c.mode }
    $cov=''; if ($r.combined -match 'INITED cov: (\d+) ft: (\d+)') { $cov="$($Matches[1])/$($Matches[2])" }
    $deadly = ($r.combined -match 'deadly signal')
    $assert = ($r.combined -match 'Assertion failed')
    $log.Add("CASE name=$($c.name) mode=$($c.mode) exit=$($r.exit) timed_out=$($r.timed_out) cov_ft=$cov deadly_signal=$deadly assertion=$assert")
    $log.Add(($r.combined -split "`r?`n" | Where-Object { $_ -match 'INFO: Loaded|INITED|DONE|deadly signal|Assertion failed|ERROR' } | Select-Object -First 4) -join ' | ')
}
$ve = Join-Path $v25instr 'extra-counters\build\extra_wrong_order.exe'
if (Test-Path $ve) {
    $inspect = Run-Child -Exe $ve -ArgumentString '' -Env @{ V25_CALL_CLEAR='0' }
    $clear = Run-Child -Exe $ve -ArgumentString '' -Env @{ V25_CALL_CLEAR='1' }
    $log.Add("--- V0.2.5 extra_wrong_order sha256=$((Get-FileHash $ve -Algorithm SHA256).Hash.ToLower()) ---")
    $log.Add("inspect_exit=$($inspect.exit) clear_exit=$($clear.exit) clear_has_WRONG_ORDER=$($clear.combined -match 'WRONG_ORDER') clear_failed=$($clear.exit -ne 0)")
    $log.Add(($inspect.out -split "`r?`n" | Select-Object -First 3) -join ' | ')
}
$vm = Join-Path $v25instr 'extra-counters\build\extra_one.exe'
if (Test-Path $vm) {
    $r = Run-Child -Exe $vm -ArgumentString ''
    $log.Add("--- V0.2.5 extra_one exit=$($r.exit) ---")
    $log.Add(($r.out -split "`r?`n" | Select-Object -First 4) -join ' | ')
}
$vmm = Join-Path $v25instr 'extra-counters\build\extra_multiple.exe'
if (Test-Path $vmm) {
    $r = Run-Child -Exe $vmm -ArgumentString ''
    $log.Add("--- V0.2.5 extra_multiple exit=$($r.exit) ---")
    $log.Add(($r.out -split "`r?`n" | Select-Object -First 4) -join ' | ')
}
$log | Set-Content (Join-Path $outDir 'reproduction.log') -Encoding UTF8
$log | ForEach-Object { Write-Output $_ }
# Check for any crash artifacts created in our output dir (V0.2.5 exes wrote artifacts relative to working dir? They use artifact_prefix='./' in default; our cwd is outDir).
Get-ChildItem $outDir -Filter 'crash-*' -File -ErrorAction SilentlyContinue | ForEach-Object { Move-Item $_.FullName (Join-Path $outDir ("artifact-" + $_.Name)) -Force }
