$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = (Resolve-Path (Join-Path $here '..\..\..\..')).Path
Set-Location $here
$fuzzDir = Join-Path $here 'fuzz'
$exe = Join-Path $fuzzDir 'target\x86_64-pc-windows-gnu\release\synth.exe'
$inputsRoot = Join-Path $here 'inputs'
$unionsRoot = Join-Path $here 'unions'
$mergeRoot = Join-Path $here 'merge'
New-Item -ItemType Directory -Force -Path $inputsRoot, $unionsRoot, $mergeRoot | Out-Null

$inputs = [ordered]@{
    'empty'         = [byte[]]@()
    'zero'          = [byte[]]@(0x00)
    'bit0'          = [byte[]]@(0x01)
    'bit1'          = [byte[]]@(0x02)
    'bit0_bit1'     = [byte[]]@(0x03)
    'nested_false'  = [byte[]]@(0x04)
    'nested_true'   = [byte[]]@(0x0c)
    'loop_zero'     = [byte[]]@(0x10, 0x00)
    'loop_two'      = [byte[]]@(0x10, 0x02)
    'loop_four'     = [byte[]]@(0x10, 0x04)
    'pattern_miss'  = [byte[]]@(0x00, 0x50, 0x33, 0x54, 0x00)
    'pattern_zero'  = [byte[]]@(0x00, 0x50, 0x34, 0x54, 0x00)
    'pattern_one'   = [byte[]]@(0x00, 0x50, 0x34, 0x54, 0x01)
    'pattern_other' = [byte[]]@(0x00, 0x50, 0x34, 0x54, 0x7f)
}
foreach ($label in $inputs.Keys) {
    $dir = Join-Path $inputsRoot $label
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $dir "$label.bin"), [byte[]]$inputs[$label])
}

function Invoke-Synth {
    param([string]$Exe, [string]$Arguments, [string]$WorkingDir = $here, [int]$TimeoutMs = 60000)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $WorkingDir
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
    if (-not $p.WaitForExit($TimeoutMs)) { try { $p.Kill() } catch {}; $timedOut = $true } else { $timedOut = $false }
    $stdout = $outTask.Result
    $stderr = $errTask.Result
    $sw.Stop()
    return [pscustomobject]@{
        exit_code = [int]$p.ExitCode
        timed_out = $timedOut
        duration_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        stdout = $stdout
        stderr = $stderr
        combined = ($stdout + "`n" + $stderr)
    }
}

function Get-CovObservation {
    param([string]$Combined)
    $r = [ordered]@{}
    if ($Combined -match '\((\d+) inline 8-bit counters\):\s+\d+ \[([0-9a-fA-F]+), ([0-9a-fA-F]+)\)') {
        $r.counters = [int]$Matches[1]; $r.counter_start = $Matches[2]; $r.counter_stop = $Matches[3]
    }
    if ($Combined -match '\((\d+) PCs\):\s+\d+ \[([0-9a-fA-F]+),([0-9a-fA-F]+)\)') {
        $r.pcs = [int]$Matches[1]; $r.pc_start = $Matches[2]; $r.pc_stop = $Matches[3]
    }
    if ($Combined -match 'INFO:\s+(\d+) Extra Counters') { $r.extra_counters = [int]$Matches[1] }
    if ($Combined -match '#\d+\s+INITED cov: (\d+) ft: (\d+) corp: (\d+)/(\d+)') {
        $r.init_cov = [int]$Matches[1]; $r.init_ft = [int]$Matches[2]; $r.init_corp = [int]$Matches[3]; $r.init_corp_bytes = [int]$Matches[4]
    }
    if ($Combined -match '#\d+\s+DONE\s+cov: (\d+) ft: (\d+) corp: (\d+)/(\d+)') {
        $r.done_cov = [int]$Matches[1]; $r.done_ft = [int]$Matches[2]
    }
    if ($r.Contains('counters') -and $r.Contains('pcs')) { $r.excess_counters = $r.counters - $r.pcs }
    return [pscustomobject]$r
}

$allResults = @()
$logLines = New-Object System.Collections.Generic.List[string]
$logLines.Add('=== V0.2.5 Independent Reference: Synthetic libFuzzer Harness ===')
$logLines.Add("captured=$(Get-Date -Format o)")
$logLines.Add("exe=$exe")
$logLines.Add("exe_sha256=$((Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()) exe_bytes=$((Get-Item $exe).Length)")
$logLines.Add('source=artifacts/v0.2.5-coverage-verification/independent-reference/harness/fuzz/fuzz_targets/synth.rs (outside production crates)')
$logLines.Add('runtime=V0.2.3 local patched libFuzzer archive; cargo-fuzz 0.13.2; nightly-x86_64-pc-windows-gnu; -s none; RUSTFLAGS=-C link-arg=-Wl,--no-gc-sections')
$logLines.Add('note=per-input cov/ft are covered-PC/feature counts, not set identity; distinct paths with equal cardinality are verified by corpus-union and -merge=1 checks.')
$logLines.Add('')

foreach ($label in $inputs.Keys) {
    $dir = Join-Path $inputsRoot $label
    for ($rep = 1; $rep -le 3; $rep++) {
        $args = "-runs=0 -rss_limit_mb=2048 -seed=1 -print_final_stats=1 `"$dir`""
        $run = Invoke-Synth -Exe $exe -Arguments $args
        $obs = Get-CovObservation -Combined $run.combined
        $rec = [pscustomobject]@{
            label = $label; rep = $rep; exit_code = $run.exit_code; timed_out = $run.timed_out; duration_ms = $run.duration_ms
            counters = $obs.counters; pcs = $obs.pcs; excess_counters = $obs.excess_counters; extra_counters = $obs.extra_counters
            init_cov = $obs.init_cov; init_ft = $obs.init_ft; done_cov = $obs.done_cov; done_ft = $obs.done_ft
            counter_start = $obs.counter_start; counter_stop = $obs.counter_stop; pc_start = $obs.pc_start; pc_stop = $obs.pc_stop
        }
        $allResults += $rec
        if ($rep -eq 1) {
            $logLines.Add("--- label=$label input_hex=$(($inputs[$label] | ForEach-Object { $_.ToString('x2') }) -join ' ') exit=$($run.exit_code) ---")
            $logLines.Add("counters=$($obs.counters) pcs=$($obs.pcs) excess=$($obs.excess_counters) extra_counters=$($obs.extra_counters) init_cov=$($obs.init_cov) init_ft=$($obs.init_ft) done_cov=$($obs.done_cov) done_ft=$($obs.done_ft)")
            $logLines.Add("counter_range=[$($obs.counter_start),$($obs.counter_stop)) pc_range=[$($obs.pc_start),$($obs.pc_stop))")
        }
    }
}
$summary = @{}
foreach ($label in $inputs.Keys) { $summary[$label] = @($allResults | Where-Object { $_.label -eq $label -and $_.rep -eq 1 })[0] }

$logLines.Add('')
$logLines.Add('=== Per-input summary (rep 1) ===')
foreach ($label in $inputs.Keys) {
    $r = $summary[$label]
    $logLines.Add(("{0,-14} cov={1,3} ft={2,3} counters={3} pcs={4} excess={5} extra={6} exit={7}" -f $label, $r.init_cov, $r.init_ft, $r.counters, $r.pcs, $r.excess_counters, $r.extra_counters, $r.exit_code))
}

$logLines.Add('')
$logLines.Add('=== Reproducibility checks (3 reps per input) ===')
$reproFailures = @()
foreach ($label in $inputs.Keys) {
    $rs = @($allResults | Where-Object { $_.label -eq $label })
    $sig = $rs | ForEach-Object { "$($_.exit_code)|$($_.init_cov)|$($_.init_ft)|$($_.done_cov)|$($_.done_ft)|$($_.counters)|$($_.pcs)|$($_.extra_counters)" }
    $unique = @($sig | Select-Object -Unique)
    $ok = ($unique.Count -eq 1 -and $rs[0].exit_code -eq 0 -and -not $rs[0].timed_out)
    if (-not $ok) { $reproFailures += $label }
    $logLines.Add(("{0,-14}: reps={1} identical={2} exit0={3} timeout_any={4}" -f $label, $rs.Count, ($unique.Count -eq 1), ($rs[0].exit_code -eq 0), (@($rs | Where-Object { $_.timed_out }).Count -gt 0)))
}
$logLines.Add("reproducibility_failures=$($reproFailures.Count) $($reproFailures -join ',')")

function Get-UnionObservation {
    param([string]$SetName, [string[]]$Labels)
    $dir = Join-Path $unionsRoot $SetName
    if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $i = 0
    foreach ($label in $Labels) {
        $src = Join-Path (Join-Path $inputsRoot $label) "$label.bin"
        Copy-Item $src (Join-Path $dir ("{0:D2}-{1}.bin" -f $i, $label))
        $i++
    }
    $runs = @()
    for ($rep = 1; $rep -le 2; $rep++) {
        $run = Invoke-Synth -Exe $exe -Arguments "-runs=0 -rss_limit_mb=2048 -seed=1 -print_final_stats=1 `"$dir`""
        $obs = Get-CovObservation -Combined $run.combined
        $runs += [pscustomobject]@{ rep = $rep; exit_code = $run.exit_code; timed_out = $run.timed_out; init_cov = $obs.init_cov; init_ft = $obs.init_ft; init_corp = $obs.init_corp }
    }
    $unique = @($runs | ForEach-Object { "$($_.exit_code)|$($_.init_cov)|$($_.init_ft)" } | Select-Object -Unique)
    return [pscustomobject]@{
        set = $SetName; labels = ($Labels -join ','); init_cov = $runs[0].init_cov; init_ft = $runs[0].init_ft; init_corp = $runs[0].init_corp
        exit_code = $runs[0].exit_code; identical_reps = ($unique.Count -eq 1)
    }
}

$unionDefs = [ordered]@{
    'single_empty'        = @('empty')
    'single_zero'         = @('zero')
    'empty_zero'          = @('empty','zero')
    'zero_bit0'           = @('zero','bit0')
    'zero_bit1'           = @('zero','bit1')
    'bit0_bit1'           = @('bit0','bit1')
    'zero_both'           = @('zero','bit0_bit1')
    'nested_false_true'   = @('nested_false','nested_true')
    'zero_nested_false'   = @('zero','nested_false')
    'zero_nested_true'    = @('zero','nested_true')
    'loop_zero_two'       = @('loop_zero','loop_two')
    'loop_two_four'       = @('loop_two','loop_four')
    'loop_zero_two_four'  = @('loop_zero','loop_two','loop_four')
    'miss_pattern_zero'   = @('pattern_miss','pattern_zero')
    'pattern_zero_one'    = @('pattern_zero','pattern_one')
    'pattern_zero_one_other' = @('pattern_zero','pattern_one','pattern_other')
    'zero_loop_four'      = @('zero','loop_four')
    'zero_pattern_miss'   = @('zero','pattern_miss')
    'zero_pattern_zero'   = @('zero','pattern_zero')
    'zero_pattern_one'    = @('zero','pattern_one')
    'dup_zero'            = @('zero','zero')
}
$unions = [ordered]@{}
$logLines.Add('')
$logLines.Add('=== Corpus union measurements (separate process per set, 2 reps) ===')
foreach ($name in $unionDefs.Keys) {
    $u = Get-UnionObservation -SetName $name -Labels $unionDefs[$name]
    $unions[$name] = $u
    $logLines.Add(("{0,-24} inputs=[{1}] cov={2,3} ft={3,3} corp={4} exit={5} reps_identical={6}" -f $name, $u.labels, $u.init_cov, $u.init_ft, $u.init_corp, $u.exit_code, $u.identical_reps))
}
$unions | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $here 'harness-unions.json') -Encoding UTF8

$checks = @()
function Add-Check([string]$Name, [bool]$Pass, [string]$Detail) {
    $script:checks += [pscustomobject]@{ check = $Name; pass = $Pass; detail = $Detail }
    $script:logLines.Add(("CHECK {0}: {1} ({2})" -f $Name, $(if ($Pass) { 'PASS' } else { 'FAIL' }), $Detail))
}
$u = $unions; $m = $summary
Add-Check 'harness/all_runs_exit0' (@($allResults | Where-Object { $_.exit_code -ne 0 -or $_.timed_out }).Count -eq 0) "runs=$($allResults.Count) all exit 0/no timeout"
Add-Check 'harness/reproducible' ($reproFailures.Count -eq 0) "failures=[$($reproFailures -join ',')]"
Add-Check 'harness/padding_excess_0_to_3' (@($inputs.Keys | Where-Object { $m[$_].excess_counters -lt 0 -or $m[$_].excess_counters -gt 3 }).Count -eq 0) "excess_values=$((@($inputs.Keys | ForEach-Object { $m[$_].excess_counters }) | Select-Object -Unique) -join ',')"
Add-Check 'harness/extra_counters_32' (@($inputs.Keys | Where-Object { $m[$_].extra_counters -ne 32 }).Count -eq 0) "extra_counters=$((@($inputs.Keys | ForEach-Object { $m[$_].extra_counters }) | Select-Object -Unique) -join ',')"
Add-Check 'harness/cov_le_pc_table_entries' (@($inputs.Keys | Where-Object { $m[$_].init_cov -gt $m[$_].pcs }).Count -eq 0) "max_cov=$((@($inputs.Keys | ForEach-Object { $m[$_].init_cov }) | Measure-Object -Maximum).Maximum) <= pcs=$($m['empty'].pcs)"
Add-Check 'union/all_reps_identical' (@($u.Values | Where-Object { -not $_.identical_reps -or $_.exit_code -ne 0 }).Count -eq 0) "union sets=$(($u.Values | Measure-Object).Count)"
Add-Check 'single/empty_and_zero_distinct_branch' ($m['empty'].init_cov -ne $m['zero'].init_cov -and $m['empty'].init_ft -ne $m['zero'].init_ft) "empty=$($m['empty'].init_cov)/$($m['empty'].init_ft) zero=$($m['zero'].init_cov)/$($m['zero'].init_ft); libFuzzer skips 0-byte corpus files so a single corpus dir cannot hold both; gcov shows distinct branch edge (L114#1 vs L114#0)"
Add-Check 'union/branch_a_adds_coverage' ($u['zero_bit0'].init_cov -gt $u['single_zero'].init_cov) "zero=$($u['single_zero'].init_cov) zero+bit0=$($u['zero_bit0'].init_cov)"
Add-Check 'union/branch_b_adds_coverage' ($u['zero_bit1'].init_cov -gt $u['single_zero'].init_cov) "zero=$($u['single_zero'].init_cov) zero+bit1=$($u['zero_bit1'].init_cov)"
Add-Check 'union/branches_a_b_distinct' ($u['bit0_bit1'].init_cov -gt $m['bit0'].init_cov -and $u['bit0_bit1'].init_cov -gt $m['bit1'].init_cov) "bit0=$($m['bit0'].init_cov) bit1=$($m['bit1'].init_cov) union=$($u['bit0_bit1'].init_cov)"
Add-Check 'union/nested_distinct' ($u['nested_false_true'].init_cov -gt $u['zero_nested_false'].init_cov -and $u['nested_false_true'].init_cov -gt $u['zero_nested_true'].init_cov -and $u['zero_nested_false'].init_cov -gt $u['single_zero'].init_cov -and $u['zero_nested_true'].init_cov -gt $u['single_zero'].init_cov) "zero=$($u['single_zero'].init_cov) zero+false=$($u['zero_nested_false'].init_cov) zero+true=$($u['zero_nested_true'].init_cov) false+true=$($u['nested_false_true'].init_cov)"
Add-Check 'union/loop_boundary_distinct' ($u['loop_zero_two'].init_cov -gt $m['loop_zero'].init_cov -and $u['loop_zero_two'].init_cov -gt $m['loop_two'].init_cov -and $u['loop_two_four'].init_cov -gt $m['loop_two'].init_cov -and $u['loop_two_four'].init_cov -gt $m['loop_four'].init_cov -and $m['loop_four'].init_cov -gt $m['loop_two'].init_cov) "loop0=$($m['loop_zero'].init_cov) loop2=$($m['loop_two'].init_cov) loop4=$($m['loop_four'].init_cov) union0+2=$($u['loop_zero_two'].init_cov) union2+4=$($u['loop_two_four'].init_cov)"
Add-Check 'union/pattern_gate_and_critical_byte_distinct' ($u['zero_pattern_miss'].init_cov -gt $u['single_zero'].init_cov -and $u['zero_pattern_zero'].init_cov -gt $u['single_zero'].init_cov -and $u['zero_pattern_one'].init_cov -gt $u['single_zero'].init_cov -and $u['miss_pattern_zero'].init_cov -gt $m['pattern_miss'].init_cov -and $u['miss_pattern_zero'].init_cov -gt $m['pattern_zero'].init_cov -and $u['pattern_zero_one'].init_cov -gt $m['pattern_zero'].init_cov -and $u['pattern_zero_one'].init_cov -gt $m['pattern_one'].init_cov) "zero=$($u['single_zero'].init_cov) zero+miss=$($u['zero_pattern_miss'].init_cov) zero+p0=$($u['zero_pattern_zero'].init_cov) zero+p1=$($u['zero_pattern_one'].init_cov) p0+p1=$($u['pattern_zero_one'].init_cov)"
Add-Check 'union/duplicate_zero_no_new_coverage' ($u['dup_zero'].init_cov -eq $u['single_zero'].init_cov -and $u['dup_zero'].init_ft -eq $u['single_zero'].init_ft) "dup_zero=$($u['dup_zero'].init_cov)/$($u['dup_zero'].init_ft) == zero $($u['single_zero'].init_cov)/$($u['single_zero'].init_ft)"

# Merge retention checks (copy dirs, no-space temp launcher copy for Windows child spawning)
$tmpExe = 'C:\Users\Rahim\AppData\Local\Temp\opencode\v25-synth.exe'
New-Item -ItemType Directory -Force -Path (Split-Path $tmpExe) | Out-Null
Copy-Item $exe $tmpExe -Force
$logLines.Add('')
$logLines.Add('=== libFuzzer -merge=1 behavioral distinctness checks (copy dirs; temp no-space exe copy sha256=' + (Get-FileHash $tmpExe -Algorithm SHA256).Hash.ToLower() + ') ===')
$mergeTests = @(
    @{ name='bit_distinct'; labels=@('bit0','bit1'); expect=@('bit0','bit1') },
    @{ name='nested_distinct'; labels=@('nested_false','nested_true'); expect=@('nested_false','nested_true') },
    @{ name='loop_distinct'; labels=@('loop_zero','loop_two','loop_four'); expect=@('loop_zero','loop_two','loop_four') },
    @{ name='pattern_critical_byte'; labels=@('pattern_zero','pattern_one','pattern_other'); expect=@('pattern_zero','pattern_one','pattern_other') },
    @{ name='pattern_gate'; labels=@('pattern_miss','pattern_zero'); expect=@('pattern_miss','pattern_zero') }
)
foreach ($mt in $mergeTests) {
    $mbase = Join-Path $mergeRoot $mt.name
    $absIn = Join-Path $mbase 'in'; $absOut = Join-Path $mbase 'out'
    if (Test-Path $mbase) { Remove-Item -Recurse -Force $mbase }
    New-Item -ItemType Directory -Force -Path $absIn, $absOut | Out-Null
    $mapSha1 = @{}
    foreach ($l in $mt.labels) {
        $src = Join-Path (Join-Path $inputsRoot $l) "$l.bin"
        Copy-Item $src (Join-Path $absIn "$l.bin")
        $sha1 = (Get-FileHash (Join-Path $absIn "$l.bin") -Algorithm SHA1).Hash.ToLower()
        $mapSha1[$sha1] = $l
    }
    $mrun = Invoke-Synth -Exe $tmpExe -Arguments '-merge=1 -rss_limit_mb=2048 -seed=1 out in' -WorkingDir $mbase
    $keptFiles = @(Get-ChildItem $absOut -File | Sort-Object Name)
    $keptLabels = @($keptFiles | ForEach-Object { $n = $_.BaseName.ToLower(); if ($mapSha1.ContainsKey($n)) { $mapSha1[$n] } else { "UNKNOWN:$n" } })
    $missing = @($mt.expect | Where-Object { $_ -notin $keptLabels })
    $ok = ($mrun.exit_code -eq 0 -and $missing.Count -eq 0)
    Add-Check "merge/$($mt.name)" $ok "kept=[$($keptLabels -join ',')] expected_all=[$($mt.expect -join ',')] exit=$($mrun.exit_code)"
    $logLines.Add("--- merge=$($mt.name) input=[$($mt.labels -join ',')] kept=[$($keptLabels -join ',')] kept_files=$($keptFiles.Count) exit=$($mrun.exit_code) ---")
    $logLines.Add($mrun.combined.Trim())
    $logLines.Add('')
}
$dupBase = Join-Path $mergeRoot 'duplicate_zero'
$dupInAbs = Join-Path $dupBase 'in'; $dupOutAbs = Join-Path $dupBase 'out'
if (Test-Path $dupBase) { Remove-Item -Recurse -Force $dupBase }
New-Item -ItemType Directory -Force -Path $dupInAbs, $dupOutAbs | Out-Null
Copy-Item (Join-Path $inputsRoot 'zero\zero.bin') (Join-Path $dupInAbs 'zero_a.bin')
Copy-Item (Join-Path $inputsRoot 'zero\zero.bin') (Join-Path $dupInAbs 'zero_b.bin')
$drun = Invoke-Synth -Exe $tmpExe -Arguments '-merge=1 -rss_limit_mb=2048 -seed=1 out in' -WorkingDir $dupBase
$dkept = @(Get-ChildItem $dupOutAbs -File | Sort-Object Name)
Add-Check 'merge/duplicate_identical_retained_once' ($drun.exit_code -eq 0 -and $dkept.Count -eq 1) "kept_count=$($dkept.Count) exit=$($drun.exit_code)"
$logLines.Add("--- merge=duplicate_zero input=[zero_a,zero_b identical] kept_count=$($dkept.Count) exit=$($drun.exit_code) ---")
$logLines.Add($drun.combined.Trim())

$failedChecks = @($checks | Where-Object { -not $_.pass })
$logLines.Add('')
$logLines.Add("checks_total=$($checks.Count) checks_failed=$($failedChecks.Count) repro_failures=$($reproFailures.Count)")
$logLines.Add('=== FINAL SYNTHETIC HARNESS RESULT: ' + $(if ($failedChecks.Count -eq 0 -and $reproFailures.Count -eq 0) { 'PASSED' } else { 'FAILED' }) + ' ===')
Set-Content -Path (Join-Path $here 'harness-results.log') -Value $logLines -Encoding UTF8
$allResults | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $here 'harness-results.json') -Encoding UTF8
$checks | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $here 'harness-checks.json') -Encoding UTF8

Write-Output "checks_total=$($checks.Count) checks_failed=$($failedChecks.Count) repro_failures=$($reproFailures.Count)"
foreach ($c in $checks) { "{0} {1}: {2}" -f $(if ($c.pass) {'PASS'} else {'FAIL'}), $c.check, $c.detail }
Write-Output '=== per-input ==='
foreach ($label in $inputs.Keys) { $r=$summary[$label]; "{0,-14} cov={1,3} ft={2,3} counters={3} pcs={4} excess={5} extra={6}" -f $label,$r.init_cov,$r.init_ft,$r.counters,$r.pcs,$r.excess_counters,$r.extra_counters }

