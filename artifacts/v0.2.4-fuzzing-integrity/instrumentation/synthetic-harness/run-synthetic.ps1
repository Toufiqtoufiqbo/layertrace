param(
    [string]$Root = (Get-Location).Path
)

$ErrorActionPreference = 'Stop'
$v24 = Join-Path $Root 'artifacts\v0.2.4-fuzzing-integrity'
$inst = Join-Path $v24 'instrumentation'
$harness = Join-Path $inst 'synthetic-harness'
$inputsRoot = Join-Path $harness 'inputs'
$unionsRoot = Join-Path $harness 'unions'
$mergeRoot = Join-Path $harness 'merge'
$exeA = Join-Path $harness 'fuzz\target-a\x86_64-pc-windows-gnu\release\synth.exe'
$exeB = Join-Path $harness 'fuzz\target-b\x86_64-pc-windows-gnu\release\synth.exe'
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
}

foreach ($label in $inputs.Keys) {
    $dir = Join-Path $inputsRoot $label
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $dir "$label.bin"), [byte[]]$inputs[$label])
}

function Invoke-Synth {
    param([string]$Exe, [string]$Arguments, [string]$WorkingDir = $Root, [int]$TimeoutMs = 60000)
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
        $r.init_cov = [int]$Matches[1]; $r.init_ft = [int]$Matches[2]; $r.init_corp = $Matches[3]; $r.init_corp_bytes = $Matches[4]
    }
    if ($Combined -match '#\d+\s+DONE\s+cov: (\d+) ft: (\d+) corp: (\d+)/(\d+)') {
        $r.done_cov = [int]$Matches[1]; $r.done_ft = [int]$Matches[2]
    }
    if ($r.Contains('counters') -and $r.Contains('pcs')) { $r.excess_counters = $r.counters - $r.pcs }
    return [pscustomobject]$r
}

function Get-UnionObservation {
    param([string]$Exe, [string]$SetName, [string[]]$Labels)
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
    for ($rep = 1; $rep -le 3; $rep++) {
        $run = Invoke-Synth -Exe $Exe -Arguments "-runs=0 -rss_limit_mb=2048 -seed=1 -print_final_stats=1 `"$dir`""
        $obs = Get-CovObservation -Combined $run.combined
        $runs += [pscustomobject]@{ rep = $rep; exit_code = $run.exit_code; timed_out = $run.timed_out; init_cov = $obs.init_cov; init_ft = $obs.init_ft; init_corp = $obs.init_corp; raw = $run.combined }
    }
    $unique = @($runs | ForEach-Object { "$($_.exit_code)|$($_.init_cov)|$($_.init_ft)" } | Select-Object -Unique)
    return [pscustomobject]@{
        set = $SetName
        labels = ($Labels -join ',')
        init_cov = $runs[0].init_cov
        init_ft = $runs[0].init_ft
        init_corp = $runs[0].init_corp
        exit_code = $runs[0].exit_code
        identical_reps = ($unique.Count -eq 1)
        raw = $runs[0].raw
    }
}

$allResults = @()
$logLines = New-Object System.Collections.Generic.List[string]
$logLines.Add('=== V0.2.4 Synthetic Coverage Instrumentation Harness Results ===')
$logLines.Add("captured=$(Get-Date -Format o)")
$logLines.Add("exe_a=$exeA")
$logLines.Add("exe_b=$exeB")
$logLines.Add('harness source=artifacts/v0.2.4-fuzzing-integrity/instrumentation/synthetic-harness/fuzz/fuzz_targets/synth.rs')
$logLines.Add('toolchain=nightly-x86_64-pc-windows-gnu rustc 1.102.0-nightly (a27f10be2 2026-12-13), LLVM 23.1.7')
$logLines.Add('runtime=artifacts/v0.2.3-windows-validation/tools/libfuzzer/libfuzzer.a (local, -s none, RUSTFLAGS=-C link-arg=-Wl,--no-gc-sections)')
$logLines.Add('note=per-input cov/ft are covered-PC/feature counts, not set identity; distinct paths with equal cardinality are verified by corpus union and -merge=1 tests below.')
$logLines.Add('')

foreach ($build in @(@{ label = 'build-a'; exe = $exeA }, @{ label = 'build-b'; exe = $exeB })) {
    if (-not (Test-Path $build.exe)) { throw "Missing $($build.exe)" }
    foreach ($label in $inputs.Keys) {
        $dir = Join-Path $inputsRoot $label
        for ($rep = 1; $rep -le 3; $rep++) {
            $args = "-runs=0 -rss_limit_mb=2048 -seed=1 -print_final_stats=1 `"$dir`""
            $run = Invoke-Synth -Exe $build.exe -Arguments $args
            $obs = Get-CovObservation -Combined $run.combined
            $rec = [pscustomobject]@{
                build = $build.label
                label = $label
                rep = $rep
                exit_code = $run.exit_code
                timed_out = $run.timed_out
                duration_ms = $run.duration_ms
                counters = $obs.counters
                pcs = $obs.pcs
                excess_counters = $obs.excess_counters
                extra_counters = $obs.extra_counters
                init_cov = $obs.init_cov
                init_ft = $obs.init_ft
                done_cov = $obs.done_cov
                done_ft = $obs.done_ft
                counter_start = $obs.counter_start
                counter_stop = $obs.counter_stop
                pc_start = $obs.pc_start
                pc_stop = $obs.pc_stop
            }
            $allResults += $rec
            if ($rep -eq 1) {
                $logLines.Add("--- build=$($build.label) label=$label exit=$($run.exit_code) duration_ms=$($run.duration_ms) ---")
                $logLines.Add("input_hex=" + (($inputs[$label] | ForEach-Object { $_.ToString('x2') }) -join ' '))
                $logLines.Add("counters=$($obs.counters) pcs=$($obs.pcs) excess=$($obs.excess_counters) extra_counters=$($obs.extra_counters) init_cov=$($obs.init_cov) init_ft=$($obs.init_ft) done_cov=$($obs.done_cov) done_ft=$($obs.done_ft)")
                $logLines.Add("counter_range=[$($obs.counter_start),$($obs.counter_stop)) pc_range=[$($obs.pc_start),$($obs.pc_stop))")
                $logLines.Add('raw_output:')
                $logLines.Add($run.combined.Trim())
                $logLines.Add('')
            }
        }
    }
}

$summaryA = @{}; $summaryB = @{}
foreach ($r in $allResults) {
    if ($r.rep -eq 1 -and $r.build -eq 'build-a') { $summaryA[$r.label] = $r }
    if ($r.rep -eq 1 -and $r.build -eq 'build-b') { $summaryB[$r.label] = $r }
}
$logLines.Add('=== Per-input summary (rep 1, build-a) ===')
foreach ($label in $inputs.Keys) {
    $r = $summaryA[$label]
    $logLines.Add(("{0,-14} cov={1,3} ft={2,3} counters={3} pcs={4} excess={5} extra={6} exit={7}" -f $label, $r.init_cov, $r.init_ft, $r.counters, $r.pcs, $r.excess_counters, $r.extra_counters, $r.exit_code))
}

$logLines.Add('')
$logLines.Add('=== Reproducibility checks (3 reps per input per build) ===')
$reproFailures = @()
foreach ($buildLabel in 'build-a','build-b') {
    foreach ($label in $inputs.Keys) {
        $rs = @($allResults | Where-Object { $_.build -eq $buildLabel -and $_.label -eq $label })
        $sig = $rs | ForEach-Object { "$($_.exit_code)|$($_.init_cov)|$($_.init_ft)|$($_.done_cov)|$($_.done_ft)|$($_.counters)|$($_.pcs)|$($_.extra_counters)" }
        $unique = @($sig | Select-Object -Unique)
        $ok = ($unique.Count -eq 1 -and $rs[0].exit_code -eq 0 -and -not $rs[0].timed_out)
        if (-not $ok) { $reproFailures += "$buildLabel/$label" }
        $logLines.Add(("{0}/{1}: reps={2} identical={3} exit0={4} timeout_any={5}" -f $buildLabel, $label, $rs.Count, ($unique.Count -eq 1), ($rs[0].exit_code -eq 0), (@($rs | Where-Object { $_.timed_out }).Count -gt 0)))
    }
}
$logLines.Add("reproducibility_failures=$($reproFailures.Count) $($reproFailures -join ',')")

$logLines.Add('')
$logLines.Add('=== Build-a vs build-b comparison (rep 1) ===')
$rebuildDiffs = @()
foreach ($label in $inputs.Keys) {
    $a = $summaryA[$label]; $b = $summaryB[$label]
    $same = ($a.init_cov -eq $b.init_cov -and $a.init_ft -eq $b.init_ft -and $a.counters -eq $b.counters -and $a.pcs -eq $b.pcs -and $a.extra_counters -eq $b.extra_counters -and $a.exit_code -eq $b.exit_code)
    if (-not $same) { $rebuildDiffs += $label }
    $logLines.Add(("{0,-14} build-a(cov={1},ft={2},counters={3},pcs={4}) build-b(cov={5},ft={6},counters={7},pcs={8}) identical={9}" -f $label, $a.init_cov, $a.init_ft, $a.counters, $a.pcs, $b.init_cov, $b.init_ft, $b.counters, $b.pcs, $same))
}
$logLines.Add("rebuild_count_diffs=$($rebuildDiffs.Count) $($rebuildDiffs -join ',')")

# Corpus-union measurements on build-a: adding an input that reaches new PCs must raise union cov/ft.
$unionDefs = [ordered]@{
    'single_zero'           = @('zero')
    'single_bit0'           = @('bit0')
    'single_bit1'           = @('bit1')
    'single_pattern_miss'   = @('pattern_miss')
    'single_pattern_zero'   = @('pattern_zero')
    'single_pattern_one'    = @('pattern_one')
    'single_loop_zero'      = @('loop_zero')
    'single_loop_two'       = @('loop_two')
    'single_loop_four'      = @('loop_four')
    'zero_bit0'             = @('zero','bit0')
    'zero_bit1'             = @('zero','bit1')
    'bit0_bit1'             = @('bit0','bit1')
    'zero_both'             = @('zero','bit0_bit1')
    'nested_false_true'     = @('nested_false','nested_true')
    'zero_nested_false'     = @('zero','nested_false')
    'zero_nested_true'      = @('zero','nested_true')
    'loop_zero_two'         = @('loop_zero','loop_two')
    'loop_two_four'         = @('loop_two','loop_four')
    'miss_pattern_zero'     = @('pattern_miss','pattern_zero')
    'pattern_zero_one'      = @('pattern_zero','pattern_one')
    'dup_zero'              = @('zero','zero')
}
$unions = [ordered]@{}
$logLines.Add('')
$logLines.Add('=== Corpus union measurements (build-a; separate process per set, 3 reps) ===')
foreach ($name in $unionDefs.Keys) {
    $u = Get-UnionObservation -Exe $exeA -SetName $name -Labels $unionDefs[$name]
    $unions[$name] = $u
    $logLines.Add(("{0,-22} inputs=[{1}] cov={2,3} ft={3,3} corp={4} exit={5} reps_identical={6}" -f $name, $u.labels, $u.init_cov, $u.init_ft, $u.init_corp, $u.exit_code, $u.identical_reps))
}
$unions | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $inst 'harness-unions.json') -Encoding UTF8

$logLines.Add('')
$logLines.Add('=== Expected-path relationship checks (evaluated on both builds) ===')
$checks = @()
function Add-Check([string]$Name, [bool]$Pass, [string]$Detail) {
    $script:checks += [pscustomobject]@{ check = $Name; pass = $Pass; detail = $Detail }
    $script:logLines.Add(("CHECK {0}: {1} ({2})" -f $Name, $(if ($Pass) { 'PASS' } else { 'FAIL' }), $Detail))
}
foreach ($buildPair in @(@{ label='build-a'; map=$summaryA }, @{ label='build-b'; map=$summaryB })) {
    $bl = $buildPair.label; $m = $buildPair.map
    $empty = $m['empty']
    $branchLabels = @('bit0','bit1','bit0_bit1','nested_false','nested_true','loop_zero','loop_two','loop_four','pattern_zero','pattern_one')
    $minBranch = ($branchLabels | ForEach-Object { $m[$_].init_cov } | Measure-Object -Minimum).Minimum
    Add-Check "$bl/empty_is_baseline" ($empty.exit_code -eq 0 -and $empty.init_cov -le $minBranch) "empty_cov=$($empty.init_cov) <= min_branch_cov=$minBranch; baseline path exits 0"
    Add-Check "$bl/empty_reproducible" ((@($allResults | Where-Object { $_.build -eq $bl -and $_.label -eq 'empty' } | ForEach-Object { "$($_.init_cov)|$($_.init_ft)" } | Select-Object -Unique)).Count -eq 1) "3 empty runs identical"
    Add-Check "$bl/loop_four_gt_loop_two" ($m['loop_four'].init_cov -gt $m['loop_two'].init_cov) "loop_four(cov=$($m['loop_four'].init_cov)) > loop_two($($m['loop_two'].init_cov))"
    Add-Check "$bl/padding_excess_0_to_3" (@($inputs.Keys | Where-Object { $m[$_].excess_counters -lt 0 -or $m[$_].excess_counters -gt 3 }).Count -eq 0) "excess_values=$((@($inputs.Keys | ForEach-Object { $m[$_].excess_counters }) | Select-Object -Unique) -join ',')"
    Add-Check "$bl/extra_counters_32" (@($inputs.Keys | Where-Object { $m[$_].extra_counters -ne 32 }).Count -eq 0) "extra_counters=$((@($inputs.Keys | ForEach-Object { $m[$_].extra_counters }) | Select-Object -Unique) -join ',')"
    Add-Check "$bl/all_runs_exit0" (@($allResults | Where-Object { $_.build -eq $bl -and ($_.exit_code -ne 0 -or $_.timed_out) }).Count -eq 0) "no nonzero exit/timeout across 13 inputs x 3 reps"
    Add-Check "$bl/cov_le_pc_table_entries" (@($inputs.Keys | Where-Object { $m[$_].init_cov -gt $m[$_].pcs }).Count -eq 0) "max_cov=$((@($inputs.Keys | ForEach-Object { $m[$_].init_cov }) | Measure-Object -Maximum).Maximum) <= pcs=$($m['empty'].pcs)"
}
Add-Check 'build-a/rebuild_identical_counts' ($rebuildDiffs.Count -eq 0) "build-b differs on labels=[$($rebuildDiffs -join ',')]"
Add-Check 'union/all_reps_identical' (@($unions.Values | Where-Object { -not $_.identical_reps -or $_.exit_code -ne 0 }).Count -eq 0) "union sets=$(($unions.Values | Measure-Object).Count)"
$u = $unions
Add-Check 'union/zero_bit0_adds_coverage' ($u['zero_bit0'].init_cov -gt $u['single_zero'].init_cov -and $u['zero_bit0'].init_ft -gt $u['single_zero'].init_ft) "zero($($u['single_zero'].init_cov)/$($u['single_zero'].init_ft)) + bit0 -> $($u['zero_bit0'].init_cov)/$($u['zero_bit0'].init_ft)"
Add-Check 'union/zero_bit1_adds_coverage' ($u['zero_bit1'].init_cov -gt $u['single_zero'].init_cov -and $u['zero_bit1'].init_ft -gt $u['single_zero'].init_ft) "zero + bit1 -> $($u['zero_bit1'].init_cov)/$($u['zero_bit1'].init_ft)"
Add-Check 'union/bit0_bit1_distinct' ($u['bit0_bit1'].init_cov -gt $u['single_bit0'].init_cov -and $u['bit0_bit1'].init_cov -gt $u['single_bit1'].init_cov) "bit0($($u['single_bit0'].init_cov)) + bit1($($u['single_bit1'].init_cov)) -> union $($u['bit0_bit1'].init_cov)"
Add-Check 'union/zero_both_superset' ($u['zero_both'].init_cov -gt $u['single_zero'].init_cov) "zero + bit0_bit1 -> $($u['zero_both'].init_cov) > zero($($u['single_zero'].init_cov))"
Add-Check 'union/nested_false_true_distinct' ($u['nested_false_true'].init_cov -gt $u['zero_nested_false'].init_cov -and $u['nested_false_true'].init_cov -gt $u['zero_nested_true'].init_cov -and $u['zero_nested_false'].init_cov -gt $u['single_zero'].init_cov -and $u['zero_nested_true'].init_cov -gt $u['single_zero'].init_cov) "nested_false+true union=$($u['nested_false_true'].init_cov); zero+false=$($u['zero_nested_false'].init_cov); zero+true=$($u['zero_nested_true'].init_cov); zero=$($u['single_zero'].init_cov)"
Add-Check 'union/loop_paths_distinct' ($u['loop_zero_two'].init_cov -gt $u['single_loop_zero'].init_cov -and $u['loop_zero_two'].init_cov -gt $u['single_loop_two'].init_cov -and $u['loop_two_four'].init_cov -gt $u['single_loop_two'].init_cov -and $u['loop_two_four'].init_cov -gt $u['single_loop_four'].init_cov) "loop0=$($u['single_loop_zero'].init_cov) loop2=$($u['single_loop_two'].init_cov) loop4=$($u['single_loop_four'].init_cov); union0+2=$($u['loop_zero_two'].init_cov) union2+4=$($u['loop_two_four'].init_cov)"
Add-Check 'union/pattern_gate_and_critical_byte_distinct' ($u['miss_pattern_zero'].init_cov -gt $u['single_pattern_miss'].init_cov -and $u['miss_pattern_zero'].init_cov -gt $u['single_pattern_zero'].init_cov -and $u['pattern_zero_one'].init_cov -gt $u['single_pattern_zero'].init_cov -and $u['pattern_zero_one'].init_cov -gt $u['single_pattern_one'].init_cov) "miss=$($u['single_pattern_miss'].init_cov) pzero=$($u['single_pattern_zero'].init_cov) pone=$($u['single_pattern_one'].init_cov); union miss+zero=$($u['miss_pattern_zero'].init_cov) union zero+one=$($u['pattern_zero_one'].init_cov)"
Add-Check 'union/duplicate_zero_no_new_coverage' ($u['dup_zero'].init_cov -eq $u['single_zero'].init_cov -and $u['dup_zero'].init_ft -eq $u['single_zero'].init_ft) "dup_zero cov/ft=$($u['dup_zero'].init_cov)/$($u['dup_zero'].init_ft) == zero $($u['single_zero'].init_cov)/$($u['single_zero'].init_ft)"

# libFuzzer -merge=1 behavioral distinctness checks (copies only, no-space launcher copy for Windows child spawning)
$tmpExe = 'C:\Users\Rahim\AppData\Local\Temp\opencode\v24-synth-a.exe'
New-Item -ItemType Directory -Force -Path (Split-Path $tmpExe) | Out-Null
Copy-Item $exeA $tmpExe -Force
$tmpExeSha = (Get-FileHash $tmpExe -Algorithm SHA256).Hash.ToLower()
$logLines.Add('')
$logLines.Add('=== libFuzzer -merge=1 behavioral distinctness checks (copy dirs; temp no-space exe copy sha256=' + $tmpExeSha + ') ===')
$mergeTests = @(
    @{ name='bit_distinct'; labels=@('bit0','bit1'); expect=@('bit0','bit1') },
    @{ name='nested_distinct'; labels=@('nested_false','nested_true'); expect=@('nested_false','nested_true') },
    @{ name='loop_distinct'; labels=@('loop_zero','loop_two','loop_four'); expect=@('loop_zero','loop_two','loop_four') },
    @{ name='pattern_critical_byte'; labels=@('pattern_zero','pattern_one'); expect=@('pattern_zero','pattern_one') }
)
foreach ($mt in $mergeTests) {
    $mbase = Join-Path $mergeRoot $mt.name
    $inDir = 'in'; $outDir = 'out'
    $absIn = Join-Path $mbase $inDir; $absOut = Join-Path $mbase $outDir
    if (Test-Path $mbase) { Remove-Item -Recurse -Force $mbase }
    New-Item -ItemType Directory -Force -Path $absIn, $absOut | Out-Null
    $mapSha1 = @{}
    foreach ($l in $mt.labels) {
        $src = Join-Path (Join-Path $inputsRoot $l) "$l.bin"
        Copy-Item $src (Join-Path $absIn "$l.bin")
        $sha1 = (Get-FileHash (Join-Path $absIn "$l.bin") -Algorithm SHA1).Hash.ToLower()
        $mapSha1[$sha1] = $l
    }
    $mrun = Invoke-Synth -Exe $tmpExe -Arguments "-merge=1 -rss_limit_mb=2048 -seed=1 $outDir $inDir" -WorkingDir $mbase
    $keptFiles = @(Get-ChildItem $absOut -File | Sort-Object Name)
    $keptLabels = @($keptFiles | ForEach-Object { $n = $_.BaseName.ToLower(); if ($mapSha1.ContainsKey($n)) { $mapSha1[$n] } else { "UNKNOWN:$n" } })
    $missing = @($mt.expect | Where-Object { $_ -notin $keptLabels })
    $ok = ($mrun.exit_code -eq 0 -and $missing.Count -eq 0)
    Add-Check "merge/$($mt.name)" $ok "kept=[$($keptLabels -join ',')] expected_all=[$($mt.expect -join ',')] exit=$($mrun.exit_code)"
    $logLines.Add("--- merge=$($mt.name) input=[$($mt.labels -join ',')] kept=[$($keptLabels -join ',')] kept_files=$($keptFiles.Count) exit=$($mrun.exit_code) ---")
    $logLines.Add($mrun.combined.Trim())
    $logLines.Add('')
}
# Duplicate identical content must be retained once.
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
$logLines.Add("checks_total=$($checks.Count) checks_failed=$($failedChecks.Count) repro_failures=$($reproFailures.Count) rebuild_diffs=$($rebuildDiffs.Count)")
$logLines.Add('=== FINAL SYNTHETIC HARNESS RESULT: ' + $(if ($failedChecks.Count -eq 0 -and $reproFailures.Count -eq 0) { 'PASSED' } else { 'FAILED' }) + ' ===')

Set-Content -Path (Join-Path $inst 'harness-results.log') -Value $logLines -Encoding UTF8
$allResults | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $inst 'harness-results.json') -Encoding UTF8
$checks | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $inst 'harness-checks.json') -Encoding UTF8

Write-Output "checks_total=$($checks.Count) checks_failed=$($failedChecks.Count) repro_failures=$($reproFailures.Count) rebuild_diffs=$($rebuildDiffs.Count)"
foreach ($c in $checks) { "{0} {1}: {2}" -f $(if ($c.pass) {'PASS'} else {'FAIL'}), $c.check, $c.detail }
Write-Output '=== per-input build-a ==='
foreach ($label in $inputs.Keys) { $r=$summaryA[$label]; "{0,-14} cov={1,3} ft={2,3} counters={3} pcs={4} excess={5} extra={6}" -f $label,$r.init_cov,$r.init_ft,$r.counters,$r.pcs,$r.excess_counters,$r.extra_counters }