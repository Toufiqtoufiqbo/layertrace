$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here
$inputsDir = Join-Path $here 'inputs'
$perInputDir = Join-Path $here 'per-input'
New-Item -ItemType Directory -Force -Path $inputsDir, $perInputDir | Out-Null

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
    $dir = Join-Path $inputsDir $label
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $dir "$label.bin"), [byte[]]$inputs[$label])
}

# Rebuild from scratch with GCC --coverage (gcov).
Remove-Item *.gcno,*.gcda,*.gcov,reference_driver.exe,reference_logic.o,driver.o -ErrorAction SilentlyContinue
$buildLines = @()
$buildLines += "gcc: $(& gcc --version | Select-Object -First 1)"
$buildLines += "gcov: $(& gcov --version | Select-Object -First 1)"
$buildLines += "command: gcc --coverage -O0 -g -fno-inline -c reference_logic.c -o reference_logic.o"
& gcc --coverage -O0 -g -fno-inline -c reference_logic.c -o reference_logic.o 2>&1 | ForEach-Object { $buildLines += $_ }
$buildLines += "compile_logic_exit=$LASTEXITCODE"
$buildLines += "command: gcc --coverage -O0 -g -fno-inline -c driver.c -o driver.o"
& gcc --coverage -O0 -g -fno-inline -c driver.c -o driver.o 2>&1 | ForEach-Object { $buildLines += $_ }
$buildLines += "compile_driver_exit=$LASTEXITCODE"
$buildLines += "command: gcc --coverage reference_logic.o driver.o -o reference_driver.exe"
& gcc --coverage reference_logic.o driver.o -o reference_driver.exe 2>&1 | ForEach-Object { $buildLines += $_ }
$buildLines += "link_exit=$LASTEXITCODE"
$buildLines | Set-Content (Join-Path $here 'build.log') -Encoding UTF8

$results = @()
$summaryLines = @()
$summaryLines += '=== V0.2.5 Independent Reference: GCC gcov ==='
$summaryLines += "captured=$(Get-Date -Format o)"
$summaryLines += 'logic=reference_logic.c (mirrors Rust synthetic harness branch structure)'
$summaryLines += 'driver=driver.c (standalone file-input driver; no libFuzzer, no production crates)'
$summaryLines += "gcc=$(& gcc --version | Select-Object -First 1)"
$summaryLines += "gcov=$(& gcov --version | Select-Object -First 1)"
$summaryLines += 'comparison=behavioral path distinction; GCC branch/line counts are not numerically comparable to libFuzzer cov/ft'
$summaryLines += ''

foreach ($label in $inputs.Keys) {
    Get-ChildItem $here -Filter '*.gcda' -ErrorAction SilentlyContinue | Remove-Item -Force
    $driverOut = & .\reference_driver.exe (Join-Path (Join-Path $inputsDir $label) "$label.bin") 2>&1
    $driverExit = $LASTEXITCODE
    $jsonPath = Join-Path $perInputDir "$label.gcov.json"
    $errPath = Join-Path $perInputDir "$label.gcov.err"
    & gcov -j -b -c -t reference_logic.c > $jsonPath 2> $errPath
    $gcovExit = $LASTEXITCODE
    $j = Get-Content $jsonPath -Raw | ConvertFrom-Json
    $f = $j.files | Where-Object { $_.file -eq 'reference_logic.c' } | Select-Object -First 1
    $funcs = @($f.functions)
    $lines = @($f.lines)
    $lineTotal = @($lines | Where-Object { $_.line_number -gt 0 }).Count
    $lineCovered = @($lines | Where-Object { $_.line_number -gt 0 -and $_.count -gt 0 }).Count
    $branchTotal = 0; $branchExecuted = 0; $branchTaken = 0
    foreach ($ln in $lines) {
        if ($ln.branches) {
            foreach ($b in $ln.branches) {
                $branchTotal++
                if ($ln.count -gt 0) { $branchExecuted++ }
                if ($b.count -gt 0) { $branchTaken++ }
            }
        }
    }
    $fnHits = [ordered]@{}
    foreach ($fn in $funcs) { $fnHits[$fn.name] = [int]$fn.execution_count }
    $executedFns = @($funcs | Where-Object { $_.execution_count -gt 0 } | ForEach-Object { $_.name })
    $coveredLines = @($lines | Where-Object { $_.line_number -gt 0 -and $_.count -gt 0 } | ForEach-Object { $_.line_number })
    $takenBranches = @()
    foreach ($ln in $lines) {
        if ($ln.branches) {
            $bi = 0
            foreach ($b in $ln.branches) {
                if ($b.count -gt 0) { $takenBranches += ("L{0}#{1}={2}" -f $ln.line_number, $bi, $b.count) }
                $bi++
            }
        }
    }
    $rec = [pscustomobject]@{
        label = $label
        input_hex = (($inputs[$label] | ForEach-Object { $_.ToString('x2') }) -join ' ')
        input_bytes = $inputs[$label].Length
        driver_exit = $driverExit
        driver_output = ($driverOut -join "`n")
        gcov_exit = $gcovExit
        functions_total = $funcs.Count
        functions_executed = $executedFns.Count
        executed_functions = ($executedFns -join ',')
        function_execution_counts = $fnHits
        lines_total = $lineTotal
        lines_covered = $lineCovered
        branches_total = $branchTotal
        branches_executed = $branchExecuted
        branches_taken_at_least_once = $branchTaken
        covered_lines = ($coveredLines -join ',')
        taken_branches = ($takenBranches -join ',')
    }
    $results += $rec
    $summaryLines += ("{0,-14} exit={1} fns={2}/{3} lines={4}/{5} branches_exec={6}/{7} branches_taken={8}/{7} taken=[{9}]" -f $label, $driverExit, $executedFns.Count, $funcs.Count, $lineCovered, $lineTotal, $branchExecuted, $branchTotal, $branchTaken, ($takenBranches -join ','))
    $summaryLines += ("  executed_functions=" + ($executedFns -join ','))
    $summaryLines += ("  driver_output=" + (($driverOut -join ' ') -replace "`r?`n", ' | '))
}

$results | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $here 'gcc-gcov-results.json') -Encoding UTF8
$summaryLines | Set-Content (Join-Path $here 'gcc-gcov-summary.log') -Encoding UTF8
$summaryLines | ForEach-Object { Write-Output $_ }
