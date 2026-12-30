$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = (Resolve-Path (Join-Path $here '..\..\..\..')).Path
Set-Location $root
$targets = @('pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph')
$rows = @()
$log = @()
$log += '=== V0.2.5 Section/Marker Layout Audit ==='
$log += "captured=$(Get-Date -Format o)"
$log += "nm=$((Get-Command nm).Source)"
$log += "objdump=$((Get-Command objdump).Source)"
$log += ''

function Get-SymAddr([string[]]$nmLines, [string]$needle, [string]$kind) {
    foreach ($line in $nmLines) {
        if ($line -match '^([0-9a-fA-F]+)\s+\S\s+(.+)$') {
            $addr = $Matches[1]; $name = $Matches[2]
            if ($name -like "*$needle*" -and $name -like "*$kind*") { return [Convert]::ToUInt64($addr, 16) }
        }
    }
    return $null
}

foreach ($t in $targets) {
    $exe = "fuzz\target\x86_64-pc-windows-gnu\release\$t.exe"
    $nm = @(& nm $exe 2>&1)
    $cStart = Get-SymAddr $nm '__start___sancov_cntrs' ''
    $cStop  = Get-SymAddr $nm '__stop___sancov_cntrs' ''
    $pStart = Get-SymAddr $nm '__start___sancov_pcs' ''
    $pStop  = Get-SymAddr $nm '__stop___sancov_pcs' ''
    $eStart = Get-SymAddr $nm '__start___libfuzzer_extra_counters' ''
    $eStop  = Get-SymAddr $nm '__stop___libfuzzer_extra_counters' ''
    $s = Get-Content "artifacts\v0.2.4-fuzzing-integrity\fuzz\$t\summary.json" -Raw | ConvertFrom-Json
    # Start markers are 8 bytes (counters/PCs) and 16 bytes (extra counters).
    $counterSpan = $cStop - $cStart
    $countersDerived = $counterSpan - 8
    $pcSpan = $pStop - $pStart
    $pcsDerived = ($pcSpan - 8) / 16
    $extraSpan = $eStop - $eStart
    $extraDerived = $extraSpan - 16
    $excess = $countersDerived - $pcsDerived
    $rows += [pscustomobject]@{
        target = $t
        binary = $exe
        sha256 = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
        counter_start = ('0x{0:x}' -f $cStart)
        counter_stop = ('0x{0:x}' -f $cStop)
        counter_span = $counterSpan
        counters_derived = $countersDerived
        runtime_counters = [long]$s.inline_8bit_counters
        pc_start = ('0x{0:x}' -f $pStart)
        pc_stop = ('0x{0:x}' -f $pStop)
        pc_span = $pcSpan
        pcs_derived = [long]$pcsDerived
        runtime_pcs = [long]$s.pc_table_pcs
        excess = $excess
        extra_start = ('0x{0:x}' -f $eStart)
        extra_stop = ('0x{0:x}' -f $eStop)
        extra_span = $extraSpan
        extra_derived = $extraDerived
        runtime_extra = 0
        extra_start_mod16 = ($eStart % 16)
        extra_begin_mod16 = (($eStart + 16) % 16)
        stop_mod16 = ($cStop % 16)
        stop_mod4 = ($cStop % 4)
    }
    $log += ("{0,-15} counters {1} (derived {2}, runtime {3}) | pcs {4} (derived {5}, runtime {6}) | excess {7} | extra span {8} derived {9} | extra_start%16={10} stop%4={11}" -f $t,$counterSpan,$countersDerived,$s.inline_8bit_counters,$pcSpan,$pcsDerived,$s.pc_table_pcs,$excess,$extraSpan,$extraDerived,$rows[-1].extra_start_mod16,$rows[-1].stop_mod4)
    if ($countersDerived -ne [long]$s.inline_8bit_counters) { $log += "MISMATCH $t counters derived vs runtime" }
    if ($pcsDerived -ne [long]$s.pc_table_pcs) { $log += "MISMATCH $t pcs derived vs runtime" }
}

# Synthetic harness layout from its executable.
$synthExe = 'artifacts\v0.2.5-coverage-verification\independent-reference\harness\fuzz\target\x86_64-pc-windows-gnu\release\synth.exe'
$nm = @(& nm $synthExe 2>&1)
$cStart = Get-SymAddr $nm '__start___sancov_cntrs' ''; $cStop = Get-SymAddr $nm '__stop___sancov_cntrs' ''
$pStart = Get-SymAddr $nm '__start___sancov_pcs' ''; $pStop = Get-SymAddr $nm '__stop___sancov_pcs' ''
$eStart = Get-SymAddr $nm '__start___libfuzzer_extra_counters' ''; $eStop = Get-SymAddr $nm '__stop___libfuzzer_extra_counters' ''
$synth = [pscustomobject]@{
    target = 'synth'
    binary = $synthExe
    sha256 = (Get-FileHash $synthExe -Algorithm SHA256).Hash.ToLower()
    counter_start = ('0x{0:x}' -f $cStart); counter_stop = ('0x{0:x}' -f $cStop)
    counter_span = $cStop - $cStart; counters_derived = ($cStop - $cStart - 8); runtime_counters = 544
    pc_start = ('0x{0:x}' -f $pStart); pc_stop = ('0x{0:x}' -f $pStop)
    pc_span = $pStop - $pStart; pcs_derived = [long](($pStop - $pStart - 8) / 16); runtime_pcs = 542
    excess = (($cStop - $cStart - 8) - (($pStop - $pStart - 8) / 16))
    extra_start = ('0x{0:x}' -f $eStart); extra_stop = ('0x{0:x}' -f $eStop)
    extra_span = $eStop - $eStart; extra_derived = ($eStop - $eStart - 16); runtime_extra = 32
    extra_start_mod16 = ($eStart % 16); extra_begin_mod16 = (($eStart + 16) % 16)
    stop_mod16 = ($cStop % 16); stop_mod4 = ($cStop % 4)
}
$log += ("{0,-15} counters {1} (derived {2}, runtime {3}) | pcs {4} (derived {5}, runtime {6}) | excess {7} | extra span {8} derived {9} | extra_start%16={10} extra_begin%16={11}" -f 'synth',$synth.counter_span,$synth.counters_derived,$synth.runtime_counters,$synth.pc_span,$synth.pcs_derived,$synth.runtime_pcs,$synth.excess,$synth.extra_span,$synth.extra_derived,$synth.extra_start_mod16,$synth.extra_begin_mod16)

$result = [pscustomobject]@{ captured = (Get-Date -Format o); production = $rows; synthetic = $synth }
$result | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $here 'section-layout.json') -Encoding UTF8
$log | Set-Content (Join-Path $here 'section-layout.log') -Encoding UTF8
$log | ForEach-Object { Write-Output $_ }
