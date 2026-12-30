param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$binDir = Join-Path $v26 'fuzz-regression\build-target\x86_64-pc-windows-gnu\release'
$targets = @('pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph')
$rows = @()
$log = New-Object System.Collections.Generic.List[string]
$log.Add('=== V0.2.6 Rebuilt Target Section/Counter-PC Layout Audit ===')
$log.Add("captured=$(Get-Date -Format o)")
$log.Add("nm=$((Get-Command nm).Source)")
$log.Add('note=hardened runtime validates GNU ld 4-byte end-marker padding; Loaded lines print post-trim counters equal to PCs')
$log.Add('')
function SymAddr([string[]]$nmLines, [string]$needle) {
  foreach ($line in $nmLines) {
    if ($line -match '^([0-9a-fA-F]+)\s+\S\s+(.+)$') {
      $addr=$Matches[1]; $name=$Matches[2]
      if ($name -like "*$needle*") { return [Convert]::ToUInt64($addr,16) }
    }
  }
  return $null
}
foreach ($t in $targets) {
  $exe = Join-Path $binDir "$t.exe"
  $nm = @(& nm $exe 2>&1)
  $cStart = SymAddr $nm '__start___sancov_cntrs'
  $cStop = SymAddr $nm '__stop___sancov_cntrs'
  $pStart = SymAddr $nm '__start___sancov_pcs'
  $pStop = SymAddr $nm '__stop___sancov_pcs'
  $eStart = $null; $eStop = $null
  foreach ($line in $nm) {
    if ($line -match '^([0-9a-fA-F]+)\s+\S\s+(_ZN6fuzzer\d+__start___libfuzzer_extra_countersE)\s*$') { $eStart = [Convert]::ToUInt64($Matches[1],16) }
    if ($line -match '^([0-9a-fA-F]+)\s+\S\s+(_ZN6fuzzer\d+__stop___libfuzzer_extra_countersE)\s*$') { $eStop = [Convert]::ToUInt64($Matches[1],16) }
  }
  $rawCounters = $cStop - $cStart - 8
  $pcs = [long](($pStop - $pStart - 8) / 16)
  $excess = $rawCounters - $pcs
  $expectedPad = if ($excess -gt 0) { (4 - (($cStart + 8 + $pcs) % 4)) % 4 } else { 0 }
  $extraSpan = if ($eStart -and $eStop) { $eStop - $eStart } else { 0 }
  $extraDerived = if ($extraSpan -gt 0) { $extraSpan - 16 } else { 0 }
  $row = [pscustomobject]@{
    target=$t; exe_sha256=(Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
    counter_start=('0x{0:x}' -f $cStart); counter_stop=('0x{0:x}' -f $cStop)
    counter_span=($cStop-$cStart); raw_counters=$rawCounters; pcs=$pcs; excess=$excess
    stop_mod4=($cStop % 4); pc_end_mod4=(($cStart+8+$pcs) % 4); expected_padding=$expectedPad
    padding_proof_ok=($excess -eq 0 -or ($excess -gt 0 -and $excess -le 3 -and $excess -eq $expectedPad -and ($cStop % 4) -eq 0))
    extra_span=$extraSpan; extra_derived=$extraDerived
  }
  $rows += $row
  $log += ("{0,-15} counters {1} (PCs {2}, excess {3}) | stop%4={4} pc_end%4={5} expected_pad={6} proof_ok={7} | extra span {8} derived {9}" -f $t,$rawCounters,$pcs,$excess,$row.stop_mod4,$row.pc_end_mod4,$expectedPad,$row.padding_proof_ok,$extraSpan,$extraDerived)
}
$rows | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $v26 'fuzz-regression\target-layout-audit.json') -Encoding UTF8
$log | Set-Content (Join-Path $v26 'fuzz-regression\target-layout-audit.log') -Encoding UTF8
$log | ForEach-Object { Write-Output $_ }
