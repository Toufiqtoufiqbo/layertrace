param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Continue'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$ms = Join-Path $v26 'memory-safety'
$varDir = Join-Path $ms 'variants'
New-Item -ItemType Directory -Force -Path $varDir | Out-Null
$libdir = Join-Path $v26 'candidate-patches\libfuzzer'
$driver = Join-Path $ms 'extra_counters_linked_driver.cpp'
$logLines = New-Object System.Collections.Generic.List[string]
$logLines.Add('=== V0.2.6 linked extra-counters boundary/sentinel tests ===')
$logLines.Add("captured=$(Get-Date -Format o)")

# Generate test-only runtime variants (copies of the candidate source with marker changes).
$candSrc = Get-Content (Join-Path $v26 'candidate-patches\extra-counters\FuzzerExtraCountersWindows.cpp') -Raw
# Reversed: swap the section names on marker definitions.
$revSrc = $candSrc.Replace('section(".data$__libfuzzer_extra_countaaa")', 'section("__V26_TMP_AAA__")').Replace('section(".data$__libfuzzer_extra_countzzz")', 'section(".data$__libfuzzer_extra_countaaa")').Replace('section("__V26_TMP_AAA__")', 'section(".data$__libfuzzer_extra_countzzz")')
Set-Content (Join-Path $varDir 'FuzzerExtraCountersWindows.reversed.cpp') $revSrc -Encoding ASCII
# Missing start marker: remove the start marker definition block.
$noStart = $candSrc.Replace('ATTRIBUTE_ALIGNED(16)', '// REMOVED_START_MARKER_BEGIN' + "`n" + 'ATTRIBUTE_ALIGNED(16)').Replace('uint8_t __start___libfuzzer_extra_counters[16] = {0};', '// start marker definition removed for negative link test')
Set-Content (Join-Path $varDir 'FuzzerExtraCountersWindows.missing_start.cpp') $noStart -Encoding ASCII
$noEnd = $candSrc.Replace('ATTRIBUTE_ALIGNED(1)', '// REMOVED_END_MARKER_BEGIN' + "`n" + 'ATTRIBUTE_ALIGNED(1)').Replace('uint8_t __stop___libfuzzer_extra_counters = 0;', '// stop marker definition removed for negative link test')
Set-Content (Join-Path $varDir 'FuzzerExtraCountersWindows.missing_end.cpp') $noEnd -Encoding ASCII

$flags = @('-std=c++17','-O1','-g','-I', $libdir)
$results = @()

# Compile reversed runtime object.
& g++ -std=c++17 -O2 -g -w -I $libdir -c (Join-Path $varDir 'FuzzerExtraCountersWindows.reversed.cpp') -o (Join-Path $varDir 'FuzzerExtraCountersWindows.reversed.o') 2>&1 | Out-File (Join-Path $varDir 'build-reversed.log') -Encoding UTF8
$revCompile = $LASTEXITCODE
$normalObj = Join-Path $libdir 'FuzzerExtraCountersWindows.o'

$variants = @(
  @{ n=0;  name='zero_counters' },
  @{ n=1;  name='one_counter_desc' },
  @{ n=2;  name='one_counter_no_desc_unproven' },
  @{ n=3;  name='normal_32' },
  @{ n=4;  name='region_32k' },
  @{ n=5;  name='region_64k' },
  @{ n=6;  name='region_64k_plus1_over_limit' },
  @{ n=7;  name='unaligned_region_desc' },
  @{ n=8;  name='multiple_regions_padded' },
  @{ n=9;  name='reversed_marker_order' },
  @{ n=10; name='descriptor_out_of_bounds' },
  @{ n=11; name='descriptor_overlap' }
)
foreach ($v in $variants) {
  $exe = Join-Path $varDir ("extra_v{0}_{1}.exe" -f $v.n, $v.name)
  $obj = if ($v.n -eq 9) { Join-Path $varDir 'FuzzerExtraCountersWindows.reversed.o' } else { $normalObj }
  $linkOut = & g++ @flags "-DV26_VARIANT=$($v.n)" $driver $obj -o $exe 2>&1 | Out-String
  $linkRc = $LASTEXITCODE
  if ($linkRc -ne 0) {
    $logLines.Add("LINK_FAILED variant=$($v.n) name=$($v.name) exit=$linkRc")
    $logLines.Add($linkOut)
    $results += [pscustomobject]@{ variant=$v.n; name=$v.name; link_exit=$linkRc; run_exit=$null; result_lines=@() }
    continue
  }
  $runOut = & $exe 2>&1 | Out-String
  $runRc = $LASTEXITCODE
  $logLines.Add("--- variant=$($v.n) name=$($v.name) link_exit=0 run_exit=$runRc ---")
  $logLines.Add($runOut.Trim())
  $resultLine = (($runOut -split "`r?`n") | Where-Object { $_ -match '^RESULT \|' } | Select-Object -First 1)
  $passCount = (($runOut -split "`r?`n") | Where-Object { $_ -match '^PASS \|' }).Count
  $failCount = (($runOut -split "`r?`n") | Where-Object { $_ -match '^FAIL \|' }).Count
  $results += [pscustomobject]@{ variant=$v.n; name=$v.name; link_exit=$linkRc; run_exit=$runRc; pass_checks=$passCount; fail_checks=$failCount; result_line=$resultLine }
}

# Missing marker link-failure variants (safe link rejection).
$missing = @(
  @{ name='missing_start_marker'; src=(Join-Path $varDir 'FuzzerExtraCountersWindows.missing_start.cpp'); log=(Join-Path $varDir 'link-missing-start.log') },
  @{ name='missing_end_marker'; src=(Join-Path $varDir 'FuzzerExtraCountersWindows.missing_end.cpp'); log=(Join-Path $varDir 'link-missing-end.log') }
)
foreach ($m in $missing) {
  $exe = Join-Path $varDir ("extra_" + $m.name + ".exe")
  $out = & g++ @flags '-DV26_VARIANT=0' $driver $m.src -o $exe 2>&1 | Out-String
  $rc = $LASTEXITCODE
  Set-Content $m.log ("link_exit=$rc`n" + $out) -Encoding UTF8
  $undef = (($out -split "`r?`n") | Where-Object { $_ -match 'undefined reference' } | Select-Object -First 4) -join ' | '
  $logLines.Add("--- $($m.name) link_exit=$rc exe_exists=$(Test-Path $exe) ---")
  $logLines.Add($undef)
  $results += [pscustomobject]@{ variant='link'; name=$m.name; link_exit=$rc; exe_exists=(Test-Path $exe); undefined_reference=$undef }
}

$logLines | Set-Content (Join-Path $ms 'extra-counters-linked-tests.log') -Encoding UTF8
$results | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $ms 'extra-counters-linked-results.json') -Encoding UTF8
$results | Format-Table variant,name,link_exit,run_exit,pass_checks,fail_checks,exe_exists -AutoSize
