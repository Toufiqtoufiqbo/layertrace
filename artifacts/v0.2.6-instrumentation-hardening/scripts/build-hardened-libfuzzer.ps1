param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Continue'
$v26 = Join-Path $Root 'artifacts\v0.2.6-instrumentation-hardening'
$libdir = Join-Path $v26 'candidate-patches\libfuzzer'
$log = Join-Path $v26 'logs\hardened-libfuzzer-build.log'
Set-Location $libdir
$flags = @('-O2','-ffunction-sections','-fdata-sections','-g','-gdwarf-2','-fno-omit-frame-pointer','-m64','-std=c++17','-w','-D__pragma(x)=','-D__builtin_function_start(fn)=((void*)0)')
$sources = @(
  'FuzzerCrossOver.cpp','FuzzerDataFlowTrace.cpp','FuzzerDriver.cpp',
  'FuzzerExtFunctionsDlsym.cpp','FuzzerExtFunctionsWeak.cpp',
  'FuzzerExtraCounters.cpp','FuzzerExtraCountersDarwin.cpp',
  'FuzzerExtraCountersWindows.cpp','FuzzerFork.cpp','FuzzerInterceptors.cpp',
  'FuzzerIO.cpp','FuzzerIOPosix.cpp','FuzzerIOWindows.cpp','FuzzerLoop.cpp',
  'FuzzerMain.cpp','FuzzerMerge.cpp','FuzzerMutate.cpp','FuzzerSHA1.cpp',
  'FuzzerTracePC.cpp','FuzzerUtil.cpp','FuzzerUtilDarwin.cpp',
  'FuzzerUtilFuchsia.cpp','FuzzerUtilLinux.cpp','FuzzerUtilPosix.cpp',
  'FuzzerUtilWindows.cpp'
)
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("=== V0.2.6 hardened libFuzzer archive build ===")
$lines.Add("captured=$(Get-Date -Format o)")
$lines.Add("libdir=$libdir")
$lines.Add("flags=$($flags -join ' ')")
$lines.Add("note=FuzzerExtFunctionsWindows.o and sancov_markers.o reused from V0.2.3 archive (no FuzzerTracePC/FuzzerDefs layout dependency; ExtFunctionsWindows source does not compile under MinGW g++ in V0.2.3)")
$fail = 0
foreach ($src in $sources) {
    $obj = [System.IO.Path]::ChangeExtension($src, '.o')
    $out = & g++ @flags -I . -c $src -o $obj 2>&1 | Out-String
    $rc = $LASTEXITCODE
    if ($rc -eq 0) { $lines.Add("OK $src") }
    else { $fail++; $lines.Add("FAILED $src exit=$rc"); $lines.Add($out) }
}
$objs = @()
foreach ($src in $sources) { $objs += [System.IO.Path]::ChangeExtension($src, '.o') }
$objs += 'FuzzerExtFunctionsWindows.o'
$objs += 'sancov_markers.o'
# Ensure ExtFunctionsWindows.o exists in staging; restore from original archive if needed.
if (-not (Test-Path 'FuzzerExtFunctionsWindows.o')) {
    Copy-Item (Join-Path $Root 'artifacts\v0.2.3-windows-validation\tools\libfuzzer\FuzzerExtFunctionsWindows.o') 'FuzzerExtFunctionsWindows.o' -Force
    $lines.Add('COPIED FuzzerExtFunctionsWindows.o from original tools')
}
if (-not (Test-Path 'sancov_markers.o')) {
    Copy-Item (Join-Path $Root 'artifacts\v0.2.3-windows-validation\tools\libfuzzer\sancov_markers.o') 'sancov_markers.o' -Force
    $lines.Add('COPIED sancov_markers.o from original tools')
}
$archive = Join-Path $libdir 'libfuzzer-hardened.a'
if (Test-Path $archive) { Remove-Item $archive -Force }
$arOut = & ar rcs $archive @objs 2>&1 | Out-String
$arRc = $LASTEXITCODE
$lines.Add("ar_exit=$arRc objs=$($objs.Count)")
if ($arOut.Trim()) { $lines.Add($arOut) }
if (Test-Path $archive) {
    $h = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    $lines.Add("archive=$archive sha256=$h bytes=$((Get-Item $archive).Length)")
    $lines.Add('--- archive members ---')
    $members = & ar t $archive
    $lines.Add($members -join "`n")
}
$lines | Set-Content $log -Encoding UTF8
$lines | ForEach-Object { Write-Output $_ }
if ($fail -ne 0 -or $arRc -ne 0) { exit 1 }
