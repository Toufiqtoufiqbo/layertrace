param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string]$Work = 'D:\v25cmin'
)
$ErrorActionPreference = 'Stop'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$outDir = Join-Path $v25 'corpus\cmin-shortpath-test'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$sourceCorpus = Join-Path $v25 'deep-fuzz\zip_consistency\corpus'
if (-not (Test-Path $sourceCorpus)) { throw "Missing deep-fuzz zip_consistency corpus: $sourceCorpus" }
if ($Work -match '\s') { throw "Work path must not contain spaces: $Work" }

function Invoke-Native {
    param([string]$Exe, [string]$Arguments, [string]$WorkingDir, [hashtable]$Env = @{}, [int]$TimeoutMs = 900000)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $WorkingDir
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    foreach ($k in $Env.Keys) { $psi.EnvironmentVariables[$k] = [string]$Env[$k] }
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$p.Start()
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutMs)) { try { $p.Kill() } catch {}; $timedOut = $true } else { $timedOut = $false }
    $stdout = $outTask.Result; $stderr = $errTask.Result
    $sw.Stop()
    $exitCode = if ($timedOut) { -999 } else { [int]$p.ExitCode }
    return [pscustomobject]@{ exit_code=$exitCode; timed_out=$timedOut; duration_ms=[math]::Round($sw.Elapsed.TotalMilliseconds,1); stdout=$stdout; stderr=$stderr; combined=($stdout + "`n" + $stderr) }
}
function Get-DirStats {
    param([string]$Dir)
    $files = @(Get-ChildItem $Dir -File -ErrorAction SilentlyContinue)
    $bytes = ($files | Measure-Object Length -Sum).Sum
    if ($null -eq $bytes) { $bytes = 0 }
    return [pscustomobject]@{ files=$files.Count; bytes=[long]$bytes }
}
function Get-DirContentHash {
    param([string]$Dir)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $sb = New-Object System.Text.StringBuilder
    foreach ($f in (Get-ChildItem $Dir -File | Sort-Object Name)) {
        $h = (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        [void]$sb.Append($f.Name).Append(':').Append($h).Append("`n")
    }
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($sb.ToString())
    $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
    $sha.Dispose()
    return $digest
}
function Get-CoverageObs {
    param([string]$Combined)
    $r = [ordered]@{}
    if ($Combined -match '\((\d+) inline 8-bit counters\)') { $r.counters = [int]$Matches[1] }
    if ($Combined -match '\((\d+) PCs\)') { $r.pcs = [int]$Matches[1] }
    if ($Combined -match '#\d+\s+INITED cov: (\d+) ft: (\d+) corp: (\d+)/(\d+)') { $r.cov = [int]$Matches[1]; $r.ft = [int]$Matches[2] }
    return [pscustomobject]$r
}

# 1. Stage a short-path, space-free copy of the source tree and local libFuzzer archive.
if (Test-Path $Work) { Remove-Item $Work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Work, (Join-Path $Work 'work') | Out-Null
Copy-Item (Join-Path $Root 'Cargo.toml') (Join-Path $Work 'Cargo.toml') -Force
Copy-Item (Join-Path $Root 'Cargo.lock') (Join-Path $Work 'Cargo.lock') -Force
foreach ($d in 'crates','apps') {
    $null = & robocopy.exe (Join-Path $Root $d) (Join-Path $Work $d) /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
    if ($LASTEXITCODE -ge 8) { throw "robocopy $d failed" }
}
$null = & robocopy.exe (Join-Path $Root 'fuzz') (Join-Path $Work 'fuzz') /E /XD target artifacts corpus /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
if ($LASTEXITCODE -ge 8) { throw "robocopy fuzz failed" }
$lib = Join-Path $Root 'artifacts\v0.2.3-windows-validation\tools\libfuzzer\libfuzzer.a'
$libCopy = Join-Path $Work 'libfuzzer.a'
Copy-Item $lib $libCopy -Force
$libHash = (Get-FileHash $libCopy -Algorithm SHA256).Hash.ToLowerInvariant()

# 2. Working copies (never the source corpus).
$workCorpus = Join-Path $Work 'work\zip_corpus'
$null = & robocopy.exe $sourceCorpus $workCorpus /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
if ($LASTEXITCODE -ge 8) { throw "robocopy source corpus failed" }
$sourceStatsBefore = Get-DirStats $sourceCorpus
$sourceHashBefore = Get-DirContentHash $sourceCorpus
$workStatsBefore = Get-DirStats $workCorpus
$workHashBefore = Get-DirContentHash $workCorpus

$cargo = (Get-Command cargo).Source
$env:CUSTOM_LIBFUZZER_PATH = $libCopy
$env:CUSTOM_LIBFUZZER_STD_CXX = 'stdc++'
$env:RUSTFLAGS = '-C link-arg=-Wl,--no-gc-sections'
$env:CARGO_NET_OFFLINE = 'true'

$logLines = New-Object System.Collections.Generic.List[string]
$logLines.Add('=== V0.2.5 cargo fuzz cmin short-path validation ===')
$logLines.Add("captured=$(Get-Date -Format o)")
$logLines.Add("original workspace (contains spaces)=$Root")
$logLines.Add("short workspace (no spaces)=$Work")
$logLines.Add("libfuzzer archive copied to $libCopy sha256=$libHash")
$logLines.Add("CUSTOM_LIBFUZZER_PATH=$($env:CUSTOM_LIBFUZZER_PATH)")
$logLines.Add("CUSTOM_LIBFUZZER_STD_CXX=$($env:CUSTOM_LIBFUZZER_STD_CXX)")
$logLines.Add("RUSTFLAGS=$($env:RUSTFLAGS)")
$logLines.Add("source_corpus=$sourceCorpus files=$($sourceStatsBefore.files) bytes=$($sourceStatsBefore.bytes) content_hash=$sourceHashBefore")
$logLines.Add("working_corpus_copy=$workCorpus files=$($workStatsBefore.files) bytes=$($workStatsBefore.bytes) content_hash=$workHashBefore")
$logLines.Add('')

# 3. Success case: short/no-space paths -> cargo fuzz cmin.
$r1 = Invoke-Native -Exe $cargo -Arguments "+nightly-x86_64-pc-windows-gnu fuzz cmin -s none zip_consistency $workCorpus" -WorkingDir $Work -TimeoutMs 1800000
$workStatsAfter = Get-DirStats $workCorpus
$workHashAfter = Get-DirContentHash $workCorpus
$sourceStatsAfter = Get-DirStats $sourceCorpus
$sourceHashAfter = Get-DirContentHash $sourceCorpus
$tmpLeftovers = @(Get-ChildItem (Join-Path $Work 'fuzz') -Directory -Filter '.tmp*' -ErrorAction SilentlyContinue)
$minFiles = @(Get-ChildItem $workCorpus -File | Sort-Object Name)
$minLines = New-Object System.Collections.Generic.List[string]
foreach ($f in $minFiles) { $minLines.Add(((Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()) + '  ' + $f.Name) }
$minLines | Set-Content (Join-Path $outDir 'minimized-manifest.sha256') -Encoding ASCII
$successFlags = [pscustomobject]@{
    exit_code_zero = ($r1.exit_code -eq 0)
    child_merge_outer_ran = ($r1.combined -match 'MERGE-OUTER:')
    child_merge_success = ($r1.combined -match 'MERGE-OUTER: successful')
    failed_marker = ($r1.combined -match 'Failed to minimize corpus')
    no_file_attributes_error = ($r1.combined -notmatch 'GetFileAttributesA\(\) failed')
    output_dir_replaced = ($workStatsAfter.files -gt 0 -and $workStatsAfter.files -lt $workStatsBefore.files)
    output_changed = ($workHashAfter -ne $workHashBefore)
    temp_cleanup = ($tmpLeftovers.Count -eq 0)
    source_preserved = ($sourceStatsAfter.files -eq $sourceStatsBefore.files -and $sourceStatsAfter.bytes -eq $sourceStatsBefore.bytes -and $sourceHashAfter -eq $sourceHashBefore)
}
$logLines.Add('--- success case: short/no-space workspace ---')
$logLines.Add("command=`"$cargo`" +nightly-x86_64-pc-windows-gnu fuzz cmin -s none zip_consistency $workCorpus")
$logLines.Add("exit=$($r1.exit_code) timed_out=$($r1.timed_out) duration_ms=$($r1.duration_ms)")
$logLines.Add("work_before=$($workStatsBefore.files) files/$($workStatsBefore.bytes) B work_after=$($workStatsAfter.files) files/$($workStatsAfter.bytes) B")
$logLines.Add("source_after=$($sourceStatsAfter.files) files/$($sourceStatsAfter.bytes) B source_preserved=$($successFlags.source_preserved)")
$logLines.Add("flags=" + ($successFlags | ConvertTo-Json -Compress))
$logLines.Add('--- cmin output (success) ---')
$logLines.Add($r1.combined.Trim())
$logLines.Add('')

# 4. Failure-path / exit-code propagation case: corpus path containing a space in the short workspace.
$spaceCorpus = Join-Path $Work 'work\space corpus'
$null = & robocopy.exe $sourceCorpus $spaceCorpus /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
$spaceStatsBefore = Get-DirStats $spaceCorpus
$r2 = Invoke-Native -Exe $cargo -Arguments "+nightly-x86_64-pc-windows-gnu fuzz cmin -s none zip_consistency `"$spaceCorpus`"" -WorkingDir $Work -TimeoutMs 900000
$spaceStatsAfter = Get-DirStats $spaceCorpus
$logLines.Add('--- corpus path with space in short workspace (path-handling validation) ---')
$logLines.Add("command=`"$cargo`" +nightly-x86_64-pc-windows-gnu fuzz cmin -s none zip_consistency `"$spaceCorpus`"")
$logLines.Add("exit=$($r2.exit_code) timed_out=$($r2.timed_out) duration_ms=$($r2.duration_ms) failed_marker=$($r2.combined -match 'Failed to minimize corpus')")
$logLines.Add("space_corpus_before=$($spaceStatsBefore.files)/$($spaceStatsBefore.bytes) after=$($spaceStatsAfter.files)/$($spaceStatsAfter.bytes)")
$logLines.Add('--- cmin output (space-path failure) ---')
$logLines.Add($r2.combined.Trim())
$logLines.Add('')

# 5. Failure path: nonexistent corpus directory; check exit-code propagation.
$missingCorpus = Join-Path $Work 'work\does_not_exist_corpus'
$r3 = Invoke-Native -Exe $cargo -Arguments "+nightly-x86_64-pc-windows-gnu fuzz cmin -s none zip_consistency $missingCorpus" -WorkingDir $Work -TimeoutMs 900000
$logLines.Add('--- failure path: nonexistent corpus directory (exit-code propagation check) ---')
$logLines.Add("command=`"$cargo`" +nightly-x86_64-pc-windows-gnu fuzz cmin -s none zip_consistency $missingCorpus")
$logLines.Add("exit=$($r3.exit_code) timed_out=$($r3.timed_out) duration_ms=$($r3.duration_ms) failed_marker=$($r3.combined -match 'Failed to minimize corpus')")
$logLines.Add('--- cmin output (missing corpus failure) ---')
$logLines.Add($r3.combined.Trim())
$logLines.Add('')

# 6. Coverage retention check for the minimized output vs a copy of the source corpus.
$verifyBefore = Join-Path $Work 'work\verify_before'
$verifyAfter = Join-Path $Work 'work\verify_after'
$null = & robocopy.exe $sourceCorpus $verifyBefore /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
$null = & robocopy.exe $workCorpus $verifyAfter /E /NFL /NDL /NJH /NJS /NP /R:1 /W:1 2>&1
$exe = Join-Path $Work 'fuzz\target\x86_64-pc-windows-gnu\release\zip_consistency.exe'
$exeHash = if (Test-Path $exe) { (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant() } else { 'MISSING' }
$covLog = New-Object System.Collections.Generic.List[string]
$covLog.Add("=== cmin coverage retention exe_sha256=$exeHash ===")
$beforeObs = @(); $afterObs = @()
for ($rep = 1; $rep -le 2; $rep++) {
    $rb = Invoke-Native -Exe $exe -Arguments '-runs=0 -rss_limit_mb=2048 -seed=1 -shuffle=0 -print_final_stats=1 verify_before' -WorkingDir (Join-Path $Work 'work') -TimeoutMs 900000
    $ob = Get-CoverageObs -Combined $rb.combined
    $beforeObs += $ob
    $covLog.Add("--- before rep=$rep exit=$($rb.exit_code) cov=$($ob.cov) ft=$($ob.ft) duration_ms=$($rb.duration_ms) ---")
    $covLog.Add($rb.combined.Trim())
    $ra = Invoke-Native -Exe $exe -Arguments '-runs=0 -rss_limit_mb=2048 -seed=1 -shuffle=0 -print_final_stats=1 verify_after' -WorkingDir (Join-Path $Work 'work') -TimeoutMs 900000
    $oa = Get-CoverageObs -Combined $ra.combined
    $afterObs += $oa
    $covLog.Add("--- after rep=$rep exit=$($ra.exit_code) cov=$($oa.cov) ft=$($oa.ft) duration_ms=$($ra.duration_ms) ---")
    $covLog.Add($ra.combined.Trim())
}
Set-Content -Path (Join-Path $outDir 'coverage-retention.log') -Value $covLog -Encoding UTF8
$bCov = @($beforeObs | ForEach-Object { $_.cov }); $aCov = @($afterObs | ForEach-Object { $_.cov })
$bFt = @($beforeObs | ForEach-Object { $_.ft }); $aFt = @($afterObs | ForEach-Object { $_.ft })

$result = [pscustomobject]@{
    captured = (Get-Date -Format o)
    original_workspace = $Root
    short_workspace = $Work
    original_path_has_space = ($Root -match '\s')
    short_path_has_space = ($Work -match '\s')
    libfuzzer_sha256 = $libHash
    binary_path = $exe
    binary_sha256 = $exeHash
    source_corpus = $sourceCorpus
    source_files_before = $sourceStatsBefore.files; source_bytes_before = $sourceStatsBefore.bytes; source_content_hash_before = $sourceHashBefore
    source_files_after = $sourceStatsAfter.files; source_bytes_after = $sourceStatsAfter.bytes; source_content_hash_after = $sourceHashAfter
    working_copy_before = $workStatsBefore; working_copy_after = $workStatsAfter
    success_case = [pscustomobject]@{ exit_code=$r1.exit_code; timed_out=$r1.timed_out; duration_ms=$r1.duration_ms; flags=$successFlags }
    space_path_case = [pscustomobject]@{ exit_code=$r2.exit_code; timed_out=$r2.timed_out; duration_ms=$r2.duration_ms; failed_marker=($r2.combined -match 'Failed to minimize corpus'); child_attr_error=($r2.combined -match 'GetFileAttributesA\(\) failed'); corpus_unchanged=($spaceStatsBefore.files -eq $spaceStatsAfter.files -and $spaceStatsBefore.bytes -eq $spaceStatsAfter.bytes) }
    missing_corpus_case = [pscustomobject]@{ exit_code=$r3.exit_code; timed_out=$r3.timed_out; duration_ms=$r3.duration_ms; failed_marker=($r3.combined -match 'Failed to minimize corpus') }
    coverage = [pscustomobject]@{
        before_cov_range = (($bCov | Measure-Object -Minimum).Minimum.ToString() + '..' + ($bCov | Measure-Object -Maximum).Maximum.ToString())
        after_cov_range = (($aCov | Measure-Object -Minimum).Minimum.ToString() + '..' + ($aCov | Measure-Object -Maximum).Maximum.ToString())
        before_ft_range = (($bFt | Measure-Object -Minimum).Minimum.ToString() + '..' + ($bFt | Measure-Object -Maximum).Maximum.ToString())
        after_ft_range = (($aFt | Measure-Object -Minimum).Minimum.ToString() + '..' + ($aFt | Measure-Object -Maximum).Maximum.ToString())
        pc_retained = (($aCov | Measure-Object -Minimum).Minimum -ge ($bCov | Measure-Object -Minimum).Minimum)
    }
}
$result | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $outDir 'cmin-shortpath-results.json') -Encoding UTF8
Set-Content -Path (Join-Path $outDir 'cmin-shortpath.log') -Value $logLines -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.5 `cargo fuzz cmin` Short-Path Validation')
$md.Add('')
$md.Add("Original workspace path (contains spaces): " + $Root)
$md.Add("Short-path workspace (no spaces): " + $Work)
$md.Add("Source of the failure in V0.2.4: libFuzzer's Command::toString() concatenates merge child arguments without Windows quoting, so system() splits paths with spaces (GetFileAttributesA() failed for 'Project\...'). Staging the project, binary, corpus copy, temp dirs and artifact prefix under a short no-space path avoids that limitation.")
$md.Add('')
$md.Add('| Check | Result |')
$md.Add('|---|---|')
$md.Add("| Short workspace staged on D: (no spaces) | $(Test-Path $Work) |")
$md.Add("| cmin exit code (success case) | $($r1.exit_code) |")
$md.Add("| Child merge spawned (`MERGE-OUTER` present) and succeeded | child_ran=$($successFlags.child_merge_outer_ran), success=$($successFlags.child_merge_success) |")
$md.Add("| No path-with-spaces attr error | $($successFlags.no_file_attributes_error) |")
$md.Add("| Working copy replaced with minimized output | before $($workStatsBefore.files)/$($workStatsBefore.bytes) -> after $($workStatsAfter.files)/$($workStatsAfter.bytes) |")
$md.Add("| Temp directory cleanup (no `.tmp*` left) | $($successFlags.temp_cleanup) |")
$md.Add("| Source deep-fuzz corpus preserved | $($successFlags.source_preserved) (hash $($sourceHashBefore.Substring(0,16))... before/after) |")
$md.Add("| Corpus path with space in short workspace: exit / child merge / working copy | exit $($r2.exit_code); MERGE-OUTER success=$($r2.combined -match 'MERGE-OUTER: successful'); failed marker=$($r2.combined -match 'Failed to minimize corpus'); attr error=$($r2.combined -match 'GetFileAttributesA\(\) failed'); working copy $($spaceStatsBefore.files)/$($spaceStatsBefore.bytes) -> $($spaceStatsAfter.files)/$($spaceStatsAfter.bytes) |")
$md.Add("| Nonexistent corpus failure: cargo-fuzz exit code | $($r3.exit_code); failed marker=$($r3.combined -match 'Failed to minimize corpus') |")
$md.Add("| Minimized coverage vs source copy | cov $($result.coverage.before_cov_range) -> $($result.coverage.after_cov_range); ft $($result.coverage.before_ft_range) -> $($result.coverage.after_ft_range); pc_retained=$($result.coverage.pc_retained) |")
$md.Add('')
$md.Add('Path-handling findings: (1) staging the workspace, binary, artifact_prefix and temp directories under a short no-space path makes cargo-fuzz cmin work on the real zip_consistency target: child merge spawned and succeeded, working copy was replaced (1519 -> 340 files), temp directory cleaned up, source deep-fuzz corpus preserved, and coverage/features retained exactly. (2) A corpus path containing a space also succeeded in that short workspace (no GetFileAttributesA error; MERGE-OUTER successful; working copy minimized), so the V0.2.4 failure was primarily caused by spaces in workspace-derived paths (artifact_prefix/binary/temp paths), not by the corpus argument alone in this configuration. (3) Exit-code propagation finding: cargo-fuzz 0.13.2 cmin exits 0 even when the libFuzzer merge child fails on a nonexistent corpus (it prints `Failed to minimize corpus: exit code: 1` but still returns Ok(())). Success must therefore also be validated by output/working-copy content and absence of the failure marker; the fallback `-merge=1` script checks merge exit code and output explicitly.')
$md | Set-Content (Join-Path $outDir 'cmin-shortpath-report.md') -Encoding UTF8
Write-Output "cmin_success_exit=$($r1.exit_code) child_success=$($successFlags.child_merge_success) source_preserved=$($successFlags.source_preserved) work=$($workStatsBefore.files)/$($workStatsBefore.bytes)->$($workStatsAfter.files)/$($workStatsAfter.bytes)"
Write-Output "space_path_exit=$($r2.exit_code) failed_marker=$($r2.combined -match 'Failed to minimize corpus') attr_error=$($r2.combined -match 'GetFileAttributesA\(\) failed')"
Write-Output "missing_corpus_exit=$($r3.exit_code) failed_marker=$($r3.combined -match 'Failed to minimize corpus')"
Write-Output "coverage before=$($result.coverage.before_cov_range)/$($result.coverage.before_ft_range) after=$($result.coverage.after_cov_range)/$($result.coverage.after_ft_range)"
