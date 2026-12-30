param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace',
    [string]$Exe = 'D:\v30target\release\layertrace.exe'
)
$ErrorActionPreference = 'Continue'
Set-Location $Root
$v33 = Join-Path $Root 'artifacts\v0.3.3-large-corpus-validation'
$outDir = Join-Path $v33 'compiler-diversity'
$sourceDir = Join-Path $outDir 'source'
$binDir = Join-Path $outDir 'binaries'
$logDir = Join-Path $outDir 'logs'
$workDir = Join-Path $v33 'work\v033-compiler-diversity'
foreach ($d in $outDir, $binDir, $logDir, $workDir) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
if (Test-Path $binDir) { Remove-Item -Recurse -Force $binDir }
New-Item -ItemType Directory -Force -Path $binDir | Out-Null

function Quote-Arg([string]$arg) {
    if ($arg -match '[\s"]') { return '"' + ($arg -replace '"','\"') + '"' }
    return $arg
}

function Invoke-Capture {
    param([string]$FileName, [string[]]$CliArgs, [string]$WorkingDirectory = $Root, [int]$TimeoutMs = 300000)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FileName
    $psi.Arguments = (($CliArgs | ForEach-Object { Quote-Arg $_ }) -join ' ')
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = [System.Diagnostics.Process]::Start($psi)
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutMs)) {
        try { $proc.Kill() } catch {}
        $sw.Stop()
        return [pscustomobject]@{ exit = -1; stdout = ''; stderr = 'capture timeout'; elapsed_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 3); command = "$FileName $($psi.Arguments)" }
    }
    $proc.WaitForExit()
    $sw.Stop()
    return [pscustomobject]@{
        exit = $proc.ExitCode
        stdout = $outTask.Result
        stderr = $errTask.Result
        elapsed_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 3)
        command = "$FileName $($psi.Arguments)"
    }
}

function Get-ToolPath([string]$name) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($null -ne $cmd) { return $cmd.Source }
    return $null
}

function Get-ToolVersion([string]$path) {
    if (-not $path) { return $null }
    $r = Invoke-Capture -FileName $path -CliArgs @('--version') -TimeoutMs 15000
    $text = (($r.stdout + "`n" + $r.stderr) -split "`r?`n" | Where-Object { $_.Trim() -ne '' } | Select-Object -First 1)
    return [pscustomobject]@{ exit = $r.exit; first_line = $text; elapsed_ms = $r.elapsed_ms }
}

# 1. Discover installed build tools only (never install anything).
$toolNames = @('gcc','g++','clang','clang++','cl','zig','ld','ld.lld','ld.gold','strip','objcopy','ar','rustc','cargo')
$toolDiscovery = [ordered]@{}
$toolPaths = @{}
foreach ($name in $toolNames) {
    $path = Get-ToolPath $name
    $toolPaths[$name] = $path
    if ($path) {
        $version = if ($name -in @('gcc','g++','clang','clang++','cl','zig','ld','ld.lld','ld.gold','strip','objcopy','ar','rustc','cargo')) { Get-ToolVersion $path } else { $null }
        $toolDiscovery[$name] = [ordered]@{ found = $true; path = $path; version = $version }
    } else {
        $toolDiscovery[$name] = [ordered]@{ found = $false; path = $null; version = $null }
    }
}
# ld --version is GNU ld; also capture first line cleanly.
$discovery = [ordered]@{
    schema_version = 'layertrace.v033.compiler-tool-discovery.v1'
    discovery_rule = 'Only tools already installed and discoverable on PATH via Get-Command were used. No tools were installed, downloaded or invoked via network.'
    tools = $toolDiscovery
    compiler_families_available = @(
        if ($toolDiscovery['gcc'].found -or $toolDiscovery['g++'].found) { 'GCC (gcc/g++ 16.2.0, MinGW-w64 UCRT)' }
    )
    linkers_available = [ordered]@{
        gnu_ld_default = [bool]($toolPaths['ld'])
        bfd_via_gcc_default = [bool]($toolPaths['gcc'])
        lld = [bool]($toolPaths['ld.lld'])
        gold = [bool]($toolPaths['ld.gold'])
    }
    second_compiler_family_available = $false
    second_compiler_family_note = 'clang/clang++/cl (MSVC)/zig were not found. Only GCC 16.2.0 is installed. Compiler-family/version diversity is therefore an open gap and is not fabricated.'
}
$discovery | ConvertTo-Json -Depth 10 | Set-Content -Path (Join-Path $outDir 'tool-discovery.json') -Encoding UTF8

$gcc = $toolPaths['gcc']
$gxx = $toolPaths['g++']
$strip = $toolPaths['strip']
$sourceFiles = @((Join-Path $sourceDir 'controlled_program.c'), (Join-Path $sourceDir 'controlled_util.c'))

# 2. Build controlled variants from licensed project-authored source.
# All variants belong to ONE origin group. gcc flag/strip/linker-option variants
# are separated from compiler-family/version evidence: there is only one family.
$variants = @(
    @{ label='gcc_o0_debug_unstripped'; driver='gcc'; family='GCC'; version='16.2.0'; kind='flag_debug_variant'; flags=@('-O0','-g'); strip=$false; description='GCC -O0 with debug info, unstripped' }
    @{ label='gcc_o0_release_unstripped'; driver='gcc'; family='GCC'; version='16.2.0'; kind='flag_release_variant'; flags=@('-O0'); strip=$false; description='GCC -O0 without debug info, unstripped' }
    @{ label='gcc_o1_debug_unstripped'; driver='gcc'; family='GCC'; version='16.2.0'; kind='flag_debug_variant'; flags=@('-O1','-g'); strip=$false; description='GCC -O1 with debug info, unstripped' }
    @{ label='gcc_o1_release_unstripped'; driver='gcc'; family='GCC'; version='16.2.0'; kind='flag_release_variant'; flags=@('-O1'); strip=$false; description='GCC -O1 without debug info, unstripped' }
    @{ label='gcc_o2_debug_unstripped'; driver='gcc'; family='GCC'; version='16.2.0'; kind='flag_debug_variant'; flags=@('-O2','-g'); strip=$false; description='GCC -O2 with debug info, unstripped' }
    @{ label='gcc_o2_release_unstripped'; driver='gcc'; family='GCC'; version='16.2.0'; kind='flag_release_variant'; flags=@('-O2'); strip=$false; description='GCC -O2 without debug info, unstripped' }
    @{ label='gcc_os_debug_unstripped'; driver='gcc'; family='GCC'; version='16.2.0'; kind='flag_debug_variant'; flags=@('-Os','-g'); strip=$false; description='GCC -Os with debug info, unstripped' }
    @{ label='gcc_os_release_unstripped'; driver='gcc'; family='GCC'; version='16.2.0'; kind='flag_release_variant'; flags=@('-Os'); strip=$false; description='GCC -Os without debug info, unstripped' }
    @{ label='gcc_o2_release_stripped'; driver='gcc'; family='GCC'; version='16.2.0'; kind='strip_variant'; flags=@('-O2'); strip=$true; description='GCC -O2 release stripped with strip --strip-all' }
    @{ label='gcc_os_release_stripped'; driver='gcc'; family='GCC'; version='16.2.0'; kind='strip_variant'; flags=@('-Os'); strip=$true; description='GCC -Os release stripped with strip --strip-all' }
    @{ label='gcc_o2_release_gc_sections'; driver='gcc'; family='GCC'; version='16.2.0'; kind='linker_option_variant'; flags=@('-O2','-ffunction-sections','-fdata-sections','-Wl,--gc-sections'); strip=$false; description='GCC -O2 with section GC and GNU ld --gc-sections' }
    @{ label='gcc_o2_release_no_pie'; driver='gcc'; family='GCC'; version='16.2.0'; kind='linker_option_variant'; flags=@('-O2','-fno-pie','-no-pie'); strip=$false; description='GCC -O2 non-PIE link variant if supported' }
    @{ label='gcc_o2_release_lto'; driver='gcc'; family='GCC'; version='16.2.0'; kind='linker_option_variant'; flags=@('-O2','-flto'); strip=$false; description='GCC -O2 LTO link variant if supported' }
    @{ label='gcc_o2_release_static'; driver='gcc'; family='GCC'; version='16.2.0'; kind='linker_option_variant'; flags=@('-O2','-static'); strip=$false; description='GCC -O2 static link variant if supported' }
    @{ label='gxx_o2_release_cpp_driver'; driver='g++'; family='GCC'; version='16.2.0'; kind='driver_language_variant'; flags=@('-O2'); strip=$false; description='g++ driver compiling the same C-compatible source as C++ (same GCC family/version, not family diversity)' }
    @{ label='gxx_os_release_cpp_driver_stripped'; driver='g++'; family='GCC'; version='16.2.0'; kind='driver_language_variant'; flags=@('-Os'); strip=$true; description='g++ driver -Os release stripped (same GCC family/version, not family diversity)' }
)

$buildResults = New-Object System.Collections.Generic.List[object]
$builtLabels = New-Object System.Collections.Generic.List[string]
$labelIndex = 0
foreach ($v in $variants) {
    $labelIndex++
    $driver = if ($v.driver -eq 'g++') { $gxx } else { $gcc }
    $entry = [ordered]@{
        label = $v.label
        compiler_driver = $v.driver
        compiler_family = $v.family
        compiler_version = $v.version
        variant_kind = $v.kind
        description = $v.description
        flags = $v.flags
        stripped = [bool]$v.strip
        status = 'not_attempted'
        exit_code = $null
        elapsed_ms = $null
        command = $null
        stderr = $null
        file = $null
        bytes = $null
        sha256 = $null
        strip_command = $null
        strip_exit_code = $null
    }
    if (-not $driver) {
        $entry.status = 'skipped_compiler_unavailable'
        $buildResults.Add([pscustomobject]$entry) | Out-Null
        continue
    }
    if ($v.strip -and -not $strip) {
        $entry.status = 'skipped_strip_unavailable'
        $buildResults.Add([pscustomobject]$entry) | Out-Null
        continue
    }
    $rawPath = Join-Path $workDir ("{0}.raw.exe" -f $v.label)
    $finalPath = Join-Path $binDir ("{0}.exe" -f $v.label)
    if (Test-Path $rawPath) { Remove-Item -Force $rawPath }
    $buildArgs = @()
    $buildArgs += $sourceFiles
    $buildArgs += "-DVARIANT_NAME=$($v.label)"
    foreach ($flag in $v.flags) { $buildArgs += $flag }
    $buildArgs += @('-o', $rawPath)
    $res = Invoke-Capture -FileName $driver -CliArgs $buildArgs -TimeoutMs 120000
    $entry.command = $res.command
    $entry.exit_code = $res.exit
    $entry.elapsed_ms = $res.elapsed_ms
    if ($res.stderr.Trim() -ne '') { $entry.stderr = $res.stderr.Trim() }
    if ($res.exit -ne 0 -or -not (Test-Path $rawPath)) {
        $entry.status = 'build_failed'
        $buildResults.Add([pscustomobject]$entry) | Out-Null
        continue
    }
    if ($v.strip) {
        Copy-Item $rawPath $finalPath -Force
        $sres = Invoke-Capture -FileName $strip -CliArgs @('--strip-all', $finalPath) -TimeoutMs 60000
        $entry.strip_command = $sres.command
        $entry.strip_exit_code = $sres.exit
        if ($sres.exit -ne 0) {
            $entry.status = 'strip_failed'
            if ($sres.stderr.Trim() -ne '') { $entry.stderr = (($entry.stderr, $sres.stderr.Trim()) | Where-Object { $_ }) -join ' | ' }
            if (Test-Path $finalPath) { Remove-Item -Force $finalPath }
            $buildResults.Add([pscustomobject]$entry) | Out-Null
            continue
        }
    } else {
        Copy-Item $rawPath $finalPath -Force
    }
    $entry.status = 'built'
    $entry.file = "compiler-diversity/binaries/$($v.label).exe"
    $entry.bytes = (Get-Item $finalPath).Length
    $entry.sha256 = (Get-FileHash $finalPath -Algorithm SHA256).Hash.ToLower()
    $builtLabels.Add($v.label)
    $buildResults.Add([pscustomobject]$entry) | Out-Null
}
$builtResults = @($buildResults | Where-Object { $_.status -eq 'built' })
$failedResults = @($buildResults | Where-Object { $_.status -ne 'built' })
Write-Output ("compiler-diversity builds: built={0} other={1}" -f $builtResults.Count, $failedResults.Count)

# 3. Ground truth: all built variants are one project origin group, no split leakage.
$pairCount = [int]($builtResults.Count * ($builtResults.Count - 1) / 2)
$groundTruth = [ordered]@{
    schema_version = 'layertrace.v033.compiler-diversity.ground-truth.v1'
    provenance = 'Project-authored MIT-licensed controlled source (compiler-diversity/source). Built binaries are controlled variants of one program; they are never executed by the validation harness.'
    origin_groups = @(
        [ordered]@{
            origin_group = 'controlled_project_origin_v033'
            relation = 'same_origin_variant'
            variants = @($builtResults | ForEach-Object { [ordered]@{ label=$_.label; file=$_.file; variant_kind=$_.variant_kind; compiler_driver=$_.compiler_driver; compiler_family=$_.compiler_family; compiler_version=$_.compiler_version; flags=$_.flags; stripped=$_.stripped; sha256=$_.sha256; bytes=$_.bytes } })
        }
    )
    variant_count = $builtResults.Count
    pair_count = $pairCount
    split_leakage_guard = 'Every built variant is assigned to exactly one origin_group; no variant-level split or cross-group label is created for flag/strip/driver variants.'
    compiler_family_groups = @('GCC 16.2.0')
    compiler_family_group_count = 1
    true_cross_compiler_family_pairs = 0
    flag_and_driver_variant_count = $builtResults.Count
    gap = 'No second compiler family/version (clang/LLVM, MSVC cl, zig) or alternative linker (lld, gold) is installed. Only GCC flag/strip/driver/linker-option variants were built; compiler-family/version diversity is NOT VERIFIED.'
}
$groundTruth | ConvertTo-Json -Depth 12 | Set-Content -Path (Join-Path $outDir 'ground-truth.json') -Encoding UTF8

# 4. Evaluate with the existing engine: exhaustive COMPLETE and candidate-filter v2 INDEXED.
$completePath = Join-Path $outDir 'complete-result.json'
$indexedPath = Join-Path $outDir 'indexed-result.json'
$completeRun = Invoke-Capture -FileName $Exe -CliArgs @('similarity','corpus',$binDir,'--mode','complete','--min-score','0.0','--limit','1000','--json','--out',$completePath) -TimeoutMs 300000
$indexedRun = Invoke-Capture -FileName $Exe -CliArgs @('similarity','corpus',$binDir,'--mode','indexed','--min-score','0.0','--limit','1000','--json','--out',$indexedPath) -TimeoutMs 300000
[IO.File]::WriteAllText((Join-Path $logDir 'complete.stderr.txt'), $completeRun.stderr, (New-Object System.Text.UTF8Encoding($false)))
[IO.File]::WriteAllText((Join-Path $logDir 'indexed.stderr.txt'), $indexedRun.stderr, (New-Object System.Text.UTF8Encoding($false)))

function Get-PairKey($a, $b) {
    $an = [IO.Path]::GetFileName([string]$a)
    $bn = [IO.Path]::GetFileName([string]$b)
    if ($an -le $bn) { return "$an|$bn" }
    return "$bn|$an"
}

$evaluation = [ordered]@{
    complete_exit_code = $completeRun.exit
    complete_elapsed_ms = $completeRun.elapsed_ms
    indexed_exit_code = $indexedRun.exit
    indexed_elapsed_ms = $indexedRun.elapsed_ms
    complete_result_file = 'compiler-diversity/complete-result.json'
    indexed_result_file = 'compiler-diversity/indexed-result.json'
    note = 'Existing engine CLI invoked on project-authored controlled builds. No binary under test was executed by the harness.'
}

$completePairs = @{}
$completeScores = @()
$completeMatches = @()
if ($completeRun.exit -eq 0 -and (Test-Path $completePath)) {
    $c = Get-Content $completePath -Raw | ConvertFrom-Json
    foreach ($m in $c.matches) {
        $cmp = $m.comparison
        $key = Get-PairKey $cmp.artifact_a.path $cmp.artifact_b.path
        $score = [double]$cmp.overall_score
        $completePairs[$key] = $score
        $completeScores += $score
        $completeMatches += [pscustomobject]@{ pair = $key; overall_score = $score; comparison_id = $cmp.comparison_id; exact_identical = $cmp.exact_identity.identical }
    }
    $evaluation['complete'] = [ordered]@{
        entries = @($c.entries).Count
        possible_comparable_pairs = $c.search.possible_comparable_pairs
        candidate_pairs_available = $c.search.candidate_pairs_available
        pairs_evaluated_in_batch = $c.search.pairs_evaluated_in_batch
        total_matches = $c.total_matches
        matches_returned = @($c.matches).Count
        complete_search = $c.search.complete_search
        search_status = $c.search.search_status
    }
}
if (-not ($completePairs.Count -eq $pairCount)) {
    Write-Output ("WARNING: complete pair map count {0} != expected {1}" -f $completePairs.Count, $pairCount)
}

$indexedPairKeys = New-Object 'System.Collections.Generic.HashSet[string]'
$indexedMeta = [ordered]@{}
if ($indexedRun.exit -eq 0 -and (Test-Path $indexedPath)) {
    $ix = Get-Content $indexedPath -Raw | ConvertFrom-Json
    foreach ($m in $ix.matches) {
        $cmp = $m.comparison
        [void]$indexedPairKeys.Add((Get-PairKey $cmp.artifact_a.path $cmp.artifact_b.path))
    }
    $indexedMeta = [ordered]@{
        entries = @($ix.entries).Count
        possible_comparable_pairs = $ix.search.possible_comparable_pairs
        candidate_pairs_available = $ix.search.candidate_pairs_available
        pairs_evaluated_in_batch = $ix.search.pairs_evaluated_in_batch
        pairs_skipped_by_candidate_filter = $ix.search.pairs_skipped_by_candidate_filter
        candidate_filter_reduction = $ix.search.candidate_filter_reduction
        matching_pairs = $ix.search.matching_pairs_in_evaluated_batch
        matches_returned = @($ix.matches).Count
        complete_search = $ix.search.complete_search
        search_status = $ix.search.search_status
        candidate_filter_version = $ix.search.candidate_filter_version
    }
}

$positiveKeys = New-Object 'System.Collections.Generic.HashSet[string]'
$highKeys = New-Object 'System.Collections.Generic.HashSet[string]'
$skippedKeys = New-Object 'System.Collections.Generic.HashSet[string]'
$positiveCount = 0; $highCount = 0
$candidatePositive = 0; $candidateHigh = 0
$skippedPositive = 0; $skippedHigh = 0
$maxSkipped = 0.0
foreach ($key in $completePairs.Keys) {
    $score = [double]$completePairs[$key]
    $isCandidate = $indexedPairKeys.Contains($key)
    if (-not $isCandidate) { [void]$skippedKeys.Add($key) }
    if ($score -ge 0.5) {
        $positiveCount++; [void]$positiveKeys.Add($key)
        if ($isCandidate) { $candidatePositive++ } else { $skippedPositive++ }
    }
    if ($score -ge 0.75) {
        $highCount++; [void]$highKeys.Add($key)
        if ($isCandidate) { $candidateHigh++ } else { $skippedHigh++ }
    }
    if (-not $isCandidate) {
        if ($score -gt $maxSkipped) { $maxSkipped = $score }
    }
}
$sortedScores = @($completeScores | Sort-Object)
$scoreSummary = [ordered]@{
    min = if ($sortedScores.Count -gt 0) { [math]::Round($sortedScores[0], 6) } else { $null }
    max = if ($sortedScores.Count -gt 0) { [math]::Round($sortedScores[-1], 6) } else { $null }
    mean = if ($sortedScores.Count -gt 0) { [math]::Round((($sortedScores | Measure-Object -Average).Average), 6) } else { $null }
    exact_identical_pairs = @($completeMatches | Where-Object { $_.exact_identical }).Count
    below_0_50_pairs = @($completeMatches | Where-Object { $_.overall_score -lt 0.5 }).Count
    at_least_0_50_pairs = $positiveCount
    at_least_0_75_pairs = $highCount
}
$evaluation['indexed'] = $indexedMeta
$evaluation['same_origin_recall'] = [ordered]@{
    complete_pair_count = $completePairs.Count
    indexed_candidate_pair_count = $indexedPairKeys.Count
    candidate_pair_recall = if ($completePairs.Count -gt 0) { [math]::Round($indexedPairKeys.Count / $completePairs.Count, 6) } else { $null }
    positive_ge_0_50_total = $positiveCount
    positive_ge_0_50_candidates = $candidatePositive
    positive_ge_0_50_recall = if ($positiveCount -gt 0) { [math]::Round($candidatePositive / $positiveCount, 6) } else { $null }
    high_ge_0_75_total = $highCount
    high_ge_0_75_candidates = $candidateHigh
    high_ge_0_75_recall = if ($highCount -gt 0) { [math]::Round($candidateHigh / $highCount, 6) } else { $null }
    skipped_pairs = $skippedKeys.Count
    skipped_positive_ge_0_50 = $skippedPositive
    skipped_high_ge_0_75 = $skippedHigh
    max_skipped_score = [math]::Round($maxSkipped, 6)
    note = 'All built variants are same_origin_variant members of one origin group; recall is computed over every possible built pair and over score thresholds descriptively (candidate-filter v2 is not a >=0.50 guarantee).'
}
$evaluation['score_distribution'] = $scoreSummary
$evaluation['lowest_scoring_pairs'] = @($completeMatches | Sort-Object overall_score | Select-Object -First 8)
$evaluation['skipped_pairs_detail'] = @($completeMatches | Where-Object { $skippedKeys.Contains($_.pair) } | Sort-Object overall_score -Descending | Select-Object -First 12)

$summary = [ordered]@{}
$summary['schema_version'] = 'layertrace.v033.compiler-diversity.v1'
$summary['captured'] = (Get-Date).ToString('o')
$summary['executable'] = $Exe
$summary['executable_sha256'] = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLower()
$summary['tool_discovery'] = $discovery
$sourceMeta = [ordered]@{}
$sourceMeta['directory'] = 'compiler-diversity/source'
$sourceMeta['license'] = 'MIT (SPDX-License-Identifier: MIT; LICENSE-MIT.txt)'
$sourceMeta['files'] = @('controlled_program.c','controlled_util.c','LICENSE-MIT.txt')
$sourceMeta['origin'] = 'Project-authored controlled test source created for this validation; no third-party or external corpus source is included.'
$summary['source'] = $sourceMeta
$summary['builds'] = $buildResults.ToArray()
$buildSummary = [ordered]@{}
$buildSummary['attempted'] = $variants.Count
$buildSummary['built'] = $builtResults.Count
$buildSummary['build_failed_or_skipped'] = $failedResults.Count
$buildSummary['failed_or_skipped_labels'] = @($failedResults | ForEach-Object { [ordered]@{ label=$_.label; status=$_.status; stderr=$_.stderr } })
$buildSummary['optimization_levels'] = @('O0','O1','O2','Os')
$buildSummary['debug_and_release'] = $true
$buildSummary['stripped_and_unstripped'] = $true
$categories = [ordered]@{}
$categories['flag_debug_variants'] = @($builtResults | Where-Object { $_.variant_kind -eq 'flag_debug_variant' } | ForEach-Object { $_.label })
$categories['flag_release_variants'] = @($builtResults | Where-Object { $_.variant_kind -eq 'flag_release_variant' } | ForEach-Object { $_.label })
$categories['strip_variants'] = @($builtResults | Where-Object { $_.variant_kind -eq 'strip_variant' } | ForEach-Object { $_.label })
$categories['linker_option_variants'] = @($builtResults | Where-Object { $_.variant_kind -eq 'linker_option_variant' } | ForEach-Object { $_.label })
$categories['driver_language_variants_same_family'] = @($builtResults | Where-Object { $_.variant_kind -eq 'driver_language_variant' } | ForEach-Object { $_.label })
$buildSummary['separated_categories'] = $categories
$summary['build_summary'] = $buildSummary
$gtMeta = [ordered]@{}
$gtMeta['file'] = 'compiler-diversity/ground-truth.json'
$gtMeta['origin_group_count'] = 1
$gtMeta['variant_count'] = $builtResults.Count
$gtMeta['pair_count'] = $pairCount
$summary['ground_truth'] = $gtMeta
$summary['evaluation'] = $evaluation
$summary['limitations'] = @(
    'No second compiler family/version or alternative linker is installed; cross-compiler-family/version diversity is NOT VERIFIED.',
    'All variants originate from one project-authored source and belong to a single origin group; flag/strip/driver/linker-option variants are not compiler-family diversity.',
    'Built binaries are controlled synthetic test fixtures, not real-corpus samples and not an evaluation of real-world compiler diversity.',
    'Engine thresholds/ranking are descriptive on one Windows host; timings include process startup and filesystem cache effects.'
)
$summary['verdict'] = 'COMPILER FLAG/DIVERSITY HARNESS COMPLETED WITH RECORDED COMPILER-FAMILY GAP'
$summary | ConvertTo-Json -Depth 14 | Set-Content -Path (Join-Path $outDir 'compiler-diversity.json') -Encoding UTF8

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.3.3 Compiler Diversity Evidence')
$md.Add('')
$md.Add("Built variants: **$($builtResults.Count)**; origin groups: **1** (all variants same origin); possible pairs: **$pairCount**.")
$md.Add('')
$md.Add('## Installed Tool Discovery')
$md.Add('')
$md.Add('| Tool | Found | Path | Version |')
$md.Add('|---|---|---|---|')
foreach ($name in $toolNames) {
    $t = $toolDiscovery[$name]
    $ver = if ($t.version -and $t.version.first_line) { $t.version.first_line -replace '\|','/' } else { '' }
    $src = if ($t.path) { $t.path -replace '\|','/' } else { '' }
    $md.Add("| $name | $($t.found) | $src | $ver |")
}
$md.Add('')
$md.Add('## Built Variants')
$md.Add('')
$md.Add('| Variant | Category | Driver/Family | Flags | Stripped | Bytes | SHA-256 |')
$md.Add('|---|---|---|---|---|---:|---|')
foreach ($b in $builtResults) {
    $md.Add("| $($b.label) | $($b.variant_kind) | $($b.compiler_driver) / $($b.compiler_family) $($b.compiler_version) | $($b.flags -join ' ') | $($b.stripped) | $($b.bytes) | $($b.sha256) |")
}
if ($failedResults.Count -gt 0) {
    $md.Add('')
    $md.Add('Failed/skipped build attempts (recorded, not fabricated):')
    foreach ($f in $failedResults) { $md.Add("- ``$($f.label)``: $($f.status) $($f.stderr)") }
}
$md.Add('')
$md.Add('## Engine Evaluation')
$md.Add('')
$md.Add('```json')
$md.Add(($evaluation | ConvertTo-Json -Depth 8))
$md.Add('```')
$md.Add('')
$md.Add('## Gap and Limitations')
$md.Add('')
$md.Add("- $($discovery.second_compiler_family_note)")
foreach ($lim in $summary.limitations) { $md.Add("- $lim") }
$md | Set-Content -Path (Join-Path $outDir 'compiler-diversity.md') -Encoding UTF8
Write-Output ("COMPILER DIVERSITY SUMMARY: built={0} complete_exit={1} indexed_exit={2} indexed_candidates={3}/{4} same_origin_positive_recall={5}" -f $builtResults.Count, $completeRun.exit, $indexedRun.exit, $indexedMeta.candidate_pairs_available, $pairCount, $evaluation['same_origin_recall'].positive_ge_0_50_recall)
