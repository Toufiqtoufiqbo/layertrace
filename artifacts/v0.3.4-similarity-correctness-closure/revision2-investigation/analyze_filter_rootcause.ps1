param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$inv = Join-Path $Root 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation'
$fpDir = Join-Path $inv 'fingerprints'
$cdDir = Join-Path $Root 'artifacts\v0.3.3-large-corpus-validation\compiler-diversity'

function Sha256Short([string]$text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
        return ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-','').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

# ---- load fingerprints and derive v2 candidate tokens/profile (mirrors similarity.rs) ----
$names = @(Get-ChildItem $fpDir -Filter *.json | Sort-Object Name | ForEach-Object { $_.BaseName })
$docs = @{}
foreach ($name in $names) {
    $fp = Get-Content (Join-Path $fpDir "$name.json") -Raw | ConvertFrom-Json
    $meta = $fp.normalized.metadata
    $tokens = New-Object 'System.Collections.Generic.HashSet[string]'
    $descs = New-Object 'System.Collections.Generic.List[string]'
    $descHash = New-Object 'System.Collections.Generic.HashSet[string]'
    $apiSet = New-Object 'System.Collections.Generic.HashSet[string]'
    $chunkSet = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($s in $fp.normalized.sections) {
        $d = "desc:{0}|{1}|sz={2}|rel={3}|v2r={4}|ent={5}" -f $s.name,$s.permissions,$s.size_bucket,$s.relative_size_bucket,$s.virtual_to_raw,$s.entropy_band
        if ($tokens.Add($d)) { [void]$descs.Add($d); [void]$descHash.Add($d) }
    }
    foreach ($lib in $fp.normalized.import_libraries) {
        $t = "lib:$lib"
        if ($tokens.Add($t)) { [void]$apiSet.Add($t) }
    }
    foreach ($fn in $fp.normalized.imported_functions) {
        $t = "api:$fn"
        if ($tokens.Add($t)) { [void]$apiSet.Add($t) }
    }
    foreach ($exp in $fp.normalized.exports) {
        $t = "exp:$exp"
        if ($tokens.Add($t)) { [void]$apiSet.Add($t) }
    }
    $chunks = New-Object 'System.Collections.Generic.List[string]'
    foreach ($c in $fp.normalized.content_chunks) {
        $t = "chunk:$c"
        if ($tokens.Add($t)) { [void]$chunks.Add($t); [void]$chunkSet.Add($t) }
    }
    $fallback = $false
    if ($tokens.Count -eq 0) {
        $fallback = $true
        [void]$tokens.Add('empty_surface=1')
        foreach ($m in @("format=$($meta.format)","arch=$($meta.architecture.ToLower())","bits=$($meta.bits)","endian=$($meta.endianness.ToLower())","entry_present=$($meta.entry_point_present.ToString().ToLower())")) {
            [void]$tokens.Add("empty_surface:$m")
        }
    }
    $coverage = $fp.normalized.content_coverage
    $incomplete = $false
    if ($null -ne $coverage -and ($coverage.status -eq 'SAMPLED' -or $coverage.status -eq 'PARTIAL')) { $incomplete = $true }
    foreach ($note in $fp.parser.notes) {
        if (@('sections_truncated','imports_truncated','symbols_truncated','mach_o_import_functions_not_parsed','mach_o_exports_not_parsed') -contains $note) { $incomplete = $true }
    }
    # profile key material: metadata arch/bits/endian + sorted descriptors (or empty fallback)
    $sb = New-Object System.Text.StringBuilder
    foreach ($m in @("arch=$($meta.architecture.ToLower())","bits=$($meta.bits)","endian=$($meta.endianness.ToLower())")) {
        [void]$sb.Append($m); [void]$sb.Append([char]0x1e)
    }
    if ($descs.Count -eq 0) {
        [void]$sb.Append('empty:')
        foreach ($t in @('empty_surface=1',"empty_surface:format=$($meta.format)") ) { [void]$sb.Append($t); [void]$sb.Append([char]0x1e) }
    } else {
        [void]$sb.Append('sections:')
        foreach ($d in ($descs | Sort-Object)) { [void]$sb.Append($d); [void]$sb.Append([char]0x1e) }
    }
    $profile = Sha256Short("layertrace.similarity.candidate_profile.v2`0$($sb.ToString())")
    $docs[$name] = [pscustomobject]@{
        name = $name
        sha256 = $fp.exact_identity.sha256
        raw_fp_sha256 = $fp.raw_fingerprint_sha256
        normalized_fp_sha256 = $fp.normalized_fingerprint_sha256
        tokens = $tokens
        descs = $descHash
        api = $apiSet
        chunks = $chunkSet
        profile = $profile
        incomplete = $incomplete
        fallback = $fallback
        coverage = if ($null -ne $coverage) { $coverage.status } else { 'NONE' }
        section_count = $fp.normalized.sections.Count
        import_count = $fp.normalized.imported_functions.Count
        chunk_count = $fp.normalized.content_chunks.Count
        token_count = $tokens.Count
        notes = @($fp.parser.notes)
    }
}

# ---- document frequency per format (all 16 are PE) ----
$df = @{}
foreach ($name in $names) {
    foreach ($t in $docs[$name].tokens) {
        if (-not $df.ContainsKey($t)) { $df[$t] = 0 }
        $df[$t]++
    }
}
$n = $names.Count
$threshold = [Math]::Max(3, [int][Math]::Ceiling($n / 4.0))

# ---- load complete scores and indexed candidate set ----
$complete = Get-Content (Join-Path $cdDir 'complete-result.json') -Raw | ConvertFrom-Json
$indexed = Get-Content (Join-Path $cdDir 'indexed-result.json') -Raw | ConvertFrom-Json
$indexedPairs = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($m in $indexed.matches) {
    $a = $m.comparison.artifact_a.path -replace '\.exe$',''
    $b = $m.comparison.artifact_b.path -replace '\.exe$',''
    $key = (@($a,$b) | Sort-Object) -join '|'
    [void]$indexedPairs.Add($key)
}

$cases = New-Object 'System.Collections.Generic.List[object]'
foreach ($m in $complete.matches) {
    $c = $m.comparison
    $a = $c.artifact_a.path -replace '\.exe$',''
    $b = $c.artifact_b.path -replace '\.exe$',''
    $key = (@($a,$b) | Sort-Object) -join '|'
    $da = $docs[$a]; $db = $docs[$b]
    $isCandidate = $indexedPairs.Contains($key)
    $sharedAll = New-Object 'System.Collections.Generic.List[string]'
    $sharedRare = New-Object 'System.Collections.Generic.List[string]'
    $sharedCommon = New-Object 'System.Collections.Generic.List[string]'
    foreach ($t in $da.tokens) {
        if ($db.tokens.Contains($t)) {
            [void]$sharedAll.Add($t)
            if ($df[$t] -le $threshold) { [void]$sharedRare.Add($t) } else { [void]$sharedCommon.Add($t) }
        }
    }
    $sharedDesc = @($da.descs | Where-Object { $db.descs.Contains($_) })
    $sharedApi = @($da.api | Where-Object { $db.api.Contains($_) })
    $sharedChunk = @($da.chunks | Where-Object { $db.chunks.Contains($_) })
    $descJaccard = if ($da.descs.Count + $db.descs.Count - $sharedDesc.Count -gt 0) { [Math]::Round($sharedDesc.Count / ($da.descs.Count + $db.descs.Count - $sharedDesc.Count), 4) } else { 1.0 }
    $sameProfile = ($da.profile -eq $db.profile)
    $incompleteEither = ($da.incomplete -or $db.incomplete)

    # Which v2 rule selected the pair?
    $rule = 'NONE'
    if ($sharedRare.Count -gt 0) { $rule = 'rare_token' }
    elseif ($sameProfile) { $rule = 'profile_bucket' }
    elseif ($incompleteEither) { $rule = 'incomplete_surface' }

    $sharedRareKinds = @($sharedRare | ForEach-Object { ($_ -split ':')[0] } | Sort-Object -Unique)
    $sharedCommonKinds = @($sharedCommon | ForEach-Object { ($_ -split ':')[0] } | Sort-Object -Unique)

    [void]$cases.Add([pscustomobject]@{
        pair = $key
        a = $a
        b = $b
        sha256_a = $c.artifact_a.sha256
        sha256_b = $c.artifact_b.sha256
        overall_score = $c.overall_score
        component_scores = [ordered]@{
            metadata = ($c.components | Where-Object name -eq 'metadata').score
            sections = ($c.components | Where-Object name -eq 'sections').score
            imports_exports = ($c.components | Where-Object name -eq 'imports_exports').score
            content = ($c.components | Where-Object name -eq 'content').score
        }
        candidate = $isCandidate
        selected_by_rule = if ($isCandidate) { $rule } else { 'EXCLUDED' }
        first_dropping_stage = if ($isCandidate) { 'selected' } elseif ($sharedRare.Count -eq 0 -and -not $sameProfile -and -not $incompleteEither) { 'v2_predicate_all_three_channels_false' } else { 'inconsistent' }
        shared_token_total = $sharedAll.Count
        shared_rare_token_count = $sharedRare.Count
        shared_common_token_count = $sharedCommon.Count
        shared_rare_token_kinds = $sharedRareKinds
        shared_common_token_kinds = $sharedCommonKinds
        shared_desc_count = $sharedDesc.Count
        desc_jaccard = $descJaccard
        same_profile_bucket = $sameProfile
        incomplete_either = $incompleteEither
        shared_api_lib_export_count = $sharedApi.Count
        shared_chunk_count = $sharedChunk.Count
        df_threshold = $threshold
        corpus_files = $n
        raw_fp_sha256_a = $da.raw_fp_sha256
        raw_fp_sha256_b = $db.raw_fp_sha256
        normalized_fp_sha256_a = $da.normalized_fp_sha256
        normalized_fp_sha256_b = $db.normalized_fp_sha256
        coverage_a = $da.coverage
        coverage_b = $db.coverage
        notes_a = $da.notes
        notes_b = $db.notes
        shared_common_tokens = @($sharedCommon)
        shared_rare_tokens = @($sharedRare)
    })
}

# ---- per-document token/profile details ----
$docOut = foreach ($name in $names) {
    $d = $docs[$name]
    $rare = @($d.tokens | Where-Object { $df[$_] -le $threshold })
    [pscustomobject]@{
        name = $name
        sha256 = $d.sha256
        raw_fp_sha256 = $d.raw_fp_sha256
        normalized_fp_sha256 = $d.normalized_fp_sha256
        token_count = $d.token_count
        tokens = @($d.tokens | Sort-Object)
        rare_token_count = $rare.Count
        rare_tokens = @($rare | Sort-Object)
        desc_count = $d.descs.Count
        descs = @($d.descs | Sort-Object)
        api_token_count = $d.api.Count
        chunk_count = $d.chunks.Count
        profile = $d.profile
        incomplete = $d.incomplete
        coverage = $d.coverage
        section_count = $d.section_count
        import_count = $d.import_count
        notes = $d.notes
    }
}

$skipped = @($cases | Where-Object { -not $_.candidate })
$kept = @($cases | Where-Object { $_.candidate })
$skippedPos = @($skipped | Where-Object { $_.overall_score -ge 0.50 })
$skippedHigh = @($skipped | Where-Object { $_.overall_score -ge 0.75 })
$pos = @($cases | Where-Object { $_.overall_score -ge 0.50 })
$high = @($cases | Where-Object { $_.overall_score -ge 0.75 })

$summary = [ordered]@{
    schema_version = 'layertrace.v034.filter-v2-rootcause.v1'
    corpus = 'compiler-diversity 16 GCC flag/strip/linker variants (single origin group)'
    files = $n
    pairs = $cases.Count
    candidate_pairs = $kept.Count
    skipped_pairs = $skipped.Count
    candidate_recall = [Math]::Round($kept.Count / $cases.Count, 6)
    positive_ge_0_50_total = $pos.Count
    positive_ge_0_50_candidates = @($pos | Where-Object candidate).Count
    positive_ge_0_50_recall = [Math]::Round((@($pos | Where-Object candidate).Count) / [Math]::Max(1,$pos.Count), 6)
    high_ge_0_75_total = $high.Count
    high_ge_0_75_candidates = @($high | Where-Object candidate).Count
    high_ge_0_75_recall = [Math]::Round((@($high | Where-Object candidate).Count) / [Math]::Max(1,$high.Count), 6)
    skipped_positive_ge_0_50 = $skippedPos.Count
    skipped_high_ge_0_75 = $skippedHigh.Count
    max_skipped_score = ($skipped | Measure-Object overall_score -Maximum).Maximum
    rarity_threshold = $threshold
    rarity_formula = 'max(3, ceil(25% of same-format files))'
    threshold_files = $n
    skipped_by_rule = [ordered]@{
        predicate_all_three_channels_false = @($skipped | Where-Object { $_.first_dropping_stage -eq 'v2_predicate_all_three_channels_false' }).Count
        inconsistent = @($skipped | Where-Object { $_.first_dropping_stage -eq 'inconsistent' }).Count
    }
    kept_by_rule = [ordered]@{
        rare_token = @($kept | Where-Object { $_.selected_by_rule -eq 'rare_token' }).Count
        profile_bucket = @($kept | Where-Object { $_.selected_by_rule -eq 'profile_bucket' }).Count
        incomplete_surface = @($kept | Where-Object { $_.selected_by_rule -eq 'incomplete_surface' }).Count
    }
    skipped_with_zero_shared_tokens = @($skipped | Where-Object { $_.shared_token_total -eq 0 }).Count
    skipped_with_shared_tokens_all_nonrare = @($skipped | Where-Object { $_.shared_token_total -gt 0 -and $_.shared_rare_token_count -eq 0 }).Count
    skipped_with_shared_common_kinds = [ordered]@{
        desc = @($skipped | Where-Object { $_.shared_common_token_kinds -contains 'desc' }).Count
        api = @($skipped | Where-Object { $_.shared_common_token_kinds -contains 'api' }).Count
        lib = @($skipped | Where-Object { $_.shared_common_token_kinds -contains 'lib' }).Count
        chunk = @($skipped | Where-Object { $_.shared_common_token_kinds -contains 'chunk' }).Count
    }
    skipped_desc_jaccard_min = ($skipped | Measure-Object desc_jaccard -Minimum).Minimum
    skipped_desc_jaccard_mean = [Math]::Round((($skipped | Measure-Object desc_jaccard -Average).Average), 4)
    skipped_with_shared_api = @($skipped | Where-Object { $_.shared_api_lib_export_count -gt 0 }).Count
    skipped_with_shared_chunks = @($skipped | Where-Object { $_.shared_chunk_count -gt 0 }).Count
    skipped_incomplete_either = @($skipped | Where-Object incomplete_either).Count
    cases = $cases
    documents = $docOut
}
$summary | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $inv 'filter-v2-rootcause.json') -Encoding UTF8

# CSV for the false-negative case table
$csv = $cases | Select-Object pair,a,b,sha256_a,sha256_b,overall_score,@{n='metadata';e={$_.component_scores.metadata}},@{n='sections';e={$_.component_scores.sections}},@{n='imports_exports';e={$_.component_scores.imports_exports}},@{n='content';e={$_.component_scores.content}},candidate,selected_by_rule,first_dropping_stage,shared_token_total,shared_rare_token_count,shared_common_token_count,shared_desc_count,desc_jaccard,same_profile_bucket,incomplete_either,shared_api_lib_export_count,shared_chunk_count
$csv | Export-Csv (Join-Path $inv 'filter-v2-pair-table.csv') -NoTypeInformation -Encoding UTF8

Write-Output "files=$n pairs=$($cases.Count) candidates=$($kept.Count) skipped=$($skipped.Count) threshold=$threshold"
Write-Output "pos50=$($pos.Count) keptPos=$(@($pos | Where-Object candidate).Count); high75=$($high.Count) keptHigh=$(@($high | Where-Object candidate).Count)"
Write-Output "skippedAll3False=$($summary.skipped_by_rule.predicate_all_three_channels_false) zeroSharedTokens=$($summary.skipped_with_zero_shared_tokens) sharedAllNonRare=$($summary.skipped_with_shared_tokens_all_nonrare)"
Write-Output "keptByRule: rare=$($summary.kept_by_rule.rare_token) profile=$($summary.kept_by_rule.profile_bucket) incomplete=$($summary.kept_by_rule.incomplete_surface)"
