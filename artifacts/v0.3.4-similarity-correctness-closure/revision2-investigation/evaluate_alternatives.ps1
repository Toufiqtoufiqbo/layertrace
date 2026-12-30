param([string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace')
$ErrorActionPreference = 'Stop'
$inv = Join-Path $Root 'artifacts\v0.3.4-similarity-correctness-closure\revision2-investigation'

function Sha256Short([string]$text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))) -replace '-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function New-Doc($name, $format, $tokens, $descs, $api, $chunks, $rawProfile, $incomplete, $sha, $rawSha, $normSha) {
    $d = @{ name=$name; format=$format; tokens=$tokens; descs=$descs; api=$api; chunks=$chunks; rawProfile=$rawProfile; incomplete=$incomplete; sha=$sha; raw_sha=$rawSha; norm_sha=$normSha }
    # coarse section-name+permission profile (order-insensitive)
    $np = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($x in $descs) { $parts = $x.Split('|'); [void]$np.Add($parts[0] + '|' + $parts[1]) }
    $d.nameperm = $np
    return $d
}

# ---------- Compiler diversity dataset ----------
$fpDir = Join-Path $inv 'fingerprints'
$cdDocs = New-Object 'System.Collections.Generic.List[object]'
foreach ($file in (Get-ChildItem $fpDir -Filter *.json | Sort-Object Name)) {
    $fp = Get-Content $file.FullName -Raw | ConvertFrom-Json
    $tokens = New-Object 'System.Collections.Generic.HashSet[string]'
    $descs = New-Object 'System.Collections.Generic.HashSet[string]'
    $api = New-Object 'System.Collections.Generic.HashSet[string]'
    $chunks = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($s in $fp.normalized.sections) { $x="desc:{0}|{1}|sz={2}|rel={3}|v2r={4}|ent={5}" -f $s.name,$s.permissions,$s.size_bucket,$s.relative_size_bucket,$s.virtual_to_raw,$s.entropy_band; if ($tokens.Add($x)) { [void]$descs.Add($x) } }
    foreach ($lib in $fp.normalized.import_libraries) { $x="lib:$lib"; if ($tokens.Add($x)) { [void]$api.Add($x) } }
    foreach ($fn in $fp.normalized.imported_functions) { $x="api:$fn"; if ($tokens.Add($x)) { [void]$api.Add($x) } }
    foreach ($e in $fp.normalized.exports) { $x="exp:$e"; if ($tokens.Add($x)) { [void]$api.Add($x) } }
    foreach ($c in $fp.normalized.content_chunks) { $x="chunk:$c"; if ($tokens.Add($x)) { [void]$chunks.Add($x) } }
    [void]$cdDocs.Add((New-Doc $file.BaseName $fp.normalized.metadata.format $tokens $descs $api $chunks '' $false $fp.exact_identity.sha256 $fp.raw_fingerprint_sha256 $fp.normalized_fingerprint_sha256))
}
$cdScores = @{}
$rc = Get-Content (Join-Path $inv 'filter-v2-rootcause.json') -Raw | ConvertFrom-Json
foreach ($c in $rc.cases) { $cdScores['PE|' + $c.pair] = $c.overall_score }

$realDocs = New-Object 'System.Collections.Generic.List[object]'
$lts = Join-Path $Root 'artifacts\v0.3.3-large-corpus-validation\snapshots\real-derived-snapshot.ltsnap'
$bytes = [IO.File]::ReadAllBytes($lts)
$payload = [Text.Encoding]::UTF8.GetString($bytes, 256, $bytes.Length - 256) | ConvertFrom-Json
foreach ($item in $payload.indexed) {
    $e = $item.entry
    $tokens = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($t in $item.tokens_v2) { [void]$tokens.Add($t) }
    $descs = New-Object 'System.Collections.Generic.HashSet[string]'
    $api = New-Object 'System.Collections.Generic.HashSet[string]'
    $chunks = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($t in $tokens) {
        if ($t.StartsWith('desc:')) { [void]$descs.Add($t) }
        elseif ($t.StartsWith('lib:') -or $t.StartsWith('api:') -or $t.StartsWith('exp:')) { [void]$api.Add($t) }
        elseif ($t.StartsWith('chunk:')) { [void]$chunks.Add($t) }
    }
    [void]$realDocs.Add((New-Doc $e.path $e.format $tokens $descs $api $chunks $item.profile_key ([bool]$item.incomplete_surface) $e.sha256 $item.fingerprint.raw_fingerprint_sha256 $e.normalized_fingerprint_sha256))
}
$realScores = @{}
foreach ($fmt in 'PE','ELF','MACH_O') {
    $part = Get-Content (Join-Path $inv "real-complete-$fmt.json") -Raw | ConvertFrom-Json
    foreach ($m in $part.matches) {
        $leafA = Split-Path -Leaf $m.comparison.artifact_a.path
        $leafB = Split-Path -Leaf $m.comparison.artifact_b.path
        $key = $fmt + '|' + ((@($leafA, $leafB) | Sort-Object) -join '|')
        $realScores[$key] = $m.comparison.overall_score
    }
}

function Evaluate-Dataset($label, $docs, $scores) {
    $n = $docs.Count
    $df = @{}
    foreach ($d in $docs) { foreach ($t in $d.tokens) { $k = $d.format + '|' + $t; if (-not $df.ContainsKey($k)) { $df[$k]=0 }; $df[$k]++ } }
    $fmtTotals = @{}
    foreach ($d in $docs) { if (-not $fmtTotals.ContainsKey($d.format)) { $fmtTotals[$d.format]=0 }; $fmtTotals[$d.format]++ }
    $rows = New-Object 'System.Collections.Generic.List[object]'
    for ($i=0; $i -lt $n; $i++) {
        for ($j=$i+1; $j -lt $n; $j++) {
            $a=$docs[$i]; $b=$docs[$j]
            if ($a.format -ne $b.format) { continue }
            $key = $a.format + '|' + ((@((Split-Path -Leaf $a.name),(Split-Path -Leaf $b.name)) | Sort-Object) -join '|')
            $score = if ($scores.ContainsKey($key)) { [double]$scores[$key] } else { $null }
            if ($null -eq $score) { throw "missing score for $label $key" }
            $shared = New-Object 'System.Collections.Generic.List[string]'
            foreach ($t in $a.tokens) { if ($b.tokens.Contains($t)) { [void]$shared.Add($t) } }
            $fmtN = $fmtTotals[$a.format]
            $thr = [Math]::Max(3, [int][Math]::Ceiling($fmtN / 4.0))
            $rare = 0; foreach ($t in $shared) { if ($df[$a.format + '|' + $t] -le $thr) { $rare++ } }
            $sharedApi = 0; foreach ($t in $a.api) { if ($b.api.Contains($t)) { $sharedApi++ } }
            $sharedDesc = 0; foreach ($t in $a.descs) { if ($b.descs.Contains($t)) { $sharedDesc++ } }
            $unionTokens = $a.tokens.Count + $b.tokens.Count - $shared.Count
            $tokJac = if ($unionTokens -gt 0) { $shared.Count / $unionTokens } else { 1.0 }
            $unionDesc = $a.descs.Count + $b.descs.Count - $sharedDesc
            $descJac = if ($unionDesc -gt 0) { $sharedDesc / $unionDesc } else { 1.0 }
            $npShared = 0; foreach ($t in $a.nameperm) { if ($b.nameperm.Contains($t)) { $npShared++ } }
            $unionNp = $a.nameperm.Count + $b.nameperm.Count - $npShared
            $npJac = if ($unionNp -gt 0) { $npShared / $unionNp } else { 1.0 }
            $sameProfile = ($a.rawProfile -ne '' -and $a.rawProfile -eq $b.rawProfile)
            $incompleteEither = ($a.incomplete -or $b.incomplete)
            [void]$rows.Add([pscustomobject]@{ score=$score; shared=$shared.Count; rare=$rare; sharedApi=$sharedApi; sharedDesc=$sharedDesc; tokJac=$tokJac; descJac=$descJac; npShared=$npShared; npJac=$npJac; sameProfile=$sameProfile; incompleteEither=$incompleteEither })
        }
    }
    $predicates = [ordered]@{}
    $predicates['v2_shipped'] = { param($r) ($r.rare -gt 0) -or $r.sameProfile -or $r.incompleteEither }
    foreach ($k in 2,4,8,12,16,24,32) { $predicates["v2_plus_sharedTokens`>=$k"] = [scriptblock]::Create("param(`$r) (`$r.rare -gt 0) -or `$r.sameProfile -or `$r.incompleteEither -or (`$r.shared -ge $k)") }
    foreach ($t in 0.05,0.1,0.15,0.2,0.25,0.3,0.4) { $predicates["v2_plus_tokJac>=$t"] = [scriptblock]::Create("param(`$r) (`$r.rare -gt 0) -or `$r.sameProfile -or `$r.incompleteEither -or (`$r.tokJac -ge $t)") }
    foreach ($k in 2,4,8,12,16,24) { $predicates["v2_plus_sharedApi`>=$k"] = [scriptblock]::Create("param(`$r) (`$r.rare -gt 0) -or `$r.sameProfile -or `$r.incompleteEither -or (`$r.sharedApi -ge $k)") }
    foreach ($t in 0.5,0.6,0.7,0.8,0.9) { $predicates["v2_plus_descJac>=$t"] = [scriptblock]::Create("param(`$r) (`$r.rare -gt 0) -or `$r.sameProfile -or `$r.incompleteEither -or (`$r.descJac -ge $t)") }
    foreach ($t in 0.5,0.6,0.7,0.8,0.9) { $predicates["v2_plus_namepermJac>=$t"] = [scriptblock]::Create("param(`$r) (`$r.rare -gt 0) -or `$r.sameProfile -or `$r.incompleteEither -or (`$r.npJac -ge $t)") }
    foreach ($k in 4,8,12,16) { $predicates["v2_plus_sharedDesc`>=$k"] = [scriptblock]::Create("param(`$r) (`$r.rare -gt 0) -or `$r.sameProfile -or `$r.incompleteEither -or (`$r.sharedDesc -ge $k)") }
    $predicates['sharedTokens>=8_alone'] = { param($r) $r.shared -ge 8 }
    $predicates['tokJac>=0.2_alone'] = { param($r) $r.tokJac -ge 0.2 }
    $predicates['namepermJac>=0.8_alone'] = { param($r) $r.npJac -ge 0.8 }
    $predicates['all_same_format_exhaustive'] = { param($r) $true }

    $result = [ordered]@{ label=$label; files=$n; possible_pairs=$rows.Count; results=[ordered]@{} }
    foreach ($key in $predicates.Keys) {
        $fn = $predicates[$key]
        $cand = 0; $posTot=0; $posCand=0; $highTot=0; $highCand=0; $maxSkip=$null
        foreach ($r in $rows) {
            $isC = [bool](& $fn $r)
            if ($isC) { $cand++ }
            if ($r.score -ge 0.50) { $posTot++; if ($isC) { $posCand++ } }
            if ($r.score -ge 0.75) { $highTot++; if ($isC) { $highCand++ } }
            if (-not $isC) { if ($null -eq $maxSkip -or $r.score -gt $maxSkip) { $maxSkip = $r.score } }
        }
        $result.results[$key] = [ordered]@{
            candidates=$cand; reduction=[Math]::Round(1.0 - ($cand / [double]$rows.Count), 6)
            positive_total=$posTot; positive_candidates=$posCand; positive_recall= if ($posTot -gt 0) { [Math]::Round($posCand/[double]$posTot,6) } else { $null }
            high_total=$highTot; high_candidates=$highCand; high_recall= if ($highTot -gt 0) { [Math]::Round($highCand/[double]$highTot,6) } else { $null }
            skipped_positive=$posTot-$posCand; skipped_high=$highTot-$highCand; max_skipped_score=$maxSkip
        }
    }
    return $result
}

$out = [ordered]@{
    schema_version = 'layertrace.v034.candidate-alternatives.v1'
    note = 'Offline evaluation over existing fingerprint tokens/profile keys; no production predicate changed. Scores are exhaustive COMPLETE results.'
    datasets = @(
        (Evaluate-Dataset 'real_83_files' $realDocs $realScores),
        (Evaluate-Dataset 'compiler_diversity_16_gcc_variants' $cdDocs $cdScores)
    )
}
$out | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $inv 'candidate-alternatives.json') -Encoding UTF8

# compact markdown table
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# Candidate Generation Alternatives (offline evaluation)')
$md.Add('')
foreach ($ds in $out.datasets) {
    $md.Add(('## {0} - files={1} possible_pairs={2}' -f $ds.label,$ds.files,$ds.possible_pairs))
    $md.Add('')
    $md.Add('| Predicate | Candidates | Reduction | Pos>=0.50 recall | High>=0.75 recall | Skipped pos | Skipped high | Max skipped score |')
    $md.Add('|---|---:|---:|---:|---:|---:|---:|---:|')
    foreach ($k in $ds.results.Keys) {
        $r = $ds.results[$k]
        $md.Add(('| {0} | {1} | {2} | {3}/{4} = {5} | {6}/{7} = {8} | {9} | {10} | {11} |' -f $k,$r.candidates,$r.reduction,$r.positive_candidates,$r.positive_total,$r.positive_recall,$r.high_candidates,$r.high_total,$r.high_recall,$r.skipped_positive,$r.skipped_high,$r.max_skipped_score))
    }
    $md.Add('')
}
$md | Set-Content (Join-Path $inv 'candidate-alternatives.md') -Encoding UTF8

foreach ($ds in $out.datasets) {
    Write-Output "=== $($ds.label) files=$($ds.files) pairs=$($ds.possible_pairs) ==="
    foreach ($k in @('v2_shipped','v2_plus_sharedTokens>=8','v2_plus_sharedTokens>=16','v2_plus_sharedTokens>=24','v2_plus_sharedTokens>=32','v2_plus_tokJac>=0.1','v2_plus_tokJac>=0.15','v2_plus_tokJac>=0.2','v2_plus_tokJac>=0.25','v2_plus_tokJac>=0.3','v2_plus_sharedApi>=8','v2_plus_sharedApi>=16','v2_plus_descJac>=0.8','v2_plus_namepermJac>=0.8','all_same_format_exhaustive')) {
        $r=$ds.results[$k]
        Write-Output ("{0,-38} cand={1,5} red={2,7} pos={3,3}/{4,-3} high={5,3}/{6,-3} skipPos={7,3} skipHigh={8,3} maxSkip={9}" -f $k,$r.candidates,$r.reduction,$r.positive_candidates,$r.positive_total,$r.high_candidates,$r.high_total,$r.skipped_positive,$r.skipped_high,$r.max_skipped_score)
    }
}
