param(
    [string]$Root = 'C:\Users\Rahim\Documents\Default Project\layertrace'
)
$ErrorActionPreference = 'Stop'
$v25 = Join-Path $Root 'artifacts\v0.2.5-coverage-verification'
$outDir = Join-Path $v25 'corpus'
New-Item -ItemType Directory -Force -Path $outDir, (Join-Path $outDir 'manifests') | Out-Null

Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Linq;

public class CorpusDirStats {
    public string Dir;
    public int Files;
    public long Bytes;
    public int ZeroLength;
    public int SmallLt4;
    public long MinSize;
    public long MaxSize;
    public int UniqueHashes;
    public int DuplicateGroups;
    public int DuplicateExtraFiles;
    public Dictionary<string,int> HashCounts = new Dictionary<string,int>();
    public Dictionary<string,long> HashBytes = new Dictionary<string,long>();
    public Dictionary<string,long> HashSize = new Dictionary<string,long>();
    public Dictionary<string,string> NameToHash = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,int> MarkerCounts = new Dictionary<string,int>();
}

public class CorpusAnalyzer {
    static bool Contains(byte[] data, byte[] pat) {
        if (pat.Length == 0) return true;
        if (data.Length < pat.Length) return false;
        int limit = data.Length - pat.Length;
        for (int i = 0; i <= limit; i++) {
            bool ok = true;
            for (int j = 0; j < pat.Length; j++) {
                if (data[i + j] != pat[j]) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    }
    public static CorpusDirStats Analyze(string dir, string[] names, byte[][] markers, HashSet<string> subset) {
        CorpusDirStats s = new CorpusDirStats();
        s.Dir = dir;
        s.MinSize = long.MaxValue;
        for (int i = 0; i < names.Length; i++) s.MarkerCounts[names[i]] = 0;
        if (!Directory.Exists(dir)) {
            s.MinSize = 0;
            return s;
        }
        using (SHA256 sha = SHA256.Create()) {
            foreach (string f in Directory.GetFiles(dir)) {
                string baseName = Path.GetFileName(f);
                if (subset != null && !subset.Contains(baseName)) continue;
                byte[] data = File.ReadAllBytes(f);
                long len = data.Length;
                s.Files++;
                s.Bytes += len;
                if (len == 0) s.ZeroLength++;
                if (len < 4) s.SmallLt4++;
                if (len < s.MinSize) s.MinSize = len;
                if (len > s.MaxSize) s.MaxSize = len;
                string hash = BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
                int c;
                if (s.HashCounts.TryGetValue(hash, out c)) { s.HashCounts[hash] = c + 1; }
                else { s.HashCounts[hash] = 1; s.HashSize[hash] = len; }
                s.HashBytes[hash] = len;
                s.Names.Add(baseName);
                s.NameToHash[baseName] = hash;
                for (int m = 0; m < markers.Length; m++) {
                    if (Contains(data, markers[m])) s.MarkerCounts[names[m]] = s.MarkerCounts[names[m]] + 1;
                }
            }
        }
        if (s.Files == 0) s.MinSize = 0;
        foreach (var kv in s.HashCounts) {
            if (kv.Value > 1) { s.DuplicateGroups++; s.DuplicateExtraFiles += kv.Value - 1; }
        }
        s.UniqueHashes = s.HashCounts.Count;
        return s;
    }
}
"@

function Convert-Markers {
    param([string[]]$Specs)
    # each spec "label=hexhex" or "label=ascii:some text"
    $labels = @()
    $blobs = @()
    foreach ($s in $Specs) {
        $idx = $s.IndexOf('=')
        $label = $s.Substring(0, $idx)
        $val = $s.Substring($idx + 1)
        $bytes = @()
        if ($val.StartsWith('ascii:')) {
            $bytes = [System.Text.Encoding]::ASCII.GetBytes($val.Substring(6))
        } else {
            $hex = $val.Replace(' ', '')
            for ($i = 0; $i -lt $hex.Length; $i += 2) {
                $bytes += [Convert]::ToByte($hex.Substring($i, 2), 16)
            }
        }
        $labels += $label
        $blobs += ,([byte[]]$bytes)
    }
    return [pscustomobject]@{ labels = [string[]]$labels; blobs = [byte[][]]$blobs }
}

$markerSpecs = @{
    'pe' = @()
    'elf' = @('ident_le64=7f454c46020101')
    'macho' = @('magic64le=cffaedfe')
    'layer-engine' = @('zip_local=504b0304', 'zip_eocd=504b0506', 'gzip=1f8b', 'tar_ustar=7573746172')
    'zip_consistency' = @('zip_local=504b0304', 'zip_central=504b0102', 'zip_eocd=504b0506', 'zip64_eocd=504b0606', 'zip64_locator=504b0607', 'zip_descriptor=504b0708')
    'report_parsing' = @('json_records=ascii:"records"', 'json_evidence_id=ascii:"evidence_id"', 'json_schema_version=ascii:"schema_version"', 'json_signature=ascii:"signature"', 'json_public_key=ascii:"public_key"')
    'graph' = @('graph_nodes=ascii:"nodes"', 'graph_edges=ascii:"edges"', 'graph_id=ascii:"graph_id"', 'schema_version=ascii:"schema_version"', 'export_source=ascii:"source"', 'graph_build_keys=ascii:"case_id"')
}
function Convert-MarkerMap {
    param($dict)
    $map = [ordered]@{}
    foreach ($k in $dict.Keys) { $map[$k] = $dict[$k] }
    return $map
}
$targets = @('pe','elf','macho','layer-engine','zip_consistency','report_parsing','graph')
$all = @()
$md = New-Object System.Collections.Generic.List[string]
$md.Add('# V0.2.5 Corpus Quality and Management')
$md.Add('')
$md.Add('All operations read the preserved original V0.2.3 corpus and the V0.2.4 extended corpus; V0.2.5 analysis runs on the deep-fuzz working copies under `deep-fuzz/<target>/corpus/`. No original or V0.2.4 corpus was modified or replaced.')
$md.Add('')
$md.Add('## Corpus inventory (counts, bytes, SHA-256, duplicates, small files)')
$md.Add('')
$md.Add('| Target | Corpus | Files | Bytes | Unique SHA-256 | Duplicate groups (extra files) | Zero-len | <4 B | Min / Max bytes | Seeds present |')
$md.Add('|---|---|---:|---:|---:|---|---:|---:|---|---|')

$seedTotal = 0; $seedPresentAll = 0
foreach ($t in $targets) {
    $origDir = Join-Path $Root "fuzz\corpus\$t"
    $extDir = Join-Path $Root "artifacts\v0.2.4-fuzzing-integrity\fuzz\$t\corpus"
    $deepDir = Join-Path $v25 "deep-fuzz\$t\corpus"
    $specs = Convert-Markers $markerSpecs[$t]
    $orig = [CorpusAnalyzer]::Analyze($origDir, $specs.labels, $specs.blobs, $null)
    $ext = [CorpusAnalyzer]::Analyze($extDir, $specs.labels, $specs.blobs, $null)
    $deep = [CorpusAnalyzer]::Analyze($deepDir, $specs.labels, $specs.blobs, $null)

    # Seeds (curated) by SHA-256
    $seedDir = Join-Path $Root "fuzz\seeds\$t"
    $seedFiles = @(Get-ChildItem $seedDir -File -ErrorAction SilentlyContinue)
    $seedTotal += $seedFiles.Count
    $seedInfo = @()
    foreach ($sf in $seedFiles) {
        $sh = (Get-FileHash $sf.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $inOrig = $orig.HashCounts.ContainsKey($sh)
        $inExt = $ext.HashCounts.ContainsKey($sh)
        $inDeep = $deep.HashCounts.ContainsKey($sh)
        if ($inDeep) { $seedPresentAll++ }
        $seedInfo += [pscustomobject]@{
            name=$sf.Name; sha256=$sh; size=$sf.Length
            in_original=$inOrig; in_extended=$inExt; in_deep=$inDeep
        }
    }
    $seedsInDeep = @($seedInfo | Where-Object { $_.in_deep }).Count

    # Extended vs original: missing/changed
    $missingOrigHashes = @($orig.HashCounts.Keys | Where-Object { -not $ext.HashCounts.ContainsKey($_) })
    $missingOrigNames = @($orig.Names | Where-Object { -not $ext.Names.Contains($_) })
    $changedNames = @()
    foreach ($n in $orig.Names) {
        if ($ext.NameToHash.ContainsKey($n) -and $ext.NameToHash[$n] -ne $orig.NameToHash[$n]) { $changedNames += $n }
    }
    # Deep vs extended: new entries
    $newNames = @($deep.Names | Where-Object { -not $ext.Names.Contains($_) })
    $missingExtNames = @($ext.Names | Where-Object { -not $deep.Names.Contains($_) })
    $newHashSet = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($n in $newNames) { [void]$newHashSet.Add($n) }
    $newStats = [CorpusAnalyzer]::Analyze($deepDir, $specs.labels, $specs.blobs, $newHashSet)
    # Check deep corpus copies preserved all extended hashes and names
    $missingExtHashes = @($ext.HashCounts.Keys | Where-Object { -not $deep.HashCounts.ContainsKey($_) })

    # Deep-fuzz summary new count
    $summaryPath = Join-Path $v25 "deep-fuzz\$t\summary.json"
    $summary = $null
    if (Test-Path $summaryPath) { $summary = Get-Content $summaryPath -Raw | ConvertFrom-Json }

    $row = [pscustomobject]@{
        target=$t
        original=[pscustomobject]@{ files=$orig.Files; bytes=$orig.Bytes; unique_sha256=$orig.UniqueHashes; duplicate_groups=$orig.DuplicateGroups; duplicate_extra_files=$orig.DuplicateExtraFiles; zero_length=$orig.ZeroLength; small_lt4=$orig.SmallLt4; min_size=$orig.MinSize; max_size=$orig.MaxSize; marker_counts=(Convert-MarkerMap $orig.MarkerCounts) }
        extended_v024=[pscustomobject]@{ files=$ext.Files; bytes=$ext.Bytes; unique_sha256=$ext.UniqueHashes; duplicate_groups=$ext.DuplicateGroups; duplicate_extra_files=$ext.DuplicateExtraFiles; zero_length=$ext.ZeroLength; small_lt4=$ext.SmallLt4; min_size=$ext.MinSize; max_size=$ext.MaxSize; marker_counts=(Convert-MarkerMap $ext.MarkerCounts) }
        deep_v025=[pscustomobject]@{ files=$deep.Files; bytes=$deep.Bytes; unique_sha256=$deep.UniqueHashes; duplicate_groups=$deep.DuplicateGroups; duplicate_extra_files=$deep.DuplicateExtraFiles; zero_length=$deep.ZeroLength; small_lt4=$deep.SmallLt4; min_size=$deep.MinSize; max_size=$deep.MaxSize; marker_counts=(Convert-MarkerMap $deep.MarkerCounts) }
        seeds=$seedInfo; seeds_present_in_deep=$seedsInDeep; seeds_total=$seedFiles.Count
        extended_missing_original_hashes=$missingOrigHashes.Count; extended_missing_original_names=$missingOrigNames.Count; extended_changed_name_hashes=$changedNames.Count
        deep_new_entries=$newNames.Count; deep_new_bytes=$newStats.Bytes; deep_new_marker_counts=(Convert-MarkerMap $newStats.MarkerCounts)
        deep_missing_extended_names=$missingExtNames.Count; deep_missing_extended_hashes=$missingExtHashes.Count
        deep_summary_new_units=if ($summary) { $summary.new_units_added } else { 'NOT_REPORTED' }
    }
    $all += $row

    $md.Add("| $t | original V0.2.3 | $($orig.Files) | $($orig.Bytes) | $($orig.UniqueHashes) | $($orig.DuplicateGroups) ($($orig.DuplicateExtraFiles)) | $($orig.ZeroLength) | $($orig.SmallLt4) | $($orig.MinSize) / $($orig.MaxSize) | - |")
    $md.Add("| $t | extended V0.2.4 | $($ext.Files) | $($ext.Bytes) | $($ext.UniqueHashes) | $($ext.DuplicateGroups) ($($ext.DuplicateExtraFiles)) | $($ext.ZeroLength) | $($ext.SmallLt4) | $($ext.MinSize) / $($ext.MaxSize) | - |")
    $md.Add("| $t | deep V0.2.5 | $($deep.Files) | $($deep.Bytes) | $($deep.UniqueHashes) | $($deep.DuplicateGroups) ($($deep.DuplicateExtraFiles)) | $($deep.ZeroLength) | $($deep.SmallLt4) | $($deep.MinSize) / $($deep.MaxSize) | $seedsInDeep/$($seedFiles.Count) |")

    # Write combined manifest for deep corpus
    $lines = New-Object System.Collections.Generic.List[string]
    Get-ChildItem $deepDir -File | Sort-Object Name | ForEach-Object {
        $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $lines.Add("$h  $t/$($_.Name)")
    }
    $lines | Set-Content (Join-Path $outDir "manifests\deep-v025-$t.sha256") -Encoding ASCII
    if ($summary) {
        $delta = $deep.Files - [int]$summary.corpus_before_files
        Write-Output "target=$t deep_files=$($deep.Files) before=$($summary.corpus_before_files) delta=$delta newNames=$($newNames.Count) newUnits=$($summary.new_units_added) missingExtNames=$($missingExtNames.Count) missingExtHashes=$($missingExtHashes.Count) seeds=$seedsInDeep/$($seedFiles.Count)"
    } else {
        Write-Output "target=$t deep_files=$($deep.Files) summary=MISSING newNames=$($newNames.Count) missingExtNames=$($missingExtNames.Count) seeds=$seedsInDeep/$($seedFiles.Count)"
    }
}

$md.Add('')
$md.Add("Curated seeds present in deep-fuzz copies: **$seedPresentAll / $seedTotal** (content SHA-256 match; filenames preserved from original corpus).")
$md.Add('')
$md.Add('## Original / V0.2.4 preservation checks')
$md.Add('')
$md.Add('| Target | Original hashes missing from V0.2.4 | Original names missing from V0.2.4 | Name-to-different-hash in V0.2.4 | V0.2.4 names missing from V0.2.5 copy | V0.2.4 hashes missing from V0.2.5 copy |')
$md.Add('|---|---:|---:|---:|---:|---:|')
foreach ($r in $all) {
    $md.Add("| $($r.target) | $($r.extended_missing_original_hashes) | $($r.extended_missing_original_names) | $($r.extended_changed_name_hashes) | $($r.deep_missing_extended_names) | $($r.deep_missing_extended_hashes) |")
}
$md.Add('')
$md.Add('## New-coverage and important-path inputs')
$md.Add('')
$md.Add('| Target | V0.2.5 new entries | New bytes | Deep summary new_units_added | Marker-bearing counts (deep corpus) |')
$md.Add('|---|---:|---:|---:|---|')
foreach ($r in $all) {
    $mk = ($r.deep_v025.marker_counts.Keys | ForEach-Object { "$_=$($r.deep_v025.marker_counts[$_])" }) -join ', '
    if (-not $mk) { $mk = '(no marker scan for this target; body inputs)' }
    $md.Add("| $($r.target) | $($r.deep_new_entries) | $($r.deep_new_bytes) | $($r.deep_summary_new_units) | $mk |")
}
$md.Add('')
$md.Add('### Marker definitions')
$md.Add('')
$md.Add('- `pe`/`elf`/`macho`: the targets prepend fixed magic prefixes at runtime, so corpus files are stored bodies; for `pe` no body-level marker scan is meaningful (all inputs are appended after the fixed 0x44-byte stub), and ELF64-ident / Mach-O magic markers in corpus bodies are counted where present. Important-path coverage for these targets is represented by the curated seeds (`minimal-*`, `hostile-*`, `crash-*`).')
$md.Add('- `zip_consistency`: ZIP signatures `PK\x03\x04` local, `PK\x01\x02` central, `PK\x05\x06` EOCD, `PK\x06\x06` ZIP64 EOCD, `PK\x06\x07` ZIP64 locator, `PK\x07\x08` data descriptor.')
$md.Add('- `layer-engine`: ZIP local/EOCD, gzip `1F 8B`, tar `ustar` markers, plus curated plain/base64/ZIP seeds.')
$md.Add('- `report_parsing`: JSON schema keys `"records"`, `"evidence_id"`, `"schema_version"`, `"signature"`, `"public_key"`, plus the 3 curated seeds (ledger, case report, signature record).')
$md.Add('- `graph`: graph/export JSON keys `"nodes"`, `"edges"`, `"graph_id"`, `"schema_version"`, `"source"`, `"case_id"`, plus the 5 curated seeds (valid build, valid export, invalid endpoint, tampered source, empty metadata).')
$md.Add('')
$md.Add('New entries are files written by libFuzzer during the V0.2.5 deep runs; libFuzzer writes a corpus unit only when it adds a new feature/coverage at discovery time (new-coverage files by construction). They were retained; no minimization replaced any corpus.')
$md.Add('')
$md.Add('## Per-target seed detail')
$md.Add('')
$md.Add('| Target | Seed | Size | SHA-256 | In original | In V0.2.4 | In V0.2.5 |')
$md.Add('|---|---|---:|---|---|---|---|')
foreach ($r in $all) {
    foreach ($s in $r.seeds) {
        $md.Add("| $($r.target) | $($s.name) | $($s.size) | $($s.sha256.Substring(0,16))... | $($s.in_original) | $($s.in_extended) | $($s.in_deep) |")
    }
}

$all | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $outDir 'corpus-comparison-v025.json') -Encoding UTF8
$md | Set-Content (Join-Path $outDir 'corpus-quality.md') -Encoding UTF8
$md | ForEach-Object { Write-Output $_ }
