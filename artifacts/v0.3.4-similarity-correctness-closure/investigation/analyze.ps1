$ErrorActionPreference = 'Stop'
$base = 'C:\Users\Rahim\Documents\Default Project\layertrace'

function LoadJson($p) { Get-Content -Raw $p | ConvertFrom-Json }

function WalkNode($node) {
    if ($null -eq $node) { return }
    if ($node -is [System.Management.Automation.PSCustomObject]) {
        $ov = $node.PSObject.Properties['overall_score']
        if ($null -ne $ov -and $null -ne $ov.Value) {
            $ident = ''
            foreach ($k in @('pair','a','b','file_a','file_b','path_a','path_b','name_a','name_b','left','right')) {
                $p = $node.PSObject.Properties[$k]
                if ($null -ne $p -and $null -ne $p.Value) { $ident += ("{0}={1}; " -f $k, $p.Value) }
            }
            Write-Output ("SCORE {0} | {1}" -f $ov.Value, $ident)
        }
        foreach ($p in $node.PSObject.Properties) { WalkNode $p.Value }
    } elseif ($node -is [System.Array]) {
        foreach ($n in $node) { WalkNode $n }
    }
}

# ---------- 1. filter-v2-evaluation.json ----------
$evPath = Join-Path $base 'artifacts/v0.3.3-large-corpus-validation/large-corpus/filter-v2-evaluation.json'
$ev = LoadJson $evPath
Write-Output '=== FILTER-V2 EVALUATION DATASETS ==='
foreach ($d in $ev.datasets) {
    Write-Output ('=== DATASET {0} ===' -f $d.label)
    Write-Output ('label={0} files={1} candidate_pairs={2} evaluated_pairs={3} skipped_pairs={4} skipped_positive_pairs={5} max_skipped_pair_score={6}' -f $d.label, $d.files, $d.candidate_pairs, $d.evaluated_pairs, $d.skipped_pairs, $d.skipped_positive_pairs, $d.max_skipped_pair_score)
    if ($null -ne $d.false_negative_sample) {
        Write-Output ('false_negative_sample count={0}' -f $d.false_negative_sample.Count)
        foreach ($e in $d.false_negative_sample) {
            Write-Output ("  {0} | {1} | score={2} threshold={3}" -f $e.path_a, $e.path_b, $e.score, $e.threshold)
        }
    }
}

# ---------- 2. compiler-diversity.json ----------
$cdPath = Join-Path $base 'artifacts/v0.3.3-large-corpus-validation/compiler-diversity/compiler-diversity.json'
$cd = LoadJson $cdPath
Write-Output '=== COMPILER-DIVERSITY JSON TOP-LEVEL ==='
foreach ($p in $cd.PSObject.Properties) { Write-Output ("  {0} = {1}" -f $p.Name, $p.Value) }

# walk for overall_score objects
Write-Output '=== COMPILER-DIVERSITY JSON overall_score objects ==='
WalkNode $cd

# ---------- 3. complete-result.json ----------
$crPath = Join-Path $base 'artifacts/v0.3.3-large-corpus-validation/compiler-diversity/complete-result.json'
$cr = LoadJson $crPath
Write-Output '=== COMPLETE-RESULT overall_score objects ==='
WalkNode $cr

# ---------- 4. ground-truth.json ----------
$gtPath = Join-Path $base 'artifacts/v0.3.3-large-corpus-validation/compiler-diversity/ground-truth.json'
$gt = LoadJson $gtPath
Write-Output '=== GROUND-TRUTH JSON TOP-LEVEL ==='
foreach ($p in $gt.PSObject.Properties) { Write-Output ("  {0} = {1}" -f $p.Name, $p.Value) }
Write-Output '=== GROUND-TRUTH raw ==='
$gt | ConvertTo-Json -Depth 6
