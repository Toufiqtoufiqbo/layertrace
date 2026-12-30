param(
    [string]$Probe = 'target\release\examples\resource_probe.exe',
    [string]$Log = 'artifacts\v0.2.3-windows-validation\resource-tests.log',
    [string]$SummaryJson = 'artifacts\v0.2.3-windows-validation\resource-summary.json',
    [long]$MemoryCapBytes = 2684354560,
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
$probePath = (Resolve-Path $Probe).Path
$rows = @()

function Invoke-Probe {
    param([int]$Nodes, [string]$Op, [string]$ExtraArgs, [string]$Label)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $probePath
    $psi.Arguments = "--nodes $Nodes --op $Op $ExtraArgs".Trim()
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $peak = 0L
    $cpuMax = 0.0
    $killed = ''
    while (-not $p.HasExited) {
        try {
            $p.Refresh()
            $ws = $p.WorkingSet64
            if ($ws -gt $peak) { $peak = $ws }
            $cpu = $p.TotalProcessorTime.TotalSeconds
            if ($cpu -gt $cpuMax) { $cpuMax = $cpu }
        } catch {}
        if ($sw.Elapsed.TotalSeconds -gt $TimeoutSeconds) { $killed = 'timeout'; try { $p.Kill() } catch {}; break }
        if ($peak -gt $MemoryCapBytes) { $killed = 'memory-cap'; try { $p.Kill() } catch {}; break }
        Start-Sleep -Milliseconds 50
    }
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    $sw.Stop()
    $exitCode = $p.ExitCode
    if ($exitCode -ne 0) { Write-Host "PROBE_NONZERO exit=$exitCode args=--nodes $Nodes --op $Op $ExtraArgs" }
    $parsed = $null
    try { $parsed = $stdout.Trim() | ConvertFrom-Json } catch {}
    $row = [pscustomobject]@{
        label = $Label
        nodes = $Nodes
        op = $Op
        extra_args = $ExtraArgs
        exit_code = $exitCode
        killed = $killed
        wall_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        peak_working_set_mb = [math]::Round($peak / 1MB, 1)
        cpu_seconds = [math]::Round($cpuMax, 2)
        result = $parsed
        raw_stdout = $stdout.Trim()
        raw_stderr = $stderr.Trim()
    }
    return $row
}

"=== V0.2.3 Windows resource probe matrix $(Get-Date -Format o) ===" | Set-Content $Log
"probe=$probePath memory_cap_bytes=$MemoryCapBytes timeout_s=$TimeoutSeconds" | Add-Content $Log

foreach ($nodes in 1000, 10000, 50000, 100000, 200000) {
    foreach ($op in 'build', 'validate', 'traverse', 'trace', 'serialize', 'deserialize', 'export') {
        $row = Invoke-Probe -Nodes $nodes -Op $op -ExtraArgs '--serialized-limit 536870912' -Label "matrix"
        $rows += $row
        "RESULT label=$($row.label) nodes=$nodes op=$op exit=$($row.exit_code) killed=$($row.killed) wall_ms=$($row.wall_ms) peak_mb=$($row.peak_working_set_mb) cpu_s=$($row.cpu_seconds) json=$($row.raw_stdout)" | Add-Content $Log
        "{0,7} {1,-11} exit={2} peak={3,8:N1} MB wall={4,8:N1} ms json={5}" -f $nodes, $op, $row.exit_code, $row.peak_working_set_mb, $row.wall_ms, $row.raw_stdout
    }
}

"=== default-envelope and boundary checks ===" | Add-Content $Log
$defaultCases = @(
    @{ nodes = 50000; op = 'build'; extra = '' },
    @{ nodes = 60000; op = 'build'; extra = '' },
    @{ nodes = 100000; op = 'build'; extra = '' },
    @{ nodes = 200005; op = 'build'; extra = '--serialized-limit 536870912' }
)
foreach ($c in $defaultCases) {
    $row = Invoke-Probe -Nodes $c.nodes -Op $c.op -ExtraArgs $c.extra -Label 'boundary'
    $rows += $row
    "RESULT label=boundary nodes=$($c.nodes) op=$($c.op) exit=$($row.exit_code) killed=$($row.killed) wall_ms=$($row.wall_ms) peak_mb=$($row.peak_working_set_mb) cpu_s=$($row.cpu_seconds) json=$($row.raw_stdout) stderr=$($row.raw_stderr)" | Add-Content $Log
    "BOUNDARY nodes=$($c.nodes) op=$($c.op) exit=$($row.exit_code) wall_ms=$($row.wall_ms) peak_mb=$($row.peak_working_set_mb) json=$($row.raw_stdout) stderr=$($row.raw_stderr)"
}

$rows | ConvertTo-Json -Depth 8 | Set-Content $SummaryJson
"matrix_runs=$(($rows | Where-Object { $_.label -eq 'matrix' }).Count) boundary_runs=$(($rows | Where-Object { $_.label -eq 'boundary' }).Count) total_runs=$($rows.Count)" | Add-Content $Log
"non_zero_exits=$(($rows | Where-Object { $_.exit_code -ne 0 }).Count) killed=$(($rows | Where-Object { $_.killed }).Count)" | Add-Content $Log
